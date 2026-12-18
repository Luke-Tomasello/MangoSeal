/*
 * MangoSeal
 * Copyright (C) 2025-2026 Luke Tomasello <luke@tomasello.com>
 *
 * This file is part of MangoSeal.
 *
 * MangoSeal is free software: you can redistribute it and/or modify it under
 * the terms of the GNU General Public License as published by the Free Software
 * Foundation, either version 3 of the License, or (at your option) any later
 * version.
 *
 * MangoSeal is distributed in the hope that it will be useful, but WITHOUT ANY
 * WARRANTY; without even the implied warranty of MERCHANTABILITY or FITNESS FOR
 * A PARTICULAR PURPOSE. See the GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License along with
 * MangoSeal. If not, see <https://www.gnu.org/licenses/>.
 *
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

// Direct-Core contract tests for MangoSeal.Core.VaultSession. The Python suite (test_mangoseal.py)
// covers CLI behavior; this project covers the contracts the CLI can mask because it pre-validates
// before calling Core: browse-tree immutability, cancellation before any write, destination
// validation (relative / '.'-laden paths included), selection de-duplication, and refusing a vault
// whose root name catalog is missing. Fixtures are sealed with the real `mangoseal` CLI (seal
// orchestration lives in the exe), then every assertion drives VaultSession directly.
//
// Zero external dependencies (no test framework), matching MangoSeal's no-NuGet stance. Run from the
// repo root:  dotnet run --project Tests\CoreTests -c Release -- --cli bin\Release\net8.0\mangoseal.dll

using System.Collections.ObjectModel;
using System.Diagnostics;
using MangoSeal.Core;

namespace MangoSeal.CoreTests
{
    internal static class Program
    {
        private const string PW = "#MangoSeal core-test phrase";
        private static readonly string[] FastKdf = { "--kdf-mem", "8", "--kdf-time", "1", "--kdf-lanes", "1" };

        // The frozen v1 root name catalog filename (MangoSeal.Core.Engine.MAP_FILENAME; internal, so
        // spelled out here). Deleting it turns a healthy vault into a damaged one for the test.
        private const string RootCatalog = ".mango.map";

        private static string[] _cli = Array.Empty<string>();
        private static int _passed, _failed;

        private static int Main(string[] args)
        {
            string cliPath = "bin/Release/net8.0/mangoseal.dll";
            for (int i = 0; i < args.Length; i++)
                if (args[i] == "--cli" && i + 1 < args.Length) cliPath = args[++i];

            cliPath = Path.GetFullPath(cliPath);
            if (!File.Exists(cliPath))
            {
                Console.Error.WriteLine($"CLI not found: {cliPath} (pass --cli <path to mangoseal.dll or exe>)");
                return 2;
            }
            _cli = cliPath.EndsWith(".dll", StringComparison.OrdinalIgnoreCase)
                ? new[] { "dotnet", cliPath }
                : new[] { cliPath };

            string work = Path.Combine(Path.GetTempPath(), "MangoSeal-core-tests-" + Path.GetRandomFileName());
            Directory.CreateDirectory(work);
            try
            {
                Run(work);
            }
            catch (Exception ex)
            {
                Console.Error.WriteLine("FATAL: " + ex);
                _failed++;
            }
            finally
            {
                try { Directory.Delete(work, recursive: true); } catch { /* best effort */ }
            }

            Console.WriteLine();
            Console.WriteLine($"Core contract tests: {_passed} passed, {_failed} failed.");
            return _failed > 0 ? 1 : 0;
        }

        private static void Run(string work)
        {
            // ── fixture: a vault with a selectable branch (file + nested file + empty folder) and
            //    content outside the branch, so selection / exclusion can be checked. ──
            string tree = Path.Combine(work, "Vault");
            Directory.CreateDirectory(Path.Combine(tree, "Branch", "Sub"));
            File.WriteAllText(Path.Combine(tree, "Branch", "top.txt"), "top of branch\n");
            File.WriteAllText(Path.Combine(tree, "Branch", "Sub", "deep.txt"), "nested in branch\n");
            Directory.CreateDirectory(Path.Combine(tree, "Branch", "Empty inside"));
            Directory.CreateDirectory(Path.Combine(tree, "Outside"));
            File.WriteAllText(Path.Combine(tree, "Outside", "other.txt"), "must be excluded\n");
            File.WriteAllText(Path.Combine(tree, "report.txt"), "root report\n");

            int sealExit = RunCli("seal", tree, "--password", PW, FastKdf[0], FastKdf[1], FastKdf[2], FastKdf[3], FastKdf[4], FastKdf[5]);
            if (sealExit != 0) { Console.Error.WriteLine($"Could not seal fixture (exit {sealExit})."); _failed++; return; }

            using var s = VaultSession.Open(tree, PW);

            // 1. Browse-tree immutability: Children is a read-only wrapper, not the backing list, and
            //    a cast-and-mutate attempt is blocked without changing what Core verifies against.
            Check("browse tree is not the backing List", s.Root.Children is not List<PeekNode>);
            Check("browse tree is a ReadOnlyCollection wrapper", s.Root.Children is ReadOnlyCollection<PeekNode>);
            int kidsBefore = s.Root.Children.Count;
            bool clearBlocked = false;
            try { ((IList<PeekNode>)s.Root.Children).Clear(); }
            catch (NotSupportedException) { clearBlocked = true; }
            Check("clearing Children via IList is blocked", clearBlocked && s.Root.Children.Count == kidsBefore);

            // 2. Selection parity and empty-folder fidelity (the GUI's branch-extract contract).
            ExtractPlan whole = s.ResolveSelection(Array.Empty<string>());
            ExtractPlan branch = s.ResolveSelection(new[] { "Branch" });
            var wholeView = whole.Files.Where(f => f == "Branch" || f.StartsWith("Branch/")).OrderBy(x => x).ToList();
            var branchFiles = branch.Files.OrderBy(x => x).ToList();
            Check("branch files == whole-tree view of that branch", branchFiles.SequenceEqual(wholeView));
            Check("branch reproduces the empty folder", branch.Directories.Contains("Branch/Empty inside"));
            Check("branch excludes content outside it", !branch.Files.Any(f => f.StartsWith("Outside")));

            // 3. Overlapping selectors are de-duplicated (the plan advertises what Extract writes).
            ExtractPlan overlap = s.ResolveSelection(new[] { "Branch", "Branch/Sub" });
            Check("overlapping selection has no duplicate files", overlap.Files.Distinct().Count() == overlap.Files.Count);
            Check("overlapping selection equals the plain branch", overlap.Files.OrderBy(x => x).SequenceEqual(branchFiles));

            // 4. Destination validation, normalized for every caller.
            Check("vault root is inside-vault", VaultSession.IsInsideVault(tree, tree));
            Check("child of vault is inside-vault", VaultSession.IsInsideVault(tree, Path.Combine(tree, "sub")));
            Check("'.'-laden inside path is inside-vault", VaultSession.IsInsideVault(tree, Path.Combine(tree, ".", "sub")));
            Check("sibling folder is not inside-vault", !VaultSession.IsInsideVault(tree, Path.Combine(work, "elsewhere")));
            string insideDest = Path.Combine(tree, "would-leak");
            bool insideThrew = false;
            try { s.Extract(whole, insideDest, force: true, onConflict: null); }
            catch (InvalidOperationException) { insideThrew = true; }
            Check("extract into the vault throws", insideThrew);
            Check("extract into the vault wrote nothing", !Directory.Exists(insideDest));

            // 5. Cancellation before any write: a pre-cancelled extract creates no destination.
            string cancelDest = Path.Combine(work, "cancelled-out");
            using var cts = new CancellationTokenSource();
            cts.Cancel();
            bool cancelThrew = false;
            try { s.Extract(whole, cancelDest, force: true, onConflict: null, progress: null, ct: cts.Token); }
            catch (OperationCanceledException) { cancelThrew = true; }
            Check("pre-cancelled extract throws", cancelThrew);
            Check("pre-cancelled extract wrote nothing", !Directory.Exists(cancelDest));

            // 6. A healthy whole-tree extract actually decrypts and reproduces empty folders.
            string goodDest = Path.Combine(work, "good-out");
            ExtractResult r = s.Extract(whole, goodDest, force: true, onConflict: null);
            Check("whole-tree extract succeeds",
                r.Failed == 0 && r.Extracted >= 3 && Directory.Exists(Path.Combine(goodDest, "Branch", "Empty inside")));

            // 7. Verify passes on a healthy vault.
            VerifyResult vr = s.Verify(quick: false);
            Check("verify passes on a healthy vault", vr.Failed == 0 && vr.Total >= 3);

            // 8. Wrong password is rejected as such.
            bool wrongPw = false;
            try { using var bad = VaultSession.Open(tree, "the wrong phrase"); }
            catch (VaultOpenException ex) { wrongPw = ex.Error == VaultOpenError.WrongPassword; }
            Check("wrong password rejected", wrongPw);

            // 9. A vault whose root catalog is missing is refused, not shown as a convincing empty tree.
            string broken = Path.Combine(work, "Broken");
            CopyDir(tree, broken);
            File.Delete(Path.Combine(broken, RootCatalog));
            bool missingRoot = false;
            try { using var b = VaultSession.Open(broken, PW); }
            catch (VaultOpenException ex) { missingRoot = ex.Error == VaultOpenError.CannotReadDb; }
            Check("missing root catalog is refused (not a fake-empty vault)", missingRoot);

            // 10. A non-empty branch that lost its own catalog is reported as damaged (not silently
            //     omitted, not reproduced as an empty folder) by both Verify and ResolveSelection.
            string branchToken = s.Root.Children.First(c => c.Name == "Branch").RelTokenPath;
            string damagedVault = Path.Combine(work, "DamagedBranch");
            CopyDir(tree, damagedVault);
            File.Delete(Path.Combine(damagedVault, branchToken.Replace('/', Path.DirectorySeparatorChar), RootCatalog));
            using (var d = VaultSession.Open(damagedVault, PW))
            {
                VerifyResult dvr = d.Verify(quick: false);
                Check("verify reports the damaged branch", dvr.DamagedBranches.Contains("Branch/"));
                ExtractPlan dplan = d.ResolveSelection(Array.Empty<string>());
                Check("plan reports the damaged branch", dplan.DamagedBranches.Contains("Branch/"));
                Check("damaged branch not reproduced as a directory",
                    !dplan.Directories.Any(x => x == "Branch" || x.StartsWith("Branch/")));
                Check("damaged branch contributes no files", !dplan.Files.Any(x => x.StartsWith("Branch/")));
            }
        }

        private static void Check(string name, bool ok)
        {
            Console.WriteLine($"  [{(ok ? "PASS" : "FAIL")}] {name}");
            if (ok) _passed++; else _failed++;
        }

        private static int RunCli(params string[] args)
        {
            var psi = new ProcessStartInfo
            {
                FileName = _cli[0],
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                UseShellExecute = false,
            };
            for (int i = 1; i < _cli.Length; i++) psi.ArgumentList.Add(_cli[i]);
            foreach (string a in args) psi.ArgumentList.Add(a);

            using var p = Process.Start(psi)!;
            p.StandardOutput.ReadToEnd();
            string err = p.StandardError.ReadToEnd();
            p.WaitForExit();
            if (p.ExitCode != 0 && err.Length > 0) Console.Error.WriteLine(err);
            return p.ExitCode;
        }

        private static void CopyDir(string src, string dst)
        {
            Directory.CreateDirectory(dst);
            foreach (string dir in Directory.GetDirectories(src, "*", SearchOption.AllDirectories))
                Directory.CreateDirectory(dir.Replace(src, dst));
            foreach (string file in Directory.GetFiles(src, "*", SearchOption.AllDirectories))
                File.Copy(file, file.Replace(src, dst), overwrite: true);
        }
    }
}
