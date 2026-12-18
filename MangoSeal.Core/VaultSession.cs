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

using System.Collections.ObjectModel;
using System.Security.Cryptography;
using static MangoSeal.Core.Engine;

namespace MangoSeal.Core
{
    // Read-only name tree (browse / peek / workbench). Decrypting the .mango.map catalog yields an
    // in-memory tree of ORIGINAL names without writing anything to disk; file contents are never
    // touched to build it. Both the CLI (peek / open / extract / test) and the GUI browse this tree.
    public sealed class PeekNode
    {
        public string Name { get; }
        public bool IsDir { get; }
        // Tokenized path from the tree root ("/"-joined), as used for on-disk location AND the
        // per-file key binding. Empty on the tree root. Needed by extract/verify; ignored by browse.
        public string RelTokenPath { get; }

        // True for a sealed subfolder whose own name catalog is missing: its contents cannot be read,
        // so the branch is damaged. Every folder of a healthy vault has a catalog (seal writes one per
        // directory, empty folders included), so a missing one is damage, not an empty folder. A
        // damaged node therefore has no Children; verify and extract surface it instead of silently
        // treating it as empty.
        public bool Damaged { get; }

        // The library fills the backing list while reading the catalog. Children is exposed through a
        // ReadOnlyCollection wrapper (not the list itself), so a consumer cannot cast it back and
        // mutate it; together with the get-only properties above, browsing code cannot change the view
        // the session verifies and extracts against.
        private readonly List<PeekNode> _children = new();
        private readonly ReadOnlyCollection<PeekNode> _childrenView;
        public IReadOnlyList<PeekNode> Children => _childrenView;

        internal PeekNode(string name, bool isDir, string relTokenPath = "", bool damaged = false)
        {
            Name = name;
            IsDir = isDir;
            RelTokenPath = relTokenPath;
            Damaged = damaged;
            _childrenView = _children.AsReadOnly();
        }

        internal void AddChild(PeekNode child) => _children.Add(child);
    }

    // Why VaultSession.Open failed, so a front end can map it to its own message and exit code.
    public enum VaultOpenError
    {
        CannotReadDb,   // the vault's mango.db is missing or unreadable
        WrongPassword,  // the password did not decrypt the vault's name catalog
    }

    public sealed class VaultOpenException : Exception
    {
        public VaultOpenError Error { get; }
        public VaultOpenException(VaultOpenError error, string message) : base(message) => Error = error;
    }

    // One decision a front end can make when an extracted file would overwrite one already at the
    // destination. All/SkipAll are sticky for the rest of the run; Cancel stops the extraction.
    public enum OverwriteChoice { Yes, No, All, SkipAll, Cancel }

    // The files and directories a selection resolves to, plus the selectors that matched nothing.
    // The original-name paths are public (for display and collision checks); the on-disk token
    // mapping each file needs for decryption stays internal to the library.
    public sealed class ExtractPlan
    {
        internal readonly List<(string OrigRel, string RelTok)> FilesInternal;
        internal readonly List<string> DirsInternal;

        // True when the whole tree was requested (empty selection). An empty whole-tree plan still
        // extracts (it reproduces an empty destination tree); an empty selection plan is an error.
        public bool WholeTree { get; }

        // Tree-rooted original paths of the files this plan will extract (duplicates removed).
        public IReadOnlyList<string> Files { get; }

        // Tree-rooted original paths of directories to reproduce (so empty folders survive).
        public IReadOnlyList<string> Directories { get; }

        // Selectors (from --only) that matched neither a file nor a directory.
        public IReadOnlyList<string> Unmatched { get; }

        // Tree-rooted paths of damaged subfolders the selection reached (missing name catalog). These
        // are NOT extracted or reproduced as empty folders - a caller surfaces them as an incomplete
        // extraction instead of silently succeeding.
        public IReadOnlyList<string> DamagedBranches { get; }

        public bool IsEmpty => FilesInternal.Count == 0 && DirsInternal.Count == 0;

        internal ExtractPlan(
            bool wholeTree,
            List<(string OrigRel, string RelTok)> files,
            List<string> dirs,
            List<string> unmatched,
            List<string> damagedBranches)
        {
            WholeTree = wholeTree;
            FilesInternal = files;
            DirsInternal = dirs;
            Unmatched = unmatched;
            DamagedBranches = damagedBranches;
            Files = files.Select(f => f.OrigRel).ToList();
            Directories = dirs;
        }
    }

    public sealed class ExtractResult
    {
        public int Extracted { get; }
        public int Skipped { get; }
        public int Failed { get; }
        public bool Cancelled { get; }
        // Per-file failures: (tree-rooted original path, error message).
        public IReadOnlyList<(string Path, string Error)> Errors { get; }

        internal ExtractResult(int extracted, int skipped, int failed, bool cancelled,
                               List<(string Path, string Error)> errors)
        {
            Extracted = extracted; Skipped = skipped; Failed = failed;
            Cancelled = cancelled; Errors = errors;
        }
    }

    public sealed class VerifyResult
    {
        public int Total { get; }
        public int Ok { get; }
        public int Failed { get; }
        // Per-file failures: (tree-rooted original path, reason or null).
        public IReadOnlyList<(string Path, string? Reason)> Failures { get; }
        // Tree-rooted paths of damaged subfolders in scope (missing name catalog): their contents
        // could not be verified. A caller reports these so a damaged vault is never called "all ok".
        public IReadOnlyList<string> DamagedBranches { get; }

        internal VerifyResult(int total, int ok, int failed,
                              List<(string Path, string? Reason)> failures, List<string> damagedBranches)
        {
            Total = total; Ok = ok; Failed = failed; Failures = failures; DamagedBranches = damagedBranches;
        }
    }

    public readonly struct ExtractProgress
    {
        public readonly int Done;
        public readonly int Total;
        public readonly string Current;   // tree-rooted original path of the file being written
        public ExtractProgress(int done, int total, string current) { Done = done; Total = total; Current = current; }
    }

    public readonly struct VerifyProgress
    {
        public readonly int Done;
        public readonly int Total;
        public readonly string Current;   // tree-rooted original path of the file being checked
        public VerifyProgress(int done, int total, string current) { Done = done; Total = total; Current = current; }
    }

    // One unlocked, read-only view of ONE sealed tree. Open derives the vault's keys once and reads
    // its name catalog into Root; the keys stay resident for the life of the session so Verify and
    // Extract can decrypt file contents without a second password. Browse/Find/Verify/Extract never
    // modify the vault. Dispose zeros the keys. Not thread-safe: use one session per vault.
    //
    // This is the shared operation surface both front ends call: the CLI wraps it with prompts,
    // output and exit codes; the GUI wraps it with dialogs and progress. Lifecycle mutations (seal,
    // unseal, rekey) that change the vault on disk are NOT session methods - they own their own
    // transactions, and completing one invalidates any open session over that tree.
    public sealed class VaultSession : IDisposable
    {
        // Full path to the sealed tree root on disk.
        public string SealedRoot { get; }
        // Display name (the tree's own folder name).
        public string Name { get; }
        // The decrypted, read-only name tree (original names).
        public PeekNode Root { get; }
        public bool UsesWrappedKey { get; }

        private CryptKeys _keys;
        private bool _disposed;

        private VaultSession(string sealedRoot, string name, PeekNode root, CryptKeys keys, bool usesWrappedKey)
        {
            SealedRoot = sealedRoot; Name = name; Root = root; _keys = keys;
            UsesWrappedKey = usesWrappedKey;
        }

        // Match vault folders in one directory. A match needs a readable database and a
        // structurally valid encrypted root catalog. This check uses only vault metadata.
        public static IReadOnlyList<string> MatchVaultFolders(string pathPattern)
        {
            string full = Path.TrimEndingDirectorySeparator(Path.GetFullPath(pathPattern));
            string parent = Path.GetDirectoryName(full) ?? ".";
            if (!Directory.Exists(parent))
                return Array.Empty<string>();

            return Directory.EnumerateDirectories(parent, Path.GetFileName(full))
                .Where(IsSealedVault)
                .OrderBy(dir => Path.GetFileName(dir), NaturalComparer.Instance)
                .Select(dir => Path.GetFullPath(dir))
                .ToArray();
        }

        internal static bool IsSealedVault(string dir) =>
            ClassifyVault(dir, Path.Combine(dir, "mango.db")) == VaultState.Sealed;

        // Derive the vault's keys and read its name catalog. Throws VaultOpenException with the
        // reason (CannotReadDb / WrongPassword) so the caller maps it to its own message/exit code.
        public static VaultSession Open(string sealedRoot, string password)
        {
            // Normalize once so the vault path is absolute for every caller (the destination guard and
            // on-disk lookups depend on it); a front end may hand us a relative or '.'-laden path.
            sealedRoot = Path.GetFullPath(sealedRoot)
                .TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
            string dbPath = Path.Combine(sealedRoot, "mango.db");

            SealDb db;
            try { db = SealDb.Load(dbPath); }
            catch (Exception ex)
            {
                throw new VaultOpenException(VaultOpenError.CannotReadDb, $"Cannot read {dbPath}: {ex.Message}");
            }

            // A healthy sealed vault - even an empty one - has a root name catalog. Its absence means a
            // damaged vault, not an empty one: refuse rather than present a convincing empty tree (which
            // would also mask a wrong password, there being nothing to decrypt).
            if (!File.Exists(Path.Combine(sealedRoot, MAP_FILENAME)))
                throw new VaultOpenException(VaultOpenError.CannotReadDb,
                    $"Not a readable vault (missing name catalog): {sealedRoot}");

            CryptKeys? keys = null;
            try
            {
                keys = db.Unlock(password);
                PeekNode root = ReadSealedTree(sealedRoot, Path.GetFileName(sealedRoot), keys.Value);
                return new VaultSession(sealedRoot, Path.GetFileName(sealedRoot), root, keys.Value, db.UsesWrappedKey);
            }
            catch (CryptographicException)
            {
                if (keys.HasValue)
                    ZeroKeys(keys.Value);
                throw new VaultOpenException(VaultOpenError.WrongPassword, "Invalid password.");
            }
            catch
            {
                if (keys.HasValue)
                    ZeroKeys(keys.Value);
                throw;
            }
        }

        public void ValidateUnsealTarget()
        {
            ThrowIfDisposed();
            VaultLifecycle.ValidateUnsealTarget(SealedRoot, _keys);
        }

        // The session authenticates the live vault again before using its keys to unseal.
        public VaultConversionResult UnsealInPlace(IProgress<VaultConversionProgress>? progress = null)
        {
            ThrowIfDisposed();
            return VaultLifecycle.Unseal(SealedRoot, _keys, progress);
        }

        // Case-insensitive substring search over names under `under` (default: the whole tree).
        // Returns tree-rooted original paths; a matched directory gets a trailing '/'.
        public IReadOnlyList<string> Find(string text, PeekNode? under = null)
        {
            ThrowIfDisposed();
            return SearchNames(under ?? Root, text);
        }

        // Pure name search over any in-memory node (no keys needed). A front end can call this on a
        // synthetic root that spans several trees, which belongs to no single session.
        public static IReadOnlyList<string> SearchNames(PeekNode under, string text)
        {
            var matches = new List<string>();
            CollectMatches(under, "", text, matches);
            return matches;
        }

        // Verify the contents of every file under `under` (default: the whole tree). `quick` runs the
        // cheap structural check instead of the full AES-GCM authentication pass. Read-only on the
        // vault. Honors cancellation between files.
        public VerifyResult Verify(
            bool quick,
            PeekNode? under = null,
            IProgress<VerifyProgress>? progress = null,
            CancellationToken ct = default)
        {
            ThrowIfDisposed();
            PeekNode scope = under ?? Root;
            var files = new List<(string OrigRel, string RelTok)>();
            CollectFiles(scope, "", files);

            // Damaged subfolders in scope have no readable contents, so they are reported rather than
            // silently skipped - a vault with a lost catalog is never called "all ok".
            var damaged = new List<string>();
            CollectDamaged(scope, "", damaged);

            return VerifyFiles(quick, files, damaged, progress, ct);
        }

        // Verify literal, vault-relative paths from the browse tree. Folders include their
        // descendants. An empty selection or a selected root covers the entire vault.
        public VerifyResult VerifySelection(
            bool quick,
            IReadOnlyList<string> paths,
            IProgress<VerifyProgress>? progress = null,
            CancellationToken ct = default)
        {
            ThrowIfDisposed();
            ct.ThrowIfCancellationRequested();
            if (paths.Count == 0 || paths.Contains(string.Empty))
                return Verify(quick, progress: progress, ct: ct);

            var selected = paths.ToHashSet(StringComparer.Ordinal);
            var files = new List<(string OrigRel, string RelTok)>();
            var damaged = new List<string>();

            foreach (string path in selected)
            {
                ct.ThrowIfCancellationRequested();
                if (HasSelectedAncestor(path, selected))
                    continue;

                PeekNode node = Root;
                foreach (string segment in path.Split('/'))
                {
                    node = node.Children.FirstOrDefault(child => child.Name == segment)
                        ?? throw new ArgumentException($"No such item in the vault: {path}", nameof(paths));
                }

                if (node.Damaged)
                    damaged.Add(path + "/");
                else if (node.IsDir)
                {
                    CollectFiles(node, path, files);
                    CollectDamaged(node, path, damaged);
                }
                else
                    files.Add((path, node.RelTokenPath));
            }

            return VerifyFiles(quick, files, damaged, progress, ct);
        }

        private VerifyResult VerifyFiles(
            bool quick,
            List<(string OrigRel, string RelTok)> files,
            List<string> damaged,
            IProgress<VerifyProgress>? progress,
            CancellationToken ct)
        {
            ct.ThrowIfCancellationRequested();
            int ok = 0, failed = 0, done = 0, total = files.Count;
            var failures = new List<(string Path, string? Reason)>();

            foreach (var f in files)
            {
                ct.ThrowIfCancellationRequested();
                progress?.Report(new VerifyProgress(done, total, f.OrigRel));
                string srcCipher = Path.Combine(SealedRoot, f.RelTok.Replace('/', Path.DirectorySeparatorChar));
                var (good, reason) = VerifyFile(srcCipher, f.RelTok, _keys, quick);
                if (good) ok++;
                else { failed++; failures.Add((f.OrigRel, reason)); }
                done++;
            }

            progress?.Report(new VerifyProgress(done, total, ""));
            return new VerifyResult(total, ok, failed, failures, damaged);
        }

        // Resolve a selection (a list of /-split globs on original names, relative to the tree root)
        // to the files and directories it names. An empty selection means the whole tree. A matched
        // directory contributes its whole subtree (and its empty sub-directories); a matched file
        // contributes itself. Selectors that matched nothing are reported in ExtractPlan.Unmatched.
        public ExtractPlan ResolveSelection(IReadOnlyList<string> only)
        {
            ThrowIfDisposed();
            bool wholeTree = only.Count == 0;
            var files = new List<(string OrigRel, string RelTok)>();
            var dirs = new List<string>();
            var unmatched = new List<string>();
            var damaged = new List<string>();

            if (wholeTree)
            {
                CollectFiles(Root, "", files);
                CollectDirs(Root, "", dirs, damaged);
            }
            else
            {
                foreach (string sel in only)
                {
                    int beforeF = files.Count, beforeD = dirs.Count, beforeX = damaged.Count;
                    MatchSelection(Root, sel, files);
                    MatchSelectionDirs(Root, sel, dirs, damaged);
                    // A selector that matched an (even empty, or damaged) folder has done something, so
                    // only record it as unmatched when it matched NEITHER a file, a directory, nor a
                    // damaged branch.
                    if (files.Count == beforeF && dirs.Count == beforeD && damaged.Count == beforeX)
                        unmatched.Add(sel);
                }
            }

            // De-duplicate overlapping selections so the plan advertises exactly what Extract will
            // write: files by their on-disk token path, directories by path. (The per-selector
            // "unmatched" check above ran on the raw lists, so it is unaffected.)
            var seen = new HashSet<string>(StringComparer.Ordinal);
            var dedupFiles = files.Where(f => seen.Add(f.RelTok)).ToList();
            var dedupDirs = dirs.Distinct(StringComparer.Ordinal).ToList();
            var dedupDamaged = damaged.Distinct(StringComparer.Ordinal).ToList();
            return new ExtractPlan(wholeTree, dedupFiles, dedupDirs, unmatched, dedupDamaged);
        }

        // True when `destination` is the vault root itself or a path inside it - where decrypted
        // plaintext must never land. Front ends check this to refuse such a destination; Extract
        // enforces it too.
        public bool DestinationIsInsideVault(string destination) => IsInsideVault(SealedRoot, destination);

        // Static form so a caller can apply the rule before opening the vault (the CLI does, so an
        // inside-the-vault destination is a usage error regardless of the password). Both paths are
        // fully resolved here, so a relative or '.'-laden path cannot slip past the check.
        public static bool IsInsideVault(string sealedRoot, string destination)
        {
            string rootFull = Path.GetFullPath(sealedRoot)
                .TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
            string d = Path.GetFullPath(destination)
                .TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
            return string.Equals(d, rootFull, PathComparison) ||
                   d.StartsWith(rootFull + Path.DirectorySeparatorChar, PathComparison);
        }

        // Decrypt a resolved plan to `destFull` (which MUST be outside the vault). Read-only on the
        // vault; NOT transactional - a mid-run failure or cancel leaves whatever was already written,
        // reported in the result. Each file decrypts to a temporary sibling that is moved into place
        // only after its ciphertext fully authenticates, so a corrupt source can never destroy an
        // existing destination file. `force` overwrites without asking; otherwise, when a destination
        // file already exists, `onConflict` decides (null => do not overwrite).
        public ExtractResult Extract(
            ExtractPlan plan,
            string destFull,
            bool force,
            Func<string, OverwriteChoice>? onConflict,
            IProgress<ExtractProgress>? progress = null,
            CancellationToken ct = default)
        {
            ThrowIfDisposed();
            ct.ThrowIfCancellationRequested();   // cancel BEFORE creating the destination or any folder

            destFull = Path.GetFullPath(destFull);
            if (IsInsideVault(SealedRoot, destFull))
                throw new InvalidOperationException(
                    "Refusing to extract into the sealed tree; choose a destination outside the vault.");

            // The plan is already de-duplicated by ResolveSelection, so it names exactly what we write.
            var todo = plan.FilesInternal;
            var todoDirs = plan.DirsInternal;

            // A selection that matched nothing writes nothing and creates no destination. (A whole-tree
            // extract still proceeds even when empty - it reproduces an empty destination tree, the way
            // unseal does - so WholeTree is the single exception.)
            if (!plan.WholeTree && todo.Count == 0 && todoDirs.Count == 0)
                return new ExtractResult(0, 0, 0, false, new List<(string, string)>());

            string ToDest(string origRel) =>
                Path.Combine(destFull, origRel.Replace('/', Path.DirectorySeparatorChar));

            Directory.CreateDirectory(destFull);

            // Recreate the directory structure first (including empty folders). File writes create
            // their own parents too, but a folder with no files would otherwise be lost.
            foreach (string d in todoDirs)
                Directory.CreateDirectory(ToDest(d));

            int extracted = 0, skipped = 0, failed = 0, done = 0, total = todo.Count;
            var errors = new List<(string, string)>();
            OverwriteMode mode = force ? OverwriteMode.All : OverwriteMode.Ask;

            foreach (var f in todo)
            {
                ct.ThrowIfCancellationRequested();
                progress?.Report(new ExtractProgress(done, total, f.OrigRel));

                string srcCipher = Path.Combine(SealedRoot, f.RelTok.Replace('/', Path.DirectorySeparatorChar));
                string dst = ToDest(f.OrigRel);

                bool dstExisted = File.Exists(dst);
                if (dstExisted)
                {
                    bool overwrite;
                    if (mode == OverwriteMode.All) overwrite = true;
                    else if (mode == OverwriteMode.SkipAll) overwrite = false;
                    else
                    {
                        switch (onConflict?.Invoke(f.OrigRel) ?? OverwriteChoice.No)
                        {
                            case OverwriteChoice.All: mode = OverwriteMode.All; overwrite = true; break;
                            case OverwriteChoice.SkipAll: mode = OverwriteMode.SkipAll; overwrite = false; break;
                            case OverwriteChoice.Cancel:
                                return new ExtractResult(extracted, skipped, failed, true, errors);
                            case OverwriteChoice.Yes: overwrite = true; break;
                            default: overwrite = false; break;   // No
                        }
                    }

                    if (!overwrite) { skipped++; done++; continue; }
                }

                // Decrypt to a temporary sibling with its OWN short random basename, then move it into
                // place ONLY after the ciphertext has fully authenticated. A corrupt or tampered source
                // can therefore never destroy an existing destination file, and a mid-stream failure
                // can never leave a partial file at dst (the half-written temp is deleted instead).
                string tmpDir = Path.GetDirectoryName(dst) ?? ".";
                string tmp;
                do { tmp = Path.Combine(tmpDir, Path.GetRandomFileName() + ".mstmp"); }
                while (File.Exists(tmp) || Directory.Exists(tmp));
                try
                {
                    DecryptFileTo(srcCipher, tmp, f.RelTok, _keys);

                    if (dstExisted)
                        File.Replace(tmp, dst, null);         // atomic swap; original survives a failure above
                    else
                        File.Move(tmp, dst);

                    extracted++;
                }
                catch (Exception ex)
                {
                    errors.Add((f.OrigRel, ex.Message));
                    failed++;
                    try { if (File.Exists(tmp)) File.Delete(tmp); } catch { /* best effort cleanup */ }
                }

                done++;
            }

            progress?.Report(new ExtractProgress(done, total, ""));
            return new ExtractResult(extracted, skipped, failed, false, errors);
        }

        public void Dispose()
        {
            if (_disposed) return;
            ZeroKeys(_keys);
            _disposed = true;
        }

        private void ThrowIfDisposed()
        {
            if (_disposed) throw new ObjectDisposedException(nameof(VaultSession));
        }

        private enum OverwriteMode { Ask, All, SkipAll }

        // ── pure tree traversal / selection (operate on the in-memory name tree only) ────────────

        private static bool HasSelectedAncestor(string path, HashSet<string> selected)
        {
            for (int slash = path.LastIndexOf('/'); slash > 0; slash = path.LastIndexOf('/', slash - 1))
                if (selected.Contains(path[..slash]))
                    return true;

            return false;
        }

        // Every file under `node`, with its original path from `node` and its on-disk token path.
        private static void CollectFiles(PeekNode node, string origPrefix, List<(string OrigRel, string RelTok)> files)
        {
            foreach (PeekNode c in node.Children)
            {
                string childOrig = origPrefix.Length == 0 ? c.Name : origPrefix + "/" + c.Name;
                if (c.IsDir) CollectFiles(c, childOrig, files);
                else files.Add((childOrig, c.RelTokenPath));
            }
        }

        // Every directory under `node` (including empty ones), with its original path from `node`. A
        // damaged subfolder is NOT added as a directory (it must not be reproduced as an empty folder);
        // it is recorded in `damaged` instead, with a trailing '/'.
        private static void CollectDirs(PeekNode node, string origPrefix, List<string> dirs, List<string> damaged)
        {
            foreach (PeekNode c in node.Children)
            {
                if (!c.IsDir) continue;
                string childOrig = origPrefix.Length == 0 ? c.Name : origPrefix + "/" + c.Name;
                if (c.Damaged) { damaged.Add(childOrig + "/"); continue; }
                dirs.Add(childOrig);
                CollectDirs(c, childOrig, dirs, damaged);
            }
        }

        // Every damaged subfolder under `node` (missing name catalog), tree-rooted with a trailing '/'.
        private static void CollectDamaged(PeekNode node, string origPrefix, List<string> damaged)
        {
            foreach (PeekNode c in node.Children)
            {
                if (!c.IsDir) continue;
                string childOrig = origPrefix.Length == 0 ? c.Name : origPrefix + "/" + c.Name;
                if (c.Damaged) damaged.Add(childOrig + "/");
                else CollectDamaged(c, childOrig, damaged);
            }
        }

        private static void MatchSelection(PeekNode root, string selector, List<(string OrigRel, string RelTok)> files)
        {
            string[] pat = selector.Replace('\\', '/').Trim('/')
                .Split('/', StringSplitOptions.RemoveEmptyEntries);
            if (pat.Length == 0) { CollectFiles(root, "", files); return; }
            MatchInto(root, "", pat, 0, files);
        }

        private static void MatchInto(PeekNode node, string origPrefix, string[] pat, int depth, List<(string OrigRel, string RelTok)> files)
        {
            foreach (PeekNode c in node.Children)
            {
                if (!GlobMatch(pat[depth], c.Name)) continue;
                string childOrig = origPrefix.Length == 0 ? c.Name : origPrefix + "/" + c.Name;

                if (depth == pat.Length - 1)
                {
                    if (c.IsDir) CollectFiles(c, childOrig, files);
                    else files.Add((childOrig, c.RelTokenPath));
                }
                else if (c.IsDir)
                {
                    MatchInto(c, childOrig, pat, depth + 1, files);
                }
            }
        }

        private static void MatchSelectionDirs(PeekNode root, string selector, List<string> dirs, List<string> damaged)
        {
            string[] pat = selector.Replace('\\', '/').Trim('/')
                .Split('/', StringSplitOptions.RemoveEmptyEntries);
            if (pat.Length == 0) { CollectDirs(root, "", dirs, damaged); return; }
            MatchIntoDirs(root, "", pat, 0, dirs, damaged);
        }

        private static void MatchIntoDirs(PeekNode node, string origPrefix, string[] pat, int depth, List<string> dirs, List<string> damaged)
        {
            foreach (PeekNode c in node.Children)
            {
                if (!GlobMatch(pat[depth], c.Name)) continue;
                string childOrig = origPrefix.Length == 0 ? c.Name : origPrefix + "/" + c.Name;
                if (!c.IsDir) continue;

                if (c.Damaged)
                {
                    // A matched (terminal) or descended-into damaged branch is surfaced, never
                    // reproduced as an empty folder.
                    damaged.Add(childOrig + "/");
                }
                else if (depth == pat.Length - 1)
                {
                    dirs.Add(childOrig);
                    CollectDirs(c, childOrig, dirs, damaged);
                }
                else
                {
                    MatchIntoDirs(c, childOrig, pat, depth + 1, dirs, damaged);
                }
            }
        }

        private static void CollectMatches(PeekNode node, string prefix, string find, List<string> matches)
        {
            string here = prefix.Length == 0 ? node.Name : prefix + "/" + node.Name;

            // The search root (prefix empty) is the starting folder's own name; don't match it.
            if (prefix.Length != 0 &&
                node.Name.IndexOf(find, StringComparison.OrdinalIgnoreCase) >= 0)
            {
                matches.Add(here + (node.IsDir ? "/" : ""));
            }

            foreach (PeekNode c in node.Children)
                CollectMatches(c, here, find, matches);
        }

        // Classic wildcard match (`*` any run, `?` one char), case-insensitive; no regex.
        private static bool GlobMatch(string pattern, string text)
        {
            int p = 0, t = 0, star = -1, mark = 0;
            while (t < text.Length)
            {
                if (p < pattern.Length &&
                    (pattern[p] == '?' || char.ToLowerInvariant(pattern[p]) == char.ToLowerInvariant(text[t])))
                { p++; t++; }
                else if (p < pattern.Length && pattern[p] == '*')
                { star = p++; mark = t; }
                else if (star >= 0)
                { p = star + 1; t = ++mark; }
                else return false;
            }
            while (p < pattern.Length && pattern[p] == '*') p++;
            return p == pattern.Length;
        }
    }
}
