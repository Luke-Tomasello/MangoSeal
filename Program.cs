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

/*
 * MangoSeal — Directory Encrypt/Decrypt Utility (v0.1 MVP)
 * --------------------------------------------------
 * Transactional Design
 * --------------------
 * MangoSeal intentionally favors robustness over speed.
 *
 * Rather than modifying the source tree in-place, MangoSeal:
 *
 *   1. Builds a complete encrypted (or decrypted) sibling tree.
 *   2. Cryptographically verifies every file against the original.
 *   3. Atomically commits the completed tree using directory renames.
 *   4. Deletes the original tree only after a successful commit.
 *
 * At no point prior to commit is the original directory modified.
 *
 * This design intentionally performs additional work in exchange for
 * significantly greater resilience against interruptions, software
 * defects, filesystem errors, or unexpected environmental failures.
 *
 * Usage:
 *   mangoseal seal   <directory> [password] [--strength balanced|strong|paranoid] [--no-verify]
 *   mangoseal unseal <directory> [password] [--no-verify]
 *   mangoseal rekey  <sealedTree> [oldPassword] [--new-password "value"] [--strength ...] [--no-verify]
 *   mangoseal peek   <dir|parent|glob> [password] [--find "text"] [--flat]
 *   mangoseal open   <dir|parent|glob> [password]
 *   mangoseal extract <sealedTree> <dest> [password] [--only "path|glob"]... [--force]
 *   mangoseal --help
 *
 *   (Run via `dotnet run --project MangoSeal -- <args>`, or build and run mangoseal.exe.)
 *
 *   Password: omit it to be prompted (no echo); or pass it as the last argument, with
 *     --password <value>, or piped on stdin (echo pw | mangoseal ...). In PowerShell, QUOTE the
 *     password - an unquoted leading # starts a comment, and $ ` ; | & ( ) are special too.
 *
 *   Flags:
 *     --password <value> : password as an argument (visible in shell history / process list)
 *     --db <path>        : path to mango.db   (default: <directory>/mango.db)
 *     --strength <s>     : seal KDF cost preset: balanced | strong (default) | paranoid
 *     --kdf-mem <MiB> / --kdf-time <passes> / --kdf-lanes <n> : raw Argon2id overrides (seal)
 *     --no-verify        : skip the post-build verification pass (seal & unseal). Faster (~half the
 *                          work: one crypto pass per file instead of two) but the committed tree is
 *                          not proven before replacing the original. Default is to verify.
 *     --find "text"      : (peek) search names across every matched tree, report which contain it
 *     --flat             : (peek) one relative path per line, no banner, for piping
 *   A flag that cannot affect the chosen verb is a fatal usage error; unseal and peek reject KDF
 *   flags (unseal reproduces the cost stored in the archive's mango.db).
 *
 *   Browse (read-only): peek lists the real names inside a sealed tree WITHOUT decrypting its
 *     contents (names come from the encrypted .mango.map; nothing is written). <target> may be one
 *     sealed tree, a parent of several, or a glob. open is the interactive form of the same: it reads
 *     the names once (keys derived once per tree, then zeroed) and drops into a ls/cd/tree/find REPL.
 *
 *   Extract (read-only on the vault): extract decrypts selected items (a file, folder, glob via
 *     repeatable --only, or the whole tree) OUT to <dest>, which must be OUTSIDE the vault. The sealed
 *     tree is never modified. Existing destination files prompt to overwrite (y/n/all/skip/cancel), or
 *     --force overwrites; a redirected, non-interactive run fails on a collision unless --force is set.
 *
 * Expected files:
 *   - `mango.db`    : (created on first seal) binary metadata file containing:
 *                   magic:"MSDB", version(1), kdfTag(1), saltLen(4), tweakLen(4),
 *                   timeCost(4), memoryKiB(4), lanes(4), salt(128B), tweak(128B)  (all LE)
 *
 * Notes / Decisions:
 *   - KDF: Argon2id (memory-hard), dkLen=32. Runs ONCE per seal/unseal (not per file/dir).
 *         Default (strong): timeCost=4, memory=64 MiB, lanes=2. `seal --strength`/--kdf-* raise it.
 *         mango.db stores kdfTag + the Argon2id cost params per archive, so unseal reproduces them
 *         automatically and a future KDF can be added as a new kdfTag without breaking old archives.
 *   - Keys: master <- Argon2id(password, salt)
 *           nameKey = HMAC-SHA256(master, UTF8("name-key") || tweak)
 *           fileKey = HMAC-SHA256(master, UTF8("file-key"))
 *   - Filename tokens: token = HMAC-SHA256(nameKey, parentRelPath || "/" || originalName)
 *       • Truncate to 12 bytes (96 bits), Base32 (RFC4648, uppercase, no padding) → 20 chars, filesystem-safe.
 *       • Collision policy: if a token collides with an already-emitted sibling name, append `~1`, `~2`, ...
 *         (Reversible because unzap recomputes the same base token and tries numeric suffixes present on disk.)
 *   - File encryption (MS01, streaming AEAD): AES-256-GCM over fixed-size framed chunks.
 *       Header: magic:"MS01"(4) | flags(1, bit0: path bound into subkey) | fileSalt(16) |
 *               chunkSize(4 LE) | origSize(8 LE, uint64).
 *       Body:   one GCM record per plaintext chunk -- [ciphertext(chunkLen)][tag(16)] -- until
 *               origSize is consumed (an empty file still emits exactly one empty, final chunk).
 *       Per-file subkey = HKDF-SHA256(fileKey, salt=fileSalt, info=label|flags|chunkSize|origSize|path),
 *               so any header or location tamper yields the wrong key and fails authentication.
 *       Per-chunk nonce = 0x00000000 | counter(8 BE); AAD = chunkIndex(8 LE) | finalFlag(1),
 *               so truncation, reordering and cross-file splicing all fail authentication.
 *       Memory: ~one chunk in RAM regardless of file size; no 2 GB per-file ceiling.
 *   - Atomic writes: write to temp, then File.Replace/Move.
 *   - Compression: none (explicitly disabled for v1).
 *   - Symlinks/Junctions: skip (do not follow or recreate).
 *   - Excludes/Filters: none in v1; process all regular files.
 *
 * TODO (future review):
 *   - (--dry-run) and (--verify) modes
 *   - Preserve basic timestamps/attributes
 *   - Optional per-file HKDF(info=relpath) subkeys
 *   - ACL and alt-stream handling on Windows
 *   - More robust collision cataloging (to tolerate manual edits) — current scheme is sufficient for v1
 *   - Password prompt (to avoid cleartext in mangoseal.info); env var or stdin
 */

using System.Security.Cryptography;
using System.Text;
using MangoSeal.Core;
using static MangoSeal.Core.Engine;

namespace MangoSeal
{
    internal static class Program
    {

        public static int Main(string[] args)
        {
            try
            {
                CliOptions opts = ParseInputs(args);

                if (opts.Version)
                {
                    PrintVersion();
                    return 0;
                }

                if (opts.Help)
                {
                    PrintHelp();
                    return 0;
                }

                string mode = opts.Mode;
                string targetDir = opts.Dir;
                string? password = opts.Password;

                if (string.IsNullOrWhiteSpace(mode) ||
                    string.IsNullOrWhiteSpace(targetDir) ||
                    password == null)
                {
                    Console.Error.WriteLine("Invalid arguments. Run 'mangoseal --help'.");
                    return 1;
                }

                // peek and open are read-only browses; they resolve their own target(s) and never gate on seal state.
                if (mode.Equals("peek", StringComparison.OrdinalIgnoreCase))
                    return RunPeek(targetDir, password, opts.Find, opts.Flat);
                if (mode.Equals("open", StringComparison.OrdinalIgnoreCase))
                    return RunOpen(targetDir, password);
                if (mode.Equals("extract", StringComparison.OrdinalIgnoreCase))
                    return RunExtract(targetDir, opts.Dest!, password, opts.Only, opts.Force);
                if (mode.Equals("test", StringComparison.OrdinalIgnoreCase))
                    return RunTest(targetDir, password, opts.Quick);
                // A glob target turns seal/unseal/rekey into a BATCH: resolve the matches, validate
                // every one read-only up front (state + password), and only then mutate - so a wrong
                // password or wrong state aborts before anything on disk changes. A non-glob target
                // keeps the single-tree path below (byte-for-byte unchanged behaviour).
                if (TargetIsGlob(targetDir) &&
                    (mode.Equals("seal", StringComparison.OrdinalIgnoreCase) ||
                     mode.Equals("unseal", StringComparison.OrdinalIgnoreCase) ||
                     mode.Equals("rekey", StringComparison.OrdinalIgnoreCase)))
                    return RunMutationBatch(mode, opts);

                // rekey resolves its own target and does its own recovery + state gating, so (like the
                // browse verbs) it runs before the classify gate below - the gate assumes the target
                // exists, but an interrupted rekey may need to restore it first.
                if (mode.Equals("rekey", StringComparison.OrdinalIgnoreCase))
                    return RunRekey(
                        targetDir, password, opts.NewPassword!, null,
                        opts.KdfExplicit ? opts.Kdf : (KdfParams?)null, opts.Verify);

                // Preserve the caller-supplied directory name for status messages.
                string displayTargetDir = targetDir;

                targetDir = Path.GetFullPath(targetDir);
                string dbPath = Path.Combine(targetDir, "mango.db");

                VaultState state = ClassifyVault(targetDir, dbPath);

                // A damaged vault (partial or unparseable metadata) is never sealed over or
                // half-unsealed: report it clearly and leave it intact for recovery. (exit 2)
                if (state == VaultState.Damaged &&
                    (mode.Equals("seal", StringComparison.OrdinalIgnoreCase) ||
                     mode.Equals("unseal", StringComparison.OrdinalIgnoreCase)))
                {
                    Console.Error.WriteLine(
                        $"{displayTargetDir}: this looks like a damaged MangoSeal vault - its metadata is");
                    Console.Error.WriteLine(
                        "incomplete or unreadable (a mango.db / .mango.map pair is expected at the root).");
                    Console.Error.WriteLine(
                        "MangoSeal will not seal over it or partially unseal it. Nothing was changed.");
                    Console.Error.WriteLine(
                        "Restore the missing/undamaged metadata from a backup, or move the intact files out,");
                    Console.Error.WriteLine("then try again.");
                    return 2;
                }

                // Exit code 3 = requested state is already satisfied.
                if (mode.Equals("seal", StringComparison.OrdinalIgnoreCase) && state == VaultState.Sealed)
                {
                    Console.WriteLine(
                        $"{displayTargetDir}: already sealed; skipped.");
                    return 3;
                }

                if (mode.Equals("unseal", StringComparison.OrdinalIgnoreCase) && state == VaultState.Plain)
                {
                    Console.WriteLine(
                        $"{displayTargetDir}: already unsealed; skipped.");
                    return 3;
                }

                if (mode.Equals("seal", StringComparison.OrdinalIgnoreCase))
                {
                    return RunSeal(targetDir, password, dbPath, opts.Kdf, opts.Verify);
                }
                else if (mode.Equals("unseal", StringComparison.OrdinalIgnoreCase))
                {
                    return RunUnseal(targetDir, password, dbPath, opts.Verify);
                }
                else
                {
                    Console.Error.WriteLine(
                        $"Unknown mode '{mode}'. Expected 'seal', 'unseal', or 'peek'.");
                    return 1;
                }
            }
            catch (Exception ex)
            {
                Console.Error.WriteLine($"Fatal: {ex.Message}");
                return 1;
            }
        }

        // MangoSeal's version, Major.Minor.Revision (e.g. 1.0.18; -dev: built with uncommitted edits).
        // Major.Minor is set by hand in MangoSeal.Version.props; the revision is the last SVN change to
        // the source (see Directory.Build.targets). "unknown" if the build did not stamp it.
        private static string Version =>
            typeof(Program).Assembly
                .GetCustomAttributes(typeof(System.Reflection.AssemblyInformationalVersionAttribute), false)
                .OfType<System.Reflection.AssemblyInformationalVersionAttribute>().FirstOrDefault()?.InformationalVersion ?? "unknown";

        // the date this exe was built (MangoSeal.csproj stamps it as AssemblyMetadata "BuildDate").
        private static string BuildDate =>
            typeof(Program).Assembly
                .GetCustomAttributes(typeof(System.Reflection.AssemblyMetadataAttribute), false)
                .OfType<System.Reflection.AssemblyMetadataAttribute>().FirstOrDefault(a => a.Key == "BuildDate")?.Value ?? "unknown";

        private static void PrintVersion()
        {
            string[] lines =
            {
                $"MangoSeal {Version} (built {BuildDate})",
                "Encrypt or decrypt a whole directory - contents AND names - with one password.",
                "Copyright (C) 2025-2026 Luke Tomasello.",
                "Free software under the GNU GPL; no warranty.",
                "github.com/Luke-Tomasello/MangoSeal",
            };
            string border = new string('*', lines.Max(l => l.Length) + 3);
            Console.WriteLine(border);
            foreach (string l in lines)
                Console.WriteLine("* " + l);
            Console.WriteLine(border);
        }

        private static void PrintHelp()
        {
            Console.WriteLine($"MangoSeal {Version} - encrypt or decrypt a whole directory (contents AND names) with one password.");
            Console.WriteLine(
@"
Usage (the ONLY bare argument is the target directory/glob; everything else is a switch):
  mangoseal seal    <dir|glob> [--strength balanced|strong|paranoid] [--no-verify] [--yes]
  mangoseal unseal  <sealedTree|glob> [--no-verify] [--yes]
  mangoseal rekey   <sealedTree|glob> [--new-password ""value""] [--strength ...] [--no-verify] [--yes]
  mangoseal peek    <dir|parent|glob> [--find ""text""] [--flat]
  mangoseal open    <dir|parent|glob>
  mangoseal extract <sealedTree> --to <dest> [--only ""path|glob""]... [--force]
  mangoseal test    <sealedTree> [--quick]

  Switches may be written ""--name value"" or Linux-style ""--name=value"". Use ""--"" to end
  option parsing when a target name begins with '-'.

Password:
  You are prompted (no echo) by default. You may also pass --password <value> or pipe it
  on stdin:   echo pw | mangoseal unseal <dir>
  A password on the command line is visible in shell history and the process list; the
  prompt is the safe default. In PowerShell, QUOTE the password (e.g. '#secret') - an
  unquoted # starts a comment, and $ ` ; | & ( ) and spaces are special too.

Options:
  --password <value>  password as an argument (see caveat above)
  -h, --help          show this help
  -v, --version       show the version

seal:
  --strength <preset> Argon2id cost: balanced | strong (default) | paranoid
  --kdf-mem <MiB> / --kdf-time <passes> / --kdf-lanes <n>   raw Argon2id overrides
  --no-verify         skip the post-build verification pass (also valid on unseal, rekey)

rekey (change a sealed vault's password; re-encrypts the whole tree in one atomic step):
  --new-password <v>  the replacement password (required when input is redirected; otherwise
                      you are prompted for it twice). The old password is given as for unseal.
  --strength <preset> / --kdf-* : also raise the Argon2id cost while re-encrypting (optional;
                      by default the vault's existing cost is preserved)

seal / unseal / rekey on a glob (e.g. ""Vaults\*"") act on MANY trees at once:
  seal takes the plain folders it matches, unseal/rekey the sealed vaults; wrong-state or
  damaged matches are reported and skipped. The whole batch is validated (state + password)
  before anything is written, so a bad password or state aborts with nothing changed.
  --yes               skip the confirmation prompt for a multi-tree batch (required when
                      input is redirected). A plain directory name is always a single target.

peek (read-only; never writes, decrypts names only):
  --find ""<text>""     search names across every matched tree (case-insensitive)
  --flat              one path per line, no banner (for piping)

open (read-only interactive workbench; never writes):
  browse one or more sealed trees with ls / cd / tree / find; also 'test' to verify
  contents from where you stand. Keys are derived once for the session.

extract (decrypt selected items OUT to a destination OUTSIDE the vault; read-only on the vault):
  --to ""<dest>""          destination directory (required; must be outside the vault)
  --only ""<path|glob>""   select a file/folder/glob relative to the tree root
                         (repeatable; omit = whole tree)
  --force                overwrite existing destination files without prompting

test (verify a sealed tree is intact; read-only, writes nothing):
  default                decrypt every file to nothing and check its AES-GCM tags
                         (detects corruption/tampering) - like WinRAR's Test
  --quick                check only each file's header and framed length (fast; does
                         not detect interior bit-rot)

Exit codes: 0 ok | 1 usage/fatal | 2 operation failed | 3 already in that state | 4 wrong password");
        }

        // Resolve a password when none was supplied on the command line: read one line from
        // stdin when it is redirected (enables `echo pw | mangoseal ...`), otherwise prompt
        // interactively without echo. For peek the prompt goes to stderr so --flat stdout stays clean.
        private static string ReadPassword(bool toStderr)
        {
            if (Console.IsInputRedirected)
            {
                string? line = Console.In.ReadLine();
                if (string.IsNullOrEmpty(line))
                    throw new InvalidDataException("No password supplied on stdin.");
                return line;
            }

            string pw = PromptForPasswordNoEcho("Enter password: ", toStderr);
            if (pw.Length == 0)
                throw new InvalidDataException("Empty password entered. Aborting.");
            return pw;
        }

        // Read the replacement password for rekey: prompt twice (no echo) and require the two entries to
        // match. When input is redirected there is no interactive prompt and the single stdin line was
        // already consumed as the OLD password, so the new one must be given with --new-password.
        private static string ReadNewPassword()
        {
            if (Console.IsInputRedirected)
                throw new InvalidDataException(
                    "--new-password is required when input is redirected (stdin supplies only the old password).");

            string pw = PromptForPasswordNoEcho("Enter NEW password: ", false);
            if (pw.Length == 0)
                throw new InvalidDataException("Empty new password entered. Aborting.");

            string confirm = PromptForPasswordNoEcho("Confirm NEW password: ", false);
            if (!string.Equals(pw, confirm, StringComparison.Ordinal))
                throw new InvalidDataException("New passwords do not match. Aborting.");

            return pw;
        }

        private sealed class CliOptions
        {
            public bool Help;
            public bool Version;              // --version / -v / the bare `version` verb
            public string Mode = "";
            public string Dir = "";
            public string? Password;
            public string? NewPassword;       // rekey: the replacement password
            public bool KdfExplicit;          // rekey: user asked to change KDF cost (else preserve the old db's)
            public KdfParams Kdf = KdfParams.Default;
            public bool Verify = true;
            public string? Find;
            public bool Flat;
            public string? Dest;              // extract: destination directory
            public bool Force;                // extract: overwrite collisions without prompting
            public List<string> Only = new(); // extract: selections (path|glob) relative to the tree root
            public bool Quick;                // test: structural check only (skip the AES-GCM pass)
            public bool Yes;                  // seal/unseal/rekey: skip the multi-tree batch confirmation
        }

        private static CliOptions ParseInputs(string[] args)
        {
            string? passwordFromFlag = null;
            string? newPasswordFromFlag = null;
            string? dest = null;              // extract destination (via --to)
            bool help = false;
            bool version = false;
            bool afterDoubleDash = false;     // everything after a literal "--" is a bare operand
            List<string> positional = new();

            // seal-only KDF knobs (ignored by unseal, which reads params from mango.db)
            string? strengthName = null;
            int? kdfMemMiB = null;
            int? kdfTime = null;
            int? kdfLanes = null;

            // verify-on-commit is the safe default; --no-verify skips the post-build verification pass.
            bool verify = true;
            bool sawVerifyFlag = false;

            // peek-only browse flags
            string? find = null;
            bool flat = false;

            // extract-only flags
            bool force = false;
            List<string> only = new();

            // test-only flag
            bool quick = false;

            // seal/unseal/rekey batch flag: skip the multi-tree confirmation prompt
            bool yes = false;

            // Parse the command line with a strict, standard grammar:
            //   - the first bare token is the verb, and exactly one further bare token is the target;
            //     the password is NEVER positional (use --password, a pipe, or the prompt);
            //   - every switch is explicit; a value switch accepts either "--name value" or the
            //     Linux-style "--name=value";
            //   - an unknown switch, a value switch with no value, or a boolean switch given a value is
            //     a fatal usage error - a mistyped or value-less flag can never be mistaken for data;
            //   - "--" ends option parsing (so a target whose name begins with '-' can still be given).
            for (int i = 0; i < args.Length; i++)
            {
                string a = args[i];

                if (!afterDoubleDash && a == "--") { afterDoubleDash = true; continue; }

                if (!afterDoubleDash && (a == "-h" || a == "--help" || a == "-?")) { help = true; continue; }

                if (!afterDoubleDash && (a == "--version" || a == "-v")) { version = true; continue; }

                // An option token starts with '-' and is longer than one char (a lone "-" is a bare
                // operand). Split a "--name=value" form into its name and inline value.
                if (!afterDoubleDash && a.Length > 1 && a[0] == '-')
                {
                    string name = a;
                    string? inlineVal = null;
                    if (a.StartsWith("--", StringComparison.Ordinal))
                    {
                        int eq = a.IndexOf('=');
                        if (eq >= 0) { name = a.Substring(0, eq); inlineVal = a.Substring(eq + 1); }
                    }

                    string NeedValue()
                    {
                        string v;
                        if (inlineVal != null)
                        {
                            v = inlineVal;
                        }
                        else
                        {
                            // The value must be a real argument - not the next option, and not the end of
                            // the line. Refusing a '-'-led following token is what stops a value-less flag
                            // from silently swallowing the next switch and sealing/extracting with its text
                            // as data (e.g. `--password --yes`). A value that genuinely begins with '-'
                            // must use the --name=value form.
                            if (i + 1 >= args.Length || (args[i + 1].Length > 1 && args[i + 1][0] == '-'))
                                throw new InvalidDataException($"{name} requires a value.");
                            v = args[++i];
                        }
                        // An empty value (e.g. `--only=` or `--find=`) is a mistake, never a request to
                        // broaden the operation to "everything".
                        if (v.Length == 0)
                            throw new InvalidDataException($"{name} requires a value.");
                        return v;
                    }
                    void NoValue()
                    {
                        if (inlineVal != null) throw new InvalidDataException($"{name} takes no value.");
                    }

                    switch (name)
                    {
                        case "--password": passwordFromFlag = NeedValue(); break;
                        case "--new-password": newPasswordFromFlag = NeedValue(); break;
                        case "--strength": strengthName = NeedValue(); break;
                        case "--kdf-mem": kdfMemMiB = ParsePositiveInt(NeedValue(), "--kdf-mem"); break;
                        case "--kdf-time": kdfTime = ParsePositiveInt(NeedValue(), "--kdf-time"); break;
                        case "--kdf-lanes": kdfLanes = ParsePositiveInt(NeedValue(), "--kdf-lanes"); break;
                        case "--find": find = NeedValue(); break;
                        case "--only": only.Add(NeedValue()); break;
                        case "--to": dest = NeedValue(); break;
                        case "--no-verify": NoValue(); verify = false; sawVerifyFlag = true; break;
                        case "--verify": NoValue(); verify = true; sawVerifyFlag = true; break;
                        case "--flat": NoValue(); flat = true; break;
                        case "--force": NoValue(); force = true; break;
                        case "--quick": NoValue(); quick = true; break;
                        case "--yes": case "-y": NoValue(); yes = true; break;
                        default: throw new InvalidDataException($"Unknown option '{name}'.");
                    }
                    continue;
                }

                positional.Add(a);
            }

            // Resolve the Argon2id cost: preset (default = strong), then any raw overrides on top.
            KdfParams kdf = KdfParams.Default;
            if (strengthName != null && !KdfParams.TryPreset(strengthName, out kdf))
                throw new InvalidDataException(
                    $"Unknown --strength '{strengthName}'. Use balanced, strong, or paranoid.");
            if (kdfMemMiB.HasValue || kdfTime.HasValue || kdfLanes.HasValue)
            {
                int memMiB = kdfMemMiB ?? (kdf.MemoryKiB / 1024);
                kdf = new KdfParams(kdfTime ?? kdf.TimeCost, memMiB * 1024, kdfLanes ?? kdf.Lanes);
            }

            // --version / -v, or the bare `version` verb, prints the one-line version and exits.
            if (version || (positional.Count == 1 && positional[0].Equals("version", StringComparison.OrdinalIgnoreCase)))
                return new CliOptions { Version = true };

            // No verb (bare `mangoseal`) or an explicit help request prints the usage screen.
            if (help || positional.Count == 0)
                return new CliOptions { Help = true };

            // The verb is the first bare token; exactly one further bare token is the target. The
            // password is never positional, so a second operand is a usage error (it can only be a
            // mistake - most likely a password someone still expects to pass positionally).
            string mode = positional[0].Trim();
            ValidateMode(mode);
            bool isExtract = mode.Equals("extract", StringComparison.OrdinalIgnoreCase);
            bool isPeek = mode.Equals("peek", StringComparison.OrdinalIgnoreCase);
            bool isOpen = mode.Equals("open", StringComparison.OrdinalIgnoreCase);
            bool isTest = mode.Equals("test", StringComparison.OrdinalIgnoreCase);
            bool isRekey = mode.Equals("rekey", StringComparison.OrdinalIgnoreCase);

            if (positional.Count < 2)
                throw new InvalidDataException(
                    $"Usage: mangoseal {mode} <target> [options]   (run 'mangoseal --help')");
            if (positional.Count > 2)
                // Do NOT echo the extra operand: it is most likely a password someone passed
                // positionally, and echoing it would leak it to the terminal, logs and shell history.
                throw new InvalidDataException(
                    "Unexpected extra argument. The password is not positional - give it with " +
                    "--password, a pipe, or the prompt. (run 'mangoseal --help')");

            string dir = positional[1].Trim();

            // extract decrypts OUT to a destination, given as an explicit switch (never a bare operand).
            if (isExtract && dest == null)
                throw new InvalidDataException("extract requires a destination: --to <dest>.");

            // peek, open, test and extract resolve their own target(s), and rekey does its own recovery
            // (the target may be temporarily absent after an interrupted commit); a glob target (seal/
            // unseal/rekey batch) is resolved later. Only a single-tree seal/unseal requires an existing
            // directory passed verbatim.
            if (!isPeek && !isOpen && !isTest && !isRekey && !isExtract && !TargetIsGlob(dir))
                ValidateDirectoryExists(dir);

            // Password: --password, else piped stdin, else an interactive no-echo prompt. For peek the
            // prompt goes to stderr so a --flat stdout stays clean for piping.
            string password = passwordFromFlag ?? ReadPassword(isPeek);

            // rekey needs a SECOND (replacement) password: --new-password, else a confirmed interactive
            // prompt. When input is redirected it must be the flag (the single stdin line was the old one).
            string? newPassword = null;
            if (isRekey)
                newPassword = newPasswordFromFlag ?? ReadNewPassword();

            // An empty password is refused everywhere: both prompts (ReadPassword / ReadNewPassword)
            // reject it, so a flag-supplied "" must be rejected too, not silently accepted.
            if (password.Length == 0)
                throw new InvalidDataException("Empty password. Aborting.");
            if (newPassword != null && newPassword.Length == 0)
                throw new InvalidDataException("Empty new password. Aborting.");

            return Finish(mode, dir, dest, password, newPassword);

            // Build the options and enforce the flag/verb matrix: a flag that cannot affect
            // the chosen verb is a fatal usage error, never silently ignored.
            CliOptions Finish(string m, string d, string? dst, string pw, string? newPw)
            {
                bool kdfSeen = strengthName != null || kdfMemMiB.HasValue || kdfTime.HasValue || kdfLanes.HasValue;
                string verb = m.ToLowerInvariant();
                bool peek = verb == "peek";
                bool seal = verb == "seal";
                bool unseal = verb == "unseal";
                bool extract = verb == "extract";
                bool test = verb == "test";
                bool rekey = verb == "rekey";
                bool browse = peek || verb == "open" || test;   // read-only verbs (no KDF, no verify flag)

                if ((find != null || flat) && !peek)
                    throw new InvalidDataException("--find and --flat are only valid with 'peek'.");
                if ((force || only.Count > 0 || dst != null) && !extract)
                    throw new InvalidDataException("--to, --only and --force are only valid with 'extract'.");
                if (quick && !test)
                    throw new InvalidDataException("--quick is only valid with 'test'.");
                if (newPasswordFromFlag != null && !rekey)
                    throw new InvalidDataException("--new-password is only valid with 'rekey'.");
                if (yes && !(seal || unseal || rekey))
                    throw new InvalidDataException("--yes / -y is only valid with seal, unseal, or rekey.");
                if (unseal && kdfSeen)
                    throw new InvalidDataException(
                        "--strength / --kdf-* are not valid with 'unseal'. unseal reproduces the KDF cost stored in the archive's mango.db.");
                if ((browse || extract) && kdfSeen)
                    throw new InvalidDataException($"--strength / --kdf-* are not valid with '{verb}'.");
                if ((browse || extract) && sawVerifyFlag)
                    throw new InvalidDataException($"--no-verify / --verify are not valid with '{verb}'.");

                return new CliOptions
                {
                    Mode = m,
                    Dir = d,
                    Dest = dst,
                    Password = pw,
                    NewPassword = newPw,
                    KdfExplicit = kdfSeen,
                    Kdf = kdf,
                    Verify = verify,
                    Find = find,
                    Flat = flat,
                    Force = force,
                    Only = only,
                    Quick = quick,
                    Yes = yes
                };
            }
        }

        private static int ParsePositiveInt(string s, string flag)
        {
            if (!int.TryParse(s, out int v) || v < 1)
                throw new InvalidDataException($"{flag} requires a positive integer, got '{s}'.");
            return v;
        }

        private static void ValidateMode(string mode)
        {
            if (!mode.Equals("seal", StringComparison.OrdinalIgnoreCase) &&
                !mode.Equals("unseal", StringComparison.OrdinalIgnoreCase) &&
                !mode.Equals("rekey", StringComparison.OrdinalIgnoreCase) &&
                !mode.Equals("peek", StringComparison.OrdinalIgnoreCase) &&
                !mode.Equals("open", StringComparison.OrdinalIgnoreCase) &&
                !mode.Equals("extract", StringComparison.OrdinalIgnoreCase) &&
                !mode.Equals("test", StringComparison.OrdinalIgnoreCase))
            {
                throw new InvalidDataException(
                    $"Invalid mode '{mode}'. Expected 'seal', 'unseal', 'rekey', 'peek', 'open', 'extract', or 'test'.");
            }
        }

        private static void ValidateDirectoryExists(string dir)
        {
            if (!Directory.Exists(dir))
                throw new DirectoryNotFoundException($"Target directory does not exist: {dir}");
        }

        private static string PromptForPasswordNoEcho(string prompt, bool toStderr = false)
        {
            var w = toStderr ? Console.Error : Console.Out;
            if (!Console.IsInputRedirected)
                w.Write(prompt);

            var sb = new System.Text.StringBuilder();
            // ReadKey (intercept: true) prevents echo; paste works as a stream of keypresses
            while (true)
            {
                var keyInfo = Console.ReadKey(intercept: true);

                if (keyInfo.Key == ConsoleKey.Enter)
                {
                    if (!Console.IsInputRedirected) w.WriteLine();
                    break;
                }
                else if (keyInfo.Key == ConsoleKey.Backspace)
                {
                    if (sb.Length > 0) sb.Length -= 1;
                    // No visual backspace since we’re not echoing
                }
                else if (!char.IsControl(keyInfo.KeyChar))
                {
                    sb.Append(keyInfo.KeyChar);
                }
                // Ignore other control keys (arrows, etc.)
            }

            return sb.ToString();
        }

        private static void VerifySealTree(
    string sourceDir,
    string workingDir,
    CryptKeys keys)
        {
            string sourceRoot = Path.GetFullPath(sourceDir);
            string workingRoot = Path.GetFullPath(workingDir);

            string workingDbPath = Path.Combine(workingRoot, "mango.db");

            if (!File.Exists(workingDbPath))
                throw new InvalidDataException(
                    $"Missing mango.db in working tree: {workingDbPath}");

            // Make sure mango.db itself is structurally readable.
            _ = SealDb.Load(workingDbPath);

            var queue = new Queue<(string SourceDir, string WorkingDir, string RelTokenized)>();

            queue.Enqueue((
                sourceRoot,
                workingRoot,
                ""));

            int directoryCount = 0;
            int fileCount = 0;

            while (queue.Count > 0)
            {
                var current = queue.Dequeue();

                directoryCount++;

                if (!Directory.Exists(current.SourceDir))
                {
                    throw new DirectoryNotFoundException(
                        $"Source directory disappeared during verification: {current.SourceDir}");
                }

                if (!Directory.Exists(current.WorkingDir))
                {
                    throw new DirectoryNotFoundException(
                        $"Working directory missing during verification: {current.WorkingDir}");
                }

                //
                // Load and authenticate this directory's encrypted .mango.map
                //
                string mapPath = Path.Combine(
                    current.WorkingDir,
                    MAP_FILENAME);

                if (!File.Exists(mapPath))
                {
                    throw new InvalidDataException(
                        $"Missing map: {mapPath}");
                }

                string mapAad = string.IsNullOrEmpty(current.RelTokenized)
                    ? MAP_FILENAME
                    : current.RelTokenized.Replace(Path.DirectorySeparatorChar, '/') + "/" + MAP_FILENAME;

                byte[] mapPlain = DecryptFileToMemory(
                    mapPath,
                    mapAad,
                    keys,
                    out _);

                List<NameMapEntry> mapEntries;

                try
                {
                    ReadOnlySpan<byte> mapJson = mapPlain;

                    // Skip UTF-8 BOM if present.
                    if (mapJson.Length >= 3 &&
                        mapJson[0] == 0xEF &&
                        mapJson[1] == 0xBB &&
                        mapJson[2] == 0xBF)
                    {
                        mapJson = mapJson.Slice(3);
                    }

                    mapEntries =
                        System.Text.Json.JsonSerializer.Deserialize<List<NameMapEntry>>(
                            mapJson)
                        ?? throw new InvalidDataException(
                            $"Empty or invalid map: {mapPath}");
                }
                finally
                {
                    Array.Clear(mapPlain, 0, mapPlain.Length);
                }

                //
                // Snapshot source children.
                //
                var sourceInfo = new DirectoryInfo(current.SourceDir);

                var sourceDirs = sourceInfo
                    .EnumerateDirectories()
                    .Where(d => !IsSymlink(d))
                    .ToList();

                // Every source file is mapped and verified - including any named mango.db or
                // .mango.map. Those names are reserved only for MangoSeal's metadata in the SEALED
                // tree; in the source they are ordinary content and are tokenized like any other name.
                var sourceFiles = sourceInfo
                    .EnumerateFiles()
                    .ToList();

                //
                // The map must describe exactly the source children.
                //
                if (mapEntries.Count != sourceDirs.Count + sourceFiles.Count)
                {
                    throw new InvalidDataException(
                        $"Map entry count mismatch: {mapPath}");
                }

                // Make sure tokens themselves are unique.
                if (mapEntries
                    .GroupBy(e => e.Token, StringComparer.OrdinalIgnoreCase)
                    .Any(g => g.Count() != 1))
                {
                    throw new InvalidDataException(
                        $"Duplicate token in map: {mapPath}");
                }

                //
                // Verify every source file.
                //
                foreach (var sourceFile in sourceFiles)
                {
                    NameMapEntry? entry = mapEntries.SingleOrDefault(e =>
                        !e.IsDir &&
                        e.Original.Equals(
                            sourceFile.Name,
                            StringComparison.OrdinalIgnoreCase));

                    if (entry == null)
                    {
                        throw new InvalidDataException(
                            $"Source file missing from map: {sourceFile.FullName}");
                    }

                    string encryptedPath = Path.Combine(
                        current.WorkingDir,
                        entry.Token);

                    if (!File.Exists(encryptedPath))
                    {
                        throw new FileNotFoundException(
                            $"Encrypted file missing: {encryptedPath}");
                    }

                    string relTokenizedFile =
                        string.IsNullOrEmpty(current.RelTokenized)
                            ? entry.Token
                            : current.RelTokenized + "/" + entry.Token;

                    //
                    // This performs full AES-GCM authentication.
                    //
                    ulong originalSize = DecryptAndCompare(
                        encryptedPath,
                        sourceFile.FullName,
                        relTokenizedFile,
                        keys);

                    if (originalSize != (ulong)sourceFile.Length)
                    {
                        throw new InvalidDataException(
                            $"Original-size mismatch: {sourceFile.FullName}");
                    }

                    fileCount++;
                }

                //
                // Verify every source directory and queue it.
                //
                foreach (var sourceChild in sourceDirs)
                {
                    NameMapEntry? entry = mapEntries.SingleOrDefault(e =>
                        e.IsDir &&
                        e.Original.Equals(
                            sourceChild.Name,
                            StringComparison.OrdinalIgnoreCase));

                    if (entry == null)
                    {
                        throw new InvalidDataException(
                            $"Source directory missing from map: {sourceChild.FullName}");
                    }

                    string workingChild = Path.Combine(
                        current.WorkingDir,
                        entry.Token);

                    if (!Directory.Exists(workingChild))
                    {
                        throw new DirectoryNotFoundException(
                            $"Encrypted directory missing: {workingChild}");
                    }

                    string childRelTokenized =
                        string.IsNullOrEmpty(current.RelTokenized)
                            ? entry.Token
                            : current.RelTokenized + "/" + entry.Token;

                    queue.Enqueue((
                        sourceChild.FullName,
                        workingChild,
                        childRelTokenized));
                }

                //
                // Make sure the working directory has no unexplained children.
                //
                var workingFiles = Directory
                    .EnumerateFiles(current.WorkingDir)
                    .Where(path =>
                    {
                        string name = Path.GetFileName(path);

                        if (name.Equals(MAP_FILENAME, StringComparison.OrdinalIgnoreCase))
                            return false;

                        if (PathsEqual(current.WorkingDir, workingRoot) &&
                            name.Equals("mango.db", StringComparison.OrdinalIgnoreCase))
                        {
                            return false;
                        }

                        return true;
                    })
                    .ToList();

                if (workingFiles.Count != sourceFiles.Count)
                {
                    throw new InvalidDataException(
                        $"Unexpected file count in working directory: {current.WorkingDir}");
                }

                int workingDirectoryCount =
                    Directory.EnumerateDirectories(current.WorkingDir).Count();

                if (workingDirectoryCount != sourceDirs.Count)
                {
                    throw new InvalidDataException(
                        $"Unexpected directory count in working directory: {current.WorkingDir}");
                }
            }

            Console.WriteLine();
            Console.WriteLine(
                $"[MangoSeal] Verification successful: {directoryCount} directories, {fileCount} files.");
        }

        private static void BuildSealTree(string sourceDir, string workingDir, CryptKeys keys)
        {
            var sourceRoot = new DirectoryInfo(sourceDir);
            var tokenizer = new Tokenizer(keys.NameKey);

            Directory.CreateDirectory(workingDir);

            // source directory -> tokenized relative path in working tree
            var tokenRelBySourceDir =
                new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
                {
                    [sourceRoot.FullName] = ""
                };

            var queue = new Queue<DirectoryInfo>();
            queue.Enqueue(sourceRoot);

            while (queue.Count > 0)
            {
                DirectoryInfo source = queue.Dequeue();

                if (!source.Exists)
                    throw new DirectoryNotFoundException(
                        $"Source directory disappeared during MangoSeal: {source.FullName}");

                if (IsSymlink(source))
                    continue;

                string relOriginal =
                    GetRelativePath(sourceRoot.FullName, source.FullName)
                    .Replace(Path.DirectorySeparatorChar, '/');

                if (!tokenRelBySourceDir.TryGetValue(
                        source.FullName,
                        out string? relTokenized))
                {
                    throw new InvalidOperationException(
                        $"Missing tokenized path for source directory: {source.FullName}");
                }

                relTokenized ??= "";

                string destinationDir = string.IsNullOrEmpty(relTokenized)
                    ? workingDir
                    : Path.Combine(
                        workingDir,
                        relTokenized.Replace('/', Path.DirectorySeparatorChar));

                Directory.CreateDirectory(destinationDir);

                // Freeze the immediate source children before doing any work. Every source file is
                // real content that must be sealed - including any named mango.db or .mango.map (those
                // names are reserved only for MangoSeal's metadata in the sealed tree, so here they are
                // tokenized like any other name). None is dropped.
                var childDirs = source
                    .EnumerateDirectories()
                    .Where(d => !IsSymlink(d))
                    .ToList();

                var childFiles = source
                    .EnumerateFiles()
                    .ToList();

                var mapEntries =
                    new List<NameMapEntry>(childDirs.Count + childFiles.Count);

                // Generate mappings for child directories.
                foreach (var child in childDirs)
                {
                    string token =
                        tokenizer.TokenFor(
                            relOriginal,
                            child.Name,
                            isDirectory: true);

                    mapEntries.Add(new NameMapEntry
                    {
                        Original = child.Name,
                        Token = token,
                        IsDir = true
                    });
                }

                // Generate mappings for child files.
                foreach (var file in childFiles)
                {
                    string token =
                        tokenizer.TokenFor(
                            relOriginal,
                            file.Name,
                            isDirectory: false);

                    mapEntries.Add(new NameMapEntry
                    {
                        Original = file.Name,
                        Token = token,
                        IsDir = false
                    });
                }

                // Write this destination directory's encrypted map before files.
                NameMapManager.SaveMapEncrypted(
                    destinationDir,
                    relTokenized,
                    keys,
                    mapEntries);

                // Encrypt source files into brand-new destination files.
                foreach (var file in childFiles)
                {
                    NameMapEntry entry = mapEntries.First(
                        e => !e.IsDir &&
                             e.Original.Equals(
                                 file.Name,
                                 StringComparison.OrdinalIgnoreCase));

                    string destinationFile =
                        Path.Combine(destinationDir, entry.Token);

                    string relTokenizedFile =
                        string.IsNullOrEmpty(relTokenized)
                            ? entry.Token
                            : relTokenized + "/" + entry.Token;

                    EncryptFileTo(
                        file.FullName,
                        destinationFile,
                        relTokenizedFile,
                        keys);
                }

                // Create tokenized child destination directories and queue
                // the corresponding untouched source directories.
                foreach (var child in childDirs)
                {
                    NameMapEntry entry = mapEntries.First(
                        e => e.IsDir &&
                             e.Original.Equals(
                                 child.Name,
                                 StringComparison.OrdinalIgnoreCase));

                    string childRelTokenized =
                        string.IsNullOrEmpty(relTokenized)
                            ? entry.Token
                            : relTokenized + "/" + entry.Token;

                    string childDestination =
                        Path.Combine(
                            workingDir,
                            childRelTokenized.Replace(
                                '/',
                                Path.DirectorySeparatorChar));

                    Directory.CreateDirectory(childDestination);

                    tokenRelBySourceDir[child.FullName] =
                        childRelTokenized;

                    queue.Enqueue(child);
                }
            }
        }
        private static int RunSeal(string targetDir, string password, string dbPath, KdfParams kdf, bool verify)
        {

            if (!Directory.Exists(targetDir))
            {
                Console.Error.WriteLine($"Target directory does not exist: {targetDir}");
                return 2;
            }

            TransactionPaths tx = TransactionPaths.ForSeal(targetDir);

            try
            {
                tx.ValidateAvailable();
            }
            catch (Exception ex)
            {
                Console.Error.WriteLine("MangoSeal cannot begin transaction:");
                Console.Error.WriteLine(ex.Message);
                return 2;
            }
            if (!LockChecker.TryProbeRename(new DirectoryInfo(targetDir), out string err))
            {
                Console.Error.WriteLine("MangoSeal cannot proceed due to directory lock:");
                Console.Error.WriteLine(err);
                return 2;
            }
            if (!LockChecker.CheckLocks(targetDir, dbPath))
            {
                return 2; // bail, no retries
            }

            // Build the encrypted tree completely out-of-place.
            Directory.CreateDirectory(tx.Working);

            // mango.db belongs to the new tree, not the source tree.
            string workingDbPath = Path.Combine(tx.Working, "mango.db");

            SealDb db = SealDb.CreateNew(kdf);
            db.Save(workingDbPath);

            // Derive keys from the newly-created database.
            byte[] master = DeriveMaster(password, db.Salt, db.TimeCost, db.MemoryCostKiB, db.Lanes, 32);

            using var hmac = new HMACSHA256(master);

            byte[] nameKey = hmac.ComputeHash(
                Concat(NAME_KEY_LABEL, db.Tweak));

            byte[] fileKey = hmac.ComputeHash(
                FILE_KEY_LABEL);

            CryptKeys keys = new CryptKeys(
                master,
                nameKey,
                fileKey);

            try
            {
                Console.WriteLine(
                    $"[MangoSeal] Building encrypted tree:\n" +
                    $" - source:  {tx.Source}\n" +
                    $" - working: {tx.Working}\n" +
                    $" - db:      {workingDbPath}");

                BuildSealTree(
                    tx.Source,
                    tx.Working,
                    keys);

                if (verify)
                {
                    Console.WriteLine("[MangoSeal] Verifying working tree...");

                    VerifySealTree(
                        tx.Source,
                        tx.Working,
                        keys);
                }
                else
                {
                    Console.WriteLine("[MangoSeal] Skipping verification (--no-verify).");
                }

                Console.WriteLine();
                Console.WriteLine(verify
                    ? "[MangoSeal] Working tree built and verified successfully."
                    : "[MangoSeal] Working tree built successfully (unverified).");
                Console.WriteLine("[MangoSeal] Committing transaction...");

                CommitSealTransaction(tx);

                CleanupTransactionBackup(tx);

                Console.WriteLine();
                Console.WriteLine("[MangoSeal] Commit successful.");
                Console.WriteLine($"[MangoSeal] Encrypted tree: {tx.Source}");

                if (Directory.Exists(tx.Backup))
                    Console.WriteLine($"[MangoSeal] Original backup retained: {tx.Backup}");
                else
                    Console.WriteLine("[MangoSeal] Original backup deleted.");

                return 0;
            }
            catch (Exception ex)
            {
                Console.Error.WriteLine();
                Console.Error.WriteLine("[MangoSeal] Build failed.");
                Console.Error.WriteLine(ex.Message);
                Console.Error.WriteLine();
                Console.Error.WriteLine(
                    $"Original tree remains untouched: {tx.Source}");
                Console.Error.WriteLine(
                    $"Incomplete working tree retained: {tx.Working}");

                return 2;
            }
            finally
            {
                Array.Clear(master, 0, master.Length);
                Array.Clear(nameKey, 0, nameKey.Length);
                Array.Clear(fileKey, 0, fileKey.Length);
            }
        }

        // Walk a sealed tree and return the on-disk (tokenized) relative paths of any entries that are
        // present on disk but absent from their directory's .mango.map catalog - i.e. files or folders
        // added into the sealed tree after it was sealed. Unseal would silently drop these (it restores
        // only cataloged entries, then replaces the tree), so unseal refuses when any are found.
        // MangoSeal's own metadata is never reported: .mango.map in every directory, and mango.db at
        // the root. The caller has already validated the password against the root map.
        private static List<string> ScanSealedForUntracked(string sealedRoot, CryptKeys keys)
        {
            var untracked = new List<string>();
            string root = Path.GetFullPath(sealedRoot);

            var queue = new Queue<(string Dir, string RelTokenized)>();
            queue.Enqueue((root, ""));

            while (queue.Count > 0)
            {
                var current = queue.Dequeue();
                bool isRoot = current.RelTokenized.Length == 0;

                string mapPath = Path.Combine(current.Dir, MAP_FILENAME);
                if (!File.Exists(mapPath))
                    continue;   // a missing map is a structural fault the build pass will report

                List<NameMapEntry> entries = LoadMapReadOnly(mapPath, current.RelTokenized, keys);

                var tokens = new HashSet<string>(
                    entries.Select(e => e.Token), StringComparer.OrdinalIgnoreCase);

                foreach (string path in Directory.EnumerateFileSystemEntries(current.Dir))
                {
                    string name = Path.GetFileName(path);

                    if (name.Equals(MAP_FILENAME, StringComparison.OrdinalIgnoreCase))
                        continue;
                    if (isRoot && name.Equals("mango.db", StringComparison.OrdinalIgnoreCase))
                        continue;

                    if (!tokens.Contains(name))
                    {
                        untracked.Add(string.IsNullOrEmpty(current.RelTokenized)
                            ? name
                            : current.RelTokenized + "/" + name);
                    }
                }

                // Descend only into cataloged subdirectories; an uncataloged one is already reported
                // above and must not be walked (it has no catalog of its own to trust).
                foreach (NameMapEntry entry in entries.Where(e => e.IsDir))
                {
                    string childDir = Path.Combine(current.Dir, entry.Token);
                    if (!Directory.Exists(childDir))
                        continue;   // a missing cataloged directory is reported by the build pass

                    queue.Enqueue((childDir, string.IsNullOrEmpty(current.RelTokenized)
                        ? entry.Token
                        : current.RelTokenized + "/" + entry.Token));
                }
            }

            return untracked;
        }

        private static void BuildUnsealTree(string sourceDir, string workingDir, CryptKeys keys)
        {
            string sourceRoot = Path.GetFullPath(sourceDir);
            string workingRoot = Path.GetFullPath(workingDir);

            Directory.CreateDirectory(workingRoot);

            var queue =
                new Queue<(string SourceDir, string DestinationDir, string RelTokenized)>();

            queue.Enqueue((
                sourceRoot,
                workingRoot,
                ""));

            while (queue.Count > 0)
            {
                var current = queue.Dequeue();

                if (!Directory.Exists(current.SourceDir))
                {
                    throw new DirectoryNotFoundException(
                        $"Encrypted source directory disappeared: {current.SourceDir}");
                }

                Directory.CreateDirectory(current.DestinationDir);

                string mapPath = Path.Combine(
                    current.SourceDir,
                    MAP_FILENAME);

                if (!File.Exists(mapPath))
                {
                    throw new InvalidDataException(
                        $"Missing .mango.map: {mapPath}");
                }

                List<NameMapEntry> entries = LoadMapReadOnly(
                    mapPath,
                    current.RelTokenized,
                    keys);

                // Tokens must be unique within this directory.
                if (entries
                    .GroupBy(e => e.Token, StringComparer.OrdinalIgnoreCase)
                    .Any(g => g.Count() != 1))
                {
                    throw new InvalidDataException(
                        $"Duplicate token in map: {mapPath}");
                }

                //
                // Restore files into the NEW working tree.
                //
                foreach (NameMapEntry entry in entries.Where(e => !e.IsDir))
                {
                    string encryptedPath = Path.Combine(
                        current.SourceDir,
                        entry.Token);

                    if (!File.Exists(encryptedPath))
                    {
                        throw new FileNotFoundException(
                            $"Encrypted file listed in map is missing: {encryptedPath}");
                    }

                    string destinationPath = Path.Combine(
                        current.DestinationDir,
                        entry.Original);

                    string relTokenizedFile =
                        string.IsNullOrEmpty(current.RelTokenized)
                            ? entry.Token
                            : current.RelTokenized + "/" + entry.Token;

                    DecryptFileTo(
                        encryptedPath,
                        destinationPath,
                        relTokenizedFile,
                        keys);
                }

                //
                // Recreate original directories and queue their encrypted counterparts.
                //
                foreach (NameMapEntry entry in entries.Where(e => e.IsDir))
                {
                    string encryptedChild = Path.Combine(
                        current.SourceDir,
                        entry.Token);

                    if (!Directory.Exists(encryptedChild))
                    {
                        throw new DirectoryNotFoundException(
                            $"Encrypted directory listed in map is missing: {encryptedChild}");
                    }

                    string destinationChild = Path.Combine(
                        current.DestinationDir,
                        entry.Original);

                    Directory.CreateDirectory(destinationChild);

                    string childRelTokenized =
                        string.IsNullOrEmpty(current.RelTokenized)
                            ? entry.Token
                            : current.RelTokenized + "/" + entry.Token;

                    queue.Enqueue((
                        encryptedChild,
                        destinationChild,
                        childRelTokenized));
                }
            }
        }
        private static void VerifyUnsealTree(string sourceDir, string workingDir, CryptKeys keys)
        {
            string sourceRoot = Path.GetFullPath(sourceDir);
            string workingRoot = Path.GetFullPath(workingDir);

            var queue =
                new Queue<(string SourceDir, string WorkingDir, string RelTokenized)>();

            queue.Enqueue((
                sourceRoot,
                workingRoot,
                ""));

            int directoryCount = 0;
            int fileCount = 0;

            while (queue.Count > 0)
            {
                var current = queue.Dequeue();

                directoryCount++;

                if (!Directory.Exists(current.SourceDir))
                {
                    throw new DirectoryNotFoundException(
                        $"Encrypted source directory missing during verification: {current.SourceDir}");
                }

                if (!Directory.Exists(current.WorkingDir))
                {
                    throw new DirectoryNotFoundException(
                        $"Restored working directory missing during verification: {current.WorkingDir}");
                }

                string mapPath = Path.Combine(
                    current.SourceDir,
                    MAP_FILENAME);

                if (!File.Exists(mapPath))
                {
                    throw new InvalidDataException(
                        $"Missing .mango.map: {mapPath}");
                }

                List<NameMapEntry> entries = LoadMapReadOnly(
                    mapPath,
                    current.RelTokenized,
                    keys);

                if (entries
                    .GroupBy(e => e.Token, StringComparer.OrdinalIgnoreCase)
                    .Any(g => g.Count() != 1))
                {
                    throw new InvalidDataException(
                        $"Duplicate token in map: {mapPath}");
                }

                //
                // Verify files.
                //
                foreach (NameMapEntry entry in entries.Where(e => !e.IsDir))
                {
                    string encryptedPath = Path.Combine(
                        current.SourceDir,
                        entry.Token);

                    if (!File.Exists(encryptedPath))
                    {
                        throw new FileNotFoundException(
                            $"Encrypted file listed in map is missing: {encryptedPath}");
                    }

                    string restoredPath = Path.Combine(
                        current.WorkingDir,
                        entry.Original);

                    if (!File.Exists(restoredPath))
                    {
                        throw new FileNotFoundException(
                            $"Restored file missing: {restoredPath}");
                    }

                    string relTokenizedFile =
                        string.IsNullOrEmpty(current.RelTokenized)
                            ? entry.Token
                            : current.RelTokenized + "/" + entry.Token;

                    _ = DecryptAndCompare(
                        encryptedPath,
                        restoredPath,
                        relTokenizedFile,
                        keys);

                    fileCount++;
                }

                //
                // Verify directories and queue them.
                //
                foreach (NameMapEntry entry in entries.Where(e => e.IsDir))
                {
                    string encryptedChild = Path.Combine(
                        current.SourceDir,
                        entry.Token);

                    if (!Directory.Exists(encryptedChild))
                    {
                        throw new DirectoryNotFoundException(
                            $"Encrypted directory listed in map is missing: {encryptedChild}");
                    }

                    string restoredChild = Path.Combine(
                        current.WorkingDir,
                        entry.Original);

                    if (!Directory.Exists(restoredChild))
                    {
                        throw new DirectoryNotFoundException(
                            $"Restored directory missing: {restoredChild}");
                    }

                    string childRelTokenized =
                        string.IsNullOrEmpty(current.RelTokenized)
                            ? entry.Token
                            : current.RelTokenized + "/" + entry.Token;

                    queue.Enqueue((
                        encryptedChild,
                        restoredChild,
                        childRelTokenized));
                }

                //
                // Working directory must contain exactly what the map describes.
                //
                int expectedFiles = entries.Count(e => !e.IsDir);
                int expectedDirs = entries.Count(e => e.IsDir);

                int actualFiles =
                    Directory.EnumerateFiles(current.WorkingDir).Count();

                int actualDirs =
                    Directory.EnumerateDirectories(current.WorkingDir).Count();

                if (actualFiles != expectedFiles)
                {
                    throw new InvalidDataException(
                        $"Unexpected file count in restored directory: {current.WorkingDir}");
                }

                if (actualDirs != expectedDirs)
                {
                    throw new InvalidDataException(
                        $"Unexpected directory count in restored directory: {current.WorkingDir}");
                }
            }

            Console.WriteLine();
            Console.WriteLine(
                $"[MangoSeal] Verification successful: {directoryCount} directories, {fileCount} files.");
        }

        private static int RunUnseal(string targetDir, string password, string dbPath, bool verify)
        {
            if (!Directory.Exists(targetDir))
            {
                Console.Error.WriteLine($"Target directory does not exist: {targetDir}");
                return 2;
            }

            if (!File.Exists(dbPath))
            {
                Console.Error.WriteLine($"Missing mango.db: {dbPath}");
                return 2;
            }

            TransactionPaths tx = TransactionPaths.ForUnseal(targetDir);

            try
            {
                tx.ValidateAvailable();
            }
            catch (Exception ex)
            {
                Console.Error.WriteLine("MangoSeal cannot begin transaction:");
                Console.Error.WriteLine(ex.Message);
                return 2;
            }

            if (!LockChecker.TryProbeRename(new DirectoryInfo(targetDir), out string err))
            {
                Console.Error.WriteLine("MangoSeal cannot proceed due to directory lock:");
                Console.Error.WriteLine(err);
                return 2;
            }

            if (!LockChecker.CheckLocks(targetDir, dbPath))
            {
                return 2; // bail, no retries
            }

            var db = SealDb.Load(dbPath);

            byte[] master = DeriveMaster(
                password,
                db.Salt,
                db.TimeCost,
                db.MemoryCostKiB,
                db.Lanes,
                32);

            using var hmac = new HMACSHA256(master);

            byte[] nameKey = hmac.ComputeHash(
                Concat(NAME_KEY_LABEL, db.Tweak));

            byte[] fileKey = hmac.ComputeHash(
                FILE_KEY_LABEL);

            CryptKeys keys = new CryptKeys(
                master,
                nameKey,
                fileKey);

            try
            {
                //
                // Validate the password before BuildUnsealTree() has a chance
                // to create the working directory.
                //
                try
                {
                    string rootMapPath = Path.Combine(
                        tx.Source,
                        MAP_FILENAME);

                    LoadMapReadOnly(
                        rootMapPath,
                        "",
                        keys);
                }
                catch (CryptographicException)
                {
                    Console.Error.WriteLine();
                    Console.Error.WriteLine("[MangoSeal] Invalid password.");
                    return 4;
                }

                //
                // Refuse to unseal if the sealed tree holds entries that are not in its catalog -
                // files or folders dropped in after sealing. Unseal restores only cataloged entries
                // and then replaces the sealed tree, so those entries would be silently lost. Leave
                // the source untouched (no working tree built yet) and report them instead.
                //
                List<string> untracked = ScanSealedForUntracked(tx.Source, keys);
                if (untracked.Count > 0)
                {
                    Console.Error.WriteLine();
                    Console.Error.WriteLine(
                        $"[MangoSeal] Refusing to unseal: {untracked.Count} " +
                        (untracked.Count == 1 ? "entry is" : "entries are") +
                        " present in the sealed tree but not in its catalog.");
                    Console.Error.WriteLine(
                        "These were added after sealing and would be lost by unsealing:");
                    foreach (string u in untracked.Take(20))
                        Console.Error.WriteLine($"  {u}");
                    if (untracked.Count > 20)
                        Console.Error.WriteLine($"  ... and {untracked.Count - 20} more.");
                    Console.Error.WriteLine();
                    Console.Error.WriteLine($"Sealed tree left untouched: {tx.Source}");
                    return 2;
                }

                Console.WriteLine(
                    $"[MangoSeal] Building decrypted tree:\n" +
                    $" - source:  {tx.Source}\n" +
                    $" - working: {tx.Working}\n" +
                    $" - db:      {dbPath}");

                BuildUnsealTree(
                    tx.Source,
                    tx.Working,
                    keys);

                if (verify)
                {
                    Console.WriteLine("[MangoSeal] Verifying working tree...");

                    VerifyUnsealTree(
                        tx.Source,
                        tx.Working,
                        keys);
                }
                else
                {
                    Console.WriteLine("[MangoSeal] Skipping verification (--no-verify).");
                }

                Console.WriteLine();
                Console.WriteLine(verify
                    ? "[MangoSeal] Working tree built and verified successfully."
                    : "[MangoSeal] Working tree built successfully (unverified).");
                Console.WriteLine("[MangoSeal] Committing transaction...");

                CommitUnsealTransaction(tx);

                CleanupTransactionBackup(tx);

                Console.WriteLine();
                Console.WriteLine("[MangoSeal] Commit successful.");
                Console.WriteLine($"[MangoSeal] Restored tree: {tx.Source}");

                if (Directory.Exists(tx.Backup))
                    Console.WriteLine($"[MangoSeal] Encrypted backup retained: {tx.Backup}");
                else
                    Console.WriteLine("[MangoSeal] Encrypted backup deleted.");

                return 0;
            }
            catch (Exception ex)
            {
                Console.Error.WriteLine();
                Console.Error.WriteLine("[MangoSeal] Build failed.");
                Console.Error.WriteLine(ex.Message);
                Console.Error.WriteLine();
                Console.Error.WriteLine(
                    $"Encrypted source remains untouched: {tx.Source}");
                if (Directory.Exists(tx.Working))
                    Console.Error.WriteLine(
                        $"Incomplete working tree retained: {tx.Working}");

                return 2;
            }
            finally
            {
                Array.Clear(master, 0, master.Length);
                Array.Clear(nameKey, 0, nameKey.Length);
                Array.Clear(fileKey, 0, fileKey.Length);
            }
        }

        // ────────────────────────────────────────────────────────────────────────
        // rekey  (change a sealed vault's password with no format change: re-encrypt
        //         every file + map and re-tokenize names, ciphertext->ciphertext, in
        //         one atomic transaction; plaintext never lands on disk)
        // ────────────────────────────────────────────────────────────────────────

        // What the transform captured from the OLD (authenticated) plaintext, keyed by original path.
        // The verify pass re-derives the same from the NEW tree and must match exactly.
        private readonly struct RekeyEntry
        {
            public readonly bool IsDir;
            public readonly ulong Size;
            public readonly byte[]? Sha;   // SHA-256 of the plaintext (files only; null for directories)
            public RekeyEntry(bool isDir, ulong size, byte[]? sha) { IsDir = isDir; Size = size; Sha = sha; }
        }

        private static int RunRekey(
            string targetDir, string oldPassword, string newPassword, string? dbPathOverride,
            KdfParams? newKdf, bool verify)
        {
            string displayTargetDir = targetDir;
            targetDir = Path.GetFullPath(targetDir);
            TransactionPaths tx = TransactionPaths.ForRekey(targetDir);

            // Recover a prior rekey whose commit was interrupted, FIRST - before any existence check -
            // because the one data-critical interruption leaves the live path temporarily absent with
            // the original preserved at the backup. Recovery restores it so a retry can proceed.
            try
            {
                RecoverInterruptedRekey(tx);
            }
            catch (Exception ex)
            {
                Console.Error.WriteLine("MangoSeal could not recover a previous interrupted rekey:");
                Console.Error.WriteLine(ex.Message);
                return 2;
            }

            if (!Directory.Exists(targetDir))
            {
                Console.Error.WriteLine($"Target directory does not exist: {displayTargetDir}");
                return 2;
            }

            string dbPath = dbPathOverride ?? Path.Combine(targetDir, "mango.db");

            // rekey only applies to a sealed vault: refuse a damaged one (leave it for recovery) and
            // report a plain folder as nothing-to-do, mirroring the seal/unseal state gate.
            VaultState state = ClassifyVault(targetDir, dbPath);
            if (state == VaultState.Damaged)
            {
                Console.Error.WriteLine(
                    $"{displayTargetDir}: this looks like a damaged MangoSeal vault - its metadata is");
                Console.Error.WriteLine(
                    "incomplete or unreadable (a mango.db / .mango.map pair is expected at the root).");
                Console.Error.WriteLine(
                    "MangoSeal will not rekey it. Nothing was changed. Restore the missing/undamaged");
                Console.Error.WriteLine("metadata from a backup, then try again.");
                return 2;
            }
            if (state == VaultState.Plain)
            {
                Console.Error.WriteLine(
                    $"{displayTargetDir}: not a sealed MangoSeal vault; nothing to rekey.");
                return 3;
            }

            if (!File.Exists(dbPath))
            {
                Console.Error.WriteLine($"Missing mango.db: {dbPath}");
                return 2;
            }

            // Derive OLD keys from the existing db. (A bad password only ever READS the vault below -
            // the lock/rename probe is deliberately deferred until after the password check.)
            SealDb oldDb = SealDb.Load(dbPath);
            byte[] oldMaster = DeriveMaster(
                oldPassword, oldDb.Salt, oldDb.TimeCost, oldDb.MemoryCostKiB, oldDb.Lanes, 32);
            byte[] oldNameKey, oldFileKey;
            using (var h = new HMACSHA256(oldMaster))
            {
                oldNameKey = h.ComputeHash(Concat(NAME_KEY_LABEL, oldDb.Tweak));
                oldFileKey = h.ComputeHash(FILE_KEY_LABEL);
            }
            CryptKeys oldKeys = new CryptKeys(oldMaster, oldNameKey, oldFileKey);

            // New key material is derived only after the old password is verified; keep references here
            // so the finally can zero them whatever happens.
            byte[] newMaster = Array.Empty<byte>();
            byte[] newNameKey = Array.Empty<byte>();
            byte[] newFileKey = Array.Empty<byte>();

            try
            {
                // 1) Verify the OLD password by decrypting the root map (read-only, nothing created).
                try
                {
                    LoadMapReadOnly(Path.Combine(tx.Source, MAP_FILENAME), "", oldKeys);
                }
                catch (CryptographicException)
                {
                    Console.Error.WriteLine();
                    Console.Error.WriteLine("[MangoSeal] Invalid (old) password.");
                    return 4;
                }

                // 2) Refuse if the sealed tree holds entries not in its catalog (added after sealing);
                //    rekey, like unseal, must not silently drop them. Nothing has been written yet.
                List<string> untracked = ScanSealedForUntracked(tx.Source, oldKeys);
                if (untracked.Count > 0)
                {
                    Console.Error.WriteLine();
                    Console.Error.WriteLine(
                        $"[MangoSeal] Refusing to rekey: {untracked.Count} " +
                        (untracked.Count == 1 ? "entry is" : "entries are") +
                        " present in the sealed tree but not in its catalog.");
                    Console.Error.WriteLine(
                        "These were added after sealing and are not part of the vault:");
                    foreach (string u in untracked.Take(20))
                        Console.Error.WriteLine($"  {u}");
                    if (untracked.Count > 20)
                        Console.Error.WriteLine($"  ... and {untracked.Count - 20} more.");
                    Console.Error.WriteLine();
                    Console.Error.WriteLine($"Sealed tree left untouched: {tx.Source}");
                    return 2;
                }

                // 3) Now it is safe to begin the transaction and take locks.
                try
                {
                    tx.ValidateAvailable();
                }
                catch (Exception ex)
                {
                    Console.Error.WriteLine("MangoSeal cannot begin transaction:");
                    Console.Error.WriteLine(ex.Message);
                    return 2;
                }

                if (!LockChecker.TryProbeRename(new DirectoryInfo(targetDir), out string err))
                {
                    Console.Error.WriteLine("MangoSeal cannot proceed due to directory lock:");
                    Console.Error.WriteLine(err);
                    return 2;
                }

                if (!LockChecker.CheckLocks(targetDir, dbPath))
                    return 2;

                // 4) Build the NEW db: fresh salt/tweak; preserve the old KDF cost unless the user chose
                //    a new strength. Derive the NEW keys from it.
                KdfParams kdf = newKdf ?? new KdfParams(oldDb.TimeCost, oldDb.MemoryCostKiB, oldDb.Lanes);

                Directory.CreateDirectory(tx.Working);
                string workingDbPath = Path.Combine(tx.Working, "mango.db");
                SealDb newDb = SealDb.CreateNew(kdf);
                newDb.Save(workingDbPath);

                newMaster = DeriveMaster(
                    newPassword, newDb.Salt, newDb.TimeCost, newDb.MemoryCostKiB, newDb.Lanes, 32);
                using (var h = new HMACSHA256(newMaster))
                {
                    newNameKey = h.ComputeHash(Concat(NAME_KEY_LABEL, newDb.Tweak));
                    newFileKey = h.ComputeHash(FILE_KEY_LABEL);
                }
                CryptKeys newKeys = new CryptKeys(newMaster, newNameKey, newFileKey);

                Console.WriteLine(
                    $"[MangoSeal] Re-encrypting sealed tree with a new password:\n" +
                    $" - source:  {tx.Source}\n" +
                    $" - working: {tx.Working}\n" +
                    $" - db:      {workingDbPath}");

                // 5) Transform old ciphertext -> new ciphertext out-of-place, capturing a plaintext
                //    manifest from the authenticated old bytes.
                Dictionary<string, RekeyEntry> manifest =
                    BuildRekeyTree(tx.Source, tx.Working, oldKeys, newKeys);

                if (verify)
                {
                    Console.WriteLine("[MangoSeal] Verifying re-encrypted tree...");
                    VerifyRekeyTree(tx.Working, newKeys, manifest);
                }
                else
                {
                    Console.WriteLine("[MangoSeal] Skipping verification (--no-verify).");
                }

                Console.WriteLine();
                Console.WriteLine(verify
                    ? "[MangoSeal] Re-encrypted tree built and verified successfully."
                    : "[MangoSeal] Re-encrypted tree built successfully (unverified).");
                Console.WriteLine("[MangoSeal] Committing transaction...");

                CommitRekeyTransaction(tx);
                CleanupTransactionBackup(tx);

                Console.WriteLine();
                Console.WriteLine("[MangoSeal] Commit successful.");
                Console.WriteLine($"[MangoSeal] Rekeyed tree: {tx.Source}");

                if (Directory.Exists(tx.Backup))
                    Console.WriteLine($"[MangoSeal] Original backup retained: {tx.Backup}");
                else
                    Console.WriteLine("[MangoSeal] Original backup deleted.");

                return 0;
            }
            catch (Exception ex)
            {
                Console.Error.WriteLine();
                Console.Error.WriteLine("[MangoSeal] Rekey failed.");
                Console.Error.WriteLine(ex.Message);
                Console.Error.WriteLine();
                Console.Error.WriteLine($"Original sealed tree remains untouched: {tx.Source}");
                if (Directory.Exists(tx.Working))
                    Console.Error.WriteLine($"Incomplete working tree retained: {tx.Working}");

                return 2;
            }
            finally
            {
                Array.Clear(oldMaster, 0, oldMaster.Length);
                Array.Clear(oldNameKey, 0, oldNameKey.Length);
                Array.Clear(oldFileKey, 0, oldFileKey.Length);
                if (newMaster.Length > 0) Array.Clear(newMaster, 0, newMaster.Length);
                if (newNameKey.Length > 0) Array.Clear(newNameKey, 0, newNameKey.Length);
                if (newFileKey.Length > 0) Array.Clear(newFileKey, 0, newFileKey.Length);
            }
        }

        // A rekey working/backup sibling that holds a mango.db at its root could be MangoSeal's OWN
        // interrupted-rekey artifact OR an independent sealed vault the user happens to have named
        // <vault>.rekey-working / .rekey-original. Content alone cannot tell the two apart, so recovery
        // NEVER deletes such a sibling - deleting one could destroy a vault that is not ours.
        private static bool LooksLikeRekeyArtifact(string path) =>
            Directory.Exists(path) && File.Exists(Path.Combine(path, "mango.db"));

        // Repair the ONE interrupted-rekey state that would otherwise lose data: the vault's live path
        // vanishing between the commit's two directory moves, leaving the known-good original stranded at
        // the backup path. That is repaired by MOVING the original back - a reversible relocation, never a
        // delete, so even a false match (an independent vault that merely shares the reserved name) is
        // recoverable. In EVERY other case recovery does nothing: a leftover .rekey-working /
        // .rekey-original sibling is left for ValidateAvailable to refuse rather than clobber. A genuine
        // leftover from an interrupted build is removed by the user by hand (we say so), because MangoSeal
        // will not delete a folder it cannot positively prove is its own.
        private static void RecoverInterruptedRekey(TransactionPaths tx)
        {
            // Source intact: there is no data-loss state to repair. Any .rekey-* sibling (ours or not)
            // is left in place; ValidateAvailable refuses the run and explains, so nothing is destroyed.
            if (Directory.Exists(tx.Source))
                return;

            // Source gone but a sealed tree sits at the backup path: the commit was interrupted after the
            // original was moved aside. Restore it (MOVE, not delete). Any half-promoted working tree is
            // left alone - completing the swap with a previous invocation's new password would be
            // ambiguous - so ValidateAvailable will ask the user to clear it before retrying.
            if (!LooksLikeRekeyArtifact(tx.Backup))
                return;

            Directory.Move(tx.Backup, tx.Source);
            Console.Error.WriteLine(
                "[MangoSeal] A previous rekey was interrupted mid-commit; the original vault has been");
            Console.Error.WriteLine(
                "restored. Remove any leftover .rekey-working folder before retrying.");
        }

        // Transform a sealed tree (oldKeys) into a new sealed tree (newKeys) out-of-place. Walks the old
        // tree by its catalogs, re-tokenizes every ORIGINAL name under the new name key, writes each new
        // map straight from memory, and streams every file ciphertext->ciphertext. Returns a manifest of
        // original path -> (type, size, plaintext SHA-256) built from the AUTHENTICATED old plaintext.
        private static Dictionary<string, RekeyEntry> BuildRekeyTree(
            string oldSealedRoot, string newWorkingRoot, CryptKeys oldKeys, CryptKeys newKeys)
        {
            string oldRoot = Path.GetFullPath(oldSealedRoot);
            string newRoot = Path.GetFullPath(newWorkingRoot);
            Directory.CreateDirectory(newRoot);

            var tokenizer = new Tokenizer(newKeys.NameKey);
            var manifest = new Dictionary<string, RekeyEntry>(StringComparer.Ordinal);

            var queue = new Queue<(string OldDir, string NewDir, string OldRelTok, string NewRelTok, string OrigRel)>();
            queue.Enqueue((oldRoot, newRoot, "", "", ""));

            while (queue.Count > 0)
            {
                var cur = queue.Dequeue();

                string oldMapPath = Path.Combine(cur.OldDir, MAP_FILENAME);
                if (!File.Exists(oldMapPath))
                    throw new InvalidDataException($"Missing .mango.map: {oldMapPath}");

                List<NameMapEntry> oldEntries = LoadMapReadOnly(oldMapPath, cur.OldRelTok, oldKeys);

                if (oldEntries.GroupBy(e => e.Token, StringComparer.OrdinalIgnoreCase).Any(g => g.Count() != 1))
                    throw new InvalidDataException($"Duplicate token in map: {oldMapPath}");

                Directory.CreateDirectory(cur.NewDir);

                // Re-tokenize under the new name key; (Original name, IsDir) is the stable identity.
                var pairs = new List<(NameMapEntry Old, NameMapEntry New)>(oldEntries.Count);
                var newEntries = new List<NameMapEntry>(oldEntries.Count);
                foreach (NameMapEntry oe in oldEntries)
                {
                    string newToken = tokenizer.TokenFor(cur.OrigRel, oe.Original, oe.IsDir);
                    var ne = new NameMapEntry { Original = oe.Original, Token = newToken, IsDir = oe.IsDir };
                    newEntries.Add(ne);
                    pairs.Add((oe, ne));
                }

                // Write the new encrypted map from memory - no plaintext JSON ever hits disk.
                NameMapManager.SaveMapEncryptedToNew(
                    Path.Combine(cur.NewDir, MAP_FILENAME), cur.NewRelTok, newKeys, newEntries);

                foreach (var (oe, ne) in pairs)
                {
                    string origChildRel = string.IsNullOrEmpty(cur.OrigRel)
                        ? oe.Original
                        : cur.OrigRel + "/" + oe.Original;

                    if (oe.IsDir)
                    {
                        string oldChild = Path.Combine(cur.OldDir, oe.Token);
                        string newChild = Path.Combine(cur.NewDir, ne.Token);
                        if (!Directory.Exists(oldChild))
                            throw new DirectoryNotFoundException(
                                $"Encrypted directory listed in map is missing: {oldChild}");

                        Directory.CreateDirectory(newChild);
                        manifest[origChildRel] = new RekeyEntry(true, 0, null);

                        string oldChildRelTok = string.IsNullOrEmpty(cur.OldRelTok)
                            ? oe.Token : cur.OldRelTok + "/" + oe.Token;
                        string newChildRelTok = string.IsNullOrEmpty(cur.NewRelTok)
                            ? ne.Token : cur.NewRelTok + "/" + ne.Token;

                        queue.Enqueue((oldChild, newChild, oldChildRelTok, newChildRelTok, origChildRel));
                    }
                    else
                    {
                        string oldEnc = Path.Combine(cur.OldDir, oe.Token);
                        string newEnc = Path.Combine(cur.NewDir, ne.Token);
                        if (!File.Exists(oldEnc))
                            throw new FileNotFoundException(
                                $"Encrypted file listed in map is missing: {oldEnc}");

                        string oldRelTokFile = string.IsNullOrEmpty(cur.OldRelTok)
                            ? oe.Token : cur.OldRelTok + "/" + oe.Token;
                        string newRelTokFile = string.IsNullOrEmpty(cur.NewRelTok)
                            ? ne.Token : cur.NewRelTok + "/" + ne.Token;

                        using var inOld = new FileStream(oldEnc, FileMode.Open, FileAccess.Read, FileShare.Read);
                        using var outNew = new FileStream(newEnc, FileMode.CreateNew, FileAccess.Write, FileShare.None);
                        RekeyStream(
                            inOld, outNew, oldRelTokFile, newRelTokFile, oldKeys, newKeys,
                            out byte[] sha, out ulong size);
                        manifest[origChildRel] = new RekeyEntry(false, size, sha);
                    }
                }
            }

            return manifest;
        }

        // Verify the re-encrypted tree WITHOUT a plaintext source: walk the new tree with the new keys,
        // decrypt each file to a hash (full GCM auth), and confirm every original path reappears with the
        // same type, size, and plaintext SHA-256 the transform captured. Also confirms the new tree holds
        // no unexplained children. Throws on any missing, extra, or mismatched entry.
        private static void VerifyRekeyTree(
            string newWorkingRoot, CryptKeys newKeys, Dictionary<string, RekeyEntry> expected)
        {
            string newRoot = Path.GetFullPath(newWorkingRoot);

            string dbPath = Path.Combine(newRoot, "mango.db");
            if (!File.Exists(dbPath))
                throw new InvalidDataException($"Missing mango.db in working tree: {dbPath}");
            _ = SealDb.Load(dbPath);

            var seen = new HashSet<string>(StringComparer.Ordinal);
            int directoryCount = 0, fileCount = 0;

            var queue = new Queue<(string Dir, string RelTok, string OrigRel)>();
            queue.Enqueue((newRoot, "", ""));

            while (queue.Count > 0)
            {
                var cur = queue.Dequeue();
                directoryCount++;

                string mapPath = Path.Combine(cur.Dir, MAP_FILENAME);
                if (!File.Exists(mapPath))
                    throw new InvalidDataException($"Missing .mango.map: {mapPath}");

                List<NameMapEntry> entries = LoadMapReadOnly(mapPath, cur.RelTok, newKeys);

                if (entries.GroupBy(e => e.Token, StringComparer.OrdinalIgnoreCase).Any(g => g.Count() != 1))
                    throw new InvalidDataException($"Duplicate token in map: {mapPath}");

                foreach (NameMapEntry e in entries)
                {
                    string origChildRel = string.IsNullOrEmpty(cur.OrigRel)
                        ? e.Original : cur.OrigRel + "/" + e.Original;

                    if (!expected.TryGetValue(origChildRel, out RekeyEntry exp))
                        throw new InvalidDataException(
                            $"Rekey produced an entry not in the source catalog: {origChildRel}");
                    if (exp.IsDir != e.IsDir)
                        throw new InvalidDataException($"Rekey entry type mismatch: {origChildRel}");
                    seen.Add(origChildRel);

                    if (e.IsDir)
                    {
                        string child = Path.Combine(cur.Dir, e.Token);
                        if (!Directory.Exists(child))
                            throw new DirectoryNotFoundException($"Re-encrypted directory missing: {child}");

                        string childRelTok = string.IsNullOrEmpty(cur.RelTok)
                            ? e.Token : cur.RelTok + "/" + e.Token;
                        queue.Enqueue((child, childRelTok, origChildRel));
                    }
                    else
                    {
                        string enc = Path.Combine(cur.Dir, e.Token);
                        if (!File.Exists(enc))
                            throw new FileNotFoundException($"Re-encrypted file missing: {enc}");

                        string relTokFile = string.IsNullOrEmpty(cur.RelTok)
                            ? e.Token : cur.RelTok + "/" + e.Token;

                        byte[] sha = HashDecryptedFile(enc, relTokFile, newKeys, out ulong size);
                        if (size != exp.Size || exp.Sha == null ||
                            !CryptographicOperations.FixedTimeEquals(sha, exp.Sha))
                        {
                            throw new InvalidDataException(
                                $"Re-encrypted file does not match the original plaintext: {origChildRel}");
                        }
                        fileCount++;
                    }
                }

                // No unexplained children in the freshly-built tree.
                int onDiskFiles = Directory.EnumerateFiles(cur.Dir).Count(p =>
                {
                    string n = Path.GetFileName(p);
                    if (n.Equals(MAP_FILENAME, StringComparison.OrdinalIgnoreCase)) return false;
                    if (PathsEqual(cur.Dir, newRoot) && n.Equals("mango.db", StringComparison.OrdinalIgnoreCase))
                        return false;
                    return true;
                });
                if (onDiskFiles != entries.Count(e => !e.IsDir))
                    throw new InvalidDataException($"Unexpected file count in re-encrypted directory: {cur.Dir}");
                if (Directory.EnumerateDirectories(cur.Dir).Count() != entries.Count(e => e.IsDir))
                    throw new InvalidDataException($"Unexpected directory count in re-encrypted directory: {cur.Dir}");
            }

            if (seen.Count != expected.Count)
            {
                string missing = expected.Keys.FirstOrDefault(k => !seen.Contains(k)) ?? "(unknown)";
                throw new InvalidDataException($"Rekey dropped a catalog entry: {missing}");
            }

            Console.WriteLine();
            Console.WriteLine(
                $"[MangoSeal] Verification successful: {directoryCount} directories, {fileCount} files.");
        }

        // ────────────────────────────────────────────────────────────────────────
        // peek  (read-only: list / search ORIGINAL names across one or more sealed
        //        trees; decrypts names only, never file contents, never writes)
        // ────────────────────────────────────────────────────────────────────────
        private static int RunPeek(string target, string password, string? find, bool flat)
        {
            List<string> trees = ResolvePeekTargets(target);
            if (trees.Count == 0)
            {
                Console.Error.WriteLine($"No sealed tree found at: {target}");
                return 2;
            }

            var built = BuildNameForest(trees, password, out int ec);
            if (built == null) return ec;

            if (find != null)
                return flat ? RenderPeekFindFlat(built, find)
                            : RenderPeekFind(built, find);

            if (flat)
                RenderPeekFlat(built);
            else
                RenderPeekTree(built);

            return 0;
        }

        // Derive keys per tree and read each tree's names into memory (read-only; keys are zeroed
        // immediately after each tree is read). Returns null on failure, with exitCode set and the
        // reason already printed: 2 = unreadable mango.db, 4 = wrong password.
        private static List<(string Name, PeekNode Root)>? BuildNameForest(
            List<string> trees, string password, out int exitCode)
        {
            var built = new List<(string Name, PeekNode Root)>();

            foreach (string tree in trees)
            {
                string dbPath = Path.Combine(tree, "mango.db");

                SealDb db;
                try { db = SealDb.Load(dbPath); }
                catch (Exception ex)
                {
                    Console.Error.WriteLine($"Cannot read {dbPath}: {ex.Message}");
                    exitCode = 2;
                    return null;
                }

                byte[] master = DeriveMaster(password, db.Salt, db.TimeCost, db.MemoryCostKiB, db.Lanes, 32);
                using var hmac = new HMACSHA256(master);
                byte[] nameKey = hmac.ComputeHash(Concat(NAME_KEY_LABEL, db.Tweak));
                byte[] fileKey = hmac.ComputeHash(FILE_KEY_LABEL);
                var keys = new CryptKeys(master, nameKey, fileKey);

                try
                {
                    PeekNode root = ReadSealedTree(tree, Path.GetFileName(tree), keys);
                    built.Add((Path.GetFileName(tree), root));
                }
                catch (CryptographicException)
                {
                    Console.Error.WriteLine();
                    Console.Error.WriteLine("[MangoSeal] Invalid password.");
                    exitCode = 4;
                    return null;
                }
                finally
                {
                    Array.Clear(master, 0, master.Length);
                    Array.Clear(nameKey, 0, nameKey.Length);
                    Array.Clear(fileKey, 0, fileKey.Length);
                }
            }

            exitCode = 0;
            return built;
        }

        private sealed class OpenTreeCtx
        {
            public string Name = "";
            public PeekNode Root = null!;
            public string SealedRoot = "";   // full path to the sealed tree root on disk
            public CryptKeys Keys;           // resident for the session; zeroed on exit
        }

        // Interactive, read-only workbench over one or more sealed trees. Names are read into memory
        // once, and each tree's keys are derived once and kept resident for the session so 'test'
        // can verify file contents without re-prompting (all keys are zeroed when the session ends).
        // Nothing is ever written to disk - 'test' decrypts only to check, discarding the plaintext.
        private static int RunOpen(string target, string password)
        {
            List<string> trees = ResolvePeekTargets(target);
            if (trees.Count == 0)
            {
                Console.Error.WriteLine($"No sealed tree found at: {target}");
                return 2;
            }

            var forest = BuildOpenForest(trees, password, out int ec);
            if (forest == null) return ec;

            try
            {
                // One tree: start inside it, so "/" is the tree's own top and "ls" shows its contents.
                // Several trees: a synthetic root holds them as top-level folders, so "/" lists the trees
                // and "cd /Photos" enters one.
                PeekNode root;
                if (forest.Count == 1)
                {
                    root = forest[0].Root;
                }
                else
                {
                    root = new PeekNode { Name = "", IsDir = true };
                    foreach (var c in forest) root.Children.Add(c.Root);
                }

                int dirTotal = forest.Sum(c => CountNodes(c.Root, countDirs: true)) - forest.Count;
                int fileTotal = forest.Sum(c => CountNodes(c.Root, countDirs: false));
                Console.WriteLine(
                    $"[MangoSeal] Opened {forest.Count} sealed tree(s), {dirTotal} folder(s), {fileTotal} file(s) — read-only.");
                Console.WriteLine("Nothing is written to disk. Type 'help' for commands, 'quit' to exit.");

                var cwd = new List<PeekNode> { root };   // path from root to the current folder

                while (true)
                {
                    Console.Write($"mango:{PathOf(cwd)}> ");
                    string? line = Console.ReadLine();
                    if (line == null) { Console.WriteLine(); break; }   // EOF / Ctrl-Z

                    line = line.Trim();
                    if (line.Length == 0) continue;

                    int sp = line.IndexOf(' ');
                    string cmd = (sp < 0 ? line : line.Substring(0, sp)).ToLowerInvariant();
                    string arg = sp < 0 ? "" : line.Substring(sp + 1).Trim();

                    switch (cmd)
                    {
                        case "quit":
                        case "exit":
                        case "q":
                            return 0;

                        case "help":
                        case "?":
                            PrintOpenHelp();
                            break;

                        case "pwd":
                            Console.WriteLine(PathOf(cwd));
                            break;

                        case "ls":
                        case "dir":
                            OpenLs(root, cwd, arg);
                            break;

                        case "cd":
                            OpenCd(root, cwd, arg);
                            break;

                        case "tree":
                            OpenTree(root, cwd, arg);
                            break;

                        case "find":
                            OpenFind(cwd[^1], arg);
                            break;

                        case "test":
                        {
                            // test [path] [--quick] - keep spaces in folder names intact.
                            bool q = false;
                            string targ = arg;
                            if (targ == "--quick") { q = true; targ = ""; }
                            else if (targ.EndsWith(" --quick")) { q = true; targ = targ[..^8].Trim(); }
                            else if (targ.StartsWith("--quick ")) { q = true; targ = targ[8..].Trim(); }
                            OpenTest(forest, root, cwd, targ, q);
                            break;
                        }

                        default:
                            Console.WriteLine($"Unknown command '{cmd}'. Type 'help'.");
                            break;
                    }
                }

                return 0;
            }
            finally
            {
                foreach (var c in forest) ZeroKeys(c.Keys);
            }
        }

        // Verify file contents from inside the open session, writing nothing. Scope: no arg = the
        // current folder's subtree; a path resolves like cd (a subfolder, or the whole tree via "/");
        // at the multi-tree synthetic root, every tree. Each file is checked with its owning tree's
        // resident keys. --quick does the cheap structural check instead of the full AES-GCM pass.
        private static void OpenTest(List<OpenTreeCtx> forest, PeekNode root, List<PeekNode> cwd, string arg, bool quick)
        {
            var resolved = ResolveDir(root, cwd, arg);
            if (resolved == null) return;   // ResolveDir already printed the reason

            // Build (owning tree, files) groups. Only the multi-tree synthetic root spans trees.
            var groups = new List<(OpenTreeCtx Ctx, List<(string OrigRel, string RelTok)> Files)>();
            if (forest.Count > 1 && resolved.Count == 1)
            {
                foreach (var c in forest)
                {
                    var fs = new List<(string OrigRel, string RelTok)>();
                    CollectExtractFiles(c.Root, "", fs);
                    groups.Add((c, fs));
                }
            }
            else
            {
                OpenTreeCtx owner = forest.Count == 1
                    ? forest[0]
                    : forest.First(c => ReferenceEquals(c.Root, resolved[1]));
                var fs = new List<(string OrigRel, string RelTok)>();
                CollectExtractFiles(resolved[^1], "", fs);
                groups.Add((owner, fs));
            }

            int ok = 0, failed = 0, total = 0;
            foreach (var (ctx, files) in groups)
            {
                foreach (var f in files)
                {
                    total++;
                    string srcCipher = Path.Combine(ctx.SealedRoot, f.RelTok.Replace('/', Path.DirectorySeparatorChar));
                    var (good, reason) = VerifyFile(srcCipher, f.RelTok, ctx.Keys, quick);
                    if (good) ok++;
                    else { failed++; Console.WriteLine($"  FAIL  {f.OrigRel} - {reason}"); }
                }
            }

            string scope = PathOf(resolved);
            if (total == 0)
            {
                Console.WriteLine($"  No files to test under {scope}.");
                return;
            }
            string verbWord = quick ? "Checked" : "Tested";
            Console.WriteLine($"  {verbWord} {total} file(s) under {scope}: {ok} ok, {failed} failed.");
        }

        // Like BuildNameForest, but KEEPS each tree's keys resident (with its on-disk root path) so
        // the 'test' command can verify contents without re-prompting. The caller MUST zero every
        // returned ctx.Keys when the session ends. Returns null on failure (exitCode set, reason
        // printed); any keys derived before the failure are zeroed before returning.
        private static List<OpenTreeCtx>? BuildOpenForest(List<string> trees, string password, out int exitCode)
        {
            var built = new List<OpenTreeCtx>();

            foreach (string tree in trees)
            {
                string dbPath = Path.Combine(tree, "mango.db");

                SealDb db;
                try { db = SealDb.Load(dbPath); }
                catch (Exception ex)
                {
                    Console.Error.WriteLine($"Cannot read {dbPath}: {ex.Message}");
                    exitCode = 2;
                    foreach (var c in built) ZeroKeys(c.Keys);
                    return null;
                }

                byte[] master = DeriveMaster(password, db.Salt, db.TimeCost, db.MemoryCostKiB, db.Lanes, 32);
                using var hmac = new HMACSHA256(master);
                byte[] nameKey = hmac.ComputeHash(Concat(NAME_KEY_LABEL, db.Tweak));
                byte[] fileKey = hmac.ComputeHash(FILE_KEY_LABEL);
                var keys = new CryptKeys(master, nameKey, fileKey);

                try
                {
                    PeekNode root = ReadSealedTree(tree, Path.GetFileName(tree), keys);
                    built.Add(new OpenTreeCtx
                    {
                        Name = Path.GetFileName(tree),
                        Root = root,
                        SealedRoot = tree,
                        Keys = keys
                    });
                }
                catch (CryptographicException)
                {
                    Array.Clear(master, 0, master.Length);
                    Array.Clear(nameKey, 0, nameKey.Length);
                    Array.Clear(fileKey, 0, fileKey.Length);
                    Console.Error.WriteLine();
                    Console.Error.WriteLine("[MangoSeal] Invalid password.");
                    exitCode = 4;
                    foreach (var c in built) ZeroKeys(c.Keys);
                    return null;
                }
            }

            exitCode = 0;
            return built;
        }

        private static void ZeroKeys(CryptKeys k)
        {
            Array.Clear(k.Master, 0, k.Master.Length);
            Array.Clear(k.NameKey, 0, k.NameKey.Length);
            Array.Clear(k.FileKey, 0, k.FileKey.Length);
        }

        private static void PrintOpenHelp()
        {
            Console.WriteLine("Commands (read-only; nothing is written to disk):");
            Console.WriteLine("  ls [path]       list the current folder (or a subfolder)");
            Console.WriteLine("  cd <path>       change folder  (.. = up, / = root, segments split on /)");
            Console.WriteLine("  pwd             show the current path");
            Console.WriteLine("  tree [path]     print the folder as a tree");
            Console.WriteLine("  find <text>     search names under the current folder (case-insensitive)");
            Console.WriteLine("  test [path]     verify file contents under here (or a subfolder / '/' for all);");
            Console.WriteLine("                  add --quick for the fast structural check");
            Console.WriteLine("  help            show this help");
            Console.WriteLine("  quit            leave (also: exit, q, or Ctrl-Z then Enter)");
        }

        // "/" at the root, otherwise "/Photos/BBQ at Mikes".
        private static string PathOf(List<PeekNode> path) =>
            path.Count <= 1 ? "/" : "/" + string.Join("/", path.Skip(1).Select(n => n.Name));

        // Resolve a path argument to a folder, relative to cwd or absolute ("/..."). On success returns
        // the new path-from-root; on failure prints the reason and returns null.
        private static List<PeekNode>? ResolveDir(PeekNode root, List<PeekNode> cwd, string arg)
        {
            var path = new List<PeekNode>(cwd);
            string a = arg.Trim();

            if (a.Length == 0)              // no argument = the current folder
                return path;
            if (a == "/" || a == "~")       // explicit root
                return new List<PeekNode> { root };

            if (a.StartsWith("/"))
            {
                path = new List<PeekNode> { root };
                a = a.TrimStart('/');
            }

            foreach (string segment in a.Split('/'))
            {
                string s = segment.Trim();
                if (s.Length == 0 || s == ".") continue;
                if (s == "..")
                {
                    if (path.Count > 1) path.RemoveAt(path.Count - 1);
                    continue;
                }

                PeekNode cur = path[^1];
                PeekNode? next = cur.Children.FirstOrDefault(
                    c => c.IsDir && string.Equals(c.Name, s, StringComparison.OrdinalIgnoreCase));
                if (next == null)
                {
                    bool isFile = cur.Children.Any(
                        c => !c.IsDir && string.Equals(c.Name, s, StringComparison.OrdinalIgnoreCase));
                    Console.WriteLine(isFile ? $"Not a folder: {s}" : $"No such folder: {s}");
                    return null;
                }
                path.Add(next);
            }

            return path;
        }

        private static void OpenCd(PeekNode root, List<PeekNode> cwd, string arg)
        {
            var resolved = ResolveDir(root, cwd, arg);
            if (resolved == null) return;
            cwd.Clear();
            cwd.AddRange(resolved);
        }

        private static void OpenLs(PeekNode root, List<PeekNode> cwd, string arg)
        {
            var resolved = ResolveDir(root, cwd, arg);
            if (resolved == null) return;
            PeekNode node = resolved[^1];

            if (node.Children.Count == 0)
            {
                Console.WriteLine("(empty)");
                return;
            }

            foreach (PeekNode c in node.Children)
                Console.WriteLine("  " + c.Name + (c.IsDir ? "/" : ""));

            int dirs = node.Children.Count(c => c.IsDir);
            int files = node.Children.Count - dirs;
            Console.WriteLine($"  {dirs} folder(s), {files} file(s)");
        }

        private static void OpenTree(PeekNode root, List<PeekNode> cwd, string arg)
        {
            var resolved = ResolveDir(root, cwd, arg);
            if (resolved == null) return;
            PeekNode node = resolved[^1];

            string label = PathOf(resolved);
            Console.WriteLine(label.EndsWith("/") ? label : label + "/");
            PrintPeekChildren(node.Children, "");
        }

        private static void OpenFind(PeekNode node, string arg)
        {
            if (arg.Length == 0)
            {
                Console.WriteLine("Usage: find <text>");
                return;
            }

            var matches = new List<string>();
            CollectPeekMatches(node, "", arg, matches);

            if (matches.Count == 0)
            {
                Console.WriteLine($"No name under here contains \"{arg}\".");
                return;
            }

            foreach (string m in matches)
                Console.WriteLine("  " + m);
            Console.WriteLine($"{matches.Count} match(es).");
        }

        private enum OverwriteMode { Ask, All, SkipAll }

        // ── extract ──────────────────────────────────────────────────────────────
        // Decrypt selected items out of ONE sealed tree to a destination OUTSIDE the vault.
        // Read-only on the vault (the source tree is never modified); not transactional - a
        // mid-run failure or cancel leaves whatever was already written, reported at the end.
        private static int RunExtract(string target, string dest, string password, List<string> only, bool force)
        {
            // Resolve to exactly one sealed tree.
            List<string> trees = ResolvePeekTargets(target);
            if (trees.Count == 0)
            {
                Console.Error.WriteLine($"No sealed tree found at: {target}");
                return 2;
            }
            if (trees.Count > 1)
            {
                Console.Error.WriteLine($"extract works on a single sealed tree; '{target}' matched {trees.Count}.");
                return 1;
            }
            string sealedRoot = trees[0];

            // Guard A (non-overridable): the destination must be outside the vault, so decrypted
            // plaintext can never land back inside the sealed tree.
            string destFull = Path.GetFullPath(dest).TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
            string rootFull = Path.GetFullPath(sealedRoot).TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
            if (string.Equals(destFull, rootFull, PathComparison) ||
                destFull.StartsWith(rootFull + Path.DirectorySeparatorChar, PathComparison))
            {
                Console.Error.WriteLine(
                    $"Refusing to extract into the sealed tree. Choose a destination outside: {sealedRoot}");
                return 1;
            }

            string dbPath = Path.Combine(sealedRoot, "mango.db");
            SealDb db;
            try { db = SealDb.Load(dbPath); }
            catch (Exception ex)
            {
                Console.Error.WriteLine($"Cannot read {dbPath}: {ex.Message}");
                return 2;
            }

            byte[] master = DeriveMaster(password, db.Salt, db.TimeCost, db.MemoryCostKiB, db.Lanes, 32);
            using var hmac = new HMACSHA256(master);
            byte[] nameKey = hmac.ComputeHash(Concat(NAME_KEY_LABEL, db.Tweak));
            byte[] fileKey = hmac.ComputeHash(FILE_KEY_LABEL);
            var keys = new CryptKeys(master, nameKey, fileKey);

            try
            {
                PeekNode root;
                try
                {
                    root = ReadSealedTree(sealedRoot, Path.GetFileName(sealedRoot), keys);
                }
                catch (CryptographicException)
                {
                    Console.Error.WriteLine();
                    Console.Error.WriteLine("[MangoSeal] Invalid password.");
                    return 4;
                }

                // Build the file list (original path from tree root, tokenized path on disk) AND the
                // directory list - so empty folders are reproduced too, exactly as unseal does and as
                // WinRAR/7-Zip/tar/zip do by default. A whole-tree extract takes every node; an --only
                // selection takes the files and dirs it names.
                bool wholeTree = only.Count == 0;
                var files = new List<(string OrigRel, string RelTok)>();
                var dirs = new List<string>();
                if (wholeTree)
                {
                    CollectExtractFiles(root, "", files);
                    CollectExtractDirs(root, "", dirs);
                }
                else
                {
                    foreach (string sel in only)
                    {
                        int beforeF = files.Count, beforeD = dirs.Count;
                        MatchSelection(root, sel, files);
                        MatchSelectionDirs(root, sel, dirs);
                        // A selector that matched an (even empty) folder has done something, so only
                        // warn when it matched NEITHER a file nor a directory.
                        if (files.Count == beforeF && dirs.Count == beforeD)
                            Console.Error.WriteLine($"No match for --only \"{sel}\".");
                    }
                }

                // De-duplicate overlapping selections by the on-disk token path (files) and by path (dirs).
                var seen = new HashSet<string>(StringComparer.Ordinal);
                var todo = files.Where(f => seen.Add(f.RelTok)).ToList();
                var todoDirs = dirs.Distinct(StringComparer.Ordinal).ToList();

                // A whole-tree extract always proceeds - even an empty vault yields an empty destination
                // tree, mirroring unseal. Only an --only selection that matched nothing at all is an error.
                if (!wholeTree && todo.Count == 0 && todoDirs.Count == 0)
                {
                    Console.Error.WriteLine("Nothing to extract.");
                    return 2;
                }

                string ToDest(string origRel) =>
                    Path.Combine(destFull, origRel.Replace('/', Path.DirectorySeparatorChar));

                // Non-interactive + collisions + no --force: fail before writing anything.
                if (!force && Console.IsInputRedirected)
                {
                    var clash = todo.FirstOrDefault(f => File.Exists(ToDest(f.OrigRel)));
                    if (clash.OrigRel != null)
                    {
                        Console.Error.WriteLine(
                            $"Destination already has \"{clash.OrigRel}\" (and possibly others). Re-run with --force to overwrite.");
                        return 1;
                    }
                }

                Directory.CreateDirectory(destFull);

                // Recreate the directory structure first (including empty folders). File writes create
                // their own parents too, but a folder with no files would otherwise be lost.
                foreach (string d in todoDirs)
                    Directory.CreateDirectory(ToDest(d));

                int extracted = 0, skipped = 0, failed = 0;
                OverwriteMode mode = force ? OverwriteMode.All : OverwriteMode.Ask;

                foreach (var f in todo)
                {
                    string srcCipher = Path.Combine(sealedRoot, f.RelTok.Replace('/', Path.DirectorySeparatorChar));
                    string dst = ToDest(f.OrigRel);

                    bool dstExisted = File.Exists(dst);
                    if (dstExisted)
                    {
                        bool overwrite;
                        if (mode == OverwriteMode.All) overwrite = true;
                        else if (mode == OverwriteMode.SkipAll) overwrite = false;
                        else
                        {
                            switch (AskOverwrite(f.OrigRel))
                            {
                                case 'a': mode = OverwriteMode.All; overwrite = true; break;
                                case 's': mode = OverwriteMode.SkipAll; overwrite = false; break;
                                case 'c':
                                    Console.WriteLine($"[MangoSeal] Cancelled. Extracted {extracted}, skipped {skipped}.");
                                    return 2;
                                case 'y': overwrite = true; break;
                                default: overwrite = false; break;   // 'n'
                            }
                        }

                        if (!overwrite) { skipped++; continue; }
                    }

                    // Decrypt to a temporary sibling first, then move it into place ONLY after the
                    // ciphertext has fully authenticated. A corrupt or tampered source can therefore
                    // never destroy an existing destination file, and a mid-stream failure can never
                    // leave a partial/zero-byte file at dst (the half-written temp is deleted instead).
                    // The temp gets its OWN short random basename in the destination directory - NOT one
                    // derived from dst's name - so (a) a long but valid destination name can never push
                    // the temp past the filesystem's name-length limit, and (b) the temp is unique and
                    // freshly created by DecryptFileTo's CreateNew, so we never touch an unrelated file
                    // the user may already have there, and clean up only the temp this extraction made.
                    string tmpDir = Path.GetDirectoryName(dst) ?? ".";
                    string tmp;
                    do { tmp = Path.Combine(tmpDir, Path.GetRandomFileName() + ".mstmp"); }
                    while (File.Exists(tmp) || Directory.Exists(tmp));
                    try
                    {
                        DecryptFileTo(srcCipher, tmp, f.RelTok, keys);

                        if (dstExisted)
                            File.Replace(tmp, dst, null);         // atomic swap; original survives a failure above
                        else
                            File.Move(tmp, dst);

                        extracted++;
                    }
                    catch (Exception ex)
                    {
                        Console.Error.WriteLine($"  ! {f.OrigRel}: {ex.Message}");
                        failed++;
                        try { if (File.Exists(tmp)) File.Delete(tmp); } catch { /* best effort cleanup */ }
                    }
                }

                Console.WriteLine(
                    $"[MangoSeal] Extracted {extracted} file(s) to {dest}" +
                    (skipped > 0 ? $", {skipped} skipped" : "") +
                    (failed > 0 ? $", {failed} failed" : "") + ".");
                return failed > 0 ? 2 : 0;
            }
            finally
            {
                Array.Clear(master, 0, master.Length);
                Array.Clear(nameKey, 0, nameKey.Length);
                Array.Clear(fileKey, 0, fileKey.Length);
            }
        }

        // ── test ───────────────────────────────────────────────────────────────────
        // Verify ONE sealed tree without extracting: prove every file's ciphertext authenticates
        // (full, the default) or that each file is structurally intact (--quick). Read-only on the
        // vault - nothing is written. 0 = all good, 2 = one or more files failed / nothing to test,
        // 4 = wrong password.
        private static int RunTest(string target, string password, bool quick)
        {
            List<string> trees = ResolvePeekTargets(target);
            if (trees.Count == 0)
            {
                Console.Error.WriteLine($"No sealed tree found at: {target}");
                return 2;
            }
            if (trees.Count > 1)
            {
                Console.Error.WriteLine($"test works on a single sealed tree; '{target}' matched {trees.Count}.");
                return 1;
            }
            string sealedRoot = trees[0];

            string dbPath = Path.Combine(sealedRoot, "mango.db");
            SealDb db;
            try { db = SealDb.Load(dbPath); }
            catch (Exception ex)
            {
                Console.Error.WriteLine($"Cannot read {dbPath}: {ex.Message}");
                return 2;
            }

            byte[] master = DeriveMaster(password, db.Salt, db.TimeCost, db.MemoryCostKiB, db.Lanes, 32);
            using var hmac = new HMACSHA256(master);
            byte[] nameKey = hmac.ComputeHash(Concat(NAME_KEY_LABEL, db.Tweak));
            byte[] fileKey = hmac.ComputeHash(FILE_KEY_LABEL);
            var keys = new CryptKeys(master, nameKey, fileKey);

            try
            {
                PeekNode root;
                try
                {
                    root = ReadSealedTree(sealedRoot, Path.GetFileName(sealedRoot), keys);
                }
                catch (CryptographicException)
                {
                    Console.Error.WriteLine();
                    Console.Error.WriteLine("[MangoSeal] Invalid password.");
                    return 4;
                }

                var files = new List<(string OrigRel, string RelTok)>();
                CollectExtractFiles(root, "", files);

                if (files.Count == 0)
                {
                    Console.WriteLine(
                        $"[MangoSeal] {Path.GetFileName(sealedRoot)}: names and structure verified; no files to test.");
                    return 0;
                }

                int ok = 0, failed = 0;
                foreach (var f in files)
                {
                    string srcCipher = Path.Combine(sealedRoot, f.RelTok.Replace('/', Path.DirectorySeparatorChar));
                    var (good, reason) = VerifyFile(srcCipher, f.RelTok, keys, quick);
                    if (good) ok++;
                    else { failed++; Console.Error.WriteLine($"  FAIL  {f.OrigRel} - {reason}"); }
                }

                string verbWord = quick ? "Checked" : "Tested";
                Console.WriteLine($"[MangoSeal] {verbWord} {files.Count} file(s): {ok} ok, {failed} failed.");
                return failed > 0 ? 2 : 0;
            }
            finally
            {
                Array.Clear(master, 0, master.Length);
                Array.Clear(nameKey, 0, nameKey.Length);
                Array.Clear(fileKey, 0, fileKey.Length);
            }
        }

        // Every file under `node`, with its original path from the tree root and its token path.
        private static void CollectExtractFiles(PeekNode node, string origPrefix, List<(string OrigRel, string RelTok)> files)
        {
            foreach (PeekNode c in node.Children)
            {
                string childOrig = origPrefix.Length == 0 ? c.Name : origPrefix + "/" + c.Name;
                if (c.IsDir) CollectExtractFiles(c, childOrig, files);
                else files.Add((childOrig, c.RelTokenPath));
            }
        }

        // Every directory under `node` (including empty ones), with its original path from the tree root.
        private static void CollectExtractDirs(PeekNode node, string origPrefix, List<string> dirs)
        {
            foreach (PeekNode c in node.Children)
            {
                if (!c.IsDir) continue;
                string childOrig = origPrefix.Length == 0 ? c.Name : origPrefix + "/" + c.Name;
                dirs.Add(childOrig);
                CollectExtractDirs(c, childOrig, dirs);
            }
        }

        // Match a selector (a /-split glob on original names, relative to the tree root) and collect
        // the files it names: a matched folder contributes its whole subtree, a matched file itself.
        private static void MatchSelection(PeekNode root, string selector, List<(string OrigRel, string RelTok)> files)
        {
            string[] pat = selector.Replace('\\', '/').Trim('/')
                .Split('/', StringSplitOptions.RemoveEmptyEntries);
            if (pat.Length == 0) { CollectExtractFiles(root, "", files); return; }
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
                    if (c.IsDir) CollectExtractFiles(c, childOrig, files);
                    else files.Add((childOrig, c.RelTokenPath));
                }
                else if (c.IsDir)
                {
                    MatchInto(c, childOrig, pat, depth + 1, files);
                }
            }
        }

        // Directory counterpart of MatchSelection: a matched folder contributes itself and every
        // sub-directory (so empty folders inside a selected folder are reproduced); a matched file
        // contributes nothing (its parents are created by the file write).
        private static void MatchSelectionDirs(PeekNode root, string selector, List<string> dirs)
        {
            string[] pat = selector.Replace('\\', '/').Trim('/')
                .Split('/', StringSplitOptions.RemoveEmptyEntries);
            if (pat.Length == 0) { CollectExtractDirs(root, "", dirs); return; }
            MatchIntoDirs(root, "", pat, 0, dirs);
        }

        private static void MatchIntoDirs(PeekNode node, string origPrefix, string[] pat, int depth, List<string> dirs)
        {
            foreach (PeekNode c in node.Children)
            {
                if (!GlobMatch(pat[depth], c.Name)) continue;
                string childOrig = origPrefix.Length == 0 ? c.Name : origPrefix + "/" + c.Name;

                if (depth == pat.Length - 1)
                {
                    if (c.IsDir) { dirs.Add(childOrig); CollectExtractDirs(c, childOrig, dirs); }
                }
                else if (c.IsDir)
                {
                    MatchIntoDirs(c, childOrig, pat, depth + 1, dirs);
                }
            }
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

        // Interactive overwrite prompt (only reached when stdin is a console). Returns y/n/a/s/c.
        private static char AskOverwrite(string name)
        {
            while (true)
            {
                Console.Write($"Overwrite '{name}'? [y]es/[n]o/[a]ll/[s]kip-all/[c]ancel: ");
                string? line = Console.ReadLine();
                if (line == null) return 'c';   // EOF -> cancel
                line = line.Trim().ToLowerInvariant();
                if (line.Length == 0) continue;
                char ch = line[0];
                if (ch == 'y' || ch == 'n' || ch == 'a' || ch == 's' || ch == 'c') return ch;
                Console.WriteLine("Please answer y, n, a, s, or c.");
            }
        }

        // A sealed tree root is a directory whose OWN root metadata forms a valid vault (a parseable
        // mango.db plus the paired .mango.map) - not merely any folder that contains a file named
        // mango.db. A damaged vault is not treated as sealed here; browse/extract would fail to read it.
        private static bool IsSealedTree(string dir) =>
            ClassifyVault(dir, Path.Combine(dir, "mango.db")) == VaultState.Sealed;

        // Resolve <target> to the set of sealed tree roots it names:
        //   - a glob (contains * or ?)          -> matching sealed subdirectories
        //   - a single sealed tree              -> itself
        //   - a parent of several sealed trees  -> its immediate sealed subdirectories
        private static List<string> ResolvePeekTargets(string target)
        {
            var result = new List<string>();

            if (target.IndexOfAny(new[] { '*', '?' }) >= 0)
            {
                string full = Path.GetFullPath(target);
                string parent = Path.GetDirectoryName(full) ?? ".";
                string pattern = Path.GetFileName(full);
                if (Directory.Exists(parent))
                    foreach (string d in Directory.GetDirectories(parent, pattern)
                                 .OrderBy(d => Path.GetFileName(d), NaturalComparer.Instance))
                        if (IsSealedTree(d))
                            result.Add(Path.GetFullPath(d));
                return result;
            }

            string t = Path.GetFullPath(target);
            if (!Directory.Exists(t))
                return result;

            if (IsSealedTree(t))
            {
                result.Add(t);
                return result;
            }

            foreach (string d in Directory.GetDirectories(t)
                         .OrderBy(d => Path.GetFileName(d), NaturalComparer.Instance))
                if (IsSealedTree(d))
                    result.Add(Path.GetFullPath(d));

            return result;
        }

        // ── batch (glob) seal / unseal / rekey ───────────────────────────────────────
        // A target containing * or ? is a glob: it names SEVERAL trees, not one. Only a glob
        // triggers the batch path - a plain directory name always means that one directory
        // (seal it / unseal it / rekey it), so a bare parent is never silently expanded for a
        // mutating verb. Multi-target requires an explicit '*'.
        private static bool TargetIsGlob(string target) => target.IndexOfAny(new[] { '*', '?' }) >= 0;

        // Expand a glob to the immediate subdirectories it matches, each classified for the verb:
        //   valid      - in the state the verb needs (seal: Plain; unseal/rekey: Sealed)
        //   wrongState - matched but already in the target state (reported, then skipped)
        //   damaged    - matched but a damaged vault (surfaced, then left for recovery)
        private static void ResolveMutationGlob(
            string target, VaultState requiredState,
            out List<string> valid, out List<string> wrongState, out List<string> damaged)
        {
            valid = new(); wrongState = new(); damaged = new();
            string full = Path.GetFullPath(target);
            string parent = Path.GetDirectoryName(full) ?? ".";
            string pattern = Path.GetFileName(full);
            if (!Directory.Exists(parent)) return;

            foreach (string d in Directory.GetDirectories(parent, pattern)
                         .OrderBy(x => Path.GetFileName(x), NaturalComparer.Instance))
            {
                string fd = Path.GetFullPath(d);
                VaultState st = ClassifyVault(fd, Path.Combine(fd, "mango.db"));
                if (st == requiredState) valid.Add(fd);
                else if (st == VaultState.Damaged) damaged.Add(fd);
                else wrongState.Add(fd);
            }
        }

        // Run seal/unseal/rekey over every tree a glob matches. Resolve, report skips, PREFLIGHT all
        // matches read-only (state + password + untracked + transaction availability), confirm, then
        // mutate - so a wrong password, wrong state, or lock aborts before anything on disk changes.
        private static int RunMutationBatch(string mode, CliOptions opts)
        {
            string verb = mode.ToLowerInvariant();
            bool isSeal = verb == "seal";
            VaultState required = isSeal ? VaultState.Plain : VaultState.Sealed;

            ResolveMutationGlob(opts.Dir, required, out var valid, out var wrongState, out var damaged);

            // Surface everything the glob matched but will NOT touch.
            foreach (string d in damaged)
                Console.Error.WriteLine($"  ! {Path.GetFileName(d)}: damaged vault - skipped (left for recovery).");
            foreach (string d in wrongState)
                Console.WriteLine($"  - {Path.GetFileName(d)}: already {(isSeal ? "sealed" : "unsealed")} - skipped.");

            if (valid.Count == 0)
            {
                Console.Error.WriteLine(
                    $"No {(isSeal ? "plain folders" : "sealed vaults")} matched '{opts.Dir}'.");
                return 2;
            }

            // ---- PREFLIGHT: validate every target read-only; nothing is written yet. ----
            foreach (string t in valid)
            {
                int pf = PreflightMutation(verb, t, opts);
                if (pf != 0)
                {
                    Console.Error.WriteLine($"Preflight failed on {Path.GetFileName(t)}; nothing was changed.");
                    return pf;
                }
            }

            // ---- confirm a multi-tree batch (a glob that matched exactly one acts like a single tree) ----
            if (valid.Count > 1)
            {
                Console.WriteLine($"About to {verb} {valid.Count} trees:");
                foreach (string t in valid) Console.WriteLine($"  {t}");
                if (!opts.Yes)
                {
                    if (Console.IsInputRedirected)
                    {
                        Console.Error.WriteLine(
                            $"Refusing to {verb} {valid.Count} trees without confirmation. Re-run with --yes.");
                        return 1;
                    }
                    Console.Write("Proceed? [y/N] ");
                    string? ans = Console.ReadLine();
                    string a = (ans ?? "").Trim().ToLowerInvariant();
                    if (a != "y" && a != "yes")
                    {
                        Console.WriteLine("Aborted.");
                        return 1;
                    }
                }
            }

            // ---- execute: each tree is its own atomic transaction (preflight removed the predictable
            //      failures, so a mid-batch stop can only be a real I/O error - earlier trees are already
            //      committed, the current one stays recoverable via its own .xxx-working/.xxx-original). ----
            int okCount = 0, failCount = 0;
            foreach (string t in valid)
            {
                Console.WriteLine();
                Console.WriteLine($"=== {verb}: {Path.GetFileName(t)} ===");
                int rc = ExecuteMutation(verb, t, opts);
                if (rc == 0) okCount++;
                else { failCount++; Console.Error.WriteLine($"  ! {Path.GetFileName(t)}: {verb} failed (exit {rc})."); }
            }

            int skipped = wrongState.Count + damaged.Count;
            Console.WriteLine();
            Console.WriteLine(
                $"[MangoSeal] {verb}: {okCount} ok, {failCount} failed" +
                (skipped > 0 ? $", {skipped} skipped" : "") + ".");
            return failCount > 0 ? 2 : 0;
        }

        // Read-only validation of one batch target before any mutation. Mirrors the checks the
        // single-tree Run* do, but done for EVERY target first so the batch fails fast and clean.
        private static int PreflightMutation(string verb, string t, CliOptions opts)
        {
            bool isSeal = verb == "seal";
            bool isUnseal = verb == "unseal";

            // Transaction siblings must be free. Preflight is strictly read-only: it does NOT run
            // interrupted-rekey recovery (which can move data) - a leftover .rekey-working /
            // .rekey-original sibling simply makes ValidateAvailable refuse this target cleanly, before
            // anything is written or the batch is confirmed. The single-tree rekey path repairs a genuine
            // interrupted commit when it actually runs.
            TransactionPaths tx = isSeal ? TransactionPaths.ForSeal(t)
                                : isUnseal ? TransactionPaths.ForUnseal(t)
                                : TransactionPaths.ForRekey(t);
            try { tx.ValidateAvailable(); }
            catch (Exception ex)
            {
                Console.Error.WriteLine($"{Path.GetFileName(t)}: cannot begin - {ex.Message}");
                return 2;
            }

            // seal has no existing vault/password to validate; state was already confirmed Plain.
            if (isSeal) return 0;

            // unseal/rekey: prove the (old) password works and no untracked entries exist - read-only.
            string dbPath = Path.Combine(t, "mango.db");
            SealDb db;
            try { db = SealDb.Load(dbPath); }
            catch (Exception ex)
            {
                Console.Error.WriteLine($"{Path.GetFileName(t)}: cannot read mango.db - {ex.Message}");
                return 2;
            }

            byte[] master = DeriveMaster(opts.Password!, db.Salt, db.TimeCost, db.MemoryCostKiB, db.Lanes, 32);
            byte[] nameKey, fileKey;
            using (var h = new HMACSHA256(master))
            {
                nameKey = h.ComputeHash(Concat(NAME_KEY_LABEL, db.Tweak));
                fileKey = h.ComputeHash(FILE_KEY_LABEL);
            }
            CryptKeys keys = new CryptKeys(master, nameKey, fileKey);
            try
            {
                try { LoadMapReadOnly(Path.Combine(t, MAP_FILENAME), "", keys); }
                catch (CryptographicException)
                {
                    Console.Error.WriteLine($"{Path.GetFileName(t)}: invalid password.");
                    return 4;
                }

                List<string> untracked = ScanSealedForUntracked(t, keys);
                if (untracked.Count > 0)
                {
                    Console.Error.WriteLine(
                        $"{Path.GetFileName(t)}: {untracked.Count} " +
                        (untracked.Count == 1 ? "entry is" : "entries are") +
                        " present but not in the catalog (added after sealing); refusing.");
                    foreach (string u in untracked.Take(10)) Console.Error.WriteLine($"    {u}");
                    return 2;
                }
                return 0;
            }
            finally
            {
                Array.Clear(master, 0, master.Length);
                Array.Clear(nameKey, 0, nameKey.Length);
                Array.Clear(fileKey, 0, fileKey.Length);
            }
        }

        // Carry out one already-preflighted batch target by delegating to the single-tree verb.
        private static int ExecuteMutation(string verb, string t, CliOptions opts)
        {
            string dbPath = Path.Combine(t, "mango.db");
            if (verb == "seal") return RunSeal(t, opts.Password!, dbPath, opts.Kdf, opts.Verify);
            if (verb == "unseal") return RunUnseal(t, opts.Password!, dbPath, opts.Verify);
            return RunRekey(
                t, opts.Password!, opts.NewPassword!, null,
                opts.KdfExplicit ? opts.Kdf : (KdfParams?)null, opts.Verify);
        }

        private static void RenderPeekTree(List<(string Name, PeekNode Root)> built)
        {
            foreach (var (name, root) in built)
            {
                Console.WriteLine(name + "/");
                PrintPeekChildren(root.Children, "");
                Console.WriteLine();
            }

            // Exclude the synthetic per-tree root nodes from the folder tally.
            int dirs = built.Sum(b => CountNodes(b.Root, countDirs: true)) - built.Count;
            int files = built.Sum(b => CountNodes(b.Root, countDirs: false));
            Console.WriteLine(
                $"[MangoSeal] {built.Count} tree(s), {dirs} folder(s), {files} file(s). " +
                "Names only; nothing was decrypted to disk.");
        }

        private static void PrintPeekChildren(List<PeekNode> children, string prefix)
        {
            for (int i = 0; i < children.Count; i++)
            {
                bool last = i == children.Count - 1;
                PeekNode c = children[i];
                Console.WriteLine(prefix + (last ? "└── " : "├── ") + c.Name + (c.IsDir ? "/" : ""));
                if (c.IsDir)
                    PrintPeekChildren(c.Children, prefix + (last ? "    " : "│   "));
            }
        }

        private static int CountNodes(PeekNode node, bool countDirs)
        {
            int n = node.IsDir == countDirs ? 1 : 0;
            foreach (PeekNode c in node.Children)
                n += CountNodes(c, countDirs);
            return n;
        }

        private static void RenderPeekFlat(List<(string Name, PeekNode Root)> built)
        {
            foreach (var (_, root) in built)
                foreach (string line in FlattenPeek(root, ""))
                    Console.WriteLine(line);
        }

        // Tree-rooted relative paths, e.g. "Photos/BBQ at Mikes/" (dirs get a trailing /).
        private static IEnumerable<string> FlattenPeek(PeekNode node, string prefix)
        {
            string here = prefix.Length == 0 ? node.Name : prefix + "/" + node.Name;
            if (node.IsDir)
            {
                if (prefix.Length != 0)          // do not emit the synthetic root as a bare line
                    yield return here + "/";
                foreach (PeekNode c in node.Children)
                    foreach (string s in FlattenPeek(c, here))
                        yield return s;
            }
            else
            {
                yield return here;
            }
        }

        private static int RenderPeekFind(List<(string Name, PeekNode Root)> built, string find)
        {
            Console.WriteLine(
                $"[MangoSeal] {built.Count} sealed tree(s). Searching names for \"{find}\" (case-insensitive)...");
            Console.WriteLine();

            int matchedTrees = 0;

            foreach (var (name, root) in built)
            {
                var matches = new List<string>();
                CollectPeekMatches(root, "", find, matches);

                if (matches.Count == 0)
                {
                    Console.WriteLine($"  {name}/   — no match");
                }
                else
                {
                    matchedTrees++;
                    Console.WriteLine($"  {name}/   — {matches.Count} match(es)");
                    foreach (string m in matches)
                        Console.WriteLine("       " + m);
                }
            }

            Console.WriteLine();
            Console.WriteLine($"[MangoSeal] Found \"{find}\" in {matchedTrees} of {built.Count} tree(s).");
            return 0;
        }

        // peek --find with --flat: just the matching tree-rooted paths, one per line, no banner or
        // summary, so the result pipes cleanly. Exit 0 whether or not anything matched (a search that
        // finds nothing is not an error - the empty output says so).
        private static int RenderPeekFindFlat(List<(string Name, PeekNode Root)> built, string find)
        {
            foreach (var (_, root) in built)
            {
                var matches = new List<string>();
                CollectPeekMatches(root, "", find, matches);
                foreach (string m in matches)
                    Console.WriteLine(m);
            }
            return 0;
        }

        private static void CollectPeekMatches(PeekNode node, string prefix, string find, List<string> matches)
        {
            string here = prefix.Length == 0 ? node.Name : prefix + "/" + node.Name;

            // The synthetic root (prefix empty) is the tree's own folder name; don't match it.
            if (prefix.Length != 0 &&
                node.Name.IndexOf(find, StringComparison.OrdinalIgnoreCase) >= 0)
            {
                matches.Add(here + (node.IsDir ? "/" : ""));
            }

            foreach (PeekNode c in node.Children)
                CollectPeekMatches(c, here, find, matches);
        }
    }
}
