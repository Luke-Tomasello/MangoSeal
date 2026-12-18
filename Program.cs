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
 *   3. Moves the original aside and promotes the completed working tree.
 *   4. Deletes the original tree only after a successful commit.
 *
 * At no point prior to commit is the original directory modified.
 *
 * This design intentionally performs additional work in exchange for
 * significantly greater resilience against interruptions, software
 * defects, filesystem errors, or unexpected environmental failures.
 *
 * Usage:
 *   mangoseal seal    <dir|glob> [--format 1|2]
 *   mangoseal unseal  <sealedTree|glob>
 *   mangoseal passwd  <sealedTree|glob> [--new-password "value"]
 *   mangoseal rekey   <sealedTree|glob> [--new-password "value"] [--upgrade]
 *   mangoseal peek    <dir|parent|glob> [--find "text"] [--flat]
 *   mangoseal open    <dir|parent|glob>
 *   mangoseal extract <sealedTree> --to <dest> [--only "path|glob"]... [--force]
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
 *   - mango.db records the password derivation parameters and, in v2, the wrapped master key.
 *     See Docs/wiki/File-Formats.md for the versioned layout.
 *
 * Notes / Decisions:
 *   - KDF: Argon2id (memory-hard), dkLen=32. Runs ONCE per seal/unseal (not per file/dir).
 *         Default (strong): timeCost=4, memory=64 MiB, lanes=2. `seal --strength`/--kdf-* raise it.
 *         mango.db stores kdfTag + the Argon2id cost params per archive, so unseal reproduces them
 *         automatically and a future KDF can be added as a new kdfTag without breaking old archives.
 *   - Keys: v1 derives the master from Argon2id. V2 unwraps the random master with that result.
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
                bool keyUpdate = mode.Equals("rekey", StringComparison.OrdinalIgnoreCase)
                    || mode.Equals("passwd", StringComparison.OrdinalIgnoreCase);
                if (TargetIsGlob(targetDir) &&
                    (keyUpdate || mode.Equals("seal", StringComparison.OrdinalIgnoreCase)
                     || mode.Equals("unseal", StringComparison.OrdinalIgnoreCase)))
                {
                    return RunMutationBatch(mode, opts);
                }

                // Run before the existence gate so a single-target rekey can recover an interrupted swap.
                if (keyUpdate)
                    return RunKeyUpdate(targetDir, opts);

                return RunConversion(mode, targetDir, opts);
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
  mangoseal seal    <dir|glob> [--format 1|2] [--strength balanced|strong|paranoid] [--no-verify] [--yes]
  mangoseal unseal  <sealedTree|glob> [--no-verify] [--yes]
  mangoseal passwd  <sealedTree|glob> [--new-password ""value""] [--strength ...] [--yes]
  mangoseal rekey   <sealedTree|glob> [--new-password ""value""] [--upgrade] [--strength ...] [--no-verify] [--yes]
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
  --format <1|2>      choose v2 (default) or v1 for use with older MangoSeal releases
  --strength <preset> Argon2id cost: balanced | strong (default) | paranoid
  --kdf-mem <MiB> / --kdf-time <passes> / --kdf-lanes <n>   raw Argon2id overrides
  --no-verify         skip the post-build verification pass (also valid on unseal, rekey)

passwd (fast password change for v2 vaults):
  Replace the password that unlocks the existing vault key. Only mango.db is replaced.

rekey (rotate the vault key with a full encrypted rewrite):
  --upgrade           upgrade a v1 vault to v2 during the verified rewrite
  Provide the current password again as the new password to keep it.

passwd and rekey:
  --new-password <v>  replacement password (required when input is redirected;
                      otherwise prompted twice). Give the current password as for unseal.
  --strength <preset> / --kdf-* : optionally change the Argon2id cost.

seal / unseal / passwd / rekey accept a glob (e.g. ""Vaults\*""):
  seal takes plain folders. Other forms take sealed vaults. Wrong-state and damaged
  matches are reported and skipped. The batch is validated before it writes anything.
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
            public string? NewPassword;
            public int SealFormat = 2;
            public bool UpgradeLegacy;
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

            int? sealFormat = null;
            bool upgradeLegacy = false;

            // KDF overrides for seal, passwd and rekey.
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
                        case "--format":
                            sealFormat = ParsePositiveInt(NeedValue(), "--format");
                            if (sealFormat is not (1 or 2))
                                throw new InvalidDataException("--format must be 1 or 2.");
                            break;
                        case "--upgrade": NoValue(); upgradeLegacy = true; break;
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
                kdf = new KdfParams(kdfTime ?? kdf.TimeCost, checked(memMiB * 1024), kdfLanes ?? kdf.Lanes);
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
            bool isKeyUpdate = mode.Equals("rekey", StringComparison.OrdinalIgnoreCase)
                || mode.Equals("passwd", StringComparison.OrdinalIgnoreCase);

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
            if (!isPeek && !isOpen && !isTest && !isKeyUpdate && !isExtract && !TargetIsGlob(dir))
                ValidateDirectoryExists(dir);

            // Password: --password, else piped stdin, else an interactive no-echo prompt. For peek the
            // prompt goes to stderr so a --flat stdout stays clean for piping.
            string password = passwordFromFlag ?? ReadPassword(isPeek);

            // Both key updates need a replacement password or a confirmed interactive
            // prompt. When input is redirected it must be the flag (the single stdin line was the old one).
            string? newPassword = null;
            if (isKeyUpdate)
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
                bool passwd = verb == "passwd";
                bool browse = peek || verb == "open" || test;   // read-only verbs (no KDF, no verify flag)

                if ((find != null || flat) && !peek)
                    throw new InvalidDataException("--find and --flat are only valid with 'peek'.");
                if ((force || only.Count > 0 || dst != null) && !extract)
                    throw new InvalidDataException("--to, --only and --force are only valid with 'extract'.");
                if (quick && !test)
                    throw new InvalidDataException("--quick is only valid with 'test'.");
                if (newPasswordFromFlag != null && !(rekey || passwd))
                    throw new InvalidDataException("--new-password is only valid with 'passwd' or 'rekey'.");
                if (sealFormat.HasValue && !seal)
                    throw new InvalidDataException("--format is only valid with 'seal'.");
                if (upgradeLegacy && !rekey)
                    throw new InvalidDataException("--upgrade is only valid with 'rekey'.");
                if (upgradeLegacy && !verify)
                    throw new InvalidDataException("--upgrade requires verification.");
                if (yes && !(seal || unseal || rekey || passwd))
                    throw new InvalidDataException("--yes / -y is only valid with seal, unseal, passwd, or rekey.");
                if (unseal && kdfSeen)
                    throw new InvalidDataException(
                        "--strength / --kdf-* are not valid with 'unseal'. unseal reproduces the KDF cost stored in the archive's mango.db.");
                if ((browse || extract) && kdfSeen)
                    throw new InvalidDataException($"--strength / --kdf-* are not valid with '{verb}'.");
                if ((browse || extract || passwd) && sawVerifyFlag)
                    throw new InvalidDataException($"--no-verify / --verify are not valid with '{verb}'.");

                return new CliOptions
                {
                    Mode = m,
                    Dir = d,
                    Dest = dst,
                    Password = pw,
                    NewPassword = newPw,
                    SealFormat = sealFormat ?? 2,
                    UpgradeLegacy = upgradeLegacy,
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
                !mode.Equals("passwd", StringComparison.OrdinalIgnoreCase) &&
                !mode.Equals("peek", StringComparison.OrdinalIgnoreCase) &&
                !mode.Equals("open", StringComparison.OrdinalIgnoreCase) &&
                !mode.Equals("extract", StringComparison.OrdinalIgnoreCase) &&
                !mode.Equals("test", StringComparison.OrdinalIgnoreCase))
            {
                throw new InvalidDataException(
                    $"Invalid mode '{mode}'. Expected 'seal', 'unseal', 'passwd', 'rekey', 'peek', 'open', 'extract', or 'test'.");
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

        // Fast password changes and full key rotation share the Core with the desktop app.
        private static int RunKeyUpdate(string targetDir, CliOptions opts)
        {
            try
            {
                KdfParams? newKdf = opts.KdfExplicit ? opts.Kdf : null;
                if (opts.Mode.Equals("passwd", StringComparison.OrdinalIgnoreCase))
                {
                    var result = VaultPasswords.ChangePassword(targetDir, opts.Password!, opts.NewPassword!, newKdf);
                    Console.WriteLine($"[MangoSeal] Password changed: {targetDir}");
                    if (result.RetainedBackup is string backup)
                        Console.Error.WriteLine($"[warn] Previous key record retained: {backup}");
                }
                else
                {
                    VaultRekey.RotateKey(targetDir, opts.Password!, opts.NewPassword!, newKdf, opts.Verify,
                        opts.UpgradeLegacy, recover: true, Console.Out, Console.Error);
                }
                return 0;
            }
            catch (VaultKeyException ex)
            {
                Console.Error.WriteLine(ex.Message);
                return ex.ExitCode;
            }
            catch (Exception ex)
            {
                Console.Error.WriteLine($"[MangoSeal] {opts.Mode} failed.");
                Console.Error.WriteLine(ex.Message);
                return 2;
            }
        }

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

            var sessions = new List<VaultSession>();
            try
            {
                if (!OpenForest(trees, password, sessions, out int ec))
                    return ec;

                if (find != null)
                    return flat ? RenderPeekFindFlat(sessions, find)
                                : RenderPeekFind(sessions, find);

                if (flat)
                    RenderPeekFlat(sessions);
                else
                    RenderPeekTree(sessions);

                return 0;
            }
            finally
            {
                foreach (var s in sessions) s.Dispose();
            }
        }

        // Open every tree into a VaultSession, appending to `sessions`. On failure, returns false with
        // exitCode set and the reason printed (2 = unreadable mango.db, 4 = wrong password); the caller
        // disposes whatever sessions were opened. The session keys stay resident until disposed so the
        // 'open' workbench can verify contents without re-prompting; peek disposes them straight away.
        private static bool OpenForest(
            List<string> trees, string password, List<VaultSession> sessions, out int exitCode)
        {
            foreach (string tree in trees)
            {
                try
                {
                    sessions.Add(VaultSession.Open(tree, password));
                }
                catch (VaultOpenException ex)
                {
                    if (ex.Error == VaultOpenError.WrongPassword)
                    {
                        Console.Error.WriteLine();
                        Console.Error.WriteLine("[MangoSeal] Invalid password.");
                        exitCode = 4;
                    }
                    else
                    {
                        Console.Error.WriteLine(ex.Message);
                        exitCode = 2;
                    }
                    return false;
                }
            }

            exitCode = 0;
            return true;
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

            var sessions = new List<VaultSession>();
            try
            {
                if (!OpenForest(trees, password, sessions, out int ec))
                    return ec;

                // One tree: start inside it, so "/" is the tree's own top and "ls" shows its contents.
                // Several trees: a synthetic root holds them as top-level folders, so "/" lists the trees
                // and "cd /Photos" enters one.
                PeekNode root;
                if (sessions.Count == 1)
                {
                    root = sessions[0].Root;
                }
                else
                {
                    root = new PeekNode("", isDir: true);
                    foreach (var s in sessions) root.AddChild(s.Root);
                }

                int dirTotal = sessions.Sum(s => CountNodes(s.Root, countDirs: true)) - sessions.Count;
                int fileTotal = sessions.Sum(s => CountNodes(s.Root, countDirs: false));
                Console.WriteLine(
                    $"[MangoSeal] Opened {sessions.Count} sealed tree(s), {dirTotal} folder(s), {fileTotal} file(s) — read-only.");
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
                            OpenTest(sessions, root, cwd, targ, q);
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
                foreach (var s in sessions) s.Dispose();
            }
        }

        // Verify file contents from inside the open session, writing nothing. Scope: no arg = the
        // current folder's subtree; a path resolves like cd (a subfolder, or the whole tree via "/");
        // at the multi-tree synthetic root, every tree. Each file is checked with its owning tree's
        // resident keys. --quick does the cheap structural check instead of the full AES-GCM pass.
        private static void OpenTest(List<VaultSession> sessions, PeekNode root, List<PeekNode> cwd, string arg, bool quick)
        {
            var resolved = ResolveDir(root, cwd, arg);
            if (resolved == null) return;   // ResolveDir already printed the reason

            int ok = 0, failed = 0, total = 0;
            var failures = new List<(string Path, string? Reason)>();
            var damaged = new List<string>();

            // Only the multi-tree synthetic root spans trees; otherwise one session owns the scope.
            if (sessions.Count > 1 && resolved.Count == 1)
            {
                foreach (var s in sessions)
                {
                    VerifyResult r = s.Verify(quick);   // the whole of this tree
                    ok += r.Ok; failed += r.Failed; total += r.Total;
                    failures.AddRange(r.Failures); damaged.AddRange(r.DamagedBranches);
                }
            }
            else
            {
                VaultSession owner = sessions.Count == 1
                    ? sessions[0]
                    : sessions.First(s => ReferenceEquals(s.Root, resolved[1]));
                VerifyResult r = owner.Verify(quick, resolved[^1]);
                ok = r.Ok; failed = r.Failed; total = r.Total;
                failures.AddRange(r.Failures); damaged.AddRange(r.DamagedBranches);
            }

            foreach (var (p, reason) in failures)
                Console.WriteLine($"  FAIL  {p} - {reason}");
            foreach (string b in damaged)
                Console.WriteLine($"  DAMAGED  {b} - sealed subfolder is missing its name catalog");

            string scope = PathOf(resolved);
            if (total == 0 && damaged.Count == 0)
            {
                Console.WriteLine($"  No files to test under {scope}.");
                return;
            }
            string verbWord = quick ? "Checked" : "Tested";
            Console.WriteLine(
                $"  {verbWord} {total} file(s) under {scope}: {ok} ok, {failed} failed" +
                (damaged.Count > 0 ? $", {damaged.Count} damaged branch(es)" : "") + ".");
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

            var matches = VaultSession.SearchNames(node, arg);

            if (matches.Count == 0)
            {
                Console.WriteLine($"No name under here contains \"{arg}\".");
                return;
            }

            foreach (string m in matches)
                Console.WriteLine("  " + m);
            Console.WriteLine($"{matches.Count} match(es).");
        }

        // ── extract ──────────────────────────────────────────────────────────────
        // Decrypt selected items out of ONE sealed tree to a destination OUTSIDE the vault. The
        // discovery / selection / decryption all live in VaultSession (MangoSeal.Core); this method
        // owns only the CLI concerns: target resolution, the overwrite prompt, output and exit codes.
        // Read-only on the vault (the source tree is never modified); not transactional - a mid-run
        // failure or cancel leaves whatever was already written, reported at the end.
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
            string destFull = Path.GetFullPath(dest).TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);

            // Guard A (non-overridable) runs BEFORE opening the vault: a destination at or inside the
            // sealed tree is a usage error (exit 1) whatever the password, so decrypted plaintext can
            // never land back inside the vault. (Checked here AND in Core, for every caller.)
            if (VaultSession.IsInsideVault(sealedRoot, destFull))
            {
                Console.Error.WriteLine(
                    $"Refusing to extract into the sealed tree. Choose a destination outside: {sealedRoot}");
                return 1;
            }

            VaultSession session;
            try { session = VaultSession.Open(sealedRoot, password); }
            catch (VaultOpenException ex)
            {
                if (ex.Error == VaultOpenError.WrongPassword)
                {
                    Console.Error.WriteLine();
                    Console.Error.WriteLine("[MangoSeal] Invalid password.");
                    return 4;
                }
                Console.Error.WriteLine(ex.Message);
                return 2;
            }

            try
            {
                // Resolve the selection - whole tree (no --only) or the files and dirs the selectors name,
                // empty folders included (as unseal and WinRAR/7-Zip/tar/zip do by default).
                ExtractPlan plan = session.ResolveSelection(only);
                foreach (string sel in plan.Unmatched)
                    Console.Error.WriteLine($"No match for --only \"{sel}\".");

                // Damaged subfolders in scope cannot be extracted; surface each so the extraction is
                // never silently reported as complete (they are not reproduced as empty folders).
                foreach (string b in plan.DamagedBranches)
                    Console.Error.WriteLine(
                        $"  ! {b}: sealed subfolder is missing its name catalog (damaged); skipped.");

                // A whole-tree extract always proceeds - even an empty vault yields an empty destination
                // tree, mirroring unseal. An --only selection that matched nothing at all (and no damaged
                // branch) is an error; a selection that matched only damaged branches is reported below.
                if (!plan.WholeTree && plan.IsEmpty && plan.DamagedBranches.Count == 0)
                {
                    Console.Error.WriteLine("Nothing to extract.");
                    return 2;
                }

                string ToDest(string origRel) =>
                    Path.Combine(destFull, origRel.Replace('/', Path.DirectorySeparatorChar));

                // Non-interactive + collisions + no --force: fail before writing anything.
                if (!force && Console.IsInputRedirected)
                {
                    string? clash = plan.Files.FirstOrDefault(o => File.Exists(ToDest(o)));
                    if (clash != null)
                    {
                        Console.Error.WriteLine(
                            $"Destination already has \"{clash}\" (and possibly others). Re-run with --force to overwrite.");
                        return 1;
                    }
                }

                ExtractResult r = session.Extract(
                    plan, destFull, force,
                    onConflict: name => AskOverwrite(name) switch
                    {
                        'a' => OverwriteChoice.All,
                        's' => OverwriteChoice.SkipAll,
                        'c' => OverwriteChoice.Cancel,
                        'y' => OverwriteChoice.Yes,
                        _ => OverwriteChoice.No,
                    });

                foreach (var (p, msg) in r.Errors)
                    Console.Error.WriteLine($"  ! {p}: {msg}");

                if (r.Cancelled)
                {
                    Console.WriteLine($"[MangoSeal] Cancelled. Extracted {r.Extracted}, skipped {r.Skipped}.");
                    return 2;
                }

                Console.WriteLine(
                    $"[MangoSeal] Extracted {r.Extracted} file(s) to {dest}" +
                    (r.Skipped > 0 ? $", {r.Skipped} skipped" : "") +
                    (r.Failed > 0 ? $", {r.Failed} failed" : "") +
                    (plan.DamagedBranches.Count > 0 ? $", {plan.DamagedBranches.Count} damaged branch(es) skipped" : "") + ".");
                // A damaged branch means the extraction is incomplete, so exit non-zero even when every
                // readable file came out cleanly.
                return (r.Failed > 0 || plan.DamagedBranches.Count > 0) ? 2 : 0;
            }
            finally
            {
                session.Dispose();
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

            VaultSession session;
            try { session = VaultSession.Open(sealedRoot, password); }
            catch (VaultOpenException ex)
            {
                if (ex.Error == VaultOpenError.WrongPassword)
                {
                    Console.Error.WriteLine();
                    Console.Error.WriteLine("[MangoSeal] Invalid password.");
                    return 4;
                }
                Console.Error.WriteLine(ex.Message);
                return 2;
            }

            try
            {
                VerifyResult r = session.Verify(quick);   // the whole tree

                if (r.Total == 0 && r.DamagedBranches.Count == 0)
                {
                    Console.WriteLine(
                        $"[MangoSeal] {session.Name}: names and structure verified; no files to test.");
                    return 0;
                }

                foreach (var (p, reason) in r.Failures)
                    Console.Error.WriteLine($"  FAIL  {p} - {reason}");
                foreach (string b in r.DamagedBranches)
                    Console.Error.WriteLine($"  DAMAGED  {b} - sealed subfolder is missing its name catalog");

                string verbWord = quick ? "Checked" : "Tested";
                Console.WriteLine(
                    $"[MangoSeal] {verbWord} {r.Total} file(s): {r.Ok} ok, {r.Failed} failed" +
                    (r.DamagedBranches.Count > 0 ? $", {r.DamagedBranches.Count} damaged branch(es)" : "") + ".");
                return (r.Failed > 0 || r.DamagedBranches.Count > 0) ? 2 : 0;
            }
            finally
            {
                session.Dispose();
            }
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

        // Resolve <target> to the set of sealed tree roots it names:
        //   - a glob (contains * or ?)          -> matching sealed subdirectories
        //   - a single sealed tree              -> itself
        //   - a parent of several sealed trees  -> its immediate sealed subdirectories
        private static List<string> ResolvePeekTargets(string target)
        {
            if (TargetIsGlob(target))
                return VaultSession.MatchVaultFolders(target).ToList();

            var result = new List<string>();
            string t = Path.GetFullPath(target);
            if (!Directory.Exists(t))
                return result;

            if (VaultSession.IsSealedVault(t))
            {
                result.Add(t);
                return result;
            }

            foreach (string d in Directory.GetDirectories(t)
                         .OrderBy(d => Path.GetFileName(d), NaturalComparer.Instance))
                if (VaultSession.IsSealedVault(d))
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
        private static int PreflightMutation(string verb, string target, CliOptions opts)
        {
            try
            {
                switch (verb)
                {
                    case "seal": VaultLifecycle.ValidateSealTarget(target); break;
                    case "unseal": VaultLifecycle.ValidateUnsealTarget(target, opts.Password!); break;
                    case "passwd": VaultPasswords.ValidateTarget(target, opts.Password!); break;
                    case "rekey": VaultRekey.ValidateTarget(target, opts.Password!); break;
                }
                return 0;
            }
            catch (VaultKeyException ex)
            {
                Console.Error.WriteLine($"{Path.GetFileName(target)}: {ex.Message}");
                return ex.ExitCode;
            }
            catch (Exception ex)
            {
                Console.Error.WriteLine($"{Path.GetFileName(target)}: cannot begin - {ex.Message}");
                return 2;
            }
        }

        private static int ExecuteMutation(string verb, string target, CliOptions opts) =>
            verb is "seal" or "unseal" ? RunConversion(verb, target, opts) : RunKeyUpdate(target, opts);

        private static int RunConversion(string verb, string target, CliOptions opts)
        {
            try
            {
                if (verb.Equals("seal", StringComparison.OrdinalIgnoreCase))
                {
                    VaultLifecycle.Seal(target, opts.Password!, opts.Kdf, opts.Verify, opts.SealFormat != 1,
                        Console.Out, Console.Error);
                }
                else
                {
                    VaultLifecycle.Unseal(target, opts.Password!, opts.Verify, Console.Out, Console.Error);
                }
                return 0;
            }
            catch (VaultKeyException ex)
            {
                TextWriter writer = ex.ExitCode == 3 ? Console.Out : Console.Error;
                writer.WriteLine(ex.Message);
                return ex.ExitCode;
            }
            catch (Exception ex)
            {
                Console.Error.WriteLine($"[MangoSeal] {verb} failed.");
                Console.Error.WriteLine(ex.Message);
                return 2;
            }
        }

        private static void RenderPeekTree(List<VaultSession> sessions)
        {
            foreach (var s in sessions)
            {
                Console.WriteLine(s.Name + "/");
                PrintPeekChildren(s.Root.Children, "");
                Console.WriteLine();
            }

            // Exclude the synthetic per-tree root nodes from the folder tally.
            int dirs = sessions.Sum(s => CountNodes(s.Root, countDirs: true)) - sessions.Count;
            int files = sessions.Sum(s => CountNodes(s.Root, countDirs: false));
            Console.WriteLine(
                $"[MangoSeal] {sessions.Count} tree(s), {dirs} folder(s), {files} file(s). " +
                "Names only; nothing was decrypted to disk.");
        }

        private static void PrintPeekChildren(IReadOnlyList<PeekNode> children, string prefix)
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

        private static void RenderPeekFlat(List<VaultSession> sessions)
        {
            foreach (var s in sessions)
                foreach (string line in FlattenPeek(s.Root, ""))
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

        private static int RenderPeekFind(List<VaultSession> sessions, string find)
        {
            Console.WriteLine(
                $"[MangoSeal] {sessions.Count} sealed tree(s). Searching names for \"{find}\" (case-insensitive)...");
            Console.WriteLine();

            int matchedTrees = 0;

            foreach (var s in sessions)
            {
                var matches = s.Find(find);

                if (matches.Count == 0)
                {
                    Console.WriteLine($"  {s.Name}/   — no match");
                }
                else
                {
                    matchedTrees++;
                    Console.WriteLine($"  {s.Name}/   — {matches.Count} match(es)");
                    foreach (string m in matches)
                        Console.WriteLine("       " + m);
                }
            }

            Console.WriteLine();
            Console.WriteLine($"[MangoSeal] Found \"{find}\" in {matchedTrees} of {sessions.Count} tree(s).");
            return 0;
        }

        // peek --find with --flat: just the matching tree-rooted paths, one per line, no banner or
        // summary, so the result pipes cleanly. Exit 0 whether or not anything matched (a search that
        // finds nothing is not an error - the empty output says so).
        private static int RenderPeekFindFlat(List<VaultSession> sessions, string find)
        {
            foreach (var s in sessions)
                foreach (string m in s.Find(find))
                    Console.WriteLine(m);
            return 0;
        }
    }
}
