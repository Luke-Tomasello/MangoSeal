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
 *   1) Create a text file named `mangoseal.info` (or pass --info <path>) with 3 lines:
 *        Line 1: mode       => "seal" or "unseal"
 *        Line 2: targetDir  => relative or absolute directory path
 *        Line 3: password   => the passphrase
 *
 *   2) Run:
 *        dotnet run --project MangoSeal  (or build and run mangoseal.exe)
 *        Optional CLI flags:
 *          --info <path>   : path to mangoseal.info (default: ./mangoseal.info)
 *          --db <path>     : path to mango.db   (default: <targetDir>/mango.db)
 *          --strength <s>  : seal KDF cost preset: balanced | strong (default) | paranoid
 *          --kdf-mem <MiB> / --kdf-time <passes> / --kdf-lanes <n> : raw Argon2id overrides (seal)
 *          --no-verify     : skip the post-build verification pass (seal & unseal). Faster (~half the
 *                            work: one crypto pass per file instead of two) but the committed tree is
 *                            not proven before replacing the original. Default is to verify.
 *          --dry-run       : walk and report, do not write (TODO: implement)
 *       (unseal ignores all KDF flags; it reproduces the cost stored in the archive's mango.db.)
 *
 * Expected input files:
 *   - `mangoseal.info`  : 3-line control file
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

using System.Buffers;
using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Serialization;
using Isopoh.Cryptography.Argon2;
using Isopoh.Cryptography.SecureArray;

namespace MangoSeal
{
    internal static class Program
    {
        // Password KDF: Argon2id (memory-hard). mango.db stores kdfTag + the Argon2 cost params per
        // archive, so unseal reproduces them with no flag and `seal --strength` can dial them up.
        private const byte KDF_ARGON2ID = 1;              // mango.db kdfTag; reader fails closed on anything else
        private const int ARGON_DEFAULT_TIME = 4;         // passes      (strong preset / default)
        private const int ARGON_DEFAULT_MEM_KIB = 65_536; // 64 MiB
        private const int ARGON_DEFAULT_LANES = 2;        // lanes = threads
        private static readonly byte[] NAME_KEY_LABEL = Encoding.UTF8.GetBytes("name-key");
        private static readonly byte[] FILE_KEY_LABEL = Encoding.UTF8.GetBytes("file-key");
        private const string DB_MAGIC = "MSDB";  // mango.db magic
        private const byte DB_VERSION = 1;
        private const string FILE_MAGIC = "MS01"; // per-file header magic
        private const string MAP_FILENAME = ".mango.map";
        private const byte FILE_FLAG_AAD = 0x01;  // include path token as AAD
        private const byte FILE_FLAG_KNOWN = FILE_FLAG_AAD;  // mask of defined flag bits; readers fail closed on anything else
        private const int CHUNK_SIZE = 1 << 20;             // 1 MiB plaintext per AEAD chunk
        private const int MAX_CHUNK_SIZE = 64 << 20;        // sanity cap when reading a header
        private const int TAG_SIZE = 16;                    // AES-GCM tag
        private const int HEADER_SIZE = 4 + 1 + 16 + 4 + 8; // magic|flags|fileSalt(16)|chunkSize(4)|origSize(8)
        private static readonly byte[] FILE_KDF_LABEL = Encoding.UTF8.GetBytes("MangoSeal:file:v1");
                                                  // Inside class Program { ... }

        // On-disk name-map contract. These JSON property names ARE the format: never rename or
        // re-case them, and do not switch the serializer to a casing policy that would. New fields
        // (timestamps, attributes, ...) may be ADDED later — System.Text.Json ignores unknown
        // members on read, so older builds tolerate them.
        private sealed class NameMapEntry
        {
            [JsonPropertyName("Token")] public string Token { get; set; } = "";
            [JsonPropertyName("Original")] public string Original { get; set; } = "";
            [JsonPropertyName("IsDir")] public bool IsDir { get; set; }
        }

        private static class NameMapManager
        {
            // Loads all .mango.map files under root, decrypting in-place if needed,
            // and returns a catalog: { parentFullPath -> List<NameMapEntry> }.
            public static Dictionary<string, List<NameMapEntry>> LoadAllMapsAndDecrypt(
                DirectoryInfo root,
                string rootFull,
                CryptKeys keys)
            {
                var catalog = new Dictionary<string, List<NameMapEntry>>(StringComparer.OrdinalIgnoreCase);

                foreach (var dir in WalkDirectoriesPreOrder(root))
                {
                    string mapPath = Path.Combine(dir.FullName, MAP_FILENAME);
                    if (!File.Exists(mapPath)) continue;

                    // Build AAD exactly as at MangoSeal
                    string relFromRoot = GetRelativePath(rootFull, dir.FullName);
                    string aad = string.IsNullOrEmpty(relFromRoot)
                        ? MAP_FILENAME
                        : relFromRoot.Replace(Path.DirectorySeparatorChar, '/') + "/" + MAP_FILENAME;

                    // Decrypt map in-place if it’s MangoSeal’d; if already plaintext, skip
                    if (IsSealFileLocal(mapPath))
                    {
                        try
                        {
                            DecryptFileInPlace(mapPath, aad, keys, out _);
                        }
                        catch (Exception ex)
                        {
                            Console.Error.WriteLine($"[warn] cannot decrypt map: {mapPath} ({ex.Message})");
                            continue; // leave this dir’s names tokenized if we can’t read it
                        }
                    }

                    try
                    {
                        // Your maps are JSON? If they’re binary, swap this read/parse accordingly.
                        string json = File.ReadAllText(mapPath, Encoding.UTF8);
                        var entries = System.Text.Json.JsonSerializer.Deserialize<List<NameMapEntry>>(json)
                                      ?? new List<NameMapEntry>();
                        catalog[dir.FullName] = entries;
                    }
                    catch (Exception ex)
                    {
                        Console.Error.WriteLine($"[warn] cannot read map JSON: {mapPath} ({ex.Message})");
                    }
                }
                // Local header probe to avoid double-decrypting already-plain files
                static bool IsSealFileLocal(string path)
                {
                    try
                    {
                        using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
                        Span<byte> magic = stackalloc byte[4];
                        if (fs.Read(magic) != 4) return false;
                        return Encoding.ASCII.GetString(magic) == FILE_MAGIC; // "MS01"
                    }
                    catch { return false; }
                }
                return catalog;
            }

            public static void SaveMapEncrypted(
                string parentFull,
                string relTokParent,
                CryptKeys keys,
                List<NameMapEntry> entries)
            {
                if (parentFull == null) throw new ArgumentNullException(nameof(parentFull));
                if (entries == null) throw new ArgumentNullException(nameof(entries));

                Directory.CreateDirectory(parentFull);
                string mapPath = Path.Combine(parentFull, MAP_FILENAME);

                // 1) Serialize the map (token -> original, isDir) as compact JSON
                var json = System.Text.Json.JsonSerializer.Serialize(entries);
                File.WriteAllText(mapPath, json, Encoding.UTF8);

                // 2) Encrypt the map in place with AAD = "<parentRel>/.mango.map" (or just ".mango.map" at root)
                string aad = string.IsNullOrEmpty(relTokParent)
                    ? MAP_FILENAME
                    : relTokParent.Replace(Path.DirectorySeparatorChar, '/') + "/" + MAP_FILENAME;

                EncryptFileInPlace(mapPath, aad, keys);
            }

        }

        public static int Main(string[] args)
        {
            try
            {
                var (mode, targetDir, password, infoPath, dbPath, kdf, verify) = ParseInputs(args);

                if (string.IsNullOrWhiteSpace(mode) ||
                    string.IsNullOrWhiteSpace(targetDir) ||
                    password == null)
                {
                    Console.Error.WriteLine(
                        "Invalid or missing mangoseal.info. Expected 2 or 3 lines: mode, targetDir[, password].");
                    return 1;
                }

                // Preserve the caller-supplied directory name for status messages.
                string displayTargetDir = targetDir;

                targetDir = Path.GetFullPath(targetDir);
                dbPath ??= Path.Combine(targetDir, "mango.db");

                bool looksSealed = LooksSealed(targetDir, dbPath);

                // Exit code 3 = requested state is already satisfied.
                if (mode.Equals("seal", StringComparison.OrdinalIgnoreCase) && looksSealed)
                {
                    Console.WriteLine(
                        $"{displayTargetDir}: already sealed; skipped.");
                    return 3;
                }

                if (mode.Equals("unseal", StringComparison.OrdinalIgnoreCase) && !looksSealed)
                {
                    Console.WriteLine(
                        $"{displayTargetDir}: already unsealed; skipped.");
                    return 3;
                }

                if (mode.Equals("seal", StringComparison.OrdinalIgnoreCase))
                {
                    return RunSeal(targetDir, password, dbPath, kdf, verify);
                }
                else if (mode.Equals("unseal", StringComparison.OrdinalIgnoreCase))
                {
                    return RunUnseal(targetDir, password, dbPath, verify);
                }
                else
                {
                    Console.Error.WriteLine(
                        $"Unknown mode '{mode}'. Expected 'seal' or 'unseal'.");
                    return 1;
                }
            }
            catch (Exception ex)
            {
                Console.Error.WriteLine($"Fatal: {ex.Message}");
                return 1;
            }
        }

        private static (string mode, string dir, string password, string infoPath, string? dbPath, KdfParams kdf, bool verify) ParseInputs(string[] args)
        {
            string infoPath = "mangoseal.info";
            string? dbPath = null;
            List<string> positional = new();

            // seal-only KDF knobs (ignored by unseal, which reads params from mango.db)
            string? strengthName = null;
            int? kdfMemMiB = null;
            int? kdfTime = null;
            int? kdfLanes = null;

            // verify-on-commit is the safe default; --no-verify skips the post-build verification pass.
            bool verify = true;

            for (int i = 0; i < args.Length; i++)
            {
                if (args[i] == "--info" && i + 1 < args.Length)
                {
                    infoPath = args[++i];
                    continue;
                }

                if (args[i] == "--db" && i + 1 < args.Length)
                {
                    dbPath = args[++i];
                    continue;
                }

                if (args[i] == "--strength" && i + 1 < args.Length)
                {
                    strengthName = args[++i];
                    continue;
                }

                if (args[i] == "--kdf-mem" && i + 1 < args.Length)
                {
                    kdfMemMiB = ParsePositiveInt(args[++i], "--kdf-mem");
                    continue;
                }

                if (args[i] == "--kdf-time" && i + 1 < args.Length)
                {
                    kdfTime = ParsePositiveInt(args[++i], "--kdf-time");
                    continue;
                }

                if (args[i] == "--kdf-lanes" && i + 1 < args.Length)
                {
                    kdfLanes = ParsePositiveInt(args[++i], "--kdf-lanes");
                    continue;
                }

                if (args[i] == "--no-verify") { verify = false; continue; }
                if (args[i] == "--verify") { verify = true; continue; }

                positional.Add(args[i]);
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

            string mode;
            string dir;
            string password;

            if (positional.Count > 0)
            {
                if (positional.Count < 2 || positional.Count > 3)
                    throw new InvalidDataException("Command line usage: mangoseal <seal|unseal> <targetDir> [password]");

                mode = positional[0].Trim();
                dir = positional[1].Trim();

                ValidateMode(mode);
                ValidateDirectoryExists(dir);

                if (positional.Count == 3)
                {
                    password = positional[2]; // preserve spaces if shell passed them quoted
                }
                else
                {
                    password = PromptForPasswordNoEcho("Enter password: ");
                    if (password.Length == 0)
                        throw new InvalidDataException("Empty password entered. Aborting.");
                }

                return (mode, dir, password, infoPath, dbPath, kdf, verify);
            }

            if (!File.Exists(infoPath))
                throw new FileNotFoundException($"Missing info file: {infoPath}");

            string[] lines = File.ReadAllLines(infoPath);

            if (lines.Length < 2)
                throw new InvalidDataException("mangoseal.info must have at least 2 lines: mode, targetDir[, password].");

            if (lines.Length > 3)
                throw new InvalidDataException("mangoseal.info has extra lines. Expected exactly 2 or 3 lines.");

            mode = lines[0].Trim();
            dir = lines[1].Trim();

            ValidateMode(mode);
            ValidateDirectoryExists(dir);

            if (lines.Length == 3)
            {
                password = lines[2]; // preserve intentional spaces
            }
            else
            {
                password = PromptForPasswordNoEcho("Enter password: ");
                if (password.Length == 0)
                    throw new InvalidDataException("Empty password entered. Aborting.");
            }

            return (mode, dir, password, infoPath, dbPath, kdf, verify);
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
                !mode.Equals("unseal", StringComparison.OrdinalIgnoreCase))
            {
                throw new InvalidDataException($"Invalid mode '{mode}'. Expected 'seal' or 'unseal'.");
            }
        }

        private static void ValidateDirectoryExists(string dir)
        {
            if (!Directory.Exists(dir))
                throw new DirectoryNotFoundException($"Target directory does not exist: {dir}");
        }

        private static string PromptForPasswordNoEcho(string prompt)
        {
            if (!Console.IsInputRedirected)
                Console.Write(prompt);

            var sb = new System.Text.StringBuilder();
            // ReadKey (intercept: true) prevents echo; paste works as a stream of keypresses
            while (true)
            {
                var keyInfo = Console.ReadKey(intercept: true);

                if (keyInfo.Key == ConsoleKey.Enter)
                {
                    if (!Console.IsInputRedirected) Console.WriteLine();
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
        private static bool LooksSealed(string targetDir, string dbPath)
        {
            if (File.Exists(dbPath))
                return true;

            if (Directory.EnumerateFiles(targetDir, ".mango.map", SearchOption.AllDirectories).Any())
                return true;

            foreach (var file in Directory.EnumerateFiles(targetDir, "*", SearchOption.AllDirectories))
            {
                if (Path.GetFileName(file).Equals("mango.db", StringComparison.OrdinalIgnoreCase))
                    continue;

                if (Path.GetFileName(file).Equals(".mango.map", StringComparison.OrdinalIgnoreCase))
                    continue;

                if (HasSealMagic(file))
                    return true;
            }

            return false;
        }

        private static bool HasSealMagic(string path)
        {
            try
            {
                using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
                Span<byte> magic = stackalloc byte[4];

                if (fs.Read(magic) != 4)
                    return false;

                return Encoding.ASCII.GetString(magic) == FILE_MAGIC;
            }
            catch
            {
                return false;
            }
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

                var sourceFiles = sourceInfo
                    .EnumerateFiles()
                    .Where(f =>
                        !f.Name.Equals("mango.db", StringComparison.OrdinalIgnoreCase) &&
                        !f.Name.Equals(MAP_FILENAME, StringComparison.OrdinalIgnoreCase))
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

                // Freeze the immediate source children before doing any work.
                var childDirs = source
                    .EnumerateDirectories()
                    .Where(d => !IsSymlink(d))
                    .ToList();

                var childFiles = source
                    .EnumerateFiles()
                    .Where(f =>
                        !f.Name.Equals("mango.db", StringComparison.OrdinalIgnoreCase) &&
                        !f.Name.Equals(MAP_FILENAME, StringComparison.OrdinalIgnoreCase))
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
        // File crypto
        // ────────────────────────────────────────────────────────────────────────
        private static void EncryptFileInPlace(string filePath, string relTokenPath, CryptKeys keys)
        {
            long plainLen = new FileInfo(filePath).Length;
            string tmp = filePath + ".tmp";

            // Scope the streams so they dispose BEFORE AtomicReplace.
            {
                using var inFs = new FileStream(filePath, FileMode.Open, FileAccess.Read, FileShare.Read);
                using var outFs = new FileStream(tmp, FileMode.Create, FileAccess.Write, FileShare.None);
                EncryptStream(inFs, outFs, plainLen, relTokenPath, keys);
                outFs.Flush(true);
            }

            AtomicReplace(tmp, filePath);
        }
        private static void EncryptFileTo(
            string sourcePath,
            string destinationPath,
            string relTokenPath,
            CryptKeys keys)
        {
            long plainLen = new FileInfo(sourcePath).Length;

            string? destDir = Path.GetDirectoryName(destinationPath);
            if (!string.IsNullOrEmpty(destDir))
                Directory.CreateDirectory(destDir);

            using var inFs = new FileStream(
                sourcePath, FileMode.Open, FileAccess.Read, FileShare.Read);

            using var outFs = new FileStream(
                destinationPath, FileMode.CreateNew, FileAccess.Write, FileShare.None);

            EncryptStream(inFs, outFs, plainLen, relTokenPath, keys);

            // Failsafe: make sure the source did not change size while we were reading it.
            if (inFs.Length != plainLen)
            {
                throw new IOException(
                    $"Source file changed size while being sealed: {sourcePath}");
            }

            outFs.Flush(true);
        }
        private static byte[] DecryptFileToMemory(
            string filePath,
            string relTokenPath,
            CryptKeys keys,
            out ulong origSize)
        {
            using var fs = new FileStream(
                filePath, FileMode.Open, FileAccess.Read, FileShare.Read);
            using var ms = new MemoryStream();
            origSize = DecryptCore(fs, relTokenPath, keys, (buf, len) => ms.Write(buf, 0, len));
            return ms.ToArray();
        }
        private static void DecryptFileTo(
            string sourcePath,
            string destinationPath,
            string relTokenPath,
            CryptKeys keys)
        {
            string? destDir = Path.GetDirectoryName(destinationPath);
            if (!string.IsNullOrEmpty(destDir))
                Directory.CreateDirectory(destDir);

            using var inFs = new FileStream(
                sourcePath, FileMode.Open, FileAccess.Read, FileShare.Read);
            using var outFs = new FileStream(
                destinationPath, FileMode.CreateNew, FileAccess.Write, FileShare.None);

            DecryptCore(inFs, relTokenPath, keys, (buf, len) => outFs.Write(buf, 0, len));
            outFs.Flush(true);
        }
        private static void DecryptFileInPlace(string filePath, string relTokenPath, CryptKeys keys, out ulong origSize)
        {
            string tmp = filePath + ".tmp";
            ulong size;

            // Scope the streams so they dispose BEFORE AtomicReplace.
            {
                using var inFs = new FileStream(filePath, FileMode.Open, FileAccess.Read, FileShare.Read);
                using var outFs = new FileStream(tmp, FileMode.Create, FileAccess.Write, FileShare.None);
                size = DecryptCore(inFs, relTokenPath, keys, (buf, len) => outFs.Write(buf, 0, len));
                outFs.Flush(true);
            }

            origSize = size;
            AtomicReplace(tmp, filePath);
        }

        // ── MS01 streaming primitives ───────────────────────────────────────────
        // The per-file subkey binds the header fields (and, with the AAD flag, the
        // tokenized path); the per-chunk AAD binds order and the final chunk. Together
        // they make header/location tamper, truncation, reordering and splicing fail auth.

        private static byte[] DeriveFileKey(
            byte[] fileKey, byte[] fileSalt, byte flags, int chunkSize, ulong origSize, string relTokenPath)
        {
            Span<byte> fixedPart = stackalloc byte[1 + 4 + 8];
            fixedPart[0] = flags;
            BinaryPrimitives.WriteInt32LittleEndian(fixedPart.Slice(1, 4), chunkSize);
            BinaryPrimitives.WriteUInt64LittleEndian(fixedPart.Slice(5, 8), origSize);

            byte[] pathPart = ((flags & FILE_FLAG_AAD) != 0)
                ? Encoding.UTF8.GetBytes(relTokenPath)
                : Array.Empty<byte>();

            byte[] info = new byte[FILE_KDF_LABEL.Length + fixedPart.Length + pathPart.Length];
            FILE_KDF_LABEL.CopyTo(info, 0);
            fixedPart.CopyTo(info.AsSpan(FILE_KDF_LABEL.Length));
            pathPart.CopyTo(info.AsSpan(FILE_KDF_LABEL.Length + fixedPart.Length));

            return HKDF.DeriveKey(HashAlgorithmName.SHA256, fileKey, 32, fileSalt, info);
        }

        private static void FillChunkNonce(Span<byte> nonce, ulong index)
        {
            nonce.Clear();
            BinaryPrimitives.WriteUInt64BigEndian(nonce.Slice(4, 8), index);
        }

        private static byte[] ChunkAad(ulong index, bool final)
        {
            byte[] aad = new byte[9];
            BinaryPrimitives.WriteUInt64LittleEndian(aad.AsSpan(0, 8), index);
            aad[8] = (byte)(final ? 1 : 0);
            return aad;
        }

        // Encrypt plainLen bytes from inFs to outFs as a framed MS01 stream.
        private static void EncryptStream(
            Stream inFs, Stream outFs, long plainLen, string relTokenPath, CryptKeys keys)
        {
            byte flags = FILE_FLAG_AAD;
            byte[] fileSalt = RandomNumberGenerator.GetBytes(16);
            int chunkSize = CHUNK_SIZE;

            Span<byte> hdr = stackalloc byte[HEADER_SIZE];
            Encoding.ASCII.GetBytes(FILE_MAGIC, hdr.Slice(0, 4));
            hdr[4] = flags;
            fileSalt.CopyTo(hdr.Slice(5, 16));
            BinaryPrimitives.WriteInt32LittleEndian(hdr.Slice(21, 4), chunkSize);
            BinaryPrimitives.WriteUInt64LittleEndian(hdr.Slice(25, 8), (ulong)plainLen);
            outFs.Write(hdr);

            byte[] key = DeriveFileKey(keys.FileKey, fileSalt, flags, chunkSize, (ulong)plainLen, relTokenPath);
            byte[] buf = new byte[chunkSize];
            byte[] ct = new byte[chunkSize];
            byte[] tag = new byte[TAG_SIZE];
            Span<byte> nonce = stackalloc byte[12];

            try
            {
                using var aes = new AesGcm(key, TAG_SIZE);
                ulong index = 0;
                long remaining = plainLen;

                // do/while so an empty file still emits exactly one empty, final chunk.
                do
                {
                    int want = (int)Math.Min((long)chunkSize, remaining);
                    int got = 0;
                    while (got < want)
                    {
                        int r = inFs.Read(buf, got, want - got);
                        if (r == 0)
                            throw new EndOfStreamException(
                                $"Source shrank while sealing (expected {plainLen} bytes).");
                        got += r;
                    }

                    remaining -= got;
                    bool final = remaining == 0;

                    FillChunkNonce(nonce, index);
                    aes.Encrypt(nonce, buf.AsSpan(0, got), ct.AsSpan(0, got), tag, ChunkAad(index, final));
                    outFs.Write(ct, 0, got);
                    outFs.Write(tag, 0, TAG_SIZE);
                    index++;
                }
                while (remaining > 0);
            }
            finally
            {
                Array.Clear(key, 0, key.Length);
                Array.Clear(buf, 0, buf.Length);
                Array.Clear(ct, 0, ct.Length);
                Array.Clear(tag, 0, tag.Length);
            }
        }

        // Decrypt a framed MS01 stream, handing each plaintext chunk to `sink`. Returns the
        // original plaintext size. Throws CryptographicException on any authentication failure
        // (wrong password, tamper, reorder, truncation, cross-file splice).
        private static ulong DecryptCore(
            Stream inFs, string relTokenPath, CryptKeys keys, Action<byte[], int> sink)
        {
            Span<byte> hdr = stackalloc byte[HEADER_SIZE];
            inFs.ReadExactly(hdr);

            if (Encoding.ASCII.GetString(hdr.Slice(0, 4)) != FILE_MAGIC)
                throw new InvalidDataException("Not a MangoSeal (MS01) file: bad magic.");

            byte flags = hdr[4];

            // Fail closed: an MS01 file whose header sets a flag bit this build does not define
            // may carry body semantics we cannot honor (e.g. a future "compressed" bit). Refuse
            // rather than silently hand back the wrong bytes. A format that needs new behavior
            // bumps the magic (MS02) instead of reusing a reserved bit.
            if ((flags & ~FILE_FLAG_KNOWN) != 0)
                throw new InvalidDataException(
                    $"Unsupported MangoSeal flags 0x{flags:X2} (file sealed by a newer version?).");

            byte[] fileSalt = hdr.Slice(5, 16).ToArray();
            int chunkSize = BinaryPrimitives.ReadInt32LittleEndian(hdr.Slice(21, 4));
            ulong origSize = BinaryPrimitives.ReadUInt64LittleEndian(hdr.Slice(25, 8));

            if (chunkSize <= 0 || chunkSize > MAX_CHUNK_SIZE)
                throw new InvalidDataException($"Invalid chunk size in MangoSeal header: {chunkSize}");

            byte[] key = DeriveFileKey(keys.FileKey, fileSalt, flags, chunkSize, origSize, relTokenPath);
            byte[] ct = new byte[chunkSize];
            byte[] pt = new byte[chunkSize];
            byte[] tag = new byte[TAG_SIZE];
            Span<byte> nonce = stackalloc byte[12];

            try
            {
                using var aes = new AesGcm(key, TAG_SIZE);
                ulong produced = 0;
                ulong index = 0;

                // do/while so an empty file (origSize 0) still reads its one final chunk.
                do
                {
                    ulong remainBefore = origSize - produced;
                    int want = (int)Math.Min((ulong)chunkSize, remainBefore);
                    bool final = (remainBefore - (ulong)want) == 0;

                    inFs.ReadExactly(ct.AsSpan(0, want));
                    inFs.ReadExactly(tag.AsSpan(0, TAG_SIZE));

                    FillChunkNonce(nonce, index);
                    aes.Decrypt(nonce, ct.AsSpan(0, want), tag.AsSpan(0, TAG_SIZE), pt.AsSpan(0, want), ChunkAad(index, final));

                    sink(pt, want);
                    produced += (ulong)want;
                    index++;
                }
                while (produced < origSize);

                if (inFs.CanSeek && inFs.Position != inFs.Length)
                    throw new InvalidDataException("Trailing data after final MangoSeal chunk.");

                return origSize;
            }
            finally
            {
                Array.Clear(key, 0, key.Length);
                Array.Clear(ct, 0, ct.Length);
                Array.Clear(pt, 0, pt.Length);
                Array.Clear(tag, 0, tag.Length);
            }
        }

        // Stream-decrypt `encPath` and verify it byte-for-byte against `referencePath`
        // without buffering either file whole. Throws on any mismatch.
        private static ulong DecryptAndCompare(
            string encPath, string referencePath, string relTokenPath, CryptKeys keys)
        {
            using var encFs = new FileStream(encPath, FileMode.Open, FileAccess.Read, FileShare.Read);
            using var refFs = new FileStream(referencePath, FileMode.Open, FileAccess.Read, FileShare.Read);
            byte[] refBuf = new byte[CHUNK_SIZE];

            try
            {
                ulong origSize = DecryptCore(encFs, relTokenPath, keys, (buf, len) =>
                {
                    int off = 0;
                    while (off < len)
                    {
                        int r = refFs.Read(refBuf, off, len - off);
                        if (r == 0)
                            throw new CryptographicException(
                                $"Reference shorter than decrypted content: {referencePath}");
                        off += r;
                    }

                    if (!buf.AsSpan(0, len).SequenceEqual(refBuf.AsSpan(0, len)))
                        throw new CryptographicException(
                            $"Decrypted content does not match reference: {referencePath}");
                });

                if (refFs.Position != refFs.Length)
                    throw new CryptographicException(
                        $"Reference longer than decrypted content: {referencePath}");

                return origSize;
            }
            finally
            {
                Array.Clear(refBuf, 0, refBuf.Length);
            }
        }

        private static void AtomicReplace(string tmp, string dest)
        {
            string? dir = Path.GetDirectoryName(dest);
            if (!Directory.Exists(dir)) Directory.CreateDirectory(dir!);
            if (File.Exists(dest))
            {
                File.Replace(tmp, dest, null, true);
            }
            else
            {
                File.Move(tmp, dest);
            }
        }

        // ────────────────────────────────────────────────────────────────────────
        // Tokenizer & Base32
        // ────────────────────────────────────────────────────────────────────────
        private sealed class Tokenizer
        {
            private readonly byte[] _nameKey;
            private static readonly char[] B32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567".ToCharArray();
            // Track collisions per parent path during a run
            private readonly Dictionary<string, HashSet<string>> _emitted = new(StringComparer.OrdinalIgnoreCase);

            public Tokenizer(byte[] nameKey) { _nameKey = nameKey; }

            public string TokenFor(string parentRel, string baseName, bool isDirectory, HashSet<string>? siblingNames = null)
            {
                string normParent = parentRel.Replace(Path.DirectorySeparatorChar, '/');
                string input = string.IsNullOrEmpty(normParent) ? baseName : normParent + "/" + baseName;
                byte[] token16 = HmacSha256(_nameKey, Encoding.UTF8.GetBytes(input));
                // take 12 bytes (96 bits)
                string b32 = ToBase32(token16, 12);
                string token = b32 + (isDirectory ? "" : ""); // suffix for type not added in v1

                // Ensure uniqueness among siblings
                string parentKey = normParent;
                if (!_emitted.TryGetValue(parentKey, out var set)) { set = new HashSet<string>(StringComparer.OrdinalIgnoreCase); _emitted[parentKey] = set; }

                string finalToken = token;
                int n = 1;
                while (set.Contains(finalToken) || (siblingNames != null && siblingNames.Contains(finalToken)))
                {
                    finalToken = token + "~" + n.ToString();
                    n++;
                }

                set.Add(finalToken);
                siblingNames?.Add(finalToken);
                return finalToken;
            }

            // On unzap, recompute the base token and scan for existing suffixes.
            public string TryResolveOriginalName(string parentRel, string tokenOrName, bool isDirectory = false)
            {
                // For MVP, we assume names are purely tokenized; if a user renamed during encrypted state,
                // we cannot recover the original. Revisit if we decide to store a reversible map.
                // Here, we just return the token as-is; caller will move after decryption to the original content name
                // if additional metadata is later introduced. For now, we cannot reconstruct human-readable originals
                // without storing a map — by design.
                // TODO: If we decide to preserve original names, we need an encrypted side-map per directory.
                return tokenOrName;
            }

            private static byte[] HmacSha256(byte[] key, byte[] data)
            {
                using var h = new HMACSHA256(key);
                return h.ComputeHash(data);
            }

            private static string ToBase32(byte[] bytes, int takeBytes)
            {
                int outputLen = (int)Math.Ceiling(takeBytes * 8 / 5.0);
                Span<char> outChars = stackalloc char[outputLen];
                int bitBuffer = 0, bitsInBuffer = 0, outPos = 0, used = 0;
                for (int i = 0; i < takeBytes; i++)
                {
                    bitBuffer = (bitBuffer << 8) | bytes[i];
                    bitsInBuffer += 8;
                    while (bitsInBuffer >= 5)
                    {
                        int idx = (bitBuffer >> (bitsInBuffer - 5)) & 0x1F;
                        bitsInBuffer -= 5;
                        outChars[outPos++] = B32[idx];
                    }
                }
                if (bitsInBuffer > 0)
                {
                    int idx = (bitBuffer << (5 - bitsInBuffer)) & 0x1F;
                    outChars[outPos++] = B32[idx];
                }
                return new string(outChars.Slice(0, outPos));
            }
        }

        // ────────────────────────────────────────────────────────────────────────
        // mango.db persistence
        // ────────────────────────────────────────────────────────────────────────
        private sealed class SealDb
        {
            public byte[] Salt { get; private set; } = Array.Empty<byte>();
            public byte[] Tweak { get; private set; } = Array.Empty<byte>();
            public int TimeCost { get; private set; }
            public int MemoryCostKiB { get; private set; }
            public int Lanes { get; private set; }

            public static SealDb CreateNew(KdfParams kdf)
            {
                return new SealDb
                {
                    Salt = RandomNumberGenerator.GetBytes(128),
                    Tweak = RandomNumberGenerator.GetBytes(128),
                    TimeCost = kdf.TimeCost,
                    MemoryCostKiB = kdf.MemoryKiB,
                    Lanes = kdf.Lanes
                };
            }

            // Layout (all little-endian): magic(4) | version(1) | kdfTag(1) | saltLen(4) | tweakLen(4) |
            //                             timeCost(4) | memoryKiB(4) | lanes(4) | salt | tweak
            public static SealDb Load(string path)
            {
                using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
                using var br = new BinaryReader(fs, Encoding.UTF8, leaveOpen: false);
                var magic = Encoding.ASCII.GetString(br.ReadBytes(4));
                if (magic != DB_MAGIC) throw new InvalidDataException("mango.db: bad magic");
                byte ver = br.ReadByte();
                if (ver != DB_VERSION) throw new InvalidDataException($"mango.db: unsupported version {ver}");
                byte kdfTag = br.ReadByte();
                if (kdfTag != KDF_ARGON2ID) throw new InvalidDataException($"mango.db: unsupported kdf tag {kdfTag}");
                int saltLen = br.ReadInt32();
                int tweakLen = br.ReadInt32();
                int timeCost = br.ReadInt32();
                int memoryKiB = br.ReadInt32();
                int lanes = br.ReadInt32();
                byte[] salt = br.ReadBytes(saltLen);
                byte[] tweak = br.ReadBytes(tweakLen);
                if (salt.Length != saltLen || tweak.Length != tweakLen) throw new InvalidDataException("mango.db: truncated");
                return new SealDb { Salt = salt, Tweak = tweak, TimeCost = timeCost, MemoryCostKiB = memoryKiB, Lanes = lanes };
            }

            public void Save(string path)
            {
                string? dir = Path.GetDirectoryName(path);
                if (!string.IsNullOrEmpty(dir) && !Directory.Exists(dir)) Directory.CreateDirectory(dir);
                using var fs = new FileStream(path, FileMode.Create, FileAccess.Write, FileShare.None);
                using var bw = new BinaryWriter(fs, Encoding.UTF8, leaveOpen: false);
                bw.Write(Encoding.ASCII.GetBytes(DB_MAGIC));
                bw.Write(DB_VERSION);
                bw.Write(KDF_ARGON2ID);   // kdfTag = 1 (Argon2id)
                bw.Write(Salt.Length);
                bw.Write(Tweak.Length);
                bw.Write(TimeCost);
                bw.Write(MemoryCostKiB);
                bw.Write(Lanes);
                bw.Write(Salt);
                bw.Write(Tweak);
                bw.Flush();
            }
        }

        // Argon2id cost parameters for a seal. Stored in mango.db so unseal reproduces them.
        private readonly struct KdfParams
        {
            public readonly int TimeCost;    // passes
            public readonly int MemoryKiB;   // working memory in KiB
            public readonly int Lanes;       // parallel lanes (= threads)

            public KdfParams(int timeCost, int memoryKiB, int lanes)
            {
                TimeCost = timeCost;
                MemoryKiB = memoryKiB;
                Lanes = lanes;
            }

            public static KdfParams Default =>
                new(ARGON_DEFAULT_TIME, ARGON_DEFAULT_MEM_KIB, ARGON_DEFAULT_LANES);

            // Named strength presets for `seal --strength <name>`.
            public static bool TryPreset(string name, out KdfParams p)
            {
                switch (name.Trim().ToLowerInvariant())
                {
                    case "balanced": p = new KdfParams(3, 65_536, 2); return true;   // ~0.35s (older CPU)
                    case "strong": p = new KdfParams(4, 65_536, 2); return true;   // default; ~0.4s
                    case "paranoid": p = new KdfParams(4, 262_144, 4); return true; // 256 MiB; ~1.3s
                    default: p = Default; return false;
                }
            }
        }

        private readonly struct CryptKeys
        {
            public readonly byte[] Master;
            public readonly byte[] NameKey;
            public readonly byte[] FileKey;
            public CryptKeys(byte[] master, byte[] nameKey, byte[] fileKey)
            {
                Master = master; NameKey = nameKey; FileKey = fileKey;
            }
        }

        // Master key = Argon2id(password, salt). Runs ONCE per seal/unseal (not per file/dir).
        private static byte[] DeriveMaster(
            string password, byte[] salt, int timeCost, int memoryKiB, int lanes, int dkLen)
        {
            byte[] pwBytes = Encoding.UTF8.GetBytes(password);
            try
            {
                try
                {
                    return RunArgon2id(pwBytes, salt, timeCost, memoryKiB, lanes, dkLen, SecureArray.DefaultCall);
                }
                catch (LockFailException)
                {
                    // Restricted host: the OS refused to lock the Argon2 working buffer into RAM.
                    // Degrade to a non-locking derivation rather than refuse to run — the buffer may
                    // briefly be swappable, an acceptable trade versus failing outright.
                    var d = SecureArray.DefaultCall;
                    var noLock = new SecureArrayCall(d.ZeroMemory, (ptr, len) => null, d.UnlockMemory, d.Os);
                    return RunArgon2id(pwBytes, salt, timeCost, memoryKiB, lanes, dkLen, noLock);
                }
            }
            finally
            {
                Array.Clear(pwBytes, 0, pwBytes.Length);
            }
        }

        private static byte[] RunArgon2id(
            byte[] pwBytes, byte[] salt, int timeCost, int memoryKiB, int lanes, int dkLen, SecureArrayCall call)
        {
            var config = new Argon2Config
            {
                Type = Argon2Type.HybridAddressing,     // Argon2id
                Version = Argon2Version.Nineteen,
                Password = pwBytes,
                Salt = salt,
                TimeCost = timeCost,
                MemoryCost = memoryKiB,
                Lanes = lanes,
                Threads = lanes,
                HashLength = dkLen,
                SecureArrayCall = call,
            };

            using var argon2 = new Argon2(config);
            using SecureArray<byte> hash = argon2.Hash();
            return hash.Buffer.AsSpan(0, dkLen).ToArray();
        }

        // ────────────────────────────────────────────────────────────────────────
        // Filesystem helpers
        // ────────────────────────────────────────────────────────────────────────
        private static List<NameMapEntry> LoadMapReadOnly(
            string mapPath,
            string relTokenizedParent,
            CryptKeys keys)
        {
            string mapAad = string.IsNullOrEmpty(relTokenizedParent)
                ? MAP_FILENAME
                : relTokenizedParent.Replace(Path.DirectorySeparatorChar, '/') + "/" + MAP_FILENAME;

            byte[] mapPlain = DecryptFileToMemory(
                mapPath,
                mapAad,
                keys,
                out _);

            try
            {
                ReadOnlySpan<byte> json = mapPlain;

                // Encoding.UTF8-written maps may contain a UTF-8 BOM.
                if (json.Length >= 3 &&
                    json[0] == 0xEF &&
                    json[1] == 0xBB &&
                    json[2] == 0xBF)
                {
                    json = json.Slice(3);
                }

                return System.Text.Json.JsonSerializer
                           .Deserialize<List<NameMapEntry>>(json)
                       ?? throw new InvalidDataException(
                           $"Empty or invalid map: {mapPath}");
            }
            finally
            {
                Array.Clear(mapPlain, 0, mapPlain.Length);
            }
        }
        private static void CleanupTransactionBackup(TransactionPaths tx)
        {
            if (!Directory.Exists(tx.Backup))
                return;

            try
            {
                Directory.Delete(tx.Backup, recursive: true);
            }
            catch (Exception ex)
            {
                Console.Error.WriteLine();
                Console.Error.WriteLine("[warn] MangoSeal completed successfully,");
                Console.Error.WriteLine("but the original backup could not be deleted.");
                Console.Error.WriteLine(ex.Message);
                Console.Error.WriteLine($"Backup retained at: {tx.Backup}");
            }
        }
        private static void CommitSealTransaction(TransactionPaths tx)
        {
            bool sourceMovedToBackup = false;

            try
            {
                // 1) Move the untouched original out of the way.
                Directory.Move(tx.Source, tx.Backup);
                sourceMovedToBackup = true;

                // 2) Promote the fully-built and verified working tree.
                Directory.Move(tx.Working, tx.Source);
            }
            catch
            {
                // If step 2 failed, restore the original immediately.
                if (sourceMovedToBackup &&
                    !Directory.Exists(tx.Source) &&
                    Directory.Exists(tx.Backup))
                {
                    try
                    {
                        Directory.Move(tx.Backup, tx.Source);
                    }
                    catch (Exception rollbackEx)
                    {
                        Console.Error.WriteLine();
                        Console.Error.WriteLine("[CRITICAL] MangoSeal commit rollback failed.");
                        Console.Error.WriteLine(rollbackEx.Message);
                        Console.Error.WriteLine();
                        Console.Error.WriteLine($"Original may remain at: {tx.Backup}");
                    }
                }

                throw;
            }
        }
        private static void CommitUnsealTransaction(TransactionPaths tx)
        {
            bool sourceMovedToBackup = false;

            try
            {
                // 1) Move the encrypted source out of the way.
                Directory.Move(tx.Source, tx.Backup);
                sourceMovedToBackup = true;

                // 2) Promote the fully-built and verified plaintext working tree.
                Directory.Move(tx.Working, tx.Source);
            }
            catch
            {
                // If step 2 failed, restore the encrypted source immediately.
                if (sourceMovedToBackup &&
                    !Directory.Exists(tx.Source) &&
                    Directory.Exists(tx.Backup))
                {
                    try
                    {
                        Directory.Move(tx.Backup, tx.Source);
                    }
                    catch (Exception rollbackEx)
                    {
                        Console.Error.WriteLine();
                        Console.Error.WriteLine("[CRITICAL] MangoSeal commit rollback failed.");
                        Console.Error.WriteLine(rollbackEx.Message);
                        Console.Error.WriteLine();
                        Console.Error.WriteLine($"Encrypted original may remain at: {tx.Backup}");
                    }
                }

                throw;
            }
        }
        private static IEnumerable<DirectoryInfo> WalkDirectoriesPreOrder(DirectoryInfo root)
        {
            var stack = new Stack<DirectoryInfo>();
            stack.Push(root);
            while (stack.Count > 0)
            {
                var dir = stack.Pop();
                yield return dir;
                // Push children in reverse to process natural order
                var children = dir.EnumerateDirectories().Where(d => !IsSymlink(d)).ToList();
                for (int i = children.Count - 1; i >= 0; i--) stack.Push(children[i]);
            }
        }

        private static IEnumerable<DirectoryInfo> WalkDirectoriesPostOrder(DirectoryInfo root)
        {
            foreach (var dir in WalkDirectoriesPreOrder(root).Reverse())
                yield return dir;
        }

        private static bool IsSymlink(FileSystemInfo fsi)
        {
            return fsi.LinkTarget != null; // .NET exposes non-null for reparse points/symlinks
        }

        private static void SafeMoveFile(string src, string dest)
        {
            string? dir = Path.GetDirectoryName(dest);
            if (!string.IsNullOrEmpty(dir) && !Directory.Exists(dir)) Directory.CreateDirectory(dir);
            if (File.Exists(dest)) File.Delete(dest);
            File.Move(src, dest);
        }

        private static void SafeMoveDirectory(string src, string dest)
        {
            if (Directory.Exists(dest))
            {
                // If destination exists, append ~N to avoid collision during renames
                int n = 1; string candidate;
                do { candidate = dest + "~" + n++; } while (Directory.Exists(candidate));
                dest = candidate;
            }
            Directory.Move(src, dest);
        }
        private static byte[] Concat(byte[] a, byte[] b)
        {
            byte[] result = new byte[a.Length + b.Length];
            Buffer.BlockCopy(a, 0, result, 0, a.Length);
            Buffer.BlockCopy(b, 0, result, a.Length, b.Length);
            return result;
        }

        private static string GetRelativePath(string root, string full)
        {
            root = Path.GetFullPath(root).TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
            full = Path.GetFullPath(full);
            if (!full.StartsWith(root, PathComparison)) return full;
            string rel = full.Substring(root.Length);
            return rel.TrimStart(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
        }

        // File paths compare case-insensitively on Windows and macOS (their default filesystems),
        // and case-sensitively on Linux.
        private static readonly StringComparison PathComparison =
            OperatingSystem.IsWindows() || OperatingSystem.IsMacOS()
                ? StringComparison.OrdinalIgnoreCase
                : StringComparison.Ordinal;

        private static bool PathsEqual(string a, string b)
        {
            return string.Equals(Path.GetFullPath(a).TrimEnd('\\', '/'), Path.GetFullPath(b).TrimEnd('\\', '/'), PathComparison);
        }

        private sealed class TransactionPaths
        {
            public string Source { get; }
            public string Working { get; }
            public string Backup { get; }

            private TransactionPaths(string source, string working, string backup)
            {
                Source = source;
                Working = working;
                Backup = backup;
            }

            public static TransactionPaths ForSeal(string sourceDir)
            {
                string source = NormalizeDirectoryPath(sourceDir);

                return new TransactionPaths(
                    source,
                    source + ".seal-working",
                    source + ".seal-original");
            }

            public static TransactionPaths ForUnseal(string sourceDir)
            {
                string source = NormalizeDirectoryPath(sourceDir);

                return new TransactionPaths(
                    source,
                    source + ".unseal-working",
                    source + ".unseal-original");
            }

            public void ValidateAvailable()
            {
                if (!Directory.Exists(Source))
                    throw new DirectoryNotFoundException($"Source directory does not exist: {Source}");

                if (Directory.Exists(Working) || File.Exists(Working))
                    throw new IOException($"Transaction working path already exists: {Working}");

                if (Directory.Exists(Backup) || File.Exists(Backup))
                    throw new IOException($"Transaction backup path already exists: {Backup}");
            }

            private static string NormalizeDirectoryPath(string path)
            {
                return Path.GetFullPath(path)
                    .TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
            }
        }
    }
}
