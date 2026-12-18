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

using System.Security.Cryptography;
using System.Text;
using static MangoSeal.Core.Engine;

namespace MangoSeal.Core
{
    public enum VaultConversionPhase { Building, Verifying, Committing }

    public readonly record struct VaultConversionProgress(VaultConversionPhase Phase, int FilesDone = 0);

    public readonly record struct VaultConversionResult(string? RetainedBackup);

    public static class VaultLifecycle
    {
        public static void ValidateSealTarget(string folder) => Prepare(folder, seal: true);

        // List immediate targets for the desktop folder chooser. Preflight is still run on
        // the checked paths before converting them.
        public static IReadOnlyList<string> GetPlainSubfolders(string folder)
        {
            var directory = new DirectoryInfo(folder);
            if (!IsPlain(directory))
                return Array.Empty<string>();

            return directory.EnumerateDirectories()
                .Where(IsPlain)
                .OrderBy(child => child.Name, NaturalComparer.Instance)
                .Select(child => child.FullName)
                .ToArray();

            static bool IsPlain(DirectoryInfo candidate) =>
                candidate.Exists && !IsSymlink(candidate) &&
                ClassifyVault(candidate.FullName, DbPath(candidate.FullName)) == VaultState.Plain;
        }

        public static VaultConversionResult Seal(string folder, string password,
            IProgress<VaultConversionProgress>? progress = null) =>
            Seal(folder, password, KdfParams.Default, verify: true, wrapKey: true,
                TextWriter.Null, TextWriter.Null, progress);

        internal static VaultConversionResult Seal(string folder, string password, KdfParams kdf,
            bool verify, bool wrapKey, TextWriter output, TextWriter errors,
            IProgress<VaultConversionProgress>? progress = null)
        {
            ArgumentException.ThrowIfNullOrEmpty(password);
            using var ownership = Acquire(folder);
            TransactionPaths tx = Prepare(folder, seal: true);
            CheckLocks(tx, output);
            var (db, keys) = SealDb.Create(kdf, password, wrapKey);
            try
            {
                return ConvertTree(tx, seal: true, keys, verify, output, errors, progress, db, password);
            }
            finally
            {
                ZeroKeys(keys);
            }
        }

        internal static void ValidateUnsealTarget(string folder, string password)
        {
            TransactionPaths tx = Prepare(folder, seal: false);
            CryptKeys keys = VaultPasswords.UnlockRoot(tx.Source, SealDb.Load(DbPath(tx.Source)), password);
            try { CheckCatalog(tx.Source, keys); }
            finally { ZeroKeys(keys); }
        }

        internal static void ValidateUnsealTarget(string folder, CryptKeys keys)
        {
            TransactionPaths tx = Prepare(folder, seal: false);
            AuthenticateCatalog(tx.Source, keys);
            CheckCatalog(tx.Source, keys);
        }

        internal static VaultConversionResult Unseal(string folder, string password, bool verify,
            TextWriter output, TextWriter errors)
        {
            using var ownership = Acquire(folder);
            TransactionPaths tx = Prepare(folder, seal: false);
            CryptKeys keys = VaultPasswords.UnlockRoot(tx.Source, SealDb.Load(DbPath(tx.Source)), password);
            try
            {
                return UnsealPrepared(tx, keys, verify, output, errors, progress: null);
            }
            finally
            {
                ZeroKeys(keys);
            }
        }

        internal static VaultConversionResult Unseal(string folder, CryptKeys keys,
            IProgress<VaultConversionProgress>? progress)
        {
            using var ownership = Acquire(folder);
            TransactionPaths tx = Prepare(folder, seal: false);
            AuthenticateCatalog(tx.Source, keys);
            return UnsealPrepared(tx, keys, verify: true, TextWriter.Null, TextWriter.Null, progress);
        }

        private static VaultConversionResult UnsealPrepared(TransactionPaths tx, CryptKeys keys,
            bool verify, TextWriter output, TextWriter errors, IProgress<VaultConversionProgress>? progress)
        {
            CheckCatalog(tx.Source, keys);
            CheckLocks(tx, output);
            return ConvertTree(tx, seal: false, keys, verify, output, errors, progress);
        }

        private static TransactionPaths Prepare(string folder, bool seal)
        {
            TransactionPaths tx = seal ? TransactionPaths.ForSeal(folder) : TransactionPaths.ForUnseal(folder);
            string root = tx.Source;
            if (!Directory.Exists(root))
                throw new VaultKeyException(2, $"Target directory does not exist: {root}");
            if (IsSymlink(new DirectoryInfo(root)))
                throw new VaultKeyException(2, $"Choose the folder itself for an in-place conversion: {root}");

            VaultState state = ClassifyVault(root, DbPath(root));
            if (state == VaultState.Damaged)
                throw new VaultKeyException(2, $"{root}: damaged MangoSeal vault. Review its mango.db and root catalog.");
            if (seal && state == VaultState.Sealed)
                throw new VaultKeyException(3, $"{root}: already sealed; skipped.");
            if (!seal && state == VaultState.Plain)
                throw new VaultKeyException(3, $"{root}: already unsealed; skipped.");

            tx.ValidateAvailable();
            return tx;
        }

        private static string DbPath(string root) => Path.Combine(root, "mango.db");

        private static VaultMutationLock Acquire(string folder) =>
            VaultMutationLock.TryAcquire(folder)
            ?? throw new VaultKeyException(2, $"Another MangoSeal operation is updating {folder}.");

        private static void CheckLocks(TransactionPaths tx, TextWriter output)
        {
            using var lockErrors = new StringWriter();
            if (!LockChecker.CheckLocks(tx.Source, DbPath(tx.Source), output, lockErrors))
                throw new IOException(lockErrors.ToString().TrimEnd());
        }

        private static void AuthenticateCatalog(string root, CryptKeys keys)
        {
            try
            {
                LoadMapReadOnly(Path.Combine(root, MAP_FILENAME), "", keys);
            }
            catch (CryptographicException)
            {
                throw new VaultKeyException(4, "The open session cannot authenticate this vault's catalog. Reopen the vault and retry.");
            }
        }

        private static void CheckCatalog(string root, CryptKeys keys)
        {
            List<string> untracked = ScanSealedForUntracked(root, keys, validateRestoreNames: true);
            if (untracked.Count == 0)
                return;

            string paths = string.Join("\n", untracked.Take(20).Select(path => "  " + path));
            string remaining = untracked.Count > 20 ? $"\n  ... and {untracked.Count - 20} more." : "";
            throw new VaultKeyException(2,
                $"[MangoSeal] Refusing to unseal. {untracked.Count} entries were added after sealing and are outside the vault catalog.\n{paths}{remaining}");
        }

        private static VaultConversionResult ConvertTree(TransactionPaths tx, bool seal, CryptKeys keys,
            bool verify, TextWriter output, TextWriter errors, IProgress<VaultConversionProgress>? progress,
            SealDb? newDb = null, string? password = null)
        {
            try
            {
                progress?.Report(new VaultConversionProgress(VaultConversionPhase.Building));
                if (newDb != null)
                {
                    string workingDb = DbPath(tx.Working);
                    newDb.Save(workingDb, FileMode.CreateNew);
                    if (newDb.UsesWrappedKey)
                        SealDb.VerifySaved(workingDb, password!, keys);
                }

                output.WriteLine(
                    $"[MangoSeal] Building {(seal ? "encrypted" : "decrypted")} tree:\n" +
                    $" - source:  {tx.Source}\n - working: {tx.Working}");
                if (seal)
                    BuildSealTree(tx.Source, tx.Working, keys, progress);
                else
                    BuildUnsealTree(tx.Source, tx.Working, keys, progress);

                if (verify)
                {
                    output.WriteLine("[MangoSeal] Verifying working tree...");
                    progress?.Report(new VaultConversionProgress(VaultConversionPhase.Verifying));
                    if (seal)
                        VerifySealTree(tx.Source, tx.Working, keys, output, progress);
                    else
                        VerifyUnsealTree(tx.Source, tx.Working, keys, output, progress);
                }
                else
                {
                    output.WriteLine("[MangoSeal] Skipping verification (--no-verify).");
                }

                output.WriteLine(verify
                    ? "[MangoSeal] Working tree built and verified successfully."
                    : "[MangoSeal] Working tree built successfully (unverified).");
                output.WriteLine("[MangoSeal] Committing transaction...");
                progress?.Report(new VaultConversionProgress(VaultConversionPhase.Committing));

                if (!seal)
                    CheckCatalog(tx.Source, keys);

                CommitTreeReplacement(tx);
                CleanupTransactionBackup(tx, errors);
                string? backup = Directory.Exists(tx.Backup) ? tx.Backup : null;
                output.WriteLine("[MangoSeal] Commit successful.");
                output.WriteLine($"[MangoSeal] {(seal ? "Encrypted" : "Restored")} tree: {tx.Source}");
                string backupKind = seal ? "Original" : "Encrypted";
                output.WriteLine(backup == null
                    ? $"[MangoSeal] {backupKind} backup deleted."
                    : $"[MangoSeal] {backupKind} backup retained: {backup}");
                return new VaultConversionResult(backup);
            }
            catch (Exception ex) when (Directory.Exists(tx.Working))
            {
                string description = seal ? "encrypted" : "plaintext";
                throw new IOException($"{ex.Message}\nIncomplete {description} working tree retained at {tx.Working}.", ex);
            }
        }


        private static void BuildSealTree(string sourceDir, string workingDir, CryptKeys keys,
            IProgress<VaultConversionProgress>? progress)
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

            int filesDone = 0;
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
                    progress?.Report(new VaultConversionProgress(VaultConversionPhase.Building, ++filesDone));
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

        private static void BuildUnsealTree(string sourceDir, string workingDir, CryptKeys keys,
            IProgress<VaultConversionProgress>? progress)
        {
            string sourceRoot = Path.GetFullPath(sourceDir);
            string workingRoot = Path.GetFullPath(workingDir);

            Directory.CreateDirectory(workingRoot);

            int filesDone = 0;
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

                ValidateRestoreNames(entries, current.SourceDir);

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
                    progress?.Report(new VaultConversionProgress(VaultConversionPhase.Building, ++filesDone));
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

        private static void VerifySealTree(
            string sourceDir, string workingDir, CryptKeys keys,
            TextWriter output, IProgress<VaultConversionProgress>? progress)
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
                    progress?.Report(new VaultConversionProgress(VaultConversionPhase.Verifying, fileCount));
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

            output.WriteLine();
            output.WriteLine(
                $"[MangoSeal] Verification successful: {directoryCount} directories, {fileCount} files.");
        }


        private static void VerifyUnsealTree(string sourceDir, string workingDir, CryptKeys keys,
            TextWriter output, IProgress<VaultConversionProgress>? progress)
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
                    progress?.Report(new VaultConversionProgress(VaultConversionPhase.Verifying, fileCount));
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

            output.WriteLine();
            output.WriteLine(
                $"[MangoSeal] Verification successful: {directoryCount} directories, {fileCount} files.");
        }

    }
}
