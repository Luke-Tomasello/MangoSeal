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
using static MangoSeal.Core.Engine;

namespace MangoSeal.Core
{
    public enum RekeyPhase { Reencrypting, Verifying, Committing }

    public readonly record struct RekeyProgress(RekeyPhase Phase, int FilesDone = 0, int TotalFiles = 0);
    public readonly record struct RekeyResult(string? RetainedBackup);

    public static class VaultRekey
    {
        // Read-only validation used for every vault before starting a batch.
        public static void ValidateTarget(string sealedRoot, string currentPassword)
        {
            TransactionPaths tx = TransactionPaths.ForRekey(sealedRoot);
            tx.ValidateAvailable();
            SealDb db = VaultPasswords.ReadSealedDatabase(tx.Source, sealedRoot);
            CryptKeys keys = VaultPasswords.UnlockRoot(tx.Source, db, currentPassword);
            try
            {
                RefuseUntrackedEntries(tx.Source, keys);
            }
            finally
            {
                ZeroKeys(keys);
            }
        }

        public static RekeyResult RotateKey(string sealedRoot, string currentPassword, string newPassword,
            bool upgradeLegacy = false, IProgress<RekeyProgress>? progress = null) =>
            RotateKey(sealedRoot, currentPassword, newPassword, newKdf: null, verify: true,
                upgradeLegacy, recover: false, TextWriter.Null, TextWriter.Null, progress);

        internal static RekeyResult RotateKey(string sealedRoot, string currentPassword, string newPassword,
            KdfParams? newKdf, bool verify, bool upgradeLegacy, bool recover,
            TextWriter output, TextWriter errors, IProgress<RekeyProgress>? progress = null)
        {
            ArgumentException.ThrowIfNullOrEmpty(currentPassword);
            ArgumentException.ThrowIfNullOrEmpty(newPassword);

            TransactionPaths tx = TransactionPaths.ForRekey(sealedRoot);
            using var ownership = VaultMutationLock.TryAcquire(tx.Source)
                ?? throw new VaultKeyException(2, $"Another MangoSeal operation is updating {tx.Source}.");
            if (recover)
                RecoverInterruptedRekey(tx, errors);

            SealDb oldDb = VaultPasswords.ReadSealedDatabase(tx.Source, sealedRoot);
            CryptKeys oldKeys = VaultPasswords.UnlockRoot(tx.Source, oldDb, currentPassword);
            if (upgradeLegacy)
                verify = true;
            CryptKeys? newKeys = null;
            bool workingStarted = false;
            try
            {
                // Repeat the read-only checks against the live tree before beginning this transaction.
                RefuseUntrackedEntries(tx.Source, oldKeys);
                tx.ValidateAvailable();

                string dbPath = Path.Combine(tx.Source, "mango.db");
                using var lockErrors = new StringWriter();
                if (!LockChecker.CheckLocks(tx.Source, dbPath, output, lockErrors))
                    throw new IOException(lockErrors.ToString().TrimEnd());

                var (newDb, replacementKeys) = SealDb.Create(newKdf ?? oldDb.Kdf, newPassword,
                    oldDb.UsesWrappedKey || upgradeLegacy);
                newKeys = replacementKeys;
                string workingDbPath = Path.Combine(tx.Working, "mango.db");

                newDb.Save(workingDbPath, FileMode.CreateNew);
                workingStarted = true;
                if (newDb.UsesWrappedKey)
                    SealDb.VerifySaved(workingDbPath, newPassword, replacementKeys);

                output.WriteLine(
                    $"[MangoSeal] Re-encrypting sealed tree with a new password:\n" +
                    $" - source:  {tx.Source}\n" +
                    $" - working: {tx.Working}\n" +
                    $" - db:      {workingDbPath}");
                progress?.Report(new RekeyProgress(RekeyPhase.Reencrypting));

                var manifest = BuildRekeyTree(tx.Source, tx.Working, oldKeys, replacementKeys, progress);
                if (verify)
                {
                    output.WriteLine("[MangoSeal] Verifying re-encrypted tree...");
                    VerifyRekeyTree(tx.Working, replacementKeys, manifest, output, progress);
                }
                else
                {
                    output.WriteLine("[MangoSeal] Skipping verification (--no-verify).");
                }

                output.WriteLine();
                output.WriteLine(verify
                    ? "[MangoSeal] Re-encrypted tree built and verified successfully."
                    : "[MangoSeal] Re-encrypted tree built successfully (unverified).");
                output.WriteLine("[MangoSeal] Committing transaction...");
                progress?.Report(new RekeyProgress(RekeyPhase.Committing));
                // A sync client or another app may have added files while we built the replacement.
                RefuseUntrackedEntries(tx.Source, oldKeys);
                if (!oldDb.Matches(SealDb.Load(dbPath)))
                    throw new IOException("The vault metadata changed during the rewrite. Review the vault and retry.");
                CommitTreeReplacement(tx);
                CleanupTransactionBackup(tx, errors);

                string? retainedBackup = Directory.Exists(tx.Backup) ? tx.Backup : null;
                output.WriteLine();
                output.WriteLine("[MangoSeal] Commit successful.");
                output.WriteLine($"[MangoSeal] Rekeyed tree: {tx.Source}");
                output.WriteLine(retainedBackup == null
                    ? "[MangoSeal] Original backup deleted."
                    : $"[MangoSeal] Original backup retained: {retainedBackup}");

                return new RekeyResult(retainedBackup);
            }
            catch (Exception ex) when (workingStarted && Directory.Exists(tx.Working))
            {
                throw new IOException($"{ex.Message}\nIncomplete working tree retained at {tx.Working}.", ex);
            }
            finally
            {
                ZeroKeys(oldKeys);
                if (newKeys is CryptKeys keys)
                    ZeroKeys(keys);
            }
        }

        private static void RefuseUntrackedEntries(string root, CryptKeys keys)
        {
            List<string> untracked = ScanSealedForUntracked(root, keys);
            if (untracked.Count > 0)
            {
                string paths = string.Join("\n", untracked.Take(20).Select(path => "  " + path));
                string remaining = untracked.Count > 20 ? $"\n  ... and {untracked.Count - 20} more." : "";
                throw new VaultKeyException(2,
                    $"[MangoSeal] Refusing to rekey. {untracked.Count} entries are present outside the vault catalog.\n{paths}{remaining}");
            }
        }

        // What the transform captured from the OLD (authenticated) plaintext, keyed by original path.
        // The verify pass re-derives the same from the NEW tree and must match exactly.
        private readonly struct RekeyEntry
        {
            public readonly bool IsDir;
            public readonly ulong Size;
            public readonly byte[]? Sha;   // SHA-256 of the plaintext (files only; null for directories)
            public RekeyEntry(bool isDir, ulong size, byte[]? sha) { IsDir = isDir; Size = size; Sha = sha; }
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
        private static void RecoverInterruptedRekey(TransactionPaths tx, TextWriter errors)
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
            errors.WriteLine(
                "[MangoSeal] A previous rekey was interrupted mid-commit; the original vault has been");
            errors.WriteLine(
                "restored. Remove any leftover .rekey-working folder before retrying.");
        }

        // Transform a sealed tree (oldKeys) into a new sealed tree (newKeys) out-of-place. Walks the old
        // tree by its catalogs, re-tokenizes every ORIGINAL name under the new name key, writes each new
        // map straight from memory, and streams every file ciphertext->ciphertext. Returns a manifest of
        // original path -> (type, size, plaintext SHA-256) built from the AUTHENTICATED old plaintext.
        private static Dictionary<string, RekeyEntry> BuildRekeyTree(
            string oldSealedRoot, string newWorkingRoot, CryptKeys oldKeys, CryptKeys newKeys, IProgress<RekeyProgress>? progress)
        {
            string oldRoot = Path.GetFullPath(oldSealedRoot);
            string newRoot = Path.GetFullPath(newWorkingRoot);
            Directory.CreateDirectory(newRoot);

            var tokenizer = new Tokenizer(newKeys.NameKey);
            var manifest = new Dictionary<string, RekeyEntry>(StringComparer.Ordinal);
            int filesDone = 0;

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
                        progress?.Report(new RekeyProgress(RekeyPhase.Reencrypting, ++filesDone));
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
            string newWorkingRoot, CryptKeys newKeys, Dictionary<string, RekeyEntry> expected,
            TextWriter output, IProgress<RekeyProgress>? progress)
        {
            string newRoot = Path.GetFullPath(newWorkingRoot);

            string dbPath = Path.Combine(newRoot, "mango.db");
            if (!File.Exists(dbPath))
                throw new InvalidDataException($"Missing mango.db in working tree: {dbPath}");
            _ = SealDb.Load(dbPath);

            var seen = new HashSet<string>(StringComparer.Ordinal);
            int directoryCount = 0, fileCount = 0;
            int totalFiles = expected.Values.Count(entry => !entry.IsDir);
            progress?.Report(new RekeyProgress(RekeyPhase.Verifying, 0, totalFiles));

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
                        progress?.Report(new RekeyProgress(RekeyPhase.Verifying, fileCount, totalFiles));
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

            output.WriteLine();
            output.WriteLine(
                $"[MangoSeal] Verification successful: {directoryCount} directories, {fileCount} files.");
        }
    }
}
