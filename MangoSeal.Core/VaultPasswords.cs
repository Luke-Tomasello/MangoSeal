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
    internal sealed class VaultKeyException : Exception
    {
        internal int ExitCode { get; }
        internal VaultKeyException(int exitCode, string message) : base(message) => ExitCode = exitCode;
    }

    public static class VaultPasswords
    {
        // Validate the password and the root catalog without writing or scanning file contents.
        public static void ValidateTarget(string sealedRoot, string password)
        {
            string root = Path.TrimEndingDirectorySeparator(Path.GetFullPath(sealedRoot));
            var (_, keys) = UnlockWrappedVault(root, password);
            ZeroKeys(keys);
        }

        public static RekeyResult ChangePassword(string sealedRoot, string currentPassword, string newPassword) =>
            ChangePassword(sealedRoot, currentPassword, newPassword, newKdf: null);

        internal static RekeyResult ChangePassword(
            string sealedRoot, string currentPassword, string newPassword, KdfParams? newKdf)
        {
            ArgumentException.ThrowIfNullOrEmpty(currentPassword);
            ArgumentException.ThrowIfNullOrEmpty(newPassword);

            string root = Path.TrimEndingDirectorySeparator(Path.GetFullPath(sealedRoot));
            string parent = Path.GetDirectoryName(root)
                ?? throw new IOException("A vault must have a parent directory for its transaction file.");
            using var ownership = VaultMutationLock.TryAcquire(root)
                ?? throw new VaultKeyException(2, $"Another MangoSeal operation is updating {root}.");

            var (db, keys) = UnlockWrappedVault(root, currentPassword);
            bool ownsWorking = false;
            string dbPath = Path.Combine(root, "mango.db");
            // Keep the scratch record beside the vault. A process crash before publication
            // leaves the existing vault readable and the scratch file outside its inventory.
            string staging = Path.Combine(parent, $".mango-key-{Guid.NewGuid():N}");
            string working = staging + ".tmp";
            string backup = staging + ".bak";
            try
            {
                SealDb updated = db.Rewrap(newPassword, keys.Master, newKdf);
                using (var stream = new FileStream(working, FileMode.CreateNew, FileAccess.Write, FileShare.None))
                {
                    ownsWorking = true;
                    updated.Save(stream);
                }

                SealDb.VerifySaved(working, newPassword, keys);
                if (!db.Matches(SealDb.Load(dbPath)))
                    throw new IOException("The vault metadata changed while changing its password. Reopen the vault and retry.");

                // With a backup path, ReplaceFile can preserve the original on a failed
                // promotion. Keep recovery records if the live path cannot be restored.
                if (File.Exists(backup) || Directory.Exists(backup))
                    throw new IOException($"The vault metadata backup path is occupied: {backup}");
                try
                {
                    File.Replace(working, dbPath, backup);
                }
                catch (Exception replaceError)
                {
                    if (!File.Exists(dbPath) && File.Exists(backup))
                    {
                        try { File.Move(backup, dbPath); }
                        catch (Exception restoreError)
                        {
                            ownsWorking = false;
                            throw new IOException($"Could not restore {dbPath}. Recovery records are at {staging}.*.",
                                new AggregateException(replaceError, restoreError));
                        }
                    }

                    if (!File.Exists(dbPath) || File.Exists(backup))
                    {
                        ownsWorking = false;
                        throw new IOException($"Could not replace {dbPath}. Review the recovery records at {staging}.*.",
                            replaceError);
                    }
                    throw;
                }
                ownsWorking = false;
                return new RekeyResult(TryDelete(backup) ? null : backup);
            }
            finally
            {
                ZeroKeys(keys);
                if (ownsWorking)
                    TryDelete(working);
            }
        }

        private static bool TryDelete(string path)
        {
            try
            {
                File.Delete(path);
                return true;
            }
            catch (IOException) { return false; }
            catch (UnauthorizedAccessException) { return false; }
        }

        private static (SealDb Db, CryptKeys Keys) UnlockWrappedVault(string root, string password)
        {
            SealDb db = ReadSealedDatabase(root, root);
            if (!db.UsesWrappedKey)
                throw new VaultKeyException(2, "This v1 vault needs a one-time Rotate Vault Key upgrade before a fast password change.");

            return (db, UnlockRoot(root, db, password));
        }

        internal static SealDb ReadSealedDatabase(string root, string displayPath)
        {
            if (!Directory.Exists(root))
                throw new VaultKeyException(2, $"Target directory does not exist: {displayPath}");

            string dbPath = Path.Combine(root, "mango.db");
            switch (ClassifyVault(root, dbPath))
            {
                case VaultState.Plain:
                    throw new VaultKeyException(3, $"{displayPath}: not a sealed MangoSeal vault.");
                case VaultState.Damaged:
                    throw new VaultKeyException(2,
                        $"{displayPath}: the vault's mango.db or root name catalog is missing or damaged.");
            }
            return SealDb.Load(dbPath);
        }

        internal static CryptKeys UnlockRoot(string root, SealDb db, string password)
        {
            CryptKeys? keys = null;
            try
            {
                keys = db.Unlock(password);
                LoadMapReadOnly(Path.Combine(root, MAP_FILENAME), "", keys.Value);
                return keys.Value;
            }
            catch (Exception ex)
            {
                if (keys.HasValue)
                    ZeroKeys(keys.Value);
                if (ex is CryptographicException)
                    throw new VaultKeyException(4, "[MangoSeal] Invalid password or damaged vault authentication data.");
                throw;
            }
        }
    }
}
