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

namespace MangoSeal.Core
{
    internal static partial class Engine
    {
        internal sealed class SealDb
        {
            private const byte LegacyVersion = 1;
            private const byte WrappedVersion = 2;
            private const int MasterSize = 32;
            private const int NonceSize = 12;
            private const int WrapSize = NonceSize + MasterSize + TAG_SIZE;
            private const int SaltSize = 128;
            private const int TweakSize = 128;

            private readonly byte _version;
            private readonly KdfParams _kdf;
            private readonly byte[] _salt;
            private readonly byte[] _tweak;
            private readonly byte[] _wrap;

            private SealDb(byte version, KdfParams kdf, byte[] salt, byte[] tweak, byte[] wrap)
            {
                _version = version;
                _kdf = kdf;
                _salt = salt;
                _tweak = tweak;
                _wrap = wrap;
            }

            public bool UsesWrappedKey => _version == WrappedVersion;
            public KdfParams Kdf => _kdf;

            public bool Matches(SealDb other) =>
                HeaderBytes().AsSpan().SequenceEqual(other.HeaderBytes()) && _wrap.AsSpan().SequenceEqual(other._wrap);

            public static (SealDb Db, CryptKeys Keys) Create(KdfParams kdf, string password, bool wrapKey)
            {
                if (wrapKey)
                    ValidateWrappedKdf(kdf);

                var db = new SealDb(wrapKey ? WrappedVersion : LegacyVersion, kdf,
                    RandomNumberGenerator.GetBytes(SaltSize), RandomNumberGenerator.GetBytes(TweakSize),
                    wrapKey ? new byte[WrapSize] : Array.Empty<byte>());
                if (!wrapKey)
                    return (db, db.Unlock(password));

                byte[] master = RandomNumberGenerator.GetBytes(MasterSize);
                try
                {
                    db.WrapKey(password, master);
                }
                catch
                {
                    CryptographicOperations.ZeroMemory(master);
                    throw;
                }
                return (db, ExpandKeys(master, db._tweak));
            }

            // A password change generates a new KEK and nonce. The vault's master key and
            // name-key tweak stay together, so both its data and name keys are reproducible.
            public SealDb Rewrap(string password, ReadOnlySpan<byte> master, KdfParams? newKdf)
            {
                if (!UsesWrappedKey)
                    throw new InvalidOperationException("This vault uses MangoSeal's original format; rotate its key to upgrade it before a fast password change.");

                KdfParams kdf = newKdf ?? _kdf;
                ValidateWrappedKdf(kdf);
                var db = new SealDb(WrappedVersion, kdf, RandomNumberGenerator.GetBytes(SaltSize),
                    _tweak, new byte[WrapSize]);
                db.WrapKey(password, master);
                return db;
            }

            public CryptKeys Unlock(string password)
            {
                byte[] derived = DeriveMaster(password, _salt, _kdf.TimeCost, _kdf.MemoryKiB, _kdf.Lanes, MasterSize);
                if (!UsesWrappedKey)
                    return ExpandKeys(derived, _tweak);

                byte[] master = new byte[MasterSize];
                try
                {
                    using var aes = new AesGcm(derived, TAG_SIZE);
                    ReadOnlySpan<byte> record = _wrap;
                    aes.Decrypt(record[..NonceSize], record.Slice(NonceSize, MasterSize),
                        record[^TAG_SIZE..], master, HeaderBytes());
                }
                catch
                {
                    CryptographicOperations.ZeroMemory(master);
                    throw;
                }
                finally
                {
                    CryptographicOperations.ZeroMemory(derived);
                }
                return ExpandKeys(master, _tweak);
            }

            private void WrapKey(string password, ReadOnlySpan<byte> master)
            {
                byte[] kek = DeriveMaster(password, _salt, _kdf.TimeCost, _kdf.MemoryKiB, _kdf.Lanes, MasterSize);
                try
                {
                    using var aes = new AesGcm(kek, TAG_SIZE);
                    Span<byte> record = _wrap;
                    RandomNumberGenerator.Fill(record[..NonceSize]);
                    aes.Encrypt(record[..NonceSize], master, record.Slice(NonceSize, MasterSize),
                        record[^TAG_SIZE..], HeaderBytes());
                }
                finally
                {
                    CryptographicOperations.ZeroMemory(kek);
                }
            }

            // V1 is the common header. V2 appends the AES-GCM nonce, wrapped 32-byte master
            // key and tag. The entire common header is AAD, including the vault-specific tweak.
            public static SealDb Load(string path)
            {
                using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
                using var reader = new BinaryReader(fs, Encoding.UTF8);
                if (Encoding.ASCII.GetString(reader.ReadBytes(4)) != DB_MAGIC)
                    throw new InvalidDataException("mango.db: bad magic");

                byte version = reader.ReadByte();
                if (version is not (LegacyVersion or WrappedVersion))
                    throw new InvalidDataException($"mango.db: unsupported version {version}");
                byte kdfTag = reader.ReadByte();
                if (kdfTag != KDF_ARGON2ID)
                    throw new InvalidDataException($"mango.db: unsupported kdf tag {kdfTag}");

                int saltLen = reader.ReadInt32();
                int tweakLen = reader.ReadInt32();
                var kdf = new KdfParams(reader.ReadInt32(), reader.ReadInt32(), reader.ReadInt32());
                bool wrapped = version == WrappedVersion;
                if (saltLen < 8 || tweakLen < 0 || saltLen > 4096 || tweakLen > 4096 ||
                    (long)saltLen + tweakLen > fs.Length - fs.Position)
                {
                    throw new InvalidDataException("mango.db: invalid salt or tweak size");
                }
                if (wrapped)
                {
                    ValidateWrappedKdf(kdf);
                    if (saltLen != SaltSize || tweakLen != TweakSize ||
                        fs.Length - fs.Position != SaltSize + TweakSize + WrapSize)
                    {
                        throw new InvalidDataException("mango.db: invalid wrapped key record size");
                    }
                }

                byte[] salt = reader.ReadBytes(saltLen);
                byte[] tweak = reader.ReadBytes(tweakLen);
                byte[] wrap = wrapped ? reader.ReadBytes(WrapSize) : Array.Empty<byte>();
                if (salt.Length != saltLen || tweak.Length != tweakLen || (wrapped && wrap.Length != WrapSize))
                    throw new InvalidDataException("mango.db: truncated");
                return new SealDb(version, kdf, salt, tweak, wrap);
            }

            // Check bounds before a corrupt wrapped header can drive the KDF allocation.
            private static void ValidateWrappedKdf(KdfParams kdf)
            {
                if (kdf.TimeCost is < 1 or > 32 || kdf.Lanes is < 1 or > 32 ||
                    kdf.MemoryKiB < 8 * kdf.Lanes || kdf.MemoryKiB > 2 * 1024 * 1024)
                {
                    throw new InvalidDataException("mango.db: Argon2id parameters outside the supported v2 range.");
                }
            }

            public void Save(string path, FileMode mode = FileMode.Create)
            {
                string? dir = Path.GetDirectoryName(path);
                if (!string.IsNullOrEmpty(dir))
                    Directory.CreateDirectory(dir);
                using var fs = new FileStream(path, mode, FileAccess.Write, FileShare.None);
                Save(fs);
            }

            public void Save(FileStream stream)
            {
                using var writer = new BinaryWriter(stream, Encoding.UTF8, leaveOpen: true);
                WriteHeader(writer);
                writer.Write(_wrap);
                writer.Flush();
                stream.Flush(flushToDisk: true);
            }

            public static void VerifySaved(string path, string password, CryptKeys expected)
            {
                CryptKeys check = Load(path).Unlock(password);
                try
                {
                    if (!CryptographicOperations.FixedTimeEquals(check.Master, expected.Master) ||
                        !CryptographicOperations.FixedTimeEquals(check.NameKey, expected.NameKey))
                    {
                        throw new InvalidDataException("The saved vault metadata does not unlock its encrypted tree.");
                    }
                }
                finally
                {
                    ZeroKeys(check);
                }
            }

            private byte[] HeaderBytes()
            {
                using var stream = new MemoryStream();
                using var writer = new BinaryWriter(stream, Encoding.UTF8, leaveOpen: true);
                WriteHeader(writer);
                writer.Flush();
                return stream.ToArray();
            }

            private void WriteHeader(BinaryWriter writer)
            {
                writer.Write(Encoding.ASCII.GetBytes(DB_MAGIC));
                writer.Write(_version);
                writer.Write(KDF_ARGON2ID);
                writer.Write(_salt.Length);
                writer.Write(_tweak.Length);
                writer.Write(_kdf.TimeCost);
                writer.Write(_kdf.MemoryKiB);
                writer.Write(_kdf.Lanes);
                writer.Write(_salt);
                writer.Write(_tweak);
            }
        }
    }
}
