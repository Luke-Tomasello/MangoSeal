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

using System.Buffers;
using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Serialization;
using Isopoh.Cryptography.Argon2;
using Isopoh.Cryptography.SecureArray;

namespace MangoSeal.Core
{
    internal static class Engine
    {
        // Password KDF: Argon2id (memory-hard). mango.db stores kdfTag + the Argon2 cost params per
        // archive, so unseal reproduces them with no flag and `seal --strength` can dial them up.
        internal const byte KDF_ARGON2ID = 1;              // mango.db kdfTag; reader fails closed on anything else
        internal const int ARGON_DEFAULT_TIME = 4;         // passes      (strong preset / default)
        internal const int ARGON_DEFAULT_MEM_KIB = 65_536; // 64 MiB
        internal const int ARGON_DEFAULT_LANES = 2;        // lanes = threads
        internal static readonly byte[] NAME_KEY_LABEL = Encoding.UTF8.GetBytes("name-key");
        internal static readonly byte[] FILE_KEY_LABEL = Encoding.UTF8.GetBytes("file-key");
        internal const string DB_MAGIC = "MSDB";  // mango.db magic
        internal const byte DB_VERSION = 1;
        internal const string FILE_MAGIC = "MS01"; // per-file header magic
        internal const string MAP_FILENAME = ".mango.map";
        internal const byte FILE_FLAG_AAD = 0x01;  // include path token as AAD
        internal const byte FILE_FLAG_KNOWN = FILE_FLAG_AAD;  // mask of defined flag bits; readers fail closed on anything else
        internal const int CHUNK_SIZE = 1 << 20;             // 1 MiB plaintext per AEAD chunk
        internal const int MAX_CHUNK_SIZE = 64 << 20;        // sanity cap when reading a header
        internal const int TAG_SIZE = 16;                    // AES-GCM tag
        internal const int HEADER_SIZE = 4 + 1 + 16 + 4 + 8; // magic|flags|fileSalt(16)|chunkSize(4)|origSize(8)
        internal static readonly byte[] FILE_KDF_LABEL = Encoding.UTF8.GetBytes("MangoSeal:file:v1");
                                                  // Inside class Program { ... }

        // On-disk name-map contract. These JSON property names ARE the format: never rename or
        // re-case them, and do not switch the serializer to a casing policy that would. New fields
        // (timestamps, attributes, ...) may be ADDED later — System.Text.Json ignores unknown
        // members on read, so older builds tolerate them.
        internal sealed class NameMapEntry
        {
            [JsonPropertyName("Token")] public string Token { get; set; } = "";
            [JsonPropertyName("Original")] public string Original { get; set; } = "";
            [JsonPropertyName("IsDir")] public bool IsDir { get; set; }
        }

        internal static class NameMapManager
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

            // Like SaveMapEncrypted, but NEVER writes the plaintext JSON to disk: serialize the catalog
            // in memory and stream it straight into a brand-new encrypted file. Used by rekey, where a
            // plaintext map on disk - even momentarily - would leak original filenames if interrupted.
            public static void SaveMapEncryptedToNew(
                string mapDestPath,
                string relTokParent,
                CryptKeys keys,
                List<NameMapEntry> entries)
            {
                if (mapDestPath == null) throw new ArgumentNullException(nameof(mapDestPath));
                if (entries == null) throw new ArgumentNullException(nameof(entries));

                string aad = string.IsNullOrEmpty(relTokParent)
                    ? MAP_FILENAME
                    : relTokParent.Replace(Path.DirectorySeparatorChar, '/') + "/" + MAP_FILENAME;

                byte[] json = System.Text.Json.JsonSerializer.SerializeToUtf8Bytes(entries);
                try
                {
                    string? dir = Path.GetDirectoryName(mapDestPath);
                    if (!string.IsNullOrEmpty(dir)) Directory.CreateDirectory(dir);

                    using var ms = new MemoryStream(json);
                    using var outFs = new FileStream(
                        mapDestPath, FileMode.CreateNew, FileAccess.Write, FileShare.None);
                    EncryptStream(ms, outFs, json.Length, aad, keys);
                    outFs.Flush(true);
                }
                finally
                {
                    Array.Clear(json, 0, json.Length);
                }
            }

        }

        // Whether a directory is a plain (unsealed) folder, a valid sealed vault, or a damaged vault.
        internal enum VaultState { Plain, Sealed, Damaged }

        // Classify a directory ROOT by its vault metadata and structure, not by stray content. Two
        // signals matter, both format-based so an ordinary file that merely shares a reserved name is
        // never mistaken for vault metadata: mango.db must bear the MSDB magic and parse, and the root
        // .mango.map must be a well-formed MS01 framed stream (a real encrypted map always is - it is
        // written through EncryptStream; see LooksLikeSealedFile, which validates the full header and the
        // exact framed length, so plain text that merely starts with "MS01" is not mistaken for a map). A
        // parseable mango.db paired with a genuine MS01 root map is a Sealed vault. A vault-grade mango.db
        // whose pairing is broken - the root map missing or not a valid MS01 stream, or an MSDB file that
        // will not parse - is a Damaged vault: the caller
        // reports it and leaves it intact for recovery rather than sealing over it or half-unsealing it.
        // With NO vault-grade mango.db but a genuine MS01 root map present, the directory WAS a vault
        // whose irreplaceable mango.db has gone missing - also Damaged (reported and left for recovery,
        // never claimed "already unsealed"). Only with no vault-grade mango.db and no MS01 map is the
        // directory Plain - even if it holds a file or folder named mango.db or .mango.map, since those
        // names are reserved only for metadata INSIDE a sealed tree; here they are ordinary content that
        // seal preserves, tokenized like any other name.
        internal static VaultState ClassifyVault(string targetDir, string dbPath)
        {
            bool mapIsVaultMap = LooksLikeSealedFile(Path.Combine(targetDir, MAP_FILENAME));
            DbKind db = InspectDb(dbPath);

            return db switch
            {
                DbKind.ValidVault   => mapIsVaultMap ? VaultState.Sealed : VaultState.Damaged,
                DbKind.CorruptVault => VaultState.Damaged,
                // Absent or NotVault mango.db. A genuine MS01 root map means a vault lost its db
                // (incomplete/damaged); anything else here is an ordinary folder (Plain).
                _                   => mapIsVaultMap ? VaultState.Damaged : VaultState.Plain,
            };
        }

        private enum DbKind { Absent, NotVault, ValidVault, CorruptVault }

        // Inspect a would-be mango.db. Absent: no file. NotVault: present but lacks the MSDB magic
        // (a user file that merely shares the name). ValidVault: parses as a MangoSeal database.
        // CorruptVault: bears the MSDB magic but will not parse (truncated/unsupported/garbled).
        private static DbKind InspectDb(string dbPath)
        {
            if (!File.Exists(dbPath))
                return DbKind.Absent;

            bool hasMagic;
            try
            {
                using var fs = new FileStream(dbPath, FileMode.Open, FileAccess.Read, FileShare.Read);
                Span<byte> magic = stackalloc byte[4];
                hasMagic = fs.Read(magic) == 4 && Encoding.ASCII.GetString(magic) == DB_MAGIC;
            }
            catch
            {
                // Present but unreadable: treat as a corrupt vault db (surfaced as Damaged) rather than
                // silently sealing over it.
                return DbKind.CorruptVault;
            }

            if (!hasMagic)
                return DbKind.NotVault;

            try
            {
                _ = SealDb.Load(dbPath);
                return DbKind.ValidVault;
            }
            catch
            {
                return DbKind.CorruptVault;
            }
        }

        // True if the file is MangoSeal ciphertext (an MS01 framed stream) rather than an ordinary file
        // that merely shares a reserved name - even one whose text happens to begin with "MS01". The
        // 4-byte magic alone is not enough, so this validates the whole 33-byte header the same way the
        // decryptor does (known flag bits, in-range chunk size) AND checks that the file length is
        // EXACTLY what a framed stream of the declared payload size would be: header + origSize
        // ciphertext bytes + one AES-GCM tag per chunk, with at least one (final) chunk even when empty.
        // Arbitrary text cannot satisfy that arithmetic by accident. The key is not needed. A missing,
        // too-short, or unreadable file returns false.
        private static bool LooksLikeSealedFile(string path)
        {
            try
            {
                using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
                long actualLen = fs.Length;
                if (actualLen < HEADER_SIZE) return false;

                Span<byte> hdr = stackalloc byte[HEADER_SIZE];
                if (fs.Read(hdr) != HEADER_SIZE) return false;

                if (Encoding.ASCII.GetString(hdr.Slice(0, 4)) != FILE_MAGIC) return false;

                byte flags = hdr[4];
                if ((flags & ~FILE_FLAG_KNOWN) != 0) return false;   // unknown flag bits: not a file we wrote

                int chunkSize = BinaryPrimitives.ReadInt32LittleEndian(hdr.Slice(21, 4));
                if (chunkSize <= 0 || chunkSize > MAX_CHUNK_SIZE) return false;

                ulong origSize = BinaryPrimitives.ReadUInt64LittleEndian(hdr.Slice(25, 8));
                if (origSize > (ulong)actualLen) return false;       // ciphertext alone can't exceed the file

                ulong nChunks = origSize == 0
                    ? 1UL
                    : (origSize + (ulong)chunkSize - 1) / (ulong)chunkSize;
                ulong expectedLen = (ulong)HEADER_SIZE + origSize + nChunks * (ulong)TAG_SIZE;

                return expectedLen == (ulong)actualLen;
            }
            catch { return false; }
        }

        // ────────────────────────────────────────────────────────────────────────
        // File crypto
        // ────────────────────────────────────────────────────────────────────────
        internal static void EncryptFileInPlace(string filePath, string relTokenPath, CryptKeys keys)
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
        internal static void EncryptFileTo(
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
        internal static byte[] DecryptFileToMemory(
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

        // Fully authenticate a sealed file and return the SHA-256 of its plaintext WITHOUT buffering the
        // whole file: decrypt chunk-by-chunk straight into an incremental hash. Throws on any auth
        // failure. Used by rekey verification to confirm the new ciphertext decrypts to exactly the same
        // bytes the transform captured from the old ciphertext.
        internal static byte[] HashDecryptedFile(
            string encPath, string relTokenPath, CryptKeys keys, out ulong origSize)
        {
            using var fs = new FileStream(encPath, FileMode.Open, FileAccess.Read, FileShare.Read);
            using var sha = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
            origSize = DecryptCore(fs, relTokenPath, keys, (buf, len) => sha.AppendData(buf, 0, len));
            return sha.GetHashAndReset();
        }
        internal static void DecryptFileTo(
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

        // Verify a sealed file WITHOUT writing any plaintext. Two tiers:
        //   full  (quick=false): stream the whole ciphertext through AES-GCM into a null sink, so
        //         every chunk's auth tag is checked - detects wrong password, truncation, header
        //         tamper AND interior bit-rot. Cost ~ a decrypt minus the disk write.
        //   quick (quick=true):  validate only the MS01 header and that the on-disk length matches
        //         the framing the header implies - cheap (O(1) per file), catches missing/truncated/
        //         bad-header files but NOT interior corruption (tags are not checked).
        // Returns (true, null) on success, else (false, reason) describing the first problem found.
        internal static (bool Ok, string? Reason) VerifyFile(
            string sourcePath, string relTokenPath, CryptKeys keys, bool quick)
        {
            try
            {
                using var inFs = new FileStream(
                    sourcePath, FileMode.Open, FileAccess.Read, FileShare.Read);

                if (!quick)
                {
                    DecryptCore(inFs, relTokenPath, keys, static (_, _) => { });
                    return (true, null);
                }

                long fileLen = inFs.Length;
                Span<byte> hdr = stackalloc byte[HEADER_SIZE];
                inFs.ReadExactly(hdr);

                if (Encoding.ASCII.GetString(hdr.Slice(0, 4)) != FILE_MAGIC)
                    return (false, "not a MangoSeal file (bad magic)");

                byte flags = hdr[4];
                if ((flags & ~FILE_FLAG_KNOWN) != 0)
                    return (false, $"unsupported flags 0x{flags:X2} (sealed by a newer version?)");

                int chunkSize = BinaryPrimitives.ReadInt32LittleEndian(hdr.Slice(21, 4));
                ulong origSize = BinaryPrimitives.ReadUInt64LittleEndian(hdr.Slice(25, 8));
                if (chunkSize <= 0 || chunkSize > MAX_CHUNK_SIZE)
                    return (false, $"invalid chunk size in header ({chunkSize})");

                // An empty file still frames exactly one final (empty) chunk, hence the max(_,1).
                ulong numChunks = origSize == 0
                    ? 1
                    : (origSize + (ulong)chunkSize - 1) / (ulong)chunkSize;
                long expected = HEADER_SIZE + (long)origSize + (long)(numChunks * (ulong)TAG_SIZE);
                if (fileLen != expected)
                    return (false, $"size mismatch (header implies {expected} bytes, file has {fileLen})");

                return (true, null);
            }
            catch (CryptographicException)
            {
                return (false, "authentication failed (corrupt or tampered)");
            }
            catch (EndOfStreamException)
            {
                return (false, "truncated (file ended early)");
            }
            catch (InvalidDataException ex)
            {
                return (false, ex.Message);
            }
            catch (FileNotFoundException)
            {
                return (false, "file missing");
            }
            catch (DirectoryNotFoundException)
            {
                return (false, "file missing");
            }
            catch (IOException ex)
            {
                return (false, ex.Message);
            }
        }

        internal static void DecryptFileInPlace(string filePath, string relTokenPath, CryptKeys keys, out ulong origSize)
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

        internal static byte[] DeriveFileKey(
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

        internal static void FillChunkNonce(Span<byte> nonce, ulong index)
        {
            nonce.Clear();
            BinaryPrimitives.WriteUInt64BigEndian(nonce.Slice(4, 8), index);
        }

        internal static byte[] ChunkAad(ulong index, bool final)
        {
            byte[] aad = new byte[9];
            BinaryPrimitives.WriteUInt64LittleEndian(aad.AsSpan(0, 8), index);
            aad[8] = (byte)(final ? 1 : 0);
            return aad;
        }

        // Encrypt plainLen bytes from inFs to outFs as a framed MS01 stream.
        internal static void EncryptStream(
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
        internal static ulong DecryptCore(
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

        // Re-encrypt one MS01 file from oldKeys to newKeys WITHOUT ever materializing the whole
        // plaintext: stream it chunk-by-chunk (≤1 chunk of plaintext in RAM, none on disk). This
        // interleaves the DecryptCore read half and the EncryptStream write half. The new stream reuses
        // the old chunk size and plaintext length, so chunks map 1:1. The old stream is FULLY
        // authenticated as we go - final-chunk AAD and no-trailing-data, exactly like DecryptCore - so a
        // corrupt/tampered/truncated source aborts the transform. The SHA-256 of the authenticated
        // plaintext is returned so the caller can verify the new file decrypts to the same bytes.
        internal static void RekeyStream(
            Stream inOld, Stream outNew,
            string oldRelTok, string newRelTok,
            CryptKeys oldKeys, CryptKeys newKeys,
            out byte[] plaintextSha256, out ulong origSize)
        {
            // ---- read + validate the OLD header (mirrors DecryptCore) ----
            Span<byte> inHdr = stackalloc byte[HEADER_SIZE];
            inOld.ReadExactly(inHdr);

            if (Encoding.ASCII.GetString(inHdr.Slice(0, 4)) != FILE_MAGIC)
                throw new InvalidDataException("Not a MangoSeal (MS01) file: bad magic.");

            byte oldFlags = inHdr[4];
            if ((oldFlags & ~FILE_FLAG_KNOWN) != 0)
                throw new InvalidDataException(
                    $"Unsupported MangoSeal flags 0x{oldFlags:X2} (file sealed by a newer version?).");

            byte[] oldFileSalt = inHdr.Slice(5, 16).ToArray();
            int chunkSize = BinaryPrimitives.ReadInt32LittleEndian(inHdr.Slice(21, 4));
            origSize = BinaryPrimitives.ReadUInt64LittleEndian(inHdr.Slice(25, 8));

            if (chunkSize <= 0 || chunkSize > MAX_CHUNK_SIZE)
                throw new InvalidDataException($"Invalid chunk size in MangoSeal header: {chunkSize}");

            // ---- write the NEW header (mirrors EncryptStream), reusing chunkSize & origSize ----
            byte newFlags = FILE_FLAG_AAD;
            byte[] newFileSalt = RandomNumberGenerator.GetBytes(16);

            Span<byte> outHdr = stackalloc byte[HEADER_SIZE];
            Encoding.ASCII.GetBytes(FILE_MAGIC, outHdr.Slice(0, 4));
            outHdr[4] = newFlags;
            newFileSalt.CopyTo(outHdr.Slice(5, 16));
            BinaryPrimitives.WriteInt32LittleEndian(outHdr.Slice(21, 4), chunkSize);
            BinaryPrimitives.WriteUInt64LittleEndian(outHdr.Slice(25, 8), origSize);
            outNew.Write(outHdr);

            byte[] oldKey = DeriveFileKey(oldKeys.FileKey, oldFileSalt, oldFlags, chunkSize, origSize, oldRelTok);
            byte[] newKey = DeriveFileKey(newKeys.FileKey, newFileSalt, newFlags, chunkSize, origSize, newRelTok);

            byte[] ctIn = new byte[chunkSize];
            byte[] pt = new byte[chunkSize];
            byte[] ctOut = new byte[chunkSize];
            byte[] tagIn = new byte[TAG_SIZE];
            byte[] tagOut = new byte[TAG_SIZE];
            Span<byte> nonce = stackalloc byte[12];

            using var sha = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);

            try
            {
                using var aesOld = new AesGcm(oldKey, TAG_SIZE);
                using var aesNew = new AesGcm(newKey, TAG_SIZE);
                ulong produced = 0;
                ulong index = 0;

                // do/while so a zero-byte file still reads+writes its one empty, final chunk.
                do
                {
                    ulong remainBefore = origSize - produced;
                    int want = (int)Math.Min((ulong)chunkSize, remainBefore);
                    bool final = (remainBefore - (ulong)want) == 0;

                    inOld.ReadExactly(ctIn.AsSpan(0, want));
                    inOld.ReadExactly(tagIn.AsSpan(0, TAG_SIZE));

                    FillChunkNonce(nonce, index);
                    byte[] aad = ChunkAad(index, final);

                    // Decrypt under the OLD key (authenticates order + finality), then re-encrypt the
                    // SAME plaintext under the NEW key with the SAME nonce/index/final (safe: a counter
                    // nonce is unique per key, and oldKey != newKey).
                    aesOld.Decrypt(nonce, ctIn.AsSpan(0, want), tagIn.AsSpan(0, TAG_SIZE), pt.AsSpan(0, want), aad);
                    sha.AppendData(pt, 0, want);
                    aesNew.Encrypt(nonce, pt.AsSpan(0, want), ctOut.AsSpan(0, want), tagOut.AsSpan(0, TAG_SIZE), aad);

                    outNew.Write(ctOut, 0, want);
                    outNew.Write(tagOut, 0, TAG_SIZE);

                    produced += (ulong)want;
                    index++;
                }
                while (produced < origSize);

                // The old stream must end exactly at the final tag - no trailing bytes.
                if (inOld.CanSeek && inOld.Position != inOld.Length)
                    throw new InvalidDataException("Trailing data after final MangoSeal chunk.");

                outNew.Flush();
                plaintextSha256 = sha.GetHashAndReset();
            }
            finally
            {
                Array.Clear(oldKey, 0, oldKey.Length);
                Array.Clear(newKey, 0, newKey.Length);
                Array.Clear(ctIn, 0, ctIn.Length);
                Array.Clear(pt, 0, pt.Length);
                Array.Clear(ctOut, 0, ctOut.Length);
                Array.Clear(tagIn, 0, tagIn.Length);
                Array.Clear(tagOut, 0, tagOut.Length);
            }
        }

        // Stream-decrypt `encPath` and verify it byte-for-byte against `referencePath`
        // without buffering either file whole. Throws on any mismatch.
        internal static ulong DecryptAndCompare(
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

        internal static void AtomicReplace(string tmp, string dest)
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
        internal sealed class Tokenizer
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
        internal sealed class SealDb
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
        internal readonly struct KdfParams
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

        internal readonly struct CryptKeys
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
        internal static byte[] DeriveMaster(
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

        internal static byte[] RunArgon2id(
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
        internal static List<NameMapEntry> LoadMapReadOnly(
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

        // ── Read-only name tree (peek / workbench) ───────────────────────────────
        // Decrypts the .mango.map catalog into an in-memory tree of ORIGINAL names without
        // writing anything back to disk (uses LoadMapReadOnly -> DecryptFileToMemory). Both
        // `peek` and the interactive workbench consume this; file contents are never touched.
        internal sealed class PeekNode
        {
            public string Name = "";
            public bool IsDir;
            // Tokenized path from the tree root ("/"-joined), as used for on-disk location AND the
            // per-file key binding. Empty on the tree root. Needed by extract; ignored by peek/open.
            public string RelTokenPath = "";
            public List<PeekNode> Children = new();
        }

        // Natural (logical) name order: a run of digits compares by numeric value, so
        // "documents2" sorts before "documents10" (the way Windows Explorer orders names),
        // not after it under plain character-by-character comparison. Case-insensitive and
        // culture-invariant with no P/Invoke, so it behaves identically on Windows, Linux
        // and macOS.
        internal sealed class NaturalComparer : IComparer<string>
        {
            public static readonly NaturalComparer Instance = new();

            public int Compare(string? a, string? b)
            {
                if (ReferenceEquals(a, b)) return 0;
                if (a is null) return -1;
                if (b is null) return 1;

                int ia = 0, ib = 0;
                while (ia < a.Length && ib < b.Length)
                {
                    char ca = a[ia], cb = b[ib];

                    if (char.IsDigit(ca) && char.IsDigit(cb))
                    {
                        int sa = ia, sb = ib;
                        while (ia < a.Length && char.IsDigit(a[ia])) ia++;
                        while (ib < b.Length && char.IsDigit(b[ib])) ib++;

                        // Strip leading zeros (but keep at least one digit).
                        int za = sa; while (za < ia - 1 && a[za] == '0') za++;
                        int zb = sb; while (zb < ib - 1 && b[zb] == '0') zb++;

                        // More significant digits => larger number.
                        int la = ia - za, lb = ib - zb;
                        if (la != lb) return la < lb ? -1 : 1;
                        for (int k = 0; k < la; k++)
                        {
                            int d = a[za + k] - b[zb + k];
                            if (d != 0) return d < 0 ? -1 : 1;
                        }
                        // Numerically equal: fewer leading zeros sorts first (stable, deterministic).
                        int lza = za - sa, lzb = zb - sb;
                        if (lza != lzb) return lza < lzb ? -1 : 1;
                        continue;
                    }

                    char fa = char.ToUpperInvariant(ca), fb = char.ToUpperInvariant(cb);
                    if (fa != fb) return fa < fb ? -1 : 1;
                    ia++; ib++;
                }

                // Shorter remaining tail sorts first.
                int ra = a.Length - ia, rb = b.Length - ib;
                return ra == rb ? 0 : (ra < rb ? -1 : 1);
            }
        }

        internal static PeekNode ReadSealedTree(string sealedRootFull, string rootDisplayName, CryptKeys keys)
        {
            var root = new PeekNode { Name = rootDisplayName, IsDir = true };
            ReadSealedInto(root, sealedRootFull, "", keys);
            return root;
        }

        private static void ReadSealedInto(PeekNode parent, string sealedDir, string relTok, CryptKeys keys)
        {
            string mapPath = Path.Combine(sealedDir, MAP_FILENAME);
            if (!File.Exists(mapPath))
                return;

            List<NameMapEntry> entries = LoadMapReadOnly(mapPath, relTok, keys);

            foreach (NameMapEntry e in entries
                .OrderByDescending(x => x.IsDir)
                .ThenBy(x => x.Original, NaturalComparer.Instance))
            {
                string nodeRelTok = string.IsNullOrEmpty(relTok)
                    ? e.Token
                    : relTok + "/" + e.Token;

                var node = new PeekNode { Name = e.Original, IsDir = e.IsDir, RelTokenPath = nodeRelTok };
                parent.Children.Add(node);

                if (e.IsDir)
                {
                    string childSealed = Path.Combine(sealedDir, e.Token);
                    ReadSealedInto(node, childSealed, nodeRelTok, keys);
                }
            }
        }

        internal static void CleanupTransactionBackup(TransactionPaths tx)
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
        internal static void CommitSealTransaction(TransactionPaths tx)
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
        internal static void CommitUnsealTransaction(TransactionPaths tx)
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
        // The rekeyed tree is sealed (ciphertext) just like the original, so commit is the same
        // two-move swap: move the original aside to the backup, then promote the re-encrypted tree.
        // RecoverInterruptedRekey (in the CLI) knows how to finish/undo a swap interrupted between the
        // two moves on a later run.
        internal static void CommitRekeyTransaction(TransactionPaths tx)
        {
            bool sourceMovedToBackup = false;

            try
            {
                // 1) Move the original (old-password) sealed tree out of the way.
                Directory.Move(tx.Source, tx.Backup);
                sourceMovedToBackup = true;

                // 2) Promote the fully-built and verified re-encrypted tree.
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
                        Console.Error.WriteLine("[CRITICAL] MangoSeal rekey commit rollback failed.");
                        Console.Error.WriteLine(rollbackEx.Message);
                        Console.Error.WriteLine();
                        Console.Error.WriteLine($"Original (old-password) tree may remain at: {tx.Backup}");
                    }
                }

                throw;
            }
        }
        internal static IEnumerable<DirectoryInfo> WalkDirectoriesPreOrder(DirectoryInfo root)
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

        internal static IEnumerable<DirectoryInfo> WalkDirectoriesPostOrder(DirectoryInfo root)
        {
            foreach (var dir in WalkDirectoriesPreOrder(root).Reverse())
                yield return dir;
        }

        internal static bool IsSymlink(FileSystemInfo fsi)
        {
            return fsi.LinkTarget != null; // .NET exposes non-null for reparse points/symlinks
        }

        internal static void SafeMoveFile(string src, string dest)
        {
            string? dir = Path.GetDirectoryName(dest);
            if (!string.IsNullOrEmpty(dir) && !Directory.Exists(dir)) Directory.CreateDirectory(dir);
            if (File.Exists(dest)) File.Delete(dest);
            File.Move(src, dest);
        }

        internal static void SafeMoveDirectory(string src, string dest)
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
        internal static byte[] Concat(byte[] a, byte[] b)
        {
            byte[] result = new byte[a.Length + b.Length];
            Buffer.BlockCopy(a, 0, result, 0, a.Length);
            Buffer.BlockCopy(b, 0, result, a.Length, b.Length);
            return result;
        }

        internal static string GetRelativePath(string root, string full)
        {
            root = Path.GetFullPath(root).TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
            full = Path.GetFullPath(full);
            if (!full.StartsWith(root, PathComparison)) return full;
            string rel = full.Substring(root.Length);
            return rel.TrimStart(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
        }

        // File paths compare case-insensitively on Windows and macOS (their default filesystems),
        // and case-sensitively on Linux.
        internal static readonly StringComparison PathComparison =
            OperatingSystem.IsWindows() || OperatingSystem.IsMacOS()
                ? StringComparison.OrdinalIgnoreCase
                : StringComparison.Ordinal;

        internal static bool PathsEqual(string a, string b)
        {
            return string.Equals(Path.GetFullPath(a).TrimEnd('\\', '/'), Path.GetFullPath(b).TrimEnd('\\', '/'), PathComparison);
        }

        internal sealed class TransactionPaths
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

            public static TransactionPaths ForRekey(string sourceDir)
            {
                string source = NormalizeDirectoryPath(sourceDir);

                return new TransactionPaths(
                    source,
                    source + ".rekey-working",
                    source + ".rekey-original");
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
