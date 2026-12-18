# File Formats

MangoSeal writes three kinds of artifact into a sealed tree. All multi-byte integers are
little-endian unless noted.

## `mango.db` — per-tree metadata

One file at the root of a sealed tree. Both versions hold the public
Argon2id inputs. V2 also stores an authenticated, encrypted copy of the
vault master key. New seals use v2 by default.

```
Common header:
  magic      "MSDB" (4 bytes)
  version    1 byte          1 = password-derived key, 2 = wrapped key
  kdfTag     1 byte          1 = Argon2id
  saltLen    4 bytes         128 in current writers
  tweakLen   4 bytes         128 in current writers
  timeCost   4 bytes         Argon2id passes
  memoryKiB  4 bytes         Argon2id memory in KiB
  lanes      4 bytes         Argon2id lanes
  salt       saltLen bytes
  tweak      tweakLen bytes

V2 suffix:
  wrapNonce  12 bytes        random AES-GCM nonce
  wrappedKey 32 bytes        encrypted random vault master key
  wrapTag    16 bytes        AES-GCM authentication tag
```

The v1 record ends after `tweak`. Argon2id directly derives its master key.
In v2, Argon2id derives the 256-bit key that unlocks the wrapped master key.
The AEAD authenticates the complete common header as associated data. A fast
password change writes a fresh salt and nonce, while preserving the vault master
key and its name-key tweak. Rotation generates fresh encryption keys and rewrites
the vault. [Security Model](Security-Model#key-hierarchy),
[Password changes and key rotation](Changing-a-Password).

## `MS01` — a sealed file

Every encrypted file (including each `.mango.map`) begins with this header, followed by the
chunked body:

```
Header:
  magic      "MS01" (4 bytes)
  flags      1 byte          bit 0 = path bound into the subkey; readers reject unknown bits
  fileSalt   16 bytes        random; salts this file's HKDF subkey
  chunkSize  4 bytes         plaintext bytes per chunk (default 1 MiB)
  origSize   8 bytes         original plaintext length

Body: one record per chunk, until origSize is consumed
  ciphertext (chunkSize bytes, less for the final chunk)
  tag        16 bytes        AES-256-GCM authentication tag
```

Per-chunk nonce = a 64-bit counter; per-chunk additional authenticated data = the chunk index
and a final-chunk flag. An empty file still emits exactly one empty, final chunk. This framing
is what makes truncation, reordering, and cross-file splicing fail authentication.

## `.mango.map` — per-directory name map

One `.mango.map` per directory, stored as an `MS01` file. Decrypted, it is a JSON array
mapping each token back to its real name:

```json
[
  { "Token": "ABCDEF...20chars", "Original": "report.pdf", "IsDir": false },
  { "Token": "GHIJKL...20chars", "Original": "Invoices",   "IsDir": true  }
]
```

The JSON property names (`Token`, `Original`, `IsDir`) are part of the on-disk format.

## Filename tokens

```
token = Base32-no-padding( HMAC-SHA256(nameKey, parentPath || "/" || name)[:12 bytes] )
```

12 bytes (96 bits) render to 20 filesystem-safe Base32 characters. If two names in one
directory ever produced the same token, MangoSeal appends `~1`, `~2`, … The real name is
always recovered from the `.mango.map`, not by reversing the token.
