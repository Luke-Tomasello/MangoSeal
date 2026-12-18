# Security Model

MangoSeal uses only well-established primitives from the .NET base class library (plus the
Argon2id reference implementation, compiled in from source). No custom ciphers.

## Key derivation with Argon2id

MangoSeal uses Argon2id with a random per-vault salt and the cost parameters
stored in `mango.db`. V1 derives the master key directly from the password.
V2 generates a random 256-bit master key and uses the Argon2id result as the
key-encryption key. MangoSeal uses AES-256-GCM to wrap the master key and
authenticates the version, KDF parameters, salt, and vault-specific tweak as
associated data. Each wrap gets a fresh salt and nonce. The v2 reader bounds the
KDF parameters before allocating memory.
[Argon2 RFC](https://www.rfc-editor.org/rfc/rfc9106.html),
[AES-GCM API](https://learn.microsoft.com/en-us/dotnet/api/system.security.cryptography.aesgcm.encrypt?view=net-8.0).

Fast password changes protect the same master key under a new password. Anyone
who kept the previous key record and knows its password can still recover that
master key. Rotate the vault key if that access needs to be cut off for the
current copy. Complete backups remain readable with their original passwords.
[Cryptomator's explanation of the same tradeoff](https://docs.cryptomator.org/desktop/password-and-recovery-key/).

## Key hierarchy

```
v1 master = Argon2id(password, salt)
v2 master = unwrap(mango.db, Argon2id(password, salt))
nameKey  = HMAC-SHA256(master, "name-key" || tweak)
fileKey  = HMAC-SHA256(master, "file-key")
perFile  = HKDF-SHA256(fileKey, salt = fileSalt,
                       info = label | flags | chunkSize | origSize | relativePath)
```

Every file gets its **own** subkey derived from a random per-file salt, so nonces never
collide across files, and the file's header fields and tokenized path are bound into the
subkey — relocating or tampering with a sealed file makes it fail authentication.

## File encryption: AES-256-GCM, streamed

Each file is encrypted with **AES-256-GCM** in fixed 1 MiB chunks. Each chunk is its own
authenticated record (ciphertext + 16-byte tag), with a counter nonce and the chunk index
plus a final-chunk flag bound in as additional authenticated data. Consequences:

- **Tamper-evident.** Any altered byte, a dropped or reordered chunk, a truncated file, or a
  chunk spliced in from another file all fail authentication; MangoSeal refuses the file
  rather than return forged plaintext.
- **Constant memory.** Files stream through a chunk at a time — a 2 GB file uses tens of MB of
  RAM — and there is no per-file size limit.

## Encrypted names

File and folder names are not stored. Each name becomes a token:

```
token = Base32( HMAC-SHA256(nameKey, parentPath || "/" || name)[:12 bytes] )   -> 20 chars
```

The mapping from token back to the real name lives in a per-directory `.mango.map`, which is
itself an encrypted `MS01` file. The sealed tree therefore reveals no names.

## Transactional safety

Seal, unseal, and key rotation build a separate tree and verify it by default.
During commit, MangoSeal moves the original aside and promotes the replacement.
Command-line and desktop conversions use the same read-only preflight. Lock
checks run before each target builds its working copy. Unseal stages decrypted
files beside the vault and reports their location if the working copy remains
after an error.

An interrupted rotation can leave the original at its backup path. The
[password and rotation guide](Changing-a-Password#interrupted-operations)
describes the recovery case.

Fast password changes verify the staged authenticated key record from disk
before replacing `mango.db`. The file contents and catalogs stay usable with
their original encryption keys. Each vault in a batch has its own transaction.

## What is protected — and what is not

**Protected:** file contents and file/folder names (both encrypted and authenticated).

**Not hidden (metadata by design):** because the sealed tree mirrors the original's shape,
an observer can still see the **number of files**, the **directory nesting**, and the
**approximate size of each file** (ciphertext is the plaintext size plus small per-chunk
overhead). If hiding sizes and counts matters for your threat model, pack the folder into a
single container first and seal that.

**No recovery.** There is no password escrow and no back door. A lost password means
unrecoverable data.
