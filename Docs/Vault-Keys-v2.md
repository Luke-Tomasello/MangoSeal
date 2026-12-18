# Vault passwords and key rotation in MangoSeal v2

New seals use v2, with an independently generated per-vault master key. The
desktop offers both operations through **Vault → Change Password…**. A v1 vault
can be opened as it stands and upgraded during a verified rotation. CLI users
can explicitly create v1 vaults for older releases.

## What changes

| Operation | On disk | Cost and security |
| --- | --- | --- |
| **Rotate Vault Key** (full re-encryption) | Generate fresh keys, re-encrypt file contents and name catalogs, and regenerate filename tokens. | The verified rewrite takes time and temporary space for a second encrypted copy. Backup and sync see a rewritten tree. The current vault uses fresh keys. |
| **Key wrapping** (v2 **Change Password**) | Give each vault a random master key. Derive a key-encryption key from the password with Argon2id and store the authenticated, wrapped master key in `mango.db`. | Replacing the password or raising the Argon2id cost updates one metadata record. The expensive work is the password derivation. The current vault continues to use the same data and name keys. |

Both approaches use Argon2id. Key wrapping decouples password management from the
keys that encrypt content and names. It can support additional password or recovery
slots and controlled sharing later. Each vault can stay portable with its own key.
The first v2 design can use a single password slot. [Argon2 RFC](https://www.rfc-editor.org/rfc/rfc9106.html),
[example vault architecture](https://docs.cryptomator.org/security/architecture/).

With wrapping, someone who has the old password and a copy of the old key record
can still recover the master key for the current vault. Removing a password slot
removes it from the current metadata. Copies of a previous record still work with
the matching password. Full rotation gives the current vault fresh keys. Complete
older snapshots remain readable with their original credentials.
[Cryptomator's password change notes](https://docs.cryptomator.org/desktop/password-and-recovery-key/).

## What the current rewrite recovers

The desktop and default CLI rekey build and verify an encrypted sibling before
promoting it. The commit swaps complete directory trees. Each vault commits separately,
so a batch failure can leave completed vaults on their new password and pending
vaults on their old one. [Rekey flow](../MangoSeal.Core/VaultRekey.cs),
[directory commit](../MangoSeal.Core/Engine.cs).

| Point of interruption | Expected recovery state |
| --- | --- |
| While building or verifying | The original remains at the vault path. An incomplete `.rekey-working` sibling may remain, and a retry refuses to overwrite it. |
| Between the two commit renames | The original is at `.rekey-original`. An explicit single-target CLI rekey can move it back. If the working sibling still exists, the retry then stops and preserves that sibling. |
| After promotion, before backup cleanup finishes | The live vault uses the new password. Old encrypted data may remain in the backup sibling. |

The r17 recovery rule preserves unrelated sibling directories when the live vault
exists. Batch preflight is read-only. The restart path uses the presence of
`mango.db` as a hint when the live path is missing, so future recovery should
record and verify transaction ownership. The old rekey lock probe also moved
the source briefly to a randomly named sibling, outside the two-rename recovery.
Key rotation now uses the lock check without that probe. Treat power-loss durability as a separate
claim to establish on supported filesystems. [Lock probe](../MangoSeal.Core/LockChecker.cs),
[Linux directory durability](https://man7.org/linux/man-pages/man2/fsync.2.html).

On a disposable vault, the simulated interrupted swap with both siblings present
restored the original byte-for-byte and preserved the verified staged copy. The
CLI recovery, sibling-collision, and read-only preflight regressions passed.
A headless GUI check confirmed that the dialog and its owner reject close requests
once the operation starts. Cancel is available before starting. Forced termination
is an interruption of the transaction, covered by the recovery states above.
[CLI regression suite](../Tests/test_mangoseal.py),
[desktop dialog](../MangoSeal.Gui/ChangePasswordDialog.axaml.cs).

## V2 implementation

- **Authenticated key record.** AES-256-GCM authenticates the wrapped key.
  The associated data binds the record to its vault and format version. Validate the format and bound
  Argon2id settings before deriving a key. Verify the unwrap and vault identity
  before accepting the record. [NIST key wrapping guidance](https://csrc.nist.gov/pubs/sp/800/38/f/final).
- **Recoverable metadata replacement.** Fast changes flush and verify a uniquely
  named file beside the vault, then replace the existing key record in one file
  operation. A path-based mutex coordinates MangoSeal writers on the same host.
  The replace call retains an original key record during promotion and removes
  it on success. Interrupted staging and backup files stay outside the vault
  tree. Recovery preserves records when the live path cannot be restored.
  [Windows replacement failure outcomes](https://learn.microsoft.com/en-us/windows/win32/api/fileapifromapp/nf-fileapifromapp-replacefilefromappw).
- **Versioned migration.** Keep a v1 reader and a clear migration path. A migration
  that retires the v1 password-derived keys needs one verified rewrite under a
  fresh random vault key. Test migration, interrupted migration, old headers,
  damaged metadata, and retention of backup copies. In a v2 password-change test,
  expect writes only to `mango.db` and its transaction files.
- **Clear operation names.** The chooser describes **Change Password** as a fast
  credential update and **Rotate Vault Key** as a full rewrite. It explains the
  temporary space needed for rotation and calls out v1 upgrades before starting.
