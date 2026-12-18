# Changing a vault's password

MangoSeal offers two operations. Both keep the vault sealed throughout.

- **Change Password (fast)** replaces the protected key record in `mango.db`.
  The same vault key protects the current files and names. This works with v2 vaults.
- **Rotate Vault Key (slow)** generates fresh encryption keys and verifies a new
  encrypted copy before promoting it. It rewrites contents, catalogs, and filename
  tokens. Allow temporary space for a second encrypted copy of one vault at a time.

If an old password and a copy of its key record may have been exposed, rotate
the vault key. A saved v2 key record and its matching password can unlock the
same vault key even after a fast password change. A complete older backup can
still be opened with the credentials from that backup.
[Example of the same key-wrapping behavior](https://docs.cryptomator.org/desktop/password-and-recovery-key/).

## Desktop app

1. Open your vaults. Select the vaults you want to update. Selecting a file or folder
   includes its entire vault. An empty selection includes every open vault.
2. Choose **Vault → Change Password…** and review the count and full paths.
3. Choose the fast change or key rotation. Enter the current password and enter the
   new password twice. For rotation, you can leave both new password fields blank
   to keep the current password.

Every vault in the batch must share the current password. MangoSeal checks it
against every target before making changes. The progress dialog shows each
result. After rotation MangoSeal reopens the vault with its new keys. If the
batch stops, the results distinguish completed, failed, and pending vaults.

For a selection that includes v1 vaults, **Rotate Vault Key** performs their
one-time upgrade to v2. The chooser explains this before you start. After the
upgrade, those vaults can use fast changes. Opening an upgraded vault requires
a MangoSeal build that supports v2.

## Command line
```
mangoseal passwd <sealedTree|glob> [--new-password "value"] [--strength ...] [--yes]
mangoseal rekey  <sealedTree|glob> [--new-password "value"] [--upgrade] [--strength ...] [--yes]
```

`passwd` is the fast v2 password change. `rekey` rotates the vault key by rewriting
the tree. To rotate while keeping the same password, enter it again at the new
password prompt. `rekey` preserves the vault format by default. Add `--upgrade` to
perform a verified v1-to-v2 rewrite.

Both commands accept a glob of sealed vaults with a shared current password.
The current password comes from the prompt, `--password`, or stdin. When input is
redirected, supply the replacement with `--new-password`. Interactive prompts
keep passwords out of the command line and shell history.

The operation preserves the stored Argon2id cost by default. Use `--strength` or
`--kdf-*` to change it. Ordinary CLI rotation supports `--no-verify`. Upgrades
and fast password changes always verify their replacement.

## Interrupted operations

The fast change flushes and verifies a staged key record before replacing
`mango.db`. Before that replacement the existing password still opens the vault.
An interruption or replacement failure may leave a `.mango-key-*.tmp` candidate
and `.mango-key-*.bak` original record beside the vault. MangoSeal reports
recovery paths or a retained original when it encounters them during the update.
The original record still works with its old password.

Rotation builds a `.rekey-working` sibling. During promotion, MangoSeal moves the
original to `.rekey-original` and moves the verified replacement into place.
If the process exits between those moves, a single-target `rekey` can move the
original back. A remaining working sibling is preserved for review.

The key update returns exit `4` for failed authentication. A damaged vault,
occupied transaction path, or v1 target for the fast change returns `2`. Rotation
also refuses files added to the encrypted tree outside its catalog.
