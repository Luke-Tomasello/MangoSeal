# Exporting files

## Export from the desktop app

Select files, folders, or vault roots in the tree and click **Export**. A selected
root exports that whole vault. Clear the selection to export all open vaults.

Choose a destination outside the vaults. MangoSeal creates a subfolder for each
exported vault, preserving the original names and folder structure. If two vaults
have the same name, the second destination uses a suffix such as `Photos (2)`.
The exported copies are plaintext. The original vaults stay sealed.

## Command-line extraction

`extract` decrypts selected items **out** of a sealed tree to a destination **outside** the vault.
The sealed tree is never modified — this is the archiver-style "extract" that leaves the archive
intact. (If instead you want to turn the whole vault back into plaintext *in place*, use
[`unseal`](Getting-Started#unseal-a-folder).)

```
mangoseal extract <sealedTree> --to <dest> [--only "<path|glob>"]... [--force]
```

- `<sealedTree>` — one sealed tree (a directory with a `mango.db` at its root); the only bare argument.
- `--to <dest>` — where the decrypted files go (required). Created if it doesn't exist; **must be
  outside the vault**.
- The password is given with `--password`, piped on stdin, or by answering the prompt (never as a
  positional argument); quote it in PowerShell — see [Getting Started](Getting-Started#seal-a-folder).
- Switches may be written `--name value` or Linux-style `--name=value`.

Empty folders are reproduced too, so the extracted tree mirrors the original exactly.

## Extract everything

With no `--only`, the whole tree is decrypted under `<dest>`, mirroring its structure:

```
> mangoseal extract "I:\Vault\Photos" --to "D:\out"
[MangoSeal] Extracted 42 file(s) to D:\out.
```

## Extract just part of it

`--only` selects a **file**, a **folder** (its whole subtree), or a **glob**, relative to the tree
root. Repeat it to select several things. Globs use `*` (any run) and `?` (one character), matched
case-insensitively per path segment:

```
> mangoseal extract "I:\Vault\Photos" --to "D:\out" --only "BBQ at Mikes"
> mangoseal extract "I:\Vault\Photos" --to "D:\out" --only "*.jpg" --only "Vacation"
> mangoseal extract "I:\Vault\Photos" --to "D:\out" --only "Vacation/*.png"
```

Selected items keep their path **relative to the tree root** under `<dest>` — so
`--only "Vacation/beach.png"` lands at `D:\out\Vacation\beach.png`.

## Overwriting

If a destination file already exists, MangoSeal asks before replacing it:

```
Overwrite 'Vacation/beach.png'? [y]es/[n]o/[a]ll/[s]kip-all/[c]ancel:
```

- `y` / `n` — overwrite (or skip) just this file.
- `a` — overwrite this and all remaining collisions without asking again.
- `s` — skip this and all remaining collisions.
- `c` — cancel the rest of the extract (files already written stay).

`--force` overwrites everything without prompting. In a **non-interactive** run (output/input
redirected, scripts), there's no one to answer, so a collision **fails** unless you pass `--force`.

Overwriting is safe even with `--force`: each file is decrypted to a temporary sibling and moved
over the destination **only after it authenticates**. If the source is corrupt or tampered, that
file's extraction fails and the existing destination file is left exactly as it was — never
destroyed, truncated, or left half-written.

## Guards

- **The destination must be outside the vault** (not overridable). MangoSeal refuses a `<dest>` that
  is the sealed tree or anywhere inside it, so decrypted plaintext can't land back in the archive.
  *(The check compares resolved paths but does not follow a symlinked destination into the vault —
  don't point `<dest>` at a link into a sealed tree.)*
- **Existing files are never silently replaced** — see Overwriting above.

## Notes

- **Read-only on the vault.** extract only reads the sealed tree; the vault is byte-identical
  afterward. Only `mango.db`/`.mango.map` metadata is skipped — you get your original files back,
  with their real names.
- **Not transactional.** Unlike seal/unseal, extract writes plaintext straight to `<dest>`; if it
  fails partway (or you `cancel`), the files written so far remain. The end-of-run line reports how
  many were extracted, skipped, and failed.
- A wrong password fails before anything is written (exit `4`).
- `--only` and `--force` are valid only with `extract`; using them with another verb is an error.

Exit codes: `0` success · `1` usage/fatal (incl. destination inside the vault, or a collision with no
`--force` in a non-interactive run) · `2` operation failed / nothing matched / cancelled · `4` wrong
password.
