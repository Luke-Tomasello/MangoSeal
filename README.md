# MangoSeal

**Encrypt an entire folder — contents *and* names — with one password, without
turning it into a giant archive.** MangoSeal walks a directory tree and replaces it,
in place, with an encrypted tree of the same shape: every file individually encrypted,
every file and folder name replaced by an opaque token. `unseal` puts it back,
bit-for-bit. It runs entirely offline — no cloud, no account, no telemetry, no AI.

Unlike an encrypted ZIP or RAR — one monolithic archive you must rewrite in full to
change a single file — MangoSeal keeps your data *as a tree*. Backup, copy, and sync
tools still work file-by-file and incrementally; only the files that changed move.

## Why MangoSeal

**Strong, authenticated encryption**
- Every file is encrypted with **AES-256-GCM** in streaming chunks, so a file is both
  secret and tamper-evident: if a sealed file is altered, truncated, reordered, or moved,
  authentication fails and MangoSeal refuses it rather than return forged data.
- Your password is stretched with **Argon2id**, a modern memory-hard key-derivation
  function that resists brute-force and GPU cracking. Tune the cost with `--strength`.
- File and folder **names are encrypted too** — the sealed tree reveals no filenames.

**Structure-preserving, not a monolithic archive**
- The sealed tree mirrors the original's shape, one ciphertext file per source file, so
  incremental backup/copy/sync stays incremental — no multi-gigabyte archive to rewrite.
- **Constant memory**: files stream through in ~1 MiB chunks, so a 2 GB file seals in
  tens of megabytes of RAM. There is no per-file size ceiling.

**Transactional and safe**
- MangoSeal never edits in place. It builds the complete encrypted (or decrypted) tree
  **out-of-place**, **cryptographically verifies every file**, then commits atomically with
  directory renames. The original is untouched until the new tree is proven good, and any
  failure rolls back. It also pre-checks for locked files and names the process holding them.

**Private by design**
- Runs **100% offline** — no network, no telemetry, no cloud, no account, no AI.
- Pure managed code with **no NuGet dependencies** (Argon2 is compiled in from source).

## Download

Ready-to-run, self-contained Windows (x64) builds are published on the
[**Releases**](https://github.com/Luke-Tomasello/MangoSeal/releases/latest) page —
no .NET install required.

> **Note:** the GitHub release build is **not code-signed**, so Windows SmartScreen may
> warn on first run.

## Build from source

You'll need the **.NET 8 SDK**.

```powershell
dotnet build MangoSeal.sln -c Release
```

There are **no NuGet dependencies** — Argon2 (Isopoh) is included as source — so a
self-contained single-file build is just:

```powershell
dotnet publish MangoSeal.csproj -c Release -r win-x64 --self-contained true -p:PublishSingleFile=true
```

## Using it

The only bare argument is the target directory (or glob); everything else is an explicit switch.
Switches accept either `--name value` or Linux-style `--name=value`.

```
mangoseal seal    <dir|glob> [--strength balanced|strong|paranoid] [--no-verify] [--yes]
mangoseal unseal  <sealedTree|glob> [--no-verify] [--yes]
mangoseal rekey   <sealedTree|glob> [--new-password "value"] [--strength ...] [--no-verify] [--yes]
mangoseal peek    <dir|parent|glob> [--find "text"] [--flat]
mangoseal open    <dir|parent|glob>
mangoseal extract <sealedTree> --to <dest> [--only "path|glob"]... [--force]
mangoseal test    <sealedTree> [--quick]
mangoseal version                            (also --version, -v)
```

- **seal** encrypts the directory in place (contents *and* names); **unseal** restores it exactly.
  Your own files are always preserved — even one that happens to be named `mango.db` or `.mango.map`
  (those names are reserved only for MangoSeal's own metadata inside a sealed tree, so your copy is
  encrypted like any other file). Re-sealing an already-sealed tree is a no-op (exit `3`); a folder
  whose vault metadata is incomplete or unreadable is reported as a **damaged vault** and left
  untouched for recovery rather than sealed over or half-unsealed. **unseal** also refuses (leaving
  the tree intact) if it finds files that were dropped into the sealed tree *after* sealing — they
  aren't in the catalog, so unsealing would otherwise silently discard them; move them out first.
- **Password:** by default MangoSeal prompts for it without echo; or pass it with `--password <value>`
  or piped on stdin (`echo pw | mangoseal unseal <dir>`). The password is **never** a positional
  argument — a stray word on the command line is a usage error, not a silent password. A password given
  with `--password` is still visible in your shell history and the process list, so the prompt is the
  safe default. In **PowerShell**, quote the password — an unquoted leading `#` starts a comment (so
  `#secret` would be dropped before MangoSeal ever sees it), and `` $ ` ; | & ( ) `` and spaces are
  special too: `mangoseal unseal Vault --password '#secret'`.
- **rekey** changes a sealed vault's password without unsealing it first. Because the password is the
  root of the whole key tree, every file and name map is re-encrypted and re-tokenized — but it is
  done as one atomic, streaming pass directly from old ciphertext to new (no plaintext is ever written
  to disk), and the on-disk format is unchanged. Give the old password as you would to `unseal`, and
  the new one with `--new-password "value"` or by answering the twice-asked prompt (`--new-password`
  is required if input is piped, since stdin then carries only the old password). The vault's existing
  Argon2id cost is preserved unless you pass `--strength`/`--kdf-*` to raise it at the same time. A
  wrong old password changes nothing (exit `4`); if the tree has files added after sealing, rekey
  refuses just like `unseal` (exit `2`). An interrupted rekey leaves the original recoverable, and the
  next run restores it automatically.
- **Batch (globbing).** `seal`, `unseal`, and `rekey` also accept a **glob** target (containing `*` or
  `?`, e.g. `"Vaults\*"`) to act on many trees at once — `seal` on the plain folders it matches,
  `unseal`/`rekey` on the sealed vaults. A match in the wrong state (already sealed / already unsealed)
  is skipped with a note; a damaged vault is reported and left alone. Crucially, the **whole batch is
  validated first** — every target's state and password are checked, read-only, like `open` — so a
  wrong password or wrong state aborts the batch **before anything on disk changes**; only then does
  it process each tree as its own atomic transaction. (A folder that's open in another program is
  caught when its turn comes, not up front, so a lock can stop the batch partway — the trees already
  done stay done and the locked one is left untouched.) Because it is sequential (not one
  giant transaction), a batch of more than one tree asks for confirmation first; pass `--yes` to skip
  the prompt (required when input is redirected). A plain directory name (no `*`/`?`) is always a
  single target, so existing one-folder commands behave exactly as before.
- `--strength` sets the Argon2id cost on **seal** (default **strong**: 64 MiB, 4 passes).
  **unseal** reads the cost stored in the sealed tree, so it needs no flag. Power users can
  override raw parameters with `--kdf-mem <MiB>`, `--kdf-time <passes>`, `--kdf-lanes <n>`.
- `--no-verify` (seal, unseal & rekey) skips the post-build verification pass — roughly **half the work**
  (one crypto pass per file instead of two), at the cost of not proving the new tree before it
  replaces the original. Verification is on by default; leave it on unless speed is critical.
- **peek** lists the real file and folder names inside a sealed tree **without decrypting its
  contents** — read-only, nothing is written. Point it at one sealed tree, a parent of several,
  or a glob (e.g. `"Vault\*"`). `--find "text"` searches names across every matched tree and
  reports which ones contain it; `--flat` prints one path per line (no banner) for piping into
  `findstr`/`grep`.
- **open** is the interactive form of peek: enter the password once and roam one or more sealed
  trees in a small read-only shell with `ls`, `cd`, `tree`, `find`, and `test` (keys are derived
  once, kept for the session, then zeroed on exit; nothing is written to disk). Type `help` for
  commands, `quit` to leave.
- **extract** decrypts selected items **out** of a sealed tree to a destination **outside** the
  vault, leaving the vault sealed and untouched (unlike `unseal`, which restores the whole tree in
  place). Extract the whole tree, or use `--only "<path|glob>"` (repeatable) to pick a file, folder,
  or glob relative to the tree root (e.g. `--only "pics/*.jpg"`). If a destination file already
  exists you're prompted to overwrite (`y`/`n`/`all`/`skip-all`/`cancel`); `--force` overwrites
  without asking, and a non-interactive run refuses to overwrite unless `--force` is given. Each file
  is decrypted to a temporary sibling and moved into place only after it authenticates, so a failed
  or forced extraction from a corrupt source never destroys or truncates an existing destination file.
- **test** verifies a sealed tree is intact **without extracting** — like the Test command in
  WinRAR/7-Zip. By default it decrypts every file to nothing and checks its AES-GCM authentication
  tags, so it detects a wrong password, truncation, or any corruption/tampering; `--quick` instead
  checks only each file's header and framed length (fast, but won't catch interior bit-rot). Nothing
  is written to disk. Inside `open`, `test` verifies from where you're standing (the current folder,
  a subfolder, or `/` for the whole tree). Exit `0` if every file passes, `2` if any fails.
- Exit codes: `0` success · `1` usage/fatal · `2` operation failed · `3` already in that state · `4` wrong password.

> **Keep your password.** There is no recovery and no back door: lose the password and the
> data is gone. That is the point.

## Support

MangoSeal is free and open source — no ads, no tracking, no paid features. If it's useful to
you, a tip helps support development:

- **Ko-fi** (one-off, PayPal or card): https://ko-fi.com/luketomasello
- **GitHub Sponsors**: https://github.com/sponsors/Luke-Tomasello

Thank you!

## License

MangoSeal is free software, licensed under the **GNU General Public License, version 3** —
see [LICENSE.txt](LICENSE.txt). You may use, study, share, and modify it; if you distribute
it or a modified version, you must pass on the same freedoms under the GPL and make the
corresponding source available.

Copyright © 2025–2026 Luke Tomasello.

The bundled Argon2 implementation (Isopoh) is under its own, GPL-compatible license (CC0) —
see [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md).
