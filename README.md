# MangoSeal

**Encrypt an entire folder — contents *and* names — with one password, without
turning it into a giant archive.** MangoSeal walks a directory tree and replaces it,
in place, with an encrypted tree of the same shape: every file individually encrypted,
every file and folder name replaced by an opaque token. `unseal` puts it back,
bit-for-bit. It runs entirely offline — no cloud, no account, no telemetry, no AI.

Unlike an encrypted ZIP or RAR — one monolithic archive you must rewrite in full to
change a single file — MangoSeal keeps your data *as a tree*. Backup, copy, and sync
tools still work file-by-file and incrementally; only the files that changed move.

Coming from Cryptomator, or deciding between them? See
[MangoSeal vs Cryptomator](https://github.com/Luke-Tomasello/MangoSeal/wiki/MangoSeal-vs-Cryptomator).

## Videos

- [Creating Your First Vault](https://youtu.be/FdXgECten6Q)

## Two ways to use it

### Desktop app

Use **File → Seal Folder(s)…** to encrypt ordinary folders in place and open
the resulting vaults. Browse, find, and check files from the vault tree. **Export**
makes decrypted copies in a destination you choose and keeps the source sealed.
**Vault → Unseal in Place…** turns selected vaults back into ordinary folders and
removes them from the browser as they finish. **Vault → Change Password…** offers
a fast password change or a full vault key rotation.

### Command line

The `mangoseal` command line also seals and unseals folders — the same vaults the
desktop app opens. Run `mangoseal --help` for the full set of commands.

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

**Verified vault updates**
- Seal, unseal, and key rotation build the replacement tree beside the original,
  verify it by default, and then swap it into place. A fast password change
  verifies a new key record and replaces only `mango.db`.

**Private by design**
- Runs **100% offline** — no network, no telemetry, no cloud, no account, no AI.
- The CLI and Core have **no NuGet dependencies**. Argon2 is compiled in from source.

## Download

Download the desktop app or command-line tool from
[**Releases**](https://github.com/Luke-Tomasello/MangoSeal/releases/latest).
Both are self-contained.

- **Desktop** uses `MangoSeal-Desktop-<platform>.zip`.
- **Command line** uses `MangoSeal-<platform>.zip`.

Choose `win-x64` for Windows, `linux-x64` for Linux, `osx-x64` for Intel Macs,
or `osx-arm64` for Apple silicon. See [Download & Install](Docs/wiki/Download.md)
for launch instructions. Windows SmartScreen may warn about the unsigned
Windows executables.

## Build from source

You'll need the **.NET 8 SDK**.

```powershell
dotnet build MangoSeal.sln -c Release
```

Build a self-contained, single-file CLI with the following command.

```powershell
dotnet publish MangoSeal.csproj -c Release -r win-x64 --self-contained true -p:PublishSingleFile=true
```

### Run the desktop app from source

The desktop project restores its Avalonia packages from NuGet.

```powershell
dotnet run --project MangoSeal.Gui/MangoSeal.Gui.csproj -c Release
```

### Open vaults when launching the desktop app

Pass one or more vault folders or glob patterns to the desktop executable.
Quote paths with spaces and patterns containing `*` or `?` in the folder name.

```powershell
.\MangoSeal.Gui.exe "C:\Vaults\Photos" "D:\Vaults\Work Records"
.\MangoSeal.Gui.exe "C:\Temp\Documents*"
.\MangoSeal.Gui.exe "C:\Vaults\Photos" --password "example password"
```

Each glob adds the sealed vaults it matches. Use several patterns or mix them
with explicit paths.

MangoSeal prompts when you omit `--password`. If you supply one, it tries that
password once across the selected vaults and prompts for any that need a different
password. Use the prompt to keep the password out of command arguments and shell history.

## Command-line usage

The only bare argument is the target directory (or glob); everything else is an explicit switch.
Switches accept either `--name value` or Linux-style `--name=value`.

```
mangoseal seal    <dir|glob> [--strength balanced|strong|paranoid] [--no-verify] [--yes]
mangoseal unseal  <sealedTree|glob> [--no-verify] [--yes]
mangoseal passwd  <sealedTree|glob> [--new-password "value"] [--strength ...] [--yes]
mangoseal rekey   <sealedTree|glob> [--new-password "value"] [--upgrade] [--strength ...] [--no-verify] [--yes]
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
- **passwd** changes a vault's unlock password by replacing its protected key
  record. **rekey** rotates the vault key with a full encrypted rewrite.
  `rekey --upgrade` upgrades a vault created by an older MangoSeal. Both commands accept
  a new password through a confirmed prompt or `--new-password`. See
  [Changing a vault's password](https://github.com/Luke-Tomasello/MangoSeal/wiki/Changing-a-Password).
- **Batch (globbing).** `seal`, `unseal`, `passwd`, and `rekey` accept a **glob** target (containing `*` or
  `?`, e.g. `"Vaults\*"`) to act on many trees at once — `seal` on the plain folders it matches,
  the other commands on sealed vaults. A match in the wrong state (already sealed / already unsealed)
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
- **test** verifies one complete sealed vault **without extracting**. By default it decrypts
  every file to nothing and checks its AES-GCM authentication
  tags, so it detects a wrong password, truncation, or any corruption/tampering; `--quick` instead
  checks only each file's header and framed length (fast, but won't catch interior bit-rot). Nothing
  is written to disk. The top-level command exits `0` if every file passes and `2` if any fails.
  Inside `open`, `test [folder]` checks the current or specified folder and its descendants.
  Use `test /` to check all open vaults.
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
