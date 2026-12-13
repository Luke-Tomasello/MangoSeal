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

```
mangoseal seal   <directory> [password] [--strength balanced|strong|paranoid] [--no-verify]
mangoseal unseal <directory> [password] [--no-verify]
```

- **seal** encrypts the directory in place (contents *and* names); **unseal** restores it exactly.
- Omit the password and MangoSeal prompts for it without echo.
- `--strength` sets the Argon2id cost on **seal** (default **strong**: 64 MiB, 4 passes).
  **unseal** reads the cost stored in the sealed tree, so it needs no flag. Power users can
  override raw parameters with `--kdf-mem <MiB>`, `--kdf-time <passes>`, `--kdf-lanes <n>`.
- `--no-verify` (seal & unseal) skips the post-build verification pass — roughly **half the work**
  (one crypto pass per file instead of two), at the cost of not proving the new tree before it
  replaces the original. Verification is on by default; leave it on unless speed is critical.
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
