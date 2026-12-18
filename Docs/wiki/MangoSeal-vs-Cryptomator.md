# MangoSeal vs Cryptomator

MangoSeal and [Cryptomator](https://cryptomator.org/) share the same core idea —
encrypt each file individually and replace every file and folder name with an opaque
token, while keeping the shape of the directory tree — but they solve different
problems. Both leave an encrypted folder you can drop into Google Drive,
Dropbox, or `rsync` and have it sync incrementally, file by file, instead of as one
giant archive. Where they differ is *how you work with the data*.

Both are free and open source. This page is about fit, not about one being "better"
than the other.

## Core differences

**Live virtual drive vs. at-rest sealing.** Cryptomator mounts a virtual drive (via
WinFsp, macFUSE, or FUSE) so you can open, edit, and save files directly in other apps
while it encrypts and decrypts on the fly. MangoSeal is an at-rest engine: files stay
sealed on disk until you deliberately **extract** a copy or **unseal** the folder in
place. There is no background service or filesystem driver.

**Metadata-only search.** Both tools replace every file and folder name on disk with an
opaque token — neither leaves readable names. The difference is how they map a name back:
MangoSeal keeps its name map in protected metadata (`mango.db` / `.mango.map`), so
`mangoseal peek --find` and the desktop browser decrypt only that catalog in memory and
search across thousands of names without touching file contents. Cryptomator encrypts
each name individually with no central catalog, so searching generally means browsing
the mounted drive.

**Integrity auditing as a command.** With `mangoseal test` — and verification on by
default after every seal — you can audit a whole cold-storage archive for silent
corruption, truncation, or tampering without writing any plaintext to disk. Cryptomator
verifies integrity as files are read through the virtual drive.

**CLI and automation.** MangoSeal ships a zero-dependency, single-file CLI with glob
targets (`Vaults\*`), batch pre-validation, and structured exit codes — handy for
scripted backups and cold storage. Cryptomator is GUI- and mobile-centric and has no
official native CLI.

## Side by side

| Dimension | MangoSeal | Cryptomator |
| --- | --- | --- |
| Primary workflow | Seal / unseal / extract — static state on disk | Live virtual drive — on-the-fly read/write (FUSE/WinFsp) |
| Cloud storage | Cloud-agnostic; output is ordinary files for any sync client or `rsync` | Cloud-first; built-in desktop and mobile integrations (Drive, Dropbox, OneDrive, iCloud) |
| Searching files | Instant metadata-only search (`peek --find`, desktop GUI), no payload decryption | OS search over the mounted virtual drive |
| Integrity & auditing | Dedicated `test` command plus default post-seal verification | Verified as files are read and written |
| Key derivation | Argon2id, tunable cost (`balanced` / `strong` / `paranoid`) | scrypt |
| Automation | Native single-file CLI: globbing, batch pre-validation, exit codes | GUI-focused; no official CLI |
| Dependencies | None for the CLI/Core (self-contained .NET 8; no drivers) | Needs a virtual-filesystem driver (WinFsp, macFUSE, FUSE) |
| Mobile apps | None (desktop app and CLI) | iOS and Android |

## Which fits?

If you want to **live-edit** files inside a synced cloud folder across a laptop and a
phone, Cryptomator is built for exactly that. If you want **verifiable, driver-free,
scriptable** encryption for local folders, external drives, cold backups, or
cloud-synced archives — with fast name search and selective extraction — that is the
spot MangoSeal aims for.
