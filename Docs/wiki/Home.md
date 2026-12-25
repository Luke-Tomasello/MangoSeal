# MangoSeal

**Encrypt an entire folder — contents *and* names — with one password, without turning
it into a giant archive.** MangoSeal replaces a directory tree, in place, with an
encrypted tree of the same shape: every file individually encrypted, every name an opaque
token. `unseal` restores it bit-for-bit. 100% offline — no cloud, no account, no telemetry, no AI.

- **Source & releases:** https://github.com/Luke-Tomasello/MangoSeal
- **License:** free software under the [GNU GPL v3 or later](https://www.gnu.org/licenses/gpl-3.0.html)

## Start here

- **[Browse sealed vaults](Browsing-Sealed-Trees)** — open, find, check, and export in the desktop app
- **[Export files](Extracting-Files)** — copy decrypted files to a destination you choose
- **[Password changes and key rotation](Changing-a-Password)** — choose a fast password change or a full key rotation
- **[Getting Started](Getting-Started)** — seal and unseal folders in the desktop app or CLI, passwords and strength
- **[Download & Install](Download)** — releases and building from source
- **[Security Model](Security-Model)** — how your data is protected, and what is (and isn't) hidden
- **[MangoSeal vs Cryptomator](MangoSeal-vs-Cryptomator)** — how the two compare, and which fits your workflow
- **[File Formats](File-Formats)** — the `mango.db`, `.mango.map`, and per-file (`MS01`) formats
- **[FAQ](FAQ)**

## Videos

- [Creating Your First Vault](https://youtu.be/FdXgECten6Q)

## At a glance

- **AES-256-GCM** streaming encryption — secret *and* tamper-evident, constant memory, no size cap
- **Argon2id** password hashing — memory-hard, GPU-resistant, tunable with `--strength`
- **Encrypted names** — the sealed tree reveals no file or folder names
- **Structure-preserving** — a tree of per-file ciphertext, not one monolithic archive; stays
  friendly to incremental backup/copy/sync
- **Transactional** — builds and verifies replacement trees before swapping them into place.
  A fast password change verifies and replaces the key record.
- **Dependency-free CLI** — pure managed code with Argon2 compiled in from source

## Support

MangoSeal is free and open source — no ads, no tracking, no paid features. If it's useful to you,
a tip helps support development:

- **Ko-fi** (one-off, PayPal or card): https://ko-fi.com/luketomasello
- **GitHub Sponsors**: https://github.com/sponsors/Luke-Tomasello

Thank you!
