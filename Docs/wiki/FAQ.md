# FAQ

### I lost my password. Can I get my data back?

No. There is no recovery, no escrow, and no back door. Argon2id + AES-256-GCM with a password
you alone hold means a lost password is unrecoverable data. Keep your password safe.

### How is this different from an encrypted ZIP or RAR?

An encrypted archive is one monolithic file: to change anything inside, the whole archive is
rewritten, and backing it up re-copies the whole thing. MangoSeal keeps your data **as a tree**
— one encrypted file per source file, mirrored folders — so incremental backup, copy, and sync
tools only move the files that actually changed. You also don't need a separate archive sitting
alongside the originals.

### What does a sealed folder reveal to someone who finds it?

Contents and names are encrypted. What remains visible is **structure**: the number of files,
how folders are nested, and each file's approximate size (ciphertext ≈ plaintext size plus a
little per-chunk overhead). If hiding sizes and counts matters, pack the folder into a single
container first and seal that. See [Security Model](Security-Model#what-is-protected--and-what-is-not).

### Can someone tamper with a sealed file without me noticing?

No. Every chunk is authenticated with AES-256-GCM, and the chunk order, the final-chunk marker,
the file's header, and its location in the tree are all bound into the authentication. Any edit,
truncation, reordering, or moving a sealed file between locations makes `unseal` fail rather than
return altered data.

### What if the computer crashes mid-seal?

Your original is safe. MangoSeal builds the new tree out-of-place and only commits — via atomic
directory renames — after verifying every file. An interrupted run leaves the original intact and
a leftover working directory you can delete. See [Transactional safety](Security-Model#transactional-safety).

### Does it compress?

No. MangoSeal encrypts; it does not compress. (Encrypted data does not compress anyway — compress
first if you need to, then seal.)

### Does it follow symbolic links / junctions?

No. Links are not followed or recreated in this version.

### Is it cross-platform?

The source is cross-platform (Windows, Linux, macOS). The current release ships a self-contained
**Windows (x64)** build; other platforms can build from source with the .NET 8 SDK.

### Does it need .NET installed, or any other dependencies?

The CLI release is self-contained. Building the CLI requires the .NET 8 SDK.
Building the desktop app also restores Avalonia from NuGet.

### When should I use the desktop app?

Use the desktop app to seal or unseal folders in place, browse and check vaults,
export copies, and change passwords. Use the command line for scripts and
command-line batches.
[Browse sealed trees](Browsing-Sealed-Trees#desktop-browser).

### How strong is the encryption, and can I make it stronger?

AES-256-GCM for data; Argon2id for the password. You can raise the Argon2id cost on `seal` with
`--strength strong` (default) or `--strength paranoid`, or set raw parameters. See
[Choosing strength](Getting-Started#choosing-strength).
