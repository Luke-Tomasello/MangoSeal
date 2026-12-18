# Getting Started

## Install

Download the self-contained Windows (x64) build from the
[Releases](https://github.com/Luke-Tomasello/MangoSeal/releases/latest) page — no .NET
install required — or [build from source](Download). The command-line program is a single executable,
`mangoseal.exe`.

Both the desktop app and the CLI can seal and unseal folders in place. Open sealed
vaults in the [desktop browser](Browsing-Sealed-Trees#desktop-browser) to browse,
check, or export copies of files. See [Changing a vault's password](Changing-a-Password)
for password changes and key rotation.

## Seal a folder

### In the desktop app

Choose **File → Seal Folder(s)…** and pick a folder or the common parent of
several folders. When you pick a parent, check the subfolders to seal or choose
**This whole folder**. **Select All Subfolders** checks the listed subfolders.
Review the selection, enter the password twice, and choose **Seal in Place**.
MangoSeal encrypts those folders at their original paths and opens the
successful vaults as the new browsing set. Canceling before the rewrite
returns to the previous browser.

### On the command line

```
mangoseal seal "C:\path\to\MyFolder"
```

The only bare argument is the folder (or a glob). Everything else is a switch, written either
`--name value` or Linux-style `--name=value`.

MangoSeal encrypts the folder **in place**: every file's contents are encrypted and every
file and folder name is replaced by an opaque token. When it finishes, the folder has the
same shape but none of its names or contents are readable, and a small `mango.db` sits at
the root. V2 vaults store a protected master key there, along with the password
derivation parameters. New seals use v2, and current builds open both v1 and v2
automatically — no flag is needed to read an older vault. Add `--format 1` only
to seal a vault that an older MangoSeal release (one that predates v2) must open.

By default MangoSeal prompts for the password without echoing. You can also pass it with
`--password <value>` or pipe it on stdin (`echo pw | mangoseal unseal <dir>`). The password is
**never** a positional argument — a stray word on the command line is a usage error, not a silent
password. A password given on the command line is still visible in your shell history and the
process list, so the prompt is the safe default.

> **PowerShell:** quote your password. An unquoted leading `#` starts a comment — `#secret` is
> dropped before MangoSeal ever runs, and you'll be prompted instead. `` $ ` ; | & ( ) `` and
> spaces are special too. Use single quotes: `mangoseal seal MyFolder --password '#secret'`.

## Unseal a folder

### In the desktop app

Open your vaults, then choose **Vault → Unseal in Place…**. Confirm the exact
folders that will become unencrypted. With several vaults open, the dialog
preselects your tree selection, and **Select All** explicitly includes all of
them. Each completed vault leaves the browser. Failed and pending vaults remain
open.

The desktop preflights every target before writing any of them. It checks the
folder state and the availability of working and backup paths. Unseal also checks
the live catalog against the open vault's keys and looks for files added outside
that catalog. Lock checks run as each target starts. Allow space for a working
tree beside the largest target. If unseal leaves a working copy after a failure,
the result shows its path. After an interruption, check for the
`<vault>.unseal-working` sibling, which can contain decrypted files.

### On the command line

```
mangoseal unseal "C:\path\to\MyFolder"
```

This restores the original tree exactly — same names, same bytes. `unseal` needs no
strength flags: it reads the settings stored in the sealed tree.

## Plain, sealed, and damaged folders

MangoSeal decides what a folder is from its **own vault metadata at the root** — a readable
`mango.db` paired with a root `.mango.map` — not from stray content:

- **Plain** (not a vault): `seal` encrypts it. Your own files are always preserved, *including*
  one that happens to be named `mango.db` or `.mango.map` — those names are reserved only for
  MangoSeal's metadata inside a sealed tree, so in your folder they're ordinary content and are
  tokenized and encrypted like any other file.
- **Already sealed:** `seal` does nothing and exits `3`; `unseal` restores it. (Likewise `unseal`
  on a plain folder exits `3`.)
- **Damaged vault:** a folder whose vault metadata is incomplete or unreadable (for example a
  `mango.db` with no matching `.mango.map`, or a corrupt `mango.db`). MangoSeal will **not** seal
  over it or partially unseal it — it reports the damage (exit `2`) and leaves everything untouched
  so you can restore the missing piece from a backup or move the intact files out.

**Files added after sealing:** if you drop new files into a sealed tree, `unseal` **refuses**
(exit `2`) and leaves the tree intact, because those files aren't in the catalog and would
otherwise be silently discarded. Move them out of the sealed folder, then unseal.

## Sealing, unsealing, or rekeying many folders at once

`seal`, `unseal`, [`passwd` and `rekey`](Changing-a-Password) accept a **glob** target — a path containing
`*` or `?` — to work on several folders in one command:

```
mangoseal seal   "C:\Vaults\*"          # seal every plain folder under C:\Vaults
mangoseal unseal "C:\Vaults\project-*"  # unseal the sealed ones that match
```

All the folders share the one password you give. MangoSeal matches only the folders that make
sense for the verb — `seal` the **plain** folders, the other commands the **sealed** vaults — and
**skips** (with a note) anything already in the target state; a **damaged** vault is reported and
left alone.

The important part: MangoSeal **checks the whole batch first**. Before it writes anything, it
confirms every matched folder's state and verifies the password against each one (read-only, the
same check [`open`](Browsing-Sealed-Trees) does). If the password is wrong for any folder, the
**entire batch stops with nothing changed** — you never end up with half the folders converted.
Only after every folder passes does it process them one at a time, each as its own
[transaction](Security-Model#transactional-safety). (A folder that's open in another program is
caught when that folder's turn comes, not up front, so a lock can stop the batch partway — the
folders already done stay done, and the locked one is left untouched and recoverable.)

Because a glob can match a lot of folders, a batch of **more than one** asks you to confirm first:

```
About to seal 3 trees:
  C:\Vaults\alpha
  C:\Vaults\beta
  C:\Vaults\gamma
Proceed? [y/N]
```

Add `--yes` to skip that prompt (and it's **required** when you pipe the password in, since there's
then no keyboard to answer the prompt). A plain folder name — no `*` or `?` — is always treated as a
single folder, so your existing one-folder commands are unaffected.

## Choosing strength

On **seal** you can dial the Argon2id key-derivation cost:

```
mangoseal seal "C:\path\to\MyFolder" --strength paranoid
```

| Preset | Memory | Passes | Lanes | Roughly (modern desktop) |
|--------|--------|--------|-------|--------------------------|
| `balanced` | 64 MiB | 3 | 2 | fastest |
| `strong` *(default)* | 64 MiB | 4 | 2 | a fraction of a second |
| `paranoid` | 256 MiB | 4 | 4 | ~half a second to a second |

The cost is paid **once per operation** (not per file), so it stays negligible even on huge
trees. Power users can set raw parameters instead: `--kdf-mem <MiB>`, `--kdf-time <passes>`,
`--kdf-lanes <n>`.

## Skipping verification (faster, less safe)

By default MangoSeal verifies the new tree before committing: after building it, every file is
decrypted and byte-compared against its source. That safety costs a **second crypto pass** over
all your data, so it roughly doubles the run time. On **seal** or **unseal** you can skip it:

```
mangoseal seal "C:\path\to\MyFolder" --no-verify
```

This does one crypto pass per file instead of two (≈ half the time), but the committed tree is
not cryptographically proven before the original is replaced. Leave verification on unless speed
is critical and you have backups.

## Exit codes

For scripting: `0` success · `1` usage/fatal error · `2` operation failed · `3` already in
the requested state · `4` wrong password.

## Important

**There is no password recovery and no back door.** If you lose the password, the data is
unrecoverable — that is the point. Keep it safe. Because MangoSeal is
[transactional](Security-Model#transactional-safety), an interrupted run never leaves you
with a half-converted folder: the original stays intact until the new tree is verified.
