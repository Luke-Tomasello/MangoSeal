# MangoSeal — automated testing

`test_mangoseal.py` is the regression suite. It drives the **built** `mangoseal` executable against
throwaway folder trees in a temp directory and checks real round-trips, exit codes, and refusals — it
is a black-box test of the CLI, not a unit test of the engine. Always build before running.

## Prerequisites

- **.NET 8 SDK** (to build) and the built CLI (see below).
- **Python 3.11+** (the suite uses `hashlib.file_digest`, 3.11+). Standard library only — no pip installs.

## Run it (two steps, always in this order)

```
# 1) Build Release — the suite runs the COMPILED binary, so rebuild after every code change.
dotnet build MangoSeal.csproj -c Release

# 2) Run the suite against that build.
python -I Tests\test_mangoseal.py --cli bin\Release\net8.0\mangoseal.dll
```

- `--cli` may point at the framework `mangoseal.dll` (run via `dotnet`, cross-platform) **or** a
  single-file `mangoseal.exe` / published binary. If `--cli` is omitted it defaults to
  `bin/Release/net8.0/mangoseal.dll` relative to the repo root.
- Run `python -I` (isolated) per the house rule, so the repo dir can't inject modules.

## Expected result

A healthy run is all green:

```
Ran 77 tests ... OK
```

The only environmental caveat is `test_28` (Unicode-to-pipe), which needs the console at UTF-8 — see
Gotchas. Run it in a UTF-8 console (`chcp 65001` on Windows) and the whole suite passes. Any failure,
or a drop in the test count, is a regression — investigate before committing.

## Direct-Core contract tests (C#)

`CoreTests/` is a small, zero-dependency console runner that drives `MangoSeal.Core.VaultSession`
**directly**, covering the contracts the CLI can mask because it pre-validates before calling Core:
browse-tree immutability, cancellation before any write, destination validation (relative / `.`-laden
paths), selection de-duplication, a missing root catalog, and damaged (lost-catalog) branches. It seals
its fixtures with the real CLI, then asserts Core's behavior. Run it from the repo root after a build:

```
dotnet run --project Tests\CoreTests -c Release -- --cli bin\Release\net8.0\mangoseal.dll
```

A healthy run ends with `Core contract tests: N passed, 0 failed.` The project is in `MangoSeal.sln`
but is **never shipped** (the GitHub publish manifest allowlists runtime files only, and releases
publish `MangoSeal.csproj`, which excludes `Tests\**`).

## Gotchas

- **Rebuild first.** The suite tests the binary on disk, not the source. Forgetting to rebuild means
  you are testing the *old* code — a silent false pass/fail.
- **A running `mangoseal` locks the output.** If an interactive `open` session (or any `mangoseal`
  process) is holding `bin\Release\net8.0\mangoseal.exe`, the Release build fails to overwrite it.
  Don't kill the user's session — ask them to quit it, or build to a scratch `-o` directory to verify.
- **Argon2 is fast in tests on purpose.** The `seal` helper passes `FAST_KDF`
  (`--kdf-mem 8 --kdf-time 1 --kdf-lanes 1`) so the KDF is cheap; never raise these in the fixtures or
  the suite will crawl. The password-change and rotation tests cover both vault formats, metadata
  replacement, v1 upgrades, and interrupted recovery.
- **Encoding:** this file is LF, no BOM (MangoSeal `.md` convention); `test_mangoseal.py` is **UTF-8
  no BOM, CRLF**. Check after any scripted edit — a stray BOM or bare-LF rewrite will show up in review.
- **Unicode-to-pipe (`test_28`) is console-dependent.** It needs the console code page at UTF-8
  (65001). It passes in a UTF-8 console.

## Adding a test

Subclass methods live in `MangoSealTests`. Reuse the helpers rather than re-rolling subprocess calls:

- `self.make_tree(name, files={...})` — build a disposable source tree (bytes per relative path).
- `self.seal(tree, *extra)` / `self.unseal(tree, *extra, password=...)` — seal/unseal with asserts.
- `self.rekey(tree, new_password, *extra, old_password=...)` — rekey with asserts.
- `self.invoke(verb, *args, stdin=...)` — raw run returning `(returncode, stdout, stderr)`.
- `self.assert_exit(result, code)` — exit-code check that prints captured output on failure.
- `snapshot(tree)` — `{relpath: sha256 or None-for-dir}`, so a byte-and-structure round-trip is one
  `assertEqual(snapshot(tree), before)`.

Name tests `test_NN_description` so they run in order; keep each test self-contained in its own temp
tree (setUp gives each test a fresh `self.case`).
