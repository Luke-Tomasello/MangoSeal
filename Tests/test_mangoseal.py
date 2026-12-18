"""Exercise the MangoSeal CLI on disposable folder trees. Requires Python 3.11+."""

import argparse
import hashlib
import re
import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


PASSPHRASE = "#MangoSeal fixture phrase "
NEW_PASSPHRASE = "a different #MangoSeal phrase"
WRONG_PASSPHRASE = "wrong fixture phrase"
FAST_KDF = ("--kdf-mem", "8", "--kdf-time", "1", "--kdf-lanes", "1")
CHUNK = 1024 * 1024
PAYLOAD_NAME = re.compile(r"[A-Z2-7]{20}(?:~\d+)?")
DEFAULT_CLI = (
    Path(__file__).resolve().parent.parent
    / "bin" / "Release" / "net8.0" / "mangoseal.dll"
)


def snapshot(root):
    """Account for both file bytes and empty directories."""
    return {
        path.relative_to(root).as_posix(): None if path.is_dir() else digest(path)
        for path in root.rglob("*")
    }


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


class MangoSealTests(unittest.TestCase):
    cli = DEFAULT_CLI

    def setUp(self):
        self.case = Path(self.enterContext(tempfile.TemporaryDirectory(prefix="MangoSeal-test-")))
        self.command = ["dotnet", str(self.cli)] if self.cli.suffix == ".dll" else [str(self.cli)]

    def child(self, parent, relative, data):
        path = parent / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
        return path

    def make_tree(self, name="Vault", files=None):
        tree = self.case / name
        tree.mkdir()
        if files is None:
            files = {"report.txt": b"Quarterly summary\n"}
        for path, data in files.items():
            self.child(tree, path, data)
        return tree

    def invoke(self, *args, stdin=""):
        return subprocess.run(
            [*self.command, *map(str, args)],
            cwd=self.case,
            input=stdin,
            capture_output=True,
            encoding="utf-8",
            errors="replace",
            timeout=60,
            check=False,
        )

    def assert_exit(self, result, code):
        self.assertEqual(
            result.returncode, code,
            f"stdout:\n{result.stdout}\nstderr:\n{result.stderr}",
        )

    def seal(self, tree, *extra):
        result = self.invoke("seal", tree, *FAST_KDF, *extra, stdin=PASSPHRASE + "\n")
        self.assert_exit(result, 0)
        return result

    def unseal(self, tree, *extra, password=PASSPHRASE):
        result = self.invoke("unseal", tree, "--password", password, *extra)
        self.assert_exit(result, 0)
        return result

    def rekey(self, tree, new_password, *extra, old_password=PASSPHRASE):
        result = self.invoke(
            "rekey", tree, "--password", old_password, "--new-password", new_password, *extra)
        self.assert_exit(result, 0)
        return result

    def sealed_payload(self, tree):
        files = [p for p in tree.iterdir() if p.is_file() and PAYLOAD_NAME.fullmatch(p.name)]
        self.assertEqual(len(files), 1)
        return files[0]

    def test_01_help_and_bad_verb(self):
        help_text = self.invoke("--help")
        self.assert_exit(help_text, 0)
        self.assertFalse(help_text.stderr)
        for verb in ("seal", "unseal", "peek", "open", "extract", "test"):
            with self.subTest(verb=verb):
                self.assertRegex(help_text.stdout, rf"(?m)^  mangoseal {verb}\s")
        bad_verb = self.invoke("unknown-verb")
        self.assert_exit(bad_verb, 1)
        self.assertRegex(bad_verb.stderr, r"(Invalid|Unknown) mode")

    def test_02_verified_round_trip_of_names_bytes_and_empty_folders(self):
        tree = self.make_tree("Vault with spaces", {
            "accent-\u00e9-\u6771\u4eac.txt": "Gr\u00fc\u00dfe \U0001f34b".encode(),
            "Drafts/chapter 1.txt": b"line 1\r\nline 2\n",
            "Drafts/deep/.note": b"hidden-style name",
            "Drafts/empty.bin": b"",
            "Drafts/exact-chunk.bin": bytes(range(256)) * (CHUNK // 256),
            "Drafts/multi-chunk.bin": bytes(range(256)) * (2 * CHUNK // 256) + b"tail",
            "Drafts-copy/chapter 1.txt": b"different directory",
        })
        (tree / "Drafts/Empty Folder").mkdir()
        before = snapshot(tree)
        sealed_output = self.seal(tree).stdout
        self.assertIn("built and verified successfully", sealed_output)
        self.assertIn("7 files.", sealed_output)
        for path in tree.rglob("*"):
            if path.name not in {"mango.db", ".mango.map"}:
                self.assertRegex(path.name, PAYLOAD_NAME)
        self.assertTrue((tree / "mango.db").is_file())
        self.assertTrue((tree / ".mango.map").is_file())
        sealed = snapshot(tree)
        for mode in ((), ("--quick",)):
            result = self.invoke("test", tree, "--password", PASSPHRASE, *mode)
            self.assert_exit(result, 0)
            self.assertIn("7 ok, 0 failed", result.stdout)
        self.assertEqual(snapshot(tree), sealed)
        unsealed_output = self.unseal(tree).stdout
        self.assertIn("built and verified successfully", unsealed_output)
        self.assertIn("7 files.", unsealed_output)
        self.assertEqual(snapshot(tree), before)
        self.assertEqual(set(self.case.iterdir()), {tree})

    def test_03_empty_tree_can_be_sealed_tested_and_restored(self):
        tree = self.make_tree(files={})
        self.seal(tree)
        self.assertEqual(set(snapshot(tree)), {"mango.db", ".mango.map"})
        result = self.invoke("test", tree, "--password", PASSPHRASE)
        self.assert_exit(result, 0)
        self.assertIn("no files to test", result.stdout)
        self.unseal(tree)
        self.assertEqual(snapshot(tree), {})

    def test_04_named_kdf_preset_is_recorded_and_reused(self):
        tree = self.make_tree()
        original = snapshot(tree)
        result = self.invoke("seal", tree, "--strength", "balanced", "--password", PASSPHRASE)
        self.assert_exit(result, 0)
        database = (tree / "mango.db").read_bytes()
        self.assertEqual(struct.unpack_from("<4sBBiiiii", database),
                         (b"MSDB", 2, 1, 128, 128, 3, 65536, 2))
        self.unseal(tree)
        self.assertEqual(snapshot(tree), original)

    def test_05_already_sealed_and_already_unsealed_exit_3(self):
        tree = self.make_tree()
        plain = snapshot(tree)
        self.assert_exit(self.invoke("unseal", tree, "--password", PASSPHRASE), 3)
        self.assertEqual(snapshot(tree), plain)
        self.seal(tree)
        sealed = snapshot(tree)
        self.assert_exit(self.invoke("seal", tree, "--password", PASSPHRASE), 3)
        self.assertEqual(snapshot(tree), sealed)

    def test_06_unverified_round_trip_still_reads_the_same_data(self):
        tree = self.make_tree()
        before = snapshot(tree)
        self.assertIn("Skipping verification", self.seal(tree, "--no-verify").stdout)
        self.assertIn("Skipping verification", self.unseal(tree, "--no-verify").stdout)
        self.assertEqual(snapshot(tree), before)

    def test_07_wrong_password_fails_without_writing(self):
        tree = self.make_tree()
        self.seal(tree)
        before = snapshot(tree)
        for verb in ("peek", "open", "test", "unseal", "extract"):
            with self.subTest(verb=verb):
                dest = ("--to", self.case / "Output") if verb == "extract" else ()
                result = self.invoke(verb, tree, *dest, "--password", WRONG_PASSPHRASE)
                self.assert_exit(result, 4)
                self.assertIn("Invalid password", result.stderr)
                self.assertEqual(snapshot(tree), before)
                self.assertEqual(set(self.case.iterdir()), {tree})

    def test_08_flat_peek_lists_only_paths_and_keeps_the_vault_untouched(self):
        tree = self.make_tree(files={
            "Folder with spaces/page 2.txt": b"two",
            "Folder with spaces/page 10.txt": b"ten",
            "notes.txt": b"notes",
        })
        self.seal(tree)
        sealed = snapshot(tree)
        listing = self.invoke("peek", tree, "--flat", stdin=PASSPHRASE + "\n")
        self.assert_exit(listing, 0)
        self.assertEqual(listing.stdout.splitlines(), [
            "Vault/Folder with spaces/",
            "Vault/Folder with spaces/page 2.txt",
            "Vault/Folder with spaces/page 10.txt",
            "Vault/notes.txt",
        ])
        self.assertEqual(snapshot(tree), sealed)

    def test_09_glob_and_case_insensitive_find_across_vaults(self):
        first = self.make_tree("Vault 2", {"Release Notes.txt": b"first"})
        second = self.make_tree("Vault 10", {"memo.txt": b"second"})
        self.make_tree("Plain Folder")
        self.seal(first)
        self.seal(second)
        before = snapshot(self.case)
        result = self.invoke("peek", self.case / "Vault *", "--find", "release NOTES", "--password", PASSPHRASE)
        self.assert_exit(result, 0)
        self.assertIn("Release Notes.txt", result.stdout)
        self.assertIn("in 1 of 2 tree(s)", result.stdout)
        self.assertLess(result.stdout.index("Vault 2/"), result.stdout.index("Vault 10/"))
        self.assertEqual(snapshot(self.case), before)

    def test_10_open_browses_and_tests_a_subfolder(self):
        tree = self.make_tree(files={"Work Notes/First draft.txt": b"draft", "README.txt": b"hello"})
        self.seal(tree)
        sealed = snapshot(tree)
        commands = "cd Work Notes\npwd\nls\nfind FIRST\n test\n test / --quick\nquit\n"
        result = self.invoke("open", tree, "--password", PASSPHRASE, stdin=commands)
        self.assert_exit(result, 0)
        self.assertIn("/Work Notes", result.stdout)
        self.assertIn("First draft.txt", result.stdout)
        self.assertIn("Tested 1 file(s) under /Work Notes: 1 ok, 0 failed.", result.stdout)
        self.assertIn("Checked 2 file(s) under /: 2 ok, 0 failed.", result.stdout)
        self.assertEqual(snapshot(tree), sealed)

    def test_11_open_tests_multiple_vaults_at_the_root(self):
        first = self.make_tree("Vault 1")
        second = self.make_tree("Vault 2", {"doc.txt": b"xyz"})
        self.seal(first)
        self.seal(second)
        sealed = snapshot(self.case)
        result = self.invoke("open", self.case, "--password", PASSPHRASE, stdin="test /\nquit\n")
        self.assert_exit(result, 0)
        self.assertIn("Tested 2 file(s) under /: 2 ok, 0 failed.", result.stdout)
        self.assertEqual(snapshot(self.case), sealed)

    def test_12_extract_globs_select_and_deduplicate_files(self):
        tree = self.make_tree(files={
            "Album/image 1.jpg": b"image",
            "Album/notes.txt": b"notes",
            "Final.txt": b"final",
        })
        self.seal(tree)
        before = snapshot(tree)
        dest = self.case / "Restored selection"
        result = self.invoke("extract", tree, "--to", dest, "--password", PASSPHRASE,
                             "--only", "ALBUM/*.JPG", "--only", "Album/image 1.jpg", "--only", "Final.txt")
        self.assert_exit(result, 0)
        self.assertIn("Extracted 2 file(s)", result.stdout)
        self.assertEqual(set(snapshot(dest)), {"Album", "Album/image 1.jpg", "Final.txt"})
        self.assertEqual((dest / "Album/image 1.jpg").read_bytes(), b"image")
        self.assertEqual((dest / "Final.txt").read_bytes(), b"final")
        self.assertEqual(snapshot(tree), before)

    def test_13_extract_refuses_to_write_directly_into_the_vault(self):
        tree = self.make_tree()
        self.seal(tree)
        before = snapshot(tree)
        result = self.invoke("extract", tree, "--to", tree / "bad destination", "--password", PASSPHRASE, "--force")
        self.assert_exit(result, 1)
        self.assertIn("Choose a destination outside", result.stderr)
        self.assertEqual(snapshot(tree), before)

    def test_14_noninteractive_overwrite_preflight_and_force(self):
        tree = self.make_tree(files={"AAA.txt": b"a", "ZZZ.txt": b"z"})
        self.seal(tree)
        sealed = snapshot(tree)
        dest = self.make_tree("Destination", {"ZZZ.txt": b"previous Z"})
        old_dest = snapshot(dest)
        refused = self.invoke("extract", tree, "--to", dest, "--password", PASSPHRASE)
        self.assert_exit(refused, 1)
        self.assertIn("--force", refused.stderr)
        self.assertEqual(snapshot(dest), old_dest)
        allowed = self.invoke("extract", tree, "--to", dest, "--password", PASSPHRASE, "--force")
        self.assert_exit(allowed, 0)
        self.assertEqual((dest / "ZZZ.txt").read_bytes(), b"z")
        self.assertEqual((dest / "AAA.txt").read_bytes(), b"a")
        self.assertEqual(snapshot(tree), sealed)

    def test_15_full_check_detects_bit_rot_and_quick_check_checks_length(self):
        tree = self.make_tree()
        self.seal(tree)
        payload = self.sealed_payload(tree)
        original = payload.read_bytes()
        changed = bytearray(original)
        changed[33] ^= 1
        payload.write_bytes(changed)
        self.assert_exit(self.invoke("test", tree, "--password", PASSPHRASE, "--quick"), 0)
        full = self.invoke("test", tree, "--password", PASSPHRASE)
        self.assert_exit(full, 2)
        self.assertIn("authentication failed", full.stderr)
        payload.write_bytes(original[:-1])
        before = snapshot(tree)
        for mode in ((), ("--quick",)):
            self.assert_exit(self.invoke("test", tree, "--password", PASSPHRASE, *mode), 2)
        self.assertEqual(snapshot(tree), before)

    def test_16_failed_unseal_preserves_the_encrypted_source(self):
        tree = self.make_tree()
        self.seal(tree)
        payload = self.sealed_payload(tree)
        payload.write_bytes(payload.read_bytes()[:-1])
        original = snapshot(tree)
        result = self.invoke("unseal", tree, "--password", PASSPHRASE)
        self.assert_exit(result, 2)
        self.assertEqual(snapshot(tree), original)
        self.assertFalse((tree / "report.txt").exists())
        self.assertFalse(Path(str(tree) + ".unseal-original").exists())

    def test_17_existing_working_tree_is_preserved(self):
        tree = self.make_tree()
        staged = self.make_tree(tree.name + ".seal-working", {"preserve.txt": b"previous run"})
        source = snapshot(tree)
        old_working = snapshot(staged)
        self.assert_exit(self.invoke("seal", tree, "--password", PASSPHRASE, *FAST_KDF), 2)
        self.assertEqual(snapshot(tree), source)
        self.assertEqual(snapshot(staged), old_working)

    def test_18_ordinary_nested_mango_db_survives_round_trip(self):
        tree = self.make_tree(files={"Documents/mango.db": b"ordinary data", "Documents/readme.txt": b"text"})
        before = snapshot(tree)
        self.seal(tree)
        self.unseal(tree)
        self.assertEqual(snapshot(tree), before, "A nested user file must survive a verified round trip.")

    def test_19_plain_file_with_magic_prefix_does_not_mark_the_tree_sealed(self):
        tree = self.make_tree(files={"protocol-summary.txt": b"MS01 is a test record, still plaintext\n"})
        before = snapshot(tree)
        self.seal(tree)
        self.unseal(tree)
        self.assertEqual(snapshot(tree), before)

    def test_20_extract_includes_empty_directories(self):
        tree = self.make_tree()
        (tree / "Empty" / "Nested empty").mkdir(parents=True)
        original = snapshot(tree)
        self.seal(tree)
        dest = self.case / "Extracted tree"
        result = self.invoke("extract", tree, "--to", dest, "--password", PASSPHRASE)
        self.assert_exit(result, 0)
        self.assertEqual(snapshot(dest), original, "Whole-tree extract should preserve empty folders.")

    def test_21_failed_force_extract_preserves_the_old_file(self):
        tree = self.make_tree()
        self.seal(tree)
        payload = self.sealed_payload(tree)
        payload.write_bytes(payload.read_bytes()[:-1])
        dest = self.make_tree("Destination", {"report.txt": b"previous known-good copy\n"})
        before = snapshot(dest)
        result = self.invoke("extract", tree, "--to", dest, "--password", PASSPHRASE, "--force")
        self.assert_exit(result, 2)
        self.assertEqual(snapshot(dest), before, "The existing file must survive an unsuccessful replacement.")

    def test_22_missing_value_is_not_used_as_a_password(self):
        tree = self.make_tree()
        before = snapshot(tree)
        result = self.invoke("seal", tree, *FAST_KDF, "--strength")
        self.assert_exit(result, 1)
        self.assertEqual(snapshot(tree), before)

    def test_23_empty_explicit_password_matches_the_prompt_policy(self):
        tree = self.make_tree()
        before = snapshot(tree)
        result = self.invoke("seal", tree, *FAST_KDF, "--password", "")
        self.assert_exit(result, 1)
        self.assertEqual(snapshot(tree), before)

    def test_24_flat_find_has_no_banners_on_success(self):
        tree = self.make_tree(files={"apple.txt": b"a", "orange.txt": b"b"})
        self.seal(tree)
        result = self.invoke("peek", tree, "--find", "apple", "--flat", "--password", PASSPHRASE)
        if result.returncode == 1:
            self.assertIn("--flat", result.stderr)
            self.assertIn("--find", result.stderr)
        else:
            self.assert_exit(result, 0)
            self.assertEqual(result.stdout.splitlines(), ["Vault/apple.txt"])

    def test_25_db_option_is_rejected(self):
        tree = self.make_tree()
        original = snapshot(tree)
        db = self.case / "custom.db"
        # --db was removed: a sealed tree always carries its own mango.db at its root, so an external
        # path is meaningless. It must be rejected explicitly, never silently ignored.
        result = self.invoke("seal", tree, "--password", PASSPHRASE, *FAST_KDF, "--db", db)
        self.assert_exit(result, 1)
        self.assertIn("--db", result.stderr)
        self.assertEqual(snapshot(tree), original)
        self.assertFalse(db.is_file())

    def test_26_unseal_does_not_discard_an_untracked_file_silently(self):
        tree = self.make_tree()
        self.seal(tree)
        new_data = self.child(tree, "new-notes.txt", b"A file added to the folder after sealing\n")
        before = snapshot(tree)
        result = self.invoke("unseal", tree, "--password", PASSPHRASE)
        if result.returncode == 0:
            self.assertTrue(new_data.is_file(),
                            "Unseal reported success and discarded a regular file added after sealing.")
        else:
            self.assertIn(result.returncode, (1, 2))
            self.assertEqual(snapshot(tree), before)

    def test_27_test_usage_covers_the_test_command(self):
        result = self.invoke("test")
        self.assert_exit(result, 1)
        self.assertIn("test", result.stderr)

    def test_28_unicode_paths_render_for_a_pipe(self):
        title = "Note \u6771\u4eac \U0001f34b.txt"
        tree = self.make_tree(files={title: b"using Unicode"})
        self.seal(tree)
        result = self.invoke("peek", tree, "--flat", "--password", PASSPHRASE)
        self.assert_exit(result, 0)
        self.assertEqual(result.stdout.splitlines(), [f"Vault/{title}"])


    def test_29_extract_preserves_existing_neighbor_with_temp_suffix(self):
        tree = self.make_tree()
        self.seal(tree)
        saved_note = b"An unrelated user file\n"
        out = self.make_tree("Destination", {"report.txt.mstmp": saved_note})
        self.assert_exit(self.invoke("extract", tree, "--to", out, "--password", PASSPHRASE), 0)
        self.assertEqual((out / "report.txt").read_bytes(), b"Quarterly summary\n")
        neighbor = out / "report.txt.mstmp"
        self.assertTrue(neighbor.is_file(), "Extraction deleted a pre-existing file outside the selection.")
        self.assertEqual(neighbor.read_bytes(), saved_note)

    def test_30_plain_root_map_filename_survives_round_trip(self):
        tree = self.make_tree(files={".mango.map": b"An ordinary map note\n"})
        original = snapshot(tree)
        self.seal(tree)
        self.unseal(tree)
        self.assertEqual(snapshot(tree), original)

    def test_31_other_reserved_names_survive_round_trip(self):
        tree = self.make_tree(files={
            "mango.db": b"User-created root database",
            "Notes/.mango.map": b"User-created nested map",
            "Archive/mango.db/sample.txt": b"User data in a directory with a metadata name",
            "Maps/.mango.map/directions.txt": b"User data in a directory with a map name",
        })
        original = snapshot(tree)
        self.seal(tree)
        self.unseal(tree)
        self.assertEqual(snapshot(tree), original)

    def test_32_unseal_refuses_untracked_nested_files_before_staging(self):
        tree = self.make_tree(files={"Notes/report.txt": b"Report"})
        self.seal(tree)
        encoded_directory = next(path for path in tree.iterdir() if path.is_dir())
        self.child(encoded_directory, "new-notes.txt", b"Added to the sealed folder by mistake")
        before = snapshot(tree)
        result = self.invoke("unseal", tree, "--password", PASSPHRASE)
        self.assert_exit(result, 2)
        self.assertIn("new-notes.txt", result.stderr)
        self.assertEqual(snapshot(tree), before)
        self.assertEqual(set(self.case.iterdir()), {tree})

    def test_33_incomplete_copy_is_refused_without_writes(self):
        tree = self.make_tree()
        self.seal(tree)
        (tree / ".mango.map").unlink()
        before = snapshot(tree)
        for verb in ("seal", "unseal"):
            with self.subTest(verb=verb):
                result = self.invoke(verb, tree, "--password", PASSPHRASE)
                self.assert_exit(result, 2)
                self.assertIn("damaged MangoSeal vault", result.stderr)
                self.assertEqual(snapshot(tree), before)
                self.assertEqual(set(self.case.iterdir()), {tree})


    def test_34_extract_preserves_a_long_valid_filename(self):
        name = "R" * 236 + ".txt"
        tree = self.make_tree(files={})
        destination = self.case / "Output"
        source_file = tree / name
        output_file = destination / name
        if sys.platform == "win32":
            prefix = "\\\\?\\"
            source_file = Path(prefix + str(source_file))
            output_file = Path(prefix + str(output_file))
        self.addCleanup(source_file.unlink, missing_ok=True)
        self.addCleanup(output_file.unlink, missing_ok=True)
        source_file.write_bytes(b"long filename contents")
        self.seal(tree)
        result = self.invoke("extract", tree, "--to", destination, "--password", PASSPHRASE)
        self.assert_exit(result, 0)
        self.assertEqual(output_file.read_bytes(), b"long filename contents")
        self.assertEqual(list(destination.iterdir()), [destination / name])

    def test_35_unseal_distinguishes_incomplete_vault_from_plain_folder(self):
        tree = self.make_tree()
        self.seal(tree)
        self.assertEqual((tree / ".mango.map").read_bytes()[:4], b"MS01")
        (tree / "mango.db").unlink()
        original = snapshot(tree)
        result = self.invoke("unseal", tree, "--password", PASSPHRASE)
        self.assertEqual(snapshot(tree), original)
        self.assert_exit(result, 2)
        self.assertIn("damaged MangoSeal vault", result.stderr)

    def test_36_plain_map_whose_text_starts_with_magic_round_trips(self):
        # A plain folder whose root .mango.map is ordinary text that merely BEGINS with the bytes
        # "MS01" must not be mistaken for a damaged vault: the classifier validates the full framed
        # header, not just the 4-byte magic, so this seals and unseals like any other folder.
        tree = self.make_tree(files={
            ".mango.map": b"MS01 these are just my notes about the format, not a real map\n",
        })
        original = snapshot(tree)
        self.seal(tree)
        self.unseal(tree)
        self.assertEqual(snapshot(tree), original)

    def test_37_rekey_changes_the_password_and_round_trips(self):
        tree = self.make_tree(files={
            "report.txt": b"Quarterly summary\n",
            "Drafts/chapter 1.txt": b"line 1\r\nline 2\n",
            "Drafts/deep/multi.bin": bytes(range(256)) * (2 * CHUNK // 256) + b"tail",
        })
        before = snapshot(tree)
        self.seal(tree)
        sealed_count = len(snapshot(tree))

        self.rekey(tree, NEW_PASSPHRASE)
        # Still a sealed vault of the same shape - same number of on-disk entries, a root mango.db and
        # .mango.map - though the tokenized names differ (they derive from the new name key).
        self.assertEqual(len(snapshot(tree)), sealed_count)
        self.assertTrue((tree / "mango.db").is_file())
        self.assertTrue((tree / ".mango.map").is_file())

        # Old password no longer opens it; the new one does, byte-for-byte.
        self.assert_exit(self.invoke("unseal", tree, "--password", PASSPHRASE), 4)
        # Every read path works on the rekeyed vault with the new password (frozen-v1 compatibility:
        # rekey produces a standard vault, not a new format).
        self.assert_exit(self.invoke("test", tree, "--password", NEW_PASSPHRASE), 0)
        self.unseal(tree, password=NEW_PASSPHRASE)
        self.assertEqual(snapshot(tree), before)
        self.assertEqual(set(self.case.iterdir()), {tree})

    def test_38_rekey_preserves_the_kdf_cost_by_default(self):
        tree = self.make_tree()
        self.seal(tree)                      # self.seal uses FAST_KDF: time=1, mem=8 MiB, lanes=1
        before = (tree / "mango.db").read_bytes()
        _, _, _, _, _, t0, m0, l0 = struct.unpack_from("<4sBBiiiii", before)
        salt_before = before[26:26 + 128]

        self.rekey(tree, NEW_PASSPHRASE)     # no --strength: cost is preserved, salt is fresh
        after = (tree / "mango.db").read_bytes()
        _, _, _, _, _, t1, m1, l1 = struct.unpack_from("<4sBBiiiii", after)
        self.assertEqual((t0, m0, l0), (t1, m1, l1))
        self.assertNotEqual(salt_before, after[26:26 + 128])
        self.unseal(tree, password=NEW_PASSPHRASE)

    def test_39_rekey_can_upgrade_the_kdf_cost(self):
        tree = self.make_tree()
        self.seal(tree)
        self.rekey(tree, NEW_PASSPHRASE, "--strength", "balanced")
        database = (tree / "mango.db").read_bytes()
        self.assertEqual(struct.unpack_from("<4sBBiiiii", database),
                         (b"MSDB", 2, 1, 128, 128, 3, 65536, 2))
        self.unseal(tree, password=NEW_PASSPHRASE)

    def test_40_rekey_refuses_plain_folder_and_wrong_old_password(self):
        plain = self.make_tree()
        plain_snapshot = snapshot(plain)
        result = self.invoke("rekey", plain, "--password", PASSPHRASE, "--new-password", NEW_PASSPHRASE)
        self.assert_exit(result, 3)
        self.assertEqual(snapshot(plain), plain_snapshot)

        tree = self.make_tree("Other")
        self.seal(tree)
        sealed = snapshot(tree)
        result = self.invoke("rekey", tree, "--password", WRONG_PASSPHRASE, "--new-password", NEW_PASSPHRASE)
        self.assert_exit(result, 4)
        self.assertEqual(snapshot(tree), sealed)
        # No half-built transaction siblings left behind.
        self.assertEqual(set(self.case.iterdir()), {plain, tree})
        # The old password still opens the untouched vault.
        self.unseal(tree)

    def test_41_rekey_refuses_untracked_entries_before_writing(self):
        tree = self.make_tree(files={"Notes/report.txt": b"Report"})
        self.seal(tree)
        encoded_directory = next(path for path in tree.iterdir() if path.is_dir())
        self.child(encoded_directory, "sneaked-in.txt", b"Added after sealing")
        before = snapshot(tree)
        result = self.invoke("rekey", tree, "--password", PASSPHRASE, "--new-password", NEW_PASSPHRASE)
        self.assert_exit(result, 2)
        self.assertIn("sneaked-in.txt", result.stderr)
        self.assertEqual(snapshot(tree), before)
        self.assertEqual(set(self.case.iterdir()), {tree})

    def test_42_rekey_preserves_empty_dirs_and_large_and_empty_files(self):
        tree = self.make_tree(files={
            "report.txt": b"Quarterly summary\n",
            "big/multi-chunk.bin": bytes(range(256)) * (2 * CHUNK // 256) + b"tail",
            "big/empty.bin": b"",
            "accent-é-東京.txt": "Grüße \U0001f34b".encode(),
        })
        (tree / "Empty Folder").mkdir()
        before = snapshot(tree)
        self.seal(tree)
        self.rekey(tree, NEW_PASSPHRASE)
        self.unseal(tree, password=NEW_PASSPHRASE)
        self.assertEqual(snapshot(tree), before)

    def test_43_rekey_recovers_from_an_interrupted_commit(self):
        tree = self.make_tree(files={"report.txt": b"Recover me\n", "sub/n.txt": b"nested\n"})
        before = snapshot(tree)
        self.seal(tree)
        # Simulate a crash between the commit's two directory moves: the original has been moved aside
        # to the .rekey-original backup and the live path is momentarily absent.
        backup = Path(str(tree) + ".rekey-original")
        tree.rename(backup)
        self.assertFalse(tree.exists())

        # The next rekey detects the state, restores the original, then completes the rekey.
        result = self.invoke("rekey", tree, "--password", PASSPHRASE, "--new-password", NEW_PASSPHRASE)
        self.assert_exit(result, 0)
        self.assertFalse(backup.exists())
        self.assertEqual(set(self.case.iterdir()), {tree})
        self.unseal(tree, password=NEW_PASSPHRASE)
        self.assertEqual(snapshot(tree), before)

    def test_44_rekey_requires_new_password_when_input_is_redirected(self):
        tree = self.make_tree()
        self.seal(tree)
        # stdin supplies only the old password; without --new-password there is no way to read the new
        # one, so rekey must refuse rather than guess.
        result = self.invoke("rekey", tree, stdin=PASSPHRASE + "\n")
        self.assert_exit(result, 1)
        self.assertIn("new-password", result.stderr)

    # ── batch (glob) seal / unseal / rekey ──────────────────────────────────────────
    def plain_trees(self, *names):
        trees = {}
        for n in names:
            trees[n] = self.make_tree(n, {
                "f.txt": f"hello {n}\n".encode(),
                "sub/big.bin": bytes(range(256)) * (2 * CHUNK // 256) + b"tail",  # multi-chunk
            })
        return trees

    def test_45_glob_seals_unseals_and_rekeys_many_trees(self):
        trees = self.plain_trees("v_a", "v_b", "v_c")
        before = {n: snapshot(t) for n, t in trees.items()}
        # Multi-tree batch: password via --password, confirmation skipped with --yes.
        self.assert_exit(self.invoke("seal", "v_*", *FAST_KDF, "--password", PASSPHRASE, "--yes"), 0)
        for t in trees.values():
            self.assertTrue((t / "mango.db").is_file())
        self.assert_exit(
            self.invoke("rekey", "v_*", "--password", PASSPHRASE,
                        "--new-password", NEW_PASSPHRASE, "--yes"), 0)
        # Old password no longer opens any of them; the new one unseals all three to the originals.
        self.assert_exit(self.invoke("unseal", "v_*", "--password", PASSPHRASE, "--yes"), 4)
        self.assert_exit(self.invoke("unseal", "v_*", "--password", NEW_PASSPHRASE, "--yes"), 0)
        for n, t in trees.items():
            self.assertEqual(snapshot(t), before[n])

    def test_46_glob_wrong_password_aborts_batch_before_any_write(self):
        trees = self.plain_trees("v_a", "v_b", "v_c")
        self.assert_exit(self.invoke("seal", "v_*", *FAST_KDF, "--password", PASSPHRASE, "--yes"), 0)
        sealed = {n: snapshot(t) for n, t in trees.items()}
        result = self.invoke("unseal", "v_*", "--password", WRONG_PASSPHRASE, "--yes")
        self.assert_exit(result, 4)
        # Preflight ran before any mutation: every tree is still sealed and byte-for-byte unchanged.
        for n, t in trees.items():
            self.assertTrue((t / "mango.db").is_file())
            self.assertEqual(snapshot(t), sealed[n])

    def test_47_glob_skips_wrong_state_and_reports(self):
        trees = self.plain_trees("v_a", "v_b", "v_c")
        self.seal(trees["v_b"])   # one is already sealed
        result = self.invoke("seal", "v_*", *FAST_KDF, "--password", PASSPHRASE, "--yes")
        self.assert_exit(result, 0)
        self.assertIn("skipped", result.stdout)
        self.assertIn("2 ok", result.stdout)
        for t in trees.values():
            self.assertTrue((t / "mango.db").is_file())

    def test_48_zero_match_glob_exits_2(self):
        self.plain_trees("v_a")
        result = self.invoke("unseal", "nope_*", "--password", PASSPHRASE, "--yes")
        self.assert_exit(result, 2)

    def test_49_multi_tree_without_yes_refuses_when_input_is_redirected(self):
        trees = self.plain_trees("v_a", "v_b")
        result = self.invoke("seal", "v_*", *FAST_KDF, "--password", PASSPHRASE, stdin="")
        self.assert_exit(result, 1)
        self.assertIn("--yes", result.stderr)
        for t in trees.values():
            self.assertFalse((t / "mango.db").is_file())   # nothing sealed

    def test_50_db_with_glob_is_usage_error(self):
        self.plain_trees("v_a", "v_b")
        result = self.invoke("seal", "v_*", *FAST_KDF,
                             "--password", PASSPHRASE, "--db", str(self.case / "x.db"), "--yes")
        self.assert_exit(result, 1)
        self.assertIn("--db", result.stderr)

    def test_51_yes_rejected_for_non_mutating_verbs(self):
        tree = self.make_tree()
        self.seal(tree)
        result = self.invoke("peek", tree, "--password", PASSPHRASE, "--yes")
        self.assert_exit(result, 1)
        self.assertIn("--yes", result.stderr)

    def test_52_single_match_glob_needs_no_confirmation(self):
        # A glob that resolves to exactly one tree behaves like a single target: no prompt, so a
        # redirected stdin (here carrying the password) is fine without --yes.
        trees = self.plain_trees("solo_x")
        result = self.invoke("seal", "solo_*", *FAST_KDF, stdin=PASSPHRASE + "\n")
        self.assert_exit(result, 0)
        self.assertTrue((trees["solo_x"] / "mango.db").is_file())

    def test_53_rekey_recovery_never_touches_unrelated_siblings(self):
        tree = self.make_tree()
        self.seal(tree)
        # Two UNRELATED folders that merely share the reserved rekey suffixes - NOT MangoSeal vaults
        # (no mango.db inside). Recovery must not move or delete them, and rekey must not report success.
        bogus_w = self.case / (tree.name + ".rekey-working")
        bogus_o = self.case / (tree.name + ".rekey-original")
        for d in (bogus_w, bogus_o):
            d.mkdir()
            (d / "keepme.txt").write_bytes(b"unrelated user data")
        result = self.invoke("rekey", tree, "--password", PASSPHRASE, "--new-password", NEW_PASSPHRASE)
        self.assertNotEqual(result.returncode, 0, f"stdout:\n{result.stdout}\nstderr:\n{result.stderr}")
        # The unrelated folders and their contents survive intact...
        self.assertTrue(bogus_w.is_dir() and (bogus_w / "keepme.txt").read_bytes() == b"unrelated user data")
        self.assertTrue(bogus_o.is_dir() and (bogus_o / "keepme.txt").read_bytes() == b"unrelated user data")
        # ...and the vault is unchanged: the OLD password still opens it.
        self.assert_exit(self.invoke("test", tree, "--password", PASSPHRASE), 0)

    def test_54_rekey_rejects_empty_new_password(self):
        tree = self.make_tree()
        self.seal(tree)
        result = self.invoke("rekey", tree, "--password", PASSPHRASE, "--new-password", "")
        self.assert_exit(result, 1)
        # Nothing changed: the old password still opens the vault.
        self.assert_exit(self.invoke("test", tree, "--password", PASSPHRASE), 0)

    def test_55_rekey_preserves_an_independent_vault_sharing_the_backup_name(self):
        # A separate, independently sealed vault that merely shares a target's reserved
        # .rekey-original name (so it DOES contain a mango.db). Recovery must not treat "has a
        # mango.db" as proof of ownership and delete it; rekey must refuse because the backup path is
        # occupied, and the bystander vault must survive byte-for-byte.
        vault = self.make_tree("main", {"report.txt": b"the real vault\n"})
        self.seal(vault)
        vault_sealed = snapshot(vault)

        bystander = self.make_tree("main.rekey-original", {"keep.txt": b"someone else's vault\n"})
        self.seal(bystander)
        bystander_sealed = snapshot(bystander)

        result = self.invoke("rekey", vault, "--password", PASSPHRASE, "--new-password", NEW_PASSPHRASE)
        self.assertNotEqual(result.returncode, 0, f"stdout:\n{result.stdout}\nstderr:\n{result.stderr}")

        # The bystander vault is untouched and still opens with its own password.
        self.assertEqual(snapshot(bystander), bystander_sealed)
        self.assert_exit(self.invoke("test", bystander, "--password", PASSPHRASE), 0)
        # 'main' is unchanged: still sealed under the OLD password.
        self.assertEqual(snapshot(vault), vault_sealed)
        self.assert_exit(self.invoke("test", vault, "--password", PASSPHRASE), 0)

    def test_56_batch_preflight_never_mutates_before_confirming(self):
        # The batch case Cody reproduced: a target's reserved .rekey-original name is occupied by an
        # independent sealed vault. The read-only preflight must change nothing (it used to delete the
        # bystander before the batch even asked for confirmation). 't?' matches t1/t2 but not the
        # longer bystander name, so the glob does not sweep the bystander up as its own target.
        trees = self.plain_trees("t1", "t2")
        self.assert_exit(self.invoke("seal", "t?", *FAST_KDF, "--password", PASSPHRASE, "--yes"), 0)
        sealed = {n: snapshot(t) for n, t in trees.items()}

        bystander = self.make_tree("t1.rekey-original", {"keep.txt": b"independent vault\n"})
        self.seal(bystander)
        bystander_sealed = snapshot(bystander)

        # Multi-tree batch, no --yes, redirected stdin: preflight runs before the (refused) confirm and
        # must leave everything on disk untouched.
        result = self.invoke(
            "rekey", "t?", "--password", PASSPHRASE, "--new-password", NEW_PASSPHRASE, stdin="")
        self.assertNotEqual(result.returncode, 0, f"stdout:\n{result.stdout}\nstderr:\n{result.stderr}")

        self.assertEqual(snapshot(bystander), bystander_sealed)
        self.assert_exit(self.invoke("test", bystander, "--password", PASSPHRASE), 0)
        for n, t in trees.items():
            self.assertEqual(snapshot(t), sealed[n])

    # ── CLI grammar: one bare operand (the target); everything else an explicit switch ──
    def test_57_positional_password_is_rejected(self):
        tree = self.make_tree()
        before = snapshot(tree)
        # The password is no longer positional: a second bare operand is a usage error, and a stray
        # token can never be silently used as the password. The tree is left untouched.
        result = self.invoke("seal", tree, PASSPHRASE, *FAST_KDF)
        self.assert_exit(result, 1)
        self.assertIn("not positional", result.stderr)
        # The rejected operand may itself be a password; it must not be echoed back to the terminal.
        self.assertNotIn(PASSPHRASE, result.stderr)
        self.assertEqual(snapshot(tree), before)

    def test_58_equals_value_switch_form_is_accepted(self):
        tree = self.make_tree()
        before = snapshot(tree)
        # Linux-style --name=value works alongside the space-separated form.
        self.assert_exit(
            self.invoke("seal", tree, "--password=" + PASSPHRASE,
                        "--kdf-mem=8", "--kdf-time=1", "--kdf-lanes=1"), 0)
        self.assertTrue((tree / "mango.db").is_file())
        self.assert_exit(self.invoke("unseal", tree, "--password=" + PASSPHRASE), 0)
        self.assertEqual(snapshot(tree), before)

    def test_59_extract_requires_a_destination_switch(self):
        tree = self.make_tree()
        self.seal(tree)
        before = snapshot(tree)
        result = self.invoke("extract", tree, "--password", PASSPHRASE)
        self.assert_exit(result, 1)
        self.assertIn("--to", result.stderr)
        self.assertEqual(snapshot(tree), before)

    def test_60_unknown_switch_is_rejected(self):
        tree = self.make_tree()
        before = snapshot(tree)
        result = self.invoke("seal", tree, "--bogus", "--password", PASSPHRASE, *FAST_KDF)
        self.assert_exit(result, 1)
        self.assertIn("Unknown option", result.stderr)
        self.assertEqual(snapshot(tree), before)

    def test_61_missing_switch_value_is_rejected(self):
        tree = self.make_tree()
        before = snapshot(tree)
        # A value switch with no value must error, not swallow the next token (or become the target).
        result = self.invoke("seal", tree, *FAST_KDF, "--strength")
        self.assert_exit(result, 1)
        self.assertIn("requires a value", result.stderr)
        self.assertEqual(snapshot(tree), before)

    def test_62_value_switch_does_not_swallow_a_following_switch(self):
        tree = self.make_tree()
        before = snapshot(tree)
        # A value-less --password must NOT consume the next switch and seal with its text ("--yes").
        seal = self.invoke("seal", tree, *FAST_KDF, "--password", "--yes")
        self.assert_exit(seal, 1)
        self.assertIn("requires a value", seal.stderr)
        self.assertFalse((tree / "mango.db").is_file())
        self.assertEqual(snapshot(tree), before)
        # Same for rekey: a value-less --new-password must not consume --strength and rekey the vault.
        self.seal(tree)
        sealed = snapshot(tree)
        rekey = self.invoke("rekey", tree, "--password", PASSPHRASE, "--new-password", "--strength", "balanced")
        self.assert_exit(rekey, 1)
        self.assertEqual(snapshot(tree), sealed)
        self.assert_exit(self.invoke("test", tree, "--password", PASSPHRASE), 0)  # old password still works

    def test_63_empty_switch_value_does_not_broaden_the_operation(self):
        tree = self.make_tree(files={"a.txt": b"a", "b.txt": b"b"})
        self.seal(tree)
        dest = self.case / "out"
        # --only= must not be read as "extract everything"; it is a usage error and writes nothing.
        only_empty = self.invoke("extract", tree, "--to", dest, "--password", PASSPHRASE, "--only=")
        self.assert_exit(only_empty, 1)
        self.assertIn("requires a value", only_empty.stderr)
        self.assertFalse(dest.exists())
        # --find= must not list every name.
        find_empty = self.invoke("peek", tree, "--find=", "--password", PASSPHRASE)
        self.assert_exit(find_empty, 1)
        self.assertIn("requires a value", find_empty.stderr)

    def test_64_whole_tree_extract_of_an_empty_vault_creates_the_destination(self):
        tree = self.make_tree(files={})
        self.seal(tree)
        dest = self.case / "empty-out"
        # Mirrors unseal: an empty vault extracts to an empty destination tree, not "nothing to extract".
        result = self.invoke("extract", tree, "--to", dest, "--password", PASSPHRASE)
        self.assert_exit(result, 0)
        self.assertTrue(dest.is_dir())
        self.assertEqual(snapshot(dest), {})

    def test_65_extract_only_an_empty_folder_creates_it_without_no_match(self):
        tree = self.make_tree(files={"keep.txt": b"x"})
        (tree / "EmptyDir").mkdir()
        self.seal(tree)
        dest = self.case / "sel-out"
        result = self.invoke("extract", tree, "--to", dest, "--password", PASSPHRASE, "--only", "EmptyDir")
        self.assert_exit(result, 0)
        self.assertTrue((dest / "EmptyDir").is_dir())
        self.assertNotIn("No match", result.stderr)

    def test_66_version_prints_and_exits_cleanly(self):
        # version / --version / -v all print the banner (version, copyright, GPL, project URL) and
        # exit 0, with no password prompt or vault required.
        for form in (["version"], ["--version"], ["-v"]):
            result = self.invoke(*form)
            self.assert_exit(result, 0)
            self.assertRegex(result.stdout, r"MangoSeal \S+ \(built .+\)")
            self.assertIn("GNU GPL", result.stdout)
            self.assertIn("github.com/Luke-Tomasello/MangoSeal", result.stdout)
        self.assertNotIn("unknown", self.invoke("--version").stdout)  # the build stamped a real version

    def test_67_branch_extract_matches_the_whole_tree_view_of_that_branch(self):
        # Parity guard for the Core VaultSession refactor: an --only branch selection must yield
        # exactly the files AND empty directories that a whole-tree extract places under that branch,
        # and nothing from outside it. Browse/selection/extraction all live in MangoSeal.Core now, so
        # this is the property the CLI and a future GUI both rely on (GUI branch-extract == extract
        # --only). Locking it here means the two front ends cannot drift.
        tree = self.make_tree(files={
            "Branch/top.txt": b"top of branch\n",
            "Branch/Sub/deep.txt": b"nested in branch\n",
            "Outside/other.txt": b"must be excluded\n",
        })
        (tree / "Branch" / "Empty inside").mkdir(parents=True)   # an empty folder inside the branch
        self.seal(tree)

        whole = self.case / "whole-out"
        self.assert_exit(self.invoke("extract", tree, "--to", whole, "--password", PASSPHRASE), 0)
        expected = {k: v for k, v in snapshot(whole).items() if k == "Branch" or k.startswith("Branch/")}
        self.assertIn("Branch/Empty inside", expected)           # the empty folder is part of the truth

        branch = self.case / "branch-out"
        result = self.invoke("extract", tree, "--to", branch, "--password", PASSPHRASE, "--only", "Branch")
        self.assert_exit(result, 0)
        self.assertEqual(
            snapshot(branch), expected,
            "Branch extract must reproduce exactly the whole-tree view of that branch (files + empty dirs).")
        self.assertFalse((branch / "Outside").exists(), "Selection must not pull in anything outside the branch.")

    def test_68_inside_vault_destination_is_usage_error_even_with_a_wrong_password(self):
        # The destination guard runs before the vault is opened, so an inside-the-vault destination is
        # a usage error (exit 1) regardless of the password - never a password error (4). A '.' segment
        # in an otherwise-inside path must not slip past the guard either.
        tree = self.make_tree()
        self.seal(tree)
        inside_dotted = tree / "." / "sub out"
        self.assert_exit(
            self.invoke("extract", tree, "--to", inside_dotted, "--password", WRONG_PASSPHRASE, "--force"), 1)
        self.assert_exit(
            self.invoke("extract", tree, "--to", tree, "--password", WRONG_PASSPHRASE, "--force"), 1)

    def test_69_a_branch_that_lost_its_catalog_is_reported_damaged_not_silently_skipped(self):
        # A non-empty sealed subfolder whose own name catalog went missing is damage, not an empty
        # folder. test must fail (exit 2) and name a damaged branch; extract must surface it and exit
        # non-zero rather than quietly reporting success.
        tree = self.make_tree(files={
            "Branch/top.txt": b"top\n",
            "Branch/Sub/deep.txt": b"deep\n",
            "keep.txt": b"readable\n",
        })
        self.seal(tree)
        # Delete a NESTED catalog (one not at the vault root), damaging that branch.
        nested = [p for p in tree.rglob(".mango.map") if p.parent != tree]
        self.assertTrue(nested, "fixture should have nested catalogs")
        nested[0].unlink()

        checked = self.invoke("test", tree, "--password", PASSPHRASE)
        self.assert_exit(checked, 2)
        self.assertIn("DAMAGED", checked.stderr)

        dest = self.case / "dmg-out"
        extracted = self.invoke("extract", tree, "--to", dest, "--password", PASSPHRASE)
        self.assert_exit(extracted, 2)
        self.assertIn("damaged", extracted.stderr)


    def test_70_fast_password_change_preserves_encrypted_files_and_names(self):
        tree = self.make_tree()
        plain = snapshot(tree)
        self.seal(tree)
        before = snapshot(tree)
        self.assert_exit(self.invoke("passwd", tree, "--password", PASSPHRASE,
                                     "--new-password", NEW_PASSPHRASE, "--kdf-mem", "16"), 0)
        after = snapshot(tree)
        self.assertNotEqual(before.pop("mango.db"), after.pop("mango.db"))
        self.assertEqual(after, before)
        db = (tree / "mango.db").read_bytes()
        self.assertEqual(struct.unpack_from("<4sBBiiiii", db)[-2], 16 * 1024)
        self.assertEqual(set(self.case.iterdir()), {tree})
        self.assert_exit(self.invoke("test", tree, "--password", PASSPHRASE), 4)
        self.assert_exit(self.invoke("test", tree, "--password", NEW_PASSPHRASE), 0)
        self.unseal(tree, password=NEW_PASSPHRASE)
        self.assertEqual(snapshot(tree), plain)

    def test_71_rotation_rejects_previous_key_record_even_with_same_password(self):
        tree = self.make_tree()
        plain = snapshot(tree)
        self.seal(tree)
        old_db = (tree / "mango.db").read_bytes()
        old_map = (tree / ".mango.map").read_bytes()
        self.rekey(tree, PASSPHRASE)
        current_db = (tree / "mango.db").read_bytes()
        self.assertNotEqual(old_db, current_db)
        self.assertNotEqual(old_map, (tree / ".mango.map").read_bytes())
        (tree / "mango.db").write_bytes(old_db)
        self.assert_exit(self.invoke("test", tree, "--password", PASSPHRASE), 4)
        (tree / "mango.db").write_bytes(current_db)
        self.unseal(tree)
        self.assertEqual(snapshot(tree), plain)

    def test_72_legacy_vault_requires_deliberate_upgrade(self):
        tree = self.make_tree()
        plain = snapshot(tree)
        self.seal(tree, "--format", "1")
        db = tree / "mango.db"
        self.assertEqual(db.read_bytes()[4], 1)
        self.assert_exit(self.invoke("test", tree, "--password", PASSPHRASE), 0)
        before = snapshot(tree)
        result = self.invoke("passwd", tree, "--password", PASSPHRASE,
                             "--new-password", NEW_PASSPHRASE)
        self.assert_exit(result, 2)
        self.assertIn("one-time", result.stderr)
        self.assertEqual(snapshot(tree), before)
        self.rekey(tree, PASSPHRASE)
        self.assertEqual(db.read_bytes()[4], 1)
        self.rekey(tree, PASSPHRASE, "--upgrade")
        self.assertEqual(db.read_bytes()[4], 2)
        self.assert_exit(self.invoke("passwd", tree, "--password", PASSPHRASE,
                                     "--new-password", NEW_PASSPHRASE), 0)
        self.unseal(tree, password=NEW_PASSPHRASE)
        self.assertEqual(snapshot(tree), plain)

    def test_73_wrapped_key_record_authenticates_vault_metadata(self):
        tree = self.make_tree()
        self.seal(tree)
        db = tree / "mango.db"
        original = db.read_bytes()
        header_size = struct.calcsize("<4sBBiiiii")
        salt_length = struct.unpack_from("<4sBBiiiii", original)[3]
        for offset in (header_size + salt_length, len(original) - 1):
            with self.subTest(offset=offset):
                tampered = bytearray(original)
                tampered[offset] ^= 1
                db.write_bytes(tampered)
                before = snapshot(tree)
                self.assert_exit(self.invoke("test", tree, "--password", PASSPHRASE), 4)
                self.assert_exit(self.invoke("passwd", tree, "--password", PASSPHRASE,
                                             "--new-password", NEW_PASSPHRASE), 4)
                self.assertEqual(snapshot(tree), before)
                self.assertEqual(set(self.case.iterdir()), {tree})

    def test_74_fast_password_batch_checks_every_current_password_first(self):
        first = self.make_tree("a")
        second = self.make_tree("b")
        self.seal(first)
        self.assert_exit(self.invoke("seal", second, *FAST_KDF, "--password", WRONG_PASSPHRASE), 0)
        before = snapshot(self.case)
        self.assert_exit(self.invoke("passwd", self.case / "?", "--password", PASSPHRASE,
                                     "--new-password", NEW_PASSPHRASE, "--yes"), 4)
        self.assertEqual(snapshot(self.case), before)

    @unittest.skipUnless(sys.platform == "win32", "Windows sharing violation fixture")
    def test_75_failed_metadata_replace_preserves_existing_vault(self):
        tree = self.make_tree()
        self.seal(tree)
        before = snapshot(self.case)
        # A Windows read handle opened without delete sharing blocks replacement.
        with (tree / "mango.db").open("rb"):
            self.assert_exit(self.invoke("passwd", tree, "--password", PASSPHRASE,
                                         "--new-password", NEW_PASSPHRASE), 2)
        self.assertEqual(snapshot(self.case), before)
        self.assert_exit(self.invoke("test", tree, "--password", PASSPHRASE), 0)

    def test_76_competing_password_changes_keep_one_complete_record(self):
        tree = self.make_tree()
        self.seal(tree)
        second_new = NEW_PASSPHRASE + " 2"
        passwords = (NEW_PASSPHRASE, second_new)
        common = self.command + ["passwd", str(tree), "--password", PASSPHRASE,
                                 "--kdf-mem", "64", "--kdf-time", "2"]
        processes = []
        try:
            for password in passwords:
                processes.append(subprocess.Popen(common + ["--new-password", password],
                                                  stdout=subprocess.PIPE, stderr=subprocess.PIPE))
            for process in processes:
                process.communicate(timeout=30)
            codes = [process.returncode for process in processes]
            self.assertEqual(codes.count(0), 1, codes)
            self.assertIn(codes[1 - codes.index(0)], (2, 4))
            self.assert_exit(self.invoke("test", tree, "--password", passwords[codes.index(0)]), 0)
            self.assertEqual(set(self.case.iterdir()), {tree})
        finally:
            for process in processes:
                if process.poll() is None:
                    process.kill()
                    process.communicate()


    def test_77_interrupted_upgrade_restores_v1_and_preserves_staged_v2(self):
        files = {"report.txt": b"legacy data\n", "sub/note.txt": b"nested\n"}
        tree = self.make_tree("vault", files)
        working = self.make_tree("vault.rekey-working", files)
        self.seal(tree, "--format", "1")
        self.assert_exit(self.invoke("seal", working, "--password", NEW_PASSPHRASE, *FAST_KDF), 0)
        original = snapshot(tree)
        staged = snapshot(working)

        # The original was moved aside, and the verified v2 tree is still staged.
        backup = self.case / "vault.rekey-original"
        tree.rename(backup)
        recovered = self.invoke("rekey", tree, "--upgrade", "--password", PASSPHRASE,
                                "--new-password", NEW_PASSPHRASE)
        self.assert_exit(recovered, 2)
        self.assertIn("restored", recovered.stderr)
        self.assertEqual(snapshot(tree), original)
        self.assertEqual(snapshot(working), staged)
        self.assertEqual(set(self.case.iterdir()), {tree, working})
        self.assert_exit(self.invoke("test", tree, "--password", PASSPHRASE), 0)
        self.assert_exit(self.invoke("test", working, "--password", NEW_PASSPHRASE), 0)

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cli", type=Path, default=DEFAULT_CLI,
                        help="path to a prebuilt mangoseal.exe or mangoseal.dll")
    options, unittest_options = parser.parse_known_args()
    MangoSealTests.cli = options.cli.resolve(strict=True)
    unittest.main(argv=[sys.argv[0], *unittest_options], testRunner=unittest.TextTestRunner(stream=sys.stdout, verbosity=2))
