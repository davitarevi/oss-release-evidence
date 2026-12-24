import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from release_evidence.core import EvidenceError, create_manifest, encode_manifest, parse_manifest, verify


class ReleaseEvidenceTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.base = Path(self.temp.name)
        self.root = self.base / "artifacts"
        self.root.mkdir()
        (self.root / "app.bin").write_bytes(b"abc")
        (self.root / "docs").mkdir()
        (self.root / "docs" / "manual.txt").write_bytes(b"hello")

    def test_known_digest_and_order(self):
        result = create_manifest(self.root)
        self.assertEqual(result["files"][0], {"path": "app.bin", "size": 3,
            "sha256": "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"})
        self.assertEqual(result["files"][1]["path"], "docs/manual.txt")

    def test_deterministic(self):
        first = encode_manifest(create_manifest(self.root))
        os.utime(self.root / "app.bin", (100000, 100000))
        self.assertEqual(first, encode_manifest(create_manifest(self.root)))

    def test_clean_verification(self):
        self.assertTrue(all(r["status"] == "ok" for r in verify(self.root, create_manifest(self.root))))

    def test_changed_bytes_same_size(self):
        manifest = create_manifest(self.root)
        (self.root / "app.bin").write_bytes(b"xyz")
        self.assertEqual(verify(self.root, manifest)[0]["status"], "modified")

    def test_unexpected_and_missing(self):
        manifest = create_manifest(self.root)
        (self.root / "app.bin").unlink()
        (self.root / "new").write_text("unexpected", encoding="utf-8")
        self.assertEqual({r["path"]: r["status"] for r in verify(self.root, manifest)},
                         {"app.bin": "missing", "docs/manual.txt": "ok", "new": "unexpected"})

    def test_symlink(self):
        try:
            (self.root / "link").symlink_to(self.root / "app.bin")
        except (OSError, NotImplementedError):
            self.skipTest("symlinks unsupported")
        with self.assertRaises(EvidenceError):
            create_manifest(self.root)

    def test_bad_paths(self):
        manifest = create_manifest(self.root)
        for bad in ["../x", "/x", "a//b", "a/./b", "C:/x", "a\\b", "a\n"]:
            with self.subTest(bad=bad):
                manifest["files"][0]["path"] = bad
                with self.assertRaises(EvidenceError):
                    parse_manifest(json.dumps(manifest))

    def test_duplicate_paths(self):
        manifest = create_manifest(self.root)
        manifest["files"].append(dict(manifest["files"][0]))
        with self.assertRaises(EvidenceError):
            parse_manifest(json.dumps(manifest))

    def test_duplicate_keys(self):
        with self.assertRaises(EvidenceError):
            parse_manifest('{"schema":"release-evidence/v1","schema":"release-evidence/v1","files":[]}')

    def test_invalid_sizes_and_digest(self):
        manifest = create_manifest(self.root)
        for value in [True, -1, 0.5]:
            manifest["files"][0]["size"] = value
            with self.assertRaises(EvidenceError):
                parse_manifest(json.dumps(manifest))
        manifest["files"][0]["size"] = 3
        manifest["files"][0]["sha256"] = "invalid"
        with self.assertRaises(EvidenceError):
            parse_manifest(json.dumps(manifest))

    def test_empty_directory(self):
        empty = self.base / "empty"
        empty.mkdir()
        with self.assertRaises(EvidenceError):
            create_manifest(empty)

    def test_all_artifacts_missing(self):
        manifest = create_manifest(self.root)
        (self.root / "app.bin").unlink()
        (self.root / "docs" / "manual.txt").unlink()
        self.assertTrue(all(row["status"] == "missing" for row in verify(self.root, manifest)))

    def test_zero_byte_artifact(self):
        (self.root / "empty").touch()
        self.assertEqual(next(f for f in create_manifest(self.root)["files"] if f["path"] == "empty")["size"], 0)

    def test_cli(self):
        manifest = self.base / "manifest.json"
        def run(*args):
            return subprocess.run([sys.executable, "-m", "release_evidence", *map(str, args)], capture_output=True, text=True)
        self.assertEqual(run("create", self.root, manifest).returncode, 0)
        result = run("verify", self.root, manifest, "--json")
        self.assertEqual(result.returncode, 0)
        self.assertTrue(json.loads(result.stdout)["ok"])
        (self.root / "app.bin").write_bytes(b"bad")
        self.assertEqual(run("verify", self.root, manifest).returncode, 1)
        self.assertEqual(run("create", self.root, self.root / "manifest.json").returncode, 2)
        manifest.write_text("invalid", encoding="utf-8")
        self.assertEqual(run("verify", self.root, manifest).returncode, 2)


if __name__ == "__main__":
    unittest.main()
