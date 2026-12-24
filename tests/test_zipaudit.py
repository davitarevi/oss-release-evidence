import hashlib
import json
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import unittest
from zipfile import ZipFile, ZipInfo

from release_evidence.core import EvidenceError
from release_evidence.zipaudit import create_zip_manifest, compare_manifests, import_inventory


class ZipAuditTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.zip = self.root / "release.zip"

    def make_zip(self, entries):
        with ZipFile(self.zip, "w") as z:
            for key, value in entries:
                z.writestr(key, value)

    def test_deterministic_archive_inventory(self):
        self.make_zip([("root/b", b"b"), ("root/a", b"a")])
        first = create_zip_manifest(self.zip)
        self.make_zip([("root/a", b"a"), ("root/b", b"b")])
        self.assertEqual(first, create_zip_manifest(self.zip))
        self.assertEqual(first["files"][0]["sha256"], hashlib.sha256(b"a").hexdigest())

    def test_detects_missing_modified_and_unexpected(self):
        self.make_zip([("a", b"a"), ("b", b"b")])
        expected = create_zip_manifest(self.zip)
        self.make_zip([("a", b"X"), ("c", b"c")])
        self.assertEqual({x["path"]: x["status"] for x in compare_manifests(expected, create_zip_manifest(self.zip))},
                         {"a": "modified", "b": "missing", "c": "unexpected"})

    def test_traversal_rejected(self):
        self.make_zip([("../outside", b"x")])
        with self.assertRaises(EvidenceError):
            create_zip_manifest(self.zip)

    def test_refuses_symlink(self):
        link = ZipInfo("link")
        link.create_system = 3
        link.external_attr = (stat.S_IFLNK | 0o777) << 16
        self.make_zip([(link, b"target")])
        with self.assertRaises(EvidenceError):
            create_zip_manifest(self.zip)

    def test_directory_case_collision(self):
        self.make_zip([("Root/a", b"a"), ("root/b", b"b")])
        with self.assertRaises(EvidenceError):
            create_zip_manifest(self.zip)

    def test_file_directory_collision(self):
        self.make_zip([("root", b"x"), ("root/data", b"y")])
        with self.assertRaises(EvidenceError):
            create_zip_manifest(self.zip)

    def test_duplicate_file_rejected(self):
        import warnings
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", UserWarning)
            self.make_zip([("a", b"x"), ("a", b"y")])
        with self.assertRaises(EvidenceError):
            create_zip_manifest(self.zip)

    def test_explicit_directory_after_member(self):
        self.make_zip([("root/a", b"x"), ("root/", b"")])
        self.assertEqual(len(create_zip_manifest(self.zip)["files"]), 1)

    def test_maximum_size(self):
        self.make_zip([("a", b"abcd")])
        with self.assertRaises(EvidenceError):
            create_zip_manifest(self.zip, max_bytes=3)

    def test_bad_zip(self):
        self.zip.write_bytes(b"not zip")
        with self.assertRaises(EvidenceError):
            create_zip_manifest(self.zip)

    def test_import_inventory_windows(self):
        obj = {"artifacts": [{"path": "dist\\app.bin", "bytes": 1, "sha256": hashlib.sha256(b"x").hexdigest()}]}
        expected = import_inventory(obj, prefix="Release", windows_paths=True)
        self.make_zip([("Release/dist/app.bin", b"x"), ("document", b"y")])
        self.assertEqual(compare_manifests(expected, create_zip_manifest(self.zip), listed_only=True),
                         [{"path": "Release/dist/app.bin", "status": "ok"}])

    def test_inventory_unsafe_path(self):
        with self.assertRaises(EvidenceError):
            import_inventory({"files": [{"path": "..\\out", "bytes": 0, "sha256": "0"*64}]}, windows_paths=True)

    def test_cli_round_trip(self):
        self.make_zip([("a", b"a")])
        m = self.root / "manifest.json"
        def run(*args):
            return subprocess.run([sys.executable, "-m", "release_evidence", *map(str,args)], capture_output=True, text=True)
        self.assertEqual(run("create-zip", self.zip, m).returncode,0)
        result = run("verify-zip",self.zip,m,"--json")
        self.assertEqual(result.returncode,0)
        self.assertEqual(json.loads(result.stdout)["scope"],"full")
        self.make_zip([("a",b"b")])
        self.assertEqual(run("verify-zip",self.zip,m).returncode,1)
        self.assertEqual(run("create-zip",self.zip,self.zip).returncode,2)

    def test_cli_listed_only_scope(self):
        self.make_zip([("a",b"x"),("b",b"y")])
        m=self.root/"inventory.json"
        m.write_text(json.dumps({"files":[{"path":"a","bytes":1,"sha256":hashlib.sha256(b"x").hexdigest()}]}))
        p=subprocess.run([sys.executable,"-m","release_evidence","audit-inventory",str(self.zip),str(m),"--json"],capture_output=True,text=True)
        self.assertEqual(p.returncode,0)
        self.assertEqual(json.loads(p.stdout)["scope"],"listed-only")
