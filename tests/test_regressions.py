"""Regression tests for portable metadata, storage and recovery boundaries."""
import copy
import hashlib
import io
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from types import SimpleNamespace
from unittest import TestCase, mock
from zipfile import ZipFile

from release_evidence import __version__
from release_evidence import core
from release_evidence.checkpoint import CheckpointStore, CheckpointError, read_json
from release_evidence.capsule import seal_capsule, recover_capsule
from release_evidence.zipaudit import create_zip_manifest


class RegressionTests(TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)

    def test_windows_path_handle_timestamp_variance(self):
        # Explicitly model the distinct timestamp representations seen by the
        # path and handle APIs; the actual content remains unchanged.
        file = self.root / "payload.bin"
        file.write_bytes(b"abc")
        native = file.stat()
        def st(mtime, ctime, ino=native.st_ino):
            return SimpleNamespace(st_dev=native.st_dev, st_ino=ino,
                st_size=3, st_mode=native.st_mode,
                st_mtime_ns=mtime, st_ctime_ns=ctime)
        pathname, handle = st(100, 200), st(101, 201)
        with mock.patch.object(Path, "lstat", side_effect=[pathname, pathname]), \
             mock.patch.object(core.os, "fstat", side_effect=[handle, handle]):
            self.assertEqual(core.digest_file(file), (3, hashlib.sha256(b"abc").hexdigest()))

    def test_path_replacement_rejected(self):
        file = self.root/"payload.bin"
        file.write_bytes(b"abc")
        orig = file.stat()
        new = SimpleNamespace(st_dev=orig.st_dev, st_ino=orig.st_ino+1,
                st_size=orig.st_size, st_mode=orig.st_mode,
                st_mtime_ns=orig.st_mtime_ns, st_ctime_ns=orig.st_ctime_ns)
        with mock.patch.object(Path, "lstat", side_effect=[orig, new]):
            with self.assertRaises(core.EvidenceError):
                core.digest_file(file)

    def test_same_handle_mutation_rejected(self):
        file = self.root/"payload.bin"
        file.write_bytes(b"abc")
        orig = file.stat()
        new = SimpleNamespace(st_dev=orig.st_dev, st_ino=orig.st_ino,
                st_size=orig.st_size, st_mode=orig.st_mode,
                st_mtime_ns=orig.st_mtime_ns+1, st_ctime_ns=orig.st_ctime_ns)
        with mock.patch.object(core.os, "fstat", side_effect=[orig, new]):
            with self.assertRaises(core.EvidenceError):
                core.digest_file(file)

    def test_portable_name_validation(self):
        for name in ("CON", "folder/COM1.txt", "LPT².bin", "a.", "a ", "a?b", "a|b", "a\t", "a\ud800"):
            with self.subTest(name=repr(name)), self.assertRaises(core.EvidenceError):
                core.validate_path(name)
        self.assertEqual(core.validate_path("Հայերեն/名前.txt"), "Հայերեն/名前.txt")

    def test_manifest_parent_case_and_file_collisions(self):
        for paths in (("Root/a", "root/b"), ("data", "data/item"), ("é/a", "e\u0301/b")):
            m={"schema":core.SCHEMA,"files":[{"path":p,"size":0,"sha256":"0"*64} for p in paths]}
            with self.subTest(paths=paths), self.assertRaises(core.EvidenceError):
                core.parse_manifest(json.dumps(m))

    def test_zip_bad_portable_names(self):
        for name in ("COM1.bin", "a//", "file."):
            z=self.root/"bad.zip"
            with ZipFile(z,"w") as f: f.writestr(name,b"")
            with self.subTest(name=name), self.assertRaises(core.EvidenceError):
                create_zip_manifest(z)

    def test_zip_directory_payload(self):
        z=self.root/"bad.zip"
        with ZipFile(z,"w") as f:
            f.writestr("dir/",b"hidden")
            f.writestr("visible",b"x")
        with self.assertRaises(core.EvidenceError):
            create_zip_manifest(z)

    def test_zip_unicode_alias(self):
        z=self.root/"bad.zip"
        with ZipFile(z,"w") as f:
            f.writestr("é/a",b"1")
            f.writestr("e\u0301/b",b"2")
        with self.assertRaises(core.EvidenceError):
            create_zip_manifest(z)

    def test_scandir_failure_does_not_produce_partial_manifest(self):
        (self.root/"file").write_bytes(b"x")
        with mock.patch.object(core.os, "scandir", side_effect=PermissionError("injected")):
            with self.assertRaises(PermissionError): core.create_manifest(self.root)

    def test_reparse_point_rejected(self):
        # A simulated Windows directory reparse point is not an ordinary dir.
        marker=SimpleNamespace(st_mode=0o040755,st_file_attributes=0x400)
        self.assertTrue(core.unsafe_link(marker))

    def test_maximum_valid_state_nesting_roundtrip(self):
        state=42
        for _ in range(64): state=[state]
        s=CheckpointStore(self.root/"one.sqlite")
        head=s.commit("session",0,"operation",state)["hash"]
        self.assertEqual(s.latest("session")["state"],state)
        zip_path=self.root/"capsule.zip"
        seal_capsule(s,"session",zip_path)
        dest=CheckpointStore(self.root/"two.sqlite")
        recover_capsule(dest,zip_path,expected_head=head)
        self.assertEqual(dest.latest("session")["state"],state)
        with self.assertRaises(CheckpointError):
            s.commit("session",1,"too-deep",[state])

    def test_invalid_unicode_and_input_types(self):
        for value in ('"\\ud800"', '{"\\udfff": 1}', 123, bytearray(b"{}")):
            with self.subTest(value=repr(value)), self.assertRaises(CheckpointError):
                read_json(value)

    def test_restore_none_does_not_create_a_commit(self):
        s=CheckpointStore(self.root/"ledger.sqlite")
        with self.assertRaises(CheckpointError):
            s.restore("run",0,"restore",None)
        self.assertEqual(s.history("run"),[])

    def test_import_enforces_history_byte_budget_before_writing(self):
        s=CheckpointStore(self.root/"one.sqlite")
        head=s.commit("run",0,"init",{"message":"x"*1024})["hash"]
        b=s.export("run")
        dest=CheckpointStore(self.root/"two.sqlite")
        with mock.patch("release_evidence.checkpoint.MAX_HISTORY_BYTES",512):
            with self.assertRaises(CheckpointError):
                dest.import_bundle(b,expected_head=head)
        self.assertEqual(dest.history("run"),[])

    def test_foreign_database_never_adopted(self):
        p=self.root/"foreign.sqlite"
        with closing(sqlite3.connect(p)) as db, db:
            db.execute("CREATE TABLE checkpoints(value TEXT)")
        with self.assertRaises(CheckpointError): CheckpointStore(p)
        with closing(sqlite3.connect(p)) as db:
            self.assertEqual(db.execute("PRAGMA user_version").fetchone()[0],0)

    def test_schema_version_one_wrong_layout_rejected(self):
        p=self.root/"wrong.sqlite"
        with closing(sqlite3.connect(p)) as db, db:
            db.execute("CREATE TABLE checkpoints(value TEXT)")
            db.execute("PRAGMA user_version=1")
        with self.assertRaises(CheckpointError): CheckpointStore(p)

    def test_fresh_database_concurrent_open(self):
        p=self.root/"concurrent.sqlite"
        def work(i):
            return CheckpointStore(p).commit(f"run{i}",0,"start",i)["revision"]
        with ThreadPoolExecutor(max_workers=8) as pool:
            self.assertEqual(list(pool.map(work,range(8))),[1]*8)

    def test_database_deleted_after_open_is_not_recreated(self):
        p=self.root/"ledger.sqlite"
        s=CheckpointStore(p)
        p.unlink()
        with self.assertRaises(CheckpointError): s.history("run")
        self.assertFalse(p.exists())

    def test_atomic_new_file_failure_and_no_overwrite(self):
        p=self.root/"output"
        with self.assertRaises(OSError):
            with core.atomic_new_file(p) as f:
                f.write(b"incomplete")
                raise OSError("injected")
        self.assertFalse(p.exists())
        self.assertEqual(list(self.root.iterdir()),[])
        with core.atomic_new_file(p) as f: f.write(b"complete")
        with self.assertRaises(FileExistsError):
            with core.atomic_new_file(p) as f: f.write(b"bad")
        self.assertEqual(p.read_bytes(),b"complete")

    def test_atomic_publish_race_preserves_winner(self):
        p=self.root/"output"
        with self.assertRaises(FileExistsError):
            with core.atomic_new_file(p) as f:
                f.write(b"loser")
                p.write_bytes(b"winner")
        self.assertEqual(p.read_bytes(),b"winner")

    def test_unicode_cli_stdout_is_utf8_even_with_ascii_environment(self):
        p=self.root/"ledger.sqlite"; data=self.root/"state.json"
        data.write_text(json.dumps({"message":"Հայերեն 日本語 🌍"},ensure_ascii=False),encoding="utf-8")
        env=dict(os.environ,PYTHONIOENCODING="ascii")
        result=subprocess.run([sys.executable,"-m","release_evidence","checkpoint","--db",str(p),
            "commit","run","--expected","0","--operation","start","--state",str(data)],capture_output=True,env=env)
        self.assertEqual(result.returncode,0,result.stderr)
        self.assertEqual(json.loads(result.stdout.decode("utf-8"))["state"],{"message":"Հայերեն 日本語 🌍"})

    def test_version_command_for_runledger(self):
        proc=subprocess.run([sys.executable,"-m","release_evidence","checkpoint","--version"],capture_output=True,text=True)
        self.assertEqual(proc.returncode,0,proc.stderr)
        self.assertEqual(proc.stdout.strip(),__version__)
