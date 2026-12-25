from concurrent.futures import ThreadPoolExecutor
import copy
from contextlib import closing
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
import unittest

from release_evidence.checkpoint import CheckpointStore, CheckpointError, RevisionConflict, canonical, read_json
from release_evidence.core import create_manifest, verify


class CheckpointTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.db = self.root / "ledger.sqlite"
        self.store = CheckpointStore(self.db)

    def test_commit_reopen_and_restore(self):
        first = self.store.commit("agent-1", 0, "capture", {"completed": ["fetch"]})
        second = self.store.commit("agent-1", 1, "process", {"completed": ["fetch", "process"]})
        reopened = CheckpointStore(self.db)
        self.assertEqual(reopened.latest("agent-1"), second)
        restored = reopened.restore("agent-1", 2, "recover", 1)
        self.assertEqual(restored["state"], first["state"])
        self.assertEqual(restored["previous"], second["hash"])
        self.assertEqual(restored["restore_from"], 1)
        self.assertEqual(reopened.verify("agent-1", restored["hash"])["revisions"], 3)

    def test_duplicate_operation_is_idempotent(self):
        first = self.store.commit("run", 0, "id1", {"count": 1})
        self.store.commit("run", 1, "id2", {"count": 2})
        self.assertEqual(self.store.commit("run", 0, "id1", {"count": 1}), first)
        self.assertEqual(len(self.store.history("run")), 2)

    def test_reused_operation_different_input_rejected(self):
        self.store.commit("run", 0, "id1", {"count": 1})
        for expected, state in [(0, {"count": 2}), (1, {"count": 1})]:
            with self.assertRaises(RevisionConflict):
                self.store.commit("run", expected, "id1", state)

    def test_optimistic_revision_conflict(self):
        self.store.commit("run", 0, "start", {})
        with self.assertRaises(RevisionConflict):
            self.store.commit("run", 0, "stale", {})
        self.assertEqual(self.store.latest("run")["revision"], 1)

    def test_concurrent_writers_only_one_wins(self):
        self.store.commit("run", 0, "start", {})
        def attempt(i):
            try:
                CheckpointStore(self.db).commit("run", 1, f"worker{i}", {"worker": i})
                return "ok"
            except RevisionConflict:
                return "conflict"
        with ThreadPoolExecutor(max_workers=8) as pool:
            results = list(pool.map(attempt, range(8)))
        self.assertEqual(results.count("ok"), 1)
        self.assertEqual(results.count("conflict"), 7)
        self.assertEqual(self.store.latest("run")["revision"], 2)

    def test_export_import_portable_verified(self):
        self.store.commit("run", 0, "start", {"cursor": 1})
        self.store.commit("run", 1, "resume", {"cursor": 2})
        bundle = self.store.export("run")
        destination = CheckpointStore(self.root / "new.sqlite")
        evidence = destination.import_bundle(bundle, expected_head=bundle["head"])
        self.assertEqual(evidence["revisions"], 2)
        self.assertEqual(destination.latest("run"), self.store.latest("run"))
        self.assertEqual(destination.export("run"), bundle)

    def test_invalid_import_is_atomic(self):
        self.store.commit("run", 0, "start", {"state": "ok"})
        self.store.commit("run", 1, "next", {"state": "later"})
        bundle = self.store.export("run")
        altered = copy.deepcopy(bundle)
        altered["records"][1]["state"] = {"state": "tampered"}
        destination = CheckpointStore(self.root / "new.sqlite")
        with self.assertRaises(CheckpointError):
            destination.import_bundle(altered, expected_head=bundle["head"])
        self.assertEqual(destination.history("run"), [])

    def test_import_rolls_back_if_second_insert_fails(self):
        from unittest.mock import patch
        self.store.commit("run", 0, "a", {})
        self.store.commit("run", 1, "b", {"next": True})
        bundle = self.store.export("run")
        dest = CheckpointStore(self.root / "dest.sqlite")
        original = CheckpointStore._insert
        def fail_second(db, record):
            if record["revision"] == 2:
                raise sqlite3.OperationalError("injected write failure")
            original(db, record)
        with patch.object(CheckpointStore, "_insert", staticmethod(fail_second)):
            with self.assertRaises(sqlite3.OperationalError):
                dest.import_bundle(bundle, expected_head=bundle["head"])
        self.assertEqual(dest.history("run"), [])
        self.assertEqual(dest.import_bundle(bundle, expected_head=bundle["head"])["revisions"], 2)

    def test_import_rejects_conflict(self):
        self.store.commit("run", 0, "start", {})
        bundle = self.store.export("run")
        with self.assertRaises(RevisionConflict):
            self.store.import_bundle(bundle, expected_head=bundle["head"])

    def test_independently_anchored_tail_detection(self):
        self.store.commit("run", 0, "a", {})
        head = self.store.commit("run", 1, "b", {"end": True})["hash"]
        with closing(sqlite3.connect(self.db)) as db, db:
            db.execute("DELETE FROM checkpoints WHERE revision=2")
        with self.assertRaises(CheckpointError):
            self.store.verify("run", head)

    def test_tamper_detection(self):
        row = self.store.commit("run", 0, "op", {"secret": "sample"})
        row["state"] = {"secret": "different"}
        with closing(sqlite3.connect(self.db)) as db, db:
            db.execute("UPDATE checkpoints SET body=?", (canonical(row),))
        with self.assertRaises(CheckpointError):
            self.store.latest("run")

    def test_abrupt_process_exit_rolls_back(self):
        self.store.commit("run", 0, "start", {"done": 1})
        code = """
import os, sqlite3, sys
db=sqlite3.connect(sys.argv[1], isolation_level=None)
db.execute("BEGIN IMMEDIATE")
db.execute("INSERT INTO checkpoints VALUES(?,?,?,?,?)", ("run",2,"crash",b"uncommitted","0"*64))
os._exit(91)
"""
        result = subprocess.run([sys.executable, "-c", code, str(self.db)])
        self.assertEqual(result.returncode, 91)
        self.assertEqual(CheckpointStore(self.db).latest("run")["revision"], 1)
        self.assertEqual(self.store.commit("run", 1, "continue", {"done": 2})["revision"], 2)

    def test_session_isolation(self):
        a = self.store.commit("a", 0, "op", {"id": 1})
        b = self.store.commit("b", 0, "op", {"id": 2})
        self.assertNotEqual(a["hash"], b["hash"])
        self.assertEqual(self.store.latest("a")["state"], {"id": 1})

    def test_restore_preserves_history_and_idempotency(self):
        first = self.store.commit("run", 0, "a", [1])
        self.store.commit("run", 1, "b", [1, 2])
        record = self.store.restore("run", 2, "restore", 1)
        self.assertEqual(record["state"], first["state"])
        self.assertEqual(self.store.restore("run", 2, "restore", 1), record)
        with self.assertRaises(RevisionConflict):
            self.store.restore("run", 2, "restore", 2)
        self.assertEqual(len(self.store.history("run")), 3)

    def test_strict_json(self):
        for val in [float("nan"), float("inf"), {2: "invalid"}, b"invalid", {1, 2}]:
            with self.subTest(type=type(val)):
                with self.assertRaises(CheckpointError):
                    self.store.commit("run", 0, "bad", val)
        for text in ['{"x":1,"x":2}', "NaN", '{"a": Infinity}']:
            with self.assertRaises(CheckpointError):
                read_json(text)

    def test_invalid_identifier_revision_and_restore(self):
        for session in ["../run", "", "run name", "a"*129]:
            with self.assertRaises(CheckpointError):
                self.store.commit(session, 0, "op", {})
        for expected in [True, -1, "0"]:
            with self.assertRaises(CheckpointError):
                self.store.commit("run", expected, "op", {})
        with self.assertRaises(CheckpointError):
            self.store.restore("run", 0, "op", 1)

    def test_fresh_db_restrictive_mode(self):
        if os.name != "posix":
            self.skipTest("POSIX modes only")
        self.assertEqual(self.db.stat().st_mode & 0o777, 0o600)

    def test_refuse_symlink_db(self):
        link = self.root/"link.sqlite"
        try:
            link.symlink_to(self.db)
        except (OSError, NotImplementedError):
            self.skipTest("symlinks unavailable")
        with self.assertRaises(CheckpointError):
            CheckpointStore(link)

    def test_cli_export_and_manifest_pipeline(self):
        data=self.root/"state.json"
        data.write_text('{"step":"research","completed":true}',encoding="utf-8")
        def run(*args, db=self.db):
            return subprocess.run([sys.executable,"-m","release_evidence","checkpoint","--db",str(db),*map(str,args)],
                                  capture_output=True,text=True)
        commit=run("commit","agent","--expected",0,"--operation","research","--state",data)
        self.assertEqual(commit.returncode,0,commit.stderr)
        digest=json.loads(commit.stdout)["hash"]
        self.assertEqual(run("verify","agent","--expected-head",digest).returncode,0)
        dist=self.root/"dist"
        dist.mkdir()
        bundle=dist/"runledger.json"
        self.assertEqual(run("export","agent","--output",bundle).returncode,0)
        self.assertEqual(run("export","agent","--output",bundle).returncode,2)
        manifest=create_manifest(dist)
        self.assertEqual(verify(dist,manifest),[{"path":"runledger.json","status":"ok"}])
        new=self.root/"recovered.sqlite"
        imported=run("import","--bundle",bundle,"--expected-head",digest,db=new)
        self.assertEqual(imported.returncode,0,imported.stderr)
        self.assertEqual(json.loads(run("latest","agent",db=new).stdout)["state"],{"completed":True,"step":"research"})
        self.assertEqual(run("commit","agent","--expected",0,"--operation","stale","--state",data).returncode,3)

    def test_untrusted_bundle_wrong_head_rejected(self):
        self.store.commit("run",0,"a",{})
        bundle=self.store.export("run")
        dest=CheckpointStore(self.root/"dest.sqlite")
        with self.assertRaises(CheckpointError):
            dest.import_bundle(bundle,expected_head="a"*64)
        self.assertEqual(dest.history("run"),[])

    def test_state_size_limit(self):
        from release_evidence.checkpoint import MAX_STATE_BYTES
        with self.assertRaises(CheckpointError):
            self.store.commit("run",0,"a","x"*(MAX_STATE_BYTES+1))


if __name__ == "__main__":
    unittest.main()
