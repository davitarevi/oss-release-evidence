from pathlib import Path
import tempfile
import sys
import subprocess
import json
import unittest
from zipfile import ZipFile
from release_evidence.checkpoint import CheckpointStore, CheckpointError
from release_evidence.capsule import seal_capsule, recover_capsule
from release_evidence.zipaudit import create_zip_manifest


class RecoveryCapsuleTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name)
        self.source=CheckpointStore(self.root/"origin.sqlite")
        self.source.commit("agent",0,"first",{"next":"audit","results":[]})
        self.head=self.source.commit("agent",1,"audit",{"next":"deliver","results":[1,2]})["hash"]
        self.capsule=self.root/"capsule.zip"
        self.destination=CheckpointStore(self.root/"destination.sqlite")

    def test_round_trip_and_resume(self):
        report=seal_capsule(self.source,"agent",self.capsule)
        self.assertEqual(report["head"],self.head)
        result=recover_capsule(self.destination,self.capsule,expected_head=self.head)
        self.assertEqual(result["revisions"],2)
        self.assertEqual(self.destination.latest("agent")["state"]["next"],"deliver")
        self.assertEqual(self.destination.commit("agent",2,"deliver",{"done":True})["revision"],3)

    def test_deterministic_capsule_bytes(self):
        seal_capsule(self.source,"agent",self.capsule)
        other=self.root/"other.zip"
        seal_capsule(self.source,"agent",other)
        self.assertEqual(self.capsule.read_bytes(),other.read_bytes())
        manifest=create_zip_manifest(other)
        self.assertEqual([x["path"] for x in manifest["files"]],["checkpoint.json","manifest.json"])

    def test_overwrite_rejected(self):
        self.capsule.write_bytes(b"existing")
        with self.assertRaises(FileExistsError):
            seal_capsule(self.source,"agent",self.capsule)
        self.assertEqual(self.capsule.read_bytes(),b"existing")

    def test_payload_tampering_rejected_without_partial_import(self):
        seal_capsule(self.source,"agent",self.capsule)
        with ZipFile(self.capsule) as z:
            payload=z.read("checkpoint.json")
            manifest=z.read("manifest.json")
        altered=self.root/"altered.zip"
        with ZipFile(altered,"w") as z:
            z.writestr("checkpoint.json",payload+b" ")
            z.writestr("manifest.json",manifest)
        with self.assertRaises(CheckpointError):
            recover_capsule(self.destination,altered,expected_head=self.head)
        self.assertEqual(self.destination.history("agent"),[])

    def test_unexpected_members_rejected(self):
        seal_capsule(self.source,"agent",self.capsule)
        with ZipFile(self.capsule,"a") as z:
            z.writestr("surprise.txt",b"anything")
        with self.assertRaises(CheckpointError):
            recover_capsule(self.destination,self.capsule,expected_head=self.head)
        self.assertEqual(self.destination.history("agent"),[])

    def test_wrong_independent_head_rejected(self):
        seal_capsule(self.source,"agent",self.capsule)
        with self.assertRaises(CheckpointError):
            recover_capsule(self.destination,self.capsule,expected_head="0"*64)
        self.assertEqual(self.destination.history("agent"),[])

    def test_capsule_cli(self):
        def run(db, *args):
            return subprocess.run([sys.executable,"-m","release_evidence","checkpoint","--db",str(db),*map(str,args)],capture_output=True,text=True)
        sealed=run(self.source.path,"seal","agent","--output",self.capsule)
        self.assertEqual(sealed.returncode,0,sealed.stderr)
        recovered=run(self.destination.path,"recover","--capsule",self.capsule,"--expected-head",self.head)
        self.assertEqual(recovered.returncode,0,recovered.stderr)
        self.assertEqual(json.loads(recovered.stdout)["head"],self.head)

    def test_unexpected_directory_member_rejected(self):
        seal_capsule(self.source,"agent",self.capsule)
        with ZipFile(self.capsule,"a") as z:
            z.writestr("extra/",b"")
        with self.assertRaises(CheckpointError):
            recover_capsule(self.destination,self.capsule,expected_head=self.head)
        self.assertEqual(self.destination.history("agent"),[])
