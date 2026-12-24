"""Runnable synthetic restart/migration example, with independently retained head digest."""
from pathlib import Path
from tempfile import TemporaryDirectory
import json
from release_evidence.checkpoint import CheckpointStore
from release_evidence.capsule import seal_capsule, recover_capsule


def main():
    with TemporaryDirectory() as work:
        root = Path(work)
        runtime_a = CheckpointStore(root / "runtime-a.sqlite")
        runtime_a.commit("maintainer-agent", 0, "collect", {"next": "audit", "completed": ["collect"]})
        complete_audit = runtime_a.commit(
            "maintainer-agent", 1, "audit",
            {"next": "review", "completed": ["collect", "audit"], "result": {"checked": 3}},
        )
        anchor = complete_audit["hash"]
        capsule = root / "recovery.zip"
        seal = seal_capsule(runtime_a, "maintainer-agent", capsule)
        # A different process/machine can hold only the capsule and independently trusted anchor.
        runtime_b = CheckpointStore(root / "runtime-b.sqlite")
        recover_capsule(runtime_b, capsule, expected_head=anchor)
        recovered = runtime_b.latest("maintainer-agent")
        assert recovered["state"]["next"] == "review"
        assert recovered["state"]["completed"] == ["collect", "audit"]
        next_record = runtime_b.commit("maintainer-agent", 2, "review", {"next": None, "completed": ["collect", "audit", "review"]})
        assert runtime_b.verify("maintainer-agent", next_record["hash"])["revisions"] == 3
        print(json.dumps({"source": "synthetic_example", "source_revisions": 2,
            "recovered_next_step": recovered["state"]["next"], "final_revision": next_record["revision"],
            "capsule_payload_sha256": seal["payload_sha256"], "verified": True}, indent=2))


if __name__ == "__main__":
    main()
