# RunLedger recovery capsules

RunLedger is an original local checkpoint and recovery subsystem within OSS Release Evidence. It lets an agent framework or workflow runner persist an explicit JSON snapshot at task boundaries. The caller is responsible for deciding what state is safe to record and how to resume execution.

## Why pair persistence and release evidence?

A release artifact has a checksum, but a workflow's intermediate state also needs recoverable evidence. RunLedger stores complete JSON snapshots transactionally, chains each revision to its previous digest, and exports a deterministic recovery capsule with a manifest for transfer to another runtime. The receiving runtime checks both the capsule's inventory and the independently retained head SHA-256 before importing state. Recovery creates a durable local copy without running the original code or tools.

## CLI

Install with `python -m pip install .` or use `python -m release_evidence checkpoint` instead of `runledger`.

```sh
# state.json contains caller-defined JSON such as {"next":"review","done":["collect","audit"]}
runledger --db worker-a.sqlite commit task-42 --expected 0 --operation capture-001 --state state.json
runledger --db worker-a.sqlite latest task-42
runledger --db worker-a.sqlite verify task-42
runledger --db worker-a.sqlite seal task-42 --output recovery.zip
```

Retain the emitted head digest independently in a trusted system. Transfer the capsule to the new environment, then:

```sh
runledger --db worker-b.sqlite recover --capsule recovery.zip --expected-head YOUR_TRUSTED_HEAD_SHA256
runledger --db worker-b.sqlite latest task-42
```

Continue from the returned JSON state with a new operation ID and the current revision as `--expected`. Repeating the same operation ID, original expected revision and identical input returns the already recorded revision, even if the workflow has advanced. Reusing the ID with changed input fails. Two workers trying the same head cannot both win.

To restore an older snapshot without erasing the audit trail:

```sh
runledger --db worker-a.sqlite restore task-42 --expected 1 --operation restore-001 --revision 1
```

`history` lists revisions; `export` and `import` offer a canonical JSON alternative to a ZIP capsule. Export and seal publish a fully written, flushed temporary file through an atomic no-overwrite hard link. A supported local filesystem (NTFS, APFS, ext4 or similar) is required; unsupported filesystems fail safely. A process killed mid-write may leave a private temporary file, not an incomplete final export. Exit codes: 0 success, 2 invalid/unverifiable input or I/O failure, 3 optimistic revision conflict.

## Python integration

```python
from release_evidence.checkpoint import CheckpointStore
from release_evidence.capsule import seal_capsule, recover_capsule
from pathlib import Path

store = CheckpointStore("worker-a.sqlite")
revision = store.commit("agent-7", 0, "checkpoint-1", {"next": "review", "done": ["audit"]})
anchor = revision["hash"]  # retain independently
seal_capsule(store, "agent-7", Path("recovery.zip"))
destination = CheckpointStore("worker-b.sqlite")
recover_capsule(destination, Path("recovery.zip"), expected_head=anchor)
assert destination.latest("agent-7")["state"]["next"] == "review"
```

Run `python -m examples.restart_demo` from a checkout for an executable synthetic demonstration.

## Safety boundaries and reliability

- SQLite transactions with full synchronous mode and optimistic revision checks provide local persistence and conflict rejection on a supported local filesystem. The tests exercise abrupt process exit before commit, reopen, competing writers, exact idempotent retries, tamper detection, backup and restore.
- The SHA-256 history chain is unkeyed. It detects corruption relative to an independently trusted head; it does not authenticate an adversary who can rewrite both the checkpoint and the anchor. Keep the independent digest on an authenticated channel.
- State is stored as plaintext JSON. Never store API keys, private keys, cookies, passwords, sensitive personal information, or access tokens. Use OS-encrypted storage and caller-side filtering if needed. No credential encryption or remote secret provider is implemented.
- A restore creates a new revision and does not delete history. There is no user-facing pruning or guaranteed secure erasure. The local database is not a distributed database, a remote backup service, a consensus system, or a replacement for an agent scheduler.
- Persistence covers JSON state supplied explicitly; it does not capture arbitrary RAM, open handles, Python stacks or model internals. Never automatically rerun an external side effect merely because a checkpoint is missing. Exactly-once effects across databases/services need their own idempotency and transaction protocol.
- Each append validates the existing chain; this trades throughput for complete integrity checks and is intended for bounded local workflows. States are limited to 8 MiB and 64 levels of JSON nesting, and histories to approximately 128 MiB / 100,000 revisions. The same limits are checked on import. Hostile concurrent filesystem writers and unexpected media faults fall outside the threat model.
- The capsule is a portable evidence package, not encryption or attestation. Incomplete archives are rejected. ZIP contents are inspected without extraction or execution.
