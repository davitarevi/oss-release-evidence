"""Command line for the RunLedger subsystem."""
from __future__ import annotations

import argparse
from pathlib import Path
import sqlite3
import sys

from .checkpoint import CheckpointStore, CheckpointError, RevisionConflict, canonical, read_json, MAX_EXPORT_BYTES, MAX_STATE_BYTES, MAX_DOCUMENT_DEPTH
from .core import EvidenceError, atomic_new_file
from . import __version__
from .capsule import seal_capsule, recover_capsule


def _load(path: Path, limit: int):
    with path.open("rb") as stream:
        return read_json(stream.read(limit + 1), limit=limit)


def _emit(data) -> None:
    raw = canonical(data, limit=MAX_EXPORT_BYTES, max_depth=MAX_DOCUMENT_DEPTH) + b"\n"
    buffer = getattr(sys.stdout, "buffer", None)
    if buffer is None:
        sys.stdout.write(raw.decode("utf-8"))
    else:
        buffer.write(raw)
        buffer.flush()


def _write_new(path: Path, data: bytes) -> None:
    with atomic_new_file(path) as stream:
        stream.write(data + b"\n")

def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="release-evidence checkpoint", description="Transactional local AI workflow checkpoints")
    parser.add_argument("--version", action="version", version=__version__)
    parser.add_argument("--db", required=True, type=Path, help="Local SQLite ledger path")
    sub = parser.add_subparsers(dest="command", required=True)
    for action in ("commit", "restore", "latest", "history", "verify", "export", "seal"):
        p = sub.add_parser(action)
        p.add_argument("session")
        if action in ("commit", "restore"):
            p.add_argument("--expected", type=int, required=True)
            p.add_argument("--operation", required=True)
        if action == "commit":
            p.add_argument("--state", type=Path, required=True, help="JSON state file")
        if action == "restore":
            p.add_argument("--revision", type=int, required=True)
        if action == "verify":
            p.add_argument("--expected-head")
        if action in ("export", "seal"):
            p.add_argument("--output", type=Path, required=True, help="New file; never overwrites")
    p = sub.add_parser("import")
    p.add_argument("--bundle", type=Path, required=True)
    p.add_argument("--expected-head", required=True, help="Independently trusted head SHA-256")
    p = sub.add_parser("recover")
    p.add_argument("--capsule", type=Path, required=True)
    p.add_argument("--expected-head", required=True)
    args = parser.parse_args(argv)
    try:
        if args.command in ("latest", "history", "verify", "export", "seal") and not args.db.exists():
            raise CheckpointError("checkpoint database does not exist")
        store = CheckpointStore(args.db)
        if args.command == "commit":
            result = store.commit(args.session, args.expected, args.operation, _load(args.state, MAX_STATE_BYTES))
        elif args.command == "restore":
            result = store.restore(args.session, args.expected, args.operation, args.revision)
        elif args.command == "latest":
            result = store.latest(args.session)
        elif args.command == "history":
            result = store.history(args.session)
        elif args.command == "verify":
            result = store.verify(args.session, args.expected_head)
        elif args.command == "export":
            bundle = store.export(args.session)
            _write_new(args.output, canonical(bundle, limit=MAX_EXPORT_BYTES - 1, max_depth=MAX_DOCUMENT_DEPTH))
            result = {"session": bundle["session"], "head": bundle["head"], "revisions": len(bundle["records"])}
        elif args.command == "seal":
            result = seal_capsule(store, args.session, args.output)
        elif args.command == "recover":
            result = recover_capsule(store, args.capsule, expected_head=args.expected_head)
        else:
            result = store.import_bundle(_load(args.bundle, MAX_EXPORT_BYTES), expected_head=args.expected_head)
        _emit(result)
        return 0
    except (EvidenceError, OSError, sqlite3.Error) as exc:
        print(f"runledger: {exc}", file=sys.stderr)
        return 3 if isinstance(exc, RevisionConflict) else 2
