"""RunLedger: local, transactional, portable checkpoint history for agent runtimes.

This module stores caller-provided JSON state, not execution stacks or secrets.
A checkpoint is committed atomically to SQLite and linked to its predecessor.
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import re
import sqlite3
from contextlib import contextmanager
from typing import Any, Iterator

from .core import EvidenceError, _unique_object, unsafe_link

SCHEMA = "runledger/v1"
ZERO = "0" * 64
MAX_STATE_BYTES = 8 * 1024**2
MAX_EXPORT_BYTES = 128 * 1024**2
MAX_REVISIONS = 100_000
MAX_HISTORY_BYTES = MAX_EXPORT_BYTES - 4096
MAX_STATE_DEPTH = 64
MAX_DOCUMENT_DEPTH = MAX_STATE_DEPTH + 4
ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,127}")
HASH = re.compile(r"[0-9a-f]{64}")


class CheckpointError(EvidenceError):
    """Invalid checkpoint input or damaged history."""


class RevisionConflict(CheckpointError):
    """The checkpoint head changed, or an operation ID was reused differently."""


def _id(value: Any, label: str) -> str:
    if not isinstance(value, str) or ID.fullmatch(value) is None:
        raise CheckpointError(f"invalid {label}: expected 1-128 portable identifier characters")
    return value


def _revision(value: Any, label: str, *, allow_zero: bool = False) -> int:
    if type(value) is not int or value < (0 if allow_zero else 1) or value > MAX_REVISIONS:
        raise CheckpointError(f"invalid {label}")
    return value


def _ensure_json(value: Any, depth: int = 0, *, max_depth: int = MAX_STATE_DEPTH) -> None:
    if depth > max_depth:
        raise CheckpointError("JSON nesting limit exceeded")
    if value is None or type(value) in (bool, int):
        return
    if type(value) is str:
        try:
            value.encode("utf-8")
        except UnicodeError as exc:
            raise CheckpointError("invalid Unicode scalar in JSON") from exc
        return
    if type(value) is float:
        if value != value or value in (float("inf"), -float("inf")):
            raise CheckpointError("non-finite JSON number")
        return
    if type(value) is list:
        for item in value:
            _ensure_json(item, depth + 1, max_depth=max_depth)
        return
    if type(value) is dict:
        for key, item in value.items():
            if type(key) is not str:
                raise CheckpointError("JSON object keys must be strings")
            _ensure_json(key, depth + 1, max_depth=max_depth)
            _ensure_json(item, depth + 1, max_depth=max_depth)
        return
    raise CheckpointError("only JSON values may be checkpointed")


def canonical(value: Any, *, limit: int = MAX_STATE_BYTES, max_depth: int = MAX_STATE_DEPTH) -> bytes:
    _ensure_json(value, max_depth=max_depth)
    try:
        data = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode("utf-8")
    except (TypeError, ValueError, UnicodeError, RecursionError) as exc:
        raise CheckpointError("invalid JSON value") from exc
    if len(data) > limit:
        raise CheckpointError("JSON byte limit exceeded")
    return data


def read_json(raw: bytes | str, *, limit: int = MAX_EXPORT_BYTES, max_depth: int = MAX_DOCUMENT_DEPTH) -> Any:
    if isinstance(raw, str):
        try:
            raw = raw.encode("utf-8")
        except UnicodeError as exc:
            raise CheckpointError("invalid UTF-8 JSON") from exc
    if not isinstance(raw, bytes):
        raise CheckpointError("JSON input must be bytes or text")
    if len(raw) > limit:
        raise CheckpointError("JSON input is too large")
    try:
        value = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique_object,
                           parse_constant=lambda _: (_ for _ in ()).throw(CheckpointError("non-finite JSON number")))
    except (ValueError, UnicodeError, RecursionError) as exc:
        raise CheckpointError("invalid JSON input") from exc
    _ensure_json(value, max_depth=max_depth)
    return value


def _hash(record: dict[str, Any]) -> str:
    body = {key: value for key, value in record.items() if key != "hash"}
    return hashlib.sha256(canonical(body, limit=MAX_STATE_BYTES + 4096, max_depth=MAX_DOCUMENT_DEPTH)).hexdigest()


_RECORD_FIELDS = {"session", "revision", "previous", "operation", "kind", "restore_from", "state", "hash"}


def verify_history(session: str, records: list[dict[str, Any]]) -> str:
    """Validate every revision and return the head digest; never execute recorded state."""
    _id(session, "session")
    if not isinstance(records, list) or not records or len(records) > MAX_REVISIONS:
        raise CheckpointError("invalid or empty checkpoint history")
    previous = ZERO
    operations: set[str] = set()
    total = 0
    for n, record in enumerate(records, start=1):
        if not isinstance(record, dict) or set(record) != _RECORD_FIELDS:
            raise CheckpointError("invalid checkpoint record fields")
        if record["session"] != session or _revision(record["revision"], "revision") != n:
            raise CheckpointError("checkpoint revisions must be contiguous and session-bound")
        if record["previous"] != previous:
            raise CheckpointError(f"broken checkpoint chain at revision {n}")
        op = _id(record["operation"], "operation")
        if op in operations:
            raise CheckpointError("duplicate operation in history")
        operations.add(op)
        canonical(record["state"])
        if record["kind"] == "commit":
            if record["restore_from"] is not None:
                raise CheckpointError("ordinary checkpoint cannot name a restore source")
        elif record["kind"] == "restore":
            source = _revision(record["restore_from"], "restore source")
            if source >= n or canonical(record["state"]) != canonical(records[source - 1]["state"]):
                raise CheckpointError("invalid restore history")
        else:
            raise CheckpointError("unknown checkpoint event kind")
        digest = record["hash"]
        if not isinstance(digest, str) or HASH.fullmatch(digest) is None or _hash(record) != digest:
            raise CheckpointError(f"checkpoint digest mismatch at revision {n}")
        total += len(canonical(record, limit=MAX_STATE_BYTES + 4096, max_depth=MAX_DOCUMENT_DEPTH)) + 1
        if total > MAX_HISTORY_BYTES:
            raise CheckpointError("checkpoint history byte limit exceeded")
        previous = digest
    return previous


def _secure_database(path: Path) -> None:
    """Create a local-only DB with restrictive mode on POSIX; existing permissions are caller-managed."""
    if path.is_symlink() or (path.exists() and (not path.is_file() or unsafe_link(path.lstat()))):
        raise CheckpointError("checkpoint database must be a regular non-symlink file")
    if not path.exists():
        try:
            fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        except FileExistsError:
            if path.is_symlink() or not path.is_file() or unsafe_link(path.lstat()):
                raise CheckpointError("unsafe database path")
        else:
            os.close(fd)


class CheckpointStore:
    """Append-only local checkpoint journal, with optimistic concurrency and idempotent operation IDs.

    Use independently held expected head digests to detect tail truncation. The
    hash chain is integrity evidence, not an authenticated signature.
    """

    def __init__(self, path: str | Path):
        self.path = Path(path).absolute()
        _secure_database(self.path)
        with self._transaction() as db:
            version = db.execute("PRAGMA user_version").fetchone()[0]
            if version not in (0, 1):
                raise CheckpointError("unsupported database schema")
            objects = db.execute(
                "SELECT type,name FROM sqlite_master WHERE name NOT GLOB 'sqlite_*'"
            ).fetchall()
            if version == 0:
                if objects:
                    raise CheckpointError("database belongs to another application")
                db.execute("""CREATE TABLE checkpoints (
                    session TEXT NOT NULL, revision INTEGER NOT NULL CHECK(revision>0),
                    operation TEXT NOT NULL, body BLOB NOT NULL, digest TEXT NOT NULL,
                    PRIMARY KEY(session,revision), UNIQUE(session,operation)
                ) WITHOUT ROWID""")
                db.execute("PRAGMA user_version=1")
            elif objects != [("table", "checkpoints")]:
                raise CheckpointError("unexpected checkpoint database objects")
            info = db.execute("PRAGMA table_info(checkpoints)").fetchall()
            expected = [("session", "TEXT", 1, 1), ("revision", "INTEGER", 1, 2),
                        ("operation", "TEXT", 1, 0), ("body", "BLOB", 1, 0),
                        ("digest", "TEXT", 1, 0)]
            if [(r[1], r[2], r[3], r[5]) for r in info] != expected:
                raise CheckpointError("invalid checkpoint database schema")
            unique = [row[1] for row in db.execute("PRAGMA index_list(checkpoints)")
                      if row[2] and not row[4]]
            # Names returned by SQLite are data, not interpolated SQL.
            indexes = {tuple(row[0] for row in db.execute(
                'SELECT name FROM pragma_index_info(?) ORDER BY seqno', (name,))) for name in unique}
            if ("session", "operation") not in indexes:
                raise CheckpointError("missing checkpoint operation uniqueness constraint")

    @contextmanager
    def _connection(self) -> Iterator[sqlite3.Connection]:
        if not self.path.is_file() or unsafe_link(self.path.lstat()):
            raise CheckpointError("unsafe database path")
        db = sqlite3.connect(self.path.absolute().as_uri() + "?mode=rw", uri=True, timeout=15, isolation_level=None)
        try:
            db.execute("PRAGMA busy_timeout=15000")
            db.execute("PRAGMA synchronous=FULL")
            yield db
        finally:
            db.close()

    @contextmanager
    def _transaction(self) -> Iterator[sqlite3.Connection]:
        with self._connection() as db:
            db.execute("BEGIN IMMEDIATE")
            try:
                yield db
            except BaseException:
                db.rollback()
                raise
            else:
                db.commit()

    @staticmethod
    def _rows(db: sqlite3.Connection, session: str) -> list[dict[str, Any]]:
        rows = db.execute(
            "SELECT revision,operation,body,digest FROM checkpoints WHERE session=? ORDER BY revision", (session,)
        )
        records = []
        total = 0
        for rev, op, raw, digest in rows:
            if len(records) >= MAX_REVISIONS:
                raise CheckpointError("checkpoint history limit exceeded")
            if not isinstance(raw, bytes):
                raise CheckpointError("checkpoint record must be a binary JSON value")
            total += len(raw) + 1
            if total > MAX_HISTORY_BYTES:
                raise CheckpointError("checkpoint history byte limit exceeded")
            record = read_json(raw, limit=MAX_STATE_BYTES + 4096)
            if not isinstance(record, dict) or record.get("revision") != rev or record.get("operation") != op or record.get("hash") != digest:
                raise CheckpointError("checkpoint index disagrees with stored record")
            records.append(record)
        if records:
            verify_history(session, records)
        return records

    @staticmethod
    def _insert(db: sqlite3.Connection, record: dict[str, Any]) -> None:
        db.execute("INSERT INTO checkpoints(session,revision,operation,body,digest) VALUES(?,?,?,?,?)",
                   (record["session"], record["revision"], record["operation"],
                    canonical(record, limit=MAX_STATE_BYTES + 4096, max_depth=MAX_DOCUMENT_DEPTH), record["hash"]))

    def history(self, session: str) -> list[dict[str, Any]]:
        _id(session, "session")
        with self._connection() as db:
            return self._rows(db, session)

    def latest(self, session: str) -> dict[str, Any]:
        records = self.history(session)
        if not records:
            raise CheckpointError("session not found")
        return records[-1]

    def _append(self, session: str, expected: int, operation: str, state: Any, restore_from: int | None) -> dict[str, Any]:
        _id(session, "session")
        _id(operation, "operation")
        _revision(expected, "expected revision", allow_zero=True)
        if restore_from is not None:
            _revision(restore_from, "restore source")
        else:
            state = read_json(canonical(state), limit=MAX_STATE_BYTES, max_depth=MAX_STATE_DEPTH)
        with self._transaction() as db:
            records = self._rows(db, session)
            if restore_from is not None:
                if restore_from > len(records):
                    raise CheckpointError("restore revision not found")
                state = records[restore_from - 1]["state"]
            for record in records:
                if record["operation"] == operation:
                    if (record["revision"] == expected + 1 and record["restore_from"] == restore_from
                            and canonical(record["state"]) == canonical(state)):
                        return record
                    raise RevisionConflict("operation ID already used with different input")
            if expected != len(records):
                raise RevisionConflict(f"expected revision {expected}, current revision {len(records)}")
            if len(records) >= MAX_REVISIONS:
                raise CheckpointError("checkpoint history limit exceeded")
            record = {
                "session": session,
                "revision": len(records) + 1,
                "previous": records[-1]["hash"] if records else ZERO,
                "operation": operation, "kind": "restore" if restore_from is not None else "commit",
                "restore_from": restore_from, "state": state,
            }
            record["hash"] = _hash(record)
            if sum(len(canonical(r, limit=MAX_STATE_BYTES + 4096, max_depth=MAX_DOCUMENT_DEPTH)) + 1 for r in [*records, record]) > MAX_HISTORY_BYTES:
                raise CheckpointError("checkpoint history byte limit exceeded")
            self._insert(db, record)
            return record

    def commit(self, session: str, expected: int, operation: str, state: Any) -> dict[str, Any]:
        return self._append(session, expected, operation, state, None)

    def restore(self, session: str, expected: int, operation: str, revision: int) -> dict[str, Any]:
        _revision(revision, "restore source")
        return self._append(session, expected, operation, None, revision)

    def verify(self, session: str, expected_head: str | None = None) -> dict[str, Any]:
        if expected_head is not None and (not isinstance(expected_head, str) or HASH.fullmatch(expected_head) is None):
            raise CheckpointError("invalid expected head digest")
        records = self.history(session)
        if not records:
            raise CheckpointError("session not found")
        head = records[-1]["hash"]
        if expected_head is not None and head != expected_head:
            raise CheckpointError("head does not match independently expected digest")
        return {"schema": SCHEMA, "session": session, "revisions": len(records), "head": head}

    def export(self, session: str) -> dict[str, Any]:
        records = self.history(session)
        if not records:
            raise CheckpointError("session not found")
        bundle = {"schema": SCHEMA, "session": session, "head": records[-1]["hash"], "records": records}
        canonical(bundle, limit=MAX_EXPORT_BYTES, max_depth=MAX_DOCUMENT_DEPTH)
        return bundle

    def import_bundle(self, bundle: dict[str, Any], *, expected_head: str) -> dict[str, Any]:
        """Import only into an empty session, using an independently trusted expected head."""
        bundle = read_json(canonical(bundle, limit=MAX_EXPORT_BYTES, max_depth=MAX_DOCUMENT_DEPTH))
        if not isinstance(bundle, dict) or set(bundle) != {"schema", "session", "head", "records"} or bundle["schema"] != SCHEMA:
            raise CheckpointError("invalid checkpoint bundle")
        session = _id(bundle["session"], "session")
        if not isinstance(expected_head, str) or HASH.fullmatch(expected_head) is None:
            raise CheckpointError("invalid expected head digest")
        head = verify_history(session, bundle["records"])
        if head != bundle["head"] or head != expected_head:
            raise CheckpointError("export head does not match trusted expected head")
        with self._transaction() as db:
            if self._rows(db, session):
                raise RevisionConflict("destination session already exists")
            for record in bundle["records"]:
                self._insert(db, record)
        return {"schema": SCHEMA, "session": session, "revisions": len(bundle["records"]), "head": head}
