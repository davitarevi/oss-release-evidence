"""Portable recovery capsules bridging release integrity and workflow checkpoints."""
from __future__ import annotations

import hashlib
from pathlib import Path
import os
import stat
from typing import Any
from zipfile import ZipFile, ZipInfo, ZIP_STORED, BadZipFile

from .checkpoint import CheckpointStore, CheckpointError, MAX_EXPORT_BYTES, canonical, read_json
from .core import SCHEMA as MANIFEST_SCHEMA, parse_manifest, encode_manifest
from .zipaudit import create_zip_manifest

PAYLOAD = "checkpoint.json"
MANIFEST = "manifest.json"
CAPSULE_LIMIT = MAX_EXPORT_BYTES + 64 * 1024


def _info(name: str) -> ZipInfo:
    info = ZipInfo(name, date_time=(1980, 1, 1, 0, 0, 0))
    info.create_system = 3
    info.external_attr = (stat.S_IFREG | 0o600) << 16
    info.compress_type = ZIP_STORED
    return info


def seal_capsule(store: CheckpointStore, session: str, output: Path) -> dict[str, Any]:
    """Write a deterministic two-member ZIP at a fresh path; never overwrite."""
    bundle = store.export(session)
    payload = canonical(bundle, limit=MAX_EXPORT_BYTES)
    manifest = {"schema": MANIFEST_SCHEMA, "files": [{
        "path": PAYLOAD, "size": len(payload), "sha256": hashlib.sha256(payload).hexdigest()
    }]}
    manifest_bytes = encode_manifest(manifest).encode("utf-8")
    if output.is_symlink() or output.resolve() == store.path.resolve():
        raise CheckpointError("capsule output must be a separate new path")
    fd = os.open(output, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, "wb") as stream:
            with ZipFile(stream, "w") as archive:
                archive.writestr(_info(PAYLOAD), payload)
                archive.writestr(_info(MANIFEST), manifest_bytes)
            stream.flush()
            os.fsync(stream.fileno())
    except BaseException:
        output.unlink(missing_ok=True)
        raise
    return {"session": session, "head": bundle["head"], "revisions": len(bundle["records"]),
            "payload_sha256": manifest["files"][0]["sha256"]}


def recover_capsule(store: CheckpointStore, capsule: Path, *, expected_head: str) -> dict[str, Any]:
    """Check complete ZIP inventory and manifest before importing any checkpoint."""
    actual = create_zip_manifest(capsule, max_bytes=CAPSULE_LIMIT)
    entries = {row["path"]: row for row in actual["files"]}
    if set(entries) != {PAYLOAD, MANIFEST}:
        raise CheckpointError("capsule must have exactly checkpoint.json and manifest.json")
    if entries[MANIFEST]["size"] > 64 * 1024 or entries[PAYLOAD]["size"] > MAX_EXPORT_BYTES:
        raise CheckpointError("capsule entry size limit exceeded")
    try:
        with ZipFile(capsule) as archive:
            if len(archive.infolist()) != 2 or set(archive.namelist()) != {PAYLOAD, MANIFEST}:
                raise CheckpointError("capsule archive must contain exactly two members")
            with archive.open(MANIFEST) as member:
                manifest_raw = member.read(64 * 1024 + 1)
            if len(manifest_raw) > 64 * 1024 or hashlib.sha256(manifest_raw).hexdigest() != entries[MANIFEST]["sha256"]:
                raise CheckpointError("capsule manifest changed during verification")
            manifest = parse_manifest(manifest_raw.decode("utf-8"))
            if manifest["files"] != [entries[PAYLOAD]]:
                raise CheckpointError("capsule manifest does not match checkpoint payload")
            with archive.open(PAYLOAD) as member:
                data = member.read(MAX_EXPORT_BYTES + 1)
            if len(data) > MAX_EXPORT_BYTES or hashlib.sha256(data).hexdigest() != entries[PAYLOAD]["sha256"]:
                raise CheckpointError("capsule payload changed during verification")
    except (BadZipFile, KeyError, UnicodeError, RuntimeError) as exc:
        raise CheckpointError("invalid capsule archive") from exc
    bundle = read_json(data, limit=MAX_EXPORT_BYTES)
    return store.import_bundle(bundle, expected_head=expected_head)
