"""Create and verify deterministic SHA-256 manifests of a release directory."""
from __future__ import annotations

import hashlib
import json
import re
import stat
from pathlib import Path, PurePosixPath
from typing import Any

SCHEMA = "release-evidence/v1"
HEX = re.compile(r"^[0-9a-f]{64}$")
CHUNK = 1024 * 1024


class EvidenceError(ValueError):
    """Unverifiable input or unsafe filesystem entry."""


def validate_path(value: Any) -> str:
    if not isinstance(value, str) or not value or "\\" in value or ":" in value:
        raise EvidenceError("invalid manifest path")
    if any(c in value for c in ("\x00", "\r", "\n")):
        raise EvidenceError("invalid manifest path")
    p = PurePosixPath(value)
    if p.is_absolute() or p.as_posix() != value or any(part in ("", ".", "..") for part in value.split("/")):
        raise EvidenceError(f"unsafe manifest path: {value!r}")
    return value


def root_dir(root: Path) -> Path:
    if root.is_symlink() or not root.is_dir():
        raise EvidenceError(f"not a non-symlink directory: {root}")
    return root.resolve()


def artifacts(root: Path) -> list[tuple[str, Path]]:
    result: list[tuple[str, Path]] = []
    seen: set[str] = set()
    for p in root.rglob("*"):
        kind = p.lstat().st_mode
        rel = validate_path(p.relative_to(root).as_posix())
        if stat.S_ISLNK(kind):
            raise EvidenceError(f"symlink not allowed: {rel}")
        if stat.S_ISDIR(kind):
            continue
        if not stat.S_ISREG(kind):
            raise EvidenceError(f"non-regular file: {rel}")
        folded = rel.casefold()
        if folded in seen:
            raise EvidenceError(f"case-insensitive path collision: {rel}")
        seen.add(folded)
        result.append((rel, p))
    return sorted(result)


def digest_file(path: Path) -> tuple[int, str]:
    before = path.lstat()
    if not stat.S_ISREG(before.st_mode):
        raise EvidenceError(f"not a regular file: {path}")
    digest = hashlib.sha256()
    count = 0
    with path.open("rb") as f:
        import os
        opened = os.fstat(f.fileno())
        if (opened.st_dev, opened.st_ino) != (before.st_dev, before.st_ino):
            raise EvidenceError(f"file changed while opening: {path}")
        for block in iter(lambda: f.read(CHUNK), b""):
            digest.update(block)
            count += len(block)
        after = os.fstat(f.fileno())
    state = lambda s: (s.st_dev, s.st_ino, s.st_size, s.st_mtime_ns, s.st_ctime_ns)
    if state(before) != state(after) or state(after) != state(path.lstat()) or count != before.st_size:
        raise EvidenceError(f"file changed while hashing: {path}")
    return count, digest.hexdigest()


def create_manifest(root: Path, *, allow_empty: bool = False) -> dict[str, Any]:
    root = root_dir(root)
    files = []
    for name, path in artifacts(root):
        size, digest = digest_file(path)
        files.append({"path": name, "size": size, "sha256": digest})
    if not files and not allow_empty:
        raise EvidenceError("release directory contains no files")
    return {"schema": SCHEMA, "files": files}


def encode_manifest(value: dict[str, Any]) -> str:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, indent=2) + "\n"


def _unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, value in pairs:
        if key in out:
            raise EvidenceError(f"duplicate JSON key: {key}")
        out[key] = value
    return out


def parse_manifest(data: str) -> dict[str, Any]:
    try:
        obj = json.loads(data, object_pairs_hook=_unique_object)
    except (json.JSONDecodeError, RecursionError) as exc:
        raise EvidenceError("invalid JSON manifest") from exc
    if not isinstance(obj, dict) or set(obj) != {"schema", "files"} or obj["schema"] != SCHEMA:
        raise EvidenceError("unsupported manifest schema")
    if not isinstance(obj["files"], list) or not obj["files"]:
        raise EvidenceError("manifest must list at least one file")
    seen: set[str] = set()
    for item in obj["files"]:
        if not isinstance(item, dict) or set(item) != {"path", "size", "sha256"}:
            raise EvidenceError("invalid file entry")
        name = validate_path(item["path"])
        if name.casefold() in seen:
            raise EvidenceError(f"duplicate or colliding path: {name}")
        seen.add(name.casefold())
        if type(item["size"]) is not int or item["size"] < 0:
            raise EvidenceError(f"invalid size: {name}")
        if not isinstance(item["sha256"], str) or not HEX.fullmatch(item["sha256"]):
            raise EvidenceError(f"invalid SHA-256: {name}")
    return obj


def verify(root: Path, expected: dict[str, Any]) -> list[dict[str, str]]:
    expected = parse_manifest(encode_manifest(expected))
    actual = create_manifest(root, allow_empty=True)
    expected_files = {f["path"]: f for f in expected["files"]}
    actual_files = {f["path"]: f for f in actual["files"]}
    results = []
    for name in sorted(expected_files.keys() | actual_files.keys()):
        if name not in actual_files:
            status = "missing"
        elif name not in expected_files:
            status = "unexpected"
        elif expected_files[name] != actual_files[name]:
            status = "modified"
        else:
            status = "ok"
        results.append({"path": name, "status": status})
    return results
