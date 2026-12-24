"""Inspect ZIP distributions without extracting or executing contained files."""
from __future__ import annotations

import hashlib
import stat
from pathlib import Path
from typing import Any
from zipfile import ZipFile, BadZipFile, LargeZipFile

from .core import CHUNK, SCHEMA, EvidenceError, validate_path, parse_manifest, encode_manifest

MAX_ENTRIES = 100_000
MAX_BYTES = 2 * 1024**3


def create_zip_manifest(archive: Path, *, max_bytes: int = MAX_BYTES) -> dict[str, Any]:
    """Hash all regular archive members with conservative size and path checks."""
    if archive.is_symlink() or not archive.is_file():
        raise EvidenceError("ZIP input must be a regular, non-symlink file")
    if max_bytes < 1:
        raise EvidenceError("max_bytes must be positive")
    try:
        with ZipFile(archive) as z:
            infos = z.infolist()
            if len(infos) > MAX_ENTRIES:
                raise EvidenceError("ZIP entry limit exceeded")
            if sum(i.file_size for i in infos) > max_bytes:
                raise EvidenceError("ZIP uncompressed byte limit exceeded")
            seen: dict[str, tuple[str, bool]] = {}
            files = []
            explicit: set[str] = set()
            for info in infos:
                if info.orig_filename != info.filename:
                    raise EvidenceError("unsupported or truncated ZIP entry name")
                name = info.filename.rstrip("/") if info.is_dir() else info.filename
                name = validate_path(name)
                if name.casefold() in explicit:
                    raise EvidenceError(f"duplicate ZIP entry: {name}")
                explicit.add(name.casefold())
                parts = name.split("/")
                for n in range(1, len(parts)):
                    parent = "/".join(parts[:n])
                    previous = seen.get(parent.casefold())
                    if previous is not None and previous != (parent, True):
                        raise EvidenceError(f"ZIP path collision: {parent}")
                    seen[parent.casefold()] = (parent, True)
                mode = (info.external_attr >> 16) & 0xFFFF
                filetype = stat.S_IFMT(mode)
                if filetype not in (0, stat.S_IFREG, stat.S_IFDIR):
                    raise EvidenceError(f"non-regular ZIP entry: {name}")
                if info.is_dir() and filetype == stat.S_IFREG:
                    raise EvidenceError(f"invalid ZIP directory entry: {name}")
                if not info.is_dir() and filetype == stat.S_IFDIR:
                    raise EvidenceError(f"invalid ZIP file entry: {name}")
                prior = seen.get(name.casefold())
                if prior is not None and not (info.is_dir() and prior == (name, True)):
                    raise EvidenceError(f"duplicate or colliding ZIP entry: {name}")
                seen[name.casefold()] = (name, info.is_dir())
                if info.is_dir():
                    continue
                if info.flag_bits & 1:
                    raise EvidenceError(f"encrypted ZIP entry: {name}")
                digest = hashlib.sha256()
                count = 0
                with z.open(info) as payload:
                    for block in iter(lambda: payload.read(CHUNK), b""):
                        count += len(block)
                        if count > info.file_size or count > max_bytes:
                            raise EvidenceError(f"ZIP entry exceeded declared size: {name}")
                        digest.update(block)
                if count != info.file_size:
                    raise EvidenceError(f"ZIP entry size mismatch: {name}")
                files.append({"path": name, "size": count, "sha256": digest.hexdigest()})
            if not files:
                raise EvidenceError("ZIP contains no regular files")
    except (BadZipFile, LargeZipFile, NotImplementedError, RuntimeError) as exc:
        raise EvidenceError(f"invalid or unsupported ZIP: {exc}") from exc
    return {"schema": SCHEMA, "files": sorted(files, key=lambda f: f["path"])}


def compare_manifests(expected: dict[str, Any], actual: dict[str, Any], *, listed_only: bool = False) -> list[dict[str, str]]:
    expected = parse_manifest(encode_manifest(expected))
    actual = parse_manifest(encode_manifest(actual))
    a = {f["path"]: f for f in actual["files"]}
    e = {f["path"]: f for f in expected["files"]}
    names = e.keys() if listed_only else a.keys() | e.keys()
    return [{"path": name, "status": (
        "missing" if name not in a else "unexpected" if name not in e else
        "modified" if e[name] != a[name] else "ok"
    )} for name in sorted(names)]


def import_inventory(value: Any, *, prefix: str = "", windows_paths: bool = False) -> dict[str, Any]:
    """Convert conventional files/artifacts inventory with bytes or size, without trusting claims."""
    if not isinstance(value, dict):
        raise EvidenceError("inventory must be a JSON object")
    kinds = [k for k in ("files", "artifacts") if k in value]
    if len(kinds) != 1 or not isinstance(value[kinds[0]], list):
        raise EvidenceError("inventory must contain one files or artifacts array")
    if prefix:
        prefix = validate_path(prefix.rstrip("/")) + "/"
    files = []
    for row in value[kinds[0]]:
        if not isinstance(row, dict):
            raise EvidenceError("invalid inventory row")
        path = row.get("path")
        if windows_paths and isinstance(path, str):
            path = path.replace("\\", "/")
        path = validate_path(path)
        if ("size" in row) == ("bytes" in row):
            raise EvidenceError("inventory row requires exactly one size or bytes field")
        files.append({"path": prefix + path, "size": row.get("size", row.get("bytes")), "sha256": row.get("sha256")})
    return parse_manifest(encode_manifest({"schema": SCHEMA, "files": files}))
