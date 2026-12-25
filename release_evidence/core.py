"""Create and verify deterministic SHA-256 manifests of a release directory."""
from __future__ import annotations

import hashlib
import json
import os
import re
import stat
import tempfile
from contextlib import contextmanager
import unicodedata
from pathlib import Path, PurePosixPath
from typing import Any, BinaryIO, Iterator

SCHEMA = "release-evidence/v1"
HEX = re.compile(r"^[0-9a-f]{64}$")
CHUNK = 1024 * 1024


class EvidenceError(ValueError):
    """Unverifiable input or unsafe filesystem entry."""


_RESERVED = {"CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$"} | {
    prefix + digit for prefix in ("COM", "LPT") for digit in "123456789¹²³"
}


def validate_path(value: Any) -> str:
    if not isinstance(value, str) or not value or any(c in value for c in '\\:<>"|?*'):
        raise EvidenceError("invalid manifest path")
    if any(ord(c) < 32 or 0xD800 <= ord(c) <= 0xDFFF for c in value):
        raise EvidenceError("invalid manifest path")
    p = PurePosixPath(value)
    parts = value.split("/")
    if p.is_absolute() or p.as_posix() != value or any(
            part in ("", ".", "..") or part.endswith((" ", ".")) or
            part.split(".")[0].rstrip(" ").upper() in _RESERVED for part in parts):
        raise EvidenceError(f"unsafe or nonportable manifest path: {value!r}")
    return value


def path_key(name: str) -> str:
    return unicodedata.normalize("NFC", name).casefold()


def register_path(seen: dict[str, tuple[str, bool]], name: str, directory: bool) -> None:
    parts = name.split("/")
    for n in range(1, len(parts) + 1):
        component = "/".join(parts[:n])
        is_dir = n < len(parts) or directory
        previous = seen.get(path_key(component))
        if previous is not None and (previous != (component, is_dir) or not is_dir):
            raise EvidenceError(f"duplicate or colliding path: {component}")
        seen[path_key(component)] = (component, is_dir)


def unsafe_link(info: os.stat_result) -> bool:
    return stat.S_ISLNK(info.st_mode) or bool(
        getattr(info, "st_file_attributes", 0) & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400))


def root_dir(root: Path) -> Path:
    try:
        info = root.lstat()
    except FileNotFoundError as exc:
        raise EvidenceError(f"directory not found: {root}") from exc
    if unsafe_link(info) or not stat.S_ISDIR(info.st_mode):
        raise EvidenceError(f"not a non-link directory: {root}")
    return root.resolve()


def artifacts(root: Path) -> list[tuple[str, Path]]:
    result: list[tuple[str, Path]] = []
    seen: dict[str, tuple[str, bool]] = {}
    pending = [root]
    while pending:
        directory = pending.pop()
        with os.scandir(directory) as entries:
            for entry in entries:
                p = Path(entry.path)
                info = entry.stat(follow_symlinks=False)
                rel = validate_path(p.relative_to(root).as_posix())
                if unsafe_link(info):
                    raise EvidenceError(f"link or reparse point not allowed: {rel}")
                if stat.S_ISDIR(info.st_mode):
                    register_path(seen, rel, True)
                    pending.append(p)
                elif stat.S_ISREG(info.st_mode):
                    register_path(seen, rel, False)
                    result.append((rel, p))
                else:
                    raise EvidenceError(f"non-regular file: {rel}")
    return sorted(result)


def _snapshot(info: os.stat_result) -> tuple:
    return (info.st_dev, info.st_ino, stat.S_IFMT(info.st_mode), info.st_size,
            info.st_mtime_ns, info.st_ctime_ns)


def _same_file(path_stat: os.stat_result, handle_stat: os.stat_result) -> bool:
    # File identity and size are shared across the pathname and handle APIs.
    # In Windows CPython >=3.12 timestamps can differ between those APIs.
    return (not unsafe_link(path_stat) and not unsafe_link(handle_stat)
            and stat.S_ISREG(path_stat.st_mode) and stat.S_ISREG(handle_stat.st_mode)
            and (path_stat.st_dev, path_stat.st_ino, path_stat.st_size)
            == (handle_stat.st_dev, handle_stat.st_ino, handle_stat.st_size))


def digest_file(path: Path) -> tuple[int, str]:
    before = path.lstat()
    if unsafe_link(before) or not stat.S_ISREG(before.st_mode):
        raise EvidenceError(f"not a regular non-link file: {path}")
    digest = hashlib.sha256()
    count = 0
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    fd = os.open(path, flags)
    with os.fdopen(fd, "rb") as f:
        opened = os.fstat(f.fileno())
        if not _same_file(before, opened):
            raise EvidenceError(f"file changed while opening: {path}")
        for block in iter(lambda: f.read(CHUNK), b""):
            digest.update(block)
            count += len(block)
        after = os.fstat(f.fileno())
        final_path = path.lstat()
        # Compare each API with itself; cross-comparing ctime/mtime produces
        # false mutations on Windows. Both observations must remain stable.
        if (_snapshot(before) != _snapshot(final_path)
                or _snapshot(opened) != _snapshot(after)
                or not _same_file(final_path, after) or count != opened.st_size):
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
    except (ValueError, RecursionError) as exc:
        raise EvidenceError("invalid JSON manifest") from exc
    if not isinstance(obj, dict) or set(obj) != {"schema", "files"} or obj["schema"] != SCHEMA:
        raise EvidenceError("unsupported manifest schema")
    if not isinstance(obj["files"], list) or not obj["files"]:
        raise EvidenceError("manifest must list at least one file")
    seen: dict[str, tuple[str, bool]] = {}
    for item in obj["files"]:
        if not isinstance(item, dict) or set(item) != {"path", "size", "sha256"}:
            raise EvidenceError("invalid file entry")
        name = validate_path(item["path"])
        register_path(seen, name, False)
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


@contextmanager
def atomic_new_file(path: Path) -> Iterator[BinaryIO]:
    """Publish a completely flushed file without replacing an existing name.

    Requires a local filesystem supporting hard links (e.g. NTFS/APFS/ext4).
    An interrupted write may leave an unreferenced temporary file, never a
    partially written final destination.
    """
    if path.exists() or path.is_symlink():
        raise FileExistsError(str(path))
    fd, filename = tempfile.mkstemp(prefix=".runledger-", dir=path.parent)
    temp = Path(filename)
    try:
        with os.fdopen(fd, "wb") as stream:
            yield stream
            stream.flush()
            os.fsync(stream.fileno())
        os.link(temp, path)
    finally:
        temp.unlink(missing_ok=True)
