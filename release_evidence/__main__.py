"""CLI: python -m release_evidence."""
from __future__ import annotations
import argparse
import json
from pathlib import Path
import sys
import tempfile

from . import __version__
from .core import EvidenceError, create_manifest, encode_manifest, parse_manifest, root_dir, verify


def atomic_write(path: Path, content: str) -> None:
    with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", newline="\n", dir=path.parent, delete=False) as f:
        tmp = Path(f.name)
        f.write(content)
    try:
        tmp.replace(path)
    finally:
        tmp.unlink(missing_ok=True)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Build and verify offline SHA-256 release manifests")
    parser.add_argument("--version", action="version", version=__version__)
    sub = parser.add_subparsers(dest="command", required=True)
    for cmd in ("create", "verify"):
        p = sub.add_parser(cmd)
        p.add_argument("directory", type=Path)
        p.add_argument("manifest", type=Path, help="Manifest outside the release directory")
        if cmd == "verify":
            p.add_argument("--json", action="store_true", help="Machine-readable verification report")
    args = parser.parse_args(argv)
    try:
        root = root_dir(args.directory)
        destination = args.manifest.resolve()
        if destination.is_relative_to(root):
            raise EvidenceError("manifest must be outside the release directory")
        if args.manifest.is_symlink():
            raise EvidenceError("manifest cannot be a symlink")
        if args.command == "create":
            data = create_manifest(root)
            atomic_write(destination, encode_manifest(data))
            print(f"Created manifest for {len(data['files'])} artifacts: {destination}")
            return 0
        expected = parse_manifest(destination.read_text(encoding="utf-8"))
        results = verify(root, expected)
        ok = all(row["status"] == "ok" for row in results)
        if args.json:
            print(json.dumps({"ok": ok, "files": results}, indent=2))
        else:
            for row in results:
                print(f"{row['status']:>10} {row['path']}")
        return 0 if ok else 1
    except (EvidenceError, OSError, UnicodeError) as exc:
        print(f"release-evidence: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
