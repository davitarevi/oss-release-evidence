"""CLI: python -m release_evidence."""
from __future__ import annotations
import argparse
import json
from pathlib import Path
import sys
import tempfile

from . import __version__
from .core import EvidenceError, create_manifest, encode_manifest, parse_manifest, root_dir, verify, _unique_object
from .zipaudit import MAX_BYTES, create_zip_manifest, compare_manifests, import_inventory


def atomic_write(path: Path, content: str) -> None:
    tmp = None
    try:
        with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", newline="\n", dir=path.parent, delete=False) as f:
            tmp = Path(f.name)
            f.write(content)
            f.flush()
            import os
            os.fsync(f.fileno())
        tmp.replace(path)
    finally:
        if tmp is not None:
            tmp.unlink(missing_ok=True)


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv and argv[0] == "checkpoint":
        from .checkpoint_cli import main as checkpoint_main
        return checkpoint_main(argv[1:])
    parser = argparse.ArgumentParser(epilog="Use 'release-evidence checkpoint --help' for RunLedger agent state commands.", description="Build and verify offline SHA-256 release manifests")
    parser.add_argument("--version", action="version", version=__version__)
    sub = parser.add_subparsers(dest="command", required=True)
    for cmd in ("create", "verify"):
        p = sub.add_parser(cmd)
        p.add_argument("directory", type=Path)
        p.add_argument("manifest", type=Path, help="Manifest outside the release directory")
        if cmd == "verify":
            p.add_argument("--json", action="store_true", help="Machine-readable verification report")
    for cmd in ("create-zip", "verify-zip", "audit-inventory"):
        p = sub.add_parser(cmd)
        p.add_argument("archive", type=Path)
        p.add_argument("manifest", type=Path)
        p.add_argument("--max-bytes", type=int, default=MAX_BYTES)
        if cmd != "create-zip":
            p.add_argument("--json", action="store_true")
        if cmd == "audit-inventory":
            p.add_argument("--prefix", default="")
            p.add_argument("--windows-paths", action="store_true")
    args = parser.parse_args(argv)
    try:
        if args.command in {"create-zip", "verify-zip", "audit-inventory"}:
            if args.manifest.is_symlink() or args.manifest.resolve() == args.archive.resolve():
                raise EvidenceError("manifest must be a separate non-symlink file")
            actual = create_zip_manifest(args.archive, max_bytes=args.max_bytes)
            if args.command == "create-zip":
                atomic_write(args.manifest.resolve(), encode_manifest(actual))
                print(f"Created manifest for {len(actual['files'])} ZIP members")
                return 0
            raw = args.manifest.read_text(encoding="utf-8")
            listed_only = args.command == "audit-inventory"
            if listed_only:
                expected = import_inventory(json.loads(raw, object_pairs_hook=_unique_object), prefix=args.prefix, windows_paths=args.windows_paths)
            else:
                expected = parse_manifest(raw)
            results = compare_manifests(expected, actual, listed_only=listed_only)
            ok = all(row["status"] == "ok" for row in results)
            if args.json:
                print(json.dumps({"ok": ok, "scope": "listed-only" if listed_only else "full", "files": results}, indent=2))
            else:
                print("Scope: listed entries only" if listed_only else "Scope: full archive")
                for row in results:
                    print(f"{row['status']:>10} {row['path']}")
            return 0 if ok else 1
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
    except (ValueError, OSError, UnicodeError, RecursionError) as exc:
        print(f"release-evidence: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
