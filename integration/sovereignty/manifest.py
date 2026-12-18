#!/usr/bin/env python3
# Copyright (c) The Sovereignty integration authors
# SPDX-License-Identifier: Apache-2.0 OR ISC OR MIT
"""Create and verify complete artifact inventories using the real b3sum CLI."""
from __future__ import annotations
import argparse
import json
import os
import re
import stat
import subprocess
import sys
from pathlib import Path, PurePosixPath
FORMAT = "sovereignty-artifact-manifest"
VERSION = 1
DIGEST_ALGORITHM = "BLAKE3"
DIGEST_RE = re.compile(r"^[0-9a-f]{64}$")
class ManifestError(Exception):
    pass
def _root_path(root: Path) -> Path:
    resolved = root.resolve(strict=True)
    if not resolved.is_dir():
        raise ManifestError(f"artifact root is not a directory: {root}")
    return resolved
def _enumerate_files(root: Path) -> dict[str, Path]:
    found: dict[str, Path] = {}
    for current, dirs, files in os.walk(root, topdown=True, followlinks=False):
        current_path = Path(current)
        for dirname in list(dirs):
            item = current_path / dirname
            if item.is_symlink():
                raise ManifestError(f"symlink directory is forbidden: {item}")
        dirs.sort()
        for filename in files:
            item = current_path / filename
            if not stat.S_ISREG(item.lstat().st_mode):
                raise ManifestError(f"non-regular artifact is forbidden: {item}")
            relative = item.relative_to(root).as_posix()
            if relative in found:
                raise ManifestError(f"duplicate artifact path: {relative}")
            found[relative] = item
    return found
def _digest(path: Path) -> str:
    before = path.stat()
    result = subprocess.run(
        ["b3sum", "--no-names", "--", str(path)], check=False,
        capture_output=True, text=True, encoding="ascii"
    )
    if result.returncode != 0:
        raise ManifestError(f"b3sum failed for {path}: {result.stderr.strip() or result.returncode}")
    digest = result.stdout.strip()
    if not DIGEST_RE.fullmatch(digest):
        raise ManifestError(f"b3sum returned malformed digest for {path}")
    after = path.stat()
    if (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns) != (
        after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns
    ):
        raise ManifestError(f"artifact changed while hashing: {path}")
    return digest
def _canonical_bytes(document: dict) -> bytes:
    return (json.dumps(document, ensure_ascii=False, sort_keys=True, separators=(",", ":")) + "\n").encode("utf-8")
def create_manifest(root: Path) -> dict:
    root = _root_path(root)
    entries = []
    for relative, path in sorted(_enumerate_files(root).items()):
        entries.append({"path": relative, "size": path.stat().st_size, "blake3": _digest(path)})
    return {"format": FORMAT, "version": VERSION, "digest_algorithm": DIGEST_ALGORITHM, "entries": entries}
def _validate_manifest(document: object) -> list[dict]:
    if not isinstance(document, dict):
        raise ManifestError("manifest root must be an object")
    if document.get("format") != FORMAT or document.get("version") != VERSION:
        raise ManifestError("unsupported manifest format or version")
    if document.get("digest_algorithm") != DIGEST_ALGORITHM:
        raise ManifestError("digest algorithm must be BLAKE3; no fallback is permitted")
    entries = document.get("entries")
    if not isinstance(entries, list):
        raise ManifestError("manifest entries must be an array")
    seen = set()
    previous = None
    for entry in entries:
        if not isinstance(entry, dict) or set(entry) != {"path", "size", "blake3"}:
            raise ManifestError("each entry must contain exactly path, size, and blake3")
        path = entry["path"]
        if not isinstance(path, str) or not path or "\\" in path:
            raise ManifestError("invalid manifest path")
        pure = PurePosixPath(path)
        if pure.is_absolute() or any(part in ("", ".", "..") for part in pure.parts) or pure.as_posix() != path:
            raise ManifestError(f"unsafe or non-canonical manifest path: {path}")
        if path in seen:
            raise ManifestError(f"duplicate manifest path: {path}")
        if previous is not None and path <= previous:
            raise ManifestError("manifest entries must be strictly sorted by path")
        if not isinstance(entry["size"], int) or isinstance(entry["size"], bool) or entry["size"] < 0:
            raise ManifestError(f"invalid size for {path}")
        if not isinstance(entry["blake3"], str) or not DIGEST_RE.fullmatch(entry["blake3"]):
            raise ManifestError(f"invalid BLAKE3 digest for {path}")
        seen.add(path)
        previous = path
    return entries
def verify_manifest(root: Path, manifest_path: Path) -> None:
    root = _root_path(root)
    manifest_path = manifest_path.resolve(strict=True)
    if manifest_path.is_relative_to(root):
        raise ManifestError("manifest must be stored outside the artifact root")
    try:
        document = json.loads(manifest_path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise ManifestError(f"cannot read manifest: {exc}") from exc
    entries = _validate_manifest(document)
    expected = {entry["path"]: entry for entry in entries}
    actual = _enumerate_files(root)
    missing = sorted(set(expected) - set(actual))
    extra = sorted(set(actual) - set(expected))
    if missing or extra:
        raise ManifestError(f"artifact inventory mismatch; missing={missing}; extra={extra}")
    for relative in sorted(expected):
        path = actual[relative]
        entry = expected[relative]
        if path.stat().st_size != entry["size"]:
            raise ManifestError(f"size mismatch: {relative}")
        if _digest(path) != entry["blake3"]:
            raise ManifestError(f"BLAKE3 mismatch: {relative}")
def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    create = sub.add_parser("create", help="create a complete BLAKE3 inventory")
    create.add_argument("root", type=Path)
    create.add_argument("manifest", type=Path)
    verify = sub.add_parser("verify", help="verify inventory, sizes, and BLAKE3 digests")
    verify.add_argument("root", type=Path)
    verify.add_argument("manifest", type=Path)
    args = parser.parse_args(argv)
    try:
        if args.command == "create":
            root = _root_path(args.root)
            destination = args.manifest.resolve()
            if destination.is_relative_to(root):
                raise ManifestError("manifest must be stored outside the artifact root")
            document = create_manifest(root)
            destination.parent.mkdir(parents=True, exist_ok=True)
            temporary = destination.with_name(destination.name + ".tmp")
            temporary.write_bytes(_canonical_bytes(document))
            os.replace(temporary, destination)
            print(f"created {len(document['entries'])} BLAKE3 entries: {destination}")
        else:
            verify_manifest(args.root, args.manifest)
            print(f"verified complete BLAKE3 inventory: {args.manifest}")
    except (ManifestError, OSError) as exc:
        print(f"manifest error: {exc}", file=sys.stderr)
        return 1
    return 0
if __name__ == "__main__":
    raise SystemExit(main())
