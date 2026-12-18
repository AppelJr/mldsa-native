#!/usr/bin/env python3
# Copyright (c) The Sovereignty integration authors
# SPDX-License-Identifier: Apache-2.0 OR ISC OR MIT
"""Dispatch a task to the strongest explicitly permitted ML-DSA binary."""
from __future__ import annotations
import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
from pathlib import Path

SETS = (87, 65, 44)
POLICY_CONTEXT = "SOV-POLICY/1"
POLICY_KEYS = {
    "schema", "task_id", "policy_version", "creator_identity",
    "authorization_ref", "provenance_ref", "minimum_parameter_set",
    "permitted_parameter_sets",
}

class DispatchError(Exception):
    pass

def _unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise DispatchError(f"duplicate policy key: {key}")
        result[key] = value
    return result

def canonical_policy(raw: bytes) -> dict:
    try:
        document = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique_object)
    except (UnicodeError, json.JSONDecodeError) as exc:
        raise DispatchError(f"invalid policy JSON: {exc}") from exc
    if not isinstance(document, dict) or set(document) != POLICY_KEYS:
        raise DispatchError("policy fields do not match sovereignty.task-policy/1")
    if document["schema"] != "sovereignty.task-policy/1":
        raise DispatchError("unsupported task policy schema")
    for field in ("task_id", "policy_version", "creator_identity",
                  "authorization_ref", "provenance_ref"):
        value = document[field]
        if not isinstance(value, str) or not value.strip():
            raise DispatchError(f"{field} is mandatory")
    minimum = document["minimum_parameter_set"]
    permitted = document["permitted_parameter_sets"]
    if minimum not in SETS:
        raise DispatchError("minimum_parameter_set must be 44, 65, or 87")
    if (not isinstance(permitted, list) or not permitted or
            any(type(item) is not int or item not in SETS for item in permitted) or
            len(set(permitted)) != len(permitted)):
        raise DispatchError("permitted_parameter_sets must be a unique non-empty set of 44/65/87")
    if any(item < minimum for item in permitted):
        raise DispatchError("policy permits a parameter set below its minimum")
    canonical = (json.dumps(document, sort_keys=True, separators=(",", ":")) + "\n").encode()
    if raw != canonical:
        raise DispatchError("policy JSON is not in canonical form")
    return document

def _tool_info(path: Path, expected: int) -> bool:
    try:
        result = subprocess.run([str(path), "--info"], check=False,
                                capture_output=True, text=True, timeout=5)
    except (OSError, subprocess.TimeoutExpired):
        return False
    if result.returncode != 0:
        return False
    fields = {}
    for line in result.stdout.splitlines():
        if "=" not in line:
            return False
        key, value = line.split("=", 1)
        if key in fields:
            return False
        fields[key] = value
    return (fields.get("standard") == "FIPS204" and
            fields.get("algorithm") == f"ML-DSA-{expected}" and
            fields.get("parameter_set") == str(expected))

def _select(document: dict, tools_dir: Path) -> tuple[int, Path, bool]:
    permitted = set(document["permitted_parameter_sets"])
    minimum = document["minimum_parameter_set"]
    higher_unavailable = False
    for level in SETS:
        if level < minimum or level not in permitted:
            continue
        tool = tools_dir / f"mldsa{level}_tool"
        if tool.is_file() and os.access(tool, os.X_OK) and _tool_info(tool, level):
            return level, tool, higher_unavailable
        higher_unavailable = True
    raise DispatchError("no task-permitted ML-DSA implementation is available; refusing downgrade")

def _verify_policy(raw: bytes, signature: Path, public_key: Path, tools_dir: Path) -> str:
    verifier = tools_dir / "mldsa87_tool"
    if not verifier.is_file() or not os.access(verifier, os.X_OK) or not _tool_info(verifier, 87):
        raise DispatchError("trusted ML-DSA-87 policy verifier is unavailable")
    try:
        result = subprocess.run(
            [str(verifier), "verify", str(public_key), str(signature), POLICY_CONTEXT],
            input=raw, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, check=False,
            timeout=30,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise DispatchError(f"policy signature verification could not run: {exc}") from exc
    if result.returncode != 0:
        raise DispatchError("task policy ML-DSA-87 signature is invalid")
    try:
        digest = subprocess.run(
            ["b3sum", "--no-names"], input=raw, capture_output=True,
            check=True, timeout=10,
        ).stdout.decode("ascii").strip()
    except (OSError, subprocess.SubprocessError, UnicodeError) as exc:
        raise DispatchError(f"real BLAKE3 policy digest unavailable: {exc}") from exc
    if not re.fullmatch(r"[0-9a-f]{64}", digest):
        raise DispatchError("b3sum returned an invalid BLAKE3 digest")
    return digest

def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--task-id", required=True)
    parser.add_argument("--policy", required=True, type=Path)
    parser.add_argument("--policy-signature", required=True, type=Path)
    parser.add_argument("--policy-public-key", required=True, type=Path)
    parser.add_argument("--tools-dir", required=True, type=Path)
    parser.add_argument("operation", choices=("keygen", "sign", "verify"))
    parser.add_argument("operation_args", nargs=argparse.REMAINDER)
    args = parser.parse_args(argv)
    try:
        raw = args.policy.read_bytes()
        policy_digest = _verify_policy(raw, args.policy_signature,
                                       args.policy_public_key, args.tools_dir)
        document = canonical_policy(raw)
        if document["task_id"] != args.task_id:
            raise DispatchError("requested task ID does not match signed policy")
        level, tool, fallback = _select(document, args.tools_dir)
        print(
            "SOV_MLDSA_SELECTION "
            f"task_id={document['task_id']} parameter_set={level} "
            f"fallback={int(fallback)} policy_version={document['policy_version']} "
            f"authorization_ref={document['authorization_ref']} "
            f"creator_identity={document['creator_identity']} "
            f"provenance_ref={document['provenance_ref']} "
            f"policy_blake3={policy_digest}",
            file=sys.stderr,
        )
        command = [str(tool), args.operation] + args.operation_args
        return subprocess.run(command, stdin=sys.stdin.buffer,
                              stdout=sys.stdout.buffer, stderr=sys.stderr,
                              check=False).returncode
    except (OSError, DispatchError) as exc:
        print(f"SOV_MLDSA_DISPATCH=REFUSED reason={exc}", file=sys.stderr)
        return 2

if __name__ == "__main__":
    raise SystemExit(main())
