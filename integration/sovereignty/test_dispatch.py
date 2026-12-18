# Copyright (c) The Sovereignty integration authors
# SPDX-License-Identifier: Apache-2.0 OR ISC OR MIT
from __future__ import annotations
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
import dispatch

def policy(minimum=65, permitted=None):
    return {
        "schema": "sovereignty.task-policy/1",
        "task_id": "release/signing",
        "policy_version": "policy/7",
        "creator_identity": "owner-key-01",
        "authorization_ref": "owner-accept/42",
        "provenance_ref": "policy-registry/commit-abc",
        "minimum_parameter_set": minimum,
        "permitted_parameter_sets": permitted if permitted is not None else [87, 65],
    }

def canonical(document):
    return (json.dumps(document, sort_keys=True, separators=(",", ":")) + "\n").encode()

class DispatchPolicyTests(unittest.TestCase):
    def test_canonical_signed_policy_shape(self):
        doc = policy()
        self.assertEqual(dispatch.canonical_policy(canonical(doc)), doc)

    def test_duplicate_fields_rejected(self):
        raw = b'{"schema":"sovereignty.task-policy/1","schema":"x"}\n'
        with self.assertRaisesRegex(dispatch.DispatchError, "duplicate"):
            dispatch.canonical_policy(raw)

    def test_noncanonical_json_rejected(self):
        with self.assertRaisesRegex(dispatch.DispatchError, "canonical"):
            dispatch.canonical_policy(json.dumps(policy()).encode())

    def test_minimum_cannot_be_downgraded(self):
        with self.assertRaisesRegex(dispatch.DispatchError, "below its minimum"):
            dispatch.canonical_policy(canonical(policy(87, [87, 65])))

    def test_65_is_chosen_only_when_allowed_and_87_unavailable(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for level in (87, 65):
                tool = root / f"mldsa{level}_tool"
                tool.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
                tool.chmod(0o755)
            def info(path, expected):
                return expected == 65
            with patch.object(dispatch, "_tool_info", side_effect=info):
                level, _, fallback = dispatch._select(policy(), root)
            self.assertEqual(level, 65)
            self.assertTrue(fallback)

    def test_44_is_not_used_without_explicit_permission(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            tool = root / "mldsa44_tool"
            tool.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            tool.chmod(0o755)
            with patch.object(dispatch, "_tool_info", return_value=True):
                with self.assertRaisesRegex(dispatch.DispatchError, "no task-permitted"):
                    dispatch._select(policy(44, [87, 65]), root)

    def test_no_implementation_fails_closed(self):
        with tempfile.TemporaryDirectory() as directory:
            with self.assertRaisesRegex(dispatch.DispatchError, "no task-permitted"):
                dispatch._select(policy(87, [87]), Path(directory))

if __name__ == "__main__":
    unittest.main()
