# Copyright (c) The Sovereignty integration authors
# SPDX-License-Identifier: Apache-2.0 OR ISC OR MIT
from __future__ import annotations
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
import manifest
class ManifestTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.base = Path(temp.name)
        self.root = self.base / "artifacts"
        self.root.mkdir()
        (self.root / "alpha.bin").write_bytes(b"alpha")
        (self.root / "nested").mkdir()
        (self.root / "nested" / "beta.bin").write_bytes(b"beta")
        self.manifest_path = self.base / "manifest.json"
    def fake_digest(self, path: Path) -> str:
        return {"alpha.bin": "a" * 64, "nested/beta.bin": "b" * 64}[path.relative_to(self.root).as_posix()]
    def write_manifest(self):
        doc = {"format": manifest.FORMAT, "version": manifest.VERSION, "digest_algorithm": "BLAKE3",
               "entries": [{"path": "alpha.bin", "size": 5, "blake3": "a" * 64},
                           {"path": "nested/beta.bin", "size": 4, "blake3": "b" * 64}]}
        self.manifest_path.write_text(json.dumps(doc), encoding="utf-8")
    def test_create_records_all_regular_files(self):
        with patch.object(manifest, "_digest", side_effect=self.fake_digest):
            doc = manifest.create_manifest(self.root)
        self.assertEqual([e["path"] for e in doc["entries"]], ["alpha.bin", "nested/beta.bin"])
    def test_verify_checks_exact_inventory_and_digests(self):
        self.write_manifest()
        with patch.object(manifest, "_digest", side_effect=self.fake_digest):
            manifest.verify_manifest(self.root, self.manifest_path)
    def test_verify_rejects_unlisted_extra_file(self):
        self.write_manifest()
        (self.root / "unexpected.bin").write_bytes(b"extra")
        with patch.object(manifest, "_digest", side_effect=self.fake_digest):
            with self.assertRaisesRegex(manifest.ManifestError, "inventory mismatch"):
                manifest.verify_manifest(self.root, self.manifest_path)
    def test_verify_rejects_missing_file(self):
        self.write_manifest()
        (self.root / "alpha.bin").unlink()
        with patch.object(manifest, "_digest", side_effect=self.fake_digest):
            with self.assertRaisesRegex(manifest.ManifestError, "inventory mismatch"):
                manifest.verify_manifest(self.root, self.manifest_path)
    def test_rejects_non_blake3_algorithm(self):
        doc = {"format": manifest.FORMAT, "version": manifest.VERSION, "digest_algorithm": "SHA-256", "entries": []}
        with self.assertRaisesRegex(manifest.ManifestError, "must be BLAKE3"):
            manifest._validate_manifest(doc)
    def test_rejects_parent_traversal(self):
        doc = {"format": manifest.FORMAT, "version": manifest.VERSION, "digest_algorithm": "BLAKE3",
               "entries": [{"path": "../secret", "size": 1, "blake3": "a" * 64}]}
        with self.assertRaisesRegex(manifest.ManifestError, "unsafe"):
            manifest._validate_manifest(doc)
if __name__ == "__main__":
    unittest.main()
