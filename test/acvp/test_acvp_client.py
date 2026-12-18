#!/usr/bin/env python3
from __future__ import annotations

import json
import os
import sys
import tempfile
import unittest
import urllib.error
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import acvp_client


class _Response:
    def __init__(self, payload: bytes):
        self.payload = payload

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, traceback):
        return False

    def read(self):
        return self.payload


class AcvpDownloadTests(unittest.TestCase):
    def test_download_file_writes_atomically(self):
        with tempfile.TemporaryDirectory() as directory:
            destination = Path(directory) / "vector.json"
            with patch.object(
                acvp_client.urllib.request,
                "urlopen",
                return_value=_Response(b'{"vector": true}'),
            ):
                acvp_client.download_file(
                    "https://raw.githubusercontent.com/example/repo/pinned/vector.json",
                    destination,
                    retries=1,
                )

            self.assertEqual(json.loads(destination.read_text(encoding="utf-8")), {"vector": True})
            self.assertFalse(destination.with_name(destination.name + ".download").exists())

    def test_raw_endpoint_falls_back_to_pinned_contents_api(self):
        with tempfile.TemporaryDirectory() as directory:
            previous = os.getcwd()
            os.chdir(directory)
            calls = []

            def fake_download(url, destination, token=None, retries=5):
                calls.append((url, token, retries))
                if "raw.githubusercontent.com" in url:
                    raise urllib.error.URLError("simulated raw endpoint outage")
                destination.parent.mkdir(parents=True, exist_ok=True)
                destination.write_text('{"vector": true}', encoding="utf-8")

            try:
                with (
                    patch.object(acvp_client, "acvp_ref", return_value="a" * 40),
                    patch.object(acvp_client, "acvp_version_has_tr1", return_value=False),
                    patch.object(acvp_client, "download_file", side_effect=fake_download),
                    patch.dict(os.environ, {}, clear=True),
                ):
                    self.assertTrue(acvp_client.download_acvp_files("v1.1.0.43"))
            finally:
                os.chdir(previous)

            self.assertEqual(len(calls), 12)
            for index in range(0, len(calls), 2):
                raw_url, _, raw_retries = calls[index]
                api_url, token, api_retries = calls[index + 1]
                self.assertIn("raw.githubusercontent.com", raw_url)
                self.assertEqual(raw_retries, 2)
                self.assertIn("api.github.com/repos/usnistgov/ACVP-Server/contents/", api_url)
                self.assertIn("?ref=" + "a" * 40, api_url)
                self.assertIsNone(token)
                self.assertEqual(api_retries, 3)

    def test_invalid_cached_json_is_discarded_and_refetched(self):
        with tempfile.TemporaryDirectory() as directory:
            previous = os.getcwd()
            os.chdir(directory)
            ref = "b" * 40
            cached = (
                Path(directory)
                / "test/acvp/.acvp-data"
                / ref
                / "files"
                / "ML-DSA-keyGen-FIPS204"
                / "prompt.json"
            )
            cached.parent.mkdir(parents=True, exist_ok=True)
            cached.write_text("{not-json", encoding="utf-8")
            calls = []

            def fake_download(url, destination, token=None, retries=5):
                calls.append(url)
                destination.parent.mkdir(parents=True, exist_ok=True)
                destination.write_text('{"valid": true}', encoding="utf-8")

            try:
                with (
                    patch.object(acvp_client, "acvp_ref", return_value=ref),
                    patch.object(acvp_client, "acvp_version_has_tr1", return_value=False),
                    patch.object(acvp_client, "download_file", side_effect=fake_download),
                ):
                    self.assertTrue(acvp_client.download_acvp_files("v1.1.0.43"))
            finally:
                os.chdir(previous)

            self.assertEqual(len(calls), 6)
            self.assertEqual(json.loads(cached.read_text(encoding="utf-8")), {"valid": True})


if __name__ == "__main__":
    unittest.main()
