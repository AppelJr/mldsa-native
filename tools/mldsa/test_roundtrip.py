#!/usr/bin/env python3
# Copyright (c) The Sovereignty integration authors
# SPDX-License-Identifier: Apache-2.0 OR ISC OR MIT
from __future__ import annotations
import os
import subprocess
import sys
import tempfile
from pathlib import Path

def run(command, **kwargs):
    return subprocess.run(command, check=False, capture_output=True, **kwargs)

def main():
    if len(sys.argv) != 2:
        raise SystemExit("usage: test_roundtrip.py TOOL_DIRECTORY")
    tools = Path(sys.argv[1]).resolve()
    message = b"Sovereignty ML-DSA parameter-set integration round trip\x00\xff"
    context = "SCAR-ULPA/1"
    with tempfile.TemporaryDirectory() as temporary:
        root = Path(temporary)
        for level in (87, 65, 44):
            tool = tools / f"mldsa{level}_tool"
            info = run([str(tool), "--info"], text=True)
            if info.returncode != 0 or f"parameter_set={level}" not in info.stdout:
                raise SystemExit(f"FAIL: compiled parameter-set identity for ML-DSA-{level}")
            pk = root / f"mldsa{level}.pk"
            sk = root / f"mldsa{level}.sk"
            sig = root / f"mldsa{level}.sig"
            generated = run([str(tool), "keygen", str(pk), str(sk)])
            if generated.returncode != 0:
                raise SystemExit(f"FAIL: ML-DSA-{level} key generation: {generated.stderr!r}")
            if (sk.stat().st_mode & 0o777) != 0o600:
                raise SystemExit(f"FAIL: ML-DSA-{level} secret-key permissions")
            signed = run([str(tool), "sign", str(sk), context], input=message)
            if signed.returncode != 0 or not signed.stdout:
                raise SystemExit(f"FAIL: ML-DSA-{level} signing: {signed.stderr!r}")
            sig.write_bytes(signed.stdout)
            verified = run([str(tool), "verify", str(pk), str(sig), context], input=message)
            if verified.returncode != 0:
                raise SystemExit(f"FAIL: ML-DSA-{level} verification: {verified.stderr!r}")
            rejected = run([str(tool), "verify", str(pk), str(sig), context], input=message + b"!")
            if rejected.returncode != 1:
                raise SystemExit(f"FAIL: ML-DSA-{level} accepted modified message")
            refused = run([str(tool), "keygen", str(pk), str(sk)])
            if refused.returncode != 2:
                raise SystemExit(f"FAIL: ML-DSA-{level} keygen overwrote existing keys")
            print(f"ML-DSA-{level}: keygen/sign/verify/tamper/overwrite checks PASS")
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
