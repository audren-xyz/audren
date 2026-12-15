#!/usr/bin/env python3
"""Deterministic Solana sBPFv3 builder for Audren (--arch v3, platform-tools v1.57)."""

from __future__ import annotations

import argparse
import hashlib
import os
import subprocess
from pathlib import Path


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--manifest-path", required=True)
    ap.add_argument("--sbf-out-dir", required=True)
    ap.add_argument("--tools-version", default="v1.57")
    ap.add_argument("--features", default="")
    args = ap.parse_args()

    cmd = [
        "cargo-build-sbf",
        "--manifest-path",
        args.manifest_path,
        "--arch",
        "v3",
        "--tools-version",
        args.tools_version,
        "--sbf-out-dir",
        args.sbf_out_dir,
    ]
    if args.features:
        cmd.extend(["--features", args.features])

    env = dict(os.environ)
    env["CARGO_INCREMENTAL"] = "0"
    subprocess.run(cmd, check=True, env=env)

    out_dir = Path(args.sbf_out_dir)
    for so in sorted(out_dir.glob("*.so")):
        digest = hashlib.sha256(so.read_bytes()).hexdigest()
        print(f"Built {so} ({so.stat().st_size} B) SHA-256={digest}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
