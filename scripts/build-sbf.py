#!/usr/bin/env python3
"""Deterministic Solana sBPFv3 builder & ELF verifier for Audren (--arch v3, platform-tools v1.57)."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import struct
import subprocess
import sys
from pathlib import Path

BUILDER_VERSION = "4.3.0"
TOOLS_VERSION = "v1.57"
SBF_ARCH = "v3"


def check_elf(path: Path) -> dict[str, object]:
    """Validate that an artifact is a little-endian ELF64 sBPFv3 program and return canonical digests."""
    data = path.read_bytes()
    if (
        len(data) < 64
        or data[:6] != b"\x7fELF\x02\x01"
        or struct.unpack_from("<H", data, 18)[0] != 247
        or struct.unpack_from("<I", data, 48)[0] != 3
    ):
        raise ValueError(f"{path}: expected a little-endian ELF64 sBPFv3 program (e_machine=247, e_flags=3)")
    trimmed = data.rstrip(b"\x00")
    return {
        "arch": SBF_ARCH,
        "elf_bytes": len(data),
        "elf_sha256": hashlib.sha256(data).hexdigest(),
        "executable_hash": hashlib.sha256(trimmed).hexdigest(),
    }


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--manifest-path")
    ap.add_argument("--sbf-out-dir")
    ap.add_argument("--tools-version", default=TOOLS_VERSION)
    ap.add_argument("--features", default="")
    ap.add_argument("--check-elf", type=Path, metavar="ELF", help="Validate ELF64 sBPFv3 header and print canonical hashes")
    args = ap.parse_args()

    if args.check_elf:
        print(json.dumps(check_elf(args.check_elf), indent=2))
        return 0

    if not args.manifest_path or not args.sbf_out_dir:
        ap.error("--manifest-path and --sbf-out-dir are required unless --check-elf is passed")

    cmd = [
        "cargo-build-sbf",
        "--manifest-path",
        args.manifest_path,
        "--arch",
        SBF_ARCH,
        "--tools-version",
        args.tools_version,
        "--sbf-out-dir",
        args.sbf_out_dir,
    ]
    if args.features:
        cmd.extend(["--features", args.features])

    env = dict(os.environ)
    env["CARGO_INCREMENTAL"] = "0"
    proc = subprocess.Popen(cmd, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    assert proc.stdout is not None
    bad_diag = False
    for line in proc.stdout:
        print(line, end="", flush=True)
        if re.search(r"Stack offset of|stack (?:offset|frame).*exceed|undefined symbol", line, re.I):
            bad_diag = True
    rc = proc.wait()
    if rc != 0 or bad_diag:
        raise ValueError(f"cargo-build-sbf failed (rc={rc}, bad_diag={bad_diag})")

    out_dir = Path(args.sbf_out_dir)
    for so in sorted(out_dir.glob("*.so")):
        info = check_elf(so)
        print(
            f"Built {so} ({info['elf_bytes']} B) "
            f"SHA-256={info['elf_sha256']} executable_hash={info['executable_hash']}"
        )
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (OSError, ValueError, subprocess.CalledProcessError) as exc:
        sys.exit(str(exc))
