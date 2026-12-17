#!/usr/bin/env python3
"""Audren Zero-Drift, Zero-Curve Supply-Chain & Artifact Parity Verification Gate.

Enforces:
1. Byte-for-byte deterministic reproduction of `idl/audren.codama.json` and `idl/audren.anchor.json`
2. Exact parity with `crates/audren-core/src/lib.rs` (`PROTOCOL_VERSION=1`, `TREE_DEPTH=31`, `IMT_DEPTH=30`,
   22 instructions `0x01..=0x16`, all `AudrenError 7000..=7047`, all `audren_*` seeds & `AUDR*` magics)
3. ZERO elliptic-curve pairing/SNARK crates (`ark-bls12-381`, `ark-bn254`, `ark-groth16`, `groth16-solana`,
   `blst`, `solana-bn254`, `alt_bn128`, `@noble/curves/bls12-381`) in production manifests, lockfiles, WASM, & sBPFv3 ELF!
4. ZERO ceremony proving keys (`.pk` / `.upk`) shipped in SDK or Web assets (`0 B` proving key!)
5. Byte-identical `audren_prover.wasm` mirrors across `target/`, `packages/sdk/wasm/`, and `apps/web/public/wasm/`
6. Version alignment (`1.0.0`) across all present workspace manifests and `idl/security.json`
7. Zero legacy/internal version-history branding (`Audren v2`/`v3`, `audren_v3_*`, `AUD3*`, `audren/v3/`)
"""

from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import re
import struct
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
EXPECTED_VERSION = "1.0.0"
EXPECTED_VERIFY_BASE_IMAGE = (
    "solanafoundation/solana-verifiable-build@sha256:"
    "12fd4c0a0790f0fc41ef74b0cdb6bccc167ba6137eb1adb749bac649481c86bd"
)
EXPECTED_TOOLS_VERSION = "v1.57"
EXPECTED_SBF_ARCH = "v3"

FORBIDDEN_CURVE_TOKENS = (
    "ark-bls12-381",
    "ark-bn254",
    "ark-groth16",
    "groth16-solana",
    "blstrs",
    "blst",
    "solana-bn254",
    "sol_alt_bn128",
    "sol_curve_pairing",
    "@noble/curves/bls12-381",
    "@noble/curves/bn254",
)


def sha256_file(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


def load_generator():
    spec = importlib.util.spec_from_file_location("generate_idl", ROOT / "idl" / "generate-idl.py")
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def check_idl_parity(gen) -> list[str]:
    errs: list[str] = []
    canonical_pid, ixs, ecodes, seeds, magics, ticket_slots, guard_window_slots, rust_jup_dexes = gen.parse_core_ssot()
    if len(ixs) != 22:
        errs.append(f"Expected 22 instructions (0x01..=0x16), found {len(ixs)}")
    for idx, (name, tag) in enumerate(ixs, start=1):
        if tag != idx:
            errs.append(f"Instruction tag non-contiguous: {name} = 0x{tag:02x} != 0x{idx:02x}")

    codama_obj = gen.build_codama(canonical_pid, ixs, ecodes, seeds, magics, ticket_slots, guard_window_slots)
    anchor_obj = gen.build_anchor(canonical_pid, ixs, ecodes, magics, ticket_slots, guard_window_slots)
    exp_codama = json.dumps(codama_obj, indent=2) + "\n"
    exp_anchor = json.dumps(anchor_obj, indent=2) + "\n"

    for label, path, expected in [
        ("Codama IDL", ROOT / "idl" / "audren.codama.json", exp_codama),
        ("Anchor IDL", ROOT / "idl" / "audren.anchor.json", exp_anchor),
        ("SDK Codama IDL mirror", ROOT / "packages" / "sdk" / "idl" / "audren.codama.json", exp_codama),
        ("SDK Anchor IDL mirror", ROOT / "packages" / "sdk" / "idl" / "audren.anchor.json", exp_anchor),
    ]:
        if not path.exists():
            errs.append(f"Missing {label}: {path.relative_to(ROOT)} (run python3 idl/generate-idl.py)")
        elif path.read_text(encoding="utf-8") != expected:
            errs.append(f"Drift detected in {label}: {path.relative_to(ROOT)}")

    # Independent cross-check: Anchor account body sizes exclude 8-byte discriminator; CardSwap has routerIxLen before lmsSig;
    # Codama ledger/kem PDAs include variable `seq` seed; TypeScript AUDREN_ERROR matches Rust AudrenError 1-to-1!
    for acc_t in anchor_obj["types"]:
        body_len = acc_t["type"]["fields"][0]["type"]["array"][1]
        codama_acc = next(a for a in codama_obj["program"]["accounts"] if a["name"].lower() == acc_t["name"].lower())
        if body_len != codama_acc["size"] - 8:
            errs.append(f"Anchor account {acc_t['name']} body={body_len} != size-8 ({codama_acc['size'] - 8})")

    cs_ix = next(i for i in anchor_obj["instructions"] if i["name"] == "cardSwap")
    cs_arg_names = [a["name"] for a in cs_ix["args"]]
    if cs_arg_names != ["q", "amountIn", "minOut", "routerIxLen", "lmsSig", "routerIxData"]:
        errs.append(f"CardSwap IDL arg order drifted: {cs_arg_names}")

    for pda_name in ("ledger", "kem"):
        pnode = next(p for p in codama_obj["program"]["pdas"] if p["name"] == pda_name)
        if not any(s.get("kind") == "variablePdaSeedNode" and s.get("name") == "seq" for s in pnode["seeds"]):
            errs.append(f"Codama PDA {pda_name} missing variable u32 seq seed")

    card_pda_node = next(p for p in codama_obj["program"]["pdas"] if p["name"] == "card")
    card_var_seeds = [s["name"] for s in card_pda_node["seeds"] if s.get("kind") == "variablePdaSeedNode"]
    if card_var_seeds != ["lmsRoot", "lmsI", "recHash"]:
        errs.append(f"Codama PDA card variable seeds drifted: {card_var_seeds}")

    ts_const = ROOT / "packages" / "sdk" / "src" / "constants.ts"
    if ts_const.exists():
        ts_src = ts_const.read_text(encoding="utf-8")
        m_err = re.search(r"export const AUDREN_ERROR\s*=\s*\{([^}]+)\}", ts_src, re.S)
        if not m_err:
            errs.append("Missing AUDREN_ERROR in packages/sdk/src/constants.ts")
        else:
            ts_errs = [(n, int(c)) for n, c in re.findall(r"([A-Za-z0-9_]+)\s*:\s*(\d+)", m_err.group(1))]
            if ts_errs != ecodes:
                errs.append(f"TypeScript AUDREN_ERROR drifted from Rust AudrenError: ts={ts_errs} != rust={ecodes}")
        m_pid = re.search(r'export const DEFAULT_PROGRAM_ID\s*=\s*"([^"]+)"', ts_src)
        if not m_pid or m_pid.group(1) != canonical_pid:
            errs.append(f"TypeScript DEFAULT_PROGRAM_ID drifted from Rust: ts={m_pid.group(1) if m_pid else None} != rust={canonical_pid}")
        m_jup = re.search(r"export const JUPITER_CPI_EXCLUDED_DEXES\s*=\s*\[([^\]]+)\]", ts_src, re.S)
        ts_jup_dexes = re.findall(r'"([^"]+)"', m_jup.group(1)) if m_jup else []
        if ts_jup_dexes != rust_jup_dexes:
            errs.append(f"JUPITER_CPI_EXCLUDED_DEXES drifted: ts={ts_jup_dexes} != rust={rust_jup_dexes}")

    web_proto = ROOT / "apps" / "web" / "lib" / "protocol.ts"
    if web_proto.exists():
        wp_src = web_proto.read_text(encoding="utf-8")
        if canonical_pid not in wp_src:
            errs.append(f"apps/web/lib/protocol.ts does not reference canonical program ID {canonical_pid}")

    sec_path = ROOT / "idl" / "security.json"
    sec = json.loads(sec_path.read_text(encoding="utf-8"))
    if sec.get("version") != EXPECTED_VERSION or sec.get("source_release") != f"v{EXPECTED_VERSION}":
        errs.append(f"security.json version mismatch: {sec.get('version')} / {sec.get('source_release')}")

    return errs


def check_zero_curve_supply_chain() -> list[str]:
    errs: list[str] = []
    prod_text_files = [
        ROOT / "program" / "Cargo.toml",
        ROOT / "program" / "Cargo.lock",
        ROOT / "crates" / "audren-core" / "Cargo.toml",
        ROOT / "crates" / "audren-stark-core" / "Cargo.toml",
        ROOT / "crates" / "audren-prover" / "Cargo.toml",
        ROOT / "crates" / "audren-cpi" / "Cargo.toml",
        ROOT / "crates" / "audren-client" / "Cargo.toml",
        ROOT / "crates" / "audren-ffi" / "Cargo.toml",
        ROOT / "packages" / "sdk" / "package.json",
        ROOT / "packages" / "sdk" / "pnpm-lock.yaml",
        ROOT / "apps" / "web" / "package.json",
        ROOT / "apps" / "web" / "pnpm-lock.yaml",
    ]
    for p in prod_text_files:
        if not p.exists():
            continue
        text = p.read_text(encoding="utf-8")
        # Strip [dev-dependencies] in Cargo.toml (LiteSVM dev harness pulls Solana validator crates)
        if p.name == "Cargo.toml" and "[dev-dependencies]" in text:
            text = text.split("[dev-dependencies]")[0]
        for tok in FORBIDDEN_CURVE_TOKENS:
            if tok in text:
                errs.append(f"Forbidden EC pairing/SNARK dependency {tok!r} found in {p.relative_to(ROOT)}")

    for bin_path in [
        ROOT / "target" / "deploy" / "audren.so",
        ROOT / "target" / "wasm32-unknown-unknown" / "release" / "audren_prover.wasm",
        ROOT / "packages" / "sdk" / "wasm" / "audren_prover.wasm",
        ROOT / "apps" / "web" / "public" / "wasm" / "audren_prover.wasm",
    ]:
        if not bin_path.exists():
            continue
        raw = bin_path.read_bytes()
        for sym in (b"sol_alt_bn128", b"sol_curve_pairing", b"ark_bls12_381", b"ark_bn254", b"groth16_solana"):
            if sym in raw:
                errs.append(f"Forbidden EC pairing/SNARK symbol {sym!r} in binary {bin_path.relative_to(ROOT)}")

    # Assert 0 B proving keys (no .pk or .upk ceremony files!)
    for d in [ROOT / "packages" / "sdk", ROOT / "apps" / "web", ROOT / "crates"]:
        if not d.exists():
            continue
        for ext in ("*.pk", "*.upk"):
            for f in d.rglob(ext):
                if "node_modules" in f.parts or ".next" in f.parts:
                    continue
                errs.append(f"Unexpected ceremony proving key file {f.relative_to(ROOT)} (Audren requires 0 B setup!)")
    return errs


def check_wasm_mirrors_and_versions() -> list[str]:
    errs: list[str] = []
    required_mirrors = [
        ROOT / "packages" / "sdk" / "wasm" / "audren_prover.wasm",
        ROOT / "apps" / "web" / "public" / "wasm" / "audren_prover.wasm",
    ]
    for p in required_mirrors:
        if not p.exists():
            errs.append(f"Missing required WASM artifact mirror: {p.relative_to(ROOT)}")

    wasm_paths = [
        p
        for p in [
            ROOT / "target" / "wasm32-unknown-unknown" / "release" / "audren_prover.wasm",
            *required_mirrors,
        ]
        if p.exists()
    ]
    if wasm_paths:
        digests = {p: sha256_file(p) for p in wasm_paths}
        sizes = {p: p.stat().st_size for p in wasm_paths}
        if len(set(digests.values())) != 1:
            detail = ", ".join(f"{p.relative_to(ROOT)}={h[:12]}" for p, h in digests.items())
            errs.append(f"audren_prover.wasm mirrors differ: {detail}")
        else:
            actual_sha = next(iter(digests.values()))
            actual_bytes = next(iter(sizes.values()))
            ts_const = ROOT / "packages" / "sdk" / "src" / "constants.ts"
            if ts_const.exists():
                ts_src = ts_const.read_text(encoding="utf-8")
                m_sha = re.search(r'CANONICAL_WASM_SHA256\s*=\s*"([0-9a-f]{64})"', ts_src)
                m_len = re.search(r"CANONICAL_WASM_BYTES\s*=\s*([0-9_]+)", ts_src)
                if not m_sha or m_sha.group(1) != actual_sha:
                    errs.append(f"packages/sdk/src/constants.ts CANONICAL_WASM_SHA256 mismatch: pinned={m_sha.group(1) if m_sha else None} != actual={actual_sha}")
                if not m_len or int(m_len.group(1).replace("_", "")) != actual_bytes:
                    errs.append(f"packages/sdk/src/constants.ts CANONICAL_WASM_BYTES mismatch: pinned={m_len.group(1) if m_len else None} != actual={actual_bytes}")
            pw = ROOT / "apps" / "web" / "public" / "wasm" / "prover-worker.js"
            if pw.exists():
                pw_src = pw.read_text(encoding="utf-8")
                if actual_sha not in pw_src:
                    errs.append(f"apps/web/public/wasm/prover-worker.js does not pin actual WASM SHA-256 {actual_sha}")

    # Check Cargo workspace + program + npm versions
    root_toml = (ROOT / "Cargo.toml").read_text(encoding="utf-8")
    m = re.search(r'version\s*=\s*"([^"]+)"', root_toml)
    if not m or m.group(1) != EXPECTED_VERSION:
        errs.append(f"Root Cargo.toml version != {EXPECTED_VERSION}")

    prog_toml = (ROOT / "program" / "Cargo.toml").read_text(encoding="utf-8")
    m2 = re.search(r'version\s*=\s*"([^"]+)"', prog_toml)
    if not m2 or m2.group(1) != EXPECTED_VERSION:
        errs.append(f"program/Cargo.toml version != {EXPECTED_VERSION}")

    for pkg in [ROOT / "packages" / "sdk" / "package.json", ROOT / "apps" / "web" / "package.json"]:
        if pkg.exists():
            j = json.loads(pkg.read_text(encoding="utf-8"))
            if pkg.name == "package.json" and "packages/sdk" in str(pkg):
                if not str(j.get("version", "")).startswith("1."):
                    errs.append(f"{pkg.relative_to(ROOT)} version {j.get('version')} must be 1.x")
            elif j.get("version") != EXPECTED_VERSION:
                errs.append(f"{pkg.relative_to(ROOT)} version {j.get('version')} != {EXPECTED_VERSION}")

    vec_path = ROOT / "spec" / "test-vectors.json"
    if not vec_path.exists():
        errs.append("Missing spec/test-vectors.json (audren-test-vectors/v1)")
    else:
        vj = json.loads(vec_path.read_text(encoding="utf-8"))
        if vj.get("schema") != "audren-test-vectors/v1" or vj.get("protocol_version") != 1:
            errs.append(f"Unexpected test-vectors schema: {vj.get('schema')} v{vj.get('protocol_version')}")

    return errs


def check_no_legacy_branding() -> list[str]:
    errs: list[str] = []
    banned = (
        "Audren v2",
        "Audren v3",
        "audren_v3_",
        "AUD3POOL",
        "AUD3LEDG",
        "AUD3KEMP",
        "audren/v3/",
        "v3.0.0",
        "legacy BLS12-381",
        "audren-test-vectors/v3",
    )
    skip_dirs = {".git", "target", "node_modules", ".next", "out", "dist", "build", ".gradle", ".build"}
    for p in ROOT.rglob("*"):
        if not p.is_file() or p == Path(__file__).resolve():
            continue
        if any(part in skip_dirs for part in p.parts):
            continue
        if p.suffix not in {".rs", ".ts", ".tsx", ".js", ".mjs", ".py", ".md", ".txt", ".json", ".jsonc", ".toml", ".swift", ".kt", ".kts", ".sh"}:
            continue
        txt = p.read_text(encoding="utf-8", errors="ignore")
        for tok in banned:
            if tok in txt:
                errs.append(f"Forbidden legacy branding token {tok!r} in {p.relative_to(ROOT)}")
                break
    return errs


def check_elf_artifact(bin_path: Path) -> list[str]:
    errs: list[str] = []
    if not bin_path.exists():
        return [f"Missing required ELF artifact: {bin_path}"]
    raw = bin_path.read_bytes()
    if (
        len(raw) < 64
        or raw[:6] != b"\x7fELF\x02\x01"
        or struct.unpack_from("<H", raw, 18)[0] != 247
        or struct.unpack_from("<I", raw, 48)[0] != 3
    ):
        errs.append(f"ELF {bin_path} is not a little-endian ELF64 sBPFv3 program")
    for sym in (b"sol_alt_bn128", b"sol_curve_pairing", b"ark_bls12_381", b"ark_bn254", b"groth16_solana"):
        if sym in raw:
            errs.append(f"Forbidden EC pairing/SNARK symbol {sym!r} in binary {bin_path}")
    if bin_path.name == "audren.so":
        for marker in (
            b"=======BEGIN SECURITY.TXT V1=======\x00",
            f"source_release\x00v{EXPECTED_VERSION}\x00".encode("utf-8"),
            b"contacts\x00email:security@audren.xyz\x00",
            b"=======END SECURITY.TXT V1=======\x00",
        ):
            if marker not in raw:
                errs.append(f"ELF {bin_path} missing embedded .security.txt marker {marker!r}")
    return errs


def check_verifiable_toolchain_pins() -> list[str]:
    errs: list[str] = []
    pin_files = [
        ROOT / "scripts" / "upgrade-program.sh",
        ROOT / ".github" / "workflows" / "ci.yml",
        ROOT / ".github" / "workflows" / "verifiable-build.yml",
    ]
    for p in pin_files:
        if not p.exists():
            errs.append(f"Missing required verifiable build pipeline file: {p.relative_to(ROOT)}")
            continue
        txt = p.read_text(encoding="utf-8")
        if EXPECTED_VERIFY_BASE_IMAGE not in txt:
            errs.append(f"{p.relative_to(ROOT)} does not pin VERIFY_BASE_IMAGE {EXPECTED_VERIFY_BASE_IMAGE}")
        if EXPECTED_TOOLS_VERSION not in txt:
            errs.append(f"{p.relative_to(ROOT)} does not pin platform-tools {EXPECTED_TOOLS_VERSION}")
    return errs


def main() -> int:
    ap = argparse.ArgumentParser(description="Audren zero-drift, zero-curve & verifiable artifact gate.")
    ap.add_argument("--require-elf", type=Path, default=None, help="Explicitly validate an audren.so ELF artifact (sBPFv3, zero-curve, .security.txt)")
    ap.add_argument("--skip-elf-check", action="store_true", help="Skip opportunistic local target/deploy/audren.so checks")
    args = ap.parse_args()

    gen = load_generator()
    all_errs = []
    all_errs.extend(check_idl_parity(gen))
    all_errs.extend(check_zero_curve_supply_chain())
    all_errs.extend(check_wasm_mirrors_and_versions())
    all_errs.extend(check_no_legacy_branding())
    all_errs.extend(check_verifiable_toolchain_pins())
    if args.require_elf is not None:
        all_errs.extend(check_elf_artifact(args.require_elf))
    elif not args.skip_elf_check:
        for cand in (ROOT / "program" / "target" / "deploy" / "audren.so", ROOT / "target" / "deploy" / "audren.so"):
            if cand.exists():
                all_errs.extend(check_elf_artifact(cand))
    if all_errs:
        print("AUDREN ZERO-DRIFT VERIFICATION FAILED:", file=sys.stderr)
        for e in all_errs:
            print(f"  - {e}", file=sys.stderr)
        return 1
    print("OK: Audren IDL parity, zero-curve supply chain, 0 B setup, WASM mirrors, verifiable Docker pins, and version alignment verified.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
