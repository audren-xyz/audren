#!/usr/bin/env python3
"""Audren Zero-Drift, Zero-Curve Supply-Chain & Artifact Parity Verification Gate.

Enforces:
1. Byte-for-byte deterministic reproduction of `idl/audren.codama.json` and `idl/audren.anchor.json`
2. Parity of the SDK's `constants.ts` with `crates/audren-core/src/lib.rs`: error codes, `audren_*` seeds, `AUDR*`
   magics, program ID, excluded Jupiter DEXes, and every integer constant the two files both name
3. ZERO elliptic-curve pairing/SNARK crates (`ark-bls12-381`, `ark-bn254`, `ark-groth16`, `groth16-solana`,
   `blst`, `solana-bn254`, `alt_bn128`, `@noble/curves/bls12-381`) in production manifests, lockfiles, WASM, & sBPFv3 ELF!
4. ZERO ceremony proving keys (`.pk` / `.upk`) shipped in SDK or Web assets (`0 B` proving key!)
5. Byte-identical `audren_prover.wasm` mirrors across `target/`, `packages/sdk/wasm/`, and `apps/web/public/wasm/`
6. Version `1.3.0` in the workspace, program and web manifests and `idl/security.json`; SDK version 1.x
7. Zero legacy/internal version-history branding (`Audren v2`/`v3`, `APEX`, `APX8`, `v8.3`, `LMS_H10`, etc.)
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
TS_CONSTANTS = ROOT / "packages" / "sdk" / "src" / "constants.ts"
EXPECTED_VERSION = "1.3.0"
EXPECTED_VERIFY_BASE_IMAGE = (
    "solanafoundation/solana-verifiable-build@sha256:"
    "12fd4c0a0790f0fc41ef74b0cdb6bccc167ba6137eb1adb749bac649481c86bd"
)
EXPECTED_TOOLS_VERSION = "v1.57"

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

# Symbol names that a binary linking one of those crates or calling one of those syscalls would contain.
FORBIDDEN_BINARY_SYMBOLS = (b"sol_alt_bn128", b"sol_curve_pairing", b"ark_bls12_381", b"ark_bn254", b"groth16_solana")

# Solana sBPFv3 invokes syscalls via `0x85 0x00 0x00 0x00 <murmur3_32(name, 0) u32le>`
# rather than literal ASCII symbol names.
FORBIDDEN_SBPF_SYSCALLS = (
    "sol_alt_bn128_group_op",
    "sol_alt_bn128_compression",
    "sol_curve_validate_point",
    "sol_curve_group_op",
    "sol_curve_multiscalar_mul",
    "sol_curve_pairing_map",
    "sol_bls12_381_g1_addition",
    "sol_bls12_381_pairing",
    "sol_poseidon",
)
REQUIRED_SBPF_SELF_TEST_SYSCALL = "sol_sha256"

MIN_PROGRAM_ACCOUNTS: dict[str, int] = {
    "initMaspEpoch": 7,
    "registerAssetVault": 6,
    "depositMasp": 8,
    "spendMasp": 7,
    "execViaEscrowMasp": 23,
    "registerStealthDir": 3,
    "initCiphertextPage": 4,
    "initCompactMemoPage": 4,
    "writeProofChunk": 3,
    "closeProofBuf": 2,
    "initLeafPage": 3,
    "initSpendingCard": 3,
    "openDefiEscrow": 17,
    "settleDefiEscrow": 18,
    "cardPay": 3,
    "adminControl": 2,
    "cardReclaim": 3,
    "cardSwap": 10,
    "startResumableSpend": 7,
    "finishResumableSpend": 9,
    "closeProofState": 2,
    "pinCheckpoint": 3,
}


def murmur3_32(data: bytes, seed: int = 0) -> int:
    c1, c2 = 0xCC9E2D51, 0x1B873593
    h1 = seed & 0xFFFFFFFF
    nblocks = len(data) // 4
    for i in range(nblocks):
        k1 = struct.unpack_from("<I", data, i * 4)[0]
        k1 = (k1 * c1) & 0xFFFFFFFF
        k1 = ((k1 << 15) | (k1 >> 17)) & 0xFFFFFFFF
        k1 = (k1 * c2) & 0xFFFFFFFF
        h1 ^= k1
        h1 = ((h1 << 13) | (h1 >> 19)) & 0xFFFFFFFF
        h1 = (h1 * 5 + 0xE6546B64) & 0xFFFFFFFF
    tail = data[nblocks * 4 :]
    k1 = 0
    if len(tail) == 3:
        k1 ^= tail[2] << 16
    if len(tail) >= 2:
        k1 ^= tail[1] << 8
    if len(tail) >= 1:
        k1 ^= tail[0]
        k1 = (k1 * c1) & 0xFFFFFFFF
        k1 = ((k1 << 15) | (k1 >> 17)) & 0xFFFFFFFF
        k1 = (k1 * c2) & 0xFFFFFFFF
        h1 ^= k1
    h1 ^= len(data)
    h1 ^= h1 >> 16
    h1 = (h1 * 0x85EBCA6B) & 0xFFFFFFFF
    h1 ^= h1 >> 13
    h1 = (h1 * 0xC2B2AE35) & 0xFFFFFFFF
    h1 ^= h1 >> 16
    return h1


def scan_sbpf_syscall_hashes(raw: bytes) -> dict[int, int]:
    """Scan executable PT_LOAD segments of an ELF64 sBPFv3 binary for `call imm` (0x85) syscall hashes."""
    counts: dict[int, int] = {}
    if len(raw) < 64 or raw[:6] != b"\x7fELF\x02\x01":
        return counts
    e_phoff = struct.unpack_from("<Q", raw, 32)[0]
    e_phentsize = struct.unpack_from("<H", raw, 54)[0]
    e_phnum = struct.unpack_from("<H", raw, 56)[0]
    for i in range(e_phnum):
        off = e_phoff + i * e_phentsize
        if off + 56 > len(raw):
            break
        p_type, p_flags, p_offset, _p_vaddr, _p_paddr, p_filesz = struct.unpack_from("<IIQQQQ", raw, off)
        # PT_LOAD (1) with PF_X (1)
        if p_type == 1 and (p_flags & 1) != 0:
            seg = raw[p_offset : p_offset + p_filesz]
            for pos in range(0, len(seg) - 7, 8):
                if seg[pos] == 0x85 and seg[pos + 1] == 0x00 and seg[pos + 2] == 0x00 and seg[pos + 3] == 0x00:
                    imm = struct.unpack_from("<I", seg, pos + 4)[0]
                    counts[imm] = counts.get(imm, 0) + 1
    return counts


def sha256_file(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


def load_generator():
    spec = importlib.util.spec_from_file_location("generate_idl", ROOT / "idl" / "generate-idl.py")
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def ts_object(src: str, name: str, value: str) -> list[tuple[str, str]]:
    """The `key: value` pairs of `export const <name> = { ... }`; empty when the object is missing."""
    m = re.search(rf"export const {name}\s*=\s*\{{([^}}]+)\}}", src, re.S)
    return re.findall(rf"([A-Za-z0-9_]+)\s*:\s*{value}", m.group(1)) if m else []


def check_idl_parity(gen) -> list[str]:
    errs: list[str] = []
    canonical_pid, ixs, ecodes, seeds, magics, rust_jup_dexes, consts = gen.parse_core_ssot()
    if len(ixs) != 22:
        errs.append(f"Expected 22 instructions (0x01..=0x16), found {len(ixs)}")
    for idx, (name, tag) in enumerate(ixs, start=1):
        if tag != idx:
            errs.append(f"Instruction tag non-contiguous: {name} = 0x{tag:02x} != 0x{idx:02x}")

    codama_obj = gen.build_codama(canonical_pid, ixs, ecodes, seeds, magics, consts)
    anchor_obj = gen.build_anchor(canonical_pid, ixs, ecodes, magics, consts)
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

    for acc_t in anchor_obj["types"]:
        body_len = acc_t["type"]["fields"][0]["type"]["array"][1]
        codama_acc = next(a for a in codama_obj["program"]["accounts"] if a["name"].lower() == acc_t["name"].lower())
        if body_len != codama_acc["size"] - 8:
            errs.append(f"Anchor account {acc_t['name']} body is {body_len} B, not its size less the 8 B discriminator ({codama_acc['size'] - 8})")

    cs_ix = next(i for i in anchor_obj["instructions"] if i["name"] == "cardSwap")
    cs_arg_names = [a["name"] for a in cs_ix["args"]]
    if cs_arg_names != ["flags", "leafIdx", "maxIn", "minOut", "expirySlot", "routerIxLen", "proof", "routerIxData"]:
        errs.append(f"CardSwap IDL arg order drifted: {cs_arg_names}")
    cs_codama = next(i for i in codama_obj["program"]["instructions"] if i["name"] == "cardSwap")
    for label, doc_list in (("Anchor", cs_ix["docs"]), ("Codama", cs_codama["docs"])):
        doc_str = " ".join(doc_list)
        for token in ("CARD_FLAG_RE_SHIELD=0x04", "n_router:u8", "defi_nonce:[u8;12]", "dstAssetVault(W)"):
            if token not in doc_str:
                errs.append(f"{label} IDL cardSwap missing re-shield trailer specification ({token})")

    for ix in anchor_obj["instructions"]:
        min_req = MIN_PROGRAM_ACCOUNTS.get(ix["name"])
        if min_req is None:
            errs.append(f"Missing MIN_PROGRAM_ACCOUNTS entry for IDL instruction {ix['name']}")
        elif len(ix["accounts"]) < min_req:
            errs.append(
                f"IDL instruction {ix['name']} declares {len(ix['accounts'])} accounts, "
                f"below on-chain program minimum {min_req}"
            )
    # Variant-specific checks for 0x07 / 0x08 (legacy 10 B / 4-acc init + versioned 11 B / 3-acc mode=1 catch-up) & PoolConfig[176..256]
    for ix_name, chain_field in (("initCiphertextPage", "ct_chain_head"), ("initCompactMemoPage", "memo_chain_head")):
        a_ix = next(i for i in anchor_obj["instructions"] if i["name"] == ix_name)
        c_ix = next(i for i in codama_obj["program"]["instructions"] if i["name"] == ix_name)
        if len(a_ix["accounts"]) != 4 or [a["name"] for a in a_ix["args"]] != ["epoch", "pageId", "bump"]:
            errs.append(f"Legacy 10 B / 4-account schema drifted for {ix_name}")
        for label, doc_list in (("Anchor", a_ix["docs"]), ("Codama", c_ix["docs"])):
            doc_str = " ".join(doc_list)
            if "mode:u8=1" not in doc_str or chain_field not in doc_str:
                errs.append(f"{label} IDL {ix_name} missing 11 B mode=1 catch-up documentation ({chain_field})")
    for label, doc_list in (
        ("Anchor", next(t["docs"] for t in anchor_obj["types"] if t["name"] == "PoolConfig")),
        ("Codama", next(a["docs"] for a in codama_obj["program"]["accounts"] if a["name"] == "poolConfig")),
    ):
        doc_str = " ".join(doc_list)
        for field in ("memo_chain_head", "ct_chain_head", "auth_memo_count", "auth_ct_count", "auth_version"):
            if field not in doc_str:
                errs.append(f"{label} IDL PoolConfig missing rolling history field {field}")

    card_pda_node = next(p for p in codama_obj["program"]["pdas"] if p["name"] == "card")
    card_var_seeds = [s["name"] for s in card_pda_node["seeds"] if s.get("kind") == "variablePdaSeedNode"]
    if card_var_seeds != ["cardId", "configHash"]:
        errs.append(f"Codama PDA card variable seeds drifted: {card_var_seeds}")

    ts_src = TS_CONSTANTS.read_text(encoding="utf-8")
    ts_errs = [(n, int(c)) for n, c in ts_object(ts_src, "AUDREN_ERROR", r"(\d+)")]
    if ts_errs != ecodes:
        errs.append(f"TypeScript AUDREN_ERROR drifted from Rust AudrenError: ts={ts_errs} != rust={ecodes}")
    for label, prefix, rust in (("SEEDS", "SEED_", seeds), ("MAGIC", "MAGIC_", magics)):
        ts_map = {prefix + n: v for n, v in ts_object(ts_src, label, r'"([^"]+)"')}
        if ts_map != rust:
            errs.append(f"TypeScript {label} drifted from Rust: {dict(set(ts_map.items()) ^ set(rust.items()))}")
    m_pid = re.search(r'export const DEFAULT_PROGRAM_ID\s*=\s*"([^"]+)"', ts_src)
    if not m_pid or m_pid.group(1) != canonical_pid:
        errs.append(f"TypeScript DEFAULT_PROGRAM_ID drifted from Rust: ts={m_pid.group(1) if m_pid else None} != rust={canonical_pid}")
    m_jup = re.search(r"export const JUPITER_CPI_EXCLUDED_DEXES\s*=\s*\[([^\]]+)\]", ts_src, re.S)
    ts_jup_dexes = re.findall(r'"([^"]+)"', m_jup.group(1)) if m_jup else []
    if ts_jup_dexes != rust_jup_dexes:
        errs.append(f"JUPITER_CPI_EXCLUDED_DEXES drifted: ts={ts_jup_dexes} != rust={rust_jup_dexes}")
    ts_consts = gen.parse_int_consts(ts_src, r"export const ([A-Z0-9_]+)\s*(?::[^=;]+)?=\s*([^;]+);")
    if "PROTOCOL_VERSION" not in ts_consts:
        errs.append("Missing PROTOCOL_VERSION in packages/sdk/src/constants.ts")
    for name in sorted(ts_consts.keys() & consts.keys()):
        if ts_consts[name] is None or ts_consts[name] != consts[name]:
            errs.append(f"TypeScript {name} = {ts_consts[name]} but Rust {name} = {consts[name]} (None: not an expression this check can evaluate)")

    # Rust-vs-TS CU limit parity for key hardened maintenance & directory instructions
    ts_cu = {k: int(v.replace("_", "")) for k, v in ts_object(ts_src, "CU_LIMITS", r"([0-9_]+)")}
    for rust_name, ts_name in (
        ("CU_LIMIT_REGISTER_STEALTH_DIR", "REGISTER_STEALTH_DIR"),
        ("CU_LIMIT_HISTORY_CATCH_UP", "HISTORY_CATCH_UP"),
        ("CU_LIMIT_CARD_SWAP_BASE", "CARD_SWAP_BASE"),
        ("CU_LIMIT_CARD_SWAP_RESHLD", "CARD_SWAP_RESHLD"),
    ):
        r_val = consts.get(rust_name)
        t_val = ts_cu.get(ts_name)
        if r_val is None or t_val is None or r_val != t_val:
            errs.append(f"CU limit drift: Rust {rust_name}={r_val} != TS CU_LIMITS.{ts_name}={t_val}")

    if canonical_pid not in (ROOT / "apps" / "web" / "lib" / "protocol.ts").read_text(encoding="utf-8"):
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
        text = p.read_text(encoding="utf-8")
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
        for sym in FORBIDDEN_BINARY_SYMBOLS:
            if sym in raw:
                errs.append(f"Forbidden EC pairing/SNARK symbol {sym!r} in binary {bin_path.relative_to(ROOT)}")

    for d in [ROOT / "packages" / "sdk", ROOT / "apps" / "web", ROOT / "crates"]:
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
        if len(set(digests.values())) != 1:
            detail = ", ".join(f"{p.relative_to(ROOT)}={h[:12]}" for p, h in digests.items())
            errs.append(f"audren_prover.wasm mirrors differ: {detail}")
        else:
            actual_sha = next(iter(digests.values()))
            actual_bytes = wasm_paths[0].stat().st_size
            ts_src = TS_CONSTANTS.read_text(encoding="utf-8")
            m_sha = re.search(r'CANONICAL_WASM_SHA256\s*=\s*"([0-9a-f]{64})"', ts_src)
            m_len = re.search(r"CANONICAL_WASM_BYTES\s*=\s*([0-9_]+)", ts_src)
            if not m_sha or m_sha.group(1) != actual_sha:
                errs.append(f"packages/sdk/src/constants.ts CANONICAL_WASM_SHA256 mismatch: pinned={m_sha.group(1) if m_sha else None} != actual={actual_sha}")
            if not m_len or int(m_len.group(1).replace("_", "")) != actual_bytes:
                errs.append(f"packages/sdk/src/constants.ts CANONICAL_WASM_BYTES mismatch: pinned={m_len.group(1) if m_len else None} != actual={actual_bytes}")
            pw = ROOT / "apps" / "web" / "public" / "wasm" / "prover-worker.js"
            pw_txt = pw.read_text(encoding="utf-8")
            if actual_sha not in pw_txt:
                errs.append(f"apps/web/public/wasm/prover-worker.js does not pin actual WASM SHA-256 {actual_sha}")
            m_pw_bytes = re.search(r"EXPECTED_BYTES\s*=\s*([0-9_]+)", pw_txt)
            if not m_pw_bytes or int(m_pw_bytes.group(1).replace("_", "")) != actual_bytes:
                errs.append(f"apps/web/public/wasm/prover-worker.js EXPECTED_BYTES mismatch: != {actual_bytes}")
            if f"?v={actual_sha[:8]}" not in pw_txt:
                errs.append(f"apps/web/public/wasm/prover-worker.js DEFAULT_WASM_URL missing ?v={actual_sha[:8]}")
            proto_txt = (ROOT / "apps" / "web" / "lib" / "protocol.ts").read_text(encoding="utf-8")
            m_proto_sha = re.search(r'wasmSha256:\s*"([0-9a-f]{64})"', proto_txt)
            m_proto_bytes = re.search(r"wasmBytes:\s*([0-9_]+)", proto_txt)
            if not m_proto_sha or m_proto_sha.group(1) != actual_sha:
                errs.append(f"apps/web/lib/protocol.ts wasmSha256 mismatch: != {actual_sha}")
            if not m_proto_bytes or int(m_proto_bytes.group(1).replace("_", "")) != actual_bytes:
                errs.append(f"apps/web/lib/protocol.ts wasmBytes mismatch: != {actual_bytes}")
            formatted_bytes = f"{actual_bytes:,}"
            for llm_rel in ("apps/web/public/llms.txt", "apps/web/public/llms-full.txt"):
                llm_txt = (ROOT / llm_rel).read_text(encoding="utf-8")
                if actual_sha not in llm_txt or formatted_bytes not in llm_txt:
                    errs.append(f"{llm_rel} missing actual WASM size ({formatted_bytes}) or SHA-256 ({actual_sha})")

    # DECS soundness documentation consistency check (Item 1)
    decs_doc_files = [
        ROOT / "crates" / "audren-stark-core" / "src" / "smallwood.rs",
        ROOT / "crates" / "audren-stark-core" / "src" / "gkr.rs",
        ROOT / "docs" / "ARCHITECTURE.md",
        ROOT / "docs" / "CRYPTOGRAPHIC_RESPONSE.md",
        ROOT / "apps" / "web" / "lib" / "protocol.ts",
        ROOT / "apps" / "web" / "public" / "llms-full.txt",
    ]
    for p in decs_doc_files:
        txt = p.read_text(encoding="utf-8")
        if "136.99" in txt or "EVERY interactive & batching event is >= 128.10" in txt:
            errs.append(f"Stale DECS soundness claim found in {p.relative_to(ROOT)}")
        for req_num in ("133.60", "127.47", "125.99", "126.07"):
            if req_num not in txt:
                errs.append(f"Missing updated DECS soundness figure {req_num} in {p.relative_to(ROOT)}")

    root_toml = (ROOT / "Cargo.toml").read_text(encoding="utf-8")
    m = re.search(r'version\s*=\s*"([^"]+)"', root_toml)
    if not m or m.group(1) != EXPECTED_VERSION:
        errs.append(f"Root Cargo.toml version != {EXPECTED_VERSION}")

    prog_toml = (ROOT / "program" / "Cargo.toml").read_text(encoding="utf-8")
    m2 = re.search(r'version\s*=\s*"([^"]+)"', prog_toml)
    if not m2 or m2.group(1) != EXPECTED_VERSION:
        errs.append(f"program/Cargo.toml version != {EXPECTED_VERSION}")

    # A lock file that names an old version is rewritten by the next build, which then no longer runs on a clean checkout.
    for lock in [ROOT / "Cargo.lock", ROOT / "program" / "Cargo.lock", *sorted((ROOT / "tests").glob("*/Cargo.lock"))]:
        for name, version in re.findall(r'name = "(audren(?!-mock)[a-z-]*)"\nversion = "([^"]+)"', lock.read_text(encoding="utf-8")):
            if version != EXPECTED_VERSION:
                errs.append(f"{lock.relative_to(ROOT)} names {name} {version}, expected {EXPECTED_VERSION}")

    sdk_version = json.loads((ROOT / "packages" / "sdk" / "package.json").read_text(encoding="utf-8")).get("version")
    if not str(sdk_version).startswith("1."):
        errs.append(f"packages/sdk/package.json version {sdk_version} must be 1.x")
    else:
        sdk_doc_files = [
            ROOT / "README.md",
            ROOT / "AGENTS.md",
            ROOT / "docs" / "INTEGRATION_GUIDE.md",
            ROOT / "docs" / "WIRE_STABILITY.md",
            ROOT / "docs" / "DEPLOYMENTS.md",
            ROOT / "packages" / "sdk" / "AGENTS.md",
            ROOT / "packages" / "sdk" / "README.md",
            ROOT / "apps" / "web" / "lib" / "protocol.ts",
            ROOT / "apps" / "web" / "public" / "llms.txt",
            ROOT / "apps" / "web" / "public" / "llms-full.txt",
        ]
        for dp in sdk_doc_files:
            if not dp.exists():
                continue
            dtxt = dp.read_text(encoding="utf-8")
            for m_sdk in re.finditer(r"@audren-xyz/sdk@(\d+\.\d+\.\d+)", dtxt):
                if m_sdk.group(1) != sdk_version:
                    errs.append(f"Stale @audren-xyz/sdk@{m_sdk.group(1)} in {dp.relative_to(ROOT)} (expected {sdk_version})")
            if dp == ROOT / "apps" / "web" / "lib" / "protocol.ts":
                m_pub = re.search(r'publishedSdkVersion:\s*"([^"]+)"', dtxt)
                if not m_pub or m_pub.group(1) != sdk_version:
                    errs.append(f"apps/web/lib/protocol.ts publishedSdkVersion != {sdk_version}")
            if dp == ROOT / "packages" / "sdk" / "README.md":
                m_hdr = re.search(r"`v(\d+\.\d+\.\d+)`", dtxt.splitlines()[0] if dtxt else "")
                if not m_hdr or m_hdr.group(1) != sdk_version:
                    errs.append(f"packages/sdk/README.md header version != {sdk_version}")
    web_version = json.loads((ROOT / "apps" / "web" / "package.json").read_text(encoding="utf-8")).get("version")
    if web_version != EXPECTED_VERSION:
        errs.append(f"apps/web/package.json version {web_version} != {EXPECTED_VERSION}")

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
        "APEX-1B",
        "APX9",
        "apx9",
        "APX8",
        "APX7",
        "v8.3",
        "apex-v9",
        "Audren v9",
        "LMS_H10",
        "LmsIndexReplayed",
        "AUD3",
        "audren_pq1_",
        "AUDQ",
        "pending-verifiable-release",
        "16-shard",
        "16 sharded",
        "One of 16 shards",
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
        else:
            if re.search(r"(?<![A-Za-z0-9_])v9(?![A-Za-z0-9_])", txt):
                errs.append(f"Forbidden legacy branding token 'v9' in {p.relative_to(ROOT)}")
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
    for sym in FORBIDDEN_BINARY_SYMBOLS:
        if sym in raw:
            errs.append(f"Forbidden EC pairing/SNARK symbol {sym!r} in binary {bin_path}")
    syscall_counts = scan_sbpf_syscall_hashes(raw)
    self_test_hash = murmur3_32(REQUIRED_SBPF_SELF_TEST_SYSCALL.encode("ascii"))
    if syscall_counts.get(self_test_hash, 0) == 0:
        errs.append(
            f"ELF {bin_path} syscall scanner self-test failed: expected >0 calls to "
            f"{REQUIRED_SBPF_SELF_TEST_SYSCALL} (0x{self_test_hash:08x})"
        )
    for sc_name in FORBIDDEN_SBPF_SYSCALLS:
        sc_hash = murmur3_32(sc_name.encode("ascii"))
        hits = syscall_counts.get(sc_hash, 0)
        if hits > 0:
            errs.append(
                f"Forbidden sBPFv3 curve/pairing/poseidon syscall {sc_name} "
                f"(0x{sc_hash:08x}) called {hits}x in {bin_path}"
            )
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
        ROOT / ".github" / "workflows" / "verifier-assurance.yml",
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
