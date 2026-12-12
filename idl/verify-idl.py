#!/usr/bin/env python3
"""Full-repository zero-drift & BLS12-381 artifact verifier for Audren v2.

Verifies byte-for-byte parity across:
  1. Published Codama & Anchor IDLs (`idl/` and `packages/sdk/`)
  2. Rust protocol crates (`crates/audren-core/`, `crates/audren-cpi/`, `crates/audren-circuits/`,
     `program/`, `tests/mock-router/`, `tests/mock-hook/`, `tests/mock-cpi-caller/`,
     `crates/client/`, `crates/audren-ffi/`)
  3. Canonical Program Metadata (`idl/security.json`) & embedded `.security.txt`
  4. Unified release version (`2.0.0`) across all Rust, TypeScript & Kotlin manifests
  5. Verified Build toolchain & Docker image pins (`scripts/build-sbf.py`, `scripts/upgrade-program.sh`)
  6. Cross-layer SDK and Web UI constants (`JUPITER_CPI_EXCLUDED_DEXES`, PDAs, flags, tags, `protocol.ts`)
  7. Frozen BLS12-381 ceremony artifacts (`audren_joinsplit.pk`, `audren_joinsplit.upk`, `audren_circuits.wasm`,
     `program/src/vk_generated.rs` with `VK_IS_CEREMONY_FROZEN = true`, `packages/sdk/src/vk-constants.ts`, `ceremony/transcript.json`)
  8. 4-language SDK unity (`crates/client`, `packages/sdk`, `packages/swift`, `packages/kotlin`,
     synced UniFFI exports, `<REDACTED>` FFI types, `spec/test-vectors.json` v2)
  9. Documentation links, deployment register parity, brand assets, `llms*.txt`, and Post-Quantum Security Guide
 10. Artifact-Level BLS12-381 Supply-Chain & Binary Gate (manifests, lockfiles, WASM, ELF, and source code)
"""

from __future__ import annotations

import argparse
import ast
from datetime import date
import hashlib
import importlib.util
import json
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "idl"))


def require(cond: bool, msg: str) -> None:
    """Unconditional release-gate check that cannot be disabled by `python3 -O`."""
    if not cond:
        sys.exit(msg)

spec = importlib.util.spec_from_file_location("gen_idl", ROOT / "idl" / "generate-idl.py")
gen = importlib.util.module_from_spec(spec)
if not (spec and spec.loader):
    sys.exit('verify-idl invariant failed: spec and spec.loader')
spec.loader.exec_module(gen)

CANONICAL_PROGRAM_ID = "AUDRBK6kVkQoEGm3EB7swd34SUPqrHZeNEkB5vZWVSv3"
CANONICAL_PROGRAM_DATA = "Gj4hW4KuMTNR9YTPmixRPsNcMNwRvYTXdksxLgoGRiVM"
CANONICAL_POOL0_PDA = "haGLF1kLnLNZ2Km2GMVDWvqAgJUf8r36aKxMiiPegPH"
CANONICAL_IDL_PDA = "5QoLwK1C3NpUXjsHEV14RsQE65MaaiT9WxGvoTyxBPsn"
CANONICAL_SECURITY_PDA = "GU7K3e7p8zUHoKQuQ1fidi9atxQc3UN1e3Q1Xomzs2Lj"
CANONICAL_OTTER_VERIFY_PDA = "FUQpuou8R4iDA5iMVTZiCB6X8uMdWdhSXxgo85Viv4Qt"

RADICAL_HONESTY_SENTENCE = (
    "Hash-based note ownership, hybrid post-quantum confidentiality "
    "for supported recipient memos, and classical BLS12-381 spend soundness."
)


def fixed_type_size(t: dict, defined: dict) -> int | None:
    k = t["kind"]
    if k == "numberTypeNode":
        return {"u8": 1, "i8": 1, "u16": 2, "i16": 2, "u32": 4, "i32": 4, "u64": 8, "i64": 8}[t["format"]]
    if k == "booleanTypeNode":
        return 1
    if k == "publicKeyTypeNode":
        return 32
    if k == "fixedSizeTypeNode":
        return t["size"]
    if k == "arrayTypeNode":
        item_sz = fixed_type_size(t["item"], defined)
        return None if item_sz is None else item_sz * t["count"]["value"]
    if k == "definedTypeLinkNode":
        dt = defined[t["name"]]["type"]
        if dt["kind"] == "enumTypeNode":
            return fixed_type_size(dt["size"], defined)
        return sum(fixed_type_size(f["type"], defined) for f in dt["fields"])
    if k == "bytesTypeNode":
        return None
    raise ValueError(f"Unknown type kind: {k}")


def parse_ts_string_array(text: str, symbol: str) -> list[str]:
    m = re.search(rf"{symbol}[^=]*=\s*&?\[([^\]]+)\]", text, re.S)
    if not (m):
        sys.exit(f"Missing {symbol} array")
    return re.findall(r"['\"]([^'\"]+)['\"]", m.group(1))


def parse_ts_const_str(text: str, key: str) -> str:
    m = re.search(rf"\b{key}:\s*['\"]([^'\"]+)['\"]", text)
    if not (m):
        sys.exit(f"Missing string property '{key}' in apps/web/lib/protocol.ts")
    return m.group(1)


def eval_int_expr(expr: str, known: dict[str, int] | None = None) -> int:
    expr = expr.split("//", 1)[0].strip()
    expr = re.sub(r"\b(\d[\d_]*)n\b", r"\1", expr)
    node = ast.parse(expr, mode="eval").body

    def _eval(n: ast.AST) -> int:
        if isinstance(n, ast.Constant) and isinstance(n.value, int):
            return int(n.value)
        if isinstance(n, ast.Name) and known and n.id in known:
            return known[n.id]
        if isinstance(n, ast.UnaryOp) and isinstance(n.op, ast.USub):
            return -_eval(n.operand)
        if isinstance(n, ast.BinOp):
            lhs, rhs = _eval(n.left), _eval(n.right)
            if isinstance(n.op, ast.Add):
                return lhs + rhs
            if isinstance(n.op, ast.Sub):
                return lhs - rhs
            if isinstance(n.op, ast.Mult):
                return lhs * rhs
            if isinstance(n.op, ast.LShift):
                return lhs << rhs
            if isinstance(n.op, ast.RShift):
                return lhs >> rhs
            if isinstance(n.op, ast.BitOr):
                return lhs | rhs
            if isinstance(n.op, ast.BitAnd):
                return lhs & rhs
        raise ValueError(f"Unsupported integer constant expression: {expr!r}")

    return _eval(node)


def parse_u8_hex(raw: str) -> str:
    nums = [int(x.removesuffix("u8"), 0) for x in re.findall(r"\b(?:0x[0-9a-fA-F]+|\d+)(?:u8)?\b", raw)]
    return bytes(nums).hex()


def main() -> None:
    parser = argparse.ArgumentParser(description="Audren v2 zero-drift & BLS12-381 artifact verifier")
    parser.add_argument(
        "--require-elf",
        action="append",
        default=[],
        help="Require scanning one or more compiled sBPFv3 ELF paths (fails if missing, not an sBPFv3 ELF, BN254-tainted, or test-vk-rotation).",
    )
    parser.add_argument(
        "--skip-elf-check",
        action="store_true",
        help="Skip scanning existing default target/deploy/*.so artifacts (used before Docker replaces a prior release ELF).",
    )
    cli_args = parser.parse_args()

    core = gen.parse_core_constants()
    expected_codama = gen.build_audren_codama(core)
    expected_anchor = gen.build_audren_anchor(core, expected_codama)
    expected_mock = gen.build_mock_router_codama()

    # 1. Exact UTF-8 byte-for-byte freshness check for all generated IDLs (rejects CRLF / whitespace drift)
    checks = [
        (ROOT / "idl" / "audren.codama.json", expected_codama),
        (ROOT / "idl" / "audren.anchor.json", expected_anchor),
        (ROOT / "idl" / "audren-mock-router.codama.json", expected_mock),
        (ROOT / "packages" / "sdk" / "idl" / "audren.codama.json", expected_codama),
        (ROOT / "packages" / "sdk" / "idl" / "audren.anchor.json", expected_anchor),
    ]
    for path, exp in checks:
        expected_bytes = (json.dumps(exp, indent=2) + "\n").encode("utf-8")
        if path.read_bytes() != expected_bytes:
            sys.exit(f"Stale or drifted IDL bytes at {path}; run python3 idl/generate-idl.py")

    sdk_ts_expected = (
        "// AUTO-GENERATED by idl/generate-idl.py from crates/audren-core — DO NOT EDIT BY HAND.\n"
        "// Re-run `python3 idl/generate-idl.py && python3 idl/verify-idl.py` after any protocol change.\n\n"
        f"export const AUDREN_CODAMA_IDL = {json.dumps(expected_codama, indent=2)} as const;\n\n"
        f"export const AUDREN_ANCHOR_IDL = {json.dumps(expected_anchor, indent=2)} as const;\n"
    )
    sdk_ts_path = ROOT / "packages" / "sdk" / "src" / "idl.ts"
    if sdk_ts_path.read_bytes() != sdk_ts_expected.encode("utf-8"):
        sys.exit(f"Stale or drifted TS IDL at {sdk_ts_path}; run python3 idl/generate-idl.py")

    prog = expected_codama["program"]
    defined = {dt["name"]: dt for dt in prog["definedTypes"]}

    # 2. Verify all 10 v2 instruction tags 0x10..=0x19 AND wire-offset / arg-order parity
    ix_tags = sorted(ix["discriminators"][0]["constant"]["value"]["number"] for ix in prog["instructions"])
    if not (ix_tags == list(range(0x10, 0x1A))):
        sys.exit(f"Instruction tags must be 0x10..=0x19, got {ix_tags}")
    if not (len(expected_anchor["instructions"]) == 10):
        sys.exit('verify-idl invariant failed: len(expected_anchor["instructions"]) == 10')

    codama_ix_by_name = {ix["name"]: ix for ix in prog["instructions"]}
    anchor_ix_by_name = {ix["name"]: ix for ix in expected_anchor["instructions"]}

    def fixed_arg_offsets(ix_obj: dict) -> tuple[dict[str, int], int]:
        offsets: dict[str, int] = {}
        cursor = 0
        for arg in ix_obj["arguments"]:
            if arg["name"] == "tag":
                continue
            sz = fixed_type_size(arg["type"], defined)
            if sz is None:
                break
            offsets[arg["name"]] = cursor
            cursor += sz
        return offsets, cursor

    # Verify Transact (0x14) header offsets match program/src/lib.rs byte-for-byte
    tx_offsets, tx_fixed_len = fixed_arg_offsets(codama_ix_by_name["transact"])
    if not (tx_offsets == {
        "poolId": 0,
        "vkId": 4,
        "outputMask": 5,
        "assetMode": 6,
        "flags": 7,
        "kemMask": 8,
        "rootRingKind": 9,
        "rootRingIdx": 10,
        "proof192": 11,
        "nf0": 203,
        "nf1": 235,
        "cm0": 267,
        "cm1": 299,
        "cm2": 331,
        "bInner": 363,
        "publicAmountOut": 395,
        "relayerFeeAmount": 403,
    }):
        sys.exit(f"Transact IDL offsets drifted: {tx_offsets}")
    if not (tx_fixed_len == 411):
        sys.exit(f"Transact fixed header length {tx_fixed_len} != 411")
    if not ([a["name"] for a in codama_ix_by_name["transact"]["accounts"]] == [
        "payer", "poolState", "roots", "nullifier0", "nullifier1", "treeState",
        "rentVault", "bundlePage", "siblingPage", "subrootPage", "memoPage", "nfPage",
        "systemProgram",
    ]):
        sys.exit("Transact fixed accounts must stop at systemProgram (public outflow precedes optional kemPage)")

    # Verify Deposit (0x12) header offsets (151 B after tag = 152 B total) & packed fixed accounts
    dep_offsets, dep_fixed_len = fixed_arg_offsets(codama_ix_by_name["deposit"])
    if not (dep_offsets == {"poolId": 0, "flags": 4, "amount": 5, "userPre": 13, "memo106": 45}):
        sys.exit('verify-idl invariant failed: dep_offsets == {"poolId": 0, "flags": 4, "amount": 5, "userPre": 13, "memo106": 45}')
    if not (dep_fixed_len == 151):
        sys.exit('verify-idl invariant failed: dep_fixed_len == 151')
    dep_accs = codama_ix_by_name["deposit"]["accounts"]
    if not ([a["name"] for a in dep_accs] == [
        "depositor", "poolState", "roots", "vaultAuthority", "mint", "sourceAccount", "vaultAta",
        "tokenProgram", "treeState", "rentVault", "bundlePage", "subrootPage", "memoPage", "systemProgram",
    ]):
        sys.exit("Deposit fixed accounts must stop at systemProgram (packed flag-selected tail)")
    if dep_accs[0]["isWritable"] is not True or dep_accs[0]["isSigner"] is not True:
        sys.exit("Deposit depositor must default writable+signer so standard SOL/SPL deposits succeed")
    upd_accs = codama_ix_by_name["updatePool"]["accounts"]
    if upd_accs[0]["isWritable"] is not True or upd_accs[0]["isSigner"] is not True:
        sys.exit("UpdatePool signer must default writable+signer so all 10 governance actions succeed")
    init_roots_docs = " ".join(codama_ix_by_name["initPool"]["accounts"][2].get("docs", []))
    if "always writable" not in init_roots_docs or "ZERO_OUTPUT" in init_roots_docs:
        sys.exit(f"InitPool roots docs must accurately state always writable, got: {init_roots_docs}")
    if "RotateVk (9) = [treeState(r), roots(w)]" not in " ".join(codama_ix_by_name["updatePool"].get("docs", [])):
        sys.exit("UpdatePool RotateVk docs must declare treeState(r) and roots(w)")

    # Verify ExecViaEscrow (0x15) fixed header (622 B after tag = 623 B total) & mandatory input-leg accounts
    ex_offsets, ex_fixed_len = fixed_arg_offsets(codama_ix_by_name["execViaEscrow"])
    if not (ex_offsets["routerIxDataLen"] == 620 and ex_fixed_len == 622):
        sys.exit(f"ExecViaEscrow fixed header mismatch: {ex_offsets}, len={ex_fixed_len}")
    if not ([a["name"] for a in codama_ix_by_name["execViaEscrow"]["accounts"]][-6:] == [
        "inVaultAuthority", "inMint", "inVaultAta", "inEscrowSlot", "inTokenProgram", "inVaultGuard",
    ]):
        sys.exit("ExecViaEscrow IDL missing mandatory 6 input-leg accounts")
    ex_roots_docs = " ".join(codama_ix_by_name["execViaEscrow"]["accounts"][2].get("docs", []))
    if "ZERO_OUTPUT" not in ex_roots_docs or "created" in ex_roots_docs.lower():
        sys.exit(f"ExecViaEscrow roots docs must accurately document conditional ZERO_OUTPUT writability, got: {ex_roots_docs}")

    # Verify Anchor v0.31+ 1-byte Pinocchio instruction discriminators & OpenPage 22 B wire framing
    for a_name, a_ix in anchor_ix_by_name.items():
        if not (isinstance(a_ix.get("discriminator"), list) and len(a_ix["discriminator"]) == 1):
            sys.exit(f"Anchor IDL instruction {a_name} must declare a 1-byte Pinocchio discriminator")
    op_anchor = anchor_ix_by_name["open_page"]
    if op_anchor["discriminator"] != [0x11] or [a["name"] for a in op_anchor["args"]] != [
        "page_kind", "pool_id", "page_seq", "max_payer_deficit",
    ]:
        sys.exit(f"Anchor open_page framing drifted: {op_anchor['discriminator']} / {op_anchor['args']}")

    # Anchor IDL must never emit Borsh u32-prefixed `bytes` for Pinocchio raw unprefixed tails
    for a_name, a_ix in anchor_ix_by_name.items():
        for a_arg in a_ix["args"]:
            if not (a_arg["type"] != "bytes"):
                sys.exit(f"Anchor IDL instruction {a_name}.{a_arg['name']} must not use Borsh `bytes` (adds 4-byte prefix)")
    if not ([a["name"] for a in anchor_ix_by_name["transact"]["args"][:8]] == [
        "pool_id", "vk_id", "output_mask", "asset_mode", "flags", "kem_mask", "root_ring_kind", "root_ring_idx",
    ]):
        sys.exit("Anchor Transact arg order drifted")

    # 3. Verify all 42 error codes 6000..=6041
    codama_errs = [(e["code"], e["name"].lower()) for e in prog["errors"]]
    core_errs = [(code, name.lower()) for name, code in core["errors"]]
    if not (len(core_errs) == 42):
        sys.exit(f"Expected 42 AudrenError codes, got {len(core_errs)}")
    if not (codama_errs == core_errs):
        sys.exit("Codama errors do not match AudrenError")
    anchor_errs = [(e["code"], e["name"].lower()) for e in expected_anchor["errors"]]
    if not (anchor_errs == core_errs):
        sys.exit("Anchor errors do not match AudrenError")

    # 4. Verify every fixed-size account's field sum matches crates/audren-core/src/layout.rs
    expected_sizes = {
        "poolState": core["lengths"]["POOL_STATE_LEN"],
        "rentVault": core["lengths"]["SENTINEL_LEN"],
        "treeState": core["lengths"]["TREE_STATE_LEN"],
        "bundlePage": core["lengths"]["BUNDLE_PAGE_LEN"],
        "siblingPage": core["lengths"]["SIBLING_PAGE_LEN"],
        "subrootPage": core["lengths"]["SUBROOT_PAGE_LEN"],
        "memoPage": core["lengths"]["MEMO_PAGE_LEN"],
        "kemEnvelopePage": core["lengths"]["KEM_PAGE_LEN"],
        "kemKeyRegistry": core["lengths"]["KEM_KEY_REGISTRY_LEN"],
        "nullifierPage": core["lengths"]["NF_PAGE_LEN"],
        "globalRootHistory": core["lengths"]["ROOT_HISTORY_LEN"],
        "poolGuardian": core["lengths"]["GUARDIAN_LEN"],
        "vaultGuard": core["lengths"]["VAULT_GUARD_LEN"],
        "rootCheckpoint": core["lengths"]["ROOT_CHECKPOINT_LEN"],
    }
    actual_account_names = {acc["name"] for acc in prog["accounts"]}
    if not (actual_account_names == set(expected_sizes.keys())):
        sys.exit(f"IDL accounts {actual_account_names} != expected {set(expected_sizes.keys())}")
    for acc in prog["accounts"]:
        name = acc["name"]
        computed = sum(fixed_type_size(f["type"], defined) for f in acc["data"]["fields"])
        if not (computed == expected_sizes[name]):
            sys.exit(f"Account {name} field sum {computed} != layout.rs {expected_sizes[name]}")
        if not (acc["size"] == expected_sizes[name]):
            sys.exit('verify-idl invariant failed: acc["size"] == expected_sizes[name]')

    # 4b. Anchor v0.31+ discriminator(8) + body sum parity
    anchor_type_map = {t["name"]: t["type"] for t in expected_anchor["types"]}

    def anchor_fixed_size(t) -> int:
        if isinstance(t, str):
            if t in ("u8", "i8", "bool"):
                return 1
            if t in ("u16", "i16"):
                return 2
            if t in ("u32", "i32"):
                return 4
            if t in ("u64", "i64"):
                return 8
            if t == "pubkey":
                return 32
            raise ValueError(f"Unsupported Anchor primitive type: {t}")
        if "array" in t:
            inner, count = t["array"]
            return anchor_fixed_size(inner) * int(count)
        if "defined" in t:
            dt = anchor_type_map[t["defined"]["name"]]
            if dt["kind"] == "enum":
                return 1
            return sum(anchor_fixed_size(f["type"]) for f in dt["fields"])
        raise ValueError(f"Unsupported Anchor compound type: {t}")

    for a_acc in expected_anchor["accounts"]:
        a_name = a_acc["name"]
        disc_len = len(a_acc["discriminator"])
        if not (disc_len == 8):
            sys.exit(f"Anchor account {a_name} discriminator len {disc_len} != 8")
        a_struct = anchor_type_map[a_name]
        if not ("magic" not in [f["name"] for f in a_struct["fields"]]):
            sys.exit('verify-idl invariant failed: "magic" not in [f["name"] for f in a_struct["fields"]]')
        body_len = sum(anchor_fixed_size(f["type"]) for f in a_struct["fields"])
        codama_name = a_name[0].lower() + a_name[1:]
        if not (disc_len + body_len == expected_sizes[codama_name]):
            sys.exit(f"Anchor account {a_name} size {disc_len}+{body_len} != layout.rs {expected_sizes[codama_name]}")

    # 5. Verify all 18 `audren_pq1_*` PDA constant seeds match crates/audren-core/src/lib.rs
    pda_prefixes = {p["seeds"][0]["value"]["data"] for p in prog["pdas"]}
    core_seeds = set(core["seeds"].values())
    if not (pda_prefixes == core_seeds):
        sys.exit(f"PDA seeds mismatch: {pda_prefixes ^ core_seeds}")
    if not (len(pda_prefixes) == 18):
        sys.exit(f"Expected 18 PDA seeds, found {len(pda_prefixes)}")
    if not (all(s.startswith("audren_pq1_") for s in core_seeds)):
        sys.exit(f"All v2 seeds must start with audren_pq1_: {core_seeds}")

    # 6. Verify canonical Program Metadata security.json and version alignment
    prog_version = gen.PROGRAM_VERSION
    sec_path = ROOT / "idl" / "security.json"
    sec = json.loads(sec_path.read_text(encoding="utf-8"))
    for required_key in ("name", "project_url", "contacts", "policy", "source_code", "version", "source_release"):
        if not (sec.get(required_key)):
            sys.exit(f"Missing required security.json key: {required_key}")
    if not ("email:security@audren.xyz" in sec["contacts"]):
        sys.exit("security.json missing email:security@audren.xyz")
    if not (sec["version"] == prog_version):
        sys.exit(f"security.json version {sec['version']} != {prog_version}")
    if not (sec["source_release"] == f"v{prog_version}"):
        sys.exit(f"security.json source_release != v{prog_version}")
    if not (RADICAL_HONESTY_SENTENCE in sec.get("description", "")):
        sys.exit("security.json must include the canonical cryptographic posture sentence")
    for forbidden_meta in ("Zero BN254", "legacy v1"):
        if forbidden_meta.lower() in sec.get("description", "").lower():
            sys.exit(f"security.json must not contain historical phrasing `{forbidden_meta}`")

    # 7. Verify unified release version parity across all Rust, TypeScript & Kotlin manifests
    root_ws_ver = gen.read_toml_value(ROOT / "Cargo.toml", "workspace.package", "version")
    if not (root_ws_ver == prog_version):
        sys.exit(f"Cargo.toml [workspace.package].version {root_ws_ver} != {prog_version}")
    for rel_manifest in (
        "crates/audren-core/Cargo.toml",
        "crates/audren-cpi/Cargo.toml",
        "crates/audren-circuits/Cargo.toml",
        "crates/client/Cargo.toml",
        "crates/audren-ffi/Cargo.toml",
        "tests/mock-router/Cargo.toml",
        "tests/mock-hook/Cargo.toml",
        "tests/mock-cpi-caller/Cargo.toml",
    ):
        txt = (ROOT / rel_manifest).read_text(encoding="utf-8")
        if "version.workspace = true" in txt:
            continue
        ver = gen.read_cargo_version(ROOT / rel_manifest)
        if not (ver == prog_version):
            sys.exit(f"{rel_manifest} version {ver} != {prog_version}")
    sdk_pkg = json.loads((ROOT / "packages" / "sdk" / "package.json").read_text(encoding="utf-8"))
    sdk_parts = tuple(int(x) for x in sdk_pkg["version"].split("."))
    prog_parts = tuple(int(x) for x in prog_version.split("."))
    if not (len(sdk_parts) == 3 and sdk_parts[:2] == prog_parts[:2] and sdk_parts[2] >= prog_parts[2]):
        sys.exit(f"packages/sdk/package.json version {sdk_pkg['version']} incompatible with {prog_version}")
    idl_readme = (ROOT / "idl" / "README.md").read_text(encoding="utf-8")
    sdk_ver = sdk_pkg["version"]
    if f"`{sdk_ver}` published `@audren-xyz/sdk`" not in idl_readme:
        sys.exit(f"idl/README.md SDK version drifted from packages/sdk/package.json ({sdk_ver})")
    proto_ts = (ROOT / "apps" / "web" / "lib" / "protocol.ts").read_text(encoding="utf-8")
    gw_ver_m = re.search(r"gatewayCoreVersion:\s*'(\d+\.\d+\.\d+)'", proto_ts)
    if not gw_ver_m:
        sys.exit("apps/web/lib/protocol.ts missing AUDREN.gatewayCoreVersion")
    gw_ver = gw_ver_m.group(1)
    if f"sdkVersion: '{sdk_ver}'" not in proto_ts or f"publishedSdkVersion: '{sdk_ver}'" not in proto_ts:
        sys.exit(f"apps/web/lib/protocol.ts SDK version drifted from {sdk_ver}")
    expected_native_tag = f"sdk-v{sdk_ver}"
    if f"nativeSdkGitTag: '{expected_native_tag}'" not in proto_ts:
        sys.exit(f"apps/web/lib/protocol.ts nativeSdkGitTag drifted from {expected_native_tag}")
    llms_full_txt = (ROOT / "apps" / "web" / "public" / "llms-full.txt").read_text(encoding="utf-8")
    if expected_native_tag not in llms_full_txt:
        sys.exit(f"apps/web/public/llms-full.txt missing native SDK tag {expected_native_tag}")
    layout_tsx = (ROOT / "apps" / "web" / "app" / "layout.tsx").read_text(encoding="utf-8")
    if "version: AUDREN.gatewayCoreVersion" not in layout_tsx:
        sys.exit("apps/web/app/layout.tsx #gateway version must bind to AUDREN.gatewayCoreVersion")
    devs_tsx = (ROOT / "apps" / "web" / "components" / "DevelopersExperience.tsx").read_text(encoding="utf-8")
    if "@audren-xyz/sdk@${AUDREN.publishedSdkVersion}" not in devs_tsx:
        if "@audren-xyz/sdk@{AUDREN.publishedSdkVersion}" not in devs_tsx:
            sys.exit(
                "apps/web/components/DevelopersExperience.tsx must bind @audren-xyz/sdk to AUDREN.publishedSdkVersion"
            )
    if "@audren-xyz/gateway-core@${AUDREN.gatewayCoreVersion}" not in devs_tsx:
        if "@audren-xyz/gateway-core@{AUDREN.gatewayCoreVersion}" not in devs_tsx:
            sys.exit(
                "apps/web/components/DevelopersExperience.tsx must bind @audren-xyz/gateway-core to AUDREN.gatewayCoreVersion"
            )
    for web_src in sorted(
        list((ROOT / "apps" / "web" / "components").glob("*.tsx"))
        + list((ROOT / "apps" / "web" / "app").rglob("*.tsx"))
    ):
        wtxt = web_src.read_text(encoding="utf-8")
        rel_w = web_src.relative_to(ROOT)
        bad_w_sdk = [v for v in re.findall(r"@audren-xyz/sdk@(\d+\.\d+\.\d+)", wtxt) if v != sdk_ver]
        if bad_w_sdk:
            sys.exit(f"{rel_w} has stale @audren-xyz/sdk version(s) {bad_w_sdk} (expected {sdk_ver})")
        bad_w_gw = [
            v
            for v in re.findall(r"@audren-xyz/gateway-(?:core|conformance|screening-publisher|\*)@(\d+\.\d+\.\d+)", wtxt)
            if v != gw_ver
        ]
        if bad_w_gw:
            sys.exit(f"{rel_w} has stale @audren-xyz/gateway-* version(s) {bad_w_gw} (expected {gw_ver})")
    for sdk_doc_rel in (
        "README.md",
        "SECURITY.md",
        "AGENTS.md",
        "docs/CRYPTOGRAPHIC_RESPONSE.md",
        "docs/DEPLOY_YOUR_OWN_RELAY.md",
        "docs/DEPLOYMENTS.md",
        "docs/ENGINEERING_REVIEW.md",
        "packages/sdk/README.md",
        "packages/sdk/AGENTS.md",
        "apps/web/README.md",
        "apps/web/app/developers/page.tsx",
        "apps/web/public/llms.txt",
        "apps/web/public/llms-full.txt",
    ):
        txt = (ROOT / sdk_doc_rel).read_text(encoding="utf-8")
        sdk_hits = re.findall(r"@audren-xyz/sdk@(\d+\.\d+\.\d+)", txt)
        if not sdk_hits:
            sys.exit(f"{sdk_doc_rel} missing @audren-xyz/sdk@{sdk_ver} reference")
        bad_sdk = [v for v in sdk_hits if v != sdk_ver]
        if bad_sdk:
            sys.exit(f"{sdk_doc_rel} has stale @audren-xyz/sdk version(s) {bad_sdk} (expected {sdk_ver})")
    for gw_doc_rel in (
        "README.md",
        "ARCHITECTURE.md",
        "docs/CRYPTOGRAPHIC_RESPONSE.md",
        "docs/DEPLOY_YOUR_OWN_RELAY.md",
        "docs/ENGINEERING_REVIEW.md",
        "apps/web/public/llms.txt",
        "apps/web/public/llms-full.txt",
    ):
        txt = (ROOT / gw_doc_rel).read_text(encoding="utf-8")
        gw_hits = re.findall(r"@audren-xyz/gateway-(?:core|\*)@(\d+\.\d+\.\d+)", txt)
        if not gw_hits:
            sys.exit(f"{gw_doc_rel} missing @audren-xyz/gateway-core@{gw_ver} reference")
        bad_gw = [v for v in gw_hits if v != gw_ver]
        if bad_gw:
            sys.exit(f"{gw_doc_rel} has stale @audren-xyz/gateway-core version(s) {bad_gw} (expected {gw_ver})")
    web_pkg = json.loads((ROOT / "apps" / "web" / "package.json").read_text(encoding="utf-8"))
    if not (web_pkg["version"] == prog_version):
        sys.exit(f"apps/web/package.json version {web_pkg['version']} != {prog_version}")
    kotlin_gradle = (ROOT / "packages" / "kotlin" / "build.gradle.kts").read_text(encoding="utf-8")
    km = re.search(r'^version\s*=\s*"([^"]+)"', kotlin_gradle, re.M)
    if not (km and km.group(1) == prog_version):
        sys.exit(f"packages/kotlin/build.gradle.kts version != {prog_version}")

    # 8. Embedded .security.txt in on-chain programs
    for rel_src in ("program/src/lib.rs", "tests/mock-router/src/lib.rs"):
        src = (ROOT / rel_src).read_text(encoding="utf-8")
        if not ('link_section = ".security.txt"' in src):
            sys.exit(f"{rel_src} missing .security.txt")
        if not ("email:security@audren.xyz" in src):
            sys.exit(f"{rel_src} missing security email")
        if not ('env!("CARGO_PKG_VERSION")' in src):
            sys.exit(f"{rel_src} must bind source_release to CARGO_PKG_VERSION")

    # 9. Verified Build manifest metadata & sBPFv3 toolchain pin parity
    build_sbf = (ROOT / "scripts" / "build-sbf.py").read_text(encoding="utf-8")
    upgrade_sh = (ROOT / "scripts" / "upgrade-program.sh").read_text(encoding="utf-8")
    builder_ver = re.search(r'^BUILDER_VERSION\s*=\s*"([^"]+)"', build_sbf, re.M).group(1)
    tools_ver = re.search(r'^TOOLS_VERSION\s*=\s*"([^"]+)"', build_sbf, re.M).group(1)
    sbf_arch = re.search(r'^ARCH\s*=\s*"([^"]+)"', build_sbf, re.M).group(1)
    for rel_manifest, expected_lib in (
        ("program/Cargo.toml", "audren"),
        ("tests/mock-router/Cargo.toml", "audren_mock_router"),
        ("tests/mock-hook/Cargo.toml", "audren_mock_hook"),
        ("tests/mock-cpi-caller/Cargo.toml", "audren_mock_cpi_caller"),
    ):
        manifest_path = ROOT / rel_manifest
        if not (gen.read_toml_value(manifest_path, "lib", "name") == expected_lib):
            sys.exit('verify-idl invariant failed: gen.read_toml_value(manifest_path, "lib", "name") == expected_lib')
        if not (gen.read_toml_value(manifest_path, "workspace.metadata.cli", "solana") == builder_ver):
            sys.exit('verify-idl invariant failed: gen.read_toml_value(manifest_path, "workspace.metadata.cli", "solana") == builder_ver')
    sh_agave = re.search(r'^AGAVE_VERSION="([^"]+)"', upgrade_sh, re.M).group(1)
    sh_tools = re.search(r'^TOOLS_VERSION="([^"]+)"', upgrade_sh, re.M).group(1)
    sh_arch = re.search(r'^SBF_ARCH="([^"]+)"', upgrade_sh, re.M).group(1)
    sh_img = re.search(r'^VERIFY_BASE_IMAGE="([^"]+)"', upgrade_sh, re.M).group(1)
    if not (sh_agave == builder_ver and sh_tools == tools_ver and sh_arch == sbf_arch):
        sys.exit('verify-idl invariant failed: sh_agave == builder_ver and sh_tools == tools_ver and sh_arch == sbf_arch')
    if not ("@sha256:" in sh_img):
        sys.exit('verify-idl invariant failed: "@sha256:" in sh_img')
    rust_channel = gen.read_toml_value(ROOT / "rust-toolchain.toml", "toolchain", "channel")
    if not (re.search(r'^HOST_VERSION\s*=\s*"([^"]+)"', build_sbf, re.M).group(1) == rust_channel):
        sys.exit('verify-idl invariant failed: re.search(r\'^HOST_VERSION\\s*=\\s*"([^"]+)"\', build_sbf, re.M).group(1) == rust_channel')
    ci_yml = (ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
    ci_rust_all = re.findall(r"toolchain:\s*'([^']+)'", ci_yml)
    if not (ci_rust_all and all(t == rust_channel for t in ci_rust_all)):
        sys.exit('verify-idl invariant failed: ci_rust_all and all(t == rust_channel for t in ci_rust_all)')
    if not (sh_img in ci_yml):
        sys.exit('verify-idl invariant failed: sh_img in ci_yml')
    if not (f"--arch {sbf_arch}" in ci_yml and f"--tools-version {tools_ver}" in ci_yml):
        sys.exit('verify-idl invariant failed: f"--arch {sbf_arch}" in ci_yml and f"--tools-version {tools_ver}" in ci_yml')

    # 10. Cross-layer JUPITER_CPI_EXCLUDED_DEXES parity
    rust_router = (ROOT / "crates" / "client" / "src" / "router.rs").read_text(encoding="utf-8")
    rust_dexes = parse_ts_string_array(rust_router, "JUPITER_CPI_EXCLUDED_DEXES")
    sdk_dexes = parse_ts_string_array((ROOT / "packages" / "sdk" / "src" / "swap.ts").read_text(encoding="utf-8"), "JUPITER_CPI_EXCLUDED_DEXES")
    web_dexes = parse_ts_string_array((ROOT / "apps" / "web" / "worker" / "index.ts").read_text(encoding="utf-8"), "JUPITER_CPI_EXCLUDED_DEXES")
    if not (rust_dexes == sdk_dexes == web_dexes):
        sys.exit(f"JUPITER_CPI_EXCLUDED_DEXES drifted: rust={rust_dexes} sdk={sdk_dexes} web={web_dexes}")

    # 11. SDK constants.ts wire parity with crates/audren-core
    sdk_consts = (ROOT / "packages" / "sdk" / "src" / "constants.ts").read_text(encoding="utf-8")
    if not (f"AUDREN_PROGRAM_ID = '{CANONICAL_PROGRAM_ID}'" in sdk_consts):
        sys.exit('verify-idl invariant failed: f"AUDREN_PROGRAM_ID = \'{CANONICAL_PROGRAM_ID}\'" in sdk_consts')
    for seed_val in core_seeds:
        if not (f"'{seed_val}'" in sdk_consts):
            sys.exit(f"SDK constants.ts missing PDA seed '{seed_val}'")
    for len_key, len_val in core["lengths"].items():
        if len_key in (
            "POOL_STATE_LEN", "SENTINEL_LEN", "GUARDIAN_LEN", "VAULT_GUARD_LEN",
            "ROOT_CHECKPOINT_LEN", "KEM_KEY_REGISTRY_LEN", "TREE_STATE_LEN",
            "BUNDLE_PAGE_LEN", "SIBLING_PAGE_LEN", "SUBROOT_PAGE_LEN",
            "MEMO_PAGE_LEN", "KEM_PAGE_LEN", "NF_PAGE_LEN", "ROOT_HISTORY_LEN",
        ):
            m = re.search(rf"export const {len_key} = ([0-9_]+);", sdk_consts)
            if not (m and int(m.group(1).replace("_", "")) == len_val):
                sys.exit(f"SDK {len_key} drifted")
    for tag_name, tag_val in core["tags"].items():
        m = re.search(rf"export const {tag_name} = (0x[0-9a-fA-F]+|\d+);", sdk_consts)
        if not (m and int(m.group(1), 0) == tag_val):
            sys.exit(f"SDK {tag_name} drifted")
    for magic_name, magic_val in core["magics"].items():
        if not (f"export const {magic_name} = '{magic_val}';" in sdk_consts):
            sys.exit(f"SDK {magic_name} drifted")
    for err_name, err_code in core["errors"]:
        if not (re.search(rf"\b{err_code}:\s*'{err_name}'", sdk_consts)):
            sys.exit(f"SDK AUDREN_ERRORS[{err_code}] missing")

    core_ix_src = (
        (ROOT / "crates" / "audren-core" / "src" / "instruction.rs").read_text(encoding="utf-8")
        + "\n"
        + (ROOT / "crates" / "audren-core" / "src" / "layout.rs").read_text(encoding="utf-8")
        + "\n"
        + (ROOT / "crates" / "audren-core" / "src" / "lib.rs").read_text(encoding="utf-8")
    )
    known_rust: dict[str, int] = {}
    known_ts: dict[str, int] = {}

    def parse_const_val(src: str, sym: str, lang: str) -> int:
        pat = (
            rf"pub const {sym}:\s*(?:u8|u32|u64|usize)\s*=\s*([^;]+);"
            if lang == "rust"
            else rf"export const {sym}\s*=\s*([^;\n]+)"
        )
        m = re.search(pat, src)
        if not (m):
            sys.exit(f"Missing constant {sym} ({lang})")
        known = known_rust if lang == "rust" else known_ts
        val = eval_int_expr(m.group(1), known)
        known[sym] = val
        return val

    for dynamic_sym in sorted(
        set(
            re.findall(
                r"pub const ((?:CU_LIMIT|PL_OFF|GD_OFF|VG_OFF|CP_OFF|KR_OFF|TR_OFF|RT_OFF|TIMELOCK_KIND|UPDATE_POOL|OPEN_PAGE_KIND|DEPOSIT_FLAG|TRANSACT_FLAG|EXEC_FLAG|EXEC_EXT_FLAG|PAUSE)_[A-Z0-9_]+):",
                core_ix_src,
            )
        )
    ):
        if "_PAD" in dynamic_sym:
            continue
        rv = parse_const_val(core_ix_src, dynamic_sym, "rust")
        sv = parse_const_val(sdk_consts, dynamic_sym, "ts")
        if not (rv == sv):
            sys.exit(f"Wire constant {dynamic_sym} drifted: rust={rv}, sdk={sv}")

    for base_sym in (
        "PROTOCOL_VERSION", "FOREST_HEIGHT", "TOTAL_PEAKS", "DIRECT_SCALAR_INPUTS", "TOTAL_PUBLIC_INPUTS",
        "XWING_PK_LEN", "XWING_CT_LEN", "SLOT_RING_LEN", "EPOCH_RING_LEN",
        "DEFAULT_ROOT_EPOCH_INTERVAL", "MAX_ROOT_EPOCH_INTERVAL", "MAX_TIMELOCK_DELAY_SLOTS",
        "GROTH16_PROOF_LEN", "MEMO_NOTES_PER_PAGE", "MEMO_VERSION_V2", "MEMO_CT_LEN", "MEMO_ENTRY_WIRE_LEN",
    ):
        rv = parse_const_val(core_ix_src, base_sym, "rust")
        sv = parse_const_val(sdk_consts, base_sym, "ts")
        if not (rv == sv):
            sys.exit(f"Constant {base_sym} drifted: rust={rv}, sdk={sv}")

    # 12. Frozen BLS12-381 ceremony artifacts (.pk, .upk, .wasm, vk_generated.rs, vk-constants.ts, transcript.json)
    sdk_wasm = ROOT / "packages" / "sdk" / "wasm" / "audren_circuits.wasm"
    web_wasm = ROOT / "apps" / "web" / "public" / "wasm" / "audren_circuits.wasm"
    if not (sdk_wasm.is_file() and web_wasm.is_file()):
        sys.exit('verify-idl invariant failed: sdk_wasm.is_file() and web_wasm.is_file()')
    wasm_bytes = sdk_wasm.read_bytes()
    if not (web_wasm.read_bytes() == wasm_bytes):
        sys.exit("apps/web WASM drifted from packages/sdk WASM")
    wasm_sha256 = hashlib.sha256(wasm_bytes).hexdigest()
    wasm_tag8 = wasm_sha256[:8]
    if not (wasm_sha256 in sdk_consts and parse_const_val(sdk_consts, "CANONICAL_WASM_BYTES", "ts") == len(wasm_bytes)):
        sys.exit('verify-idl invariant failed: wasm_sha256 in sdk_consts and parse_const_val(sdk_consts, "CANONICAL_WASM_BYTES", "ts") == len(wasm_bytes)')

    rust_pk = ROOT / "crates" / "audren-circuits" / "params" / "audren_joinsplit.pk"
    sdk_pk = ROOT / "packages" / "sdk" / "wasm" / "audren_joinsplit.pk"
    web_pk = ROOT / "apps" / "web" / "public" / "wasm" / "audren_joinsplit.pk"
    sdk_upk = ROOT / "packages" / "sdk" / "wasm" / "audren_joinsplit.upk"
    web_upk = ROOT / "apps" / "web" / "public" / "wasm" / "audren_joinsplit.upk"
    for p in (rust_pk, sdk_pk, web_pk, sdk_upk, web_upk):
        if not (p.is_file()):
            sys.exit(f"Missing frozen ceremony artifact: {p.relative_to(ROOT)}")
    pk_bytes = rust_pk.read_bytes()
    upk_bytes = sdk_upk.read_bytes()
    if not (sdk_pk.read_bytes() == pk_bytes and web_pk.read_bytes() == pk_bytes):
        sys.exit('verify-idl invariant failed: sdk_pk.read_bytes() == pk_bytes and web_pk.read_bytes() == pk_bytes')
    if not (web_upk.read_bytes() == upk_bytes):
        sys.exit('verify-idl invariant failed: web_upk.read_bytes() == upk_bytes')
    pk_sha256 = hashlib.sha256(pk_bytes).hexdigest()
    upk_sha256 = hashlib.sha256(upk_bytes).hexdigest()
    upk_tag8 = upk_sha256[:8]

    circuits_lib = (ROOT / "crates" / "audren-circuits" / "src" / "lib.rs").read_text(encoding="utf-8")
    if not (pk_sha256 in circuits_lib and parse_const_val(circuits_lib, "CANONICAL_PK_BYTES", "rust") == len(pk_bytes)):
        sys.exit('verify-idl invariant failed: pk_sha256 in circuits_lib and parse_const_val(circuits_lib, "CANONICAL_PK_BYTES", "rust") == len(pk_bytes)')
    if not (upk_sha256 in circuits_lib and parse_const_val(circuits_lib, "CANONICAL_PK_UNCOMPRESSED_BYTES", "rust") == len(upk_bytes)):
        sys.exit('verify-idl invariant failed: upk_sha256 in circuits_lib and parse_const_val(circuits_lib, "CANONICAL_PK_UNCOMPRESSED_BYTES", "rust") == len(upk_bytes)')
    if not (pk_sha256 in sdk_consts and parse_const_val(sdk_consts, "CANONICAL_PK_BYTES", "ts") == len(pk_bytes)):
        sys.exit('verify-idl invariant failed: pk_sha256 in sdk_consts and parse_const_val(sdk_consts, "CANONICAL_PK_BYTES", "ts") == len(pk_bytes)')
    if not (upk_sha256 in sdk_consts and parse_const_val(sdk_consts, "CANONICAL_UPK_BYTES", "ts") == len(upk_bytes)):
        sys.exit('verify-idl invariant failed: upk_sha256 in sdk_consts and parse_const_val(sdk_consts, "CANONICAL_UPK_BYTES", "ts") == len(upk_bytes)')

    vk_gen_path = ROOT / "program" / "src" / "vk_generated.rs"
    vk_gen_bytes = vk_gen_path.read_bytes()
    vk_gen = vk_gen_bytes.decode("utf-8")
    vk_gen_sha256 = hashlib.sha256(vk_gen_bytes).hexdigest()
    if not ("pub const VK_IS_CEREMONY_FROZEN: bool = true;" in vk_gen):
        sys.exit("program/src/vk_generated.rs must set VK_IS_CEREMONY_FROZEN = true for production builds")
    if not (pk_sha256 in vk_gen):
        sys.exit("vk_generated.rs PK SHA-256 drifted")

    transcript_path = ROOT / "ceremony" / "transcript.json"
    transcript_bytes = transcript_path.read_bytes()
    transcript_sha256 = hashlib.sha256(transcript_bytes).hexdigest()
    expected_transcript_sha256 = "a3c3210fee77c24dcd8c1a02f102b236cddaa792b942d3aadbe7d079f5de0c6c"
    if transcript_sha256 != expected_transcript_sha256:
        sys.exit(
            f"ceremony/transcript.json SHA-256 drifted: got {transcript_sha256}, expected {expected_transcript_sha256}"
        )
    transcript = json.loads(transcript_bytes.decode("utf-8"))
    fa = transcript["final_artifacts"]
    if not (fa["proving_key_sha256"] == pk_sha256 and fa["proving_key_bytes"] == len(pk_bytes)):
        sys.exit('verify-idl invariant failed: fa["proving_key_sha256"] == pk_sha256 and fa["proving_key_bytes"] == len(pk_bytes)')
    if not (fa["proving_key_uncompressed_sha256"] == upk_sha256 and fa["proving_key_uncompressed_bytes"] == len(upk_bytes)):
        sys.exit('verify-idl invariant failed: fa["proving_key_uncompressed_sha256"] == upk_sha256 and fa["proving_key_uncompressed_bytes"] == len(upk_bytes)')
    if not (fa["vk_generated_rs_sha256"] == vk_gen_sha256):
        sys.exit('verify-idl invariant failed: fa["vk_generated_rs_sha256"] == vk_gen_sha256')

    # 12b. Mechanical byte-for-byte BLS12-381 VerifyingKey parity between vk_generated.rs and packages/sdk/src/vk-constants.ts
    ts_vk_src = (ROOT / "packages" / "sdk" / "src" / "vk-constants.ts").read_text(encoding="utf-8")
    for rs_field, ts_const in (
        ("VK_ALPHA_G1_UNCOMPRESSED", "VK_ALPHA_G1_UNCOMPRESSED_HEX"),
        ("VK_BETA_G2_UNCOMPRESSED", "VK_BETA_G2_UNCOMPRESSED_HEX"),
        ("VK_GAMMA_G2_UNCOMPRESSED", "VK_GAMMA_G2_UNCOMPRESSED_HEX"),
        ("VK_DELTA_G2_UNCOMPRESSED", "VK_DELTA_G2_UNCOMPRESSED_HEX"),
        ("VK_IC_0_UNCOMPRESSED", "VK_IC_0_UNCOMPRESSED_HEX"),
    ):
        rm = re.search(rf"{rs_field}:\s*\[u8;\s*\d+\]\s*=\s*\[([^\]]+)\]", vk_gen, re.S)
        tm = re.search(rf"{ts_const}\s*=\s*'([0-9a-f]+)'", ts_vk_src)
        if not (rm and tm and parse_u8_hex(rm.group(1)) == tm.group(1)):
            sys.exit(f"packages/sdk/src/vk-constants.ts {ts_const} drifted from program/src/vk_generated.rs")
    rs_peaks_block = re.search(r"VK_IC_PEAKS_UNCOMPRESSED:\s*\[\[u8;\s*96\];\s*52\]\s*=\s*\[(.*?)\];", vk_gen, re.S)
    if not (rs_peaks_block):
        sys.exit("Missing VK_IC_PEAKS_UNCOMPRESSED in program/src/vk_generated.rs")
    rs_peaks = [parse_u8_hex(x) for x in re.findall(r"\[([^\]]+)\]", rs_peaks_block.group(1))]
    ts_peaks_block = re.search(
        r"VK_IC_PEAKS_UNCOMPRESSED_HEX[^=]*=\s*(?:Object\.freeze\()?\[(.*?)\]\)?;",
        ts_vk_src,
        re.S,
    )
    if not (ts_peaks_block):
        sys.exit("Missing VK_IC_PEAKS_UNCOMPRESSED_HEX in packages/sdk/src/vk-constants.ts")
    ts_peaks = re.findall(r"'([0-9a-f]+)'", ts_peaks_block.group(1))
    if not (len(rs_peaks) == 52 and rs_peaks == ts_peaks):
        sys.exit("VK_IC_PEAKS drifted between vk_generated.rs and vk-constants.ts")

    rs_direct_block = re.search(r"VK_IC_DIRECT_UNCOMPRESSED:\s*\[\[u8;\s*96\];\s*17\]\s*=\s*\[(.*?)\];", vk_gen, re.S)
    if not (rs_direct_block):
        sys.exit("Missing VK_IC_DIRECT_UNCOMPRESSED in program/src/vk_generated.rs")
    rs_direct = [parse_u8_hex(x) for x in re.findall(r"\[([^\]]+)\]", rs_direct_block.group(1))]
    ts_direct_block = re.search(
        r"VK_IC_DIRECT_UNCOMPRESSED_HEX[^=]*=\s*(?:Object\.freeze\()?\[(.*?)\]\)?;",
        ts_vk_src,
        re.S,
    )
    if not (ts_direct_block):
        sys.exit("Missing VK_IC_DIRECT_UNCOMPRESSED_HEX in packages/sdk/src/vk-constants.ts")
    ts_direct = re.findall(r"'([0-9a-f]+)'", ts_direct_block.group(1))
    if not (len(rs_direct) == 17 and rs_direct == ts_direct):
        sys.exit("VK_IC_DIRECT drifted between vk_generated.rs and vk-constants.ts")

    worker_js_path = ROOT / "apps" / "web" / "public" / "wasm" / "prover-worker.js"
    worker_js_bytes = worker_js_path.read_bytes()
    worker_js_txt = worker_js_bytes.decode("utf-8")
    worker_js_tag8 = hashlib.sha256(worker_js_bytes).hexdigest()[:8]
    if not (wasm_sha256 in worker_js_txt and f"CANONICAL_WASM_BYTES = {len(wasm_bytes)}" in worker_js_txt):
        sys.exit('verify-idl invariant failed: wasm_sha256 in worker_js_txt and f"CANONICAL_WASM_BYTES = {len(wasm_bytes)}" in worker_js_txt')
    if not (upk_sha256 in worker_js_txt and f"CANONICAL_UPK_BYTES = {len(upk_bytes)}" in worker_js_txt):
        sys.exit('verify-idl invariant failed: upk_sha256 in worker_js_txt and f"CANONICAL_UPK_BYTES = {len(upk_bytes)}" in worker_js_txt')
    sdk_worker_ts_txt = (ROOT / "packages" / "sdk" / "src" / "prover-worker.ts").read_text(encoding="utf-8")
    sdk_worker_norm = re.sub(r"(?<=\d)_(?=\d)", "", sdk_worker_ts_txt)
    for expected_snippet in (
        f"CANONICAL_WASM_BYTES = {len(wasm_bytes)}",
        wasm_sha256,
        f"CANONICAL_UPK_BYTES = {len(upk_bytes)}",
        upk_sha256,
        f"CANONICAL_PK_BYTES = {len(pk_bytes)}",
        pk_sha256,
        "WASM_ABI_VERSION = 2",
        "WITNESS_TOTAL_BYTES = 4457",
        "PROVE_OUTPUT_BYTES = 480",
    ):
        require(
            expected_snippet in sdk_worker_norm,
            f"packages/sdk/src/prover-worker.ts missing/drifted canonical constant: {expected_snippet}",
        )
    for rel_pin_file in (
        "apps/web/public/wasm/prover-worker.js",
        "apps/web/lib/audren-prover.ts",
    ):
        txt_pin = (ROOT / rel_pin_file).read_text(encoding="utf-8")
        if not (f"?v={wasm_tag8}" in txt_pin):
            sys.exit(f"{rel_pin_file} WASM cache-buster drifted from {wasm_tag8}")
        if not (f"?v={upk_tag8}" in txt_pin):
            sys.exit(f"{rel_pin_file} UPK cache-buster drifted from {upk_tag8}")
    worker_client_txt = (ROOT / "apps" / "web" / "lib" / "prover-worker-client.ts").read_text(encoding="utf-8")
    if not (f"/wasm/prover-worker.js?v={worker_js_tag8}" in worker_client_txt):
        sys.exit(f"apps/web/lib/prover-worker-client.ts PROVER_WORKER_URL drifted from ?v={worker_js_tag8}")

    # 13. apps/web/lib/protocol.ts & docs/DEPLOYMENTS.md parity
    web_proto = (ROOT / "apps" / "web" / "lib" / "protocol.ts").read_text(encoding="utf-8")
    if not (parse_ts_const_str(web_proto, "version") == prog_version):
        sys.exit('verify-idl invariant failed: parse_ts_const_str(web_proto, "version") == prog_version')
    if not (parse_ts_const_str(web_proto, "sdkVersion") == sdk_pkg["version"]):
        sys.exit('verify-idl invariant failed: parse_ts_const_str(web_proto, "sdkVersion") == sdk_pkg["version"]')
    if not (parse_ts_const_str(web_proto, "releaseTag") == f"v{prog_version}"):
        sys.exit('verify-idl invariant failed: parse_ts_const_str(web_proto, "releaseTag") == f"v{prog_version}"')
    if not (parse_ts_const_str(web_proto, "programId") == CANONICAL_PROGRAM_ID):
        sys.exit('verify-idl invariant failed: parse_ts_const_str(web_proto, "programId") == CANONICAL_PROGRAM_ID')
    if not (parse_ts_const_str(web_proto, "programData") == CANONICAL_PROGRAM_DATA):
        sys.exit('verify-idl invariant failed: parse_ts_const_str(web_proto, "programData") == CANONICAL_PROGRAM_DATA')
    if not (parse_ts_const_str(web_proto, "pool0Pda") == CANONICAL_POOL0_PDA):
        sys.exit('verify-idl invariant failed: parse_ts_const_str(web_proto, "pool0Pda") == CANONICAL_POOL0_PDA')
    if not (parse_ts_const_str(web_proto, "idlPda") == CANONICAL_IDL_PDA):
        sys.exit('verify-idl invariant failed: parse_ts_const_str(web_proto, "idlPda") == CANONICAL_IDL_PDA')
    if not (parse_ts_const_str(web_proto, "securityPda") == CANONICAL_SECURITY_PDA):
        sys.exit('verify-idl invariant failed: parse_ts_const_str(web_proto, "securityPda") == CANONICAL_SECURITY_PDA')
    if not (parse_ts_const_str(web_proto, "otterVerifyPda") == CANONICAL_OTTER_VERIFY_PDA):
        sys.exit('verify-idl invariant failed: parse_ts_const_str(web_proto, "otterVerifyPda") == CANONICAL_OTTER_VERIFY_PDA')
    if not (parse_ts_const_str(web_proto, "pkCompressedSha256") == pk_sha256):
        sys.exit('verify-idl invariant failed: parse_ts_const_str(web_proto, "pkCompressedSha256") == pk_sha256')

    deployed_tag = parse_ts_const_str(web_proto, "deployedReleaseTag")
    if not (re.fullmatch(r"v\d+\.\d+\.\d+", deployed_tag)):
        sys.exit('verify-idl invariant failed: re.fullmatch(r"v\\d+\\.\\d+\\.\\d+", deployed_tag)')
    proto_elf_sha = parse_ts_const_str(web_proto, "elfSha256")
    proto_exec_hash = parse_ts_const_str(web_proto, "executableHash")
    proto_verified_commit = parse_ts_const_str(web_proto, "verifiedCommit")
    if not (re.fullmatch(r"[0-9a-f]{64}", proto_elf_sha)):
        sys.exit('verify-idl invariant failed: re.fullmatch(r"[0-9a-f]{64}", proto_elf_sha)')
    if not (re.fullmatch(r"[0-9a-f]{64}", proto_exec_hash)):
        sys.exit('verify-idl invariant failed: re.fullmatch(r"[0-9a-f]{64}", proto_exec_hash)')
    if not (re.fullmatch(r"[0-9a-f]{40}", proto_verified_commit)):
        sys.exit('verify-idl invariant failed: re.fullmatch(r"[0-9a-f]{40}", proto_verified_commit)')

    deployments_md = (ROOT / "docs" / "DEPLOYMENTS.md").read_text(encoding="utf-8")
    for must_have in (
        CANONICAL_PROGRAM_ID, CANONICAL_PROGRAM_DATA, CANONICAL_POOL0_PDA,
        CANONICAL_IDL_PDA, CANONICAL_SECURITY_PDA, CANONICAL_OTTER_VERIFY_PDA,
        proto_elf_sha, proto_exec_hash, proto_verified_commit, pk_sha256, sh_img,
        builder_ver, tools_ver,
    ):
        if not (must_have in deployments_md):
            sys.exit(f"docs/DEPLOYMENTS.md missing canonical identifier: {must_have}")

    # 14. Relative markdown links, zero forbidden tokens & clean public wrangler.jsonc
    skip_dirs = {
        "node_modules", "target", ".git", ".next", "out", "dist",
        ".credentials", ".build", ".swiftpm", ".gradle", "build", ".wrangler",
    }
    md_files = sorted(p for p in ROOT.rglob("*.md") if not any(part in skip_dirs for part in p.parts))
    for md in md_files:
        text = md.read_text(encoding="utf-8")
        for m in re.finditer(r"\[[^\]]+\]\(([^)]+)\)", text):
            href = m.group(1).strip()
            if href.startswith(("http://", "https://", "mailto:", "#")):
                continue
            target_rel = href.split("#", 1)[0]
            if not target_rel:
                continue
            target = (md.parent / target_rel).resolve()
            if not (target.exists()):
                sys.exit(f"Broken relative markdown link in {md.relative_to(ROOT)}: {href}")

    stale_re = re.compile(r"programs/audren/|apps/audren-web/|apps/audren-relay/")
    forbidden_re = re.compile(
        r"api\.mainnet-beta\.solana\.com|api\.devnet\.solana\.com|Mainnet-Beta|eslint-disable|\bTODO:|\bFIXME:|\bDEV_DETERMINISTIC_VK\b|\bsetup_joinsplit_dev\b"
    )
    scan_exts = {".rs", ".ts", ".tsx", ".mjs", ".js", ".py", ".sh", ".md", ".json", ".jsonc", ".toml"}
    git_tracked_paths: list[Path] | None = None
    try:
        ls_out = subprocess.run(
            ["git", "-C", str(ROOT), "ls-files", "-z"],
            capture_output=True,
            check=True,
        )
        git_tracked_paths = [
            ROOT / rel
            for rel in ls_out.stdout.decode("utf-8", errors="ignore").split("\0")
            if rel
        ]
    except Exception:
        git_tracked_paths = None

    scan_candidates = git_tracked_paths if git_tracked_paths is not None else list(ROOT.rglob("*"))
    for path in scan_candidates:
        if not path.is_file() or path.suffix not in scan_exts or any(part in skip_dirs for part in path.parts):
            continue
        if path.name in ("Cargo.lock", "pnpm-lock.yaml") or path == Path(__file__).resolve():
            continue
        if git_tracked_paths is None and path.name == "wrangler.prod.jsonc":
            continue
        txt = path.read_text(encoding="utf-8", errors="ignore")
        if not (not stale_re.search(txt)):
            sys.exit(f"Stale path reference in {path.relative_to(ROOT)}")
        if path.relative_to(ROOT).as_posix() != "apps/web/AGENTS.md":
            if not (not forbidden_re.search(txt)):
                sys.exit(f"Forbidden token in {path.relative_to(ROOT)}")

    wtxt = (ROOT / "apps/web/wrangler.jsonc").read_text(encoding="utf-8")
    require(not re.search(r'"account_id"\s*:', wtxt), "apps/web/wrangler.jsonc must not contain account_id")
    require(not re.search(r'"routes"\s*:', wtxt), "apps/web/wrangler.jsonc must not contain routes")
    require("quiknode.pro" not in wtxt and "helius-rpc.com" not in wtxt, "apps/web/wrangler.jsonc must not contain private RPC URLs")

    # 15. License, brand assets, GitHub Actions Node 24 hygiene
    license_txt = (ROOT / "LICENSE").read_text(encoding="utf-8")
    if not ("TERMS AND CONDITIONS FOR USE, REPRODUCTION, AND DISTRIBUTION" in license_txt):
        sys.exit('verify-idl invariant failed: "TERMS AND CONDITIONS FOR USE, REPRODUCTION, AND DISTRIBUTION" in license_txt')
    if not ((ROOT / "packages" / "sdk" / "LICENSE").read_text(encoding="utf-8") == license_txt):
        sys.exit('verify-idl invariant failed: (ROOT / "packages" / "sdk" / "LICENSE").read_text(encoding="utf-8") == license_txt')
    for req_file in (
        "SECURITY.md", "CONTRIBUTING.md", "CODE_OF_CONDUCT.md",
        "assets/brand/audren-logo.svg", "assets/brand/audren-logo.png",
        "assets/brand/audren-social-preview.png", "apps/web/public/og-image.png",
        "apps/web/public/logo.png",
    ):
        if not ((ROOT / req_file).is_file()):
            sys.exit(f"Missing required brand/community file: {req_file}")
    if not ((ROOT / "apps/web/public/og-image.png").read_bytes() == (ROOT / "assets/brand/audren-social-preview.png").read_bytes()):
        sys.exit('verify-idl invariant failed: (ROOT / "apps/web/public/og-image.png").read_bytes() == (ROOT / "assets/brand/audren-social-preview.png").read_bytes()')
    if not ((ROOT / "apps/web/public/logo.png").read_bytes() == (ROOT / "assets/brand/audren-logo.png").read_bytes()):
        sys.exit('verify-idl invariant failed: (ROOT / "apps/web/public/logo.png").read_bytes() == (ROOT / "assets/brand/audren-logo.png").read_bytes()')

    for wf_path in sorted((ROOT / ".github" / "workflows").glob("*.yml")):
        wf_txt = wf_path.read_text(encoding="utf-8")
        for line_no, raw_line in enumerate(wf_txt.splitlines(), start=1):
            m_uses = re.match(r"^\s*(?:-\s*)?uses:\s*([^\s#]+)", raw_line)
            if not m_uses:
                continue
            ref = m_uses.group(1).strip("'\"")
            if ref.startswith("./"):
                continue
            if not re.search(r"@[0-9a-f]{40}$", ref):
                sys.exit(
                    f"{wf_path.relative_to(ROOT)}:{line_no} must pin GitHub Action to a 40-hex commit SHA, got: {ref}"
                )

    # 16. 4-language SDK unity, spec/test-vectors.json v2, UniFFI exports & <REDACTED> parity
    vectors = json.loads((ROOT / "spec" / "test-vectors.json").read_text(encoding="utf-8"))
    if not (vectors["schema"] == "audren-test-vectors/v2"):
        sys.exit('verify-idl invariant failed: vectors["schema"] == "audren-test-vectors/v2"')
    if not (vectors["protocol_version"] == 2):
        sys.exit('verify-idl invariant failed: vectors["protocol_version"] == 2')
    if not (vectors["program_id"] == CANONICAL_PROGRAM_ID):
        sys.exit('verify-idl invariant failed: vectors["program_id"] == CANONICAL_PROGRAM_ID')
    if not (vectors["curve"] == "BLS12-381"):
        sys.exit('verify-idl invariant failed: vectors["curve"] == "BLS12-381"')
    if not (len(vectors["groth16_abi"]["proof_192_hex"]) == 384):
        sys.exit('verify-idl invariant failed: len(vectors["groth16_abi"]["proof_192_hex"]) == 384')

    ffi_src = (ROOT / "crates" / "audren-ffi" / "src" / "lib.rs").read_text(encoding="utf-8")
    ffi_exports = re.findall(r"#\[uniffi::export(?:\([^\n]*\))?\](?:\s*#\[[^\]]+\])*\s*pub fn (\w+)\s*\(", ffi_src)
    if not (len(ffi_exports) >= 138):
        sys.exit(f"Expected >= 138 UniFFI exports, found {len(ffi_exports)}")
    swift_gen = (ROOT / "packages" / "swift" / "Sources" / "AudrenSDK" / "AudrenSDK.swift").read_text(encoding="utf-8")
    kotlin_gen = (ROOT / "packages" / "kotlin" / "src" / "main" / "kotlin" / "xyz" / "audren" / "sdk" / "audren_ffi.kt").read_text(encoding="utf-8")
    for fn_snake in ffi_exports:
        parts = fn_snake.split("_")
        fn_camel = parts[0] + "".join(p.capitalize() for p in parts[1:])
        if not (f"public func {fn_camel}(" in swift_gen):
            sys.exit(f"Swift binding missing `{fn_snake}` -> `{fn_camel}`")
        if not (f"fun `{fn_camel}`(" in kotlin_gen or f"fun {fn_camel}(" in kotlin_gen):
            sys.exit(f"Kotlin binding missing `{fn_snake}` -> `{fn_camel}`")

    sensitive_types = (
        "FfiAudrenKeys", "FfiDefiSessionKeypair", "FfiFullViewingKey", "FfiXWingEncapResult",
        "FfiProveHoldingsParams", "FfiEncryptedXWingMemo", "FfiEncryptedSelfMemo",
        "FfiDynamicMemoPrep", "FfiDecryptedMemo", "FfiSelectiveDisclosureProof",
        "FfiParsedSelectiveDisclosureProof",
        "FfiDepositParams", "FfiExecCtxHashParams", "FfiExecViaEscrowParams",
        "FfiStoreMutationResult", "FfiJoinSplitOutputSpec", "FfiProveJoinSplitFromStoreParams",
        "FfiEncodeBearerNoteParams", "FfiDecodedBearerNote", "FfiPreparedBearerNote",
        "FfiPreparedDynamicBearerDeposit", "FfiInspectedBearerNote", "FfiOwnedNoteSummary",
    )
    for sensitive_type in sensitive_types:
        rust_dbg_m = re.search(
            rf"impl\s+core::fmt::Debug\s+for\s+{re.escape(sensitive_type)}\s*\{{(.*?)\n\}}",
            ffi_src, re.S,
        )
        if not (rust_dbg_m and "<REDACTED>" in rust_dbg_m.group(1)):
            sys.exit(f"Rust FFI missing manual <REDACTED> Debug impl for {sensitive_type}")
        if not (not re.search(
            rf"#\[derive\([^\]]*\bDebug\b[^\]]*\)\]\s*pub\s+struct\s+{re.escape(sensitive_type)}\b",
            ffi_src,
        )):
            sys.exit(f"Rust FFI must NOT derive Debug on sensitive type {sensitive_type}")
        kt_class_m = re.search(
            rf"(?:data\s+)?class\s+{re.escape(sensitive_type)}\b.*?\n\}}",
            kotlin_gen,
            re.S,
        )
        kt_tostr_m = (
            re.search(r"override\s+fun\s+toString\s*\(\s*\)\s*:\s*String\s*(?:=\s*[^\n]+|\{[^}]*\})", kt_class_m.group(0), re.S)
            if kt_class_m
            else None
        )
        if not (kt_tostr_m and "<REDACTED>" in kt_tostr_m.group(0)):
            sys.exit(f"Kotlin binding missing <REDACTED> override fun toString() inside {sensitive_type}")
        sw_m = re.search(
            rf"extension\s+{re.escape(sensitive_type)}:\s*CustomStringConvertible,\s*CustomDebugStringConvertible\s*\{{(.*?)\n\}}",
            swift_gen, re.S,
        )
        if not (sw_m and "<REDACTED>" in sw_m.group(1)):
            sys.exit(f"Swift binding missing <REDACTED> CustomStringConvertible for {sensitive_type}")

    # Verify EVERY doc/discovery inventory occurrence matches exact live UniFFI export & <REDACTED> counts
    exp_count_str = str(len(ffi_exports))
    redacted_count_str = str(len(sensitive_types))
    exp_count_re = re.compile(
        r"(?:\*\*|`)?(\d+)(?:\*\*|`)?\s+(?:synced\s+)?(?:zero-panic\s+)?(?:UniFFI\s+)?(?:Swift/Kotlin\s+)?(?:`#\[uniffi::export\]`\s+functions|exports)\b",
        re.I,
    )
    redacted_count_re = re.compile(
        r"(?:\*\*|`)?(\d+)(?:\*\*|`)?\s+(?:secret-bearing\s+FFI\s+structs|`?<REDACTED>`?)",
    )
    for inv_rel in (
        "AGENTS.md",
        "ARCHITECTURE.md",
        "SECURITY.md",
        "docs/WIRE_STABILITY.md",
        "crates/audren-ffi/README.md",
        "idl/README.md",
        "packages/swift/README.md",
        "packages/kotlin/README.md",
        "apps/web/public/llms-full.txt",
        "apps/web/components/ArchitectureExperience.tsx",
    ):
        inv_txt = (ROOT / inv_rel).read_text(encoding="utf-8")
        exp_hits = exp_count_re.findall(inv_txt)
        min_exp_hits = 4 if inv_rel == "apps/web/public/llms-full.txt" else 1
        if len(exp_hits) < min_exp_hits:
            sys.exit(f"{inv_rel} has {len(exp_hits)} UniFFI export count mentions (expected >= {min_exp_hits})")
        bad_exp = [h for h in exp_hits if h != exp_count_str]
        if bad_exp:
            sys.exit(f"{inv_rel} has stale UniFFI export count(s) {bad_exp} (live={exp_count_str})")
        if inv_rel != "apps/web/components/ArchitectureExperience.tsx":
            red_hits = redacted_count_re.findall(inv_txt)
            min_red_hits = 2 if inv_rel == "apps/web/public/llms-full.txt" else 1
            if len(red_hits) < min_red_hits:
                sys.exit(f"{inv_rel} has {len(red_hits)} <REDACTED> struct count mentions (expected >= {min_red_hits})")
            bad_red = [h for h in red_hits if h != redacted_count_str]
            if bad_red:
                sys.exit(f"{inv_rel} has stale <REDACTED> struct count(s) {bad_red} (live={redacted_count_str})")

    # 17. Post-Quantum Security & Cryptographic Response Guide & llms*.txt parity
    crypto_guide = (ROOT / "docs" / "CRYPTOGRAPHIC_RESPONSE.md").read_text(encoding="utf-8")
    rev_m = re.search(r"^\*\*Last reviewed:\*\*\s*`(\d{4}-\d{2}-\d{2})`", crypto_guide, re.M)
    if not (rev_m):
        sys.exit("docs/CRYPTOGRAPHIC_RESPONSE.md must start with `**Last reviewed:** `YYYY-MM-DD``")
    reviewed_iso = rev_m.group(1)
    date.fromisoformat(reviewed_iso)
    if not (RADICAL_HONESTY_SENTENCE in crypto_guide):
        sys.exit("CRYPTOGRAPHIC_RESPONSE.md missing exact radical-honesty sentence")
    if not ("2026/2831" in crypto_guide):
        sys.exit("CRYPTOGRAPHIC_RESPONSE.md missing ePrint 2026/2831 (BLS12-381 STNFS) citation")
    if not ("2026/306" in crypto_guide):
        sys.exit("CRYPTOGRAPHIC_RESPONSE.md missing ePrint 2026/306 (Poseidon2 matrix/mode) evaluation")
    if not ("Native Recovery Keys" in crypto_guide or "recovery key" in crypto_guide.lower()):
        sys.exit('verify-idl invariant failed: "Native Recovery Keys" in crypto_guide or "recovery key" in crypto_guide.lower()')
    for prd_smell in ("(Standby)", "## 2. P0 ", "## 3. P1 ", "## 4. P1/P2 "):
        if not (prd_smell not in crypto_guide):
            sys.exit(f"CRYPTOGRAPHIC_RESPONSE.md contains internal PRD phrasing `{prd_smell}`")

    llms_short = (ROOT / "apps" / "web" / "public" / "llms.txt").read_text(encoding="utf-8")
    llms_full = (ROOT / "apps" / "web" / "public" / "llms-full.txt").read_text(encoding="utf-8")
    if not ("—" not in llms_short and "—" not in llms_full):
        sys.exit('verify-idl invariant failed: "—" not in llms_short and "—" not in llms_full')
    if not (f"Last reviewed: {reviewed_iso}" in llms_short and f"Last reviewed: {reviewed_iso}" in llms_full):
        sys.exit('verify-idl invariant failed: f"Last reviewed: {reviewed_iso}" in llms_short and f"Last reviewed: {reviewed_iso}" in llms_full')
    if not (RADICAL_HONESTY_SENTENCE in llms_short and RADICAL_HONESTY_SENTENCE in llms_full):
        sys.exit('verify-idl invariant failed: RADICAL_HONESTY_SENTENCE in llms_short and RADICAL_HONESTY_SENTENCE in llms_full')
    arch_tsx = (ROOT / "apps" / "web" / "components" / "ArchitectureExperience.tsx").read_text(encoding="utf-8")
    if not (f"Last reviewed: {reviewed_iso}" in arch_tsx):
        sys.exit('verify-idl invariant failed: f"Last reviewed: {reviewed_iso}" in arch_tsx')

    # 18. Private credential path & local secret filename hygiene (tracked files only; never echo matched value)
    private_ops_re = re.compile(r"(?:^|[\s`'\"(])\.credentials/[^\s`'\"]+")
    hygiene_exts = {".md", ".txt", ".sh", ".mjs", ".ts", ".tsx", ".py", ".json", ".jsonc", ".yml", ".yaml", ".example"}
    forbidden_tracked_names = {"wrangler.prod.jsonc", "wrangler.mainnet.jsonc", "wrangler.devnet.jsonc", ".dev.vars"}
    hygiene_candidates = git_tracked_paths if git_tracked_paths is not None else list(ROOT.rglob("*"))
    for path in hygiene_candidates:
        if git_tracked_paths is not None:
            if (
                path.name in forbidden_tracked_names
                or (path.name.startswith(".env") and not path.name.endswith(".example"))
            ):
                sys.exit(
                    f"Forbidden local/operator credential file tracked in git: {path.relative_to(ROOT)}"
                )
        elif path.name in forbidden_tracked_names or (path.name.startswith(".env") and not path.name.endswith(".example")):
            continue
        if not path.is_file() or path.suffix not in hygiene_exts:
            continue
        if any(part in skip_dirs for part in path.parts) or path == Path(__file__).resolve():
            continue
        text = path.read_text(encoding="utf-8", errors="ignore")
        for lineno, line in enumerate(text.splitlines(), start=1):
            if private_ops_re.search(line):
                sys.exit(
                    f"Private credential path reference leaked into {path.relative_to(ROOT)}:{lineno} [REDACTED]"
                )

    # 19. Artifact-Level BLS12-381 Supply-Chain & Binary Gate
    forbidden_syscalls = [
        "sol_alt_bn128_group_op",
        "sol_alt_bn128_compression",
        "sol_poseidon",
        "sol_alt_bn128_addition",
        "sol_alt_bn128_multiplication",
        "sol_alt_bn128_pairing",
    ]
    bn254_dep_re = re.compile(r"\b(ark-bn254|ark_bn254|solana-bn254|solana-poseidon|sol_alt_bn128[a-z0-9_]*|alt_bn128|@noble/curves/bn254)\b", re.I)
    for manifest_rel in (
        "program/Cargo.toml", "program/Cargo.lock",
        "crates/audren-core/Cargo.toml", "crates/audren-cpi/Cargo.toml",
        "crates/audren-circuits/Cargo.toml", "crates/client/Cargo.toml",
        "crates/audren-ffi/Cargo.toml", "packages/sdk/package.json",
        "packages/sdk/pnpm-lock.yaml", "apps/web/package.json", "apps/web/pnpm-lock.yaml",
    ):
        mp = ROOT / manifest_rel
        if mp.is_file():
            m_bn = bn254_dep_re.search(mp.read_text(encoding="utf-8", errors="ignore"))
            if not (not m_bn):
                sys.exit(f"BLS12-381 Supply-Chain Gate FAILED: found `{m_bn.group(0)}` in {manifest_rel}")

    forbidden_syscalls_re = "|".join(re.escape(name) for name in forbidden_syscalls)
    bn254_code_re = re.compile(
        rf"\b(ark_bn254|{forbidden_syscalls_re}|sol_alt_bn128[a-z0-9_]*)\b|@noble/curves/bn254"
    )
    for _sym in forbidden_syscalls:
        require(bool(bn254_code_re.search(f'extern "C" {{ fn {_sym}(); }}')), f"Supply-chain regex failed self-test on {_sym}")
    for _sample in (
        "import { bn254 } from '@noble/curves/bn254';",
        'import { bn254 } from "@noble/curves/bn254";',
    ):
        require(bool(bn254_code_re.search(_sample)), f"Supply-chain regex failed self-test on {_sample!r}")
    for src_dir in (
        "program/src", "crates/audren-core/src", "crates/audren-cpi/src",
        "crates/audren-circuits/src", "crates/client/src", "crates/audren-ffi/src",
        "packages/sdk/src", "scripts",
        "apps/web/app", "apps/web/components", "apps/web/lib", "apps/web/worker",
    ):
        base = ROOT / src_dir
        if not base.is_dir():
            continue
        for sp in base.rglob("*"):
            if not sp.is_file() or sp.suffix not in {".rs", ".ts", ".tsx", ".mjs", ".js"}:
                continue
            m_c = bn254_code_re.search(sp.read_text(encoding="utf-8", errors="ignore"))
            if not (not m_c):
                sys.exit(f"BLS12-381 Supply-Chain Gate FAILED: found `{m_c.group(0)}` in {sp.relative_to(ROOT)}")

    # Verify IDL docs for exact Transact public-outflow order, canonical domain strings & zero historical phrasing
    codama_raw = (ROOT / "idl/audren.codama.json").read_text(encoding="utf-8")
    anchor_raw = (ROOT / "idl/audren.anchor.json").read_text(encoding="utf-8")
    for idl_label, idl_txt in (("audren.codama.json", codama_raw), ("audren.anchor.json", anchor_raw)):
        for forbidden_idl in ("Zero BN254", "legacy v1"):
            require(
                forbidden_idl.lower() not in idl_txt.lower(),
                f"IDL Hygiene FAILED: `{forbidden_idl}` found in idl/{idl_label}",
            )
    if not ("`vaultAuthority`, `mint`, `vaultAta`, `tokenProgram`, `recipient`, `relayerFeeAccount`, `vaultGuard`" in codama_raw):
        sys.exit("IDL Drift: Transact public outflow remaining-accounts doc order does not match program/src/lib.rs")
    if not ("audren/pq1/canary" in codama_raw and "audren/pq1/soundness_canary" not in codama_raw):
        sys.exit("IDL Drift: TripSoundnessCanary domain must be audren/pq1/canary")
    if not ("audren/pq1/kem_id" in codama_raw):
        sys.exit("IDL Drift: InvalidKemBinding doc must include audren/pq1/kem_id")

    # Scan compiled WASM binary (& sBPFv3 ELFs when present or required via --require-elf)
    # using both ASCII symbols AND exact sBPF Murmur3-32 syscall hashes + positive v2 BLS12-381 identity.
    import struct
    def _murmur3_32(data: bytes, seed: int = 0) -> int:
        h = seed & 0xFFFFFFFF
        nblocks = len(data) // 4
        c1, c2 = 0xCC9E2D51, 0x1B873593
        for idx in range(nblocks):
            k = struct.unpack_from("<I", data, idx * 4)[0]
            k = (k * c1) & 0xFFFFFFFF
            k = ((k << 15) | (k >> 17)) & 0xFFFFFFFF
            k = (k * c2) & 0xFFFFFFFF
            h ^= k
            h = ((h << 13) | (h >> 19)) & 0xFFFFFFFF
            h = (h * 5 + 0xE6546B64) & 0xFFFFFFFF
        tail = data[nblocks * 4:]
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
            h ^= k1
        h ^= len(data)
        h ^= (h >> 16)
        h = (h * 0x85EBCA6B) & 0xFFFFFFFF
        h ^= (h >> 13)
        h = (h * 0xC2B2AE35) & 0xFFFFFFFF
        h ^= (h >> 16)
        return h

    forbidden_syscall_hashes = [
        (name, struct.pack("<I", _murmur3_32(name.encode("ascii")))) for name in forbidden_syscalls
    ]
    bls_pairing_hash_le = struct.pack("<I", _murmur3_32(b"sol_curve_pairing_map"))

    frozen_vk_src = (ROOT / "program" / "src" / "vk_generated.rs").read_text(encoding="utf-8")
    frozen_gt_m = re.search(
        r"pub const VK_E_NEG_ALPHA_BETA_GT:\s*\[u8;\s*576\]\s*=\s*\[([^\]]+)\]",
        frozen_vk_src,
        re.S,
    )
    require(frozen_gt_m is not None, "Failed to parse frozen VK_E_NEG_ALPHA_BETA_GT")
    frozen_vk_gt_bytes = bytes.fromhex(parse_u8_hex(frozen_gt_m.group(1)))

    bin_targets: list[tuple[Path, bool, bool]] = [
        (ROOT / "packages/sdk/wasm/audren_circuits.wasm", True, False),
    ]
    if not cli_args.skip_elf_check:
        bin_targets.append((ROOT / "target/deploy/audren.so", False, True))
        bin_targets.append((ROOT / "program/target/deploy/audren.so", False, True))
    for req_elf in cli_args.require_elf:
        p = Path(req_elf)
        if not p.is_absolute():
            p = ROOT / p
        bin_targets.append((p, True, True))

    test_vk_rot_src = (ROOT / "program" / "src" / "vk_rotation_test.rs").read_text(encoding="utf-8")
    test_vk_gt_m = re.search(
        r"pub const VK_E_NEG_ALPHA_BETA_GT:\s*\[u8;\s*576\]\s*=\s*\[([^\]]+)\]",
        test_vk_rot_src,
        re.S,
    )
    test_vk_ic0_m = re.search(
        r"pub const VK_IC_0_UNCOMPRESSED:\s*\[u8;\s*96\]\s*=\s*\[([^\]]+)\]",
        test_vk_rot_src,
        re.S,
    )
    require(
        test_vk_gt_m is not None and test_vk_ic0_m is not None,
        "Failed to parse vk_rotation_test.rs test VK constants",
    )
    test_vk_gt_bytes = bytes.fromhex(parse_u8_hex(test_vk_gt_m.group(1)))
    test_vk_ic0_bytes = bytes.fromhex(parse_u8_hex(test_vk_ic0_m.group(1)))

    scanned_bins: set[tuple[Path, bool]] = set()
    for bp, required, is_elf in bin_targets:
        resolved = bp.resolve()
        key = (resolved, is_elf)
        if key in scanned_bins:
            continue
        if not bp.is_file():
            require(not required, f"BLS12-381 Binary Gate FAILED: required binary missing at {bp}")
            continue
        scanned_bins.add(key)
        raw = bp.read_bytes()
        raw_lower = raw.lower()
        for forbidden_bin in (b"ark_bn254", b"alt_bn128", b"sol_poseidon"):
            require(
                forbidden_bin not in raw_lower,
                f"BLS12-381 Binary Gate FAILED: found `{forbidden_bin.decode()}` inside {bp}",
            )
        if is_elf or bp.suffix == ".so":
            require(
                len(raw) >= 64
                and raw[:6] == b"\x7fELF\x02\x01"
                and struct.unpack_from("<H", raw, 18)[0] == 247
                and struct.unpack_from("<I", raw, 48)[0] == 3,
                f"Production ELF Gate FAILED: {bp} is not a little-endian ELF64 sBPFv3 binary",
            )
            for sc_name, sc_le in forbidden_syscall_hashes:
                require(
                    sc_name.encode("ascii") not in raw and sc_le not in raw,
                    f"BLS12-381 ELF Gate FAILED: forbidden BN254/Poseidon syscall `{sc_name}` referenced in {bp}",
                )
            require(
                b"audren_pq1_pool" in raw and bls_pairing_hash_le in raw and frozen_vk_gt_bytes in raw,
                f"Production ELF Gate FAILED: {bp} is missing Audren v2 BLS12-381 identity (audren_pq1_pool / sol_curve_pairing_map / frozen VK_E_NEG_ALPHA_BETA_GT)",
            )
            require(
                b"test-only vk_id=1" not in raw_lower,
                f"Production ELF Gate FAILED: test-vk-rotation provenance found in {bp}",
            )
            require(
                test_vk_gt_bytes not in raw and test_vk_ic0_bytes not in raw,
                f"Production ELF Gate FAILED: vk_rotation_test.rs test VK bytes embedded in production ELF {bp}",
            )

    print(
        f"verify-idl: ok (v{prog_version}, 10 instructions 0x10..=0x19, 14 AUDQ* accounts, "
        f"18 audren_pq1_* PDAs, 42 errors, 4 SDKs ({len(ffi_exports)} synced UniFFI exports, "
        f"23 <REDACTED> types) + spec/test-vectors.json v2, frozen BLS12-381 ceremony artifacts "
        f"(.pk {len(pk_bytes):,} B / .upk {len(upk_bytes):,} B / .wasm {len(wasm_bytes):,} B), "
        f"BLS12-381 Artifact Gate PASSED, PQ guide reviewed {reviewed_iso}, "
        f"Agave {builder_ver}/{tools_ver}/sBPF{sbf_arch} pins matched)"
    )


if __name__ == "__main__":
    main()
