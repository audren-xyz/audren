#!/usr/bin/env python3
"""Generate deterministic Codama (v1.8.0) and Anchor-compatible (v0.30+) IDLs for Audren v2.

Reads authoritative constants (program ID, error codes 6000..=6041, instruction tags 0x10..=0x19,
18 `audren_pq1_*` PDA seeds, `AUDQ*` account magics, and fixed byte lengths) directly from
`crates/audren-core/src/` so published IDLs can never drift from the on-chain sBPFv3 program.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CORE_DIR = ROOT / "crates" / "audren-core" / "src"
IDL_DIR = ROOT / "idl"
SDK_IDL_DIR = ROOT / "packages" / "sdk" / "idl"

CODAMA_VERSION = "1.8.0"


def read_toml_value(manifest_path: Path, section: str, key: str) -> str:
    text = manifest_path.read_text()
    in_section = False
    target = f"[{section}]"
    key_re = re.compile(rf'^{re.escape(key)}\s*=\s*"([^"]+)"')
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("["):
            in_section = line == target
            continue
        if in_section:
            m = key_re.match(line)
            if m:
                return m.group(1)
    raise RuntimeError(f"Could not parse [{section}].{key} from {manifest_path}")


def read_cargo_version(manifest_path: Path) -> str:
    return read_toml_value(manifest_path, "package", "version")


PROGRAM_VERSION = read_cargo_version(ROOT / "program" / "Cargo.toml")
MOCK_ROUTER_VERSION = read_cargo_version(ROOT / "tests" / "mock-router" / "Cargo.toml")


def parse_core_constants() -> dict:
    lib_rs = (CORE_DIR / "lib.rs").read_text()
    ix_rs = (CORE_DIR / "instruction.rs").read_text()
    layout_rs = (CORE_DIR / "layout.rs").read_text()

    prog_id_m = re.search(r'AUDREN_PROGRAM_ID: Bytes32 =\s*decode_base58\("([^"]+)"\)', lib_rs)
    if not prog_id_m:
        raise RuntimeError("Could not parse AUDREN_PROGRAM_ID from crates/audren-core/src/lib.rs")
    program_id = prog_id_m.group(1)

    err_block_m = re.search(r"pub enum AudrenError \{([^}]+)\}", lib_rs, re.S)
    if not err_block_m:
        raise RuntimeError("Could not parse AudrenError enum")
    errors: list[tuple[str, int]] = []
    for name, code_s in re.findall(r"([A-Za-z0-9_]+)\s*=\s*(\d+),", err_block_m.group(1)):
        errors.append((name, int(code_s)))

    tags: dict[str, int] = {}
    for name, val_s in re.findall(r"pub const (TAG_[A-Z0-9_]+):\s*u8\s*=\s*(0x[0-9a-fA-F]+|\d+);", ix_rs):
        tags[name] = int(val_s, 0)

    seeds: dict[str, str] = {}
    for name, val in re.findall(r'pub const ([A-Z0-9_]+_SEED):\s*&\[u8\]\s*=\s*b"([^"]+)";', lib_rs):
        seeds[name] = val

    magics: dict[str, str] = {}
    for name, val in re.findall(r'pub const ([A-Z0-9_]+_MAGIC):\s*\[u8;\s*8\]\s*=\s*\*b"([^"]+)";', layout_rs):
        magics[name] = val

    lengths: dict[str, int] = {}
    for name, val_s in re.findall(r"pub const ([A-Z0-9_]+_LEN):\s*usize\s*=\s*([0-9_]+);", layout_rs):
        lengths[name] = int(val_s.replace("_", ""))
    for name, val_s in re.findall(r"assert!\(([A-Z0-9_]+_LEN)\s*==\s*([0-9_]+)", layout_rs):
        lengths[name] = int(val_s.replace("_", ""))
    required_lengths = (
        "POOL_STATE_LEN",
        "SENTINEL_LEN",
        "GUARDIAN_LEN",
        "VAULT_GUARD_LEN",
        "ROOT_CHECKPOINT_LEN",
        "KEM_KEY_REGISTRY_LEN",
        "TREE_STATE_LEN",
        "BUNDLE_PAGE_LEN",
        "SIBLING_PAGE_LEN",
        "SUBROOT_PAGE_LEN",
        "MEMO_PAGE_LEN",
        "KEM_PAGE_LEN",
        "NF_PAGE_LEN",
        "ROOT_HISTORY_LEN",
    )
    missing_lengths = [k for k in required_lengths if k not in lengths]
    if missing_lengths:
        raise RuntimeError(f"Could not parse account lengths from layout.rs: {missing_lengths}")

    return {
        "program_id": program_id,
        "errors": errors,
        "tags": tags,
        "seeds": seeds,
        "magics": magics,
        "lengths": lengths,
    }


ERROR_DOCS: dict[str, str] = {
    "InvalidInstruction": "Malformed instruction tag (legacy v1 tags 0x00..=0x0A fail closed), length, flags, or argument encoding.",
    "InvalidPda": "Account address does not match expected `audren_pq1_*` PDA derivation.",
    "InvalidAccount": "Missing, unwritable, wrong-owner, or aliased account.",
    "InvalidTree": "Invalid or uninitialized unified `TreeState` account.",
    "BundlePageFull": "Active `BundlePage` has reached 318 bundle commitments.",
    "BundlePageMismatch": "Provided `BundlePage` sequence does not match active `next_bundle_index`.",
    "SubrootPageMismatch": "Provided `SubrootPage` sequence does not match active `subroot_count`.",
    "InvalidRootRing": "Root ring selector must be 0 (`slot_ring`) or 1 (`epoch_ring`).",
    "RootIndexOutOfBounds": "Referenced `GlobalRootHistory` ring index is out of bounds or unpopulated.",
    "RootHistoryMismatch": "Referenced `GlobalRootHistory` account is uninitialized, corrupted, or belongs to another pool.",
    "ProofVerificationFailed": "BLS12-381 Groth16 proof verification or `ctx_hash` binding failed.",
    "InvalidVkId": "Verifying key identifier is unsupported or retired.",
    "NullifierAlreadyUsed": "`NullifierPDA` already exists (note already spent).",
    "PoseidonFailed": "In-program Poseidon2(t=3) BLS12-381 compression or canonical Fr check failed.",
    "SlippageExceeded": "Measured net vault output is zero or below `min_amount_out` after fees.",
    "CustodyInvariantViolated": "Pool custody accounting invariant failed.",
    "Overflow": "Checked integer arithmetic overflow or forest capacity exceeded.",
    "InsufficientVaultBalance": "Custody vault or `RentVault` holds insufficient balance (or `OpenPage` `payer_deficit` exceeds `max_payer_deficit`).",
    "MemoPageFull": "Active `MemoPage` has reached 80 note entries.",
    "MemoPageMismatch": "Provided `MemoPage` sequence does not match active `next_memo_index`.",
    "InvalidTokenAccount": "Invalid SPL / Token-2022 mint, canonical custody/escrow ATA, delegate, `close_authority`, or TLV extension.",
    "ForbiddenRouterAccount": "Forbidden Audren custody, program, or relayer fee account smuggled into `router_accounts`.",
    "EscrowNotDrained": "External DeFi CPI did not spend input or left unconsumed input exceeding the 10 bps dust cap (set `EXEC_FLAG_REFUND_LEFTOVER` for lossless partial-fill refunds).",
    "NullifierPageFull": "Active `NullifierPage` has reached 600 nullifier prefixes.",
    "NullifierPageMismatch": "Provided `NullifierPage` sequence does not match active `nf_count`.",
    "InvalidEscrowShard": "Escrow shard index must be in `0..16`.",
    "InvalidFieldElement": "32-byte input is not a canonical BLS12-381 scalar (`< Fr` modulus).",
    "PoolPaused": "Pool is paused (`PAUSE_SOFT` allows full exits & `OpenPage`) or cryptographically hard-frozen (`PAUSE_HARD_FREEZE` blocks all spends including full exits).",
    "Unauthorized": "Required authority, upgrade authority, or guardian signer is missing, renounced, or mismatched.",
    "PageSeqOutOfRange": "`OpenPage` sequence exceeds allowed lookahead bound (`cur_seq`, or `cur_seq + 1` once occupancy reaches per-page threshold: Bundle 286/318, Sibling 47/53, Subroot 286/318, Memo 72/80, KemEnvelope 6/9, Nullifier 540/600; `cur_seq + 2` rejected).",
    "InvalidTargetProgram": "Target program must be executable and cannot be Audren, System, Token, Token-2022, ATA, or ElGamal Registry.",
    "EscrowAuthorityAltered": "Target CPI altered `swap_escrow` owner, data length, or drained lamports.",
    "EscrowAccountAltered": "Target CPI altered an escrow token account owner, delegate, `close_authority`, TLV, or size.",
    "OutflowCapExceeded": "Public withdrawal or `ExecViaEscrow` input outflow exceeded the mint's active `VaultGuard` rolling token-bucket cap or per-transaction cap.",
    "PoolFull": "Unified height-26 Regular Redundant Binary Forest has reached `MAX_BUNDLES` (100,663,295 bundles).",
    "SiblingPageFull": "Active `SiblingPage` has reached 53 verified `SiblingRecord`s.",
    "SiblingPageMismatch": "Provided `SiblingPage` sequence does not match active `next_sibling_index`.",
    "KemPageFull": "Active `KemEnvelopePage` has reached 9 X-Wing (`1,120 B`) capsules.",
    "KemPageMismatch": "Provided `KemEnvelopePage` sequence does not match active `next_kem_index`.",
    "TimelockActive": "A timelocked governance action is pending or its ETA slot has not been reached.",
    "TimelockMismatch": "Executed governance action does not match the queued timelock kind or SHA-256 action hash.",
    "InvalidKemBinding": "X-Wing KEM capsule `kem_id = SHA-256(\"audren/pq1/kem_id\" || kem_ct)` does not match the memo header `ephemeral_pk[32]` binding.",
}


def num_t(fmt: str) -> dict:
    return {"kind": "numberTypeNode", "format": fmt, "endian": "le"}


def bytes_t() -> dict:
    return {"kind": "bytesTypeNode"}


def fixed_bytes_t(size: int) -> dict:
    return {"kind": "fixedSizeTypeNode", "size": size, "type": bytes_t()}


def fixed_array_t(item: dict, count: int) -> dict:
    return {
        "kind": "arrayTypeNode",
        "item": item,
        "count": {"kind": "fixedCountNode", "value": count},
    }


def pubkey_t() -> dict:
    return {"kind": "publicKeyTypeNode"}


def field(name: str, typ: dict, docs: list[str] | None = None) -> dict:
    node = {"kind": "structFieldTypeNode", "name": name, "type": typ}
    if docs:
        node["docs"] = docs
    return node


def const_seed(ascii_str: str) -> dict:
    return {
        "kind": "constantPdaSeedNode",
        "type": fixed_bytes_t(len(ascii_str)),
        "value": {"kind": "bytesValueNode", "encoding": "utf8", "data": ascii_str},
    }


def var_seed(name: str, typ: dict) -> dict:
    return {"kind": "variablePdaSeedNode", "name": name, "type": typ}


def pda_node(name: str, seeds: list[dict], docs: list[str]) -> dict:
    return {"kind": "pdaNode", "name": name, "docs": docs, "seeds": seeds}


def account_node(name: str, magic: str, size: int, fields: list[dict], docs: list[str]) -> dict:
    return {
        "kind": "accountNode",
        "name": name,
        "docs": docs,
        "size": size,
        "discriminators": [
            {
                "kind": "constantDiscriminatorNode",
                "offset": 0,
                "constant": {
                    "kind": "constantValueNode",
                    "type": fixed_bytes_t(len(magic)),
                    "value": {"kind": "bytesValueNode", "encoding": "utf8", "data": magic},
                },
            }
        ],
        "data": {"kind": "structTypeNode", "fields": fields},
    }


def ix_acc(
    name: str,
    is_writable: bool,
    is_signer: bool,
    docs: list[str],
    is_optional: bool = False,
) -> dict:
    return {
        "kind": "instructionAccountNode",
        "name": name,
        "isWritable": is_writable,
        "isSigner": is_signer,
        "isOptional": is_optional,
        "docs": docs,
    }


def ix_arg(name: str, typ: dict, docs: list[str] | None = None) -> dict:
    node = {"kind": "instructionArgumentNode", "name": name, "type": typ}
    if docs:
        node["docs"] = docs
    return node


def ix_node(name: str, tag: int, docs: list[str], accounts: list[dict], arguments: list[dict]) -> dict:
    tag_arg = {
        "kind": "instructionArgumentNode",
        "name": "tag",
        "type": num_t("u8"),
        "defaultValue": {"kind": "numberValueNode", "number": tag},
        "defaultValueStrategy": "omitted",
    }
    return {
        "kind": "instructionNode",
        "name": name,
        "docs": docs,
        "discriminators": [
            {
                "kind": "constantDiscriminatorNode",
                "offset": 0,
                "constant": {
                    "kind": "constantValueNode",
                    "type": num_t("u8"),
                    "value": {"kind": "numberValueNode", "number": tag},
                },
            }
        ],
        "accounts": accounts,
        "arguments": [tag_arg, *arguments],
    }


def camel(name: str) -> str:
    return name[0].lower() + name[1:]


def pascal(name: str) -> str:
    return name[0].upper() + name[1:]


def snake(name: str) -> str:
    return re.sub(r"(?<!^)(?=[A-Z])", "_", name).lower()


def build_audren_codama(core: dict) -> dict:
    seeds = core["seeds"]
    magics = core["magics"]
    tags = core["tags"]

    pdas = [
        pda_node("poolState", [const_seed(seeds["POOL_SEED"]), var_seed("poolId", num_t("u32"))], ["Global v2 pool configuration & selective timelock PDA (256 B)."]),
        pda_node("vaultAuthority", [const_seed(seeds["VAULT_AUTH_SEED"]), var_seed("poolId", num_t("u32"))], ["Unified WSOL / Classic SPL / Token-2022 custody vault ATA owner PDA."]),
        pda_node("treeState", [const_seed(seeds["TREE_SEED"]), var_seed("poolId", num_t("u32"))], ["Unified H=26 Regular Redundant Binary Forest + 4-ary SHA-256 frontier PDA (4,816 B)."]),
        pda_node("rentVault", [const_seed(seeds["RENT_VAULT_SEED"]), var_seed("poolId", num_t("u32"))], ["Self-funding pool page rent sentinel PDA (16 B)."]),
        pda_node("globalRootHistory", [const_seed(seeds["ROOTS_SEED"]), var_seed("poolId", num_t("u32"))], ["Protocol-automated dual-ring BLS12-381 `A_global` & SHA-256 root history PDA (10,144 B)."]),
        pda_node("bundlePage", [const_seed(seeds["BUNDLE_SEED"]), var_seed("poolId", num_t("u32")), var_seed("pageSeq", num_t("u64"))], ["Append-only 318 x 32 B bundle commitment page PDA (10,240 B)."]),
        pda_node("siblingPage", [const_seed(seeds["SIBLING_SEED"]), var_seed("poolId", num_t("u32")), var_seed("pageSeq", num_t("u64"))], ["Append-only 53 x 192 B verified `SiblingRecord` page PDA (10,240 B)."]),
        pda_node("subrootPage", [const_seed(seeds["SUBROOT_SEED"]), var_seed("poolId", num_t("u32")), var_seed("pageSeq", num_t("u64"))], ["Append-only 318 x 32 B cached height-8 binary subroots page PDA (10,240 B)."]),
        pda_node("memoPage", [const_seed(seeds["MEMO_SEED"]), var_seed("poolId", num_t("u32")), var_seed("pageSeq", num_t("u64"))], ["Append-only 80 x (106 B SoA memo + 16 B `MemoMeta`) page PDA (9,824 B)."]),
        pda_node("kemEnvelopePage", [const_seed(seeds["KEM_SEED"]), var_seed("poolId", num_t("u32")), var_seed("pageSeq", num_t("u64"))], ["Append-only 9 x 1,120 B X-Wing KEM capsule page PDA (10,144 B)."]),
        pda_node("kemKeyRegistry", [const_seed(seeds["KEM_KEY_SEED"]), var_seed("kemKeyHash", fixed_bytes_t(32))], ["Global permissionless X-Wing (`1,216 B`) public key registry PDA for compact `aud1...` addresses (1,248 B)."]),
        pda_node("nullifierPage", [const_seed(seeds["NF_PAGE_SEED"]), var_seed("poolId", num_t("u32")), var_seed("pageSeq", num_t("u64"))], ["Append-only 600 x 16 B nullifier prefix page PDA for ordinary-RPC spent sync (9,664 B)."]),
        pda_node("nullifier", [const_seed(seeds["NULLIFIER_SEED"]), var_seed("poolId", num_t("u32")), var_seed("nullifier", fixed_bytes_t(32))], ["Canonical 0-byte global spent-nullifier replay guard PDA."]),
        pda_node("swapEscrow", [const_seed(seeds["ESCROW_SEED"]), var_seed("poolId", num_t("u32")), var_seed("shardId", num_t("u8"))], ["Isolated DeFi CPI signer shard PDA (`0..16`)."]),
        pda_node("unwrapAccount", [const_seed(seeds["UNWRAP_SEED"]), var_seed("poolId", num_t("u32")), var_seed("nf0", fixed_bytes_t(32))], ["Ephemeral 1-shot WSOL unwrap token account PDA."]),
        pda_node("poolGuardian", [const_seed(seeds["GUARDIAN_SEED"]), var_seed("poolId", num_t("u32"))], ["Optional pause-escalation-only emergency guardian PDA (64 B)."]),
        pda_node("vaultGuard", [const_seed(seeds["VAULT_GUARD_SEED"]), var_seed("poolId", num_t("u32")), var_seed("mint", pubkey_t())], ["Per-mint rolling gross-outflow token-bucket circuit breaker PDA (96 B)."]),
        pda_node("rootCheckpoint", [const_seed(seeds["ROOT_CHECKPOINT_SEED"]), var_seed("poolId", num_t("u32")), var_seed("seedHash", fixed_bytes_t(32))], ["Permanent pause-exempt historical `(vk_id, a_global, sha256_root)` checkpoint PDA (128 B)."]),
    ]

    accounts = [
        account_node(
            "poolState",
            magics["POOL_MAGIC"],
            256,
            [
                field("magic", fixed_bytes_t(8)),
                field("version", num_t("u8")),
                field("bump", num_t("u8")),
                field("paused", num_t("u8")),
                field("reserved11", num_t("u8")),
                field("poolId", num_t("u32")),
                field("rootEpochInterval", num_t("u64")),
                field("vkId", num_t("u8")),
                field("vaultAuthBump", num_t("u8")),
                field("timelockPendingKind", num_t("u8")),
                field("rentVaultBump", num_t("u8")),
                field("authorityEpoch", num_t("u32")),
                field("authority", pubkey_t()),
                field("pendingAuthority", pubkey_t()),
                field("noteRentFee", num_t("u64")),
                field("nfRentFee", num_t("u64")),
                field("kemRentFee", num_t("u64")),
                field("timelockDelaySlots", num_t("u64")),
                field("timelockEtaSlot", num_t("u64")),
                field("timelockActionHash", fixed_bytes_t(32)),
                field("reserved168", fixed_bytes_t(88)),
            ],
            ["Global v2 pool configuration & selective governance timelock state (256 B; read-only on all deposits, spends, and DeFi swaps)."],
        ),
        account_node(
            "rentVault",
            magics["RENT_VAULT_MAGIC"],
            16,
            [
                field("magic", fixed_bytes_t(8)),
                field("poolId", num_t("u32")),
                field("bump", num_t("u8")),
                field("reserved", fixed_bytes_t(3)),
            ],
            ["Unified pool self-funding page rent sentinel (16 B)."],
        ),
        account_node(
            "treeState",
            magics["TREE_MAGIC"],
            4816,
            [
                field("magic", fixed_bytes_t(8)),
                field("version", num_t("u8")),
                field("bump", num_t("u8")),
                field("rentBump", num_t("u8")),
                field("pad0", num_t("u8")),
                field("poolId", num_t("u32")),
                field("nextBundleIndex", num_t("u64")),
                field("nextSiblingIndex", num_t("u64")),
                field("nextMemoIndex", num_t("u64")),
                field("nextKemIndex", num_t("u64")),
                field("nfCount", num_t("u64")),
                field("subrootCount", num_t("u64")),
                field("stableEpochId", num_t("u64")),
                field("stableBundleIndex", num_t("u64")),
                field("digits", fixed_bytes_t(26)),
                field("stableDigits", fixed_bytes_t(26)),
                field("reserved132", fixed_bytes_t(12)),
                field("livePeaks", fixed_array_t(fixed_bytes_t(32), 52)),
                field("stablePeaks", fixed_array_t(fixed_bytes_t(32), 52)),
                field("sha256Frontier", fixed_array_t(fixed_bytes_t(32), 42)),
            ],
            ["Unified H=26 Regular Redundant Binary Forest (52 live + 52 CoW stable peaks) and parallel 14-level 4-ary SHA-256 commitment frontier (4,816 B)."],
        ),
        account_node(
            "bundlePage",
            magics["BUNDLE_MAGIC"],
            10240,
            [
                field("magic", fixed_bytes_t(8)),
                field("version", num_t("u8")),
                field("bump", num_t("u8")),
                field("count", num_t("u16")),
                field("poolId", num_t("u32")),
                field("pageSeq", num_t("u64")),
                field("createdSlot", num_t("u64")),
                field("closedSlot", num_t("u64")),
                field("reserved", fixed_bytes_t(24)),
                field("bundles", fixed_array_t(fixed_bytes_t(32), 318)),
            ],
            ["Append-only 318 x 32 B bundle commitment page (10,240 B == 10 KiB CPI cap)."],
        ),
        account_node(
            "siblingPage",
            magics["SIBLING_MAGIC"],
            10240,
            [
                field("magic", fixed_bytes_t(8)),
                field("version", num_t("u8")),
                field("bump", num_t("u8")),
                field("count", num_t("u16")),
                field("poolId", num_t("u32")),
                field("pageSeq", num_t("u64")),
                field("createdSlot", num_t("u64")),
                field("closedSlot", num_t("u64")),
                field("reserved", fixed_bytes_t(24)),
                field("records", fixed_array_t(fixed_bytes_t(192), 53)),
            ],
            ["Append-only 53 x 192 B verified `SiblingRecord` page for multi-output `Transact`/`ExecViaEscrow` bundles (10,240 B == 10 KiB CPI cap)."],
        ),
        account_node(
            "subrootPage",
            magics["SUBROOT_MAGIC"],
            10240,
            [
                field("magic", fixed_bytes_t(8)),
                field("version", num_t("u8")),
                field("bump", num_t("u8")),
                field("count", num_t("u16")),
                field("poolId", num_t("u32")),
                field("pageSeq", num_t("u64")),
                field("createdSlot", num_t("u64")),
                field("closedSlot", num_t("u64")),
                field("reserved", fixed_bytes_t(24)),
                field("roots", fixed_array_t(fixed_bytes_t(32), 318)),
            ],
            ["Append-only 318 x 32 B cached height-8 (256-bundle) binary subroots page (10,240 B == 10 KiB CPI cap)."],
        ),
        account_node(
            "memoPage",
            magics["MEMO_MAGIC"],
            9824,
            [
                field("magic", fixed_bytes_t(8)),
                field("version", num_t("u8")),
                field("bump", num_t("u8")),
                field("count", num_t("u16")),
                field("poolId", num_t("u32")),
                field("pageSeq", num_t("u64")),
                field("createdSlot", num_t("u64")),
                field("closedSlot", num_t("u64")),
                field("reserved", fixed_bytes_t(24)),
                field("viewTags", fixed_array_t(fixed_bytes_t(2), 80)),
                field("ephemeralPks", fixed_array_t(fixed_bytes_t(32), 80)),
                field("ciphertexts", fixed_array_t(fixed_bytes_t(72), 80)),
                field("metas", fixed_array_t({"kind": "definedTypeLinkNode", "name": "memoMeta"}, 80)),
            ],
            ["Versioned Structure-of-Arrays 80 x (106 B memo + 16 B on-chain `MemoMeta`) page (9,824 B <= 10 KiB)."],
        ),
        account_node(
            "kemEnvelopePage",
            magics["KEM_PAGE_MAGIC"],
            10144,
            [
                field("magic", fixed_bytes_t(8)),
                field("version", num_t("u8")),
                field("bump", num_t("u8")),
                field("count", num_t("u16")),
                field("poolId", num_t("u32")),
                field("pageSeq", num_t("u64")),
                field("createdSlot", num_t("u64")),
                field("closedSlot", num_t("u64")),
                field("reserved", fixed_bytes_t(24)),
                field("capsules", fixed_array_t(fixed_bytes_t(1120), 9)),
            ],
            ["Append-only 9 x 1,120 B X-Wing (`draft-connolly-cfrg-xwing-kem-11`) ciphertext capsule page (10,144 B <= 10 KiB)."],
        ),
        account_node(
            "kemKeyRegistry",
            magics["KEM_KEY_MAGIC"],
            1248,
            [
                field("magic", fixed_bytes_t(8)),
                field("version", num_t("u8")),
                field("bump", num_t("u8")),
                field("reserved", fixed_bytes_t(22)),
                field("xwingPk", fixed_bytes_t(1216)),
            ],
            ["Immutable, globally shared X-Wing (`1,216 B`) public key registry entry keyed by `SHA-256(xwing_pk)` (1,248 B)."],
        ),
        account_node(
            "nullifierPage",
            magics["NF_PAGE_MAGIC"],
            9664,
            [
                field("magic", fixed_bytes_t(8)),
                field("version", num_t("u8")),
                field("bump", num_t("u8")),
                field("count", num_t("u16")),
                field("poolId", num_t("u32")),
                field("pageSeq", num_t("u64")),
                field("createdSlot", num_t("u64")),
                field("closedSlot", num_t("u64")),
                field("reserved", fixed_bytes_t(24)),
                field("prefixes", fixed_array_t(fixed_bytes_t(16), 600)),
            ],
            ["Append-only 600 x 16 B nullifier prefix page for zero-leakage ordinary-RPC wallet sync (9,664 B <= 10 KiB)."],
        ),
        account_node(
            "globalRootHistory",
            magics["ROOTS_MAGIC"],
            10144,
            [
                field("magic", fixed_bytes_t(8)),
                field("version", num_t("u8")),
                field("bump", num_t("u8")),
                field("vkId", num_t("u8")),
                field("sameSlotBumped", num_t("u8")),
                field("poolId", num_t("u32")),
                field("slotCursor", num_t("u16")),
                field("epochCursor", num_t("u16")),
                field("slotCount", num_t("u16")),
                field("epochCount", num_t("u16")),
                field("reserved24", fixed_bytes_t(8)),
                field("latestSlot", num_t("u64")),
                field("stableEpochId", num_t("u64")),
                field("stableSlot", num_t("u64")),
                field("epochInterval", num_t("u64")),
                field("latestSha256Root", fixed_bytes_t(32)),
                field("slotRing", fixed_array_t({"kind": "definedTypeLinkNode", "name": "slotRootEntry"}, 104)),
                field("epochRing", fixed_array_t({"kind": "definedTypeLinkNode", "name": "epochRootEntry"}, 44)),
            ],
            ["Protocol-automated dual-ring BLS12-381 `A_global` & SHA-256 root history (10,144 B <= 10 KiB; 104-entry slot ring + 44-entry epoch ring, updated atomically inline on every bundle append)."],
        ),
        account_node(
            "poolGuardian",
            magics["GUARDIAN_MAGIC"],
            64,
            [
                field("magic", fixed_bytes_t(8)),
                field("version", num_t("u8")),
                field("bump", num_t("u8")),
                field("pad", fixed_bytes_t(2)),
                field("poolId", num_t("u32")),
                field("guardian", pubkey_t()),
                field("authorityEpoch", num_t("u32")),
                field("reserved", fixed_bytes_t(12)),
            ],
            ["Optional pause-escalation-only emergency responder PDA (64 B; can escalate pause level or cancel a pending timelock while `guardian.authority_epoch == pool.authority_epoch`)."],
        ),
        account_node(
            "vaultGuard",
            magics["VAULT_GUARD_MAGIC"],
            96,
            [
                field("magic", fixed_bytes_t(8)),
                field("version", num_t("u8")),
                field("bump", num_t("u8")),
                field("enabled", num_t("u8")),
                field("pad", fixed_bytes_t(1)),
                field("poolId", num_t("u32")),
                field("mint", pubkey_t()),
                field("maxOutflow", num_t("u64")),
                field("windowSlots", num_t("u64")),
                field("usedOutflow", num_t("u64")),
                field("lastSlot", num_t("u64")),
                field("maxSingleTx", num_t("u64")),
                field("reserved", fixed_bytes_t(8)),
            ],
            ["Per-mint rolling gross-outflow token-bucket circuit breaker (96 B; mandatory on `Transact` public withdrawals and `ExecViaEscrow` input legs)."],
        ),
        account_node(
            "rootCheckpoint",
            magics["ROOT_CHECKPOINT_MAGIC"],
            128,
            [
                field("magic", fixed_bytes_t(8)),
                field("version", num_t("u8")),
                field("vkId", num_t("u8")),
                field("ringKind", num_t("u8")),
                field("bump", num_t("u8")),
                field("poolId", num_t("u32")),
                field("rootSlot", num_t("u64")),
                field("aGlobal", fixed_bytes_t(48)),
                field("sha256Root", fixed_bytes_t(32)),
                field("archivedSlot", num_t("u64")),
                field("reserved", fixed_bytes_t(16)),
            ],
            ["Permanent, permissionless, pause-exempt historical `(vk_id, a_global, sha256_root)` checkpoint (128 B) enabling indefinite Mode 3 verification and future post-quantum STARK cutover."],
        ),
    ]

    defined_types: list[dict] = [
        {
            "kind": "definedTypeNode",
            "name": "slotRootEntry",
            "docs": ["Single slot-ring entry inside `GlobalRootHistory` (56 B: `a_global[48] || slot[8]`)."],
            "type": {
                "kind": "structTypeNode",
                "fields": [
                    field("aGlobal", fixed_bytes_t(48)),
                    field("slot", num_t("u64")),
                ],
            },
        },
        {
            "kind": "definedTypeNode",
            "name": "epochRootEntry",
            "docs": ["Single epoch-ring entry inside `GlobalRootHistory` (96 B: `a_global[48] || sha256_root[32] || slot[8] || pad[8]`)."],
            "type": {
                "kind": "structTypeNode",
                "fields": [
                    field("aGlobal", fixed_bytes_t(48)),
                    field("sha256Root", fixed_bytes_t(32)),
                    field("slot", num_t("u64")),
                    field("pad", num_t("u64")),
                ],
            },
        },
        {
            "kind": "definedTypeNode",
            "name": "memoMeta",
            "docs": ["On-chain-stamped 16 B metadata inside `MemoPage.metas[slot]` binding each memo slot to its exact bundle, sibling, and KEM indices."],
            "type": {
                "kind": "structTypeNode",
                "fields": [
                    field("bundleIndex", num_t("u32")),
                    field("siblingIndex", num_t("u32")),
                    field("kemIndex", num_t("u32")),
                    field("bundleKind", num_t("u8")),
                    field("slotInBundle", num_t("u8")),
                    field("flags", num_t("u8")),
                    field("reserved", num_t("u8")),
                ],
            },
        },
    ]

    instructions = [
        ix_node(
            "initPool",
            tags["TAG_INIT_POOL"],
            ["Initialize unified v2 PoolState (256 B, PROTOCOL_VERSION = 2), GlobalRootHistory (10,144 B), TreeState (4,816 B), RentVault (16 B), and all 6 seq-0 pages atomically in a single transaction. Supports separate fee_payer and pool authority; Pool #0 requires verified upgrade_authority signature against BPF-Loader-Upgradeable ProgramData."],
            [
                ix_acc("feePayer", True, True, ["Rent & transaction fee payer."]),
                ix_acc("poolState", True, False, ["PoolState PDA."]),
                ix_acc("roots", True, False, ["GlobalRootHistory PDA (writable when !ZERO_OUTPUT || changeMask != 0 || REFUND_LEFTOVER; read-only on pure zero-output calls)."]),
                ix_acc("treeState", True, False, ["Unified TreeState PDA."]),
                ix_acc("rentVault", True, False, ["Pool RentVault sentinel PDA."]),
                ix_acc("bundlePage0", True, False, ["Initial BundlePage(seq=0) PDA."]),
                ix_acc("siblingPage0", True, False, ["Initial SiblingPage(seq=0) PDA."]),
                ix_acc("subrootPage0", True, False, ["Initial SubrootPage(seq=0) PDA."]),
                ix_acc("memoPage0", True, False, ["Initial MemoPage(seq=0) PDA."]),
                ix_acc("kemPage0", True, False, ["Initial KemEnvelopePage(seq=0) PDA."]),
                ix_acc("nfPage0", True, False, ["Initial NullifierPage(seq=0) PDA."]),
                ix_acc("systemProgram", False, False, ["System Program."]),
                ix_acc("programAccount", False, False, ["Executable Audren program account (required for pool_id == 0)."], is_optional=True),
                ix_acc("programData", False, False, ["BPF-Loader-Upgradeable ProgramData account (required for pool_id == 0)."], is_optional=True),
                ix_acc("upgradeAuthority", False, True, ["Optional separate upgrade authority signer when fee_payer != upgrade_authority (pool_id == 0)."], is_optional=True),
            ],
            [
                ix_arg("poolId", num_t("u32")),
                ix_arg("authority", pubkey_t()),
                ix_arg("rootEpochInterval", num_t("u64")),
                ix_arg("noteRentFee", num_t("u64")),
                ix_arg("nfRentFee", num_t("u64")),
                ix_arg("kemRentFee", num_t("u64")),
                ix_arg("timelockDelaySlots", num_t("u64")),
            ],
        ),
        ix_node(
            "openPage",
            tags["TAG_OPEN_PAGE"],
            ["Idempotent, lookahead-gated (Bundle 286/318, Sibling 47/53, Subroot 286/318, Memo 72/80, KemEnvelope 6/9, Nullifier 540/600), pause-exempt, RentVault-subsidized page opener covering all 6 page kinds (Bundle, Sibling, Subroot, Memo, KemEnvelope, Nullifier) with explicit `max_payer_deficit` protection."],
            [
                ix_acc("payer", True, True, ["Permissionless cranker / bounded fallback rent payer."]),
                ix_acc("poolState", False, False, ["PoolState PDA (read-only)."]),
                ix_acc("treeState", False, False, ["TreeState PDA (read-only)."]),
                ix_acc("rentVault", True, False, ["Pool RentVault PDA."]),
                ix_acc("targetPage", True, False, ["BundlePage / SiblingPage / SubrootPage / MemoPage / KemEnvelopePage / NullifierPage PDA."]),
                ix_acc("systemProgram", False, False, ["System Program."]),
            ],
            [
                ix_arg("pageKind", num_t("u8"), ["0=Bundle, 1=Sibling, 2=Subroot, 3=Memo, 4=KemEnvelope, 5=Nullifier."]),
                ix_arg("poolId", num_t("u32")),
                ix_arg("pageSeq", num_t("u64")),
                ix_arg("maxPayerDeficit", num_t("u64")),
            ],
        ),
        ix_node(
            "deposit",
            tags["TAG_DEPOSIT"],
            ["Unified deposit for Native SOL (`DEPOSIT_FLAG_NATIVE_SOL` + `SyncNative`) and Classic SPL / Token-2022 (net TransferFee + active TransferHook) into canonical `vault_auth` ATA, supporting separate `rent_payer` (`0x10`), dynamic `AUDQDYN1` memo stamping (`0x20`), optional X-Wing KEM capsule (`0x40`), and inline Regular Redundant Binary Forest + `A_global` + SHA-256 update."],
            [
                ix_acc("depositor", True, True, ["Depositor signer (may be read-only when !NATIVE_SOL && SEPARATE_RENT_PAYER)."]),
                ix_acc("poolState", False, False, ["PoolState PDA (read-only)."]),
                ix_acc("roots", True, False, ["GlobalRootHistory PDA (updated atomically)."]),
                ix_acc("vaultAuthority", False, False, ["Unified vault_auth PDA."]),
                ix_acc("mint", False, False, ["WSOL, Classic SPL, or Token-2022 Mint."]),
                ix_acc("sourceAccount", True, False, ["Depositor pubkey (NATIVE_SOL) or depositor token account."]),
                ix_acc("vaultAta", True, False, ["Canonical vault_auth ATA for mint."]),
                ix_acc("tokenProgram", False, False, ["Classic SPL Token or Token-2022 program."]),
                ix_acc("treeState", True, False, ["Unified TreeState PDA."]),
                ix_acc("rentVault", True, False, ["Pool RentVault PDA."]),
                ix_acc("bundlePage", True, False, ["Active BundlePage PDA."]),
                ix_acc("subrootPage", True, False, ["Active SubrootPage PDA."]),
                ix_acc("memoPage", True, False, ["Active MemoPage PDA."]),
                ix_acc("systemProgram", False, False, ["System Program."]),
                ix_acc("kemPage", True, False, ["Active KemEnvelopePage PDA (required when DEPOSIT_FLAG_KEM_CAPSULE is set)."], is_optional=True),
                ix_acc("nextBundlePage", True, False, ["Optional rollover BundlePage."], is_optional=True),
                ix_acc("nextMemoPage", True, False, ["Optional rollover MemoPage."], is_optional=True),
                ix_acc("nextKemPage", True, False, ["Optional rollover KemEnvelopePage."], is_optional=True),
                ix_acc("rentPayer", True, True, ["Optional separate writable System-owned rent payer when DEPOSIT_FLAG_SEPARATE_RENT_PAYER is set."], is_optional=True),
            ],
            [
                ix_arg("poolId", num_t("u32")),
                ix_arg("flags", num_t("u8"), ["bit0=nextBundle, bit1=nextMemo, bit2=FEE_FROM_AMOUNT, bit3=NATIVE_SOL, bit4=SEPARATE_RENT_PAYER, bit5=DYNAMIC_MEMO, bit6=KEM_CAPSULE, bit7=nextKem."]),
                ix_arg("amount", num_t("u64")),
                ix_arg("userPre", fixed_bytes_t(32)),
                ix_arg("memo106", fixed_bytes_t(106)),
                ix_arg("optionalKemCt", bytes_t(), ["Optional 1,120 B X-Wing ciphertext when DEPOSIT_FLAG_KEM_CAPSULE is set."]),
            ],
        ),
        ix_node(
            "registerKemKey",
            tags["TAG_REGISTER_KEM_KEY"],
            ["Permissionless, idempotent registration of a 1,216 B X-Wing public key into its content-addressed `KemKeyRegistry` PDA (`seeds: audren_pq1_kemkey, SHA-256(xwing_pk)`), enabling compact `aud1...` short addresses."],
            [
                ix_acc("payer", True, True, ["Rent payer for the 1,248 B KemKeyRegistry account."]),
                ix_acc("kemKeyRegistry", True, False, ["KemKeyRegistry PDA."]),
                ix_acc("systemProgram", False, False, ["System Program."]),
            ],
            [
                ix_arg("xwingPk", fixed_bytes_t(1216)),
            ],
        ),
        ix_node(
            "transact",
            tags["TAG_TRANSACT"],
            [
                "Unified 2-in -> 3-out BLS12-381 Groth16 private transfer (0..=2 X-Wing capsules + PQ symmetric self-memos, verified `SiblingRecord` recording) or public withdrawal (incl. atomic WSOL unwrap, mandatory `VaultGuard` check, soft-pause-exempt full exit with read-only `GlobalRootHistory`, and `PAUSE_HARD_FREEZE` halt).",
                "Ordered remaining accounts after `systemProgram`: [public outflow when `assetMode == 1`: `vaultAuthority`, `mint`, `vaultAta`, `tokenProgram`, `recipient`, `relayerFeeAccount`, `vaultGuard`, optional `unwrapTemp` when `UNWRAP_WSOL`] || [optional `kemPage` when `kemMask != 0`] || [optional rollover pages: `nextBundlePage`, `nextSiblingPage`, `nextMemoPage`, `nextKemPage`, `nextNfPage` per `flags`] || [optional Token-2022 transfer hook accounts]. Conditional writability: `roots`, `bundlePage`, `siblingPage`, `subrootPage`, and `memoPage` are writable only when `outputMask != 0` and read-only on full exits (`outputMask == 0`).",
            ],
            [
                ix_acc("payer", True, True, ["Transaction fee & nullifier rent payer."]),
                ix_acc("poolState", False, False, ["PoolState PDA (read-only)."]),
                ix_acc("roots", True, False, ["GlobalRootHistory PDA (writable when output_mask != 0; read-only on full exits)."]),
                ix_acc("nullifier0", True, False, ["Primary NullifierPDA."]),
                ix_acc("nullifier1", True, False, ["Secondary NullifierPDA (or System Program when economy nf1 == 0)."]),
                ix_acc("treeState", True, False, ["Unified TreeState PDA."]),
                ix_acc("rentVault", True, False, ["Pool RentVault PDA."]),
                ix_acc("bundlePage", True, False, ["Active BundlePage PDA."]),
                ix_acc("siblingPage", True, False, ["Active SiblingPage PDA."]),
                ix_acc("subrootPage", True, False, ["Active SubrootPage PDA."]),
                ix_acc("memoPage", True, False, ["Active MemoPage PDA."]),
                ix_acc("nfPage", True, False, ["Active NullifierPage PDA."]),
                ix_acc("systemProgram", False, False, ["System Program."]),
            ],
            [
                ix_arg("poolId", num_t("u32")),
                ix_arg("vkId", num_t("u8")),
                ix_arg("outputMask", num_t("u8")),
                ix_arg("assetMode", num_t("u8"), ["0=Private, 1=Public."]),
                ix_arg("flags", num_t("u8"), ["bit0=nextMemo, bit1=nextKem, bit2=nextNf, bit3=UNWRAP_WSOL, bit4=nextBundle, bit5=nextSibling."]),
                ix_arg("kemMask", num_t("u8"), ["Subset of outputMask with popcount <= 2."]),
                ix_arg("rootRingKind", num_t("u8"), ["0=slot_ring (0..104), 1=epoch_ring (0..44)."]),
                ix_arg("rootRingIdx", num_t("u8")),
                ix_arg("proof192", fixed_bytes_t(192)),
                ix_arg("nf0", fixed_bytes_t(32)),
                ix_arg("nf1", fixed_bytes_t(32)),
                ix_arg("cm0", fixed_bytes_t(32)),
                ix_arg("cm1", fixed_bytes_t(32)),
                ix_arg("cm2", fixed_bytes_t(32)),
                ix_arg("bInner", fixed_bytes_t(32)),
                ix_arg("publicAmountOut", num_t("u64")),
                ix_arg("relayerFeeAmount", num_t("u64")),
                ix_arg("memosAndKemCts", bytes_t(), ["Concatenated popcount(outputMask) * 106 B memos followed by popcount(kemMask) * 1,120 B X-Wing ciphertexts."]),
            ],
        ),
        ix_node(
            "execViaEscrow",
            tags["TAG_EXEC_VIA_ESCROW"],
            [
                "Protocol-neutral atomic SPL / Token-2022 / Native SOL DeFi CPI behind WatchedEscrowBuf firewall with mandatory `VaultGuard` outflow check, BLS12-381 Groth16 verification, lossless `AUDQRFD1` leftover refunds, optional X-Wing output capsule, verified `SiblingRecord` recording, and inline forest + `A_global` + SHA-256 update.",
                "Ordered remaining accounts after `inVaultGuard`: [optional `inRelayerFeeAccount` when `relayerFeeAmount > 0 && !FEE_ON_OUTPUT`] || `out_leg` (`outVaultAuthority`, `outMint`, `outVaultAta`, `outEscrowSlot`, `outTokenProgram`, [optional `outRelayerFeeAccount` when `FEE_ON_OUTPUT`]) || [optional `kemPage` when `OUT_KEM_CAPSULE`] || [optional rollover pages: `nextBundlePage`, `nextSiblingPage`, `nextMemoPage`, `nextKemPage`, `nextNfPage`] || `routerAccounts` || [optional separate Token-2022 hook accounts]. Conditional writability: `roots`, `bundlePage`, `siblingPage`, `subrootPage`, and `memoPage` are writable only when outputs are written (`!ZERO_OUTPUT || changeMask != 0 || REFUND_LEFTOVER`) and read-only on zero-output no-change no-refund calls.",
            ],
            [
                ix_acc("payer", True, True, ["Transaction fee & nullifier rent payer (never signs router CPI)."]),
                ix_acc("poolState", False, False, ["PoolState PDA (read-only)."]),
                ix_acc("roots", True, False, ["GlobalRootHistory PDA (writable when !ZERO_OUTPUT || changeMask != 0 || REFUND_LEFTOVER; read-only on pure zero-output calls)."]),
                ix_acc("nullifier0", True, False, ["Primary NullifierPDA."]),
                ix_acc("nullifier1", True, False, ["Secondary NullifierPDA (or System Program when economy nf1 == 0)."]),
                ix_acc("treeState", True, False, ["Unified TreeState PDA."]),
                ix_acc("rentVault", True, False, ["Pool RentVault PDA."]),
                ix_acc("bundlePage", True, False, ["Active BundlePage PDA."]),
                ix_acc("siblingPage", True, False, ["Active SiblingPage PDA."]),
                ix_acc("subrootPage", True, False, ["Active SubrootPage PDA."]),
                ix_acc("memoPage", True, False, ["Active MemoPage PDA."]),
                ix_acc("nfPage", True, False, ["Active NullifierPage PDA."]),
                ix_acc("swapEscrow", True, False, ["Isolated swap_escrow shard PDA (sole router CPI signer)."]),
                ix_acc("routerProgram", False, False, ["Executable external DeFi target program."]),
                ix_acc("systemProgram", False, False, ["System Program."]),
                ix_acc("inVaultAuthority", False, False, ["Unified vault_auth PDA (input leg)."]),
                ix_acc("inMint", False, False, ["Input leg SPL / Token-2022 / WSOL Mint."]),
                ix_acc("inVaultAta", True, False, ["Canonical input vault_auth ATA."]),
                ix_acc("inEscrowSlot", True, False, ["Canonical input swap_escrow ATA (or unwrapTemp PDA when NATIVE_SOL_IN)."]),
                ix_acc("inTokenProgram", False, False, ["Input leg SPL Token or Token-2022 program."]),
                ix_acc("inVaultGuard", True, False, ["Per-mint input VaultGuard PDA (or uninitialized canonical PDA)."]),
            ],
            [
                ix_arg("poolId", num_t("u32")),
                ix_arg("vkId", num_t("u8")),
                ix_arg("escrowShard", num_t("u8")),
                ix_arg("changeMask", num_t("u8")),
                ix_arg("flags", num_t("u8")),
                ix_arg("rootRingKind", num_t("u8")),
                ix_arg("rootRingIdx", num_t("u8")),
                ix_arg("proof192", fixed_bytes_t(192)),
                ix_arg("nf0", fixed_bytes_t(32)),
                ix_arg("nf1", fixed_bytes_t(32)),
                ix_arg("cm0", fixed_bytes_t(32)),
                ix_arg("cm1", fixed_bytes_t(32)),
                ix_arg("execPre", fixed_bytes_t(32)),
                ix_arg("outPre", fixed_bytes_t(32)),
                ix_arg("rfdPre", fixed_bytes_t(32)),
                ix_arg("amountIn", num_t("u64")),
                ix_arg("minAmountOut", num_t("u64")),
                ix_arg("relayerFeeAmount", num_t("u64")),
                ix_arg("outStealthOwner", fixed_bytes_t(32)),
                ix_arg("outBlinding", fixed_bytes_t(32)),
                ix_arg("dynMemoHead34", fixed_bytes_t(34)),
                ix_arg("dynMask72", fixed_bytes_t(72)),
                ix_arg("routerIxDataLen", num_t("u16"), ["Byte length of external router_ix_data in trailing payload."]),
                ix_arg("routerIxMemosAndKem", bytes_t(), ["Raw unprefixed tail: [extFlags(1)?] || [explicitRouterAccCount(1)?] || routerIxData[routerIxDataLen] || changeMemos[popcount(changeMask)*106] || [outKemCt(1120)?]."]),
            ],
        ),
        ix_node(
            "setPaused",
            tags["TAG_SET_PAUSED"],
            ["Set pool pause level (`0=PAUSE_OPEN`, `1=PAUSE_SOFT`, `2=PAUSE_HARD_FREEZE`). Pause escalation is immediate for authority or `PoolGuardian`; unpausing/de-escalating honors selective timelock when `timelock_delay_slots > 0`."],
            [
                ix_acc("signer", False, True, ["Pool authority or configured PoolGuardian signer."]),
                ix_acc("poolState", True, False, ["PoolState PDA."]),
                ix_acc("poolGuardian", False, False, ["Optional PoolGuardian PDA (required when signed by guardian)."], is_optional=True),
            ],
            [
                ix_arg("poolId", num_t("u32")),
                ix_arg("pauseLevel", num_t("u8")),
            ],
        ),
        ix_node(
            "updatePool",
            tags["TAG_UPDATE_POOL"],
            [
                "Pool governance & selective timelock controller: update rent fees (0), propose/accept/renounce authority (1..3), configure `PoolGuardian` (4) or per-mint `VaultGuard` (5), set timelock delay (6), queue/cancel timelock (7..8), or execute timelocked in-place Groth16 VK rotation (`RotateVk`, 9).",
                "Per-action accounts: SetGuardian (4) = [authority, poolState, poolGuardian(w), systemProgram, optional rentPayer(w,s)]; SetVaultGuard (5) = [authority, poolState, vaultGuard(w), mint, systemProgram, optional rentPayer(w,s)]; RotateVk (9) = [authority, poolState(w), treeState(w), roots(w)]; CancelTimelock (8) = [signer(s), poolState(w), optional poolGuardian(r)].",
            ],
            [
                ix_acc("signer", True, True, ["Pool authority (or pending_authority for AcceptAuthority; or PoolGuardian for CancelTimelock; read-only allowed when separate rentPayer funds SetGuardian/SetVaultGuard)."]),
                ix_acc("poolState", True, False, ["PoolState PDA."]),
                ix_acc("auxAccount0", True, False, ["Optional PoolGuardian (w) / VaultGuard (w) / TreeState (w) PDA depending on action."], is_optional=True),
                ix_acc("auxAccount1", True, False, ["Optional GlobalRootHistory (w) / Mint (r) / SystemProgram (r) depending on action."], is_optional=True),
                ix_acc("auxAccount2", False, False, ["Optional SystemProgram (r, non-signer) for SetVaultGuard (5), OR separate rentPayer (w, s) for SetGuardian (4)."], is_optional=True),
                ix_acc("auxAccount3", True, True, ["Optional separate rentPayer (w, s) for SetVaultGuard (5)."], is_optional=True),
            ],
            [
                ix_arg("poolId", num_t("u32")),
                ix_arg("action", num_t("u8"), ["0=Params, 1=ProposeAuthority, 2=AcceptAuthority, 3=RenounceAuthority, 4=SetGuardian, 5=SetVaultGuard, 6=SetTimelockDelay, 7=QueueTimelock, 8=CancelTimelock, 9=RotateVk."]),
                ix_arg("payload", bytes_t()),
            ],
        ),
        ix_node(
            "tripSoundnessCanary",
            tags["TAG_TRIP_SOUNDNESS_CANARY"],
            ["Permissionless cryptographic BLS12-381 soundness circuit breaker: anyone presenting a valid Groth16 proof for the provably unsatisfiable `canary_flag = 1`, `public_amount_out = 0` public input (`audren/pq1/canary`) immediately sets `PoolState.paused = PAUSE_HARD_FREEZE (2)` (works even if authority was renounced)."],
            [
                ix_acc("poolState", True, False, ["PoolState PDA (writable, zero signer required)."]),
            ],
            [
                ix_arg("poolId", num_t("u32")),
                ix_arg("vkId", num_t("u8")),
                ix_arg("proof192", fixed_bytes_t(192)),
            ],
        ),
        ix_node(
            "archiveRoot",
            tags["TAG_ARCHIVE_ROOT"],
            ["Permissionless, caller-funded, pause-exempt, idempotent instruction creating a permanent 128 B `RootCheckpoint` (`AUDQCP01`) PDA binding `(vk_id, a_global, sha256_root)` from `GlobalRootHistory` (keeps `GlobalRootHistory` read-only)."],
            [
                ix_acc("payer", True, True, ["Caller funding the permanent 128 B RootCheckpoint rent."]),
                ix_acc("roots", False, False, ["GlobalRootHistory PDA (read-only)."]),
                ix_acc("rootCheckpoint", True, False, ["RootCheckpoint PDA (seeds: audren_pq1_root_cp, pool_id, seed_hash)."]),
                ix_acc("systemProgram", False, False, ["System Program."]),
            ],
            [
                ix_arg("poolId", num_t("u32")),
                ix_arg("ringKind", num_t("u8")),
                ix_arg("ringIdx", num_t("u8")),
                ix_arg("expectedAGlobal", fixed_bytes_t(48)),
                ix_arg("expectedSha256Root", fixed_bytes_t(32)),
            ],
        ),
    ]

    errors = [
        {
            "kind": "errorNode",
            "name": camel(name),
            "code": code,
            "message": ERROR_DOCS.get(name, name),
            "docs": [ERROR_DOCS.get(name, name)],
        }
        for name, code in core["errors"]
    ]

    return {
        "kind": "rootNode",
        "standard": "codama",
        "version": CODAMA_VERSION,
        "program": {
            "kind": "programNode",
            "name": "audren",
            "publicKey": core["program_id"],
            "version": PROGRAM_VERSION,
            "origin": "shank",
            "docs": [
                "Audren v2 — Zero BN254 in Audren v2, hash-based note ownership, hybrid PQ confidentiality for supported recipient memos, and classical BLS12-381 spend soundness. Unified H=26 Regular Redundant Binary Forest MASP and protocol-agnostic DeFi execution (`ExecViaEscrow`) on Solana.",
            ],
            "accounts": accounts,
            "instructions": instructions,
            "definedTypes": defined_types,
            "pdas": pdas,
            "errors": errors,
        },
        "additionalPrograms": [],
    }


def build_audren_anchor(core: dict, codama: dict) -> dict:
    prog = codama["program"]

    def map_type(t: dict):
        k = t["kind"]
        if k == "numberTypeNode":
            return t["format"]
        if k == "publicKeyTypeNode":
            return "pubkey"
        if k == "bytesTypeNode":
            return "bytes"
        if k == "fixedSizeTypeNode":
            return {"array": ["u8", t["size"]]}
        if k == "arrayTypeNode":
            return {"array": [map_type(t["item"]), t["count"]["value"]]}
        if k == "definedTypeLinkNode":
            return {"defined": {"name": pascal(t["name"])}}
        raise ValueError(f"Unsupported Codama type: {k}")

    anchor_instructions = []
    for ix in prog["instructions"]:
        disc = [ix["discriminators"][0]["constant"]["value"]["number"]]
        raw_tail_args = [
            snake(arg["name"])
            for arg in ix["arguments"]
            if arg["name"] != "tag" and arg["type"]["kind"] == "bytesTypeNode"
        ]
        ix_docs = list(ix.get("docs", []))
        if raw_tail_args:
            ix_docs.append(
                f"Wire note (Pinocchio unprefixed raw tail): `{', '.join(raw_tail_args)}` is omitted from Anchor Borsh args because Anchor `bytes` inserts a 4-byte u32 length prefix whereas the on-chain program reads raw unprefixed trailing bytes. Non-KEM `deposit` (no trailing bytes) matches these fixed Anchor args verbatim; for trailing payloads, append raw bytes or use @audren-xyz/sdk / audren-client / audren-cpi."
            )
        anchor_instructions.append({
            "name": snake(ix["name"]),
            "docs": ix_docs,
            "discriminator": disc,
            "accounts": [
                {
                    "name": snake(a["name"]),
                    "writable": a["isWritable"],
                    "signer": a["isSigner"],
                    **({"optional": True} if a.get("isOptional") else {}),
                }
                for a in ix["accounts"]
            ],
            "args": [
                {"name": snake(arg["name"]), "type": map_type(arg["type"])}
                for arg in ix["arguments"]
                if arg["name"] != "tag" and arg["type"]["kind"] != "bytesTypeNode"
            ],
        })

    anchor_accounts = []
    anchor_types = []
    for dt in prog["definedTypes"]:
        t = dt["type"]
        if t["kind"] == "enumTypeNode":
            anchor_types.append({
                "name": pascal(dt["name"]),
                "docs": dt.get("docs", []),
                "type": {
                    "kind": "enum",
                    "variants": [{"name": pascal(v["name"])} for v in t["variants"]],
                },
            })
        elif t["kind"] == "structTypeNode":
            anchor_types.append({
                "name": pascal(dt["name"]),
                "docs": dt.get("docs", []),
                "type": {
                    "kind": "struct",
                    "fields": [{"name": snake(f["name"]), "type": map_type(f["type"])} for f in t["fields"]],
                },
            })
    for acc in prog["accounts"]:
        acc_name = pascal(acc["name"])
        magic_str = acc["discriminators"][0]["constant"]["value"]["data"]
        anchor_accounts.append({
            "name": acc_name,
            "discriminator": list(magic_str.encode("ascii")),
        })
        anchor_types.append({
            "name": acc_name,
            "docs": acc.get("docs", []),
            "type": {
                "kind": "struct",
                "fields": [
                    {"name": snake(f["name"]), "type": map_type(f["type"])}
                    for f in acc["data"]["fields"]
                    if f["name"] != "magic"
                ],
            },
        })

    return {
        "address": core["program_id"],
        "metadata": {
            "name": "audren",
            "version": PROGRAM_VERSION,
            "spec": "0.1.0",
            "description": "Audren v2 — Zero BN254 in Audren v2, hash-based note ownership, hybrid PQ confidentiality for supported recipient memos, and classical BLS12-381 spend soundness (Pinocchio + sBPFv3).",
            "repository": "https://github.com/audren-xyz/audren",
        },
        "instructions": anchor_instructions,
        "accounts": anchor_accounts,
        "types": anchor_types,
        "errors": [
            {"code": code, "name": name, "msg": ERROR_DOCS.get(name, name)}
            for name, code in core["errors"]
        ],
    }


def build_mock_router_codama() -> dict:
    return {
        "kind": "rootNode",
        "standard": "codama",
        "version": CODAMA_VERSION,
        "program": {
            "kind": "programNode",
            "name": "audrenMockRouter",
            "publicKey": "11111111111111111111111111111111",
            "version": MOCK_ROUTER_VERSION,
            "origin": "shank",
            "docs": [
                "Minimal Pinocchio sBPFv3 mock AMM, yield vault, and adversarial CPI harness for Audren v2 ExecViaEscrow integration tests.",
            ],
            "accounts": [],
            "definedTypes": [],
            "pdas": [
                pda_node("dexPool", [const_seed("dex_pool")], ["Mock router liquidity & authority PDA."]),
            ],
            "errors": [],
            "instructions": [
                ix_node(
                    "initDex",
                    0,
                    ["Initialize mock DEX pool PDA with rate_bps and initial SOL liquidity."],
                    [
                        ix_acc("payer", True, True, ["Funder."]),
                        ix_acc("dexPool", True, False, ["Mock DEX pool PDA."]),
                        ix_acc("systemProgram", False, False, ["System Program."]),
                    ],
                    [ix_arg("rateBps", num_t("u64")), ix_arg("liquidityLamports", num_t("u64"))],
                ),
            ],
        },
        "additionalPrograms": [],
    }


def main() -> None:
    core = parse_core_constants()
    codama = build_audren_codama(core)
    anchor = build_audren_anchor(core, codama)
    mock_router = build_mock_router_codama()

    IDL_DIR.mkdir(parents=True, exist_ok=True)
    SDK_IDL_DIR.mkdir(parents=True, exist_ok=True)

    codama_json = json.dumps(codama, indent=2) + "\n"
    anchor_json = json.dumps(anchor, indent=2) + "\n"
    mock_json = json.dumps(mock_router, indent=2) + "\n"

    (IDL_DIR / "audren.codama.json").write_text(codama_json)
    (IDL_DIR / "audren.anchor.json").write_text(anchor_json)
    (IDL_DIR / "audren-mock-router.codama.json").write_text(mock_json)
    (SDK_IDL_DIR / "audren.codama.json").write_text(codama_json)
    (SDK_IDL_DIR / "audren.anchor.json").write_text(anchor_json)

    sdk_ts = (
        "// AUTO-GENERATED by idl/generate-idl.py from crates/audren-core — DO NOT EDIT BY HAND.\n"
        "// Re-run `python3 idl/generate-idl.py && python3 idl/verify-idl.py` after any protocol change.\n\n"
        f"export const AUDREN_CODAMA_IDL = {codama_json.rstrip()} as const;\n\n"
        f"export const AUDREN_ANCHOR_IDL = {anchor_json.rstrip()} as const;\n"
    )
    (ROOT / "packages" / "sdk" / "src" / "idl.ts").write_text(sdk_ts)

    sec_path = IDL_DIR / "security.json"
    if sec_path.exists():
        sec = json.loads(sec_path.read_text())
        if sec.get("version") != PROGRAM_VERSION or sec.get("source_release") != f"v{PROGRAM_VERSION}":
            sec["version"] = PROGRAM_VERSION
            sec["source_release"] = f"v{PROGRAM_VERSION}"
            sec_path.write_text(json.dumps(sec, indent=2) + "\n")

    print(
        f"Generated v2 IDLs for {core['program_id']}: "
        f"{len(codama['program']['instructions'])} instructions, "
        f"{len(codama['program']['accounts'])} accounts, "
        f"{len(codama['program']['pdas'])} PDAs, "
        f"{len(codama['program']['errors'])} errors."
    )


if __name__ == "__main__":
    main()
