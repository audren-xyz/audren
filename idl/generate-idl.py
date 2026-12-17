#!/usr/bin/env python3
"""Deterministic Codama v1.8.0 & Anchor v0.31+ IDL generator for Audren (PROTOCOL_VERSION = 1).

Single source of truth: parses `crates/audren-core/src/lib.rs` directly so instruction tags
(`0x01..=0x16`), error codes (`7000..=7047`), PDA seeds (`audren_*`), and account magics
(`AUDR*`) can never drift from the on-chain sBPFv3 binary.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CORE_RS = ROOT / "crates" / "audren-core" / "src" / "lib.rs"
OUT_CODAMA = ROOT / "idl" / "audren.codama.json"
OUT_ANCHOR = ROOT / "idl" / "audren.anchor.json"

def parse_core_ssot():
    src = CORE_RS.read_text(encoding="utf-8")

    m_pid = re.search(r'pub const DEFAULT_PROGRAM_ID_STR:\s*&str\s*=\s*"([^"]+)";', src)
    assert m_pid, "DEFAULT_PROGRAM_ID_STR not found in audren-core"
    canonical_pid = m_pid.group(1)

    # Parse IxTag enum
    ix_block = re.search(r"pub enum IxTag\s*\{([^}]+)\}", src, re.S)
    assert ix_block, "IxTag enum not found in audren-core"
    ixs: list[tuple[str, int]] = []
    for name, val in re.findall(r"([A-Za-z0-9_]+)\s*=\s*(0x[0-9A-Fa-f]+)", ix_block.group(1)):
        ixs.append((name, int(val, 16)))

    # Parse AudrenError enum
    err_block = re.search(r"pub enum AudrenError\s*\{([^}]+)\}", src, re.S)
    assert err_block, "AudrenError enum not found in audren-core"
    errs: list[tuple[str, int]] = []
    for name, val in re.findall(r"([A-Za-z0-9_]+)\s*=\s*(\d+)", err_block.group(1)):
        errs.append((name, int(val)))

    # Parse SEED_*, MAGIC_*, JUPITER_CPI_EXCLUDED_DEXES, and timing constants
    seeds = dict(re.findall(r'pub const (SEED_[A-Z0-9_]+):\s*&\[u8\]\s*=\s*b"([^"]+)"', src))
    magics = dict(re.findall(r'pub const (MAGIC_[A-Z0-9_]+):\s*\[u8;\s*8\]\s*=\s*\*b"([^"]+)"', src))
    m_tk = re.search(r"pub const TICKET_EXPIRY_SLOTS:\s*u64\s*=\s*(\d+);", src)
    m_gw = re.search(r"pub const VAULT_GUARD_WINDOW_SLOTS:\s*u64\s*=\s*(\d+);", src)
    m_jup = re.search(r"pub const JUPITER_CPI_EXCLUDED_DEXES:\s*&\[&str\]\s*=\s*&\[([^\]]+)\];", src, re.S)
    assert m_tk and m_gw and m_jup, "Timing or Jupiter constants not found in audren-core"
    jup_dexes = re.findall(r'"([^"]+)"', m_jup.group(1))
    return canonical_pid, ixs, errs, seeds, magics, int(m_tk.group(1)), int(m_gw.group(1)), jup_dexes


IX_SPECS: dict[str, dict] = {
    "InitPool": {
        "docs": "Initialize singleton PoolState (8,384 B, TREE_DEPTH=31, IMT_DEPTH=30, zero-crank).",
        "accounts": [("authority", True, True), ("pool", False, True), ("systemProgram", False, False)],
        "args": [],
    },
    "Deposit": {
        "docs": "1-TX shielded deposit (classic SPL, native SOL, or Token-2022 TransferChecked+Hook) appending 54 B record to CompactLedgerPage. Raw trailing bytes carry optional dynMask(8) if DYNAMIC_MEMO and optional xwingCt(1120) if HAS_KEM (use @audren-xyz/sdk builders; raw trailing sections are unprefixed, not Borsh Vec<u8>).",
        "accounts": [
            ("depositor", True, True), ("pool", False, True), ("srcAtaOrSys", False, True),
            ("mint", False, False), ("vaultAta", False, True), ("tokenProgram", False, False),
            ("ledgerPageCur", False, True), ("systemProgram", False, False),
        ],
        "args": [
            ("flags", "u8"), ("stealthPk", {"array": ["u8", 32]}),
            ("blind4", {"array": ["u8", 16]}), ("amount", "u64"),
            ("memo21", {"array": ["u8", 21]}), ("optionalRawTail", "bytes"),
        ],
    },
    "OpenPage": {
        "docs": "Permissionless page pre-opener unlocked at >=75% page occupancy so rollover never spikes user rent.",
        "accounts": [
            ("payer", True, True), ("pool", False, False), ("curPage", False, False),
            ("nextPage", False, True), ("systemProgram", False, False),
        ],
        "args": [("pageKind", "u8"), ("targetSeq", "u32")],
    },
    "InitOrResetBuf": {
        "docs": "Reset or initialize a reusable pooled 36 KB ProofBuffer (0 B ongoing rent) with optional fused chunk0.",
        "accounts": [("owner", True, True), ("proofBuffer", False, True)],
        "args": [("totalLen", "u32"), ("sessionId", "u32"), ("chunkIdx", "u8"), ("chunk0", "bytes")],
    },
    "WriteChunk": {
        "docs": "Upload a chunk of a SmallWood+GKR proof (+ optional X-Wing CTs) into a pooled ProofBuffer.",
        "accounts": [("owner", True, True), ("proofBuffer", False, True)],
        "args": [("sessionId", "u32"), ("chunkIdx", "u8"), ("offset", "u32"), ("chunk", "bytes")],
    },
    "InitCommittedBuf": {
        "docs": "Initialize a parallel out-of-order CommittedProofBuffer bound to SHA-256 chunk hashes (`totalLen(4) | nChunks(1) | hashes(n*32) | raw chunk0`).",
        "accounts": [("owner", True, True), ("committedBuffer", False, True)],
        "args": [("totalLen", "u32"), ("chunkCount", "u8"), ("chunkHashesAndChunk0", "bytes")],
    },
    "WriteCommittedChunk": {
        "docs": "Upload any chunk in parallel verified against its precommitted SHA-256 digest (raw unprefixed bytes).",
        "accounts": [("owner", True, True), ("committedBuffer", False, True)],
        "args": [("chunkIndex", "u8"), ("offset", "u32"), ("chunk", "bytes")],
    },
    "VerifyAndMintTicket": {
        "docs": "Fused tail-chunk + SmallWood+GKR (TREE_DEPTH=31) verification minting a short-lived VerifiedTicket PDA (~1.07M CU). Raw trailing bytes carry optional auxLen(u16 if VERIFY_FLAG_HAS_AUX) followed by optional tailOff(u32)+tail.",
        "accounts": [
            ("owner", True, True), ("proofBuffer", False, True),
            ("ticket", False, True), ("systemProgram", False, False),
        ],
        "args": [
            ("modeFlags", "u8"), ("nonce", "u64"), ("ticketBump", "u8"),
            ("authExec", {"array": ["u8", 32]}), ("pubInputs", {"array": ["u8", 272]}),
            ("optionalAuxAndTail", "bytes"),
        ],
    },
    "Transact": {
        "docs": "Settle a VerifiedTicket private transfer: Depth-30 IMT nullifier updates, Depth-31 CM append, CompactLedgerPage + optional KemPage. Memos slice is exact `nOut * 13` raw bytes followed by 2 * 1,040 B IMT witnesses.",
        "accounts": [
            ("executor", True, True), ("pool", False, True), ("ticket", False, True),
            ("ticketOwner", False, True), ("ledgerPageCur", False, True), ("systemProgram", False, False),
        ],
        "args": [
            ("nOut", "u8"), ("nKem", "u8"), ("flags", "u8"),
            ("memosAndImtWitnesses", "bytes"),
        ],
    },
    "ExecViaEscrow": {
        "docs": "16-shard DeFi CPI router execution with ~80% CU left for Jupiter/Kamino, supporting all 7 escrow modes + gMA ledger output. Conditional accounts precede routerProgram in exact order: optional ledgerPageNext (flags2 NEXT_LEDGER), optional proofBuffer + kemPageCur + optional kemPageNext (flags OUT_KEM_CAPSULE / flags2 NEXT_KEM), optional inHookAccounts (inHookCount), optional outHookAccounts (outHookCount), followed by routerProgram and >=1 remaining routerAccounts (program minimum 22 accounts total). routerIxLen(u16) precedes raw routerIxData.",
        "accounts": [
            ("executor", True, True), ("pool", False, True), ("ticket", False, True),
            ("ticketOwner", False, True), ("vaultAuth", False, False), ("escrow", False, True),
            ("vaultIn", False, True), ("escrowIn", False, True), ("mintIn", False, False),
            ("tokenProgIn", False, False), ("vaultOutOrDst", False, True), ("escrowOut", False, True),
            ("mintOut", False, False), ("tokenProgOut", False, False), ("feeAta", False, True),
            ("guardIn", False, True), ("unwrapPda", False, True), ("solSink", False, True),
            ("ledgerPageCur", False, True), ("systemProgram", False, False), ("routerProgram", False, False),
        ],
        "args": [
            ("shard", "u8"), ("escrowBump", "u8"), ("flags", "u8"), ("flags2", "u8"),
            ("inHookCount", "u8"), ("outHookCount", "u8"), ("header183", {"array": ["u8", 183]}),
            ("imtWitness0", {"array": ["u8", 1040]}), ("imtWitness1", {"array": ["u8", 1040]}),
            ("routerIxLen", "u16"), ("routerIxData", "bytes"),
        ],
    },
    "Exit": {
        "docs": "Fused SmallWood+GKR verify + Depth-30 IMT + VaultGuard + SPL/Native-SOL Unwrap/Token-2022 Hook withdrawal with optional Gateway fee (`EXIT_FLAG_HAS_FEE=0x08`). Raw trailing bytes carry optional tailOff(u32)+tail.",
        "accounts": [
            ("payer", True, True), ("pool", False, True), ("proofBuffer", False, True),
            ("vaultAuth", False, False), ("vaultAta", False, True), ("mint", False, False),
            ("destination", False, True), ("tokenProgram", False, False), ("vaultGuard", False, True),
            ("ledgerPageCur", False, True), ("systemProgram", False, False),
        ],
        "args": [
            ("modeFlags", "u8"), ("pubInputs", {"array": ["u8", 272]}),
            ("imtWitness0", {"array": ["u8", 1040]}), ("imtWitness1", {"array": ["u8", 1040]}),
            ("optionalTailOffAndBytes", "bytes"),
        ],
    },
    "CloseProofBuf": {
        "docs": "Reclaim 100% rent from an idle ProofBuffer or CommittedProofBuffer directly back to owner.",
        "accounts": [("owner", True, True), ("proofBuffer", False, True)],
        "args": [],
    },
    "CloseTicket": {
        "docs": "Reclaim rent from an unconsumed or expired VerifiedTicket PDA.",
        "accounts": [("caller", True, True), ("ticket", False, True), ("ticketOwner", False, True)],
        "args": [],
    },
    "RegisterKemKey": {
        "docs": "Idempotently anchor a 1,216 B X-Wing public key on-chain for compact aud1... addresses.",
        "accounts": [("payer", True, True), ("kemKeyRegistry", False, True), ("systemProgram", False, False)],
        "args": [("xwingPk", {"array": ["u8", 1216]})],
    },
    "InitVaultGuard": {
        "docs": "Authority-gated initialization of per-mint VaultGuard withdrawal circuit-breaker limits.",
        "accounts": [
            ("authority", True, True), ("pool", False, True),
            ("vaultGuard", False, True), ("systemProgram", False, False),
        ],
        "args": [("mint", "pubkey"), ("maxSingleTx", "u64"), ("windowCap", "u64"), ("guardBump", "u8")],
    },
    "SetPaused": {
        "docs": "Escalation-only pause (OPEN=0 -> PAUSE_SOFT=1 -> PAUSE_HARD_FREEZE=2) or authority timelocked unpause.",
        "accounts": [("signer", True, True), ("pool", False, True)],
        "args": [("newState", "u8")],
    },
    "UpdatePool": {
        "docs": "2-step authority transfer (auto-revoking guardian), guardian management, VaultGuard adjustment (action 5 appends writable vaultGuard account at index 2), selective timelock, or guarded renounce.",
        "accounts": [("signer", True, True), ("pool", False, True)],
        "args": [("action", "u8"), ("payload", "bytes")],
    },
    "InitCard": {
        "docs": "Create a 128 B Everyday Spending Card PDA bound to an RFC 8554 LMS_H10 root and 2-step emergency recovery hash.",
        "accounts": [("payer", True, True), ("cardState", False, True), ("systemProgram", False, False)],
        "args": [
            ("lmsRoot", {"array": ["u8", 32]}),
            ("lmsI", {"array": ["u8", 16]}),
            ("recoveryHash", {"array": ["u8", 32]}),
        ],
    },
    "CardPay": {
        "docs": "1-TX post-quantum everyday SPL payment verified with RFC 8554 §5.1 LMS_SHA256_M32_H10 (89k–114k CU, 0 B LedgerPage).",
        "accounts": [
            ("payer", True, True), ("cardState", False, True), ("cardAta", False, True),
            ("dstAta", False, True), ("tokenProgram", False, False),
        ],
        "args": [("q", "u32"), ("amount", "u64"), ("lmsSig", {"array": ["u8", 2496]})],
    },
    "CardSwap": {
        "docs": "1-TX post-quantum DeFi CPI swap from a Spending Card (102k–116k CU verifier, ~92% CU free for Jupiter, 0 B LedgerPage). Requires >=1 remaining routerAccounts after routerProgram (program minimum 7 accounts total).",
        "accounts": [
            ("payer", True, True), ("cardState", False, True), ("inAta", False, True),
            ("outAta", False, True), ("tokenProgram", False, False), ("routerProgram", False, False),
        ],
        "args": [
            ("q", "u32"), ("amountIn", "u64"), ("minOut", "u64"), ("routerIxLen", "u16"),
            ("lmsSig", {"array": ["u8", 2496]}), ("routerIxData", "bytes"),
        ],
    },
    "CardSweepClose": {
        "docs": "Sweep remaining SPL Spending Card tokens back into Vault (54 B CompactLedgerPage). When closeCard=1, closes cardAta for rent refund and permanently tombstones CardState (next_q=LMS_LEAVES, rec_hash=0) to prevent LMS replay.",
        "accounts": [
            ("payer", True, True), ("cardState", False, True), ("cardAta", False, True),
            ("pool", False, True), ("vaultAta", False, True), ("tokenProgram", False, False),
            ("rentDestination", False, True), ("ledgerPageCur", False, True), ("systemProgram", False, False),
        ],
        "args": [
            ("q", "u32"), ("closeCard", "u8"), ("flags", "u8"),
            ("stealthPk", {"array": ["u8", 32]}), ("blind4", {"array": ["u8", 16]}),
            ("memo21", {"array": ["u8", 21]}), ("lmsSig", {"array": ["u8", 2496]}),
        ],
    },
    "EmergencySweepCard": {
        "docs": "2-step lost-phone recovery sweeping SPL Card tokens + closed cardAta rent back to owner's Vault with on-chain rec_sweep-encrypted memos in CompactLedgerPage and permanent CardState tombstone (allowed under PAUSE_SOFT).",
        "accounts": [
            ("relayer", True, True), ("cardState", False, True), ("cardAta", False, True),
            ("pool", False, True), ("vaultTok", False, True), ("vaultWsol", False, True),
            ("tokenProgram", False, False), ("ledgerPageCur", False, True), ("systemProgram", False, False),
        ],
        "args": [
            ("closeCard", "u8"), ("flags", "u8"), ("relayerTip", "u64"),
            ("ownerSpendPk", {"array": ["u8", 32]}), ("preimage", {"array": ["u8", 32]}),
        ],
    },
}

def account_specs(ticket_slots: int, guard_window_slots: int):
    return [
        ("PoolState", "MAGIC_POOL", 8384, "Singleton Audren pool: Depth-31 CM frontier, Depth-30 IMT frontier, 192-root history, governance & page counters."),
        ("CompactLedgerPage", "MAGIC_LEDGER", 10240, "Sequential 10,240 B zero-indexer gMA ledger page holding framed 54 B Deposit / 111-201 B Transact / 65 B Exit records."),
        ("KemPage", "MAGIC_KEM_PAGE", 10240, "Sequential 10,240 B zero-indexer gMA KEM page holding framed 1,129 B KEM entries (9 B header + 1,120 B X-Wing ciphertext, 1,131 B framed; 9/page)."),
        ("VaultGuard", "MAGIC_GUARD", 48, f"Per-mint withdrawal circuit breaker (max_single_tx + fixed {guard_window_slots}-slot window cap)."),
        ("KemKeyRegistry", "MAGIC_KEM_REG", 1224, "Idempotent on-chain anchor mapping SHA256(DOM_KEM_ID || xwing_pk) -> 1,216 B X-Wing public key."),
        ("CardState", "MAGIC_CARD", 128, "Everyday 1-TX Spending Card state (RFC 8554 §5.1 LMS_SHA256_M32_H10 root, lms_i, monotonic next_q, ops_count, 2-step recovery hash)."),
        ("ProofBuffer", "MAGIC_PROOF_BUF", 36048, "Reusable pooled SmallWood+GKR proof upload buffer (48 B header + payload; standard pooled size 36,048 B, supports any allocation >= 48 + payload_len)."),
        ("CommittedProofBuffer", "MAGIC_COMMIT_BUF", 36432, "Parallel out-of-order proof buffer with up to 12 precommitted SHA-256 chunk hashes."),
        ("VerifiedTicket", "MAGIC_TICKET", 360, f"Short-lived (<={ticket_slots}-slot) verified SmallWood+GKR ticket consumed atomically by 0x09 Transact or 0x0A ExecViaEscrow."),
    ]

PDA_EXTRA_SEEDS: dict[str, list[tuple[str, object]]] = {
    "SEED_POOL": [],
    "SEED_VAULT": [],
    "SEED_DRAIN": [],
    "SEED_SOL_SINK": [],
    "SEED_ESCROW": [("shard", "u8")],
    "SEED_LEDGER": [("seq", "u32")],
    "SEED_KEM": [("seq", "u32")],
    "SEED_GUARD": [("mint", "pubkey")],
    "SEED_KEM_KEY": [("kemId", {"array": ["u8", 32]})],
    "SEED_TICKET": [("owner", "pubkey"), ("nonce", "u64")],
    "SEED_UNWRAP": [("nf0", {"array": ["u8", 32]})],
    "SEED_CARD": [("lmsRoot", {"array": ["u8", 32]}), ("lmsI", {"array": ["u8", 16]}), ("recHash", {"array": ["u8", 32]})],
}


def camel(name: str) -> str:
    return name[0].lower() + name[1:]


def to_codama_type(t):
    if isinstance(t, str):
        if t == "bytes":
            return {"kind": "bytesTypeNode"}
        if t == "pubkey":
            return {"kind": "publicKeyTypeNode"}
        return {"kind": "numberTypeNode", "format": t, "endian": "le"}
    if isinstance(t, dict) and "array" in t:
        elem, count = t["array"]
        return {
            "kind": "arrayTypeNode",
            "item": to_codama_type(elem),
            "count": {"kind": "fixedCountNode", "value": count},
        }
    raise ValueError(f"Unsupported type {t!r}")


def build_anchor(canonical_pid: str, ixs, errs, magics, ticket_slots: int, guard_window_slots: int) -> dict:
    acc_specs = account_specs(ticket_slots, guard_window_slots)
    return {
        "address": canonical_pid,
        "metadata": {
            "name": "audren",
            "version": "1.0.0",
            "spec": "0.1.0",
            "description": "Audren — Post-Quantum Zero-Indexer gMA-Native Privacy Protocol on Solana (PROTOCOL_VERSION = 1). Note: variable-length instructions use raw unprefixed wire encoding (exceeding Anchor's 1,000 B default Borsh buffer); use @audren-xyz/sdk builders or audren-cpi for instruction encoding.",
        },
        "instructions": [
            {
                "name": camel(name),
                "docs": [IX_SPECS[name]["docs"]],
                "discriminator": [tag],
                "accounts": [
                    {"name": acc, "signer": signer, "writable": writable}
                    for acc, signer, writable in IX_SPECS[name]["accounts"]
                ],
                "args": [{"name": aname, "type": atype} for aname, atype in IX_SPECS[name]["args"]],
            }
            for name, tag in ixs
        ],
        "accounts": [
            {
                "name": aname,
                "discriminator": list(magics[mkey].encode("ascii")),
            }
            for aname, mkey, _, _ in acc_specs
        ],
        "types": [
            {
                "name": aname,
                "docs": [desc],
                # Anchor's BorshAccountsCoder prepends the 8-byte discriminator separately from struct body.
                "type": {"kind": "struct", "fields": [{"name": "body", "type": {"array": ["u8", size - 8]}}]},
            }
            for aname, _, size, desc in acc_specs
        ],
        "errors": [{"code": code, "name": name, "msg": name} for name, code in errs],
    }


def build_codama(canonical_pid: str, ixs, errs, seeds, magics, ticket_slots: int, guard_window_slots: int) -> dict:
    acc_specs = account_specs(ticket_slots, guard_window_slots)
    return {
        "kind": "rootNode",
        "standard": "codama",
        "version": "1.8.0",
        "program": {
            "kind": "programNode",
            "name": "audren",
            "publicKey": canonical_pid,
            "version": "1.0.0",
            "origin": "audren-core",
            "docs": [
                "Audren — Clean-Slate Post-Quantum Zero-Indexer Privacy Protocol on Solana.",
                "PROTOCOL_VERSION = 1 | TREE_DEPTH = 31 | IMT_DEPTH = 30 | SmallWood+GKR + RFC 8554 LMS_H10.",
            ],
            "accounts": [
                {
                    "kind": "accountNode",
                    "name": camel(aname),
                    "size": size,
                    "docs": [desc],
                    "data": {
                        "kind": "structTypeNode",
                        "fields": [
                            {
                                "kind": "structFieldTypeNode",
                                "name": "magic",
                                "type": to_codama_type({"array": ["u8", 8]}),
                                "defaultValue": {
                                    "kind": "bytesValueNode",
                                    "encoding": "utf8",
                                    "data": magics[mkey],
                                },
                                "defaultValueStrategy": "omitted",
                            },
                            {
                                "kind": "structFieldTypeNode",
                                "name": "body",
                                "type": to_codama_type({"array": ["u8", size - 8]}),
                            },
                        ],
                    },
                    "discriminators": [
                        {
                            "kind": "constantDiscriminatorNode",
                            "offset": 0,
                            "constant": {
                                "kind": "constantValueNode",
                                "type": {"kind": "fixedSizeTypeNode", "size": 8, "type": {"kind": "bytesTypeNode"}},
                                "value": {"kind": "bytesValueNode", "encoding": "utf8", "data": magics[mkey]},
                            },
                        }
                    ],
                }
                for aname, mkey, size, desc in acc_specs
            ],
            "instructions": [
                {
                    "kind": "instructionNode",
                    "name": camel(name),
                    "docs": [IX_SPECS[name]["docs"]],
                    "accounts": [
                        {
                            "kind": "instructionAccountNode",
                            "name": acc,
                            "isWritable": writable,
                            "isSigner": signer,
                            "isOptional": False,
                        }
                        for acc, signer, writable in IX_SPECS[name]["accounts"]
                    ],
                    "arguments": [
                        {
                            "kind": "instructionArgumentNode",
                            "name": "tag",
                            "type": to_codama_type("u8"),
                            "defaultValue": {"kind": "numberValueNode", "number": tag},
                            "defaultValueStrategy": "omitted",
                        },
                        *[
                            {
                                "kind": "instructionArgumentNode",
                                "name": aname,
                                "type": to_codama_type(atype),
                            }
                            for aname, atype in IX_SPECS[name]["args"]
                        ],
                    ],
                    "discriminators": [
                        {
                            "kind": "constantDiscriminatorNode",
                            "offset": 0,
                            "constant": {
                                "kind": "constantValueNode",
                                "type": to_codama_type("u8"),
                                "value": {"kind": "numberValueNode", "number": tag},
                            },
                        }
                    ],
                }
                for name, tag in ixs
            ],
            "pdas": [
                {
                    "kind": "pdaNode",
                    "name": camel(skey.removeprefix("SEED_").title().replace("_", "")),
                    "seeds": [
                        {
                            "kind": "constantPdaSeedNode",
                            "type": {"kind": "stringTypeNode", "encoding": "utf8"},
                            "value": {"kind": "stringValueNode", "string": sval},
                        },
                        *[
                            {
                                "kind": "variablePdaSeedNode",
                                "name": vname,
                                "type": to_codama_type(vtype),
                            }
                            for vname, vtype in PDA_EXTRA_SEEDS[skey]
                        ],
                    ],
                }
                for skey, sval in sorted(seeds.items())
            ],
            "definedTypes": [],
            "errors": [
                {"kind": "errorNode", "name": camel(name), "code": code, "message": name, "docs": [name]}
                for name, code in errs
            ],
        },
        "additionalPrograms": [],
    }


def main() -> None:
    canonical_pid, ixs, errs, seeds, magics, ticket_slots, guard_window_slots, _ = parse_core_ssot()
    assert len(ixs) == 22, f"Expected 22 instructions (0x01..=0x16), got {len(ixs)}"
    for name, _ in ixs:
        assert name in IX_SPECS, f"Missing IX_SPECS entry for {name}"
    for skey in seeds:
        assert skey in PDA_EXTRA_SEEDS, f"Missing PDA_EXTRA_SEEDS entry for {skey}"
    codama_str = json.dumps(build_codama(canonical_pid, ixs, errs, seeds, magics, ticket_slots, guard_window_slots), indent=2) + "\n"
    anchor_str = json.dumps(build_anchor(canonical_pid, ixs, errs, magics, ticket_slots, guard_window_slots), indent=2) + "\n"
    OUT_CODAMA.write_text(codama_str, encoding="utf-8")
    OUT_ANCHOR.write_text(anchor_str, encoding="utf-8")
    sdk_idl_dir = ROOT / "packages" / "sdk" / "idl"
    sdk_idl_dir.mkdir(parents=True, exist_ok=True)
    (sdk_idl_dir / "audren.codama.json").write_text(codama_str, encoding="utf-8")
    (sdk_idl_dir / "audren.anchor.json").write_text(anchor_str, encoding="utf-8")
    print(f"Generated Codama & Anchor IDLs + SDK mirrors for {canonical_pid} ({len(ixs)} instructions, {len(errs)} errors, {len(seeds)} PDA seeds)")


if __name__ == "__main__":
    main()
