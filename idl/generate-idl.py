#!/usr/bin/env python3
"""Deterministic Codama v1.8.0 & Anchor v0.31+ IDL generator for Audren (PROTOCOL_VERSION = 2).

Single source of truth: parses `crates/audren-core/src/lib.rs` directly so instruction tags
(`0x01..=0x17`), error codes (`7101..=7151`), PDA seeds (`audren2_*`), account magics (`AUDR*`)
and account sizes can never drift from the on-chain sBPFv3 binary.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CORE_RS = ROOT / "crates" / "audren-core" / "src" / "lib.rs"
OUT_CODAMA = ROOT / "idl" / "audren.codama.json"
OUT_ANCHOR = ROOT / "idl" / "audren.anchor.json"


def parse_int_consts(src: str, declaration: str) -> dict[str, int | None]:
    """The integer constants `declaration` matches (groups: name, expression), in source order.

    An expression may use integer literals, `u64::MAX`, `+ - * /`, `<<`, parentheses and constants declared above it.
    The value of anything else (a string, a type) is `None`.
    """
    values: dict[str, int | None] = {}
    for name, expr in re.findall(declaration, src):
        values[name] = None
        expr = re.sub(r"\s+as\s+(?:const|u\w+)", "", expr).replace("u64::MAX", str(2**64 - 1)).replace("/", "//")
        expr = re.sub(r"\b(0x[0-9a-fA-F_]+|\d[\d_]*)(?:usize|u8|u16|u32|u64|n)\b", r"\1", expr)
        names = set(re.findall(r"\b[A-Z][A-Z0-9_]*\b", expr))
        if re.fullmatch(r"(?:0x[0-9a-fA-F_]+|[A-Z0-9_\s+*()-]|<<|//)+", expr) and all(values.get(n) is not None for n in names):
            values[name] = eval(expr, {"__builtins__": {}}, dict(values))
    return values


def parse_core_ssot():
    src = CORE_RS.read_text(encoding="utf-8")

    m_pid = re.search(r'pub const DEFAULT_PROGRAM_ID_STR:\s*&str\s*=\s*"([^"]+)";', src)
    assert m_pid, "DEFAULT_PROGRAM_ID_STR not found in audren-core"
    canonical_pid = m_pid.group(1)

    ix_block = re.search(r"pub enum IxTag\s*\{([^}]+)\}", src, re.S)
    assert ix_block, "IxTag enum not found in audren-core"
    ixs: list[tuple[str, int]] = []
    for name, val in re.findall(r"([A-Za-z0-9_]+)\s*=\s*(0x[0-9A-Fa-f]+)", ix_block.group(1)):
        ixs.append((name, int(val, 16)))

    err_block = re.search(r"pub enum AudrenError\s*\{([^}]+)\}", src, re.S)
    assert err_block, "AudrenError enum not found in audren-core"
    errs: list[tuple[str, int]] = []
    for name, val in re.findall(r"([A-Za-z0-9_]+)\s*=\s*(\d+)", err_block.group(1)):
        errs.append((name, int(val)))

    seeds = dict(re.findall(r'pub const (SEED_[A-Z0-9_]+):\s*&\[u8\]\s*=\s*b"([^"]+)"', src))
    magics = dict(re.findall(r'pub const (MAGIC_[A-Z0-9_]+):\s*\[u8;\s*8\]\s*=\s*\*b"([^"]+)"', src))
    m_jup = re.search(r"pub const JUPITER_CPI_EXCLUDED_DEXES:\s*&\[&str\]\s*=\s*&\[([^\]]+)\];", src, re.S)
    assert m_jup, "JUPITER_CPI_EXCLUDED_DEXES not found in audren-core"
    jup_dexes = re.findall(r'"([^"]+)"', m_jup.group(1))
    consts = parse_int_consts(src, r"pub const ([A-Z0-9_]+):\s*(?:usize|u8|u16|u32|u64)\s*=\s*([^;]+);")
    return canonical_pid, ixs, errs, seeds, magics, jup_dexes, consts


IX_SPECS: dict[str, dict] = {
    "InitMaspEpoch": {
        "docs": "Initialize an 889,192,448-note O(1) Redundant-Forest MASP epoch (`MaspPool` 8,432 B + Dual-Ring `RootHistory` 10,048 B + `CheckpointRing` 9,952 B + `PoolConfig` 288 B). `clusterId` is the genesis hash of the cluster; it never changes and Epoch N > 0 must repeat it. Epoch 0 requires ProgramData upgrade authority; Epoch N > 0 chains from Epoch N-1 PoolConfig.authority.",
        "accounts": [
            ("authority", True, True), ("maspPool", False, True), ("rootHist", False, True),
            ("checkpointRing", False, True), ("poolConfig", False, True),
            ("systemProgram", False, False), ("authGate", False, False),
        ],
        "args": [
            ("epoch", "u32"), ("poolBump", "u8"), ("histBump", "u8"), ("ckptBump", "u8"), ("cfgBump", "u8"),
            ("timelockDelaySlots", "u64"), ("minCkptIntervalSlots", "u64"), ("guardian", {"array": ["u8", 32]}),
            ("clusterId", {"array": ["u8", 32]}),
        ],
    },
    "RegisterAssetVault": {
        "docs": "Register a Native SOL, Classic SPL, or allowlisted Token-2022 asset vault (allowlisted extensions: TransferFeeConfig, MetadataPointer, TokenMetadata, GroupPointer, TokenGroup, GroupMemberPointer, TokenGroupMember; idempotent neutral safe defaults for permissionless onboarding; custom VaultGuard caps, TVL cap, or deposit attester require PoolConfig.authority, which may also apply them once to a vault that someone else registered first with the neutral defaults: attester, TVL cap and minimum deposit at any time, VaultGuard and `allowFreezable=0` only while the vault is empty). Atomically initializes canonical program-derived `vaultAta` PDA for SPL/Token-2022 (accounts `mint`, `tokenProgram`, `vaultAta` follow). `attempt` is 0 for every token whose 62-bit asset id is free; when another mint already holds it, the token uses the next attempt (up to 3) and the vaults of the attempts before it follow as read-only accounts.",
        "accounts": [
            ("payerOrAuthority", True, True), ("maspPool", False, False), ("poolConfig", False, False),
            ("assetVault", False, True), ("vaultAuth", False, True), ("systemProgram", False, False),
        ],
        "args": [
            ("epoch", "u32"), ("assetKind", "u8"), ("vaultBump", "u8"), ("vaBump", "u8"),
            ("vataBump", "u8"), ("guardEnabled", "u8"), ("allowFreezable", "u8"),
            ("minDeposit", "u64"), ("guardMaxOutflow", "u64"), ("guardMaxSingle", "u64"), ("guardWindowSlots", "u64"),
            ("vaultTvlCap", "u64"), ("depositAttester", {"array": ["u8", 32]}),
            ("attempt", "u8"),
        ],
    },
    "DepositMasp": {
        "docs": "1-TX O(1) <=1-hash shielded deposit (Native SOL, SPL, or Token-2022 with exact post-fee net credit, full 64-bit u64 amounts). Appends commitment to sequential `LeafPage` and optional 55 B SelfBackup (`DEP_FLAG_HAS_SB55=0x01`) OR 31 B dynamic DeFi destination memo (`DEP_FLAG_HAS_DEFI_DST=0x04`, mutually exclusive with 0x01, emitting canonical `MEMO_FLAG_DEFI_DST=2` over exact post-transfer-fee `net_credit` in `CompactMemoPage`), plus optional 1,166 B Hybrid X-Wing stealth mail (`DEP_FLAG_HAS_XWING=0x02`, `CiphertextPage`).",
        "accounts": [
            ("depositor", True, True), ("maspPool", False, True), ("rootHist", False, True),
            ("poolConfig", False, True), ("assetVault", False, True), ("vaultAuth", False, True),
            ("systemProgram", False, False), ("leafPage", False, True),
        ],
        "args": [
            ("flags", "u8"), ("grossAmount", "u64"), ("ownerPk", {"array": ["u8", 32]}),
            ("rho", {"array": ["u8", 32]}), ("optionalMemos", "bytes"),
        ],
    },
    "SpendMasp": {
        "docs": "Single-TX zero-conjecture 1-in/2-out (`SUITE_1IN_UNION`) Perfect-ZK SmallWood+GKR private spend, exit, or X-Wing/ContactChannel transfer with 64 nullifier shards (no rent per spend; a witness stays valid while up to 31 other spends land in its shard), Dual-Ring RootHistory unwind, optional `CheckpointRing` fallback, and optional user-set proof slot expiry (`extFlags bit 5` -> `validUntilSlot`, bound into Fiat-Shamir `domain_ctx`). Dynamic optional accounts (checkpoint ring, payout block, leaf/memo/ciphertext pages, proof buffer) are inserted between `systemProgram` and `nullifierPage1` / trailing `proofBuf` per wire layout.",
        "accounts": [
            ("payer", True, True), ("maspPool", False, True), ("rootHist", False, True),
            ("poolConfig", False, True), ("imtShard1", False, True), ("systemProgram", False, False),
            ("nullifierPage1", False, True),
        ],
        "args": [
            ("suiteId", "u8"), ("flags", "u8"), ("extFlags", "u8"), ("proofInlineLen", "u16"),
            ("nf1", {"array": ["u8", 32]}), ("imtWit1Len", "u16"), ("variablePayload", "bytes"),
        ],
    },
    "ExecViaEscrowMasp": {
        "docs": "Zero-dust private-to-private cross-asset DeFi swap (`SUITE_1IN_UNION`) via isolated per-spend escrow PDA (`1..=64` router accounts), enforcing router firewall, slippage bounds, partial-fill auto-refund, Token-2022 fee harvesting (pass `srcMint` #9 / `dstMint` #14 as writable when the corresponding asset is Token-2022), optional `CheckpointRing` fallback, optional user-set proof slot expiry (`extFlags bit 1` -> `validUntilSlot`), and mandatory ephemeral dynamic cold-recovery memos. On-chain account order places additional router accounts (`routerAccount1..N-1`), optional `checkpointRing`, and optional `relayerFeeAta` before `dstVault`, optional rollover pages (`leafPage2` after `leafPage1`, `memoPage2` after `memoPage1`) before `nullifierPage1`, optional `proofBuf` after `nullifierPage1`, and last the signer `dstDepositAttester` when the destination vault has a deposit attester (else 7148), followed by the signer `srcDepositAttester` when the source vault has another one and the swap leaves input over (else 7148).",
        "accounts": [
            ("payer", True, True), ("maspPool", False, True), ("rootHist", False, True),
            ("poolConfig", False, True), ("imtShard1", False, True), ("systemProgram", False, False),
            ("srcVault", False, True), ("srcVaultAuth", False, False), ("srcVaultAta", False, True),
            ("srcMint", False, False), ("srcTokenProg", False, False), ("escrowAuth", False, False),
            ("escrowSrcAta", False, True), ("escrowDstAta", False, True), ("dstMint", False, False),
            ("dstTokenProg", False, False), ("routerProgram", False, False),
            ("routerAccount0", False, False), ("dstVault", False, True), ("dstVaultAta", False, True),
            ("leafPage1", False, True), ("memoPage1", False, True), ("nullifierPage1", False, True),
        ],
        "args": [
            ("suiteId", "u8"), ("flags", "u8"), ("extFlags", "u8"), ("escrowBump", "u8"),
            ("nRouter", "u8"), ("swapInAmount", "u64"), ("relayerFee", "u64"), ("minOut", "u64"),
            ("routerIxLen", "u16"), ("proofInlineLen", "u16"), ("targetSeq", "u32"),
            ("nf1", {"array": ["u8", 32]}), ("imtWit1Len", "u16"), ("escrowSalt", {"array": ["u8", 32]}),
            ("variablePayload", "bytes"),
        ],
    },
    "RegisterStealthDir": {
        "docs": "Publish the Hybrid X-Wing (ML-KEM-768 + X25519) receiving keys of a Solana address in its 1,360 B directory PDA. Written once: other keys fail with 7150, the same keys again replace only the signature. Revoke form (3 B: `[0x06, 0, bump]`, same accounts): switches the entry off for good. `signature` is the owner's Ed25519 signature of the directory text; the program only stores it, and every payer must verify it before using the keys. Authoritatively enforces canonical nonzero owner_pk, whole-key nonzero xwing_pk, and FIPS 203 §7.2 EncapsulationKeyCheck (all 768 packed 12-bit coefficients < 3329; canonical encoding only, not secret-key possession).",
        "accounts": [("owner", True, True), ("stealthDir", False, True), ("systemProgram", False, False)],
        "args": [
            ("kemMode", "u8"), ("bump", "u8"),
            ("ownerPk", {"array": ["u8", 32]}), ("xwingPk", {"array": ["u8", 1216]}),
            ("signature", {"array": ["u8", 64]}),
        ],
    },
    "InitCiphertextPage": {
        "docs": "Idempotently initialize the sequential `CiphertextPage` (`9,600 B`, 8 x 1,178 B Hybrid X-Wing first-contact mail records) for `page_id <= active_ct_page + 2`.",
        "accounts": [
            ("payer", True, True), ("poolConfig", False, False),
            ("ctPage", False, True), ("systemProgram", False, False),
        ],
        "args": [("epoch", "u32"), ("pageId", "u32"), ("bump", "u8")],
    },
    "InitCompactMemoPage": {
        "docs": "Idempotently initialize the sequential `CompactMemoPage` (`8,256 B`, 128 x 64 B SelfBackup / ContactChannel / DeFi memo records) for `page_id <= active_memo_page + 2`.",
        "accounts": [
            ("payer", True, True), ("poolConfig", False, False),
            ("memoPage", False, True), ("systemProgram", False, False),
        ],
        "args": [("epoch", "u32"), ("pageId", "u32"), ("bump", "u8")],
    },
    "WriteProofChunk": {
        "docs": "Upload a chunk of a SmallWood+GKR proof into an authority-scoped `ProofBuf` PDA (initial chunk at offset 0 carries <= 10,192 B payload inside Solana's 10,240 B allocation ceiling including the 48 B header; subsequent chunks grow by <= 10,240 B up to 32 KiB; automatically closed on Spend/Exec/OpenDefi for 100% rent refund).",
        "accounts": [("authority", True, True), ("proofBuf", False, True), ("systemProgram", False, False)],
        "args": [("nonce", "u64"), ("bump", "u8"), ("offset", "u16"), ("totalLen", "u16"), ("chunk", "bytes")],
    },
    "CloseProofBuf": {
        "docs": "Reclaim 100% rent from an unused `ProofBuf` PDA directly back to its authority.",
        "accounts": [("authority", True, True), ("proofBuf", False, True)],
        "args": [],
    },
    "InitLeafPage": {
        "docs": "Idempotently initialize sequential 8,256 B `LeafPage` PDA storing 256 canonical 32 B note commitments for zero-indexer `getMultipleAccounts` reconstruction.",
        "accounts": [("payer", True, True), ("leafPage", False, True), ("systemProgram", False, False)],
        "args": [("epoch", "u32"), ("pageId", "u32"), ("bump", "u8")],
    },
    "InitSpendingCard": {
        "docs": "Initialize a 304 B 1,024-tap tweaked-SHA-256 WOTS+ Spending Card PDA (`[\"audren2_crd\", card_id, config_hash]`) with deterministic cold-seed recovery key. Tapping requires exclusive single-device durable tap state + origin-wide lock (use independent cards per device). Account order — SOL: `[payer(SW), card(W), system(R), poolConfig(R)]`; SPL/Token-2022: `[payer(SW), card(W), system(R), mint(R), token_prog(R), card_ata(W), reclaim_dest(R), poolConfig(R)]`. `poolConfig` (any epoch) supplies the cluster id that `config_hash` and with it every signature of the card is bound to. `hint` is the card number, encrypted for the owner's recovery from the seed.",
        "accounts": [("payer", True, True), ("cardPda", False, True), ("systemProgram", False, False), ("poolConfig", False, False)],
        "args": [
            ("assetKind", "u8"), ("cardBump", "u8"), ("allowFreezable", "u8"), ("cardAtaBump", "u8"),
            ("cardId", {"array": ["u8", 32]}), ("wotsRoot", {"array": ["u8", 32]}),
            ("recoveryRoot", {"array": ["u8", 32]}), ("reclaimDest", {"array": ["u8", 32]}),
            ("inactivitySlots", "u64"), ("hint", {"array": ["u8", 16]}),
        ],
    },
    "OpenDefiEscrow": {
        "docs": "TX 1 of permissionless 2-TX Heavy-DeFi Ticket: verifies SmallWood+GKR proof, claims IMT nullifier(s), funds isolated escrow, and creates 544 B `DefiTicket` PDA binding router program/ix/accounts + ephemeral recovery bundle. Optional dynamic accounts (checkpoint ring, fee ATA, change leaf/memo pages, proof buffer) follow wire layout around `nullifierPage1`. When the destination vault has a deposit attester, it signs as the last account (else 7148).",
        "accounts": [
            ("payer", True, True), ("maspPool", False, True), ("rootHist", False, True),
            ("poolConfig", False, True), ("imtShard1", False, True), ("systemProgram", False, False),
            ("ticketPda", False, True), ("srcVault", False, True), ("srcVaultAuth", False, False),
            ("srcVaultAta", False, True), ("srcMint", False, False), ("srcTokenProg", False, False),
            ("escrowAuth", False, False), ("escrowSrcAta", False, True), ("escrowDstAta", False, False),
            ("dstVault", False, False), ("nullifierPage1", False, True),
        ],
        "args": [
            ("suiteId", "u8"), ("flags", "u8"), ("ticketBump", "u8"), ("escrowBump", "u8"),
            ("nRouter", "u8"), ("targetSeq", "u32"), ("swapInAmount", "u64"), ("relayerFee", "u64"),
            ("minOut", "u64"), ("expirySlot", "u64"), ("proofInlineLen", "u16"), ("imtWit1Len", "u16"),
            ("nf1", {"array": ["u8", 32]}), ("routerProg", {"array": ["u8", 32]}),
            ("routerIxHash", {"array": ["u8", 32]}), ("routerAccsHash", {"array": ["u8", 32]}),
            ("defiRecBundle", {"array": ["u8", 146]}), ("escrowSalt", {"array": ["u8", 32]}),
            ("cancelHash", {"array": ["u8", 32]}), ("variablePayload", "bytes"),
        ],
    },
    "SettleDefiEscrow": {
        "docs": "TX 2 of permissionless 2-TX Heavy-DeFi Ticket (ZERO ZK, ~67k CU overhead leaving >1.33M CU free for Jupiter/Kamino!): mode=0 executes bound router swap (`<= 64` accounts) and shields output + refund with dynamic cold memos; mode=1 executes permissionless timeout refund after expiry; mode=2 (34 B: `[0x0E, 2, cancelKey]`) is the same refund at any time for whoever knows the 32 B key with `sha256(\"AUDR-TKT-CANCEL|\", cancelKey) == cancelHash` (else 7137). In mode=0 the deposit attester of the destination vault, if it has one, signs after the router accounts (else 7148), followed by the one of the source vault if the swap leaves input over (else 7148); a refund never needs either. Pass `srcMint` (#7) and `dstMint` (#14) as writable when the corresponding asset is Token-2022 so withheld transfer fees can be harvested before escrow closure.",
        "accounts": [
            ("payer", True, True), ("maspPool", False, True), ("rootHist", False, True),
            ("poolConfig", False, True), ("ticketPda", False, True), ("srcVault", False, True),
            ("srcVaultAta", False, True), ("srcMint", False, False), ("srcTokenProg", False, False),
            ("escrowAuth", False, False), ("escrowSrcAta", False, True), ("escrowDstAta", False, True),
            ("dstVault", False, True), ("dstVaultAta", False, True), ("dstMint", False, False),
            ("dstTokenProg", False, False), ("leafPage1", False, True), ("memoPage1", False, True),
        ],
        "args": [("mode", "u8"), ("optionalFlagsAndRouterIx", "bytes")],
    },
    "CardPay": {
        "docs": "1-TX (~1.3 KB wire, ~48–57k CU, $0 per-tap nullifier rent) post-quantum WOTS+ Spending Card payment with monotonic skip-forward (`next_tap <= leaf_idx < 1024`), slot expiry, and optional permanent 16 B tombstone closure (a Card that still holds funds after the payment stays open). A SOL recipient may be a live Card but no other account of this program (7112).",
        "accounts": [("payer", True, True), ("cardPda", False, True), ("recipientOrCardAta", False, True)],
        "args": [
            ("flags", "u8"), ("leafIdx", "u16"), ("amount", "u64"), ("fee", "u64"),
            ("expirySlot", "u64"), ("proof", {"array": ["u8", 896]}),
        ],
    },
    "AdminControl": {
        "docs": "Timelocked governance & emergency pause control: action 0 instant pause/tighten (guardian capped at PAUSE_SOFT preserving full public exits); action 1 schedule timelock; action 2 execute within [eta, eta+24h]; action 3 accept 2-step authority; action 4 authority-only cancel.",
        "accounts": [("signer", True, True), ("poolConfig", False, True)],
        "args": [("action", "u8"), ("epoch", "u32"), ("payload", "bytes")],
    },
    "CardReclaim": {
        "docs": "Lost-phone / restored-wallet Spending Card recovery closing to a permanent 16 B `AUDRCDC2` tombstone: mode=0 instant deterministic stateless 576 B cold-seed WOTS+ signature inside a 578 B ix (payer-agnostic signature; proceeds always route strictly to immutable `card.reclaim_dest`); mode=1 permissionless inactivity timeout reclaim; mode=2 (188 B: `[0x11, 2, cardBump, assetKind, cardId, mint, wotsRoot, recoveryRoot, inactivitySlots:u64, clusterId, hint]`, accounts `[payer(SW), card(W), destination(W)]`) permissionless sweep to `reclaim_dest` of SOL that reached the card after it was closed. For SOL, remaining balance + excess PDA rent above tombstone rent sweep to `reclaim_dest`. For SPL/Token-2022, token proceeds sweep to `reclaim_dest` minus applicable Token-2022 transfer fees, the rent of the ATA and Card PDA above 16 B tombstone rent refunds to reclaim payer `accounts[0]`, and any other SOL on them goes to `reclaim_dest`. Account order — SOL: `[payer(SW), card(W), destination(W)]`; SPL/Token-2022: `[payer(SW), card(W), card_ata(W), mint(R/W; writable on Token-2022 for fee harvest), token_prog(R), destination(W)]`.",
        "accounts": [("payer", True, True), ("cardPda", False, True), ("destOrCardAta", False, True)],
        "args": [("mode", "u8"), ("optionalColdSig576", "bytes")],
    },
    "CardSwap": {
        "docs": "1-TX post-quantum WOTS+ Spending Card DEX swap (`1..=64` router accounts, ~55k CU plain / ~99k–138k CU re-shield overhead, CU_LIMIT_CARD_SWAP_RESHLD=180,000, ~1.26M–1.34M CU free for any DEX/aggregator) enforcing max_in, min_out, router firewall, clean custody, optional 1-TX MASP re-shielding (`CARD_FLAG_RE_SHIELD=0x04`: delivers proceeds directly into canonical `dst_vault_ata`, binds `compute_card_swap_reshield_dst` into WOTS+, appends shielded note + canonical `MEMO_FLAG_DEFI_DST=2` memo over exact post-transfer-fee output with conditional 100 B trailer `[n_router:u8, epoch:u32, owner_pk:[u8;32], rho:[u8;32], defi_nonce:[u8;12], vt_dst:[u8;3], mask_dst:[u8;16]]` immediately after `routerIxData` and 6–7 ordered tail accounts `[maspPool(W), rootHist(W), poolConfig(W), dstAssetVault(W), leafPage(W), memoPage(W), depositAttester(S)?]`), and optional permanent tombstone closure (a Card that still holds funds after the swap stays open). `dstAta` must not belong to the Card itself (7125). Pass `srcMint` (#4) as writable when closing a Token-2022 card so withheld transfer fees can be harvested before ATA closure.",
        "accounts": [
            ("payer", True, True), ("cardPda", False, True), ("cardAta", False, True),
            ("dstAta", False, True), ("srcMint", False, False), ("srcTokenProg", False, False),
            ("dstMint", False, False), ("dstTokenProg", False, False), ("routerProgram", False, False),
            ("routerAccount0", False, False),
        ],
        "args": [
            ("flags", "u8"), ("leafIdx", "u16"), ("maxIn", "u64"), ("minOut", "u64"),
            ("expirySlot", "u64"), ("routerIxLen", "u16"), ("proof", {"array": ["u8", 896]}),
            ("routerIxData", "bytes"),
        ],
    },
    "StartResumableSpend": {
        "docs": "TX A of zero-conjecture 2-stage resumable verification (`SUITE_1IN_UNION` or `SUITE_2IN_UNION`): runs stage-1 GKR sumcheck verification and derives the LVCS row/column weights against `MaspPool` + `RootHistory`/`CheckpointRing` (supporting optional user-set `validUntilSlot` via `extFlags bit 5`, which also clamps `ProofState.expiry_slot` for TX B), moves zero funds, and writes authenticated 4,288 B `ProofState` PDA (100% rent-refunded on TX B or CloseProofState). Optional account #7 (`assetVault`, read-only) is required whenever `pubAmount + relayerFee > 0`.",
        "accounts": [
            ("payer", True, True), ("maspPool", False, False), ("histOrCheckpoint", False, False),
            ("poolConfig", False, False), ("proofBuf", False, False), ("proofState", False, True),
            ("systemProgram", False, False),
        ],
        "args": [
            ("suiteId", "u8"), ("flags", "u8"), ("extFlags", "u8"), ("pstateNonce", "u64"),
            ("pstateBump", "u8"), ("ttlSlots", "u64"), ("nf1", {"array": ["u8", 32]}),
            ("variablePayload", "bytes"),
        ],
    },
    "FinishResumableSpend": {
        "docs": "TX B of zero-conjecture 2-stage resumable verification: completes stage-2 DECS opening and LVCS linear-combination verification, validates & inserts fresh Depth-30 IMT witnesses and sequential `NullifierPage` entries, settles private/public outputs, and closes `ProofState` (plus optional `ProofBuf`) refunding 100% rent. Optional dynamic accounts (`imtShard2`, payout block, leaf/memo/ciphertext pages, `nullifierPage2`) follow wire layout.",
        "accounts": [
            ("payer", True, True), ("maspPool", False, True), ("rootHist", False, True),
            ("poolConfig", False, True), ("proofState", False, True), ("proofBuf", False, True),
            ("imtShard1", False, True), ("systemProgram", False, False), ("nullifierPage1", False, True),
        ],
        "args": [
            ("finFlags", "u8"), ("imtWit1Len", "u16"), ("imtWit2Len", "u16"), ("variablePayload", "bytes"),
        ],
    },
    "CloseProofState": {
        "docs": "Reclaim 100% rent from an unused or expired `ProofState` PDA directly back to its creator payer.",
        "accounts": [("payer", True, True), ("proofState", False, True)],
        "args": [],
    },
    "PinCheckpoint": {
        "docs": "Permissionless time-spaced checkpoint pin (~5.7k CU): snapshots active forest peaks into the 9,952 B `CheckpointRing` (6 slots) so spends remain immune to single-slot deposit-burst `RootHistory` evictions.",
        "accounts": [
            ("maspPool", False, False), ("poolConfig", False, False), ("checkpointRing", False, True),
        ],
        "args": [],
    },
    "FoldNullifiers": {
        "docs": "Move nullifiers that are claimed but not in the tree yet from a shard's queue into its tree, oldest first. Anyone may send it, nobody signs, and nothing changes about what is spent. Needed only when 32 of them wait (7151). `witnesses` holds `count` IMT witnesses back to back (76 + 32*d bytes each, d from the witness's own `base`); a witness that another fold made obsolete is skipped.",
        "accounts": [("imtShard", False, True)],
        "args": [("epoch", "u32"), ("shard", "u8"), ("count", "u8"), ("witnesses", "bytes")],
    },
}


def account_specs(consts):
    return [
        ("PoolConfig", "MAGIC_CFG", consts["POOL_CONFIG_SIZE"], "Governance, pause level, timelock state, minimum checkpoint interval, sequential active memo/ciphertext page cursors, and rolling SHA-256 history authentication in [176..256] (`memo_chain_head` [176..208], `ct_chain_head` [208..240], `auth_memo_count` [240..244], `auth_ct_count` [244..248], `auth_version` [248]), and the cluster's genesis hash in [256..288]."),
        ("ImtShard", "MAGIC_IMT", consts["IMT_SHARD_SIZE"], "One of 64 nullifier shards (`shard = nullifier[0] & 63`): a Depth-30 SHA-256 Indexed Merkle Tree (1,073,741,823 usable nullifiers), its last 32 roots, and a log of the last 32 claimed nullifiers. No rent per spend."),
        ("MaspPool", "MAGIC_POOL", consts["MASP_POOL_SIZE"], "O(1) <=1-hash Redundant 4-ary 16x16 MASP Forest holding 889,192,448 shielded notes per epoch across all assets."),
        ("RootHistory", "MAGIC_HIST", consts["ROOT_HIST_SIZE"], "Dual-ring undo history (256 op slots + 64 merge deltas -> >=168 guaranteed, 168-200 saturated concurrent appends)."),
        ("CheckpointRing", "MAGIC_CKPT", consts["CHECKPOINT_RING_SIZE"], "Time-spaced 6-slot ring of 1,648 B active-peaks forest checkpoints defeating deposit-burst RootHistory eviction DoS."),
        ("ProofState", "MAGIC_PROOF_STATE", consts["PROOF_STATE_SIZE"], "Authenticated 2-stage resumable verification state PDA (payer-scoped, TTL-bounded, 100% rent-refunded on TX B or close)."),
        ("LeafPage", "MAGIC_LEAF", consts["LEAF_PAGE_SIZE"], "Sequential zero-indexer commitment page storing 256 canonical 32 B note commitments."),
        ("NullifierPage", "MAGIC_NF_PAGE", consts["NF_PAGE_SIZE"], "Sequential zero-indexer spent-nullifier page storing 256 32 B nullifiers (lazy auto-init; enables pure gMA reconstruction of all 64 ImtShard trees)."),
        ("CompactMemoPage", "MAGIC_CMP", consts["COMPACT_MEMO_PAGE_SIZE"], "Sequential 128-entry encrypted memo page storing 55 B SelfBackup, ContactChannel, and dynamic DeFi memos with 24-bit view tags and 88-bit encrypted inv_ref."),
        ("CiphertextPage", "MAGIC_CTP", consts["CT_PAGE_SIZE"], "Sequential encrypted stealth mailbox page storing 1,166 B Hybrid X-Wing (ML-KEM-768 + X25519) first-contact capsules with 88-bit encrypted inv_ref."),
        ("StealthDir", "MAGIC_DIR", consts["STEALTH_DIR_SIZE"], "Hybrid X-Wing receiving keys of one Solana address, written once and signed by it (`signature` [80..144]); byte [72] is 3 while active and 0 once revoked."),
        ("AssetVault", "MAGIC_VAULT", consts["ASSET_VAULT_SIZE"], "Per-asset custody metadata, optional VaultGuard (single-transaction cap + net outflow cap per window), per-asset TVL cap, and optional deposit attester."),
        ("CardAccount", "MAGIC_CARD", consts["CARD_ACCOUNT_SIZE"], "1,024-tap tweaked-SHA-256 WOTS+ Spending Card state bound to canonical `cardAta`, cold-seed recovery root and cluster, with the encrypted card number in [288..304]."),
        ("CardTombstone", "MAGIC_CARD_CLOSED", consts["CARD_TOMBSTONE_SIZE"], "Permanent 16 B post-close tombstone preventing card PDA re-initialization and WOTS+ replay."),
        ("DefiTicket", "MAGIC_TKT", consts["DEFI_TICKET_SIZE"], "Permissionless 2-TX Heavy-DeFi escrow ticket binding router hash, escrow ATAs, funded delta, ephemeral recovery bundle, escrow salt [480..512] and cancel hash [512..544]."),
        ("ProofBuf", "MAGIC_PRF", consts["PROOF_BUF_HDR"], "Authority-scoped variable-length SmallWood+GKR proof upload buffer (48 B header + <= 32,768 B payload; auto-closed on execute)."),
    ]


PDA_EXTRA_SEEDS: dict[str, list[tuple[str, object]]] = {
    "SEED_CFG": [("epoch", "u32")],
    "SEED_POOL": [("epoch", "u32")],
    "SEED_HIST": [("epoch", "u32")],
    "SEED_CKPT": [("epoch", "u32")],
    "SEED_IMT": [("epoch", "u32"), ("shard", "u8")],
    "SEED_VAULT": [("epoch", "u32"), ("assetIdLo", "u32"), ("assetIdHi", "u32")],
    "SEED_VAULT_AUTH": [("epoch", "u32"), ("assetIdLo", "u32"), ("assetIdHi", "u32")],
    "SEED_VAULT_ATA": [("epoch", "u32"), ("assetIdLo", "u32"), ("assetIdHi", "u32")],
    "SEED_LEAF_PAGE": [("epoch", "u32"), ("pageId", "u32")],
    "SEED_NF_PAGE": [("epoch", "u32"), ("pageId", "u32")],
    "SEED_MEMO_PAGE": [("epoch", "u32"), ("pageId", "u32")],
    "SEED_CT_PAGE": [("epoch", "u32"), ("pageId", "u32")],
    "SEED_STEALTH_DIR": [("owner", "pubkey")],
    "SEED_PROOF_BUF": [("authority", "pubkey"), ("nonce", "u64")],
    "SEED_PROOF_STATE": [("payer", "pubkey"), ("nonce", "u64")],
    "SEED_ESCROW_AUTH": [("epoch", "u32"), ("nf1", {"array": ["u8", 32]}), ("escrowSalt", {"array": ["u8", 32]})],
    "SEED_DEFI_TICKET": [("epoch", "u32"), ("nf1", {"array": ["u8", 32]})],
    "SEED_CARD": [("cardId", {"array": ["u8", 32]}), ("configHash", {"array": ["u8", 32]})],
    "SEED_CARD_ATA": [("cardPda", "pubkey")],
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


def build_anchor(canonical_pid: str, ixs, errs, magics, consts) -> dict:
    acc_specs = account_specs(consts)
    return {
        "address": canonical_pid,
        "metadata": {
            "name": "audren",
            "version": "2.0.0",
            "spec": "0.1.0",
            "description": "Audren — Post-Quantum Zero-Indexer Privacy Protocol on Solana (PROTOCOL_VERSION = 2). Variable-length instructions use compact raw wire encoding; use @audren-xyz/sdk, audren-client, or audren-cpi builders.",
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
            {"name": aname, "discriminator": list(magics[mkey].encode("ascii"))}
            for aname, mkey, _, _ in acc_specs
        ],
        "types": [
            {
                "name": aname,
                "docs": [desc],
                "type": {"kind": "struct", "fields": [{"name": "body", "type": {"array": ["u8", size - 8]}}]},
            }
            for aname, _, size, desc in acc_specs
        ],
        "errors": [{"code": code, "name": name, "msg": name} for name, code in errs],
    }


def build_codama(canonical_pid: str, ixs, errs, seeds, magics, consts) -> dict:
    acc_specs = account_specs(consts)
    return {
        "kind": "rootNode",
        "standard": "codama",
        "version": "1.8.0",
        "program": {
            "kind": "programNode",
            "name": "audren",
            "publicKey": canonical_pid,
            "version": "2.0.0",
            "origin": "audren-core",
            "docs": [
                "Audren — Post-Quantum Zero-Indexer Privacy Protocol on Solana.",
                "PROTOCOL_VERSION = 2 | O(1) 889M-Note MASP Forest | 64 Nullifier Shards | SmallWood+GKR + Hybrid X-Wing + 1,024-Tap WOTS+ Card.",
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
                                "defaultValue": {"kind": "bytesValueNode", "encoding": "utf8", "data": magics[mkey]},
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
                        {"kind": "instructionAccountNode", "name": acc, "isWritable": writable, "isSigner": signer, "isOptional": False}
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
                            {"kind": "instructionArgumentNode", "name": aname, "type": to_codama_type(atype)}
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
                            {"kind": "variablePdaSeedNode", "name": vname, "type": to_codama_type(vtype)}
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
    canonical_pid, ixs, errs, seeds, magics, _, consts = parse_core_ssot()
    assert len(ixs) == 23, f"Expected 23 instructions (0x01..=0x17), got {len(ixs)}"
    for name, _ in ixs:
        assert name in IX_SPECS, f"Missing IX_SPECS entry for {name}"
    for skey in seeds:
        assert skey in PDA_EXTRA_SEEDS, f"Missing PDA_EXTRA_SEEDS entry for {skey}"
    codama_str = json.dumps(build_codama(canonical_pid, ixs, errs, seeds, magics, consts), indent=2) + "\n"
    anchor_str = json.dumps(build_anchor(canonical_pid, ixs, errs, magics, consts), indent=2) + "\n"
    OUT_CODAMA.write_text(codama_str, encoding="utf-8")
    OUT_ANCHOR.write_text(anchor_str, encoding="utf-8")
    sdk_idl_dir = ROOT / "packages" / "sdk" / "idl"
    sdk_idl_dir.mkdir(parents=True, exist_ok=True)
    (sdk_idl_dir / "audren.codama.json").write_text(codama_str, encoding="utf-8")
    (sdk_idl_dir / "audren.anchor.json").write_text(anchor_str, encoding="utf-8")
    print(f"Generated Codama & Anchor IDLs + SDK mirrors for {canonical_pid} ({len(ixs)} instructions, {len(errs)} errors, {len(seeds)} PDA seeds)")


if __name__ == "__main__":
    main()
