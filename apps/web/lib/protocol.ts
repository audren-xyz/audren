export const AUDREN = {
  version: "1.3.0",
  protocolVersion: 1,
  publishedSdkVersion: "1.26.0",
  programId: "AUDReapbi3T33idXqbFxdYTPrZ2sgoVq2RvZ9R5Gk4Nt",
  maspPoolPda: "2uQotuqt6B6Q7ZRRvXWYawCfi3EwSkgWy97oHN3dan1N",
  programSizeBytes: 639_072,
  programSha256: "524ee7629e0196c58b0a523049038c6731b58e97ce4d71afd59144409cc6f9b5",
  programExecutableHash: "bb0782a93c1c8eca2c7c1cdb8f3490587a73e91f8a18e351751f84bfa29ffd8e",
  verifiedCommit: "86772d896f849d2fd8d7f70a46b0152126906302",
  /** Checked by `.github/workflows/verify-production.yml`. */
  programMetadataPublished: true,
  metadataSecurityPda: "4paoPtQ9i7sQAaYCwrmEAKrQbasMhWXdB2QzoZSsTeRc",
  metadataIdlPda: "EeUffYRhnMo1ewWmeQLGVrRDoon5QuEh6NQc5CnV7Xk4",
  ottersecVerifyUrl: "https://verify.osec.io/status/AUDReapbi3T33idXqbFxdYTPrZ2sgoVq2RvZ9R5Gk4Nt",
  explorerVerifiedBuildUrl: "https://explorer.solana.com/address/AUDReapbi3T33idXqbFxdYTPrZ2sgoVq2RvZ9R5Gk4Nt/verified-build",
  wasmBytes: 652_586,
  wasmSha256: "758c7733263543ffdfaa74a9f44f044a3421cbf4afbe634b584774bf8786cb71",
  mainnetGatewayUrl: "https://gateway.audren.xyz",
  devnetGatewayUrl: "https://devnet-gateway.audren.xyz",
  maxNotesPerEpoch: "889,192,448",
  maxNotesYearsAt100kDay: "24.3 yrs @ 100k/day",
  imtDepth: 30,
  imtShards: 256,
  maxNullifiersPerShard: "1,073,741,823",
  rootHistoryMinAppends: 168,
  githubCore: "https://github.com/audren-xyz/audren",
  githubGateway: "https://github.com/audren-xyz/gateway",
  githubExamples: "https://github.com/audren-xyz/examples",
  cloudflareDeployGatewayUrl: "https://deploy.workers.cloudflare.com/?url=https://github.com/audren-xyz/gateway/tree/main/cloudflare",
  cryptoResponseUrl: "https://github.com/audren-xyz/audren/blob/main/docs/CRYPTOGRAPHIC_RESPONSE.md",
  gatewayApiVersion: "audren-gateway/v1",
} as const;

export function shortHash(value: string, head = 8, tail = 6): string {
  if (value.length <= head + tail + 1) return value;
  return `${value.slice(0, head)}…${value.slice(-tail)}`;
}

/**
 * Solscan link for one of the protocol's own published addresses listed in `AUDREN`. Addresses that come
 * from a user, a gateway, an RPC response or a pasted document go through `lib/explorer.ts`, which checks
 * their shape first.
 */
export function solscanAccountHref(address: string, cluster: "mainnet-beta" | "devnet" = "mainnet-beta"): string {
  const base = `https://solscan.io/account/${encodeURIComponent(address)}`;
  return cluster === "devnet" ? `${base}?cluster=devnet` : base;
}

interface InstructionRow {
  tag: string;
  name: string;
  lane: "Vault" | "Proof Buffer" | "DeFi" | "Spending Card" | "Governance";
  cu: string;
  summary: string;
}

export const INSTRUCTIONS: readonly InstructionRow[] = [
  { tag: "0x01", name: "InitMaspEpoch", lane: "Governance", cu: "~25k", summary: "Initialize an epoch's PoolConfig (256 B), O(1) 889M-note MaspPool (8,432 B), Dual-Ring RootHistory (10,048 B), and 6-slot CheckpointRing (9,952 B)." },
  { tag: "0x02", name: "RegisterAssetVault", lane: "Vault", cu: "13k–29k", summary: "Permissionlessly register Native SOL, Classic SPL, or Token-2022 into the shared MASP epoch with neutral defaults (Pool Authority can optionally configure per-asset VaultGuard caps, TVL cap, or deposit attester)." },
  { tag: "0x03", name: "DepositMasp", lane: "Vault", cu: "42k–74k", summary: "Shield any amount (full u64) of SOL, SPL, or Token-2022 in 1 TX with O(1) <=1-hash append, automatic transfer-fee accounting, and optional 55 B self-backup, 31 B dynamic DeFi destination memo (0x04), or 1,166 B X-Wing mail." },
  { tag: "0x04", name: "SpendMasp", lane: "Vault", cu: "1,222k–1,271k", summary: "Atomically verify zero-conjecture 1-in SmallWood+GKR (SUITE_1IN_UNION) with optional user-set validUntilSlot expiry, update Depth-30 IMT + NullifierPage, write change/recipient outputs, and close ProofBuf." },
  { tag: "0x05", name: "ExecViaEscrowMasp", lane: "DeFi", cu: "1,235k–1,354k", summary: "Atomically route a shielded spend (with optional user-set validUntilSlot expiry) through a one-time per-nullifier escrow into any compatible Solana program or DEX router, re-shielding output + any partial fill privately (a watch-only FVK sees them as unauthenticated hints). It leaves little compute for the router, so larger routes use 0x0D and 0x0E." },
  { tag: "0x06", name: "RegisterStealthDir", lane: "Vault", cu: "12k–22k", summary: "Publish your 1,216 B X-Wing public key (checked on-chain against FIPS 203 §7.2 EncapsulationKeyCheck) and owner key (owner_pk) in StealthDir so senders can resolve you from your Solana address." },
  { tag: "0x07", name: "InitCiphertextPage", lane: "Vault", cu: "~9k", summary: "Permissionlessly open the next 9,600 B CiphertextPage for 1,166 B X-Wing first-contact mail (10 B), or advance PoolConfig's rolling SHA-256 mail history head via 11 B maintenance mode=1." },
  { tag: "0x08", name: "InitCompactMemoPage", lane: "Vault", cu: "5k–8k init; up to 35k catch-up", summary: "Permissionlessly open the next 8,256 B CompactMemoPage for 55 B self-backups, repeat contact channels, and DeFi recovery records (10 B), or advance PoolConfig's rolling SHA-256 memo history head via 11 B maintenance mode=1." },
  { tag: "0x09", name: "WriteProofChunk", lane: "Proof Buffer", cu: "2k–12k", summary: "Auto-create deterministic ProofBuf PDA on offset 0 and upload proof chunks (adaptive 4 kB / 8 kB / 12 kB; auto-closed on settlement with 100% rent refund)." },
  { tag: "0x0A", name: "CloseProofBuf", lane: "Proof Buffer", cu: "<1k", summary: "Close an abandoned ProofBuf PDA and refund 100% of temporary Solana rent back to the payer." },
  { tag: "0x0B", name: "InitLeafPage", lane: "Vault", cu: "3k–5k", summary: "Permissionlessly open the next 8,256 B LeafPage (256 note commitments per page) for zero-indexer gMA wallet sync." },
  { tag: "0x0C", name: "InitSpendingCard", lane: "Spending Card", cu: "10k–16k", summary: "Create a 1,024-tap tweaked-SHA-256 WOTS+ Spending Card PDA (plus canonical Card ATA for SPL and Token-2022 assets; Native SOL sits directly on CardAccount)." },
  { tag: "0x0D", name: "OpenDefiEscrow", lane: "DeFi", cu: "1,237k–1,241k", summary: "Step 1 of 2-TX Heavy DeFi: verify zero-conjecture SUITE_1IN_UNION proof and fund a bounded 480 B DefiTicket escrow for complex multi-hop routes." },
  { tag: "0x0E", name: "SettleDefiEscrow", lane: "DeFi", cu: "53k–99k", summary: "Step 2 of 2-TX Heavy DeFi: execute the router with ~1.3M CU free (or permissionlessly re-shield on expiry timeout)." },
  { tag: "0x0F", name: "CardPay", lane: "Spending Card", cu: "45k–57k", summary: "Single-transaction everyday tap payment (1.3 KB v1 / 5.0 KB PQ v2) authorized by WOTS+ — zero per-tap nullifier rent." },
  { tag: "0x10", name: "AdminControl", lane: "Governance", cu: "~2k", summary: "Instant Guardian Soft Pause (whole-note exits stay open within each mint's caps), instant Authority Hard Pause, 2-step timelocked unpause & authority handover, VaultGuard & TVL-cap updates, and checkpoint interval governance." },
  { tag: "0x11", name: "CardReclaim", lane: "Spending Card", cu: "35k–59k", summary: "Close a Spending Card via instant 576 B stateless cold-seed signature (578 B mode=0 ix) or inactivity timeout (mode=1), sweeping remaining balance to the immutable reclaim destination (minus applicable Token-2022 transfer fees; excess token ATA/Card PDA rent refunds to the reclaim payer, retaining 16 B tombstone rent)." },
  { tag: "0x12", name: "CardSwap", lane: "Spending Card", cu: "~55k–138k", summary: "1-TX everyday card swap through any compatible Solana DEX router (~1.26M–1.34M CU free) with strict post-CPI balance/firewall checks and optional atomic MASP re-shielding (0x04)." },
  { tag: "0x13", name: "StartResumableSpend", lane: "Vault", cu: "1,156k–1,164k", summary: "Stage 1 of zero-conjecture 2-in/2-out verification (SUITE_2IN_UNION): verifies proof stage 1/2 against RootHistory or CheckpointRing, enforces optional user-set validUntilSlot (clamping ProofState expiry), and writes a 4,288 B ProofState PDA (verification completes in 0x14)." },
  { tag: "0x14", name: "FinishResumableSpend", lane: "Vault", cu: "819k–848k", summary: "Stage 2 of zero-conjecture 2-in/2-out verification: completes verification, inserts fresh Depth-30 IMT witnesses & NullifierPages, settles outputs/memos, closes ProofState unconditionally, and auto-closes ProofBuf (100% rent refunded when AUTO_CLOSE_PROOF is set)." },
  { tag: "0x15", name: "CloseProofState", lane: "Proof Buffer", cu: "~2k", summary: "Close an expired or abandoned ProofState PDA and refund 100% of temporary rent back to its payer." },
  { tag: "0x16", name: "PinCheckpoint", lane: "Vault", cu: "5.4k–5.8k", summary: "Permissionlessly pin the active forest peaks into CheckpointRing (9,952 B, 6 slots). A proof bound to a pinned snapshot stays valid through a deposit burst until later pins evict that entry." },
] as const;

interface AccountRow {
  name: string;
  magic: string;
  seed: string;
  bytes: string;
  purpose: string;
}

export const ACCOUNTS: readonly AccountRow[] = [
  { name: "PoolConfig", magic: "AUDRCFG1", seed: "audren_cfg + epoch", bytes: "256 B", purpose: "Epoch governance authority, guardian, pause state, timelock state, checkpoint interval, active page IDs, and rolling SHA-256 memo/mail history heads." },
  { name: "MaspPool", magic: "AUDRMSP1", seed: "audren_masp + epoch", bytes: "8,432 B", purpose: "O(1) 4-ary 16×16 MASP Forest (212 sealed depth-11 subtrees + 44 active peaks, 889M notes/epoch) and global nullifier counter." },
  { name: "RootHistory", magic: "AUDRHST1", seed: "audren_hist + epoch", bytes: "10,048 B", purpose: "Dual-Ring undo journal that keeps a proof valid through 168–200 later appends (168 guaranteed minimum)." },
  { name: "CheckpointRing", magic: "AUDRCKP1", seed: "audren_ckpt + epoch", bytes: "9,952 B", purpose: "6-slot ring of 1,648 B active-peaks snapshots pinned via 0x16 PinCheckpoint. A proof survives a larger deposit burst only while its exact snapshot is in the ring; otherwise it is re-proved." },
  { name: "ImtShard", magic: "AUDRIM30", seed: "audren_imt + epoch + shard", bytes: "1,056 B", purpose: "256 sharded Depth-30 SHA-256 Indexed Merkle Trees (1.07B nullifiers per shard; $0 per-spend nullifier PDA rent)." },
  { name: "AssetVault", magic: "AUDRVLT1", seed: "audren_avlt + epoch + asset_id", bytes: "288 B", purpose: "Permissionless per-asset vault config (SOL, SPL, or Token-2022) with VaultGuard limits (single-transaction cap + net outflow cap per window), vault TVL cap, and optional deposit attester." },
  { name: "LeafPage", magic: "AUDRLFP1", seed: "audren_leaf + epoch + page", bytes: "8,256 B", purpose: "Sequential page of 256 note commitments enabling pure getMultipleAccounts (gMA) wallet recovery without any indexer." },
  { name: "NullifierPage", magic: "AUDRNFP1", seed: "audren_nfp + epoch + page", bytes: "8,256 B", purpose: "Lazy-auto-init sequential page of 256 spent nullifiers enabling 100% pure-gMA Depth-30 IMT reconstruction forever." },
  { name: "CompactMemoPage", magic: "AUDRMEM1", seed: "audren_memo + epoch + page", bytes: "8,256 B", purpose: "128 packed 64 B records carrying 55 B self-backups, repeat contact channel memos (with 88-bit invoice refs), and DeFi recovery records." },
  { name: "CiphertextPage", magic: "AUDRCTP1", seed: "audren_ct + epoch + page", bytes: "9,600 B", purpose: "Packed 1,166 B X-Wing first-contact encrypted stealth mail with 88-bit invoice references (zero extra bytes on repeat contacts)." },
  { name: "StealthDir", magic: "AUDRSDR1", seed: "audren_sdir + owner", bytes: "1,296 B", purpose: "Optional on-chain 1,216 B X-Wing key directory enabling compact aud1… addresses." },
  { name: "ProofBuf", magic: "AUDRPBF1", seed: "audren_pbuf + auth + nonce", bytes: "Dynamic (<=32 KiB)", purpose: "Temporary auto-created proof staging PDA (~15.1–18.3 KB typical, 32 KiB cap) auto-closed on settlement with 100% rent refunded." },
  { name: "ProofState", magic: "AUDRPST1", seed: "audren_pstate + payer + nonce", bytes: "4,288 B", purpose: "Short-lived 2-stage resumable verification PDA bridging 0x13 StartResumableSpend to 0x14 FinishResumableSpend (100% rent refunded on close)." },
  { name: "DefiTicket", magic: "AUDRTKT1", seed: "audren_dtkt + epoch + nf1", bytes: "480 B", purpose: "Short-lived 2-TX Heavy-DeFi escrow ticket leaving ~1.3M CU free on TX 2 with permissionless timeout refund." },
  { name: "CardAccount", magic: "AUDRCRD1", seed: "audren_crd + id + cfg", bytes: "288 B", purpose: "1,024-tap tweaked-SHA-256 WOTS+ Spending Card state (Native SOL, SPL & Token-2022, prepaid balance, active tap counter, cold-reclaim root, inactivity timeout)." },
  { name: "CardTombstone", magic: "AUDRCDCL", seed: "audren_crd + id + cfg", bytes: "16 B", purpose: "Permanent 16 B closed-card tombstone preventing card PDA resurrection after 0x11 CardReclaim or CARD_FLAG_CLOSE_CARD on 0x0F/0x12." },
] as const;

interface QuantumRow {
  layer: string;
  primitive: string;
  status: "Post-Quantum" | "Hybrid PQ" | "Solana L1";
  notes: string;
}

export const QUANTUM_MATRIX: readonly QuantumRow[] = [
  {
    layer: "Note ownership & 3-tier keys",
    primitive: "Plonky3 Poseidon2-KoalaBear-t32 · Split spend_sk / FullViewingKey (audfvk1) / IncomingViewingKey (audivk1)",
    status: "Post-Quantum",
    notes: "32/32 KAT-verified Plonky3 hash over KoalaBear. In-circuit split nullifier key (nk) enables watch-only auditing and merchant invoice scanning without exposing spend authority.",
  },
  {
    layer: "Shielded Vault spend proofs",
    primitive: "100% Zero-Conjecture SmallWood+GKR (1-in 15.1 KB / 2-in Resumable 18.3 KB) · 0 B setup",
    status: "Post-Quantum",
    notes: "Pure hash-based GKR + SmallWood DECS/LVCS with strict union-bound parameters only (eta=26 base-field DECS repetitions: every GKR/LVCS batching event >= 128.09 b classical ROM; DECS decoding 133.60 b and opening 127.47 b via r=0, s=26, A=48, giving a combined classical per-attempt union bound of 125.99 b 1-in / 126.07 b 2-in). Zero trusted setup, zero proving key download, zero curves, zero lattices.",
  },
  {
    layer: "Everyday Spending Cards",
    primitive: "Tweaked-SHA-256 WOTS+ Merkle Tree (1,024 taps, 576 B stateless cold reclaim)",
    status: "Post-Quantum",
    notes: "Stateful hash-based one-time signature Merkle tree: single Solana tx today (45k–57k CU) and under draft ML-DSA-44 envelopes.",
  },
  {
    layer: "First-contact recipient memos",
    primitive: "IETF Internet-Draft X-Wing (draft-connolly-cfrg-xwing-kem-11) · 1,166 B w/ 88-bit invoice ref",
    status: "Hybrid PQ",
    notes: "Hybrid ML-KEM-768 + X25519 (verified against all 3 IETF KATs); protects on-chain mail against harvest-now, decrypt-later.",
  },
  {
    layer: "Repeat contacts & self-memos",
    primitive: "ChaCha20-Poly1305 + SHA-256 symmetric ratchet · 55 B memo w/ 88-bit invoice ref & 24-bit view tag",
    status: "Post-Quantum",
    notes: "55 B contact memos and 55 B self-backups (carrying 11 B encrypted invoice refs at $0 extra rent) with 99.999994% view-tag skip rate. Rotating a channel key protects earlier payments only; a leaked key opens later ones.",
  },
  {
    layer: "Nullifier non-membership",
    primitive: "256-Shard Depth-30 SHA-256 Indexed Merkle Tree + NullifierPage",
    status: "Post-Quantum",
    notes: "Replaces per-spend nullifier accounts with 256 × 1.07B hash-authenticated slots and 100% pure-gMA zero-indexer sync.",
  },
  {
    layer: "Solana outer transaction signature",
    primitive: "Solana Ed25519 envelope (SIMD-0759 ML-DSA-44 draft-ready)",
    status: "Solana L1",
    notes: "Outer Solana transaction fee-payer signatures currently use Ed25519; SIMD-0759 proposes ML-DSA-44 typed signers (unscheduled for mainnet activation). Audren spend soundness uses zero elliptic curves today.",
  },
] as const;
