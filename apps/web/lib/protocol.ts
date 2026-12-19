export const AUDREN = {
  name: "Audren",
  version: "1.0.0",
  protocolVersion: 1,
  publishedSdkVersion: "1.14.3",
  programId: "AUDDNwUhY7YPFQ7iwFev8mM1mByrTyW84oeNqeSxH3De",
  poolConfigPda: "FX3LH2bRXi7f33fzs4feWbq7N1r8F6FeYu8eowFbeGHM",
  maspPoolPda: "CH7EJdXX9hrBkBqCBHFsaswQinEutTQeToddgZdgjNYi",
  rootHistPda: "KCkt7uAmu9rVzDKX8fjLxLnY2tkEjsRifvys3rQaUEf",
  programSizeBytes: 557_200,
  programSha256: "a9b54b64cfb5d9ea3600a0375a0087e4de87a83bd064cfa6286cd58940c25716",
  programExecutableHash: "73d6886f4da92a92beee7770eaae3d45858ffa6632b21670eb2f8ba5206b14b7",
  verifiedCommit: "4cbc18302f4b12b50a3d763ef8cfc681419f6dc2",
  programMetadataPublished: true,
  metadataSecurityPda: "CBwehmeNbMVqhRzV2nALq98RkojehutTusdUWnZQEdQ6",
  metadataIdlPda: "AeLHpaeFFKsomEGS2fJK277iEWsUoJoA765ya9Zs782h",
  ottersecVerifyUrl: "https://verify.osec.io/status/AUDDNwUhY7YPFQ7iwFev8mM1mByrTyW84oeNqeSxH3De",
  explorerVerifiedBuildUrl: "https://explorer.solana.com/address/AUDDNwUhY7YPFQ7iwFev8mM1mByrTyW84oeNqeSxH3De/verified-build",
  wasmBytes: 632_236,
  wasmSha256: "8b640d4c41634dfb6a87e5cd03db518af62955ddde538ea8fcf4b369cabe427c",
  mainnetGatewayUrl: "https://gateway.audren.xyz",
  devnetGatewayUrl: "https://devnet-gateway.audren.xyz",
  provingKeyBytes: 0,
  forestSubtrees: 256,
  forestDepth4Ary: 11,
  maxNotesPerEpoch: "889,192,448",
  maxNotesYearsAt100kDay: "24.3 yrs @ 100k/day",
  imtDepth: 30,
  imtShards: 256,
  maxNullifiersPerShard: "1,073,741,824",
  rootHistoryMinAppends: 168,
  cardMaxSpends: 1024,
  githubCore: "https://github.com/audren-xyz/audren",
  githubGateway: "https://github.com/audren-xyz/gateway",
  githubExamples: "https://github.com/audren-xyz/examples",
  cloudflareDeployGatewayUrl: "https://deploy.workers.cloudflare.com/?url=https://github.com/audren-xyz/gateway/tree/main/cloudflare",
  architectureDocUrl: "https://github.com/audren-xyz/audren/blob/main/docs/ARCHITECTURE.md",
  cryptoResponseUrl: "https://github.com/audren-xyz/audren/blob/main/docs/CRYPTOGRAPHIC_RESPONSE.md",
  gatewayApiVersion: "audren-gateway/v1",
} as const;

export function shortHash(value: string, head = 8, tail = 6): string {
  if (value.length <= head + tail + 1) return value;
  return `${value.slice(0, head)}…${value.slice(-tail)}`;
}

export interface InstructionRow {
  tag: string;
  name: string;
  lane: "Vault" | "Proof Buffer" | "DeFi" | "Spending Card" | "Governance";
  cu: string;
  summary: string;
}

export const INSTRUCTIONS: readonly InstructionRow[] = [
  { tag: "0x01", name: "InitMaspEpoch", lane: "Governance", cu: "~47k", summary: "Initialize an epoch's PoolConfig (256 B), O(1) 889M-note MaspPool (8,432 B), and Dual-Ring RootHistory (10,048 B)." },
  { tag: "0x02", name: "RegisterAssetVault", lane: "Vault", cu: "~42k", summary: "Permissionlessly register Native SOL, Classic SPL, or Token-2022 into the shared MASP epoch with per-asset VaultGuard caps." },
  { tag: "0x03", name: "DepositMasp", lane: "Vault", cu: "42k–72k", summary: "Shield any amount (full u64) of SOL, SPL, or Token-2022 in 1 TX with O(1) <=1-hash append and automatic transfer-fee accounting." },
  { tag: "0x04", name: "SpendMasp", lane: "Vault", cu: "935k–1,258k", summary: "Atomically verify SmallWood+GKR (1-in Union, 1-in Express, or 2-in Merge), update Depth-30 IMT + NullifierPage, write change/recipient outputs, and close ProofBuf." },
  { tag: "0x05", name: "ExecViaEscrowMasp", lane: "DeFi", cu: "1,064k", summary: "Atomically route a shielded spend through a one-time per-nullifier escrow into Jupiter or Kamino, re-shielding output + any partial fill privately." },
  { tag: "0x06", name: "RegisterStealthDir", lane: "Vault", cu: "~28k", summary: "Publish your 1,216 B X-Wing public key and spend key on-chain (StealthDir) so senders can resolve you from your Solana address." },
  { tag: "0x07", name: "InitCiphertextPage", lane: "Vault", cu: "~24k", summary: "Permissionlessly open the next 9,600 B CiphertextPage for 1,155 B X-Wing first-contact mail." },
  { tag: "0x08", name: "InitCompactMemoPage", lane: "Vault", cu: "~24k", summary: "Permissionlessly open the next 8,256 B CompactMemoPage for 44 B self-backups, repeat contact channels, and DeFi recovery records." },
  { tag: "0x09", name: "WriteProofChunk", lane: "Proof Buffer", cu: "~14k", summary: "Auto-create deterministic ProofBuf PDA on offset 0 and upload proof chunks (adaptive 4 kB / 8 kB / 12 kB; 0 chunks for repeat Express spends at 12 kB)." },
  { tag: "0x0A", name: "CloseProofBuf", lane: "Proof Buffer", cu: "~12k", summary: "Close an abandoned ProofBuf PDA and refund 100% of temporary Solana rent back to the payer." },
  { tag: "0x0B", name: "InitLeafPage", lane: "Vault", cu: "~24k", summary: "Permissionlessly open the next 8,256 B LeafPage (256 note commitments per page) for zero-indexer gMA wallet sync." },
  { tag: "0x0C", name: "InitSpendingCard", lane: "Spending Card", cu: "~15k", summary: "Create a 1,024-tap tweaked-SHA-256 WOTS+ Spending Card PDA + canonical Card ATA (supports Native SOL, Classic SPL, and Token-2022)." },
  { tag: "0x0D", name: "OpenDefiEscrow", lane: "DeFi", cu: "944k–1,258k", summary: "Step 1 of 2-TX Heavy DeFi: verify proof and fund a bounded 480 B DefiTicket escrow for complex multi-hop routes." },
  { tag: "0x0E", name: "SettleDefiEscrow", lane: "DeFi", cu: "67k–73k", summary: "Step 2 of 2-TX Heavy DeFi: execute DEX CPI with ~1.33M CU free (or permissionlessly re-shield on expiry timeout)." },
  { tag: "0x0F", name: "CardPay", lane: "Spending Card", cu: "48k–57k", summary: "Single-transaction everyday tap payment (1.3 KB v1 / 5.0 KB PQ v2) authorized by WOTS+ — zero per-tap nullifier rent." },
  { tag: "0x10", name: "AdminControl", lane: "Governance", cu: "~26k", summary: "Guardian Soft Pause (full exits stay open), 2-step timelocked authority handover, VaultGuard updates, and suite governance." },
  { tag: "0x11", name: "CardReclaim", lane: "Spending Card", cu: "~46k", summary: "Close a Spending Card via instant 576 B stateless cold-seed proof (mode=0) or inactivity timeout (mode=1), sweeping remaining balance + excess rent to the configured reclaim destination (leaving a 16 B tombstone)." },
  { tag: "0x12", name: "CardSwap", lane: "Spending Card", cu: "~55k", summary: "1-TX everyday card swap through any Solana DEX router (~1.34M CU free) with strict post-CPI balance and firewall checks." },
] as const;

export interface AccountRow {
  name: string;
  magic: string;
  seed: string;
  bytes: string;
  purpose: string;
}

export const ACCOUNTS: readonly AccountRow[] = [
  { name: "PoolConfig", magic: "AUDRCFG1", seed: "audren_cfg + epoch", bytes: "256 B", purpose: "Epoch governance authority, guardian, pause state, timelock state, suite flags, and active page IDs." },
  { name: "MaspPool", magic: "AUDRMSP1", seed: "audren_masp + epoch", bytes: "8,432 B", purpose: "O(1) 4-ary 16×16 MASP Forest (212 sealed depth-11 subtrees + 44 active peaks, 889M notes/epoch) and global nullifier counter." },
  { name: "RootHistory", magic: "AUDRHST1", seed: "audren_hist + epoch", bytes: "10,048 B", purpose: "Dual-Ring undo journal guaranteeing >=168-append worst-case (256-typical) concurrent race immunity." },
  { name: "ImtShard", magic: "AUDRIM30", seed: "audren_imt + epoch + shard", bytes: "1,056 B", purpose: "256 sharded Depth-30 SHA-256 Indexed Merkle Trees (1.07B nullifiers per shard; $0 per-spend nullifier PDA rent)." },
  { name: "AssetVault", magic: "AUDRVLT1", seed: "audren_avlt + epoch + asset_id", bytes: "224 B", purpose: "Permissionless per-asset vault config (SOL, SPL, or Token-2022) with dual-cap VaultGuard outflow limits." },
  { name: "LeafPage", magic: "AUDRLFP1", seed: "audren_leaf + epoch + page", bytes: "8,256 B", purpose: "Sequential page of 256 note commitments enabling pure getMultipleAccounts (gMA) wallet recovery without any indexer." },
  { name: "NullifierPage", magic: "AUDRNFP1", seed: "audren_nfp + epoch + page", bytes: "8,256 B", purpose: "Lazy-auto-init sequential page of 256 spent nullifiers enabling 100% pure-gMA Depth-30 IMT reconstruction forever." },
  { name: "CompactMemoPage", magic: "AUDRMEM1", seed: "audren_memo + epoch + page", bytes: "8,256 B", purpose: "128 packed 64 B records carrying 44 B self-backups, repeat contact channel memos, and DeFi recovery bundles." },
  { name: "CiphertextPage", magic: "AUDRCTP1", seed: "audren_ct + epoch + page", bytes: "9,600 B", purpose: "Packed 1,155 B X-Wing first-contact encrypted stealth mail (zero extra bytes needed on repeat contacts)." },
  { name: "StealthDir", magic: "AUDRSDR1", seed: "audren_sdir + owner", bytes: "1,296 B", purpose: "Optional on-chain 1,216 B X-Wing key directory enabling compact aud1… addresses." },
  { name: "ProofBuf", magic: "AUDRPBF1", seed: "audren_pbuf + auth + nonce", bytes: "Dynamic (<=32 KiB)", purpose: "Temporary auto-created proof staging PDA (~11.3–15.1 KB typical, 32 KiB cap) auto-closed on settlement with 100% rent refunded." },
  { name: "DefiTicket", magic: "AUDRTKT1", seed: "audren_dtkt + epoch + nf1", bytes: "480 B", purpose: "Short-lived 2-TX Heavy-DeFi escrow ticket leaving ~1.33M CU free on TX 2 with permissionless timeout refund." },
  { name: "CardAccount", magic: "AUDRCRD1", seed: "audren_crd + id + cfg", bytes: "288 B", purpose: "1,024-tap tweaked-SHA-256 WOTS+ Spending Card state (Native SOL, SPL & Token-2022, spend caps, cold-reclaim root, inactivity timeout)." },
  { name: "CardTombstone", magic: "AUDRCDCL", seed: "audren_crd + id + cfg", bytes: "16 B", purpose: "Permanent 16 B closed-card tombstone preventing card PDA resurrection after reclaim." },
] as const;

export interface QuantumRow {
  layer: string;
  primitive: string;
  status: "Post-Quantum" | "Hybrid PQ" | "Solana L1";
  notes: string;
}

export const QUANTUM_MATRIX: readonly QuantumRow[] = [
  {
    layer: "Note ownership & nullifiers",
    primitive: "Official Plonky3 Poseidon2-KoalaBear-t32 (two-round SHA-256 tweaks)",
    status: "Post-Quantum",
    notes: "32/32 KAT-verified Plonky3 hash over KoalaBear. Pure hash-based ownership and nullifiers with zero elliptic curves.",
  },
  {
    layer: "Shielded Vault spend proofs",
    primitive: "100% Perfect-ZK SmallWood+GKR (Union 15.0 KB default / Express 11.4 KB) · 0 B setup",
    status: "Post-Quantum",
    notes: "Pure hash-based GKR + SmallWood DECS/LVCS. Zero trusted setup, zero proving key download, zero curves, zero lattices.",
  },
  {
    layer: "Everyday Spending Cards",
    primitive: "Tweaked-SHA-256 WOTS+ Merkle Tree (1,024 taps, 576 B stateless cold reclaim)",
    status: "Post-Quantum",
    notes: "Stateful hash-based one-time signature Merkle tree: single Solana tx today (48k–57k CU) and under draft ML-DSA-44 envelopes.",
  },
  {
    layer: "First-contact recipient memos",
    primitive: "IETF Internet-Draft X-Wing (draft-connolly-cfrg-xwing-kem-11)",
    status: "Hybrid PQ",
    notes: "Hybrid ML-KEM-768 + X25519 (verified against all 3 IETF KATs); protects on-chain mail against harvest-now, decrypt-later.",
  },
  {
    layer: "Repeat contacts & self-memos",
    primitive: "ChaCha20-Poly1305 + SHA-256 symmetric ratchet + 24-bit view tag",
    status: "Post-Quantum",
    notes: "44 B forward-secure rotatable contact memos and 44 B self-backups with 99.999994% view-tag skip rate.",
  },
  {
    layer: "Nullifier non-membership",
    primitive: "256-Shard Depth-30 SHA-256 Indexed Merkle Tree + NullifierPage",
    status: "Post-Quantum",
    notes: "Replaces per-spend nullifier accounts with 256 × 1.07B hash-authenticated slots and 100% pure-gMA zero-indexer sync.",
  },
  {
    layer: "Solana outer transaction signature",
    primitive: "Solana Ed25519 envelope (ML-DSA-44 SIMD-0759 ready)",
    status: "Solana L1",
    notes: "Outer Solana transaction fee-payer signatures transition from Ed25519 to ML-DSA-44 via SIMD-0759; Audren spend soundness uses zero elliptic curves today.",
  },
] as const;
