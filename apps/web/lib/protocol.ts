export const AUDREN = {
  name: "Audren",
  version: "1.0.0",
  protocolVersion: 1,
  publishedSdkVersion: "1.12.0",
  programId: "AUDDNwUhY7YPFQ7iwFev8mM1mByrTyW84oeNqeSxH3De",
  programSizeBytes: 521_240,
  programSha256: "ca65d4e21c015a9177b859d5c474004ec4f68592783980c4091eb8cdf23dc072",
  programExecutableHash: "a4c22d59c87d652f9f8257f0e932bda14063df7ae3436317fe284934f91eb9d6",
  verifiedCommit: "3681140beaefb771737c60e4e77e5b83b68e2823",
  programMetadataPublished: true,
  metadataSecurityPda: "CBwehmeNbMVqhRzV2nALq98RkojehutTusdUWnZQEdQ6",
  metadataIdlPda: "AeLHpaeFFKsomEGS2fJK277iEWsUoJoA765ya9Zs782h",
  ottersecVerifyUrl: "https://verify.osec.io/status/AUDDNwUhY7YPFQ7iwFev8mM1mByrTyW84oeNqeSxH3De",
  explorerVerifiedBuildUrl: "https://explorer.solana.com/address/AUDDNwUhY7YPFQ7iwFev8mM1mByrTyW84oeNqeSxH3De/verified-build",
  wasmBytes: 420_792,
  wasmSha256: "d53072282e3e94d2d1027bdef8683be7ebb41c15be80b127ee1c19e10962a999",
  mainnetGatewayUrl: "https://gateway.audren.xyz",
  devnetGatewayUrl: "https://devnet-gateway.audren.xyz",
  provingKeyBytes: 0,
  treeDepth: 31,
  maxBundles: "536,870,912",
  maxBundlesYearsAt100kDay: "14.7 yrs @ 100k/day",
  imtDepth: 30,
  maxNullifiers: "1,073,741,824",
  escrowShards: 16,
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
  { tag: "0x01", name: "InitPool", lane: "Governance", cu: "~35k", summary: "Initialize the singleton 8,384 B pool account (ledger & KEM pages open on first write or via OpenPage)." },
  { tag: "0x02", name: "Deposit", lane: "Vault", cu: "145k–229k", summary: "Shield native SOL, USDC, SPL, or Token-2022 into a private note (1-TX)." },
  { tag: "0x03", name: "OpenPage", lane: "Vault", cu: "~28k", summary: "Permissionlessly pre-open the next compact ledger or KEM page at 75% fill." },
  { tag: "0x04", name: "InitOrResetBuf", lane: "Proof Buffer", cu: "~24k", summary: "Create or reset a reusable 36 KB pooled proof buffer." },
  { tag: "0x05", name: "WriteChunk", lane: "Proof Buffer", cu: "~12k", summary: "Upload a proof chunk (up to 3,600 B per transaction) into a pooled buffer." },
  { tag: "0x06", name: "InitCommittedBuf", lane: "Proof Buffer", cu: "~25k", summary: "Initialize a SHA-256 chunk-committed proof buffer for trustless uploads." },
  { tag: "0x07", name: "WriteCommittedChunk", lane: "Proof Buffer", cu: "~18k", summary: "Write a hash-committed proof chunk with strict deduplication." },
  { tag: "0x08", name: "VerifyAndMintTicket", lane: "Vault", cu: "1,075k", summary: "Verify a post-quantum SmallWood+GKR spend proof and mint a short-lived ticket." },
  { tag: "0x09", name: "Transact", lane: "Vault", cu: "214k–223k", summary: "Consume a verified ticket to privately pay up to 3 outputs with 24-bit view tags." },
  { tag: "0x0A", name: "ExecViaEscrow", lane: "DeFi", cu: "217k–284k", summary: "Atomically route a shielded spend through one of 16 shared escrows into Solana DeFi." },
  { tag: "0x0B", name: "Exit", lane: "Vault", cu: "1,127k", summary: "Fused verify + whole-note withdrawal with atomic WSOL unwrap; stays open during PAUSE_SOFT within VaultGuard caps." },
  { tag: "0x0C", name: "CloseProofBuf", lane: "Proof Buffer", cu: "~14k", summary: "Close an unused proof buffer and reclaim 100% of its Solana rent." },
  { tag: "0x0D", name: "CloseTicket", lane: "Proof Buffer", cu: "~12k", summary: "Reclaim rent from an expired ticket after 300 Solana slots (slot-enforced; typically ~60–120 s depending on cluster slot time)." },
  { tag: "0x0E", name: "RegisterKemKey", lane: "Vault", cu: "~22k", summary: "Register your X-Wing public key on-chain so senders only need your short aud1… address." },
  { tag: "0x0F", name: "InitVaultGuard", lane: "Governance", cu: "~24k", summary: "Configure per-mint single-transaction and fixed 150-slot window outflow limits." },
  { tag: "0x10", name: "SetPaused", lane: "Governance", cu: "~18k", summary: "Guardian escalation-only pause (can escalate to soft pause or hard freeze); only authority can lower or unpause." },
  { tag: "0x11", name: "UpdatePool", lane: "Governance", cu: "~25k", summary: "Timelocked authority handover, guardian rotation, or vault guard updates." },
  { tag: "0x12", name: "InitCard", lane: "Spending Card", cu: "~42k", summary: "Create an Everyday Spending Card (1,024 hash-based one-time spends + recovery hash)." },
  { tag: "0x13", name: "CardPay", lane: "Spending Card", cu: "89k–114k", summary: "1-TX everyday payment authorized by RFC 8554 §5.1 LMS_SHA256_M32_H10 (Solana base fee when self-paid, or live Gateway quote)." },
  { tag: "0x14", name: "CardSwap", lane: "Spending Card", cu: "102k–116k", summary: "1-TX everyday card swap (~92% compute budget free for DEX routes)." },
  { tag: "0x15", name: "CardSweepClose", lane: "Spending Card", cu: "~125k", summary: "Close a Spending Card, return remaining tokens privately to your Vault, refund 100% of Card ATA rent, and tombstone CardState." },
  { tag: "0x16", name: "EmergencySweepCard", lane: "Spending Card", cu: "439k (500k budget)", summary: "1-TX private reclaim / lost-phone / keeper close: sweeps leftover tokens + 100% of Card ATA rent into your Vault even after next_q = 1024." },
] as const;

export interface AccountRow {
  name: string;
  magic: string;
  seed: string;
  bytes: string;
  purpose: string;
}

export const ACCOUNTS: readonly AccountRow[] = [
  { name: "PoolState", magic: "AUDRPOOL", seed: "audren_pool", bytes: "8,384 B", purpose: "Depth-31 commitment frontier, Depth-30 nullifier frontier, 192-root history, and governance state." },
  { name: "CompactLedgerPage", magic: "AUDRLEDG", seed: "audren_ledger + seq", bytes: "10,240 B", purpose: "Packed commitments, nullifiers, and 13–21 B memos readable via ordinary Solana RPC." },
  { name: "KemPage", magic: "AUDRKEMP", seed: "audren_kem + seq", bytes: "10,240 B", purpose: "First-contact KEM entries (1,129 B = 9 B header + 1,120 B X-Wing ciphertext, 1,131 B framed; 9 per page, zero cost on repeat contacts)." },
  { name: "VaultGuard", magic: "AUDRGRD0", seed: "audren_guard + mint", bytes: "48 B", purpose: "Per-mint outflow rate-limiter enforced across every withdrawal and escrow leg." },
  { name: "KemKeyRegistry", magic: "AUDRKREG", seed: "audren_kem_key + id", bytes: "1,224 B", purpose: "Optional on-chain X-Wing key directory enabling short aud1… compact addresses." },
  { name: "CardState", magic: "AUDRCARD", seed: "audren_card + root + i + rec", bytes: "128 B", purpose: "Everyday 1-TX Spending Card state (RFC 8554 §5.1 LMS_SHA256_M32_H10 root, 1,024-spend replay counter, permanent tombstone on close, lost-phone recovery hash)." },
  { name: "ProofBuffer", magic: "AUDRPBUF", seed: "keypair / pooled", bytes: "36,048 B", purpose: "Reusable pooled buffer for multi-chunk post-quantum proof uploads (temporary refundable Solana rent)." },
  { name: "CommittedBuffer", magic: "AUDRCBUF", seed: "keypair", bytes: "36,432 B", purpose: "Hash-committed proof buffer (432 B header + payload) for trustless parallel chunk uploading." },
  { name: "VerifiedTicket", magic: "AUDRTCKT", seed: "audren_ticket + owner + nonce", bytes: "360 B", purpose: "Short-lived (<=300 Solana slots; typically ~60–120 s) authorization ticket consumed atomically by Transact or ExecViaEscrow." },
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
    primitive: "Poseidon2-KB(t=16) over KoalaBear",
    status: "Post-Quantum",
    notes: "Pure hash-based key derivation and nullifiers. Zero elliptic curves.",
  },
  {
    layer: "Shielded Vault spend proofs",
    primitive: "SmallWood+GKR (SW128-DB · 20-bit PoW) · 0 B setup",
    status: "Post-Quantum",
    notes: "Pure hash-based polynomial commitments & sumcheck. Zero trusted setup ceremony, zero curves, zero lattices.",
  },
  {
    layer: "Everyday Spending Cards",
    primitive: "RFC 8554 §5.1 LMS_SHA256_M32_H10 + LMOTS_SHA256_N32_W4",
    status: "Post-Quantum",
    notes: "Stateful hash-based one-time signatures (1,024 spends/card, 2,496 B sig, 1 TX, 89k–114k CU).",
  },
  {
    layer: "First-contact recipient memos",
    primitive: "IETF Internet-Draft X-Wing (draft-connolly-cfrg-xwing-kem-11)",
    status: "Hybrid PQ",
    notes: "Hybrid ML-KEM-768 + X25519 (IETF Internet-Draft, not yet an RFC); protects recorded memos against harvest-now, decrypt-later attacks.",
  },
  {
    layer: "Repeat contacts & self-memos",
    primitive: "SHA-256 symmetric stream + 24-bit view tag",
    status: "Post-Quantum",
    notes: "Derives fresh 13-byte encrypted memos with zero extra KEM bytes per payment.",
  },
  {
    layer: "Nullifier non-membership",
    primitive: "Depth-30 SHA-256 Indexed Merkle Tree",
    status: "Post-Quantum",
    notes: "Replaces per-spend accounts with 1.07 billion hash-authenticated nullifier slots.",
  },
  {
    layer: "Solana outer transaction signature",
    primitive: "Solana Ed25519 envelope",
    status: "Solana L1",
    notes: "Solana validators currently authenticate outer transactions with Ed25519. Audren introduces zero elliptic-curve dependencies in spend proofs (hybrid X-Wing first-contact memos pair ML-KEM-768 with X25519).",
  },
] as const;
