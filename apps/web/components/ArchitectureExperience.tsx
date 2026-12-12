'use client'

import { useState, type CSSProperties } from 'react'
import Link from 'next/link'
import { ArrowLeft, ArrowRight, ArrowUpRight } from 'lucide-react'
import { SiteHeader } from '@/components/SiteHeader'
import { SiteFooter } from '@/components/SiteFooter'
import { AUDREN, MEASURED_CU_ROWS, explorerAddress, shortHash, solscanAddress, solscanTx } from '@/lib/protocol'
import styles from '@/components/SubpageShell.module.css'
import { MemoFetchModes } from '@/components/motion/MemoFetchModes'
import { useHydrated, useInView } from '@/components/motion/hooks'

const INSTRUCTIONS = [
  {
    tag: '0x10',
    name: 'InitPool',
    summary:
      'Pool bootstrap (new pool authority pubkey passed in instruction data; Pool #0 signed by the program upgrade authority; 52,742 CU measured, 85k budget). Creates PoolState (256 B, AUDQPL01), TreeState (4,816 B, AUDQTR01, unified H = 26 Regular Redundant Binary Forest plus parallel 4-ary depth-14 SHA-256 migration frontier), GlobalRootHistory (10,144 B, AUDQRT01, immutable root_epoch_interval in 1..=256), RentVault (16 B, AUDQRV01), and seq-0 pages across all 6 page kinds.',
  },
  {
    tag: '0x11',
    name: 'OpenPage',
    summary:
      'Idempotent, permissionless page opener (6,838 CU idempotent / 13,368 CU fresh measured, 35k budget) for all 6 page kinds: BundlePage (10,240 B, 318 bundles), SiblingPage (10,240 B, 53 x 192 B records), SubrootPage (10,240 B, 318 x 256-bundle subroots), MemoPage (9,824 B, 80 notes), KemEnvelopePage (10,144 B, 9 x 1,120 B X-Wing capsules), and NullifierPage (9,664 B, 600 x 16 B prefixes). Reimbursed deterministically from RentVault and auto-prepended inline by wallets and Gateways.',
  },
  {
    tag: '0x12',
    name: 'Deposit',
    summary:
      'Unified entry for Native SOL (atomic SyncNative wrap into canonical WSOL vault ATA with optional DEPOSIT_FLAG_FEE_FROM_AMOUNT zero-dust sweep), Classic SPL, and Token-2022 (241k CU on 0-merge to 459k CU steady-state 1-merge, 466k CU with CoW stable_peaks snapshot, 520k budget; Token-2022 Fee+Hook 620k budget; 0 ZK proof). Commits measured net vault balance delta, updates the unified H = 26 forest via radix-2^29 Poseidon2(t=3) plus incremental BLS12-381 A_global and constant 14-level 4-ary SHA-256 frontier, writes a 106 B memo plus on-chain 16 B MemoMeta, optionally stores a 1,120 B X-Wing capsule in KemEnvelopePage, and supports DEPOSIT_FLAG_SEPARATE_RENT_PAYER (0x10) and DEPOSIT_FLAG_DYNAMIC_MEMO (0x20, AUDQDYN1).',
  },
  {
    tag: '0x13',
    name: 'RegisterKemKey',
    summary:
      'Permissionless, pause-exempt one-time registration of a 1,216 B X-Wing public key (ML-KEM-768 + X25519) into a 1,248 B KemKeyRegistry PDA (audren_pq1_kemkey, AUDQKR01; 9,324 CU idempotent / 11,109 CU fresh LiteSVM / 12,609 CU Mainnet, 25k budget), enabling compact 65 B aud1... short addresses alongside zero-RPC full audpq1... addresses.',
  },
  {
    tag: '0x14',
    name: 'Transact',
    summary:
      '192 B BLS12-381 Groth16 (verified via native Solana BLS12-381 syscalls with exact 576 B GT check) 2-in/3-out spend across the unified H = 26 MASP proving against GlobalRootHistory. Full exits (output_mask == 0, read-only GlobalRootHistory avoiding root-history write-lock contention while still writing TreeState and NullifierPage, open during PAUSE_SOFT and halted only under PAUSE_HARD_FREEZE) measure 123k to 147k CU (200k budget); private 2-in/3-out transfers with up to 2 X-Wing 1,120 B capsules in a single Transaction v1 (<= 4,096 B) measure 144k CU (0-merge) and 372k to 402k CU in steady-state 1-merge (455k CU worst-case with 4 inline OpenPages, 680k base budget); SPL / WSOL unwrap withdrawals with change measure 386k to 394k CU steady-state (720k budget; Token-2022 + Hook 800k budget).',
  },
  {
    tag: '0x15',
    name: 'ExecViaEscrow',
    summary:
      'Protocol-neutral 1-tx Native SOL, SPL, and Token-2022 shielded DeFi CPI (643,083 CU steady-state mock router; 497,685 to 764,480 CU live Mainnet Jupiter/Kamino; 720k base budget + router CPI <= 1.4M CU) through 16 sharded audren_pq1_escrow PDAs with inline GlobalRootHistory and VaultGuard outflow enforcement, canonical ATA checks, WatchedEscrowBuf firewall, ctx_hash-bound router_accounts, input or output relayer fees (EXEC_FLAG_FEE_ON_OUTPUT), lossless partial-fill refunds (EXEC_FLAG_REFUND_LEFTOVER / AUDQRFD1), zero-output mode (EXEC_FLAG_ZERO_OUTPUT), native SOL legs (EXEC_FLAG_NATIVE_SOL_IN / EXEC_EXT_FLAG_NATIVE_SOL_OUT), separate Token-2022 TransferHook accounts, and 72 B XOR-masked AUDQDYN1 dynamic output memos.',
  },
  {
    tag: '0x16',
    name: 'SetPaused',
    summary:
      'Emergency circuit breaker supporting PAUSE_OPEN (0), PAUSE_SOFT (1: halts deposits, private sends, DeFi CPIs, and partial exits while keeping 100% full exits open), and PAUSE_HARD_FREEZE (2: freezes all outflows including full exits on cryptographic emergency). Escalation (0 -> 1 -> 2) is immediate for pool authority or delegated PoolGuardian; unpausing requires pool authority and obeys PoolState.timelock_delay_slots.',
  },
  {
    tag: '0x17',
    name: 'UpdatePool',
    summary:
      'Authority-signed governance supporting rent-fee updates (note_rent_fee, nf_rent_fee, kem_rent_fee), 2-step authority transfer, permanent authority renouncement (forbidden while paused), delegated PoolGuardian configuration (action 4), per-mint VaultGuard rolling outflow caps (action 5), selective timelock delay/queue/cancel (actions 6 to 8, immediate tightening vs delayed loosening), and tested in-place verifying-key rotation RotateVk (action 9, 554,062 CU measured on test-vk-rotation ELF / 600k budget) that re-accumulates A_global across all 52 live and 52 stable peaks without opening a new pool.',
  },
  {
    tag: '0x18',
    name: 'TripSoundnessCanary',
    summary:
      'Permissionless BLS12-381 soundness canary (4,415 CU fail-closed reject / ~130k CU full pairing check, 200k budget). Anyone presenting a valid Groth16 proof over the provably unsatisfiable sentinel statement (audren/pq1/canary with canary_flag = 1 and zero peaks/inputs/outputs, which constrains canary_flag == 0 in R1CS) immediately forces PAUSE_HARD_FREEZE = 2 in one transaction even if authority was renounced.',
  },
  {
    tag: '0x19',
    name: 'ArchiveRoot',
    summary:
      'Permissionless, pause-exempt archival of the latest slot_ring tip or any retained epoch_ring GlobalRootHistory entry into a permanent 128 B RootCheckpoint PDA (audren_pq1_root_cp, AUDQCP01; 5,652 CU Mainnet / 7,188 CU LiteSVM, 35k budget) storing both the 48 B BLS12-381 a_global accumulator and the 32 B STARK-ready sha256_root with read-only GlobalRootHistory.',
  },
] as const

const CIRCUIT_CONSTRAINTS = [
  {
    id: 'Keying',
    label: 'Key separation (spend_pk & nk)',
    formula: 'spend_pk = P2(spend_sk, 0, DOMAIN_PK)  ·  nk = P2(spend_sk, 0, DOMAIN_NK)',
  },
  {
    id: 'Stealth',
    label: 'One-time stealth owner',
    formula: 'stealth_owner = P2(spend_pk, tweak, DOMAIN_STEALTH)',
  },
  {
    id: 'Note',
    label: 'Separate-slot multi-asset note commitment',
    formula: 'pre = Perm(stealth_owner, asset_id, DOMAIN_NOTE); cm = Perm(pre[0] + amount, pre[1] + blinding, pre[2])[0]',
  },
  {
    id: 'Bundle',
    label: 'Domain-separated bundle leaf',
    formula: 'Deposit: P2(user_pre, asset_id, amt|(pos<<64)|(0xD1<<128))  ·  Transact: P2(pair01_nf, cm2, DOMAIN_TRIPLE)  ·  Exec: P2(exec_pre, packed, DOMAIN_EXEC_BUNDLE)',
  },
  {
    id: 'Forest',
    label: 'Unified H = 26 Regular Redundant Binary Forest',
    formula: '26 height slots (0..=25, up to 25 binary P2(left, right, DOMAIN_NODE) steps) -> active peak_p in 52-peak A_global (100,663,295 bundles)',
  },
  {
    id: 'Nullifier',
    label: 'Real & padded dummy nullifiers',
    formula: 'nf = P2(nk, P2(bundle_leaf, slot_in_bundle, DOMAIN_NF_INNER), DOMAIN_NF)  [or P2(nk, r, DOMAIN_DUMMY_NF) / 0 if omit_nf1]',
  },
  {
    id: 'Balance',
    label: 'Uniform asset & 64-bit value conservation',
    formula: 'in0 + in1 == out0 + out1 + out2 + public_out + relayer_fee  (all amounts in [0, 2^64))',
  },
  {
    id: 'Public',
    label: '17 direct scalar inputs + 52 peak inputs (69 total)',
    formula: 'BLS12-381 Groth16 MSM: A_global (incremental G1 peak sum) + 17 direct scalar inputs + VK IC[0]',
  },
] as const

const MEMO_PAGE_MAP = [
  {
    offset: '0..64',
    bytes: '64 B',
    weight: 7,
    short: 'Header',
    field: 'MemoPageHeader',
    inScan: true,
    bg: '#ebe7dc',
    color: '#2b2d26',
    desc: 'AUDQMM01 magic, protocol version 2, bump, count (0..=80), pool_id, page_seq, created_slot, closed_slot (enables optional birthdaySlot skipping during cold wallet recovery).',
  },
  {
    offset: '64..224',
    bytes: '160 B',
    weight: 10,
    short: 'view_tags',
    field: 'view_tags[80] (2 B each)',
    inScan: true,
    bg: '#184433',
    color: '#f4f1ea',
    desc: '16-bit view tag rejects ~32,767 / 32,768 non-owned notes locally across dual-branch nk symmetric + X-Wing scanning before AEAD decryption and is bound into the 34 B AEAD AAD.',
  },
  {
    offset: '224..2,784',
    bytes: '2,560 B',
    weight: 22,
    short: 'nonces',
    field: 'ephemeral_pks[80] (32 B each)',
    inScan: true,
    bg: '#255a44',
    color: '#f4f1ea',
    desc: '32-byte per-note nonce or X-Wing binding tag combined with view_tag as 34 B AEAD AAD (zero classical X25519-only ECDH exposure).',
  },
  {
    offset: '2,784..8,544',
    bytes: '5,760 B',
    weight: 43,
    short: 'ciphertexts',
    field: 'ciphertexts[80] (72 B each)',
    inScan: false,
    bg: '#e8efe8',
    color: '#1b2b22',
    desc: 'ChaCha20-Poly1305 AEAD ciphertext over 56 B v2 plaintext (ver=2 || amount_u64 || mint_32 || payment_id_14 || reserved=0) + 16 B tag with 34 B AAD, or 72 B XOR-masked AUDQDYN1 output / AUDQRFD1 refund dynamic memos.',
  },
  {
    offset: '8,544..9,824',
    bytes: '1,280 B',
    weight: 18,
    short: 'MemoMeta',
    field: 'metas[80] (16 B each)',
    inScan: true,
    bg: '#dce4dc',
    color: '#1b2b22',
    desc: 'On-chain-stamped 16 B metadata per memo (bundle_index, sibling_index, kem_index, bundle_kind, slot_in_bundle, flags) so wallets resolve KemEnvelopePage and SiblingPage positions without racing shared state.',
  },
] as const

const QUANTUM_MATRIX = [
  {
    surface: 'Note ownership & unified H = 26 forest',
    primitives: 'HKDF-SHA256 · HorizenLabs Poseidon2(t=3) · H = 26 forest + 4-ary SHA-256 mirror',
    status: 'Hash-based ownership; spend authorization classical',
    tone: 'safe',
    detail:
      'spend_sk, spend_pk, nk, stealth_owner, commitments, nullifiers, and all forest leaves use zero elliptic-curve spend keys (spend authorization still verifies a classical BLS12-381 Groth16 proof). Every bundle also updates a parallel 4-ary depth-14 SHA-256 mirror archived via ArchiveRoot (128 B RootCheckpoint with 32 B sha256_root) for future post-quantum STARK cutover.',
  },
  {
    surface: 'Third-party recipient memos',
    primitives: '1-tx X-Wing (ML-KEM-768 FIPS 203 + X25519 + SHA3-256) in KemEnvelopePage + ChaCha20-Poly1305',
    status: 'Hybrid PQ live',
    tone: 'safe',
    detail:
      'Hybrid IND-CCA2 confidentiality resists Harvest-Now-Decrypt-Later as long as either ML-KEM-768 or X25519 holds. Full audpq1... addresses embed the 1,216 B X-Wing public key with zero RPC lookup; compact aud1... addresses resolve via on-chain KemKeyRegistry (fetched in a decoy-padded batch, though when a fresh wallet lacks known real registry decoys an RPC observer can still distinguish allocated registry PDAs from empty synthetic decoys; use zero-RPC audpq1... whenever avoiding recipient lookup metadata matters). Optional constant-shape padding hides 1-capsule vs 2-capsule transfer shapes. Note: draft-connolly-cfrg-xwing-kem-11 is an active IETF draft expiring March 27, 2027.',
  },
  {
    surface: 'Self-owned memos, bearer notes, decoys & local cache',
    primitives: 'nk-keyed ChaCha20-Poly1305 · audren-bearer/v2 (audb1) · per-sync CSPRNG HRW decoys · nk-pq1 AES-256-GCM',
    status: 'Symmetric / PQ-safe today',
    tone: 'safe',
    detail:
      'Static self-owned deposits, change, and audren-bearer/v2 portable bearer memos (#audb1 fragment-only links sent over E2EE) use nk-keyed symmetric ChaCha20-Poly1305 with zero X-Wing capsule rent overhead. Dynamic swap outputs and partial-fill refunds (AUDQDYN1/AUDQRFD1) use nk-derived XOR masks stamped on-chain; strict HRW decoys, IndexedDB cache (nk-pq1), and PBKDF2-SHA256 portable backups are purely hash/symmetric.',
  },
  {
    surface: 'Edge transport (Web & Gateways)',
    primitives: 'TLS 1.3 + X25519MLKEM768 (RFC 10024) · Let’s Encrypt YE2 P-384 CA · TLS 1.2 kRSA disabled',
    status: 'Hybrid PQ live today',
    tone: 'safe',
    detail:
      'Served across audren.xyz, www.audren.xyz, gateway.audren.xyz, and devnet-gateway.audren.xyz with Always Use HTTPS, TLS 1.3 minimum, X25519MLKEM768 preferred for supporting clients, and a non-P-256 P-384 CA chain clearing the February 23, 2027 (Windows) and March 15, 2027 (Chrome & Edge) P-256 CA cutoffs. Server leaf keys remain Cloudflare-managed automated 90-day ECDSA P-256 until Cloudflare rolls out P-384 or Merkle Tree Certificates.',
  },
  {
    surface: 'Past Groth16 proof privacy',
    primitives: '192 B BLS12-381 Groth16 zero-knowledge property (fresh OS/WebCrypto CSPRNG)',
    status: 'Formal ZK (with fresh CSPRNG)',
    tone: 'safe',
    detail:
      'Groth16 provides formal zero-knowledge relative to public transaction fields assuming fresh unpredictable 32-byte CSPRNG proving randomness: past 192 B proofs on Solana reveal no witness secrets beyond the public statement.',
  },
  {
    surface: 'Gateway API-key authentication',
    primitives: 'Constant-time SHA-256 (AUTH_MODE="apikey")',
    status: 'Hash-based / PQ-safe today',
    tone: 'safe',
    detail:
      'Zero elliptic-curve or RSA dependency for client-to-Gateway authentication. Under any 256-bit ECC / CNSA 2.0 advisory, prefer AUTH_MODE="apikey" rather than pinning EdDSA or ES256 JWTs.',
  },
  {
    surface: 'Groth16 spend soundness (INTERIM CURVE)',
    primitives: 'BLS12-381 pairings via native Solana syscalls',
    status: 'Classical interim · 6 safeguards',
    tone: 'classical',
    detail:
      'BLS12-381 is treated strictly as an interim classical curve. Protected by per-mint VaultGuard rolling outflow caps (OutflowCapExceeded = 6033), escalation-only PoolGuardian, 1-tx PAUSE_HARD_FREEZE = 2, selective on-chain timelock, tested in-place RotateVk (0x17 action 9), permissionless provably unsatisfiable TripSoundnessCanary (0x18), and pause-exempt ArchiveRoot (0x19) SHA-256 checkpoints.',
  },
  {
    surface: 'Solana L1 & Gateway signatures',
    primitives: 'Ed25519 wallets, DefiSessionKeypair, hot fee-payers & OFAC snapshots',
    status: 'Classical Solana L1 boundary',
    tone: 'classical',
    detail:
      'Follows Solana L1 PQ milestones: native Recovery Keys program targeted March 31, 2027 (ML-DSA-44 FIPS 204, SLH-DSA-128s FIPS 205, Falcon-512) and Quantumglow consensus targeted end of 2027. Mitigated today by portable encrypted vault backups, cold FEE_OWNER_PUBKEY, zero-downtime key rotation, and AUTH_MODE="apikey" (SHA-256).',
  },
] as const

const MAX_TX_CU = 1_400_000

export function ArchitectureExperience() {
  const [activeSlice, setActiveSlice] = useState<number>(1)
  const [cuRef, cuInView] = useInView<HTMLDivElement>()
  const hydrated = useHydrated()
  const [cuSeen, setCuSeen] = useState(false)
  if (cuInView && !cuSeen) setCuSeen(true)
  const slice = MEMO_PAGE_MAP[activeSlice] ?? MEMO_PAGE_MAP[0]

  return (
    <div className={`page-shell ${styles.page}`}>
      <SiteHeader current="architecture" />

      <main>
        {/* HERO */}
        <section className={styles.hero}>
          <div className="container">
          <Link href="/" className={styles.backLink}>
            <ArrowLeft size={12} /> audren.xyz
          </Link>
          <div className={styles.heroSingle}>
            <h1>Audren cryptographic and on-chain specification</h1>
            <p className={styles.heroLead}>
              Hash-based note ownership, hybrid post-quantum confidentiality for supported recipient
              memos, and classical BLS12-381 spend soundness. Frozen{' '}
              {AUDREN.circuitConstraints.toLocaleString()}-R1CS BLS12-381 Groth16 circuit (8.11 MB
              compressed / 16.21 MB uncompressed proving key, unified H = 26 Regular Redundant
              Binary Forest), 1-tx X-Wing recipient memos, 10 instructions (<code>0x10..=0x19</code>),
              fixed &le;10 KiB zero-realloc accounts, and measured Compute Units in{' '}
              <a
                href={AUDREN.githubCore}
                target="_blank"
                rel="noreferrer"
                className={styles.textLink}
              >
                github.com/audren-xyz/audren <ArrowUpRight size={13} />
              </a>
              .
            </p>
          </div>

          <div className={styles.heroMetaStrip}>
            <div className={styles.heroMetaCell}>
              <span>Program ID ({AUDREN.releaseTag})</span>
              <span className={`${styles.heroMetaValue} mono`}>
                <a href={solscanAddress(AUDREN.programId)} target="_blank" rel="noreferrer">
                  {AUDREN.programId.slice(0, 10)}…{AUDREN.programId.slice(-6)} <ArrowUpRight size={11} />
                </a>
              </span>
            </div>
            <div className={styles.heroMetaCell}>
              <span>Frozen BLS12-381 circuit</span>
              <span className={`${styles.heroMetaValue} mono`}>
                {AUDREN.circuitConstraints.toLocaleString()} R1CS · {AUDREN.proofBytes} B Groth16
              </span>
            </div>
            <div className={styles.heroMetaCell}>
              <span>Program ELF ({AUDREN.releaseTag})</span>
              <span className={`${styles.heroMetaValue} mono`}>
                <a
                  href={
                    String(AUDREN.deployedReleaseTag) === String(AUDREN.releaseTag)
                      ? `${AUDREN.githubCore}/commit/${AUDREN.verifiedCommit}`
                      : AUDREN.githubRelease
                  }
                  target="_blank"
                  rel="noreferrer"
                >
                  {AUDREN.elfBytes.toLocaleString()} B · {AUDREN.elfSha256.slice(0, 8)} <ArrowUpRight size={11} />
                </a>
              </span>
            </div>
            <div className={styles.heroMetaCell}>
              <span>On-chain IDL &amp; capacity</span>
              <span className={`${styles.heroMetaValue} mono`}>
                <a href={explorerAddress(AUDREN.programId, 'idl')} target="_blank" rel="noreferrer">
                  Codama 1.8.0 · 100.66M Bundles <ArrowUpRight size={11} />
                </a>
              </span>
            </div>
          </div>
          </div>
        </section>

        {/* INTERACTIVE MEMOPAGE SOA MEMORY MAP */}
        <section className={styles.section}>
          <div className="container">
          <div className={styles.sectionIntro}>
            <div>
              <h2>Structure-of-Arrays MemoPage, KemEnvelopePage, and CompactWalletStore</h2>
            </div>
            <p>
              Every on-chain account fits within Solana’s 10,240 B CPI allocation cap with zero{' '}
              <code>realloc</code>. <code>CompactWalletStore</code> runs a 2-pass sync over ordinary{' '}
              <code>getMultipleAccounts</code>, pairing full 9,824 B <code>MemoPage</code>s with
              HRW decoy-padded <code>KemEnvelopePage</code> (10,144 B), <code>SiblingPage</code>{' '}
              (10,240 B), and <code>BundlePage</code> (10,240 B) fetches with no indexer required.
            </p>
          </div>

          <div className={styles.diagramStagePaper}>
            <div className={styles.stageHead}>
              <div className={styles.stageTitle}>
                Interactive MemoPage byte layout (9,824 B, 80 notes/page; click any region to inspect)
              </div>
              <span>
                Default strict mode fetches full 9,824 B MemoPages + HRW decoy-padded Kem / Sibling / Bundle batches
              </span>
            </div>

            <div className={styles.soaBar} role="tablist" aria-label="MemoPage memory slices">
              {MEMO_PAGE_MAP.map((seg, idx) => (
                <button
                  key={seg.field}
                  type="button"
                  role="tab"
                  aria-selected={activeSlice === idx}
                  onClick={() => setActiveSlice(idx)}
                  className={styles.soaSeg}
                  style={{
                    flex: seg.weight,
                    background: seg.bg,
                    color: seg.color,
                    outline: activeSlice === idx ? '2px solid #c83e2b' : 'none',
                    outlineOffset: '-2px',
                  }}
                >
                  <span>{seg.short}</span>
                  <small>{seg.bytes}</small>
                </button>
              ))}
            </div>

            <div className={styles.soaDetail}>
              <code>
                [{slice.offset}] · {slice.bytes}
              </code>
              <div>
                <span style={{ marginRight: 8, fontWeight: 500, color: '#161614' }}>
                  {slice.field}
                </span>
                <span style={{ color: '#464a40' }}>{slice.desc}</span>
              </div>
              <span
                style={{
                  fontSize: 12.5,
                  color: slice.inScan ? '#184433' : '#5f6257',
                  fontWeight: 500,
                }}
              >
                {slice.inScan
                  ? 'Inspected during Pass 1 discovery'
                  : 'Decrypted locally only on 16-bit view-tag match'}
              </span>
            </div>

            <MemoFetchModes />
          </div>

          <div className={styles.ledger2} style={{ marginTop: 24 }}>
            <article className={styles.ledgerCell}>
              <span className={styles.cellIndex}>Pass 1 · Discovery &amp; witness privacy</span>
              <h3>Uniform MemoPages &amp; Rendezvous (HRW) decoys</h3>
              <p className={styles.cellLead}>
                In default <code>strict</code> mode, Pass 1 ingests <code>SubrootPage</code>{' '}
                (10,240 B, 318 sealed 256-bundle subroots) and full 9,824 B <code>MemoPage</code>s
                (80 notes/page with on-chain 16 B <code>MemoMeta</code>), then pads every needed{' '}
                <code>KemEnvelopePage</code> (10,144 B), <code>SiblingPage</code> (10,240 B), and{' '}
                <code>BundlePage</code> (10,240 B) fetch with fresh per-sync CSPRNG
                Rendezvous (HRW) decoy batches of up to 8 pages sorted by ascending page sequence
                (and compact <code>KemKeyRegistry</code> lookups sorted by 32-byte PDA address).
                Opt-in <code>fast</code> mode fetches only hit pages on self-hosted or trusted RPCs.
              </p>
            </article>
            <article className={styles.ledgerCell}>
              <span className={styles.cellIndex}>Pass 2 · Spent-note detection</span>
              <h3>Unconditional NullifierPage streaming</h3>
              <p className={styles.cellLead}>
                Pass 2 always streams <code>NullifierPage</code>s (9,664 B, 600 &times; 16 B
                prefixes) unconditionally to pool head without early-exit, matching only owned
                unspent notes and discarding stranger prefixes permanently. Local state stays compact
                even as the unified H = 26 forest scales toward 100.66M bundles, while a cold sync
                still downloads every memo and nullifier page unless pruned with a{' '}
                <code>birthdaySlot</code>.
              </p>
            </article>
          </div>
          </div>
        </section>

        {/* MEASURED COMPUTE UNITS BAR CHART */}
        <section className={styles.sectionAlt}>
          <div className="container">
            <div className={styles.sectionIntro}>
              <div>
                <h2>Measured compute units</h2>
              </div>
              <p>
                Measured in LiteSVM against the frozen {AUDREN.sourceElfBytes.toLocaleString()}-byte{' '}
                {AUDREN.releaseTag} production ELF (with RotateVk measured on the test-vk-rotation
                build and ExecViaEscrow showing live Mainnet Jupiter/Kamino transactions), using
                radix-2<sup>29</sup> HorizenLabs <code>Poseidon2(t=3)</code> and native Solana
                BLS12-381 pairing and MSM syscalls over Solana Transaction v1
                (<code>0x81</code>, 4,096 B).
              </p>
            </div>

            <div className={styles.diagramStagePaper}>
              <div className={styles.stageHead}>
                <div className={styles.stageTitle}>
                  Empirical CU consumption and calibrated CU limits vs. 1,400,000 CU Solana cap
                </div>
                <span>ExecViaEscrow leaves &gt;680k CU headroom for multi-hop DeFi CPI</span>
              </div>
              <div ref={cuRef} className={styles.cuList} data-inview={!hydrated || cuSeen ? 'true' : 'false'}>
                {MEASURED_CU_ROWS.map((row, rowIdx) => {
                  const pct = Math.max(2, Math.min(100, (row.maxCu / MAX_TX_CU) * 100))
                  const measuredText =
                    row.cu === row.maxCu
                      ? `${(row.cu / 1000).toFixed(1)}k`
                      : `${(row.cu / 1000).toFixed(1)}k to ${(row.maxCu / 1000).toFixed(1)}k`
                  return (
                    <div key={row.ix} className={styles.cuRow}>
                      <span className={styles.cuName}>{row.ix}</span>
                      <div
                        className={styles.cuTrack}
                        aria-label={`${row.ix}: ${row.cu.toLocaleString()} to ${row.maxCu.toLocaleString()} CU measured, ${row.budgetCu.toLocaleString()} CU budget`}
                      >
                        <div
                          className={`${styles.cuFill} ${pct > 65 ? styles.cuFillHigh : ''}`}
                          style={{ '--cu': (pct / 100).toFixed(3), '--i': rowIdx } as CSSProperties}
                        />
                      </div>
                      <span className={styles.cuVal}>
                        {measuredText} CU · {Math.round(row.budgetCu / 1000)}k req
                      </span>
                      <span className={styles.cuNote}>{row.note}</span>
                    </div>
                  )
                })}
              </div>
            </div>
          </div>
        </section>

        {/* 10 INSTRUCTIONS & FROZEN CIRCUIT SPEC */}
        <section className={styles.section}>
          <div className="container">
          <div className={styles.sectionIntro}>
            <div>
              <h2>Ten instructions and the frozen JoinSplitRedundantForestCircuit</h2>
            </div>
            <p>
              Standard single-instruction operations settle in one Solana Transaction v1 (
              <code>0x81</code>, 4,096 B wire ceiling, up to 64 static accounts inline with no
              Address Lookup Tables), including 2-capsule X-Wing private transfers (2,240 B of PQ
              KEM ciphertexts) and simultaneous <code>OpenPage</code> rollovers; two rare
              extreme-edge combinations (2-capsule WSOL unwrap with 4 simultaneous rollovers at
              4,106 B, or two paid X-Wing <code>cm2</code> merges at 4,182 B) pre-open rollover
              pages separately or submit one paid merge per transaction. Unrecognized instruction
              tags fail closed with <code>InvalidInstruction (6000)</code>. One
              frozen <code>vk_id = 0</code> BLS12-381 circuit (27,166 R1CS, 2<sup>15</sup> FFT
              domain, 17 direct scalar inputs + 52 incremental forest peaks) covers private
              transfers, public exits, atomic WSOL unwrap, and protocol-agnostic DeFi CPIs across a
              single unified H = 26 forest (100,663,295 bundles), with tested in-place{' '}
              <code>RotateVk</code> support for future multi-party ceremonies.
            </p>
          </div>

          <div className={styles.tableWrap} style={{ marginBottom: 32 }}>
            <table className={`${styles.table} ${styles.specTable}`}>
              <thead>
                <tr>
                  <th>Tag</th>
                  <th>Instruction</th>
                  <th>Behavior &amp; Invariants</th>
                </tr>
              </thead>
              <tbody>
                {INSTRUCTIONS.map((ix) => (
                  <tr key={ix.tag}>
                    <td><code>{ix.tag}</code></td>
                    <td><code>{ix.name}</code></td>
                    <td>{ix.summary}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>

          <div className={styles.tableWrap}>
            <table className={`${styles.table} ${styles.specTable}`}>
              <thead>
                <tr>
                  <th>Gadget</th>
                  <th>Property</th>
                  <th>Constraint Specification (BLS12-381 Fr · HorizenLabs Poseidon2 t=3)</th>
                </tr>
              </thead>
              <tbody>
                {CIRCUIT_CONSTRAINTS.map((eq) => (
                  <tr key={eq.id}>
                    <td><code>{eq.id}</code></td>
                    <td>{eq.label}</td>
                    <td><code>{eq.formula}</code></td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          </div>
        </section>

        {/* PRIVACY SCOPE, TRUSTED SETUP & SECURITY BOUNDARIES */}
        <section className={styles.sectionAlt}>
          <div className="container">
            <div className={styles.sectionIntro}>
              <div>
                <h2>Privacy scope, ceremony provenance, and security boundaries.</h2>
              </div>
              <p>
                Cryptographic unlinkability, provider metadata visibility, custody controls, and
                independent review are distinct properties evaluated separately.
              </p>
            </div>

            <div className={styles.ledger2}>
              <article className={styles.ledgerCell}>
                <span className={styles.cellIndex}>Boundaries</span>
                <h3>Public entry, exit, and effective anonymity</h3>
                <ul className={styles.dashList}>
                  <li>
                    Public deposits, public withdrawals, external DeFi CPI legs (
                    <code>ExecViaEscrow</code>), and stateful positions opened by deterministic
                    session wallets (<code>DefiSessionKeypair</code> via{' '}
                    <code>HKDF-SHA256(&quot;audren/pq1/defi_session&quot;)</code>) remain public on
                    Solana.
                  </li>
                  <li>
                    Private transfers default to 2 nullifiers (padding a dummy second nullifier on
                    1-input spends) and 1 to 3 positive-amount active outputs (typically 2 on
                    sponsored transfers with change or 3 when paying a shielded gateway fee, plus
                    automatic 2-input coin selection and up to 2 sequential 2 → 1 private{' '}
                    <code>Transact</code> merges per Transaction v1); opt-in{' '}
                    <code>omit_nf1 = true</code> economy mode saves 1 permanent{' '}
                    <code>NullifierPDA</code> rent while exposing 1-input arity. Capsule count
                    (0, 1, or 2 X-Wing capsules) is visible on-chain unless callers opt into
                    constant-shape dummy capsule padding (<code>encryptSelfChangeWithXWingPadding</code>).
                  </li>
                  <li>
                    Each spend’s fee payer (your wallet or a sponsoring Gateway) pays permanent{' '}
                    <code>NullifierPDA</code> plus amortized page rent instead of relying on a
                    permissioned Forester; on-chain <code>compute_rent_minimum_balance</code> reads{' '}
                    <code>SysvarRent</code> dynamically so cost scales down automatically if Solana
                    lowers rent.
                  </li>
                  <li>
                    More TVL alone does not guarantee more privacy; timing, public amounts, and
                    network correlation still narrow effective anonymity.
                  </li>
                </ul>
                <div className={styles.cellFoot}>
                  <Link href="/privacy" className={styles.textLink}>
                    Provider metadata notice <ArrowRight size={13} />
                  </Link>
                </div>
              </article>

              <article className={styles.ledgerCell}>
                <span className={styles.cellIndex}>Custody and ceremony</span>
                <h3>Pause escape hatch, BLS12-381 ceremony, and pre-audit status</h3>
                <ul className={styles.dashList}>
                  <li>
                    <span style={{ fontWeight: 500, color: '#161614' }}>
                      Non-custodial pause bypass &amp; selective timelock:
                    </span>{' '}
                    <code>SetPaused</code> supports soft pause (<code>PAUSE_SOFT = 1</code>: halts
                    new deposits, private transfers, DeFi CPIs, and partial exits while keeping 100%
                    full withdrawals with <code>output_mask == 0</code>, including WSOL unwrap, open)
                    and cryptographic hard freeze (<code>PAUSE_HARD_FREEZE = 2</code>: halts all
                    outflows via authority, delegated <code>PoolGuardian</code>, or permissionless{' '}
                    <code>TripSoundnessCanary</code>). Escalation is immediate while unpausing,
                    loosening <code>VaultGuard</code> caps, and governance actions obey{' '}
                    <code>PoolState.timelock_delay_slots</code>.
                  </li>
                  <li>
                    <span style={{ fontWeight: 500, color: '#161614' }}>
                      Trusted setup provenance:
                    </span>{' '}
                    Phase 1 uses the Zcash BLS12-381 Powers of Tau (<code>phase1radix2m15</code>, 87
                    public contributors plus Bitcoin beacon #88). Phase 2 applies three BGM17
                    contributions generated by the Audren release environment with explicit
                    zeroization, sealed with an authenticated drand Quicknet BLS12-381 beacon (
                    <code>#34658371</code>) and Solana Mainnet slot <code>479205145</code> blockhash
                    plus 2<sup>20</sup> SHA-256 delay iterations (<code>ceremony/transcript.json</code>
                    ). Until independent contributors join a community ceremony and{' '}
                    <code>UpdatePool(RotateVk)</code> adopts the resulting verifying key in place,
                    Phase-2 soundness relies on Audren having discarded its contribution secrets.
                  </li>
                  <li>
                    <span style={{ fontWeight: 500, color: '#161614' }}>
                      Upgrade authority and issuers:
                    </span>{' '}
                    The BPF upgrade authority remains mutable during pre-audit releases (ready for
                    hardware multisig and Q1 2027 Solana PQ Recovery Keys). Token-2022 mints with
                    PermanentDelegate are rejected on-chain for shared vault solvency, and
                    NonTransferable mints are rejected by Token-2022 and SDK preflight, while token
                    issuers keep mint-level controls (freeze authority, pausable mint, upgradable
                    transfer hook) over the shared vault account.
                  </li>
                </ul>
              </article>

              <article className={styles.ledgerCell}>
                <span className={styles.cellIndex}>Forest design and disclosure</span>
                <h3>Unified H = 26 forest and three-mode disclosure</h3>
                <ul className={styles.dashList}>
                  <li>
                    Every note-appending write (<code>Deposit</code>, <code>Transact</code> with
                    outputs, and <code>ExecViaEscrow</code>) appends one domain-separated bundle into
                    the unified H = 26 Regular Redundant Binary Forest (<code>TreeState</code>, 52
                    peaks, 100,663,295 bundles), updates the incremental BLS12-381{' '}
                    <code>A_global</code> accumulator and constant 14-level 4-ary SHA-256 frontier in O(1)
                    worst-case work (at most 1 on-chain Poseidon2 merge per append, no multi-lane duplication), and updates{' '}
                    <code>GlobalRootHistory</code> (<code>AUDQRT01</code>, 10,144 B: 104-entry{' '}
                    <code>slot_ring</code> + 44-entry <code>epoch_ring</code>) inline. Full exits (
                    <code>output_mask == 0</code>) lock <code>GlobalRootHistory</code> read-only
                    (avoiding root-history write-lock contention while still writing{' '}
                    <code>TreeState</code> and <code>RentVault</code>).
                  </li>
                  <li>
                    Mode 1 <code>SelectiveDisclosureProof</code> is a commitment preimage opening
                    checked against <code>BundlePage</code> (and <code>SiblingPage</code> for
                    multi-output bundles) with zero keys disclosed. Because <code>payment_id</code>{' '}
                    (14 B) is AEAD-encrypted inside the note memo outside <code>cm</code>, Mode 1
                    proves exact token and amount without exposing private invoice/P2P memo text.
                  </li>
                  <li>
                    Mode 2 <code>FullViewingKey</code> (<code>spend_pk, nk, xwing_seed</code>) tracks
                    both incoming notes (automatically decrypting 14-byte <code>payment_id</code>{' '}
                    memos across both self-memos and X-Wing capsules) and outgoing spent nullifiers
                    with zero spend authority, and can be scoped per HD sub-account via{' '}
                    <code>exportSubaccountFullViewingKey</code>.
                  </li>
                  <li>
                    Mode 3 <code>ThresholdBalanceProof</code> (<code>audren-balance-proof/v2</code>)
                    reuses the active BLS12-381 Groth16 verifying key off-chain with domain separator{' '}
                    <code>audren/pq1/balance_proof</code> (cryptographically unspendable on Solana)
                    to prove token ownership (<code>&gt;= 1</code>) or threshold holdings (
                    <code>&gt;= X</code>, across 1 to 8 disjoint sub-proofs covering up to 16 notes,
                    header &le; 16,384 B). Verifiers check BLS12-381 pairings in pure JavaScript (
                    <code>@noble/curves/bls12-381</code>, zero WASM) plus 1 batched Solana RPC call
                    confirming <code>GlobalRootHistory</code> / <code>RootCheckpoint</code>{' '}
                    membership, active <code>vk_id</code>, and live <code>NullifierPDA</code>{' '}
                    non-existence.
                  </li>
                </ul>
              </article>

              <article className={styles.ledgerCell}>
                <span className={styles.cellIndex}>Gateway contract</span>
                <h3>Optional open Gateway (audren-gateway/v1)</h3>
                <ul className={styles.dashList}>
                  <li>
                    Using any Gateway is strictly optional: submit directly through your own Solana
                    RPC via Transaction v0 (<code>0x80</code>, &le; 1,232 B, with optional external
                    swap-router ALTs) or auto-upgraded Transaction v1 (<code>0x81</code>, &le; 4,096
                    B, up to 64 static accounts inline with zero Audren ALTs), fund a one-time
                    burner wallet for zero-gateway spends, or route through any{' '}
                    <code>audren-gateway/v1</code> operator (clone and self-host from{' '}
                    <code>audren-xyz/gateway</code>) with multi-key fee-payer pools and cold{' '}
                    <code>FEE_OWNER_PUBKEY</code> routing. Browser wallet verifiers should allow
                    paired Phantom Lighthouse <code>MemoryWrite</code> / <code>MemoryClose</code>{' '}
                    guard instructions closing temporary PDAs back to the fee payer.
                  </li>
                  <li>
                    Supports four fee models (<code>free</code>, <code>onchain</code>,{' '}
                    <code>offchain</code>, <code>hybrid</code>) and four typed operator hooks (
                    <code>onRequest</code>, <code>onQuoteFee</code>, <code>onBeforeBroadcast</code>,{' '}
                    <code>onAfterSubmit</code>): in <code>hybrid</code> mode, when sponsored quota
                    is exhausted, <code>/v1/fee-quote</code> automatically falls back to{' '}
                    <code>self_paying</code> at the flat cost floor (<code>feeBps: 0</code>,{' '}
                    <code>maxFeeBps: null</code>). Shielded <code>cm2</code> transfer fee notes are
                    verified via read-only v2 FVK by decapsulating the <code>1,120 B</code> X-Wing
                    capsule on <code>cm2</code> (via <code>computeTransactEffBlinding</code>,
                    rejecting self-memos and dynamic memos), alongside public withdrawal fees and{' '}
                    <code>ExecViaEscrow</code> input/output fees (
                    <code>EXEC_FLAG_FEE_ON_OUTPUT</code>) decoupled from 6-aggregator swap routing (
                    <code>AudrenSwapRouter</code> across Jupiter, DFlow, OKX, Titan, Bedrock, and
                    bloXroute).
                  </li>
                  <li>
                    Zero-crank architecture: inline <code>GlobalRootHistory</code> (
                    <code>AUDQRT01</code>, 10,144 B PDA) updates on every note-appending deposit and
                    spend, permissionless <code>ArchiveRoot</code> (<code>0x19</code>) archives live
                    roots into permanent 128 B <code>RootCheckpoint</code> PDAs (
                    <code>AUDQCP01</code>) storing both <code>a_global</code> and{' '}
                    <code>sha256_root</code>, and Gateways or direct wallets auto-prepend idempotent{' '}
                    <code>OpenPage</code> (<code>0x11</code>) instructions funded by{' '}
                    <code>RentVault</code> across all 6 page kinds. Gateways hold zero spend keys and
                    cannot alter <code>ctx_hash</code>-bound outputs or router accounts.
                  </li>
                </ul>
                <div className={styles.cellFoot}>
                  <Link href="/gateways" className={styles.textLink}>
                    Configure a Gateway <ArrowRight size={13} />
                  </Link>
                  <a href={AUDREN.githubGateway} target="_blank" rel="noreferrer" className={styles.textLink}>
                    audren-xyz/gateway <ArrowUpRight size={13} />
                  </a>
                  <a href={`${AUDREN.gatewayUrl}/v1/info`} target="_blank" rel="noreferrer" className={styles.textLink}>
                    Live /v1/info <ArrowUpRight size={13} />
                  </a>
                </div>
              </article>
            </div>
          </div>
        </section>

        {/* POST-QUANTUM READINESS & MIGRATION MATRIX */}
        <section className={styles.section} id="quantum-readiness">
          <div className="container">
            <div className={styles.sectionIntro}>
              <div>
                <h2>Post-quantum security, clear boundaries, and what to do today.</h2>
              </div>
              <p>
                Last reviewed: 2026-12-11. Hash-based note ownership, hybrid post-quantum
                confidentiality for supported recipient memos, and classical BLS12-381 spend
                soundness. BLS12-381 is treated explicitly as an interim classical curve until
                Solana L1 supports practical single-transaction post-quantum proof verification and
                native PQ signatures.
              </p>
            </div>

            <div className={styles.tableWrap} style={{ marginBottom: 28 }}>
              <table className={`${styles.table} ${styles.quantumTable}`}>
                <thead>
                  <tr>
                    <th>Surface</th>
                    <th>Primitives</th>
                    <th>Posture</th>
                    <th>Exact boundary &amp; mitigation</th>
                  </tr>
                </thead>
                <tbody>
                  {QUANTUM_MATRIX.map((row) => (
                    <tr key={row.surface}>
                      <td><span className={styles.tableLead}>{row.surface}</span></td>
                      <td>{row.primitives}</td>
                      <td>
                        <span className={row.tone === 'safe' ? styles.visHidden : styles.visPublic}>
                          {row.status}
                        </span>
                      </td>
                      <td>{row.detail}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>

            <div className={styles.ledger3}>
              <article className={`${styles.ledgerCell} ${styles.ledgerCellHighlight}`}>
                <span className={styles.cellIndex}>What you should do today</span>
                <h3>Practical checklist for users &amp; operators</h3>
                <ul className={styles.dashList}>
                  <li>
                    Wallet users: register your X-Wing KEM key once via{' '}
                    <code>RegisterKemKey</code> (<code>0x13</code>) for compact <code>aud1...</code>{' '}
                    addresses or share your zero-RPC full <code>audpq1...</code> address, and export
                    an encrypted portable vault backup (PBKDF2-SHA256 600k + AES-256-GCM).
                  </li>
                  <li>
                    DeFi users: sweep idle deterministic <code>DefiSessionKeypair</code> wallets
                    back into the shielded pool via zero-dust native SOL deposits instead of leaving
                    funds on long-lived Ed25519 session keys.
                  </li>
                  <li>
                    Gateway operators: keep TLS 1.3 + <code>X25519MLKEM768</code> (RFC 10024)
                    enabled over a non-P-256 CA chain (Workers Routes + Let’s Encrypt Universal SSL),
                    separate hot float from cold <code>FEE_OWNER_PUBKEY</code>, and prefer{' '}
                    <code>AUTH_MODE=&quot;apikey&quot;</code> (SHA-256) under 256-bit ECC advisories.
                  </li>
                </ul>
                <div className={styles.cellFoot}>
                  <Link href="/faq" className={styles.textLink}>
                    Read quantum readiness FAQ <ArrowRight size={13} />
                  </Link>
                </div>
              </article>

              <article className={styles.ledgerCell}>
                <span className={styles.cellIndex}>Active on-chain safeguards</span>
                <h3>Rate caps, timelock, RotateVk &amp; soundness canary</h3>
                <ul className={styles.dashList}>
                  <li>
                    Per-mint <code>VaultGuard</code> PDAs (<code>AUDQVG01</code>, 96 B,
                    216,000-slot window, ~12.8 h at Mainnet&rsquo;s active 200 ms slots) cap
                    outflows on configured mints across <code>Transact(PUBLIC)</code> and{' '}
                    <code>ExecViaEscrow</code> (<code>OutflowCapExceeded = 6033</code>): WSOL 500 /
                    100, USDC, USDT, PYUSD (Token-2022; currently rejected on-chain due to active
                    PermanentDelegate), and EURC 100k / 25k, JitoSOL 500 / 100, and JLP 25k / 5k
                    (window / single-tx). Tightening is immediate; loosening obeys{' '}
                    <code>timelock_delay_slots</code>. Note: a single note exceeding{' '}
                    <code>max_single_tx</code> cannot split under <code>PAUSE_SOFT</code> or at{' '}
                    <code>MAX_BUNDLES</code>, so governance never renounces authority while finite
                    caps remain active.
                  </li>
                  <li>
                    <code>SetPaused</code> supports immediate 1-tx cryptographic hard freeze (
                    <code>PAUSE_HARD_FREEZE = 2</code>, halting all vault outflows including full
                    exits), callable by pool authority or the <code>PoolGuardian</code> PDA (
                    <a
                      href={solscanAddress(AUDREN.guardianPda)}
                      target="_blank"
                      rel="noreferrer"
                      className={styles.textLink}
                    >
                      <code>{shortHash(AUDREN.guardianPda, 6, 5)}</code>
                    </a>
                    , rapid-response signer <code>{shortHash(AUDREN.guardianPubkey, 6, 5)}</code>,
                    pause escalation 0 → 1 → 2 and timelock-queue cancellation only; auto-revoked on{' '}
                    <code>AcceptAuthority</code>).
                  </li>
                  <li>
                    <code>TripSoundnessCanary</code> (<code>0x18</code>, 4,415 CU fail-closed reject
                    / ~130k CU full pairing check) lets any unprivileged caller with a forged
                    BLS12-381 proof over the unsatisfiable <code>audren/pq1/canary</code> statement
                    freeze Pool #0 immediately, even if authority was renounced.
                  </li>
                </ul>
                <div className={styles.cellFoot}>
                  <a
                    href={solscanTx(AUDREN.mainnet.initGuardsTx)}
                    target="_blank"
                    rel="noreferrer"
                    className={styles.textLink}
                  >
                    Mainnet guards <ArrowUpRight size={13} />
                  </a>
                  <a
                    href={solscanTx(AUDREN.devnet.initGuardsTx, 'devnet')}
                    target="_blank"
                    rel="noreferrer"
                    className={styles.textLink}
                  >
                    Devnet guards <ArrowUpRight size={13} />
                  </a>
                </div>
              </article>

              <article className={styles.ledgerCell}>
                <span className={styles.cellIndex}>Future STARK cutover readiness</span>
                <h3>STARK cutover groundwork &amp; primary-source guide</h3>
                <ul className={styles.dashList}>
                  <li>
                    Every bundle updates a parallel 4-ary depth-14 <code>SHA-256</code> migration
                    frontier archived into permanent 128 B <code>RootCheckpoint</code> PDAs via{' '}
                    <code>ArchiveRoot</code> (<code>0x19</code>). Combined with hash-based note
                    ownership and formal-ZK Groth16 proofs, honest depositors can prove ownership of
                    unspent leaves from a pre-break <code>sha256_root</code> under a future
                    post-quantum STARK verifier.
                  </li>
                  <li>
                    Solana L1 PQ upgrades (PQ Key Registry / Native Recovery Keys targeted March 31,
                    2027, <code>SIMD-0742</code> 8,192 B Tx v1 merged Nov 30, 2026 with unscheduled
                    activation, draft <code>SIMD-0759</code> typed PQ signers, <code>SIMD-0579</code>{' '}
                    Keccak-p[1600], and <code>Quantumglow</code> end of 2027) protect account signing
                    and consensus; the on-chain program is already compatible with PDA smart-account
                    authorities (Squads PQ / Blueshift Vector) and Audren tracks every operator key
                    inventory for immediate registration once live.
                  </li>
                  <li>
                    Upgrade authority stays intentionally mutable until hardware / PQ PDA multisig,
                    Solana PQ Key Registry registration, and rehearsed STARK cutover (retiring
                    legacy v2 redemptions before v3 claims). The full guides track primary-source
                    milestones, empirical Agave 4.5 benchmarks, and operator playbooks.
                  </li>
                </ul>
                <div className={styles.cellFoot}>
                  <a
                    href={AUDREN.cryptoResponseUrl}
                    target="_blank"
                    rel="noreferrer"
                    className={styles.textLink}
                  >
                    Post-Quantum Security Guide <ArrowUpRight size={13} />
                  </a>
                  <a
                    href={AUDREN.engineeringReviewUrl}
                    target="_blank"
                    rel="noreferrer"
                    className={styles.textLink}
                  >
                    Engineering &amp; Scaling Review <ArrowUpRight size={13} />
                  </a>
                </div>
              </article>
            </div>
          </div>
        </section>

        {/* CLOSING */}
        <section className={styles.closing}>
          <div className={`container ${styles.closingInner}`}>
            <div>
              <h2>Integrate directly or with the Audren SDKs.</h2>
              <p>
                Call the permissionless program directly via its published Codama and Anchor IDLs,
                or use our optional Rust, TypeScript (+ BLS12-381 WASM prover), Swift (iOS), or
                Kotlin (Android) SDK (138 zero-panic UniFFI exports), all four verified byte-for-byte
                against <code>spec/test-vectors.json</code>.
              </p>
            </div>
            <div className={styles.closingActions}>
              <Link href="/developers" className="btn-paper">
                Developer guide
              </Link>
              <Link href="/demo" className={styles.closingLink}>
                Open the live app <ArrowRight size={15} />
              </Link>
            </div>
          </div>
        </section>
      </main>

      <SiteFooter current="architecture" />
    </div>
  )
}
