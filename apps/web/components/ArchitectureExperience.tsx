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
    tag: '0x00',
    name: 'InitPool',
    summary:
      'Create PoolState (128 B, audren_pool) and inline GlobalRootHistory (10,216 B, audren_roots, AUD1RT01) with immutable root_epoch_interval (default 32 slots, max 256) and canonical vault_auth PDA bump (10,433 CU measured, 45k budget).',
  },
  {
    tag: '0x01',
    name: 'InitLane',
    summary:
      'Authority-signed lane initializer that activates one lane at a time (4 at launch, expanding monotonically to 8 or 16), creating LaneTreeState (1,824 B), LaneRentVault, and seq-0 SubtreePage/SubtreeRootPage/MemoPage/NullifierPage PDAs (36,665 CU measured, 75k budget).',
  },
  {
    tag: '0x02',
    name: 'OpenPage',
    summary:
      'Idempotent, permissionless page opener for SubtreePage (8,256 B), SubtreeRootPage (9,664 B), MemoPage (10,240 B), or NullifierPage (9,664 B) reimbursed deterministically from LaneRentVault (13,514 CU measured, 40k budget). Auto-prepended inline by wallets and relayers for true zero-crank operation.',
  },
  {
    tag: '0x03',
    name: 'Deposit',
    summary:
      'Unified entry for Native SOL (atomic SyncNative wrap into canonical WSOL vault ATA with optional DEPOSIT_FLAG_FEE_FROM_AMOUNT zero-dust sweep), Classic SPL, and Token-2022 (53,971–55,590 CU measured, 75k budget; Token-2022 Fee+Hook 67,117 CU / 140k budget; 0 ZK proof). Commits measured net vault balance delta, updates the lane 4-ary frontier and write-locked inline GlobalRootHistory super_root (~160–222 deposits/slot, estimated ~744–1,033 TPS at ~215ms target Alpenglow slots under Solana’s 12M CU/slot writable-account cap inside 100M CU blocks; immediate spendability upon confirmation, target ~150ms under Alpenglow), appends a 106 B SoA memo, and supports DEPOSIT_FLAG_SEPARATE_RENT_PAYER (0x10) for 0-lamport PDA depositors and DEPOSIT_FLAG_DYNAMIC_MEMO (0x20) for on-chain AUD1DYN1 net amount stamping.',
  },
  {
    tag: '0x04',
    name: 'InitRootHistory',
    summary:
      'One-shot initializer creating canonical GlobalRootHistory (AUD1RT01, 10,216 B PDA, 249YJTuRtiKAnh346Tc18kF9bHrktdrTzyJMtvUKUgC7) across all active lanes (17,169 CU measured for 4 lanes, 41,755 CU for 16 lanes, 75k budget). Its dual ring (128-entry recent slot_ring holding 64–128 active slots / ~13.8s–27.5s under saturation + 89-entry stable epoch_ring holding 2,816–2,848 active slots / ~9.4–10.2 min at ~200–215 ms target slots or ~18.8–19.0 min at 400 ms slots with zero idle wall-clock expiry) updates inline on every note-appending deposit and spend with zero external cranks.',
  },
  {
    tag: '0x05',
    name: 'Transact',
    summary:
      '192 B BN254 Groth16 2-in/3-out spend across the global 4^20 MASP proving against GlobalRootHistory. Full exits (output_mask == 0, read-only roots, zero global write-lock contention across Solana’s 100M CU blocks; open during PAUSE_SOFT and halted only under PAUSE_HARD_FREEZE) take 115,691–121,091 CU (165k budget); SPL / WSOL unwrap withdrawals take 144,813–217,442 CU (255k budget; Token-2022 + Hook 2in/3out 231,828 CU / 295k budget); private 2-in/3-out transfers with inline GlobalRootHistory write-lock updates take 204,906 CU (235k budget, sustaining ~51–58 private transfers/slot or estimated ~237–270 TPS at ~215ms target Alpenglow slots under Solana’s 12M CU/slot per-writable-account ceiling).',
  },
  {
    tag: '0x06',
    name: 'ExecViaEscrow',
    summary:
      'Protocol-neutral 1-tx Native SOL, SPL, and Token-2022 shielded DeFi CPI (164,563–237,889 CU across 1in/0chg to 2in/2chg+fee 30-acc mocks, 285k base budget + router CPI, leaving >1.11M CU for DeFi) through 16 sharded audren_escrow PDAs with inline GlobalRootHistory update (read-only when zero-output emits no notes), canonical ATA enforcement, WatchedEscrowBuf firewall, ctx_hash-bound router_accounts, input or output relayer fees (EXEC_FLAG_FEE_ON_OUTPUT), lossless partial-fill refunds (EXEC_FLAG_REFUND_LEFTOVER / AUD1RFD1), zero-output mode (EXEC_FLAG_ZERO_OUTPUT), native SOL legs (EXEC_FLAG_NATIVE_SOL_IN / EXEC_EXT_FLAG_NATIVE_SOL_OUT), separate Token-2022 TransferHook accounts (EXEC_EXT_FLAG_SEPARATE_HOOK_ACCOUNTS), and 72 B XOR-masked AUD1DYN1 dynamic output memos.',
  },
  {
    tag: '0x07',
    name: 'SetPaused',
    summary:
      'Emergency circuit breaker supporting PAUSE_OPEN (0), PAUSE_SOFT (1: halts deposits, private sends, DeFi CPIs, and partial exits while keeping 100% full exits open), and PAUSE_HARD_FREEZE (2: freezes all outflows including full exits on cryptographic emergency; pool authority or delegated PoolGuardian can engage soft/hard pause, only pool authority can unpause).',
  },
  {
    tag: '0x08',
    name: 'UpdatePool',
    summary:
      'Authority-signed governance instruction supporting rent-fee cap updates (note_rent_fee, nf_rent_fee; root_epoch_interval stays immutable), 2-step authority transfer via pending_authority, permanent authority renouncement (forbidden while paused), delegated PoolGuardian configuration (action 4), and per-mint VaultGuard token-bucket outflow rate limits (action 5).',
  },
  {
    tag: '0x09',
    name: 'TripSoundnessCanary',
    summary:
      'Permissionless BN254 soundness canary (81,345 CU measured, 165k budget). Anyone holding a valid Groth16 proof over the synthetic hash-derived sentinel public input (mask_to_fr_be(SHA-256("audren/v1/soundness_canary" || program_id || pool_id_le4 || vk_id)), with no known witness under sound BN254) can trip PAUSE_HARD_FREEZE = 2 immediately in a single transaction once landed on-chain, halting further vault outflows.',
  },
  {
    tag: '0x0A',
    name: 'ArchiveRoot',
    summary:
      'Permissionless, pause-exempt archival of any live GlobalRootHistory super_root into a permanent 64 B RootCheckpoint PDA (audren_root_cp, AUD1CP01) with read-only GlobalRootHistory (zero global write-lock contention) and idempotent no-op re-invocation (7,639 CU measured standalone; 8,191 CU via audren-cpi CPI; 35k budget) for durable Mode 3 holdings proofs and audits.',
  },
] as const

const CIRCUIT_CONSTRAINTS = [
  {
    id: 'Keying',
    label: 'Key separation (spend_pk & nk)',
    formula: 'spend_pk = Poseidon2(1, spend_sk)  ·  nk = Poseidon2(10, spend_sk)',
  },
  {
    id: 'Stealth',
    label: 'One-time stealth owner',
    formula: 'stealth_owner = Poseidon3(2, spend_pk, tweak)',
  },
  {
    id: 'Note',
    label: 'Canonical multi-asset note commitment',
    formula: 'cm = Poseidon5(3, stealth_owner, asset_id, amount, blinding)',
  },
  {
    id: 'Tree',
    label: '4-ary Depth-20 global Merkle membership',
    formula: '20 levels × Poseidon4(c0, c1, c2, c3) == GlobalRootHistory.super_root  (4²⁰ = 1.099T notes)',
  },
  {
    id: 'Nullifier',
    label: 'Real & padded dummy nullifiers',
    formula: 'nf = Poseidon4(4, nk, cm, (lane_id << 36) | leaf_idx)  [or Poseidon3(5, nk, r) / 0 if omit_nf1]',
  },
  {
    id: 'Balance',
    label: 'Uniform asset & 64-bit value conservation',
    formula: 'in₀ + in₁ == out₀ + out₁ + out₂ + public_out + relayer_fee  (all amounts ∈ [0, 2⁶⁴))',
  },
  {
    id: 'Public',
    label: 'Single compressed Groth16 public input',
    formula: 'pub_hash = Poseidon4(9, Poseidon5(7, super_root, nf₀, nf₁, cm₀), Poseidon5(8, cm₁, cm₂, pub_asset, packed_amts), ctx_hash)',
  },
] as const

const MEMO_PAGE_MAP = [
  {
    offset: '0..64',
    bytes: '64 B',
    weight: 8,
    short: 'Header',
    field: 'MemoPageHeader',
    inScan: true,
    bg: '#ebe7dc',
    color: '#2b2d26',
    desc: 'AUD1MM01 magic, lane_id, bump, count (0..=96), pool_id, page_seq, created_slot, closed_slot (enables optional birthdaySlot skipping during cold wallet recovery).',
  },
  {
    offset: '64..256',
    bytes: '192 B',
    weight: 14,
    short: 'view_tags',
    field: 'view_tags[96] (2 B each)',
    inScan: true,
    bg: '#184433',
    color: '#f4f1ea',
    desc: '16-bit view tag rejects ~32,767 / 32,768 non-owned notes locally across dual-branch nk symmetric + X25519 scanning (65,535 / 65,536 per branch) before AEAD decryption and is bound into the 34 B AEAD AAD.',
  },
  {
    offset: '256..3,328',
    bytes: '3,072 B',
    weight: 30,
    short: 'ephemeral_pks',
    field: 'ephemeral_pks[96] (32 B each)',
    inScan: true,
    bg: '#255a44',
    color: '#f4f1ea',
    desc: 'X25519 ephemeral public keys (low-order points rejected) bound with view_tag as 34 B AEAD AAD; included with header and view_tags in the opt-in 3,328 B fast-mode dataSlice.',
  },
  {
    offset: '3,328..10,240',
    bytes: '6,912 B',
    weight: 48,
    short: 'ciphertexts',
    field: 'ciphertexts[96] (72 B each)',
    inScan: false,
    bg: '#e8efe8',
    color: '#1b2b22',
    desc: 'ChaCha20-Poly1305 AEAD ciphertext over 56 B versioned plaintext (amount_u64 || mint_32 || ver || flags || payment_id_14) + 16 B tag with 34 B AAD (or 72 B XOR-masked AUD1DYN1 output / AUD1RFD1 refund dynamic memos). Fetched in full in default strict mode; deferred until view-tag hit only in opt-in fast mode (> 25 pages) over self-hosted or trusted RPCs.',
  },
] as const

const QUANTUM_MATRIX = [
  {
    surface: 'Note ownership & Merkle tree',
    primitives: 'HKDF-SHA256 · Poseidon2/3/4/5 · 4-ary Depth-20 tree',
    status: 'Hash-based / PQ-safe today',
    tone: 'safe',
    detail:
      'spend_sk, spend_pk, nk, stealth_owner, commitments, nullifiers, and all Merkle leaves use zero elliptic-curve spend keys. Honest depositors can prove ownership of unspent leaves in a frozen Pool #0 snapshot under a future post-quantum proof system (e.g. STARKs).',
  },
  {
    surface: 'Self-owned memos, bearer notes, decoys & local cache',
    primitives: 'nk-keyed ChaCha20-Poly1305 · audren-bearer/v1 (audb1) · nk HRW decoys · nk-v2 AES-256-GCM · PBKDF2-SHA256',
    status: 'Symmetric / PQ-safe today (v1.6.0+)',
    tone: 'safe',
    detail:
      'Static self-owned deposits, change, and audren-bearer/v1 portable bearer memos (audb1, #fragment-only transport) use nk-keyed symmetric ChaCha20-Poly1305 whose confidentiality is independent of recipient X25519 ECDH (zero X25519 HNDL; send #audb1 links over an E2EE channel since the fragment holds the 32-byte spending secret). Dynamic swap outputs and partial-fill refunds (AUD1DYN1/AUD1RFD1) use nk-derived XOR masks stamped on-chain, while third-party deposits to someone else’s aud1 address use classical X25519 ECDH. Strict HRW decoys, IndexedDB cache (nk-v2), and portable backups are purely hash/symmetric.',
  },
  {
    surface: 'Edge transport (Web & Gateways)',
    primitives: 'TLS 1.3 + X25519MLKEM768 (RFC 10024) · Let’s Encrypt YE2 P-384 CA · TLS 1.2 kRSA disabled',
    status: 'Hybrid PQ live today',
    tone: 'safe',
    detail:
      'Served across audren.xyz, www.audren.xyz, gateway.audren.xyz, and devnet-gateway.audren.xyz with Always Use HTTPS, TLS 1.3 minimum, X25519MLKEM768 preferred for supporting clients (classical X25519 fallback permitted for legacy TLS 1.3 clients), and a non-P-256 P-384 CA chain (Let’s Encrypt YE2 -> Root YE -> ISRG Root X2 via Workers Routes, clearing Chrome’s March 15, 2027 P-256 CA cutoff). Connections negotiating X25519MLKEM768 get hybrid PQ transport protection. Server leaf key remains automated 90-day ECDSA P-256 until Cloudflare rolls out P-384 or Merkle Tree Certificates (Project Quantum Leap, end of 2027).',
  },
  {
    surface: 'Past Groth16 proof privacy',
    primitives: '192 B BN254 Groth16 zero-knowledge property',
    status: 'Formal ZK (with fresh CSPRNG)',
    tone: 'safe',
    detail:
      'Groth16 provides formal zero-knowledge relative to public transaction fields assuming fresh unpredictable 32-byte CSPRNG proving randomness (production provers draw OS/WebCrypto randomness expanded via ChaCha20 for 128-bit post-quantum seed security; deterministic seeds are test-only): past 192 B proofs on Solana reveal no witness secrets beyond the public statement.',
  },
  {
    surface: 'Gateway API-key authentication',
    primitives: 'Constant-time SHA-256 (AUTH_MODE="apikey")',
    status: 'Hash-based / PQ-safe today',
    tone: 'safe',
    detail:
      'Zero elliptic-curve or RSA dependency for client-to-Gateway authentication. Under a 256-bit ECC / CNSA 2.0 advisory, prefer AUTH_MODE="apikey" rather than pinning EdDSA or ES256 JWTs.',
  },
  {
    surface: 'Groth16 proof soundness',
    primitives: 'BN254 pairings (Transact, ExecViaEscrow, bearer claims, Mode 3)',
    status: 'Classical today · circuit breakers (since v1.6.0)',
    tone: 'classical',
    detail:
      'Soundness relies on BN254 hardness (wrapping PQ signatures inside BN254 does not fix outer soundness). Protected live on Mainnet Pool #0 by 7 active VaultGuard rolling outflow caps on configured mints (WSOL 500/100, USDC/USDT/PYUSD/EURC 100k/25k, JitoSOL 500/100, JLP 25k/5k; OutflowCapExceeded = 6033), escalation-only PoolGuardian (9i5Fpw…cYLwV), 1-tx PAUSE_HARD_FREEZE = 2, permissionless TripSoundnessCanary (Tag 9), and mutable upgrade authority until PQ v2.',
  },
  {
    surface: 'Third-party recipient memos',
    primitives: '106 B X25519 ECDH + ChaCha20-Poly1305 in MemoPage',
    status: 'Classical HNDL boundary',
    tone: 'classical',
    detail:
      'Breaking X25519 exposes only third-party recipient memos: decrypting the memo plaintext (amount, mint, version, flags, payment_id) and re-deriving tweak and blinding. It never recovers spend_sk, nk, note spend authority, v1.6.0+ static self-memos, HRW decoy sets, or nk-v2 IndexedDB caches.',
  },
  {
    surface: 'Solana L1 & Gateway signatures',
    primitives: 'Ed25519 wallets, DefiSessionKeypair, hot fee-payers & OFAC snapshots',
    status: 'Classical Solana L1 boundary',
    tone: 'classical',
    detail:
      'Follows Solana L1 PQ milestones: native Recovery Keys program targeted March 31, 2027 (ML-DSA-44 FIPS 204, SLH-DSA-128s FIPS 205, Falcon-512 with FIPS 206 in development; SIMD-0579 at Idea status) and Quantumglow consensus targeted end of 2027. Mitigated today by portable encrypted vault backups, cold FEE_OWNER_PUBKEY, zero-downtime key rotation, and AUTH_MODE="apikey" (SHA-256).',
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
              Minimal frozen BN254 Groth16 circuit ({AUDREN.circuitConstraints.toLocaleString()}{' '}
              R1CS, 3.93 MB proving key, 4-ary Depth-20 global MASP), 11 instructions, fixed ≤10
              KiB zero-realloc accounts, 2-pass ordinary-RPC <code>CompactWalletStore</code>, and
              measured sBPFv3 Compute Units in{' '}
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
              <span>Program ID ({AUDREN.deployedReleaseTag})</span>
              <span className={`${styles.heroMetaValue} mono`}>
                <a href={solscanAddress(AUDREN.programId)} target="_blank" rel="noreferrer">
                  {AUDREN.programId.slice(0, 10)}…{AUDREN.programId.slice(-6)} <ArrowUpRight size={11} />
                </a>
              </span>
            </div>
            <div className={styles.heroMetaCell}>
              <span>Frozen circuit</span>
              <span className={`${styles.heroMetaValue} mono`}>
                {AUDREN.circuitConstraints.toLocaleString()} R1CS · {AUDREN.proofBytes} B Groth16
              </span>
            </div>
            <div className={styles.heroMetaCell}>
              <span>Verified ELF ({AUDREN.deployedReleaseTag})</span>
              <span className={`${styles.heroMetaValue} mono`}>
                <a
                  href={`${AUDREN.githubCore}/commit/${AUDREN.verifiedCommit}`}
                  target="_blank"
                  rel="noreferrer"
                >
                  {AUDREN.elfBytes.toLocaleString()} B · {AUDREN.verifiedCommit.slice(0, 7)} <ArrowUpRight size={11} />
                </a>
              </span>
            </div>
            <div className={styles.heroMetaCell}>
              <span>On-chain IDL &amp; capacity</span>
              <span className={`${styles.heroMetaValue} mono`}>
                <a href={explorerAddress(AUDREN.programId, 'idl')} target="_blank" rel="noreferrer">
                  Codama 1.8.0 · 4²⁰ Notes <ArrowUpRight size={11} />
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
              <h2>Structure-of-Arrays MemoPage and CompactWalletStore</h2>
            </div>
            <p>
              Every on-chain account fits within Solana’s 10,240 B CPI allocation cap with zero{' '}
              <code>realloc</code>. <code>CompactWalletStore</code> runs a 2-pass sync over ordinary{' '}
              <code>getMultipleAccounts</code>, keeping{' '}
              <span style={{ fontWeight: 500, color: '#161614' }}>~1.28 MB</span> locally at 10M
              pool notes with no indexer required.
            </p>
          </div>

          <div className={styles.diagramStagePaper}>
            <div className={styles.stageHead}>
              <div className={styles.stageTitle}>
                Interactive MemoPage byte layout (10,240 B; click any region to inspect)
              </div>
              <span>
                Default strict mode fetches full 10,240 B uniformly; opt-in fast mode (&gt;25 pages)
                uses dataSlice [0..3,328] on trusted RPCs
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
                  ? 'Full in strict mode · in 3,328 B fast dataSlice'
                  : 'Full in strict mode · on hit in opt-in fast mode'}
              </span>
            </div>

            <MemoFetchModes />
          </div>

          <div className={styles.ledger2} style={{ marginTop: 24 }}>
            <article className={styles.ledgerCell}>
              <span className={styles.cellIndex}>Pass 1 · Discovery &amp; witness privacy</span>
              <h3>Uniform MemoPages &amp; Rendezvous (HRW) decoys</h3>
              <p className={styles.cellLead}>
                In default <code>strict</code> mode, Pass 1 ingests <code>SubtreeRootPage</code>{' '}
                (9,664 B, 300 sealed roots) and fetches full 10,240 B <code>MemoPage</code>s (96
                notes/page) in uniform batches, pairing uniform newly-synced{' '}
                <code>SubtreePage</code> fetches (&le;25 pages) with deterministic wallet-keyed
                Rendezvous (HRW) decoy-padded batches on larger catch-up and witness reconstruction.
                Opt-in <code>fast</code> mode enables 3,328 B SoA <code>dataSlice</code> scanning (
                <code>[0..3,328]</code>) above 25 pages on self-hosted or trusted RPCs.
              </p>
            </article>
            <article className={styles.ledgerCell}>
              <span className={styles.cellIndex}>Pass 2 · Spent-note detection</span>
              <h3>Unconditional NullifierPage streaming</h3>
              <p className={styles.cellLead}>
                Pass 2 always streams <code>NullifierPage</code>s (9,664 B, 600 &times; 16 B
                prefixes) unconditionally to lane head without early-exit, matching only owned
                unspent notes and discarding stranger prefixes permanently. Local storage stays near{' '}
                <span style={{ fontWeight: 500, color: '#161614' }}>~1.28 MB</span> at 10M pool
                notes, while a cold sync still downloads every memo and nullifier page.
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
                <h2>Measured sBPFv3 compute units</h2>
              </div>
              <p>
                Measured in the LiteSVM end-to-end suite against the compiled{' '}
                {AUDREN.sourceElfBytes.toLocaleString()}-byte {AUDREN.releaseTag} sBPFv3 ELF, using native Solana <code>sol_poseidon</code> and{' '}
                <code>alt_bn128</code> pairing syscalls over Solana Transaction v1 (
                <code>0x81</code>).
              </p>
            </div>

            <div className={styles.diagramStagePaper}>
              <div className={styles.stageHead}>
                <div className={styles.stageTitle}>
                  Empirical CU consumption and tight CU limits vs. 1,400,000 CU Solana cap
                </div>
                <span>ExecViaEscrow leaves &gt;1.11M CU for external DeFi CPI</span>
              </div>
              <div ref={cuRef} className={styles.cuList} data-inview={!hydrated || cuSeen ? 'true' : 'false'}>
                {MEASURED_CU_ROWS.map((row, rowIdx) => {
                  const pct = Math.max(2, Math.min(100, (row.maxCu / MAX_TX_CU) * 100))
                  const measuredText =
                    row.cu === row.maxCu
                      ? `${(row.cu / 1000).toFixed(1)}k`
                      : `${(row.cu / 1000).toFixed(1)}k–${(row.maxCu / 1000).toFixed(1)}k`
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

        {/* 11 INSTRUCTIONS & FROZEN CIRCUIT SPEC */}
        <section className={styles.section}>
          <div className="container">
          <div className={styles.sectionIntro}>
            <div>
              <h2>Eleven instructions and the frozen JoinSplit4AryCircuit</h2>
            </div>
            <p>
              Every instruction settles in one transaction with no multi-tx upload buffers: Gateways
              and Transaction v1 direct clients submit Solana Transaction v1 (<code>0x81</code>,
              4,096 B), while direct browser-wallet submission uses v0 (1,232 B), where very large
              swap routes or merge batches need a Gateway or a Transaction v1 direct client. One
              frozen <code>vk_id = 0</code> circuit (3.93 MB
              compressed proving key, 2<sup>15</sup> FFT domain) covers private transfers, public
              exits, atomic WSOL unwrap, and protocol-agnostic DeFi CPIs while scaling monotonically
              across 4 → 8 → 16 append lanes.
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
                  <th>Constraint Specification (BN254 Fr · Circom Poseidon)</th>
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
                    session wallets (<code>Bᵢ</code> via{' '}
                    <code>HKDF-SHA256(&quot;audren/v1/defi_session&quot;)</code>) remain public on
                    Solana.
                  </li>
                  <li>
                    Private transfers default to uniform padded shape (2 nullifiers,{' '}
                    <code>output_mask = 0b111</code>, randomized append lane, automatic 2-input
                    coin selection, and up to 4 parallel 2 → 1 private <code>Transact</code> merges
                    per Solana Transaction v1 via direct Transaction v1 self-pay or on Gateways with
                    FVK, free, or offchain batch-private support); opt-in{' '}
                    <code>omit_nf1 = true</code> economy mode
                    saves 1 permanent <code>NullifierPDA</code> rent while exposing 1-input arity.
                  </li>
                  <li>
                    Each spend&rsquo;s fee payer (your wallet or a sponsoring relay) pays permanent{' '}
                    <code>NullifierPDA</code> plus amortized page rent
                    (~0.0007–0.0036 SOL/tx at current rent) instead of relying on a permissioned
                    Forester; on-chain{' '}
                    <code>compute_rent_minimum_balance</code> reads <code>SysvarRent</code> dynamically so
                    cost scales down automatically if Solana lowers rent.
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
                <h3>Pause escape hatch, ceremony setup, and pre-audit status</h3>
                <ul className={styles.dashList}>
                  <li>
                    <span style={{ fontWeight: 500, color: '#161614' }}>
                      Non-custodial pause bypass:
                    </span>{' '}
                    <code>SetPaused</code> supports soft pause (<code>PAUSE_SOFT = 1</code>: halts new deposits, private transfers, DeFi CPIs, and partial exits while keeping 100% full withdrawals with <code>output_mask == 0</code>, including WSOL unwrap, open) and cryptographic hard freeze (<code>PAUSE_HARD_FREEZE = 2</code>: halts all outflows on BN254 emergency via authority, delegated <code>PoolGuardian</code>, or permissionless <code>TripSoundnessCanary</code>).
                  </li>
                  <li>
                    <span style={{ fontWeight: 500, color: '#161614' }}>
                      Trusted setup provenance:
                    </span>{' '}
                    Phase 1 uses the Hermez Perpetual Powers of Tau (
                    <code>powersOfTau28_hez_final_15.ptau</code>, 54 public contributions plus a
                    beacon). Phase 2 applies two BGM17 contributions, both generated by the Audren
                    release environment, plus a live drand Quicknet (<code>#34194203</code>) and
                    Solana Mainnet slot <code>472705896</code> blockhash beacon (
                    <code>ceremony/transcript.json</code>). The transcript is verifiable, but no
                    one outside can verify that the contribution secrets were destroyed, so until an
                    independent contributor joins, soundness relies on Audren. A new contribution
                    protects the live pool only after a program upgrade adopts its verifying key.
                  </li>
                  <li>
                    <span style={{ fontWeight: 500, color: '#161614' }}>
                      Upgrade authority and issuers:
                    </span>{' '}
                    The BPF upgrade authority remains mutable during pre-audit releases and, like
                    the Pool #0 authority, is held by one operator key (
                    <code>3WzAUV…67bV</code>), not a multisig. Token issuers retain mint-level
                    controls (freeze authority, permanent delegate, pausable mint, upgradable
                    transfer hook) over the shared vault account.
                  </li>
                </ul>
              </article>

              <article className={styles.ledgerCell}>
                <span className={styles.cellIndex}>Scaling and disclosure</span>
                <h3>Append lane scaling and three-mode disclosure</h3>
                <ul className={styles.dashList}>
                  <li>
                    Every note-appending write (<code>Deposit</code>, <code>Transact</code> with
                    outputs, and <code>ExecViaEscrow</code>) write-locks the single{' '}
                    <code>GlobalRootHistory</code> PDA (<code>accounts[2]</code>) for instant inline
                    root updates (bounded by Solana’s 12M CU/slot per-writable-account ceiling
                    inside 100M CU blocks: ~51–58 private transfers/slot or estimated ~237–270 TPS,
                    and ~160–222 deposits/slot or estimated ~744–1,033 TPS at ~215ms target
                    Alpenglow slots). Pools launch with 4 active lanes and expand
                    monotonically to 8 or 16 lanes via <code>InitLane</code> with zero circuit
                    changes and zero migration of existing notes, scaling global tree capacity to
                    4<sup>20</sup> (1.099T notes), isolating per-lane page rollovers (enabling
                    4-merge Tx v1 batches across distinct lanes), and parallelizing read-only Full
                    Exits (<code>output_mask == 0</code>, which lock <code>GlobalRootHistory</code>{' '}
                    read-only).
                  </li>
                  <li>
                    Mode 1 <code>SelectiveDisclosureProof</code> is a commitment preimage opening
                    checked against <code>SubtreePage</code> in 1 Poseidon5 hash with zero keys
                    disclosed. Because <code>payment_id</code> (14 B) is AEAD-encrypted inside the
                    note memo outside <code>cm = Poseidon5(...)</code>, Mode 1 proves exact token
                    and amount without exposing private invoice/P2P memo text (proves note existence
                    on-chain; does not prove current ownership or unspent status).
                  </li>
                  <li>
                    Mode 2 <code>FullViewingKey</code> (<code>spend_pk, nk, view_sk, view_pk</code>)
                    tracks both incoming notes (automatically decrypting 14-byte{' '}
                    <code>payment_id</code> invoice/payroll memos) and outgoing spent nullifiers
                    with zero spend authority, and can be scoped to any isolated HD sub-account via{' '}
                    <code>exportSubaccountFullViewingKey</code>.
                  </li>
                  <li>
                    Mode 3 <code>ThresholdBalanceProof</code> (<code>audren-balance-proof/v1</code>)
                    reuses the frozen <code>vk_id = 0</code> Groth16 circuit off-chain with
                    domain separator <code>audren/v1/balance_proof</code> (cryptographically
                    unspendable on Solana) to prove token ownership (<code>&gt;= 1</code>, exact
                    balance hidden) or threshold holdings (<code>&gt;= X</code>, across 1 to 8 disjoint sub-proofs
                    covering up to 16 notes with zero consolidation). Verifiers check BN254
                    pairings in pure JavaScript (<code>@noble/curves/bn254</code>, zero WASM) plus
                    1 batched Solana RPC call confirming <code>GlobalRootHistory</code> membership
                    and live <code>NullifierPDA</code> non-existence. Privacy boundary: live
                    unspentness discloses backing note nullifier(s) to the verifier (who can
                    observe when that note is later spent on-chain); rotating the note via a
                    private self-transfer isolates future spends.
                  </li>
                </ul>
              </article>

              <article className={styles.ledgerCell}>
                <span className={styles.cellIndex}>Gateway contract</span>
                <h3>Optional open Gateway (audren-gateway/v1)</h3>
                <ul className={styles.dashList}>
                  <li>
                    Using any Gateway is strictly optional: submit directly through your own Solana
                    RPC, fund a one-time burner wallet (from an external SOL source or a one-time{' '}
                    <code>WITHDRAW_FLAG_UNWRAP_WSOL</code> withdrawal paid by an already-funded
                    wallet or Gateway) for subsequent zero-gateway spends, or route through any{' '}
                    <code>audren-gateway/v1</code> operator (clone and self-host from{' '}
                    <code>audren-xyz/gateway</code>) with multi-key fee-payer pools and cold{' '}
                    <code>FEE_OWNER_PUBKEY</code> routing.
                  </li>
                  <li>
                    Supports four fee models (<code>free</code>, <code>onchain</code>,{' '}
                    <code>offchain</code>, <code>hybrid</code>) and four typed operator hooks (
                    <code>onRequest</code>, <code>onQuoteFee</code>, <code>onBeforeBroadcast</code>,{' '}
                    <code>onAfterSubmit</code>): shielded <code>cm2</code> transfer fee notes
                    verified via read-only FVK (flat per-mint quotes with zero plaintext transfer
                    amount, plus up to 4 parallel 2 → 1 private <code>Transact</code> merges per
                    Transaction v1), public withdrawal fees, and <code>ExecViaEscrow</code>{' '}
                    input/output fees (<code>EXEC_FLAG_FEE_ON_OUTPUT</code>) decoupled from
                    6-aggregator swap routing (<code>AudrenSwapRouter</code> across Jupiter, DFlow,
                    OKX, Titan, Bedrock, and bloXroute).
                  </li>
                  <li>
                    Zero-crank architecture: inline <code>GlobalRootHistory</code> (
                    <code>AUD1RT01</code>, 10,216 B PDA) updates on every note-appending deposit
                    and spend (full exits with <code>output_mask == 0</code> lock{' '}
                    <code>GlobalRootHistory</code> read-only) with zero external cranks,
                    permissionless <code>ArchiveRoot</code> (Tag 10) archives live super-roots into
                    permanent 64 B <code>RootCheckpoint</code> PDAs (<code>AUD1CP01</code>) with
                    read-only <code>GlobalRootHistory</code> for long-lived Mode 3 holdings proofs,
                    and Gateways or direct wallets auto-prepend idempotent <code>OpenPage</code>{' '}
                    instructions funded by <code>LaneRentVault</code>. Gateways persist a
                    pre-broadcast durable write-ahead log (<code>pending_broadcasts</code>),{' '}
                    <code>inflight_nullifiers</code>, and <code>open_page_locks</code> with zero
                    IP or reservation correlation on disk (rate-limit buckets and short-lived
                    pending reservations store daily RAM-salted IP hashes plus authenticated caller
                    IDs when caller quotas apply, never raw IPs), support deterministic
                    payload-matched idempotent retries and{' '}
                    <code>maxValidBlockHeight</code> deadlines (<code>408 DEADLINE_EXCEEDED</code>),
                    hold zero spend keys, and cannot alter <code>ctx_hash</code>-bound outputs or
                    router accounts.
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
                Last reviewed: 2026-12-07. Audren is not fully post-quantum yet, and we draw an
                exact line between what is already protected today (hash-based note ownership,
                v1.6.0+ symmetric self-memos and v1.7.2+ audren-bearer/v1 portable bearer notes,
                hybrid PQ edge TLS on a P-384 CA chain, formal-ZK proof privacy with fresh CSPRNG
                randomness, and SHA-256 Gateway API-key auth) and what remains classical (BN254
                proof soundness, third-party X25519 memos, classical edge leaf certs, and Solana L1
                Ed25519 signatures).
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
                    Wallet users: export an encrypted portable vault backup (PBKDF2-SHA256 600k +
                    AES-256-GCM) right after unlocking so recovery stays intact across future Solana
                    PQ wallet migrations.
                  </li>
                  <li>
                    DeFi users: sweep idle deterministic <code>DefiSessionKeypair</code> wallets
                    back into the shielded pool via zero-dust native SOL deposits instead of leaving
                    funds on long-lived Ed25519 session keys.
                  </li>
                  <li>
                    Gateway operators: keep TLS 1.3 + <code>X25519MLKEM768</code> (RFC 10024)
                    enabled over a non-P-256 CA chain (avoid P-256 intermediates like Google WE1
                    ahead of Chrome’s March 15, 2027 cutoff by using Workers Routes + Let’s Encrypt
                    Universal SSL), separate hot float from cold <code>FEE_OWNER_PUBKEY</code>, and
                    prefer <code>AUTH_MODE=&quot;apikey&quot;</code> (SHA-256) under 256-bit ECC
                    advisories (never pin P-256 or EdDSA during an ECC advisory).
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
                <h3>Rate caps, PoolGuardian &amp; soundness canary</h3>
                <ul className={styles.dashList}>
                  <li>
                    7 live Mainnet <code>VaultGuard</code> PDAs (<code>AUD1VG01</code>, 96 B,
                    216,000-slot window) cap outflows on configured mints across{' '}
                    <code>Transact(PUBLIC)</code> and <code>ExecViaEscrow</code> (
                    <code>OutflowCapExceeded = 6033</code>): WSOL 500 / 100, USDC, USDT, PYUSD
                    (Token-2022), and EURC 100k / 25k, JitoSOL 500 / 100, and JLP 25k / 5k (window
                    / single-tx).
                  </li>
                  <li>
                    <code>SetPaused</code> supports 1-tx cryptographic hard freeze (
                    <code>PAUSE_HARD_FREEZE = 2</code>, halting all vault outflows including full
                    exits), callable by pool authority or the live{' '}
                    <code>PoolGuardian</code> PDA (
                    <a
                      href={solscanAddress(AUDREN.guardianPda)}
                      target="_blank"
                      rel="noreferrer"
                      className={styles.textLink}
                    >
                      <code>{shortHash(AUDREN.guardianPda, 6, 5)}</code>
                    </a>
                    , pause-only signer <code>{shortHash(AUDREN.guardianPubkey, 6, 5)}</code>,
                    escalation 0 → 1 → 2 only).
                  </li>
                  <li>
                    <code>TripSoundnessCanary</code> (Tag 9, 81,345 CU) lets any unprivileged caller
                    with a forged BN254 proof over <code>audren/v1/soundness_canary</code> freeze
                    Pool #0 immediately, even if authority were renounced.
                  </li>
                </ul>
                <div className={styles.cellFoot}>
                  <a
                    href={solscanTx(AUDREN.mainnet.initGuardsTx)}
                    target="_blank"
                    rel="noreferrer"
                    className={styles.textLink}
                  >
                    Mainnet guards (slot {AUDREN.mainnet.initGuardsSlot}){' '}
                    <ArrowUpRight size={13} />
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
                <span className={styles.cellIndex}>Roadmap &amp; recovery</span>
                <h3>Trustless PQ v2 path &amp; primary-source guide</h3>
                <ul className={styles.dashList}>
                  <li>
                    Hash-based note ownership (<code>Poseidon</code> + <code>HKDF-SHA256</code>) and
                    formal-ZK Groth16 proofs (with fresh CSPRNG proving randomness) mean that given
                    an authenticated pre-break snapshot, spent nullifier set, and available
                    collateral at freeze, honest depositors can prove ownership of unspent leaves
                    under a future post-quantum proof system (such as STARKs) to migrate into
                    Audren v2.
                  </li>
                  <li>
                    Solana L1 PQ upgrades (Recovery Keys targeted March 31, 2027, Quantumglow end of
                    2027) protect account signing and consensus, while Audren v2 addresses proof
                    soundness and third-party recipient memos.
                  </li>
                  <li>
                    Upgrade authority stays intentionally mutable until multisig, Solana PQ Recovery
                    Keys, and PQ v2 migration. The full guide tracks NSA, NIST, IETF, Cloudflare,
                    and Solana milestones alongside operator response playbooks.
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
                or use our optional Rust, TypeScript (+ WASM prover), Swift (iOS), or Kotlin
                (Android) SDK (118 zero-panic UniFFI exports: 100 fallible + 18 infallible), all
                four verified byte-for-byte against <code>spec/test-vectors.json</code>.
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
