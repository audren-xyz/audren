'use client'

import { useState } from 'react'
import {
  ArrowUpRight,
  Check,
  ChevronDown,
  ChevronUp,
  Copy,
  Eye,
  EyeOff,
  FileKey2,
  Globe,
  Lock,
  RotateCcw,
  Server,
  ShieldCheck,
  X,
} from 'lucide-react'
import { AUDREN, shortHash, solscanAddress, solscanTx } from '@/lib/protocol'
import styles from '@/components/DemoPrivacyLens.module.css'

export type PerspectiveLens = 'owner' | 'counterparty' | 'infra' | 'chain'

export interface StoryboardReceipt {
  kind: string
  category: 'deposit' | 'send' | 'swap' | 'defi' | 'withdraw' | 'merge'
  signature: string
  cluster: 'mainnet' | 'devnet'
  proverMs?: number
  relayed: boolean
  pending?: boolean
  failed?: boolean
  isSelfDeposit?: boolean
  isDynamicMemo?: boolean
  summary: string
  settledSummary?: string
  gatewayHost?: string
  walletAddress?: string | null
  walletLabel?: string
  withdrawRecipient?: string | null
  escrowShard?: number
  venueLabel?: string
}

interface DemoPrivacyLensProps {
  lens: PerspectiveLens
  onLensChange: (next: PerspectiveLens) => void
  cluster: 'mainnet' | 'devnet'
  unlockSource?: 'wallet' | 'local' | 'backup' | 'watch' | null
  walletAddress: string | null
  walletLabel?: string
  audrenAddress: string
  addressLocked?: boolean
  gatewayHost: string
  useRelayer: boolean
  activeLanes?: number
  shieldedAssetCount: number
  unspentNoteCount: number
  poolTotalNotes: string
  lastReceipt: StoryboardReceipt | null
}

type MeterState = 'open' | 'partial' | 'sealed'

export function DemoPrivacyLens({
  lens,
  onLensChange,
  cluster,
  unlockSource = null,
  walletAddress,
  walletLabel = 'connected wallet',
  audrenAddress,
  addressLocked = false,
  gatewayHost,
  useRelayer,
  shieldedAssetCount,
  unspentNoteCount,
  poolTotalNotes,
  lastReceipt,
}: DemoPrivacyLensProps) {
  const [ownerExpanded, setOwnerExpanded] = useState(false)
  const isExpanded = lens !== 'owner' || ownerExpanded
  const isWatchOnly = unlockSource === 'watch'
  const vaultOriginLabel =
    unlockSource === 'wallet' && walletAddress
      ? shortHash(walletAddress, 5, 4)
      : unlockSource === 'backup'
        ? 'Restored vault (backup/seed)'
        : unlockSource === 'watch'
          ? 'Watch-only (Mode 2 FVK)'
          : 'Standalone local vault'
  const shortAud1 = addressLocked ? 'Save backup to reveal Mainnet address' : shortHash(audrenAddress, 10, 6)
  const displayWallet = walletAddress ? walletLabel.trim() || 'connected wallet' : 'public wallet'

  const handleSelectLens = (next: PerspectiveLens) => {
    onLensChange(next)
    if (next === 'owner') {
      setOwnerExpanded(false)
    }
  }

  const content = {
    owner: {
      kicker: 'Perspective 1 of 4 · Local browser only',
      shortHint: 'Only your browser decrypts balances & memos',
      title: isWatchOnly ? 'What you see (Watch-only Viewer)' : 'What you see (Vault Owner)',
      summary: isWatchOnly
        ? 'Your read-only Mode 2 viewing key stays strictly in browser memory with zero spending authority. Your device scans public pool pages locally and decrypts only notes belonging to this viewing key.'
        : 'Your spending and viewing keys stay strictly in browser memory. Your device scans public pool pages locally and decrypts only the private notes addressed to you.',
      activeNode: 0,
      meters: [
        { label: 'Vault mode', badge: isWatchOnly ? 'Watch-only' : 'Local', state: 'open' as MeterState },
        { label: 'Token & amount', badge: 'Decrypted', state: 'open' as MeterState },
        { label: 'Spent note', badge: 'Known', state: 'open' as MeterState },
        {
          label: 'Spend authority',
          badge: isWatchOnly ? 'None (FVK)' : 'Device only',
          state: 'sealed' as MeterState,
        },
      ],
      visibleTitle: 'Visible only on your device',
      visible: [
        ['Shielded balances', `${shieldedAssetCount} asset${shieldedAssetCount === 1 ? '' : 's'} · ${unspentNoteCount} note${unspentNoteCount === 1 ? '' : 's'}`],
        ['Reusable receive address', shortAud1],
        [
          isWatchOnly ? 'Ledger & note decryption' : 'Proving & note decryption',
          isWatchOnly ? 'Read-only Mode 2 FullViewingKey' : 'Local browser prover (~4s)',
        ],
      ],
      hiddenTitle: 'Protected from every external party',
      hidden: [
        ['Spending authority', isWatchOnly ? 'Not loaded (read-only viewing key)' : 'Never leaves your device'],
        ['Which note you spend', 'Zero-knowledge proof'],
        ['Local browser cache', 'Encrypted at rest'],
      ],
    },
    counterparty: {
      kicker: 'Perspective 2 of 4 · Selective disclosure',
      shortHint: 'Recipients see only their note; auditors see only exported proofs',
      title: 'What a counterparty or auditor sees',
      summary:
        'A payment recipient only decrypts the single note sealed to their hybrid PQ X-Wing public key. An auditor or counterparty only sees what you explicitly export: a Mode 1 single-note receipt, a read-only Mode 2 FullViewingKey, or a Mode 3 live BLS12-381 ZK holdings proof (>= X or token ownership with exact balance hidden).',
      activeNode: 1,
      meters: [
        { label: 'Your wallet', badge: useRelayer ? 'Absent' : 'Direct', state: (useRelayer ? 'sealed' : 'partial') as MeterState },
        { label: 'Token & amount', badge: '1 note only', state: 'partial' as MeterState },
        { label: 'Other notes', badge: 'Sealed', state: 'sealed' as MeterState },
        { label: 'Spend authority', badge: 'Zero access', state: 'sealed' as MeterState },
      ],
      visibleTitle: 'Only what you choose to share',
      visible: [
        ['Payment recipient', 'Only their incoming note (106 B memo)'],
        ['Mode 1 receipt (1 note)', 'Mint + amount + BundlePage leaf match'],
        ['Mode 2 FullViewingKey', 'Read-only inbound & outbound ledger'],
        ['Mode 3 ZK holdings proof', 'Live unspent >= X or token ownership (>= 1), exact balance hidden'],
      ],
      hiddenTitle: 'Never exposed to recipients or auditors',
      hidden: [
        ['Your other shielded notes', 'Hidden by default'],
        [`Your ${displayWallet}`, useRelayer ? 'Absent on relayed spends' : 'Visible only on direct self-pay'],
        ['Ability to move funds', 'Zero spend authority'],
      ],
    },
    infra: {
      kicker: 'Perspective 3 of 4 · Infrastructure boundary',
      shortHint: 'RPC sees uniform pages; Gateway pays fees blind to private amounts',
      title: 'What Gateway, RPC & DEX aggregators see',
      summary:
        'Audren splits roles cleanly. Ordinary RPC sees uniform full 9,824 B MemoPages + Rendezvous HRW decoy batches; DEX routers only see the pool escrow PDA; your Gateway pays Solana fees without knowing private transfer amounts.',
      activeNode: 2,
      meters: [
        { label: 'Your wallet', badge: useRelayer ? 'Hidden' : 'Direct', state: (useRelayer ? 'sealed' : 'partial') as MeterState },
        { label: 'Private send', badge: 'Encrypted', state: 'sealed' as MeterState },
        { label: 'RPC page scan', badge: 'HRW decoys', state: 'sealed' as MeterState },
        { label: 'DeFi quote leg', badge: 'Escrow PDA', state: 'partial' as MeterState },
      ],
      visibleTitle: `Visible to ${useRelayer ? gatewayHost : 'RPC / host'}`,
      visible: [
        ['Gateway fee payer', useRelayer ? `${gatewayHost} (tx wire + daily RAM IP salt)` : 'Bypassed (Direct Self-Pay)'],
        ['Ordinary Solana RPC', 'Uniform 9,824 B pages + HRW decoys'],
        ['DEX quote routers', 'Mints + net amount + shared escrow PDA'],
      ],
      hiddenTitle: 'Blind to infrastructure operators',
      hidden: [
        ['Private transfer amount & token', 'Encrypted inside commitment'],
        ['Your private spend & viewing keys', 'Never transmitted'],
        ['Reference gateway IP logging', 'Zero raw IPs on disk (daily RAM-salted IP digests for rate limits; zero IP on broadcast WAL)'],
      ],
    },
    chain: {
      kicker: 'Perspective 4 of 4 · Solscan & public blockchain',
      shortHint: useRelayer
        ? 'Relayed private spends hide wallet, spent note, token, & amount'
        : 'Direct Self-Pay hides note, token, & amount; your wallet pays fees',
      title: 'What anyone on Solana / Solscan sees',
      summary:
        'Everything that touches Solana stays public forever. Relayed private transfers conceal sender wallet, spent note, recipient, token, and amount; Direct Self-Pay exposes your fee-payer wallet; deposits, withdrawals, and external DeFi CPI legs remain intentionally public.',
      activeNode: 3,
      meters: [
        {
          label: 'Your wallet',
          badge: useRelayer ? 'Absent (relayed)' : 'Fee payer (Direct)',
          state: (useRelayer ? 'sealed' : 'partial') as MeterState,
        },
        { label: 'Private transfer', badge: 'Encrypted', state: 'sealed' as MeterState },
        { label: 'Spent deposit link', badge: 'Unlinkable', state: 'sealed' as MeterState },
        { label: 'Entry / exit / DeFi', badge: 'Public leg', state: 'partial' as MeterState },
      ],
      visibleTitle: 'Public on Solscan',
      visible: [
        ['Shared Pool #0', `${poolTotalNotes} notes in unified H = 26 forest`],
        [
          useRelayer ? 'Relayed private tx' : 'Direct Self-Pay private tx',
          useRelayer
            ? '192 B proof · spend marks · encrypted memos'
            : `${walletAddress ? shortHash(walletAddress, 5, 4) : 'Connected wallet'} fee payer · 192 B proof · encrypted memos`,
        ],
        ['Public entry / exit / DeFi leg', 'Deposit, withdrawal & external DeFi amounts'],
      ],
      hiddenTitle: 'Redacted on Solscan',
      hidden: [
        [
          useRelayer ? `Your ${displayWallet} on relayed spend` : 'Fee payer privacy',
          useRelayer
            ? walletAddress
              ? `${shortHash(walletAddress, 5, 4)} absent from tx`
              : 'Absent from tx (Gateway pays fees)'
            : 'Enable Gateway to hide fee payer',
        ],
        ['Spent note & link to deposit', 'Hidden by ZK proof'],
        ['Private transfer token & amount', 'Sealed encrypted memo'],
      ],
    },
  }[lens]

  const pipeNodes = [
    {
      tag: '1 · Browser RAM',
      title: isWatchOnly ? 'Local viewing key' : 'Local keys & prover',
      detail: `${vaultOriginLabel} · ${unspentNoteCount} note${unspentNoteCount === 1 ? '' : 's'}`,
    },
    {
      tag: '2 · ZK Envelope',
      title: '192 B Groth16 + memo',
      detail: '106 B sealed memo (PQ nk AEAD / 1-tx X-Wing KEM / nk XOR dynamic)',
    },
    {
      tag: '3 · Gateway / Pool',
      title: useRelayer ? gatewayHost : 'Direct Self-Pay',
      detail: 'Shared Pool #0 & Escrow PDA',
    },
    {
      tag: '4 · Solscan',
      title: 'Public Solana ledger',
      detail: useRelayer
        ? `${poolTotalNotes} notes · zero sender link`
        : `${poolTotalNotes} notes · wallet pays fees`,
    },
  ]

  return (
    <section className={styles.lensCard} data-lens={lens} aria-label="Privacy perspective switcher">
      <div className={styles.lensBarRow}>
        <div className={styles.lensBarLeft}>
          <span className={styles.lensPulseDot} aria-hidden="true" />
          <span className={styles.lensKicker}>Privacy lens</span>
          <span className={styles.lensHint}>{content.shortHint}</span>
        </div>

        <div className={styles.lensBarRight}>
          <div className={styles.lensTabs} role="tablist" aria-label="Switch visibility perspective">
            {(
              [
                ['owner', 'You (Owner)', Eye],
                ['counterparty', 'Counterparty', FileKey2],
                ['infra', 'Gateway / RPC', Server],
                ['chain', 'Solscan / Chain', EyeOff],
              ] as const
            ).map(([id, label, Icon]) => (
              <button
                key={id}
                type="button"
                role="tab"
                aria-selected={lens === id}
                className={styles.lensBtn}
                onClick={() => handleSelectLens(id)}
              >
                <Icon size={13} aria-hidden="true" /> {label}
              </button>
            ))}
          </div>
          <button
            type="button"
            className={styles.lensExpandBtn}
            aria-expanded={isExpanded}
            onClick={() => {
              if (lens === 'owner') {
                setOwnerExpanded((v) => !v)
              } else {
                onLensChange('owner')
                setOwnerExpanded(false)
              }
            }}
          >
            {isExpanded ? (
              <>
                Hide visual <ChevronUp size={13} aria-hidden="true" />
              </>
            ) : (
              <>
                See visual flow <ChevronDown size={13} aria-hidden="true" />
              </>
            )}
          </button>
        </div>
      </div>

      {isExpanded && (
        <div key={lens} className={styles.lensBody}>
          <div className={styles.lensSummaryRow}>
            <h3 className={styles.lensTitle}>{content.title}</h3>
            <span className={styles.lensKicker}>{content.kicker}</span>
          </div>
          <p className={styles.lensSummary}>{content.summary}</p>

          <div className={styles.pipeStage} aria-label="Animated privacy data flow">
            <div className={styles.pipeScanBeam} aria-hidden="true" />
            <div className={styles.pipeGrid}>
              {pipeNodes.map((node, idx) => (
                <div key={node.tag} style={{ display: 'contents' }}>
                  <div className={styles.pipeNode} data-active={content.activeNode === idx}>
                    <span className={styles.pipeNodeTag}>{node.tag}</span>
                    <span className={styles.pipeNodeTitle}>{node.title}</span>
                    <span className={styles.pipeNodeDetail}>{node.detail}</span>
                  </div>
                  {idx < pipeNodes.length - 1 && (
                    <div className={styles.pipeRail} aria-hidden="true">
                      <span className={styles.pipeRailLine} />
                      <span className={styles.pipePacket} data-delay={String(idx)} />
                    </div>
                  )}
                </div>
              ))}
            </div>

            <div className={styles.meterGrid}>
              {content.meters.map((m) => (
                <div key={m.label} className={styles.meterItem}>
                  <div className={styles.meterTop}>
                    <span>{m.label}</span>
                    <span className={styles.meterBadge} data-state={m.state}>
                      {m.badge}
                    </span>
                  </div>
                  <div className={styles.meterTrack}>
                    <div className={styles.meterFill} data-state={m.state} />
                  </div>
                </div>
              ))}
            </div>
          </div>

          <div className={styles.lensSplit}>
            <div className={styles.lensCol}>
              <span className={styles.lensColHead}>
                <Globe size={13} aria-hidden="true" /> {content.visibleTitle}
              </span>
              <ul className={styles.lensList}>
                {content.visible.map(([label, val]) => (
                  <li key={label}>
                    <span>{label}</span>
                    <span className={styles.lensVal}>{val}</span>
                  </li>
                ))}
              </ul>
            </div>
            <div className={`${styles.lensCol} ${styles.lensColHidden}`}>
              <span className={styles.lensColHead}>
                <Lock size={13} aria-hidden="true" /> {content.hiddenTitle}
              </span>
              <ul className={styles.lensList}>
                {content.hidden.map(([label, val]) => (
                  <li key={label}>
                    <span>{label}</span>
                    <span className={styles.lensBar}>{val}</span>
                  </li>
                ))}
              </ul>
            </div>
          </div>

          <div className={styles.lensLinks}>
            <a
              href={solscanAddress(AUDREN.pool0Pda, cluster)}
              target="_blank"
              rel="noreferrer"
              className={styles.lensExtLink}
            >
              Inspect Pool #0 on Solscan <ArrowUpRight size={12} />
            </a>
            <a
              href={`${solscanAddress(AUDREN.vaultAuthPda, cluster)}#portfolio`}
              target="_blank"
              rel="noreferrer"
              className={styles.lensExtLink}
            >
              Inspect Vault Custody <ArrowUpRight size={12} />
            </a>
            {lastReceipt && (
              <a
                href={solscanTx(lastReceipt.signature, lastReceipt.cluster)}
                target="_blank"
                rel="noreferrer"
                className={styles.lensExtLink}
              >
                Inspect latest tx ({shortHash(lastReceipt.signature, 6, 4)}) <ArrowUpRight size={12} />
              </a>
            )}
          </div>
        </div>
      )}
    </section>
  )
}

interface LiveReceiptStoryboardProps {
  receipt: StoryboardReceipt
  onOpenReceiptsTab: () => void
  onSwitchToChainLens: () => void
  onDismiss?: () => void
}

export function LiveReceiptStoryboard({
  receipt,
  onOpenReceiptsTab,
  onSwitchToChainLens,
  onDismiss,
}: LiveReceiptStoryboardProps) {
  const [copiedPeer, setCopiedPeer] = useState(false)
  const [replayEpoch, setReplayEpoch] = useState(0)
  const shortWallet = receipt.walletAddress ? shortHash(receipt.walletAddress, 5, 4) : 'your wallet'
  const receiptWalletLabel = receipt.walletLabel?.trim() || 'connected wallet'
  const txUrl = solscanTx(receipt.signature, receipt.cluster)

  const storyboard = (() => {
    if (receipt.category === 'deposit') {
      const isPending = Boolean(receipt.pending)
      return {
        nodes: [
          {
            step: '1 · Public entry',
            title: shortWallet,
            desc: isPending
              ? 'Submitted Deposit (0x12) into the shared Vault Authority ATA; awaiting confirmation.'
              : 'Signed Deposit (0x12) into the shared Vault Authority ATA.',
            tone: 'public' as const,
          },
          {
            step: '2 · Inline root',
            title: isPending ? 'Root update pending' : 'GlobalRootHistory',
            desc: isPending
              ? 'Bundle insertion into the unified H = 26 forest awaits Solana confirmation.'
              : 'Bundle appended to unified H = 26 forest with zero background cranks.',
            tone: 'normal' as const,
          },
          {
            step: '3 · Sealed note',
            title: receipt.isDynamicMemo
              ? receipt.isSelfDeposit === false
                ? 'Dynamic X-Wing memo'
                : 'Dynamic masked memo'
              : receipt.isSelfDeposit === false
                ? 'Hybrid PQ X-Wing memo'
                : '106 B PQ self-memo',
            desc: isPending
              ? receipt.isDynamicMemo
                ? receipt.isSelfDeposit === false
                  ? 'Dynamic on-chain amount stamping with 1-tx hybrid PQ X-Wing mask; note becomes spendable once Solana confirms this deposit.'
                  : 'Dynamic on-chain amount stamping with PQ symmetric nk mask; note becomes spendable once Solana confirms this deposit.'
                : receipt.isSelfDeposit === false
                  ? 'Encrypted with 1-tx hybrid PQ X-Wing + ChaCha20-Poly1305; note becomes spendable once Solana confirms this deposit.'
                  : 'Encrypted with PQ symmetric nk-keyed ChaCha20-Poly1305; note becomes spendable once Solana confirms this deposit.'
              : receipt.isDynamicMemo
                ? receipt.isSelfDeposit === false
                  ? 'Dynamic on-chain amount stamping with 1-tx hybrid PQ X-Wing (ML-KEM-768 + X25519) mask; only the recipient’s viewing key recovers it (and only their spending key can spend it).'
                  : 'Dynamic on-chain amount stamping with PQ symmetric nk mask; only your viewing key recovers it, ready to spend now.'
                : receipt.isSelfDeposit === false
                  ? 'Encrypted with 1-tx hybrid PQ X-Wing (ML-KEM-768 + X25519) + ChaCha20-Poly1305; only the recipient’s viewing key can decrypt it (and only their spending key can spend it).'
                  : 'Encrypted with PQ symmetric nk-keyed ChaCha20-Poly1305; only your viewing key decrypts it, ready to spend now.',
            tone: 'sealed' as const,
          },
        ],
        xray: [
          { field: 'Depositor & amount', value: isPending ? 'Pending confirmation' : 'Public on entry', kind: 'public' as const },
          { field: 'Shielded recipient', value: 'Encrypted 106 B memo', kind: 'hidden' as const },
          { field: 'Future spends', value: 'No direct cryptographic link', kind: 'hidden' as const },
        ],
        observerCheck: isPending
          ? 'Open Solscan to confirm whether this deposit landed before retrying. Once confirmed, your public deposit amount and wallet are visible while the shielded recipient key and future spends remain unlinked.'
          : 'Open Solscan: your public deposit amount and wallet are visible (normal for shielding). The shielded recipient key and future spends have no direct cryptographic link on-chain (avoid immediate exact-amount exits to reduce timing/amount correlation).',
      }
    }
    if (receipt.category === 'send' || receipt.category === 'merge') {
      const isPending = Boolean(receipt.pending)
      const isFailed = Boolean(receipt.failed)
      return {
        nodes: [
          {
            step: '1 · Local proof',
            title: '192 B BLS12-381 Groth16',
            desc: `Proved in browser Web Worker${receipt.proverMs ? ` (${receipt.proverMs} ms)` : ''}; keys never left RAM.`,
            tone: 'sealed' as const,
          },
          {
            step: '2 · Fee payer',
            title: receipt.relayed ? (receipt.gatewayHost ?? 'Audren Gateway') : shortWallet,
            desc: isFailed
              ? receipt.relayed
                ? `Gateway submitted this transaction, but it failed on Solana; ${shortWallet} remained absent.`
                : 'Submitted directly with your connected wallet as fee payer; the transaction failed on Solana.'
              : isPending
                ? receipt.relayed
                  ? `Gateway broadcast this transaction; ${shortWallet} is absent while awaiting confirmation.`
                  : 'Submitted directly with your connected wallet as fee payer; awaiting confirmation.'
                : receipt.relayed
                  ? `Gateway paid Solana fees & rent; ${shortWallet} is absent from this tx.`
                  : 'Submitted directly with your connected wallet as fee payer.',
            tone: receipt.relayed ? ('normal' as const) : ('public' as const),
          },
          {
            step: '3 · On-chain state',
            title: isFailed
              ? 'Failed on Solana'
              : isPending
                ? 'Settlement pending'
                : 'Nullifiers + sealed memos',
            desc: isFailed
              ? 'This transaction did not settle on Solana. Sync your vault and check Solscan before retrying.'
              : isPending
                ? 'Nullifiers and sealed memos will be recorded once Solana confirms; check Solscan before retrying.'
                : 'Spent marks recorded; token, amount, and stealth recipient stay hidden.',
            tone: isFailed ? ('public' as const) : ('sealed' as const),
          },
        ],
        xray: [
          {
            field: `Your ${receiptWalletLabel}`,
            value: receipt.relayed ? 'Absent on Solscan' : 'Fee payer (Direct)',
            kind: (receipt.relayed ? 'hidden' : 'public') as 'hidden' | 'public',
          },
          { field: 'Token & amount', value: 'Sealed inside 106 B memo', kind: 'hidden' as const },
          {
            field: 'Spent source note',
            value: isFailed
              ? 'Transaction failed (not settled)'
              : isPending
                ? 'Pending confirmation'
                : 'Unlinkable nullifier',
            kind: isFailed ? ('public' as const) : ('hidden' as const),
          },
        ],
        observerCheck: isFailed
          ? 'Open Solscan to inspect the failed transaction. No shielded state changed from this transaction; sync your vault before retrying.'
          : isPending
            ? 'Open Solscan to confirm settlement status before retrying. Once confirmed, token, amount, and stealth recipient stay hidden inside encrypted memos.'
            : receipt.relayed
              ? `Open Solscan and look for ${shortWallet}, the token, the amount, or the recipient: none of them appear. Only the Gateway fee payer, 192 B proof, nullifiers, and 106 B ciphertexts are on-chain.`
              : 'Open Solscan: token, amount, and stealth recipient are hidden inside encrypted memos, while your wallet appears as fee payer because Direct Self-Pay was selected.',
      }
    }
    if (receipt.category === 'swap' || receipt.category === 'defi') {
      const isPending = Boolean(receipt.pending)
      return {
        nodes: [
          {
            step: '1 · Shielded input',
            title: receipt.relayed ? 'Zero-signer Groth16' : 'Direct Groth16 proof',
            desc: `Proved note ownership locally${receipt.proverMs ? ` (${receipt.proverMs} ms)` : ''}${receipt.relayed ? ' without exposing your wallet.' : '; submitted via Direct Self-Pay.'}`,
            tone: 'sealed' as const,
          },
          {
            step: '2 · Public CPI leg',
            title:
              receipt.escrowShard !== undefined
                ? `Escrow Shard #${receipt.escrowShard}`
                : 'Shared Escrow PDA',
            desc: isPending
              ? `${receipt.venueLabel ?? 'External DeFi'} CPI through a shared pool escrow PDA awaits Solana confirmation.`
              : `${receipt.venueLabel ?? 'External DeFi'} ran atomically through a shared pool escrow PDA.`,
            tone: 'public' as const,
          },
          {
            step: '3 · Private output',
            title: isPending ? 'Reshield pending' : 'Reshielded note',
            desc: isPending
              ? 'Measured net output will be reshielded into an XOR-masked AUDQDYN1 note upon confirmation.'
              : 'Exact measured net output reshielded into an XOR-masked AUDQDYN1 note.',
            tone: 'sealed' as const,
          },
        ],
        xray: [
          { field: `Your ${receiptWalletLabel}`, value: receipt.relayed ? 'Absent on Solscan' : 'Fee payer (Direct)', kind: (receipt.relayed ? 'hidden' : 'public') as 'hidden' | 'public' },
          { field: 'DeFi / DEX CPI leg', value: isPending ? 'Pending confirmation' : `Public via Escrow #${receipt.escrowShard ?? 0}`, kind: 'public' as const },
          { field: 'New output owner', value: 'Sealed AUDQDYN1 note', kind: 'hidden' as const },
        ],
        observerCheck: isPending
          ? 'Open Solscan to confirm settlement status before retrying. Once confirmed, observers see only the shared Audren escrow PDA interacting with the DeFi protocol while input and output ownership stay hidden.'
          : receipt.relayed
            ? `Open Solscan: observers see the shared Audren escrow PDA interacting with the DeFi protocol (public trade/yield leg), never your ${receiptWalletLabel} or who owns the newly shielded output note.`
            : `Open Solscan: observers see the shared Audren escrow PDA interacting with the DeFi protocol and your ${receiptWalletLabel} paying transaction fees (Direct Self-Pay), while the spent input note and newly shielded output owner remain hidden.`,
      }
    }
    const isSelfWithdraw = Boolean(
      receipt.withdrawRecipient &&
        receipt.walletAddress &&
        receipt.withdrawRecipient === receipt.walletAddress,
    )
    const isPending = Boolean(receipt.pending)
    const isFailed = Boolean(receipt.failed)
    return {
      nodes: [
        {
          step: '1 · Hidden input',
          title: '192 B Groth16 proof',
          desc: isFailed
            ? `Zero-knowledge spend proof was submitted${receipt.proverMs ? ` (${receipt.proverMs} ms)` : ''}, but the transaction failed on Solana.`
            : isPending
              ? `Submitted a zero-knowledge spend proof${receipt.proverMs ? ` (${receipt.proverMs} ms)` : ''}; awaiting confirmation on Solana.`
              : `Spent a shielded note without linking back to its original deposit${receipt.proverMs ? ` (${receipt.proverMs} ms)` : ''}.`,
          tone: 'sealed' as const,
        },
        {
          step: '2 · Vault payout',
          title: receipt.relayed ? (receipt.gatewayHost ?? 'Audren Gateway') : shortWallet,
          desc: isFailed
            ? receipt.relayed
              ? 'Gateway broadcast the exit transaction, but it failed on Solana before Shared Vault Authority released funds.'
              : `Your ${receiptWalletLabel} broadcast the exit transaction directly, but it failed on Solana before funds were released.`
            : isPending
              ? receipt.relayed
                ? 'Gateway broadcast the exit transaction; waiting for on-chain settlement from Shared Vault Authority.'
                : `Your ${receiptWalletLabel} broadcast the exit transaction directly; waiting for on-chain settlement.`
              : receipt.relayed
                ? 'Gateway paid transaction fees while Shared Vault Authority released exact funds (or atomic WSOL unwrap PDA).'
                : `Your ${receiptWalletLabel} paid Solana fees directly while Shared Vault Authority released exact funds (or atomic WSOL unwrap PDA).`,
          tone: receipt.relayed ? ('normal' as const) : ('public' as const),
        },
        {
          step: '3 · Public exit',
          title: isFailed
            ? 'Failed on Solana'
            : isPending
              ? 'Settlement pending'
              : 'Destination funded',
          desc: isFailed
            ? 'No funds were released by this transaction. Sync your vault and inspect Solscan before retrying.'
            : isPending
              ? 'Destination balance will update once Solana confirms this transaction; verify on Solscan before retrying.'
              : isSelfWithdraw
                ? `Recipient matches your connected ${receiptWalletLabel}, so this exit is visibly linked to that public address.`
                : 'Recipient address, token, and amount are public on Solana as expected on exit.',
          tone: 'public' as const,
        },
      ],
      xray: [
        { field: 'Prior funding deposit', value: 'Unlinkable nullifier', kind: 'hidden' as const },
        ...(receipt.relayed
          ? isSelfWithdraw
            ? [
                {
                  field: `Your ${receiptWalletLabel}`,
                  value: 'Public exit destination',
                  kind: 'public' as const,
                },
              ]
            : []
          : [
              {
                field: `Your ${receiptWalletLabel}`,
                value: isSelfWithdraw ? 'Fee payer & exit destination' : 'Fee payer (Direct)',
                kind: 'public' as const,
              },
            ]),
        {
          field: 'Vault payout & exit',
          value: isFailed
            ? 'Failed on Solana'
            : isPending
              ? 'Pending confirmation'
              : 'Public on Solscan',
          kind: 'public' as const,
        },
        { field: 'Change note (if any)', value: 'Encrypted 106 B memo', kind: 'hidden' as const },
      ],
      observerCheck: isFailed
        ? 'Open Solscan to inspect the failed withdrawal transaction. No vault payout settled from this transaction; sync your vault before retrying.'
        : isPending
          ? `Open Solscan to confirm settlement status before retrying. Once confirmed, observers see the shared Audren vault paying the public destination${isSelfWithdraw ? ` (your connected ${receiptWalletLabel})` : ''}, without revealing which prior deposit funded the spent note.`
          : isSelfWithdraw
            ? `Open Solscan: because you withdrew to your own connected ${receiptWalletLabel}, observers see the shared Audren vault paying that wallet directly, while the prior shielded funding deposit remains unlinkable.`
            : receipt.relayed
              ? `Open Solscan: you see the shared Audren vault paying the exit destination and the gateway paying Solana fees and rent, with zero on-chain link to your ${receiptWalletLabel} or which prior deposit funded the spent note.`
              : `Open Solscan: you see the shared Audren vault paying the exit destination and your ${receiptWalletLabel} paying Solana fees and rent (Direct Self-Pay), with zero on-chain link showing which prior deposit funded the spent note.`,
    }
  })()

  const handleCopyWalkthrough = () => {
    const shareText = [
      `Audren ${receipt.cluster === 'mainnet' ? 'Mainnet' : 'Devnet'} · ${receipt.kind}`,
      `What happened: ${receipt.summary}`,
      `Verify on Solscan: ${txUrl}`,
      `What to check: ${storyboard.observerCheck}`,
    ].join('\n')
    navigator.clipboard?.writeText(shareText).catch(() => {})
    setCopiedPeer(true)
    setTimeout(() => setCopiedPeer(false), 1800)
  }

  return (
    <div key={`${receipt.signature}-${replayEpoch}`} className={styles.storyCard}>
      <div className={styles.storyHead}>
        <div className={styles.storyTitleWrap}>
          <span className={styles.storyKicker}>
            {receipt.failed
              ? 'Failed on Solana'
              : receipt.pending
                ? 'Pending confirmation'
                : 'Confirmed on Solana'}{' '}
            ·{' '}
            {receipt.relayed ? 'Zero-signer relayed' : 'Direct self-pay'}
            {receipt.proverMs !== undefined ? ` · ${receipt.proverMs} ms local proof` : ''}
          </span>
          <h4 className={styles.storyTitle}>{receipt.kind}</h4>
        </div>
        <div className={styles.storyHeadRight}>
          <a href={txUrl} target="_blank" rel="noreferrer" className="lv-ledger-ext mono">
            Verify on Solscan ({shortHash(receipt.signature, 6, 4)}) <ArrowUpRight size={12} />
          </a>
          {onDismiss && (
            <button type="button" className="lv-mini-btn" aria-label="Dismiss receipt" onClick={onDismiss}>
              <X size={12} />
            </button>
          )}
        </div>
      </div>

      <div className={styles.storyProgressTrack} aria-hidden="true">
        <div className={styles.storyProgressFill} />
      </div>

      <div className={styles.storyFlow}>
        {storyboard.nodes.map((node, idx) => (
          <div key={node.step} className={styles.storyNode} data-tone={node.tone} data-step={String(idx)}>
            <span className={styles.storyNodeStep}>{node.step}</span>
            <span className={styles.storyNodeTitle}>{node.title}</span>
            <span className={styles.storyNodeDesc}>{node.desc}</span>
          </div>
        ))}
      </div>

      <div className={styles.storyCompare}>
        <div className={styles.storyPane}>
          <span className={styles.storyPaneHead}>What you did</span>
          <p>{receipt.summary}</p>
        </div>
        <div className={`${styles.storyPane} ${styles.storyPaneObserver}`}>
          <span className={styles.storyPaneHead}>What a friend sees on Solscan</span>
          <p>{storyboard.observerCheck}</p>
          <div className={styles.xrayRows}>
            {storyboard.xray.map((row) => (
              <div key={row.field} className={styles.xrayRow}>
                <span>{row.field}</span>
                <span className={styles.xrayChip} data-kind={row.kind}>
                  {row.value}
                </span>
              </div>
            ))}
          </div>
        </div>
      </div>

      <div className={styles.storyActions}>
        <button type="button" className="lv-mini-btn" onClick={() => setReplayEpoch((n) => n + 1)}>
          <RotateCcw size={12} /> Replay flow
        </button>
        <button type="button" className="lv-mini-btn" onClick={handleCopyWalkthrough}>
          {copiedPeer ? <Check size={12} /> : <Copy size={12} />}
          {copiedPeer ? 'Walkthrough copied' : 'Copy peer walkthrough'}
        </button>
        <button type="button" className="lv-mini-btn" onClick={onSwitchToChainLens}>
          <EyeOff size={12} /> View as Solscan observer
        </button>
        <button type="button" className="lv-mini-btn" onClick={onOpenReceiptsTab}>
          <ShieldCheck size={12} /> Verify Mode 1 receipt
        </button>
      </div>
    </div>
  )
}
