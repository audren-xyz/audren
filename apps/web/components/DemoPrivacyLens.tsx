"use client";

import { useState } from "react";
import {
  ArrowUpRight,
  ChevronDown,
  ChevronUp,
  Eye,
  EyeOff,
  FileKey2,
  Globe,
  Lock,
  Server,
} from "lucide-react";
import { CopyableId } from "@/components/CopyableId";
import { AUDREN, shortHash, solscanAccountHref } from "@/lib/protocol";
import styles from "@/components/DemoPrivacyLens.module.css";

export type PerspectiveLens = "owner" | "counterparty" | "infra" | "chain";

interface DemoPrivacyLensProps {
  lens: PerspectiveLens;
  onLensChange: (next: PerspectiveLens) => void;
  cluster: "mainnet-beta" | "devnet";
  compactAddress: string;
  poolPda: string;
  vaultAuthPda: string;
  gatewayHost: string;
  submissionMode: "gateway" | "custom" | "direct";
  shieldedNoteCount: number;
  poolBundleCount?: string;
}

export function DemoPrivacyLens({
  lens,
  onLensChange,
  cluster,
  compactAddress,
  poolPda,
  vaultAuthPda,
  gatewayHost,
  submissionMode,
  shieldedNoteCount,
  poolBundleCount,
}: DemoPrivacyLensProps) {
  const [ownerExpanded, setOwnerExpanded] = useState(false);
  const isExpanded = lens !== "owner" || ownerExpanded;

  const feePayerLabel =
    submissionMode === "direct"
      ? "Your wallet pays fees directly (no gateway)"
      : `Relayed via ${gatewayHost} (optional)`;

  const content = {
    owner: {
      shortHint: "Your browser syncs Solana pages directly and decrypts only your notes locally.",
      title: "Your private view",
      summary:
        "Everything runs locally on your device: compact view tags skip unrelated memos before decryption, and private proofs are generated offline without your spending key ever leaving your browser.",
      visibleTitle: "Visible only to you",
      visible: [
        ["Unspent shielded notes", String(shieldedNoteCount)],
        ["Shareable address", compactAddress ? shortHash(compactAddress, 10, 6) : "Shown once your seed is saved"],
        ["Everyday Card", "1,024 one-time taps (single tx, public checkout)"],
      ],
      hiddenTitle: "Never leaves your device",
      hidden: [
        ["32-byte recovery seed", "Restores your balance; a backup file also keeps contacts and links"],
        ["Spending key", "Used strictly for local WASM proofs"],
        ["Plaintext balances", "Computed from decrypted notes"],
      ],
    },
    counterparty: {
      shortHint: "Share one transaction (audtx1…), an Audit Bundle, a balance proof, or optional watch-only keys.",
      title: "What an auditor, recipient, or verifier learns",
      summary:
        "Start with least privilege: share a single-transaction view key (audtx1…) or chosen Audit Bundle so an auditor sees those payments and which vault they paid, not your balance or private payments—verified directly against Solana via direct RPC reads (no full-pool sync and no Gateway; your RPC sees only the queried LeafPage, mint metadata, and optional StealthDir address if checking a Solana recipient). Share a watch-only key (audivk1… / audfvk1…) only when somebody must follow the vault for good: it shows past and future payments and cannot be taken back.",
      visibleTitle: "Only what you authorize",
      visible: [
        ["TX view key (audtx1…)", "Exact token, amount & on-chain match for one payment, and the vault it paid"],
        ["Audit bundle", "Chosen subset of verified payments & per-asset totals"],
        ["Proof Permission", "Minimum balance, recipient, purpose, expiry & live/historical root"],
        ["Watch-only keys", "Incoming-only (audivk1…) or Vault history (audfvk1…); swap outputs, refunds and Token-2022 deposits are hints, not in the balance"],
      ],
      hiddenTitle: "Stays sealed",
      hidden: [
        ["TX view key / Bundle", "Every other transaction, your Vault balance & when funds move next"],
        ["Proof Permission", "Exact balance, wallet address & spending key"],
        ["Watch-only keys", "Spending authority and Spending Card keys (zero spend rights)"],
      ],
    },
    infra: {
      shortHint: "Audren is a neutral protocol—gateways and SDKs are always optional.",
      title: "What external services observe",
      summary:
        "The protocol reads compact Solana pages directly via any Solana RPC (this hosted web app proxies RPC through audren.xyz by default; the SDK or a self-hosted app can point directly at your own RPC). Whichever RPC or Gateway you use observes your IP address, requested pages, and timing. When a gateway route is selected, the fee shown under a form comes from a quote request to that gateway. The wallet sends it only once the form holds a complete payment and has stopped changing; it tells the gateway the token, the kind of payment (private send, Card payment or withdrawal), whether one or two notes will be spent, how many of them are the first in their part of the pool's list of spent notes (which decides the fee), whether it is your first payment to that recipient, and whether the destination's token account exists. It does not include the amount, the recipient or which notes are yours.",
      visibleTitle: "Visible to RPC or optional gateway",
      visible: [
        ["Pool sync", "Public page reads, IP address & timing (no secret keys sent)"],
        ["Transaction route", feePayerLabel],
        ["Recipient lookup", "Paying an aud1… or Solana address looks it up on the RPC, which shows the recipient to it"],
        ["Card tab", "Opening it reads your Card’s own address"],
        ["External DeFi swap", "One-time escrow PDA, router, token pair, and trade size"],
      ],
      hiddenTitle: "Not included in requests",
      hidden: [
        ["Pool sync", "Your seed, viewing key, and which notes are yours"],
        ["Private send", "Payment amount, and the recipient if you use a full audpq1… address (fee mint public if token fee > 0)"],
        ["Gateway custody", "Zero—proofs cryptographically bind outputs & fees"],
      ],
    },
    chain: {
      shortHint: "On-chain visibility differs across Direct, Token-Fee Gateway, Sponsored, Card, Exit, and DeFi.",
      title: "What appears on Solana",
      summary:
        "Private sends always hide sender note, recipient, and transfer amount. When a Gateway charges an on-chain token relay fee, that fee token mint, exact fee amount, and Gateway fee account ARE public on Solana (sponsored 0-fee or Direct Self-Pay SOL transactions emit no token fee transfer). Deposits, exits, Card taps, DeFi trade sizes, and timing are public.",
      visibleTitle: "Public on Solscan",
      visible: [
        ["Pool #0", poolBundleCount ? `${poolBundleCount} shielded notes` : "Syncing live…"],
        ["Fee payer & fee leg", submissionMode === "direct" ? "Connected wallet publicly funds a temporary signer (browser) or pays directly (SDK); no token fee leg" : "Gateway fee payer + fee mint/amount/ATA when fee > 0"],
        ["Deposit, exit, Card or DeFi", "Public account/escrow, token, amount & timing"],
        ["Card reclaim destination", "Stored in plain form; links the Card to your connected wallet"],
      ],
      hiddenTitle: "Hidden in a private vault send",
      hidden: [
        ["Source note", "Zero-knowledge proof hides which note was spent"],
        ["Recipient", "Audren address never written on-chain"],
        ["Payment amount & memo", "Encrypted amount & 55 B memo (subject to timing side channels)"],
      ],
    },
  }[lens];

  return (
    <section className={styles.lensCard} data-lens={lens} aria-label="Privacy perspective switcher">
      <div className={styles.lensBarRow}>
        <div className={styles.lensBarLeft}>
          <span className={styles.lensKicker}>Privacy lens</span>
          <span className={styles.lensHint}>{content.shortHint}</span>
        </div>

        <div className={styles.lensBarRight}>
          <div className={styles.lensTabs} role="group" aria-label="Switch visibility perspective">
            {(
              [
                ["owner", "You", Eye],
                ["counterparty", "Recipient", FileKey2],
                ["infra", "Services", Server],
                ["chain", "Solana", EyeOff],
              ] as const
            ).map(([id, label, Icon]) => (
              <button
                key={id}
                type="button"
                aria-pressed={lens === id}
                className={styles.lensBtn}
                onClick={() => {
                  onLensChange(id);
                  setOwnerExpanded(id === "owner");
                }}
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
              if (lens === "owner") {
                setOwnerExpanded((v) => !v);
              } else {
                onLensChange("owner");
                setOwnerExpanded(false);
              }
            }}
          >
            {isExpanded ? (
              <>
                {lens === "owner" ? "Hide details" : "Back to my view"} <ChevronUp size={13} aria-hidden="true" />
              </>
            ) : (
              <>
                Show details <ChevronDown size={13} aria-hidden="true" />
              </>
            )}
          </button>
        </div>
      </div>

      {isExpanded && (
        <div key={lens} className={styles.lensBody}>
          <h3 className={styles.lensTitle}>{content.title}</h3>
          <p className={styles.lensSummary}>{content.summary}</p>

          <div className={styles.lensSplit}>
            <div className={styles.lensCol}>
              <span className={styles.lensColHead}>
                <Globe size={13} aria-hidden="true" /> {content.visibleTitle}
              </span>
              <ul className={styles.lensList}>
                {content.visible.map(([label, val]) => (
                  <li key={label}>
                    <span>{label}</span>
                    {label === "Shareable address" && compactAddress ? (
                      <CopyableId
                        value={compactAddress}
                        display={val}
                        copyLabel="Copy shareable Audren address"
                        className={styles.lensVal}
                      />
                    ) : (
                      <span className={styles.lensVal}>{val}</span>
                    )}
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
            <a href={solscanAccountHref(poolPda, cluster)} target="_blank" rel="noreferrer" className={styles.lensExtLink}>
              Inspect Pool #0 on Solscan <ArrowUpRight size={12} />
            </a>
            <a
              href={solscanAccountHref(vaultAuthPda, cluster)}
              target="_blank"
              rel="noreferrer"
              className={styles.lensExtLink}
            >
              Inspect Vault Custody <ArrowUpRight size={12} />
            </a>
            <CopyableId
              prefix="Program"
              value={AUDREN.programId}
              display={shortHash(AUDREN.programId, 6, 5)}
              href={solscanAccountHref(AUDREN.programId, cluster)}
              copyLabel="Copy Audren Program ID"
              className={styles.lensExtLink}
            />
          </div>
        </div>
      )}
    </section>
  );
}
