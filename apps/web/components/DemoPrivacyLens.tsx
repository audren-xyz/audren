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
import { AUDREN, shortHash } from "@/lib/protocol";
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

function solscanAccount(addr: string, cluster: "mainnet-beta" | "devnet"): string {
  return cluster === "devnet"
    ? `https://solscan.io/account/${addr}?cluster=devnet`
    : `https://solscan.io/account/${addr}`;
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
        "Everything cryptographic runs locally on your device: 24-bit view tags filter 99.999994% of strangers’ memos before decryption, and zero-setup SmallWood+GKR proofs run offline without sharing your spending key.",
      visibleTitle: "Visible only to you",
      visible: [
        ["Unspent shielded notes", String(shieldedNoteCount)],
        ["Shareable address", shortHash(compactAddress, 10, 6)],
        ["Everyday Card", "1,024 one-time hash taps (1 TX, public checkout)"],
      ],
      hiddenTitle: "Never leaves your device",
      hidden: [
        ["32-byte recovery seed", "Restores balances; backup preserves outgoing channels"],
        ["Spending key", "Used strictly for local WASM proofs"],
        ["Plaintext balances", "Computed from decrypted notes"],
      ],
    },
    counterparty: {
      shortHint: "Choose whether to share a single receipt, a scoped permission, or a viewing key.",
      title: "What a recipient or verifier learns",
      summary:
        "Audren separates Vault, Spending Cards, and Proof Permissions so you never have to hand out a permanent viewing key just to prove funds for five minutes. Verifiers check proofs directly against Solana MaspPool, ImtShard, and SysvarClock (no Gateway required).",
      visibleTitle: "Only what you authorize",
      visible: [
        ["Proof Permission", "Minimum balance, recipient, purpose, expiry & live/historical root"],
        ["Payment receipt (Mode 1)", "One specific note’s token and amount"],
        ["Viewing key (Mode 2)", "Full incoming history (zero spend rights)"],
      ],
      hiddenTitle: "Stays sealed",
      hidden: [
        ["Proof Permission", "Exact balance, wallet address & spending key"],
        ["Payment receipt", "All other notes and balances"],
        ["Viewing key", "Spending authority and Spending Card keys"],
      ],
    },
    infra: {
      shortHint: "Audren is a neutral protocol—gateways and SDKs are always optional.",
      title: "What external services observe",
      summary:
        "The protocol reads compact Solana pages directly via any Solana RPC (this hosted web app proxies RPC through audren.xyz by default; the SDK/CLI or self-hosted app can point directly at your own RPC). Whichever RPC or Gateway you use observes your IP address, requested pages, and timing.",
      visibleTitle: "Visible to RPC or optional gateway",
      visible: [
        ["Pool sync", "Public page reads, IP address & timing (no secret keys sent)"],
        ["Transaction route", feePayerLabel],
        ["External DeFi swap", "One-time escrow PDA, router, token pair, and trade size"],
      ],
      hiddenTitle: "Excluded from every request",
      hidden: [
        ["Pool sync", "Your seed, viewing key, and which notes are yours"],
        ["Private send", "Recipient address and payment amount (fee mint public if token fee > 0)"],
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
        ["Fee payer & fee leg", submissionMode === "direct" ? "Connected wallet publicly funds a temporary signer (browser) or pays directly (CLI/SDK); no token fee leg" : "Gateway fee payer + fee mint/amount/ATA when fee > 0"],
        ["Deposit, exit, Card or DeFi", "Public account/escrow, token, amount & timing"],
      ],
      hiddenTitle: "Hidden in a private vault send",
      hidden: [
        ["Source note", "SmallWood+GKR proof hides which note was spent"],
        ["Recipient", "Audren address never written on-chain"],
        ["Payment amount & memo", "Encrypted amount & 44 B memo (subject to timing side channels)"],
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
            <a href={solscanAccount(poolPda, cluster)} target="_blank" rel="noreferrer" className={styles.lensExtLink}>
              Inspect Pool #0 on Solscan <ArrowUpRight size={12} />
            </a>
            <a
              href={solscanAccount(vaultAuthPda, cluster)}
              target="_blank"
              rel="noreferrer"
              className={styles.lensExtLink}
            >
              Inspect Vault Custody <ArrowUpRight size={12} />
            </a>
            <a
              href={solscanAccount(AUDREN.programId, cluster)}
              target="_blank"
              rel="noreferrer"
              className={styles.lensExtLink}
            >
              Program {shortHash(AUDREN.programId, 6, 5)} <ArrowUpRight size={12} />
            </a>
          </div>
        </div>
      )}
    </section>
  );
}
