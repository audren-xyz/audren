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
      shortHint: "Your browser syncs Solana automatically and decrypts only your notes.",
      title: "Your private view",
      summary:
        "Everything happens locally in your browser: 24-bit view tags filter compact Solana pages in milliseconds, and zero-setup post-quantum proofs run offline without sharing your spending key.",
      visibleTitle: "Visible only to you",
      visible: [
        ["Unspent shielded notes", String(shieldedNoteCount)],
        ["Shareable address", shortHash(compactAddress, 10, 6)],
        ["Everyday Card", "1,024 one-time hash spends (~$0.001)"],
      ],
      hiddenTitle: "Never leaves your device",
      hidden: [
        ["32-byte recovery seed", "Derives Vault, Contacts & Cards"],
        ["Spending key", "Used strictly for local WASM proofs"],
        ["Plaintext balances", "Computed from decrypted notes"],
      ],
    },
    counterparty: {
      shortHint: "Choose whether to share a single receipt, a scoped permission, or a viewing key.",
      title: "What a recipient or verifier learns",
      summary:
        "Audren separates Vault, Spending Cards, and Proof Permissions so you never have to hand out a permanent viewing key just to prove funds for five minutes.",
      visibleTitle: "Only what you authorize",
      visible: [
        ["Proof Permission", "Minimum balance, recipient, purpose & expiry"],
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
        "Your wallet reads Solana pages directly via RPC. You can pay Solana fees directly from your own wallet, use any community gateway, or self-host your own zero-database gateway.",
      visibleTitle: "Visible to RPC or optional gateway",
      visible: [
        ["Pool sync", "Public page reads (no secret keys sent)"],
        ["Transaction route", feePayerLabel],
        ["External DeFi swap", "Router, token pair, and trade size"],
      ],
      hiddenTitle: "Excluded from every request",
      hidden: [
        ["Pool sync", "Your seed, viewing key, and which notes are yours"],
        ["Private send", "Recipient address, token, and amount"],
        ["Gateway custody", "Zero—proofs cryptographically bind outputs"],
      ],
    },
    chain: {
      shortHint: "The public ledger sees commitments, spent marks, and public entries or exits.",
      title: "What appears on Solana",
      summary:
        "Private vault transfers publish a post-quantum proof, spent marks in the Depth-30 nullifier tree, and 13-byte encrypted memos. Deposits, withdrawals, card checkouts, and timing remain public.",
      visibleTitle: "Public on Solscan",
      visible: [
        ["Pool #0", poolBundleCount ? `${poolBundleCount} sealed bundles` : "Syncing live…"],
        ["Fee payer", submissionMode === "direct" ? "Connected wallet" : "Optional gateway"],
        ["Deposit, exit or card tap", "Public account, token, amount & timing"],
      ],
      hiddenTitle: "Hidden in a private vault send",
      hidden: [
        ["Source note", "SmallWood+GKR proof hides which note was spent"],
        ["Recipient", "Audren address never written on-chain"],
        ["Payment details", "Encrypted asset, amount & 13 B memo"],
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
