"use client";

import { useState } from "react";
import Link from "next/link";
import { ArrowLeft, ArrowUpRight, Check, Copy } from "lucide-react";
import { SiteHeader } from "@/components/SiteHeader";
import { SiteFooter } from "@/components/SiteFooter";
import { AUDREN } from "@/lib/protocol";
import s from "./SubpageShell.module.css";

export function GatewaysExperience() {
  const [cluster, setCluster] = useState<"mainnet-beta" | "devnet">("mainnet-beta");
  const [rpcUrl, setRpcUrl] = useState("https://api.mainnet-beta.solana.com");
  const [feePayer, setFeePayer] = useState("11111111111111111111111111111111");
  const [feeAtaWsol, setFeeAtaWsol] = useState("<YOUR_WSOL_FEE_ATA>");
  const [feeAtaUsdc, setFeeAtaUsdc] = useState("<YOUR_USDC_FEE_ATA>");
  const [corsOrigins, setCorsOrigins] = useState("*");
  const [poolBuffers, setPoolBuffers] = useState(4);
  const [customBuffers, setCustomBuffers] = useState("");
  const [copied, setCopied] = useState(false);

  const bufferList = customBuffers
    .split(",")
    .map((x) => x.trim())
    .filter(Boolean);
  const effectiveBuffers =
    bufferList.length > 0
      ? bufferList.join(",")
      : Array.from({ length: poolBuffers }, (_, i) => `<POOLED_BUFFER_${i + 1}_PUBKEY>`).join(",");
  const clusterFlag = cluster === "devnet" ? "devnet" : "mainnet";

  const wranglerConfig = `{
  "$schema": "node_modules/wrangler/config-schema.json",
  "name": "my-audren-gateway",
  "main": "src/index.ts",
  "compatibility_date": "2026-11-01",
  "minify": true,
  "workers_dev": true,
  "triggers": { "crons": ["*/2 * * * *"] },
  "vars": {
    "CLUSTER": "${cluster}",
    "SOLANA_RPC_URL": "${rpcUrl}",
    "PROGRAM_ID": "${AUDREN.programId}",
    "FEE_PAYER": "${feePayer}",
    "FEE_ATA_WSOL": "${feeAtaWsol}",
    "FEE_ATA_USDC": "${feeAtaUsdc}",
    "POOLED_BUFFERS": "${effectiveBuffers}",
    "SOL_PRICE_USD": "180",
    "CORS_ORIGINS": "${corsOrigins}"
  }
}
// 1. Pre-create ${poolBuffers} pooled 36,048 B ProofBuffers owned by your relayer keypair:
//    node scripts/bootstrap-cluster.mjs --cluster ${clusterFlag} --buffers ${poolBuffers}
// 2. Paste the printed POOLED_BUFFERS pubkeys into POOLED_BUFFERS above (required for /v1/relay/vault).
// 3. Attach your hot operator signer + private RPC as Wrangler secrets (never commit them):
//    npx wrangler secret put RELAYER_SECRET_KEY
//    npx wrangler secret put SOLANA_RPC_URL
// 4. Deploy & verify live conformance:
//    npx wrangler deploy --config wrangler.prod.jsonc && npx @audren-xyz/gateway-conformance https://<your-gateway>`;

  async function copyConfig() {
    try {
      await navigator.clipboard.writeText(wranglerConfig);
      setCopied(true);
      setTimeout(() => setCopied(false), 1800);
    } catch {
      // clipboard unavailable in restricted context
    }
  }

  return (
    <div className={`page-shell ${s.page}`}>
      <SiteHeader current="gateways" />
      <main>
        <section className={s.hero}>
          <div className="container">
            <div className={s.heroSingle}>
              <Link href="/" className={s.backLink}>
                <ArrowLeft size={14} aria-hidden="true" /> Overview
              </Link>
              <h1>Gateways are 100% optional—and anyone can run one with zero database.</h1>
              <p className={s.heroLead}>
                Users and developers can always talk directly to Solana without any gateway. When you want sponsored
                fees or clean 0-SOL exits, anyone can deploy an independent, non-custodial Gateway on Cloudflare Workers
                or Node 22+—reading directly from ordinary Solana RPC with zero user keys or custody risk.
              </p>
            </div>
            <div className={s.heroMetaStrip}>
              <div className={s.heroMetaCell}>
                <span>API Contract</span>
                <code>{AUDREN.gatewayApiVersion}</code>
              </div>
              <div className={s.heroMetaCell}>
                <span>External Database</span>
                <span>None (ordinary Solana RPC)</span>
              </div>
              <div className={s.heroMetaCell}>
                <span>Worker Bundle</span>
                <span>74.87 KiB raw · ~27.5 KiB gzipped</span>
              </div>
              <div className={s.heroMetaCell}>
                <span>Custody Risk</span>
                <span>Zero (proofs bind outputs)</span>
              </div>
            </div>
          </div>
        </section>

        <section className={s.section} id="cloudflare">
          <div className="container">
            <div className={s.sectionIntro}>
              <h2>Configure your Cloudflare Workers Gateway.</h2>
              <p>
                Customize your cluster, RPC endpoint, fee-payer address, and pooled proof buffer count to generate a
                ready-to-deploy <code>wrangler.prod.jsonc</code>.
              </p>
            </div>

            <div className={s.ledger2}>
              <div className={s.ledgerCell}>
                <span className={s.cellIndex}>Policy Inputs</span>
                <h3>Gateway settings</h3>
                <div style={{ display: "flex", flexDirection: "column", gap: 16, marginTop: 8 }}>
                  <label style={{ display: "flex", flexDirection: "column", gap: 6, fontSize: 14 }}>
                    <span className={s.compareLabel}>Solana Cluster</span>
                    <div style={{ display: "flex", gap: 8 }}>
                      {(["mainnet-beta", "devnet"] as const).map((c) => (
                        <button
                          key={c}
                          type="button"
                          className={cluster === c ? "btn-ink" : "btn-secondary"}
                          onClick={() => {
                            setCluster(c);
                            setRpcUrl(c === "devnet" ? "https://api.devnet.solana.com" : "https://api.mainnet-beta.solana.com");
                          }}
                        >
                          {c}
                        </button>
                      ))}
                    </div>
                  </label>

                  <label style={{ display: "flex", flexDirection: "column", gap: 6, fontSize: 14 }}>
                    <span className={s.compareLabel}>Solana HTTPS RPC URL</span>
                    <input
                      type="text"
                      value={rpcUrl}
                      onChange={(e) => setRpcUrl(e.target.value)}
                      style={{
                        padding: "10px 12px",
                        border: "1px solid var(--rule)",
                        borderRadius: 4,
                        background: "var(--paper)",
                        fontFamily: "var(--font-mono)",
                        fontSize: 13,
                      }}
                    />
                  </label>

                  <label style={{ display: "flex", flexDirection: "column", gap: 6, fontSize: 14 }}>
                    <span className={s.compareLabel}>Hot Fee-Payer Public Key</span>
                    <input
                      type="text"
                      value={feePayer}
                      onChange={(e) => setFeePayer(e.target.value)}
                      style={{
                        padding: "10px 12px",
                        border: "1px solid var(--rule)",
                        borderRadius: 4,
                        background: "var(--paper)",
                        fontFamily: "var(--font-mono)",
                        fontSize: 13,
                      }}
                    />
                  </label>

                  <label style={{ display: "flex", flexDirection: "column", gap: 6, fontSize: 14 }}>
                    <span className={s.compareLabel}>WSOL Fee Token Account (ATA)</span>
                    <input
                      type="text"
                      value={feeAtaWsol}
                      onChange={(e) => setFeeAtaWsol(e.target.value)}
                      style={{
                        padding: "10px 12px",
                        border: "1px solid var(--rule)",
                        borderRadius: 4,
                        background: "var(--paper)",
                        fontFamily: "var(--font-mono)",
                        fontSize: 13,
                      }}
                    />
                  </label>

                  <label style={{ display: "flex", flexDirection: "column", gap: 6, fontSize: 14 }}>
                    <span className={s.compareLabel}>USDC Fee Token Account (ATA)</span>
                    <input
                      type="text"
                      value={feeAtaUsdc}
                      onChange={(e) => setFeeAtaUsdc(e.target.value)}
                      style={{
                        padding: "10px 12px",
                        border: "1px solid var(--rule)",
                        borderRadius: 4,
                        background: "var(--paper)",
                        fontFamily: "var(--font-mono)",
                        fontSize: 13,
                      }}
                    />
                  </label>

                  <label style={{ display: "flex", flexDirection: "column", gap: 6, fontSize: 14 }}>
                    <span className={s.compareLabel}>Allowed CORS Origins</span>
                    <input
                      type="text"
                      value={corsOrigins}
                      onChange={(e) => setCorsOrigins(e.target.value)}
                      style={{
                        padding: "10px 12px",
                        border: "1px solid var(--rule)",
                        borderRadius: 4,
                        background: "var(--paper)",
                        fontFamily: "var(--font-mono)",
                        fontSize: 13,
                      }}
                    />
                  </label>

                  <label style={{ display: "flex", flexDirection: "column", gap: 6, fontSize: 14 }}>
                    <span className={s.compareLabel}>Pooled 36 KB Proof Buffers ({bufferList.length || poolBuffers} concurrent uploads)</span>
                    <input
                      type="range"
                      min={1}
                      max={16}
                      value={poolBuffers}
                      onChange={(e) => setPoolBuffers(Number(e.target.value))}
                    />
                    <input
                      type="text"
                      value={customBuffers}
                      onChange={(e) => setCustomBuffers(e.target.value)}
                      placeholder="Paste comma-separated ProofBuffer pubkeys from bootstrap-cluster.mjs"
                      style={{
                        padding: "10px 12px",
                        border: "1px solid var(--rule)",
                        borderRadius: 4,
                        background: "var(--paper)",
                        fontFamily: "var(--font-mono)",
                        fontSize: 12,
                      }}
                    />
                    <span style={{ fontSize: 13, color: "var(--ink-subtle)" }}>
                      Required for operator-signed Vault relaying. Refundable rent: ~{((bufferList.length || poolBuffers) * 0.0932).toFixed(4)} SOL ({bufferList.length || poolBuffers} × 36,048 B; reclaimed anytime via <code>CloseProofBuf</code>).
                    </span>
                  </label>
                </div>
              </div>

              <div className={s.ledgerCell}>
                <div className={s.codePanel}>
                  <div className={s.codeBar}>
                    <span>wrangler.prod.jsonc</span>
                    <button type="button" className={s.copyBtn} onClick={copyConfig}>
                      {copied ? <Check size={13} /> : <Copy size={13} />} {copied ? "Copied" : "Copy"}
                    </button>
                  </div>
                  <pre className={s.codePre}>
                    <code>{wranglerConfig}</code>
                  </pre>
                </div>

                <div style={{ marginTop: 20, display: "flex", flexWrap: "wrap", gap: 12 }}>
                  <a href={AUDREN.cloudflareDeployGatewayUrl} target="_blank" rel="noreferrer" className="btn-ink">
                    Deploy to Cloudflare Workers <ArrowUpRight size={14} />
                  </a>
                  <a href={AUDREN.githubGateway} target="_blank" rel="noreferrer" className="btn-secondary">
                    View Gateway Repository <ArrowUpRight size={14} />
                  </a>
                </div>
              </div>
            </div>
          </div>
        </section>

        <section className={s.sectionAlt}>
          <div className="container">
            <div className={s.sectionIntro}>
              <h2>Standard <code>audren-gateway/v1</code> HTTP endpoints.</h2>
              <p>Every community gateway implements the same six routes and passes the open-source conformance suite.</p>
            </div>
            <div className={s.tableWrap}>
              <table className={s.table}>
                <thead>
                  <tr>
                    <th>Route</th>
                    <th>Purpose</th>
                  </tr>
                </thead>
                <tbody>
                  <tr>
                    <td className={s.tableLead}><code>GET /v1/info</code></td>
                    <td>Advertises cluster, program ID, pool PDA, supported mints, and available pooled proof buffers.</td>
                  </tr>
                  <tr>
                    <td className={s.tableLead}><code>GET /v1/health</code></td>
                    <td>Syncs directly from Solana RPC and returns verified commitment &amp; nullifier roots plus page fill percentages.</td>
                  </tr>
                  <tr>
                    <td className={s.tableLead}><code>POST /v1/quote</code></td>
                    <td>Returns transparent base fee + amortized page-rollover rent (`0` ledger rent for Spending Card taps).</td>
                  </tr>
                  <tr>
                    <td className={s.tableLead}><code>POST /v1/witness</code></td>
                    <td>Supplies a fresh 1,040 B Depth-30 nullifier witness pair (always cross-verified locally by wallets).</td>
                  </tr>
                  <tr>
                    <td className={s.tableLead}><code>POST /v1/relay/vault</code></td>
                    <td>Leases a pooled proof buffer, uploads chunks, and submits the user-bound settlement instruction.</td>
                  </tr>
                  <tr>
                    <td className={s.tableLead}><code>POST /v1/relay/card</code></td>
                    <td>Relays a signed 1-TX Everyday Spending Card transaction with ~$0.001 execution cost.</td>
                  </tr>
                </tbody>
              </table>
            </div>
          </div>
        </section>
      </main>
      <SiteFooter current="gateways" />
    </div>
  );
}
