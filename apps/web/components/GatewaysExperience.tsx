"use client";

import { useRef, useState } from "react";
import Link from "next/link";
import {
  ArrowLeft,
  ArrowUpRight,
  Check,
  CheckCircle2,
  Copy,
  Download,
  KeyRound,
  Plus,
  RefreshCw,
  ShieldCheck,
  SlidersHorizontal,
  Sparkles,
  Trash2,
  XCircle,
} from "lucide-react";
import {
  AudrenGatewayClient,
  generateEd25519Signer,
  getWellKnownTokens,
  shortMintLabel,
  SolanaRpcClient,
  WSOL_MINT,
  type GatewayHealth,
  type GatewayInfo,
  type GatewayQuoteResponse,
} from "@audren-xyz/sdk";
import { SiteHeader } from "@/components/SiteHeader";
import { SiteFooter } from "@/components/SiteFooter";
import { AUDREN } from "@/lib/protocol";
import s from "./SubpageShell.module.css";

interface CustomRateRow {
  mint: string;
  usdPrice: string;
}

interface ProbeCheck {
  label: string;
  ok: boolean;
  detail: string;
  fix?: string;
}

const INPUT_STYLE = {
  padding: "10px 12px",
  border: "1px solid var(--rule)",
  borderRadius: 4,
  background: "var(--paper)",
  fontFamily: "var(--font-mono)",
  fontSize: 13,
  width: "100%",
} as const;

export function GatewaysExperience() {
  const [cluster, setCluster] = useState<"mainnet-beta" | "devnet">("mainnet-beta");
  const [pricingMode, setPricingMode] = useState<"cost-recovery" | "subsidized">("cost-recovery");
  const [mintPolicy, setMintPolicy] = useState<"any" | "allowlist">("any");
  const [selectedMints, setSelectedMints] = useState<string[]>([
    WSOL_MINT,
    "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v",
    "Es9vMFrzaCERmJfrF4H2FYD4KCoNkY11McCe8BenwNYB",
  ]);
  const [customMintInput, setCustomMintInput] = useState("");

  // Step 1: Optional in-browser operator keypair (strictly local memory — NEVER in config preview, URL, or localStorage!)
  const [generatedKey, setGeneratedKey] = useState<{
    publicKey: string;
    secretJson: string;
    savedAck: boolean;
  } | null>(null);
  const [operatorBalanceSol, setOperatorBalanceSol] = useState<string | null>(null);
  const [checkingBal, setCheckingBal] = useState(false);

  // Advanced overrides (all optional — only written to generated config when non-default!)
  const [feeOwner, setFeeOwner] = useState("");
  const [marginPct, setMarginPct] = useState("5");
  const [bufferCount, setBufferCount] = useState(2);
  const [manualBuffers, setManualBuffers] = useState("");
  const [priceOracle, setPriceOracle] = useState<"jupiter" | "static">("jupiter");
  const [staticSolUsd, setStaticSolUsd] = useState("");
  const [dailyCapSol, setDailyCapSol] = useState("0.25");
  const [corsOrigins, setCorsOrigins] = useState("*");
  const [customRates, setCustomRates] = useState<CustomRateRow[]>([]);
  const [rateMintInput, setRateMintInput] = useState("");
  const [rateUsdInput, setRateUsdInput] = useState("1.00");

  // Output tabs & copy state
  const [outputTab, setOutputTab] = useState<"wrangler" | "cli" | "node">("wrangler");
  const [copiedId, setCopiedId] = useState<string | null>(null);

  // Live Gateway Readiness Tester
  const [testUrl, setTestUrl] = useState<string>(AUDREN.mainnetGatewayUrl);
  const [probedUrl, setProbedUrl] = useState<string | null>(null);
  const [probing, setProbing] = useState(false);
  const [probeChecks, setProbeChecks] = useState<ProbeCheck[] | null>(null);
  const [probeInfo, setProbeInfo] = useState<GatewayInfo | null>(null);
  const [probeError, setProbeError] = useState<string | null>(null);
  const [copyFallbackNotice, setCopyFallbackNotice] = useState<string | null>(null);

  function isValidGatewayUrl(raw: string): boolean {
    try {
      const u = new URL(raw);
      if (u.protocol === "https:") return Boolean(u.hostname);
      if (u.protocol === "http:") return u.hostname === "localhost" || u.hostname === "127.0.0.1";
      return false;
    } catch {
      return false;
    }
  }

  const clusterTokens = getWellKnownTokens(cluster);
  const marginBps = Math.max(0, Math.min(5000, Math.round((Number(marginPct) || 0) * 100)));
  const manualBufferList = manualBuffers
    .split(",")
    .map((x) => x.trim())
    .filter(Boolean);
  const effectiveBufferCount = manualBufferList.length > 0 ? manualBufferList.length : bufferCount;
  const approxBufferRentSol = (effectiveBufferCount * 0.0932).toFixed(3);
  const suggestedStartSol = (effectiveBufferCount * 0.0932 + 0.03).toFixed(2);

  async function copyText(id: string, text: string): Promise<boolean> {
    try {
      if (!navigator?.clipboard?.writeText) return false;
      await navigator.clipboard.writeText(text);
      setCopiedId(id);
      setCopyFallbackNotice(null);
      setTimeout(() => setCopiedId((prev) => (prev === id ? null : prev)), 1800);
      return true;
    } catch {
      return false;
    }
  }

  function handleGenerateKeypair() {
    const { signer, secretKey64 } = generateEd25519Signer();
    setGeneratedKey({
      publicKey: signer.publicKey,
      secretJson: JSON.stringify(Array.from(secretKey64)),
      savedAck: false,
    });
    setOperatorBalanceSol(null);
  }

  function handleDownloadKeypair() {
    if (!generatedKey) return;
    const blob = new Blob([generatedKey.secretJson], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `audren-gateway-operator-${generatedKey.publicKey.slice(0, 6)}.json`;
    a.click();
    URL.revokeObjectURL(url);
    setGeneratedKey((prev) => (prev ? { ...prev, savedAck: true } : null));
  }

  async function handleCheckOperatorBalance() {
    if (!generatedKey) return;
    setCheckingBal(true);
    try {
      const rpcUrl = cluster === "devnet" ? "/api/rpc/devnet" : "/api/rpc/mainnet";
      const rpc = new SolanaRpcClient(rpcUrl);
      const lamports = await rpc.getBalance(generatedKey.publicKey, "confirmed");
      setOperatorBalanceSol((Number(lamports) / 1e9).toFixed(4));
    } catch {
      setOperatorBalanceSol("RPC check failed");
    } finally {
      setCheckingBal(false);
    }
  }

  function toggleAllowlistMint(mint: string) {
    setSelectedMints((prev) => {
      if (prev.includes(mint)) {
        if (prev.length <= 1) return prev; // Keep at least 1 mint selected so allowlist never falls back silently!
        return prev.filter((m) => m !== mint);
      }
      return [...prev, mint];
    });
  }

  function addCustomAllowlistMint() {
    const m = customMintInput.trim();
    if (m.length < 32 || m.length > 48) return;
    if (!selectedMints.includes(m)) setSelectedMints((prev) => [...prev, m]);
    setCustomMintInput("");
  }

  function addCustomRate() {
    const mint = rateMintInput.trim();
    const usd = Number(rateUsdInput);
    if (mint.length < 32 || !Number.isFinite(usd) || usd <= 0) return;
    setCustomRates((prev) => [...prev.filter((r) => r.mint !== mint), { mint, usdPrice: String(usd) }]);
    setRateMintInput("");
  }

  const probeSeqRef = useRef(0);
  // Build minimal vars object — ONLY include values that differ from built-in zero-config defaults!
  const vars: Record<string, string> = {
    CLUSTER: cluster,
    PRICING_MODE: pricingMode,
    MINT_POLICY: mintPolicy,
  };
  if (bufferCount !== 2 && manualBufferList.length === 0) vars.POOL_BUFFER_COUNT = String(bufferCount);
  if (manualBufferList.length > 0) vars.POOLED_BUFFERS = manualBufferList.join(",");
  if (mintPolicy === "allowlist") {
    vars.SUPPORTED_MINTS = (selectedMints.length > 0 ? selectedMints : [WSOL_MINT]).join(",");
  }
  if (feeOwner.trim().length >= 32) vars.FEE_OWNER = feeOwner.trim();
  if (pricingMode === "cost-recovery" && marginBps !== 500) vars.MARGIN_BPS = String(marginBps);
  if (pricingMode === "cost-recovery" && cluster === "mainnet-beta" && priceOracle !== "jupiter") {
    vars.PRICE_ORACLE = priceOracle;
  }
  if (pricingMode === "cost-recovery" && priceOracle === "static") {
    const parsedStatic = Number(staticSolUsd.trim());
    if (Number.isFinite(parsedStatic) && parsedStatic > 0) {
      vars.SOL_PRICE_USD = String(parsedStatic);
    } else if (cluster === "mainnet-beta") {
      // Static mode on Mainnet requires a positive SOL_PRICE_USD to price USD stablecoins & custom USD rates
      vars.SOL_PRICE_USD = "60";
    }
  }
  if (pricingMode === "subsidized" && dailyCapSol.trim() && dailyCapSol.trim() !== "0.25") {
    vars.MAX_DAILY_SPONSORED_SOL = dailyCapSol.trim();
  }
  if (customRates.length > 0) {
    const rateObj: Record<string, { usdPrice: number }> = {};
    for (const r of customRates) rateObj[r.mint] = { usdPrice: Number(r.usdPrice) };
    vars.MINT_RATES_JSON = JSON.stringify(rateObj);
  }
  if (corsOrigins.trim() && corsOrigins.trim() !== "*") vars.CORS_ORIGINS = corsOrigins.trim();

  const wranglerConfig = JSON.stringify(
    {
      $schema: "node_modules/wrangler/config-schema.json",
      name: cluster === "devnet" ? "my-audren-gateway-devnet" : "my-audren-gateway",
      main: "src/index.ts",
      compatibility_date: "2026-11-01",
      minify: true,
      workers_dev: true,
      triggers: { crons: ["*/2 * * * *"] },
      vars,
    },
    null,
    2,
  );

  const cliCommands = `# 1. Clone the standalone Audren Gateway repo and build
git clone https://github.com/audren-xyz/gateway.git
cd gateway && pnpm install && pnpm -r build
cd cloudflare

# 2. Save the wrangler.prod.jsonc shown in Tab 1, then attach your secrets
#    (Pool PDA, fee-payer address, SPL & Token-2022 fee ATAs, and 36 KB buffers derive automatically!)
#    Note: Solana's public api.mainnet-beta.solana.com may rate-limit or return HTTP 403 to Cloudflare edge IPs;
#    for Mainnet Cloudflare Workers, use a dedicated RPC (e.g. QuickNode, Helius, Triton, or Alchemy) with sufficient sendTransaction throughput.
npx wrangler secret put RELAYER_SECRET_KEY --config wrangler.prod.jsonc
npx wrangler secret put SOLANA_RPC_URL --config wrangler.prod.jsonc

# 3. Deploy to Cloudflare Workers and verify live conformance
npx wrangler deploy --config wrangler.prod.jsonc
npx @audren-xyz/gateway-conformance https://<your-worker>.workers.dev`;

  const nodeEnv = [
    ...Object.entries(vars).map(([k, v]) => `${k}=${v}`),
    `SOLANA_RPC_URL=${cluster === "devnet" ? "https://api.devnet.solana.com" : "https://<your-mainnet-rpc>"}`,
    `RELAYER_SECRET_KEY=<paste-64-byte-keypair-json-locally>`,
    `PORT=8787`,
    "",
    "# Start self-hosted Node 22+ gateway (Node 22 native --env-file loader):",
    "# git clone https://github.com/audren-xyz/gateway.git && cd gateway",
    "# pnpm install && pnpm -r build && node --env-file=.env node/dist/server.js",
  ].join("\n");

  const activeSnippet = outputTab === "wrangler" ? wranglerConfig : outputTab === "cli" ? cliCommands : nodeEnv;

  async function runLiveProbe(targetUrl?: string) {
    const seq = ++probeSeqRef.current;
    const raw = (targetUrl ?? testUrl).trim().replace(/\/+$/, "");
    if (!isValidGatewayUrl(raw)) {
      setProbing(false);
      setProbeError("Enter a valid https:// gateway URL (or http://localhost / http://127.0.0.1 for local testing).");
      setProbeChecks(null);
      setProbeInfo(null);
      setProbedUrl(null);
      return;
    }
    setProbing(true);
    setProbeError(null);
    setProbeChecks(null);
    setProbeInfo(null);
    setProbedUrl(raw);
    const results: ProbeCheck[] = [];
    try {
      const client = new AudrenGatewayClient(raw);
      const info: GatewayInfo = await client.info();
      if (seq !== probeSeqRef.current) return;
      setProbeInfo(info);
      results.push({
        label: "Protocol & zero-indexer gMA",
        ok: info.protocol === "audren-gateway/v1" && info.zeroIndexerGma === true,
        detail: `${info.protocol} · ${info.cluster} · mintPolicy=${info.mintPolicy ?? "allowlist"} · pricing=${info.pricingMode ?? "cost-recovery"}`,
        fix: "Deploy from audren-xyz/gateway (v1.5.0+).",
      });
      results.push({
        label: "Audren Program ID match",
        ok: info.programId === AUDREN.programId,
        detail: info.programId === AUDREN.programId ? `Matches ${shortMintLabel(info.programId)}` : `Found ${info.programId}`,
        fix: `Remove custom PROGRAM_ID override or set it to ${AUDREN.programId}.`,
      });
      try {
        const health: GatewayHealth = await client.health();
        if (seq !== probeSeqRef.current) return;
        const balSol =
          health.operatorBalanceLamports !== undefined
            ? `${(Number(health.operatorBalanceLamports) / 1e9).toFixed(4)} SOL`
            : "unchecked";
        const isReady = health.ready !== undefined ? health.ready : health.ok && info.relayMode === "operator-signed";
        results.push({
          label: "Operator signer, balance & buffers",
          ok: Boolean(isReady),
          detail: isReady
            ? `Ready to relay (${info.relayMode ?? "operator-signed"} · ${balSol} · ${info.pooledBuffersAvailable}/${info.pooledBuffersTotal ?? info.pooledBuffersAvailable} buffers · auto-ATA=${info.autoCreateAtas !== false ? "on" : "off"})`
            : (health.blockers?.join(" ") || `Relay mode is ${info.relayMode ?? "passthrough"}`),
          fix: `Attach RELAYER_SECRET_KEY via wrangler secret put and fund at least ${suggestedStartSol} SOL.`,
        });
      } catch (healthErr) {
        if (seq !== probeSeqRef.current) return;
        results.push({
          label: "Operator signer, balance & buffers",
          ok: false,
          detail: healthErr instanceof Error ? healthErr.message : String(healthErr),
          fix: "Check /v1/health and ensure SOLANA_RPC_URL is reachable from the Worker.",
        });
      }
      const quoteMint =
        info.mintPolicy === "any"
          ? info.cluster === "devnet"
            ? "4zMMC9srt5Ri5X14GAgXhaHii3GnPAEERYPJgZJDncDU"
            : "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v"
          : (info.supportedMints[0] ?? WSOL_MINT);
      try {
        const q: GatewayQuoteResponse = await client.quote({ operation: "transact", mint: quoteMint, kemCount: 0 });
        if (seq !== probeSeqRef.current) return;
        const qFeeAtomic = BigInt(q.totalFeeAtomic ?? "0");
        const isSponsoredQuote = qFeeAtomic === 0n;
        results.push({
          label: "Multi-asset quote, price oracle & automatic fee ATA",
          ok: Boolean(q.quoteId && (isSponsoredQuote || q.feeAta)),
          detail: isSponsoredQuote
            ? `Quoted 0 (${q.feeDenomination ?? "atomic"} · sponsored)`
            : `Quoted ${q.totalFeeAtomic} (${q.feeDenomination ?? "atomic"} · ${q.pricingSource ?? "live"}) · feeAta ${shortMintLabel(q.feeAta)}${q.feeAtaExists === false ? " (auto-creates on first tx)" : ""}`,
          fix: "Verify SOLANA_RPC_URL and Jupiter price feed (or SOL_PRICE_USD) are reachable.",
        });
      } catch (quoteErr) {
        if (seq !== probeSeqRef.current) return;
        results.push({
          label: "Multi-asset quote, price oracle & automatic fee ATA",
          ok: false,
          detail: quoteErr instanceof Error ? quoteErr.message : String(quoteErr),
          fix: "Check PRICE_ORACLE / SOL_PRICE_USD / SOLANA_RPC_URL configuration on the gateway.",
        });
      }
      if (seq !== probeSeqRef.current) return;
      setProbeChecks(results);
    } catch (err) {
      if (seq !== probeSeqRef.current) return;
      if (results.length > 0) setProbeChecks(results);
      setProbeError(err instanceof Error ? err.message : String(err));
    } finally {
      if (seq === probeSeqRef.current) setProbing(false);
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
              <h1>Run an Audren Gateway in three steps.</h1>
              <p className={s.heroLead}>
                Gateways are 100% optional—users can always submit directly to Solana without a gateway. When you want
                sponsored fees, 0-SOL exits, or custom compliance policies, deploy an independent multi-asset Gateway on
                Cloudflare Workers or Node 22+ with zero database and zero manual ATA setup.
              </p>
              <div style={{ display: "flex", flexWrap: "wrap", gap: 10, marginTop: 20 }}>
                <a href="#builder" className="btn-ink">
                  Create my gateway
                </a>
                <a href="#tester" className="btn-secondary">
                  Test a live gateway
                </a>
              </div>
            </div>
            <div className={s.heroMetaStrip}>
              <div className={s.heroMetaCell}>
                <span>Required Inputs</span>
                <span>1 Keypair + SOL</span>
              </div>
              <div className={s.heroMetaCell}>
                <span>ATAs &amp; Proof Buffers</span>
                <span>Auto-derived &amp; auto-created</span>
              </div>
              <div className={s.heroMetaCell}>
                <span>Asset Support</span>
                <span>Any SPL &amp; Token-2022 mint</span>
              </div>
              <div className={s.heroMetaCell}>
                <span>Worker Bundle</span>
                <span>147.83 KiB raw · 50.99 KiB gzipped</span>
              </div>
            </div>
          </div>
        </section>

        <section className={s.section} id="builder">
          <div className="container">
            <div className={s.sectionIntro}>
              <h2>Zero-manual-ATA Gateway Builder.</h2>
              <p>
                Pool PDA, fee-payer pubkey, Classic SPL &amp; Token-2022 fee token accounts, and deterministic 36 KB
                proof buffers are derived and created automatically from <code>RELAYER_SECRET_KEY</code>.
              </p>
            </div>

            <div className={s.ledger2}>
              {/* LEFT: Calm 3-Step Builder */}
              <div className={s.ledgerCell}>
                <div style={{ display: "flex", flexDirection: "column", gap: 24 }}>
                  {/* STEP 1: Operator Keypair */}
                  <div>
                    <span className={s.cellIndex}>Step 1 · Operator key &amp; funding</span>
                    <h3 style={{ marginTop: 4 }}>Generate or reuse a Solana operator keypair</h3>
                    <p style={{ fontSize: 13.5, color: "var(--ink-muted)", marginTop: 6, lineHeight: 1.55 }}>
                      Keys generated here stay strictly in browser memory—never written into the config preview, URL, or
                      localStorage.
                    </p>
                    <div style={{ display: "flex", flexWrap: "wrap", gap: 8, marginTop: 12 }}>
                      <button type="button" className="btn-ink" onClick={handleGenerateKeypair}>
                        <KeyRound size={14} /> {generatedKey ? "Generate another keypair" : "Generate operator keypair"}
                      </button>
                      <button
                        type="button"
                        className="btn-secondary"
                        onClick={() => copyText("cli-keygen", "solana-keygen new -o operator-keypair.json")}
                      >
                        {copiedId === "cli-keygen" ? <Check size={13} /> : <Copy size={13} />} Or use Solana CLI
                      </button>
                    </div>

                    {generatedKey && (
                      <div
                        style={{
                          marginTop: 12,
                          padding: 14,
                          border: "1px solid var(--rule)",
                          borderRadius: 6,
                          background: "var(--paper-alt, #f8f7f4)",
                          display: "flex",
                          flexDirection: "column",
                          gap: 10,
                        }}
                      >
                        <div style={{ display: "flex", flexWrap: "wrap", gap: 8 }}>
                          <button
                            type="button"
                            className="btn-secondary"
                            onClick={async () => {
                              const ok = await copyText("secret-json", generatedKey.secretJson);
                              if (ok) {
                                setGeneratedKey((p) => (p ? { ...p, savedAck: true } : null));
                              } else {
                                setCopyFallbackNotice("Clipboard access was blocked by the browser — click Download keypair .json to save your key safely.");
                              }
                            }}
                          >
                            {copiedId === "secret-json" ? <Check size={13} /> : <Copy size={13} />} Copy secret JSON (for wrangler secret)
                          </button>
                          <button type="button" className="btn-secondary" onClick={handleDownloadKeypair}>
                            <Download size={13} /> Download keypair .json
                          </button>
                        </div>
                        {copyFallbackNotice && (
                          <span style={{ fontSize: 12.5, color: "#9c2b28" }}>{copyFallbackNotice}</span>
                        )}

                        {generatedKey.savedAck ? (
                          <div style={{ display: "flex", flexDirection: "column", gap: 6, fontSize: 13 }}>
                            <span className={s.compareLabel}>Fund this operator address with ~{suggestedStartSol} SOL ({cluster})</span>
                            <div style={{ display: "flex", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
                              <code style={{ fontSize: 12, wordBreak: "break-all" }}>{generatedKey.publicKey}</code>
                              <button
                                type="button"
                                className="btn-secondary"
                                style={{ padding: "4px 8px", fontSize: 12 }}
                                onClick={() => copyText("op-pub", generatedKey.publicKey)}
                              >
                                {copiedId === "op-pub" ? "Copied" : "Copy address"}
                              </button>
                              <button
                                type="button"
                                className="btn-secondary"
                                style={{ padding: "4px 8px", fontSize: 12 }}
                                onClick={handleCheckOperatorBalance}
                                disabled={checkingBal}
                              >
                                <RefreshCw size={12} /> {checkingBal ? "Checking…" : operatorBalanceSol ? `${operatorBalanceSol} SOL` : "Check balance"}
                              </button>
                            </div>
                            <span style={{ fontSize: 12.5, color: "var(--ink-subtle)" }}>
                              Covers ~{approxBufferRentSol} SOL refundable rent for {effectiveBufferCount} auto-provisioned 36 KB buffers + gas liquidity.
                            </span>
                          </div>
                        ) : (
                          <span style={{ fontSize: 12.5, color: "var(--ink-muted)" }}>
                            Copy or download the secret JSON above first to reveal the deposit address safely.
                          </span>
                        )}
                      </div>
                    )}

                    <div
                      style={{
                        marginTop: 12,
                        padding: "10px 12px",
                        border: "1px solid var(--rule)",
                        borderRadius: 6,
                        fontSize: 13,
                        color: "var(--ink-muted)",
                        display: "flex",
                        gap: 8,
                        alignItems: "flex-start",
                      }}
                    >
                      <Sparkles size={15} style={{ flexShrink: 0, marginTop: 2 }} />
                      <span>
                        <strong>Zero manual ATAs or buffers:</strong> Your Gateway automatically derives and creates
                        fee token accounts (Classic SPL &amp; Token-2022) and 36 KB proof buffers on first use.
                      </span>
                    </div>
                  </div>

                  {/* STEP 2: Network & Pricing */}
                  <div>
                    <span className={s.cellIndex}>Step 2 · Network &amp; pricing</span>
                    <div style={{ display: "flex", flexDirection: "column", gap: 14, marginTop: 8 }}>
                      <div>
                        <span className={s.compareLabel}>Solana Cluster</span>
                        <div style={{ display: "flex", gap: 8, marginTop: 6 }}>
                          {(["mainnet-beta", "devnet"] as const).map((c) => (
                            <button
                              key={c}
                              type="button"
                              className={cluster === c ? "btn-ink" : "btn-secondary"}
                              onClick={() => {
                                setCluster(c);
                                setSelectedMints(
                                  c === "devnet"
                                    ? [WSOL_MINT, "4zMMC9srt5Ri5X14GAgXhaHii3GnPAEERYPJgZJDncDU"]
                                    : [
                                        WSOL_MINT,
                                        "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v",
                                        "Es9vMFrzaCERmJfrF4H2FYD4KCoNkY11McCe8BenwNYB",
                                      ],
                                );
                                setPriceOracle(c === "devnet" ? "static" : "jupiter");
                                if (c === "mainnet-beta") setStaticSolUsd("");
                              }}
                            >
                              {c === "mainnet-beta" ? "Mainnet" : "Devnet"}
                            </button>
                          ))}
                        </div>
                      </div>

                      <div>
                        <span className={s.compareLabel}>Fee Policy</span>
                        <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 10, marginTop: 6 }}>
                          <button
                            type="button"
                            onClick={() => setPricingMode("cost-recovery")}
                            style={{
                              textAlign: "left",
                              padding: 12,
                              borderRadius: 6,
                              border: pricingMode === "cost-recovery" ? "1.5px solid var(--ink)" : "1px solid var(--rule)",
                              background: pricingMode === "cost-recovery" ? "var(--paper-alt, #f8f7f4)" : "var(--paper)",
                              cursor: "pointer",
                            }}
                          >
                            <div style={{ fontWeight: 600, fontSize: 13.5 }}>Recover costs + {marginPct}%</div>
                            <div style={{ fontSize: 12, color: "var(--ink-muted)", marginTop: 4, lineHeight: 1.45 }}>
                              Recommended. Prices SOL, USDC, USDT, USDS &amp; liquid tokens; rejects underpaid proofs before upload.
                            </div>
                          </button>
                          <button
                            type="button"
                            onClick={() => setPricingMode("subsidized")}
                            style={{
                              textAlign: "left",
                              padding: 12,
                              borderRadius: 6,
                              border: pricingMode === "subsidized" ? "1.5px solid var(--ink)" : "1px solid var(--rule)",
                              background: pricingMode === "subsidized" ? "var(--paper-alt, #f8f7f4)" : "var(--paper)",
                              cursor: "pointer",
                            }}
                          >
                            <div style={{ fontWeight: 600, fontSize: 13.5 }}>Free / Subsidized ($0)</div>
                            <div style={{ fontSize: 12, color: "var(--ink-muted)", marginTop: 4, lineHeight: 1.45 }}>
                              Relays any compatible SPL or Token-2022 mint at $0 user fee with a {dailyCapSol} SOL/day safety cap.
                            </div>
                          </button>
                        </div>
                      </div>

                      <div>
                        <span className={s.compareLabel}>Accepted Assets</span>
                        <div style={{ display: "flex", gap: 8, marginTop: 6 }}>
                          <button
                            type="button"
                            className={mintPolicy === "any" ? "btn-ink" : "btn-secondary"}
                            onClick={() => setMintPolicy("any")}
                          >
                            Any SPL &amp; Token-2022 token (Recommended)
                          </button>
                          <button
                            type="button"
                            className={mintPolicy === "allowlist" ? "btn-ink" : "btn-secondary"}
                            onClick={() => setMintPolicy("allowlist")}
                          >
                            Selected tokens only
                          </button>
                        </div>

                        {mintPolicy === "allowlist" && (
                          <div style={{ marginTop: 10, display: "flex", flexDirection: "column", gap: 8 }}>
                            <div style={{ display: "flex", flexWrap: "wrap", gap: 6 }}>
                              {clusterTokens.slice(0, 10).map((tok) => {
                                const on = selectedMints.includes(tok.mint);
                                return (
                                  <button
                                    key={tok.mint}
                                    type="button"
                                    onClick={() => toggleAllowlistMint(tok.mint)}
                                    className={on ? "btn-ink" : "btn-secondary"}
                                    style={{ padding: "5px 10px", fontSize: 12 }}
                                  >
                                    {on ? "✓ " : ""}
                                    {tok.symbol}
                                  </button>
                                );
                              })}
                            </div>
                            <div style={{ display: "flex", gap: 6, alignItems: "stretch" }}>
                              <input
                                type="text"
                                value={customMintInput}
                                onChange={(e) => setCustomMintInput(e.target.value)}
                                placeholder="Add any SPL or Token-2022 mint address…"
                                style={{ ...INPUT_STYLE, flex: 1, minWidth: 0 }}
                              />
                              <button
                                type="button"
                                className="btn-secondary"
                                style={{ whiteSpace: "nowrap", flexShrink: 0, minWidth: 74 }}
                                onClick={addCustomAllowlistMint}
                              >
                                <Plus size={14} aria-hidden="true" /> Add
                              </button>
                            </div>
                          </div>
                        )}
                      </div>
                    </div>
                  </div>

                  {/* ADVANCED OVERRIDES (Collapsed by default; every derived default reachable!) */}
                  <details style={{ borderTop: "1px solid var(--rule)", paddingTop: 14 }}>
                    <summary
                      style={{
                        cursor: "pointer",
                        fontSize: 13.5,
                        fontWeight: 600,
                        display: "flex",
                        alignItems: "center",
                        gap: 8,
                        listStyle: "none",
                      }}
                    >
                      <SlidersHorizontal size={14} /> Advanced overrides (optional — all defaults auto-derived)
                    </summary>
                    <div style={{ display: "flex", flexDirection: "column", gap: 14, marginTop: 14 }}>
                      <label style={{ display: "flex", flexDirection: "column", gap: 4, fontSize: 13 }}>
                        <span className={s.compareLabel}>Cold Fee Wallet (`FEE_OWNER` — defaults to relayer key)</span>
                        <input
                          type="text"
                          value={feeOwner}
                          onChange={(e) => setFeeOwner(e.target.value)}
                          placeholder="Auto-derived from RELAYER_SECRET_KEY (ATAs still derive automatically)"
                          style={INPUT_STYLE}
                        />
                      </label>

                      <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 10 }}>
                        {pricingMode === "cost-recovery" ? (
                          <label style={{ display: "flex", flexDirection: "column", gap: 4, fontSize: 13 }}>
                            <span className={s.compareLabel}>Operator Margin (%)</span>
                            <input
                              type="number"
                              min={0}
                              max={50}
                              step={0.5}
                              value={marginPct}
                              onChange={(e) => setMarginPct(e.target.value)}
                              style={INPUT_STYLE}
                            />
                          </label>
                        ) : (
                          <label style={{ display: "flex", flexDirection: "column", gap: 4, fontSize: 13 }}>
                            <span className={s.compareLabel}>Daily Sponsorship Cap (SOL/day)</span>
                            <input
                              type="number"
                              min={0.01}
                              step={0.05}
                              value={dailyCapSol}
                              onChange={(e) => setDailyCapSol(e.target.value)}
                              style={INPUT_STYLE}
                            />
                          </label>
                        )}
                        <label style={{ display: "flex", flexDirection: "column", gap: 4, fontSize: 13 }}>
                          <span className={s.compareLabel}>Concurrent 36 KB Buffers ({bufferCount})</span>
                          <input
                            type="range"
                            min={1}
                            max={16}
                            value={bufferCount}
                            onChange={(e) => setBufferCount(Number(e.target.value))}
                          />
                        </label>
                      </div>

                      {pricingMode === "cost-recovery" && (
                        <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 10 }}>
                          <label style={{ display: "flex", flexDirection: "column", gap: 4, fontSize: 13 }}>
                            <span className={s.compareLabel}>Live Price Source (`PRICE_ORACLE`)</span>
                            <select
                              value={cluster === "devnet" ? "static" : priceOracle}
                              disabled={cluster === "devnet"}
                              onChange={(e) => {
                                const next = e.target.value as "jupiter" | "static";
                                setPriceOracle(next);
                                if (next === "static" && !staticSolUsd.trim() && cluster === "mainnet-beta") {
                                  setStaticSolUsd("60");
                                }
                              }}
                              style={{ ...INPUT_STYLE, opacity: cluster === "devnet" ? 0.7 : 1 }}
                            >
                              {cluster === "mainnet-beta" && (
                                <option value="jupiter">Live Jupiter Price API v3 (Mainnet liquid tokens)</option>
                              )}
                              <option value="static">
                                {cluster === "devnet"
                                  ? "Static rates (Devnet — Jupiter v3 is Mainnet-only)"
                                  : "Static rates only (SOL + stables + custom)"}
                              </option>
                            </select>
                          </label>
                          <label style={{ display: "flex", flexDirection: "column", gap: 4, fontSize: 13 }}>
                            <span className={s.compareLabel}>
                              {priceOracle === "static"
                                ? "Static SOL/USD Rate (required for USD pricing)"
                                : "SOL/USD Rate (live Jupiter v3)"}
                            </span>
                            <input
                              type="number"
                              min={1}
                              disabled={priceOracle !== "static"}
                              value={priceOracle === "static" ? staticSolUsd : ""}
                              onChange={(e) => setStaticSolUsd(e.target.value)}
                              placeholder={
                                priceOracle === "static"
                                  ? cluster === "mainnet-beta"
                                    ? "Required positive rate (defaults to 60)"
                                    : "Default 150 on Devnet"
                                  : "Fetched live from Jupiter Price API v3"
                              }
                              style={{
                                ...INPUT_STYLE,
                                opacity: priceOracle === "static" ? 1 : 0.6,
                              }}
                            />
                          </label>
                        </div>
                      )}

                      {pricingMode === "cost-recovery" && (
                        <div style={{ display: "flex", flexDirection: "column", gap: 6 }}>
                          <span className={s.compareLabel}>Custom Fixed Token Rates (`MINT_RATES_JSON`)</span>
                          <div style={{ display: "flex", flexWrap: "wrap", gap: 6, alignItems: "stretch" }}>
                            <input
                              type="text"
                              value={rateMintInput}
                              onChange={(e) => setRateMintInput(e.target.value)}
                              placeholder="SPL / Token-2022 mint"
                              style={{ ...INPUT_STYLE, flex: "1 1 180px", minWidth: 160 }}
                            />
                            <input
                              type="number"
                              step="0.01"
                              value={rateUsdInput}
                              onChange={(e) => setRateUsdInput(e.target.value)}
                              placeholder="USD price"
                              style={{ ...INPUT_STYLE, flex: "0 1 110px", width: 110, minWidth: 96 }}
                            />
                            <button
                              type="button"
                              className="btn-secondary"
                              style={{ whiteSpace: "nowrap", flexShrink: 0, minWidth: 74 }}
                              aria-label="Add custom token rate"
                              onClick={addCustomRate}
                            >
                              <Plus size={14} aria-hidden="true" /> Add
                            </button>
                          </div>
                          {customRates.map((r) => (
                            <div
                              key={r.mint}
                              style={{ display: "flex", alignItems: "center", justifyContent: "space-between", fontSize: 12.5 }}
                            >
                              <code>
                                {shortMintLabel(r.mint)} = ${r.usdPrice}
                              </code>
                              <button
                                type="button"
                                className="btn-secondary"
                                style={{ padding: "3px 6px" }}
                                onClick={() => setCustomRates((prev) => prev.filter((x) => x.mint !== r.mint))}
                              >
                                <Trash2 size={12} />
                              </button>
                            </div>
                          ))}
                        </div>
                      )}

                      <label style={{ display: "flex", flexDirection: "column", gap: 4, fontSize: 13 }}>
                        <span className={s.compareLabel}>Allowed CORS Origins (`CORS_ORIGINS`)</span>
                        <input
                          type="text"
                          value={corsOrigins}
                          onChange={(e) => setCorsOrigins(e.target.value)}
                          placeholder="* or https://app.example.com"
                          style={INPUT_STYLE}
                        />
                      </label>

                      <label style={{ display: "flex", flexDirection: "column", gap: 4, fontSize: 13 }}>
                        <span className={s.compareLabel}>Explicit `POOLED_BUFFERS` Override (optional)</span>
                        <input
                          type="text"
                          value={manualBuffers}
                          onChange={(e) => setManualBuffers(e.target.value)}
                          placeholder="Leave blank to auto-derive & auto-provision via CreateAccountWithSeed"
                          style={INPUT_STYLE}
                        />
                      </label>
                    </div>
                  </details>
                </div>
              </div>

              {/* RIGHT: Sticky Ready-to-Deploy Output */}
              <div className={s.ledgerCell} id="cloudflare" style={{ scrollMarginTop: 96 }}>
                <span className={s.cellIndex}>Step 3 · Deploy</span>
                <div style={{ display: "flex", gap: 6, marginTop: 8, marginBottom: 12, flexWrap: "wrap" }}>
                  {(
                    [
                      ["wrangler", "wrangler.prod.jsonc"],
                      ["cli", "Deploy in 3 commands"],
                      ["node", "Node 22+ (.env)"],
                    ] as const
                  ).map(([id, label]) => (
                    <button
                      key={id}
                      type="button"
                      className={outputTab === id ? "btn-ink" : "btn-secondary"}
                      style={{ padding: "6px 11px", fontSize: 12.5 }}
                      onClick={() => setOutputTab(id)}
                    >
                      {label}
                    </button>
                  ))}
                </div>

                <div className={s.codePanel}>
                  <div className={s.codeBar}>
                    <span>{outputTab === "wrangler" ? "cloudflare/wrangler.prod.jsonc" : outputTab === "cli" ? "Terminal" : ".env (Node 22+)"}</span>
                    <button type="button" className={s.copyBtn} onClick={() => copyText("snippet", activeSnippet)}>
                      {copiedId === "snippet" ? <Check size={13} /> : <Copy size={13} />}{" "}
                      {copiedId === "snippet" ? "Copied" : "Copy"}
                    </button>
                  </div>
                  <pre className={s.codePre}>
                    <code>{activeSnippet}</code>
                  </pre>
                </div>

                <div style={{ marginTop: 18, display: "flex", flexWrap: "wrap", gap: 10 }}>
                  <a href={AUDREN.cloudflareDeployGatewayUrl} target="_blank" rel="noreferrer" className="btn-ink">
                    Deploy Starter on Cloudflare <ArrowUpRight size={14} />
                  </a>
                  <a href={AUDREN.githubGateway} target="_blank" rel="noreferrer" className="btn-secondary">
                    Gateway Source <ArrowUpRight size={14} />
                  </a>
                </div>
              </div>
            </div>
          </div>
        </section>

        {/* LIVE GATEWAY READINESS TESTER */}
        <section className={s.sectionAlt} id="tester">
          <div className="container">
            <div className={s.sectionIntro}>
              <h2>Verify any live Gateway &amp; open it in the Web Vault.</h2>
              <p>
                Paste your deployed Worker URL (or test our live Mainnet / Devnet reference gateways) to check protocol
                parity, operator funding, buffer readiness, and dynamic multi-asset quoting.
              </p>
            </div>

            <div className={s.ledgerCell} style={{ maxWidth: 820 }}>
              <div style={{ display: "flex", gap: 8, flexWrap: "wrap", alignItems: "center" }}>
                <input
                  type="url"
                  value={testUrl}
                  onChange={(e) => {
                    probeSeqRef.current += 1;
                    setProbing(false);
                    setTestUrl(e.target.value);
                    setProbeChecks(null);
                    setProbeInfo(null);
                    setProbeError(null);
                    setProbedUrl(null);
                  }}
                  placeholder="https://my-audren-gateway.workers.dev"
                  style={{ ...INPUT_STYLE, flex: "1 1 320px" }}
                />
                <button type="button" className="btn-ink" onClick={() => runLiveProbe()} disabled={probing}>
                  <ShieldCheck size={14} /> {probing ? "Checking…" : "Run readiness check"}
                </button>
              </div>
              <div style={{ display: "flex", gap: 8, marginTop: 10, flexWrap: "wrap" }}>
                <button
                  type="button"
                  className="btn-secondary"
                  style={{ padding: "4px 10px", fontSize: 12 }}
                  onClick={() => {
                    setTestUrl(AUDREN.mainnetGatewayUrl);
                    runLiveProbe(AUDREN.mainnetGatewayUrl);
                  }}
                >
                  Check Mainnet Gateway
                </button>
                <button
                  type="button"
                  className="btn-secondary"
                  style={{ padding: "4px 10px", fontSize: 12 }}
                  onClick={() => {
                    setTestUrl(AUDREN.devnetGatewayUrl);
                    runLiveProbe(AUDREN.devnetGatewayUrl);
                  }}
                >
                  Check Devnet Gateway
                </button>
              </div>

              {probeError && (
                <div style={{ marginTop: 14, padding: 12, border: "1px solid #d9534f", borderRadius: 6, fontSize: 13, color: "#9c2b28" }}>
                  <strong>Could not reach gateway:</strong> {probeError}
                </div>
              )}

              {probeChecks && (
                <div style={{ marginTop: 16, display: "flex", flexDirection: "column", gap: 10 }}>
                  {probeChecks.map((c) => (
                    <div
                      key={c.label}
                      style={{
                        display: "flex",
                        gap: 10,
                        alignItems: "flex-start",
                        padding: "10px 12px",
                        border: "1px solid var(--rule)",
                        borderRadius: 6,
                        background: "var(--paper)",
                      }}
                    >
                      {c.ok ? (
                        <CheckCircle2 size={16} color="#1a7f4b" style={{ flexShrink: 0, marginTop: 2 }} />
                      ) : (
                        <XCircle size={16} color="#c0392b" style={{ flexShrink: 0, marginTop: 2 }} />
                      )}
                      <div style={{ fontSize: 13 }}>
                        <div style={{ fontWeight: 600 }}>{c.label}</div>
                        <div style={{ color: "var(--ink-muted)", marginTop: 2 }}>{c.detail}</div>
                        {!c.ok && c.fix && (
                          <div style={{ color: "#9c2b28", marginTop: 4 }}>
                            <strong>Fix:</strong> {c.fix}
                          </div>
                        )}
                      </div>
                    </div>
                  ))}
                  {probeInfo && probedUrl && probeChecks.every((c) => c.ok) && (
                    <div style={{ marginTop: 6 }}>
                      <Link
                        href={`/demo/?gateway=${encodeURIComponent(probedUrl)}&cluster=${encodeURIComponent(probeInfo.cluster)}`}
                        className="btn-ink"
                      >
                        Open in Web Vault <ArrowUpRight size={14} />
                      </Link>
                    </div>
                  )}
                </div>
              )}
            </div>
          </div>
        </section>

        {/* API CONTRACT REFERENCE (Last, per usefulness-first rule #5!) */}
        <section className={s.section}>
          <div className="container">
            <div className={s.sectionIntro}>
              <h2>Standard <code>audren-gateway/v1</code> HTTP endpoints.</h2>
              <p>Every independent gateway implements the same seven routes and passes <code>@audren-xyz/gateway-conformance</code>.</p>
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
                    <td>Advertises cluster, program ID, pool PDA, <code>mintPolicy</code>, <code>pricingMode</code>, auto-ATA/buffer flags, and pooled buffers.</td>
                  </tr>
                  <tr>
                    <td className={s.tableLead}><code>GET /v1/health</code></td>
                    <td>Syncs directly from Solana RPC and returns verified roots, operator SOL balance, and <code>ready / blockers[]</code>.</td>
                  </tr>
                  <tr>
                    <td className={s.tableLead}><code>POST /v1/quote</code></td>
                    <td>Inspects any SPL or Token-2022 mint on-chain, derives per-mint fee ATAs automatically, and quotes fees + one-time ATA rent.</td>
                  </tr>
                  <tr>
                    <td className={s.tableLead}><code>POST /v1/witness</code></td>
                    <td>Supplies a fresh Depth-30 nullifier witness pair (2 × 1,040 B = 2,080 B total; cross-verified locally by wallets).</td>
                  </tr>
                  <tr>
                    <td className={s.tableLead}><code>POST /v1/relay/vault</code></td>
                    <td>Enforces fee policy before chunk 0, auto-provisions buffers &amp; missing ATAs atomically, and confirms settlement (supports idempotent <code>operationId</code>).</td>
                  </tr>
                  <tr>
                    <td className={s.tableLead}><code>POST /v1/relay/card</code></td>
                    <td>Relays a signed 1-TX Everyday Spending Card transaction (Classic SPL · 5,000 lamports base Solana fee + optional priority/operator fee).</td>
                  </tr>
                  <tr>
                    <td className={s.tableLead}><code>GET /v1/operations/:id</code></td>
                    <td>Recovers confirmed or in-progress status and transaction signatures after a network drop.</td>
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
