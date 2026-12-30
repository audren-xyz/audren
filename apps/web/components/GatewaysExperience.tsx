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
  formatTokenAmount,
  generateEd25519Signer,
  getWellKnownTokens,
  shortMintLabel,
  SolanaRpcClient,
  SYSTEM_PROGRAM_ID,
  WSOL_MINT,
  type GatewayHealth,
  type GatewayInfo,
  type GatewayQuoteResponse,
} from "@audren-xyz/sdk";
import { SiteHeader } from "@/components/SiteHeader";
import { SiteFooter } from "@/components/SiteFooter";
import { useCopyText } from "./useCopyText";
import { gatewaySettings, gatewayWranglerConfig, isValidBase58Pubkey } from "@/lib/gateway-settings";
import { WalletGateway } from "@/lib/gateway-fee";
import { checkGatewayUrl, explainOperationError, gatewayReported } from "@/lib/gateway-url";
import { AUDREN } from "@/lib/protocol";
import { gatewayAmount } from "@/lib/withdrawal-plan";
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
  const [selectedMints, setSelectedMints] = useState<string[]>(() =>
    getWellKnownTokens("mainnet-beta")
      .slice(0, 3)
      .map((t) => t.mint),
  );
  const [customMintInput, setCustomMintInput] = useState("");
  const [customMintError, setCustomMintError] = useState<string | null>(null);

  const [generatedKey, setGeneratedKey] = useState<{
    publicKey: string;
    secretJson: string;
    exported: boolean;
    confirmedSaved: boolean;
  } | null>(null);
  const [operatorBalanceSol, setOperatorBalanceSol] = useState<string | null>(null);
  const [operatorBalanceError, setOperatorBalanceError] = useState<string | null>(null);
  const [checkingBal, setCheckingBal] = useState(false);

  // Mainnet built-in natively priced assets (SOL + verified USD stablecoins); any other token needs LIVE_PRICE_MINTS or MINT_RATES_JSON.
  const BUILTIN_PRICED_MINTS = new Set<string>([
    SYSTEM_PROGRAM_ID,
    WSOL_MINT,
    "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v", // USDC
    "Es9vMFrzaCERmJfrF4H2FYD4KCoNkY11McCe8BenwNYB", // USDT
    "2b1kV6DkPAnxd5ixfnxCpjxmKwqjjaYmCZfHsFu24GXo", // PYUSD
    "USDSwr9ApdHk5bvJKMjzff41FfuX8bSxdKcR81vTwcA", // USDS
    "2u1tszSeqZ3qBWF3uNGPFc8TzMk2tdiwknnRMWGWjGWH", // USDG
  ]);
  const [livePricedMints, setLivePricedMints] = useState<string[]>(() =>
    getWellKnownTokens("mainnet-beta")
      .slice(0, 10)
      .map((t) => t.mint)
      .filter((m) => !BUILTIN_PRICED_MINTS.has(m)),
  );

  // Advanced overrides (all optional — only written to generated config when non-default!)
  const [feeOwner, setFeeOwner] = useState("");
  const [marginPct, setMarginPct] = useState("5");
  const [maxConcurrentProofs, setMaxConcurrentProofs] = useState(4);
  const [priceOracle, setPriceOracle] = useState<"jupiter" | "static">("jupiter");
  const [staticSolUsd, setStaticSolUsd] = useState("");
  const [dailyCapSol, setDailyCapSol] = useState("0.25");
  const [corsOrigins, setCorsOrigins] = useState("*");
  const [customRates, setCustomRates] = useState<CustomRateRow[]>([]);
  const [rateMintInput, setRateMintInput] = useState("");
  const [rateUsdInput, setRateUsdInput] = useState("");
  const [rateError, setRateError] = useState<string | null>(null);

  // Output tabs & copy state
  const [outputTab, setOutputTab] = useState<"wrangler" | "cli" | "node">("wrangler");
  const [confirmReplacement, setConfirmReplacement] = useState(false);
  // Keep copy status tied to the public identifier, including across delayed browser prompts.
  const secretCopy = useCopyText(generatedKey?.publicKey ?? "", () => generatedKey?.secretJson ?? "");
  const addressCopy = useCopyText(generatedKey?.confirmedSaved ? generatedKey.publicKey : "");

  // Live Gateway Readiness Tester
  const [testUrl, setTestUrl] = useState<string>(AUDREN.mainnetGatewayUrl);
  const [probedUrl, setProbedUrl] = useState<string | null>(null);
  const [probing, setProbing] = useState(false);
  const [probeChecks, setProbeChecks] = useState<ProbeCheck[] | null>(null);
  const [probeInfo, setProbeInfo] = useState<GatewayInfo | null>(null);
  const [probeError, setProbeError] = useState<{ kind: "validation" | "network"; message: string } | null>(null);

  const clusterTokens = getWellKnownTokens(cluster);
  const settings = gatewaySettings({ cluster, pricingMode, priceOracle, feeOwner, dailyCapSol, marginPct, staticSolUsd, corsOrigins });
  const { errors, firstInvalid, marginPct: effectiveMarginPct } = settings;
  function focusInvalidSetting() {
    if (!firstInvalid) return;
    const input = document.querySelector<HTMLInputElement>(`[name="${firstInvalid}"]`);
    const section = input?.closest("details");
    if (section) section.open = true;
    input?.focus({ preventScroll: true });
    input?.scrollIntoView({ block: "center" });
  }
  // Working SOL balance: ~0.10 SOL covers 1 active relay + next ledger page, plus ~0.06 SOL per extra concurrent relay (section "Operator balance" of https://github.com/audren-xyz/gateway).
  const suggestedStartSol = (0.1 + Math.max(0, maxConcurrentProofs - 1) * 0.06).toFixed(2);
  const balSeqRef = useRef(0);

  function handleGenerateKeypair() {
    if (generatedKey && !confirmReplacement) {
      setConfirmReplacement(true);
      return;
    }
    balSeqRef.current += 1;
    setCheckingBal(false);
    const { signer, secretKey64 } = generateEd25519Signer();
    setConfirmReplacement(false);
    secretCopy.dismiss();
    addressCopy.dismiss();
    setGeneratedKey({
      publicKey: signer.publicKey,
      secretJson: JSON.stringify(Array.from(secretKey64)),
      exported: false,
      confirmedSaved: false,
    });
    setOperatorBalanceSol(null);
    setOperatorBalanceError(null);
  }

  function handleDownloadKeypair() {
    if (!generatedKey) return;
    const targetPubkey = generatedKey.publicKey;
    const blob = new Blob([generatedKey.secretJson], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `audren-gateway-operator-${targetPubkey.slice(0, 6)}.json`;
    a.click();
    URL.revokeObjectURL(url);
    secretCopy.dismiss();
    setGeneratedKey((prev) => (prev && prev.publicKey === targetPubkey ? { ...prev, exported: true } : prev));
  }

  async function handleCheckOperatorBalance() {
    if (!generatedKey) return;
    const seq = ++balSeqRef.current;
    setCheckingBal(true);
    setOperatorBalanceError(null);
    try {
      const rpcUrl = cluster === "devnet" ? "/api/rpc/devnet" : "/api/rpc/mainnet";
      const rpc = new SolanaRpcClient(rpcUrl);
      const lamports = await rpc.getBalance(generatedKey.publicKey, "confirmed");
      if (seq !== balSeqRef.current) return;
      if (lamports > 0n && lamports < 100_000n) {
        setOperatorBalanceSol("<0.0001");
      } else {
        setOperatorBalanceSol(formatTokenAmount(lamports, 9, 4));
      }
    } catch {
      if (seq !== balSeqRef.current) return;
      setOperatorBalanceSol(null);
      setOperatorBalanceError("RPC balance check failed — try again in a moment.");
    } finally {
      if (seq === balSeqRef.current) setCheckingBal(false);
    }
  }

  function toggleAllowlistMint(mint: string) {
    setSelectedMints((prev) => {
      if (prev.includes(mint)) {
        if (prev.length <= 1) return prev;
        return prev.filter((m) => m !== mint);
      }
      return [...prev, mint];
    });
  }

  function addCustomAllowlistMint() {
    const m = customMintInput.trim();
    if (!isValidBase58Pubkey(m)) {
      setCustomMintError("Enter a valid 32-byte Base58 Solana mint address.");
      return;
    }
    setCustomMintError(null);
    if (!selectedMints.includes(m)) setSelectedMints((prev) => [...prev, m]);
    setCustomMintInput("");
  }

  function addCustomRate() {
    const mint = rateMintInput.trim();
    const usd = Number(rateUsdInput);
    if (!isValidBase58Pubkey(mint)) {
      setRateError("Enter a valid 32-byte Base58 Solana mint address.");
      return;
    }
    if (!Number.isFinite(usd) || usd <= 0) {
      setRateError("Enter a positive USD price greater than 0.");
      return;
    }
    setRateError(null);
    setCustomRates((prev) => [...prev.filter((r) => r.mint !== mint), { mint, usdPrice: String(usd) }]);
    setRateMintInput("");
    setRateUsdInput("");
  }

  const probeSeqRef = useRef(0);
  const vars: Record<string, string> = {
    CLUSTER: cluster,
    PRICING_MODE: pricingMode,
    MINT_POLICY: mintPolicy,
  };
  if (maxConcurrentProofs !== 4) vars.MAX_CONCURRENT_PROOFS = String(maxConcurrentProofs);
  if (mintPolicy === "allowlist") {
    vars.SUPPORTED_MINTS = (selectedMints.length > 0 ? selectedMints : [WSOL_MINT]).join(",");
  }
  Object.assign(vars, settings.vars);
  const customRateMints = new Set(customRates.map((r) => r.mint));
  if (pricingMode === "cost-recovery" && cluster === "mainnet-beta" && priceOracle === "jupiter") {
    const effectiveLivePriceMints = (
      mintPolicy === "allowlist"
        ? selectedMints.filter((m) => !BUILTIN_PRICED_MINTS.has(m) && !customRateMints.has(m))
        : livePricedMints.filter((m) => !BUILTIN_PRICED_MINTS.has(m) && !customRateMints.has(m))
    );
    if (effectiveLivePriceMints.length > 0) {
      vars.LIVE_PRICE_MINTS = effectiveLivePriceMints.join(",");
    }
  }
  if (pricingMode === "cost-recovery" && customRates.length > 0) {
    const rateObj: Record<string, { usdPrice: number }> = {};
    for (const r of customRates) rateObj[r.mint] = { usdPrice: Number(r.usdPrice) };
    vars.MINT_RATES_JSON = JSON.stringify(rateObj);
  }

  const wranglerConfig = gatewayWranglerConfig(cluster, vars);

  const cliCommands = `# 1. Clone the standalone Audren Gateway repo and build
git clone https://github.com/audren-xyz/gateway.git
cd gateway && pnpm install && pnpm -r build
cd cloudflare

# 2. Save the wrangler.prod.jsonc shown in Tab 1, then attach your secrets
#    (Epoch 0 PDAs, fee-payer address, SPL & Token-2022 fee ATAs, and temporary ProofBuf PDAs derive automatically!)
#    Note: Solana's public endpoints (mainnet and devnet) answer HTTP 403 to every request from a Cloudflare Worker.
#    Use a dedicated RPC (e.g. QuickNode, Helius, Triton, or Alchemy) with sufficient sendTransaction throughput.
npx wrangler secret put RELAYER_SECRET_KEY --config wrangler.prod.jsonc
npx wrangler secret put SOLANA_RPC_URL --config wrangler.prod.jsonc

# 3. Deploy to Cloudflare Workers and verify live conformance
npx wrangler deploy --config wrangler.prod.jsonc
npx @audren-xyz/gateway-conformance https://<your-worker>.workers.dev --require-ready

# 4. Before you publish the address: put the Gateway on your own domain. Add this line to wrangler.prod.jsonc
#      "routes": [{ "pattern": "gateway.example.com", "custom_domain": true }],
#    deploy again, and add a Cloudflare rate-limiting rule for that hostname. With a route set, the workers.dev
#    address is switched off, so nobody can go around the rule. Do not set "workers_dev": true.
npx wrangler deploy --config wrangler.prod.jsonc`;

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

  const activeSnippet = firstInvalid ? "" : outputTab === "wrangler" ? wranglerConfig : outputTab === "cli" ? cliCommands : nodeEnv;
  const snippetCopy = useCopyText(activeSnippet);
  const cliCopy = useCopyText("solana-keygen new -o operator-keypair.json");

  async function runLiveProbe(targetUrl?: string) {
    const seq = ++probeSeqRef.current;
    const checked = checkGatewayUrl(targetUrl ?? testUrl);
    if (!checked.ok) {
      setProbing(false);
      setProbeError({ kind: "validation", message: checked.reason });
      setProbeChecks(null);
      setProbeInfo(null);
      setProbedUrl(null);
      return;
    }
    const raw = checked.baseUrl;
    setProbing(true);
    setProbeError(null);
    setProbeChecks(null);
    setProbeInfo(null);
    setProbedUrl(raw);
    const results: ProbeCheck[] = [];
    try {
      const client = new WalletGateway(raw);
      const info: GatewayInfo = await client.info();
      if (seq !== probeSeqRef.current) return;
      setProbeInfo(info);
      results.push({
        label: "Protocol & direct Solana RPC sync",
        ok: info.protocol === "audren-gateway/v1" && info.zeroIndexerGma === true,
        detail: gatewayReported(
          `${info.protocol} · ${info.cluster} · epoch ${info.epoch} · mintPolicy=${info.mintPolicy ?? "allowlist"} · pricing=${info.pricingMode ?? "cost-recovery"}`,
        ),
        fix: "Deploy the current version of audren-xyz/gateway.",
      });
      results.push({
        label: "Audren Program ID match",
        ok: info.programId === AUDREN.programId,
        detail: info.programId === AUDREN.programId ? `Matches ${shortMintLabel(info.programId)}` : gatewayReported(`program ${info.programId}`),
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
        const blockerText = health.blockers?.join(" ") ?? "";
        const contextualFix =
          blockerText.length > 0
            ? `Resolve the blocker(s) reported by /v1/health above (for example, check RELAYER_SECRET_KEY, operator SOL balance >= ${suggestedStartSol} SOL, GatewayState Durable Object binding, or config vars).`
            : `Attach RELAYER_SECRET_KEY via wrangler secret put and fund at least ${suggestedStartSol} SOL.`;
        results.push({
          label: "Operator signer, balance & zero-lockup relay",
          ok: Boolean(isReady),
          detail: gatewayReported(
            isReady
              ? `ready to relay (${info.relayMode ?? "operator-signed"} · ${balSol} · nextSeq=${health.nextSeq} · auto-ATA=${info.autoCreateAtas !== false ? "on" : "off"} · checkpoints=${health.checkpointSeqs?.length ?? 0})`
              : blockerText || `relay mode is ${info.relayMode ?? "passthrough"}`,
          ),
          fix: contextualFix,
        });
      } catch (healthErr) {
        if (seq !== probeSeqRef.current) return;
        results.push({
          label: "Operator signer, balance & zero-lockup relay",
          ok: false,
          detail: explainOperationError(healthErr),
          fix: "Check /v1/health and ensure SOLANA_RPC_URL is reachable from the Worker.",
        });
      }
      const catalogMints = getWellKnownTokens(info.cluster === "devnet" ? "devnet" : "mainnet-beta");
      const nonWsolSupported = info.supportedMints.find((m) => m !== WSOL_MINT && m !== SYSTEM_PROGRAM_ID);
      const nonWsolCatalog = catalogMints.find((t) => t.mint !== WSOL_MINT)?.mint;
      const quoteMint =
        nonWsolSupported ??
        (info.mintPolicy === "any" ? nonWsolCatalog : undefined) ??
        info.supportedMints[0] ??
        nonWsolCatalog ??
        WSOL_MINT;
      try {
        const q: GatewayQuoteResponse = await client.quote({ operation: "spend", mint: quoteMint, hasXwing: false });
        if (seq !== probeSeqRef.current) return;
        const qFeeAtomic = gatewayAmount(q.totalFeeAtomic);
        const isSponsoredQuote = qFeeAtomic === 0n;
        const catalogEntry = catalogMints.find((t) => t.mint === quoteMint);
        const quoteDecimals =
          typeof q.mintDecimals === "number"
            ? q.mintDecimals
            : quoteMint === WSOL_MINT || quoteMint === SYSTEM_PROGRAM_ID
              ? 9
              : catalogEntry?.decimals;
        const quoteSymbol =
          quoteMint === SYSTEM_PROGRAM_ID
            ? "SOL"
            : quoteMint === WSOL_MINT
              ? "WSOL"
              : (catalogEntry?.symbol ?? shortMintLabel(quoteMint));
        let formattedQuote: string;
        if (isSponsoredQuote) {
          formattedQuote = `0 ${quoteSymbol}`;
        } else if (quoteDecimals === undefined) {
          formattedQuote = `${qFeeAtomic.toString()} atomic units (${quoteSymbol})`;
        } else {
          const shortFmt = formatTokenAmount(qFeeAtomic, quoteDecimals, Math.min(quoteDecimals, 6));
          const preciseFmt =
            shortFmt === "0" && qFeeAtomic > 0n
              ? formatTokenAmount(qFeeAtomic, quoteDecimals, quoteDecimals)
              : shortFmt;
          formattedQuote = `${preciseFmt} ${quoteSymbol}`;
        }
        results.push({
          label: "Multi-asset quote, price oracle & automatic fee ATA",
          ok: Boolean(q.quoteId && (isSponsoredQuote || q.feeAta)),
          detail: isSponsoredQuote
            ? `Quoted ${formattedQuote} (sponsored)`
            : `Quoted ${formattedQuote} · fee account ${shortMintLabel(q.feeAta)}${q.feeAtaExists === false ? " (created by the first relay that pays into it)" : ""} · ${gatewayReported(`pricing source ${q.pricingSource ?? "not stated"}`)}`,
          fix: "Verify SOLANA_RPC_URL and Jupiter price feed (or SOL_PRICE_USD) are reachable.",
        });
      } catch (quoteErr) {
        if (seq !== probeSeqRef.current) return;
        results.push({
          label: "Multi-asset quote, price oracle & automatic fee ATA",
          ok: false,
          detail: explainOperationError(quoteErr),
          fix: "Check PRICE_ORACLE / SOL_PRICE_USD / SOLANA_RPC_URL configuration on the gateway.",
        });
      }
      if (seq !== probeSeqRef.current) return;
      setProbeChecks(results);
    } catch (err) {
      if (seq !== probeSeqRef.current) return;
      if (results.length > 0) setProbeChecks(results);
      setProbeError({ kind: "network", message: explainOperationError(err) });
    } finally {
      if (seq === probeSeqRef.current) setProbing(false);
    }
  }

  return (
    <div className={`page-shell ${s.page}`}>
      <SiteHeader current="gateways" />
      <main id="main" tabIndex={-1}>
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
                Cloudflare Workers or Node 22+, with no database or indexer to set up.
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
                <span>Proof Buffers</span>
                <span>Auto-closed on settle</span>
              </div>
              <div className={s.heroMetaCell}>
                <span>Asset Support</span>
                <span>Compatible SPL &amp; Token-2022</span>
              </div>
              <div className={s.heroMetaCell}>
                <span>Worker Bundle</span>
                <span>About 1 MB · 0.3 MB gzipped</span>
              </div>
            </div>
          </div>
        </section>

        <section className={s.section} id="builder">
          <div className="container">
            <div className={s.sectionIntro}>
              <h2>Gateway Policy Builder.</h2>
              <p>
                Epoch PDAs, fee-payer address, fee token accounts, and temporary proof buffers are derived
                automatically from <code>RELAYER_SECRET_KEY</code>.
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
                      This tab keeps your keypair in memory. Save a copy before leaving or refreshing the page.
                      The configuration and URL never include your secret.
                    </p>
                    <div style={{ display: "flex", flexWrap: "wrap", gap: 8, marginTop: 12 }}>
                      <button type="button" className="btn-ink" onClick={handleGenerateKeypair} disabled={confirmReplacement}>
                        <KeyRound size={14} /> {generatedKey ? "Generate another keypair" : "Generate operator keypair"}
                      </button>
                      <button
                        type="button"
                        className="btn-secondary"
                        onClick={cliCopy.copy}
                      >
                        {cliCopy.status === "copied" ? <Check size={13} /> : <Copy size={13} />} {cliCopy.status === "copied" ? "Command copied" : "Copy Solana CLI command"}
                      </button>
                      {cliCopy.status === "manual" && (
                        <span role="status" style={{ overflowWrap: "anywhere" }}>
                          Clipboard blocked. Copy <code>solana-keygen new -o operator-keypair.json</code> manually.
                        </span>
                      )}
                    </div>

                    {generatedKey && confirmReplacement && (
                      <div className="empty-vault-notice" style={{ marginTop: 12 }} role="group" aria-label="Replace operator keypair">
                        <span role="alert">
                          <strong>Replace this keypair?</strong> The current key will be removed from this tab.
                          Keep a saved copy to access its funds. Replacing it here won’t move funds or update a running gateway.
                        </span>
                        <button type="button" className="btn-secondary" onClick={() => setConfirmReplacement(false)}>Keep current keypair</button>
                        <button type="button" className="btn-ink" onClick={handleGenerateKeypair}>Replace keypair</button>
                      </div>
                    )}

                    {generatedKey && (
                      <div
                        style={{
                          marginTop: 12,
                          padding: 14,
                          border: "1px solid var(--rule)",
                          borderRadius: 6,
                          background: "var(--sheet)",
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
                              const targetPubkey = generatedKey.publicKey;
                              if (await secretCopy.copy()) {
                                setGeneratedKey((p) => (p && p.publicKey === targetPubkey ? { ...p, exported: true } : p));
                              }
                            }}
                          >
                            {secretCopy.status === "copied" ? <Check size={13} /> : <Copy size={13} />}
                            <span aria-live="polite">{secretCopy.status === "copied" ? "Secret JSON copied" : "Copy secret JSON"}</span>
                          </button>
                          <button type="button" className="btn-secondary" onClick={handleDownloadKeypair}>
                            <Download size={13} /> Download keypair .json
                          </button>
                        </div>
                        {secretCopy.status === "manual" && (
                          <span role="status" style={{ fontSize: 13, color: "var(--vermilion)" }}>
                            Clipboard blocked. Choose Download keypair .json to save the current key.
                          </span>
                        )}

                        {generatedKey.exported && (
                          <label style={{ display: "flex", alignItems: "center", gap: 8, fontSize: 12.5, color: "var(--ink)", cursor: "pointer" }}>
                            <input
                              type="checkbox"
                              checked={generatedKey.confirmedSaved}
                              onChange={(e) => {
                                const targetPubkey = generatedKey.publicKey;
                                const checked = e.target.checked;
                                setGeneratedKey((p) => (p && p.publicKey === targetPubkey ? { ...p, confirmedSaved: checked } : p));
                              }}
                            />
                            <span>
                              I have saved the secret JSON for <code>{shortMintLabel(generatedKey.publicKey)}</code> offline before funding it.
                            </span>
                          </label>
                        )}

                        {generatedKey.exported && generatedKey.confirmedSaved ? (
                          <div style={{ display: "flex", flexDirection: "column", gap: 6, fontSize: 13 }}>
                            <span className={s.compareLabel}>Fund this operator address with at least {suggestedStartSol} SOL ({cluster})</span>
                            <div style={{ display: "flex", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
                              <code style={{ fontSize: 12, wordBreak: "break-all" }}>{generatedKey.publicKey}</code>
                              <button
                                type="button"
                                className="btn-secondary"
                                style={{ padding: "4px 8px", fontSize: 12 }}
                                onClick={addressCopy.copy}
                              >
                                {addressCopy.status === "copied" ? "Copied" : "Copy address"}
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
                            {addressCopy.status === "manual" && (
                              <span role="status">Clipboard blocked. Select and copy the operator address above.</span>
                            )}
                            {operatorBalanceError && (
                              <span role="alert" style={{ fontSize: 12.5, color: "var(--vermilion)" }}>{operatorBalanceError}</span>
                            )}
                            <span style={{ fontSize: 12.5, color: "var(--muted)" }}>
                              Covers {maxConcurrentProofs} relay{maxConcurrentProofs === 1 ? "" : "s"} at the same time: mostly proof-account rent that comes back when each one settles, plus fees. One relay at a time needs 0.10 SOL (0.065 SOL minimum without page openings).
                            </span>
                          </div>
                        ) : (
                          <span style={{ fontSize: 12.5, color: "var(--muted)" }}>
                            Copy or download the secret JSON above and confirm you saved it to reveal the deposit address safely.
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
                        color: "var(--muted)",
                        display: "flex",
                        gap: 8,
                        alignItems: "flex-start",
                      }}
                    >
                      <Sparkles size={15} style={{ flexShrink: 0, marginTop: 2 }} />
                      <span>
                        <strong>Automatic account setup:</strong> Your Gateway derives and creates fee token accounts
                        (Classic SPL &amp; compatible Token-2022) on first use and closes temporary proof buffers on
                        settlement.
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
                              aria-pressed={cluster === c}
                              className={cluster === c ? "btn-ink" : "btn-secondary"}
                              onClick={() => {
                                if (c === cluster) return;
                                setCluster(c);
                                balSeqRef.current += 1;
                                setCheckingBal(false);
                                setOperatorBalanceSol(null);
                                setOperatorBalanceError(null);
                                setSelectedMints(
                                  getWellKnownTokens(c)
                                    .slice(0, c === "devnet" ? 2 : 3)
                                    .map((t) => t.mint),
                                );
                                setCustomRates([]);
                                setRateError(null);
                                setPriceOracle(c === "devnet" ? "static" : "jupiter");
                                setStaticSolUsd("");
                                setRateMintInput("");
                                setRateUsdInput("");
                                setCustomMintInput("");
                                setCustomMintError(null);
                              }}
                            >
                              {c === "mainnet-beta" ? "Mainnet" : "Devnet"}
                            </button>
                          ))}
                        </div>
                      </div>

                      <div>
                        <span className={s.compareLabel}>Fee Policy</span>
                        <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(220px, 1fr))", gap: 10, marginTop: 6 }}>
                          <button
                            type="button"
                            aria-pressed={pricingMode === "cost-recovery"}
                            onClick={() => setPricingMode("cost-recovery")}
                            style={{
                              textAlign: "left",
                              padding: 12,
                              borderRadius: 6,
                              border: pricingMode === "cost-recovery" ? "1.5px solid var(--vault)" : "1px solid var(--rule)",
                              background: pricingMode === "cost-recovery" ? "var(--vault-tint)" : "var(--sheet)",
                              cursor: "pointer",
                            }}
                          >
                            <div style={{ fontWeight: 600, fontSize: 13.5, color: pricingMode === "cost-recovery" ? "var(--vault)" : "var(--ink)" }}>
                              Recover costs{effectiveMarginPct !== null && effectiveMarginPct > 0 ? ` + ${effectiveMarginPct}%` : ""}
                            </div>
                            <div style={{ fontSize: 12, color: "var(--muted)", marginTop: 4, lineHeight: 1.45 }}>
                              Recommended. Prices SOL, verified USD stablecoins, and opted-in liquid tokens (<code>LIVE_PRICE_MINTS</code>) or fixed rates; rejects underpaid proofs before upload.
                            </div>
                          </button>
                          <button
                            type="button"
                            aria-pressed={pricingMode === "subsidized"}
                            onClick={() => setPricingMode("subsidized")}
                            style={{
                              textAlign: "left",
                              padding: 12,
                              borderRadius: 6,
                              border: pricingMode === "subsidized" ? "1.5px solid var(--vault)" : "1px solid var(--rule)",
                              background: pricingMode === "subsidized" ? "var(--vault-tint)" : "var(--sheet)",
                              cursor: "pointer",
                            }}
                          >
                            <div style={{ fontWeight: 600, fontSize: 13.5, color: pricingMode === "subsidized" ? "var(--vault)" : "var(--ink)" }}>Free / Subsidized ($0 user fee)</div>
                            <div style={{ fontSize: 12, color: "var(--muted)", marginTop: 4, lineHeight: 1.45 }}>
                              Relays compatible SPL or Token-2022 mints at $0 fee (heavy 2-step swaps still cover their refundable escrow/ticket rent). {errors.dailyCapSol ? "Correct the daily spending cap below." : `The daily cap is ${dailyCapSol.trim()} SOL.`} Two fifths each cover relays and new ledger pages, and one fifth covers free Card payments. A relay that needs a used-up part is refused until 00:00 UTC.
                            </div>
                          </button>
                        </div>
                      </div>

                      <div>
                        <span className={s.compareLabel}>Accepted Assets</span>
                        <div style={{ display: "flex", gap: 8, marginTop: 6, flexWrap: "wrap" }}>
                          <button
                            type="button"
                            aria-pressed={mintPolicy === "any"}
                            className={mintPolicy === "any" ? "btn-ink" : "btn-secondary"}
                            onClick={() => setMintPolicy("any")}
                          >
                            Compatible SPL &amp; Token-2022 (Recommended)
                          </button>
                          <button
                            type="button"
                            aria-pressed={mintPolicy === "allowlist"}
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
                                const isLastSelected = on && selectedMints.length <= 1;
                                return (
                                  <button
                                    key={tok.mint}
                                    type="button"
                                    aria-pressed={on}
                                    disabled={isLastSelected}
                                    title={isLastSelected ? "Keep at least one token selected in allowlist mode." : undefined}
                                    onClick={() => toggleAllowlistMint(tok.mint)}
                                    className={on ? "btn-ink" : "btn-secondary"}
                                    style={{ padding: "5px 10px", fontSize: 12, opacity: isLastSelected ? 0.8 : 1 }}
                                  >
                                    {on ? "✓ " : ""}
                                    {tok.symbol}
                                  </button>
                                );
                              })}
                              {selectedMints
                                .filter((m) => !clusterTokens.slice(0, 10).some((t) => t.mint === m))
                                .map((m) => {
                                  const isLastSelected = selectedMints.length <= 1;
                                  return (
                                    <button
                                      key={m}
                                      type="button"
                                      disabled={isLastSelected}
                                      title={isLastSelected ? "Keep at least one token selected in allowlist mode." : undefined}
                                      aria-label={`Remove custom mint ${m}`}
                                      onClick={() => toggleAllowlistMint(m)}
                                      className="btn-ink"
                                      style={{ padding: "5px 10px", fontSize: 12, fontFamily: "var(--font-mono)", opacity: isLastSelected ? 0.8 : 1 }}
                                    >
                                      ✓ {shortMintLabel(m)} {isLastSelected ? "" : "×"}
                                    </button>
                                  );
                                })}
                            </div>
                            <div style={{ display: "flex", gap: 6, alignItems: "stretch" }}>
                              <input
                                name="customAllowlistMint"
                                onKeyDown={(event) => {
                                  if (event.key === "Enter" && !event.nativeEvent.isComposing) {
                                    event.preventDefault();
                                    addCustomAllowlistMint();
                                  }
                                }}
                                aria-label="Custom SPL or Token-2022 allowlist mint address"
                                type="text"
                                value={customMintInput}
                                onChange={(e) => {
                                  setCustomMintInput(e.target.value);
                                  if (customMintError) setCustomMintError(null);
                                }}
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
                            {customMintError && (
                              <span role="alert" style={{ fontSize: 12, color: "var(--vermilion)" }}>{customMintError}</span>
                            )}
                          </div>
                        )}
                      </div>
                    </div>
                  </div>

                  {/* ADVANCED OVERRIDES */}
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
                        <span className={s.compareLabel}>Cold Fee Wallet (<code>FEE_OWNER</code> — defaults to relayer key)</span>
                        <input
                          name="feeOwner"
                          aria-invalid={Boolean(errors.feeOwner)}
                          aria-describedby={errors.feeOwner ? "feeOwner-error" : undefined}
                          type="text"
                          value={feeOwner}
                          onChange={(e) => setFeeOwner(e.target.value)}
                          placeholder="Auto-derived from RELAYER_SECRET_KEY (ATAs still derive automatically)"
                          style={INPUT_STYLE}
                        />
                        {errors.feeOwner && (
                          <span id="feeOwner-error" role="alert" style={{ fontSize: 11.5, color: "var(--vermilion)" }}>
                            {errors.feeOwner}
                          </span>
                        )}
                      </label>

                      <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(180px, 1fr))", gap: 10 }}>
                        {pricingMode === "cost-recovery" ? (
                          <label style={{ display: "flex", flexDirection: "column", gap: 4, fontSize: 13 }}>
                            <span className={s.compareLabel}>Operator Margin (%)</span>
                            <input
                              name="marginPct"
                              aria-invalid={Boolean(errors.marginPct)}
                              aria-describedby={errors.marginPct ? "marginPct-error" : undefined}
                              type="text"
                              inputMode="decimal"
                              value={marginPct}
                              onChange={(e) => setMarginPct(e.target.value)}
                              style={INPUT_STYLE}
                            />
                            {errors.marginPct && (
                              <span id="marginPct-error" role="alert" style={{ fontSize: 11.5, color: "var(--vermilion)" }}>
                                {errors.marginPct}
                              </span>
                            )}
                          </label>
                        ) : null}
                        <label style={{ display: "flex", flexDirection: "column", gap: 4, fontSize: 13 }}>
                          <span className={s.compareLabel}>Daily out-of-pocket cap (SOL per UTC day)</span>
                          <input
                            name="dailyCapSol"
                            aria-invalid={Boolean(errors.dailyCapSol)}
                            aria-describedby={errors.dailyCapSol ? "dailyCapSol-error" : undefined}
                            type="text"
                            inputMode="decimal"
                            value={dailyCapSol}
                            onChange={(e) => setDailyCapSol(e.target.value)}
                            style={INPUT_STYLE}
                          />
                          {!errors.dailyCapSol && Number(dailyCapSol) === 0 && (
                            <span role="status" style={{ color: "var(--muted)" }}>Zero leaves no daily budget for sponsored transactions.</span>
                          )}
                          {errors.dailyCapSol && (
                            <span id="dailyCapSol-error" role="alert" style={{ fontSize: 11.5, color: "var(--vermilion)" }}>
                              {errors.dailyCapSol}
                            </span>
                          )}
                        </label>
                        <label style={{ display: "flex", flexDirection: "column", gap: 4, fontSize: 13 }}>
                          <span className={s.compareLabel}>Max Concurrent Relays ({maxConcurrentProofs})</span>
                          <input
                            name="maxConcurrentProofs"
                            type="range"
                            min={1}
                            max={32}
                            value={maxConcurrentProofs}
                            onChange={(e) => setMaxConcurrentProofs(Number(e.target.value))}
                          />
                        </label>
                      </div>

                      {pricingMode === "cost-recovery" && (
                        <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(180px, 1fr))", gap: 10 }}>
                          <label style={{ display: "flex", flexDirection: "column", gap: 4, fontSize: 13 }}>
                            <span className={s.compareLabel}>Live Price Source (<code>PRICE_ORACLE</code>)</span>
                            <select
                              name="priceOracle"
                              value={cluster === "devnet" ? "static" : priceOracle}
                              disabled={cluster === "devnet"}
                              onChange={(e) => setPriceOracle(e.target.value as "jupiter" | "static")}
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
                                ? cluster === "devnet" ? "Static SOL/USD rate (optional)" : "Static SOL/USD rate (required)"
                                : "SOL/USD Rate (live Jupiter v3)"}
                            </span>
                            <input
                              name="staticSolUsd"
                              aria-invalid={Boolean(errors.staticSolUsd)}
                              aria-describedby={errors.staticSolUsd ? "staticSolUsd-error" : undefined}
                              type="text"
                              inputMode="decimal"
                              disabled={priceOracle !== "static"}
                              value={priceOracle === "static" ? staticSolUsd : ""}
                              onChange={(e) => setStaticSolUsd(e.target.value)}
                              placeholder={
                                priceOracle === "static"
                                  ? cluster === "mainnet-beta"
                                    ? "Enter positive SOL/USD rate"
                                    : "Optional (defaults to 150 on Devnet)"
                                  : "Fetched live from Jupiter Price API v3"
                              }
                              style={{
                                ...INPUT_STYLE,
                                opacity: priceOracle === "static" ? 1 : 0.6,
                              }}
                            />
                            {errors.staticSolUsd && (
                              <span id="staticSolUsd-error" role="alert" style={{ fontSize: 11.5, color: "var(--vermilion)" }}>
                                {errors.staticSolUsd}
                              </span>
                            )}
                          </label>
                        </div>
                      )}

                      {pricingMode === "cost-recovery" && cluster === "mainnet-beta" && priceOracle === "jupiter" && mintPolicy === "any" && (
                        <div style={{ display: "flex", flexDirection: "column", gap: 6 }}>
                          <span className={s.compareLabel}>Opt-In Live-Priced Tokens (<code>LIVE_PRICE_MINTS</code>)</span>
                          <div style={{ display: "flex", flexWrap: "wrap", gap: 6 }}>
                            {clusterTokens
                              .slice(0, 10)
                              .filter((t) => !BUILTIN_PRICED_MINTS.has(t.mint))
                              .map((tok) => {
                                const on = livePricedMints.includes(tok.mint);
                                return (
                                  <button
                                    key={tok.mint}
                                    type="button"
                                    aria-pressed={on}
                                    className={on ? "btn-ink" : "btn-secondary"}
                                    style={{ padding: "4px 9px", fontSize: 12 }}
                                    onClick={() =>
                                      setLivePricedMints((prev) =>
                                        prev.includes(tok.mint) ? prev.filter((m) => m !== tok.mint) : [...prev, tok.mint],
                                      )
                                    }
                                  >
                                    {on ? "✓ " : ""}
                                    {tok.symbol}
                                  </button>
                                );
                              })}
                          </div>
                          <span style={{ fontSize: 12, color: "var(--muted)" }}>
                            SOL and verified USD stablecoins (USDC, USDT, PYUSD, USDS, USDG) price automatically; selected tokens above are written to <code>LIVE_PRICE_MINTS</code>.
                          </span>
                        </div>
                      )}

                      {pricingMode === "cost-recovery" && (
                        <div style={{ display: "flex", flexDirection: "column", gap: 6 }}>
                          <span className={s.compareLabel}>Custom Fixed Token Rates (<code>MINT_RATES_JSON</code>)</span>
                          <div style={{ display: "flex", flexWrap: "wrap", gap: 6, alignItems: "stretch" }}>
                            <input
                              name="customRateMint"
                              onKeyDown={(event) => {
                                if (event.key === "Enter" && !event.nativeEvent.isComposing) {
                                  event.preventDefault();
                                  addCustomRate();
                                }
                              }}
                              aria-label="Custom token rate mint address"
                              type="text"
                              value={rateMintInput}
                              onChange={(e) => {
                                setRateMintInput(e.target.value);
                                if (rateError) setRateError(null);
                              }}
                              placeholder="SPL / Token-2022 mint"
                              style={{ ...INPUT_STYLE, flex: "1 1 180px", minWidth: 160 }}
                            />
                            <input
                              name="customRateUsd"
                              onKeyDown={(event) => {
                                if (event.key === "Enter" && !event.nativeEvent.isComposing) {
                                  event.preventDefault();
                                  addCustomRate();
                                }
                              }}
                              aria-label="Custom token USD price"
                              type="number"
                              step="0.01"
                              value={rateUsdInput}
                              onChange={(e) => {
                                setRateUsdInput(e.target.value);
                                if (rateError) setRateError(null);
                              }}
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
                          {rateError && (
                            <span role="alert" style={{ fontSize: 11.5, color: "var(--vermilion)" }}>{rateError}</span>
                          )}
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
                                aria-label={`Remove custom rate for ${shortMintLabel(r.mint)}`}
                                style={{ padding: "3px 6px" }}
                                onClick={() => setCustomRates((prev) => prev.filter((x) => x.mint !== r.mint))}
                              >
                                <Trash2 size={12} aria-hidden="true" />
                              </button>
                            </div>
                          ))}
                        </div>
                      )}

                      <label style={{ display: "flex", flexDirection: "column", gap: 4, fontSize: 13 }}>
                        <span className={s.compareLabel}>Allowed CORS Origins (<code>CORS_ORIGINS</code>)</span>
                        <input
                          name="corsOrigins"
                          aria-invalid={Boolean(errors.corsOrigins)}
                          aria-describedby={errors.corsOrigins ? "corsOrigins-error" : undefined}
                          type="text"
                          value={corsOrigins}
                          onChange={(e) => setCorsOrigins(e.target.value)}
                          placeholder="* or https://app.example.com"
                          style={INPUT_STYLE}
                        />
                        {errors.corsOrigins && (
                          <span id="corsOrigins-error" role="alert" style={{ fontSize: 11.5, color: "var(--vermilion)" }}>
                            {errors.corsOrigins}
                          </span>
                        )}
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
                      ["cli", "Deploy in three steps"],
                      ["node", "Node 22+ (.env)"],
                    ] as const
                  ).map(([id, label]) => (
                    <button
                      key={id}
                      type="button"
                      aria-pressed={outputTab === id}
                      className={outputTab === id ? "btn-ink" : "btn-secondary"}
                      style={{ padding: "6px 11px", fontSize: 12.5 }}
                      onClick={() => setOutputTab(id)}
                    >
                      {label}
                    </button>
                  ))}
                </div>

                {firstInvalid ? (
                  <div role="status" className="gateway-correction">
                    <strong>Correct the settings before deploying</strong>
                    <span>{errors[firstInvalid]}</span>
                    <button type="button" className="btn-secondary" onClick={focusInvalidSetting}>Review field</button>
                  </div>
                ) : (
                  <div className={s.codePanel}>
                    <div className={s.codeBar}>
                      <span>{outputTab === "wrangler" ? "cloudflare/wrangler.prod.jsonc" : outputTab === "cli" ? "Terminal" : ".env (Node 22+)"}</span>
                      <button type="button" className={s.copyBtn} onClick={snippetCopy.copy}>
                        {snippetCopy.status === "copied" ? <Check size={13} /> : <Copy size={13} />}{" "}
                        {snippetCopy.status === "copied" ? "Copied" : "Copy"}
                      </button>
                    </div>
                    {snippetCopy.status === "manual" && (
                      <span role="status" style={{ display: "block", padding: "12px 20px 0", color: "var(--paper)", fontSize: 14 }}>
                        Clipboard blocked. Select the text below and copy it manually.
                      </span>
                    )}
                    <pre className={s.codePre} tabIndex={0}>
                      <code>{activeSnippet}</code>
                    </pre>
                  </div>
                )}

                <div style={{ marginTop: 18, display: "flex", flexDirection: "column", gap: 8 }}>
                  <div style={{ display: "flex", flexWrap: "wrap", gap: 10 }}>
                    <a href={AUDREN.cloudflareDeployGatewayUrl} target="_blank" rel="noreferrer" className="btn-ink">
                      Deploy Default Template on Cloudflare <ArrowUpRight size={14} />
                    </a>
                    <a href={AUDREN.githubGateway} target="_blank" rel="noreferrer" className="btn-secondary">
                      Gateway Source <ArrowUpRight size={14} />
                    </a>
                  </div>
                  <span style={{ fontSize: 12, color: "var(--muted)" }}>
                    The one-click button deploys the repository&apos;s default template. To apply custom builder settings above, paste the generated <code>wrangler.prod.jsonc</code> into <code>cloudflare/</code> and deploy with Wrangler.
                  </span>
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
              <form
                noValidate
                aria-busy={probing}
                onSubmit={(event) => {
                  event.preventDefault();
                  if (!probing && testUrl.trim()) void runLiveProbe();
                }}
                style={{ display: "flex", gap: 8, flexWrap: "wrap", alignItems: "center" }}
              >
                <input
                  name="gatewayProbeUrl"
                  aria-invalid={probeError?.kind === "validation"}
                  aria-describedby={probeError ? "gateway-probe-error" : undefined}
                  aria-label="Gateway URL to test"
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
                <button type="submit" className="btn-ink" disabled={probing || !testUrl.trim()}>
                  <ShieldCheck size={14} /> {probing ? "Checking…" : "Run readiness check"}
                </button>
              </form>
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
                <div id="gateway-probe-error" role="alert" style={{ marginTop: 14, padding: 12, border: "1px solid var(--vermilion)", background: "var(--vermilion-tint)", borderRadius: 6, fontSize: 13, color: "var(--vermilion)" }}>
                  <strong>{probeError.kind === "validation" ? "Invalid gateway URL:" : "Could not reach gateway:"}</strong>{" "}
                  {probeError.message}
                </div>
              )}

              {probeChecks && (
                <div role="status" style={{ marginTop: 16, display: "flex", flexDirection: "column", gap: 10 }}>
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
                        <CheckCircle2 size={16} color="var(--vault)" style={{ flexShrink: 0, marginTop: 2 }} />
                      ) : (
                        <XCircle size={16} color="var(--vermilion)" style={{ flexShrink: 0, marginTop: 2 }} />
                      )}
                      <div style={{ fontSize: 13 }}>
                        <div style={{ fontWeight: 600 }}>{c.label}</div>
                        <div style={{ color: "var(--muted)", marginTop: 2 }}>{c.detail}</div>
                        {!c.ok && c.fix && (
                          <div style={{ color: "var(--vermilion)", marginTop: 4 }}>
                            <strong>Fix:</strong> {c.fix}
                          </div>
                        )}
                      </div>
                    </div>
                  ))}
                  {probeInfo && probedUrl && probeChecks.every((c) => c.ok) && (
                    <div style={{ marginTop: 6 }}>
                      {probeInfo.cluster === "localnet" ? (
                        <span style={{ fontSize: 12.5, color: "var(--muted)" }}>
                          Localnet gateway verified — connect via <code>@audren-xyz/sdk</code> or{" "}
                          <code>@audren-xyz/gateway-conformance</code> (the hosted Web Vault targets Mainnet and Devnet).
                        </span>
                      ) : (
                        <Link
                          href={probedUrl === (probeInfo.cluster === "devnet" ? AUDREN.devnetGatewayUrl : AUDREN.mainnetGatewayUrl)
                            ? `/demo/?cluster=${probeInfo.cluster}`
                            : `/demo/?gateway=${encodeURIComponent(probedUrl)}&cluster=${encodeURIComponent(probeInfo.cluster)}`}
                          className="btn-ink"
                        >
                          Open in Web Vault <ArrowUpRight size={14} />
                        </Link>
                      )}
                    </div>
                  )}
                </div>
              )}
            </div>
          </div>
        </section>

        {/* API CONTRACT REFERENCE */}
        <section className={s.section}>
          <div className="container">
            <div className={s.sectionIntro}>
              <h2>Standard <code>audren-gateway/v1</code> HTTP endpoints.</h2>
              <p>Every independent gateway implements the seven required routes (plus optional <code>GET /v1/ledger/pages</code>) and passes <code>@audren-xyz/gateway-conformance</code>.</p>
            </div>
            <div className={s.tableWrap} tabIndex={0} role="region" aria-label="Gateway HTTP endpoints">
              <table className={s.table}>
                <thead>
                  <tr>
                    <th scope="col">Route</th>
                    <th scope="col">Purpose</th>
                  </tr>
                </thead>
                <tbody>
                  <tr>
                    <td className={s.tableLead}><code>GET /v1/info</code></td>
                    <td>Advertises cluster, program ID, epoch PDAs, <code>mintPolicy</code>, <code>pricingMode</code>, <code>autoCreateAtas</code>, adaptive tx size/signer settings, concurrent slots, and active page cursors.</td>
                  </tr>
                  <tr>
                    <td className={s.tableLead}><code>GET /v1/health</code></td>
                    <td>Syncs directly from Solana RPC (<code>getMultipleAccounts</code>, incl. <code>NullifierPage</code>), returning verified forest root, operator SOL balance, and <code>ready / blockers[]</code>.</td>
                  </tr>
                  <tr>
                    <td className={s.tableLead}><code>POST /v1/quote</code></td>
                    <td>Inspects any compatible SPL or Token-2022 mint on-chain, derives per-mint fee destinations automatically, and quotes fees + one-time ATA rent.</td>
                  </tr>
                  <tr>
                    <td className={s.tableLead}><code>POST /v1/witness</code></td>
                    <td>Supplies fresh Depth-30 IMT shard non-membership witnesses (76–1,036 B/input, cross-verified locally by wallets).</td>
                  </tr>
                  <tr>
                    <td className={s.tableLead}><code>POST /v1/relay/vault</code></td>
                    <td>Verifies proofs locally in WASM before uploading, enforces fee policy, adaptively chunks proofs (4 / 8 / 12 kB), auto-closes temporary ProofBuf, and confirms settlement.</td>
                  </tr>
                  <tr>
                    <td className={s.tableLead}><code>POST /v1/relay/card</code></td>
                    <td>Relays a signed Spending Card transaction (Native SOL, Classic SPL &amp; compatible Token-2022 · 0.000005 SOL base fee + optional operator fee).</td>
                  </tr>
                  <tr>
                    <td className={s.tableLead}><code style={{ whiteSpace: "nowrap" }}>GET /v1/operations/:id</code></td>
                    <td>Recovers confirmed or in-progress status and transaction signatures after a network drop.</td>
                  </tr>
                  <tr>
                    <td className={s.tableLead}><code style={{ whiteSpace: "nowrap" }}>GET /v1/ledger/pages</code></td>
                    <td>Optional public read-only route serving paginated raw on-chain <code>LeafPage</code>, <code>NullifierPage</code>, <code>CompactMemoPage</code>, and <code>CiphertextPage</code> snapshots (with optional <code>snapshotId</code> pinning); when an RPC reader is provided, wallets verify leaf and nullifier pages against on-chain roots and covered memo/mail prefixes against rolling SHA-256 heads in <code>PoolConfig</code>, fetching mutable active pages and any uncovered records directly from their RPC.</td>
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
