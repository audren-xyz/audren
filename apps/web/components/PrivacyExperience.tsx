import Link from 'next/link'
import { ArrowLeft, ArrowRight } from 'lucide-react'
import { SiteHeader } from '@/components/SiteHeader'
import { SiteFooter } from '@/components/SiteFooter'
import styles from '@/components/SubpageShell.module.css'
import { DataBoundaryMap } from '@/components/motion/DataBoundaryMap'

export function PrivacyExperience() {
  return (
    <div className={`page-shell ${styles.page}`}>
      <SiteHeader current="privacy" />

      <main>
        {/* HERO */}
        <section className={styles.hero}>
          <div className="container">
          <Link href="/" className={styles.backLink}>
            <ArrowLeft size={13} /> audren.xyz
          </Link>
          <div className={styles.heroSingle}>
            <h1>Privacy notice</h1>
            <p className={styles.heroLead}>
              Local key custody, on-chain privacy, and privacy from an infrastructure operator are
              three separate properties. This page maps exactly what stays on your device, what
              service providers can observe, and what lands on Solana.
            </p>
          </div>
          </div>
        </section>

        {/* VISUAL 3-ZONE DATA BOUNDARY MAP */}
        <section className={styles.section}>
          <div className="container">
          <div className={styles.sectionIntro}>
            <div>
              <h2>Three separate visibility zones.</h2>
            </div>
            <p>
              audren.xyz loads zero advertising or third-party analytics scripts. Using the web app
              still sends ordinary network requests to hosting, RPC, routing, and optional Gateway
              infrastructure.
            </p>
          </div>

          <div className={styles.diagramStage}>
            <div className={styles.stageHead}>
              <span className={styles.stageTitle}>
                Data boundary map: browser, infrastructure, and Solana
              </span>
              <span className={styles.stageMeta}>Spending keys never leave your device</span>
            </div>
            <DataBoundaryMap />
          </div>
          </div>
        </section>

        {/* DETAILED DISCLOSURES: BALANCED 2-COLUMN ROW + FULL-WIDTH PROVIDERS CARD */}
        <section className={styles.sectionAlt}>
          <div className="container">
            <div className={styles.ledger2}>
              <article className={`${styles.ledgerCell} ${styles.ledgerCellHighlight}`}>
                <span className={styles.cellIndex}>Local custody</span>
                <h3>Local keys, storage &amp; exports</h3>
                <ul className={styles.dashList}>
                  <li>The wallet derives keys, decrypts notes, generates 192-byte BLS12-381 Groth16 proofs in a dedicated Web Worker, and checks receipt openings locally in your browser.</li>
                  <li>Spending keys and viewing keys are never included in ordinary RPC, swap, or Gateway requests, and your master seed stays in RAM only (zeroized on lock or tab close; optional encrypted backup files use PBKDF2-SHA256 at 600,000 iterations plus AES-256-GCM).</li>
                  <li>Synced wallet state and custom token metadata are cached in browser IndexedDB (<code>audren_vault_store</code>) encrypted at rest with AES-256-GCM under domain-separated SHA-256 keys derived from the hash-derived nullifier key (<code>nk</code>, which has no public curve point), binding <code>spend_pk</code> as AEAD AAD under SHA-256-hashed storage keys.</li>
                  <li>Post-quantum confidentiality boundaries: Hash-based note ownership, hybrid post-quantum confidentiality for supported recipient memos, and classical BLS12-381 spend soundness. Third-party recipient memos use 1-tx hybrid post-quantum X-Wing (ML-KEM-768 + X25519 + SHA3-256) stored in <code>KemEnvelopePage</code>; static self-owned deposits, change, and <code>audren-bearer/v2</code> (<code>audb1…</code>) bearer memos use symmetric <code>nk</code>-keyed ChaCha20-Poly1305 (self-owned dynamic swap outputs and partial-fill refunds use <code>nk</code>-derived XOR masks stamped on-chain), and all hosted endpoints (<code>audren.xyz</code>, <code>www.audren.xyz</code>, <code>gateway.audren.xyz</code>, <code>devnet-gateway.audren.xyz</code>) enforce TLS 1.3 minimum with hybrid post-quantum <code>X25519MLKEM768</code> (RFC 10024) preferred for supporting clients (classical <code>X25519</code> fallback when needed) and automated 90-day ECDSA <code>P-256</code> edge leaf certificates under Let&apos;s Encrypt <code>YE2</code> P-384 CA chains (clearing the February 23, 2027 Windows and March 15, 2027 Chrome &amp; Edge P-256 CA cutoffs). Compact <code>aud1…</code> short addresses resolve their X-Wing key by querying on-chain <code>KemKeyRegistry</code> via RPC (the Web Vault caches your own confirmed registration locally and pads uncached lookups with fresh CSPRNG decoy PDAs, though an RPC observer can still distinguish existing registry accounts from empty ones); share a full <code>audpq1…</code> address when you want zero RPC lookup metadata. Export an encrypted portable backup (PBKDF2-SHA256 600k + AES-256-GCM) so recovery stays intact across future Solana PQ wallet migrations.</li>
                  <li>Non-secret browser state lives in <code>localStorage</code> (last selected wallet name <code>audren_last_wallet_name</code>, custom Gateway URL per cluster, and hashed per-wallet flags for signature-determinism verification, local KEM registration cache, and vault-scoped <code>DefiSessionKeypair</code> index); origin-scoped custom Gateway auth headers (<code>x-api-key</code> or <code>Bearer</code> JWT), active Mode 3 holdings proofs, and ambiguous-send recovery guards live strictly in <code>sessionStorage</code> and clear on origin switch or tab close.</li>
                  <li>Exporting a backup, single-note receipt, viewing key, or Mode 3 holdings proof deliberately shares the information inside that export; any recipient can retain or redistribute it. Mode 3 live unspentness checks disclose backing note nullifier(s) to the verifier, who can observe when that specific note is later spent on-chain unless you rotate it via a private self-transfer.</li>
                  <li>The site loads zero advertising or third-party analytics scripts, and token metadata lookup (<code>/api/tokens/resolve</code>) queries only unknown public wallet mints (never shielded mints) with zero external logo fetches.</li>
                </ul>
              </article>

              <article className={styles.ledgerCell}>
                <span className={styles.cellIndex}>On-chain boundaries</span>
                <h3>Intentional public entry &amp; exit</h3>
                <ul className={styles.dashList}>
                  <li>A deposit from a public wallet exposes its funding account, token, amount, and output record.</li>
                  <li>A withdrawal exposes its destination, token, and amount; <code>ExecViaEscrow</code> exposes the target DeFi program, mints, routed amounts, and output record; any stateful borrow or perp position opened by a deterministic session wallet (<code>DefiSessionKeypair</code>) remains public on that Solana protocol.</li>
                  <li>Private transfer proofs hide the spent input note and keep the token and amount inside commitments under a fresh recipient key, while GlobalRootHistory ring indices, X-Wing capsule count (0 to 2), nullifiers, timing, and the fee payer remain public. If you pay fees yourself, your wallet is that fee payer.</li>
                  <li>Concealing input selection does not guarantee that public information or external observations cannot connect transactions.</li>
                </ul>
                <div className={styles.cellFoot}>
                  <Link href="/faq" className={styles.textLink}>
                    Read effective-anonymity FAQ <ArrowRight size={13} />
                  </Link>
                </div>
              </article>
            </div>

            <article className={`${styles.ledgerCell} ${styles.ledgerFull}`}>
              <span className={styles.cellIndex}>Providers &amp; gateways</span>
              <h3>Gateway, aggregator &amp; host metadata</h3>
              <ul className={`${styles.dashList} ${styles.dashListTwoCol}`}>
                <li>Gateways are 100% optional: anyone can clone and deploy an open-source <code>audren-xyz/gateway</code> instance with their own rules, submit directly with their own wallet, or fund a one-time burner wallet (from an external SOL source or a one-time <code>WITHDRAW_FLAG_UNWRAP_WSOL</code> withdrawal paid by an already-funded wallet or Gateway) so subsequent spends pay Solana transaction fees, priority fees, and rent directly via RPC with zero ongoing gateway involvement.</li>
                <li>The web app sends its ordinary Solana RPC reads (using default strict fresh per-sync CSPRNG Rendezvous HRW decoy-padded batches and full 9,824 B MemoPages), public wallet token lookups, multi-aggregator swap requests (<code>/api/swap/*</code> across Jupiter, DFlow, OKX, Titan, Bedrock, and bloXroute via <code>AudrenSwapRouter</code>), and directly paid transactions through the <code>audren.xyz</code> Cloudflare Worker. That worker enforces same-origin POST CSRF checks, applies transient isolate-RAM rolling IP rate limits, and observes your IP with connected public wallet lookups, scanned pool pages, direct broadcasts, and swap quote parameters. Swap aggregators receive only the token mints, net amount, slippage, and shared pool escrow shard PDA (never your wallet, <code>audpq1…</code>/<code>aud1…</code> address, or keys). To avoid the hosted web proxy, self-host <code>apps/web</code> or use an SDK with your own RPC.</li>
                <li>Audren’s hosted Mainnet Gateway (<code>gateway.audren.xyz</code>, the default Mainnet endpoint in <code>/demo/</code>) runs standalone <code>audren-xyz/gateway</code> (<code>audren-gateway/v1</code>) with Cloudflare Worker observability disabled (<code>observability: {'{ enabled: false }'}</code>), GeoIP country blocking (CU, IR, KP, SY), and signed OFAC SDN screening via R2 (<code>SCREENING_BUCKET</code>); optional R2 audit logging is supported by the open-source codebase and is not bound on the hosted instance. Inside its Durable Object SQLite store, rate-limit counters and short-lived pending reservations store IP addresses only as digests keyed with a random salt held strictly in DO RAM and rotated every UTC day (authenticated caller quotas also key by caller ID, never raw IPs), while the in-flight nullifier lock, open-page lock, and pre-broadcast confirmation ledger omit IP and reservation columns completely (reconciling pending broadcasts asynchronously and pruning expired records via a 24-hour safety-net window).</li>
                <li>Devnet Web Vault traffic uses an isolated standalone Gateway (<code>devnet-gateway.audren.xyz</code>) with separate keys and state that likewise runs with Cloudflare Worker observability disabled, GeoIP country blocking (CU, IR, KP, SY), signed OFAC SDN screening via R2 (<code>SCREENING_BUCKET</code>), and no R2 audit bucket bound. The optional no-wallet Devnet Sandbox signs faucet deposits and private sandbox relays directly inside the <code>audren.xyz</code> Worker (<code>/api/devnet/deposit</code> and <code>/api/relay/submit</code>). Any Gateway still observes your IP and submitted transaction together while processing it.</li>
                <li>Because <code>audren.xyz</code> and the default hosted endpoints are run by the same operator, using the defaults lets one party observe both surfaces. Pointing the Web Vault to your own self-hosted Gateway (or another operator’s Gateway) and your own RPC splits those views cleanly.</li>
              </ul>
              <div className={styles.cellFoot}>
                <Link href="/gateways" className={styles.textLink}>
                  Deploy your own Gateway <ArrowRight size={13} />
                </Link>
              </div>
            </article>
          </div>
        </section>

        {/* CLOSING */}
        <section className={styles.closing}>
          <div className={`container ${styles.closingInner}`}>
            <div>
              <h2>Verify how every instruction behaves on-chain.</h2>
              <p>
                Read the full cryptographic specification or inspect live transactions directly on
                Solscan.
              </p>
            </div>
            <div className={styles.closingActions}>
              <Link href="/architecture" className="btn-paper">
                Protocol specification
              </Link>
              <Link href="/terms" className={styles.closingLink}>
                Protocol terms <ArrowRight size={15} />
              </Link>
            </div>
          </div>
        </section>
      </main>

      <SiteFooter current="privacy" />
    </div>
  )
}
