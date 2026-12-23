import Link from "next/link";
import { ArrowLeft } from "lucide-react";
import { CopyableId } from "@/components/CopyableId";
import { SiteHeader } from "@/components/SiteHeader";
import { SiteFooter } from "@/components/SiteFooter";
import { AUDREN, solscanAccountHref } from "@/lib/protocol";
import { buildPageMetadata } from "@/lib/metadata";
import s from "@/components/SubpageShell.module.css";

export const metadata = buildPageMetadata({
  title: "Terms & Protocol Register",
  description:
    "Open-source Apache-2.0 license, pre-audit notice, and verified Solana sBPFv3 ELF, WASM prover, SDK, and Gateway artifact register for Audren.",
  path: "/terms/",
});

export default function TermsPage() {
  return (
    <div className={`page-shell ${s.page}`}>
      <SiteHeader current="terms" />
      <main id="main" tabIndex={-1}>
        <section className={s.hero}>
          <div className="container">
            <div className={s.heroSingle}>
              <Link href="/" className={s.backLink}>
                <ArrowLeft size={14} aria-hidden="true" /> Overview
              </Link>
              <h1>Terms &amp; open-source register.</h1>
              <p className={s.heroLead}>
                Audren is open-source Apache-2.0 software provided as-is without warranty. The protocol is pre-audit—back
                up your recovery seed and treat mainnet funds accordingly.
              </p>
            </div>
          </div>
        </section>

        <section className={s.section}>
          <div className="container">
            <div className={s.tableWrap}>
              <table className={`${s.table} ${s.registerTable}`}>
                <thead>
                  <tr>
                    <th>Artifact</th>
                    <th>Version / Size</th>
                    <th>Digest / Identifier</th>
                  </tr>
                </thead>
                <tbody>
                  <tr>
                    <td className={s.tableLead}>Solana Program (Mainnet &amp; Devnet)</td>
                    <td><code>PROTOCOL_VERSION = {AUDREN.protocolVersion} · Apache-2.0</code></td>
                    <td>
                      <CopyableId
                        value={AUDREN.programId}
                        href={solscanAccountHref(AUDREN.programId)}
                        copyLabel="Copy Audren Solana Program ID"
                        breakAll
                      />
                    </td>
                  </tr>
                  <tr>
                    <td className={s.tableLead}>Solana sBPFv3 Binary (<code>audren.so</code>)</td>
                    <td><code>{AUDREN.programSizeBytes.toLocaleString()} B</code></td>
                    <td><CopyableId value={AUDREN.programSha256} copyLabel="Copy audren.so SHA-256" breakAll /></td>
                  </tr>
                  <tr>
                    <td className={s.tableLead}>Browser WASM Prover (<code>audren_prover.wasm</code>)</td>
                    <td><code>{AUDREN.wasmBytes.toLocaleString()} B · 0 B setup</code></td>
                    <td><CopyableId value={AUDREN.wasmSha256} copyLabel="Copy WASM prover SHA-256" breakAll /></td>
                  </tr>
                  <tr>
                    <td className={s.tableLead}>TypeScript SDK</td>
                    <td><code>@audren-xyz/sdk@{AUDREN.publishedSdkVersion}</code></td>
                    <td><code>ESM · /prover · /idl · /worker</code></td>
                  </tr>
                  <tr>
                    <td className={s.tableLead}>Gateway Contract</td>
                    <td><code>{AUDREN.gatewayApiVersion}</code></td>
                    <td><code>Cloudflare Workers + Node 22+</code></td>
                  </tr>
                </tbody>
              </table>
            </div>
          </div>
        </section>
      </main>
      <SiteFooter current="terms" />
    </div>
  );
}
