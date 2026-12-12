import type { Metadata } from 'next'
import Link from 'next/link'
import { ArrowLeft, ArrowRight, ArrowUpRight } from 'lucide-react'
import { SiteHeader } from '@/components/SiteHeader'
import { SiteFooter } from '@/components/SiteFooter'
import { AUDREN, explorerAddress, solscanAddress } from '@/lib/protocol'
import { breadcrumbList, jsonLdScript, pageAlternates } from '@/lib/seo'
import styles from '@/components/SubpageShell.module.css'

export const metadata: Metadata = {
  title: 'Protocol Terms, Security & Mainnet Verification',
  description:
    'Apache-2.0 non-custodial terms, pre-audit & authority disclosures, OtterSec Verified Build hash, and Mainnet PDA register for AUDRBK6k...VSv3 on Solana.',
  alternates: pageAlternates('https://audren.xyz/terms/'),
  openGraph: {
    title: 'Protocol Terms, Security & Mainnet Verification · Audren',
    description:
      'Apache-2.0 non-custodial software notice, pre-audit and ceremony disclosures, and Mainnet verified-build register for Audren on Solana.',
    url: 'https://audren.xyz/terms/',
    siteName: 'Audren',
    type: 'website',
    images: [{ url: '/og-image.png', width: 1280, height: 640, alt: 'Audren Protocol Terms & Verification Register' }],
  },
  twitter: {
    card: 'summary_large_image',
    title: 'Protocol Terms, Security & Mainnet Verification · Audren',
    description:
      'Apache-2.0 terms, pre-audit disclosures, OtterSec verified build hash, and Mainnet PDA verification table for Audren.',
    images: ['/og-image.png'],
  },
}

const TERMS_JSON_LD = jsonLdScript({
  '@context': 'https://schema.org',
  '@graph': [
    breadcrumbList([
      { name: 'Audren', url: 'https://audren.xyz/' },
      { name: 'Protocol Terms & Verification', url: 'https://audren.xyz/terms/' },
    ]),
    {
      '@type': 'WebPage',
      name: 'Audren Protocol Terms, Security Disclosures & Mainnet Verification Register',
      url: 'https://audren.xyz/terms/',
      publisher: { '@id': 'https://audren.xyz/#organization' },
    },
  ],
})

export default function TermsPage() {
  return (
    <div className={`page-shell ${styles.page}`}>
      <script
        type="application/ld+json"
        dangerouslySetInnerHTML={{ __html: TERMS_JSON_LD }}
      />
      <SiteHeader current="terms" />

      <main>
        {/* HERO */}
        <section className={styles.hero}>
          <div className="container">
          <Link href="/" className={styles.backLink}>
            <ArrowLeft size={13} /> audren.xyz
          </Link>
          <div className={styles.heroSingle}>
            <h1>Protocol terms</h1>
            <p className={styles.heroLead}>
              Effective December 2026. Open-source software notice, self-custody responsibilities,
              and independent verification checklist for audren.xyz and the Audren Solana program.
            </p>
          </div>
          </div>
        </section>

        {/* 3-PILLAR TERMS LEDGER */}
        <section className={styles.section}>
          <div className="container">
          <div className={styles.ledger3}>
            <article className={styles.ledgerCell}>
              <span className={styles.cellIndex}>Scope</span>
              <h3>Informational specification</h3>
              <p className={styles.cellLead}>
                audren.xyz publishes open technical documentation, on-chain deployment records, an
                interactive browser wallet interface, and open-source SDK references for the Audren
                Solana program.
              </p>
              <ul className={styles.dashList}>
                <li>Nothing on this site constitutes financial, legal, tax, or investment advice.</li>
                <li>Software and hosted web endpoints are provided as-is without warranty of merchantability, uptime, or fitness for a particular purpose.</li>
                <li>Third-party DEX aggregators (Jupiter, DFlow, OKX, Titan, Bedrock, bloXroute), external Solana DeFi programs called through <code>ExecViaEscrow</code>, and independent <code>audren-gateway/v1</code> operators are separate services governed by their own policies, smart contracts, liquidity, and availability.</li>
              </ul>
            </article>

            <article className={`${styles.ledgerCell} ${styles.ledgerCellHighlight}`}>
              <span className={styles.cellIndex}>Custody &amp; license</span>
              <h3>Non-custodial Apache-2.0 software</h3>
              <p className={styles.cellLead}>
                Audren on-chain code and client libraries are released as non-custodial open-source
                software under the Apache-2.0 license: under the currently deployed program, no
                operator key can spend your notes, though the mutable single-key Solana BPF upgrade
                authority can replace the program binary directly until migrated to a hardware
                multisig or made immutable.
              </p>
              <ul className={styles.dashList}>
                <li>During pre-audit releases, the Solana BPF Upgradeable Loader upgrade authority can replace the program binary directly (the loader itself does not enforce a timelock). Pool #0 governance de-escalation, VaultGuard cap loosening, authority transfer, and in-place verifying-key rotation are enforced by <code>PoolState</code>&rsquo;s on-chain selective timelock (<code>timelock_delay_slots</code>). Cryptographic posture: Hash-based note ownership, hybrid post-quantum confidentiality for supported recipient memos, and classical BLS12-381 spend soundness. Because BLS12-381 spend soundness is treated explicitly as an interim classical curve, the upgrade authority is intentionally kept mutable (planned for hardware multisig plus Q1 2027 Solana PQ Recovery Keys) so an emergency freeze or future STARK cutover remains possible; see the <a href={AUDREN.cryptoResponseUrl} target="_blank" rel="noreferrer" className={styles.textLink}>Post-Quantum Security &amp; Cryptographic Response Guide</a>. Verify the deployed hash below before use.</li>
                <li>The pool authority cannot spend notes. Under a soft pause (<code>PAUSE_SOFT</code>), deposits, private sends, DeFi CPIs, and partial exits halt while 100% full exits remain open with read-only <code>GlobalRootHistory</code> for notes within their mint&rsquo;s <code>VaultGuard</code> <code>max_single_tx</code> ceiling (governance never renounces authority while finite caps remain active). In a cryptographic soundness emergency, the pool authority, a delegated <code>PoolGuardian</code> (which can escalate pause and cancel queued timelocked actions, and is auto-revoked on <code>AcceptAuthority</code>), or a permissionless provably unsatisfiable <code>TripSoundnessCanary</code> forgery proof can engage <code>PAUSE_HARD_FREEZE</code> immediately, halting all outflows until the pool authority unpauses (subject to <code>timelock_delay_slots</code>); per-mint <code>VaultGuard</code> rolling caps (~12.8 h window at 200 ms slots) rate-limit outflows per window (tightening immediately, loosening via timelock), and <code>UpdatePool(RotateVk)</code> enables timelocked in-place verifying-key rotation.</li>
                <li>Both authorities are currently one operator key (<code style={{ wordBreak: 'break-all' }}>{AUDREN.operatorAuthority}</code>), not a multisig.</li>
                <li>Token-2022 mints with <code>PermanentDelegate</code> are rejected on-chain for shared vault solvency, and <code>NonTransferable</code> mints are rejected by Token-2022 and SDK preflight; token issuers keep their own freeze authority, pausable mint, or upgradable transfer hook controls over the shared vault account for that token and so over every Audren holder of it.</li>
                <li>Users and institutions are solely responsible for safeguarding master seeds, viewing keys, and auditor keys.</li>
                <li>Users are solely responsible for tax reporting and regulatory compliance within their jurisdictions.</li>
              </ul>
            </article>

            <article className={styles.ledgerCell}>
              <span className={styles.cellIndex}>Pre-audit status</span>
              <h3>Independent verification</h3>
              <p className={styles.cellLead}>
                Audren is in active pre-audit release using BLS12-381 Groth16 keys derived from
                the Zcash Powers of Tau (<code>phase1radix2m15</code>, 87 contributors plus Bitcoin
                beacon #88) plus Audren&rsquo;s three-contribution BGM17 Phase-2 ceremony sealed with
                an authenticated drand Quicknet BLS12-381 beacon and Solana Mainnet blockhash (
                <code>ceremony/transcript.json</code>). All three Phase-2 contributions were made in
                Audren&rsquo;s release environment, so until independent community contributors join
                and <code>UpdatePool(RotateVk)</code> adopts the new verifying key in place,
                Phase-2 soundness depends on Audren having discarded those secrets. No independent
                audit has been published yet, and the Solana upgrade authority remains mutable.
              </p>
              <ul className={styles.dashList}>
                <li>Before committing capital, review the on-chain program source code and Groth16 circuit in <code>audren-xyz/audren</code> and verify deployed ProgramData hashes on-chain.</li>
                <li>Test full deposit-to-withdrawal flows on Solana Devnet or LiteSVM before Mainnet use.</li>
              </ul>
            </article>
          </div>
          </div>
        </section>

        {/* VERIFICATION RECORD */}
        <section className={styles.sectionAlt}>
          <div className="container">
            <div className={styles.sectionIntro}>
              <div>
                <h2>Deployment verification register</h2>
              </div>
              <p>
                Verify the exact program, ProgramData account, and program ELF digest on Solana
                before interacting with Mainnet or Devnet pools.
              </p>
            </div>

            <div className={styles.tableWrap}>
              <table className={`${styles.table} ${styles.registerTable}`}>
                <thead>
                  <tr>
                    <th>Artifact</th>
                    <th>Identifier / Digest</th>
                    <th>Verify</th>
                  </tr>
                </thead>
                <tbody>
                  <tr>
                    <td><span className={styles.tableLead}>Audren Program ID</span></td>
                    <td><code>{AUDREN.programId}</code></td>
                    <td>
                      <a href={solscanAddress(AUDREN.programId)} target="_blank" rel="noreferrer" className={styles.textLink}>
                        Solscan <ArrowUpRight size={12} />
                      </a>
                    </td>
                  </tr>
                  <tr>
                    <td><span className={styles.tableLead}>ProgramData Account</span></td>
                    <td><code>{AUDREN.programData}</code></td>
                    <td>
                      <a href={solscanAddress(AUDREN.programData)} target="_blank" rel="noreferrer" className={styles.textLink}>
                        Solscan <ArrowUpRight size={12} />
                      </a>
                    </td>
                  </tr>
                  <tr>
                    <td><span className={styles.tableLead}>Pool #0 (open to anyone; has a pool authority)</span></td>
                    <td><code>{AUDREN.pool0Pda}</code></td>
                    <td>
                      <a href={solscanAddress(AUDREN.pool0Pda)} target="_blank" rel="noreferrer" className={styles.textLink}>
                        Solscan <ArrowUpRight size={12} />
                      </a>
                    </td>
                  </tr>
                  <tr>
                    <td><span className={styles.tableLead}>GlobalRootHistory PDA (Pool #0, AUDQRT01, 10,144&nbsp;B)</span></td>
                    <td><code>{AUDREN.rootsPda}</code></td>
                    <td>
                      <a href={solscanAddress(AUDREN.rootsPda)} target="_blank" rel="noreferrer" className={styles.textLink}>
                        Solscan <ArrowUpRight size={12} />
                      </a>
                    </td>
                  </tr>
                  <tr>
                    <td><span className={styles.tableLead}>Vault Authority (WSOL &amp; Token Custody)</span></td>
                    <td><code>{AUDREN.vaultAuthPda}</code></td>
                    <td>
                      <a href={`${solscanAddress(AUDREN.vaultAuthPda)}#portfolio`} target="_blank" rel="noreferrer" className={styles.textLink}>
                        Solscan <ArrowUpRight size={12} />
                      </a>
                    </td>
                  </tr>
                  <tr>
                    <td><span className={styles.tableLead}>Verified Build Hash ({AUDREN.deployedReleaseTag})</span></td>
                    <td><code>{AUDREN.executableHash}</code></td>
                    <td>
                      <a href={explorerAddress(AUDREN.programId, 'verified-build')} target="_blank" rel="noreferrer" className={styles.textLink}>
                        Explorer Verified Build <ArrowUpRight size={12} />
                      </a>
                    </td>
                  </tr>
                  <tr>
                    <td><span className={styles.tableLead}>OtterSec Verified Git Commit ({AUDREN.deployedReleaseTag})</span></td>
                    <td><code>{AUDREN.verifiedCommit}</code></td>
                    <td>
                      <a href={`${AUDREN.githubCore}/commit/${AUDREN.verifiedCommit}`} target="_blank" rel="noreferrer" className={styles.textLink}>
                        GitHub Commit <ArrowUpRight size={12} />
                      </a>
                    </td>
                  </tr>
                  <tr>
                    <td>
                      <span className={styles.tableLead}>
                        {String(AUDREN.deployedReleaseTag) === String(AUDREN.releaseTag)
                          ? `Deployed ELF SHA-256 (${AUDREN.elfBytes.toLocaleString()}\u00A0B)`
                          : `Release ${AUDREN.releaseTag} ELF SHA-256 (${AUDREN.elfBytes.toLocaleString()}\u00A0B, awaiting upgrade)`}
                      </span>
                    </td>
                    <td><code>{AUDREN.elfSha256}</code></td>
                    <td>
                      <a href={AUDREN.githubRelease} target="_blank" rel="noreferrer" className={styles.textLink}>
                        GitHub Release <ArrowUpRight size={12} />
                      </a>
                    </td>
                  </tr>
                  <tr>
                    <td><span className={styles.tableLead}>Published TypeScript SDK (npm, latest client release)</span></td>
                    <td><code>@audren-xyz/sdk@{AUDREN.publishedSdkVersion}</code></td>
                    <td>
                      <a href={`https://www.npmjs.com/package/@audren-xyz/sdk/v/${AUDREN.publishedSdkVersion}`} target="_blank" rel="noreferrer" className={styles.textLink}>
                        npm <ArrowUpRight size={12} />
                      </a>
                    </td>
                  </tr>
                  <tr>
                    <td><span className={styles.tableLead}>Canonical Program IDL PDA</span></td>
                    <td><code>{AUDREN.idlPda}</code></td>
                    <td>
                      <a href={explorerAddress(AUDREN.programId, 'idl')} target="_blank" rel="noreferrer" className={styles.textLink}>
                        Explorer IDL <ArrowUpRight size={12} />
                      </a>
                    </td>
                  </tr>
                  <tr>
                    <td><span className={styles.tableLead}>Canonical Security Metadata PDA</span></td>
                    <td><code>{AUDREN.securityPda}</code></td>
                    <td>
                      <a href={explorerAddress(AUDREN.programId, 'security')} target="_blank" rel="noreferrer" className={styles.textLink}>
                        Explorer Security <ArrowUpRight size={12} />
                      </a>
                    </td>
                  </tr>
                  <tr>
                    <td><span className={styles.tableLead}>Otter Verify PDA (Mainnet)</span></td>
                    <td><code>{AUDREN.otterVerifyPda}</code></td>
                    <td>
                      <a href={AUDREN.osecVerifyStatusUrl} target="_blank" rel="noreferrer" className={styles.textLink}>
                        verify.osec.io <ArrowUpRight size={12} />
                      </a>
                    </td>
                  </tr>
                  <tr>
                    <td><span className={styles.tableLead}>Program Upgrade &amp; Pool #0 Authority (mutable single key)</span></td>
                    <td><code>{AUDREN.operatorAuthority}</code></td>
                    <td>
                      <a href={solscanAddress(AUDREN.operatorAuthority)} target="_blank" rel="noreferrer" className={styles.textLink}>
                        Solscan <ArrowUpRight size={12} />
                      </a>
                    </td>
                  </tr>
                  <tr>
                    <td><span className={styles.tableLead}>PoolGuardian PDA (AUDQGD01, 64&nbsp;B)</span></td>
                    <td><code>{AUDREN.guardianPda}</code></td>
                    <td>
                      <a href={solscanAddress(AUDREN.guardianPda)} target="_blank" rel="noreferrer" className={styles.textLink}>
                        Solscan <ArrowUpRight size={12} />
                      </a>
                    </td>
                  </tr>
                  <tr>
                    <td><span className={styles.tableLead}>PoolGuardian Signer (pause-only escalation 0 → 1 → 2)</span></td>
                    <td><code>{AUDREN.guardianPubkey}</code></td>
                    <td>
                      <a href={solscanAddress(AUDREN.guardianPubkey)} target="_blank" rel="noreferrer" className={styles.textLink}>
                        Solscan <ArrowUpRight size={12} />
                      </a>
                    </td>
                  </tr>
                  <tr>
                    <td><span className={styles.tableLead}>TreeState PDA (AUDQTR01, 4,816&nbsp;B, unified H = 26 forest)</span></td>
                    <td><code>{AUDREN.treePda}</code></td>
                    <td>
                      <a href={solscanAddress(AUDREN.treePda)} target="_blank" rel="noreferrer" className={styles.textLink}>
                        Solscan <ArrowUpRight size={12} />
                      </a>
                    </td>
                  </tr>
                  <tr>
                    <td><span className={styles.tableLead}>RentVault PDA (AUDQRV01, 16&nbsp;B)</span></td>
                    <td><code>{AUDREN.rentVaultPda}</code></td>
                    <td>
                      <a href={solscanAddress(AUDREN.rentVaultPda)} target="_blank" rel="noreferrer" className={styles.textLink}>
                        Solscan <ArrowUpRight size={12} />
                      </a>
                    </td>
                  </tr>
                  <tr>
                    <td><span className={styles.tableLead}>Frozen BLS12-381 Groth16 Proving Key SHA-256 (8,105,136&nbsp;B compressed)</span></td>
                    <td><code>{AUDREN.pkCompressedSha256}</code></td>
                    <td>
                      <a href={AUDREN.deployedReleaseUrl} target="_blank" rel="noreferrer" className={styles.textLink}>
                        GitHub Release <ArrowUpRight size={12} />
                      </a>
                    </td>
                  </tr>
                  {AUDREN.mainnet.vaultGuards.map((vg) => (
                    <tr key={`mainnet-vg-${vg.pda}`}>
                      <td>
                        <span className={styles.tableLead}>
                          Mainnet VaultGuard PDA ({vg.symbol}: {vg.singleTxCap} / tx, {vg.windowCap} / window)
                        </span>
                      </td>
                      <td><code>{vg.pda}</code></td>
                      <td>
                        <a href={solscanAddress(vg.pda)} target="_blank" rel="noreferrer" className={styles.textLink}>
                          Solscan <ArrowUpRight size={12} />
                        </a>
                      </td>
                    </tr>
                  ))}
                  {AUDREN.devnet.vaultGuards.map((vg) => (
                    <tr key={`devnet-vg-${vg.pda}`}>
                      <td>
                        <span className={styles.tableLead}>
                          Devnet VaultGuard PDA ({vg.symbol}: {vg.singleTxCap} / tx, {vg.windowCap} / window)
                        </span>
                      </td>
                      <td><code>{vg.pda}</code></td>
                      <td>
                        <a href={solscanAddress(vg.pda, 'devnet')} target="_blank" rel="noreferrer" className={styles.textLink}>
                          Solscan Devnet <ArrowUpRight size={12} />
                        </a>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        </section>

        {/* CLOSING */}
        <section className={styles.closing}>
          <div className={`container ${styles.closingInner}`}>
            <div>
              <h2>Read the privacy boundaries and technical spec.</h2>
              <p>
                Understand exactly what stays on your device, what Gateways and infrastructure
                providers observe, and what lands on Solana.
              </p>
            </div>
            <div className={styles.closingActions}>
              <Link href="/privacy" className="btn-paper">
                Privacy notice
              </Link>
              <Link href="/architecture" className={styles.closingLink}>
                Protocol specification <ArrowRight size={15} />
              </Link>
            </div>
          </div>
        </section>
      </main>

      <SiteFooter current="terms" />
    </div>
  )
}
