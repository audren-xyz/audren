"use client";

import Link from "next/link";
import { ArrowLeft, ArrowRight } from "lucide-react";
import { SiteHeader } from "@/components/SiteHeader";
import { SiteFooter } from "@/components/SiteFooter";
import { ACCOUNTS, AUDREN, INSTRUCTIONS, QUANTUM_MATRIX } from "@/lib/protocol";
import s from "./SubpageShell.module.css";

const CU_ROWS = [
  { name: "0x13 CardPay (1-TX LMS_H10 Tap)", cu: "89k–114k CU", pct: 8.1, note: "~92% free · 0 ledger growth" },
  { name: "0x14 CardSwap (1-TX LMS_H10 Swap)", cu: "102k–116k CU", pct: 8.3, note: "~92% free for DEX CPI" },
  { name: "0x02 Deposit (SOL / SPL / T22 5% fee)", cu: "145k–229k CU", pct: 16.4, note: "1-TX · 182 deposits / 10 KB page" },
  { name: "0x09 Transact (Private Transfer / 2-KEM)", cu: "214k–223k CU", pct: 15.9, note: "Depth-30 IMT + compact memos" },
  { name: "0x0A ExecViaEscrow (Swap / 3× Auto-ATA + T22)", cu: "217k–284k CU", pct: 20.3, note: "~80% CU free for Jupiter/Kamino" },
  { name: "0x08 VerifyAndMintTicket (SmallWood+GKR)", cu: "1,074,942 CU", pct: 76.8, note: "325k CU headroom · 0 curves" },
  { name: "0x0B Exit (Fused Verify + WSOL Unwrap)", cu: "1,127,180 CU", pct: 80.5, note: "273k CU headroom · open in PAUSE_SOFT" },
] as const;

export function ArchitectureExperience() {
  return (
    <div className={`page-shell ${s.page}`}>
      <SiteHeader current="architecture" />
      <main>
        <section className={s.hero}>
          <div className="container">
            <div className={s.heroSingle}>
              <Link href="/" className={s.backLink}>
                <ArrowLeft size={14} aria-hidden="true" /> Overview
              </Link>
              <h1>Audren Protocol Architecture &amp; Technical Specification.</h1>
              <p className={s.heroLead}>
                Complete wire, state, compute, and cryptographic reference for Audren v{AUDREN.version} (
                <code>PROTOCOL_VERSION = {AUDREN.protocolVersion}</code>)—a zero-setup post-quantum privacy protocol
                engineered for Solana’s sBPFv3 runtime.
              </p>
            </div>
            <div className={s.heroMetaStrip}>
              <div className={s.heroMetaCell}>
                <span>Commitment Tree</span>
                <span>Depth {AUDREN.treeDepth} ({AUDREN.maxBundles} bundles · {AUDREN.maxBundlesYearsAt100kDay})</span>
              </div>
              <div className={s.heroMetaCell}>
                <span>Nullifier Tree (IMT)</span>
                <span>Depth {AUDREN.imtDepth} ({AUDREN.maxNullifiers} nullifiers)</span>
              </div>
              <div className={s.heroMetaCell}>
                <span>On-Chain Program ({(AUDREN.programSizeBytes / 1024).toFixed(1)} KiB · OtterSec Verified)</span>
                <code style={{ fontSize: 12, wordBreak: "break-all" }}>{AUDREN.programId}</code>
              </div>
              <div className={s.heroMetaCell}>
                <span>WASM Prover ({(AUDREN.wasmBytes / 1024).toFixed(1)} KiB)</span>
                <span>{AUDREN.wasmBytes.toLocaleString()} B · 0 B proving key</span>
              </div>
            </div>
            <p className="mono" style={{ marginTop: 12, fontSize: 12, color: "var(--muted)", lineHeight: 1.55 }}>
              <strong>Verifiable Build &amp; On-Chain Metadata:</strong>{" "}
              <a href={AUDREN.ottersecVerifyUrl} target="_blank" rel="noopener noreferrer" style={{ textDecoration: "underline" }}>
                OtterSec <code>verify.osec.io</code>
              </a>{" "}
              ·{" "}
              <a href={AUDREN.explorerVerifiedBuildUrl} target="_blank" rel="noopener noreferrer" style={{ textDecoration: "underline" }}>
                Solana Explorer Verified Build
              </a>{" "}
              · executable hash <code>{AUDREN.programExecutableHash.slice(0, 16)}…</code> · commit{" "}
              <code>{AUDREN.verifiedCommit.slice(0, 12)}</code> · on-chain Program Metadata{" "}
              <code>idl</code> (<code>{AUDREN.metadataIdlPda}</code>) &amp; <code>security</code> (
              <code>{AUDREN.metadataSecurityPda}</code>).
            </p>
            <p className="mono" style={{ marginTop: 14, fontSize: 12, color: "var(--muted)", lineHeight: 1.55 }}>
              <strong>Capacity &amp; saturation:</strong> Depth 31 holds {AUDREN.maxBundles} 4-leaf bundles (up to 3
              private outputs per transaction; 14.7 years at
              100,000 bundles/day ≈ 1.16/s; 147 years at 10k/day; ~62 days at continuous 100/s). If the tree reaches
              capacity, new appends reject cleanly while existing notes remain withdrawable via <code>0x0B Exit</code>.
              Governance note: pre-audit release with upgrade authority currently retained during beta; the escalation-only{" "}
              <code>PoolGuardian</code> can escalate pause levels up through hard freeze while only pool authority can
              lower or unpause. <code>PAUSE_SOFT (1)</code> blocks deposits, transfers, DeFi escrow, and{" "}
              <code>0x15 CardSweepClose</code> while keeping whole-note <code>0x0B Exit</code> (within per-mint{" "}
              <code>VaultGuard</code> single-tx and fixed 150-slot window limits) and{" "}
              <code>0x16 EmergencySweepCard</code> (not subject to <code>VaultGuard</code>) open;{" "}
              <code>PAUSE_HARD_FREEZE (2)</code> halts Vault flows, exits, <code>CardSweepClose</code>, and{" "}
              <code>EmergencySweepCard</code> until authority unpauses (already-funded Spending Cards keep working via{" "}
              <code>0x13 CardPay</code> and <code>0x14 CardSwap</code>).
            </p>
          </div>
        </section>

        {/* QUANTUM READINESS MATRIX */}
        <section className={s.section} id="quantum-readiness">
          <div className="container">
            <div className={s.sectionIntro}>
              <h2>Post-Quantum Readiness Matrix.</h2>
              <p>
                Every cryptographic layer stated with radical honesty—distinguishing hash-based post-quantum primitives,
                hybrid KEMs, and Solana’s current outer transaction signature.
              </p>
            </div>
            <div className={s.tableWrap}>
              <table className={`${s.table} ${s.quantumTable}`}>
                <thead>
                  <tr>
                    <th>Protocol Layer</th>
                    <th>Primitive</th>
                    <th>Posture</th>
                    <th>Engineering Notes</th>
                  </tr>
                </thead>
                <tbody>
                  {QUANTUM_MATRIX.map((row) => (
                    <tr key={row.layer}>
                      <td className={s.tableLead}>{row.layer}</td>
                      <td><code>{row.primitive}</code></td>
                      <td>
                        <span
                          className={
                            row.status === "Post-Quantum"
                              ? s.visHidden
                              : row.status === "Hybrid PQ"
                                ? s.visPartial
                                : s.visPublic
                          }
                        >
                          {row.status}
                        </span>
                      </td>
                      <td>{row.notes}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        </section>

        {/* WASM PROVER & COMPUTE PROFILE */}
        <section className={s.sectionAlt} id="wasm">
          <div className="container">
            <div className={s.sectionIntro}>
              <h2>0 B-Setup WASM Prover &amp; Empirical Solana Compute Profile.</h2>
              <p>
                Client proving uses the integrity-verified WebAssembly module <code>audren_prover.wasm</code> (
                <code>{AUDREN.wasmBytes.toLocaleString()} B</code> / <code>{(AUDREN.wasmBytes / 1024).toFixed(1)} KiB</code>,
                SHA-256 <code>{AUDREN.wasmSha256.slice(0, 12)}…</code>, <code>0 B</code> proving key, off-thread Web
                Worker in the browser Sandbox). Full-transaction compute below is measured against the compiled sBPFv3
                binary (<code>audren.so</code>, SHA-256 <code>{AUDREN.programSha256.slice(0, 12)}…</code>) in LiteSVM
                under Solana’s 1,400,000 CU per-transaction cap, including worst-case Token-2022 transfer-fee and 3×
                Auto-ATA paths. Reproduce locally after building the sBPFv3 binaries (<code>scripts/build-sbf.py</code>{" "}
                — see the README Cold-Start Verification steps) via{" "}
                <a
                  href={`${AUDREN.githubCore}/blob/main/crates/audren-client/tests/litesvm_e2e.rs`}
                  target="_blank"
                  rel="noreferrer"
                >
                  <code>cargo test -p audren-client --release --test litesvm_e2e -- --nocapture</code>
                </a>
                .
              </p>
            </div>
            <div className={s.cuList}>
              {CU_ROWS.map((row) => (
                <div key={row.name} className={s.cuRow}>
                  <span className={s.cuName}>{row.name}</span>
                  <div className={s.cuTrack} aria-hidden="true">
                    <div className={s.cuFill} style={{ width: `${row.pct}%` }} />
                  </div>
                  <span className={s.cuVal}>{row.cu}</span>
                  <span className={s.cuNote}>{row.note}</span>
                </div>
              ))}
            </div>
          </div>
        </section>

        {/* ON-CHAIN ACCOUNTS */}
        <section className={s.section} id="accounts">
          <div className="container">
            <div className={s.sectionIntro}>
              <h2>Fixed-Size On-Chain Accounts (9 Canonical Layouts).</h2>
              <p>
                Every account begins with an 8-byte <code>AUDR*</code> magic discriminator, uses deterministic{" "}
                <code>audren_*</code> PDA seeds, and fits cleanly inside Solana’s CPI allocation boundaries.
              </p>
            </div>
            <div className={s.tableWrap}>
              <table className={`${s.table} ${s.specTable}`}>
                <thead>
                  <tr>
                    <th>Account</th>
                    <th>Magic</th>
                    <th>PDA Seed</th>
                    <th>Size</th>
                    <th>Role</th>
                  </tr>
                </thead>
                <tbody>
                  {ACCOUNTS.map((acc) => (
                    <tr key={acc.name}>
                      <td className={s.tableLead}>{acc.name}</td>
                      <td><code>{acc.magic}</code></td>
                      <td><code>{acc.seed}</code></td>
                      <td><code>{acc.bytes}</code></td>
                      <td>{acc.purpose}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        </section>

        {/* 22 INSTRUCTIONS */}
        <section className={s.sectionAlt} id="instructions">
          <div className="container">
            <div className={s.sectionIntro}>
              <h2>Complete Instruction Set (22 Tags · 0x01–0x16).</h2>
              <p>Unrecognized instruction tags fail closed with <code>InvalidInstruction (7000)</code>.</p>
            </div>
            <div className={s.tableWrap}>
              <table className={`${s.table} ${s.specTable}`}>
                <thead>
                  <tr>
                    <th>Tag</th>
                    <th>Instruction</th>
                    <th>Lane</th>
                    <th>CU</th>
                    <th>Summary</th>
                  </tr>
                </thead>
                <tbody>
                  {INSTRUCTIONS.map((ix) => (
                    <tr key={ix.tag}>
                      <td><code>{ix.tag}</code></td>
                      <td className={s.tableLead}>{ix.name}</td>
                      <td>{ix.lane}</td>
                      <td><code>{ix.cu}</code></td>
                      <td>{ix.summary}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        </section>

        <section className={s.closing}>
          <div className={`container ${s.closingInner}`}>
            <div>
              <h2>Verify the prover and Spending Card live.</h2>
              <p>Run the exact browser WebAssembly binary documented above with zero setup download.</p>
            </div>
            <div className={s.closingActions}>
              <Link href="/demo/" className="btn-paper">
                Open App <ArrowRight size={15} />
              </Link>
              <Link href="/developers/" className={s.closingLink}>
                SDKs &amp; Raw Protocol <ArrowRight size={15} />
              </Link>
            </div>
          </div>
        </section>
      </main>
      <SiteFooter current="architecture" />
    </div>
  );
}
