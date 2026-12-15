"use client";

import Link from "next/link";
import { ArrowLeft, ArrowRight } from "lucide-react";
import { SiteHeader } from "@/components/SiteHeader";
import { SiteFooter } from "@/components/SiteFooter";
import { ACCOUNTS, AUDREN, INSTRUCTIONS, QUANTUM_MATRIX } from "@/lib/protocol";
import s from "./SubpageShell.module.css";

const CU_ROWS = [
  { name: "0x13 CardPay (1-TX LMS_H10 Coffee)", cu: "88,815 CU", pct: 6.3, note: "~93.7% free · ~$0.001" },
  { name: "0x14 CardSwap (1-TX LMS_H10 Swap)", cu: "109,252 CU", pct: 7.8, note: "~92.2% free for DEX CPI" },
  { name: "0x02 Deposit (SOL / SPL / Token-2022)", cu: "~145,000 CU", pct: 10.4, note: "1-TX · 182 deposits / 10 KB page" },
  { name: "0x09 Transact (Private Transfer)", cu: "212,311 CU", pct: 15.2, note: "Depth-30 IMT + compact memos" },
  { name: "0x0A ExecViaEscrow (DeFi Swap / Kamino)", cu: "281,324 CU", pct: 20.1, note: "~80% CU free for Jupiter/Kamino" },
  { name: "0x08 VerifyAndMintTicket (SmallWood+GKR)", cu: "1,074,207 CU", pct: 76.7, note: "Depth-31 PQ verifier · 0 curves" },
  { name: "0x0B Exit (Fused Verify + WSOL Unwrap)", cu: "1,130,842 CU", pct: 80.8, note: "Allowed even during PAUSE_SOFT" },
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
                <span>On-Chain Program ({(AUDREN.programSizeBytes / 1024).toFixed(1)} KB sBPFv3)</span>
                <code style={{ fontSize: 12, wordBreak: "break-all" }}>{AUDREN.programId}</code>
              </div>
              <div className={s.heroMetaCell}>
                <span>WASM Prover</span>
                <span>{(AUDREN.wasmBytes / 1024).toFixed(1)} KB · 0 B proving key</span>
              </div>
            </div>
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

        {/* COMPUTE PROFILE */}
        <section className={s.sectionAlt} id="wasm">
          <div className="container">
            <div className={s.sectionIntro}>
              <h2>Empirical Solana Compute Unit Profile.</h2>
              <p>
                Measured directly against the compiled sBPFv3 binary (<code>audren.so</code>) in LiteSVM under Solana’s
                1,400,000 CU transaction cap.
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
                Open Live Sandbox <ArrowRight size={15} />
              </Link>
              <Link href="/developers/" className={s.closingLink}>
                SDK Quickstarts <ArrowRight size={15} />
              </Link>
            </div>
          </div>
        </section>
      </main>
      <SiteFooter current="architecture" />
    </div>
  );
}
