"use client";

import Link from "next/link";
import { ArrowLeft, ArrowRight } from "lucide-react";
import { CopyableId } from "@/components/CopyableId";
import { SiteHeader } from "@/components/SiteHeader";
import { SiteFooter } from "@/components/SiteFooter";
import { ACCOUNTS, AUDREN, INSTRUCTIONS, QUANTUM_MATRIX, shortHash, solscanAccountHref } from "@/lib/protocol";
import s from "./SubpageShell.module.css";

const CU_ROWS = [
  { name: "0x16 PinCheckpoint (CheckpointRing Snapshot)", cu: "5.4k–5.8k CU", pct: 0.4, note: "6-slot active-peaks ring · a pinned snapshot stays provable until later pins evict it" },
  { name: "0x17 FoldNullifiers (one waiting nullifier · Depth-30 IMT)", cu: "~20k CU", pct: 1.4, note: "Permissionless · moves a nullifier from a shard's log into its tree" },
  { name: "0x03 DepositMasp (O(1) 0-hash / 1-hash + T22)", cu: "42k–74k CU", pct: 5.3, note: "Single tx today & w/ ML-DSA-44 · 889M pool" },
  { name: "0x0F CardPay (WOTS+ 1,024-Tap)", cu: "~50k CU", pct: 3.6, note: "Single tx · ~96% free · SOL, SPL & Token-2022 · $0 nullifier rent" },
  { name: "0x12 CardSwap (WOTS+ DEX Swap / Atomic Re-Shield)", cu: "58k–138k CU", pct: 9.9, note: "Single tx · ~1.26M–1.34M CU free for any compatible Solana DEX/CPI route (SPL/T22)" },
  { name: "0x0E SettleDefiEscrow (TX 2 Heavy DeFi)", cu: "61k–99k CU", pct: 7.0, note: "~1.3M CU free for multi-hop DeFi routes" },
  { name: "0x14 FinishResumableSpend (2-in TX B · 2× Depth-30 IMT)", cu: "812k–846k CU", pct: 60.4, note: "554k CU headroom · closes ProofState & ProofBuf (100% rent refund)" },
  { name: "0x13 StartResumableSpend (2-in TX A · SUITE_2IN_UNION)", cu: "1,159k–1,163k CU", pct: 83.1, note: "237k CU headroom · zero-conjecture 18.3 KB proof" },
  { name: "0x04 SpendMasp (1-in SUITE_1IN_UNION · Depth-30 IMT)", cu: "1,214k–1,260k CU", pct: 90.0, note: "140k–186k CU headroom · zero-conjecture 15.1 KB" },
] as const;

export function ArchitectureExperience() {
  return (
    <div className={`page-shell ${s.page}`}>
      <SiteHeader current="architecture" />
      <main id="main" tabIndex={-1}>
        <section className={s.hero}>
          <div className="container">
            <div className={s.heroSingle}>
              <Link href="/" className={s.backLink}>
                <ArrowLeft size={14} aria-hidden="true" /> Overview
              </Link>
              <h1>Audren Protocol Architecture &amp; Technical Specification.</h1>
              <p className={s.heroLead}>
                Complete wire, state, compute, and cryptographic reference for Audren (
                <code>PROTOCOL_VERSION = {AUDREN.protocolVersion}</code>)—an open-source Multi-Asset Shielded Pool
                engineered for Solana’s sBPFv3 runtime.
              </p>
            </div>
            <div className={s.heroMetaStrip}>
              <div className={s.heroMetaCell}>
                <span>O(1) MASP Forest</span>
                <span>{AUDREN.maxNotesPerEpoch} notes/epoch ({AUDREN.maxNotesYearsAt100kDay})</span>
              </div>
              <div className={s.heroMetaCell}>
                <span>Sharded Nullifier IMT</span>
                <span>{AUDREN.imtShards} × Depth-{AUDREN.imtDepth} ({AUDREN.maxNullifiersPerShard}/shard)</span>
              </div>
              <div className={s.heroMetaCell}>
                <span>On-Chain Program ({(AUDREN.programSizeBytes / 1024).toFixed(1)} KiB · Verifiable)</span>
                <CopyableId
                  value={AUDREN.programId}
                  display={shortHash(AUDREN.programId, 10, 8)}
                  href={solscanAccountHref(AUDREN.programId)}
                  copyLabel="Copy Audren Program ID"
                  linkTitle={`Inspect ${AUDREN.programId} on Solscan`}
                />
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
              · executable hash{" "}
              <CopyableId
                value={AUDREN.programExecutableHash}
                display={shortHash(AUDREN.programExecutableHash, 10, 6)}
                copyLabel="Copy verifiable executable hash"
              />{" "}
              · commit{" "}
              <CopyableId
                value={AUDREN.verifiedCommit}
                display={AUDREN.verifiedCommit.slice(0, 12)}
                href={`${AUDREN.githubCore}/commit/${AUDREN.verifiedCommit}`}
                linkTitle={`View verified commit ${AUDREN.verifiedCommit} on GitHub`}
                copyLabel="Copy verified commit SHA"
              />{" "}
              · on-chain Program Metadata <code>idl</code> (
              <CopyableId
                value={AUDREN.metadataIdlPda}
                display={shortHash(AUDREN.metadataIdlPda, 8, 6)}
                href={solscanAccountHref(AUDREN.metadataIdlPda)}
                copyLabel="Copy on-chain IDL metadata PDA"
              />
              ) &amp; <code>security</code> (
              <CopyableId
                value={AUDREN.metadataSecurityPda}
                display={shortHash(AUDREN.metadataSecurityPda, 8, 6)}
                href={solscanAccountHref(AUDREN.metadataSecurityPda)}
                copyLabel="Copy on-chain security metadata PDA"
              />
              ).
            </p>
            <p className="mono" style={{ marginTop: 14, fontSize: 12, color: "var(--muted)", lineHeight: 1.55 }}>
              <strong>Capacity, Epochs &amp; Governance:</strong> Each epoch’s O(1) 4-ary 16×16 forest holds{" "}
              {AUDREN.maxNotesPerEpoch} notes (24.3 years at 100,000 notes/day; 243 years at 10k/day), and new epochs
              chain cleanly via <code>0x01 InitMaspEpoch</code> so the protocol never saturates permanently. Dual-Ring{" "}
              <code>RootHistory</code> keeps a proof valid through &ge;{AUDREN.rootHistoryMinAppends} later appends (256
              typical). A proof survives a larger deposit burst only if its exact snapshot was pinned in the 6-slot{" "}
              <code>CheckpointRing</code> (<code>0x16 PinCheckpoint</code>) and later pins have not evicted that entry;
              otherwise the sender re-proves, with no funds at risk. Every spend appends its nullifier(s) to a lazy-auto-init
              sequential <code>NullifierPage</code> (<code>AUDRNFP2</code>), allowing stateless wallets and gateways to
              rebuild all {AUDREN.imtShards} Depth-30 IMT shards purely via <code>getMultipleAccounts</code> with zero indexer. Each{" "}
              <code>ImtShard</code> keeps its last 32 roots and a log of its last 32 claims, so a witness stays valid while up to
              31 other spends land in the same shard; a nullifier that waits in the log counts as spent at once and moves into
              the tree via <code>0x17 FoldNullifiers</code>.{" "}
              The escalation-only <code>guardian</code> is strictly capped at instant <code>PAUSE_SOFT (1)</code> (which blocks new private
              mints while keeping full public exits via <code>0x04 SpendMasp</code> or <code>0x13/0x14</code> with zero private change open within
              per-asset <code>VaultGuard</code> limits; a note larger than its mint’s per-instruction cap cannot exit whole during a soft
              pause). Pool Authority can trigger an instant <code>PAUSE_HARD (2)</code>, which stops all pool spends, while unpausing
              and authority/parameter changes enforce the timelock delay (100 slots to 14 days at 200 ms slots, 24h execution grace).
              Token-2022 mints pass a safe 7-extension allowlist (<code>TransferFeeConfig</code>, <code>MetadataPointer</code>,{" "}
              <code>TokenMetadata</code>, <code>GroupPointer</code>, <code>TokenGroup</code>,{" "}
              <code>GroupMemberPointer</code>, <code>TokenGroupMember</code>); dangerous extensions like{" "}
              <code>PermanentDelegate</code>, <code>TransferHook</code>, and <code>Pausable</code> are hard-blocked.
              Every spend and 1-step DeFi proof (<code>0x04</code>, <code>0x05</code>, <code>0x13/0x14</code>)
              supports optional user-set on-chain slot expiry (<code>validUntilSlot</code>), and{" "}
              <code>0x0D</code> enforces a required <code>expirySlot</code> bound into Fiat-Shamir{" "}
              <code>domain_ctx</code>.
            </p>
          </div>
        </section>

        {/* QUANTUM READINESS MATRIX */}
        <section className={s.section} id="quantum-readiness">
          <div className="container">
            <div className={s.sectionIntro}>
              <h2>Post-Quantum Readiness Matrix.</h2>
              <p>
                Every cryptographic layer documented explicitly—distinguishing hash-based post-quantum primitives,
                hybrid KEMs, and Solana’s outer transaction signature roadmap.
              </p>
            </div>
            <div className={s.tableWrap} tabIndex={0} role="region" aria-label="Post-quantum readiness matrix">
              <table className={`${s.table} ${s.quantumTable}`}>
                <thead>
                  <tr>
                    <th scope="col">Protocol Layer</th>
                    <th scope="col">Primitive</th>
                    <th scope="col">Posture</th>
                    <th scope="col">Engineering Notes</th>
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
              <h2>WASM Prover &amp; Empirical Solana Compute Profile.</h2>
              <p>
                Client proving uses the integrity-verified WebAssembly module <code>audren_prover.wasm</code> (
                <code>{AUDREN.wasmBytes.toLocaleString()} B</code> / <code>{(AUDREN.wasmBytes / 1024).toFixed(1)} KiB</code>,
                SHA-256{" "}
                <CopyableId
                  value={AUDREN.wasmSha256}
                  display={shortHash(AUDREN.wasmSha256, 10, 6)}
                  copyLabel="Copy WASM prover SHA-256"
                />
                , <code>0 B</code> proving key, off-thread Web
                Worker). Compute below is the cost of the whole transaction, measured against the compiled sBPFv3 binary (
                <code>audren.so</code>, SHA-256{" "}
                <CopyableId
                  value={AUDREN.programSha256}
                  display={shortHash(AUDREN.programSha256, 10, 6)}
                  copyLabel="Copy sBPFv3 binary SHA-256"
                />
                ) in LiteSVM under
                Solana’s 1,400,000 CU per-transaction cap, including worst-case full Depth-30 IMT (<code>n = 2^30 - 1</code>,{" "}
                <code>act_d = 30</code>) and Token-2022 transfer-fee paths. Reproduce locally via{" "}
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
              <h2>Canonical On-Chain Accounts ({ACCOUNTS.length} Layouts).</h2>
              <p>
                Every account begins with an 8-byte <code>AUDR*</code> magic discriminator, uses deterministic{" "}
                <code>audren2_*</code> PDA seeds, and fits cleanly inside Solana’s CPI allocation boundaries.
              </p>
            </div>
            <div className={s.tableWrap} tabIndex={0} role="region" aria-label="Canonical on-chain accounts">
              <table className={`${s.table} ${s.specTable}`}>
                <thead>
                  <tr>
                    <th scope="col">Account</th>
                    <th scope="col">Magic</th>
                    <th scope="col">PDA Seed</th>
                    <th scope="col">Size</th>
                    <th scope="col">Role</th>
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

        {/* INSTRUCTIONS */}
        <section className={s.sectionAlt} id="instructions">
          <div className="container">
            <div className={s.sectionIntro}>
              <h2>Complete Instruction Set ({INSTRUCTIONS.length} Tags · 0x01–0x17).</h2>
              <p>Unrecognized instruction tags fail closed with <code>BadInstruction (7101)</code>.</p>
            </div>
            <div className={s.tableWrap} tabIndex={0} role="region" aria-label="Complete instruction set">
              <table className={`${s.table} ${s.specTable}`}>
                <thead>
                  <tr>
                    <th scope="col">Tag</th>
                    <th scope="col">Instruction</th>
                    <th scope="col">Lane</th>
                    <th scope="col">CU</th>
                    <th scope="col">Summary</th>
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
