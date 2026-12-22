"use client";

import { useEffect, useRef, useState } from "react";
import Link from "next/link";
import { useSearchParams } from "next/navigation";
import { ArrowRight, CheckCircle2, Loader2, LockKeyhole, ShieldCheck } from "lucide-react";
import { SUITE_2IN_UNION } from "@audren-xyz/sdk";
import { BASE_FEE_SOL, exampleRoute, GATEWAY_EXAMPLE } from "@/lib/payment-example";
import { sampleIndexFor, SAMPLES } from "@/lib/sandbox-examples";
import { keepVisibleOnRotation } from "@/components/keepVisibleOnRotation";
import { CopyableId } from "@/components/CopyableId";
import { AUDREN, shortHash } from "@/lib/protocol";
import { loadVerifiedProver, yieldToPaint } from "./demo-types";
import type { SandboxReply, SandboxRun } from "./sandbox.worker";
import s from "./SandboxPayment.module.css";

// Keep only the most recent built-in sample in this tab's memory. A history
// marker lets Back restore its receipt, while new visits start unverified.
type SampleReceipt = { id: string; sampleIndex: number; runs: number; result: SandboxReply };
let lastReceipt: SampleReceipt | undefined;

function returningReceipt() {
  if (typeof window !== "undefined" && lastReceipt?.id === window.history.state?.audrenSample) {
    return lastReceipt;
  }
}

function ProofProgress() {
  const [seconds, setSeconds] = useState(0);
  useEffect(() => {
    const start = performance.now();
    const timer = window.setInterval(() => {
      setSeconds(Math.floor((performance.now() - start) / 1000));
    }, 1000);
    return () => window.clearInterval(timer);
  }, []);

  return (
    <>
      Checking proof…
      {seconds >= 2 && <span role="timer" aria-label="Elapsed time">{seconds} s</span>}
    </>
  );
}

export function SandboxPayment() {
  const params = useSearchParams();
  const route = exampleRoute(params.get("sampleFee"));
  const sampleIndex = sampleIndexFor(params.get("sample"));
  const [previous] = useState(returningReceipt);
  const [running, setRunning] = useState(false);
  const [reply, setReply] = useState<Pick<SampleReceipt, "sampleIndex" | "result"> | null>(previous ?? null);
  const result = reply?.sampleIndex === sampleIndex ? reply.result : null;
  const [runs, setRuns] = useState(previous?.runs ?? 0);
  const worker = useRef<Worker | null>(null);
  const receipt = useRef<HTMLDivElement>(null);
  const failure = useRef<HTMLParagraphElement>(null);
  const actions = useRef<HTMLDivElement>(null);
  const sample = SAMPLES[sampleIndex];
  const verified = result && !("error" in result) && result.verified;

  useEffect(() => {
    // Start the isolated prover while the visitor reads the sample, never on the landing page.
    try {
      const task = new Worker(new URL("./sandbox.worker.ts", import.meta.url));
      worker.current = task;
      task.onerror = () => {
        task.terminate();
        worker.current = null;
      };
    } catch {
      // Browsers without Worker support use the SDK directly on demand.
    }
    return () => {
      worker.current?.terminate();
      worker.current = null;
    };
  }, []);

  useEffect(() => {
    const feedback = verified ? receipt.current : failure.current;
    if (!result || !feedback || !actions.current || !receipt.current) return;
    const top = feedback.getBoundingClientRect().top;
    const bottom = actions.current.getBoundingClientRect().bottom;
    // Leave visitors who scrolled away undisturbed while the proof was running.
    if (bottom <= 0 || receipt.current.getBoundingClientRect().top >= window.innerHeight) return;
    if (top < 68 || bottom > window.innerHeight) {
      feedback.scrollIntoView({ block: "start" });
    }
    if (document.activeElement === document.body || actions.current.contains(document.activeElement)) {
      feedback.focus({ preventScroll: true });
    }
    return keepVisibleOnRotation([feedback]);
  }, [result, verified]);

  function rememberReceipt() {
    if (!verified || !result || !crypto.randomUUID) return;
    const id = crypto.randomUUID();
    window.history.replaceState({ ...window.history.state, audrenSample: id }, "");
    lastReceipt = { id, sampleIndex, runs, result };
  }

  function run() {
    if (running) return;
    lastReceipt = undefined;
    setRunning(true);
    setReply(null);
    const finish = (data: SandboxReply) => {
      setReply({ sampleIndex, result: data });
      setRunning(false);
      if (!("error" in data)) setRuns((n) => n + 1);
    };
    const runLocally = async () => {
      worker.current?.terminate();
      worker.current = null;
      try {
        await yieldToPaint();
        const prover = await loadVerifiedProver();
        if (receipt.current) finish(prover.runSandboxSuite(sample.suite, sample.hasBob));
      } catch (error) {
        finish({ error: error instanceof Error ? error.message : "Could not run the sample proof." });
      }
    };

    const task = worker.current;
    if (!task) return void runLocally();
    task.onmessage = ({ data }: MessageEvent<SandboxReply>) => finish(data);
    task.onerror = runLocally;
    task.onmessageerror = runLocally;
    try {
      task.postMessage({ suite: sample.suite, hasBob: sample.hasBob } satisfies SandboxRun);
    } catch {
      void runLocally();
    }
  }

  return (
    <section className={s.panel} aria-labelledby="sample-title">
      <div className={s.options} role="group" aria-label="Choose a sample">
        {SAMPLES.map(({ id, name }, index) => (
          <button
            type="button"
            key={name}
            disabled={running}
            aria-pressed={sampleIndex === index}
            onClick={() => {
              if (index !== sampleIndex) {
                lastReceipt = undefined;
                setReply(null);
                // A shared URL chooses a built-in example. It never carries a proof or verification state.
                const url = new URL(window.location.href);
                if (index === 0) url.searchParams.delete("sample");
                else url.searchParams.set("sample", id);
                window.history.replaceState(null, "", url);
              }
            }}
          >
            {name}
          </button>
        ))}
      </div>
      <div role="status" aria-atomic="true">
        <div className={s.body} ref={receipt} tabIndex={-1}>
          <div className={verified ? s.success : undefined}>
            {verified && <strong><CheckCircle2 size={17} aria-hidden="true" /> Verified locally</strong>}
            <h2 id="sample-title">{sample.title}</h2>
            <p>{verified ? "No money moved. This local sample excludes fees." : sample.description}</p>
          </div>
          {verified ? (
            <dl>
              <div><dt>{sample.hasBob ? "Bob sees" : "Public payout"}</dt><dd>{sample.amount} USDC</dd></div>
              <div><dt>Alice keeps before fees</dt><dd>{sample.change} USDC</dd></div>
              {sample.hasBob ? (
                <>
                  <div><dt>Hidden on Solana</dt><dd className={s.hidden}><LockKeyhole size={14} aria-hidden="true" /> Bob &amp; amount</dd></div>
                  <div><dt>Public fee payer</dt><dd>{route.receipt}</dd></div>
                </>
              ) : (
                <div><dt>Public on withdrawal</dt><dd>Address &amp; amount</dd></div>
              )}
            </dl>
          ) : (
            <dl>
              <div><dt>Alice starts with</dt><dd>{sample.start} USDC</dd></div>
              <div><dt>{sample.hasBob ? "Bob receives" : "Public payout"}</dt><dd>{sample.amount} USDC</dd></div>
              <div><dt>Alice keeps</dt><dd>{sample.change} USDC</dd></div>
            </dl>
          )}
          {verified && sample.hasBob && route.id === "direct" && (
            <p className={s.quote}>
              Alice pays a base fee of <strong>{BASE_FEE_SOL}&nbsp;SOL</strong> per signature. A payment can require
              several transactions, priority fees or rent.
            </p>
          )}
          {verified && sample.hasBob && route.id === "sponsored" && (
            <p className={s.quote}>
              A sponsor covers the fee in this example. Check the gateway quote before you send. Sponsorship depends on availability.
            </p>
          )}
          {verified && sample.hasBob && route.id === "token" && (
            <p className={s.quote}>
              {sample.id === "payment" ? (
                <>
                  With the {GATEWAY_EXAMPLE.date} gateway fees, Alice would spend about{" "}
                  <strong>{GATEWAY_EXAMPLE.firstTotal}&nbsp;USDC</strong> the first time or{" "}
                  <strong>{GATEWAY_EXAMPLE.repeatTotal}&nbsp;USDC</strong> on repeat.
                </>
              ) : (
                "Using two notes can change the gateway fee. Private Send shows the quote before you confirm."
              )}
            </p>
          )}
        </div>
        {running && <span className="sr-only">Generating and verifying the proof on this device…</span>}
      </div>
      {result && ("error" in result || !result.verified) && (
        <p role="alert" className={s.failure} tabIndex={-1} ref={failure}>
          {"error" in result ? "The proof could not run. Check your connection and try again." : "The proof did not verify. Try again."} No funds moved.
        </p>
      )}
      <div className={s.action} ref={actions}>
        {verified && <Link href="/demo/" className="btn-primary">Open live wallet <ArrowRight size={15} aria-hidden="true" /></Link>}
        <button type="button" className={verified ? "btn-secondary" : "btn-primary"} disabled={running} onClick={run}>
          {running ? <Loader2 size={16} className="motion-safe:animate-spin" /> : <ShieldCheck size={16} />}
          {running ? <ProofProgress /> : result ? "Run again" : sample.hasBob ? "Run sample payment" : "Run sample withdrawal"}
        </button>
        {verified ? (
          <div className={s.guides}>
            <Link
              prefetch={false}
              href={route.id === "token" ? "/#security" : `/?fee=${route.id}#security`}
              onNavigate={rememberReceipt}
            >
              Before you deposit
            </Link>
            <Link
              prefetch={false}
              href={sample.hasBob ? route.feesHref : "/faq/#costs"}
              onNavigate={rememberReceipt}
            >
              Payment fees
            </Link>
            {sample.id === "payment" && (
              <Link prefetch={false} href="/demo/?mode=permissions&view=verify#sample-receipt" onNavigate={rememberReceipt}>
                Check receipt
              </Link>
            )}
          </div>
        ) : (
          <span>
            Sample funds only.{" "}
            {sample.hasBob && route.id === "sponsored" ? "A sponsor covers the fee."
              : sample.hasBob && route.id === "direct" ? "Direct SOL fees excluded."
                : "Fees excluded."}
          </span>
        )}
      </div>
      <details>
        <summary>Proof details</summary>
        {result && "error" in result && <p>{result.error}</p>}
        {result && !("error" in result) && (
          <span className={s.version}>Run #{runs} · {result.proveMs.toFixed(1)} ms proving · {result.proofLen.toLocaleString("en-US")} bytes</span>
        )}
        {sample.hasBob && <p>On a live send, the selected fee option determines what appears on Solana. {route.note}</p>}
        <p>
          The sandbox uses the Audren WebAssembly prover to generate and check a zero-knowledge proof with
          {sample.suite === SUITE_2IN_UNION ? " two private inputs" : " one private input"} and simulated USDC.
          Everything runs in your browser, separate from your vault. No proving key is needed.
        </p>
        <span className={s.version}>
          WASM {(AUDREN.wasmBytes / 1024).toFixed(1)} KiB · SHA-256
          <CopyableId value={AUDREN.wasmSha256} display={shortHash(AUDREN.wasmSha256, 10, 6)} copyLabel="Copy WASM prover SHA-256" />
        </span>
      </details>
    </section>
  );
}
