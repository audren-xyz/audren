"use client";

import { useEffect, useRef, useState } from "react";
import Link from "next/link";
import { useSearchParams } from "next/navigation";
import { ArrowLeft, ArrowRight, CheckCircle2, Loader2, LockKeyhole, ShieldCheck } from "lucide-react";
import { SUITE_2IN_UNION } from "@audren-xyz/sdk";
import { appHref, BASE_FEE_SOL, exampleRoute, GATEWAY_EXAMPLE, paymentGuideHref, sampleHref } from "@/lib/payment-example";
import { sampleIndexFor, SAMPLES } from "@/lib/sandbox-examples";
import { keepVisibleOnRotation } from "@/components/keepVisibleOnRotation";
import { CopyableId } from "@/components/CopyableId";
import { AUDREN, shortHash } from "@/lib/protocol";
import { useProofWorker } from "./useProofWorker";
import type { SandboxReply, SandboxRun } from "./sandbox.worker";
import s from "./SandboxPayment.module.css";

// Keep only the most recent built-in sample in this tab's memory. A history
// marker lets Back restore its receipt, while new visits start unverified.
type SampleReceipt = {
  id: string;
  sampleIndex: number;
  runs: number;
  result: SandboxReply;
  returnLink: number;
  openedReceipt: boolean;
};
let lastReceipt: SampleReceipt | undefined;

function createPaymentWorker() {
  return new Worker(new URL("./sandbox.worker.ts", import.meta.url));
}

function returningReceipt() {
  if (typeof window !== "undefined" && lastReceipt?.id === window.history.state?.audrenSample) {
    return lastReceipt;
  }
}

// A shared receipt URL can open in a new tab with no payment to return to.
export function SamplePaymentLinks() {
  const params = useSearchParams();
  const route = exampleRoute(params.get("sampleFee"));
  const [canReturn] = useState(() => lastReceipt?.openedReceipt === true);
  return (
    <div className={s.receiptLinks}>
      {canReturn ? (
        <button type="button" onClick={() => window.history.back()}>
          <ArrowLeft size={15} aria-hidden="true" /> Back to payment
        </button>
      ) : (
        <Link href={appHref(sampleHref(route), params.get("cluster"))} prefetch={false}>Try a payment</Link>
      )}
      <Link href={paymentGuideHref(route, "getting-started")} prefetch={false}>Setup &amp; fees</Link>
    </div>
  );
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

function GatewayEstimate() {
  return (
    <div className={s.estimate}>
      <p className={s.quote}>
        <span>Alice pays less when she reuses her encrypted connection with Bob.</span>
        {GATEWAY_EXAMPLE.date} estimate, storage extra.
      </p>
      <table aria-label="Estimated payment totals and remaining balances with gateway fees in USDC">
        <thead>
          <tr>
            <th scope="col">USDC with fees</th>
            <th scope="col">Alice pays</th>
            <th scope="col">Alice keeps</th>
          </tr>
        </thead>
        <tbody>
          <tr>
            <th scope="row">First payment</th>
            <td>{GATEWAY_EXAMPLE.firstTotal}</td>
            <td>{GATEWAY_EXAMPLE.firstChange}</td>
          </tr>
          <tr>
            <th scope="row">Reuse connection</th>
            <td>{GATEWAY_EXAMPLE.repeatTotal}</td>
            <td>{GATEWAY_EXAMPLE.repeatChange}</td>
          </tr>
        </tbody>
      </table>
    </div>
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
  const { run: checkSample } = useProofWorker<SandboxRun, SandboxReply>(
    createPaymentWorker,
    (input, prover) => prover.runSandboxSuite(input.suite, input.hasBob),
    (error) => ({ error: error instanceof Error ? error.message : "Could not run the sample proof." }),
    // Back displays a completed sample. Wait for a new run to load the prover.
    !previous,
  );
  const receipt = useRef<HTMLDivElement>(null);
  const failure = useRef<HTMLParagraphElement>(null);
  const actions = useRef<HTMLDivElement>(null);
  const sample = SAMPLES[sampleIndex];
  const verified = result && !("error" in result) && result.verified;
  const sponsored = sample.hasBob && route.id === "sponsored";

  useEffect(() => {
    const feedback = verified ? receipt.current : failure.current;
    if (!result || !feedback || !actions.current || !receipt.current) return;
    const controls = actions.current;
    const returning = previous?.result === result;
    // Leave visitors who scrolled away undisturbed while the proof was running.
    if (!returning && (controls.getBoundingClientRect().bottom <= 0 || receipt.current.getBoundingClientRect().top >= window.innerHeight)) return;
    const returnLink = returning && previous.returnLink >= 0
      ? controls.querySelectorAll("a")[previous.returnLink]
      : undefined;
    // Back restores the old scroll offset after React mounts the result.
    // Recheck the new layout after that restoration, especially on rotation.
    const frame = requestAnimationFrame(() => {
      if (feedback.getBoundingClientRect().top < 68 || controls.getBoundingClientRect().bottom > window.innerHeight) {
        feedback.scrollIntoView({ block: "start", behavior: "instant" });
      }
      if (returnLink) {
        returnLink.focus({ preventScroll: true });
        returnLink.scrollIntoView({ block: "nearest", behavior: "instant" });
      } else if (document.activeElement === document.body || controls.contains(document.activeElement)) {
        feedback.focus({ preventScroll: true });
      }
    });
    const stop = keepVisibleOnRotation([feedback]);
    return () => {
      cancelAnimationFrame(frame);
      stop();
    };
  }, [result, verified, previous]);

  function rememberReceipt(openedReceipt = false) {
    if (!verified || !result || !crypto.randomUUID) return;
    const id = crypto.randomUUID();
    window.history.replaceState({ ...window.history.state, audrenSample: id }, "");
    const link = document.activeElement;
    const returnLink = actions.current && link instanceof HTMLAnchorElement && link.matches(":focus-visible")
      ? Array.from(actions.current.querySelectorAll("a")).indexOf(link)
      : -1;
    lastReceipt = { id, sampleIndex, runs, result, returnLink, openedReceipt };
  }

  function run() {
    if (running) return;
    lastReceipt = undefined;
    setRunning(true);
    setReply(null);
    checkSample({ suite: sample.suite, hasBob: sample.hasBob }, (data) => {
      setReply({ sampleIndex, result: data });
      setRunning(false);
      if (!("error" in data)) setRuns((n) => n + 1);
    });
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
            <p>{verified ? "No money moved." : sample.description}</p>
          </div>
          {verified ? (
            <dl>
              <div><dt>{sample.hasBob ? "Bob sees" : "Public payout"}</dt><dd>{sample.amount} USDC</dd></div>
              <div><dt>{sponsored ? "Alice keeps" : "Alice keeps before fees"}</dt><dd>{sample.change} USDC</dd></div>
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
          {verified && sponsored && (
            <p className={s.quote}>
              A sponsor covers the fee in this example. Check the gateway quote before you send. Sponsorship depends on availability.
            </p>
          )}
          {verified && route.id === "token" && sample.id === "payment" && <GatewayEstimate />}
          {verified && route.id === "token" && sample.id === "two-notes" && (
            <p className={s.quote}>Alice pays the gateway in USDC. Two notes can change the fee. Private Send shows the quote before you confirm.</p>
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
        {verified ? (
          <>
            {sample.hasBob && (
              <>
                <p className={s.receiptHint}>An accountant can check one receipt without seeing Alice’s balance.</p>
                <Link className="btn-primary" prefetch={false} href={appHref(sampleHref(route, "receipt"), params.get("cluster"))} onNavigate={() => rememberReceipt(true)}>
                  Check a sample receipt <ArrowRight size={15} aria-hidden="true" />
                </Link>
              </>
            )}
            <Link href={appHref("/demo/", params.get("cluster"))} className={sample.hasBob ? "btn-secondary" : "btn-primary"} onNavigate={() => rememberReceipt()}>
              Open live wallet
            </Link>
            <div className={s.guides}>
              <button type="button" onClick={run}>Run again</button>
              <Link
                prefetch={false}
                href={paymentGuideHref(route, "security")}
                onNavigate={() => rememberReceipt()}
              >
                Before you deposit
              </Link>
              <Link
                prefetch={false}
                href={sample.hasBob ? route.feesHref : "/faq/#withdrawal-fees"}
                onNavigate={() => rememberReceipt()}
              >
                {sample.hasBob ? "Payment fees" : "Withdrawal fees"}
              </Link>
            </div>
          </>
        ) : (
          <>
            <button type="button" className="btn-primary" disabled={running} onClick={run}>
              {running ? <Loader2 size={16} className="motion-safe:animate-spin" /> : <ShieldCheck size={16} />}
              {running ? <ProofProgress /> : result ? "Run again" : sample.hasBob ? "Run sample payment" : "Run sample withdrawal"}
            </button>
            <span>
              Sample funds only.{" "}
              {sponsored ? "A sponsor covers the fee."
                : sample.hasBob && route.id === "direct" ? "Direct SOL fees excluded."
                  : "Fees excluded."}
            </span>
          </>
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
