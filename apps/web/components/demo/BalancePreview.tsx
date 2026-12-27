"use client";

import { useEffect, useRef, useState } from "react";
import Link from "next/link";
import { appHref } from "@/lib/payment-example";
import { BALANCE_EXAMPLES, balanceHref } from "@/lib/balance-example";
import { checkBalanceExample, type PreviewReport, type PreviewRequest } from "@/lib/permission-checks";
import { keepVisibleOnRotation } from "@/components/keepVisibleOnRotation";
import { useProofWorker } from "./useProofWorker";
import styles from "./BalancePreview.module.css";

function createBalanceWorker() {
  return new Worker(new URL("./balance.worker.ts", import.meta.url));
}

export function BalancePreview({ id, cluster }: PreviewRequest) {
  const example = BALANCE_EXAMPLES[id];
  const { run: checkSample } = useProofWorker<PreviewRequest, PreviewReport | null>(
    createBalanceWorker, checkBalanceExample, () => null,
  );
  const warning = useRef<HTMLParagraphElement>(null);
  const panel = useRef<HTMLElement>(null);
  const action = useRef<HTMLButtonElement>(null);
  const outcome = useRef<HTMLDivElement>(null);
  const [busy, setBusy] = useState(false);
  const [report, setReport] = useState<PreviewReport | null>(null);
  const [error, setError] = useState(false);
  const verified = !busy && report?.verifiedOk;

  // Enter the example at its question. Keep the sample explanation on screen
  // and leave focus alone if the visitor already moved or a warning appeared.
  useEffect(() => {
    const frame = requestAnimationFrame(() => {
      if (document.activeElement !== document.body || document.querySelector('main [role="alert"]')) return;
      const heading = document.getElementById("balance-question");
      if (heading && heading.getBoundingClientRect().top < 68) window.scrollTo(0, 0);
      heading?.focus();
    });
    return () => cancelAnimationFrame(frame);
  }, []);

  useEffect(() => {
    const button = action.current;
    const card = panel.current;
    const result = outcome.current;
    if (!button || !card || !result) return;
    if (busy) return keepVisibleOnRotation([button]);
    if (!report && !error) return;
    // The button may have moved below the fold during a rotation. Only
    // leave the scroll position alone if the reader left the whole example.
    const { top, bottom } = card.getBoundingClientRect();
    if (bottom <= 0 || top >= window.innerHeight) return;
    const target = error ? button : result;
    const bounds = target.getBoundingClientRect();
    const bottomEdge = warning.current?.getBoundingClientRect().bottom ?? bounds.bottom;
    if (bounds.top < 68 || bottomEdge > window.innerHeight) {
      target.scrollIntoView({ block: "start" });
    }
    if (document.activeElement === button || document.activeElement === document.body) {
      target.focus({ preventScroll: true });
    }
    return keepVisibleOnRotation([target]);
  }, [busy, error, report]);

  function trySample() {
    if (busy) return;
    setBusy(true);
    setError(false);
    checkSample({ id, cluster }, (data) => {
      setReport(data);
      setError(!data);
      setBusy(false);
    });
  }

  return (
    <section className={styles.preview} ref={panel} aria-labelledby="balance-question">
      <div>
        <h2 id="balance-question" tabIndex={-1}>Do I meet the <span>{example.minimum}</span> minimum?</h2>
        <dl>
          <div><dt>Sample balance</dt><dd>{example.balance}</dd></div>
          <div><dt>Example verifier</dt><dd>{example.audience}</dd></div>
          <div><dt>Allowed checks</dt><dd>{id === "vip-sol" ? "Once" : "Daily for 30 days"}</dd></div>
        </dl>
        <button ref={action} type="button" className="btn-primary" disabled={busy} onClick={trySample} aria-describedby="sample-download">
          {busy ? "Checking sample…" : verified ? "Run again" : report || error ? "Try again" : "Try sample proof"}
        </button>
        {error && <p role="alert" ref={warning}>The proof check couldn’t finish. Check your connection and try again. No funds moved.</p>}
        <p id="sample-download" className={styles.note}>
          {verified
            ? "Each run creates a new sample proof. No one gets access to your vault."
            : "The first check downloads a proof tool. It runs on this device."}
        </p>
      </div>
      <div className={styles.outcome} ref={outcome} tabIndex={-1} role="status" aria-atomic="true">
        <strong>{busy ? "Checking on this device…" : verified ? "Sample verified locally" : "What the verifier sees"}</strong>
        <h3>{verified ? <>At least <span>{example.minimum}</span></> : report && !busy ? "Proof check failed" : "Just the minimum."}</h3>
        <p>
          {verified
            ? "The proof confirms eligibility without revealing the exact balance. Only sample funds were used. Nothing was sent."
            : "The proof can confirm you meet the minimum. Your exact balance, address and payment history stay private."}
        </p>
        {(report || busy) && (
          <details>
            <summary>Local proof checks</summary>
            {busy ? <p>Checking sample funds…</p> : (
              <ul>
                {report?.checks.map((check) => (
                  <li key={check.label}>{check.label} · {check.passed ? "Passed" : "Failed"}</li>
                ))}
              </ul>
            )}
          </details>
        )}
        <Link href={appHref(balanceHref(id), cluster)} prefetch={false}>Set up a proof with my vault</Link>
      </div>
    </section>
  );
}
