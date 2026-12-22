"use client";

import { useState } from "react";
import { ArrowRight, ChevronDown, LockKeyhole, RotateCcw } from "lucide-react";
import { FEE_ROUTES, type FeeRoute } from "@/lib/payment-example";
import s from "./PaymentReceipt.module.css";

export function PaymentReceipt({ ready, route, onChange }: {
  ready: boolean;
  route: FeeRoute;
  onChange: (id: string) => void;
}) {
  const [replay, setReplay] = useState(0);
  const { payer, note } = route;

  return (
    <figure className={s.receipt} aria-label="Compare the public record for a sample payment">
      <figcaption className={s.note}>
        <span>Sample payment</span>
        <strong>30 <span>USDC</span></strong>
        <span className={s.people}>Alice <ArrowRight size={18} aria-label="pays" /> Bob</span>
      </figcaption>
      <div className={s.ledger}>
        <div className={s.heading}>
          <h2>What the public sees</h2>
          <button type="button" disabled={!ready} onClick={() => setReplay((n) => n + 1)} aria-label="Replay the privacy comparison">
            <RotateCcw size={14} aria-hidden="true" /> Replay
          </button>
        </div>
        <table aria-label="Payment details visible to the public">
          <thead>
            <tr>
              <td />
              <th scope="col">Regular send</th>
              <th scope="col">With Audren</th>
            </tr>
          </thead>
          <tbody key={`${route.id}-${replay}`}>
            <tr>
              <th scope="row">Recipient</th>
              <td>Bob</td>
              <td><span className={s.mask}><LockKeyhole size={13} aria-hidden="true" /> Hidden</span></td>
            </tr>
            <tr>
              <th scope="row">Amount</th>
              <td>30 USDC</td>
              <td><span className={s.mask}><LockKeyhole size={13} aria-hidden="true" /> Hidden</span></td>
            </tr>
            <tr>
              <th scope="row">Sender wallet</th>
              <td>Alice</td>
              <td>{route.id === "direct" ? "Alice" : "Not listed"}</td>
            </tr>
            <tr>
              <th scope="row">Fee payer</th>
              <td>Alice</td>
              <td>{payer}</td>
            </tr>
          </tbody>
        </table>
        <label className={s.route}>
          Fee option
          <span>
            <select aria-label="Fee option for the Audren example" disabled={!ready} value={route.id} onChange={(event) => onChange(event.target.value)}>
              {FEE_ROUTES.map(({ id, label }) => <option key={id} value={id}>{label}</option>)}
            </select>
            <ChevronDown size={15} aria-hidden="true" />
          </span>
        </label>
        <p aria-live="polite" aria-atomic="true">{note}</p>
      </div>
    </figure>
  );
}
