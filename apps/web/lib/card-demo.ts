import {
  ASSET_KIND,
  PqSpendingCard,
  verifyCardReclaimSig,
  verifyCardSig,
  type CardTerms,
} from "@audren-xyz/sdk";

/** A throwaway Card for the sandbox. It never touches the seed, the storage or the Cards of a real wallet. */
export interface DemoCard {
  seed: Uint8Array;
  nextTap: number;
}

export interface CardDemoResult {
  ok: boolean;
  tapNumber: number;
  detail: string;
  ms: number;
}

const TERMS: CardTerms = {
  cluster: "devnet",
  assetKind: ASSET_KIND.SPL_TOKEN,
  mintKey: new Uint8Array(32).fill(7),
  reclaimDest: new Uint8Array(32).fill(9),
  inactivitySlots: 216_000n,
};
const PAYMENT = {
  recipient: new Uint8Array(32).fill(4),
  relayer: new Uint8Array(32).fill(5),
  amount: 5_000_000n,
  fee: 500n,
  flags: 0,
  expirySlot: 500_000_000n,
};

/** What the program does with a Card payment: the signature must fit the Card, and its number must not be used yet. */
function programAccepts(counter: number, tap: Parameters<typeof verifyCardSig>[0]): boolean {
  return tap.leafIdx >= counter && verifyCardSig(tap);
}

/** Signs one payment with the throwaway Card and checks that a changed or repeated payment fails. */
export async function runCardDemoTap(demo: DemoCard): Promise<CardDemoResult> {
  const t0 = performance.now();
  const counterBefore = demo.nextTap;
  const card = PqSpendingCard.fromSeed({ masterSeed: demo.seed, cardNumber: 1n, terms: TERMS, nextTap: counterBefore });
  const { cardId, configHash } = card;
  const { leafIdx, proof } = await card.signTapPersisted({ ...PAYMENT, persistNextTap: (next) => void (demo.nextTap = next) });
  const counterAfter = demo.nextTap;
  const tap = { ...PAYMENT, cardId, configHash, expectedRoot: card.root, leafIdx, proof };
  const checks: Array<[passed: boolean, yes: string, no: string]> = [
    [programAccepts(counterBefore, tap), `One-time payment (${proof.length} B) verified`, "The payment did not verify"],
    [!programAccepts(counterBefore, { ...tap, amount: 50_000_000n }), "a changed amount fails", "A CHANGED AMOUNT WAS ACCEPTED"],
    [!programAccepts(counterAfter, tap), `sending payment #${leafIdx + 1} again fails (next is #${counterAfter + 1})`, `PAYMENT #${leafIdx + 1} WAS ACCEPTED TWICE`],
    [
      verifyCardReclaimSig({ cardId, configHash, expectedRecoveryRoot: card.recoveryRoot, reclaimDest: TERMS.reclaimDest, sig: card.signReclaim() }),
      "reclaim from the seed works",
      "reclaim from the seed did not verify",
    ],
  ];
  return {
    ok: checks.every(([passed]) => passed),
    tapNumber: leafIdx + 1,
    ms: performance.now() - t0,
    detail: `${checks.map(([passed, yes, no]) => (passed ? yes : no)).join(" · ")}.`,
  };
}
