import { SUITE_1IN_UNION, SUITE_2IN_UNION } from "@audren-xyz/sdk";

// These describe the fixed examples in wasm_prove_suite (crates/audren-prover/src/wasm.rs).
// The test mint uses six decimal places. No quoted fees or live balances enter the proof.
export const SAMPLES = [
  {
    id: "payment",
    name: "Private payment",
    suite: SUITE_1IN_UNION,
    hasBob: true,
    title: "Alice pays Bob 30\u00a0USDC.",
    start: "50",
    amount: "30",
    change: "20",
    description: "Alice’s device proves that the payment and her change add up.",
  },
  {
    id: "two-notes",
    name: "Two-note payment",
    suite: SUITE_2IN_UNION,
    hasBob: true,
    title: "Alice combines two notes.",
    start: "50 + 18.50",
    amount: "30",
    change: "38.50",
    description: "The 50 USDC note covers Bob’s payment. Alice uses both to leave just one note in her vault.",
  },
  {
    id: "withdrawal",
    name: "Public withdrawal",
    suite: SUITE_1IN_UNION,
    hasBob: false,
    title: "Alice withdraws 4.76\u00a0USDC.",
    start: "50",
    amount: "4.76",
    change: "45.24",
    description: "The withdrawal is public. Her remaining balance stays private.",
  },
] as const;

export function sampleIndexFor(id: string | null) {
  return Math.max(0, SAMPLES.findIndex((sample) => sample.id === id));
}
