# `apps/web/` — Audren Web App Agent Handbook

Static-export Next.js 16 + Cloudflare Worker (`audren.xyz`) implementing the **Swiss Private Ledger Design System** (`#f4f1ea` cotton paper, `#121210` carbon ink, `#184433` vault green, `#b8332a` vermilion, `Newsreader` + `Instrument Sans` + `IBM Plex Mono`).

## Editorial & Engineering Standards

1. **Outcome-First, Human-Balanced Copy:** Lead with clear user, merchant, treasury, and developer outcomes paired with interactive animated scenes (`PoolScene`, `EscrowRail`, `StealthDemo`, `ViewTagScanner`, `AttackSimulator`, `DataBoundaryMap`). Keep deep opcode/account tables on `/architecture/`.
2. **Radical Honesty:** State clearly what is hidden vs. public, that Audren is pre-audit, and that Solana outer transaction envelopes still use Ed25519 while Audren’s spend proofs, Spending Cards, and repeat channels are 100% hash-based post-quantum (`0 B` setup).
3. **WASM Parity:** `public/wasm/audren_prover.wasm` MUST remain byte-identical to `packages/sdk/wasm/audren_prover.wasm` and match `lib/protocol.ts` and `public/wasm/prover-worker.js`.
4. **Verification Gate:** Run `CI=1 npx --yes pnpm@10 --dir apps/web check`, `CI=1 npx --yes pnpm@10 --dir apps/web deploy:dry-run`, and verify rendered pages + live browser WASM proving in Chrome before shipping changes.
