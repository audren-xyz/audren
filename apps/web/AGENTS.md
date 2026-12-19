# `apps/web/` — Audren Web App Agent Handbook

Static-export Next.js 16 + Cloudflare Worker (`audren.xyz`) implementing the **Swiss Private Ledger Design System** (`#f4f1ea` cotton paper, `#121210` carbon ink, `#184433` vault green, `#b8332a` vermilion, `Newsreader` + `Instrument Sans` + `IBM Plex Mono`).

## Editorial & Engineering Standards

1. **Usefulness-First UI/UX & Zero Unnecessary Clicks (MANDATORY):** Move all transferable work from the user to the app—auto-sync Solana state on mount, cluster switch, seed change, and post-transaction (never make users manually click "Sync" or decode internal acronyms like `gMA`), auto-warm the 632 KB WASM prover silently, auto-quote fees, and keep `/demo/` built on the authentic Swiss Private Ledger `.demo-page` / `.lv-shell` / `.lv-workspace` + interactive `DemoPrivacyLens` (`You / Recipient / Services / Solana`) with progressive disclosure for seed backup, custom gateways, and raw technical details.
2. **Neutral Protocol Posture (MANDATORY):** Always communicate clearly across `/`, `/demo/`, `/developers/`, and `/gateways/` that Audren is a neutral Solana protocol—neither the SDKs nor any Gateway are ever required. Direct Solana RPC + published IDLs, raw wire instructions, direct wallet self-pay, and custom user-run gateways are always first-class options.
3. **Outcome-First, Human-Balanced Copy:** Lead with clear user, merchant, treasury, and developer outcomes paired with interactive animated scenes (`PoolScene`, `EscrowRail`, `StealthDemo`, `ViewTagScanner`, `AttackSimulator`, `DataBoundaryMap`). Keep deep opcode/account tables on `/architecture/`.
4. **Radical Honesty:** State clearly what is hidden vs. public, that Audren is pre-audit, and that Solana outer transaction envelopes still use Ed25519 while Audren’s spend proofs, Spending Cards, and repeat channels are 100% hash-based post-quantum (`0 B` setup).
5. **WASM Parity:** `public/wasm/audren_prover.wasm` MUST remain byte-identical to `packages/sdk/wasm/audren_prover.wasm` and match `lib/protocol.ts` and `public/wasm/prover-worker.js`.
6. **Verification Gate:** Run `CI=1 npx --yes pnpm@10 --dir apps/web check`, `CI=1 npx --yes pnpm@10 --dir apps/web deploy:dry-run`, and verify rendered pages + live browser auto-sync & WASM proving in Chrome before shipping changes.
