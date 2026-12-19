# Deploy Your Own Audren Gateway (`audren-gateway/v1`)

Audren is a **neutral protocol**: users can pay Solana gas directly (`Direct Self-Pay`) or relay through any permissionless third-party Gateway implementing `audren-gateway/v1`. No Gateway can steal funds, forge a proof, or alter a payment destination — every destination, amount, fee, and router account list is bound inside the user's SmallWood+GKR `domain_ctx` or WOTS+ signature.

Canonical standalone Gateway repository: **[`audren-xyz/gateway`](https://github.com/audren-xyz/gateway)**
Published npm packages: **`@audren-xyz/gateway-core@1.6.1`** · **`@audren-xyz/gateway-conformance@1.3.0`**

## Zero-Lockup Ephemeral Architecture

Because `0x09 WriteProofChunk` creates a per-proof `ProofBuf` PDA and `0x04`/`0x05`/`0x0D` automatically closes it back to the relayer (`AUTO_CLOSE_PROOF`), operators require **zero persistent ProofBuffer rent lockup**! You only fund a normal relayer wallet with a small SOL float (`>= 0.25 SOL`) for priority fees and ephemeral chunk rent, set `MAX_CONCURRENT_PROOFS` (default `4`), and optionally open fee ATAs for any SPL/Token-2022 assets you wish to accept.

## Quickstart (Cloudflare Workers)

```bash
git clone https://github.com/audren-xyz/gateway.git
cd gateway
pnpm install
# Configure your RPC URL & relayer secret in Cloudflare Workers:
#   wrangler secret put RELAYER_PRIVATE_KEY
#   wrangler secret put RPC_URL
pnpm --dir cloudflare deploy
```

Or use the interactive zero-code policy builder at **[https://audren.xyz/gateways/](https://audren.xyz/gateways/)** to generate `wrangler.jsonc` and test live readiness.

## Mandatory 7/7 Conformance Check

Verify any live Gateway (Mainnet or Devnet) with the open-source conformance harness:

```bash
npx --yes @audren-xyz/gateway-conformance@1.3.0 --require-ready https://gateway.audren.xyz
npx --yes @audren-xyz/gateway-conformance@1.3.0 --require-ready https://devnet-gateway.audren.xyz
```

Checks enforced:
1. `GET /v1/health` (`ok: true`, `ready: true`, non-zero relayer SOL float, valid `MaspPool` & `PoolConfig`)
2. `GET /v1/info` (`protocol: "audren-gateway/v1"`, canonical `programId`, `feePayer`, `maxConcurrentProofs`, dynamic fee mints)
3. `GET /v1/witness` (verified `forestSnapshotHashHex`, `nextSeq`, `nfCount`, `activeMemoPage`, `activeCtPage`)
4. `POST /v1/quote` (`operation: "spend" | "defi" | "exit" | "card_pay"`, dynamic SOL/token fee pricing, `feeDest`)
5. Fail-closed invalid quote / oversized payload rejection (`400`/`413`)
6. `GET /v1/operations/:id` unknown-id `404`
7. CORS & security headers verification
