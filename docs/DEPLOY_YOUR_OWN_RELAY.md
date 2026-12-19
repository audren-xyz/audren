# Deploy Your Own Audren Gateway (`audren-gateway/v1`)

Audren is a **neutral protocol**: users can pay Solana gas directly (`Direct Self-Pay`) or relay through any permissionless third-party Gateway implementing `audren-gateway/v1`. No Gateway can steal funds, forge a proof, or alter a payment destination — every destination, amount, fee, and router account list is bound inside the user's SmallWood+GKR `domain_ctx` or WOTS+ signature.

Canonical standalone Gateway repository: **[`audren-xyz/gateway`](https://github.com/audren-xyz/gateway)**
Published npm packages: **`@audren-xyz/gateway-core@1.6.2`** · **`@audren-xyz/gateway-conformance@1.3.0`**

## Zero-Lockup Ephemeral Architecture

Because `0x09 WriteProofChunk` creates a per-proof `ProofBuf` PDA and `0x04`/`0x05`/`0x0D` automatically closes it back to the relayer (`AUTO_CLOSE_PROOF`), operators require **zero persistent ProofBuffer rent lockup**! You only fund a normal relayer wallet with a working SOL balance (`>= 0.10 SOL` readiness floor; `>= 0.25 SOL` recommended for 4 concurrent proofs) for priority fees and ephemeral chunk rent, set `MAX_CONCURRENT_PROOFS` (default `4`), and let the gateway auto-derive and auto-create fee ATAs for any SPL/Token-2022 assets on first use.

## Quickstart (Cloudflare Workers)

```bash
git clone https://github.com/audren-xyz/gateway.git
cd gateway
pnpm install && pnpm -r build
# Configure your RPC URL & relayer secret in Cloudflare Workers:
#   npx wrangler secret put RELAYER_SECRET_KEY
#   npx wrangler secret put SOLANA_RPC_URL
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
1. `GET /v1/info` (`protocol: "audren-gateway/v1"`, `zeroIndexerGma: true`, canonical `programId`, `feePayer`, `mintPolicy`)
2. `GET /v1/health` (`ok: true`, `ready: true`, verified `forestRootHex` & `nfRootHex`, `>= 0.10 SOL` operator balance)
3. `POST /v1/quote` (`operation: "spend" | "transact" | "swap" | "heavy_swap" | "exit" | "card_pay" | "card_swap" | "card_reclaim"`, `0` ledger rent for `card_pay`, per-mint `feeDest`)
4. `POST /v1/witness` (`{ nf0Hex, nf1Hex? }` returning valid variable-length Depth-30 IMT witness pair `witness0Base64`/`witness1Base64`)
5. `POST /v1/relay/vault` & `POST /v1/relay/card` strict input validation (`400`)
6. CORS preflight `OPTIONS` returning `204`
7. Unknown route & `GET /v1/operations/:id` unknown-id returning `404` JSON envelope
