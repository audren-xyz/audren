# Deploy Your Own Audren Gateway (`audren-gateway/v1`)

Audren is a **neutral protocol**: users can pay Solana gas directly (`Direct Self-Pay`) or relay through any permissionless third-party Gateway implementing `audren-gateway/v1`. No Gateway can steal funds, forge a proof, or alter a payment destination — every destination, amount, fee, and router account list is bound inside the user's SmallWood+GKR `domain_ctx` or WOTS+ signature.

Canonical standalone Gateway repository: **[`audren-xyz/gateway`](https://github.com/audren-xyz/gateway)**
Published npm packages: **`@audren-xyz/gateway-core@1.15.2`** · **`@audren-xyz/gateway-conformance@1.6.1`**

## Zero-Lockup Ephemeral Architecture

Because `0x09 WriteProofChunk` creates a per-proof `ProofBuf` PDA, `0x14 FinishResumableSpend` unconditionally closes `ProofState` back to its payer, and settlement instructions (`0x04`/`0x05`/`0x0D`/`0x14`) auto-close `ProofBuf` back to the relayer when `AUTO_CLOSE_PROOF` is enabled (always set by the Gateway and Web App; passed via explicit `autoClose` in `0x04`/`0x05`/`0x0D` SDK builders and defaulting to `true` in `0x14`), operators have **no persistent ProofBuffer rent locked up**. You only fund a normal relayer wallet with a working SOL balance (about `0.10 SOL`, plus `0.06 SOL` for each further relay that should run at the same time; most of it is proof-account rent that comes back when a relay settles), set `MAX_CONCURRENT_PROOFS` (default `4`), and let the gateway auto-derive and auto-create fee ATAs for any SPL/Token-2022 assets on first use, relay both 1-in (`0x04`) and 2-in resumable (`0x13` -> `0x14`) spends, pin permissionless `0x16 PinCheckpoint` snapshots, and send the refund of private swaps that expired unsettled (`0x0E mode=1`; only the swap's owner receives it).

## Quickstart (Cloudflare Workers)

```bash
git clone https://github.com/audren-xyz/gateway.git
cd gateway
pnpm install && pnpm -r build
cd cloudflare
cp wrangler.jsonc wrangler.prod.jsonc
# Configure your relayer secret (and optional private RPC URL) in Cloudflare Workers:
npx wrangler secret put RELAYER_SECRET_KEY --config wrangler.prod.jsonc
npx wrangler secret put SOLANA_RPC_URL --config wrangler.prod.jsonc
npx wrangler deploy --config wrangler.prod.jsonc
```

`wrangler deploy` also creates the `GatewayState` Durable Object that `wrangler.jsonc` declares. It keeps the daily budget, relay locks and operation records for all of the Worker's isolates; there is no database to set up.

Or use the interactive zero-code policy builder at **[https://audren.xyz/gateways/](https://audren.xyz/gateways/)** to generate `cloudflare/wrangler.prod.jsonc` and test live readiness.

## Conformance Check

Verify any live Gateway (Mainnet or Devnet) with the open-source conformance harness:

```bash
npx --yes @audren-xyz/gateway-conformance@1.6.1 --require-ready https://gateway.audren.xyz
npx --yes @audren-xyz/gateway-conformance@1.6.1 --require-ready https://devnet-gateway.audren.xyz
```

Checks enforced:
1. `GET /v1/info` (`protocol: "audren-gateway/v1"`, `protocolVersion: 1`, `zeroIndexerGma: true`, valid `mintPolicy` & non-empty `supportedMints` under allowlist mode)
2. `GET /v1/health` (`ok: true`, 64-hex `forestRootHex`, `cmRootHex` & `nfRootHex`, boolean `ready` and a `blockers[]` list, plus `ready === true` and no blockers when `--require-ready` is set)
3. `POST /v1/quote` (`card_pay` quotes `0` ledger rent; `spend` with `kemCount: 1` includes amortized KEM rent; subsidized gateways return `totalFeeAtomic: "0"`; each fee mint has its own `feeAta`; a relayable mint that is not a fee asset may answer `422 UNPRICED_MINT`)
4. `POST /v1/witness` (`{ nf0Hex, nf1Hex }` returning valid variable-length Depth-30 IMT witnesses `72 + actD * 32` B each)
5. `POST /v1/relay/vault` & `POST /v1/relay/card` strict input validation (`400`)
6. CORS preflight `OPTIONS` returning `204`
7. Unknown route & `GET /v1/operations/:id` unknown-id returning `404` JSON envelope
8. Error bodies shaped `{ error: UPPER_SNAKE_CODE, message }`, with `nosniff` and `no-store` headers
9. Relay routes bounding pubkeys, base64, accounts and `operationId` escapes before doing any work
10. `GET /v1/ledger/pages` returning valid `snapshotNextSeq`, 64-hex `snapshotId`, `programId`, and `epoch`, and rejecting a mismatched `snapshotId` with `409 SNAPSHOT_CHANGED`
