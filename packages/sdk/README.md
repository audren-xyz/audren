# `@audren-xyz/sdk` (`v2.0.29`) — Audren TypeScript SDK

Official Apache-2.0 TypeScript ESM SDK for **Audren** (`PROTOCOL_VERSION = 2`, Program ID `AUDRBK6kVkQoEGm3EB7swd34SUPqrHZeNEkB5vZWVSv3`). Zero runtime dependencies beyond `@noble/curves`, `@noble/hashes`, and `@noble/post-quantum`; works in Browsers, Node `22+`, Bun, Deno, and Cloudflare Workers.

> **Cryptographic Posture:** Hash-based note ownership, hybrid post-quantum confidentiality for supported recipient memos, and classical BLS12-381 spend soundness. See [`docs/CRYPTOGRAPHIC_RESPONSE.md`](https://github.com/audren-xyz/audren/blob/main/docs/CRYPTOGRAPHIC_RESPONSE.md) and [`docs/ENGINEERING_REVIEW.md`](https://github.com/audren-xyz/audren/blob/main/docs/ENGINEERING_REVIEW.md).

## Install

```bash
npm install @audren-xyz/sdk@2.0.29
```

## Subpath Exports

| Export | Contents |
|---|---|
| `@audren-xyz/sdk` | Zero-WASM (`"sideEffects": false`) core: hash-based keys, hybrid PQ **X-Wing** (`draft-connolly-cfrg-xwing-kem-11`), dual Bech32m `audpq1...` / `aud1...` addresses, `audren:` URIs, `audren-bearer/v2` portable bearer links with PQ-symmetric memos, HorizenLabs `Poseidon2(t=3)` over BLS12-381 `Fr`, unified `H = 26` `RedundantForest`, all 18 `audren_pq1_*` PDAs & 14 `AUDQ*` decoders, 10 instruction builders (`0x10..=0x19`), `CompactWalletStore` (with bounded slab-shared `SubrootMerkleCache` <= `25.60 MB` for `< 10 ms` warm sync/witnesses at `8.39M–67.1M` bundles) + `syncCompactWalletStoreRpc`, protocol-neutral `prepareExecViaEscrowAction` (`SolanaAccountMeta` / `SolanaInstructionPayload`), optional `AudrenSwapRouter` (6 DEX aggregators), `AudrenGatewayClient` (with `checkGatewayPreIxCompatibility` & `isValidSolanaTxId`), Solana Tx v1 (`0x81`) compiler (`compileV1Message`, `serializeV1Transaction` with optional `maxWireSize` up to `8,192 B` for `SIMD-0742`), Token-2022 helpers (`inspectToken2022SelfPaySafety`), and pure-JS `@noble/curves/bls12-381` Mode 3 verifiers (zero WASM). |
| `@audren-xyz/sdk/prover` | Single-threaded BLS12-381 WASM Groth16 prover (`audren_circuits.wasm` `880 KB` / `880,349 B` + uncompressed `audren_joinsplit.upk` `16.2 MB` or compressed `.pk` `8.1 MB`, ~3.7–3.9 s warm / ~260–320 ms `.upk` load / 104.6 MiB peak linear memory measured, SHA-256 verification enabled by default, automatic WASM linear-memory zeroization). |
| `@audren-xyz/sdk/worker` | Dedicated browser Web Worker prover client (`createBrowserProverClient`). |
| `@audren-xyz/sdk/idl` | Auto-generated `AUDREN_CODAMA_IDL` (Codama v1.8.0) and `AUDREN_ANCHOR_IDL` (Anchor v0.31+). |
| `@audren-xyz/sdk/prover-worker.js` | Bundled browser Web Worker script for self-hosted apps. |
| `@audren-xyz/sdk/wasm/audren_circuits.wasm` | Frozen deterministic WASM prover binary (`880,349 B`). |
| `@audren-xyz/sdk/wasm/audren_joinsplit.upk` | Frozen uncompressed BLS12-381 proving key (`16,210,224 B`, fast single-threaded WASM load). |
| `@audren-xyz/sdk/wasm/audren_joinsplit.pk` | Frozen compressed BLS12-381 proving key (`8,105,136 B`). |
| `@audren-xyz/sdk/idl/codama.json` | Raw Codama v1.8.0 IDL JSON. |
| `@audren-xyz/sdk/idl/anchor.json` | Raw Anchor v0.31+ IDL JSON. |

---

## Quickstart Guide

### 1. Derive Keys, Dual Addresses (`audpq1...` / `aud1...`) & Compact Registry Resolution

Audren supports two Bech32m receiving address formats backed by the same spend & X-Wing keys:
- **`audpq1...` (Full PQ, `1,249 B`):** Embeds the `1,216 B` X-Wing public key directly — zero RPC lookup required by senders.
- **`aud1...` (Compact, `65 B`):** Embeds `SHA-256(xwing_pk)`; the recipient registers once via `RegisterKemKey` (`0x13`), and senders resolve it via 7-decoy batched lookups (`planKemKeyRegistryLookup`).

```ts
import {
  buildRegisterKemKeyInstruction,
  decodeKemKeyRegistry,
  deriveKeysFromSeed,
  exportFullViewingKey,
  fetchMultipleAccountsRpc,
  parseAudrenShortAddress,
  planKemKeyRegistryLookup,
  resolveCompactAudrenAddress,
} from '@audren-xyz/sdk';

const seed = crypto.getRandomValues(new Uint8Array(32));
const keys = deriveKeysFromSeed(seed);
const fvk = exportFullViewingKey(keys); // Read-only { spendPk, nk, xwingSeed }

console.log('Full zero-RPC address :', keys.fullAddress);  // audpq1...
console.log('Compact address       :', keys.shortAddress); // aud1...

// Recipient one-time registration to enable compact `aud1...` receiving:
const registerIx = buildRegisterKemKeyInstruction({
  payer: payerPubkeyB58,
  xwingPk: keys.xwingPk,
});

// Sender resolving a compact `aud1...` address with 7 decoys (8-PDA sorted batch):
const compact = parseAudrenShortAddress(recipientShortAddress);
const lookup = planKemKeyRegistryLookup({
  targetKemKeyHash: compact.kemKeyHash,
  decoyKey: crypto.getRandomValues(new Uint8Array(32)),
  decoyCount: 7,
});
const { accounts } = await fetchMultipleAccountsRpc(rpcUrl, lookup.addresses);
const targetAcc = accounts[lookup.targetIndex];
if (!targetAcc) throw new Error('Recipient has not registered KemKeyRegistry (0x13)');
const reg = decodeKemKeyRegistry(targetAcc.data, compact.kemKeyHash);
const resolvedRecipient = resolveCompactAudrenAddress(compact, reg.xwingPk);
```

### 2. Zero-Indexer Wallet Sync (`CompactWalletStore`) & Mandatory Root Authentication

Wallets synchronize directly from ordinary Solana RPC endpoints (`getMultipleAccounts`) with zero custom indexer:

```ts
import {
  CompactWalletStore,
  syncCompactWalletStoreRpc,
} from '@audren-xyz/sdk';

const store = new CompactWalletStore(0); // Pool #0
let syncedSummary: Awaited<ReturnType<typeof syncCompactWalletStoreRpc>> | null = null;
for (let i = 0; i < 10_000; i++) {
  const summary = await syncCompactWalletStoreRpc(rpcUrl, store, fvk, {
    privacyMode: 'strict', // Fresh per-sync CSPRNG 8-page HRW decoy batches
  });
  if (summary.fullyCaughtUp) {
    // Authenticates every discovered note against on-chain GlobalRootHistory (A_global + H=26 witness)
    store.authenticateNotesWithFvk(fvk, summary.treeRaw, summary.rootHistory);
    syncedSummary = summary;
    break;
  }
}
if (!syncedSummary) throw new Error('Wallet sync incomplete');
console.log('Authenticated balances:', store.balances());
```

### 3. Local BLS12-381 Proving, Transaction v1 (`0x81`) & Gateway v1 (`hybrid` Fallback)

- **Node 22+:** `await AudrenWasmProver.init()` auto-loads the bundled `.wasm` and `.upk` with SHA-256 verification.
- **Browsers:** Pass `{ wasmUrl, pkUrl }` or offload to a Web Worker via `createBrowserProverClient` from `@audren-xyz/sdk/worker`.
- **Gateway vs Direct Self-Pay:** In `hybrid` mode, when sponsored quota is exhausted, `/v1/fee-quote` falls back automatically to `billingMode: 'self_paying'` at the flat cost floor (`feeBps: 0`, `maxFeeBps: null` — treat `null` as uncapped flat floor, not `0` bps) ONLY when the requested mint and operation are self-pay-eligible (and for private `transfer`, when the Gateway has a viewing key `RELAYER_FVK_JSON` configured, and for `withdraw`/`exec_escrow`, when the basis amount covers the grossed-up floor); otherwise it returns `429 RATE_LIMITED` with `Retry-After`. On a definitive pre-broadcast `AudrenGatewayError` (such as `4xx` rejection before submission), wallets can rebuild and submit directly via `compileV1Message` / `serializeV1Transaction` (`0x81`, `<= 4,096 B`); after any ambiguous submit error (timeout, network error, `5xx`, `INVALID_RESPONSE`, `INVALID_SUBMIT_RESPONSE`, `RESPONSE_TOO_LARGE`, or a `status: 'sent_unconfirmed'` response), reconcile the input `NullifierPDA` / transaction signature at `confirmed` commitment BEFORE initiating a replacement send so you never double-pay.

```ts
import {
  AUDREN_DEFAULT_GATEWAY_URL,
  AudrenGatewayClient,
  WSOL_MINT,
  compileV1Message,
  serializeV1Transaction,
} from '@audren-xyz/sdk';
import { AudrenWasmProver } from '@audren-xyz/sdk/prover';

const gateway = new AudrenGatewayClient(AUDREN_DEFAULT_GATEWAY_URL);
const info = await gateway.getInfo('mainnet');
// Omit `mint` on private `transfer` quotes to avoid disclosing hidden note mints
const quote = await gateway.getFeeQuote({ op: 'transfer', poolId: 0 });
console.log(info.rootsPda, quote.billingMode, quote.relayerFee, quote.maxFeeBps);

const prover = await AudrenWasmProver.init();
try {
  // Use prover.prove(...) / prover.proveThresholdBalanceFromStore(...)
} finally {
  prover.dispose(); // Zeroizes WASM linear memory
}
```

### 4. Arbitrary Solana Program Composability (`ExecViaEscrow 0x15`) & Reference DeFi Adapters

Audren's `ExecViaEscrow` (`0x15`) is **protocol-neutral** — it executes any compatible Solana program (custom AMMs, CLOBs, lending markets, yield vaults, staking contracts, treasuries, or payment routers) through 16 isolated escrow shards in one atomic transaction, with zero custom ZK circuits required:

```ts
import {
  AudrenGatewayClient,
  CLASSIC_TOKEN_PROGRAM_ID,
  WSOL_MINT,
  buildExecViaEscrowInstruction,
  checkGatewayPreIxCompatibility,
  computeExecCtxHash,
  prepareExecViaEscrowAction,
  type RouterAccountMeta,
} from '@audren-xyz/sdk';

// 1. Normalize ANY arbitrary Solana program's instruction accounts for ExecViaEscrow:
//    strips escrow isSigner, promotes tx-wide writability union, blocks forbidden Audren PDAs.
const shardId = crypto.getRandomValues(new Uint8Array(1))[0]! % 16;
const prepared = prepareExecViaEscrowAction({
  poolId: 0,
  shardId,
  targetProgram: myCustomProtocolProgramId,
  inputMint: WSOL_MINT,
  outputMint: myOutputMint, // omit when zeroOutput: true
  inputTokenProgram: CLASSIC_TOKEN_PROGRAM_ID,
  outputTokenProgram: CLASSIC_TOKEN_PROGRAM_ID,
  actionAccounts: myCustomAccounts as RouterAccountMeta[],
  payer: payerPubkey,
  extraWritablePubkeys: preIxWritableAccounts, // include any writable accounts touched by preInstructions
});

// 2. If using an Audren Gateway with preparatory instructions, preflight BEFORE proving:
const gateway = new AudrenGatewayClient(gatewayUrl);
const info = await gateway.getInfo('mainnet');
const preIxCheck = checkGatewayPreIxCompatibility(info, myPreInstructions);
if (!preIxCheck.compatible) throw new Error(preIxCheck.reason);
// 3. Compute ctxHash (computeExecCtxHash with options: { refundLeftover: true }), prove locally, buildExecViaEscrowInstruction, and submit.
```

- **Reference DEX aggregator router (`AudrenSwapRouter`):** Optional built-in adapter over 6 aggregators (Jupiter, DFlow, OKX, Titan, Bedrock, bloXroute; `provider: 'auto'` races all configured adapters and filters PDA-incompatible venues; supports `customAdapters`).
- **Token-2022 custody rules:** `TransferFeeConfig` (net vault delta) and `TransferHook` (sanitized extra accounts) are supported; `PermanentDelegate` mints (such as Mainnet `PYUSD`) are rejected on-chain (`AudrenError::InvalidTokenAccount`) to protect shared-vault solvency; `NonTransferable` mints are rejected by Token-2022 and SDK preflight (`inspectToken2022SelfPaySafety`).

### 5. Mode 3 Live ZK Proof of Holdings (`audren-balance-proof/v2`)

Zero on-chain transactions, up to `8` subproofs (`<= 16,384 B` header), pure-JS `@noble/curves/bls12-381` verification (zero WASM), retired-VK fail-closed rejection, and 1 batched Solana RPC call:

```ts
import {
  WSOL_MINT,
  decodeBalanceProofHeader,
  encodeBalanceProofHeader,
  verifyThresholdBalanceProofCrypto,
  verifyThresholdBalanceProofEndToEnd,
} from '@audren-xyz/sdk';
import { AudrenWasmProver } from '@audren-xyz/sdk/prover';

const challenge = crypto.getRandomValues(new Uint8Array(32));
const prover = await AudrenWasmProver.init();
let header: string;
try {
  const proof = prover.proveThresholdBalanceFromStore({
    keys, store, treeRaw: syncedSummary.treeRaw, rootHistory: syncedSummary.rootHistory,
    mint: WSOL_MINT, minThreshold: 20_000_000_000n,
    verifierDomain: 'myapp.example', challenge,
    expiresAtUnix: Math.floor(Date.now() / 1000) + 900,
  });
  header = encodeBalanceProofHeader(proof);
} finally {
  prover.dispose();
}

// Offline cryptographic check (zero RPC, zero WASM):
const parsed = decodeBalanceProofHeader(header);
const offlineSummary = verifyThresholdBalanceProofCrypto(parsed, {
  mint: WSOL_MINT, minThreshold: 20_000_000_000n,
  verifierDomain: 'myapp.example', challenge, requireExpiry: true,
});

// Live end-to-end check (crypto + GlobalRootHistory / RootCheckpoint + NullifierPDA unspentness):
const verified = await verifyThresholdBalanceProofEndToEnd({
  rpcUrl, proof: parsed,
  expect: { mint: WSOL_MINT, minThreshold: 20_000_000_000n, verifierDomain: 'myapp.example', challenge, requireExpiry: true },
});
```

## Full Examples & Verification

See runnable end-to-end scripts in [`audren-xyz/examples/typescript`](https://github.com/audren-xyz/examples/tree/main/typescript) (quickstart, private swaps, Kamino Lending/Vaults, bearer links, merchant invoicing, RPC scanner, holdings proofs) and [`docs/WIRE_STABILITY.md`](https://github.com/audren-xyz/audren/blob/main/docs/WIRE_STABILITY.md).

```bash
CI=1 npx --yes pnpm@10 --dir packages/sdk install --frozen-lockfile
CI=1 npx --yes pnpm@10 --dir packages/sdk typecheck && CI=1 npx --yes pnpm@10 --dir packages/sdk test
```
