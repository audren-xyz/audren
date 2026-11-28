# `@audren/sdk` — Audren TypeScript SDK

Unified TypeScript ESM SDK for **Audren** (`AUDRBK6kVkQoEGm3EB7swd34SUPqrHZeNEkB5vZWVSv3`), requiring **Node `>= 22`** (CI pins **`pnpm 10`**) and verified byte-for-byte against [`spec/test-vectors.json`](../../spec/test-vectors.json) and real sBPFv3 `audren.so` in LiteSVM CI.

For maintainer & WASM rebuild rules, see [`AGENTS.md`](AGENTS.md).

## Package Entrypoints (`package.json` `exports`)

- **`@audren/sdk`** (`.`): Zero-WASM core for Node.js, Browsers, and Cloudflare Workers — pure-TS Circom BN254 Poseidon, BIP-350 Bech32m `aud1...` stealth addresses (rejecting non-canonical `spend_pk`, whitespace, and low-order X25519 `view_pk` points), RFC 8439 ChaCha20-Poly1305 versioned `106 B` SoA memos (`34 B` header/AAD + `72 B` ciphertext containing `56 B` plaintext with `14 B` encrypted `paymentId` + `16 B` Poly1305 tag, with X25519 low-order rejection), all 12 canonical PDAs (`audren_*`, including `GlobalRootHistory` `audren_roots`), zero-copy account decoders (`decodeGlobalRootHistory` + `selectRootSnapshotForNotes`), zero-indexer `CompactWalletStore` (bidirectional Rust <-> TS JSON compatible) + Rendezvous (HRW) privacy-first ordinary Solana RPC `getMultipleAccounts` scanner (`syncCompactStoreWithRpc`, default `privacyMode: 'strict'`), `finalized`-first / `confirmed`-fallback `fetchGlobalRootHistory` & batched witness reconstruction (`reconstructWitnessesForNotes` for multi-input spends; `reconstructWitness` for single notes), all 9 instruction builders (`InitPool`, `InitLane`, `OpenPage`, `Deposit`, `InitRootHistory`, `Transact`, `ExecViaEscrow` with `extraWritablePubkeys`, `SetPaused`, `UpdatePool`), zero-crank Auto-`OpenPage` planner (`planAutoOpenPages` / `buildAutoOpenPageInstructions`), bump-aware tight CU limit helpers (`CU_LIMIT_*`, `recommendedOpenPageCuLimit`, `recommendedDepositCuLimit`, `recommendedTransactCuLimit`, `recommendedExecViaEscrowCuLimit`, `computeBumpCuMargin`), Token-2022 helpers (`parseToken2022TransferFeeConfig`, `computeToken2022NetAmount`, `inspectToken2022UnsafeSelfPay`), Solana Transaction v1 (`0x81`) compiler, Privacy Relayer client (`AudrenRelayClient`, `AudrenRelayError`, `AUDREN_AUDITED_SWAP_ROUTERS`, `buildSwapInstructions(..., { allowedRouterPrograms })`), and Codama/Anchor IDLs.
- **`@audren/sdk/prover`** (`./prover`): Exact Rust-compiled WASM BN254 Groth16 prover (`audren_circuits.wasm`, `17,861` R1CS, 4-ary Depth-20 global MASP, `192 B` proof) running natively in Node.js and Browser Web Workers. `AudrenWasmProver.init()` verifies both `CANONICAL_WASM_SHA256` and `CANONICAL_PK_SHA256` by default (`verifyWasmHash: true`, `verifyPkHash: true`), auto-derives sibling `audren_joinsplit.pk` if only `wasmUrl` is passed, and exposes `prover.dispose()` to zeroize WASM linear memory.
- **Static asset & IDL subpaths:** `@audren/sdk/wasm/audren_circuits.wasm`, `@audren/sdk/wasm/audren_joinsplit.pk`, `@audren/sdk/idl/codama.json`, `@audren/sdk/idl/anchor.json`.

> **Safety defaults to know:**
> - `syncCompactStoreWithRpc` caps per-call scanning at `MAX_SYNC_PAGES_PER_CALL = 4_096` and returns `{ pool, lanes, discoveredNotes, incomplete }` — loop until `incomplete === false` on large catch-ups.
> - `buildOpenPageInstruction` defaults `maxPayerDeficit` to `0n` (fail-closed, matching UniFFI Swift/Kotlin); `buildAutoOpenPageInstructions` automatically sets `0n` on proactive pages and `U64_MAX` (or `mandatoryMaxPayerDeficit`) on mandatory rollover pages.

## Install

`@audren/sdk` is not yet published to npm. Build it from the repository (Node `>= 22`, `pnpm 10`) and add it as a local dependency:

```bash
git clone https://github.com/audren-xyz/audren
pnpm --dir audren/packages/sdk install --frozen-lockfile
pnpm --dir audren/packages/sdk build
pnpm add file:./audren/packages/sdk
```

## Quick Example

```ts
import {
  CompactWalletStore,
  deriveKeysFromSeed,
  derivePoolPdaSync,
  deriveRootsPdaSync,
  exportFullViewingKey,
  createSolanaRpcBatchFetcher,
  fetchGlobalRootHistory,
  syncCompactStoreWithRpc,
} from '@audren/sdk';
import { AudrenWasmProver } from '@audren/sdk/prover';

const seed = crypto.getRandomValues(new Uint8Array(32));
const keys = deriveKeysFromSeed(seed);
const fvk = exportFullViewingKey(keys);
const pool = derivePoolPdaSync(0);
const roots = deriveRootsPdaSync(0);

// Ordinary Solana RPC sync — zero indexer and zero crank required
const store = new CompactWalletStore(0);
const fetchBatch = createSolanaRpcBatchFetcher(process.env.SOLANA_RPC_URL!);
let syncRes;
do {
  syncRes = await syncCompactStoreWithRpc({ store, fvk, fetchBatch });
} while (syncRes.incomplete);

// Fetch finalized GlobalRootHistory (automatically falls back to confirmed for fresh notes)
const { snapshot } = await fetchGlobalRootHistory({
  rpcUrl: process.env.SOLANA_RPC_URL!,
  poolId: 0,
  requiredNotes: store.unspentNotes(),
});

// Local BN254 Groth16 WASM prover. In Node.js, init() reads the bundled wasm and
// 3.93 MB proving key; in a browser, serve both files and pass their URLs.
const prover = await AudrenWasmProver.init();
// const prover = await AudrenWasmProver.init({ wasmUrl: '/wasm/audren_circuits.wasm', pkUrl: '/wasm/audren_joinsplit.pk' });
// Call prover.dispose() when done to zeroize WASM linear memory.
```

## Verify Locally

```bash
pnpm --dir packages/sdk install --frozen-lockfile
pnpm --dir packages/sdk typecheck && pnpm --dir packages/sdk test
```

`test/litesvm-driver.mjs` is executed by `cargo test -p audren-ffi --release --test cross_sdk_litesvm -- --nocapture` against real sBPFv3 ELFs (requires `packages/sdk/dist/` built first).
