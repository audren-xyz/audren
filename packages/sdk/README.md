# `@audren-xyz/sdk` — Audren TypeScript SDK

Unified TypeScript ESM SDK for **Audren** (`AUDRBK6kVkQoEGm3EB7swd34SUPqrHZeNEkB5vZWVSv3`), published on npm under [`@audren-xyz/sdk`](https://www.npmjs.com/package/@audren-xyz/sdk), requiring **Node `>= 22`** (CI pins **`pnpm 10`**), and verified byte-for-byte against [`spec/test-vectors.json`](https://github.com/audren-xyz/audren/blob/main/spec/test-vectors.json) and real sBPFv3 `audren.so` in LiteSVM CI.

For maintainer, npm publishing, and WASM rebuild rules, see [`packages/sdk/AGENTS.md`](https://github.com/audren-xyz/audren/blob/main/packages/sdk/AGENTS.md).

## Package Entrypoints (`package.json` `exports`)

- **`@audren-xyz/sdk`** (`.`): Zero-WASM, `"sideEffects": false` tree-shakeable core for Node.js, Browsers, and Cloudflare Workers — designed around a **2-tier unopinionated architecture** (deterministic low-level protocol primitives + opt-in wallet/DeFi planners, never locking apps into a single UX, RPC, or gateway): pure-TS Circom BN254 Poseidon (backed by per-width tree-shakeable `POSEIDON_PARAMS_2..6` constants in `src/poseidon-constants.ts`), BIP-350 Bech32m `aud1...` stealth addresses (rejecting non-canonical `spend_pk`, whitespace, and low-order X25519 `view_pk` points), RFC 8439 ChaCha20-Poly1305 versioned `106 B` SoA memos (`34 B` header/AAD + `72 B` ciphertext containing `56 B` plaintext with `14 B` encrypted `paymentId` + `16 B` Poly1305 tag, plus `AUD1DYN1` output & `AUD1RFD1` lossless refund dynamic memos, with X25519 low-order rejection), all 12 canonical PDAs (`audren_*`, including `GlobalRootHistory` `audren_roots`), zero-copy account decoders (`decodeGlobalRootHistory` + `selectRootSnapshotForNotes`), zero-indexer `CompactWalletStore` (bidirectional Rust <-> TS JSON compatible) + Rendezvous (HRW) privacy-first ordinary Solana RPC `getMultipleAccounts` scanner (`syncCompactStoreWithRpc`, default `privacyMode: 'strict'`), unopinionated coin selection & multi-note consolidation planners (`filterNotesByMint`, `selectInputNotes`, `planConsolidationPairs`, `planMultiNoteSpend` with `'privacy_consolidate'` | `'economy'` | `'largest_first'` strategies), `finalized`-first / `confirmed`-fallback `fetchGlobalRootHistory` & batched witness reconstruction (`reconstructWitnessesForNotes` for multi-input spends; `reconstructWitness` for single notes), all 9 instruction builders (`InitPool`, `InitLane`, `OpenPage`, `Deposit`, `InitRootHistory`, `Transact`, protocol-neutral `v1.5.0` `ExecViaEscrow` (`buildExecViaEscrowInstruction` / `computeExecCtxHash` encoding `EXEC_FLAG_FEE_ON_OUTPUT`, `EXEC_FLAG_REFUND_LEFTOVER`, `EXEC_FLAG_ZERO_OUTPUT`, `EXEC_FLAG_NATIVE_SOL_IN`, `EXEC_FLAG_EXTENDED`, `EXEC_EXT_FLAG_NATIVE_SOL_OUT`, `EXEC_EXT_FLAG_SEPARATE_HOOK_ACCOUNTS`) + `prepareExecViaEscrowAction` with `extraWritablePubkeys`, `SetPaused`, `UpdatePool`), zero-crank Auto-`OpenPage` planner (`planAutoOpenPages` / `buildAutoOpenPageInstructions`), bump-aware tight CU limit helpers (`CU_LIMIT_*`, `recommendedOpenPageCuLimit`, `recommendedDepositCuLimit`, `recommendedTransactCuLimit`, `recommendedExecViaEscrowCuLimit`, `computeBumpCuMargin`), Token-2022 helpers (`parseToken2022TransferFeeConfig`, `parseToken2022TransferHook`, `deriveExtraAccountMetaListPda`, `computeToken2022NetAmount`, `inspectToken2022UnsafeSelfPay`), Solana Transaction v1 (`0x81`) compiler (`toV1Instruction`, `compileV1Message`, `serializeV1Transaction`), **Mode 3 Live ZK Proof of Holdings & Threshold Proofs (`audren-balance-proof/v1`)** (`planThresholdBalanceProof`, `computeBalanceProofCtxHash`, `buildThresholdBalanceWitnesses`, `assembleThresholdBalanceProof`, pure-JS `@noble/curves/bn254` `verifyGroth16Proof192`, `verifyThresholdBalanceProofCrypto`, `getBalanceProofRpcAccounts`, `verifyThresholdBalanceProofOnChain`, `encodeBalanceProofHeader` / `decodeBalanceProofHeader`, and `generateBalanceProofChallenge` — zero WASM and zero 3.93 MB proving key needed for verification), plug-and-play multi-aggregator swap routing (`AudrenSwapRouter`, `AudrenSwapRouter.fromEnv()`, `createJupiterSwapAdapter`, `createDFlowSwapAdapter`, `createOkxSwapAdapter`, `createTitanSwapAdapter`, `createBedrockSwapAdapter`, `findExcludedCpiVenue`, `discoverIntermediateEscrowAtas`, `computeAggregatorExecCuLimit`, `'auto'` parallel best-price racing, custom `register()`, and 1-call `planPrivateSwap()`), and the optional Audren Gateway v1 (`audren-gateway/v1`) / Relayer client (`AudrenRelayClient`, `AudrenRelayError`, `AudrenGatewayClient`, `AudrenGatewayError`, `AUDREN_DEFAULT_RELAY_URL`, `DEFAULT_DEVNET_RELAY_URL`, `AUDREN_DEFAULT_DEVNET_RELAY_URL`, `AUDREN_AUDITED_SWAP_ROUTERS`, supporting `apiKey` / `bearerToken` / custom `headers`, `targetProgramId`, `innocenceProof`, and HTTP `202 sent_unconfirmed`; legacy `quoteSwap` / `buildSwapInstructions` / `getAggregators` proxy methods are `@deprecated` in favor of `AudrenSwapRouter`).
- **`@audren-xyz/sdk/idl`** (`./idl`): Generated `AUDREN_CODAMA_IDL` and `AUDREN_ANCHOR_IDL` TypeScript constants (kept off the root `.` barrel so Cloudflare Workers and edge gateways stay lightweight).
- **`@audren-xyz/sdk/prover`** (`./prover`): Exact Rust-compiled WASM BN254 Groth16 prover (`audren_circuits.wasm`, `17,861` R1CS, 4-ary Depth-20 global MASP, `192 B` proof) running natively in Node.js and Browser Web Workers, plus 1-call Mode 3 helpers `proveThresholdBalance` and `proveAssetOwnership`. `AudrenWasmProver.init()` verifies both `CANONICAL_WASM_SHA256` and `CANONICAL_PK_SHA256` by default (`verifyWasmHash: true`, `verifyPkHash: true`), auto-derives sibling `audren_joinsplit.pk` if only `wasmUrl` is passed, and exposes `prover.dispose()` to zeroize WASM linear memory.
- **Static asset & raw JSON IDL subpaths:** `@audren-xyz/sdk/wasm/audren_circuits.wasm`, `@audren-xyz/sdk/wasm/audren_joinsplit.pk`, `@audren-xyz/sdk/idl/codama.json`, `@audren-xyz/sdk/idl/anchor.json`.

> **Safety defaults to know:**
> - `syncCompactStoreWithRpc` caps per-call scanning at `MAX_SYNC_PAGES_PER_CALL = 4_096` and returns `{ pool, lanes, discoveredNotes, incomplete }` — loop until `incomplete === false` on large catch-ups.
> - `buildOpenPageInstruction` defaults `maxPayerDeficit` to `0n` (fail-closed, matching UniFFI Swift/Kotlin); `buildAutoOpenPageInstructions` automatically sets `0n` on proactive pages and `0xffff_ffff_ffff_ffffn` (`u64::MAX`, or `mandatoryMaxPayerDeficit`) on mandatory rollover pages.

## Install

Install from npm (Node `>= 22`):

```bash
pnpm add @audren-xyz/sdk
# or: npm install @audren-xyz/sdk
```

## Upgrading `@audren-xyz/sdk`

### For Application, Wallet & Gateway Operators

```bash
# Check latest published version on npm
npm view @audren-xyz/sdk version

# Upgrade to the latest published version (inspect semver before crossing a major release)
pnpm update @audren-xyz/sdk --latest
# or: npm install @audren-xyz/sdk@latest
```

> **Browser WASM & Proving Key pin check:** If a release updates `audren_circuits.wasm` or `audren_joinsplit.pk`, copy the updated files from `node_modules/@audren-xyz/sdk/wasm/` to your static `/wasm/` directory and update any `?v=` cache-busters to match `CANONICAL_WASM_SHA256` / `CANONICAL_PK_SHA256`.

### For Contributors Testing Unreleased Local Changes

```bash
git clone https://github.com/audren-xyz/audren
pnpm --dir audren/packages/sdk install --frozen-lockfile
pnpm --dir audren/packages/sdk build
pnpm add file:./audren/packages/sdk
```

For full maintainer npm release & downstream lockfile upgrade instructions across `apps/web`, `apps/relay`, `audren-xyz/gateway`, and `audren-xyz/examples`, see [`packages/sdk/AGENTS.md`](https://github.com/audren-xyz/audren/blob/main/packages/sdk/AGENTS.md#3-publishing--upgrading-audren-xyzsdk-on-npm).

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
} from '@audren-xyz/sdk';
import { AudrenWasmProver } from '@audren-xyz/sdk/prover';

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

## Plug-and-Play Multi-Aggregator Private Swaps (`AudrenSwapRouter`)

`AudrenSwapRouter` abstracts Jupiter, DFlow, OKX (WebCrypto HMAC-SHA256), Titan, Bedrock, and custom adapters behind one uniform server-side API for `ExecViaEscrow` (`Tag 6`), handling quote-time `escrow` PDA binding, ATA vs. owner-wallet fee accounts, wrapper-instruction stripping, PDA-CPI venue filtering, fail-closed `AUDREN_AUDITED_SWAP_ROUTERS` validation, and `'auto'` best-price racing. Pass any subset of provider credentials via `SwapRouterEnvLike` (`JUPITER_API_KEY`, `DFLOW_API_KEY`, `OKX_API_KEY` + `OKX_SECRET_KEY` + `OKX_PASSPHRASE`, `TITAN_API_KEY` / `TITAN_API_URL`, `BEDROCK_API_URL` + `BEDROCK_API_KEY` or `BEDROCK_SIGNING_KEY`), inspect active providers with `router.listProviders()`, and keep `excludeDexes` omitted (defaults to `JUPITER_CPI_EXCLUDED_DEXES`; passing `excludeDexes: []` disables PDA-CPI venue filtering):

```ts
import { AudrenSwapRouter, WSOL_MINT } from '@audren-xyz/sdk';

// Server-side / backend only — keep aggregator API keys off browser clients
const router = AudrenSwapRouter.fromEnv({
  JUPITER_API_KEY: process.env.JUPITER_API_KEY,
  DFLOW_API_KEY: process.env.DFLOW_API_KEY,
  // Optional: OKX_API_KEY/OKX_SECRET_KEY/OKX_PASSPHRASE, TITAN_API_KEY, BEDROCK_API_URL/...
});
console.log(router.listProviders());

const plan = await router.planPrivateSwap({
  poolId: 0,
  shardId: 0,
  provider: 'auto', // or 'jupiter' | 'dflow' | 'okx' | 'titan' | 'bedrock'
  inputMint: WSOL_MINT,
  outputMint: 'EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v',
  amount: '10000000',
  slippageBps: 50,
});
// Ready for buildExecViaEscrowInstruction():
// plan.provider, plan.quote.outAmount, plan.instructions.swapInstruction, plan.prepared.accounts
```

Gateways are strictly optional: submit your proven instruction directly via your own Solana wallet or a funded one-time burner wallet (funded from an external SOL source or a one-time `WITHDRAW_FLAG_UNWRAP_WSOL` withdrawal paid by an already-funded wallet or Gateway), or pass it to any [`audren-gateway/v1`](https://github.com/audren-xyz/gateway) operator ([configure & deploy at audren.xyz/gateways](https://audren.xyz/gateways/)) via `AudrenGatewayClient`.

## Mode 3: Live ZK Proof of Holdings & Threshold Proofs (`audren-balance-proof/v1`)

Prove live, currently-unspent shielded asset ownership (**"I hold hidden asset `mint` without revealing how much"**, `minThreshold = 1n`) or threshold holdings (**"I hold at least `20 SOL` or `300 USDC` without revealing my exact balance, deposit history, `aud1...` address, or other assets"**) using the frozen `vk_id = 0` Groth16 circuit — zero on-chain changes, zero second proving key, and **zero WASM needed on the verifier side** (`@noble/curves/bn254` against the `576 B` `vk_id = 0` verifying key):

```ts
import {
  WSOL_MINT,
  encodeBalanceProofHeader,
  filterNotesByMint,
  generateBalanceProofChallenge,
  planThresholdBalanceProof,
  reconstructWitnessesForNotes,
  verifyThresholdBalanceProofOnChain,
} from '@audren-xyz/sdk';
import { proveThresholdBalance } from '@audren-xyz/sdk/prover';

// 1. Prover (client-side): plan 1..=8 disjoint chunks (no consolidation needed) & prove >= 20 SOL
const solNotes = filterNotesByMint(store.unspentNotes(), WSOL_MINT);
const plan = planThresholdBalanceProof(solNotes, 20_000_000_000n)!; // or 1n for hidden-asset ownership
const allNotes = plan.chunks.flatMap((c) => c.notes);
const witnessBatch = await reconstructWitnessesForNotes({
  fetchBatch,
  poolId: 0,
  notes: allNotes,
  viewSk: keys.viewSk,
});

const challenge = generateBalanceProofChallenge(); // verifier-issued 32 B nonce
let offset = 0;
const proof = await proveThresholdBalance(prover, {
  keys,
  mint: WSOL_MINT,
  minThreshold: 20_000_000_000n,
  verifierDomain: 'myapp.example',
  challenge,
  expiresAtUnix: Math.floor(Date.now() / 1000) + 900,
  subInputs: plan.chunks.map((chunk) => {
    const merklePaths = witnessBatch.paths.slice(offset, offset + chunk.notes.length);
    offset += chunk.notes.length;
    return {
      notes: chunk.notes,
      merklePaths,
      subThreshold: chunk.subThreshold,
      superRoot: witnessBatch.superRoot,
      rootRingKind: witnessBatch.rootRingKind,
      rootRingIdx: witnessBatch.rootRingIdx,
    };
  }),
});
const header = encodeBalanceProofHeader(proof); // compact base64url for X-Audren-Holdings-Proof

// 2. Verifier (server / browser / Cloudflare Worker — zero WASM, 1 batched RPC call):
const verified = await verifyThresholdBalanceProofOnChain(
  proof,
  {
    mint: WSOL_MINT,
    minThreshold: 20_000_000_000n,
    verifierDomain: 'myapp.example',
    challenge,
    nowUnix: Math.floor(Date.now() / 1000),
    requireExpiry: true,
  },
  { rpcUrl: process.env.SOLANA_RPC_URL! },
);
console.log('Verified live unspent >=', verified.provenThreshold, 'lamports');
```

> **Privacy & security notes:** Mode 3 `ctx_hash` uses `"audren/v1/balance_proof"` (strictly disjoint from `"audren/v1/ctx"` and `"audren/v1/exec_ctx"`), so no verifier can ever broadcast the proof on-chain to spend funds. By default, 1-note proofs use padded 2-nullifier mode (`omitNf1: false`) to hide 1-note vs. 2-note arity. Because live unspentness checks `NullifierPDA` non-existence on Solana, the note nullifier(s) are disclosed to the verifier (who can observe when that specific note is later spent on-chain, or correlate two colluding verifiers given proofs for the same unspent note); rotating the note via a private `Transact` self-transfer isolates future spends.

## Verify Locally

```bash
pnpm --dir packages/sdk install --frozen-lockfile
pnpm --dir packages/sdk typecheck && pnpm --dir packages/sdk test
```

`test/litesvm-driver.mjs` is executed by `cargo test -p audren-ffi --release --test cross_sdk_litesvm -- --nocapture` against real sBPFv3 ELFs (requires `packages/sdk/dist/` built first).
