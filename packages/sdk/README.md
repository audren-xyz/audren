# `@audren-xyz/sdk` — Audren TypeScript SDK

Unified TypeScript ESM SDK for **Audren** (`AUDRBK6kVkQoEGm3EB7swd34SUPqrHZeNEkB5vZWVSv3`), published on npm under [`@audren-xyz/sdk`](https://www.npmjs.com/package/@audren-xyz/sdk), requiring **Node `>= 22`** (CI pins **`pnpm 10`**), and verified byte-for-byte against [`spec/test-vectors.json`](https://github.com/audren-xyz/audren/blob/main/spec/test-vectors.json) and real sBPFv3 `audren.so` in LiteSVM CI.

For maintainer, npm publishing, and WASM rebuild rules, see [`packages/sdk/AGENTS.md`](https://github.com/audren-xyz/audren/blob/main/packages/sdk/AGENTS.md).

## Package Entrypoints (`package.json` `exports`)

| Entrypoint | Runtime & Footprint | What It Provides |
|---|---|---|
| **`@audren-xyz/sdk`** (`.`) | Zero-WASM, `"sideEffects": false` (Node.js, Browsers, Cloudflare Workers) | Core protocol primitives, `audren-bearer/v1` portable PQ bearer notes (`audb1...`), `isValidAudrenAddress` & `audren:` payment URIs, wallet scanner (`scanRecentNotesTip`), planners (`planProactiveOpenPages`, with `excludeNullifiers` support), DeFi router (`computeSafeMaxRouterAccounts` + automatic 64-`AccountMeta` CPI fallback), Gateway client, `Deposit` `0x10`/`0x20`, `ArchiveRoot` Tag 10, and **Mode 3 zero-WASM pure-JS holdings verifier** (`@noble/curves/bn254` with `RootCheckpoint` & fail-closed `maxRootAgeSlots`) |
| **`@audren-xyz/sdk/prover`** | Node.js & Browser Web Workers | Frozen Rust-compiled WASM BN254 Groth16 prover (`AudrenWasmProver`), 1-call store Mode 3 provers (`proveHoldings`, `provePortfolioHoldings`, `proveHoldingsForGateway`), and low-level witness provers (`proveThresholdBalance`, `proveAssetOwnership`) |
| **`@audren-xyz/sdk/worker`** | Browsers (since `1.7.0`; `1.7.3` live on npm) | Zero-boilerplate main-thread browser Web Worker prover client (`createBrowserProverClient`) with SHA-256 artifact integrity verification and automatic lifecycle management |
| **`@audren-xyz/sdk/idl`** | Any JS runtime | Generated `AUDREN_CODAMA_IDL` and `AUDREN_ANCHOR_IDL` TypeScript constants (kept off `.` so Workers stay lightweight) |
| **Static assets** | Bundlers / static hosting | `./wasm/audren_circuits.wasm`, `./wasm/audren_joinsplit.pk`, `./prover-worker.js`, `./idl/codama.json`, `./idl/anchor.json` |

### Core Capabilities (`@audren-xyz/sdk`)

- **Keys, Stealth Addresses, PQ Self-Memos, Payment Memos & Portable PQ Bearer Notes (`audren-bearer/v1`):** BIP-350 Bech32m `aud1...` addresses (`isValidAudrenAddress`, canonical `spend_pk` + X25519 low-order checks), HD sub-accounts (`deriveSubaccountKeys`, `exportSubaccountFullViewingKey`), Circom BN254 Poseidon, `106 B` SoA memos (RFC 8439 ChaCha20-Poly1305 AEAD via `encryptNoteMemo` / PQ symmetric `encryptSelfNoteMemo`, plus `nk`-derived XOR-masked dynamic `AUD1DYN1`/`AUD1RFD1` payloads via `prepareDynamicSelfNoteMemo`), ergonomic `14 B` encrypted `payment_id` codecs (`encodePaymentId`, `encodePaymentIdUtf8`, `encodePaymentIdHex`, `decodePaymentIdUtf8`, `formatPaymentId`, `isZeroPaymentId`), `audren:<aud1...>?...` payment URI & deep-link codec (`buildAudrenPaymentUri`, `parseAudrenPaymentUri`), portable PQ bearer notes (`deriveBearerSeed`, `deriveBearerKeys`, `prepareBearerNote`, `prepareDynamicBearerDeposit`, `encodeBearerNote`, `buildBearerClaimUri`, `decodeBearerNote`, `isValidBearerNote`, `planBearerInspectPages`, `planBearerInspectNullifiers`, `verifyBearerNoteFromAccounts`, `inspectBearerNote`, `checkBearerClaimability`, `buildBearerClaimWitness`, `bearerNoteToOwnedNote`, `scanPagesForBearerSecret` — `#fragment`-only transport, `nk`-keyed symmetric memos, deterministic HRW decoy batches, owner-aware `0 B` `NullifierPDA` spent checks), and all 15 canonical PDAs (`audren_*`).
- **Zero-Indexer Sync & Coin Selection:** `CompactWalletStore` (Rust ↔ TS JSON compatible, with `.notesByPaymentId(paymentId, { includeSpent?, mint? })` invoice reconciliation), Rendezvous HRW privacy-first ordinary Solana RPC scanner (`syncCompactStoreWithRpc` & `scanRecentNotesTip`), `finalized`-first / `confirmed`-fallback `fetchGlobalRootHistory`, batched witness reconstruction (`reconstructWitnessesForNotes`), `filterNotesByMint`, `planProactiveOpenPages`, and unopinionated coin-selection & consolidation planners supporting `excludeNullifiers` (`selectInputNotes`, `planConsolidationPairs`, `planMultiNoteSpend`).
- **Instructions, CU Budgets & Error Decoding:** All 11 instruction builders (`InitPool`..`ArchiveRoot`, including `ArchiveRoot` Tag 10 & `Deposit` `0x10`/`0x20`), protocol-neutral `ExecViaEscrow` (`Tag 6`), zero-crank `planAutoOpenPages` / `buildAutoOpenPageInstructions`, calibrated `CU_LIMIT_*` helpers, Token-2022 helpers (`parseToken2022TransferFeeConfig`, `parseToken2022TransferHook`, `inspectToken2022SelfPaySafety`, `inspectToken2022UnsafeSelfPay`), Solana Transaction v1 (`0x81`), and `decodeAudrenProgramError` (`6000..=6033`).
- **Mode 3 Live ZK Proof of Holdings (`audren-balance-proof/v1`):** `prepareHoldingsProof`, `verifyHoldings`, `verifyPortfolioHoldings`, `getPortfolioBalanceProofRpcAccounts`, `verifyThresholdBalanceProofCrypto`, `deriveGatewayHoldingsChallenge`, `encodeBalanceProofHeader` / `decodeBalanceProofHeader`, `AudrenBalanceProofError`, and `generateBalanceProofChallenge` (pure-JS verification with zero WASM and zero 3.93 MB PK).
- **Shielded DeFi & Optional Gateways:** Plug-and-play `AudrenSwapRouter` (Jupiter, DFlow, OKX, Titan, Bedrock, bloXroute + custom adapters, with automatic per-adapter 64-`AccountMeta` CPI budgeting, Order OS / Bedrock compact defaults `jit: false` / `maxPaths: 1` / `maxRouteSplits: 1` / `maxHops: 2`, runner-up `rankedQuotes` fallback & step-down ladder in `planPrivateSwap()`) and `AudrenGatewayClient` (`audren-gateway/v1`, supporting `apiKey`, `bearerToken`, `holdingsProof`, and custom `headers`).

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

`AudrenSwapRouter` abstracts Jupiter, DFlow, OKX (WebCrypto HMAC-SHA256), Titan, Bedrock, bloXroute (`BLXJD1miMgFTjCNR9B9KRPnhXMQZQaANvC7EGRVeTphD`), and custom adapters behind one uniform server-side API for `ExecViaEscrow` (`Tag 6`), handling quote-time `escrow` PDA binding, ATA vs. owner-wallet fee accounts, wrapper-instruction stripping, PDA-CPI venue filtering, automatic 64-`AccountMeta` CPI budgeting (Bedrock compact defaults `jit: false`, `maxPaths: 1`, `maxRouteSplits: 1`, `maxHops: 2` + `rankedQuotes` runner-up fallback and step-down ladder in `planPrivateSwap()`), Solana Transaction v1 `heapSize` propagation, fail-closed `AUDREN_AUDITED_SWAP_ROUTERS` validation, and `'auto'` best-price racing. Pass any subset of provider credentials via `SwapRouterEnvLike` (`JUPITER_API_KEY`, `DFLOW_API_KEY`, `OKX_API_KEY` + `OKX_SECRET_KEY` + `OKX_PASSPHRASE`, `TITAN_API_KEY` / `TITAN_API_URL`, `BEDROCK_API_URL` + `BEDROCK_API_KEY` or `BEDROCK_SIGNING_KEY`, `BLOXROUTE_API_URL` / `BLOXROUTE_AUTH_HEADER`), inspect active providers with `router.listProviders()`, and keep `excludeDexes` omitted (defaults to `JUPITER_CPI_EXCLUDED_DEXES` / `BLOXROUTE_CPI_EXCLUDED_DEXES`; passing `excludeDexes: []` disables PDA-CPI venue filtering):

```ts
import { AudrenSwapRouter, WSOL_MINT } from '@audren-xyz/sdk';

// Server-side / backend only — keep aggregator API keys off browser clients
const router = AudrenSwapRouter.fromEnv({
  JUPITER_API_KEY: process.env.JUPITER_API_KEY,
  DFLOW_API_KEY: process.env.DFLOW_API_KEY,
  BLOXROUTE_API_URL: process.env.BLOXROUTE_API_URL, // start on keyless https://api-dev.blox.ag, migrate to https://api.blox.ag + BLOXROUTE_AUTH_HEADER once whitelisted
  // Optional: OKX_API_KEY/OKX_SECRET_KEY/OKX_PASSPHRASE, TITAN_API_KEY, BEDROCK_API_URL/...
});
console.log(router.listProviders());

const plan = await router.planPrivateSwap({
  poolId: 0,
  shardId: 0,
  provider: 'auto', // or 'jupiter' | 'dflow' | 'okx' | 'titan' | 'bedrock' | 'bloxroute'
  inputMint: WSOL_MINT,
  outputMint: 'EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v',
  amount: '10000000',
  slippageBps: 50,
});
// Ready for buildExecViaEscrowInstruction():
// plan.provider, plan.quote.outAmount, plan.instructions.swapInstruction, plan.instructions.heapSize, plan.prepared.routerAccounts
```

Gateways are strictly optional: submit your proven instruction directly via your own Solana wallet or a funded one-time burner wallet (funded from an external SOL source or a one-time `WITHDRAW_FLAG_UNWRAP_WSOL` withdrawal paid by an already-funded wallet or Gateway), or pass it to any [`audren-gateway/v1`](https://github.com/audren-xyz/gateway) operator ([configure & deploy at audren.xyz/gateways](https://audren.xyz/gateways/)) via `AudrenGatewayClient`.

## Mode 3: Live ZK Proof of Holdings & Threshold Proofs (`audren-balance-proof/v1`)

Prove live, currently-unspent shielded asset ownership (**"I hold disclosed token `mint` without revealing how much"**, `minThreshold = 1n`) or threshold holdings (**"I hold at least `20 SOL` or `300 USDC` without revealing my exact balance, deposit history, `aud1...` address, or other assets"**) using the frozen `vk_id = 0` Groth16 circuit — zero on-chain changes, zero second proving key, and **zero WASM needed on the verifier side** (`@noble/curves/bn254` against the `576 B` `vk_id = 0` verifying key):

```ts
import {
  AudrenGatewayClient,
  WSOL_MINT,
  generateBalanceProofChallenge,
  verifyHoldings,
} from '@audren-xyz/sdk';
import { proveHoldings } from '@audren-xyz/sdk/prover';

const challenge = generateBalanceProofChallenge(); // verifier-issued 32 B nonce

// 1. Prover (client-side): 1 call plans epoch-settled notes, builds witnesses & proves >= 20 SOL
//    (omit minThreshold or pass 1n to prove token ownership without revealing how much)
const { proof, header } = await proveHoldings(prover, {
  keys,
  store,
  rpcUrl: process.env.SOLANA_RPC_URL!,
  mint: WSOL_MINT,
  minThreshold: 20_000_000_000n,
  verifierDomain: 'myapp.example',
  challenge,
});

// 2. Verifier (server / browser / Cloudflare Worker — zero WASM, 1 batched RPC call;
//    accepts proof object, JSON string, or compact X-Audren-Holdings-Proof header):
const verified = await verifyHoldings(
  header,
  {
    mint: WSOL_MINT,
    minThreshold: 20_000_000_000n,
    verifierDomain: 'myapp.example',
    challenge,
    requireExpiry: true,
  },
  { rpcUrl: process.env.SOLANA_RPC_URL! },
);
console.log('Verified live unspent >=', verified.provenThreshold, 'lamports');

// 3. Optional: attach directly to any Audren Gateway client (constructor or per-request)
const gateway = new AudrenGatewayClient('https://gateway.myapp.com', { holdingsProof: header });

// 4. Token ownership (`>= 1` base unit, exact amount hidden) & multi-asset portfolio proofs:
//    Bind multiple per-mint proofs (e.g. SOL + USDC + JLP) to the same verifierDomain + challenge.
//    Switch on `AudrenBalanceProofError.code` ('INVALID_FORMAT' | 'EXPIRED' | 'NOTE_SPENT' | 'ROOT_MISMATCH' | 'INVALID_PROOF' | 'RPC_ERROR')
//    to show clear recovery actions in your app.
```

> **Privacy & security notes:** Mode 3 `ctx_hash` uses `"audren/v1/balance_proof"` (strictly disjoint from `"audren/v1/ctx"` and `"audren/v1/exec_ctx"`), so no verifier can ever broadcast the proof on-chain to spend funds. By default, 1-note proofs use padded 2-nullifier mode (`omitNf1: false`) to hide 1-note vs. 2-note arity. Because live unspentness checks `NullifierPDA` non-existence on Solana, the note nullifier(s) are disclosed to the verifier (who can observe when that specific note is later spent on-chain, or correlate two colluding verifiers given proofs for the same unspent note); rotating the note via a private `Transact` self-transfer isolates future spends.

## Post-Quantum Readiness & Blast-Radius Helpers (`v1.7.0` / SDK `v1.7.3`)

- **Already hash-based / symmetric (PQ-safe today):** Note spend authority (`spendSk`, `spendPk`, `nk`), stealth owners, commitments, nullifiers, and the Depth-20 Merkle tree use Poseidon & HKDF-SHA256 (zero ECC spend keys). Use **`encryptSelfNoteMemo`** for static self-owned deposits and change (`nk`-keyed ChaCha20-Poly1305 AEAD, wire-indistinguishable from X25519 memos, confidentiality independent of recipient X25519 ECDH), **`prepareDynamicSelfNoteMemo`** for dynamic swap outputs, partial-fill refunds, and `0x20` dynamic deposits (`nk`-derived `AUD1DYN1`/`AUD1RFD1` XOR masks stamped on-chain), and **`audren-bearer/v1`** (`prepareBearerNote` / `prepareDynamicBearerDeposit`) for portable PQ bearer links (`audb1...`, `#fragment`-only transport, zero recipient X25519 HNDL). Default `'strict'` RPC scanning keys Rendezvous HRW decoys on `nk` (never `viewSk`), and past `192 B` Groth16 proofs satisfy formal zero-knowledge relative to public transaction fields with fresh 32-byte CSPRNG proving randomness (leaking no witness secrets beyond the public statement).
- **Classical boundaries & active on-chain circuit breakers:** BN254 Groth16 soundness, third-party recipient X25519 memos (confidentiality only — never spend authority or self-memos), and Solana L1 `Ed25519` signatures remain classical today. The SDK exports `deriveVaultGuardPdaSync`, `decodeVaultGuard`, `decayedVaultGuardUsed`, `evaluateVaultGuardOutflow`, `deriveGuardianPdaSync`, `decodePoolGuardian`, `PAUSE_OPEN` / `PAUSE_SOFT` / `PAUSE_HARD_FREEZE`, and `buildTripSoundnessCanaryInstruction` (`Tag 9`). For Gateway clients connecting under a 256-bit ECC advisory (`T3`), prefer `apiKey` (`AUTH_MODE="apikey"`, constant-time SHA-256) over `EdDSA`/`ES256` JWTs; keep encrypted portable seed backups (`PBKDF2-SHA256` + `AES-256-GCM`) for future Solana PQ wallet migrations. See [`docs/CRYPTOGRAPHIC_RESPONSE.md`](https://github.com/audren-xyz/audren/blob/main/docs/CRYPTOGRAPHIC_RESPONSE.md).

## Verify Locally

```bash
pnpm --dir packages/sdk install --frozen-lockfile
pnpm --dir packages/sdk typecheck && pnpm --dir packages/sdk test
```

`test/litesvm-driver.mjs` is executed by `cargo test -p audren-ffi --release --test cross_sdk_litesvm -- --nocapture` against real sBPFv3 ELFs (requires `packages/sdk/dist/` built first).
