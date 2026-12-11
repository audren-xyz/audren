#!/usr/bin/env node
/**
 * Live Cluster Pool #0 Initializer, Guard/Timelock Configurator & Full Empirical On-Chain E2E Suite (`v2.0.0`).
 *
 * Uses `@audren-xyz/sdk` + `@audren-xyz/sdk/prover` (BLS12-381 WASM) over real Solana Transaction v1 (`0x81`)
 * against Devnet or Mainnet:
 *   1. Idempotent `InitPool` (`0x10`, Pool #0, verified `ProgramData` + upgrade authority, initializes
 *      `PoolState` + `GlobalRootHistory` + `TreeState` + `RentVault` + all 6 seq-0 pages atomically in 1 tx)
 *      + idempotent canonical `vault_auth(0)` WSOL & USDC ATA creation (`CreateIdempotent`)
 *   2. Optional `--init-guards`: `PoolGuardian` + WSOL/USDC `VaultGuard` configuration (`UpdatePool 0x17`)
 *   3. Live `RegisterKemKey` (`0x13`) idempotent registration for compact `aud1...` addresses
 *   4. Live unified `Deposit` (`0x12`, `DEPOSIT_FLAG_NATIVE_SOL | DEPOSIT_FLAG_KEM_CAPSULE`)
 *      + inline auto-`OpenPage` pre-instructions
 *   5. Zero-indexer ordinary-RPC `syncCompactWalletStoreRpc` + `GlobalRootHistory` verification
 *   6. Live `Transact` Private Transfer (`0x14`, `ASSET_MODE_PRIVATE`, 192 B BLS12-381 Groth16 in WASM,
 *      1 X-Wing recipient capsule + 1 PQ symmetric self-memo)
 *   7. Immediate resync (`NullifierPage` spend detection + recipient X-Wing discovery)
 *   8. Live `Transact` Public Withdraw Full Exit with `WITHDRAW_FLAG_UNWRAP_WSOL` (`0x14`,
 *      `ASSET_MODE_PUBLIC`, read-only `GlobalRootHistory`, atomic 1-shot `audren_pq1_unwrap` PDA)
 *   9. Live `ArchiveRoot` (`0x19`) creating permanent 128 B `RootCheckpoint` (`AUDQCP01`)
 *
 * Reads `DEVNET_RPC_URL` / `MAINNET_RPC_URL` and `AUDREN_KEYPAIR_PATH` (required) from environment
 * (optional `AUDREN_ENV_FILE`). Never logs secrets.
 */

import { readFileSync, writeFileSync, existsSync, mkdirSync } from 'node:fs';
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { ed25519 } from '../packages/sdk/node_modules/@noble/curves/ed25519.js';
import {
  ASSET_MODE_PRIVATE,
  ASSET_MODE_PUBLIC,
  AUDREN_PROGRAM_ID,
  BPF_LOADER_UPGRADEABLE_PROGRAM_ID,
  BUNDLE_PAGE_LEN,
  CLASSIC_TOKEN_PROGRAM_ID,
  CU_LIMIT_ARCHIVE_ROOT,
  CU_LIMIT_INIT_POOL,
  CU_LIMIT_REGISTER_KEM_KEY,
  DEFAULT_ROOT_EPOCH_INTERVAL,
  KEM_PAGE_LEN,
  MEMO_ENTRY_WIRE_LEN,
  MEMO_PAGE_LEN,
  NF_PAGE_LEN,
  OPEN_PAGE_KIND_BUNDLE,
  OPEN_PAGE_KIND_KEM,
  OPEN_PAGE_KIND_MEMO,
  OPEN_PAGE_KIND_NULLIFIER,
  OPEN_PAGE_KIND_SIBLING,
  OPEN_PAGE_KIND_SUBROOT,
  ROOT_RING_SLOT,
  SIBLING_PAGE_LEN,
  SUBROOT_PAGE_LEN,
  TAG_OPEN_PAGE,
  TAG_TRANSACT,
  VK_ID_DEFAULT,
  WITHDRAW_FLAG_UNWRAP_WSOL,
  WSOL_MINT,
  CompactWalletStore,
  base58Decode,
  base58Encode,
  buildArchiveRootInstruction,
  buildCreateAtaIdempotentInstruction,
  buildDepositInstruction,
  buildInitPoolInstruction,
  buildOpenPageInstruction,
  buildRegisterKemKeyInstruction,
  buildTransactInstruction,
  buildUpdatePoolInstruction,
  compileV1Message,
  computeDepositUserPre,
  computePageRollovers,
  computeTransactCtxHash,
  decodePoolGuardian,
  decodePoolState,
  decodeVaultGuard,
  deriveAssetId,
  deriveAssociatedTokenAddressSync,
  deriveGuardianPdaSync,
  deriveKemKeyRegistryPdaSync,
  deriveKeysFromSeed,
  deriveNullifierPdaSync,
  derivePoolPdaSync,
  deriveRentVaultPdaSync,
  deriveRootCheckpointPdaSync,
  deriveVaultAuthPdaSync,
  deriveVaultGuardPdaSync,
  encryptNoteMemo,
  encryptSelfNoteMemo,
  exportFullViewingKey,
  fetchGlobalRootHistory,
  fetchTreeState,
  findProgramAddressSync,
  frFromBeBytesStrict,
  frToBeBytes,
  planAutoOpenPages,
  recommendedDepositCuLimit,
  recommendedTransactCuLimit,
  serializeV1Transaction,
  syncCompactWalletStoreRpc,
  toV1Instruction,
} from '../packages/sdk/dist/index.js';
import {
  AudrenWasmProver,
  dummyInputWitness,
  dummyOutputWitness,
} from '../packages/sdk/dist/prover-entry.js';

const STRICT_BASE64_RE = /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/;
const fromBase64 = (s, label = 'base64') => {
  if (typeof s !== 'string' || s.length % 4 !== 0 || !STRICT_BASE64_RE.test(s)) {
    throw new Error(`Malformed base64 payload for ${label}`);
  }
  return new Uint8Array(Buffer.from(s, 'base64'));
};
const toBase64 = (b) => Buffer.from(b).toString('base64');
const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const MAINNET_GENESIS_HASH = '5eykt4UsFv8P8NJdTREpY1vzqKqZKvdpKuc147dw2N9d';
const DEVNET_GENESIS_HASH = 'EtWTRABZaYq6iMfeYKouRu166VU2xqa1wcaWoxPkrZBG';
const CANONICAL_MAINNET_GUARDIAN = 'LGTbuMZfJGmLxQ1bTKRhNQ2QzwqcKZgAqKEyhGAgtA2';
const MAINNET_USDC_MINT = 'EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v';
const MAINNET_USDT_MINT = 'Es9vMFrzaCERmJfrF4H2FYD4KCoNkY11McCe8BenwNYB';
const MAINNET_PYUSD_MINT = '2b1kV6DkPAnxd5ixfnxCpjxmKwqjjaYmCZfHsFu24GXo';
const MAINNET_EURC_MINT = 'HzwqbKZw8HxMN6bF2yFZNrht3c2iXXzpKcFu7uBEDKtr';
const MAINNET_JITOSOL_MINT = 'J1toso1uCk3RLmjorhTtrVwY9HJ7X8V9yYac6Y7kGCPn';
const MAINNET_JLP_MINT = '27G8MtK7VtTcCHkpASjSDdkWWYfoqT6ggEuKidVJidD4';
const DEVNET_USDC_MINT = '4zMMC9srt5Ri5X14GAgXhaHii3GnPAEERYPJgZJDncDU';
const WSOL_BYTES = base58Decode(WSOL_MINT);

function loadOperatorEnv() {
  const envPath = process.env.AUDREN_ENV_FILE?.trim();
  if (!envPath || !existsSync(envPath)) return;
  for (const rawLine of readFileSync(envPath, 'utf8').split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith('#')) continue;
    const eq = line.indexOf('=');
    if (eq === -1) continue;
    const key = line.slice(0, eq).trim().replace(/^export\s+/, '');
    let val = line.slice(eq + 1).trim();
    if ((val.startsWith('"') && val.endsWith('"')) || (val.startsWith("'") && val.endsWith("'"))) {
      val = val.slice(1, -1);
    }
    if (!process.env[key]) process.env[key] = val;
  }
}

loadOperatorEnv();

function argValue(flag) {
  const idx = process.argv.indexOf(flag);
  return idx !== -1 && idx + 1 < process.argv.length ? process.argv[idx + 1] : null;
}

const CLUSTER = argValue('--cluster') ?? 'devnet';
if (CLUSTER !== 'devnet' && CLUSTER !== 'mainnet') {
  throw new Error(
    'Usage: node scripts/live-cluster-e2e.mjs --cluster <devnet|mainnet> [--init-only] [--init-guards] [--guardian <pubkey>] [--timelock-delay-slots <u64>] [--root-epoch-interval <u64>]',
  );
}
const INIT_ONLY = process.argv.includes('--init-only');
const INIT_GUARDS = process.argv.includes('--init-guards');
const ALLOW_ZERO_TIMELOCK = process.argv.includes('--allow-zero-timelock');
const ALLOW_SAME_GUARDIAN = process.argv.includes('--allow-same-guardian');
const GUARDIAN_ARG = argValue('--guardian');
const SMOKE_NONCE = argValue('--smoke-nonce') || 'default';
const GUARD_WINDOW_SLOTS = BigInt(argValue('--guard-window-slots') || '216000');
const WSOL_MAX_OUTFLOW = BigInt(argValue('--wsol-max-outflow') || '500000000000');
const WSOL_MAX_SINGLE_TX = BigInt(argValue('--wsol-max-single-tx') || '100000000000');
const USDC_MAX_OUTFLOW = BigInt(argValue('--usdc-max-outflow') || '100000000000');
const USDC_MAX_SINGLE_TX = BigInt(argValue('--usdc-max-single-tx') || '25000000000');
const TIMELOCK_DELAY_SLOTS = BigInt(
  argValue('--timelock-delay-slots') || (CLUSTER === 'mainnet' ? '216000' : '0'),
);
if (CLUSTER === 'mainnet' && TIMELOCK_DELAY_SLOTS === 0n && !ALLOW_ZERO_TIMELOCK) {
  throw new Error(
    'Refusing to initialize Mainnet Pool #0 with timelock_delay_slots = 0 (default 216000 slots ~= 12h nominal / ~12.8h at observed Mainnet cadence; pass --allow-zero-timelock only if intentionally overriding).',
  );
}
const ROOT_EPOCH_INTERVAL = BigInt(
  argValue('--root-epoch-interval') || DEFAULT_ROOT_EPOCH_INTERVAL.toString(),
);
const PROGRAM_ID = process.env.AUDREN_PROGRAM_ID?.trim() || AUDREN_PROGRAM_ID;
const RPC_URL = CLUSTER === 'mainnet' ? process.env.MAINNET_RPC_URL : process.env.DEVNET_RPC_URL;
if (!RPC_URL) {
  throw new Error(`Missing ${CLUSTER === 'mainnet' ? 'MAINNET_RPC_URL' : 'DEVNET_RPC_URL'}`);
}

const RECEIPT_OUT_PATH =
  argValue('--receipt-out') || path.join(ROOT, 'target', 'deploy', `${CLUSTER}-e2e-receipt.json`);
const KEYPAIR_PATH = process.env.AUDREN_KEYPAIR_PATH?.trim() || '';
if (!KEYPAIR_PATH) {
  throw new Error('Missing AUDREN_KEYPAIR_PATH (explicit Solana authority keypair path is required).');
}
let payerSeed;
let payerPubkeyBytes;
let payerPubkey;

function loadValidatedKeypair(filePath) {
  let rawText;
  try {
    rawText = readFileSync(filePath, 'utf8');
  } catch {
    throw new Error('Failed to read Solana authority keypair file (check AUDREN_KEYPAIR_PATH permissions/existence).');
  }
  let parsed;
  try {
    parsed = JSON.parse(rawText);
  } catch {
    throw new Error('Failed to parse Solana authority keypair JSON (expected 32- or 64-byte JSON integer array).');
  }
  if (!Array.isArray(parsed) || (parsed.length !== 32 && parsed.length !== 64)) {
    throw new Error('Invalid Solana authority keypair JSON length (expected 32 or 64 integer bytes).');
  }
  const bytes = new Uint8Array(parsed.length);
  for (let i = 0; i < parsed.length; i++) {
    const v = parsed[i];
    if (typeof v !== 'number' || !Number.isInteger(v) || v < 0 || v > 255) {
      throw new Error(`Invalid byte at index ${i} in Solana authority keypair JSON.`);
    }
    bytes[i] = v;
  }
  const seed = bytes.slice(0, 32);
  const derivedPub = ed25519.getPublicKey(seed);
  if (bytes.length === 64) {
    const embeddedPub = bytes.slice(32, 64);
    for (let i = 0; i < 32; i++) {
      if (derivedPub[i] !== embeddedPub[i]) {
        throw new Error('Solana authority keypair public half does not match Ed25519 seed.');
      }
    }
  }
  return {
    seed,
    pubkeyBytes: derivedPub,
    pubkey: base58Encode(derivedPub),
  };
}

function parseRpcJsonLossless(rawText) {
  return JSON.parse(rawText, (_key, val, ctx) => {
    if (
      typeof val === 'number' &&
      Number.isInteger(val) &&
      !Number.isSafeInteger(val) &&
      ctx?.source &&
      /^-?\d+$/.test(ctx.source)
    ) {
      return BigInt(ctx.source);
    }
    return val;
  });
}

function toExactBigInt(v, fieldLabel) {
  if (typeof v === 'bigint') return v;
  if (typeof v === 'number') {
    if (!Number.isSafeInteger(v)) {
      throw new Error(`Unsafe non-BigInt integer in RPC field ${fieldLabel}`);
    }
    return BigInt(v);
  }
  if (typeof v === 'string' && /^-?\d+$/.test(v)) return BigInt(v);
  throw new Error(`Invalid integer in RPC field ${fieldLabel}`);
}

function bytesEqual(a, b) {
  if (!a || !b || a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) return false;
  return true;
}

async function rpc(method, params = []) {
  const res = await fetch(RPC_URL, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params }),
  });
  if (!res.ok) throw new Error(`RPC HTTP ${res.status} for ${method}`);
  const j = parseRpcJsonLossless(await res.text());
  if (j.error) throw new Error(`RPC ${method} error: ${JSON.stringify(j.error)}`);
  return j.result;
}

async function getAccountRaw(pubkey, commitment = 'confirmed') {
  const res = await rpc('getAccountInfo', [pubkey, { encoding: 'base64', commitment }]);
  if (!res || typeof res !== 'object') {
    throw new Error(`RPC getAccountInfo returned malformed result for ${pubkey}`);
  }
  if (res.value === null) return null;
  if (
    typeof res.value !== 'object' ||
    !Array.isArray(res.value.data) ||
    res.value.data.length !== 2 ||
    typeof res.value.data[0] !== 'string' ||
    res.value.data[1] !== 'base64' ||
    typeof res.value.owner !== 'string'
  ) {
    throw new Error(`RPC getAccountInfo returned malformed account row for ${pubkey}`);
  }
  return {
    data: fromBase64(res.value.data[0], `account(${pubkey})`),
    owner: res.value.owner,
    lamports: toExactBigInt(res.value.lamports, `account(${pubkey}).lamports`),
  };
}

async function verifyClusterGenesis() {
  const expected = CLUSTER === 'mainnet' ? MAINNET_GENESIS_HASH : DEVNET_GENESIS_HASH;
  const actual = await rpc('getGenesisHash', []);
  if (actual !== expected) {
    throw new Error(
      `RPC genesis hash mismatch for --cluster ${CLUSTER}: expected ${expected}, got ${actual}. Refusing to proceed.`,
    );
  }
}

async function syncUntilCaughtUp(store, fvk) {
  for (let pass = 0; pass < 200; pass++) {
    const res = await syncCompactWalletStoreRpc(RPC_URL, store, fvk, {
      programId: PROGRAM_ID,
      commitment: 'confirmed',
    });
    if (res.fullyCaughtUp) return res;
  }
  throw new Error('Wallet sync did not catch up within 200 batches');
}

function deriveSmokeSeed(role) {
  return new Uint8Array(
    createHash('sha256')
      .update(`audren/pq1/live-e2e-smoke/${CLUSTER}/${SMOKE_NONCE}/${role}/`)
      .update(payerSeed)
      .digest(),
  );
}

async function sendV1Tx(instructions, cuLimit, label) {
  const { value: bh } = await rpc('getLatestBlockhash', [{ commitment: 'confirmed' }]);
  const rateMicroLamports = CLUSTER === 'mainnet' ? 50_000n : 5_000n;
  const minPriorityLamports = CLUSTER === 'mainnet' ? 5_000n : 1_000n;
  const computedPriority = (rateMicroLamports * BigInt(cuLimit) + 999_999n) / 1_000_000n;
  const priorityFeeLamports =
    computedPriority > minPriorityLamports ? computedPriority : minPriorityLamports;
  const msg = compileV1Message({
    feePayer: payerPubkeyBytes,
    recentBlockhash: base58Decode(bh.blockhash),
    instructions: instructions.map(toV1Instruction),
    config: {
      computeUnitLimit: cuLimit,
      priorityFeeLamports,
    },
  });
  const sig = ed25519.sign(msg.messageBytes, payerSeed);
  const localSig = base58Encode(sig);
  const rawTx = serializeV1Transaction(msg, [sig]);
  console.log(`[${CLUSTER}] Broadcasting ${label}: localSig=${localSig}`);
  let rpcSig;
  try {
    rpcSig = await rpc('sendTransaction', [
      toBase64(rawTx),
      { encoding: 'base64', skipPreflight: false, preflightCommitment: 'confirmed' },
    ]);
  } catch (sendErr) {
    const errMsg = sendErr instanceof Error ? sendErr.message : String(sendErr);
    throw new Error(
      `${label}: sendTransaction error for locally signed tx ${localSig} (inspect ${localSig} on-chain before retrying): ${errMsg}`,
    );
  }
  if (typeof rpcSig !== 'string' || rpcSig !== localSig) {
    throw new Error(
      `${label}: RPC returned mismatched signature (${String(rpcSig)}) for locally signed tx ${localSig}; treat as ambiguous pending and inspect ${localSig} before retrying`,
    );
  }
  const txSig = localSig;
  // Wait for FINALIZED commitment so every smoke receipt is permanently settled before promotion/tagging.
  for (let i = 0; i < 90; i++) {
    const st = await rpc('getSignatureStatuses', [[txSig], { searchTransactionHistory: true }]);
    const v = st?.value?.[0];
    if (
      v &&
      typeof v === 'object' &&
      'err' in v &&
      v.err !== null &&
      (v.confirmationStatus === 'confirmed' || v.confirmationStatus === 'finalized')
    ) {
      throw new Error(`${label} failed on-chain (${txSig}, ${v.confirmationStatus}): ${JSON.stringify(v.err)}`);
    }
    if (
      v &&
      typeof v === 'object' &&
      'err' in v &&
      v.err === null &&
      v.confirmationStatus === 'finalized' &&
      typeof v.slot === 'number' &&
      Number.isSafeInteger(v.slot) &&
      v.slot > 0
    ) {
      console.log(`[${CLUSTER}] ${label}: ${txSig} (finalized slot=${v.slot})`);
      return { signature: txSig, slot: v.slot };
    }
    await new Promise((r) => setTimeout(r, 1000));
  }
  throw new Error(`${label} finalization timeout: ${txSig}`);
}

async function getRentExemptFloor(dataLen) {
  const raw = toExactBigInt(
    await rpc('getMinimumBalanceForRentExemption', [dataLen]),
    `rent(${dataLen})`,
  );
  return raw === 0n ? 1n : raw;
}

const FEATURE_GATE_PROGRAM_ID = 'Feature111111111111111111111111111111111111';
// Canonical Agave v4.5.0 SIMD-0437 rent-reduction feature gates plus SIMD-0438 reset safeguard
// (`agave-feature-set 4.5.0/src/lib.rs`, `solana-runtime-4.5.0/src/bank.rs:6361-6403`).
// `order` breaks same-slot activation ties: Agave `bank.rs` applies tiers sequentially
// (`6333 -> 5080 -> 2575 -> 1322 -> 696 -> 6960` reset), so higher `order` (lower SIMD-0437
// lamports/byte rate, and SIMD-0438 reset `order=5` last) wins.
const SIMD_0437_TIERS = [
  { order: 0, lpb: 6_333n, pubkey: '4a6f7o7iTcA8hRDCrPLkSatnt5Ykxiu36wo5p1Tt12wC' },
  { order: 1, lpb: 5_080n, pubkey: '61BtM7BkDEE8Yq5fskEVAQT9mYA8qCejJWoLe5apqg81' },
  { order: 2, lpb: 2_575n, pubkey: 'rntCigrTppP5JdZz7K8TyN9sMzLdAcXp8SejYpVpX6D' },
  { order: 3, lpb: 1_322n, pubkey: '4FHGMQnBFgEQWE9YVqPQq1gdNUNJGWUC2xkHRgaiQGx6' },
  { order: 4, lpb: 696n, pubkey: '4u5Ax8mtSGzGSQsG1cX8XKpizhocnmUTTdZyuxUfKgME' },
  { order: 5, lpb: 6_960n, pubkey: 'FKHykrPqQnrgc2NEmgRC3TTH62TAW7MkmHNmdcoL5CzM' },
];
const BASELINE_RENT_LPB = 6_960n;

async function fetchRentGateSnapshot(minContextSlot) {
  const cfg = { encoding: 'base64', commitment: 'finalized' };
  if (
    typeof minContextSlot === 'bigint' &&
    minContextSlot > 0n &&
    minContextSlot <= BigInt(Number.MAX_SAFE_INTEGER)
  ) {
    cfg.minContextSlot = Number(minContextSlot);
  }
  const res = await rpc('getMultipleAccounts', [
    SIMD_0437_TIERS.map((t) => t.pubkey),
    cfg,
  ]);
  const contextSlot = toExactBigInt(res?.context?.slot ?? 0, 'getMultipleAccounts.context.slot');
  const vals = res?.value;
  // Codex R20 #8: Fail closed on truncated/malformed RPC batches so missing SIMD-0437 feature
  // entries are never silently treated as inactive.
  if (!Array.isArray(vals) || vals.length !== SIMD_0437_TIERS.length) {
    throw new Error(
      `Truncated getMultipleAccounts response for SIMD-0437 feature gates (expected ${SIMD_0437_TIERS.length}, got ${Array.isArray(vals) ? vals.length : 'non-array'})`,
    );
  }
  const active = [];
  for (let i = 0; i < SIMD_0437_TIERS.length; i++) {
    const acc = vals[i];
    if (acc === null) continue;
    if (typeof acc !== 'object') {
      throw new Error(`Malformed getMultipleAccounts entry for SIMD-0437 feature gate #${i}`);
    }
    if (acc.owner === FEATURE_GATE_PROGRAM_ID) {
      // Codex R21 #10 + R22 #8: Fail closed on malformed FeatureGate account tuple/data
      // (must be exact `[base64Str, 'base64']` encoding Solana Feature::size_of() = 9 bytes).
      if (
        !Array.isArray(acc.data) ||
        acc.data.length !== 2 ||
        typeof acc.data[0] !== 'string' ||
        acc.data[1] !== 'base64' ||
        acc.data[0].length % 4 !== 0 ||
        !/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(acc.data[0])
      ) {
        throw new Error(`Malformed FeatureGate account data tuple for SIMD-0437 feature gate #${i}`);
      }
      const raw = Buffer.from(acc.data[0], 'base64');
      if (raw.length !== 9 || (raw[0] !== 0 && raw[0] !== 1)) {
        throw new Error(
          `Malformed FeatureGate account bytes for SIMD-0437 feature gate #${i} (len=${raw.length}, tag=${raw[0] ?? 'missing'})`,
        );
      }
      if (raw[0] === 1) {
        active.push({
          order: SIMD_0437_TIERS[i].order,
          lpb: SIMD_0437_TIERS[i].lpb,
          activatedAt: raw.readBigUInt64LE(1),
        });
      }
    } else if (acc.owner !== '11111111111111111111111111111111') {
      throw new Error(
        `Unexpected owner ${String(acc.owner)} on SIMD-0437 feature gate #${i}`,
      );
    }
  }
  return { contextSlot, active };
}

function evalRentLpbAtSlot(active, targetSlot) {
  let winner = null;
  for (const tier of active) {
    if (tier.activatedAt <= targetSlot) {
      if (
        winner === null ||
        tier.activatedAt > winner.activatedAt ||
        (tier.activatedAt === winner.activatedAt && tier.order > winner.order)
      ) {
        winner = tier;
      }
    }
  }
  return winner ? winner.lpb : BASELINE_RENT_LPB;
}

const KNOWN_RENT_FLOORS_0 = new Set([
  128n * BASELINE_RENT_LPB,
  ...SIMD_0437_TIERS.map((t) => 128n * t.lpb),
]);

function isMinContextSlotNotReachedError(err) {
  const msg = String(err?.message ?? err ?? '');
  return (
    msg.includes('-32016') ||
    msg.includes('MinContextSlotNotReached') ||
    msg.includes('Minimum context slot has not been reached')
  );
}

async function fetchFreshRentGateSnapshotForSlot(txSlot) {
  let snap = null;
  let lastMinContextErr = null;
  for (let attempt = 0; attempt < 4; attempt++) {
    try {
      snap = await fetchRentGateSnapshot(txSlot);
      lastMinContextErr = null;
      if (snap.contextSlot >= txSlot) return snap;
    } catch (err) {
      if (!isMinContextSlotNotReachedError(err)) throw err;
      lastMinContextErr = err;
    }
    if (attempt < 3) {
      await new Promise((r) => setTimeout(r, 250));
    }
  }
  if (lastMinContextErr) {
    throw new Error(
      `Stale finalized RPC feature-gate snapshot (minContextSlot=${txSlot} not reached after retries): ${lastMinContextErr.message}`,
    );
  }
  throw new Error(
    `Stale finalized RPC feature-gate snapshot (context.slot=${snap?.contextSlot ?? 0n} < txSlot=${txSlot}); cannot verify historical SIMD-0437/0438 rent floor safely`,
  );
}

async function makeSlotRentFloorResolver(txSlot) {
  let snap = await fetchFreshRentGateSnapshotForSlot(txSlot);
  let liveRent0 = await getRentExemptFloor(0);
  let contextLpb = evalRentLpbAtSlot(snap.active, snap.contextSlot);
  if (liveRent0 !== 128n * contextLpb) {
    // Re-read feature gates once in case a SIMD-0437/0438 gate activated between the two RPC calls.
    snap = await fetchFreshRentGateSnapshotForSlot(txSlot);
    contextLpb = evalRentLpbAtSlot(snap.active, snap.contextSlot);
    liveRent0 = await getRentExemptFloor(0);
  }
  const slotLpb = evalRentLpbAtSlot(snap.active, txSlot);
  const isKnownAgaveRentTier = KNOWN_RENT_FLOORS_0.has(liveRent0);
  // Codex R19 #26: Only apply the Agave v4.5.0 feature-gate formula when `liveRent0` matches the
  // known Agave v4.5.0 tier table (never bypass on `hasLaterActivation` if the live rate is unfamiliar).
  if (liveRent0 === 128n * contextLpb || isKnownAgaveRentTier) {
    return async (dataLen) => {
      const calc = (BigInt(dataLen) + 128n) * slotLpb;
      return calc === 0n ? 1n : calc;
    };
  }
  // Codex R18 #26 + R19 #25: For a zero-rent custom cluster (no active SIMD-0437/0438 gates),
  // return constant `1n`. For an unrecognized rate at `context.slot <= txSlot`, verify the tip
  // slot did not advance during `getRentExemptFloor(0)` and compute deterministically from the
  // pinned `liveRent0 / 128n` rate instead of issuing a second unpinned RPC read.
  if (liveRent0 === 1n && snap.active.length === 0) {
    return async () => 1n;
  }
  if (snap.contextSlot <= txSlot && liveRent0 > 0n && liveRent0 % 128n === 0n) {
    const confirmSnap = await fetchFreshRentGateSnapshotForSlot(txSlot);
    if (confirmSnap.contextSlot <= txSlot) {
      const tipLpb = liveRent0 / 128n;
      return async (dataLen) => {
        const calc = (BigInt(dataLen) + 128n) * tipLpb;
        return calc === 0n ? 1n : calc;
      };
    }
  }
  throw new Error(
    `Unrecognized post-v4.5.0 rent tier liveRent0=${liveRent0} at finalized context.slot=${snap.contextSlot} for txSlot=${txSlot}; cannot safely resolve historical rent floor without updating SIMD_0437_TIERS`,
  );
}

async function verifyFinalizedWithdrawalReceipt(
  txSig,
  vaultWsolAta,
  expectedRecipient,
  expectedAmountLamports,
  nf0Pda,
  authorizedOpenPagePdas,
  label,
) {
  const tx = await rpc('getTransaction', [
    txSig,
    { encoding: 'json', commitment: 'finalized', maxSupportedTransactionVersion: 1 },
  ]);
  if (!tx || !tx.meta) {
    throw new Error(`${label}: finalized transaction ${txSig} not found via getTransaction`);
  }
  if (tx.meta.err !== null) {
    throw new Error(`${label}: finalized transaction ${txSig} has meta.err=${JSON.stringify(tx.meta.err)}`);
  }
  const msgKeys = (tx.transaction?.message?.accountKeys ?? []).map((k) => (typeof k === 'string' ? k : k?.pubkey));
  const keys = [
    ...msgKeys,
    ...(tx.meta.loadedAddresses?.writable ?? []),
    ...(tx.meta.loadedAddresses?.readonly ?? []),
  ];
  const decodedAudrenIxs = (tx.transaction?.message?.instructions ?? [])
    .filter((ix) => keys[ix.programIdIndex] === PROGRAM_ID)
    .map((ix) => ({
      rawData: base58Decode(ix.data, 8192),
      ixAccounts: (ix.accounts ?? []).map((i) => keys[i]),
    }));
  const wdIx = decodedAudrenIxs.find(
    (ix) =>
      ix.rawData[0] === TAG_TRANSACT &&
      ix.rawData.length >= 412 &&
      ix.rawData[6] === 0 &&
      ix.rawData[7] === ASSET_MODE_PUBLIC &&
      (ix.rawData[8] & WITHDRAW_FLAG_UNWRAP_WSOL) !== 0,
  );
  if (!wdIx) {
    throw new Error(`${label}: finalized transaction ${txSig} does not contain full-exit WSOL-unwrap Transact (0x14)`);
  }
  const ixVaultAta = wdIx.ixAccounts[15];
  const ixRecipient = wdIx.ixAccounts[17];
  if (ixVaultAta !== vaultWsolAta) {
    throw new Error(`${label}: Transact vaultAta mismatch (${ixVaultAta} != ${vaultWsolAta})`);
  }
  if (ixRecipient !== expectedRecipient) {
    throw new Error(`${label}: Transact recipient account mismatch (${ixRecipient} != ${expectedRecipient})`);
  }

  const vaultIdx = keys.indexOf(vaultWsolAta);
  const payerIdx = 0;
  const recipientIdx = keys.indexOf(expectedRecipient);
  const nf0Idx = keys.indexOf(nf0Pda);
  if (vaultIdx < 0 || recipientIdx < 0 || nf0Idx < 0) {
    throw new Error(`${label}: finalized transaction ${txSig} missing vaultWsolAta, recipient, or nf0Pda key`);
  }
  const findTokenAmt = (arr, idx) => {
    const row = (arr ?? []).find((t) => t.accountIndex === idx);
    return row?.uiTokenAmount?.amount ? BigInt(row.uiTokenAmount.amount) : 0n;
  };
  const preVault = findTokenAmt(tx.meta.preTokenBalances, vaultIdx);
  const postVault = findTokenAmt(tx.meta.postTokenBalances, vaultIdx);
  const vaultDelta = preVault - postVault;
  if (vaultDelta !== expectedAmountLamports) {
    throw new Error(
      `${label}: vault WSOL debit mismatch on ${txSig} (expected ${expectedAmountLamports}, observed ${vaultDelta})`,
    );
  }
  const preBalances = (tx.meta.preBalances ?? []).map((v, idx) => toExactBigInt(v, `preBalances[${idx}]`));
  const postBalances = (tx.meta.postBalances ?? []).map((v, idx) => toExactBigInt(v, `postBalances[${idx}]`));
  const vaultLamportDebit = preBalances[vaultIdx] - postBalances[vaultIdx];
  if (vaultLamportDebit !== expectedAmountLamports) {
    throw new Error(
      `${label}: vault WSOL lamport debit mismatch on ${txSig} (expected ${expectedAmountLamports}, observed ${vaultLamportDebit})`,
    );
  }

  // Pin every rent-bearing account individually against the exact consensus SysvarRent floor at
  // `tx.slot` (resolved via on-chain SIMD-0437 Feature11111... activation slots so both historical
  // pre-activation receipts and live runs crossing a rent activation verify cleanly).
  // Supports both brand-new (preBalance === 0) and prefunded System-owned empty PDAs (charging exact deficit).
  const txSlot = toExactBigInt(tx.slot, 'tx.slot');
  const rentFloorAtSlot = await makeSlotRentFloorResolver(txSlot);
  const expectedNfRent = await rentFloorAtSlot(0);
  const expectedNfDeficit = preBalances[nf0Idx] < expectedNfRent ? expectedNfRent - preBalances[nf0Idx] : 0n;
  if (postBalances[nf0Idx] !== preBalances[nf0Idx] + expectedNfDeficit) {
    throw new Error(
      `${label}: NullifierPDA ${nf0Pda} balance transition (${preBalances[nf0Idx]} -> ${postBalances[nf0Idx]}) != expected top-up (+${expectedNfDeficit} to ${preBalances[nf0Idx] + expectedNfDeficit})`,
    );
  }
  const ixOpenPages = decodedAudrenIxs
    .filter((ix) => ix.rawData[0] === TAG_OPEN_PAGE)
    .map((ix) => ix.ixAccounts[4])
    .filter((p) => typeof p === 'string');
  const openPageSet = new Set([...authorizedOpenPagePdas, ...ixOpenPages]);
  let createdPagesRentSum = 0n;
  for (const pagePda of openPageSet) {
    const pIdx = keys.indexOf(pagePda);
    if (pIdx < 0) throw new Error(`${label}: OpenPage PDA ${pagePda} missing from tx keys`);
    const pDelta = postBalances[pIdx] - preBalances[pIdx];
    if (pDelta === 0n) continue; // idempotent no-op OpenPage
    const pageAcc = await getAccountRaw(pagePda, 'finalized');
    if (!pageAcc) throw new Error(`${label}: created OpenPage PDA ${pagePda} not found finalized on-chain`);
    const expectedPageRent = await rentFloorAtSlot(pageAcc.data.length);
    const expectedPageDeficit = preBalances[pIdx] < expectedPageRent ? expectedPageRent - preBalances[pIdx] : 0n;
    if (postBalances[pIdx] !== preBalances[pIdx] + expectedPageDeficit) {
      throw new Error(
        `${label}: OpenPage PDA ${pagePda} transition (${preBalances[pIdx]} -> ${postBalances[pIdx]}) != expected top-up (+${expectedPageDeficit} to ${preBalances[pIdx] + expectedPageDeficit})`,
      );
    }
    createdPagesRentSum += expectedPageDeficit;
  }

  // Canonical RentVault fee bounds matching program/src/custody.rs:982-991 (`NF_PER_PAGE = 600` &
  // target_balance at `tx.slot`). Bound by the immutable protocol cap `livePerNf` at `tx.slot` so
  // later legal governance adjustments to `PoolState.nf_rent_fee` never reject historical receipts.
  const rentVaultPda = deriveRentVaultPdaSync(0, PROGRAM_ID).address;
  const rvIdx = keys.indexOf(rentVaultPda);
  const rvPre = rvIdx >= 0 ? preBalances[rvIdx] : 0n;
  const rvDelta = rvIdx >= 0 ? postBalances[rvIdx] - rvPre : 0n;
  const [minVaultRent, page10kRent, memoPageRent, kemPageRent, nfPageRent] = await Promise.all([
    rentFloorAtSlot(16),
    rentFloorAtSlot(10_240),
    rentFloorAtSlot(9_824),
    rentFloorAtSlot(10_144),
    rentFloorAtSlot(NF_PAGE_LEN),
  ]);
  const rentVaultTarget = minVaultRent + page10kRent * 3n + memoPageRent + kemPageRent + nfPageRent;
  const livePerNf = (nfPageRent + 599n) / 600n;
  const nfUnitCap = livePerNf;
  const nf1AllZero = wdIx.rawData.subarray(236, 268).every((b) => b === 0);
  const numNfs = nf1AllZero ? 1n : 2n;
  const maxRvDeficitAfterPages =
    rentVaultTarget + createdPagesRentSum > rvPre ? rentVaultTarget + createdPagesRentSum - rvPre : 0n;
  const maxDeterministicNfSlotFee =
    nfUnitCap * numNfs < maxRvDeficitAfterPages ? nfUnitCap * numNfs : maxRvDeficitAfterPages;
  if (rvDelta < -createdPagesRentSum || rvDelta > maxDeterministicNfSlotFee) {
    throw new Error(
      `${label}: RentVault ${rentVaultPda} delta (${rvDelta}) outside legal bounds [${-createdPagesRentSum}, ${maxDeterministicNfSlotFee}]`,
    );
  }

  const accountedKeys = new Set([
    keys[payerIdx],
    expectedRecipient,
    vaultWsolAta,
    nf0Pda,
    rentVaultPda,
    ...openPageSet,
  ]);
  for (let i = 0; i < keys.length; i++) {
    if (accountedKeys.has(keys[i])) continue;
    const delta = postBalances[i] - preBalances[i];
    if (delta !== 0n) {
      throw new Error(
        `${label}: unexpected balance delta (${delta} lamports) on non-recipient account ${keys[i]} in ${txSig}`,
      );
    }
  }

  const fee = toExactBigInt(tx.meta.fee ?? 0, 'meta.fee');
  const verifiedRentPaidByPayer = expectedNfDeficit + createdPagesRentSum + rvDelta;
  let exactRecipientCredit;
  if (recipientIdx === payerIdx) {
    exactRecipientCredit = postBalances[payerIdx] - preBalances[payerIdx] + fee + verifiedRentPaidByPayer;
  } else {
    exactRecipientCredit = postBalances[recipientIdx] - preBalances[recipientIdx];
    const observedPayerOut = preBalances[payerIdx] - postBalances[payerIdx];
    if (observedPayerOut !== fee + verifiedRentPaidByPayer) {
      throw new Error(
        `${label}: payer outflow (${observedPayerOut}) != fee (${fee}) + verifiedRent (${verifiedRentPaidByPayer})`,
      );
    }
  }
  if (exactRecipientCredit !== expectedAmountLamports) {
    throw new Error(
      `${label}: recipient (${expectedRecipient}) exact credit mismatch on ${txSig} (expected ${expectedAmountLamports}, observed ${exactRecipientCredit}, verifiedRent=${verifiedRentPaidByPayer}, fee=${fee})`,
    );
  }
  return {
    slot: typeof tx.slot === 'number' ? tx.slot : 0,
    vaultDeltaLamports: vaultDelta.toString(),
    authorizedRentPaidLamports: verifiedRentPaidByPayer.toString(),
    recipientNetBeforeRentLamports: (postBalances[recipientIdx] - preBalances[recipientIdx] + (recipientIdx === payerIdx ? fee : 0n)).toString(),
    exactRecipientCreditLamports: exactRecipientCredit.toString(),
  };
}

function toInputWitness(spendSk, assetId, note, pathObj) {
  return {
    spendSk,
    tweak: frFromBeBytesStrict(note.tweak),
    assetId,
    amount: note.amount,
    blinding: frFromBeBytesStrict(note.blinding),
    isDummy: false,
    bundleKind: note.bundleKind,
    slotInBundle: note.slotInBundle,
    bundleIndex: note.bundleIndex,
    sibA: frFromBeBytesStrict(note.sibA),
    sibB: frFromBeBytesStrict(note.sibB),
    sibC: frFromBeBytesStrict(note.sibC),
    producerNf0: frFromBeBytesStrict(note.producerNf0),
    execOtherOutAmount: note.execOtherOutAmount,
    execOtherRfdAmount: note.execOtherRfdAmount,
    merklePath: pathObj,
  };
}

async function ensurePool0Initialized() {
  const poolPda = derivePoolPdaSync(0, PROGRAM_ID).address;
  let poolState;
  const existing = await getAccountRaw(poolPda);
  if (existing && existing.owner === PROGRAM_ID) {
    poolState = decodePoolState(existing.data);
    console.log(
      `[${CLUSTER}] Pool #0 already live at ${poolPda} (v${poolState.version}, paused=${poolState.paused}, vkId=${poolState.vkId}, epochInterval=${poolState.rootEpochInterval}, timelock=${poolState.timelockDelaySlots})`,
    );
    if (CLUSTER === 'mainnet' && poolState.timelockDelaySlots === 0n && !ALLOW_ZERO_TIMELOCK) {
      throw new Error(
        `Mainnet Pool #0 (${poolPda}) has stored timelock_delay_slots=0! Set non-zero timelock delay (or pass --allow-zero-timelock only if intentionally overriding).`,
      );
    }
  } else {
    const programDataPda = findProgramAddressSync(
      [base58Decode(PROGRAM_ID)],
      BPF_LOADER_UPGRADEABLE_PROGRAM_ID,
    ).address;
    const initIx = buildInitPoolInstruction({
      programId: PROGRAM_ID,
      feePayer: payerPubkey,
      authority: payerPubkey,
      poolId: 0,
      rootEpochInterval: ROOT_EPOCH_INTERVAL,
      noteRentFee: 1_500_000n,
      nfRentFee: 500_000n,
      kemRentFee: 6_000_000n,
      timelockDelaySlots: TIMELOCK_DELAY_SLOTS,
      programData: programDataPda,
    });
    await sendV1Tx([initIx], CU_LIMIT_INIT_POOL + 40_000, 'InitPool v2 (Pool #0)');
    const freshAcc = await getAccountRaw(poolPda);
    if (!freshAcc || freshAcc.owner !== PROGRAM_ID) {
      throw new Error(`PoolState(0) not readable after InitPool at ${poolPda}`);
    }
    poolState = decodePoolState(freshAcc.data);
  }

  // Ensure canonical WSOL and USDC vault ATAs exist
  const vaultAuth = deriveVaultAuthPdaSync(0, PROGRAM_ID).address;
  const usdcMint = CLUSTER === 'mainnet' ? MAINNET_USDC_MINT : DEVNET_USDC_MINT;
  const ataIxs = [];
  for (const mint of [WSOL_MINT, usdcMint]) {
    const ata = deriveAssociatedTokenAddressSync(vaultAuth, mint, CLASSIC_TOKEN_PROGRAM_ID).address;
    const acc = await getAccountRaw(ata);
    if (!acc) {
      ataIxs.push(
        buildCreateAtaIdempotentInstruction({
          payer: payerPubkey,
          ata,
          owner: vaultAuth,
          mint,
          tokenProgram: CLASSIC_TOKEN_PROGRAM_ID,
        }),
      );
    }
  }
  if (ataIxs.length > 0) {
    await sendV1Tx(ataIxs, 120_000, 'CreateIdempotent Vault WSOL/USDC ATAs');
  }
  return poolState;
}

async function ensureGuards(poolState) {
  const guardianPubkey =
    GUARDIAN_ARG || (CLUSTER === 'mainnet' ? CANONICAL_MAINNET_GUARDIAN : payerPubkey);
  if (CLUSTER === 'mainnet' && guardianPubkey === payerPubkey && !ALLOW_SAME_GUARDIAN) {
    throw new Error(
      `Refusing to set Mainnet PoolGuardian equal to pool authority (${payerPubkey}); pass a distinct --guardian (default ${CANONICAL_MAINNET_GUARDIAN}) or --allow-same-guardian.`,
    );
  }
  const guardianPda = deriveGuardianPdaSync(0, PROGRAM_ID).address;
  const existingGuardianAcc = await getAccountRaw(guardianPda);
  let guardianMatches = false;
  if (existingGuardianAcc && existingGuardianAcc.owner === PROGRAM_ID) {
    try {
      const g = decodePoolGuardian(existingGuardianAcc.data);
      guardianMatches =
        g.poolId === 0 &&
        g.guardian === guardianPubkey &&
        g.authorityEpoch === poolState.authorityEpoch;
    } catch {
      guardianMatches = false;
    }
  }
  if (guardianMatches) {
    console.log(
      `[${CLUSTER}] PoolGuardian already matches ${guardianPubkey} at authorityEpoch=${poolState.authorityEpoch} (idempotent skip)`,
    );
  } else {
    const setGuardIx = buildUpdatePoolInstruction({
      programId: PROGRAM_ID,
      signer: payerPubkey,
      poolId: 0,
      action: { kind: 'setGuardian', guardian: guardianPubkey },
    });
    await sendV1Tx([setGuardIx], 50_000, `UpdatePool SetGuardian (${guardianPubkey})`);
  }

  const desiredGuards =
    CLUSTER === 'mainnet'
      ? [
          { label: 'WSOL', mint: WSOL_MINT, maxOutflow: WSOL_MAX_OUTFLOW, maxSingleTx: WSOL_MAX_SINGLE_TX },
          { label: 'USDC', mint: MAINNET_USDC_MINT, maxOutflow: USDC_MAX_OUTFLOW, maxSingleTx: USDC_MAX_SINGLE_TX },
          { label: 'USDT', mint: MAINNET_USDT_MINT, maxOutflow: 100_000_000_000n, maxSingleTx: 25_000_000_000n },
          { label: 'PYUSD', mint: MAINNET_PYUSD_MINT, maxOutflow: 100_000_000_000n, maxSingleTx: 25_000_000_000n },
          { label: 'EURC', mint: MAINNET_EURC_MINT, maxOutflow: 100_000_000_000n, maxSingleTx: 25_000_000_000n },
          { label: 'JitoSOL', mint: MAINNET_JITOSOL_MINT, maxOutflow: 500_000_000_000n, maxSingleTx: 100_000_000_000n },
          { label: 'JLP', mint: MAINNET_JLP_MINT, maxOutflow: 25_000_000_000n, maxSingleTx: 5_000_000_000n },
        ]
      : [
          { label: 'WSOL', mint: WSOL_MINT, maxOutflow: WSOL_MAX_OUTFLOW, maxSingleTx: WSOL_MAX_SINGLE_TX },
          { label: 'USDC', mint: DEVNET_USDC_MINT, maxOutflow: USDC_MAX_OUTFLOW, maxSingleTx: USDC_MAX_SINGLE_TX },
        ];

  const pendingGuardIxs = [];
  const pendingLabels = [];
  for (const spec of desiredGuards) {
    const vgPda = deriveVaultGuardPdaSync(0, spec.mint, PROGRAM_ID).address;
    const acc = await getAccountRaw(vgPda);
    let matches = false;
    if (acc && acc.owner === PROGRAM_ID) {
      try {
        const cur = decodeVaultGuard(acc.data);
        matches =
          cur.poolId === 0 &&
          cur.mint === spec.mint &&
          cur.enabled === true &&
          cur.maxOutflow === spec.maxOutflow &&
          cur.windowSlots === GUARD_WINDOW_SLOTS &&
          cur.maxSingleTx === spec.maxSingleTx;
      } catch {
        matches = false;
      }
    }
    if (matches) {
      console.log(`[${CLUSTER}] VaultGuard(${spec.label}) already matches target policy (idempotent skip)`);
      continue;
    }
    pendingLabels.push(spec.label);
    pendingGuardIxs.push(
      buildUpdatePoolInstruction({
        programId: PROGRAM_ID,
        signer: payerPubkey,
        poolId: 0,
        action: {
          kind: 'setVaultGuard',
          mint: spec.mint,
          enabled: true,
          maxOutflow: spec.maxOutflow,
          windowSlots: GUARD_WINDOW_SLOTS,
          maxSingleTx: spec.maxSingleTx,
          resetUsed: false,
        },
      }),
    );
  }
  // Batch up to 4 VaultGuard updates per Tx v1 cleanly
  for (let i = 0; i < pendingGuardIxs.length; i += 4) {
    const chunk = pendingGuardIxs.slice(i, i + 4);
    const chunkLabels = pendingLabels.slice(i, i + 4).join(', ');
    await sendV1Tx(chunk, chunk.length * 50_000, `UpdatePool SetVaultGuard (${chunkLabels})`);
  }
}

const PAGE_DATA_LEN_BY_KIND = {
  [OPEN_PAGE_KIND_BUNDLE]: BUNDLE_PAGE_LEN,
  [OPEN_PAGE_KIND_SIBLING]: SIBLING_PAGE_LEN,
  [OPEN_PAGE_KIND_SUBROOT]: SUBROOT_PAGE_LEN,
  [OPEN_PAGE_KIND_MEMO]: MEMO_PAGE_LEN,
  [OPEN_PAGE_KIND_KEM]: KEM_PAGE_LEN,
  [OPEN_PAGE_KIND_NULLIFIER]: NF_PAGE_LEN,
};
const RENT_VAULT_SENTINEL_DATA_LEN = 16;

// Codex R10 #28 + R12 #3: Query exact live Solana Rent sysvar minimum balance per page data length
// (never retaining a process-lifetime cached rent rate across a SIMD-0437 activation boundary).
// Pass an optional per-call `batchCache` map to deduplicate identical sizes within one planning step.
async function getRentExemptLamports(dataLen, batchCache = null) {
  if (batchCache && batchCache.has(dataLen)) return batchCache.get(dataLen);
  try {
    const res = await rpc('getMinimumBalanceForRentExemption', [dataLen, { commitment: 'confirmed' }]);
    let lamports = null;
    if (typeof res === 'number' && Number.isSafeInteger(res) && res >= 0) {
      lamports = BigInt(res);
    } else if (typeof res === 'string' && /^\d+$/.test(res)) {
      lamports = BigInt(res);
    }
    if (lamports !== null) {
      // Match on-chain `program/src/lib.rs:659` zero-rent 1-lamport floor so zero-rent clusters
      // never misclassify a valid `0` RPC response as a failure and fall back to 6,960 lpb.
      const effective = lamports === 0n ? 1n : lamports;
      if (batchCache) batchCache.set(dataLen, effective);
      return effective;
    }
  } catch {
    // Fall back to baseline formula `(dataLen + 128) * 3480 * 2` without caching on transient RPC failure
  }
  return (BigInt(dataLen) + 128n) * 6_960n;
}

async function buildFundedAutoOpenPages(treeHeader, counts) {
  const candidates = planAutoOpenPages({
    programId: PROGRAM_ID,
    poolId: 0,
    tree: treeHeader,
    ...counts,
  });
  if (candidates.length === 0) return [];
  const rentVaultPda = deriveRentVaultPdaSync(0, PROGRAM_ID).address;
  const addrs = [rentVaultPda, ...candidates.map((c) => c.pda)];
  const callRentCache = new Map();
  const [res, sentinelReserve] = await Promise.all([
    rpc('getMultipleAccounts', [addrs, { encoding: 'base64', commitment: 'confirmed' }]),
    getRentExemptLamports(RENT_VAULT_SENTINEL_DATA_LEN, callRentCache),
  ]);
  const vals = res?.value;
  // Codex R23 #10 + R24 #7: Fail closed on truncated/malformed getMultipleAccounts batches,
  // missing/non-integer `lamports`, missing `owner`, or malformed base64 account tuples so an
  // incomplete snapshot never silently defaults RentVault/page balances to zero.
  if (!Array.isArray(vals) || vals.length !== addrs.length) {
    throw new Error(
      `Truncated getMultipleAccounts response for auto-open pages (expected ${addrs.length}, got ${Array.isArray(vals) ? vals.length : 'non-array'})`,
    );
  }
  const STRICT_B64_RE = /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/;
  const BASE58_ALPHABET = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';
  const U64_MAX = 0xffff_ffff_ffff_ffffn;
  const decodeBase58Len = (s) => {
    if (typeof s !== 'string' || s.length < 32 || s.length > 44) return -1;
    let num = 0n;
    for (let i = 0; i < s.length; i++) {
      const idx = BASE58_ALPHABET.indexOf(s[i]);
      if (idx < 0) return -1;
      num = num * 58n + BigInt(idx);
    }
    let leadingZeros = 0;
    while (leadingZeros < s.length && s[leadingZeros] === '1') leadingZeros++;
    let nonZeroBytes = 0;
    while (num > 0n) {
      nonZeroBytes++;
      num >>= 8n;
    }
    return leadingZeros + nonZeroBytes;
  };
  const parseRpcAccountRecord = (acc, label) => {
    if (acc === null) return null;
    if (typeof acc !== 'object' || Array.isArray(acc)) {
      throw new Error(`Malformed getMultipleAccounts entry for ${label}`);
    }
    // Codex R25 #6 + R26 #4: Require exact 32-byte decoded Base58 pubkey owner and u64 lamports.
    if (decodeBase58Len(acc.owner) !== 32) {
      throw new Error(`Missing or malformed owner on getMultipleAccounts entry for ${label}`);
    }
    const rawLamp = acc.lamports;
    let lamports;
    if (typeof rawLamp === 'bigint' && rawLamp >= 0n && rawLamp <= U64_MAX) {
      lamports = rawLamp;
    } else if (typeof rawLamp === 'number' && Number.isSafeInteger(rawLamp) && rawLamp >= 0) {
      lamports = BigInt(rawLamp);
    } else {
      throw new Error(`Missing or malformed u64 lamports on getMultipleAccounts entry for ${label}`);
    }
    if (
      !Array.isArray(acc.data) ||
      acc.data.length !== 2 ||
      typeof acc.data[0] !== 'string' ||
      acc.data[1] !== 'base64' ||
      acc.data[0].length % 4 !== 0 ||
      !STRICT_B64_RE.test(acc.data[0])
    ) {
      throw new Error(`Malformed base64 account data tuple for ${label}`);
    }
    return { owner: acc.owner, lamports, dataLen: Buffer.from(acc.data[0], 'base64').length };
  };
  const vaultParsed = parseRpcAccountRecord(vals[0], 'RentVault');
  const vaultLamports = vaultParsed ? vaultParsed.lamports : 0n;
  let vaultAvail = vaultLamports > sentinelReserve ? vaultLamports - sentinelReserve : 0n;
  const out = [];
  for (let i = 0; i < candidates.length; i++) {
    const pageParsed = parseRpcAccountRecord(vals[i + 1], `candidate page #${i}`);
    if (pageParsed && pageParsed.owner === PROGRAM_ID && pageParsed.dataLen >= 64) continue; // already initialized on-chain
    const c = candidates[i];
    const targetDataLen = PAGE_DATA_LEN_BY_KIND[c.pageKind] ?? BUNDLE_PAGE_LEN;
    const pageRent = await getRentExemptLamports(targetDataLen, callRentCache);
    const existingLamports = pageParsed ? pageParsed.lamports : 0n;
    const pageDeficit = pageRent > existingLamports ? pageRent - existingLamports : 0n;
    if (!c.mandatory) {
      if (vaultAvail < pageDeficit) continue; // omit optional page if RentVault cannot subsidize its remaining deficit
      vaultAvail -= pageDeficit;
    } else {
      vaultAvail = vaultAvail > pageDeficit ? vaultAvail - pageDeficit : 0n;
    }
    out.push(
      buildOpenPageInstruction({
        programId: PROGRAM_ID,
        payer: payerPubkey,
        poolId: 0,
        pageKind: c.pageKind,
        pageSeq: c.pageSeq,
        maxPayerDeficit: c.mandatory ? 90_000_000n : 0n,
      }),
    );
  }
  return out;
}

async function main() {
  const loadedKp = loadValidatedKeypair(KEYPAIR_PATH);
  payerSeed = loadedKp.seed;
  payerPubkeyBytes = loadedKp.pubkeyBytes;
  payerPubkey = loadedKp.pubkey;
  await verifyClusterGenesis();
  console.log(`[${CLUSTER}] Audren live cluster script (program=${PROGRAM_ID}, payer=${payerPubkey})`);
  const [programDataAddr] = [
    findProgramAddressSync([base58Decode(PROGRAM_ID)], BPF_LOADER_UPGRADEABLE_PROGRAM_ID).address,
  ];
  const pdAcc = await getAccountRaw(programDataAddr, 'finalized');
  let programDataLastDeployedSlot = 0n;
  if (pdAcc && pdAcc.data.length >= 12) {
    programDataLastDeployedSlot = new DataView(
      pdAcc.data.buffer,
      pdAcc.data.byteOffset,
      pdAcc.data.byteLength,
    ).getBigUint64(4, true);
  }
  const poolState = await ensurePool0Initialized();
  if (INIT_GUARDS) {
    await ensureGuards(poolState);
  }
  if (INIT_ONLY) {
    console.log(`[${CLUSTER}] --init-only complete.`);
    return;
  }

  // Deterministic recoverable smoke wallets keyed by payer seed + cluster + nonce so retries never strand SOL
  const aliceSeed = deriveSmokeSeed('alice');
  const bobSeed = deriveSmokeSeed('bob');
  const alice = deriveKeysFromSeed(aliceSeed);
  const bob = deriveKeysFromSeed(bobSeed);
  const aliceFvk = exportFullViewingKey(alice);
  const bobFvk = exportFullViewingKey(bob);

  // 1. RegisterKemKey (0x13) for Bob
  const bobKemReg = deriveKemKeyRegistryPdaSync(bob.kemKeyHash, PROGRAM_ID).address;
  if (!(await getAccountRaw(bobKemReg))) {
    const regIx = buildRegisterKemKeyInstruction({
      programId: PROGRAM_ID,
      payer: payerPubkey,
      xwingPk: bob.xwingPk,
    });
    await sendV1Tx([regIx], CU_LIMIT_REGISTER_KEM_KEY + 20_000, 'RegisterKemKey (0x13)');
  }

  // 2. Deposit Native SOL + X-Wing capsule (0x12) to Alice
  const depositAmt = 20_000_000n; // 0.02 SOL
  const tree0 = await fetchTreeState(RPC_URL, 0, PROGRAM_ID, { commitment: 'confirmed' });
  if (!tree0) throw new Error('TreeState not found after InitPool');
  const roll0 = computePageRollovers({
    tree: tree0.header,
    numBundles: 1,
    numSiblings: 0,
    numMemos: 1,
    numKems: 1,
    numNfs: 0,
  });
  const open0 = await buildFundedAutoOpenPages(tree0.header, {
    numBundles: 1,
    numSiblings: 0,
    numMemos: 1,
    numKems: 1,
    numNfs: 0,
  });
  const encDep = encryptNoteMemo(alice.fullAddress, depositAmt, WSOL_BYTES);
  const userPre = frToBeBytes(
    computeDepositUserPre(
      frFromBeBytesStrict(encDep.stealthOwner),
      frFromBeBytesStrict(encDep.blinding),
    ),
  );
  const vaultAuth = deriveVaultAuthPdaSync(0, PROGRAM_ID).address;
  const vaultWsolAta = deriveAssociatedTokenAddressSync(
    vaultAuth,
    WSOL_MINT,
    CLASSIC_TOKEN_PROGRAM_ID,
  ).address;
  const depIx = buildDepositInstruction({
    programId: PROGRAM_ID,
    depositor: payerPubkey,
    poolId: 0,
    mint: WSOL_MINT,
    sourceAccount: payerPubkey,
    vaultAta: vaultWsolAta,
    tokenProgram: CLASSIC_TOKEN_PROGRAM_ID,
    amount: depositAmt,
    userPre,
    memo106: encDep.memoEntry,
    kemCt: encDep.kemCt,
    nativeSol: true,
    bundleSeq: roll0.bundleSeq,
    subrootSeq: roll0.subrootSeq,
    memoSeq: roll0.memoSeq,
    kemSeq: roll0.kemSeq,
    nextBundleSeq: roll0.nextBundleSeq,
    nextMemoSeq: roll0.nextMemoSeq,
    nextKemSeq: roll0.nextKemSeq,
  });
  const depositTx = await sendV1Tx(
    [...open0, depIx],
    recommendedDepositCuLimit({ openPageCount: open0.length }) + 40_000,
    'Deposit Native SOL + X-Wing (0x12)',
  );

  // 3. Sync Alice store via ordinary RPC & prove private Transact (0x14): 0.012 SOL to Bob (X-Wing) + 0.008 SOL change to Alice
  const aliceStore = new CompactWalletStore(0);
  await syncUntilCaughtUp(aliceStore, aliceFvk);
  const aliceNote = aliceStore.unspentNotes(WSOL_BYTES).at(-1);
  if (!aliceNote) throw new Error('Alice did not discover deposited X-Wing note');

  const tree1 = await fetchTreeState(RPC_URL, 0, PROGRAM_ID, { commitment: 'confirmed' });
  const roots1 = await fetchGlobalRootHistory(RPC_URL, 0, PROGRAM_ID, { commitment: 'confirmed' });
  const { snapshot: snap1, paths: paths1 } = aliceStore.buildWitnessesFromTreeAndRoots(
    [aliceNote],
    tree1.raw,
    roots1,
  );
  const wsolAsset = deriveAssetId(WSOL_BYTES);
  const sendAmt = 12_000_000n;
  const changeAmt = aliceNote.amount - sendAmt;
  const outBob = encryptNoteMemo(bob.fullAddress, sendAmt, WSOL_BYTES);
  const outAlice = encryptSelfNoteMemo(aliceFvk, changeAmt, WSOL_BYTES);
  const memos2 = new Uint8Array(2 * MEMO_ENTRY_WIRE_LEN);
  memos2.set(outBob.memoEntry, 0);
  memos2.set(outAlice.memoEntry, MEMO_ENTRY_WIRE_LEN);
  const ctxPriv = computeTransactCtxHash({
    programId: PROGRAM_ID,
    poolId: 0,
    vkId: VK_ID_DEFAULT,
    outputMask: 0b011,
    kemMask: 0b001,
    assetMode: ASSET_MODE_PRIVATE,
    memosBytes: memos2,
  });

  const prover = await AudrenWasmProver.init();
  try {
    const proof1 = prover.prove({
      peaks: snap1.peaks.map(frFromBeBytesStrict),
      txAssetId: wsolAsset,
      publicAssetId: 0n,
      publicAmountOut: 0n,
      relayerFeeAmount: 0n,
      ctxHash: ctxPriv,
      omitNf1: true,
      inputs: [
        toInputWitness(alice.spendSk, wsolAsset, aliceNote, paths1[0]),
        dummyInputWitness(alice.spendSk, wsolAsset, 0x1111n),
      ],
      outputs: [
        {
          isActive: true,
          stealthOwner: frFromBeBytesStrict(outBob.stealthOwner),
          assetId: wsolAsset,
          amount: sendAmt,
          blinding: frFromBeBytesStrict(outBob.blinding),
        },
        {
          isActive: true,
          stealthOwner: frFromBeBytesStrict(outAlice.stealthOwner),
          assetId: wsolAsset,
          amount: changeAmt,
          blinding: frFromBeBytesStrict(outAlice.blinding),
        },
        dummyOutputWitness(wsolAsset),
      ],
    });
    const roll1 = computePageRollovers({
      tree: tree1.header,
      numBundles: 1,
      numSiblings: 1,
      numMemos: 2,
      numKems: 1,
      numNfs: 1,
    });
    const open1 = await buildFundedAutoOpenPages(tree1.header, {
      numBundles: 1,
      numSiblings: 1,
      numMemos: 2,
      numKems: 1,
      numNfs: 1,
    });
    const txPrivIx = buildTransactInstruction({
      programId: PROGRAM_ID,
      payer: payerPubkey,
      poolId: 0,
      vkId: VK_ID_DEFAULT,
      outputMask: 0b011,
      kemMask: 0b001,
      rootRingKind: snap1.ringKind,
      rootRingIdx: snap1.ringIdx,
      proof192: proof1.proof192,
      nf0: proof1.nf0,
      nf1: proof1.nf1,
      cm0: proof1.cm0,
      cm1: proof1.cm1,
      cm2: proof1.cm2,
      bInner: proof1.bInner,
      memos: [outBob.memoEntry, outAlice.memoEntry],
      kemCts: [outBob.kemCt],
      bundleSeq: roll1.bundleSeq,
      siblingSeq: roll1.siblingSeq,
      subrootSeq: roll1.subrootSeq,
      memoSeq: roll1.memoSeq,
      nfPageSeq: roll1.nfSeq,
      kemSeq: roll1.kemSeq,
      nextBundleSeq: roll1.nextBundleSeq,
      nextSiblingSeq: roll1.nextSiblingSeq,
      nextMemoSeq: roll1.nextMemoSeq,
      nextKemSeq: roll1.nextKemSeq,
      nextNfSeq: roll1.nextNfSeq,
    });
    const privateTransferTx = await sendV1Tx(
      [...open1, txPrivIx],
      recommendedTransactCuLimit({ assetMode: ASSET_MODE_PRIVATE, outputMask: 0b011, openPageCount: open1.length }) + 40_000,
      'Transact Private Transfer (0x14)',
    );

    // 4. Bob & Alice full-exit WSOL unwrap back to payer: record ONLY this run's exact transfer outputs
    // (`proof1.cm0` for Bob, `proof1.cm1` for Alice) in `withdrawalReceipts` so retries after an interrupted
    // run never inflate the receipt total above `depositAmt`; sweep any leftover prior-run dust separately.
    const withdrawalReceipts = [];
    const sweptPriorReceipts = [];
    for (const [label, keys, fvk, store, expectedCm] of [
      ['Bob X-Wing Full Exit', bob, bobFvk, new CompactWalletStore(0), proof1.cm0],
      ['Alice Change Full Exit', alice, aliceFvk, aliceStore, proof1.cm1],
    ]) {
      await syncUntilCaughtUp(store, fvk);
      const notes = store.unspentNotes(WSOL_BYTES);
      const runNote = notes.find((n) => bytesEqual(n.commitment, expectedCm));
      if (!runNote) throw new Error(`${label}: expected run output note not found after PrivateTransfer`);
      const orderedNotes = [runNote, ...notes.filter((n) => n !== runNote)];
      for (const note of orderedNotes) {
        const isCurrentRunNote = note === runNote;
        const tr = await fetchTreeState(RPC_URL, 0, PROGRAM_ID, { commitment: 'confirmed' });
        const rt = await fetchGlobalRootHistory(RPC_URL, 0, PROGRAM_ID, { commitment: 'confirmed' });
        const { snapshot, paths } = store.buildWitnessesFromTreeAndRoots([note], tr.raw, rt);
        const ctxOut = computeTransactCtxHash({
          programId: PROGRAM_ID,
          poolId: 0,
          vkId: VK_ID_DEFAULT,
          outputMask: 0,
          kemMask: 0,
          assetMode: ASSET_MODE_PUBLIC,
          unwrapWsol: true,
          recipientKey: payerPubkey,
          relayerFeeKey: new Uint8Array(32),
          publicAssetId: frToBeBytes(wsolAsset),
          publicAmountOut: note.amount,
          relayerFeeAmount: 0n,
          memosBytes: new Uint8Array(0),
        });
        const proof = prover.prove({
          peaks: snapshot.peaks.map(frFromBeBytesStrict),
          txAssetId: wsolAsset,
          publicAssetId: wsolAsset,
          publicAmountOut: note.amount,
          relayerFeeAmount: 0n,
          ctxHash: ctxOut,
          omitNf1: true,
          inputs: [
            toInputWitness(keys.spendSk, wsolAsset, note, paths[0]),
            dummyInputWitness(keys.spendSk, wsolAsset, 0x2222n),
          ],
          outputs: [
            dummyOutputWitness(wsolAsset),
            dummyOutputWitness(wsolAsset),
            dummyOutputWitness(wsolAsset),
          ],
        });
        const roll = computePageRollovers({
          tree: tr.header,
          numBundles: 0,
          numSiblings: 0,
          numMemos: 0,
          numKems: 0,
          numNfs: 1,
        });
        const openWd = await buildFundedAutoOpenPages(tr.header, {
          numBundles: 0,
          numSiblings: 0,
          numMemos: 0,
          numKems: 0,
          numNfs: 1,
        });
        const wdIx = buildTransactInstruction({
          programId: PROGRAM_ID,
          payer: payerPubkey,
          poolId: 0,
          vkId: VK_ID_DEFAULT,
          outputMask: 0,
          kemMask: 0,
          rootRingKind: snapshot.ringKind,
          rootRingIdx: snapshot.ringIdx,
          proof192: proof.proof192,
          nf0: proof.nf0,
          nf1: proof.nf1,
          cm0: proof.cm0,
          cm1: proof.cm1,
          cm2: proof.cm2,
          bInner: proof.bInner,
          publicAmountOut: note.amount,
          relayerFeeAmount: 0n,
          memos: [],
          kemCts: [],
          bundleSeq: roll.bundleSeq,
          siblingSeq: roll.siblingSeq,
          subrootSeq: roll.subrootSeq,
          memoSeq: roll.memoSeq,
          nfPageSeq: roll.nfSeq,
          nextNfSeq: roll.nextNfSeq,
          publicOutflow: {
            mint: WSOL_MINT,
            vaultAta: vaultWsolAta,
            tokenProgram: CLASSIC_TOKEN_PROGRAM_ID,
            recipient: payerPubkey,
            unwrapWsol: true,
          },
        });
        const wdTx = await sendV1Tx(
          [...openWd, wdIx],
          recommendedTransactCuLimit({
            assetMode: ASSET_MODE_PUBLIC,
            outputMask: 0,
            openPageCount: openWd.length,
          }) + 40_000,
          `${isCurrentRunNote ? label : `${label} (Prior Dust Sweep)`} (0x14 WSOL Unwrap)`,
        );
        const nf0Pda = deriveNullifierPdaSync(0, proof.nf0, PROGRAM_ID).address;
        // OpenPage (0x11) canonical account layout: [0]=payer, [1]=pool, [2]=tree, [3]=rent_vault, [4]=page, [5]=system.
        const openPagePdas = openWd.map((ix) => ix.accounts[4]?.pubkey).filter((p) => typeof p === 'string');
        const verifiedWd = await verifyFinalizedWithdrawalReceipt(
          wdTx.signature,
          vaultWsolAta,
          payerPubkey,
          note.amount,
          nf0Pda,
          openPagePdas,
          label,
        );
        const entry = {
          label,
          signature: wdTx.signature,
          slot: verifiedWd.slot || wdTx.slot,
          recipient: payerPubkey,
          nf0Pda,
          openPagePdas,
          amountLamports: note.amount.toString(),
          vaultDeltaLamports: verifiedWd.vaultDeltaLamports,
          authorizedRentPaidLamports: verifiedWd.authorizedRentPaidLamports,
          recipientNetBeforeRentLamports: verifiedWd.recipientNetBeforeRentLamports,
          exactRecipientCreditLamports: verifiedWd.exactRecipientCreditLamports,
        };
        if (isCurrentRunNote) {
          withdrawalReceipts.push(entry);
        } else {
          sweptPriorReceipts.push(entry);
        }
      }
    }
    if (withdrawalReceipts.length !== 2) {
      throw new Error(`Expected exactly 2 finalized withdrawal receipts (Bob + Alice), got ${withdrawalReceipts.length}`);
    }

    // 5. ArchiveRoot (0x19) permanent 128 B RootCheckpoint on the active slot_ring tip after withdrawals
    // (full outputMask=0 exits spend nullifiers without appending commitments, so cp.rootSlot reflects
    // the privateTransfer commitment slot while cp.archivedSlot >= maxWithdrawSlot).
    const rtFinal = await fetchGlobalRootHistory(RPC_URL, 0, PROGRAM_ID, { commitment: 'finalized' });
    const slotIdx = rtFinal.slotCursor;
    const slotEntry = rtFinal.slotRing[slotIdx];
    const checkpointPda = deriveRootCheckpointPdaSync(
      0,
      rtFinal.vkId,
      slotEntry.aGlobal,
      rtFinal.latestSha256Root,
      PROGRAM_ID,
    ).address;
    const archIx = buildArchiveRootInstruction({
      programId: PROGRAM_ID,
      payer: payerPubkey,
      poolId: 0,
      vkId: rtFinal.vkId,
      ringKind: ROOT_RING_SLOT,
      ringIdx: slotIdx,
      expectedAGlobal: slotEntry.aGlobal,
      expectedSha256Root: rtFinal.latestSha256Root,
    });
    const archiveTx = await sendV1Tx([archIx], CU_LIMIT_ARCHIVE_ROOT + 20_000, 'ArchiveRoot (0x19)');

    let commitSha = null;
    try {
      commitSha = execFileSync('git', ['rev-parse', 'HEAD'], { cwd: ROOT, encoding: 'utf8' }).trim();
    } catch {
      commitSha = null;
    }
    let sourceSha256 = null;
    try {
      const stampJson = JSON.parse(
        execFileSync(
          'python3',
          [path.join(ROOT, 'scripts', 'build-sbf.py'), '--manifest-path', path.join(ROOT, 'program', 'Cargo.toml'), '--check', path.join(ROOT, 'target', 'deploy', 'audren.so')],
          { cwd: ROOT, encoding: 'utf8' },
        ),
      );
      if (typeof stampJson?.source_sha256 === 'string' && /^[0-9a-f]{64}$/.test(stampJson.source_sha256)) {
        sourceSha256 = stampJson.source_sha256;
      }
    } catch {
      sourceSha256 = null;
    }
    if (!sourceSha256) {
      // Compute canonical source_sha256 directly over Cargo.toml + program/ + crates/audren-core/
      sourceSha256 = execFileSync(
        'python3',
        [
          '-c',
          'import hashlib, pathlib, sys; root=pathlib.Path(sys.argv[1]).resolve(); files=[]; ' +
            'files.append(root/"Cargo.toml") if (root/"Cargo.toml").is_file() else None; ' +
            '[files.append(b/n) for b in (root/"program", root/"crates"/"audren-core") for n in ("Cargo.toml","Cargo.lock","build.rs") if (b/n).is_file()]; ' +
            '[files.append(p) for b in (root/"program", root/"crates"/"audren-core") if (b/"src").is_dir() for p in sorted((b/"src").rglob("*.rs")) if p.is_file()]; ' +
            'h=hashlib.sha256(); [h.update(p.relative_to(root).as_posix().encode()+b"\\x00"+p.read_bytes()+b"\\x00") for p in sorted(set(files))]; print(h.hexdigest())',
          ROOT,
        ],
        { cwd: ROOT, encoding: 'utf8' },
      ).trim();
    }
    const receipt = {
      version: 1,
      cluster: CLUSTER,
      commitSha,
      sourceSha256,
      genesisHash: CLUSTER === 'mainnet' ? MAINNET_GENESIS_HASH : DEVNET_GENESIS_HASH,
      programId: PROGRAM_ID,
      programDataLastDeployedSlot: programDataLastDeployedSlot.toString(),
      payer: payerPubkey,
      deposit: {
        signature: depositTx.signature,
        slot: depositTx.slot,
        amountLamports: depositAmt.toString(),
      },
      privateTransfer: {
        signature: privateTransferTx.signature,
        slot: privateTransferTx.slot,
        sendAmountLamports: sendAmt.toString(),
        changeAmountLamports: changeAmt.toString(),
      },
      withdrawals: withdrawalReceipts,
      ...(sweptPriorReceipts.length > 0 ? { sweptPriorWithdrawals: sweptPriorReceipts } : {}),
      archiveRoot: {
        signature: archiveTx.signature,
        slot: archiveTx.slot,
        checkpointPda,
        rootSlot: slotEntry.slot.toString(),
        vkId: rtFinal.vkId,
        ringKind: ROOT_RING_SLOT,
      },
    };
    const receiptJson = `${JSON.stringify(receipt, null, 2)}\n`;
    mkdirSync(path.dirname(RECEIPT_OUT_PATH), { recursive: true });
    writeFileSync(RECEIPT_OUT_PATH, receiptJson, { mode: 0o600 });
    if (CLUSTER === 'devnet') {
      const devnetSmokePath = path.join(ROOT, 'target', 'deploy', 'devnet-e2e-receipt.json');
      mkdirSync(path.dirname(devnetSmokePath), { recursive: true });
      if (path.resolve(RECEIPT_OUT_PATH) !== path.resolve(devnetSmokePath)) {
        writeFileSync(devnetSmokePath, receiptJson, { mode: 0o600 });
      }
    }
    console.log(`[${CLUSTER}] Wrote finalized smoke receipt to ${RECEIPT_OUT_PATH}`);
    console.log(`[${CLUSTER}] ALL Audren live cluster E2E steps PASSED 100%!`);
  } finally {
    prover.dispose();
  }
}

main().catch((err) => {
  const msg = (err instanceof Error ? err.message : String(err)).replace(/https?:\/\/\S+/gi, '[redacted-url]');
  console.error(`Error: ${msg}`);
  process.exit(1);
});
