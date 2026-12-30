/**
 * `@audren-xyz/sdk/prover` — Standalone zero-knowledge `SmallWood+GKR` WASM prover,
 * Verifier, Mode-3 Proof Permissions Prover/Verifier, and Isolated Sandbox (`0 B` proving key!).
 *
 * `fromBytes` and `fromUrl` check the exact byte length (`654,245 B`) and SHA-256 of `audren_prover.wasm` before
 * instantiating. `fromModule` takes an already compiled module, which cannot be hashed: pass only one you trust.
 * Matches `crates/audren-prover/src/wasm.rs` byte-for-byte.
 */

import { sha256 } from "@noble/hashes/sha2.js";
import {
  CANONICAL_WASM_BYTES,
  CANONICAL_WASM_SHA256,
  FOREST_SUBTREES,
  MERKLE_DEPTH_4ARY,
  SUITE_1IN_UNION,
  type ProofSuiteId,
} from "./constants.js";
import { fetchBounded } from "./http.js";
import { bytesToHex, concatBytes, isByteArray, pubkeyBytes, u16le, u32le, u64le } from "./pda.js";
import {
  ZERO_NOTE_DIGEST,
  assetIdToBytes,
  digestToBytes,
  type AssetIdKb,
  type DigestKb,
} from "./poseidon2.js";
import type { AudrenInputWitness } from "./trees.js";

const FOREST_SNAPSHOT_WIRE_LEN = FOREST_SUBTREES * 36; // 9,216 B
const INPUT_WITNESS_WIRE_LEN = 32 + 32 + 32 + 8 + 8 + 2 + 4 + 4 + MERKLE_DEPTH_4ARY * 3 * 32; // 1,178 B
const KOALABEAR_P = 0x7f00_0001; // 2^31 - 2^24 + 1

function assertKoalaBearLimb(v: number, name: string): number {
  if (!Number.isInteger(v) || v < 0 || v >= KOALABEAR_P) {
    throw new RangeError(`${name} out of canonical KoalaBear range [0, ${KOALABEAR_P}): ${v}`);
  }
  return v;
}

function writeDigestLe(dv: DataView, offset: number, d: DigestKb): number {
  for (let i = 0; i < 8; i++) {
    dv.setUint32(offset + i * 4, assertKoalaBearLimb(d[i], `digest[${i}]`), true);
  }
  return offset + 32;
}

function writeAssetIdLe(dv: DataView, offset: number, a: AssetIdKb): number {
  dv.setUint32(offset, assertKoalaBearLimb(a[0], "assetId[0]"), true);
  dv.setUint32(offset + 4, assertKoalaBearLimb(a[1], "assetId[1]"), true);
  return offset + 8;
}

function writeForestSnapshotInto(
  dv: DataView,
  offset: number,
  forestRoots: readonly DigestKb[],
  forestBasePos: Uint32Array,
): number {
  if (forestRoots.length !== FOREST_SUBTREES || forestBasePos.length !== FOREST_SUBTREES) {
    throw new RangeError(`Expected ${FOREST_SUBTREES} forest roots and base_pos entries`);
  }
  let p = offset;
  for (let i = 0; i < FOREST_SUBTREES; i++) {
    p = writeDigestLe(dv, p, forestRoots[i]);
  }
  for (let i = 0; i < FOREST_SUBTREES; i++) {
    dv.setUint32(p, forestBasePos[i] >>> 0, true);
    p += 4;
  }
  return p;
}

function serializeForestSnapshot(
  forestRoots: readonly DigestKb[],
  forestBasePos: Uint32Array,
): Uint8Array {
  const out = new Uint8Array(FOREST_SNAPSHOT_WIRE_LEN);
  writeForestSnapshotInto(new DataView(out.buffer), 0, forestRoots, forestBasePos);
  return out;
}

const MAX_U64 = 0xffff_ffff_ffff_ffffn;

function assertU64(v: bigint, name: string): bigint {
  if (typeof v !== "bigint" || v < 0n || v > MAX_U64) {
    throw new RangeError(`${name} out of u64 range: ${String(v)}`);
  }
  return v;
}

function assertU32(v: number, name: string): number {
  if (!Number.isInteger(v) || v < 0 || v > 0xffff_ffff) {
    throw new RangeError(`${name} out of u32 range: ${v}`);
  }
  return v;
}

function assertU16(v: number, name: string): number {
  if (!Number.isInteger(v) || v < 0 || v > 0xffff) {
    throw new RangeError(`${name} out of u16 range: ${v}`);
  }
  return v;
}

function assertU8(v: number, name: string): number {
  if (!Number.isInteger(v) || v < 0 || v > 0xff) {
    throw new RangeError(`${name} out of u8 range: ${v}`);
  }
  return v;
}

function writeInputWitnessInto(out: Uint8Array, dv: DataView, offset: number, w: AudrenInputWitness): number {
  let p = offset;
  p = writeDigestLe(dv, p, w.spendSk);
  p = writeDigestLe(dv, p, w.nk);
  p = writeDigestLe(dv, p, w.rho);
  dv.setBigUint64(p, assertU64(w.amount, "in.amount"), true); p += 8;
  p = writeAssetIdLe(dv, p, w.assetId);
  out[p++] = assertU8(w.slot, "in.slot");
  out[p++] = assertU8(w.height, "in.height");
  dv.setUint32(p, assertU32(w.basePos, "in.basePos"), true); p += 4;
  dv.setUint32(p, assertU32(w.localPath, "in.localPath"), true); p += 4;
  for (let lvl = 0; lvl < MERKLE_DEPTH_4ARY; lvl++) {
    const row = w.siblings[lvl];
    for (let s = 0; s < 3; s++) {
      const sib = row?.[s];
      if (sib) {
        p = writeDigestLe(dv, p, sib);
      } else {
        out.fill(0, p, p + 32);
        p += 32;
      }
    }
  }
  return p;
}

/** Validates that a prover seed is 32 bytes and not all-zero. */
export function assertValidProverSeed(seed: Uint8Array): void {
  if (seed.length !== WASM_SEED_LEN) {
    throw new RangeError("prover seed must be exactly 32 bytes");
  }
  let acc = 0;
  for (let i = 0; i < WASM_SEED_LEN; i++) acc |= seed[i];
  if (acc === 0) {
    throw new Error("prover seed must not be all-zero");
  }
}

export interface WasmSpendRequest {
  suiteId?: ProofSuiteId;
  forestRoots: readonly DigestKb[];
  forestBasePos: Uint32Array;
  domainCtx: Uint8Array;
  in1: AudrenInputWitness;
  in2?: AudrenInputWitness;
  /** The change note. With `hasChg`, its owner, `rho` and amount are all needed. */
  chgOwnerPk?: DigestKb;
  chgRho?: DigestKb;
  chgAmount?: bigint;
  hasChg?: boolean;
  /** The recipient's note. With `hasBob`, its owner, `rho` and amount are all needed. */
  bobOwnerPk?: DigestKb;
  bobRho?: DigestKb;
  bobAmount?: bigint;
  hasBob?: boolean;
  pubTotal?: bigint;
  pubAsset?: AssetIdKb;
  targetAuthCap?: number;
  seed?: Uint8Array;
}

export interface WasmSpendResult {
  proofBytes: Uint8Array;
  nf1: Uint8Array; // 32 B
  nf2: Uint8Array; // 32 B
  cmChg: Uint8Array; // 32 B
  cmBob: Uint8Array; // 32 B
  proveMs: number;
}

export interface WasmVerifySpendRequest {
  suiteId: ProofSuiteId;
  forestRoots: readonly DigestKb[];
  forestBasePos: Uint32Array;
  domainCtx: Uint8Array;
  nf1: Uint8Array;
  nf2?: Uint8Array;
  cmChg?: Uint8Array;
  hasChg: boolean;
  cmBob?: Uint8Array;
  hasBob: boolean;
  pubTotal: bigint;
  pubAsset: AssetIdKb;
  proofBytes: Uint8Array;
}

export interface WasmMode3ProveRequest {
  suiteId: ProofSuiteId;
  programId: string | Uint8Array;
  epoch: number;
  forestRoots: readonly DigestKb[];
  forestBasePos: Uint32Array;
  in1: AudrenInputWitness;
  in2?: AudrenInputWitness;
  minThreshold: bigint;
  expiresAtSlot: bigint;
  verifierId: Uint8Array; // 32 B
  scopeId: number;
  verifierChallenge: Uint8Array; // 32 B
  seed?: Uint8Array;
}

export interface WasmMode3ProveResult {
  proofBytes: Uint8Array;
  nf1: Uint8Array; // 32 B
  nf2: Uint8Array; // 32 B
  remCm: Uint8Array; // 32 B
  proveMs: number;
}

export interface WasmMode3VerifyRequest {
  suiteId: ProofSuiteId;
  programId: string | Uint8Array;
  epoch: number;
  forestRoots: readonly DigestKb[];
  forestBasePos: Uint32Array;
  nf1: Uint8Array;
  nf2?: Uint8Array;
  remCm: Uint8Array;
  minThreshold: bigint;
  assetId: AssetIdKb;
  expiresAtSlot: bigint;
  currentSlot: bigint;
  verifierId: Uint8Array;
  scopeId: number;
  verifierChallenge: Uint8Array;
  proofBytes: Uint8Array;
}

/**
 * A new note needs its owner, its `rho` and its amount. The wire carries zeros for a field that is missing, and a note made
 * with zeros in place of `rho` or the owner is one that nobody can find or spend.
 */
function checkOutput(
  req: WasmSpendRequest,
  has: "hasChg" | "hasBob",
  owner: "chgOwnerPk" | "bobOwnerPk",
  rho: "chgRho" | "bobRho",
  amount: "chgAmount" | "bobAmount",
): void {
  if (!req[has]) {
    if (req[amount]) throw new RangeError(`${amount} is given, but ${has} is not set, so no note would hold it. Set ${has}, or leave out ${amount}.`);
    return;
  }
  for (const field of [owner, rho, amount]) {
    if (req[field] === undefined) throw new RangeError(`${field} is missing. With ${has} the proof makes a note, which needs ${owner}, ${rho} and ${amount}.`);
  }
}

/**
 * Serializes a spend witness directly into one owned buffer with zero intermediate secret buffers.
 * On any serialization error the allocated buffer is wiped before rethrowing; caller inputs are never mutated.
 */
export function serializeSpendWitnessWire(req: WasmSpendRequest): Uint8Array {
  checkOutput(req, "hasChg", "chgOwnerPk", "chgRho", "chgAmount");
  checkOutput(req, "hasBob", "bobOwnerPk", "bobRho", "bobAmount");
  const ctxLen = req.domainCtx.length;
  const totalLen =
    FOREST_SNAPSHOT_WIRE_LEN +
    2 +
    ctxLen +
    INPUT_WITNESS_WIRE_LEN +
    1 +
    (req.in2 ? INPUT_WITNESS_WIRE_LEN : 0) +
    32 + 32 + 8 + 1 +
    32 + 32 + 8 + 1 +
    8 + 8 + 2;
  const out = new Uint8Array(totalLen);
  const dv = new DataView(out.buffer);
  try {
    let p = writeForestSnapshotInto(dv, 0, req.forestRoots, req.forestBasePos);
    dv.setUint16(p, assertU16(ctxLen, "domainCtx.length"), true); p += 2;
    out.set(req.domainCtx, p); p += ctxLen;
    p = writeInputWitnessInto(out, dv, p, req.in1);
    out[p++] = req.in2 ? 1 : 0;
    if (req.in2) p = writeInputWitnessInto(out, dv, p, req.in2);
    if (req.chgOwnerPk) p = writeDigestLe(dv, p, req.chgOwnerPk); else p += 32;
    if (req.chgRho) p = writeDigestLe(dv, p, req.chgRho); else p += 32;
    dv.setBigUint64(p, assertU64(req.chgAmount ?? 0n, "chgAmount"), true); p += 8;
    out[p++] = req.hasChg ? 1 : 0;
    if (req.bobOwnerPk) p = writeDigestLe(dv, p, req.bobOwnerPk); else p += 32;
    if (req.bobRho) p = writeDigestLe(dv, p, req.bobRho); else p += 32;
    dv.setBigUint64(p, assertU64(req.bobAmount ?? 0n, "bobAmount"), true); p += 8;
    out[p++] = req.hasBob ? 1 : 0;
    dv.setBigUint64(p, assertU64(req.pubTotal ?? 0n, "pubTotal"), true); p += 8;
    p = writeAssetIdLe(dv, p, req.pubAsset ?? [0, 0]);
    dv.setUint16(p, assertU16(req.targetAuthCap ?? 0, "targetAuthCap"), true);
    return out;
  } catch (err) {
    out.fill(0);
    throw err;
  }
}

/**
 * The verifier splits the wire at fixed offsets, so a field that is not exactly 32 real bytes would shift its
 * neighbours: the proof would then be checked against other values than the ones the caller passed.
 */
function wireBytes32(value: Uint8Array, name: string): Uint8Array {
  if (!isByteArray(value, 32)) throw new RangeError(`${name} must be a Uint8Array of 32 bytes`);
  return value;
}

export function serializeSpendPublicWire(req: Omit<WasmVerifySpendRequest, "suiteId" | "proofBytes">): Uint8Array {
  const z32 = new Uint8Array(32);
  const zeroNote = digestToBytes(ZERO_NOTE_DIGEST);
  if (!isByteArray(req.domainCtx, req.domainCtx.length)) throw new RangeError("domainCtx must be a Uint8Array");
  return concatBytes(
    serializeForestSnapshot(req.forestRoots, req.forestBasePos),
    u16le(assertU16(req.domainCtx.length, "domainCtx.length")),
    req.domainCtx,
    wireBytes32(req.nf1, "nf1"),
    wireBytes32(req.nf2 ?? z32, "nf2"),
    wireBytes32(req.cmChg ?? zeroNote, "cmChg"),
    new Uint8Array([req.hasChg ? 1 : 0]),
    wireBytes32(req.cmBob ?? zeroNote, "cmBob"),
    new Uint8Array([req.hasBob ? 1 : 0]),
    u64le(assertU64(req.pubTotal, "pubTotal")),
    assetIdToBytes(req.pubAsset),
  );
}

/**
 * Serializes a Mode-3 proof request directly into one owned buffer with zero intermediate secret buffers.
 * On any serialization error the allocated buffer is wiped before rethrowing; caller inputs are never mutated.
 */
export function serializeMode3ProveWire(req: WasmMode3ProveRequest): Uint8Array {
  const pid = pubkeyBytes(req.programId);
  if (req.verifierId.length !== 32) throw new RangeError("verifierId must be 32 bytes");
  if (req.verifierChallenge.length !== 32) throw new RangeError("verifierChallenge must be 32 bytes");
  const totalLen =
    32 +
    4 +
    FOREST_SNAPSHOT_WIRE_LEN +
    INPUT_WITNESS_WIRE_LEN +
    1 +
    (req.in2 ? INPUT_WITNESS_WIRE_LEN : 0) +
    8 + 8 + 32 + 4 + 32;
  const out = new Uint8Array(totalLen);
  const dv = new DataView(out.buffer);
  try {
    let p = 0;
    out.set(pid, p); p += 32;
    dv.setUint32(p, assertU32(req.epoch, "epoch"), true); p += 4;
    p = writeForestSnapshotInto(dv, p, req.forestRoots, req.forestBasePos);
    p = writeInputWitnessInto(out, dv, p, req.in1);
    out[p++] = req.in2 ? 1 : 0;
    if (req.in2) p = writeInputWitnessInto(out, dv, p, req.in2);
    dv.setBigUint64(p, assertU64(req.minThreshold, "minThreshold"), true); p += 8;
    dv.setBigUint64(p, assertU64(req.expiresAtSlot, "expiresAtSlot"), true); p += 8;
    out.set(req.verifierId, p); p += 32;
    dv.setUint32(p, assertU32(req.scopeId, "scopeId"), true); p += 4;
    out.set(req.verifierChallenge, p);
    return out;
  } catch (err) {
    out.fill(0);
    throw err;
  }
}

export function serializeMode3VerifyWire(req: Omit<WasmMode3VerifyRequest, "suiteId" | "proofBytes">): Uint8Array {
  return concatBytes(
    pubkeyBytes(req.programId),
    u32le(assertU32(req.epoch, "epoch")),
    serializeForestSnapshot(req.forestRoots, req.forestBasePos),
    wireBytes32(req.nf1, "nf1"),
    wireBytes32(req.nf2 ?? new Uint8Array(32), "nf2"),
    wireBytes32(req.remCm, "remCm"),
    u64le(assertU64(req.minThreshold, "minThreshold")),
    assetIdToBytes(req.assetId),
    u64le(assertU64(req.expiresAtSlot, "expiresAtSlot")),
    u64le(assertU64(req.currentSlot, "currentSlot")),
    wireBytes32(req.verifierId, "verifierId"),
    u32le(assertU32(req.scopeId, "scopeId")),
    wireBytes32(req.verifierChallenge, "verifierChallenge"),
  );
}

interface AudrenWasmExports {
  memory: WebAssembly.Memory;
  seed_ptr(): number;
  witness_ptr(): number;
  proof_ptr(): number;
  pub_out_ptr(): number;
  prove_spend_wasm(suiteId: number, witnessLen: number): number;
  verify_spend_wasm(suiteId: number, pubLen: number, proofLen: number): number;
  prove_mode3_wasm(suiteId: number, reqLen: number): number;
  verify_mode3_wasm(suiteId: number, reqLen: number, proofLen: number): number;
  wasm_init(): number;
  wasm_clear_secrets(): number;
  wasm_prove_suite(
    suiteId: number, tightCap: number, hasBobFlag: number,
    r0: number, r1: number, r2: number, r3: number, r4: number, r5: number, r6: number, r7: number,
  ): number;
  wasm_verify_last(): number;
  wasm_mode3_permission(
    is2In: number,
    r0: number, r1: number, r2: number, r3: number, r4: number, r5: number, r6: number, r7: number,
  ): number;
  wasm_wallet_op(
    opId: number,
    r0: number, r1: number, r2: number, r3: number, r4: number, r5: number, r6: number, r7: number,
  ): number;
}

/** Sizes of the prover's fixed linear-memory buffers (`crates/audren-prover/src/wasm.rs`). */
const WASM_SEED_LEN = 32;
const WASM_MAX_WITNESS_LEN = 20 * 1024;
const WASM_MAX_PROOF_LEN = 32 * 1024;
const WASM_MAX_PUB_LEN = 12 * 1024;
/** Ceiling for a fetched prover binary when its exact size is not being enforced. */
const WASM_MAX_FETCH_BYTES = 8 * 1024 * 1024;

export class AudrenWasmProver {
  private readonly wasmModule: WebAssembly.Module | null;
  private ex: AudrenWasmExports;

  private constructor(ex: AudrenWasmExports, wasmModule: WebAssembly.Module | null) {
    this.ex = ex;
    this.wasmModule = wasmModule;
  }

  /** Reinstantiates fresh zeroed WASM exports from the retained verified module after a WASM trap. */
  private recreateAfterTrap(): void {
    if (!this.wasmModule) return;
    const fresh = new WebAssembly.Instance(this.wasmModule, {});
    this.ex = fresh.exports as unknown as AudrenWasmExports;
  }

  /** Reacquires `memory.buffer` (surviving any `memory.grow` detachment) and wipes written secret buffers. */
  private wipeWasmInputs(writtenWitLen: number): void {
    try {
      const mem = new Uint8Array(this.ex.memory.buffer);
      const sOff = this.ex.seed_ptr();
      if (sOff >= 0 && sOff + WASM_SEED_LEN <= mem.byteLength) {
        mem.fill(0, sOff, sOff + WASM_SEED_LEN);
      }
      if (writtenWitLen > 0) {
        const wOff = this.ex.witness_ptr();
        const clamped = Math.min(writtenWitLen, WASM_MAX_WITNESS_LEN);
        if (wOff >= 0 && wOff + clamped <= mem.byteLength) {
          mem.fill(0, wOff, wOff + clamped);
        }
      }
    } catch {
      /* ignore if trapped instance memory is unusable */
    }
  }

  /**
   * Copies caller bytes into one of the prover's fixed buffers. The length is checked HERE, before the
   * write: the WASM side can only validate lengths after the bytes are already in its memory.
   */
  private put(bytes: Uint8Array, ptr: number, capacity: number, what: string): void {
    if (bytes.length === 0 || bytes.length > capacity) {
      throw new RangeError(`${what} must be 1..=${capacity} bytes, got ${bytes.length}`);
    }
    new Uint8Array(this.ex.memory.buffer).set(bytes, ptr);
  }

  /**
   * For hosts that compile WASM themselves (a static `.wasm` import in a Cloudflare Worker). A compiled module no longer
   * gives its bytes, so nothing is checked here: it must come from your own build of this package. A replaced module could
   * accept false proofs and sees the spend key.
   */
  static async fromModule(wasmModule: WebAssembly.Module): Promise<AudrenWasmProver> {
    const instance = await WebAssembly.instantiate(wasmModule, {});
    return new AudrenWasmProver(instance.exports as unknown as AudrenWasmExports, wasmModule);
  }

  static async fromBytes(wasmBytes: Uint8Array, verifyIntegrity = true): Promise<AudrenWasmProver> {
    if (verifyIntegrity) {
      if (wasmBytes.byteLength !== CANONICAL_WASM_BYTES) {
        throw new Error(`audren_prover.wasm size mismatch: got ${wasmBytes.byteLength}, expected ${CANONICAL_WASM_BYTES}`);
      }
      const digest = bytesToHex(sha256(wasmBytes));
      if (digest !== CANONICAL_WASM_SHA256) {
        throw new Error(`audren_prover.wasm SHA-256 mismatch: got ${digest}, expected ${CANONICAL_WASM_SHA256}`);
      }
    }
    const copy = new Uint8Array(wasmBytes.byteLength);
    copy.set(wasmBytes);
    const wasmModule = await WebAssembly.compile(copy);
    return AudrenWasmProver.fromModule(wasmModule);
  }

  static async fromUrl(url: string, verifyIntegrity = true): Promise<AudrenWasmProver> {
    const resp = await fetchBounded(
      globalThis.fetch.bind(globalThis),
      url,
      { method: "GET" },
      {
        label: "audren_prover.wasm",
        timeoutMs: 60_000,
        maxBytes: verifyIntegrity ? CANONICAL_WASM_BYTES : WASM_MAX_FETCH_BYTES,
      },
    );
    if (!resp.ok) throw new Error(`Failed to fetch audren_prover.wasm: HTTP ${resp.status}`);
    return AudrenWasmProver.fromBytes(resp.bytes, verifyIntegrity);
  }

  proveSpend(req: WasmSpendRequest): WasmSpendResult {
    const suiteId = req.suiteId ?? SUITE_1IN_UNION;
    const seed = req.seed ? new Uint8Array(req.seed) : crypto.getRandomValues(new Uint8Array(WASM_SEED_LEN));
    let wire: Uint8Array | null = null;
    let writtenWitLen = 0;
    try {
      assertValidProverSeed(seed);
      wire = serializeSpendWitnessWire(req);
      this.put(seed, this.ex.seed_ptr(), WASM_SEED_LEN, "prover seed");
      this.put(wire, this.ex.witness_ptr(), WASM_MAX_WITNESS_LEN, "spend witness");
      writtenWitLen = wire.length;
      const t0 = performance.now();
      let proofLen: number;
      try {
        proofLen = this.ex.prove_spend_wasm(suiteId, wire.length);
      } catch (err) {
        if (err instanceof WebAssembly.RuntimeError) {
          this.wipeWasmInputs(writtenWitLen);
          this.recreateAfterTrap();
        }
        throw err;
      }
      const proveMs = performance.now() - t0;
      if (proofLen === 0) throw new Error(`SmallWood+GKR WASM prover returned 0 for suite=${suiteId}`);
      const post = new Uint8Array(this.ex.memory.buffer);
      const pOff = this.ex.proof_ptr();
      const pubOff = this.ex.pub_out_ptr();
      return {
        proofBytes: post.slice(pOff, pOff + proofLen),
        nf1: post.slice(pubOff, pubOff + 32),
        nf2: post.slice(pubOff + 32, pubOff + 64),
        cmChg: post.slice(pubOff + 64, pubOff + 96),
        cmBob: post.slice(pubOff + 96, pubOff + 128),
        proveMs,
      };
    } finally {
      seed.fill(0);
      if (wire) wire.fill(0);
      this.wipeWasmInputs(writtenWitLen);
    }
  }

  verifySpend(req: WasmVerifySpendRequest): boolean {
    const pubWire = serializeSpendPublicWire(req);
    if (req.proofBytes.length === 0 || req.proofBytes.length > WASM_MAX_PROOF_LEN) return false;
    this.put(pubWire, this.ex.pub_out_ptr(), WASM_MAX_PUB_LEN, "spend public inputs");
    this.put(req.proofBytes, this.ex.proof_ptr(), WASM_MAX_PROOF_LEN, "spend proof");
    try {
      return this.ex.verify_spend_wasm(req.suiteId, pubWire.length, req.proofBytes.length) === 1;
    } catch (err) {
      if (err instanceof WebAssembly.RuntimeError) this.recreateAfterTrap();
      throw err;
    }
  }

  proveMode3(req: WasmMode3ProveRequest): WasmMode3ProveResult {
    const seed = req.seed ? new Uint8Array(req.seed) : crypto.getRandomValues(new Uint8Array(WASM_SEED_LEN));
    let wire: Uint8Array | null = null;
    let writtenWitLen = 0;
    try {
      assertValidProverSeed(seed);
      wire = serializeMode3ProveWire(req);
      this.put(seed, this.ex.seed_ptr(), WASM_SEED_LEN, "prover seed");
      this.put(wire, this.ex.witness_ptr(), WASM_MAX_WITNESS_LEN, "Mode-3 request");
      writtenWitLen = wire.length;
      const t0 = performance.now();
      let proofLen: number;
      try {
        proofLen = this.ex.prove_mode3_wasm(req.suiteId, wire.length);
      } catch (err) {
        if (err instanceof WebAssembly.RuntimeError) {
          this.wipeWasmInputs(writtenWitLen);
          this.recreateAfterTrap();
        }
        throw err;
      }
      const proveMs = performance.now() - t0;
      if (proofLen === 0) throw new Error(`Mode-3 Proof Permission WASM prover failed for suite=${req.suiteId}`);
      const post = new Uint8Array(this.ex.memory.buffer);
      const pOff = this.ex.proof_ptr();
      const pubOff = this.ex.pub_out_ptr();
      return {
        proofBytes: post.slice(pOff, pOff + proofLen),
        nf1: post.slice(pubOff, pubOff + 32),
        nf2: post.slice(pubOff + 32, pubOff + 64),
        remCm: post.slice(pubOff + 64, pubOff + 96),
        proveMs,
      };
    } finally {
      seed.fill(0);
      if (wire) wire.fill(0);
      this.wipeWasmInputs(writtenWitLen);
    }
  }

  verifyMode3(req: WasmMode3VerifyRequest): boolean {
    const wire = serializeMode3VerifyWire(req);
    if (req.proofBytes.length === 0 || req.proofBytes.length > WASM_MAX_PROOF_LEN) return false;
    this.put(wire, this.ex.witness_ptr(), WASM_MAX_WITNESS_LEN, "Mode-3 request");
    this.put(req.proofBytes, this.ex.proof_ptr(), WASM_MAX_PROOF_LEN, "Mode-3 proof");
    try {
      return this.ex.verify_mode3_wasm(req.suiteId, wire.length, req.proofBytes.length) === 1;
    } catch (err) {
      if (err instanceof WebAssembly.RuntimeError) this.recreateAfterTrap();
      throw err;
    }
  }

  /** Run isolated self-contained sandbox suite (`0` live wallet state touched). */
  runSandboxSuite(suiteId: ProofSuiteId, hasBob = false): { proofLen: number; verified: boolean; proveMs: number } {
    try {
      this.ex.wasm_init();
      const r = new Uint32Array(8);
      crypto.getRandomValues(r);
      const t0 = performance.now();
      const proofLen = this.ex.wasm_prove_suite(suiteId, 0, hasBob ? 1 : 0, r[0], r[1], r[2], r[3], r[4], r[5], r[6], r[7]);
      const proveMs = performance.now() - t0;
      const verified = proofLen > 0 && this.ex.wasm_verify_last() === 1;
      return { proofLen, verified, proveMs };
    } catch (err) {
      if (err instanceof WebAssembly.RuntimeError) this.recreateAfterTrap();
      throw err;
    }
  }

  runSandboxWalletOp(opId: 1 | 2 | 3 | 4 | 5 | 6): boolean {
    try {
      this.ex.wasm_init();
      const r = new Uint32Array(8);
      crypto.getRandomValues(r);
      return this.ex.wasm_wallet_op(opId, r[0], r[1], r[2], r[3], r[4], r[5], r[6], r[7]) === 1;
    } catch (err) {
      if (err instanceof WebAssembly.RuntimeError) this.recreateAfterTrap();
      throw err;
    }
  }

  clearSecrets(): void {
    this.ex.wasm_clear_secrets();
  }
}
