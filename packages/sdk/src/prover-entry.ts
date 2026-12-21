/**
 * `@audren-xyz/sdk/prover` — Standalone 100% Perfect-ZK `SmallWood+GKR` WASM Prover,
 * Verifier, Mode-3 Proof Permissions Prover/Verifier, and Isolated Sandbox (`0 B` proving key!).
 *
 * Verifies exact byte length (`636,513 B`) and SHA-256 integrity of `audren_prover.wasm` before instantiating.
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
import { bytesToHex, concatBytes, pubkeyBytes } from "./pda.js";
import {
  ZERO_NOTE_DIGEST,
  assetIdToBytes,
  digestToBytes,
  zeroDigest,
  type AssetIdKb,
  type DigestKb,
} from "./poseidon2.js";
import type { AudrenInputWitness } from "./trees.js";

function u16le(v: number): Uint8Array {
  const b = new Uint8Array(2);
  new DataView(b.buffer).setUint16(0, v & 0xffff, true);
  return b;
}

function u32le(v: number): Uint8Array {
  const b = new Uint8Array(4);
  new DataView(b.buffer).setUint32(0, v >>> 0, true);
  return b;
}

function u64le(v: bigint): Uint8Array {
  const b = new Uint8Array(8);
  new DataView(b.buffer).setBigUint64(0, v, true);
  return b;
}

function serializeForestSnapshot(
  forestRoots: readonly DigestKb[],
  forestBasePos: Uint32Array,
): Uint8Array {
  if (forestRoots.length !== FOREST_SUBTREES || forestBasePos.length !== FOREST_SUBTREES) {
    throw new RangeError(`Expected ${FOREST_SUBTREES} forest roots and base_pos entries`);
  }
  const out = new Uint8Array(FOREST_SUBTREES * 36);
  for (let i = 0; i < FOREST_SUBTREES; i++) {
    out.set(digestToBytes(forestRoots[i]), i * 32);
  }
  const dv = new DataView(out.buffer, FOREST_SUBTREES * 32, FOREST_SUBTREES * 4);
  for (let i = 0; i < FOREST_SUBTREES; i++) {
    dv.setUint32(i * 4, forestBasePos[i] >>> 0, true);
  }
  return out;
}

function serializeInputWitness(w: AudrenInputWitness): Uint8Array {
  const out = new Uint8Array(32 + 32 + 32 + 8 + 8 + 2 + 4 + 4 + MERKLE_DEPTH_4ARY * 3 * 32); // 1,178 B
  const dv = new DataView(out.buffer);
  let p = 0;
  out.set(digestToBytes(w.spendSk), p); p += 32;
  out.set(digestToBytes(w.nk), p); p += 32;
  out.set(digestToBytes(w.rho), p); p += 32;
  dv.setBigUint64(p, w.amount, true); p += 8;
  out.set(assetIdToBytes(w.assetId), p); p += 8;
  out[p++] = w.slot & 0xff;
  out[p++] = w.height & 0xff;
  dv.setUint32(p, w.basePos >>> 0, true); p += 4;
  dv.setUint32(p, w.localPath >>> 0, true); p += 4;
  const zeroB = digestToBytes(zeroDigest());
  for (let lvl = 0; lvl < MERKLE_DEPTH_4ARY; lvl++) {
    const row = w.siblings[lvl];
    for (let s = 0; s < 3; s++) {
      out.set(row?.[s] ? digestToBytes(row[s]) : zeroB, p);
      p += 32;
    }
  }
  return out;
}

export interface WasmSpendRequest {
  suiteId?: ProofSuiteId;
  forestRoots: readonly DigestKb[];
  forestBasePos: Uint32Array;
  domainCtx: Uint8Array;
  in1: AudrenInputWitness;
  in2?: AudrenInputWitness;
  chgOwnerPk?: DigestKb;
  chgRho?: DigestKb;
  chgAmount?: bigint;
  hasChg?: boolean;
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

export function serializeSpendWitnessWire(req: WasmSpendRequest): Uint8Array {
  const z = digestToBytes(zeroDigest());
  const parts: Uint8Array[] = [
    serializeForestSnapshot(req.forestRoots, req.forestBasePos),
    u16le(req.domainCtx.length),
    req.domainCtx,
    serializeInputWitness(req.in1),
    new Uint8Array([req.in2 ? 1 : 0]),
  ];
  if (req.in2) parts.push(serializeInputWitness(req.in2));
  parts.push(
    req.chgOwnerPk ? digestToBytes(req.chgOwnerPk) : z,
    req.chgRho ? digestToBytes(req.chgRho) : z,
    u64le(req.chgAmount ?? 0n),
    new Uint8Array([req.hasChg ? 1 : 0]),
    req.bobOwnerPk ? digestToBytes(req.bobOwnerPk) : z,
    req.bobRho ? digestToBytes(req.bobRho) : z,
    u64le(req.bobAmount ?? 0n),
    new Uint8Array([req.hasBob ? 1 : 0]),
    u64le(req.pubTotal ?? 0n),
    assetIdToBytes(req.pubAsset ?? [0, 0]),
    u16le(req.targetAuthCap ?? 0),
  );
  return concatBytes(...parts);
}

export function serializeSpendPublicWire(req: Omit<WasmVerifySpendRequest, "suiteId" | "proofBytes">): Uint8Array {
  const z32 = new Uint8Array(32);
  const zeroNote = digestToBytes(ZERO_NOTE_DIGEST);
  return concatBytes(
    serializeForestSnapshot(req.forestRoots, req.forestBasePos),
    u16le(req.domainCtx.length),
    req.domainCtx,
    req.nf1,
    req.nf2 ?? z32,
    req.cmChg ?? zeroNote,
    new Uint8Array([req.hasChg ? 1 : 0]),
    req.cmBob ?? zeroNote,
    new Uint8Array([req.hasBob ? 1 : 0]),
    u64le(req.pubTotal),
    assetIdToBytes(req.pubAsset),
  );
}

export function serializeMode3ProveWire(req: WasmMode3ProveRequest): Uint8Array {
  const parts: Uint8Array[] = [
    pubkeyBytes(req.programId),
    u32le(req.epoch),
    serializeForestSnapshot(req.forestRoots, req.forestBasePos),
    serializeInputWitness(req.in1),
    new Uint8Array([req.in2 ? 1 : 0]),
  ];
  if (req.in2) parts.push(serializeInputWitness(req.in2));
  parts.push(
    u64le(req.minThreshold),
    u64le(req.expiresAtSlot),
    req.verifierId,
    u32le(req.scopeId),
    req.verifierChallenge,
  );
  return concatBytes(...parts);
}

export function serializeMode3VerifyWire(req: Omit<WasmMode3VerifyRequest, "suiteId" | "proofBytes">): Uint8Array {
  return concatBytes(
    pubkeyBytes(req.programId),
    u32le(req.epoch),
    serializeForestSnapshot(req.forestRoots, req.forestBasePos),
    req.nf1,
    req.nf2 ?? new Uint8Array(32),
    req.remCm,
    u64le(req.minThreshold),
    assetIdToBytes(req.assetId),
    u64le(req.expiresAtSlot),
    u64le(req.currentSlot),
    req.verifierId,
    u32le(req.scopeId),
    req.verifierChallenge,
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
  private readonly ex: AudrenWasmExports;

  private constructor(ex: AudrenWasmExports) {
    this.ex = ex;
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

  static async fromModule(wasmModule: WebAssembly.Module): Promise<AudrenWasmProver> {
    const instance = await WebAssembly.instantiate(wasmModule, {});
    return new AudrenWasmProver(instance.exports as unknown as AudrenWasmExports);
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
    const { instance } = await WebAssembly.instantiate(copy, {});
    return new AudrenWasmProver(instance.exports as unknown as AudrenWasmExports);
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
    const wire = serializeSpendWitnessWire(req);
    const seed = req.seed ?? crypto.getRandomValues(new Uint8Array(32));
    if (seed.length !== WASM_SEED_LEN) throw new RangeError("prover seed must be exactly 32 bytes");
    this.put(seed, this.ex.seed_ptr(), WASM_SEED_LEN, "prover seed");
    this.put(wire, this.ex.witness_ptr(), WASM_MAX_WITNESS_LEN, "spend witness");
    const t0 = performance.now();
    const proofLen = this.ex.prove_spend_wasm(suiteId, wire.length);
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
  }

  verifySpend(req: WasmVerifySpendRequest): boolean {
    const pubWire = serializeSpendPublicWire(req);
    if (req.proofBytes.length === 0 || req.proofBytes.length > WASM_MAX_PROOF_LEN) return false;
    this.put(pubWire, this.ex.pub_out_ptr(), WASM_MAX_PUB_LEN, "spend public inputs");
    this.put(req.proofBytes, this.ex.proof_ptr(), WASM_MAX_PROOF_LEN, "spend proof");
    return this.ex.verify_spend_wasm(req.suiteId, pubWire.length, req.proofBytes.length) === 1;
  }

  proveMode3(req: WasmMode3ProveRequest): WasmMode3ProveResult {
    const wire = serializeMode3ProveWire(req);
    const seed = req.seed ?? crypto.getRandomValues(new Uint8Array(32));
    if (seed.length !== WASM_SEED_LEN) throw new RangeError("prover seed must be exactly 32 bytes");
    this.put(seed, this.ex.seed_ptr(), WASM_SEED_LEN, "prover seed");
    this.put(wire, this.ex.witness_ptr(), WASM_MAX_WITNESS_LEN, "Mode-3 request");
    const t0 = performance.now();
    const proofLen = this.ex.prove_mode3_wasm(req.suiteId, wire.length);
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
  }

  verifyMode3(req: WasmMode3VerifyRequest): boolean {
    const wire = serializeMode3VerifyWire(req);
    if (req.proofBytes.length === 0 || req.proofBytes.length > WASM_MAX_PROOF_LEN) return false;
    this.put(wire, this.ex.witness_ptr(), WASM_MAX_WITNESS_LEN, "Mode-3 request");
    this.put(req.proofBytes, this.ex.proof_ptr(), WASM_MAX_PROOF_LEN, "Mode-3 proof");
    return this.ex.verify_mode3_wasm(req.suiteId, wire.length, req.proofBytes.length) === 1;
  }

  /** Run isolated self-contained sandbox suite (`0` live wallet state touched). */
  runSandboxSuite(suiteId: ProofSuiteId, hasBob = false): { proofLen: number; verified: boolean; proveMs: number } {
    this.ex.wasm_init();
    const r = new Uint32Array(8);
    crypto.getRandomValues(r);
    const t0 = performance.now();
    const proofLen = this.ex.wasm_prove_suite(suiteId, 0, hasBob ? 1 : 0, r[0], r[1], r[2], r[3], r[4], r[5], r[6], r[7]);
    const proveMs = performance.now() - t0;
    const verified = proofLen > 0 && this.ex.wasm_verify_last() === 1;
    return { proofLen, verified, proveMs };
  }

  runSandboxWalletOp(opId: 1 | 2 | 3 | 4 | 5 | 6): boolean {
    this.ex.wasm_init();
    const r = new Uint32Array(8);
    crypto.getRandomValues(r);
    return this.ex.wasm_wallet_op(opId, r[0], r[1], r[2], r[3], r[4], r[5], r[6], r[7]) === 1;
  }

  clearSecrets(): void {
    this.ex.wasm_clear_secrets();
  }
}
