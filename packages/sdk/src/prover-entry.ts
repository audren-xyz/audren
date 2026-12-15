/**
 * `@audren-xyz/sdk/prover` — Standalone SmallWood+GKR WASM Prover & Verifier (`0 B` proving key!).
 * Verifies exact SHA-256 integrity of `audren_prover.wasm` (`420,792 B`) before instantiating.
 */

import { sha256 } from "@noble/hashes/sha2.js";
import {
  CANONICAL_WASM_BYTES,
  CANONICAL_WASM_SHA256,
  PUB_INPUT_LEN,
  SW_MODE,
  TREE_DEPTH,
} from "./constants.js";
import { bytesToHex } from "./pda.js";
import { blind4ToBytes, digestToBytes, zeroDigestAt, type DigestKb } from "./poseidon2.js";

/**
 * Generate a cryptographically fresh dummy input witness with random KoalaBear blinding factors
 * so dummy nullifiers never collide across consecutive single-input transactions.
 */
export function randomDummyInput(): WasmInputWitness {
  const r = new Uint32Array(5);
  crypto.getRandomValues(r);
  return {
    eph: zeroDigestAt(0),
    amount: 0n,
    blind4: new Uint32Array([r[0] & 0x3fff_ffff, r[1] & 0x3fff_ffff, r[2] & 0x3fff_ffff, r[3] & 0x3fff_ffff]),
    leafIdx: r[4] & 0x3fff_ffff,
    merkleSiblings: [],
    isDummy: true,
  };
}

export interface WasmInputWitness {
  eph: DigestKb;
  amount: bigint;
  blind4: Uint32Array;
  leafIdx: number;
  merkleSiblings: DigestKb[];
  isDummy: boolean;
}

export interface WasmOutputWitness {
  recipientPk: DigestKb;
  amount: bigint;
  blind: DigestKb;
}

export interface WasmJoinSplitRequest {
  mode?: number;
  spendSk: DigestKb;
  txAssetId: DigestKb;
  cmRoot: DigestKb;
  inputs: [WasmInputWitness, WasmInputWitness];
  outputs: [WasmOutputWitness, WasmOutputWitness, WasmOutputWitness];
  pubOut: bigint;
  fee: bigint;
  ctxHash: Uint8Array;
  seed?: Uint8Array;
}

export interface WasmJoinSplitResult {
  proofBytes: Uint8Array;
  pubInputsBytes: Uint8Array;
  proveMs: number;
}

interface AudrenWasmExports {
  memory: WebAssembly.Memory;
  seed_ptr(): number;
  witness_ptr(): number;
  proof_ptr(): number;
  pub_out_ptr(): number;
  prove_joinsplit_wasm(mode: number, witnessLen: number): number;
  verify_joinsplit_wasm(mode: number, proofLen: number): number;
}

export const WITNESS_WIRE_LEN = 2530;

export function serializeWitnessWire(req: WasmJoinSplitRequest): Uint8Array {
  const buf = new Uint8Array(WITNESS_WIRE_LEN);
  const dv = new DataView(buf.buffer);
  let p = 0;
  buf.set(digestToBytes(req.spendSk), p); p += 32;
  buf.set(digestToBytes(req.txAssetId), p); p += 32;
  const z0b = digestToBytes(zeroDigestAt(0));
  for (const inp of req.inputs) {
    buf.set(digestToBytes(inp.eph), p); p += 32;
    dv.setBigUint64(p, inp.amount, true); p += 8;
    buf.set(blind4ToBytes(inp.blind4), p); p += 16;
    dv.setUint32(p, inp.leafIdx >>> 0, true); p += 4;
    buf[p] = inp.isDummy ? 1 : 0; p += 1;
    for (let i = 0; i < 32; i++) {
      const sib = i < inp.merkleSiblings.length && i < TREE_DEPTH ? digestToBytes(inp.merkleSiblings[i]) : z0b;
      buf.set(sib, p); p += 32;
    }
  }
  for (const out of req.outputs) {
    buf.set(digestToBytes(out.recipientPk), p); p += 32;
    dv.setBigUint64(p, out.amount, true); p += 8;
    buf.set(digestToBytes(out.blind), p); p += 32;
  }
  dv.setBigUint64(p, req.pubOut, true); p += 8;
  dv.setBigUint64(p, req.fee, true); p += 8;
  buf.set(req.ctxHash, p); p += 32;
  buf.set(digestToBytes(req.cmRoot), p); p += 32;
  if (p !== WITNESS_WIRE_LEN) throw new Error(`Witness serialization mismatch: ${p} != ${WITNESS_WIRE_LEN}`);
  return buf;
}

export class AudrenWasmProver {
  private readonly ex: AudrenWasmExports;

  private constructor(ex: AudrenWasmExports) {
    this.ex = ex;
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
    const resp = await fetch(url);
    if (!resp.ok) throw new Error(`Failed to fetch ${url}: HTTP ${resp.status}`);
    return AudrenWasmProver.fromBytes(new Uint8Array(await resp.arrayBuffer()), verifyIntegrity);
  }

  prove(req: WasmJoinSplitRequest): WasmJoinSplitResult {
    const mode = req.mode ?? SW_MODE.SW128_DB;
    const wire = serializeWitnessWire(req);
    const seed = req.seed ?? crypto.getRandomValues(new Uint8Array(32));
    const mem = new Uint8Array(this.ex.memory.buffer);
    mem.set(seed, this.ex.seed_ptr());
    mem.set(wire, this.ex.witness_ptr());
    const t0 = performance.now();
    const proofLen = this.ex.prove_joinsplit_wasm(mode, wire.length);
    const proveMs = performance.now() - t0;
    if (proofLen === 0) throw new Error("SmallWood+GKR WASM prover returned 0 (invalid witness or mode)");
    const postMem = new Uint8Array(this.ex.memory.buffer);
    const proofBytes = postMem.slice(this.ex.proof_ptr(), this.ex.proof_ptr() + proofLen);
    const pubInputsBytes = postMem.slice(this.ex.pub_out_ptr(), this.ex.pub_out_ptr() + PUB_INPUT_LEN);
    return { proofBytes, pubInputsBytes, proveMs };
  }

  verify(proofBytes: Uint8Array, pubInputsBytes: Uint8Array, mode: number = SW_MODE.SW128_DB): boolean {
    if (pubInputsBytes.length !== PUB_INPUT_LEN) return false;
    const mem = new Uint8Array(this.ex.memory.buffer);
    mem.set(proofBytes, this.ex.proof_ptr());
    mem.set(pubInputsBytes, this.ex.pub_out_ptr());
    return this.ex.verify_joinsplit_wasm(mode, proofBytes.length) === 1;
  }
}
