/**
 * `@audren-xyz/sdk/prover` — Exact BLS12-381 Groth16 WASM prover backed by `crates/audren-circuits`
 * (`JoinSplitRedundantForestCircuit`, unified H = 26, 27,166 R1CS, 2^15 FFT domain, 192 B proof).
 *
 * Works identically in Node.js and Browser Web Workers with zero `wasm-bindgen` glue
 * using the fixed `4,457 B` binary witness -> `480 B` proof+public-outputs ABI.
 * Defaults to uncompressed `audren_joinsplit.upk` (~30 ms cold load) with automatic compressed
 * `audren_joinsplit.pk` support.
 */

import { sha256 } from '@noble/hashes/sha2.js';
import {
  AUDREN_PROGRAM_ID,
  BLS12_381_FR_MODULUS,
  CANONICAL_PK_BYTES,
  CANONICAL_PK_SHA256,
  CANONICAL_UPK_BYTES,
  CANONICAL_UPK_SHA256,
  CANONICAL_WASM_BYTES,
  CANONICAL_WASM_SHA256,
  FOREST_HEIGHT,
  FOREST_PATH_STEPS,
  PROVE_OUTPUT_BYTES,
  TOTAL_PEAKS,
  WASM_ABI_VERSION,
  WITNESS_TOTAL_BYTES,
} from './constants.js';
import {
  assembleThresholdBalanceProof,
  buildThresholdBalanceWitnesses,
  emptyForestMerklePath,
  type BuildBalanceProofWitnessesParams,
  type ExecOutputParams,
  type JoinSplitInputWitness,
  type JoinSplitOutputWitness,
  type JoinSplitWitness,
  type ThresholdBalanceProof,
} from './balance-proof.js';
import type { AudrenKeys } from './keys.js';
import { frToBeBytes } from './poseidon.js';
import { isGatewayVerifierDomainAllowed } from './relayer.js';
import type { CompactWalletStore, OwnedNote } from './store.js';

export { isGatewayVerifierDomainAllowed };
export type { ExecOutputParams, JoinSplitInputWitness, JoinSplitOutputWitness, JoinSplitWitness };

export interface JoinSplitProofResult {
  proof192: Uint8Array;
  nf0: Uint8Array;
  nf1: Uint8Array;
  cm0: Uint8Array;
  cm1: Uint8Array;
  cm2: Uint8Array;
  bInner: Uint8Array;
  execPre: Uint8Array;
  outPre: Uint8Array;
  rfdPre: Uint8Array;
}

export function dummyInputWitness(
  spendSk: bigint,
  assetId: bigint,
  blinding: bigint,
): JoinSplitInputWitness {
  return {
    spendSk,
    tweak: 0n,
    assetId,
    amount: 0n,
    blinding,
    isDummy: true,
    bundleKind: 0,
    slotInBundle: 0,
    bundleIndex: 0n,
    sibA: 0n,
    sibB: 0n,
    sibC: 0n,
    producerNf0: 0n,
    execOtherOutAmount: 0n,
    execOtherRfdAmount: 0n,
    merklePath: emptyForestMerklePath(),
  };
}

export function dummyOutputWitness(assetId: bigint): JoinSplitOutputWitness {
  return {
    isActive: false,
    stealthOwner: 0n,
    assetId,
    amount: 0n,
    blinding: 0n,
  };
}

const U64_MAX = 0xffff_ffff_ffff_ffffn;

/**
 * Encode `JoinSplitWitness` into the exact `4,457 B` binary witness ABI consumed by
 * `audren_circuits.wasm` (`encode_joinsplit_witness_bytes` in `crates/audren-circuits`).
 */
export function encodeJoinsplitWitness(w: JoinSplitWitness): Uint8Array {
  if (!w || typeof w !== 'object') {
    throw new RangeError('JoinSplitWitness must be an object');
  }
  if (!Array.isArray(w.peaks) || w.peaks.length !== TOTAL_PEAKS) {
    throw new RangeError(`Expected ${TOTAL_PEAKS} forest peaks, got ${w.peaks?.length}`);
  }
  if (!Array.isArray(w.inputs) || w.inputs.length !== 2) {
    throw new RangeError(`Expected 2 inputs, got ${w.inputs?.length}`);
  }
  if (!Array.isArray(w.outputs) || w.outputs.length !== 3) {
    throw new RangeError(`Expected 3 outputs, got ${w.outputs?.length}`);
  }

  const buf = new Uint8Array(WITNESS_TOTAL_BYTES);
  const dv = new DataView(buf.buffer);
  let off = 0;

  try {
    const pushBytes = (b: Uint8Array) => {
      buf.set(b, off);
      off += b.byteLength;
    };
    const pushFr = (v: bigint, label: string) => {
      if (typeof v !== 'bigint' || v < 0n || v >= BLS12_381_FR_MODULUS) {
        throw new RangeError(
          `${label} must be a canonical BLS12-381 Fr bigint in 0..r-1 (got ${typeof v})`,
        );
      }
      pushBytes(frToBeBytes(v));
    };
    const pushU64 = (v: bigint, label: string) => {
      if (typeof v !== 'bigint' || v < 0n || v > U64_MAX) {
        throw new RangeError(`${label} must be a u64 bigint (got ${typeof v})`);
      }
      dv.setBigUint64(off, v, true);
      off += 8;
    };
    const pushU8 = (v: number, label: string) => {
      if (!Number.isInteger(v) || v < 0 || v > 0xff) {
        throw new RangeError(`${label} must be a u8 integer (got ${typeof v})`);
      }
      buf[off++] = v;
    };

    for (let i = 0; i < TOTAL_PEAKS; i++) {
      pushFr(w.peaks[i]!, `peaks[${i}]`);
    }
    pushFr(w.txAssetId, 'txAssetId');
    pushFr(w.publicAssetId, 'publicAssetId');
    pushU64(w.publicAmountOut, 'publicAmountOut');
    pushU64(w.relayerFeeAmount, 'relayerFeeAmount');
    pushFr(w.ctxHash, 'ctxHash');
    pushU8(w.omitNf1 ? 1 : 0, 'omitNf1');

    if (w.execParams) {
      pushU8(1, 'isExec');
      pushFr(w.execParams.outAssetId, 'execParams.outAssetId');
      pushFr(w.execParams.outStealthOwner, 'execParams.outStealthOwner');
      pushFr(w.execParams.outBlinding, 'execParams.outBlinding');
      pushFr(w.execParams.rfdBlinding, 'execParams.rfdBlinding');
    } else {
      pushU8(0, 'isExec');
      off += 128; // already zero-filled
    }

    for (let i = 0; i < 2; i++) {
      const inp = w.inputs[i]!;
      pushFr(inp.spendSk, `inputs[${i}].spendSk`);
      pushFr(inp.tweak, `inputs[${i}].tweak`);
      pushFr(inp.assetId, `inputs[${i}].assetId`);
      pushU64(inp.amount, `inputs[${i}].amount`);
      pushFr(inp.blinding, `inputs[${i}].blinding`);
      pushU8(inp.isDummy ? 1 : 0, `inputs[${i}].isDummy`);
      pushU8(inp.bundleKind, `inputs[${i}].bundleKind`);
      pushU8(inp.slotInBundle, `inputs[${i}].slotInBundle`);
      pushU64(inp.bundleIndex, `inputs[${i}].bundleIndex`);
      pushFr(inp.sibA, `inputs[${i}].sibA`);
      pushFr(inp.sibB, `inputs[${i}].sibB`);
      pushFr(inp.sibC, `inputs[${i}].sibC`);
      pushFr(inp.producerNf0, `inputs[${i}].producerNf0`);
      pushU64(inp.execOtherOutAmount, `inputs[${i}].execOtherOutAmount`);
      pushU64(inp.execOtherRfdAmount, `inputs[${i}].execOtherRfdAmount`);

      const mp = inp.merklePath;
      if (
        !mp ||
        mp.peakHeight < 0 ||
        mp.peakHeight >= FOREST_HEIGHT ||
        (mp.peakSlot !== 0 && mp.peakSlot !== 1) ||
        !Array.isArray(mp.dirs) ||
        mp.dirs.length !== FOREST_PATH_STEPS ||
        !Array.isArray(mp.siblings) ||
        mp.siblings.length !== FOREST_PATH_STEPS
      ) {
        throw new RangeError(`inputs[${i}].merklePath invalid`);
      }
      pushU8(mp.peakHeight, `inputs[${i}].merklePath.peakHeight`);
      pushU8(mp.peakSlot, `inputs[${i}].merklePath.peakSlot`);
      for (let h = 0; h < FOREST_PATH_STEPS; h++) {
        pushU8(mp.dirs[h] ? 1 : 0, `inputs[${i}].merklePath.dirs[${h}]`);
      }
      for (let h = 0; h < FOREST_PATH_STEPS; h++) {
        pushFr(mp.siblings[h]!, `inputs[${i}].merklePath.siblings[${h}]`);
      }
    }

    for (let i = 0; i < 3; i++) {
      const out = w.outputs[i]!;
      pushU8(out.isActive ? 1 : 0, `outputs[${i}].isActive`);
      pushFr(out.stealthOwner, `outputs[${i}].stealthOwner`);
      pushFr(out.assetId, `outputs[${i}].assetId`);
      pushU64(out.amount, `outputs[${i}].amount`);
      pushFr(out.blinding, `outputs[${i}].blinding`);
    }

    if (off !== WITNESS_TOTAL_BYTES) {
      throw new Error(`Witness encoding length mismatch: ${off} !== ${WITNESS_TOTAL_BYTES}`);
    }
    return buf;
  } catch (err) {
    buf.fill(0);
    throw err;
  }
}

export function decodeProveOutputBytes(out: Uint8Array): JoinSplitProofResult {
  if (!(out instanceof Uint8Array) || out.byteLength !== PROVE_OUTPUT_BYTES) {
    throw new RangeError(`Expected ${PROVE_OUTPUT_BYTES}-byte prove output`);
  }
  return {
    proof192: new Uint8Array(out.subarray(0, 192)),
    nf0: new Uint8Array(out.subarray(192, 224)),
    nf1: new Uint8Array(out.subarray(224, 256)),
    cm0: new Uint8Array(out.subarray(256, 288)),
    cm1: new Uint8Array(out.subarray(288, 320)),
    cm2: new Uint8Array(out.subarray(320, 352)),
    bInner: new Uint8Array(out.subarray(352, 384)),
    execPre: new Uint8Array(out.subarray(384, 416)),
    outPre: new Uint8Array(out.subarray(416, 448)),
    rfdPre: new Uint8Array(out.subarray(448, 480)),
  };
}

interface AudrenWasmExports {
  memory: WebAssembly.Memory;
  wasm_abi_version(): number;
  wasm_witness_len(): number;
  wasm_prove_output_len(): number;
  wasm_alloc(len: number): number;
  wasm_dealloc(ptr: number, len: number): void;
  wasm_load_pk_compressed(ptr: number, len: number): number;
  wasm_load_pk_uncompressed(ptr: number, len: number): number;
  wasm_export_pk_uncompressed_len(): number;
  wasm_export_pk_uncompressed(outPtr: number, outLen: number): number;
  wasm_prove_joinsplit(
    witnessPtr: number,
    witnessLen: number,
    seedPtr: number,
    outPtr: number,
    outLen: number,
  ): number;
  wasm_poseidon2_hash3(inputs96Ptr: number, out32Ptr: number): number;
}

export interface AudrenWasmProverInitOptions {
  wasmBytes?: Uint8Array | ArrayBuffer;
  wasmUrl?: string;
  /** Pre-fetched uncompressed proving key (`audren_joinsplit.upk`, 16,210,224 B; ~30 ms load). */
  pkUncompressed?: Uint8Array | ArrayBuffer;
  /** Pre-fetched compressed proving key (`audren_joinsplit.pk`, 8,105,136 B). */
  pkCompressed?: Uint8Array | ArrayBuffer;
  /** URL to fetch proving key (auto-detects `.upk` vs `.pk` by byte size; defaults to sibling `audren_joinsplit.upk`). */
  pkUrl?: string;
  deferPk?: boolean;
  verifyPkHash?: boolean;
  verifyWasmHash?: boolean;
}

function bytesToHex(bytes: Uint8Array): string {
  let out = '';
  for (let i = 0; i < bytes.byteLength; i++) out += bytes[i]!.toString(16).padStart(2, '0');
  return out;
}

function sha256Hex(bytes: Uint8Array): string {
  return bytesToHex(sha256(bytes));
}

function toStrictBytes(val: Uint8Array | ArrayBuffer, label: string): Uint8Array {
  if (val instanceof Uint8Array) return val;
  if (val instanceof ArrayBuffer) return new Uint8Array(val);
  throw new RangeError(`${label} must be a Uint8Array or ArrayBuffer`);
}

async function resolveDefaultAssetBytes(relPath: string, hint: string): Promise<Uint8Array> {
  const proc = (globalThis as { process?: { versions?: { node?: string } } }).process;
  const isNode = typeof proc?.versions?.node === 'string';
  if (isNode) {
    const fsSpec = 'node:' + 'fs/promises';
    const urlSpec = 'node:' + 'url';
    const fsMod = (await import(/* webpackIgnore: true */ fsSpec)) as {
      readFile(p: string): Promise<Uint8Array>;
    };
    const urlMod = (await import(/* webpackIgnore: true */ urlSpec)) as {
      fileURLToPath(u: URL): string;
    };
    const assetFile = urlMod.fileURLToPath(new URL(relPath, import.meta.url));
    const buf = await fsMod.readFile(assetFile);
    return new Uint8Array(buf.buffer, buf.byteOffset, buf.byteLength);
  }
  throw new Error(hint);
}

function defaultSiblingUpkUrl(wasmUrl: string): string {
  const [base] = wasmUrl.split('?');
  const slash = base!.lastIndexOf('/');
  const dir = slash >= 0 ? base!.slice(0, slash + 1) : '';
  return `${dir}audren_joinsplit.upk?v=${CANONICAL_UPK_SHA256.slice(0, 8)}`;
}

/**
 * Stateful handle to the loaded `audren_circuits.wasm` BLS12-381 Groth16 prover instance.
 */
export class AudrenWasmProver {
  private exports: AudrenWasmExports | null;
  private pkReady = false;
  private disposed = false;
  private poisoned = false;

  private constructor(exports: AudrenWasmExports) {
    this.exports = exports;
  }

  private assertUsable(): AudrenWasmExports {
    if (this.disposed || this.exports === null) {
      throw new Error('AudrenWasmProver has been disposed');
    }
    if (this.poisoned) {
      throw new Error('AudrenWasmProver WASM instance trapped and is poisoned; create a fresh instance');
    }
    return this.exports;
  }

  dispose(): void {
    const exp = this.exports;
    this.pkReady = false;
    this.disposed = true;
    this.exports = null;
    if (exp) {
      try {
        new Uint8Array(exp.memory.buffer).fill(0);
      } catch {
        // ignore detached buffer
      }
    }
  }

  static async init(options: AudrenWasmProverInitOptions = {}): Promise<AudrenWasmProver> {
    if (!options || typeof options !== 'object') {
      throw new RangeError('AudrenWasmProver.init options must be an object');
    }
    const preWasm =
      options.wasmBytes !== undefined ? toStrictBytes(options.wasmBytes, 'wasmBytes') : undefined;
    const preUpk =
      !options.deferPk && options.pkUncompressed !== undefined
        ? toStrictBytes(options.pkUncompressed, 'pkUncompressed')
        : undefined;
    const prePk =
      !options.deferPk && preUpk === undefined && options.pkCompressed !== undefined
        ? toStrictBytes(options.pkCompressed, 'pkCompressed')
        : undefined;

    const wasmPromise: Promise<Uint8Array> =
      preWasm !== undefined
        ? Promise.resolve(preWasm)
        : options.wasmUrl
          ? fetch(options.wasmUrl).then(async (res) => {
              if (!res.ok) throw new Error(`Failed to fetch Audren WASM prover: HTTP ${res.status}`);
              return new Uint8Array(await res.arrayBuffer());
            })
          : resolveDefaultAssetBytes(
              '../wasm/audren_circuits.wasm',
              'In browser environments pass { wasmUrl, pkUrl } to AudrenWasmProver.init()',
            );

    let pkPromise: Promise<{ bytes: Uint8Array; kind: 'uncompressed' | 'compressed' | 'auto' } | null>;
    if (options.deferPk) {
      pkPromise = Promise.resolve(null);
    } else if (preUpk !== undefined) {
      pkPromise = Promise.resolve({ bytes: preUpk, kind: 'uncompressed' });
    } else if (prePk !== undefined) {
      pkPromise = Promise.resolve({ bytes: prePk, kind: 'compressed' });
    } else if (options.pkUrl) {
      pkPromise = fetch(options.pkUrl).then(async (res) => {
        if (!res.ok) throw new Error(`Failed to fetch Audren ceremony PK: HTTP ${res.status}`);
        return { bytes: new Uint8Array(await res.arrayBuffer()), kind: 'auto' as const };
      });
    } else if (options.wasmUrl) {
      const url = defaultSiblingUpkUrl(options.wasmUrl);
      pkPromise = fetch(url).then(async (res) => {
        if (!res.ok) throw new Error(`Failed to fetch Audren ceremony UPK (${url}): HTTP ${res.status}`);
        return { bytes: new Uint8Array(await res.arrayBuffer()), kind: 'uncompressed' as const };
      });
    } else {
      pkPromise = resolveDefaultAssetBytes(
        '../wasm/audren_joinsplit.upk',
        'In browser environments pass { pkUrl } or { pkUncompressed } to AudrenWasmProver.init()',
      ).then((bytes) => ({ bytes, kind: 'uncompressed' as const }));
    }

    const [bytes, pkSpec] = await Promise.all([wasmPromise, pkPromise]);

    if (options.verifyWasmHash !== false) {
      if (bytes.byteLength !== CANONICAL_WASM_BYTES) {
        throw new Error(
          `Audren WASM prover size mismatch: got ${bytes.byteLength} B, expected ${CANONICAL_WASM_BYTES} B`,
        );
      }
      const digest = sha256Hex(bytes);
      if (digest !== CANONICAL_WASM_SHA256) {
        throw new Error(
          `Audren WASM prover SHA-256 mismatch: got ${digest}, expected ${CANONICAL_WASM_SHA256}`,
        );
      }
    }

    const wasmBuf = new Uint8Array(bytes.byteLength);
    wasmBuf.set(bytes);
    const { instance } = await WebAssembly.instantiate(wasmBuf, {});
    const exp = instance.exports as unknown as AudrenWasmExports;
    if (
      exp.wasm_abi_version() !== WASM_ABI_VERSION ||
      exp.wasm_witness_len() !== WITNESS_TOTAL_BYTES ||
      exp.wasm_prove_output_len() !== PROVE_OUTPUT_BYTES
    ) {
      throw new Error('Loaded audren_circuits.wasm ABI does not match @audren-xyz/sdk v2');
    }

    const prover = new AudrenWasmProver(exp);
    if (pkSpec) {
      try {
        const allowCustomPk = options.verifyPkHash === false;
        const isUpk =
          pkSpec.kind === 'uncompressed' ||
          (pkSpec.kind === 'auto' && pkSpec.bytes.byteLength === CANONICAL_UPK_BYTES);
        if (isUpk) {
          prover.loadProvingKeyUncompressed(pkSpec.bytes, { allowCustomPk });
        } else {
          prover.loadProvingKeyCompressed(pkSpec.bytes, { allowCustomPk });
        }
      } catch (err) {
        prover.dispose();
        throw err;
      }
    }
    return prover;
  }

  loadProvingKeyUncompressed(
    pkUncompressed: Uint8Array,
    options?: { allowCustomPk?: boolean },
  ): void {
    const exp = this.assertUsable();
    if (!(pkUncompressed instanceof Uint8Array) || pkUncompressed.byteLength === 0) {
      throw new RangeError('pkUncompressed must be a non-empty Uint8Array');
    }
    if (!options?.allowCustomPk) {
      if (pkUncompressed.byteLength !== CANONICAL_UPK_BYTES) {
        throw new Error(
          `Audren uncompressed PK size mismatch: got ${pkUncompressed.byteLength} B, expected ${CANONICAL_UPK_BYTES} B`,
        );
      }
      const digest = sha256Hex(pkUncompressed);
      if (digest !== CANONICAL_UPK_SHA256) {
        throw new Error(`Audren uncompressed PK SHA-256 mismatch: got ${digest}`);
      }
    }
    this.loadPkRaw(exp, pkUncompressed, true);
  }

  loadProvingKeyCompressed(
    pkCompressed: Uint8Array,
    options?: { allowCustomPk?: boolean },
  ): void {
    const exp = this.assertUsable();
    if (!(pkCompressed instanceof Uint8Array) || pkCompressed.byteLength === 0) {
      throw new RangeError('pkCompressed must be a non-empty Uint8Array');
    }
    if (!options?.allowCustomPk) {
      if (pkCompressed.byteLength !== CANONICAL_PK_BYTES) {
        throw new Error(
          `Audren compressed PK size mismatch: got ${pkCompressed.byteLength} B, expected ${CANONICAL_PK_BYTES} B`,
        );
      }
      const digest = sha256Hex(pkCompressed);
      if (digest !== CANONICAL_PK_SHA256) {
        throw new Error(`Audren compressed PK SHA-256 mismatch: got ${digest}`);
      }
    }
    this.loadPkRaw(exp, pkCompressed, false);
  }

  private loadPkRaw(exp: AudrenWasmExports, bytes: Uint8Array, uncompressed: boolean): void {
    let ptr = 0;
    try {
      ptr = exp.wasm_alloc(bytes.byteLength);
      if (!ptr) throw new Error('wasm_alloc failed for proving key');
      new Uint8Array(exp.memory.buffer, ptr, bytes.byteLength).set(bytes);
      const rc = uncompressed
        ? exp.wasm_load_pk_uncompressed(ptr, bytes.byteLength)
        : exp.wasm_load_pk_compressed(ptr, bytes.byteLength);
      if (rc !== 0) {
        throw new Error(`WASM proving key load failed with code ${rc}`);
      }
      this.pkReady = true;
    } catch (err) {
      if (err instanceof WebAssembly.RuntimeError) this.poisoned = true;
      throw err;
    } finally {
      if (ptr) {
        try {
          new Uint8Array(exp.memory.buffer, ptr, bytes.byteLength).fill(0);
          exp.wasm_dealloc(ptr, bytes.byteLength);
        } catch {
          this.poisoned = true;
        }
      }
    }
  }

  /** Export the loaded proving key as uncompressed bytes for client-side caching. */
  exportProvingKeyUncompressed(): Uint8Array {
    const exp = this.assertUsable();
    if (!this.pkReady) throw new Error('Proving key not loaded');
    const len = exp.wasm_export_pk_uncompressed_len();
    if (!len) throw new Error('No proving key cached in WASM');
    let ptr = 0;
    try {
      ptr = exp.wasm_alloc(len);
      if (!ptr) throw new Error('wasm_alloc failed');
      const rc = exp.wasm_export_pk_uncompressed(ptr, len);
      if (rc !== 0) throw new Error(`wasm_export_pk_uncompressed failed (${rc})`);
      return new Uint8Array(exp.memory.buffer, ptr, len).slice();
    } finally {
      if (ptr) {
        try {
          exp.wasm_dealloc(ptr, len);
        } catch {
          this.poisoned = true;
        }
      }
    }
  }

  /** Compute canonical HorizenLabs `POSEIDON2_BLS_3_PARAMS` compression inside WASM (for cross-check). */
  poseidon2Hash3Bytes(a32: Uint8Array, b32: Uint8Array, c32: Uint8Array): Uint8Array {
    const exp = this.assertUsable();
    if (a32.byteLength !== 32 || b32.byteLength !== 32 || c32.byteLength !== 32) {
      throw new RangeError('poseidon2Hash3Bytes expects three 32-byte BE BLS12-381 Fr inputs');
    }
    let inPtr = 0;
    let outPtr = 0;
    try {
      inPtr = exp.wasm_alloc(96);
      outPtr = exp.wasm_alloc(32);
      if (!inPtr || !outPtr) throw new Error('wasm_alloc failed');
      const view = new Uint8Array(exp.memory.buffer, inPtr, 96);
      view.set(a32, 0);
      view.set(b32, 32);
      view.set(c32, 64);
      const rc = exp.wasm_poseidon2_hash3(inPtr, outPtr);
      if (rc !== 0) throw new Error(`wasm_poseidon2_hash3 failed with code ${rc}`);
      return new Uint8Array(exp.memory.buffer, outPtr, 32).slice();
    } finally {
      if (inPtr) exp.wasm_dealloc(inPtr, 96);
      if (outPtr) exp.wasm_dealloc(outPtr, 32);
    }
  }

  /** Generate a verified `192 B` BLS12-381 Groth16 proof from encoded `4,457 B` witness bytes. */
  proveRaw(witnessBytes: Uint8Array, seed32?: Uint8Array): JoinSplitProofResult {
    const exp = this.assertUsable();
    if (!this.pkReady) {
      throw new Error('Proving key not loaded; call loadProvingKeyUncompressed() or init()');
    }
    if (!(witnessBytes instanceof Uint8Array) || witnessBytes.byteLength !== WITNESS_TOTAL_BYTES) {
      throw new RangeError(
        `witnessBytes must be ${WITNESS_TOTAL_BYTES} bytes, got ${witnessBytes?.byteLength}`,
      );
    }
    let seed: Uint8Array;
    if (seed32 !== undefined) {
      if (!(seed32 instanceof Uint8Array) || seed32.byteLength !== 32) {
        throw new RangeError('seed32 must be a 32-byte Uint8Array');
      }
      seed = Uint8Array.from(seed32);
    } else {
      const rnd = new Uint8Array(32);
      do {
        globalThis.crypto.getRandomValues(rnd);
      } while (rnd.every((b) => b === 0));
      seed = rnd;
    }

    let wPtr = 0;
    let sPtr = 0;
    let oPtr = 0;
    try {
      wPtr = exp.wasm_alloc(WITNESS_TOTAL_BYTES);
      sPtr = exp.wasm_alloc(32);
      oPtr = exp.wasm_alloc(PROVE_OUTPUT_BYTES);
      if (!wPtr || !sPtr || !oPtr) {
        throw new Error('wasm_alloc failed for JoinSplit proof buffers');
      }
      new Uint8Array(exp.memory.buffer, wPtr, WITNESS_TOTAL_BYTES).set(witnessBytes);
      new Uint8Array(exp.memory.buffer, sPtr, 32).set(seed);
      const rc = exp.wasm_prove_joinsplit(wPtr, WITNESS_TOTAL_BYTES, sPtr, oPtr, PROVE_OUTPUT_BYTES);
      if (rc !== 0) {
        throw new Error(`wasm_prove_joinsplit failed with code ${rc}`);
      }
      const outCopy = new Uint8Array(exp.memory.buffer, oPtr, PROVE_OUTPUT_BYTES).slice();
      return decodeProveOutputBytes(outCopy);
    } catch (err) {
      if (err instanceof WebAssembly.RuntimeError) this.poisoned = true;
      throw err;
    } finally {
      seed.fill(0);
      if (wPtr) {
        try {
          new Uint8Array(exp.memory.buffer, wPtr, WITNESS_TOTAL_BYTES).fill(0);
          exp.wasm_dealloc(wPtr, WITNESS_TOTAL_BYTES);
        } catch {
          this.poisoned = true;
        }
      }
      if (sPtr) {
        try {
          new Uint8Array(exp.memory.buffer, sPtr, 32).fill(0);
          exp.wasm_dealloc(sPtr, 32);
        } catch {
          this.poisoned = true;
        }
      }
      if (oPtr) {
        try {
          exp.wasm_dealloc(oPtr, PROVE_OUTPUT_BYTES);
        } catch {
          this.poisoned = true;
        }
      }
    }
  }

  /** Encode `JoinSplitWitness` and generate a verified `192 B` BLS12-381 Groth16 proof. */
  prove(witness: JoinSplitWitness, seed32?: Uint8Array): JoinSplitProofResult {
    const encoded = encodeJoinsplitWitness(witness);
    try {
      return this.proveRaw(encoded, seed32);
    } finally {
      encoded.fill(0);
    }
  }

  /** Single-call Mode 3 (`audren-balance-proof/v2`) live ZK proof of holdings generator. */
  proveThresholdBalanceFromStore(
    params: Omit<BuildBalanceProofWitnessesParams, 'spendSk'> & { keys: AudrenKeys },
  ): ThresholdBalanceProof {
    const built = buildThresholdBalanceWitnesses({
      ...params,
      spendSk: params.keys.spendSk,
    });
    const proved = built.chunks.map((c) => this.prove(c.witness));
    return assembleThresholdBalanceProof(built, proved);
  }
}

/** Build a `JoinSplitWitness` directly from `CompactWalletStore` + `TreeState` + `GlobalRootHistory`. */
export function buildWitnessesFromStoreHelper(params: {
  store: CompactWalletStore;
  notes: readonly OwnedNote[];
  treeRaw: Uint8Array;
  rootHistory: Parameters<CompactWalletStore['buildWitnessesFromTreeAndRoots']>[2];
}) {
  return params.store.buildWitnessesFromTreeAndRoots(
    params.notes,
    params.treeRaw,
    params.rootHistory,
  );
}

export { AUDREN_PROGRAM_ID };
