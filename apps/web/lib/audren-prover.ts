import { AudrenWasmProver, encodeJoinsplitWitness, type JoinSplitProofResult as Res, type JoinSplitWitness as Wit } from '@audren-xyz/sdk/prover'
import { callProverWorker as callW, PROVER_PROVE_TIMEOUT_MS as PROVE_MS, PROVER_WARM_TIMEOUT_MS as WARM_MS } from './prover-worker-client'

export * from '@audren-xyz/sdk/prover'
export * from './vault-storage'

const WASM_URL = '/wasm/audren_circuits.wasm?v=1f9c110f'
const WASM_SHA = '1f9c110f87e4a5f530f5fc391e6465b912d64316b0978ae17e4e2c98eb981963'
const PK_URL = '/wasm/audren_joinsplit.pk?v=2b22603e'
let cached: Promise<AudrenWasmProver> | null = null

export function getBrowserWasmProver(w = WASM_URL, p = PK_URL): Promise<AudrenWasmProver> {
  return (cached ??= fetch(w)
    .then(async (r) => {
      if (!r.ok) throw new Error(`WASM HTTP ${r.status}`)
      const b = new Uint8Array(await r.arrayBuffer())
      const h = [...new Uint8Array(await crypto.subtle.digest('SHA-256', b))].map((x) => x.toString(16).padStart(2, '0')).join('')
      if (h !== WASM_SHA) throw new Error(`WASM SHA mismatch: ${h}`)
      return AudrenWasmProver.init({ wasmBytes: b, pkUrl: p, verifyWasmHash: false })
    })
    .catch((e) => ((cached = null), Promise.reject(e))))
}

export async function warmBrowserWasmProver(w = WASM_URL, p = PK_URL): Promise<void> {
  if (typeof Worker !== 'undefined') await callW({ type: 'warm', wasmUrl: w, pkUrl: p }, [], WARM_MS)
  else await getBrowserWasmProver(w, p)
}

export async function proveJoinsplitInBrowser(
  w: Wit, s32?: Uint8Array, sig?: AbortSignal,
): Promise<{ result: Res; elapsedMs: number }> {
  if (typeof Worker !== 'undefined') {
    const wb = encodeJoinsplitWitness(w)
    const s = s32 ? new Uint8Array(s32) : crypto.getRandomValues(new Uint8Array(32))
    try {
      const r = await callW({ type: 'prove', witnessBytes: wb, seed32: s }, [wb.buffer, s.buffer], PROVE_MS, sig)
      return { result: r.result!, elapsedMs: r.elapsedMs ?? 0 }
    } finally {
      if (wb.byteLength > 0) wb.fill(0)
      if (s.byteLength > 0) s.fill(0)
    }
  }
  if (sig?.aborted) throw new Error('Aborted')
  const t0 = performance.now(), p = await getBrowserWasmProver()
  if (sig?.aborted) throw new Error('Aborted')
  try { return { result: p.proveJoinsplit(w, s32), elapsedMs: Math.round(performance.now() - t0) } }
  catch (e) { if (e instanceof WebAssembly.RuntimeError || (e instanceof Error && /poisoned|disposed/i.test(e.message))) cached = null; throw e }
}
