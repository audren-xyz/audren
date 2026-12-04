import { AudrenWasmProver, encodeJoinsplitWitness, type JoinSplitProofResult, type JoinSplitWitness } from '@audren-xyz/sdk/prover'
import { callProverWorker as callW, PROVER_PROVE_TIMEOUT_MS as PROVE_MS, PROVER_WARM_TIMEOUT_MS as WARM_MS } from './prover-worker-client'

export * from '@audren-xyz/sdk/prover'
export * from './vault-storage'

const WASM_URL = '/wasm/audren_circuits.wasm?v=1f9c110f'
const WASM_SHA = '1f9c110f87e4a5f530f5fc391e6465b912d64316b0978ae17e4e2c98eb981963'
const PK_URL = '/wasm/audren_joinsplit.pk?v=2b22603e'
let cached: Promise<AudrenWasmProver> | null = null

export function getBrowserWasmProver(wasmUrl = WASM_URL, pkUrl = PK_URL): Promise<AudrenWasmProver> {
  return (cached ??= fetch(wasmUrl)
    .then(async (r) => {
      if (!r.ok) throw new Error(`WASM HTTP ${r.status}`)
      const b = new Uint8Array(await r.arrayBuffer())
      const h = [...new Uint8Array(await crypto.subtle.digest('SHA-256', b))].map((x) => x.toString(16).padStart(2, '0')).join('')
      if (h !== WASM_SHA) throw new Error(`WASM SHA mismatch: ${h}`)
      return AudrenWasmProver.init({ wasmBytes: b, pkUrl, verifyWasmHash: false })
    })
    .catch((e) => ((cached = null), Promise.reject(e))))
}

export async function warmBrowserWasmProver(wasmUrl = WASM_URL, pkUrl = PK_URL): Promise<void> {
  if (typeof Worker !== 'undefined') await callW({ type: 'warm', wasmUrl, pkUrl }, [], WARM_MS)
  else await getBrowserWasmProver(wasmUrl, pkUrl)
}

export async function proveJoinsplitInBrowser(
  witness: JoinSplitWitness,
  seed32?: Uint8Array,
  signal?: AbortSignal,
): Promise<{ result: JoinSplitProofResult; elapsedMs: number }> {
  if (typeof Worker !== 'undefined') {
    const wb = encodeJoinsplitWitness(witness)
    const s = seed32 ? new Uint8Array(seed32) : crypto.getRandomValues(new Uint8Array(32))
    try {
      const r = await callW({ type: 'prove', witnessBytes: wb, seed32: s }, [wb.buffer, s.buffer], PROVE_MS, signal)
      return { result: r.result!, elapsedMs: r.elapsedMs ?? 0 }
    } finally { wb.fill(0); s.fill(0) }
  }
  if (signal?.aborted) throw new Error('Aborted')
  const t0 = performance.now(), p = await getBrowserWasmProver()
  if (signal?.aborted) throw new Error('Aborted')
  try { return { result: p.proveJoinsplit(witness, seed32), elapsedMs: Math.round(performance.now() - t0) } }
  catch (e) { if (e instanceof WebAssembly.RuntimeError || (e instanceof Error && /poisoned|disposed/i.test(e.message))) cached = null; throw e }
}
