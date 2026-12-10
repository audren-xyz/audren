/**
 * Route availability, SEO/AI-agent discovery (llms.txt, JSON-LD, robots.txt, sitemap.xml),
 * copy hygiene, and WASM / Web Worker artifact verifier for the Audren static export +
 * Cloudflare Worker.
 *
 * Usage:
 *   BASE_URL=http://127.0.0.1:3040 pnpm --dir apps/web e2e:ui
 */

const BASE_URL = (process.env.BASE_URL ?? 'http://127.0.0.1:3040').replace(/\/+$/, '')

const ROUTES = [
  '/',
  '/how-it-works/',
  '/compare/',
  '/gateways/',
  '/architecture/',
  '/developers/',
  '/demo/',
  '/faq/',
  '/privacy/',
  '/terms/',
] as const

const FORBIDDEN_SNIPPETS = [
  ['Mainnet', 'Beta'].join('-'),
  'BN254',
  'bn254',
  'SIMD-0388',
  'SIMD-0385',
  'pairing ready',
  'Audren v2',
  'Audren v1',
  'legacy v1',
  'retired v1',
  'solVaultPda',
  'DepositSol',
  'DepositSpl',
  'audren_v2_',
  'alt_bn128',
  'Hermez',
  'SubtreePage',
  '17,861',
  '3,927,280',
  ['Publish', 'Checkpoint'].join(''),
  ['AUD1', 'CK01'].join(''),
  ['audren_', 'ckpt'].join(''),
  ['/v1/', 'checkpoint'].join(''),
  ['ckpt_', 'interval'].join(''),
  ['max_ckpt', '_age'].join(''),
] as const

async function main() {
  for (const route of ROUTES) {
    const res = await fetch(`${BASE_URL}${route}`)
    if (!res.ok) {
      throw new Error(`Route ${route} returned HTTP ${res.status}`)
    }
    const html = await res.text()
    if (!html.includes('Audren')) {
      throw new Error(`Route ${route} missing expected Audren title/copy`)
    }
    if (!html.includes('application/ld+json')) {
      throw new Error(`Route ${route} missing Schema.org JSON-LD`)
    }
    if (route === '/faq/' && !html.includes('"@type":"FAQPage"')) {
      throw new Error('Route /faq/ missing FAQPage JSON-LD')
    }
    for (const forbidden of FORBIDDEN_SNIPPETS) {
      if (html.includes(forbidden)) {
        throw new Error(`Route ${route} contains disallowed string: ${forbidden}`)
      }
    }
  }

  const DISCOVERY_CHECKS: ReadonlyArray<readonly [string, readonly string[]]> = [
    ['/llms.txt', ['AUDRBK6kVkQoEGm3EB7swd34SUPqrHZeNEkB5vZWVSv3']],
    ['/llms-full.txt', ['audren-gateway/v1']],
    ['/robots.txt', ['Disallow: /api/', 'Sitemap: https://audren.xyz/sitemap.xml']],
    ['/sitemap.xml', ['https://audren.xyz/llms.txt']],
    ['/manifest.webmanifest', ['"name": "Audren"']],
  ]
  for (const [docPath, markers] of DISCOVERY_CHECKS) {
    const res = await fetch(`${BASE_URL}${docPath}`)
    if (!res.ok) {
      throw new Error(`Discovery artifact ${docPath} returned HTTP ${res.status}`)
    }
    const body = await res.text()
    for (const mustInclude of markers) {
      if (!body.includes(mustInclude)) {
        throw new Error(`Discovery artifact ${docPath} missing expected marker: ${mustInclude}`)
      }
    }
    for (const forbidden of FORBIDDEN_SNIPPETS) {
      if (body.includes(forbidden)) {
        throw new Error(`Discovery artifact ${docPath} contains disallowed string: ${forbidden}`)
      }
    }
  }

  for (const assetPath of ['/favicon.ico', '/apple-touch-icon.png', '/icon.svg', '/logo.png', '/og-image.png'] as const) {
    const res = await fetch(`${BASE_URL}${assetPath}`)
    if (!res.ok) {
      throw new Error(`Required icon/brand asset ${assetPath} returned HTTP ${res.status}`)
    }
  }

  if (BASE_URL.startsWith('https://')) {
    const slashRes = await fetch(`${BASE_URL}/developers`, { redirect: 'manual' })
    if (slashRes.status !== 301 || !slashRes.headers.get('location')?.endsWith('/developers/')) {
      throw new Error(`Expected 301 /developers -> /developers/, got ${slashRes.status} -> ${slashRes.headers.get('location')}`)
    }
    const mdRes = await fetch(`${BASE_URL}/`, { headers: { accept: 'text/markdown' } })
    if (
      !mdRes.ok ||
      !mdRes.headers.get('content-type')?.startsWith('text/markdown') ||
      !(await mdRes.text()).includes('AUDRBK6kVkQoEGm3EB7swd34SUPqrHZeNEkB5vZWVSv3')
    ) {
      throw new Error(`Accept: text/markdown on ${BASE_URL}/ did not return Audren Markdown index`)
    }
  }

  const wasmRes = await fetch(`${BASE_URL}/wasm/audren_circuits.wasm`)
  if (!wasmRes.ok) {
    throw new Error(`/wasm/audren_circuits.wasm returned HTTP ${wasmRes.status}`)
  }
  const wasmBytes = new Uint8Array(await wasmRes.arrayBuffer())
  if (wasmBytes.byteLength < 500_000 || wasmBytes[0] !== 0x00 || wasmBytes[1] !== 0x61) {
    throw new Error(`Invalid WASM binary header or size (${wasmBytes.byteLength} bytes)`)
  }
  const workerRes = await fetch(`${BASE_URL}/wasm/prover-worker.js`)
  if (!workerRes.ok) {
    throw new Error(`/wasm/prover-worker.js returned HTTP ${workerRes.status}`)
  }
  const workerJs = await workerRes.text()
  if (
    !workerJs.includes('wasm_prove_joinsplit') ||
    !workerJs.includes('wasm_load_pk_uncompressed') ||
    !workerJs.includes('?v=b40616d4') ||
    !workerJs.includes('?v=4a4eb5d8') ||
    !workerJs.includes('WebAssembly.RuntimeError')
  ) {
    throw new Error('Invalid or stale /wasm/prover-worker.js payload')
  }
  console.log(
    `Audren Web UI route, SEO/llms.txt/JSON-LD, WASM (${wasmBytes.byteLength} B), & Web Worker check PASSED (${ROUTES.length} routes + ${DISCOVERY_CHECKS.length} discovery endpoints)`,
  )
}

main().catch((err) => {
  console.error(err)
  process.exit(1)
})
