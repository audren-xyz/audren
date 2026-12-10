# Deploy Your Own Audren Gateway (`audren-gateway/v1`)

Audren is **100% gateway-agnostic** and **zero-crank**. Users can submit single Transaction v1 (`0x81`, `<= 4,096 B`) self-paid spends directly from their own wallet (or a one-time burner wallet) with zero intermediaries, use a hosted reference gateway, or point any wallet or SDK at an independent operator's **Audren Gateway**.

> **Cryptographic Posture:** Hash-based note ownership, hybrid post-quantum confidentiality for supported recipient memos, and classical BLS12-381 spend soundness.

A Gateway acts purely as an optional **Solana fee payer / cosigner** (`accounts[0]`) for Audren `Transact` (`0x14`) and `ExecViaEscrow` (`0x15`) transactions, separating the user's public wallet from the on-chain fee-payer field so users can transact with zero SOL. Gateways **never** receive user spending keys or user viewing keys, **never** take custody of user funds, and **never** require DEX aggregator API keys (wallets route Jupiter, DFlow, OKX, Titan, Bedrock, and bloXroute via `AudrenSwapRouter` and compose DeFi CPIs via `prepareExecViaEscrowAction`).

The standalone, non-opinionated Gateway reference implementation (`@audren-xyz/gateway-core@2.0.0`), normative specification (`spec/gateway-v1.md` + `spec/openapi.yaml`), signed OFAC screening publisher (`@audren-xyz/gateway-screening-publisher`), and 24-check conformance CLI (`@audren-xyz/gateway-conformance`) live in **[`audren-xyz/gateway`](https://github.com/audren-xyz/gateway)**.

---

## Standalone `audren-xyz/gateway` vs Bundled `apps/relay`

| Dimension | Standalone [`audren-xyz/gateway`](https://github.com/audren-xyz/gateway) (Recommended) | Bundled `apps/relay/` (in `audren-xyz/audren`) |
|---|---|---|
| Cluster scope | Single cluster per Worker (`CLUSTER="mainnet"` or `"devnet"`) | Multi-cluster (`?cluster=mainnet\|devnet`) |
| Hosted references | `https://gateway.audren.xyz` (Mainnet, `AUDREN_DEFAULT_GATEWAY_URL`), `https://devnet-gateway.audren.xyz` (Devnet, `AUDREN_DEFAULT_DEVNET_GATEWAY_URL`) | Un-deployed open-source multi-cluster template |
| Commercial fee models | All 4 (`free`, `onchain`, `offchain`, `hybrid`) + cold `FEE_OWNER_PUBKEY` | Hybrid self-paying + bounded sponsorship |
| Compliance & VIP hooks | Built-in opt-in GeoIP, API-Key/JWKS JWT, signed R2 OFAC screening, no-raw-IP audit, + Mode 3 pure-JS BLS12-381 VIP holdings gate | Core firewall & anti-abuse only |
| Audren firewall | `audren_pq1_*` PDAs (`rootsPda = CYEmGCa5K5bqPZnthwmea9gxn7m3hkG3tKLjoFf2ysVY`), tags `0x14`/`0x15`, calibrated CU budgets (`<= 1,400,000 CU`), 2-capsule X-Wing `cm2` fee verification | Matching core firewall |

---

## Cryptographic Privacy & Hybrid PQ Memo Blindness

- **Spending keys & shielded balances:** Never leave the user's device. The Gateway only receives unsigned `Transact` (`0x14`) or `ExecViaEscrow` (`0x15`) instructions plus optional `setupAtas` / allowlisted zero-signer `preInstructions`.
- **Hybrid PQ X-Wing & PQ symmetric memos:** Third-party recipient memos use 1-tx hybrid post-quantum **X-Wing** (`draft-connolly-cfrg-xwing-kem-11`: `ML-KEM-768` + `X25519`) archived in `KemEnvelopePage` (`AUDQKM01`), while self-owned deposits/change use PQ symmetric `nk`-keyed ChaCha20-Poly1305 and dynamic DeFi outputs/refunds use `AUDQDYN1`/`AUDQRFD1` XOR masks. When configured with a read-only `RELAYER_FVK_JSON`, the Gateway verifies shielded `cm2` fee notes exclusively by decapsulating the `1,120 B` X-Wing capsule on `cm2` (rejecting self-memos and dynamic memos) while remaining blind to other users' `cm0`/`cm1` memos and `payment_id` references.
- **Mode 3 Holdings Gate (`audren-balance-proof/v2`):** Pure-JS `@noble/curves/bls12-381` verification (zero WASM, 1 batched Solana RPC call, up to 8 subproofs `<= 16,384 B` header, rejecting retired VKs fail-closed). Verifying live `NullifierPDA` unspentness shares backing note nullifiers with the Gateway; users can rotate the note via a private `Transact` self-transfer to isolate future spends.

## Post-Quantum & Cryptographic Hardening for Gateway Operators

- **Hybrid PQ edge transport (`TLS 1.3 + X25519MLKEM768`) & non-P-256 CA chain:** Enforce **Minimum TLS Version = `1.3`** and **Always Use HTTPS** (closing TLS 1.2 `kRSA`), verify `X25519MLKEM768` (RFC 10024) negotiates, and route Cloudflare Workers via **Workers Routes (`<host>/*` + proxied `AAAA 100::`)** over Let's Encrypt Universal SSL (`YE2` `P-384` intermediate) rather than Workers Custom Domain `WE1` (`P-256` intermediate) ahead of Chrome's **March 15, 2027** `P-256` CA distrust deadline.
- **`VaultGuard` pre-flight & governance isolation:** The Core Firewall requires canonical writable `VaultGuard` PDAs (`audren_pq1_guard`) on public withdrawals and `ExecViaEscrow`, pre-flights per-mint rolling outflow caps (`429 OUTFLOW_CAP_EXCEEDED`), and rejects `InitPool` (`0x10`), `Deposit` (`0x12`), `RegisterKemKey` (`0x13`), `SetPaused` (`0x16`), `UpdatePool` (`0x17`), `TripSoundnessCanary` (`0x18`), and `ArchiveRoot` (`0x19`) from relayed traffic.
- **Auth algorithm policy (`T1` vs. `T3`):** Prefer **`AUTH_MODE="apikey"`** (constant-time `SHA-256`, zero ECC) under any 256-bit ECC advisory (such as NSA `PP-26-4956`), keep cold revenue in `FEE_OWNER_PUBKEY`, rotate hot `RELAYER_SECRETS_JSON` keys with dual-key overlap, and register Solana Native Recovery Keys (targeted March 31, 2027) once active. Full guide: [`docs/CRYPTOGRAPHIC_RESPONSE.md`](./CRYPTOGRAPHIC_RESPONSE.md).

---

## Quickstart: Interactive Policy Builder & CLI

Use **[`https://audren.xyz/gateways/`](https://audren.xyz/gateways/)** to generate `wrangler.prod.jsonc` and `.dev.vars`, or deploy from CLI (`Node >= 22.13`, `pnpm 10`):

```bash
git clone https://github.com/audren-xyz/gateway.git
cd gateway/cloudflare
npx --yes pnpm@10 install --frozen-lockfile
npx --yes pnpm@10 run typecheck && npx --yes pnpm@10 test
npx --yes pnpm@10 exec wrangler deploy --dry-run
npx --yes pnpm@10 run deploy
npx --yes @audren-xyz/gateway-conformance \
  --url https://audren-gateway.<your-subdomain>.workers.dev \
  --cluster mainnet
```

## Connect `@audren-xyz/sdk@2.0.1`

```ts
import {
  AUDREN_DEFAULT_GATEWAY_URL,
  AudrenGatewayClient,
  AudrenGatewayError,
  deriveGatewayHoldingsChallenge,
  encodeBalanceProofHeader,
  isGatewayVerifierDomainAllowed,
} from '@audren-xyz/sdk';
import { AudrenWasmProver } from '@audren-xyz/sdk/prover';

const gatewayUrl = AUDREN_DEFAULT_GATEWAY_URL; // or any custom https:// gateway URL
const gateway = new AudrenGatewayClient(gatewayUrl);
const info = await gateway.getInfo('mainnet');
console.log(info.spec, info.feeModel, info.relayerPubkey, info.rootsPda);

if (info.policy?.holdingsGate && info.policy.holdingsGate.challengeBucketSec !== null) {
  const gate = info.policy.holdingsGate;
  // Guard custom gateways: require verifierDomain to match the gateway hostname before proving.
  if (!isGatewayVerifierDomainAllowed(gatewayUrl, gate.verifierDomain)) {
    throw new Error(`Refusing untrusted verifierDomain ${gate.verifierDomain} for ${gatewayUrl}`);
  }
  const bucketSeconds = BigInt(gate.challengeBucketSec ?? 3600);
  const nowSec = BigInt(Math.floor(Date.now() / 1000));
  const bucketIndex = nowSec / bucketSeconds;
  const challenge = deriveGatewayHoldingsChallenge(gate.verifierDomain, gate.mint, bucketIndex);

  // Node 22+: AudrenWasmProver.init() auto-loads bundled wasm + .upk.
  // Browsers: pass { wasmUrl, pkUrl } or use createBrowserProverClient from '@audren-xyz/sdk/worker'.
  const prover = await AudrenWasmProver.init();
  try {
    const proof = prover.proveThresholdBalanceFromStore({
      keys,
      store,
      treeRaw,
      rootHistory,
      mint: gate.mint,
      minThreshold: BigInt(gate.minThreshold),
      verifierDomain: gate.verifierDomain,
      challenge,
      expiresAtUnix: Number((bucketIndex + 2n) * bucketSeconds),
    });
    const header = encodeBalanceProofHeader(proof);
    const vipGateway = new AudrenGatewayClient(gatewayUrl, { holdingsProof: header });
    const quote = await vipGateway.getFeeQuote({ op: 'transfer', poolId: 0, mint: gate.mint });
    // In `hybrid` mode, when sponsored quota is exhausted, `/v1/fee-quote` falls back automatically
    // to `billingMode: 'self_paying'` at the flat cost floor (`feeBps: 0`, `maxFeeBps: null`).
    console.log('Quote:', quote.billingMode, quote.relayerFee, quote.maxFeeBps);
  } catch (err) {
    if (err instanceof AudrenGatewayError) {
      // Audren is gateway-agnostic: fall back to Direct Self-Pay Transaction v1 (`0x81`).
      console.warn(`Gateway error (${err.code}); submit directly via Transaction v1.`);
    }
    throw err;
  } finally {
    prover.dispose();
  }
}
```
