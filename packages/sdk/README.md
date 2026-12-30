# `@audren-xyz/sdk` (`v2.1.0`)

TypeScript SDK for [Audren](https://audren.xyz), private payments on Solana. It runs in Node 22+ and in browsers, makes its proofs on the user's own device, and needs nothing but a Solana RPC: no account, no indexer, no gateway.

```bash
npm install @audren-xyz/sdk@2.1.0
```

```ts
import { AudrenWallet, SolanaRpcClient, formatTokenAmount, recoverWalletPortfolio } from "@audren-xyz/sdk";

const rpc = new SolanaRpcClient(process.env.RPC_URL ?? "https://api.mainnet-beta.solana.com");

// 32 random bytes are the whole wallet. Whoever has them can spend, so store them encrypted.
const wallet = AudrenWallet.generate();
console.log("Pay me privately at", wallet.fullAddress());

// Everything a seed owns, read from the chain.
const { vault, warnings } = await recoverWalletPortfolio(wallet, rpc);
for (const { symbol, mint, totalAtomic, decimals } of vault.balancesByAsset) {
  console.log(symbol ?? mint ?? "unknown token", decimals === undefined ? totalAtomic : formatTokenAmount(totalAtomic, decimals));
}
for (const warning of warnings) console.warn(warning);
```

## What do you want to do?

Each link leads to finished functions that you can copy:

| | |
|---|---|
| Move tokens into a private wallet | [Section 2](https://github.com/audren-xyz/audren/blob/main/docs/INTEGRATION_GUIDE.md#2-put-tokens-into-a-private-wallet) |
| Pay somebody privately, withdraw | [Section 3](https://github.com/audren-xyz/audren/blob/main/docs/INTEGRATION_GUIDE.md#3-pay-a-person-privately) |
| Get paid, run a shop, recover a wallet | [Section 4](https://github.com/audren-xyz/audren/blob/main/docs/INTEGRATION_GUIDE.md#4-get-paid-read-balances-recover-everything) |
| Everyday payments without proofs; links that hold money | [Section 5](https://github.com/audren-xyz/audren/blob/main/docs/INTEGRATION_GUIDE.md#5-spending-cards-and-claim-links) |
| Swap, or use another Solana program, privately | [Section 6](https://github.com/audren-xyz/audren/blob/main/docs/INTEGRATION_GUIDE.md#6-swap-or-use-another-solana-program-privately) |
| Let somebody else pay the network fee | [Section 7](https://github.com/audren-xyz/audren/blob/main/docs/INTEGRATION_GUIDE.md#7-let-a-gateway-send-for-you), and [how not to trust them](https://github.com/audren-xyz/audren/blob/main/docs/INTEGRATION_GUIDE.md#7b-using-a-gateway-without-trusting-it) |
| Prove a payment or a balance | [Section 8](https://github.com/audren-xyz/audren/blob/main/docs/INTEGRATION_GUIDE.md#8-show-somebody-a-payment-an-account-or-a-balance) |
| Do it without this SDK | [Section 9](https://github.com/audren-xyz/audren/blob/main/docs/INTEGRATION_GUIDE.md#9-zero-sdk-raw-solana-integration-direct-rpc--published-idls) |

## Entry points

| Import | What for |
|---|---|
| `@audren-xyz/sdk` | Everything |
| `@audren-xyz/sdk/prover`, `@audren-xyz/sdk/worker` | Only the prover, or only its client for a web worker, for code that needs nothing else |
| `@audren-xyz/sdk/wasm/audren_prover.wasm` | The prover itself (about 650 KB). Serve it with your app; the SDK compares it with a hash it knows before use |
| `@audren-xyz/sdk/idl` | Codama and Anchor IDL of the program |

The `ix…` functions return plain data that fits `@solana/kit` and `@solana/web3.js` ([how](https://github.com/audren-xyz/audren/blob/main/docs/INTEGRATION_GUIDE.md#1-set-up)).

License: Apache-2.0
