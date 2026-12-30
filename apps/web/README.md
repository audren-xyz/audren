# Audren Web App (`audren.xyz`)

Static-export Next.js 16 site + Cloudflare Worker (`worker/index.ts`) hosting the Audren landing page, interactive guides (`/how-it-works/`), comparison matrix (`/compare/`), Shielded Wallet, Proof Permissions & Browser Sandbox (`/demo/`), Gateway Policy Builder (`/gateways/`), 4-SDK Developer hub (`/developers/`), and full protocol specification (`/architecture/`).

## Local Development & Verification

```bash
# Build local @audren-xyz/sdk prerequisite once (apps/web links file:../../packages/sdk):
CI=1 npx --yes pnpm@10 --dir ../../packages/sdk install --frozen-lockfile
CI=1 npx --yes pnpm@10 --dir ../../packages/sdk build

# Then install, run, check, and dry-run apps/web:
CI=1 npx --yes pnpm@10 install --frozen-lockfile
CI=1 npx --yes pnpm@10 dev
CI=1 npx --yes pnpm@10 check
CI=1 npx --yes pnpm@10 deploy:dry-run
```

## Solana RPC

The Worker needs one RPC endpoint for each network: `MAINNET_RPC_URL` and `DEVNET_RPC_URL`. There is no default, because Solana's public endpoints answer 403 to every request from a Cloudflare Worker. Without a setting, `/api/rpc/mainnet` or `/api/rpc/devnet` answers 501 and names the one that is missing.

- Deployed: `npx wrangler secret put MAINNET_RPC_URL`, then the same for `DEVNET_RPC_URL`. Add `--config wrangler.prod.jsonc` if you use one.
- `wrangler dev`: put both in `.dev.vars`, which git ignores. RPC addresses often contain a key, so keep them out of tracked files.

## Wallet release checks

Use the browser sandbox for offline examples. For transactions, use Devnet and a dedicated test wallet. Record the starting public and private balances, the fees, any new account rent and the final balances. Never put a recovery seed, passphrase, claim URL or viewing key in a report.

- Check a narrow phone and a desktop. Navigate with the keyboard, deny clipboard access and test the manual copy fallback. Keep sensitive text hidden until the user chooses to reveal it.
- With clipboard access denied, select three payments for an Audit Bundle. Reveal the manual copy, remove a payment and turn off transaction signatures. The old copy should disappear. Copy again and verify exactly two receipts with no signatures. A failed refresh should keep the last receipts visible. If a selected receipt goes missing, sharing must wait for a retry or a new selection.
- Connect after entering a Shield amount. Wait for that wallet’s balance before enabling submission. With multiple token accounts, Max uses the default account. A first token deposit may pay rent for two shared accounts. Withdrawals do not refund that rent.
- Check a valid quote, an unavailable gateway and a token the gateway cannot price. Changing the route must preserve the intended payment. A blank custom URL cannot authorize a payment. Check the fee and total again if the quoted terms change.
- Choose Direct Self-Pay while disconnected. Check that Send, Claim Links and Withdraw offer a connection step. Connecting should keep the draft and leave payment submission to a separate action.
- For Direct Self-Pay, the public wallet advances at least 0.07 SOL for a one-note proof or 0.105 SOL for two notes. The public wallet also needs a 0.0009 SOL reserve. The approval shows the actual advance. Compare the confirmed SOL return with the receipt. Fees and rent for new shared accounts can reduce the return.
- Register receiving keys. The extension must show a text that names the Solana address, the program, the network and the key ID. Reject it once: nothing may be sent. After registering, open another Vault with the same Solana wallet. The page must say that this address belongs to another Vault, and still offer the `audpq1…` address, which needs no registration. Switching an entry off is permanent, so the page must say so before the approval.
- Pay a registered Solana address, its `aud1…` address and an `audpq1…` address. All three must reach the same Vault. An address that is not registered, one that is switched off and one with a wrong signature must each stop with their own reason before a proof is made.
- Verify a viewing key and a receipt without a recipient, with the right one and with another one. Only the right one may show "Verified".
- Export a watch-only key as a file and check it in another browser. Spent payments must show as spent, and the balance must be described as a lower bound. Change one character in the middle of the key: the check must refuse it.
- Load a SOL Card whose inactivity timeout has passed. The load must stop before anything is sent and name the way out.
- Create and redeem a Claim Link, try it again, then load, pay from and close a Spending Card. Check both the public wallet and the Card after each step. Confirm that closed Cards stay closed.
- Open the same seed in a second browser. It must find the first browser’s Cards with their balances and offer to close them, but not to pay with them. A new Card made there must have another number and another address.
- On an imported or exhausted Card, verify that there is no Load or Pay action. Review closure, check the return and rent, then cancel. Switching Cards also retires the confirmation. Check both closure options and the warning about two wallet approvals. A browser without persistent storage or Web Locks can reclaim but cannot offer a replacement.
- Interrupt a token refresh while a Card fee warning is on screen. The approval must wait and explain how to recover. An empty Vault should offer a retry without treating the token as unsupported.
- Try a Token-2022 Card with an issuer fee. Confirm both load and payment show the expected net credit and block a transfer if the fee takes it all. Fail a token refresh and check that the drafts and Reclaim remain available while Max, Load and Pay wait for current terms. Retry and check the amounts again.
- Interrupt the issuer fee lookup on Withdraw. Verify that the recipient total waits for a fresh read and unchanged rates are not described as a price change. A changed rate or cap must require a second review.
- Shield a Token-2022 token with an issuer fee. The form must show the net Vault credit before the approval. If the fee changes in between, nothing is signed and the new net amount appears. After the approval, the success message names an amount only once the Vault found the deposit, and the deposit shows without waiting for the next refresh.
- Open the wallet with site storage blocked, so that the seed is not saved. No receiving address, QR or viewing key may be available until the seed is backed up. Restore a seed in the same state: the page must say that it was not stored.
- Shield, pay on the self-pay route and register receiving keys with a real wallet extension, not a stand-in. Phantom adds checks of its own to what it signs, and signs version 1 transactions only through the Wallet Standard interface. Leave one approval open for more than a minute before you confirm it: the page must ask again, and nothing from the late approval may be sent.
- Switch the account in the wallet extension during a recipient review, a Card review, a Claim Link check and before an approval. Nothing of the previous account may stay on screen, and nothing may be signed with the new one without a new review.
- Add a new mint from the Card tab with a slow connection. Keep the previous Card visible until the token is ready. Pick a different Card before the request finishes and check that the request cannot override the newer selection.
- Check partial withdrawal, whole-note exit and a balance split across more than two notes. Verify the recipient credit, fees and remaining private balance. Leave an amount empty to confirm that only an explicit Max chooses the largest withdrawal.
- Edit a Shield amount or a proof minimum while a token is loading. The token can appear in the list without replacing the newer draft. Confirm the minimum stays in the same currency after the asset list reorders. If the selected mint disappears, the app must not substitute SOL for that proof.
- Start an offline balance proof during sync. Check a live one-note and two-note proof, edit the request and revoke a permission. A refresh must preserve a proof for unchanged terms. A changed request must clear the previous result.
- Paste a recipient, let the quote settle and type a trailing space. The fee should remain visible. Tap the withdrawal destination label to focus the field and confirm the destination changes only when you choose Use my wallet. Select the same Card asset from its menu and the asset list.
- Set a passphrase and read the notice: a seed stored before it was set is not fully protected. Paste more than 1,024 characters into a proof purpose. The field must stop at the limit and say so.
- Open claim links as `#claim=`, `#link=` and `#audb1…`. Dismissing or claiming must clear the address bar each time. Payments and checks on Devnet must say that the tokens have no value.
- With the Vault locked, wait for the public pool to sync. Unlock with a slow connection. Wallet, Prove a balance and Share receipts should wait for this Vault’s own notes before showing a balance or an empty history. After a failed refresh, retry and check that submission stays disabled until a successful read.
- Switch tabs while Add is checking a mint. A valid token should join the list without interrupting the new draft. For an invalid address or missing token, keep the original input and show the reason beside it. After the first successful read, changing the proof recipient or duration should keep the displayed minimum and currency through a refresh.
- Change the recipient or duration before the first read without entering an amount. A Vault holding only 2 USDC should suggest 1 USDC once loaded. Explicit choices, including a sample run, take precedence. Choosing a minimum equal to the entire token balance should explain what the verifier sees. Test the smaller suggestion and a one-lamport balance where no smaller positive amount exists.
- Fail a refresh with a suggested 1 USDC. The offline sample should still use 1 USDC. Live proof and Max must wait for a successful retry. Select an empty 18-decimal token and check its offline proof without editing the suggested amount.
- Select a token outside the built-in registry. Interrupt the mint lookup and the pool listing separately. Keep the token, amount, receipts and offline sample available without publishing an old public balance. A successful retry should restore live actions. A completed read that confirms the mint is absent must leave it unavailable.
- While the pool list is unavailable, check that Shield still invites connection without claiming a public balance failed to load. Connect a wallet and refresh again. A previously listed public token should keep its name and draft without inheriting old balances or another wallet’s own tokens. Retry after the pool list recovers.
- From a guided offline proof, open Wallet, interrupt a token or Vault refresh, then go Back. The sample should still run without a wallet retry button or an unlock prompt.
- In a local Gateway Policy Builder with a disposable operator, cancel and confirm a key replacement. A delayed copy or clipboard refusal for the old key must never mark the new key as saved. Show funding instructions only after the new key is saved.
- Compare a slow Vault read, a failed read and a successfully synced empty Vault. Only the last should report an empty balance. A failed read should offer Retry sync and leave offline proofs available.
- On a narrow phone, use Actions to jump to the selected tab and check that the URL, network and draft are intact. Confirm that Unlock focuses the passphrase field on a locked Vault.
- Leave a swap quote on screen for more than a minute, then execute. The app must fetch a new quote and send nothing. Execute again: the wallet tries the route out on Solana before it asks for an approval. A swap into a token that is new to Audren first asks for one extra approval, its registration. A swap into a token whose vault needs its operator’s signature must stop at the quote.
- Let a swap settlement fail, for example with a very small slippage limit. The input must return to the Vault without waiting for the swap to expire, and the page must show a new quote without the aggregator that failed. Reload the page while a swap is open: it must still be listed and can be cancelled by hand.
- Point `DEVNET_RPC_URL` of a local Worker at a Mainnet endpoint. The wallet must say that the endpoint is on another network and send nothing.
- After a swap quote failure, retry without retyping. Edit the amount, change the aggregator, then disconnect. Check that the old quote and any quote error disappear.
- Verify the production routes and WASM checksum after deploying. Public site checks do not establish that real payments settled. Check transaction outcomes and resulting balances on the selected network separately.
