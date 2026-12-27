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

## Wallet release checks

Use the browser sandbox for offline examples. For transactions, use Devnet and a dedicated test wallet. Record the starting public and private balances, the fees, any new account rent and the final balances. Never put a recovery seed, passphrase, claim URL or viewing key in a report.

- Check a narrow phone and a desktop. Navigate with the keyboard, deny clipboard access and test the manual copy fallback. Keep sensitive text hidden until the user chooses to reveal it.
- With clipboard access denied, select three payments for an Audit Bundle. Reveal the manual copy, remove a payment and turn off transaction signatures. The old copy should disappear. Copy again and verify exactly two receipts with no signatures. A failed refresh should keep the last receipts visible. If a selected receipt goes missing, sharing must wait for a retry or a new selection.
- Connect after entering a Shield amount. Wait for that wallet’s balance before enabling submission. With multiple token accounts, Max uses the default account. A first token deposit may pay rent for two shared accounts. Withdrawals do not refund that rent.
- Check a valid quote, an unavailable gateway and a token the gateway cannot price. Changing the route must preserve the intended payment. A blank custom URL cannot authorize a payment. Check the fee and total again if the quoted terms change.
- Choose Direct Self-Pay while disconnected. Check that Send, Claim Links and Withdraw offer a connection step. Connecting should keep the draft and leave payment submission to a separate action.
- For Direct Self-Pay, the public wallet advances at least 0.07 SOL for a one-note proof or 0.105 SOL for two notes. The public wallet also needs a 0.0009 SOL reserve. The approval shows the actual advance. Compare the confirmed SOL return with the receipt. Fees and rent for new shared accounts can reduce the return.
- Create and redeem a Claim Link, try it again, then load, pay from and close a Spending Card. Check both the public wallet and the Card after each step. Confirm that closed Cards stay closed.
- Add a new mint from the Card tab with a slow connection. Keep the previous Card visible until the token is ready. Pick a different Card before the request finishes and check that the request cannot override the newer selection.
- Check partial withdrawal, whole-note exit and a balance split across more than two notes. Verify the recipient credit, fees and remaining private balance. Leave an amount empty to confirm that only an explicit Max chooses the largest withdrawal.
- Edit a Shield amount or a proof minimum while a token is loading. The token can appear in the list without replacing the newer draft. Confirm the minimum stays in the same currency after the asset list reorders. If the selected mint disappears, the app must not substitute SOL for that proof.
- Start an offline balance proof during sync. Check a live one-note and two-note proof, edit the request and revoke a permission. A refresh must preserve a proof for unchanged terms. A changed request must clear the previous result.
- Paste a recipient, let the quote settle and type a trailing space. The fee should remain visible. Tap the withdrawal destination label to focus the field and confirm the destination changes only when you choose Use my wallet. Select the same Card asset from its menu and the asset list.
- Compare a slow Vault read, a failed read and a successfully synced empty Vault. Only the last should report an empty balance. A failed read should offer Retry sync and leave offline proofs available.
- On a narrow phone, use Actions to jump to the selected tab and check that the URL, network and draft are intact. Confirm that Unlock focuses the passphrase field on a locked Vault.
- After a swap quote failure, retry without retyping. Edit the amount, change the aggregator, then disconnect. Check that the old quote and any quote error disappear.
- Verify the production routes and WASM checksum after deploying. Public site checks do not establish that real payments settled. Check transaction outcomes and resulting balances on the selected network separately.
