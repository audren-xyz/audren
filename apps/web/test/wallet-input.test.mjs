import assert from "node:assert/strict";
import test from "node:test";
import { USDC_MINT, createBearerClaimLink } from "@audren-xyz/sdk";
import { loadLib, readSource } from "./helpers/load-lib.mjs";

const { directFundingShortfall, directProofAdvance, DIRECT_TOKEN_TAP, checkAmount, quotedDebit, formatBalance, shieldLimit, checkReference, parseStrictSlippageBps } = await loadLib("wallet-input");

test("An imported or exhausted Card permits replacement, never loading or paying", async () => {
  const { cardActions } = await loadLib("wallet-input");
  const asset = { isCardSupported: true };
  const active = { exists: true, tapEligibility: { exclusive: true } };
  assert.equal(cardActions(asset, active, true, true).canSpend, true);
  assert.equal(cardActions(asset, null, true, true).canSpend, false);
  for (const status of ["imported", "exhausted", "stale_generation", "unknown_origin"]) {
    const access = cardActions(asset, { exists: true, tapEligibility: { exclusive: false, status } }, true, true);
    assert.equal(access.canSpend, false);
    assert.equal(access.canOpen, true);
  }
  for (const [token, storage, locks] of [
    [asset, true, false], [asset, false, true], [{ isCardSupported: false }, true, true],
    [{ ...asset, detailsUnavailable: true }, true, true], [{ ...asset, transferFeeEpochUnknown: true }, true, true],
  ]) {
    const actions = cardActions(token, active, storage, locks);
    assert.equal(actions.canOpen, false);
    assert.equal(actions.canSpend, false);
  }
});

test("Card credits use one capped issuer fee and reject zero net loads and payments", async () => {
  const { cardIssuerEstimate } = await loadLib("wallet-input");
  const token = { isToken2022: true, hasTransferFee: true, transferFeeBps: 100, transferFeeMax: 10_000_000n };
  assert.deepEqual(cardIssuerEstimate(token, 350_000_000n), { bps: 100, fee: 3_500_000n, net: 346_500_000n, error: null });
  assert.equal(cardIssuerEstimate(token, 2_000_000_000n).net, 1_990_000_000n);
  assert.equal(cardIssuerEstimate(token, 101n).fee, 2n);
  assert.match(cardIssuerEstimate(token, 1n).error, /entire amount/);
  assert.equal(cardIssuerEstimate(token, 0n), null);
  for (const change of [{ transferFeeEpochUnknown: true }, { detailsUnavailable: true }, { transferFeeMax: 0n }, { isToken2022: false }]) {
    assert.equal(cardIssuerEstimate({ ...token, ...change }, 100n), null);
  }
});

test("Card debits and rounded credits agree with the Token-2022 LiteSVM payment and reclaim", async () => {
  // Same six-decimal inputs as litesvm_token2022_card_credits_match_the_wallet_estimates.
  const { cardIssuerEstimate } = await loadLib("wallet-input");
  const token = { isToken2022: true, hasTransferFee: true, transferFeeBps: 250, transferFeeMax: (2n ** 64n - 1n) / 4n };
  const loaded = cardIssuerEstimate(token, 4_000_000n).net;
  const payment = 350_001n;
  const gateway = 1_001n;
  assert.equal(loaded, 3_900_000n);
  assert.deepEqual(quotedDebit(payment, { feeLam: gateway, mint: "T22" }, loaded, 6, "T22", "Card"), {
    total: "0.351002 T22", error: null,
  });
  assert.equal(cardIssuerEstimate(token, payment).net, 341_250n);
  assert.equal(cardIssuerEstimate(token, gateway).net, 975n);
  assert.equal(cardIssuerEstimate(token, loaded - payment - gateway).net, 3_460_273n);
});

test("Shield keeps SOL for fees and page rent, without deducting SOL from token units", () => {
  assert.equal(shieldLimit(9_999_999n, true), 0n);
  assert.equal(shieldLimit(10_000_000n, true), 0n);
  assert.equal(shieldLimit(10_000_001n, true), 1n);
  assert.equal(shieldLimit(10_000_001n, true, 2n), 0n);
  assert.equal(shieldLimit(5_408_766_834n, true), 5_398_766_834n);
  assert.equal(shieldLimit(13_000_123n, true, 3_000_000n), 123n);
  assert.equal(shieldLimit(1n, false, 1_000_000n), 1n);
});

test("Invalid and blank drafts never enable a payment. Precision stays exact through u64", () => {
  for (const raw of ["", "  "]) assert.deepEqual(checkAmount(raw, 9), { amount: 0n, error: null, exceeds: false });
  for (const raw of ["0", ".0", "-1", "1e3", "1,20", "1.2.3", ".", "0.0000001", "18446744073709.551616"]) {
    const checked = checkAmount(raw, 6);
    assert.equal(checked.amount, 0n);
    assert.ok(checked.error);
    assert.doesNotMatch(checked.error, /u64/);
  }
  assert.equal(checkAmount("18446744073709.551615", 6).amount, (1n << 64n) - 1n);
  assert.equal(checkAmount(" .5 ", 9).amount, 500_000_000n);
  assert.match(checkAmount("1.1", 0).error, /whole number/);
  assert.match(checkAmount("0.123456789", 6).error, /6 decimal/);
  assert.equal(checkAmount("0.000000001", 9).amount, 1n);
});

test("Amount fields and withdrawals explain unsupported token precision and exact limits alike", async () => {
  const { parseStrictWebAmount } = await loadLib("withdrawal-plan");
  assert.equal(checkAmount("1", 18).amount, 10n ** 18n);
  for (const [raw, decimals, explanation] of [
    ["1", 19, /19 decimal places.*supports up to 18.*another token/],
    ["0.0000001", 6, /at most 6 decimal places/],
    ["1.2", 0, /whole number/],
    ["18446744073709.551616", 6, /at most 18446744073709\.551615/],
  ]) {
    const result = checkAmount(raw, decimals);
    assert.match(result.error, explanation);
    assert.equal(result.amount, 0n);
    assert.throws(() => parseStrictWebAmount(raw, decimals), { message: result.error });
  }
});

test("A one-unit overrun shows the exact usable limit, even below displayed precision", () => {
  const limit = { available: 1n, symbol: "SOL", source: "after reserving fees" };
  assert.equal(checkAmount(".000000001", 9, limit).amount, 1n);
  const over = checkAmount("0.000000002", 9, limit);
  assert.equal(over.exceeds, true);
  assert.equal(over.amount, 0n);
  assert.match(over.error, /0\.000000001 SOL.*reserving fees/);
});

test("The invoice counter agrees with the actual trimmed UTF-8 memo, including pasted text", () => {
  assert.equal(checkReference("  INV-2026-42  ").error, null);
  assert.equal(checkReference("🤝🤝123").bytes, 11);
  assert.equal(checkReference("🤝🤝123").error, null);
  assert.match(checkReference("PAY-00432567").error, /1 byte\./);
  assert.match(checkReference("🤝🤝🤝12").error, /3 bytes/);
  assert.equal(checkReference("  ").bytes, 0);
});

test("Swap slippage accepts exact boundaries and rejects fractional or exponential bps", () => {
  assert.equal(parseStrictSlippageBps("10"), 10);
  assert.equal(parseStrictSlippageBps(" 5000 "), 5000);
  for (const value of ["", "9", "5001", "10.5", "1e2", "NaN", "-100"]) {
    assert.throws(() => parseStrictSlippageBps(value), /10 to 5,000/);
  }
});

test("Shield Max respects the remaining vault capacity, issuer fee rounding and minimum net credit", async () => {
  const { maxShieldDebit, netShieldCredit } = await loadLib("wallet-input");
  const vault = { vaultTvlCap: 200n, trackedTvl: 110n, minDeposit: 10n };
  const free = { bps: 0 };
  assert.equal(maxShieldDebit(300n, vault, free), 90n);
  assert.equal(maxShieldDebit(300n, { ...vault, vaultTvlCap: 0n }, free), 300n);
  assert.equal(maxShieldDebit(300n, { ...vault, trackedTvl: 201n }, free), 0n);
  assert.equal(maxShieldDebit(9n, vault, free), 0n);
  assert.equal(maxShieldDebit(300n, vault, { bps: 1000 }), 101n);
  assert.equal(maxShieldDebit(300n, vault, { bps: 1000, max: 2n }), 92n);
  assert.equal(maxShieldDebit(300n, null, { bps: 10000 }), 0n);
  for (const bps of [0, 1, 100, 1250, 9999, 10000]) {
    for (const max of [undefined, 0n, 3n, 1000n]) {
      const fee = { bps, max };
      for (const remaining of [0n, 1n, 9n, 10n, 11n, 22n, 67n]) {
        const v = { ...vault, trackedTvl: 200n - remaining };
        const allowed = Array.from({ length: 121 }, (_, i) => BigInt(i)).filter((n) => {
          const net = netShieldCredit(n, fee);
          return net >= v.minDeposit && net <= remaining;
        });
        assert.equal(maxShieldDebit(120n, v, fee), allowed.at(-1) ?? 0n);
      }
    }
  }
});

test("Connecting to complete a draft keeps it, changing or disconnecting the account drops it", async () => {
  const { nextWalletSession } = await loadLib("wallet-input");
  const draft = { revision: 0, address: null };
  const first = nextWalletSession(draft, "Alice");
  assert.equal(first.revision, draft.revision);
  assert.equal(nextWalletSession(first, "Alice"), first);
  const changed = nextWalletSession(first, "Bob");
  assert.notEqual(changed.revision, first.revision);
  const disconnected = nextWalletSession(changed, null);
  assert.notEqual(disconnected.revision, changed.revision);
  const reconnected = nextWalletSession(disconnected, "Alice");
  assert.equal(disconnected.revision, reconnected.revision);
  assert.notEqual(first.revision, reconnected.revision);
});

test("Payment amounts preserve every unit through the fee, net credit and receipt", () => {
  const gross = 6_000_000n, fee = 385_743n;
  assert.equal(formatBalance(gross, 9), "0.006");
  assert.equal(formatBalance(fee, 9), "0.000385743");
  assert.equal(formatBalance(gross - fee, 9), "0.005614257");
  assert.equal(formatBalance(1n, 9), "0.000000001");
  assert.equal(formatBalance(18_446_744_073_709_551_615n, 9), "18,446,744,073.709551615");
  assert.equal(formatBalance(1000n, 0), "1,000");
  assert.equal(formatBalance(1n, 9, 4), "<0.0001");
});

test("An unread Vault cannot show a fee shortfall or advise combining notes", () => {
  const quote = { feeLam: 3_762_001n, mint: "SOL", selectedNotes: null };
  const check = (balance) => quotedDebit(100_000_000n, quote, balance, 9, "SOL", "Vault");
  assert.deepEqual(check(null), { total: null, error: null });
  assert.match(check(0n).error, /short by 0\.103762001 SOL/);
  assert.match(check(200_000_000n).error, /two notes/);
});

test("The fee counts against the right balance before sending, funding or tapping", () => {
  const quote = { feeLam: 486_841n, mint: "11111111111111111111111111111111", selectedNotes: null };
  const amount = 35_577_267n;
  const vault = (preview, available) => quotedDebit(amount, preview, available, 9, "SOL", "Vault");
  const over = vault(quote, amount);
  assert.equal(over.total, "0.036064108 SOL");
  assert.match(over.error, /short by 0.000486841 SOL.*Max/);
  assert.match(vault(quote, amount + quote.feeLam).error, /two notes/);
  assert.equal(vault({ ...quote, selectedNotes: 2 }, amount + quote.feeLam).error, null);
  assert.equal(vault({ ...quote, feeMint: "different" }, amount).total, null);
  assert.deepEqual(vault(null, amount), { total: null, error: null });
  const card = (feeLam) => quotedDebit(100n, { feeLam, mint: "usdc" }, 105n, 6, "USDC", "Card");
  assert.equal(card(5n).total, "0.000105 USDC");
  assert.equal(card(5n).error, null);
  assert.match(card(6n).error, /Card is short by 0.000001 USDC/);
  assert.deepEqual(card(0n), { total: null, error: null });
});

test("Overlapping Card status checks share rent reads, retry failures and expire by RPC client", async () => {
  const { cardRentReader } = await loadLib("card-rent");
  let time = 100, calls = 0;
  const rpc = { async getMinimumBalanceForRentExemption(size) {
    calls++;
    if (size === 16 && calls === 2) throw new Error("temporarily unavailable");
    return BigInt(size + 128) * 2575n;
  } };
  const read = cardRentReader(rpc, () => time);
  const pending = read();
  assert.equal(pending, read());
  assert.deepEqual(await pending, { rent: 1_112_400n, retainedRent: null });
  assert.deepEqual(await read(), { rent: 1_112_400n, retainedRent: 370_800n });
  await read();
  assert.equal(calls, 4);
  await cardRentReader(rpc, () => time)();
  assert.equal(calls, 6);
  time += 30_000;
  await read();
  assert.equal(calls, 8);
});

test("Direct Self-Pay shows the reserve even when the wallet covers the advance", () => {
  const one = directProofAdvance(false);
  const message = directFundingShortfall(one, 70_500_000n);
  assert.match(message.reason, /needs at least 0\.0709 SOL.*0\.07 SOL advance.*0\.0009 SOL reserve/);
  assert.match(message.action, /has 0\.0705 SOL.*Add 0\.0004 SOL/);
  assert.equal(directFundingShortfall(one, null), null);
  for (const advance of [one, directProofAdvance(true), DIRECT_TOKEN_TAP.existing, DIRECT_TOKEN_TAP.create, 124_567_890n]) {
    assert.equal(directFundingShortfall(advance, advance + 900_000n), null);
    assert.match(directFundingShortfall(advance, advance + 899_999n).action, /Add 0\.000000001 SOL/);
  }
});

test("Direct Self-Pay previews use the actual funding floors for one note, two notes and token taps", () => {
  assert.equal(formatBalance(directProofAdvance(false), 9), "0.07");
  assert.equal(formatBalance(directProofAdvance(true), 9), "0.105");
  assert.equal(formatBalance(DIRECT_TOKEN_TAP.existing, 9), "0.005");
  assert.equal(formatBalance(DIRECT_TOKEN_TAP.create, 9), "0.01");
});

test("A first token deposit pays for both shared accounts using live rent and the right extension size", async () => {
  const { tokenSetupRent } = await loadLib("wallet-input");
  const sizes = [];
  const rpc = { getMinimumBalanceForRentExemption: async (size) => {
    sizes.push(size);
    return BigInt(size + 128) * 2_575n;
  } };
  assert.equal(await tokenSetupRent(rpc, false), 1_825_675n);
  assert.equal(await tokenSetupRent(rpc, true), 1_859_150n);
  assert.deepEqual(sizes, [288, 165, 288, 178]);
  await assert.rejects(tokenSetupRent({ getMinimumBalanceForRentExemption: async () => { throw new Error("unavailable"); } }, false));
});

test("Every form of claim link the app opens is taken out of the address bar, and nothing else is", async () => {
  const { carriesClaimLink } = await loadLib("wallet-input");
  const { link } = createBearerClaimLink({ mint: USDC_MINT, decimals: 6 });
  for (const hash of [`#claim=${link}`, `#link=${link}`, `#${link}`, `#/${link}`, `#x=1&claim=${link}`, "#claim=damaged", "#link="]) assert.equal(carriesClaimLink(hash), true, hash.slice(0, 12));
  for (const hash of ["", "#", "#actions", "#receipt-check", "#verify=audtx1abc", "#sample-receipt"]) assert.equal(carriesClaimLink(hash), false, hash);

  const source = readSource("components/DemoExperience.tsx");
  assert.doesNotMatch(source, /hash\.includes\("claim="\)/);
  assert.equal(source.match(/clearClaimFragment\(\);/g)?.length, 1, "on Dismiss");
  assert.equal(source.match(/clearClaimFragment\(freshInsp\.link\);/g)?.length, 1, "after a claim, for the link that was claimed");
});

test("Results name their network, and devnet results say that the tokens have no value", async () => {
  const { networkStatement } = await loadLib("network-label");
  assert.equal(networkStatement("mainnet-beta"), "On Solana Mainnet.");
  assert.match(networkStatement("devnet"), /Devnet.*no value/);
  assert.match(readSource("components/DemoExperience.tsx"), /networkStatement\(cluster\)/);
  assert.equal(readSource("components/demo/DemoDisclosureViews.tsx").match(/\{!offline && <div[^\n]*networkStatement\(cluster\)/g)?.length, 3);
});

test("Every text about the passphrase says what it does not protect", async () => {
  const { PASSPHRASE_LIMIT_NOTE } = await loadLib("sealed-storage");
  assert.match(PASSPHRASE_LIMIT_NOTE, /before the passphrase was set.*set the passphrase first.*different seed/);
  const source = readSource("components/DemoExperience.tsx");
  // The import, the notice after setting it, and the description of the lock.
  assert.equal(source.match(/PASSPHRASE_LIMIT_NOTE/g)?.length, 3);
  assert.doesNotMatch(source, /does not open your seed without the passphrase|made while the lock is on also needs/);
});
