// The examples in README.md and docs/INTEGRATION_GUIDE.md are what people copy. They are typechecked exactly as printed, and
// the guide's functions run here with real proofs against a mock chain, also when things go wrong.
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { fileURLToPath, pathToFileURL } from "node:url";
import * as sdk from "../dist/index.js";
import { MockChain } from "./mock-chain.mjs";

const root = fileURLToPath(new URL("..", import.meta.url));
const IMPORT = /^import \{([\s\S]*?)\} from "([^"]+)";\n/gm;

/** All `ts` blocks of a document as one module, the way a reader pastes them: imports first, each name once. */
function moduleOf(markdown) {
  const blocks = [...markdown.matchAll(/^```ts\n([\s\S]*?)^```$/gm)].map((m) => m[1]);
  const imports = new Map();
  for (const [, names, from] of blocks.join("").matchAll(IMPORT)) {
    for (const name of names.split(",").map((n) => n.trim()).filter(Boolean)) imports.set(name, from);
  }
  const code = blocks.join("\n").replace(IMPORT, "");
  assert.doesNotMatch(code, /^import /m, "write imports as `import { … } from \"…\";`");
  for (const name of imports.keys()) assert.match(code, new RegExp(`\\b${name.replace("type ", "")}\\b`), `${name} is imported and never used`);
  const names = [...code.matchAll(/^(?:async function|function|const) (\w+)/gm)].map((m) => m[1]);
  return [...imports].map(([name, from]) => `import { ${name} } from "${from}";\n`).join("") + code + `\nexport { ${names.join(", ")} };\n`;
}

// Only the SDK is checked and run: the packages below are not among its dependencies.
const OTHERS = `
declare module "@solana/kit";
declare module "@solana/web3.js";
declare module "node:fs" {
  export function existsSync(path: string): boolean;
  export function readFileSync(path: string | URL): Uint8Array;
  export function readFileSync(path: string | URL, encoding: "utf8"): string;
  export function writeFileSync(path: string, data: string, options: { flush: boolean }): void;
}
declare const process: { env: Record<string, string | undefined> };
declare const Buffer: any;
`;
const STUBS = {
  "@solana/kit": "export const AccountRole = {}, address = (a) => a, createSolanaRpc = () => ({}), getProgramDerivedAddress = () => {};",
  "@solana/web3.js": "export class PublicKey {} export class TransactionInstruction {}",
};

/** Typechecks the examples of a document and returns the path of the module they make. */
function compile(t, path) {
  const dir = mkdtempSync(join(tmpdir(), "audren-guide-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  for (const [name, code] of Object.entries(STUBS)) {
    mkdirSync(join(dir, "node_modules", name), { recursive: true });
    writeFileSync(join(dir, "node_modules", name, "package.json"), JSON.stringify({ name, type: "module", exports: "./index.js" }));
    writeFileSync(join(dir, "node_modules", name, "index.js"), code);
  }
  mkdirSync(join(dir, "node_modules/@audren-xyz"));
  symlinkSync(root, join(dir, "node_modules/@audren-xyz/sdk"), "junction");
  writeFileSync(join(dir, "package.json"), '{ "type": "module" }');
  writeFileSync(join(dir, "others.d.ts"), OTHERS);
  writeFileSync(join(dir, "guide.ts"), moduleOf(readFileSync(join(root, path), "utf8")));
  writeFileSync(join(dir, "tsconfig.json"), JSON.stringify({
    compilerOptions: {
      target: "ES2023", module: "NodeNext", lib: ["ES2023", "DOM", "DOM.Iterable"], types: [], strict: true, skipLibCheck: true,
      paths: { "@audren-xyz/sdk": [join(root, "dist/index.d.ts")] },
    },
    files: ["others.d.ts", "guide.ts"],
  }));
  try {
    execFileSync(join(root, "node_modules/.bin/tsc"), ["-p", dir], { encoding: "utf8", stdio: "pipe" });
  } catch (error) {
    assert.fail(`${error.stdout}${error.stderr}`);
  }
  return join(dir, "guide.js");
}

test("the examples of README.md typecheck as printed", (t) => void compile(t, "README.md"));

const SOL = sdk.SYSTEM_PROGRAM_ID;
const [TOKEN, FEE_TOKEN] = [71, 72].map((byte) => sdk.base58Encode(new Uint8Array(32).fill(byte)));

test("the functions of the integration guide do what it says", async (t) => {
  const file = compile(t, "../../docs/INTEGRATION_GUIDE.md");
  const dir = join(file, "..");
  const realFetch = globalThis.fetch;
  t.after(() => { globalThis.fetch = realFetch; });
  const chain = new MockChain(await sdk.AudrenWasmProver.fromBytes(readFileSync(join(root, "wasm/audren_prover.wasm"))));
  globalThis.fetch = chain.fetch;
  chain.addToken(TOKEN, { decimals: 6 });
  chain.addToken(FEE_TOKEN, { decimals: 4, feeBps: 100 });
  chain.giveToken(chain.exchange, TOKEN, 10n ** 12n);
  chain.giveToken(chain.exchange, FEE_TOKEN, 0n);

  /** The guide's code as `name` runs it. Another `device` has the same seed and none of the files. */
  const start = async (name, device = "") => {
    const payer = sdk.createEd25519Signer(sdk.sha256Slices(sdk.utf8(name)));
    const keypair = join(dir, `${name}.json`);
    writeFileSync(keypair, JSON.stringify([...sdk.sha256Slices(sdk.utf8(name)), ...sdk.base58Decode(payer.publicKey)]));
    Object.assign(process.env, {
      RPC_URL: "https://rpc.example", GATEWAY_URL: "https://gateway.example", KEYPAIR: keypair, AUDREN_SEED: sdk.bytesToHex(sdk.sha256Slices(sdk.utf8(`${name}'s seed`))),
      CARD_FILE: join(dir, `${name}${device}-card.json`), LINK_FILE: join(dir, `${name}${device}-links.json`),
    });
    return import(`${pathToFileURL(file)}?${name}${device}`);
  };
  const [alice, bob] = [await start("alice"), await start("bob")];
  chain.leader = bob.payer.publicKey;
  for (const { payer } of [alice, bob]) chain.giveSol(payer.publicKey, 10n ** 11n);
  chain.giveToken(alice.payer.publicKey, FEE_TOKEN, 1_000_000n);

  const notesOf = async ({ loadToken, wallet, syncLedger }, mint) => {
    const { assetId } = await loadToken(mint);
    return wallet.recoverFromLedger(await syncLedger()).unspent.filter((n) => String(n.assetId) === String(assetId)).map((n) => n.amount);
  };
  const total = async (who, mint) => (await notesOf(who, mint)).reduce((sum, amount) => sum + amount, 0n);
  const isTag = (tag, mode) => (instructions) =>
    instructions.some((ix) => ix.programId === sdk.DEFAULT_PROGRAM_ID && ix.data[0] === tag && (mode === undefined || ix.data[1] === mode));
  const [isSpend, isSettle, isOpen] = [isTag(sdk.IX_TAG.SpendMasp), isTag(sdk.IX_TAG.SettleDefiEscrow), isTag(sdk.IX_TAG.OpenDefiEscrow)];
  /** Runs `act` while the chain has this `fault`. */
  const during = async (fault, act) => {
    const usual = Object.fromEntries(Object.keys(fault).map((name) => [name, chain[name]]));
    Object.assign(chain, fault);
    try {
      return await act();
    } finally {
      Object.assign(chain, usual);
    }
  };
  /** Runs `act` and returns the record it stored first. */
  const recorded = async (act) => {
    let text;
    const settled = await act((sent) => { text = JSON.stringify(sent); }).then(() => "resolved", (error) => error);
    assert.ok(text, `nothing was recorded: ${settled}`);
    return { settled, sent: JSON.parse(text) };
  };

  await t.test("deposit, withdraw, combine", async () => {
    await alice.deposit(SOL, 5_000_000_000n);
    await alice.deposit(SOL, 1_000_000_000n);
    await alice.deposit(FEE_TOKEN, 500_000n);
    assert.equal(await total(alice, FEE_TOKEN), 495_000n);
    await alice.combine(SOL);
    assert.deepEqual(await notesOf(alice, SOL), [6_000_000_000n]);
    const stranger = sdk.base58Encode(new Uint8Array(32).fill(9));
    await alice.withdraw(SOL, 100_000_000n, stranger);
    assert.deepEqual([chain.sol(stranger), await total(alice, SOL)], [100_000_000n, 5_900_000_000n]);
  });

  await t.test("whether a payment landed is read from the pool, and only a payment that cannot land may be repeated", async () => {
    const payBob = (amount) => recorded((remember) => alice.pay(bob.wallet.fullAddress(), SOL, amount, remember));
    const landed = await during({ losesAnswer: isSpend }, () => payBob(50_000_000n));
    assert.match(String(landed.settled), /the connection broke/);
    assert.equal(await sdk.findSpendOutcome(alice.rpc, landed.sent), "landed");
    assert.equal(await total(bob, SOL), 50_000_000n);

    // This one never arrives, and then something else spends its note.
    const overtaken = await during({ loses: isSpend }, () => payBob(60_000_000n));
    assert.match(String(overtaken.settled), /the connection broke/);
    assert.equal(await sdk.findSpendOutcome(alice.rpc, overtaken.sent), "open");
    const other = await recorded((remember) => alice.withdraw(SOL, 1_000_000n, bob.payer.publicKey, remember));
    assert.equal(await sdk.findSpendOutcome(alice.rpc, overtaken.sent), "failed", "its note is spent, by the withdrawal");
    assert.equal(await alice.outcome(other.sent), "landed");
    assert.equal(await total(bob, SOL), 50_000_000n);

    // Nor does this one, until it is too late for it.
    const late = await during({ loses: isSpend }, () => payBob(60_000_000n));
    chain.slot = late.sent.validUntilSlot;
    assert.equal(await sdk.findSpendOutcome(alice.rpc, late.sent), "open");
    chain.slot++;
    assert.equal(await sdk.findSpendOutcome(alice.rpc, late.sent), "failed");
  });

  await t.test("claim links: every call makes its own, and claiming takes everything in one", async () => {
    // Nobody knows whether the first payment will land, and the app tries again.
    await assert.rejects(during({ loses: isSpend }, () => alice.createClaimLink(SOL, 10_000_000n)), /the connection broke/);
    const first = await alice.createClaimLink(SOL, 10_000_000n);
    const second = await alice.createClaimLink(SOL, 20_000_000n);
    assert.notEqual(first, second);
    assert.equal(readFileSync(process.env.LINK_FILE.replace("bob", "alice"), "utf8"), "3");
    // The same seed after the file is gone.
    const third = await (await start("alice", "-new")).createClaimLink(SOL, 30_000_000n);
    assert.equal(new Set([first, second, third]).size, 3);
    const { links } = sdk.scanSenderBearerLinks(alice.wallet.masterSeed, await alice.syncLedger(), { cluster: "mainnet-beta" });
    assert.deepEqual(links.map((link) => link.linkIndex), [1n, 2n, 3n], "the link whose payment was lost stays empty");

    // Somebody adds to a link twice; one transaction takes two notes at most.
    const ledger = await alice.syncLedger();
    const { wallet: owner } = sdk.inspectBearerClaimLink(first, ledger);
    for (const amount of [1_000_000n, 2_000_000n]) await alice.pay(owner.fullAddress(), SOL, amount, () => {});
    assert.equal(sdk.inspectBearerClaimLink(first, await alice.syncLedger()).unspentNotes.length, 3);
    const before = await total(bob, SOL);
    await bob.claim(first);
    assert.equal(await total(bob, SOL), before + 13_000_000n);
    await assert.rejects(bob.claim(first), /empty or was already claimed/);
    await bob.claim(second);
    assert.equal(await total(bob, SOL), before + 33_000_000n);
  });

  await t.test("a Spending Card pays, survives a restart and is reclaimed from the seed", async () => {
    const card = await alice.openCard(40_000_000n);
    const shop = sdk.base58Encode(new Uint8Array(32).fill(8));
    await alice.payWithCard(card, shop, 5_000_000n);
    const again = await alice.loadCard();
    assert.equal(again.nextTap, 1);
    await alice.payWithCard(again, shop, 6_000_000n);
    assert.equal(chain.sol(shop), 11_000_000n);
    const before = chain.sol(alice.payer.publicKey);
    await (await start("alice", "-phone")).reclaimCards();
    assert.ok(chain.sol(alice.payer.publicKey) >= before + 29_000_000n);
    await assert.rejects(alice.loadCard(), /account was not found/);
  });

  await t.test("a swap ends with the output, or with the input back", async () => {
    // 100,000 less 1% reach the escrow, and the exchange pays 5 for 1.
    assert.deepEqual(await alice.swap(FEE_TOKEN, TOKEN, 100_000n), { received: 495_000n, returned: 0n });
    assert.deepEqual([await total(alice, TOKEN), await total(alice, FEE_TOKEN)], [495_000n, 395_000n]);

    // The settlement lands and its answer is lost: the swap is done, and not reported as failed.
    assert.deepEqual(await during({ losesAnswer: isSettle }, () => alice.swap(FEE_TOKEN, TOKEN, 10_000n)), { received: 49_500n, returned: 0n });
    assert.deepEqual([await total(alice, TOKEN), await total(alice, FEE_TOKEN)], [544_500n, 385_000n]);

    // The exchange stops working once the input is locked. It comes back, less the 1% that the token takes on each way.
    const breaks = { losesAnswer: (sent) => { chain.route.fails ||= isOpen(sent); return false; } };
    await assert.rejects(during(breaks, () => alice.swap(FEE_TOKEN, TOKEN, 100_000n)), (error) => /did not go through.*back in your private wallet/.test(error.message) && /0x1771/.test(error.cause.message));
    chain.route.fails = false;
    assert.deepEqual([await total(alice, TOKEN), await total(alice, FEE_TOKEN)], [544_500n, 285_000n + 98_010n]);

    // The exchange leaves some of the input, which comes back too.
    chain.route.leaves = 10_000n;
    assert.deepEqual(await alice.swap(FEE_TOKEN, TOKEN, 100_000n), { received: 495_000n, returned: 9_900n });
    chain.route.leaves = 0n;

    // Neither way out works for now. The message does not say that the tokens are back, and the swap is in the list.
    await assert.rejects(during({ loses: isSettle }, () => alice.swap(FEE_TOKEN, TOKEN, 5_000n)), /still open.*showWallet lists/);
    const { openDefiEscrows, warnings } = await sdk.recoverWalletPortfolio(alice.wallet, alice.rpc, { cluster: "mainnet-beta" });
    assert.equal(openDefiEscrows?.length, 1, warnings.join("; "));
  });

  await t.test("a payment through a gateway pays its fee out of the private amount, whatever the gateway says about it", async () => {
    const [before, notes] = [await total(bob, SOL), await notesOf(alice, SOL)];
    const { settled, sent } = await recorded((remember) => during({ gatewayLies: true }, () => alice.payThroughGateway(bob.wallet.fullAddress(), SOL, 5_000_000n, remember)));
    assert.match(String(settled), /Nothing was sent/);
    assert.equal(await sdk.findSpendOutcome(alice.rpc, sent), "landed");
    assert.deepEqual([await total(bob, SOL), chain.sol(chain.gatewayPayer)], [before + 5_000_000n, 700_000n]);

    // An amount that one note covers, but not together with the fee: a second quote, for two notes.
    if (notes.length < 2) await alice.deposit(SOL, 1_000_000_000n);
    const largest = (await notesOf(alice, SOL)).reduce((a, b) => (a > b ? a : b));
    chain.quoted.length = 0;
    const two = await alice.payThroughGateway(bob.wallet.fullAddress(), SOL, largest - 100n, () => {});
    assert.deepEqual([await sdk.findSpendOutcome(alice.rpc, two), two.nullifiers.length, chain.quoted.map((q) => q.suiteId)], ["landed", 2, [sdk.SUITE_1IN_UNION, sdk.SUITE_2IN_UNION]]);
    assert.deepEqual((await alice.syncThroughGateway()).pool.nextSeq, (await alice.syncLedger()).pool.nextSeq);
  });

  await t.test("payments to registered keys arrive, and can be shown to somebody", async () => {
    await assert.rejects(alice.pay(bob.payer.publicKey, SOL, 1n, () => {}), (error) => error.code === "NOT_REGISTERED");
    const address = await bob.registerReceivingKeys();
    assert.match(address, /^aud1/);
    await alice.deposit(SOL, 1_000_000_000n);
    await alice.pay(bob.payer.publicKey, SOL, 7_000_000n, () => {}, "ORDER-1");
    await alice.pay(address, SOL, 8_000_000n, () => {}, "ORDER-2");
    const orders = (await bob.receivedPayments(bob.wallet.ivkBech32())).filter((p) => p.order.startsWith("ORDER")).map((p) => [p.order, p.amount]);
    assert.deepEqual(orders, [["ORDER-1", 7_000_000n], ["ORDER-2", 8_000_000n]]);

    const { assetId } = await bob.loadToken(SOL);
    const note = bob.wallet.recoverFromLedger(await bob.syncLedger()).unspent.find((n) => n.amount === 8_000_000n && String(n.assetId) === String(assetId));
    const receipt = await bob.receipt(SOL, note);
    assert.equal((await alice.check(receipt, address, SOL, 8_000_000n)).ok, true);
    await assert.rejects(alice.check(receipt, address, SOL, 8_000_001n));
    const seen = await alice.inspect(await bob.viewingKey(), address);
    assert.equal(seen.find((b) => b.symbol === "SOL").totalAtomic, await total(bob, SOL));

    const least = 8_000_000n;
    const { grant, notes, shardIds } = await bob.allow(SOL, least, "Alice's shop", "Credit check");
    const question = await alice.ask(grant, shardIds, SOL, least, "Alice's shop");
    const presentation = await bob.answer(question.request, notes);
    assert.equal((await alice.accept(presentation, question, "Alice's shop")).verified.minAmount, least);
    await assert.rejects(alice.accept(presentation, question, "Alice's shop"), "once only");
  });

  await t.test("a program pays into a private destination, and the owner finds it from the seed", async () => {
    const to = bob.privateDestination();
    const read = (from, end) => to.slice(from, end);
    const before = await total(bob, SOL);
    const deposit = sdk.ixDepositMasp({
      depositor: alice.payer.publicKey, epoch: 0, asset: sdk.NATIVE_SOL_ASSET, grossAmount: 9_000_000n, ownerPk: sdk.digestFromBytes(read(0, 32)), rho: sdk.digestFromBytes(read(32, 64)), leafPageId: 0,
      defiDst: { defiNonce: read(64, 76), viewTag: read(76, 79), mask16: read(79, 95), memoPageId: 0 },
    });
    await alice.send([deposit]);
    assert.deepEqual([to.length, await total(bob, SOL)], [95, before + 9_000_000n]);
  });

  await t.test("showWallet runs on what is left", async (t) => {
    const lines = [];
    t.mock.method(console, "log", (...words) => lines.push(words.join(" ")));
    t.mock.method(console, "warn", (...words) => lines.push(`warning: ${words.join(" ")}`));
    await alice.showWallet();
    assert.ok(lines.includes("1 claim links not used yet"), lines.join("\n"));
    assert.ok(lines.includes("1 swaps to finish or cancel"), lines.join("\n"));
  });
});
