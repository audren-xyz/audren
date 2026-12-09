import test from 'node:test';
import assert from 'node:assert/strict';

import {
  BN_OFF_BUNDLES,
  BUNDLE_KIND_DEPOSIT,
  BUNDLE_MAGIC,
  BUNDLE_PAGE_LEN,
  DYN_MEMO_MAGIC,
  MEMO_CT_LEN,
  MEMO_INDEX_NONE,
  MEMO_MAGIC,
  MEMO_META_FLAG_DYNAMIC,
  MEMO_META_LEN,
  MEMO_PAGE_LEN,
  MM_OFF_CIPHERTEXTS,
  MM_OFF_EPHEMERAL_PKS,
  MM_OFF_METAS,
  MM_OFF_VIEW_TAGS,
  PG_OFF_COUNT,
  PG_OFF_MAGIC,
  PG_OFF_PAGE_SEQ,
  PG_OFF_POOL_ID,
  PG_OFF_VERSION,
  PROTOCOL_VERSION,
  WSOL_MINT,
  base58Decode,
  buildBearerClaimUri,
  computeDepositBundle,
  computeDepositUserPre,
  decodeBearerNote,
  deriveAssetId,
  deriveBearerKeys,
  encodeBearerNote,
  encodeMemoMeta,
  frFromBeBytesStrict,
  frToBeBytes,
  planBearerInspectNullifiers,
  planBearerInspectPages,
  prepareBearerNote,
  prepareDynamicBearerDeposit,
  verifyBearerNoteFromAccounts,
} from '../dist/index.js';

const WSOL_BYTES = base58Decode(WSOL_MINT);
const ascii = new TextEncoder();

function buildBearerPages(bundleLeafBe, memoEntry106, isDynamic) {
  const bundlePage = new Uint8Array(BUNDLE_PAGE_LEN);
  bundlePage.set(ascii.encode(BUNDLE_MAGIC), PG_OFF_MAGIC);
  bundlePage[PG_OFF_VERSION] = PROTOCOL_VERSION;
  const bdv = new DataView(bundlePage.buffer);
  bdv.setUint16(PG_OFF_COUNT, 1, true);
  bdv.setUint32(PG_OFF_POOL_ID, 0, true);
  bdv.setBigUint64(PG_OFF_PAGE_SEQ, 0n, true);
  bundlePage.set(bundleLeafBe, BN_OFF_BUNDLES);

  const memoPage = new Uint8Array(MEMO_PAGE_LEN);
  memoPage.set(ascii.encode(MEMO_MAGIC), PG_OFF_MAGIC);
  memoPage[PG_OFF_VERSION] = PROTOCOL_VERSION;
  const mdv = new DataView(memoPage.buffer);
  mdv.setUint16(PG_OFF_COUNT, 1, true);
  mdv.setUint32(PG_OFF_POOL_ID, 0, true);
  mdv.setBigUint64(PG_OFF_PAGE_SEQ, 0n, true);
  memoPage.set(memoEntry106.subarray(0, 2), MM_OFF_VIEW_TAGS);
  memoPage.set(memoEntry106.subarray(2, 34), MM_OFF_EPHEMERAL_PKS);
  memoPage.set(memoEntry106.subarray(34, 34 + MEMO_CT_LEN), MM_OFF_CIPHERTEXTS);
  memoPage.set(
    encodeMemoMeta({
      bundleIndex: 0,
      siblingIndex: MEMO_INDEX_NONE,
      kemIndex: MEMO_INDEX_NONE,
      bundleKind: BUNDLE_KIND_DEPOSIT,
      slotInBundle: 0,
      flags: isDynamic ? MEMO_META_FLAG_DYNAMIC : 0,
    }),
    MM_OFF_METAS,
  );
  return { bundlePage, memoPage };
}

test('audren-bearer/v2: #fragment-only URI enforcement, standard & dynamic T22 bearer verification, HRW decoys, and spent status', () => {
  const secret = new Uint8Array(32).fill(0x61);
  const amount = 250_000_000n;
  const wsolAsset = deriveAssetId(WSOL_BYTES);

  // 1. Standard PQ symmetric bearer note (verify string paymentId matches explicit bytes)
  const detEpk = new Uint8Array(32).fill(0x55);
  const prep = prepareBearerNote({
    secret,
    amount,
    mint: WSOL_BYTES,
    paymentId: 'GIFT-V2',
    epkOverride32: detEpk,
  });
  const pid14Bytes = new Uint8Array(14);
  pid14Bytes.set(ascii.encode('GIFT-V2'));
  const prepBytes = prepareBearerNote({
    secret,
    amount,
    mint: WSOL_BYTES,
    paymentId: pid14Bytes,
    epkOverride32: detEpk,
  });
  assert.deepEqual(prep.paymentId, pid14Bytes);
  assert.deepEqual(prep.memo106, prepBytes.memo106);
  assert.deepEqual(prep.userPre, prepBytes.userPre);
  const token = encodeBearerNote({
    secret,
    poolId: 0,
    bundleIndex: 0n,
    memoIndex: 0n,
    network: 'mainnet',
  });
  assert.ok(token.startsWith('audb1'));
  const decoded = decodeBearerNote(token);
  assert.equal(decoded.network, 'mainnet');
  assert.equal(decoded.poolId, 0);

  // #fragment-only URI security
  const uri = buildBearerClaimUri(token, 'https://audren.xyz/claim');
  assert.equal(uri, `https://audren.xyz/claim#${token}`);
  assert.equal(decodeBearerNote(uri).token, token);
  assert.throws(() => decodeBearerNote(`https://audren.xyz/claim?note=${token}`), /fragment|query/i);
  assert.throws(() => buildBearerClaimUri(token, 'http://evil.example/claim'), /localhost|https/i);
  assert.doesNotThrow(() => buildBearerClaimUri(token, 'http://localhost:3000/claim'));

  // Secret redaction check
  assert.ok(!JSON.stringify(decoded).includes('97,97,97'), 'DecodedBearerNote JSON leaked secret');

  // Verify on-chain Deposit bundle & owner-aware NullifierPDA status
  const leaf = computeDepositBundle(
    frFromBeBytesStrict(prep.userPre),
    wsolAsset,
    amount,
    0n,
  );
  const { bundlePage, memoPage } = buildBearerPages(frToBeBytes(leaf), prep.memo106, false);

  const unclaimed = verifyBearerNoteFromAccounts({
    decoded,
    bundlePageRaw: bundlePage,
    memoPageRaw: memoPage,
    nullifierPdaOwnedByProgram: false,
  });
  assert.equal(unclaimed.status, 'unclaimed');
  assert.equal(unclaimed.ownedNote.amount, amount);
  assert.equal(unclaimed.mintBase58, WSOL_MINT);
  assert.equal(unclaimed.paymentIdDisplay, 'GIFT-V2');

  const spent = verifyBearerNoteFromAccounts({
    decoded,
    bundlePageRaw: bundlePage,
    memoPageRaw: memoPage,
    nullifierPdaOwnedByProgram: true,
  });
  assert.equal(spent.status, 'spent');
  assert.equal(spent.ownedNote.spent, true);

  // HRW decoy inspect plans include real targets and preserve privacy padding
  const pagePlan = planBearerInspectPages({ decoded, totalBundles: 5_000n, totalMemos: 5_000n });
  assert.ok(pagePlan.addresses.length >= 4);
  assert.equal(pagePlan.addresses[pagePlan.targetBundleIndex], pagePlan.targetBundlePda);
  assert.equal(pagePlan.addresses[pagePlan.targetMemoIndex], pagePlan.targetMemoPda);

  const nfPlan = planBearerInspectNullifiers({
    decoded,
    nullifier32: unclaimed.ownedNote.nullifier,
    decoyCount: 7,
  });
  assert.equal(nfPlan.addresses.length, 8);
  assert.equal(nfPlan.addresses[nfPlan.targetNullifierIndex], nfPlan.targetNullifierPda);

  // 2. Dynamic Token-2022 (`AUDQDYN1`) on-chain stamped bearer deposit
  const dynSecret = new Uint8Array(32).fill(0x62);
  const dynPrep = prepareDynamicBearerDeposit(dynSecret);
  const actualNet = 99_500_000n;
  const plain72 = new Uint8Array(MEMO_CT_LEN);
  plain72.set(ascii.encode(DYN_MEMO_MAGIC), 0);
  new DataView(plain72.buffer).setBigUint64(8, actualNet, true);
  plain72.set(WSOL_BYTES, 16);
  const stampedMemo = new Uint8Array(106);
  stampedMemo.set(dynPrep.dynMemoHead34, 0);
  for (let i = 0; i < MEMO_CT_LEN; i++) {
    stampedMemo[34 + i] = plain72[i] ^ dynPrep.dynMask72[i];
  }
  const dynKeys = deriveBearerKeys(dynSecret);
  assert.equal(dynKeys.spendPkBytes.byteLength, 32);
  const dynLeaf = computeDepositBundle(
    computeDepositUserPre(
      frFromBeBytesStrict(dynPrep.stealthOwner),
      frFromBeBytesStrict(dynPrep.blinding),
    ),
    wsolAsset,
    actualNet,
    0n,
  );
  const dynPages = buildBearerPages(frToBeBytes(dynLeaf), stampedMemo, true);
  const dynDecoded = decodeBearerNote(
    encodeBearerNote({
      secret: dynSecret,
      poolId: 0,
      bundleIndex: 0n,
      memoIndex: 0n,
      network: 'devnet',
    }),
  );
  const dynVerified = verifyBearerNoteFromAccounts({
    decoded: dynDecoded,
    bundlePageRaw: dynPages.bundlePage,
    memoPageRaw: dynPages.memoPage,
    nullifierPdaOwnedByProgram: false,
  });
  assert.equal(dynVerified.status, 'unclaimed');
  assert.equal(dynVerified.ownedNote.amount, actualNet);
});
