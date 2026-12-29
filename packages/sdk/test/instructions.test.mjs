import assert from "node:assert/strict";
import { test } from "node:test";
import * as sdk from "../dist/index.js";

const key = (byte) => sdk.base58Encode(new Uint8Array(32).fill(byte));
const bytes = (byte, length = 32) => new Uint8Array(length).fill(byte);
/** SHA-256 over `flags || pubkey` of every account, then the data. The Rust builders are pinned to the same digests. */
const digest = (ix) =>
  sdk.bytesToHex(
    sdk.sha256Slices(
      ...ix.keys.flatMap((k) => [new Uint8Array([Number(k.isSigner) | (Number(k.isWritable) << 1)]), sdk.pubkeyBytes(k.pubkey)]),
      ix.data,
    ),
  );

test("ixCardSweepClosed names the closed Card by its own parameters", () => {
  const params = {
    payer: key(1),
    cardId: bytes(2),
    wotsRoot: bytes(3),
    recoveryRoot: bytes(4),
    reclaimDest: key(5),
    inactivitySlots: 77n,
  };
  const sol = sdk.ixCardSweepClosed({ ...params, assetKind: sdk.ASSET_KIND.NATIVE_SOL });
  const token = sdk.ixCardSweepClosed({ ...params, assetKind: sdk.ASSET_KIND.SPL_TOKEN, mint: key(6) });
  assert.equal(digest(sol), "34d4ce20467cad6afbe7f320e1af904ec7af688bc752d4e0adabd5edbdbf03c1");
  assert.equal(digest(token), "c6d4be9833ec44263211bf96afab65a3398909ec41e8a3b553b782cad856d84d");
  for (const [ix, assetKind, mint] of [[sol, 0, undefined], [token, 1, key(6)]]) {
    assert.equal(ix.data.length, 140);
    const opened = sdk.ixInitSpendingCard({ ...params, assetKind, mint, tokenProg: sdk.SPL_TOKEN_PROGRAM_ID });
    assert.equal(ix.keys[1].pubkey, opened.cardAddress, "same address as the Card that was opened");
  }
  for (const field of ["cardId", "wotsRoot", "recoveryRoot"]) {
    assert.throws(() => sdk.ixCardSweepClosed({ ...params, assetKind: 0, [field]: bytes(1, 31) }), RangeError, field);
  }
});

test("the attester of the destination vault signs last, and only where the program asks", () => {
  const attester = key(9);
  const assets = { srcAssetId: [1, 2], dstAssetId: [3, 4], srcMint: key(10), dstMint: key(11) };
  const programs = { srcTokProg: sdk.SPL_TOKEN_PROGRAM_ID, dstTokProg: sdk.SPL_TOKEN_PROGRAM_ID };
  const routerAccs = [{ pubkey: key(12), isSigner: false, isWritable: true }];
  const common = {
    ...assets, ...programs, payer: key(1), epoch: 0, nf1: bytes(7), liveNextSeq: 5, refundLeftover: false,
    escrowSrcAta: key(13), escrowDstAta: key(14), memoPage1: 0,
  };
  const spend = {
    ...common, suiteId: sdk.SUITE_1IN_UNION, targetSeq: 0xffff_ffff, liveNfCount: 0, imtWit1: bytes(0, 64), swapInAmount: 10n,
    relayerFee: 0n, minOut: 1n, routerProg: key(15), recBundle: bytes(0, 146), proofInline: bytes(0, 8),
    proofBuf: { address: key(16), autoClose: true },
  };
  const router = { routerProg: key(15), routerAccs, routerIxData: bytes(1, 4) };
  const builders = {
    exec: (extra) => sdk.ixExecViaEscrowMasp({ ...spend, ...router, ...extra }),
    open: (extra) =>
      sdk.ixOpenDefiEscrow({ ...spend, expirySlot: 100n, nRouter: 1, routerIxHash: bytes(0), routerAccsHash: bytes(0), ...extra }),
    settle: (extra) => sdk.ixSettleDefiEscrow({ ...common, executeRouter: router, ...extra }),
  };
  for (const [name, build] of Object.entries(builders)) {
    const plain = build({});
    const attested = build({ dstDepositAttester: attester });
    assert.deepEqual(attested.keys, [...plain.keys, { pubkey: attester, isSigner: true, isWritable: false }], name);
    assert.deepEqual(attested.data, plain.data, name);
    // What parseAssetVault returns for a vault without an attester.
    assert.deepEqual(build({ dstDepositAttester: sdk.SYSTEM_PROGRAM_ID }), plain, name);
    if (name === "open") continue;
    // The source vault's attester signs after it, and never twice.
    const source = { pubkey: key(17), isSigner: true, isWritable: false };
    assert.deepEqual(build({ srcDepositAttester: key(17) }).keys, [...plain.keys, source], name);
    assert.deepEqual(build({ dstDepositAttester: attester, srcDepositAttester: key(17) }).keys, [...attested.keys, source], name);
    assert.deepEqual(build({ dstDepositAttester: attester, srcDepositAttester: attester }), attested, name);
    assert.deepEqual(build({ srcDepositAttester: sdk.SYSTEM_PROGRAM_ID }), plain, name);
  }
  const refund = sdk.ixSettleDefiEscrow({ ...common, dstDepositAttester: attester, srcDepositAttester: attester });
  assert.ok(refund.keys.every((k) => k.pubkey !== attester), "the timeout refund needs nobody's signature");
});
