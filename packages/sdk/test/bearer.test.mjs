import test from 'node:test';
import assert from 'node:assert/strict';
import util from 'node:util';

import {
  ASSET_MODE_PRIVATE,
  ASSET_MODE_PUBLIC,
  AUDREN_PROGRAM_ID,
  DYN_MEMO_HEAD_LEN,
  DYN_MEMO_MAGIC,
  MEMO_CT_LEN,
  MEMO_ENTRY_WIRE_LEN,
  MEMO_MAGIC,
  MEMO_NOTES_PER_PAGE,
  MEMO_PAGE_LEN,
  MM_OFF_CIPHERTEXTS,
  MM_OFF_COUNT,
  MM_OFF_EPHEMERAL_PKS,
  MM_OFF_LANE_ID,
  MM_OFF_MAGIC,
  MM_OFF_PAGE_SEQ,
  MM_OFF_POOL_ID,
  MM_OFF_VIEW_TAGS,
  NUM_LANES,
  SB_OFF_COUNT,
  SB_OFF_LANE_ID,
  SB_OFF_LEAVES,
  SB_OFF_MAGIC,
  SB_OFF_PAGE_SEQ,
  SB_OFF_POOL_ID,
  SUBTREE_LEAVES,
  SUBTREE_MAGIC,
  SUBTREE_PAGE_LEN,
  SYSTEM_PROGRAM_ID,
  VK_ID_DEFAULT,
  WSOL_MINT,
  ZERO_HASHES_4ARY,
  AudrenBearerError,
  base58Decode,
  base58Encode,
  bearerNoteToOwnedNote,
  buildBearerClaimUri,
  buildBearerClaimWitness,
  buildHistoricalWitness4Ary,
  checkBearerClaimability,
  computeNoteCommitment,
  computeSubtree256Root,
  computeSuperRoot4Ary,
  computeTransactCtxHash,
  createSolanaRpcBatchFetcher,
  decodeBearerNote,
  deriveAssetId,
  deriveBearerKeys,
  deriveBearerSeed,
  deriveKeysFromSeed,
  deriveStealthOwner,
  encodeBearerNote,
  encryptNoteMemo,
  frToBeBytes,
  inspectBearerNote,
  isValidBearerNote,
  poseidon4,
  prepareBearerNote,
  prepareDynamicBearerDeposit,
  scanPagesForBearerSecret,
  toPubkeyBytes,
  verifyBearerNoteFromAccounts,
} from '../dist/index.js';
import { AudrenWasmProver } from '../dist/prover.js';

function toHex(bytes) {
  return Buffer.from(bytes).toString('hex');
}

function buildSyntheticPages({ poolId, laneId, leafIndex, commitmentBytes, memo106 }) {
  const subSeq = leafIndex / BigInt(SUBTREE_LEAVES);
  const subSlot = Number(leafIndex % BigInt(SUBTREE_LEAVES));
  const memoSeq = leafIndex / BigInt(MEMO_NOTES_PER_PAGE);
  const memoSlot = Number(leafIndex % BigInt(MEMO_NOTES_PER_PAGE));

  const subPage = new Uint8Array(SUBTREE_PAGE_LEN);
  subPage.set(new TextEncoder().encode(SUBTREE_MAGIC), SB_OFF_MAGIC);
  subPage[SB_OFF_LANE_ID] = laneId;
  new DataView(subPage.buffer).setUint16(SB_OFF_COUNT, subSlot + 1, true);
  new DataView(subPage.buffer).setUint32(SB_OFF_POOL_ID, poolId, true);
  new DataView(subPage.buffer).setBigUint64(SB_OFF_PAGE_SEQ, subSeq, true);
  subPage.set(commitmentBytes, SB_OFF_LEAVES + subSlot * 32);

  const memoPage = new Uint8Array(MEMO_PAGE_LEN);
  memoPage.set(new TextEncoder().encode(MEMO_MAGIC), MM_OFF_MAGIC);
  memoPage[MM_OFF_LANE_ID] = laneId;
  new DataView(memoPage.buffer).setUint16(MM_OFF_COUNT, memoSlot + 1, true);
  new DataView(memoPage.buffer).setUint32(MM_OFF_POOL_ID, poolId, true);
  new DataView(memoPage.buffer).setBigUint64(MM_OFF_PAGE_SEQ, memoSeq, true);
  memoPage.set(memo106.subarray(0, 2), MM_OFF_VIEW_TAGS + memoSlot * 2);
  memoPage.set(memo106.subarray(2, 34), MM_OFF_EPHEMERAL_PKS + memoSlot * 32);
  memoPage.set(
    memo106.subarray(34, MEMO_ENTRY_WIRE_LEN),
    MM_OFF_CIPHERTEXTS + memoSlot * MEMO_CT_LEN,
  );

  return { subPage, memoPage };
}

test('audren-bearer/v1: owner-aware NullifierPDA (0-byte spent vs SystemProgram dust) & fail-closed fetcher', async () => {
  const masterSeed = new Uint8Array(32).fill(0x51);
  const secret = deriveBearerSeed(masterSeed, 3);
  const poolId = 0;
  const laneId = 1;
  const leafIndex = 300n;
  const amount = 50_000_000n;
  const prep = prepareBearerNote({
    secret,
    rand32: new Uint8Array(32).fill(0x71),
    amount,
    mint: WSOL_MINT,
    paymentId: 'LUNCH-42',
  });
  const token = encodeBearerNote({ network: 'mainnet', poolId, laneId, leafIndex, secret });
  const webUri = buildBearerClaimUri(token, 'https://pay.example.org/claim');
  const { subPage, memoPage } = buildSyntheticPages({
    poolId,
    laneId,
    leafIndex,
    commitmentBytes: prep.commitmentBytes,
    memo106: prep.memo106,
  });

  const decoded = decodeBearerNote(webUri);
  const offline = verifyBearerNoteFromAccounts({
    decoded,
    subtreePageData: subPage,
    memoPageData: memoPage,
    nullifierAccountExists: false,
  });

  // Build mock RPC responder tracking every getMultipleAccounts address list
  const makeMockFetch = (nfAccountEntry) => {
    const calls = [];
    const fetchImpl = async (_url, init) => {
      const body = JSON.parse(init.body);
      assert.equal(body.method, 'getMultipleAccounts');
      const addrs = body.params[0];
      calls.push(addrs);
      const value = addrs.map((addr) => {
        if (addr === offline.nullifierPda) return nfAccountEntry;
        // Match target subtree/memo by trying offline decode
        if (addr === targetSubPda) {
          return { owner: AUDREN_PROGRAM_ID, data: [Buffer.from(subPage).toString('base64'), 'base64'] };
        }
        if (addr === targetMemoPda) {
          return { owner: AUDREN_PROGRAM_ID, data: [Buffer.from(memoPage).toString('base64'), 'base64'] };
        }
        return null;
      });
      return new Response(JSON.stringify({ jsonrpc: '2.0', id: 1, result: { context: { slot: 100 }, value } }), {
        status: 200,
        headers: { 'content-type': 'application/json' },
      });
    };
    return { fetchImpl, calls };
  };

  // Discover targetSubPda & targetMemoPda via planBearerInspectPages indirectly via fast-mode call
  let targetSubPda = '';
  let targetMemoPda = '';
  {
    const seen = [];
    await assert.rejects(
      inspectBearerNote(token, {
        privacyMode: 'fast',
        fetchMultipleAccountsWithOwner: async (addrs) => {
          seen.push(...addrs);
          return addrs.map(() => null);
        },
      }),
      (err) => err instanceof AudrenBearerError && err.code === 'NOTE_NOT_FOUND',
    );
    assert.equal(seen.length, 2);
    // Identify which is subtree vs memo by trying both assignments
    for (const [a, b] of [
      [seen[0], seen[1]],
      [seen[1], seen[0]],
    ]) {
      try {
        await inspectBearerNote(token, {
          privacyMode: 'fast',
          fetchMultipleAccountsWithOwner: async (addrs) =>
            addrs.map((x) => {
              if (x === a) return { owner: AUDREN_PROGRAM_ID, data: subPage };
              if (x === b) return { owner: AUDREN_PROGRAM_ID, data: memoPage };
              return null;
            }),
        });
        targetSubPda = a;
        targetMemoPda = b;
        break;
      } catch {
        // try swapped order
      }
    }
    assert.ok(targetSubPda && targetMemoPda);
  }

  // 1. Unclaimed (`NullifierPDA === null`) + deterministic strict HRW decoy batches
  const mockUnclaimedA = makeMockFetch(null);
  const resA = await inspectBearerNote(webUri, {
    rpcUrl: 'https://rpc.example.invalid',
    fetchImpl: mockUnclaimedA.fetchImpl,
  });
  assert.equal(resA.status, 'unclaimed');
  assert.equal(resA.amount, amount);
  assert.equal(resA.mintB58, WSOL_MINT);
  assert.equal(resA.paymentIdDisplay, 'LUNCH-42');
  assert.equal(mockUnclaimedA.calls.length, 2);
  assert.equal(mockUnclaimedA.calls[1].length, 16); // 1 real + 15 deterministic decoys

  // Repeated preview issues byte-for-byte identical decoy sets (zero set-intersection leak!)
  const mockUnclaimedB = makeMockFetch(null);
  await inspectBearerNote(webUri, {
    rpcUrl: 'https://rpc.example.invalid',
    fetchImpl: mockUnclaimedB.fetchImpl,
  });
  assert.deepEqual(mockUnclaimedA.calls, mockUnclaimedB.calls);

  // 2. CRITICAL: Spent NullifierPDA has `space = 0` (`data: ["", "base64"]`) and `owner === AUDREN_PROGRAM_ID`
  const mockSpentZeroByte = makeMockFetch({ owner: AUDREN_PROGRAM_ID, data: ['', 'base64'] });
  const resSpent = await inspectBearerNote(token, {
    rpcUrl: 'https://rpc.example.invalid',
    fetchImpl: mockSpentZeroByte.fetchImpl,
  });
  assert.equal(resSpent.status, 'spent');

  // 3. CRITICAL: 1-lamport SystemProgram dust on an unspent NullifierPDA (`owner === SYSTEM_PROGRAM_ID`) MUST stay `'unclaimed'`!
  const mockSystemDust = makeMockFetch({ owner: SYSTEM_PROGRAM_ID, data: ['', 'base64'] });
  const resDust = await inspectBearerNote(token, {
    rpcUrl: 'https://rpc.example.invalid',
    fetchImpl: mockSystemDust.fetchImpl,
  });
  assert.equal(resDust.status, 'unclaimed');

  // 4. `fetchMultipleAccountsWithOwner` & `fetchMultipleAccountsWithContext` enforce exact same owner filter
  const resOwnerSpent = await inspectBearerNote(token, {
    privacyMode: 'fast',
    fetchMultipleAccountsWithOwner: async (addrs) =>
      addrs.map((x) => {
        if (x === targetSubPda) return { owner: AUDREN_PROGRAM_ID, data: subPage };
        if (x === targetMemoPda) return { owner: AUDREN_PROGRAM_ID, data: memoPage };
        if (x === offline.nullifierPda) return { owner: AUDREN_PROGRAM_ID, data: new Uint8Array(0) };
        return null;
      }),
  });
  assert.equal(resOwnerSpent.status, 'spent');

  const resCtxDust = await inspectBearerNote(token, {
    privacyMode: 'fast',
    fetchMultipleAccountsWithContext: async (addrs) => ({
      contextSlot: 999n,
      accounts: addrs.map((x) => {
        if (x === targetSubPda) return { owner: AUDREN_PROGRAM_ID, data: subPage };
        if (x === targetMemoPda) return { owner: AUDREN_PROGRAM_ID, data: memoPage };
        if (x === offline.nullifierPda) return { owner: SYSTEM_PROGRAM_ID, data: new Uint8Array(0) };
        return null;
      }),
    }),
  });
  assert.equal(resCtxDust.status, 'unclaimed');

  // 5. Passing unowned `createSolanaRpcBatchFetcher` MUST fail closed!
  const unownedFetcher = createSolanaRpcBatchFetcher('https://rpc.example.invalid');
  await assert.rejects(
    inspectBearerNote(token, { fetchMultipleAccounts: unownedFetcher }),
    (err) => err instanceof AudrenBearerError && err.code === 'RPC_ERROR',
  );
});

test('audren-bearer/v1: strict PQ-only decryption (rejects X25519 memos), dynamic T22 AUD1DYN1, redaction & claimability', () => {
  const secret = new Uint8Array(32).fill(0x63);
  const bKeys = deriveBearerKeys(secret);
  const poolId = 0;
  const laneId = 0;
  const leafIndex = 4n;
  const amount = 2_000_000n;
  const mintBytes = toPubkeyBytes(WSOL_MINT);

  // 1. Classic X25519 memo encrypted to bearer's viewPk MUST BE REJECTED (PQ-only invariant!)
  const x25519Enc = encryptNoteMemo(
    bKeys.viewPk,
    new Uint8Array(32).fill(0x21),
    amount,
    mintBytes,
  );
  const x25519Stealth = deriveStealthOwner(bKeys.spendPk, x25519Enc.tweak);
  const x25519Cm = frToBeBytes(
    computeNoteCommitment(x25519Stealth, deriveAssetId(mintBytes), amount, x25519Enc.blinding),
  );
  const x25519Pages = buildSyntheticPages({
    poolId,
    laneId,
    leafIndex,
    commitmentBytes: x25519Cm,
    memo106: x25519Enc.memo,
  });
  const token = encodeBearerNote({ network: 'devnet', poolId, laneId, leafIndex, secret });
  const decoded = decodeBearerNote(token);

  assert.throws(
    () =>
      verifyBearerNoteFromAccounts({
        decoded,
        subtreePageData: x25519Pages.subPage,
        memoPageData: x25519Pages.memoPage,
        nullifierAccountExists: false,
      }),
    (err) => err instanceof AudrenBearerError && err.code === 'COMMITMENT_MISMATCH',
  );

  // 2. Dynamic PQ bearer deposit (`AUD1DYN1`, e.g. Token-2022 TransferFeeConfig net amount)
  const dynPrep = prepareDynamicBearerDeposit({ secret, rand32: new Uint8Array(32).fill(0x22) });
  const netDepositedAmount = 1_940_000n; // after 3% T22 transfer fee
  const dynCm = frToBeBytes(
    computeNoteCommitment(
      dynPrep.stealthOwner,
      deriveAssetId(mintBytes),
      netDepositedAmount,
      dynPrep.blinding,
    ),
  );
  // Simulate on-chain program stamping `AUD1DYN1 || netDepositedAmount_le8 || mint32 || 0[24]` XOR dynMask72
  const plain72 = new Uint8Array(MEMO_CT_LEN);
  plain72.set(new TextEncoder().encode(DYN_MEMO_MAGIC), 0);
  new DataView(plain72.buffer).setBigUint64(8, netDepositedAmount, true);
  plain72.set(mintBytes, 16);
  const stampedMemo106 = new Uint8Array(MEMO_ENTRY_WIRE_LEN);
  stampedMemo106.set(dynPrep.dynMemoHead34, 0);
  for (let i = 0; i < MEMO_CT_LEN; i++) {
    stampedMemo106[DYN_MEMO_HEAD_LEN + i] = plain72[i] ^ dynPrep.dynMask72[i];
  }
  const dynPages = buildSyntheticPages({
    poolId,
    laneId,
    leafIndex,
    commitmentBytes: dynCm,
    memo106: stampedMemo106,
  });
  const dynInspected = verifyBearerNoteFromAccounts({
    decoded,
    subtreePageData: dynPages.subPage,
    memoPageData: dynPages.memoPage,
    nullifierAccountExists: false,
  });
  assert.equal(dynInspected.isDynamic, true);
  assert.equal(dynInspected.amount, netDepositedAmount);
  assert.equal(dynInspected.mintB58, WSOL_MINT);

  const recoveredDyn = scanPagesForBearerSecret({
    secret,
    poolId,
    laneId,
    subtreePageData: dynPages.subPage,
    memoPageData: dynPages.memoPage,
  });
  assert.ok(recoveredDyn !== null);
  assert.equal(recoveredDyn.isDynamic, true);
  assert.equal(recoveredDyn.amount, netDepositedAmount);

  // 3. Secret redaction across JSON.stringify and util.inspect
  const prep = prepareBearerNote({
    secret,
    rand32: new Uint8Array(32).fill(0x23),
    amount: 500_000n,
    mint: WSOL_MINT,
  });
  for (const [obj, leakedHex] of [
    [decoded, toHex(secret)],
    [decoded, token],
    [prep, toHex(prep.tweakBytes)],
    [prep, toHex(prep.blindingBytes)],
    [dynPrep, toHex(dynPrep.dynMask72)],
    [dynInspected, toHex(dynInspected.blindingBytes)],
  ]) {
    const j = JSON.stringify(obj);
    const ins = util.inspect(obj);
    assert.ok(j.includes('<REDACTED>'), `JSON must redact: ${j}`);
    assert.ok(ins.includes('<REDACTED>'), `inspect must redact: ${ins}`);
    assert.ok(!j.includes(leakedHex), `JSON leaked secret: ${j}`);
    assert.ok(!ins.includes(leakedHex), `inspect leaked secret: ${ins}`);
  }

  // 4. checkBearerClaimability dust / spent / mint-mismatch guards
  const okClaim = checkBearerClaimability({
    inspected: dynInspected,
    relayerFee: 100_000n,
  });
  assert.equal(okClaim.claimable, true);
  assert.equal(okClaim.netAmount, netDepositedAmount - 100_000n);
  assert.equal(okClaim.shortfall, 0n);

  const dustClaim = checkBearerClaimability({
    inspected: dynInspected,
    relayerFee: netDepositedAmount,
  });
  assert.equal(dustClaim.claimable, false);
  assert.equal(dustClaim.shortfall, 1n);

  const diffMintClaim = checkBearerClaimability({
    inspected: dynInspected,
    feeQuote: {
      relayerFee: '50000',
      feeMint: 'EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v',
      feeSide: 'out',
      billingMode: 'self_paying',
    },
  });
  assert.equal(diffMintClaim.claimable, false);
  assert.equal(diffMintClaim.feeMintMatches, false);

  // Zero-fee sponsored quote with nominal WSOL feeMint MUST still allow claiming non-WSOL (e.g. USDC) notes
  const usdcInspected = {
    ...dynInspected,
    mint: base58Decode('EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v'),
    mintB58: 'EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v',
  };
  const sponsoredNonWsolClaim = checkBearerClaimability({
    inspected: usdcInspected,
    feeQuote: {
      relayerFee: '0',
      feeMint: 'So11111111111111111111111111111111111111112',
      feeSide: 'shielded_cm2',
      billingMode: 'sponsored',
    },
  });
  assert.equal(sponsoredNonWsolClaim.claimable, true);
  assert.equal(sponsoredNonWsolClaim.netAmount, netDepositedAmount);
  assert.equal(sponsoredNonWsolClaim.relayerFee, 0n);
  assert.equal(sponsoredNonWsolClaim.feeMintMatches, false);

  const spentClaim = checkBearerClaimability({
    inspected: { ...dynInspected, status: 'spent' },
    relayerFee: 1_000n,
  });
  assert.equal(spentClaim.claimable, false);

  // 5. URI security checks (loopback http allowed; non-loopback http / query / path rejected)
  assert.equal(isValidBearerNote(buildBearerClaimUri(token, 'http://localhost:3000/claim')), true);
  assert.throws(
    () => buildBearerClaimUri(token, 'https://example.org/audb1/claim'),
    (e) => e instanceof AudrenBearerError && e.code === 'INVALID_TOKEN',
  );
  assert.throws(
    () => buildBearerClaimUri(token, 'https://example.org/%61udb1/claim'),
    (e) => e instanceof AudrenBearerError && e.code === 'INVALID_TOKEN',
  );
  assert.equal(isValidBearerNote(`https://example.org/%61udb1#${token}`), false);
  assert.equal(isValidBearerNote(`https://example.org/claim?bearer=${token}`), false);
  assert.equal(isValidBearerNote(`https://example.org/claim/${token}#ignored`), false);
  assert.equal(isValidBearerNote(`http://attacker.com/claim#${token}`), false);
});

test('audren-bearer/v1: real WASM Groth16 omitNf1=true shielded & public claims via buildBearerClaimWitness', async () => {
  const secret = new Uint8Array(32).fill(0x88);
  const poolId = 0;
  const laneId = 2;
  const leafIndex = 3n;
  const amount = 10_000_000n;
  const mintBytes = toPubkeyBytes(WSOL_MINT);
  const assetId = deriveAssetId(mintBytes);

  const prep = prepareBearerNote({
    secret,
    rand32: new Uint8Array(32).fill(0x44),
    amount,
    mint: mintBytes,
  });
  const token = encodeBearerNote({ network: 'mainnet', poolId, laneId, leafIndex, secret });
  const decoded = decodeBearerNote(token);
  const { subPage, memoPage } = buildSyntheticPages({
    poolId,
    laneId,
    leafIndex,
    commitmentBytes: prep.commitmentBytes,
    memo106: prep.memo106,
  });
  const inspected = verifyBearerNoteFromAccounts({
    decoded,
    subtreePageData: subPage,
    memoPageData: memoPage,
    nullifierAccountExists: false,
  });
  const ownedNote = bearerNoteToOwnedNote(inspected);
  assert.equal(ownedNote.amount, amount);
  assert.equal(ownedNote.spent, false);

  // Build valid 4-ary Depth-20 tree with bearer note at (lane 2, leaf 3)
  const leaves = [0n, 0n, 0n, prep.commitment];
  let lroot = computeSubtree256Root(leaves, 4);
  for (let h = 4; h < 18; h++) {
    const z = ZERO_HASHES_4ARY[h];
    lroot = poseidon4(lroot, z, z, z);
  }
  const laneRoots = Array.from({ length: NUM_LANES }, () => ZERO_HASHES_4ARY[18]);
  laneRoots[laneId] = lroot;
  const superRoot = computeSuperRoot4Ary(laneRoots);
  const merklePath = buildHistoricalWitness4Ary({
    laneId,
    targetLeafIdx: leafIndex,
    laneRoots,
    laneLeafCount: 4n,
    finalizedSubtreeRoots: [],
    targetPageLeaves: leaves,
    frontierPageLeaves: leaves,
  });

  const prover = await AudrenWasmProver.init();

  // Path A: Shielded claim into Bob's vault (`omitNf1 = true`, `nf1 == 0`)
  const bob = deriveKeysFromSeed(new Uint8Array(32).fill(0x99));
  const claimMemo = encryptNoteMemo(bob.viewPk, new Uint8Array(32).fill(0xaa), amount, mintBytes);
  const bobStealth = deriveStealthOwner(bob.spendPk, claimMemo.tweak);
  const ctxPriv = computeTransactCtxHash({
    programId: AUDREN_PROGRAM_ID,
    poolId,
    vkId: VK_ID_DEFAULT,
    outLaneId: 1,
    outputMask: 0b001,
    assetMode: ASSET_MODE_PRIVATE,
    unwrapWsol: false,
    publicAssetId: new Uint8Array(32),
    publicAmountOut: 0n,
    relayerFeeAmount: 0n,
    memosBytes: claimMemo.memo,
  });
  const builtPriv = buildBearerClaimWitness({
    secret,
    inspected,
    merklePath,
    superRoot,
    ctxHash: ctxPriv,
    out0: {
      stealthOwner: bobStealth,
      assetId,
      amount,
      blinding: claimMemo.blinding,
    },
  });
  assert.equal(builtPriv.witness.omitNf1, true);
  const privProof = prover.proveJoinsplit(builtPriv.witness, new Uint8Array(32).fill(0x12));
  assert.equal(privProof.proof192.byteLength, 192);
  assert.equal(toHex(privProof.nf0), toHex(inspected.nullifier));
  assert.equal(toHex(privProof.nf1), '00'.repeat(32)); // economy omitNf1 = true!

  // Path B: Public Solana unshield claim (`amountOut = amount - relayerFee`, `outputMask = 0`, `omitNf1 = true`)
  const relayerFee = 500_000n;
  const publicAmountOut = amount - relayerFee;
  const recipientPubkey = base58Encode(new Uint8Array(32).fill(0x55));
  const feePubkey = base58Encode(new Uint8Array(32).fill(0x66));
  const ctxPub = computeTransactCtxHash({
    programId: AUDREN_PROGRAM_ID,
    poolId,
    vkId: VK_ID_DEFAULT,
    outLaneId: 0,
    outputMask: 0,
    assetMode: ASSET_MODE_PUBLIC,
    unwrapWsol: true,
    recipient: recipientPubkey,
    relayerFeeRecipient: feePubkey,
    publicAssetId: frToBeBytes(assetId),
    publicAmountOut,
    relayerFeeAmount: relayerFee,
    memosBytes: new Uint8Array(0),
  });
  const builtPub = buildBearerClaimWitness({
    secret,
    inspected,
    merklePath,
    superRoot,
    ctxHash: ctxPub,
    amountOut: publicAmountOut,
    relayerFee,
  });
  const pubProof = prover.proveJoinsplit(builtPub.witness, new Uint8Array(32).fill(0x34));
  assert.equal(pubProof.proof192.byteLength, 192);
  assert.equal(toHex(pubProof.nf0), toHex(inspected.nullifier));
  assert.equal(toHex(pubProof.nf1), '00'.repeat(32));
});
