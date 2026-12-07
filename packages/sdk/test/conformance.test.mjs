import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import path from 'node:path';

import {
  ASSET_MODE_PRIVATE,
  ASSET_MODE_PUBLIC,
  AUDREN_ERRORS,
  AUDREN_PROGRAM_ID,
  DEFAULT_ROOT_EPOCH_INTERVAL,
  EPOCH_RING_LEN,
  MEMO_CT_LEN,
  MEMO_ENTRY_WIRE_LEN,
  MEMO_MAGIC,
  MEMO_NOTES_PER_PAGE,
  MEMO_PAGE_LEN,
  MEMO_VERSION_V1,
  MM_OFF_CIPHERTEXTS,
  MM_OFF_COUNT,
  MM_OFF_EPHEMERAL_PKS,
  MM_OFF_LANE_ID,
  MM_OFF_MAGIC,
  MM_OFF_PAGE_SEQ,
  MM_OFF_POOL_ID,
  MM_OFF_VIEW_TAGS,
  NUM_LANES,
  PAUSE_HARD_FREEZE,
  PAUSE_OPEN,
  PAUSE_SOFT,
  PROTOCOL_VERSION,
  ROOTS_MAGIC,
  ROOT_HISTORY_LEN,
  ROOT_RING_EPOCH,
  SB_OFF_COUNT,
  SB_OFF_LANE_ID,
  SB_OFF_LEAVES,
  SB_OFF_MAGIC,
  SB_OFF_PAGE_SEQ,
  SB_OFF_POOL_ID,
  SLOT_RING_LEN,
  SUBTREE_LEAVES,
  SUBTREE_MAGIC,
  SUBTREE_PAGE_LEN,
  TAG_INIT_ROOT_HISTORY,
  TAG_TRIP_SOUNDNESS_CANARY,
  WSOL_MINT,
  ZERO_HASHES_4ARY,
  base58Decode,
  base58Encode,
  buildAudrenPaymentUri,
  buildBearerClaimUri,
  buildHistoricalWitness4Ary,
  checkMemoViewTag,
  computeExecCtxHash,
  computeMerkleRoot4Ary,
  computeNoteCommitment,
  computePublicInputHash,
  computeRealNullifier,
  computeSoundnessCanaryPublicInput,
  computeSubtree256Root,
  computeSuperRoot4Ary,
  computeTransactCtxHash,
  decodeBearerNote,
  decodeGlobalRootHistory,
  decodePoolGuardian,
  decodePoolState,
  decodeVaultGuard,
  decayedVaultGuardUsed,
  deriveAssetId,
  deriveAssetIdBytes,
  deriveBearerKeys,
  deriveBearerSeed,
  deriveDecoyKey,
  deriveDefiSessionKeypair,
  deriveEscrowPdaSync,
  deriveGuardianPdaSync,
  deriveKeysFromSeed,
  deriveLanePdaSync,
  deriveLaneRentVaultPdaSync,
  deriveMemoPdaSync,
  deriveNfPagePdaSync,
  deriveNullifierPdaSync,
  derivePoolPdaSync,
  deriveRootsPdaSync,
  deriveSelfMemoKey,
  deriveStealthOwner,
  deriveSubaccountKeys,
  deriveSubrootPdaSync,
  deriveSubtreePdaSync,
  deriveUnwrapPdaSync,
  deriveVaultAuthPdaSync,
  deriveVaultGuardPdaSync,
  encodeBearerNote,
  encryptNoteMemo,
  encryptSelfNoteMemo,
  evaluateVaultGuardOutflow,
  exportFullViewingKey,
  frToBeBytes,
  isValidAudrenAddress,
  isValidBearerNote,
  parseAudrenAddress,
  parseAudrenPaymentUri,
  planBearerInspectNullifiers,
  planBearerInspectPages,
  poseidon2,
  poseidon4,
  prepareBearerNote,
  prepareDynamicBearerDeposit,
  prepareDynamicNoteMemo,
  prepareDynamicSelfNoteMemo,
  scanPagesForBearerSecret,
  verifyBearerNoteFromAccounts,
  selectRootSnapshotForNotes,
  tryDecryptAndVerifyMemo,
  verifySelectiveDisclosureProof,
} from '../dist/index.js';
import {
  AudrenWasmProver,
  dummyInputWitness,
  dummyOutputWitness,
} from '../dist/prover-entry.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const vectors = JSON.parse(
  readFileSync(path.resolve(__dirname, '../../../spec/test-vectors.json'), 'utf8'),
);

const toHex = (bytes) => Buffer.from(bytes).toString('hex');
const fromHex = (hex) => new Uint8Array(Buffer.from(hex, 'hex'));

test('TypeScript @audren-xyz/sdk & @audren-xyz/sdk/prover WASM match spec/test-vectors.json byte-for-byte', async () => {
  assert.equal(PROTOCOL_VERSION, vectors.protocol_version);
  assert.equal(AUDREN_PROGRAM_ID, vectors.program_id);

  // 1. Keys, subaccounts, Bech32m aud1... address, DefiSessionKeypair
  const aliceSeed = fromHex(vectors.alice.seed_hex);
  const bobSeed = fromHex(vectors.bob.seed_hex);
  const alice = deriveKeysFromSeed(aliceSeed);
  const aliceSub1 = deriveSubaccountKeys(aliceSeed, 1);
  const bob = deriveKeysFromSeed(bobSeed);

  for (const [k, exp] of [
    [alice, vectors.alice],
    [aliceSub1, vectors.alice_sub1],
    [bob, vectors.bob],
  ]) {
    assert.equal(toHex(k.spendSkBytes), exp.spend_sk_hex);
    assert.equal(toHex(k.spendPkBytes), exp.spend_pk_hex);
    assert.equal(toHex(k.nkBytes), exp.nk_hex);
    assert.equal(toHex(k.viewSk), exp.view_sk_hex);
    assert.equal(toHex(k.viewPk), exp.view_pk_hex);
    assert.equal(k.address, exp.address);
    assert.equal(k.address.length, 114);
    const parsed = parseAudrenAddress(k.address);
    assert.equal(toHex(parsed.spendPk), exp.spend_pk_hex);
    assert.equal(toHex(parsed.viewPk), exp.view_pk_hex);
  }

  const sess0 = deriveDefiSessionKeypair(aliceSeed, 0);
  const sess3 = deriveDefiSessionKeypair(aliceSeed, 3);
  assert.equal(toHex(sess0.secretSeed), vectors.defi_session_0.secret_seed_hex);
  assert.equal(sess0.pubkeyBase58, vectors.defi_session_0.pubkey_b58);
  assert.equal(toHex(sess3.secretSeed), vectors.defi_session_3.secret_seed_hex);
  assert.equal(sess3.pubkeyBase58, vectors.defi_session_3.pubkey_b58);

  // 2. Pure-TS Circom BN254 Poseidon & ZERO_HASHES_4ARY
  assert.equal(toHex(frToBeBytes(poseidon2(1n, 2n))), vectors.poseidon.poseidon2_1_2_hex);
  assert.equal(toHex(frToBeBytes(poseidon4(0n, 0n, 0n, 0n))), vectors.poseidon.poseidon4_zeros_hex);
  assert.equal(toHex(frToBeBytes(ZERO_HASHES_4ARY[18])), vectors.poseidon.zero_hash_level18_hex);
  assert.equal(toHex(frToBeBytes(ZERO_HASHES_4ARY[19])), vectors.poseidon.zero_hash_level19_hex);
  assert.equal(toHex(frToBeBytes(ZERO_HASHES_4ARY[20])), vectors.poseidon.zero_hash_level20_hex);

  // 3. Asset IDs (WSOL & USDC under audren/v1/asset)
  const wsolMintBytes = base58Decode(WSOL_MINT);
  const wsolAsset = deriveAssetId(wsolMintBytes);
  const usdcAsset = deriveAssetId(base58Decode(vectors.asset_ids.usdc_mint_b58));
  assert.equal(toHex(frToBeBytes(wsolAsset)), vectors.asset_ids.wsol_asset_id_hex);
  assert.equal(toHex(deriveAssetIdBytes(wsolMintBytes)), vectors.asset_ids.wsol_asset_id_hex);
  assert.equal(toHex(frToBeBytes(usdcAsset)), vectors.asset_ids.usdc_asset_id_hex);

  // 4. Versioned 106 B memo encryption, AEAD AAD, FVK decryption + commitment check, dynamic 72 B memo & low-order X25519
  const ephSec = fromHex(vectors.memo.eph_secret_hex);
  const amount = BigInt(vectors.memo.amount);
  const mint = fromHex(vectors.memo.mint_hex);
  const paymentId = fromHex(vectors.memo.payment_id_hex);
  const { tweak, blinding, memo } = encryptNoteMemo(alice.viewPk, ephSec, amount, mint, paymentId);
  const stealth = deriveStealthOwner(alice.spendPk, tweak);
  const cm = computeNoteCommitment(stealth, deriveAssetId(mint), amount, blinding);
  const cmBe = frToBeBytes(cm);

  assert.equal(toHex(frToBeBytes(tweak)), vectors.memo.tweak_hex);
  assert.equal(toHex(frToBeBytes(blinding)), vectors.memo.blinding_hex);
  assert.equal(toHex(frToBeBytes(stealth)), vectors.memo.stealth_owner_hex);
  assert.equal(toHex(cmBe), vectors.memo.commitment_hex);
  assert.equal(toHex(cmBe), vectors.poseidon.poseidon5_note_hex);
  assert.equal(toHex(memo), vectors.memo.memo_106_hex);

  const fvk = exportFullViewingKey(alice);
  const dec = tryDecryptAndVerifyMemo(fvk, memo, cmBe);
  assert.ok(dec);
  assert.equal(dec.amount, amount);
  assert.equal(dec.memoVersion, MEMO_VERSION_V1);
  assert.equal(dec.memoFlags, 0);
  assert.equal(toHex(dec.paymentId), vectors.memo.payment_id_hex);
  assert.equal(dec.isDynamic, false);
  // Forged commitment MUST be rejected
  const badCm = new Uint8Array(cmBe);
  badCm[31] ^= 1;
  assert.equal(tryDecryptAndVerifyMemo(fvk, memo, badCm), null);

  // Domain-separated 72 B dynamic note memo (X25519)
  const dyn = prepareDynamicNoteMemo(bob.viewPk, fromHex(vectors.memo.dyn_eph_secret_hex));
  assert.equal(toHex(frToBeBytes(dyn.tweak)), vectors.memo.dyn_tweak_hex);
  assert.equal(toHex(frToBeBytes(dyn.blinding)), vectors.memo.dyn_blinding_hex);
  assert.equal(toHex(dyn.dynHead34), vectors.memo.dyn_head_34_hex);
  assert.equal(toHex(dyn.dynMask72), vectors.memo.dyn_mask_72_hex);
  const bobFvk = exportFullViewingKey(bob);
  const dynDec = tryDecryptAndVerifyMemo(
    bobFvk,
    fromHex(vectors.memo.dyn_stamped_memo_106_hex),
    fromHex(vectors.memo.dyn_commitment_hex),
  );
  assert.ok(dynDec);
  assert.equal(dynDec.isDynamic, true);
  assert.equal(dynDec.amount, BigInt(vectors.memo.dyn_amount));
  assert.equal(toHex(dynDec.mint), vectors.memo.dyn_mint_hex);

  // Track 2: Post-quantum symmetric nk-rooted self-memos & decoy key parity
  const sm = vectors.self_memo;
  assert.equal(toHex(deriveSelfMemoKey(alice.nkBytes)), sm.self_memo_key_hex);
  assert.equal(toHex(deriveDecoyKey(alice.nkBytes)), sm.decoy_key_hex);
  const selfEnc = encryptSelfNoteMemo(
    alice.nkBytes,
    fromHex(sm.ephemeral_seed_hex),
    BigInt(sm.amount),
    fromHex(sm.mint_hex),
    fromHex(sm.payment_id_hex),
  );
  const selfStealth = deriveStealthOwner(alice.spendPk, selfEnc.tweak);
  const selfCmBe = frToBeBytes(
    computeNoteCommitment(selfStealth, deriveAssetId(fromHex(sm.mint_hex)), BigInt(sm.amount), selfEnc.blinding),
  );
  assert.equal(toHex(frToBeBytes(selfEnc.tweak)), sm.tweak_hex);
  assert.equal(toHex(frToBeBytes(selfEnc.blinding)), sm.blinding_hex);
  assert.equal(toHex(frToBeBytes(selfStealth)), sm.stealth_owner_hex);
  assert.equal(toHex(selfCmBe), sm.commitment_hex);
  assert.equal(toHex(selfEnc.memo), sm.memo_106_hex);
  assert.equal(checkMemoViewTag(fvk, selfEnc.memo.subarray(0, 2), selfEnc.memo.subarray(2, 34)), true);
  const selfDec = tryDecryptAndVerifyMemo(fvk, selfEnc.memo, selfCmBe);
  assert.ok(selfDec);
  assert.equal(selfDec.amount, BigInt(sm.amount));
  assert.equal(toHex(selfDec.mint), sm.mint_hex);
  assert.equal(toHex(selfDec.paymentId), sm.payment_id_hex);
  assert.equal(selfDec.isDynamic, false);
  // Bob cannot decrypt Alice's self-memo
  assert.equal(tryDecryptAndVerifyMemo(bobFvk, selfEnc.memo, selfCmBe), null);

  const selfDyn = prepareDynamicSelfNoteMemo(alice.nkBytes, fromHex(sm.dyn_ephemeral_seed_hex));
  assert.equal(toHex(frToBeBytes(selfDyn.tweak)), sm.dyn_tweak_hex);
  assert.equal(toHex(frToBeBytes(selfDyn.blinding)), sm.dyn_blinding_hex);
  assert.equal(toHex(selfDyn.dynHead34), sm.dyn_head_34_hex);
  assert.equal(toHex(selfDyn.dynMask72), sm.dyn_mask_72_hex);
  const selfDynDec = tryDecryptAndVerifyMemo(
    fvk,
    fromHex(sm.dyn_stamped_memo_106_hex),
    fromHex(sm.dyn_commitment_hex),
  );
  assert.ok(selfDynDec);
  assert.equal(selfDynDec.isDynamic, true);
  assert.equal(selfDynDec.amount, BigInt(sm.dyn_amount));
  assert.equal(toHex(selfDynDec.mint), sm.dyn_mint_hex);

  // Low-order X25519 points MUST be rejected
  if (vectors.low_order_x25519) {
    for (const badHex of [vectors.low_order_x25519.all_zero_epk_hex, vectors.low_order_x25519.order_8_epk_hex]) {
      const badEpk = fromHex(badHex);
      assert.equal(checkMemoViewTag(fvk, new Uint8Array(2), badEpk), false);
      assert.throws(() => encryptNoteMemo(badEpk, ephSec, 1n, wsolMintBytes));
      assert.throws(() => prepareDynamicNoteMemo(badEpk, ephSec));
    }
  }

  // 5. Mode 1 Selective Disclosure
  const sd = {
    poolId: vectors.selective_disclosure.pool_id,
    laneId: vectors.selective_disclosure.lane_id,
    leafIndex: BigInt(vectors.selective_disclosure.leaf_index),
    stealthOwner: new Uint8Array(vectors.selective_disclosure.stealth_owner),
    mint: new Uint8Array(vectors.selective_disclosure.mint),
    amount: BigInt(vectors.selective_disclosure.amount),
    blinding: new Uint8Array(vectors.selective_disclosure.blinding),
    commitment: new Uint8Array(vectors.selective_disclosure.commitment),
  };
  assert.equal(verifySelectiveDisclosureProof(sd, cmBe), true);
  assert.equal(verifySelectiveDisclosureProof(sd, badCm), false);

  // 6. All 14 canonical v1 PDAs (`audren_*`)
  const nfSample = frToBeBytes(computeRealNullifier(alice.nk, cm, (2n << 36n) | 5n));
  assert.equal(toHex(nfSample), vectors.pdas.nullifier_hex);
  const checkPda = (got, exp) => {
    assert.equal(got.address, exp.address);
    assert.equal(got.bump, exp.bump);
  };
  checkPda(derivePoolPdaSync(0), vectors.pdas.pool);
  checkPda(deriveVaultAuthPdaSync(0), vectors.pdas.vault_auth);
  checkPda(deriveLanePdaSync(0, 2), vectors.pdas.lane);
  checkPda(deriveLaneRentVaultPdaSync(0, 2), vectors.pdas.lane_rent);
  checkPda(deriveSubtreePdaSync(0, 2, 7n), vectors.pdas.subtree);
  checkPda(deriveSubrootPdaSync(0, 2, 7n), vectors.pdas.subroot);
  checkPda(deriveMemoPdaSync(0, 2, 7n), vectors.pdas.memo);
  checkPda(deriveNfPagePdaSync(0, 2, 7n), vectors.pdas.nf_page);
  checkPda(deriveRootsPdaSync(0), vectors.pdas.roots);
  checkPda(deriveNullifierPdaSync(0, nfSample), vectors.pdas.nullifier);
  checkPda(deriveEscrowPdaSync(0, 5), vectors.pdas.escrow);
  checkPda(deriveUnwrapPdaSync(0, nfSample), vectors.pdas.unwrap);
  checkPda(deriveGuardianPdaSync(0), vectors.pdas.guardian);
  checkPda(deriveVaultGuardPdaSync(0, WSOL_MINT), vectors.pdas.vault_guard_wsol);

  // 7. All 3 v1 ctx_hash transcripts (with vkId bound!)
  const ctxPriv = computeTransactCtxHash({
    poolId: 0,
    vkId: 0,
    outLaneId: 2,
    outputMask: 0b111,
    assetMode: ASSET_MODE_PRIVATE,
    unwrapWsol: false,
    publicAssetId: new Uint8Array(32),
    publicAmountOut: 0n,
    relayerFeeAmount: 0n,
    memosBytes: memo,
  });
  assert.equal(toHex(frToBeBytes(ctxPriv)), vectors.ctx_hashes.transact_private_ctx_hash_hex);

  const ctxWsol = computeTransactCtxHash({
    poolId: 0,
    vkId: 0,
    outLaneId: 2,
    outputMask: 0,
    assetMode: ASSET_MODE_PUBLIC,
    unwrapWsol: true,
    recipient: sess0.pubkeyBase58,
    relayerFeeRecipient: sess3.pubkeyBase58,
    publicAssetId: frToBeBytes(wsolAsset),
    publicAmountOut: 1_000_000_000n,
    relayerFeeAmount: 5_000_000n,
    memosBytes: new Uint8Array(0),
  });
  assert.equal(toHex(frToBeBytes(ctxWsol)), vectors.ctx_hashes.transact_wsol_unwrap_ctx_hash_hex);

  const ctxExec = computeExecCtxHash({
    poolId: 0,
    vkId: 0,
    outLaneId: 1,
    escrowShard: 3,
    changeMask: 0b01,
    feeOnOutput: true,
    assetIn: frToBeBytes(usdcAsset),
    amountIn: 50_000_000n,
    relayerFeeAmount: 2_000_000n,
    relayerFeeRecipient: sess3.pubkeyBase58,
    assetOut: frToBeBytes(wsolAsset),
    minAmountOut: 400_000_000n,
    routerProg: base58Encode(new Uint8Array(32).fill(0x77)),
    routerAccounts: [
      { pubkey: base58Encode(new Uint8Array(32).fill(0x88)), isSigner: false, isWritable: true },
      { pubkey: base58Encode(new Uint8Array(32).fill(0x99)), isSigner: false, isWritable: false },
    ],
    outStealthOwner: frToBeBytes(stealth),
    outBlinding: frToBeBytes(blinding),
    dynMemoHead: dyn.dynHead34,
    dynMemoMask: dyn.dynMask72,
    routerIxData: new Uint8Array([1, 2, 3, 4]),
    changeMemos: memo,
  });
  assert.equal(toHex(frToBeBytes(ctxExec)), vectors.ctx_hashes.exec_fee_on_output_ctx_hash_hex);

  // 8. PoolState (v1 with pendingAuthority) & GlobalRootHistory decoding
  const decodedPool = decodePoolState(fromHex(vectors.pool_state.raw_hex));
  assert.equal(decodedPool.version, PROTOCOL_VERSION);
  assert.equal(decodedPool.poolId, vectors.pool_state.pool_id);
  assert.equal(decodedPool.activeLanes, vectors.pool_state.active_lanes);
  assert.equal(decodedPool.rootEpochInterval, BigInt(vectors.pool_state.root_epoch_interval));
  assert.equal(decodedPool.noteRentFee, BigInt(vectors.pool_state.note_rent_fee));
  assert.equal(decodedPool.nfRentFee, BigInt(vectors.pool_state.nf_rent_fee));
  assert.equal(decodedPool.paused, vectors.pool_state.paused);
  assert.equal(decodedPool.authorityEpoch, vectors.pool_state.authority_epoch);
  if (vectors.pool_state.pending_authority_b58) {
    assert.equal(base58Encode(decodedPool.pendingAuthority), vectors.pool_state.pending_authority_b58);
  }

  // 8b. Track 1 Blast-Radius Protection (PoolGuardian, VaultGuard, Soundness Canary)
  const br = vectors.blast_radius;
  assert.equal(PAUSE_OPEN, br.pause_open);
  assert.equal(PAUSE_SOFT, br.pause_soft);
  assert.equal(PAUSE_HARD_FREEZE, br.pause_hard_freeze);
  assert.equal(TAG_TRIP_SOUNDNESS_CANARY, br.tag_trip_soundness_canary);
  assert.equal(AUDREN_ERRORS[br.err_outflow_cap_exceeded], 'OutflowCapExceeded');
  assert.equal(
    toHex(computeSoundnessCanaryPublicInput(AUDREN_PROGRAM_ID, 0, 0)),
    br.soundness_canary_public_input_hex,
  );
  const decodedGuardian = decodePoolGuardian(fromHex(br.guardian_raw_hex));
  assert.equal(decodedGuardian.bump, br.guardian_bump);
  assert.equal(decodedGuardian.guardian, br.guardian_b58);
  assert.equal(decodedGuardian.authorityEpoch, br.guardian_authority_epoch);
  const decodedGuard = decodeVaultGuard(fromHex(br.vault_guard_raw_hex));
  assert.equal(decodedGuard.bump, br.vault_guard_bump);
  assert.equal(decodedGuard.enabled, br.vault_guard_enabled);
  assert.equal(decodedGuard.maxOutflow, BigInt(br.vault_guard_max_outflow));
  assert.equal(decodedGuard.windowSlots, BigInt(br.vault_guard_window_slots));
  assert.equal(decodedGuard.usedOutflow, BigInt(br.vault_guard_used_outflow));
  assert.equal(decodedGuard.lastSlot, BigInt(br.vault_guard_last_slot));
  assert.equal(decodedGuard.maxSingleTx, BigInt(br.vault_guard_max_single_tx));
  assert.equal(
    decayedVaultGuardUsed(decodedGuard, BigInt(br.vault_guard_eval_slot)),
    BigInt(br.vault_guard_expected_decayed_used),
  );
  const evalRes = evaluateVaultGuardOutflow(
    decodedGuard,
    BigInt(br.vault_guard_eval_amount),
    BigInt(br.vault_guard_eval_slot),
  );
  assert.ok(evalRes);
  assert.equal(evalRes.usedOutflow, BigInt(br.vault_guard_expected_new_used));
  assert.equal(evalRes.lastSlot, BigInt(br.vault_guard_expected_new_slot));

  const rhVec = vectors.root_history;
  assert.equal(ROOT_HISTORY_LEN, rhVec.account_len);
  assert.equal(ROOTS_MAGIC, rhVec.magic);
  assert.equal(SLOT_RING_LEN, rhVec.slot_ring_len);
  assert.equal(EPOCH_RING_LEN, rhVec.epoch_ring_len);
  assert.equal(DEFAULT_ROOT_EPOCH_INTERVAL, BigInt(rhVec.default_epoch_interval));
  assert.equal(TAG_INIT_ROOT_HISTORY, rhVec.tag_init_root_history);
  assert.equal(AUDREN_ERRORS[rhVec.err_invalid_root_ring], 'InvalidRootRing');
  assert.equal(AUDREN_ERRORS[rhVec.err_root_index_out_of_bounds], 'RootIndexOutOfBounds');
  assert.equal(AUDREN_ERRORS[rhVec.err_root_history_mismatch], 'RootHistoryMismatch');

  const decodedRoots = decodeGlobalRootHistory(fromHex(rhVec.raw_hex));
  assert.equal(decodedRoots.version, PROTOCOL_VERSION);
  assert.equal(decodedRoots.poolId, rhVec.pool_id);
  assert.equal(decodedRoots.bump, rhVec.bump);
  assert.equal(decodedRoots.slotCursor, rhVec.slot_cursor);
  assert.equal(decodedRoots.epochCursor, rhVec.epoch_cursor);
  assert.equal(decodedRoots.slotCount, rhVec.slot_count);
  assert.equal(decodedRoots.epochCount, rhVec.epoch_count);
  assert.equal(decodedRoots.latestSlot, BigInt(rhVec.latest_slot));
  assert.equal(decodedRoots.stableEpochId, BigInt(rhVec.stable_epoch_id));
  assert.equal(decodedRoots.stableSlot, BigInt(rhVec.stable_slot));
  assert.equal(decodedRoots.epochInterval, BigInt(rhVec.epoch_interval));
  assert.equal(toHex(decodedRoots.latestSuperRoot), rhVec.latest_super_root_hex);
  assert.equal(toHex(decodedRoots.stableSuperRoot), rhVec.stable_super_root_hex);
  assert.equal(toHex(decodedRoots.latestSuperRoot), vectors.groth16.super_root_hex);
  assert.equal(decodedRoots.latestLaneCounts[2], BigInt(rhVec.lane2_leaf_count));
  assert.equal(decodedRoots.stableLaneCounts[2], BigInt(rhVec.lane2_leaf_count));
  assert.equal(toHex(decodedRoots.slotRing[0].superRoot), rhVec.latest_super_root_hex);
  assert.equal(decodedRoots.slotRing[0].slot, BigInt(rhVec.latest_slot));
  assert.equal(toHex(decodedRoots.epochRing[0].superRoot), rhVec.stable_super_root_hex);
  assert.equal(decodedRoots.epochRing[0].slot, BigInt(rhVec.stable_slot));

  const chosen = selectRootSnapshotForNotes(decodedRoots, [{ laneId: 2, leafIndex: 5n }]);
  assert.ok(chosen);
  assert.equal(chosen.ringKind, ROOT_RING_EPOCH);
  assert.equal(chosen.ringIdx, rhVec.epoch_cursor);
  assert.equal(chosen.slot, BigInt(rhVec.stable_slot));
  assert.equal(toHex(chosen.superRoot), vectors.groth16.super_root_hex);

  // 9. Historical Merkle witness + LIVE WASM BN254 Groth16 proving byte-for-byte parity!
  const leaves = [0n, 0n, 0n, 0n, 0n, cm];
  const sub0 = computeSubtree256Root(leaves, 6);
  let lroot = sub0;
  for (let h = 4; h < 18; h++) {
    lroot = poseidon4(lroot, ZERO_HASHES_4ARY[h], ZERO_HASHES_4ARY[h], ZERO_HASHES_4ARY[h]);
  }
  const laneRoots = new Array(NUM_LANES).fill(ZERO_HASHES_4ARY[18]);
  laneRoots[2] = lroot;
  const superRoot = computeSuperRoot4Ary(laneRoots);
  assert.equal(toHex(frToBeBytes(superRoot)), vectors.groth16.super_root_hex);

  const path5 = buildHistoricalWitness4Ary({
    laneId: 2,
    targetLeafIdx: 5n,
    laneRoots,
    laneLeafCount: 6n,
    finalizedSubtreeRoots: [],
    targetPageLeaves: leaves,
    frontierPageLeaves: leaves,
  });
  assert.equal(computeMerkleRoot4Ary(path5, cm), superRoot);

  const prover = await AudrenWasmProver.init();
  const wasmPoseidon2 = prover.poseidonHashWasm([frToBeBytes(1n), frToBeBytes(2n)]);
  assert.equal(toHex(wasmPoseidon2), vectors.poseidon.poseidon2_1_2_hex);

  const out0Stealth = deriveStealthOwner(bob.spendPk, 0x101n);
  const out1Stealth = deriveStealthOwner(alice.spendPk, 0x102n);
  assert.equal(vectors.groth16.vk_id, 0);
  assert.equal(toHex(frToBeBytes(out0Stealth)), vectors.groth16.out0_stealth_owner_hex);
  assert.equal(toHex(frToBeBytes(out1Stealth)), vectors.groth16.out1_stealth_owner_hex);

  const t0 = performance.now();
  const proofRes = prover.proveJoinsplit(
    {
      superRoot,
      txAssetId: wsolAsset,
      publicAssetId: 0n,
      publicAmountOut: 0n,
      relayerFeeAmount: 0n,
      ctxHash: ctxPriv,
      omitNf1: true,
      inputs: [
        {
          spendSk: alice.spendSk,
          tweak,
          assetId: wsolAsset,
          amount,
          blinding,
          isDummy: false,
          merklePath: path5,
        },
        dummyInputWitness(alice.spendSk, wsolAsset, 0x5555n),
      ],
      outputs: [
        {
          stealthOwner: out0Stealth,
          assetId: wsolAsset,
          amount: 1_000_000n,
          blinding: 0x201n,
        },
        {
          stealthOwner: out1Stealth,
          assetId: wsolAsset,
          amount: 500_000n,
          blinding: 0x202n,
        },
        dummyOutputWitness(wsolAsset, 0x203n),
      ],
    },
    new Uint8Array(32).fill(0x99),
  );
  const proveMs = Math.round(performance.now() - t0);

  assert.equal(toHex(proofRes.nf0), vectors.groth16.nf0_hex);
  assert.equal(toHex(proofRes.nf1), vectors.groth16.nf1_hex);
  assert.equal(toHex(proofRes.cm0), vectors.groth16.cm0_hex);
  assert.equal(toHex(proofRes.cm1), vectors.groth16.cm1_hex);
  assert.equal(toHex(proofRes.cm2), vectors.groth16.cm2_hex);
  assert.equal(toHex(proofRes.publicInputHash), vectors.groth16.public_input_hash_hex);
  assert.equal(toHex(proofRes.proof192), vectors.groth16.proof_192_hex);

  const localPubHash = computePublicInputHash({
    superRoot,
    nf0: BigInt(`0x${vectors.groth16.nf0_hex}`),
    nf1: 0n,
    cm0: BigInt(`0x${vectors.groth16.cm0_hex}`),
    cm1: BigInt(`0x${vectors.groth16.cm1_hex}`),
    cm2: BigInt(`0x${vectors.groth16.cm2_hex}`),
    publicAssetId: 0n,
    publicAmountOut: 0n,
    relayerFeeAmount: 0n,
    ctxHash: ctxPriv,
  });
  assert.equal(toHex(frToBeBytes(localPubHash)), vectors.groth16.public_input_hash_hex);
  console.log(`WASM Groth16 proveJoinsplit verified byte-for-byte in ${proveMs} ms`);

  // Payment URI & aud1... validation cross-SDK vector parity
  const pu = vectors.payment_uri;
  assert.equal(isValidAudrenAddress(pu.address), true);
  assert.equal(isValidAudrenAddress(pu.address.toUpperCase()), true);
  assert.equal(isValidAudrenAddress('not-an-aud1-address'), false);
  const builtUri = buildAudrenPaymentUri({
    address: pu.address,
    mint: pu.mint_b58,
    amount: BigInt(pu.amount),
    paymentId: fromHex(pu.payment_id_hex),
    label: pu.label,
  });
  assert.equal(builtUri, pu.canonical_uri);
  const parsedUri = parseAudrenPaymentUri(pu.canonical_uri);
  assert.equal(parsedUri.address, pu.address);
  assert.equal(parsedUri.mint, pu.mint_b58);
  assert.equal(parsedUri.amount, BigInt(pu.amount));
  assert.equal(toHex(parsedUri.paymentIdBytes), pu.payment_id_hex);
  assert.equal(parsedUri.paymentIdDisplay, pu.payment_id_display);
  assert.equal(parsedUri.label, pu.label);

  const builtEdgeUri = buildAudrenPaymentUri({
    address: pu.address,
    paymentId: fromHex(pu.edge_0x_payment_id_hex),
  });
  assert.equal(builtEdgeUri, pu.edge_0x_uri);
  const parsedEdgeUri = parseAudrenPaymentUri(pu.edge_0x_uri);
  assert.equal(toHex(parsedEdgeUri.paymentIdBytes), pu.edge_0x_payment_id_hex);
  assert.equal(parsedEdgeUri.paymentIdDisplay, pu.edge_0x_payment_id_display);

  // Portable Bearer Note Capability (`audren-bearer/v1`, `audb1...`) cross-SDK conformance
  const bv = vectors.bearer;
  const bSecret = deriveBearerSeed(fromHex(bv.master_seed_hex), bv.bearer_index);
  assert.equal(toHex(bSecret), bv.secret_hex);
  const bKeys = deriveBearerKeys(bSecret);
  assert.equal(toHex(bKeys.spendSkBytes), bv.keys.spend_sk_hex);
  assert.equal(toHex(bKeys.spendPkBytes), bv.keys.spend_pk_hex);
  assert.equal(toHex(bKeys.nkBytes), bv.keys.nk_hex);
  assert.equal(toHex(bKeys.viewSk), bv.keys.view_sk_hex);
  assert.equal(toHex(bKeys.viewPk), bv.keys.view_pk_hex);
  assert.equal(bKeys.address, bv.keys.address);

  const bPrep = prepareBearerNote({
    secret: bSecret,
    rand32: fromHex(bv.rand_32_hex),
    amount: BigInt(bv.amount),
    mint: fromHex(bv.mint_hex),
    paymentId: fromHex(bv.payment_id_hex),
  });
  assert.equal(toHex(bPrep.stealthOwnerBytes), bv.stealth_owner_hex);
  assert.equal(toHex(bPrep.tweakBytes), bv.tweak_hex);
  assert.equal(toHex(bPrep.blindingBytes), bv.blinding_hex);
  assert.equal(toHex(bPrep.commitmentBytes), bv.commitment_hex);
  assert.equal(toHex(bPrep.memo106), bv.memo_106_hex);

  const bDynPrep = prepareDynamicBearerDeposit({
    secret: bSecret,
    rand32: fromHex(bv.dyn_rand_32_hex),
  });
  assert.equal(toHex(bDynPrep.stealthOwnerBytes), bv.dyn_stealth_owner_hex);
  assert.equal(toHex(bDynPrep.tweakBytes), bv.dyn_tweak_hex);
  assert.equal(toHex(bDynPrep.blindingBytes), bv.dyn_blinding_hex);
  assert.equal(toHex(bDynPrep.dynMemoHead34), bv.dyn_memo_head_34_hex);
  assert.equal(toHex(bDynPrep.dynMask72), bv.dyn_mask_72_hex);
  assert.equal(toHex(bDynPrep.dynamicMemoInput106), bv.dynamic_memo_input_106_hex);

  const encodedBearer = encodeBearerNote({
    network: bv.network,
    poolId: bv.pool_id,
    laneId: bv.lane_id,
    leafIndex: BigInt(bv.leaf_index),
    secret: bSecret,
  });
  assert.equal(encodedBearer, bv.token);
  assert.equal(buildBearerClaimUri(encodedBearer), bv.claim_uri);
  assert.equal(
    buildBearerClaimUri(encodedBearer, 'https://claim.example.org/v1'),
    bv.web_claim_uri,
  );
  assert.equal(isValidBearerNote(bv.token), true);
  assert.equal(isValidBearerNote(bv.claim_uri), true);
  assert.equal(isValidBearerNote(bv.web_claim_uri), true);
  for (const bad of bv.invalid_tokens) {
    assert.equal(isValidBearerNote(bad), false, `expected invalid bearer token: ${bad}`);
  }

  const decodedBearer = decodeBearerNote(bv.web_claim_uri);
  assert.equal(decodedBearer.token, bv.token);
  assert.equal(decodedBearer.network, bv.network);
  assert.equal(decodedBearer.poolId, bv.pool_id);
  assert.equal(decodedBearer.laneId, bv.lane_id);
  assert.equal(decodedBearer.leafIndex, BigInt(bv.leaf_index));
  assert.equal(toHex(decodedBearer.secret), bv.secret_hex);

  const strictPages = planBearerInspectPages(decodedBearer, {
    programId: vectors.program_id,
    privacyMode: 'strict',
    activeLanesHint: 4,
  });
  assert.deepEqual(strictPages.addresses, bv.strict_page_addresses);
  assert.equal(strictPages.targetSubtreeIndex, bv.strict_target_subtree_index);
  assert.equal(strictPages.targetMemoIndex, bv.strict_target_memo_index);
  const fastPages = planBearerInspectPages(decodedBearer, {
    programId: vectors.program_id,
    privacyMode: 'fast',
    activeLanesHint: 4,
  });
  assert.deepEqual(fastPages.addresses, bv.fast_page_addresses);

  // Assemble synthetic SubtreePage + MemoPage and verify offline PQ decryption + sender recovery
  const subSeq = BigInt(bv.leaf_index) / BigInt(SUBTREE_LEAVES);
  const subSlot = Number(BigInt(bv.leaf_index) % BigInt(SUBTREE_LEAVES));
  const memoSeq = BigInt(bv.leaf_index) / BigInt(MEMO_NOTES_PER_PAGE);
  const memoSlot = Number(BigInt(bv.leaf_index) % BigInt(MEMO_NOTES_PER_PAGE));

  const subPage = new Uint8Array(SUBTREE_PAGE_LEN);
  subPage.set(new TextEncoder().encode(SUBTREE_MAGIC), SB_OFF_MAGIC);
  subPage[SB_OFF_LANE_ID] = bv.lane_id;
  new DataView(subPage.buffer).setUint16(SB_OFF_COUNT, subSlot + 1, true);
  new DataView(subPage.buffer).setUint32(SB_OFF_POOL_ID, bv.pool_id, true);
  new DataView(subPage.buffer).setBigUint64(SB_OFF_PAGE_SEQ, subSeq, true);
  subPage.set(bPrep.commitmentBytes, SB_OFF_LEAVES + subSlot * 32);

  const memoPage = new Uint8Array(MEMO_PAGE_LEN);
  memoPage.set(new TextEncoder().encode(MEMO_MAGIC), MM_OFF_MAGIC);
  memoPage[MM_OFF_LANE_ID] = bv.lane_id;
  new DataView(memoPage.buffer).setUint16(MM_OFF_COUNT, memoSlot + 1, true);
  new DataView(memoPage.buffer).setUint32(MM_OFF_POOL_ID, bv.pool_id, true);
  new DataView(memoPage.buffer).setBigUint64(MM_OFF_PAGE_SEQ, memoSeq, true);
  memoPage.set(bPrep.memo106.subarray(0, 2), MM_OFF_VIEW_TAGS + memoSlot * 2);
  memoPage.set(bPrep.memo106.subarray(2, 34), MM_OFF_EPHEMERAL_PKS + memoSlot * 32);
  memoPage.set(
    bPrep.memo106.subarray(34, MEMO_ENTRY_WIRE_LEN),
    MM_OFF_CIPHERTEXTS + memoSlot * MEMO_CT_LEN,
  );

  const inspected = verifyBearerNoteFromAccounts({
    decoded: decodedBearer,
    subtreePageData: subPage,
    memoPageData: memoPage,
    nullifierAccountExists: false,
    programId: vectors.program_id,
  });
  assert.equal(inspected.status, 'unclaimed');
  assert.equal(inspected.globalLeafIndex, BigInt(bv.global_leaf_index));
  assert.equal(inspected.amount, BigInt(bv.amount));
  assert.equal(inspected.mintB58, bv.mint_b58);
  assert.equal(inspected.paymentIdDisplay, bv.payment_id_display);
  assert.equal(toHex(inspected.nullifier), bv.nullifier_hex);
  assert.equal(inspected.nullifierPda, bv.nullifier_pda);

  const strictNfs = planBearerInspectNullifiers(decodedBearer, inspected.nullifier, {
    programId: vectors.program_id,
    privacyMode: 'strict',
  });
  assert.deepEqual(strictNfs.addresses, bv.strict_nullifier_addresses);
  assert.equal(strictNfs.targetNullifierIndex, bv.strict_target_nullifier_index);
  const fastNfs = planBearerInspectNullifiers(decodedBearer, inspected.nullifier, {
    programId: vectors.program_id,
    privacyMode: 'fast',
  });
  assert.deepEqual(fastNfs.addresses, bv.fast_nullifier_addresses);

  const recovered = scanPagesForBearerSecret({
    secret: bSecret,
    poolId: bv.pool_id,
    laneId: bv.lane_id,
    subtreePageData: subPage,
    memoPageData: memoPage,
  });
  assert.ok(recovered !== null);
  assert.equal(recovered.leafIndex, BigInt(bv.leaf_index));
  assert.equal(toHex(recovered.nullifier), bv.nullifier_hex);
});
