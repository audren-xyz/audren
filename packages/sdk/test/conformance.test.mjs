import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { fileURLToPath } from 'node:url';
import path from 'node:path';

import {
  ASSET_MODE_PRIVATE,
  ASSET_MODE_PUBLIC,
  AUDREN_PROGRAM_ID,
  AudrenGatewayClient,
  AudrenGatewayError,
  BEARER_NETWORK_MAINNET,
  BUNDLE_KIND_DEPOSIT,
  BUNDLE_KIND_TRANSACT,
  BUNDLE_PAGE_LEN,
  CANONICAL_PK_BYTES,
  CANONICAL_PK_SHA256,
  CANONICAL_UPK_BYTES,
  CANONICAL_UPK_SHA256,
  CU_LIMIT_ARCHIVE_ROOT,
  CU_LIMIT_DEPOSIT,
  CU_LIMIT_DEPOSIT_HOOK,
  CU_LIMIT_EXEC_VIA_ESCROW_BASE,
  CU_LIMIT_INIT_POOL,
  CU_LIMIT_OPEN_PAGE,
  CU_LIMIT_REGISTER_KEM_KEY,
  CU_LIMIT_ROTATE_VK,
  CU_LIMIT_TRANSACT_FULL_EXIT,
  CU_LIMIT_TRANSACT_PRIVATE,
  CU_LIMIT_TRANSACT_WITHDRAW,
  DYN_MEMO_HEAD_LEN,
  FOREST_HEIGHT,
  GUARDIAN_LEN,
  KEM_KEY_REGISTRY_LEN,
  KEM_PAGE_LEN,
  MAX_BUNDLES,
  MEMO_CT_LEN,
  MEMO_ENTRY_WIRE_LEN,
  MEMO_META_FLAG_HAS_KEM,
  MEMO_META_FLAG_HAS_SIBLING,
  MEMO_META_LEN,
  MEMO_PAGE_LEN,
  NF_PAGE_LEN,
  OPEN_PAGE_KIND_MEMO,
  POOL_STATE_LEN,
  PROTOCOL_VERSION,
  PROVE_OUTPUT_BYTES,
  ROOT_CHECKPOINT_LEN,
  ROOT_HISTORY_LEN,
  ROOT_RING_EPOCH,
  SIBLING_PAGE_LEN,
  SUBROOT_PAGE_LEN,
  TAG_ARCHIVE_ROOT,
  TAG_DEPOSIT,
  TAG_EXEC_VIA_ESCROW,
  TAG_INIT_POOL,
  TAG_OPEN_PAGE,
  TAG_REGISTER_KEM_KEY,
  TAG_SET_PAUSED,
  TAG_TRANSACT,
  TAG_TRIP_SOUNDNESS_CANARY,
  TAG_UPDATE_POOL,
  TOTAL_PEAKS,
  TOTAL_PUBLIC_INPUTS,
  TREE_STATE_LEN,
  VAULT_GUARD_LEN,
  VK_ID_DEFAULT,
  WASM_ABI_VERSION,
  WITNESS_TOTAL_BYTES,
  WSOL_MINT,
  XWING_CT_LEN,
  XWING_PK_LEN,
  RedundantForest,
  base58Decode,
  base58Encode,
  buildArchiveRootInstruction,
  buildAudrenPaymentUri,
  buildBearerClaimUri,
  buildOpenPageInstruction,
  buildExecViaEscrowInstruction,
  checkGatewayPreIxCompatibility,
  compileV1Message,
  computeAGlobalCompressed,
  isValidSolanaTxId,
  computeBalanceProofCtxHash,
  computeDepositBundle,
  computeDepositUserPre,
  computeExecBundle,
  computeExecCtxHash,
  computeExecOutPre,
  computeExecPre,
  computeExecRfdPre,
  computeKemId,
  computeKemKeyHash,
  computeNoteCommitment,
  computePair01Nf,
  computeRealNullifier,
  computeRootCheckpointSeedHash,
  computeSoundnessCanaryCtx,
  computeTransactBundle,
  computeTransactCtxHash,
  computeTransactEffBlinding,
  decodeBalanceProofHeader,
  decodeBearerNote,
  decodeMemoMeta,
  deriveAssetId,
  deriveBearerKeys,
  deriveBearerSeed,
  deriveBundlePdaSync,
  deriveDecoyKey,
  deriveDefiSessionKeypair,
  deriveEscrowPdaSync,
  deriveGatewayHoldingsChallenge,
  deriveGuardianPdaSync,
  deriveKemKeyRegistryPdaSync,
  deriveKemPdaSync,
  deriveKeysFromSeed,
  deriveMemoPdaSync,
  deriveNfPagePdaSync,
  deriveNullifierPdaSync,
  derivePoolPdaSync,
  deriveRefundBlinding,
  deriveRefundMask72,
  deriveRentVaultPdaSync,
  deriveRootCheckpointPdaSync,
  deriveRootsPdaSync,
  deriveSelfMemoKey,
  deriveSiblingPdaSync,
  deriveStealthOwner,
  deriveSubrootPdaSync,
  deriveTreePdaSync,
  deriveUnwrapPdaSync,
  deriveVaultAuthPdaSync,
  deriveVaultGuardPdaSync,
  encodeBearerNote,
  encodeMemoMeta,
  encodePaymentId,
  encodePaymentIdUtf8,
  encryptNoteMemoDerand,
  exportFullViewingKey,
  formatPaymentId,
  frFromBeBytesStrict,
  frToBeBytes,
  isValidAudrenAddress,
  parseAudrenAddress,
  parseAudrenPaymentUri,
  parseSelectiveDisclosureProofJson,
  planBearerInspectNullifiers,
  planBearerInspectPages,
  planBearerInspectSiblings,
  poseidon2Hash3,
  poseidon2PermT3,
  selectHrwPageDecoys,
  tryDecryptMemoEntry,
  validateXWingPublicKey,
  verifyForestPathPeak,
  verifySelectiveDisclosureAgainstOnchainBundle,
  verifySelectiveDisclosureFieldConsistency,
  verifyThresholdBalanceProofCrypto,
  xwingDecapsulate,
  xwingEncapsulateDerand,
  xwingPublicKeyFromSeed,
} from '../dist/index.js';
import {
  AudrenWasmProver,
  dummyInputWitness,
  dummyOutputWitness,
  encodeJoinsplitWitness,
} from '../dist/prover-entry.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(__dirname, '../../..');
const vectorsPath = path.join(repoRoot, 'spec/test-vectors.json');

const fromHex = (h) => new Uint8Array(Buffer.from(h, 'hex'));
const toHex = (b) => Buffer.from(b).toString('hex');
const sha256Hex = (b) => createHash('sha256').update(b).digest('hex');

const WSOL_MINT_BYTES = base58Decode(WSOL_MINT);

test('Official IETF draft-connolly-cfrg-xwing-kem-11 test vectors match byte-for-byte', () => {
  const cases = [
    {
      seed: '7f9c2ba4e88f827d616045507605853ed73b8093f6efbc88eb1a6eacfa66ef26',
      eseed:
        '3cb1eea988004b93103cfb0aeefd2a686e01fa4a58e8a3639ca8a1e3f9ae57e2' +
        '35b8cc873c23dc62b8d260169afa2f75ab916a58d974918835d25e6a435085b2',
      pk_sha256: '2e816deebcd76c5c80d0cd2d174478871658e8e2ff42bc9d4a6e486372e856bb',
      ct_sha256: '17cd532d657e44c897ca6583e548a5424fc70bf54f99515a4d2bcf99e3469f33',
      ss: 'd2df0522128f09dd8e2c92b1e905c793d8f57a54c3da25861f10bf4ca613e384',
    },
    {
      seed: 'badfd6dfaac359a5efbb7bcc4b59d538df9a04302e10c8bc1cbf1a0b3a5120ea',
      eseed:
        '17cda7cfad765f5623474d368ccca8af0007cd9f5e4c849f167a580b14aabdef' +
        'aee7eef47cb0fca9767be1fda69419dfb927e9df07348b196691abaeb580b32d',
      pk_sha256: 'c42ba5f8430d7d2c83739338203819f090e8303ce9c8b02107c272bfa5376916',
      ct_sha256: '1661ea86d608a1924ba30840cb0a65f13ae051e3aec9cf0f064efc0bc92f2154',
      ss: 'f2e86241c64d60f6649fbc6c5b7d17180b780a3f34355e64a85749949c45f150',
    },
    {
      seed: 'ef58538b8d23f87732ea63b02b4fa0f4873360e2841928cd60dd4cee8cc0d4c9',
      eseed:
        '22a96188d032675c8ac850933c7aff1533b94c834adbb69c6115bad4692d8619' +
        'f90b0cdf8a7b9c264029ac185b70b83f2801f2f4b3f70c593ea3aeeb613a7f1b',
      pk_sha256: '6b080d6b84f095342092fa7a22423e58bd681397ad0ef00eac92bd254db4fa95',
      ct_sha256: 'd3ca5578500344b5896cffc4fd740c9311946b82951df155e6fd86a7966b43c6',
      ss: '953f7f4e8c5b5049bdc771d1dffada0dd961477d1a2ae0988baa7ea6898d893f',
    },
  ];

  for (const [idx, c] of cases.entries()) {
    const seed = fromHex(c.seed);
    const eseed = fromHex(c.eseed);
    const pk = xwingPublicKeyFromSeed(seed);
    validateXWingPublicKey(pk);
    assert.equal(sha256Hex(pk), c.pk_sha256, `X-Wing KAT #${idx + 1} pk sha256`);

    const { sharedSecret: ssEnc, ciphertext: ct } = xwingEncapsulateDerand(pk, eseed);
    assert.equal(sha256Hex(ct), c.ct_sha256, `X-Wing KAT #${idx + 1} ct sha256`);
    assert.equal(toHex(ssEnc), c.ss, `X-Wing KAT #${idx + 1} ssEnc`);

    const ssDec = xwingDecapsulate(seed, ct);
    assert.equal(toHex(ssDec), c.ss, `X-Wing KAT #${idx + 1} ssDec`);
  }
});

test('TypeScript @audren-xyz/sdk & @audren-xyz/sdk/prover WASM match spec/test-vectors.json (v2) byte-for-byte', async () => {
  const v = JSON.parse(readFileSync(vectorsPath, 'utf8'));
  assert.equal(v.schema, 'audren-test-vectors/v2');
  assert.equal(v.protocol_version, PROTOCOL_VERSION);
  assert.equal(v.program_id, AUDREN_PROGRAM_ID);

  // 1. Layout constants, instruction tags & CU limits
  const lc = v.layout_constants;
  assert.equal(lc.protocol_version, PROTOCOL_VERSION);
  assert.equal(lc.forest_height, FOREST_HEIGHT);
  assert.equal(lc.total_peaks, TOTAL_PEAKS);
  assert.equal(lc.total_public_inputs, TOTAL_PUBLIC_INPUTS);
  assert.equal(BigInt(lc.max_bundles), MAX_BUNDLES);
  assert.equal(lc.xwing_pk_len, XWING_PK_LEN);
  assert.equal(lc.xwing_ct_len, XWING_CT_LEN);
  assert.equal(lc.pool_state_len, POOL_STATE_LEN);
  assert.equal(lc.tree_state_len, TREE_STATE_LEN);
  assert.equal(lc.root_history_len, ROOT_HISTORY_LEN);
  assert.equal(lc.bundle_page_len, BUNDLE_PAGE_LEN);
  assert.equal(lc.sibling_page_len, SIBLING_PAGE_LEN);
  assert.equal(lc.subroot_page_len, SUBROOT_PAGE_LEN);
  assert.equal(lc.memo_page_len, MEMO_PAGE_LEN);
  assert.equal(lc.kem_page_len, KEM_PAGE_LEN);
  assert.equal(lc.kem_key_registry_len, KEM_KEY_REGISTRY_LEN);
  assert.equal(lc.nf_page_len, NF_PAGE_LEN);
  assert.equal(lc.guardian_len, GUARDIAN_LEN);
  assert.equal(lc.vault_guard_len, VAULT_GUARD_LEN);
  assert.equal(lc.root_checkpoint_len, ROOT_CHECKPOINT_LEN);
  assert.equal(lc.memo_entry_wire_len, MEMO_ENTRY_WIRE_LEN);
  assert.equal(lc.memo_meta_len, MEMO_META_LEN);
  assert.deepEqual(lc.tags, [
    TAG_INIT_POOL,
    TAG_OPEN_PAGE,
    TAG_DEPOSIT,
    TAG_REGISTER_KEM_KEY,
    TAG_TRANSACT,
    TAG_EXEC_VIA_ESCROW,
    TAG_SET_PAUSED,
    TAG_UPDATE_POOL,
    TAG_TRIP_SOUNDNESS_CANARY,
    TAG_ARCHIVE_ROOT,
  ]);
  assert.deepEqual(lc.cu_limits, [
    CU_LIMIT_INIT_POOL,
    CU_LIMIT_OPEN_PAGE,
    CU_LIMIT_DEPOSIT,
    CU_LIMIT_REGISTER_KEM_KEY,
    CU_LIMIT_TRANSACT_FULL_EXIT,
    CU_LIMIT_TRANSACT_WITHDRAW,
    CU_LIMIT_TRANSACT_PRIVATE,
    CU_LIMIT_EXEC_VIA_ESCROW_BASE,
    CU_LIMIT_ROTATE_VK,
    CU_LIMIT_ARCHIVE_ROOT,
    CU_LIMIT_DEPOSIT_HOOK,
  ]);

  // 2. Keys, dual Bech32m addresses & DeFi session keypair
  const alice = deriveKeysFromSeed(fromHex(v.alice.seed_hex));
  const bob = deriveKeysFromSeed(fromHex(v.bob.seed_hex));
  for (const [label, keys, expected] of [
    ['alice', alice, v.alice],
    ['bob', bob, v.bob],
  ]) {
    assert.equal(toHex(frToBeBytes(keys.spendSk)), expected.spend_sk_hex, `${label} spend_sk`);
    assert.equal(toHex(keys.spendPkBytes), expected.spend_pk_hex, `${label} spend_pk`);
    assert.equal(toHex(keys.nkBytes), expected.nk_hex, `${label} nk`);
    assert.equal(toHex(keys.xwingPk), expected.xwing_pk_hex, `${label} xwing_pk`);
    assert.equal(toHex(keys.kemKeyHash), expected.kem_key_hash_hex, `${label} kem_key_hash`);
    assert.equal(toHex(deriveSelfMemoKey(keys.nkBytes)), expected.self_memo_key_hex, `${label} self_memo_key`);
    assert.equal(toHex(deriveDecoyKey(keys.nkBytes)), expected.decoy_key_hex, `${label} decoy_key`);
    assert.equal(keys.address, expected.short_address, `${label} short_address`);
    assert.equal(keys.fullAddress, expected.full_address, `${label} full_address`);
    assert.equal(isValidAudrenAddress(keys.address), true);
    assert.equal(isValidAudrenAddress(keys.fullAddress), true);
    const ps = parseAudrenAddress(keys.address);
    assert.equal(ps.kind, 'compact');
    assert.equal(toHex(ps.spendPk), expected.spend_pk_hex);
    assert.equal(toHex(ps.kemKeyHash), expected.kem_key_hash_hex);
    const pf = parseAudrenAddress(keys.fullAddress);
    assert.equal(pf.kind, 'full');
    assert.equal(toHex(pf.spendPk), expected.spend_pk_hex);
    assert.equal(toHex(pf.xwingPk), expected.xwing_pk_hex);
    assert.equal(toHex(pf.kemKeyHash), expected.kem_key_hash_hex);
  }

  const sess0 = deriveDefiSessionKeypair(fromHex(v.alice.seed_hex), 'kamino', 0n);
  assert.equal(toHex(sess0.secretKey), v.alice_defi_session_0.secret_seed_hex);
  assert.equal(sess0.pubkeyBase58, v.alice_defi_session_0.pubkey_b58);

  // 3. All 18 `audren_pq1_*` PDAs
  const p = v.pdas;
  const nfBytes = fromHex(p.nullifier_hex);
  const cpAGlobal = fromHex(p.checkpoint_a_global_hex);
  const cpSha = fromHex(p.checkpoint_sha256_root_hex);
  assert.equal(
    toHex(computeRootCheckpointSeedHash(VK_ID_DEFAULT, cpAGlobal, cpSha)),
    p.checkpoint_seed_hash_hex,
  );
  const checkPda = (label, got, exp) => {
    assert.equal(got.address, exp.address, `PDA ${label} address`);
    assert.equal(got.bump, exp.bump, `PDA ${label} bump`);
  };
  checkPda('pool', derivePoolPdaSync(p.pool_id), p.pool);
  checkPda('vault_auth', deriveVaultAuthPdaSync(p.pool_id), p.vault_auth);
  checkPda('tree', deriveTreePdaSync(p.pool_id), p.tree);
  checkPda('rent_vault', deriveRentVaultPdaSync(p.pool_id), p.rent_vault);
  checkPda('roots', deriveRootsPdaSync(p.pool_id), p.roots);
  checkPda('bundle', deriveBundlePdaSync(p.pool_id, BigInt(p.page_seq)), p.bundle);
  checkPda('sibling', deriveSiblingPdaSync(p.pool_id, BigInt(p.page_seq)), p.sibling);
  checkPda('subroot', deriveSubrootPdaSync(p.pool_id, BigInt(p.page_seq)), p.subroot);
  checkPda('memo', deriveMemoPdaSync(p.pool_id, BigInt(p.page_seq)), p.memo);
  checkPda('kem', deriveKemPdaSync(p.pool_id, BigInt(p.page_seq)), p.kem);
  checkPda('kem_key_registry', deriveKemKeyRegistryPdaSync(fromHex(p.kem_key_hash_hex)), p.kem_key_registry);
  checkPda('nf_page', deriveNfPagePdaSync(p.pool_id, BigInt(p.page_seq)), p.nf_page);
  checkPda('nullifier', deriveNullifierPdaSync(p.pool_id, nfBytes), p.nullifier);
  checkPda('escrow', deriveEscrowPdaSync(p.pool_id, p.shard_id), p.escrow);
  checkPda('unwrap', deriveUnwrapPdaSync(p.pool_id, nfBytes), p.unwrap);
  checkPda('guardian', deriveGuardianPdaSync(p.pool_id), p.guardian);
  checkPda('vault_guard_wsol', deriveVaultGuardPdaSync(p.pool_id, WSOL_MINT), p.vault_guard_wsol);
  checkPda(
    'root_checkpoint',
    deriveRootCheckpointPdaSync(p.pool_id, VK_ID_DEFAULT, cpAGlobal, cpSha),
    p.root_checkpoint,
  );

  // 4. Poseidon2(t=3) BLS12-381 note & bundle arithmetic
  const p2 = v.poseidon2;
  const perm012 = poseidon2PermT3(0n, 1n, 2n);
  assert.deepEqual(perm012.map((x) => toHex(frToBeBytes(x))), p2.perm_0_1_2_hex);
  const h123 = poseidon2Hash3(1n, 2n, 3n);
  assert.equal(toHex(frToBeBytes(h123)), p2.hash3_1_2_3_hex);
  const assetWsol = deriveAssetId(WSOL_MINT_BYTES);
  assert.equal(toHex(frToBeBytes(assetWsol)), p2.asset_id_wsol_hex);

  const sampleTweak = 0x1234_5678n;
  const sampleBlind = 0x9abc_def0n;
  const sampleNf0 = 0x5555_6666n;
  const sampleStealth = deriveStealthOwner(bob.spendPk, sampleTweak);
  assert.equal(toHex(frToBeBytes(sampleStealth)), p2.stealth_owner_hex);
  const sampleCm = computeNoteCommitment(sampleStealth, assetWsol, 1_000_000n, sampleBlind);
  assert.equal(toHex(frToBeBytes(sampleCm)), p2.note_commitment_hex);
  const depUserPre = computeDepositUserPre(sampleStealth, sampleBlind);
  assert.equal(toHex(frToBeBytes(depUserPre)), p2.deposit_user_pre_hex);
  const depBundle = computeDepositBundle(depUserPre, assetWsol, 1_000_000n, 7n);
  assert.equal(toHex(frToBeBytes(depBundle)), p2.deposit_bundle_hex);
  const txEffBlind = computeTransactEffBlinding(sampleNf0, 0, sampleBlind);
  assert.equal(toHex(frToBeBytes(txEffBlind)), p2.transact_eff_blinding_hex);
  const txCm0 = computeNoteCommitment(sampleStealth, assetWsol, 1_000_000n, txEffBlind);
  const txBundle = computeTransactBundle(txCm0, 0n, 0n, sampleNf0);
  assert.equal(toHex(frToBeBytes(txBundle)), p2.transact_bundle_hex);
  const exPair01 = computePair01Nf(txCm0, 0n, sampleNf0);
  const exOutPre = computeExecOutPre(sampleStealth, assetWsol, sampleBlind);
  const exRfdPre = computeExecRfdPre(sampleStealth, assetWsol, sampleBlind);
  const exPre = computeExecPre(exPair01, exOutPre, exRfdPre);
  assert.equal(toHex(frToBeBytes(exPre)), p2.exec_pre_hex);
  const exBundle = computeExecBundle(exPre, 500_000n, 50_000n, 9n);
  assert.equal(toHex(frToBeBytes(exBundle)), p2.exec_bundle_hex);
  const sampleNf = computeRealNullifier(bob.nk, depBundle, 0);
  assert.equal(toHex(frToBeBytes(sampleNf)), p2.real_nullifier_hex);

  // 5. X-Wing KEM, Recipient Memos, Self-Memos, Refund Derivation & Payment URI
  const xm = v.xwing_memos;
  const kemEseed = fromHex(xm.kem_eseed_hex);
  const { sharedSecret: kemSs, ciphertext: kemCt } = xwingEncapsulateDerand(bob.xwingPk, kemEseed);
  assert.equal(toHex(kemCt), xm.kem_ct_hex);
  assert.equal(toHex(kemSs), xm.kem_ss_hex);
  assert.equal(toHex(xwingDecapsulate(bob.xwingSeed, kemCt)), xm.kem_ss_hex);
  assert.equal(toHex(computeKemId(kemCt)), xm.kem_id_hex);
  assert.equal(toHex(computeKemKeyHash(bob.xwingPk)), v.bob.kem_key_hash_hex);

  const pidBytes = encodePaymentIdUtf8('INV-2026-V2');
  const xwingMemo = encryptNoteMemoDerand(
    bob.fullAddress,
    2_500_000n,
    WSOL_MINT_BYTES,
    kemEseed,
    pidBytes,
  );
  assert.equal(toHex(xwingMemo.memoEntry), xm.xwing_memo_entry_hex);
  assert.equal(toHex(xwingMemo.stealthOwner), xm.xwing_stealth_owner_hex);
  assert.equal(toHex(xwingMemo.tweak), xm.xwing_tweak_hex);
  assert.equal(toHex(xwingMemo.blinding), xm.xwing_blinding_hex);
  const bobFvk = exportFullViewingKey(bob);
  const decXwing = tryDecryptMemoEntry(bobFvk, xwingMemo.memoEntry, xwingMemo.kemCt, false, false);
  assert.ok(decXwing);
  assert.equal(decXwing.amount, 2_500_000n);
  assert.equal(toHex(decXwing.mint), toHex(WSOL_MINT_BYTES));
  assert.equal(toHex(decXwing.paymentId), toHex(pidBytes));

  // Verify TS decrypts Rust's self-memo vector identically
  const aliceFvk = exportFullViewingKey(alice);
  const rustSelfMemoEntry = fromHex(xm.self_memo_entry_hex);
  const decSelf = tryDecryptMemoEntry(aliceFvk, rustSelfMemoEntry, null, false, false);
  assert.ok(decSelf);
  assert.equal(decSelf.amount, 750_000n);
  assert.equal(toHex(decSelf.tweak), xm.self_tweak_hex);
  assert.equal(toHex(decSelf.blinding), xm.self_blinding_hex);
  assert.equal(
    toHex(frToBeBytes(deriveStealthOwner(alice.spendPk, frFromBeBytesStrict(decSelf.tweak)))),
    xm.self_stealth_owner_hex,
  );

  // Payment URI
  const payUri = buildAudrenPaymentUri({
    address: bob.address,
    amount: 1_500_000n,
    mint: WSOL_MINT,
    memo: 'INV-2026-V2',
  });
  assert.equal(payUri, xm.payment_uri);
  const parsedPayUri = parseAudrenPaymentUri(payUri);
  assert.equal(parsedPayUri.address, bob.address);
  assert.equal(parsedPayUri.amount, 1_500_000n);
  assert.equal(parsedPayUri.mint, WSOL_MINT);
  assert.equal(parsedPayUri.memo, 'INV-2026-V2');

  const parsedPlusLit = parseAudrenPaymentUri(`audren:${bob.address}?memo=INV+42`);
  const parsedPlusEnc = parseAudrenPaymentUri(`audren:${bob.address}?memo=INV%2B42`);
  const parsedSpaceEnc = parseAudrenPaymentUri(`audren:${bob.address}?memo=INV%2042`);
  assert.equal(parsedPlusLit.memo, 'INV+42');
  assert.equal(parsedPlusEnc.memo, 'INV+42');
  assert.equal(parsedSpaceEnc.memo, 'INV 42');
  assert.equal(toHex(parsedPlusLit.paymentId), xm.uri_plus_literal_payment_id_hex);
  assert.equal(toHex(parsedPlusEnc.paymentId), xm.uri_plus_encoded_payment_id_hex);
  assert.equal(toHex(parsedSpaceEnc.paymentId), xm.uri_space_encoded_payment_id_hex);
  assert.equal(
    buildAudrenPaymentUri({ address: bob.address, memo: "INV'26" }),
    xm.uri_apostrophe_built,
  );
  assert.throws(() => parseAudrenPaymentUri(`audren:${bob.address}?memo=INV#frag`));
  assert.equal(parseAudrenPaymentUri(`AuDrEn:${bob.address}?amount=1`).amount, 1n);
  assert.throws(() => parseAudrenPaymentUri(bob.address));
  assert.throws(() => parseAudrenPaymentUri(`audren://${bob.address}`));
  assert.throws(() => parseAudrenPaymentUri(`audren:${bob.address}?`));
  assert.throws(() => parseAudrenPaymentUri(`audren:${bob.address}?amount=1&`));
  assert.throws(() => parseAudrenPaymentUri(`audren:${bob.address}?amount=+5`));
  assert.throws(() => parseAudrenPaymentUri(`audren:${bob.address}?amount=001`));
  assert.equal(formatPaymentId(encodePaymentId('0xefbbbf')), xm.uri_bom_payment_id_formatted);
  assert.equal(formatPaymentId(encodePaymentId('0xc285')), xm.uri_c1_payment_id_formatted);
  assert.throws(() => formatPaymentId(new Uint8Array(13)));
  assert.throws(() => formatPaymentId(new Uint8Array(15)));
  assert.throws(() => encodePaymentId('A\uD800B'));
  assert.throws(() => encodePaymentId('A\uDC00B'));
  assert.throws(() =>
    buildAudrenPaymentUri({ address: bob.address, mint: ` ${WSOL_MINT} ` }),
  );
  for (const badUri of xm.uri_invalid_cases) {
    assert.throws(() => parseAudrenPaymentUri(badUri));
  }
  assert.equal(
    toHex(deriveRefundBlinding(fromHex(xm.refund_blinding_input_hex))),
    xm.refund_blinding_hex,
  );
  assert.equal(
    toHex(deriveRefundMask72(fromHex(xm.refund_mask_72_input_hex))),
    xm.refund_mask_72_hex,
  );

  // 6. RedundantForest + A_global + Merkle proof
  const fv = v.forest;
  const forest = new RedundantForest();
  const leaf0 = computeDepositBundle(
    computeDepositUserPre(deriveStealthOwner(alice.spendPk, 101n), 202n),
    assetWsol,
    10_000_000n,
    0n,
  );
  const leaves = [leaf0, depBundle, txBundle, exBundle];
  assert.deepEqual(leaves.map((x) => toHex(frToBeBytes(x))), fv.inserted_leaves_hex);
  for (const lf of leaves) forest.append(lf);
  assert.deepEqual(Array.from(forest.digits), fv.digits);
  const nonzeroPeaks = forest.peaks
    .map((pk, idx) => [idx, toHex(frToBeBytes(pk))])
    .filter(([, h]) => h !== '00'.repeat(32));
  assert.deepEqual(nonzeroPeaks, fv.nonzero_peaks);
  assert.equal(toHex(computeAGlobalCompressed(forest.peaks)), fv.a_global_hex);

  const path1 = forest.witness(1);
  assert.equal(path1.peakHeight, fv.proof_for_leaf_1_peak_height);
  assert.equal(path1.peakSlot, fv.proof_for_leaf_1_peak_slot);
  assert.deepEqual(path1.dirs, fv.proof_for_leaf_1_dirs);
  assert.deepEqual(path1.siblings.map((s) => toHex(frToBeBytes(s))), fv.proof_for_leaf_1_siblings_hex);
  assert.equal(verifyForestPathPeak(leaves[1], path1), forest.peaks[path1.peakHeight * 2 + path1.peakSlot]);

  // 7. Context hashes, instructions & MemoMeta
  const ci = v.context_and_instructions;
  const memos2 = new Uint8Array(2 * MEMO_ENTRY_WIRE_LEN);
  memos2.set(xwingMemo.memoEntry, 0);
  memos2.set(rustSelfMemoEntry, MEMO_ENTRY_WIRE_LEN);
  const txPrivCtx = computeTransactCtxHash({
    programId: AUDREN_PROGRAM_ID,
    poolId: 0,
    vkId: VK_ID_DEFAULT,
    outputMask: 0b011,
    kemMask: 0b001,
    assetMode: ASSET_MODE_PRIVATE,
    unwrapWsol: false,
    recipientKey: new Uint8Array(32),
    relayerFeeKey: new Uint8Array(32),
    publicAssetId: new Uint8Array(32),
    publicAmountOut: 0n,
    relayerFeeAmount: 0n,
    memosBytes: memos2,
  });
  assert.equal(toHex(frToBeBytes(txPrivCtx)), ci.transact_private_ctx_hex);

  const txPubCtx = computeTransactCtxHash({
    programId: AUDREN_PROGRAM_ID,
    poolId: 0,
    vkId: VK_ID_DEFAULT,
    outputMask: 0,
    kemMask: 0,
    assetMode: ASSET_MODE_PUBLIC,
    unwrapWsol: true,
    recipientKey: new Uint8Array(32).fill(0x77),
    relayerFeeKey: new Uint8Array(32).fill(0x88),
    publicAssetId: frToBeBytes(assetWsol),
    publicAmountOut: 900_000n,
    relayerFeeAmount: 10_000n,
    memosBytes: new Uint8Array(0),
  });
  assert.equal(toHex(frToBeBytes(txPubCtx)), ci.transact_public_ctx_hex);

  const execOutBlind = new Uint8Array(32).fill(0x42);
  const execRfdBlind = deriveRefundBlinding(execOutBlind);
  const execCtx = computeExecCtxHash({
    programId: AUDREN_PROGRAM_ID,
    poolId: 0,
    vkId: VK_ID_DEFAULT,
    escrowShard: 5,
    changeMask: 0b01,
    options: { refundLeftover: true, feeOnOutput: true },
    hasOutKem: true,
    assetIn: frToBeBytes(assetWsol),
    amountIn: 1_000_000n,
    relayerFeeAmount: 5_000n,
    relayerFeeKey: new Uint8Array(32).fill(0x88),
    assetOut: frToBeBytes(assetWsol),
    minAmountOut: 950_000n,
    routerProgram: base58Encode(new Uint8Array(32).fill(0x99)),
    routerAccounts: [{ pubkey: base58Encode(new Uint8Array(32).fill(0x66)), isSigner: false, isWritable: true }],
    outStealthOwner: xwingMemo.stealthOwner,
    outBlinding: execOutBlind,
    rfdBlinding: execRfdBlind,
    dynMemoHead: new Uint8Array(DYN_MEMO_HEAD_LEN).fill(0x51),
    dynMask72: new Uint8Array(MEMO_CT_LEN).fill(0x52),
    routerIxData: new Uint8Array([0xde, 0xad, 0xbe, 0xef]),
    changeMemos: rustSelfMemoEntry,
  });
  assert.equal(toHex(frToBeBytes(execCtx)), ci.exec_ctx_hex);
  assert.equal(toHex(computeSoundnessCanaryCtx(0, VK_ID_DEFAULT, AUDREN_PROGRAM_ID)), ci.canary_ctx_hex);

  const dummyPayer = base58Encode(new Uint8Array(32).fill(0xaa));
  const openIx = buildOpenPageInstruction({
    programId: AUDREN_PROGRAM_ID,
    payer: dummyPayer,
    pageKind: OPEN_PAGE_KIND_MEMO,
    poolId: 0,
    pageSeq: 1n,
    maxPayerDeficit: 50_000n,
  });
  assert.equal(toHex(openIx.data), ci.open_page_memo_data_hex);

  const archiveIx = buildArchiveRootInstruction({
    programId: AUDREN_PROGRAM_ID,
    payer: dummyPayer,
    poolId: 0,
    vkId: VK_ID_DEFAULT,
    ringKind: ROOT_RING_EPOCH,
    ringIdx: 0,
    expectedAGlobal: cpAGlobal,
    expectedSha256Root: cpSha,
  });
  assert.equal(toHex(archiveIx.data), ci.archive_root_data_hex);

  const mmBytes = encodeMemoMeta({
    bundleIndex: 42,
    siblingIndex: 7,
    kemIndex: 3,
    bundleKind: BUNDLE_KIND_TRANSACT,
    slotInBundle: 0,
    flags: MEMO_META_FLAG_HAS_SIBLING | MEMO_META_FLAG_HAS_KEM,
  });
  assert.equal(toHex(mmBytes), ci.memo_meta_encoded_hex);
  const mmDec = decodeMemoMeta(mmBytes);
  assert.equal(mmDec?.bundleIndex, 42);
  assert.equal(mmDec?.siblingIndex, 7);
  assert.equal(mmDec?.kemIndex, 3);
  assert.equal(mmDec?.flags, MEMO_META_FLAG_HAS_SIBLING | MEMO_META_FLAG_HAS_KEM);

  // 8. Bearer note v2 vectors
  const bv = v.bearer;
  const bearerSecret = fromHex(bv.secret_hex);
  assert.equal(toHex(deriveBearerSeed(bearerSecret, 0)), bv.derived_seed_hex);
  const bearerKeys = deriveBearerKeys(bearerSecret);
  assert.equal(bearerKeys.address, bv.short_address);
  assert.equal(bearerKeys.fullAddress, bv.full_address);
  const encodedBearer = encodeBearerNote({
    secret: bearerSecret,
    poolId: 0,
    bundleIndex: 1n,
    memoIndex: 2n,
    network: 'mainnet',
  });
  assert.equal(encodedBearer, bv.encoded_note);
  const claimUri = buildBearerClaimUri(encodedBearer);
  assert.equal(claimUri, bv.claim_uri);
  const decodedBearer = decodeBearerNote(claimUri);
  assert.equal(toHex(decodedBearer.secret), bv.secret_hex);
  assert.equal(decodedBearer.bundleIndex, 1n);
  assert.equal(decodedBearer.memoIndex, 2n);

  const bPages = planBearerInspectPages({
    decoded: decodedBearer,
    programId: AUDREN_PROGRAM_ID,
    totalBundles: 1000n,
    totalMemos: 1000n,
  });
  const bSibs = planBearerInspectSiblings({
    decoded: decodedBearer,
    programId: AUDREN_PROGRAM_ID,
    siblingIndex: 0,
    totalSiblings: 500n,
  });
  const bNfs = planBearerInspectNullifiers({
    decoded: decodedBearer,
    nullifier32: nfBytes,
    programId: AUDREN_PROGRAM_ID,
    decoyCount: 0,
  });
  assert.equal(bPages.addresses.length, bv.inspect_bundle_pages_count);
  assert.equal(bSibs.addresses.length, bv.inspect_sibling_pages_count);
  assert.equal(bNfs.addresses.length, bv.inspect_nullifiers_count);
  assert.deepEqual(bPages.addresses, bv.inspect_bundle_pages);
  assert.deepEqual(bSibs.addresses, bv.inspect_sibling_pages);
  assert.deepEqual(bNfs.addresses, bv.inspect_nullifiers);

  const hrwDecoys = selectHrwPageDecoys({
    decoyKey: deriveDecoyKey(alice.nkBytes),
    scope: 'memo',
    epochBucket: 42n,
    startSeq: 0n,
    endSeq: 64n,
    alreadySelected: new Set([3n, 17n]),
    targetTotal: 8,
  });
  assert.deepEqual(
    hrwDecoys.map((x) => Number(x)),
    bv.hrw_decoys_memo_8_of_64,
  );

  // 9. Mode 1 Selective Disclosure & Mode 3 Threshold Balance Proof
  const m13 = v.modes_1_and_3;
  const { protocolVersion: m1Proto, poolId: m1PoolId, proof: m1Receipt } =
    parseSelectiveDisclosureProofJson(m13.mode1_receipt_json);
  assert.equal(m1Proto, PROTOCOL_VERSION);
  assert.equal(m1PoolId, 0);
  assert.equal(verifySelectiveDisclosureFieldConsistency(m1Receipt), true);
  assert.equal(verifySelectiveDisclosureAgainstOnchainBundle(m1Receipt, frToBeBytes(leaf0)), true);

  const m3Challenge = deriveGatewayHoldingsChallenge(m13.mode3_verifier_domain, WSOL_MINT, 0);
  assert.equal(toHex(m3Challenge), m13.mode3_challenge_hex);
  const m3Ctx = computeBalanceProofCtxHash({
    programId: AUDREN_PROGRAM_ID,
    poolId: 0,
    vkId: VK_ID_DEFAULT,
    mint: WSOL_MINT,
    minThreshold: 10_000_000n,
    subThreshold: 10_000_000n,
    subIndex: 0,
    subCount: 1,
    verifierDomain: m13.mode3_verifier_domain,
    challenge: m3Challenge,
    expiresAtUnix: 1_900_000_000,
  });
  assert.equal(toHex(m3Ctx), m13.mode3_ctx_hash_hex);
  const decodedM3 = decodeBalanceProofHeader(m13.mode3_header);
  const verifiedM3 = verifyThresholdBalanceProofCrypto(decodedM3, {
    programId: AUDREN_PROGRAM_ID,
    poolId: 0,
    expectedVkId: VK_ID_DEFAULT,
    mint: WSOL_MINT,
    minThreshold: 10_000_000n,
    verifierDomain: m13.mode3_verifier_domain,
    challenge: m3Challenge,
    nowUnix: 1_800_000_000,
  });
  assert.equal(verifiedM3.provenThreshold, 10_000_000n);
  assert.equal(verifiedM3.subProofCount, 1);

  // 10. Frozen BLS12-381 Groth16 WASM Prover ABI (default .upk + compressed .pk + poseidon2 cross-check)
  const g = v.groth16_abi;
  assert.equal(g.wasm_abi_version, WASM_ABI_VERSION);
  assert.equal(g.pk_bytes, CANONICAL_PK_BYTES);
  assert.equal(g.pk_sha256, CANONICAL_PK_SHA256);
  assert.equal(g.upk_bytes, CANONICAL_UPK_BYTES);
  assert.equal(g.upk_sha256, CANONICAL_UPK_SHA256);
  assert.equal(g.witness_bytes_len, WITNESS_TOTAL_BYTES);
  assert.equal(g.prove_output_len, PROVE_OUTPUT_BYTES);

  const groth16TxCtx = computeTransactCtxHash({
    programId: AUDREN_PROGRAM_ID,
    poolId: 0,
    vkId: VK_ID_DEFAULT,
    outputMask: 0b000,
    kemMask: 0b000,
    assetMode: ASSET_MODE_PUBLIC,
    unwrapWsol: true,
    recipientKey: sess0.pubkey,
    relayerFeeKey: new Uint8Array(32),
    publicAssetId: frToBeBytes(assetWsol),
    publicAmountOut: 10_000_000n,
    relayerFeeAmount: 0n,
    memosBytes: new Uint8Array(0),
  });
  const path0 = forest.witness(0);
  const witnessObj = {
    peaks: forest.peaks,
    txAssetId: assetWsol,
    publicAssetId: assetWsol,
    publicAmountOut: 10_000_000n,
    relayerFeeAmount: 0n,
    ctxHash: groth16TxCtx,
    omitNf1: true,
    inputs: [
      {
        spendSk: alice.spendSk,
        tweak: 101n,
        assetId: assetWsol,
        amount: 10_000_000n,
        blinding: 202n,
        isDummy: false,
        bundleKind: BUNDLE_KIND_DEPOSIT,
        slotInBundle: 0,
        bundleIndex: 0n,
        sibA: 0n,
        sibB: 0n,
        sibC: 0n,
        producerNf0: 0n,
        execOtherOutAmount: 0n,
        execOtherRfdAmount: 0n,
        merklePath: path0,
      },
      dummyInputWitness(alice.spendSk, assetWsol, 999n),
    ],
    outputs: [
      dummyOutputWitness(assetWsol),
      dummyOutputWitness(assetWsol),
      dummyOutputWitness(assetWsol),
    ],
  };
  const encodedWitness = encodeJoinsplitWitness(witnessObj);
  assert.equal(toHex(encodedWitness), g.witness_hex, '4,457 B binary witness encoding mismatch');

  const prover = await AudrenWasmProver.init();
  try {
    // WASM Poseidon2 cross-check
    const wasmH123 = prover.poseidon2Hash3Bytes(frToBeBytes(1n), frToBeBytes(2n), frToBeBytes(3n));
    assert.equal(toHex(wasmH123), p2.hash3_1_2_3_hex, 'WASM poseidon2_hash3 mismatch');

    const resUpk = prover.prove(witnessObj, fromHex(g.prove_seed_hex));
    assert.equal(toHex(resUpk.proof192), g.proof_192_hex, 'WASM .upk proof_192 mismatch');
    assert.equal(toHex(resUpk.nf0), g.nf0_hex, 'WASM .upk nf0 mismatch');
    assert.equal(toHex(resUpk.nf1), g.nf1_hex, 'WASM .upk nf1 mismatch');
    assert.equal(toHex(resUpk.cm0), g.cm0_hex, 'WASM .upk cm0 mismatch');
    assert.equal(toHex(resUpk.cm1), g.cm1_hex, 'WASM .upk cm1 mismatch');
    assert.equal(toHex(resUpk.cm2), g.cm2_hex, 'WASM .upk cm2 mismatch');
    assert.equal(toHex(resUpk.bInner), g.b_inner_hex, 'WASM .upk b_inner mismatch');
  } finally {
    prover.dispose();
  }

  // Also verify compressed .pk loader produces byte-identical proof + hash pin rejects tampering
  const pkCompressed = new Uint8Array(
    readFileSync(path.join(repoRoot, 'packages/sdk/wasm/audren_joinsplit.pk')),
  );
  const proverPk = await AudrenWasmProver.init({ pkCompressed });
  try {
    const resPk = proverPk.proveRaw(encodedWitness, fromHex(g.prove_seed_hex));
    assert.equal(toHex(resPk.proof192), g.proof_192_hex, 'WASM .pk proof_192 mismatch');
  } finally {
    proverPk.dispose();
  }

  const tamperedPk = pkCompressed.slice();
  tamperedPk[100] ^= 0xff;
  await assert.rejects(() => AudrenWasmProver.init({ pkCompressed: tamperedPk }), /SHA-256 mismatch/);
});

test('ExecViaEscrow flag validation, SIMD-0742/0759 helpers, and Gateway pre-ix preflight', async () => {
  const customProg = base58Encode(new Uint8Array(32).fill(0x77));
  const mint = WSOL_MINT;
  const payer = base58Encode(new Uint8Array(32).fill(0x11));
  const zero32 = new Uint8Array(32);
  const nz32 = new Uint8Array(32).fill(1);

  // zeroOutput + minAmountOut > 0 must fail closed before proving and during build
  assert.throws(
    () =>
      computeExecCtxHash({
        programId: AUDREN_PROGRAM_ID,
        poolId: 0,
        vkId: VK_ID_DEFAULT,
        escrowShard: 0,
        changeMask: 0,
        options: { zeroOutput: true },
        assetIn: nz32,
        amountIn: 1_000n,
        assetOut: nz32,
        minAmountOut: 1n,
        routerProgram: customProg,
        routerAccounts: [],
        outStealthOwner: nz32,
        outBlinding: nz32,
        dynMemoHead: new Uint8Array(DYN_MEMO_HEAD_LEN),
        dynMask72: new Uint8Array(MEMO_CT_LEN),
        routerIxData: new Uint8Array([1, 2, 3, 4]),
        changeMemos: new Uint8Array(0),
      }),
    /zeroOutput requires minAmountOut == 0/,
  );

  // feeOnOutput with relayerFeeAmount == 0 must fail closed
  assert.throws(
    () =>
      buildExecViaEscrowInstruction({
        programId: AUDREN_PROGRAM_ID,
        payer,
        poolId: 0,
        vkId: VK_ID_DEFAULT,
        escrowShard: 0,
        changeMask: 0,
        options: { feeOnOutput: true },
        rootRingKind: 0,
        rootRingIdx: 0,
        proof192: new Uint8Array(192),
        nf0: nz32,
        nf1: zero32,
        cm0: zero32,
        cm1: zero32,
        execPre: nz32,
        outPre: nz32,
        rfdPre: nz32,
        amountIn: 1_000n,
        minAmountOut: 100n,
        relayerFeeAmount: 0n,
        outStealthOwner: nz32,
        outBlinding: nz32,
        dynMemoHead: new Uint8Array(DYN_MEMO_HEAD_LEN),
        dynMask72: new Uint8Array(MEMO_CT_LEN),
        routerIxData: new Uint8Array([1, 2, 3, 4]),
        changeMemos: new Uint8Array(0),
        bundleSeq: 0n,
        siblingSeq: 0n,
        subrootSeq: 0n,
        memoSeq: 0n,
        nfPageSeq: 0n,
        mintIn: mint,
        mintOut: mint,
        routerProgram: customProg,
        routerAccounts: [],
      }),
    /feeOnOutput requires relayerFeeAmount > 0/,
  );

  // isValidSolanaTxId validates canonical 64-byte base58 signatures
  assert.equal(isValidSolanaTxId(base58Encode(new Uint8Array(64).fill(0x22))), true);
  assert.equal(isValidSolanaTxId(base58Encode(new Uint8Array(32).fill(0x22))), false);
  assert.equal(isValidSolanaTxId('not-valid!'), false);

  // checkGatewayPreIxCompatibility rejects disallowed pre-ix BEFORE proving
  const preIx = {
    programId: customProg,
    accounts: [],
    data: Buffer.from([0xaa, 0xbb, 0xcc, 0xdd, 0x01]).toString('base64'),
  };
  const stockInfo = {
    spec: 'audren-gateway/v1',
    configured: true,
    protocolVersion: PROTOCOL_VERSION,
    cluster: 'mainnet',
    programId: AUDREN_PROGRAM_ID,
    allowedPoolIds: [0],
    relayerPubkey: payer,
    feeOwner: payer,
    rootsPda: payer,
    balanceSol: null,
    feeModel: 'hybrid',
    acceptedFeeMints: [],
    capabilities: ['auto-open-page', 'v1-tx'],
    auth: { mode: 'none', required: false, infoRequiresAuth: false },
    limits: {
      maxBodyBytes: 131072,
      maxTxOutflowLamports: '100000000',
      maxPriorityFeeLamports: '50000',
      sponsoredPerIpPerHour: 6,
      sponsoredPerIpPerDay: 12,
      sponsoredCooldownSec: 15,
      selfPayPerIpPer10m: 30,
    },
    policy: {
      geoRestricted: false,
      screeningEnabled: false,
      allowPublicOnboardingSubsidy: true,
      allowMicroSubsidy: true,
      allowedTargetPrograms: null,
      allowedPreIxRules: [],
    },
  };
  const incompatible = checkGatewayPreIxCompatibility(stockInfo, [preIx]);
  assert.equal(incompatible.compatible, false);

  const compatible = checkGatewayPreIxCompatibility(
    {
      ...stockInfo,
      policy: {
        ...stockInfo.policy,
        allowedPreIxRules: [{ programId: customProg, discriminatorPrefixHex: 'aabbccdd', maxDataLen: 8 }],
      },
    },
    [preIx],
  );
  assert.equal(compatible.compatible, true);

  // checkGatewayPreIxCompatibility mirrors Gateway firewall account limits & signer ban, and tolerates malformed null rules
  const signerPreIx = {
    ...preIx,
    accounts: [{ pubkey: base58Encode(new Uint8Array(32).fill(0x22)), isSigner: true, isWritable: false }],
  };
  assert.equal(
    checkGatewayPreIxCompatibility(
      {
        ...stockInfo,
        policy: {
          ...stockInfo.policy,
          allowedPreIxRules: [{ programId: customProg, discriminatorPrefixHex: 'aabbccdd', maxDataLen: 8 }],
        },
      },
      [signerPreIx],
    ).compatible,
    false,
  );
  const tooManyAccountsPreIx = {
    ...preIx,
    accounts: Array.from({ length: 25 }, (_, i) => ({
      pubkey: base58Encode(new Uint8Array(32).fill(i + 1)),
      isSigner: false,
      isWritable: false,
    })),
  };
  assert.equal(
    checkGatewayPreIxCompatibility(
      {
        ...stockInfo,
        policy: {
          ...stockInfo.policy,
          allowedPreIxRules: [{ programId: customProg, discriminatorPrefixHex: 'aabbccdd', maxDataLen: 8 }],
        },
      },
      [tooManyAccountsPreIx],
    ).compatible,
    false,
  );
  assert.equal(
    checkGatewayPreIxCompatibility(
      {
        ...stockInfo,
        policy: {
          ...stockInfo.policy,
          allowedPreIxRules: [null],
        },
      },
      [preIx],
    ).compatible,
    false,
  );

  // AudrenGatewayClient.getInfo rejects malformed null allowedPreIxRules entries and error parser rejects malformed signature
  const gwMalformed = new AudrenGatewayClient('https://gateway.example', {
    fetch: async () =>
      new Response(
        JSON.stringify({
          ...stockInfo,
          policy: { ...stockInfo.policy, allowedPreIxRules: [null] },
        }),
        { status: 200, headers: { 'content-type': 'application/json' } },
      ),
  });
  await assert.rejects(() => gwMalformed.getInfo('mainnet'), /allowedPreIxRules/);

  const gwBadSig = new AudrenGatewayClient('https://gateway.example', {
    fetch: async () =>
      new Response(JSON.stringify({ error: 'Reverted', code: 'TX_FAILED', signature: 'not-a-valid-sig' }), {
        status: 422,
        headers: { 'content-type': 'application/json' },
      }),
  });
  await assert.rejects(
    () => gwBadSig.getInfo('mainnet'),
    (err) => err instanceof AudrenGatewayError && err.signature === undefined,
  );

  // buildExecViaEscrowInstruction rejects same-mint matching-native-mode positive output + refundLeftover (mirrors program/src/lib.rs:2230)
  assert.throws(
    () =>
      buildExecViaEscrowInstruction({
        programId: AUDREN_PROGRAM_ID,
        payer,
        poolId: 0,
        vkId: VK_ID_DEFAULT,
        escrowShard: 0,
        changeMask: 0,
        options: { refundLeftover: true },
        rootRingKind: 0,
        rootRingIdx: 0,
        proof192: new Uint8Array(192),
        nf0: nz32,
        nf1: zero32,
        cm0: zero32,
        cm1: zero32,
        execPre: nz32,
        outPre: nz32,
        rfdPre: nz32,
        amountIn: 1_000n,
        minAmountOut: 1n,
        relayerFeeAmount: 0n,
        outStealthOwner: nz32,
        outBlinding: nz32,
        dynMemoHead: new Uint8Array(DYN_MEMO_HEAD_LEN),
        dynMask72: new Uint8Array(MEMO_CT_LEN),
        routerIxData: new Uint8Array([1, 2, 3]),
        changeMemos: [],
        bundleSeq: 0n,
        siblingSeq: 0n,
        subrootSeq: 0n,
        memoSeq: 0n,
        nfPageSeq: 0n,
        mintIn: mint,
        mintOut: mint,
        routerProgram: customProg,
        routerAccounts: [{ pubkey: customProg, isSigner: false, isWritable: false }],
      }),
    /same-mint ExecViaEscrow/,
  );

  // compileV1Message enforces maxWireSize override cleanly (SIMD-0742 opt-in up to 8192 B)
  assert.throws(
    () =>
      compileV1Message({
        feePayer: new Uint8Array(32).fill(1),
        recentBlockhash: new Uint8Array(32).fill(2),
        instructions: [
          {
            programId: new Uint8Array(32).fill(3),
            accounts: [],
            data: new Uint8Array(1_200),
          },
        ],
        config: { computeUnitLimit: 200_000 },
        maxWireSize: 1_232,
      }),
    /exceeds 1232 B limit/,
  );
  const compiled8k = compileV1Message({
    feePayer: new Uint8Array(32).fill(1),
    recentBlockhash: new Uint8Array(32).fill(2),
    instructions: [
      {
        programId: new Uint8Array(32).fill(3),
        accounts: [],
        data: new Uint8Array(4_500),
      },
    ],
    config: { computeUnitLimit: 200_000 },
    maxWireSize: 8_192,
  });
  assert.ok(compiled8k.messageBytes.byteLength > 4_096);
});
