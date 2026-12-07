import test from 'node:test';
import assert from 'node:assert/strict';

import {
  ASSET_MODE_PRIVATE,
  ASSET_MODE_PUBLIC,
  ASSOCIATED_TOKEN_PROGRAM_ID,
  AUDREN_AUDITED_SWAP_ROUTERS,
  AUDREN_DEFAULT_DEVNET_GATEWAY_URL,
  AUDREN_DEFAULT_GATEWAY_TIMEOUT_MS,
  AUDREN_DEFAULT_GATEWAY_URL,
  AUDREN_ERRORS,
  AUDREN_PROGRAM_ID,
  AUTO_OPEN_MEMO_REM_THRESHOLD,
  AUTO_OPEN_NF_REM_THRESHOLD,
  AUTO_OPEN_SUBROOT_SLOT_THRESHOLD,
  AUTO_OPEN_SUBTREE_REM_THRESHOLD,
  AudrenBalanceProofError,
  AudrenGatewayClient,
  AudrenGatewayError,
  AudrenSwapRouter,
  BLOXROUTE_CPI_EXCLUDED_DEXES,
  BLOXROUTE_ROUTER_PROGRAM_ID,
  BLOXROUTE_SUPPORTED_DEXES,
  computeAggregatorExecCuLimit,
  createBedrockSwapAdapter,
  createBloxrouteSwapAdapter,
  createDFlowSwapAdapter,
  createJupiterSwapAdapter,
  createOkxSwapAdapter,
  createTitanSwapAdapter,
  discoverIntermediateEscrowAtas,
  filterNotesByMint,
  findExcludedCpiVenue,
  normalizeBloxrouteExcludeDexes,
  parseToken2022TransferHook,
  deriveExtraAccountMetaListPda,
  computeExecRouterInputAmount,
  prepareDynamicNoteMemo,
  prepareExecViaEscrowAction,
  DYN_REFUND_MAGIC,
  EXEC_FLAG_REFUND_LEFTOVER,
  EXEC_FLAG_ZERO_OUTPUT,
  EXEC_FLAG_NATIVE_SOL_IN,
  EXEC_FLAG_EXTENDED,
  EXEC_EXT_FLAG_NATIVE_SOL_OUT,
  EXEC_EXT_FLAG_SEPARATE_HOOK_ACCOUNTS,
  KDF_DOMAIN_REFUND_BLIND,
  KDF_DOMAIN_REFUND_MASK_0,
  KDF_DOMAIN_REFUND_MASK_1,
  KDF_DOMAIN_REFUND_MASK_2,
  planConsolidationPairs,
  planMultiNoteSpend,
  selectInputNotes,
  BN254_FR_MODULUS,
  CANONICAL_WASM_BYTES,
  CLASSIC_TOKEN_PROGRAM_ID,
  CU_LIMIT_DEPOSIT,
  CU_LIMIT_DEPOSIT_HOOK,
  CU_LIMIT_EXEC_VIA_ESCROW_BASE,
  CU_LIMIT_INIT_LANE,
  CU_LIMIT_INIT_POOL,
  CU_LIMIT_INIT_ROOT_HISTORY,
  CU_LIMIT_OPEN_PAGE,
  CU_LIMIT_TRIP_SOUNDNESS_CANARY,
  INSTRUCTION_COUNT,
  PAUSE_HARD_FREEZE,
  PAUSE_OPEN,
  PAUSE_SOFT,
  TAG_TRIP_SOUNDNESS_CANARY,
  UPDATE_POOL_SET_GUARDIAN,
  UPDATE_POOL_SET_VAULT_GUARD,
  buildTripSoundnessCanaryInstruction,
  computeSoundnessCanaryPublicInput,
  decodeAudrenProgramError,
  decodePoolGuardian,
  decodeVaultGuard,
  decayedVaultGuardUsed,
  deriveDecoyKey,
  deriveGuardianPdaSync,
  deriveSelfMemoKey,
  deriveVaultGuardPdaSync,
  encryptSelfNoteMemo,
  evaluateVaultGuardOutflow,
  tryDecryptAndVerifyX25519StaticMemo,
  validateNk,
  CU_LIMIT_TRANSACT_FULL_EXIT,
  CU_LIMIT_TRANSACT_PRIVATE,
  CU_LIMIT_TRANSACT_WITHDRAW,
  CU_LIMIT_TRANSACT_WITHDRAW_HOOK,
  CompactWalletStore,
  DEFAULT_ROOT_EPOCH_INTERVAL,
  DEPOSIT_FLAG_FEE_FROM_AMOUNT,
  DEPOSIT_FLAG_NATIVE_SOL,
  DYN_MEMO_HEAD_LEN,
  DYN_MEMO_MAGIC,
  EPOCH_RING_LEN,
  GROTH16_PROOF_LEN,
  GUARDIAN_LEN,
  GUARDIAN_MAGIC,
  JUPITER_CPI_EXCLUDED_DEXES,
  LANE_MAGIC,
  LANE_STATE_LEN,
  LN_OFF_CURRENT_ROOT,
  LN_OFF_LANE_ID,
  LN_OFF_MAGIC,
  LN_OFF_NEXT_LEAF,
  LN_OFF_NF_COUNT,
  LN_OFF_VERSION,
  MAX_HRW_SEALED_SUBTREES,
  MAX_LEAVES_PER_LANE,
  MAX_ROOT_EPOCH_INTERVAL,
  MEMO_CT_LEN,
  MEMO_ENTRY_WIRE_LEN,
  MEMO_MAGIC,
  MEMO_NOTES_PER_PAGE,
  MEMO_PAGE_HEADER_LEN,
  MEMO_PAGE_LEN,
  MEMO_PAGE_SCAN_SLICE_LEN,
  MEMO_PAYMENT_ID_LEN,
  MEMO_VERSION_V1,
  MM_OFF_CIPHERTEXTS,
  MM_OFF_CLOSED_SLOT,
  MM_OFF_COUNT,
  MM_OFF_EPHEMERAL_PKS,
  MM_OFF_LANE_ID,
  MM_OFF_MAGIC,
  MM_OFF_PAGE_SEQ,
  MM_OFF_POOL_ID,
  MM_OFF_VIEW_TAGS,
  NF_OFF_CLOSED_SLOT,
  NF_OFF_COUNT,
  NF_OFF_LANE_ID,
  NF_OFF_MAGIC,
  NF_OFF_PAGE_SEQ,
  NF_OFF_POOL_ID,
  NF_OFF_PREFIXES,
  NF_PAGE_HEADER_LEN,
  NF_PAGE_LEN,
  NF_PAGE_MAGIC,
  NF_PER_PAGE,
  NF_PREFIX_LEN,
  NUM_ESCROW_SHARDS,
  NUM_LANES,
  OPEN_PAGE_KIND_MEMO,
  OPEN_PAGE_KIND_NULLIFIER,
  OPEN_PAGE_KIND_SUBROOT,
  OPEN_PAGE_KIND_SUBTREE,
  PL_OFF_ACTIVE_LANES,
  PL_OFF_MAGIC,
  PL_OFF_PAUSED,
  PL_OFF_ROOT_EPOCH_INTERVAL,
  PL_OFF_VERSION,
  POOL_MAGIC,
  POOL_STATE_LEN,
  PROTOCOL_VERSION,
  PROVE_OUTPUT_BYTES,
  ROOTS_MAGIC,
  ROOT_ENTRY_LEN,
  ROOT_HISTORY_LEN,
  ROOT_RING_EPOCH,
  ROOT_RING_SLOT,
  ROOT_SNAPSHOT_LEN,
  RT_OFF_BUMP,
  RT_OFF_EPOCH_COUNT,
  RT_OFF_EPOCH_CURSOR,
  RT_OFF_EPOCH_INTERVAL,
  RT_OFF_EPOCH_RING,
  RT_OFF_GROUP_ROOTS,
  RT_OFF_LATEST_LANE_COUNTS,
  RT_OFF_LATEST_LANE_ROOTS,
  RT_OFF_LATEST_SLOT,
  RT_OFF_LATEST_SUPER_ROOT,
  RT_OFF_MAGIC,
  RT_OFF_POOL_ID,
  RT_OFF_SAME_SLOT_BUMPED,
  RT_OFF_SLOT_COUNT,
  RT_OFF_SLOT_CURSOR,
  RT_OFF_SLOT_RING,
  RT_OFF_STABLE_EPOCH_ID,
  RT_OFF_STABLE_LANE_COUNTS,
  RT_OFF_STABLE_LANE_ROOTS,
  RT_OFF_STABLE_SLOT,
  RT_OFF_STABLE_SUPER_ROOT,
  RT_OFF_VERSION,
  SB_OFF_COUNT,
  SB_OFF_LANE_ID,
  SB_OFF_LEAVES,
  SB_OFF_MAGIC,
  SB_OFF_PAGE_SEQ,
  SB_OFF_POOL_ID,
  SLOT_RING_LEN,
  SR_OFF_COUNT,
  SR_OFF_LANE_ID,
  SR_OFF_MAGIC,
  SR_OFF_POOL_ID,
  SR_OFF_ROOTS,
  SR_OFF_ROOT_PAGE_SEQ,
  SUBROOTS_PER_PAGE,
  SUBROOT_MAGIC,
  SUBROOT_PAGE_LEN,
  SUBTREE_LEAVES,
  SUBTREE_MAGIC,
  SUBTREE_PAGE_LEN,
  SYSTEM_PROGRAM_ID,
  TAG_DEPOSIT,
  TAG_EXEC_VIA_ESCROW,
  TAG_INIT_LANE,
  TAG_INIT_POOL,
  TAG_INIT_ROOT_HISTORY,
  TAG_OPEN_PAGE,
  TAG_SET_PAUSED,
  TAG_TRANSACT,
  TAG_UPDATE_POOL,
  TOKEN_2022_PROGRAM_ID,
  UPDATE_POOL_ACCEPT_AUTHORITY,
  UPDATE_POOL_PARAMS,
  UPDATE_POOL_PROPOSE_AUTHORITY,
  UPDATE_POOL_RENOUNCE_AUTHORITY,
  WITHDRAW_FLAG_UNWRAP_WSOL,
  WITNESS_TOTAL_BYTES,
  WSOL_MINT,
  ZERO_HASHES_4ARY,
  base58Decode,
  base58Encode,
  buildAutoOpenPageInstructions,
  buildAudrenPaymentUri,
  buildCreateAtaIdempotentInstruction,
  buildDepositInstruction,
  buildExecViaEscrowInstruction,
  buildInitLaneInstruction,
  buildInitPoolInstruction,
  buildInitRootHistoryInstruction,
  buildOpenPageInstruction,
  buildSetPausedInstruction,
  buildTransactInstruction,
  buildUpdatePoolInstruction,
  bytes32ToFrMasked,
  fvkRealNullifier,
  bytesToBigIntBe,
  canonicalizePublicEpk,
  chacha20Poly1305Decrypt,
  chacha20Poly1305Encrypt,
  checkMemoViewTag,
  compileV1Message,
  computeBumpCuMargin,
  computeExecCtxHash,
  computeMemoScanDedupTag,
  computeMerkleRoot4Ary,
  computeNoteCommitment,
  computePageRollovers,
  computeSubtree256Root,
  computeSuperRoot4Ary,
  computeToken2022NetAmount,
  computeTransactCtxHash,
  decodeEpochRingEntry,
  decodePaymentIdUtf8,
  createSolanaRpcBatchFetcher,
  decodeGlobalRootHistory,
  decodeLaneHeader,
  decodeMemoPage,
  decodeMemoPageHeader,
  decodeMemoPageScanSlice,
  decodeNullifierPage,
  decodeNullifierPageHeader,
  decodePoolState,
  decodeSlotRingEntry,
  decodeSubtreePage,
  decodeSubtreeRootPage,
  deriveAssetId,
  deriveAssociatedTokenAddressSync,
  deriveDefiSessionKeypair,
  deriveEscrowPdaSync,
  deriveKeysFromSeed,
  deriveLanePdaSync,
  deriveLaneRentVaultPdaSync,
  deriveMemoPdaSync,
  deriveNfPagePdaSync,
  deriveNullifierPdaSync,
  derivePoolPdaSync,
  deriveRootsPdaSync,
  deriveStealthOwner,
  deriveSubaccountKeys,
  deriveSubrootPdaSync,
  deriveSubtreePdaSync,
  deriveUnwrapPdaSync,
  deriveVaultAuthPdaSync,
  deterministicNoteRentFee,
  encodePaymentId,
  encodePaymentIdHex,
  encodePaymentIdUtf8,
  encryptNoteMemo,
  exportFullViewingKey,
  exportSelectiveDisclosureProof,
  exportSubaccountFullViewingKey,
  fetchGlobalRootHistory,
  fetchPoolAndLanes,
  fetchPoolGuardian,
  fetchVaultGuard,
  findProgramAddressSync,
  formatAudrenAddress,
  formatPaymentId,
  frFromBeBytesStrict,
  frToBeBytes,
  inspectToken2022UnsafeSelfPay,
  isCanonicalFr,
  isContributoryX25519Point,
  isOnEd25519Curve,
  isZeroPaymentId,
  packPublicAmounts,
  parseAudrenAddress,
  parseAudrenPaymentUri,
  parseToken2022TransferFeeConfig,
  pickRandomEscrowShard,
  pickRandomLaneId,
  planAutoOpenPages,
  poseidon4,
  prepareDynamicSelfNoteMemo,
  recommendedCuLimitTripSoundnessCanary,
  prepareEscrowAccountsForAudren,
  recommendedDepositCuLimit,
  recommendedExecViaEscrowCuLimit,
  recommendedOpenPageCuLimit,
  recommendedTransactCuLimit,
  reconstructWitness,
  selectHrwSealedDecoys,
  selectLargePoolHrwSealedDecoys,
  selectRootSnapshotForNotes,
  serializeV1Transaction,
  syncCompactStoreWithRpc,
  toPubkeyBytes,
  tryDecodePoolGuardian,
  tryDecodeVaultGuard,
  tryDecryptAndVerifyMemo,
  tryDecryptAndVerifyMemoEntry,
  VAULT_GUARD_LEN,
  VAULT_GUARD_MAGIC,
  validateGlobalRootHistory,
  validateRootSnapshotChoice,
  verifySelectiveDisclosureProof,
} from '../dist/index.js';
import {
  AudrenWasmProver,
  dummyInputWitness,
  dummyOutputWitness,
  encodeJoinsplitWitness,
  proveHoldingsForGateway,
} from '../dist/prover-entry.js';
import { AUDREN_ANCHOR_IDL, AUDREN_CODAMA_IDL } from '../dist/idl.js';
import * as rootBarrel from '../dist/index.js';

const enc = new TextEncoder();
const WSOL_MINT_BYTES = base58Decode(WSOL_MINT);

function makeMemoPage(count) {
  const buf = new Uint8Array(MEMO_PAGE_LEN);
  buf.set(enc.encode(MEMO_MAGIC), MM_OFF_MAGIC);
  new DataView(buf.buffer).setUint16(MM_OFF_COUNT, count, true);
  return buf;
}

function writeMemoSlot(memoRaw, slot, memo106) {
  assert.equal(memo106.byteLength, MEMO_ENTRY_WIRE_LEN);
  memoRaw.set(memo106.subarray(0, 2), MM_OFF_VIEW_TAGS + slot * 2);
  memoRaw.set(memo106.subarray(2, 34), MM_OFF_EPHEMERAL_PKS + slot * 32);
  memoRaw.set(memo106.subarray(34, MEMO_ENTRY_WIRE_LEN), MM_OFF_CIPHERTEXTS + slot * MEMO_CT_LEN);
}

function makeT22MintWithExtensions(tlvs) {
  let totalTlv = 0;
  for (const { type, data } of tlvs) totalTlv += 4 + data.byteLength;
  const buf = new Uint8Array(166 + totalTlv);
  buf[44] = 6; // decimals
  buf[45] = 1; // is_initialized
  buf[165] = 1; // AccountType::Mint
  const dv = new DataView(buf.buffer);
  let off = 166;
  for (const { type, data } of tlvs) {
    dv.setUint16(off, type, true);
    dv.setUint16(off + 2, data.byteLength, true);
    buf.set(data, off + 4);
    off += 4 + data.byteLength;
  }
  return buf;
}

function makeTransferFeeConfigExt({ olderEpoch, olderMax, olderBps, newerEpoch, newerMax, newerBps }) {
  const data = new Uint8Array(108);
  const dv = new DataView(data.buffer);
  dv.setBigUint64(72, olderEpoch, true);
  dv.setBigUint64(80, olderMax, true);
  dv.setUint16(88, olderBps, true);
  dv.setBigUint64(90, newerEpoch, true);
  dv.setBigUint64(98, newerMax, true);
  dv.setUint16(106, newerBps, true);
  return { type: 1, data };
}

function bech32EncodeCustom(hrp, payloadBytes, constVal = 0x2bc830a3) {
  const charset = 'qpzry9x8gf2tvdw0s3jn54khce6mua7l';
  const gen = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3];
  const polymod = (vals) => {
    let chk = 1;
    for (const v of vals) {
      const top = chk >>> 25;
      chk = ((chk & 0x1ffffff) << 5) ^ v;
      for (let b = 0; b < 5; b++) if ((top >>> b) & 1) chk ^= gen[b];
    }
    return chk >>> 0;
  };
  const hrpExp = [
    ...Array.from(hrp, (c) => c.charCodeAt(0) >>> 5),
    0,
    ...Array.from(hrp, (c) => c.charCodeAt(0) & 31),
  ];
  let acc = 0;
  let bits = 0;
  const data5 = [];
  for (const b of payloadBytes) {
    acc = ((acc << 8) | b) & 0xfff;
    bits += 8;
    while (bits >= 5) {
      bits -= 5;
      data5.push((acc >>> bits) & 31);
    }
  }
  if (bits > 0) data5.push((acc << (5 - bits)) & 31);
  const pmod = (polymod([...hrpExp, ...data5, 0, 0, 0, 0, 0, 0]) ^ constVal) >>> 0;
  const chk = Array.from({ length: 6 }, (_, i) => (pmod >>> (5 * (5 - i))) & 31);
  return `${hrp}1${[...data5, ...chk].map((v) => charset[v]).join('')}`;
}

test('BIP-350 Bech32m aud1... address codec enforces strict checksum, casing, version, length, and Fr modulus', () => {
  const alice = deriveKeysFromSeed(new Uint8Array(32).fill(0x55));
  const addr = alice.address;
  assert.equal(addr.startsWith('aud1'), true);
  assert.equal(addr.length, 114);

  // Lowercase & uppercase roundtrip
  const parsed = parseAudrenAddress(addr);
  assert.equal(parsed.encoded, addr);
  assert.deepEqual(parsed.spendPk, alice.spendPkBytes);
  assert.deepEqual(parsed.viewPk, alice.viewPk);

  const upper = parseAudrenAddress(addr.toUpperCase());
  assert.equal(upper.encoded, addr);
  assert.deepEqual(upper.spendPk, alice.spendPkBytes);
  assert.deepEqual(upper.viewPk, alice.viewPk);

  // Single-character typo detection across HRP, payload, and checksum
  const flipChar = (s, idx) => {
    const alt = s[idx] === 'q' ? 'p' : 'q';
    return s.slice(0, idx) + alt + s.slice(idx + 1);
  };
  assert.throws(() => parseAudrenAddress(flipChar(addr, 4)), /checksum/i);
  assert.throws(() => parseAudrenAddress(flipChar(addr, 50)), /checksum/i);
  assert.throws(() => parseAudrenAddress(flipChar(addr, addr.length - 1)), /checksum/i);

  // Mixed-case rejection
  assert.throws(() => parseAudrenAddress(`Aud1${addr.slice(4)}`), /Mixed case/);
  assert.throws(
    () => parseAudrenAddress(addr.slice(0, 10) + addr[10].toUpperCase() + addr.slice(11)),
    /Mixed case/,
  );

  // Wrong HRP rejection
  const validPayload = new Uint8Array(65);
  validPayload[0] = 1;
  validPayload.set(alice.spendPkBytes, 1);
  validPayload.set(alice.viewPk, 33);
  assert.throws(() => parseAudrenAddress(bech32EncodeCustom('btc', validPayload)), /HRP/);
  assert.throws(() => parseAudrenAddress(bech32EncodeCustom('sol', validPayload)), /HRP/);

  // Bech32 (v0, const = 1) instead of Bech32m (0x2bc830a3) rejected
  assert.throws(() => parseAudrenAddress(bech32EncodeCustom('aud', validPayload, 1)), /checksum/i);

  // Wrong version byte (0x02 and 0x00) rejected
  const badVer2 = new Uint8Array(validPayload);
  badVer2[0] = 2;
  assert.throws(() => parseAudrenAddress(bech32EncodeCustom('aud', badVer2)), /version/);
  const badVer0 = new Uint8Array(validPayload);
  badVer0[0] = 0;
  assert.throws(() => parseAudrenAddress(bech32EncodeCustom('aud', badVer0)), /version/);

  // Wrong payload length (64 B and 66 B) rejected
  assert.throws(() => parseAudrenAddress(bech32EncodeCustom('aud', validPayload.slice(0, 64))), /length/);
  const tooLong = new Uint8Array(66);
  tooLong.set(validPayload, 0);
  assert.throws(() => parseAudrenAddress(bech32EncodeCustom('aud', tooLong)), /length/);

  // Non-canonical spendPk (>= BN254 Fr modulus) rejected on encode AND decode
  const nonCanonical = new Uint8Array(32);
  let r = BN254_FR_MODULUS;
  for (let i = 31; i >= 0; i--) {
    nonCanonical[i] = Number(r & 0xffn);
    r >>= 8n;
  }
  assert.throws(() => formatAudrenAddress(nonCanonical, alice.viewPk), /canonical BN254 Fr/);
  const badFrPayload = new Uint8Array(65);
  badFrPayload[0] = 1;
  badFrPayload.set(nonCanonical, 1);
  badFrPayload.set(alice.viewPk, 33);
  assert.throws(() => parseAudrenAddress(bech32EncodeCustom('aud', badFrPayload)), /canonical BN254 Fr/);

  // Leading / trailing whitespace strictly rejected (matching Rust BIP-350)
  assert.throws(() => parseAudrenAddress(` ${addr}`), /Invalid character/);
  assert.throws(() => parseAudrenAddress(`${addr} `), /Invalid character/);
  assert.throws(() => parseAudrenAddress(`\n${addr}\t`), /Invalid character/);

  // Low-order X25519 viewPk ([0; 32] and RFC 7748 order-8 point) rejected on BOTH encode and decode
  const lowOrderViewPks = [
    new Uint8Array(32),
    Uint8Array.from([
      0xe0, 0xeb, 0x7a, 0x7c, 0x3b, 0x41, 0xb8, 0xae, 0x16, 0x56, 0xe3, 0xfa, 0xf1, 0x9f, 0xc4, 0x6a,
      0xda, 0x09, 0x8d, 0xeb, 0x9c, 0x32, 0xb1, 0xfd, 0x86, 0x62, 0x05, 0x16, 0x5f, 0x49, 0xb8, 0x00,
    ]),
  ];
  for (const badVpk of lowOrderViewPks) {
    assert.throws(() => formatAudrenAddress(alice.spendPkBytes, badVpk), /contributory X25519/i);
    const badVpPayload = new Uint8Array(65);
    badVpPayload[0] = 1;
    badVpPayload.set(alice.spendPkBytes, 1);
    badVpPayload.set(badVpk, 33);
    assert.throws(() => parseAudrenAddress(bech32EncodeCustom('aud', badVpPayload)), /low-order X25519/i);
  }
});

test('Finding #18: verifySelectiveDisclosureProof enforces strict u64 amount, laneId, poolId, and byte lengths', () => {
  const alice = deriveKeysFromSeed(new Uint8Array(32).fill(0x57));
  const wsolAsset = deriveAssetId(WSOL_MINT_BYTES);
  const stealthFr = deriveStealthOwner(alice.spendPk, 77n);
  const blindFr = 99n;
  const realAmount = 1_500_000n;
  const cmBe = frToBeBytes(computeNoteCommitment(stealthFr, wsolAsset, realAmount, blindFr));

  const validProof = {
    poolId: 0,
    laneId: 2,
    leafIndex: 5n,
    stealthOwner: frToBeBytes(stealthFr),
    mint: WSOL_MINT_BYTES,
    amount: realAmount,
    blinding: frToBeBytes(blindFr),
    commitment: cmBe,
  };
  assert.equal(verifySelectiveDisclosureProof(validProof, cmBe), true);

  // Modular field aliasing attack: realAmount + k * BN254_FR_MODULUS MUST be rejected!
  assert.equal(verifySelectiveDisclosureProof({ ...validProof, amount: realAmount + BN254_FR_MODULUS }, cmBe), false);
  assert.equal(verifySelectiveDisclosureProof({ ...validProof, amount: realAmount + 2n * BN254_FR_MODULUS }, cmBe), false);
  assert.equal(verifySelectiveDisclosureProof({ ...validProof, amount: -1n }, cmBe), false);
  assert.equal(verifySelectiveDisclosureProof({ ...validProof, amount: (1n << 64n) }, cmBe), false);

  // Bounds on poolId, laneId, leafIndex, and 32-byte fields
  assert.equal(verifySelectiveDisclosureProof({ ...validProof, laneId: 16 }, cmBe), false);
  assert.equal(verifySelectiveDisclosureProof({ ...validProof, laneId: -1 }, cmBe), false);
  assert.equal(verifySelectiveDisclosureProof({ ...validProof, poolId: -1 }, cmBe), false);
  assert.equal(verifySelectiveDisclosureProof({ ...validProof, poolId: 0x1_0000_0000 }, cmBe), false);
  assert.equal(verifySelectiveDisclosureProof({ ...validProof, leafIndex: -1n }, cmBe), false);
  assert.equal(verifySelectiveDisclosureProof({ ...validProof, leafIndex: (1n << 64n) }, cmBe), false);
  assert.equal(verifySelectiveDisclosureProof({ ...validProof, mint: new Uint8Array(31) }, cmBe), false);
  assert.equal(verifySelectiveDisclosureProof({ ...validProof, commitment: new Uint8Array(31) }, cmBe), false);
});

test('X25519 low-order points (all-zero & order-8) are rejected across all memo primitives', () => {
  const alice = deriveKeysFromSeed(new Uint8Array(32).fill(0x31));
  const fvk = exportFullViewingKey(alice);
  const ephSec = new Uint8Array(32).fill(0x42);

  // Canonical Curve25519 low-order points (RFC 7748): 0, 1, order-8 generators
  const lowOrderPoints = [
    new Uint8Array(32), // all-zero
    Uint8Array.from([1, ...new Array(31).fill(0)]), // u = 1
    Uint8Array.from([
      0xe0, 0xeb, 0x7a, 0x7c, 0x3b, 0x41, 0xb8, 0xae, 0x16, 0x56, 0xe3, 0xfa, 0xf1, 0x9f, 0xc4, 0x6a,
      0xda, 0x09, 0x8d, 0xeb, 0x9c, 0x32, 0xb1, 0xfd, 0x86, 0x62, 0x05, 0x16, 0x5f, 0x49, 0xb8, 0x00,
    ]), // order-8 point
    Uint8Array.from([
      0xec, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
      0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f,
    ]), // order-2/4/8 boundary point (p - 1)
  ];

  const fakeMemo = new Uint8Array(MEMO_ENTRY_WIRE_LEN);
  const fakeCm = new Uint8Array(32);

  for (const badPk of lowOrderPoints) {
    assert.equal(checkMemoViewTag(fvk, new Uint8Array(2), badPk), false);
    fakeMemo.set(badPk, 2);
    assert.equal(tryDecryptAndVerifyMemo(fvk, fakeMemo, fakeCm), null);
    assert.throws(() => encryptNoteMemo(badPk, ephSec, 100n, WSOL_MINT_BYTES), /Low-order X25519/);
    assert.throws(() => prepareDynamicNoteMemo(badPk, ephSec), /Low-order X25519/);
  }
});

test('Versioned 72 B memo + 34 B AEAD AAD + paymentId roundtrip & 72 B AUD1DYN1 padding tamper rejection', () => {
  const alice = deriveKeysFromSeed(new Uint8Array(32).fill(0x61));
  const fvk = exportFullViewingKey(alice);
  const ephSec = new Uint8Array(32).fill(0x62);
  const wsolAsset = deriveAssetId(WSOL_MINT_BYTES);
  const paymentId = Uint8Array.from([1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14]);

  // 1. Static versioned memo roundtrip with explicit 14 B paymentId
  const staticEnc = encryptNoteMemo(alice.viewPk, ephSec, 4_200_000n, WSOL_MINT_BYTES, paymentId);
  assert.equal(staticEnc.memo.byteLength, MEMO_ENTRY_WIRE_LEN);
  const cmBe = frToBeBytes(
    computeNoteCommitment(
      deriveStealthOwner(alice.spendPk, staticEnc.tweak),
      wsolAsset,
      4_200_000n,
      staticEnc.blinding,
    ),
  );

  const dec = tryDecryptAndVerifyMemo(fvk, staticEnc.memo, cmBe);
  assert.ok(dec);
  assert.equal(dec.amount, 4_200_000n);
  assert.equal(dec.memoVersion, MEMO_VERSION_V1);
  assert.equal(dec.memoFlags, 0);
  assert.deepEqual(dec.paymentId, paymentId);
  assert.equal(dec.isDynamic, false);

  // Invalid paymentId length throws
  assert.throws(
    () => encryptNoteMemo(alice.viewPk, ephSec, 4_200_000n, WSOL_MINT_BYTES, new Uint8Array(13)),
    RangeError,
  );

  // AEAD AAD tamper rejection: mutating viewTag OR epk OR ciphertext fails Poly1305 verification
  const tamperedVt = new Uint8Array(staticEnc.memo);
  tamperedVt[0] ^= 0x01;
  assert.equal(tryDecryptAndVerifyMemo(fvk, tamperedVt, cmBe), null);

  const tamperedEpk = new Uint8Array(staticEnc.memo);
  tamperedEpk[2] ^= 0x80;
  assert.equal(tryDecryptAndVerifyMemo(fvk, tamperedEpk, cmBe), null);

  const tamperedCt = new Uint8Array(staticEnc.memo);
  tamperedCt[40] ^= 0x01;
  assert.equal(tryDecryptAndVerifyMemo(fvk, tamperedCt, cmBe), null);

  // 2. Dynamic 72 B AUD1DYN1 swap memo: domain separation + zero-padding tamper rejection
  const dynPrep = prepareDynamicNoteMemo(alice.viewPk, ephSec);
  assert.notEqual(dynPrep.tweak, staticEnc.tweak, 'dyn_tweak must be domain-separated from static tweak');
  assert.notEqual(dynPrep.blinding, staticEnc.blinding, 'dyn_blind must be domain-separated from static blinding');
  assert.equal(dynPrep.dynHead34.byteLength, 34);
  assert.equal(dynPrep.dynMask72.byteLength, MEMO_CT_LEN);

  const dynAmount = 987_654_321n;
  const plain72 = new Uint8Array(MEMO_CT_LEN);
  plain72.set(enc.encode(DYN_MEMO_MAGIC), 0);
  new DataView(plain72.buffer).setBigUint64(8, dynAmount, true);
  plain72.set(WSOL_MINT_BYTES, 16);
  // plain72[48..72] are all zeroes

  const stamped = new Uint8Array(MEMO_ENTRY_WIRE_LEN);
  stamped.set(dynPrep.dynHead34, 0);
  for (let i = 0; i < MEMO_CT_LEN; i++) {
    stamped[34 + i] = plain72[i] ^ dynPrep.dynMask72[i];
  }
  const dynCmBe = frToBeBytes(
    computeNoteCommitment(
      deriveStealthOwner(alice.spendPk, dynPrep.tweak),
      wsolAsset,
      dynAmount,
      dynPrep.blinding,
    ),
  );

  const dynDec = tryDecryptAndVerifyMemo(fvk, stamped, dynCmBe);
  assert.ok(dynDec);
  assert.equal(dynDec.isDynamic, true);
  assert.equal(dynDec.amount, dynAmount);
  assert.deepEqual(dynDec.mint, WSOL_MINT_BYTES);
  assert.deepEqual(dynDec.paymentId, new Uint8Array(MEMO_PAYMENT_ID_LEN));

  // Flipping ANY byte in trailing 24-byte zero padding [48..72] MUST be rejected!
  const tamperedPadStart = new Uint8Array(stamped);
  tamperedPadStart[34 + 48] ^= 0x01;
  assert.equal(tryDecryptAndVerifyMemo(fvk, tamperedPadStart, dynCmBe), null);

  const tamperedPadEnd = new Uint8Array(stamped);
  tamperedPadEnd[34 + 71] ^= 0x80;
  assert.equal(tryDecryptAndVerifyMemo(fvk, tamperedPadEnd, dynCmBe), null);
});

test('Package exports, IDLs, Transaction v1 compiler, and CompactWalletStore sealing/freezing (96 memos/page)', () => {
  assert.equal(AUDREN_CODAMA_IDL.program.publicKey, AUDREN_PROGRAM_ID);
  assert.equal(AUDREN_CODAMA_IDL.program.instructions.length, 11);
  assert.equal(AUDREN_ANCHOR_IDL.instructions.length, 11);
  assert.equal(JUPITER_CPI_EXCLUDED_DEXES.length, 8);
  assert.equal(MEMO_NOTES_PER_PAGE, 96);
  assert.equal(MEMO_PAGE_LEN, 10_240);
  assert.equal(MEMO_PAGE_SCAN_SLICE_LEN, 3_328);

  const alice = deriveKeysFromSeed(new Uint8Array(32).fill(0x55));
  const fvk = exportFullViewingKey(alice);
  const wsolAsset = deriveAssetId(WSOL_MINT_BYTES);
  const payId = Uint8Array.from([0xaa, 0xbb, 0xcc, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xdd]);

  // Build a sealed 256-leaf SubtreePage (with Alice's note at slot 7) + 3 MemoPages (96 + 96 + 64 = 256)
  const subRaw = new Uint8Array(SUBTREE_PAGE_LEN);
  subRaw.set(enc.encode(SUBTREE_MAGIC), SB_OFF_MAGIC);
  subRaw[SB_OFF_LANE_ID] = 1;
  new DataView(subRaw.buffer).setUint16(SB_OFF_COUNT, SUBTREE_LEAVES, true);

  const memo0 = makeMemoPageWithMeta(1, 0n, MEMO_NOTES_PER_PAGE); // 0..95
  const memo1 = makeMemoPageWithMeta(1, 1n, MEMO_NOTES_PER_PAGE); // 96..191
  const memo2 = makeMemoPageWithMeta(1, 2n, SUBTREE_LEAVES - 2 * MEMO_NOTES_PER_PAGE); // 192..255 (64)

  const leaves = [];
  for (let i = 0; i < SUBTREE_LEAVES; i++) {
    if (i === 7) {
      const { tweak, blinding, memo } = encryptNoteMemo(
        alice.viewPk,
        new Uint8Array(32).fill(0x66),
        2_500_000n,
        WSOL_MINT_BYTES,
        payId,
      );
      const cm = computeNoteCommitment(
        deriveStealthOwner(alice.spendPk, tweak),
        wsolAsset,
        2_500_000n,
        blinding,
      );
      leaves.push(cm);
      subRaw.set(frToBeBytes(cm), SB_OFF_LEAVES + i * 32);
      writeMemoSlot(memo0, i, memo);
    } else {
      const leaf = BigInt(i + 1);
      leaves.push(leaf);
      subRaw.set(frToBeBytes(leaf), SB_OFF_LEAVES + i * 32);
    }
  }

  const store = new CompactWalletStore(0, 0n);
  const discovered = store.ingestLanePages({
    fvk,
    laneId: 1,
    subtreePages: [{ pageSeq: 0n, raw: subRaw }],
    memoPages: [
      { pageSeq: 0n, raw: memo0 },
      { pageSeq: 1n, raw: memo1 },
      { pageSeq: 2n, raw: memo2 },
    ],
    nfPages: [],
  });
  assert.equal(discovered, 1);
  assert.equal(store.lanes[1].finalizedSubroots.length, 1);
  assert.equal(store.lanes[1].frontierSubSeq, 1n);
  assert.equal(store.lanes[1].frontierLeaves.length, 0);
  assert.ok(store.notes[0].frozenIntraSiblings, 'sealed page must freeze 12 intra-subtree siblings');
  assert.deepEqual(store.notes[0].paymentId, payId);

  // Round-trip JSON persistence (IndexedDB / disk) preserves paymentId
  const restored = CompactWalletStore.fromJSON(store.toJSON());
  assert.equal(restored.notes.length, 1);
  const note = restored.notes[0];
  assert.equal(note.amount, 2_500_000n);
  assert.deepEqual(note.paymentId, payId);
  assert.equal(verifySelectiveDisclosureProof(exportSelectiveDisclosureProof(note), note.commitment), true);

  // Build synthetic GlobalRootHistory at count = 256 and reconstruct offline witness
  let lroot = computeSubtree256Root(leaves, SUBTREE_LEAVES);
  for (let h = 4; h < 18; h++) {
    lroot = poseidon4(lroot, ZERO_HASHES_4ARY[h], ZERO_HASHES_4ARY[h], ZERO_HASHES_4ARY[h]);
  }
  const laneRoots = new Array(NUM_LANES).fill(ZERO_HASHES_4ARY[18]);
  laneRoots[1] = lroot;
  const laneCounts = new Array(NUM_LANES).fill(0n);
  laneCounts[1] = 256n;
  const { roots, superRoot, raw: rtRaw } = makeSyntheticRootHistory({ laneRoots, laneCounts });
  const { superRoot: sr, path, rootRingKind, rootRingIdx } = restored.buildWitnessForNote(note, roots);
  assert.equal(sr, superRoot);
  assert.equal(rootRingKind, ROOT_RING_EPOCH);
  assert.equal(rootRingIdx, 0);
  assert.equal(computeMerkleRoot4Ary(path, leaves[7]), superRoot);

  // Guard: buildWitnessForNote rejects missing frontier leaves when snapshot has unsealed tail
  const badCounts = [...laneCounts];
  badCounts[1] = 258n;
  const { roots: rtBad } = makeSyntheticRootHistory({ laneRoots, laneCounts: badCounts });
  assert.throws(
    () => restored.buildWitnessForNote(note, rtBad),
    /Missing frontier SubtreePage leaves/,
  );
  assert.equal(rtRaw.byteLength, ROOT_HISTORY_LEN);

  // Out-of-order contiguous NullifierPage ingestion still marks spent notes cleanly (page 1 before full page 0)
  const nf0Prefixes = Array.from({ length: NF_PER_PAGE }, (_, i) =>
    i === 0 ? note.nullifier.subarray(0, NF_PREFIX_LEN) : new Uint8Array(NF_PREFIX_LEN).fill(0xaa),
  );
  const nfRaw0 = makeNfPage(1, 0n, nf0Prefixes);
  const nfRaw1 = makeNfPage(1, 1n, [new Uint8Array(NF_PREFIX_LEN).fill(0xee)]);

  restored.ingestLanePages({
    fvk,
    laneId: 1,
    subtreePages: [],
    memoPages: [],
    nfPages: [
      { pageSeq: 1n, raw: nfRaw1 },
      { pageSeq: 0n, raw: nfRaw0 },
    ],
  });
  assert.equal(restored.unspentNotes().length, 0, 'out-of-order NullifierPage 0 must not be skipped');

  // Transaction v1 (0x81) compilation + wire serialization test with unified v1 Deposit
  const depIx = buildDepositInstruction({
    depositor: SYSTEM_PROGRAM_ID,
    poolId: 0,
    laneId: 0,
    subPageSeq: 0n,
    rootPageSeq: 0n,
    memoPageSeq: 0n,
    nativeSol: true,
    amount: 1_000_000n,
    stealthOwner: deriveStealthOwner(alice.spendPk, 1n),
    blinding: 2n,
    memo: new Uint8Array(MEMO_ENTRY_WIRE_LEN),
  });
  const compiled = compileV1Message({
    feePayer: toPubkeyBytes(SYSTEM_PROGRAM_ID),
    recentBlockhash: new Uint8Array(32).fill(7),
    instructions: [
      {
        programId: toPubkeyBytes(depIx.programId),
        accounts: depIx.accounts.map((a) => ({
          pubkey: toPubkeyBytes(a.pubkey),
          isSigner: a.isSigner,
          isWritable: a.isWritable,
        })),
        data: depIx.data,
      },
    ],
    config: { computeUnitLimit: 100_000 },
  });
  assert.equal(compiled.messageBytes[0], 0x81);
  const wire = serializeV1Transaction(compiled, [new Uint8Array(64).fill(0x42)]);
  assert.equal(wire[0], 0x81);
  assert.equal(wire.byteLength, compiled.messageBytes.byteLength + 64);
});

test('CompactWalletStore holds sealed SubtreePage until lagged MemoPages arrive (no sync stall)', () => {
  const alice = deriveKeysFromSeed(new Uint8Array(32).fill(0x77));
  const fvk = exportFullViewingKey(alice);
  const wsolAsset = deriveAssetId(WSOL_MINT_BYTES);

  const subRaw = new Uint8Array(SUBTREE_PAGE_LEN);
  subRaw.set(enc.encode(SUBTREE_MAGIC), SB_OFF_MAGIC);
  new DataView(subRaw.buffer).setUint16(SB_OFF_COUNT, SUBTREE_LEAVES, true);

  const memo0 = makeMemoPageWithMeta(0, 0n, MEMO_NOTES_PER_PAGE); // 0..95
  const memo1 = makeMemoPageWithMeta(0, 1n, MEMO_NOTES_PER_PAGE); // 96..191
  const memo2 = makeMemoPageWithMeta(0, 2n, SUBTREE_LEAVES - 2 * MEMO_NOTES_PER_PAGE); // 192..255

  for (let i = 0; i < SUBTREE_LEAVES; i++) {
    if (i === 150) {
      const { tweak, blinding, memo } = encryptNoteMemo(
        alice.viewPk,
        new Uint8Array(32).fill(0x88),
        5_000_000n,
        WSOL_MINT_BYTES,
      );
      const cm = computeNoteCommitment(
        deriveStealthOwner(alice.spendPk, tweak),
        wsolAsset,
        5_000_000n,
        blinding,
      );
      subRaw.set(frToBeBytes(cm), SB_OFF_LEAVES + i * 32);
      writeMemoSlot(memo1, i - MEMO_NOTES_PER_PAGE, memo);
    } else {
      subRaw.set(frToBeBytes(BigInt(i + 1)), SB_OFF_LEAVES + i * 32);
    }
  }

  const store = new CompactWalletStore(0, 0n);
  // Batch 1: SubtreePage #0 (256 leaves, sealed) + MemoPage #0 only (MemoPage #1 lags)
  const d1 = store.ingestLanePages({
    fvk,
    laneId: 0,
    subtreePages: [{ pageSeq: 0n, raw: subRaw }],
    memoPages: [{ pageSeq: 0n, raw: memo0 }],
    nfPages: [],
  });
  assert.equal(d1, 0);
  assert.equal(store.lanes[0].nextMemoLeaf, 96n);
  assert.equal(store.lanes[0].frontierSubSeq, 0n, 'must hold frontierSubSeq until memos reach 256');
  assert.equal(store.lanes[0].frontierLeaves.length, SUBTREE_LEAVES);

  // Batch 2: MemoPage #1 arrives WITHOUT re-supplying SubtreePage #0
  const d2 = store.ingestLanePages({
    fvk,
    laneId: 0,
    subtreePages: [],
    memoPages: [{ pageSeq: 1n, raw: memo1 }],
    nfPages: [],
  });
  assert.equal(d2, 1, 'Alice note at leaf 150 must be discovered from held frontier');
  assert.equal(store.lanes[0].nextMemoLeaf, 192n);
  assert.equal(store.notes[0].amount, 5_000_000n);
  assert.ok(store.notes[0].frozenIntraSiblings, 'newly discovered note in full page must freeze siblings');

  // Batch 3: MemoPage #2 completes leaf 255 -> frontier advances and raw 256 leaves are discarded
  const d3 = store.ingestLanePages({
    fvk,
    laneId: 0,
    subtreePages: [],
    memoPages: [{ pageSeq: 2n, raw: memo2 }],
    nfPages: [],
  });
  assert.equal(d3, 0);
  assert.equal(store.lanes[0].nextMemoLeaf, 256n);
  assert.equal(store.lanes[0].frontierSubSeq, 1n);
  assert.equal(store.lanes[0].frontierLeaves.length, 0);
});

test('Tags 0..=8 v1 instruction builders, ctx_hash vkId binding, and ExecViaEscrow writability promotion', async () => {
  const usdcMint = 'EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v';
  const payer = base58Encode(new Uint8Array(32).fill(0x11));
  const extraPool = base58Encode(new Uint8Array(32).fill(0x22));
  const readonlyAcc = base58Encode(new Uint8Array(32).fill(0x33));
  const routerProg = base58Encode(new Uint8Array(32).fill(0x44));
  const newAuth = base58Encode(new Uint8Array(32).fill(0x55));
  const vaultAuth = deriveVaultAuthPdaSync(0).address;
  const escrowPda = deriveEscrowPdaSync(0, 0).address;
  const escrowInAta = deriveAssociatedTokenAddressSync(escrowPda, usdcMint, CLASSIC_TOKEN_PROGRAM_ID).address;
  const escrowOutAta = deriveAssociatedTokenAddressSync(escrowPda, WSOL_MINT, CLASSIC_TOKEN_PROGRAM_ID).address;
  const wsolVaultAta = deriveAssociatedTokenAddressSync(vaultAuth, WSOL_MINT, CLASSIC_TOKEN_PROGRAM_ID).address;

  // deterministicNoteRentFee uses MEMO_NOTES_PER_PAGE = 96 + zero-rent `.max(1)` anti-reaping clamp
  assert.equal(
    deterministicNoteRentFee(10_000_000n, 256n * 100n, 76_800n * 10n, 96n * 200n),
    310n,
  );
  assert.equal(
    deterministicNoteRentFee(150n, 256n * 100n, 76_800n * 10n, 96n * 200n),
    150n,
  );
  assert.equal(deterministicNoteRentFee(10_000_000n, 0n, 0n, 0n), 3n);
  assert.equal(deterministicNoteRentFee(3n, 0n, 0n, 0n), 3n);
  assert.equal(deterministicNoteRentFee(2n, 0n, 0n, 0n), 2n);
  assert.equal(deterministicNoteRentFee(0n, 0n, 0n, 0n), 0n);
  assert.equal(deterministicNoteRentFee(10_000_000n, 0n, 76_800n * 5n, 0n), 7n);

  // Tag 0: InitPool (4 accounts incl. GlobalRootHistory, 29 B)
  const initPool = buildInitPoolInstruction({
    payer,
    poolId: 0,
    rootEpochInterval: DEFAULT_ROOT_EPOCH_INTERVAL,
    noteRentFee: 100n,
    nfRentFee: 50n,
  });
  assert.equal(initPool.data[0], TAG_INIT_POOL);
  assert.equal(initPool.data.byteLength, 29);
  assert.equal(initPool.accounts.length, 4);
  assert.equal(initPool.accounts[2].pubkey, deriveRootsPdaSync(0).address);
  assert.equal(initPool.accounts[2].isWritable, true);

  // Tag 1: InitLane (9 accounts, 6 B)
  const initLane = buildInitLaneInstruction({ authority: payer, poolId: 0, laneId: 0 });
  assert.equal(initLane.data[0], TAG_INIT_LANE);
  assert.equal(initLane.data.byteLength, 6);
  assert.equal(initLane.accounts.length, 9);

  // Tag 2: OpenPage (6 accounts, 23 B incl. maxPayerDeficit)
  const openPage = buildOpenPageInstruction({
    payer,
    pageKind: OPEN_PAGE_KIND_SUBTREE,
    poolId: 0,
    laneId: 0,
    pageSeq: 1n,
  });
  assert.equal(openPage.data[0], TAG_OPEN_PAGE);
  assert.equal(openPage.data.byteLength, 23);
  assert.equal(openPage.accounts.length, 6);

  // Tag 3: Unified Deposit — Native SOL path (185 B, 14 fixed accounts w/ writable roots at [2])
  const depSol = buildDepositInstruction({
    depositor: payer,
    poolId: 0,
    laneId: 0,
    subPageSeq: 0n,
    rootPageSeq: 0n,
    memoPageSeq: 0n,
    nativeSol: true,
    feeFromAmount: true,
    amount: 500_000n,
    stealthOwner: 1n,
    blinding: 2n,
    memo: new Uint8Array(MEMO_ENTRY_WIRE_LEN),
  });
  assert.equal(depSol.data[0], TAG_DEPOSIT);
  assert.equal(depSol.data.byteLength, 185);
  assert.equal(depSol.data[6], DEPOSIT_FLAG_NATIVE_SOL | DEPOSIT_FLAG_FEE_FROM_AMOUNT);
  assert.equal(depSol.accounts.length, 14);
  assert.equal(depSol.accounts[2].pubkey, deriveRootsPdaSync(0).address);
  assert.equal(depSol.accounts[2].isWritable, true);
  assert.equal(depSol.accounts[4].pubkey, WSOL_MINT);
  assert.equal(depSol.accounts[5].pubkey, payer);
  assert.equal(depSol.accounts[6].pubkey, wsolVaultAta);
  assert.equal(depSol.accounts[7].pubkey, CLASSIC_TOKEN_PROGRAM_ID);

  // Tag 3: Unified Deposit — SPL / Token-2022 path with rollover + hook accounts
  const depSpl = buildDepositInstruction({
    depositor: payer,
    poolId: 0,
    laneId: 0,
    subPageSeq: 0n,
    rootPageSeq: 0n,
    memoPageSeq: 0n,
    mint: usdcMint,
    sourceAccount: escrowInAta,
    tokenProgram: TOKEN_2022_PROGRAM_ID,
    rollover: { nextSubSeq: 1n, nextMemoSeq: 1n },
    amount: 1_000n,
    stealthOwner: 1n,
    blinding: 2n,
    memo: new Uint8Array(MEMO_ENTRY_WIRE_LEN),
    hookAccounts: [{ pubkey: extraPool, isSigner: false, isWritable: false }],
  });
  assert.equal(depSpl.data[0], TAG_DEPOSIT);
  assert.equal(depSpl.data.byteLength, 185);
  assert.equal(depSpl.data[6], 0b11);
  assert.equal(depSpl.accounts.length, 17); // 14 + 2 rollover + 1 hook
  assert.throws(
    () =>
      buildDepositInstruction({
        depositor: payer,
        poolId: 0,
        laneId: 0,
        subPageSeq: 0n,
        rootPageSeq: 0n,
        memoPageSeq: 0n,
        mint: usdcMint,
        sourceAccount: escrowInAta,
        feeFromAmount: true,
        amount: 1_000n,
        stealthOwner: 1n,
        blinding: 2n,
        memo: new Uint8Array(MEMO_ENTRY_WIRE_LEN),
      }),
    /feeFromAmount is only valid when nativeSol is true/,
  );

  // Tag 4: InitRootHistory (4 + activeLanes accounts, 13 B)
  const initRoots = buildInitRootHistoryInstruction({
    authority: payer,
    poolId: 0,
    rootEpochInterval: 32n,
    activeLanes: 4,
  });
  assert.equal(initRoots.data[0], TAG_INIT_ROOT_HISTORY);
  assert.equal(initRoots.data.byteLength, 13);
  assert.equal(initRoots.accounts.length, 8);
  assert.equal(initRoots.accounts[0].pubkey, payer);
  assert.equal(initRoots.accounts[0].isSigner, true);
  assert.equal(initRoots.accounts[0].isWritable, true);
  assert.equal(initRoots.accounts[1].isWritable, true);
  assert.equal(initRoots.accounts[2].pubkey, deriveRootsPdaSync(0).address);
  assert.equal(initRoots.accounts[2].isWritable, true);
  assert.equal(initRoots.accounts[4].pubkey, deriveLanePdaSync(0, 0).address);
  assert.equal(initRoots.accounts[7].pubkey, deriveLanePdaSync(0, 3).address);

  // Tag 5: Transact — private, public, WSOL unwrap, read-only vs writable roots, & vkId binding
  const ctxVk0 = computeTransactCtxHash({
    poolId: 0,
    vkId: 0,
    outLaneId: 0,
    outputMask: 0,
    assetMode: ASSET_MODE_PRIVATE,
    unwrapWsol: false,
    publicAssetId: new Uint8Array(32),
    publicAmountOut: 0n,
    relayerFeeAmount: 0n,
    memosBytes: new Uint8Array(0),
  });
  const ctxVk1 = computeTransactCtxHash({
    poolId: 0,
    vkId: 1,
    outLaneId: 0,
    outputMask: 0,
    assetMode: ASSET_MODE_PRIVATE,
    unwrapWsol: false,
    publicAssetId: new Uint8Array(32),
    publicAmountOut: 0n,
    relayerFeeAmount: 0n,
    memosBytes: new Uint8Array(0),
  });
  assert.notEqual(ctxVk0, ctxVk1, 'computeTransactCtxHash must cryptographically bind vkId');

  const nf0Bytes = new Uint8Array(32).fill(1);
  const transactUnwrap = buildTransactInstruction({
    payer,
    poolId: 0,
    rootRingKind: ROOT_RING_EPOCH,
    rootRingIdx: 7,
    outLaneId: 0,
    outSubSeq: 0n,
    outRootSeq: 0n,
    outMemoSeq: 0n,
    outNfSeq: 0n,
    outputMask: 0,
    assetMode: ASSET_MODE_PUBLIC,
    unwrapWsol: true,
    proof192: new Uint8Array(192),
    nf0: nf0Bytes,
    nf1: new Uint8Array(32),
    cm0: new Uint8Array(32),
    cm1: new Uint8Array(32),
    cm2: new Uint8Array(32),
    publicAmountOut: 100_000n,
    relayerFeeAmount: 5_000n,
    recipient: readonlyAcc,
    relayerFeeRecipient: payer,
    memosBytes: new Uint8Array(0),
  });
  assert.equal(transactUnwrap.data[0], TAG_TRANSACT);
  assert.equal(transactUnwrap.data.byteLength, 380);
  assert.equal(transactUnwrap.data[9], WITHDRAW_FLAG_UNWRAP_WSOL);
  assert.equal(transactUnwrap.data[10], ROOT_RING_EPOCH);
  assert.equal(transactUnwrap.data[11], 7);
  assert.equal(transactUnwrap.accounts[2].pubkey, deriveRootsPdaSync(0).address);
  assert.equal(transactUnwrap.accounts[2].isWritable, false, 'full exit (outputMask=0) keeps roots READ-ONLY');
  assert.equal(transactUnwrap.accounts.length, 20); // 12 head + 7 public w/ vaultGuard + unwrap PDA
  assert.equal(transactUnwrap.accounts[18].pubkey, deriveVaultGuardPdaSync(0, WSOL_MINT).address);
  assert.equal(transactUnwrap.accounts[18].isWritable, true);
  assert.equal(transactUnwrap.accounts[19].pubkey, deriveUnwrapPdaSync(0, nf0Bytes).address);

  const transactPrivate = buildTransactInstruction({
    payer,
    poolId: 0,
    rootRingKind: ROOT_RING_SLOT,
    rootRingIdx: 127,
    outLaneId: 1,
    outSubSeq: 0n,
    outRootSeq: 0n,
    outMemoSeq: 0n,
    outNfSeq: 0n,
    outputMask: 0b011,
    assetMode: ASSET_MODE_PRIVATE,
    proof192: new Uint8Array(192),
    nf0: nf0Bytes,
    nf1: new Uint8Array(32),
    cm0: new Uint8Array(32),
    cm1: new Uint8Array(32),
    cm2: new Uint8Array(32),
    publicAmountOut: 0n,
    relayerFeeAmount: 0n,
    memosBytes: new Uint8Array(2 * MEMO_ENTRY_WIRE_LEN),
  });
  assert.equal(transactPrivate.data.byteLength, 380 + 2 * MEMO_ENTRY_WIRE_LEN);
  assert.equal(transactPrivate.data[10], ROOT_RING_SLOT);
  assert.equal(transactPrivate.data[11], 127);
  assert.equal(transactPrivate.accounts[2].pubkey, deriveRootsPdaSync(0).address);
  assert.equal(transactPrivate.accounts[2].isWritable, true, 'outputMask != 0 marks roots WRITABLE');

  assert.throws(
    () =>
      buildTransactInstruction({
        payer,
        poolId: 0,
        rootRingKind: ROOT_RING_EPOCH,
        rootRingIdx: 0,
        outLaneId: 0,
        outSubSeq: 0n,
        outRootSeq: 0n,
        outMemoSeq: 0n,
        outNfSeq: 0n,
        outputMask: 0,
        assetMode: ASSET_MODE_PUBLIC,
        proof192: new Uint8Array(192),
        nf0: new Uint8Array(32).fill(1),
        nf1: new Uint8Array(32),
        cm0: new Uint8Array(32),
        cm1: new Uint8Array(32),
        cm2: new Uint8Array(32),
        publicAmountOut: 100n,
        relayerFeeAmount: 0n,
        memosBytes: new Uint8Array(0),
      }),
    /recipient is required/,
  );

  // Tag 6: ExecViaEscrow (SPL/T22 path, 560 B header, 72 B dynMemoMask, vkId binding & writability promotion)
  const rawRouterAccs = [
    { pubkey: escrowPda, isSigner: true, isWritable: false },
    { pubkey: escrowInAta, isSigner: false, isWritable: false },
    { pubkey: escrowOutAta, isSigner: false, isWritable: true },
    { pubkey: extraPool, isSigner: false, isWritable: false },
    { pubkey: extraPool, isSigner: false, isWritable: true },
    { pubkey: readonlyAcc, isSigner: false, isWritable: false },
  ];
  const normalized = prepareEscrowAccountsForAudren(rawRouterAccs, escrowPda, [payer, escrowInAta]);
  assert.equal(normalized[0].isSigner, false);
  assert.equal(normalized[0].isWritable, true);
  assert.equal(normalized[1].isWritable, true);
  assert.equal(normalized[3].isWritable, true);
  assert.equal(normalized[5].isWritable, false);

  const prepared = prepareExecViaEscrowAction({
    poolId: 0,
    shardId: 0,
    targetProgram: routerProg,
    inputMint: usdcMint,
    outputMint: WSOL_MINT,
    actionAccounts: rawRouterAccs,
    extraWritablePubkeys: [payer],
  });
  const execCtxBase = {
    poolId: 0,
    vkId: 0,
    outLaneId: 0,
    escrowShard: 0,
    changeMask: 0,
    feeOnOutput: true,
    assetIn: new Uint8Array(32).fill(1),
    amountIn: 10_000_000n,
    relayerFeeAmount: 50_000n,
    relayerFeeRecipient: payer,
    assetOut: new Uint8Array(32).fill(2),
    minAmountOut: 1_000n,
    routerProg,
    extraWritablePubkeys: [payer, escrowInAta, escrowOutAta],
    outStealthOwner: new Uint8Array(32).fill(3),
    outBlinding: new Uint8Array(32).fill(4),
    dynMemoHead: new Uint8Array(34).fill(5),
    dynMemoMask: new Uint8Array(MEMO_CT_LEN).fill(6),
    routerIxData: new Uint8Array([9, 8, 7]),
    changeMemos: new Uint8Array(0),
  };
  const hRaw = computeExecCtxHash({ ...execCtxBase, routerAccounts: rawRouterAccs });
  const hNorm = computeExecCtxHash({ ...execCtxBase, routerAccounts: prepared.routerAccounts });
  const hVk1 = computeExecCtxHash({ ...execCtxBase, vkId: 1, routerAccounts: prepared.routerAccounts });
  assert.equal(hRaw, hNorm, 'computeExecCtxHash must normalize Solana tx-wide writability');
  assert.notEqual(hRaw, hVk1, 'computeExecCtxHash must cryptographically bind vkId');

  const execIx = buildExecViaEscrowInstruction({
    payer,
    poolId: 0,
    rootRingKind: ROOT_RING_EPOCH,
    rootRingIdx: 12,
    outLaneId: 0,
    outSubSeq: 0n,
    outRootSeq: 0n,
    outMemoSeq: 0n,
    outNfSeq: 0n,
    escrowShard: 0,
    changeMask: 0,
    feeOnOutput: true,
    inLeg: { mint: usdcMint, tokenProgram: CLASSIC_TOKEN_PROGRAM_ID },
    outLeg: { mint: WSOL_MINT, tokenProgram: CLASSIC_TOKEN_PROGRAM_ID },
    relayerFeeAmount: 50_000n,
    relayerFeeRecipient: payer,
    proof192: new Uint8Array(192),
    nf0: new Uint8Array(32).fill(1),
    nf1: new Uint8Array(32),
    cm0: new Uint8Array(32),
    cm1: new Uint8Array(32),
    cm2: new Uint8Array(32),
    amountIn: 10_000_000n,
    minAmountOut: 1_000n,
    outStealthOwner: new Uint8Array(32).fill(3),
    outBlinding: new Uint8Array(32).fill(4),
    dynMemoHead: new Uint8Array(34).fill(5),
    dynMemoMask: new Uint8Array(MEMO_CT_LEN).fill(6),
    routerProg,
    routerIxData: new Uint8Array([9, 8, 7]),
    routerAccounts: rawRouterAccs,
    changeMemos: new Uint8Array(0),
  });
  assert.equal(execIx.data[0], TAG_EXEC_VIA_ESCROW);
  assert.equal(execIx.data.byteLength, 560 + 3);
  assert.equal(execIx.data[10], ROOT_RING_EPOCH);
  assert.equal(execIx.data[11], 12);
  assert.equal(execIx.accounts[2].pubkey, deriveRootsPdaSync(0).address);
  assert.equal(execIx.accounts[2].isWritable, true);
  const trailing = execIx.accounts.slice(-rawRouterAccs.length);
  assert.equal(trailing[0].isSigner, false);
  assert.equal(trailing[0].isWritable, true);
  assert.equal(trailing[1].isWritable, true);
  assert.equal(trailing[3].isWritable, true);

  // Tag 7: SetPaused (6 B)
  const setPaused = buildSetPausedInstruction({ signer: payer, poolId: 0, pauseLevel: 1 });
  assert.equal(setPaused.data[0], TAG_SET_PAUSED);
  assert.equal(setPaused.data.byteLength, 6);
  assert.equal(setPaused.data[5], 1);
  assert.equal(setPaused.accounts.length, 2);

  const setHardFreezeGuard = buildSetPausedInstruction({
    signer: payer,
    poolId: 0,
    pauseLevel: 2,
    useGuardianPda: true,
  });
  assert.equal(setHardFreezeGuard.data[5], 2);
  assert.equal(setHardFreezeGuard.accounts.length, 3);

  // Tag 8: UpdatePool (actions 0..=3; actions 4..=5 tested in v1.6.0 suite)
  const updParams = buildUpdatePoolInstruction({
    signer: payer,
    poolId: 0,
    action: { kind: 'params', noteRentFee: 200n, nfRentFee: 100n },
  });
  assert.equal(updParams.data[0], TAG_UPDATE_POOL);
  assert.equal(updParams.data[5], UPDATE_POOL_PARAMS);
  assert.equal(updParams.data.byteLength, 22);
  assert.equal(updParams.accounts.length, 2);

  const updProp = buildUpdatePoolInstruction({
    signer: payer,
    poolId: 0,
    action: { kind: 'proposeAuthority', pendingAuthority: newAuth },
  });
  assert.equal(updProp.data[0], TAG_UPDATE_POOL);
  assert.equal(updProp.data[5], UPDATE_POOL_PROPOSE_AUTHORITY);
  assert.equal(updProp.data.byteLength, 38);

  const updAcc = buildUpdatePoolInstruction({
    signer: newAuth,
    poolId: 0,
    action: { kind: 'acceptAuthority' },
  });
  assert.equal(updAcc.data[0], TAG_UPDATE_POOL);
  assert.equal(updAcc.data[5], UPDATE_POOL_ACCEPT_AUTHORITY);
  assert.equal(updAcc.data.byteLength, 6);

  const updRen = buildUpdatePoolInstruction({
    signer: newAuth,
    poolId: 0,
    action: { kind: 'renounceAuthority' },
  });
  assert.equal(updRen.data[0], TAG_UPDATE_POOL);
  assert.equal(updRen.data[5], UPDATE_POOL_RENOUNCE_AUTHORITY);
  assert.equal(updRen.data.byteLength, 6);

  // CreateAtaIdempotent helper
  const ataIx = buildCreateAtaIdempotentInstruction({
    payer,
    ata: escrowInAta,
    owner: escrowPda,
    mint: usdcMint,
    tokenProgram: TOKEN_2022_PROGRAM_ID,
  });
  assert.equal(ataIx.programId, ASSOCIATED_TOKEN_PROGRAM_ID);
  assert.deepEqual(Array.from(ataIx.data), [1]);
  assert.equal(ataIx.accounts[5].pubkey, TOKEN_2022_PROGRAM_ID);
});

test('Token-2022 epoch-aware TransferFeeConfig parser, net calculation & self-pay safety inspector', () => {
  const mintFee = makeT22MintWithExtensions([
    makeTransferFeeConfigExt({
      olderEpoch: 100n,
      olderMax: 5_000n,
      olderBps: 100,
      newerEpoch: 200n,
      newerMax: 10_000n,
      newerBps: 250,
    }),
  ]);
  const feeAt150 = parseToken2022TransferFeeConfig(mintFee, 150);
  assert.deepEqual(feeAt150, { bps: 100n, maxFee: 5_000n, epoch: 100n });
  assert.equal(computeToken2022NetAmount(10_001n, feeAt150), 9_900n);
  assert.equal(computeToken2022NetAmount(1_000_000n, feeAt150), 995_000n);

  const feeAt200 = parseToken2022TransferFeeConfig(mintFee, 200n);
  assert.deepEqual(feeAt200, { bps: 250n, maxFee: 10_000n, epoch: 200n });
  assert.equal(computeToken2022NetAmount(100_000n, feeAt200), 97_500n);
  assert.equal(inspectToken2022UnsafeSelfPay(mintFee), false);

  const mintZeroNewer = makeT22MintWithExtensions([
    makeTransferFeeConfigExt({
      olderEpoch: 100n,
      olderMax: 5_000n,
      olderBps: 100,
      newerEpoch: 200n,
      newerMax: 0n,
      newerBps: 0,
    }),
  ]);
  assert.equal(parseToken2022TransferFeeConfig(mintZeroNewer, 200), null);
  assert.deepEqual(parseToken2022TransferFeeConfig(mintZeroNewer, 199), {
    bps: 100n,
    maxFee: 5_000n,
    epoch: 100n,
  });

  const mintHighFee = makeT22MintWithExtensions([
    makeTransferFeeConfigExt({
      olderEpoch: 0n,
      olderMax: 10_000n,
      olderBps: 501,
      newerEpoch: 0n,
      newerMax: 10_000n,
      newerBps: 501,
    }),
  ]);
  assert.equal(inspectToken2022UnsafeSelfPay(mintHighFee), true);
  assert.equal(inspectToken2022UnsafeSelfPay(makeT22MintWithExtensions([{ type: 9, data: new Uint8Array(0) }])), true);
  assert.equal(inspectToken2022UnsafeSelfPay(makeT22MintWithExtensions([{ type: 12, data: new Uint8Array(32) }])), true);

  const inactiveHook = new Uint8Array(64);
  assert.equal(inspectToken2022UnsafeSelfPay(makeT22MintWithExtensions([{ type: 14, data: inactiveHook }])), false);
  const activeHook = new Uint8Array(64);
  activeHook[32] = 1;
  assert.equal(inspectToken2022UnsafeSelfPay(makeT22MintWithExtensions([{ type: 14, data: activeHook }])), true);
  assert.equal(inspectToken2022UnsafeSelfPay(new Uint8Array(82)), false);
});

test('AudrenWasmProver rejects corrupted proving key and wrong-size WASM when hash pins are enabled', async () => {
  await assert.rejects(
    () => AudrenWasmProver.init({ pkCompressed: new Uint8Array(64).fill(0xaa), verifyPkHash: true }),
    /size\/SHA-256 mismatch/,
  );
  await assert.rejects(
    () => AudrenWasmProver.init({ wasmBytes: new Uint8Array(64).fill(0xbb), deferPk: true }),
    /size\/SHA-256 mismatch/,
  );
});

function makePoolState(activeLanes) {
  const buf = new Uint8Array(POOL_STATE_LEN);
  buf.set(enc.encode(POOL_MAGIC), PL_OFF_MAGIC);
  buf[PL_OFF_VERSION] = PROTOCOL_VERSION;
  buf[PL_OFF_ACTIVE_LANES] = activeLanes;
  new DataView(buf.buffer).setBigUint64(PL_OFF_ROOT_EPOCH_INTERVAL, 1n, true);
  return buf;
}

function makeLaneState(laneId, nextLeaf, nfCount, currentRoot = ZERO_HASHES_4ARY[18]) {
  const buf = new Uint8Array(LANE_STATE_LEN);
  buf.set(enc.encode(LANE_MAGIC), LN_OFF_MAGIC);
  buf[LN_OFF_VERSION] = PROTOCOL_VERSION;
  buf[LN_OFF_LANE_ID] = laneId;
  const dv = new DataView(buf.buffer);
  dv.setBigUint64(LN_OFF_NEXT_LEAF, nextLeaf, true);
  dv.setBigUint64(LN_OFF_NF_COUNT, nfCount, true);
  buf.set(frToBeBytes(currentRoot), LN_OFF_CURRENT_ROOT);
  return buf;
}

function makeSubtreePage(laneId, pageSeq, leavesFr) {
  const buf = new Uint8Array(SUBTREE_PAGE_LEN);
  buf.set(enc.encode(SUBTREE_MAGIC), SB_OFF_MAGIC);
  buf[SB_OFF_LANE_ID] = laneId;
  const dv = new DataView(buf.buffer);
  dv.setUint16(SB_OFF_COUNT, leavesFr.length, true);
  dv.setBigUint64(SB_OFF_PAGE_SEQ, pageSeq, true);
  for (let i = 0; i < leavesFr.length; i++) {
    buf.set(frToBeBytes(leavesFr[i]), SB_OFF_LEAVES + i * 32);
  }
  return buf;
}

function makeSubrootPage(laneId, rootPageSeq, rootsFr) {
  const buf = new Uint8Array(SUBROOT_PAGE_LEN);
  buf.set(enc.encode(SUBROOT_MAGIC), SR_OFF_MAGIC);
  buf[SR_OFF_LANE_ID] = laneId;
  const dv = new DataView(buf.buffer);
  dv.setUint16(SR_OFF_COUNT, rootsFr.length, true);
  dv.setBigUint64(SR_OFF_ROOT_PAGE_SEQ, rootPageSeq, true);
  for (let i = 0; i < rootsFr.length; i++) {
    buf.set(frToBeBytes(rootsFr[i]), SR_OFF_ROOTS + i * 32);
  }
  return buf;
}

function makeMemoPageWithMeta(laneId, pageSeq, count, closedSlot = 0n) {
  const buf = new Uint8Array(MEMO_PAGE_LEN);
  buf.set(enc.encode(MEMO_MAGIC), MM_OFF_MAGIC);
  buf[MM_OFF_LANE_ID] = laneId;
  const dv = new DataView(buf.buffer);
  dv.setUint16(MM_OFF_COUNT, count, true);
  dv.setBigUint64(MM_OFF_PAGE_SEQ, pageSeq, true);
  dv.setBigUint64(MM_OFF_CLOSED_SLOT, closedSlot, true);
  return buf;
}

function makeNfPage(laneId, pageSeq, prefixes) {
  const buf = new Uint8Array(NF_PAGE_LEN);
  buf.set(enc.encode(NF_PAGE_MAGIC), NF_OFF_MAGIC);
  buf[NF_OFF_LANE_ID] = laneId;
  const dv = new DataView(buf.buffer);
  dv.setUint16(NF_OFF_COUNT, prefixes.length, true);
  dv.setBigUint64(NF_OFF_PAGE_SEQ, pageSeq, true);
  for (let i = 0; i < prefixes.length; i++) {
    buf.set(prefixes[i].subarray(0, NF_PREFIX_LEN), NF_OFF_PREFIXES + i * NF_PREFIX_LEN);
  }
  return buf;
}

function computeLaneRootFromSubroots(finalizedSubroots, frontierLeaves = []) {
  let nodes = [...finalizedSubroots];
  if (frontierLeaves.length > 0) {
    nodes.push(computeSubtree256Root(frontierLeaves, frontierLeaves.length));
  }
  if (nodes.length === 0) return ZERO_HASHES_4ARY[18];
  for (let h = 4; h < 18; h++) {
    const z = ZERO_HASHES_4ARY[h];
    const next = [];
    const groups = Math.ceil(nodes.length / 4);
    for (let g = 0; g < groups; g++) {
      const b = g * 4;
      next.push(poseidon4(nodes[b] ?? z, nodes[b + 1] ?? z, nodes[b + 2] ?? z, nodes[b + 3] ?? z));
    }
    nodes = next;
  }
  return nodes[0];
}

function computeLaneRootFromLeaves(allLeaves) {
  const numFull = Math.floor(allLeaves.length / SUBTREE_LEAVES);
  const rem = allLeaves.length % SUBTREE_LEAVES;
  let nodes = [];
  for (let p = 0; p < numFull; p++) {
    nodes.push(computeSubtree256Root(allLeaves.slice(p * SUBTREE_LEAVES, (p + 1) * SUBTREE_LEAVES), SUBTREE_LEAVES));
  }
  if (rem > 0) {
    nodes.push(computeSubtree256Root(allLeaves.slice(numFull * SUBTREE_LEAVES), rem));
  }
  if (nodes.length === 0) return ZERO_HASHES_4ARY[18];
  for (let h = 4; h < 18; h++) {
    const z = ZERO_HASHES_4ARY[h];
    const next = [];
    const groups = Math.ceil(nodes.length / 4);
    for (let g = 0; g < groups; g++) {
      const b = g * 4;
      next.push(poseidon4(nodes[b] ?? z, nodes[b + 1] ?? z, nodes[b + 2] ?? z, nodes[b + 3] ?? z));
    }
    nodes = next;
  }
  return nodes[0];
}

function makeSyntheticRootHistory({
  poolId = 0,
  laneRoots,
  laneCounts,
  stableLaneRoots = laneRoots,
  stableLaneCounts = laneCounts,
  slotCursor = 0,
  slotCount = 1,
  epochCursor = 0,
  epochCount = 1,
  sameSlotBumped = 0,
  latestSlot = 100n,
  stableSlot = 96n,
  epochInterval = DEFAULT_ROOT_EPOCH_INTERVAL,
}) {
  const latestSuperRoot = computeSuperRoot4Ary(laneRoots);
  const stableSuperRoot = computeSuperRoot4Ary(stableLaneRoots);
  const raw = new Uint8Array(ROOT_HISTORY_LEN);
  const dv = new DataView(raw.buffer);
  raw.set(enc.encode(ROOTS_MAGIC), RT_OFF_MAGIC);
  raw[RT_OFF_VERSION] = PROTOCOL_VERSION;
  raw[RT_OFF_BUMP] = deriveRootsPdaSync(poolId).bump;
  dv.setUint16(RT_OFF_SLOT_CURSOR, slotCursor, true);
  dv.setUint32(RT_OFF_POOL_ID, poolId, true);
  dv.setUint16(RT_OFF_EPOCH_CURSOR, epochCursor, true);
  dv.setUint16(RT_OFF_SLOT_COUNT, slotCount, true);
  dv.setUint16(RT_OFF_EPOCH_COUNT, epochCount, true);
  raw[RT_OFF_SAME_SLOT_BUMPED] = sameSlotBumped;
  dv.setBigUint64(RT_OFF_LATEST_SLOT, latestSlot, true);
  dv.setBigUint64(RT_OFF_STABLE_EPOCH_ID, stableSlot / epochInterval, true);
  dv.setBigUint64(RT_OFF_STABLE_SLOT, stableSlot, true);
  dv.setBigUint64(RT_OFF_EPOCH_INTERVAL, epochInterval, true);

  for (let g = 0; g < 4; g++) {
    const gr = poseidon4(
      laneRoots[g * 4],
      laneRoots[g * 4 + 1],
      laneRoots[g * 4 + 2],
      laneRoots[g * 4 + 3],
    );
    raw.set(frToBeBytes(gr), RT_OFF_GROUP_ROOTS + g * 32);
  }
  const latestSrBe = frToBeBytes(latestSuperRoot);
  const stableSrBe = frToBeBytes(stableSuperRoot);
  raw.set(latestSrBe, RT_OFF_LATEST_SUPER_ROOT);
  raw.set(stableSrBe, RT_OFF_STABLE_SUPER_ROOT);
  for (let i = 0; i < NUM_LANES; i++) {
    raw.set(frToBeBytes(laneRoots[i]), RT_OFF_LATEST_LANE_ROOTS + i * 32);
    dv.setBigUint64(RT_OFF_LATEST_LANE_COUNTS + i * 8, laneCounts[i], true);
    raw.set(frToBeBytes(stableLaneRoots[i]), RT_OFF_STABLE_LANE_ROOTS + i * 32);
    dv.setBigUint64(RT_OFF_STABLE_LANE_COUNTS + i * 8, stableLaneCounts[i], true);
  }
  const slotOff = RT_OFF_SLOT_RING + slotCursor * ROOT_ENTRY_LEN;
  raw.set(latestSrBe, slotOff);
  dv.setBigUint64(slotOff + 32, latestSlot, true);
  const epochOff = RT_OFF_EPOCH_RING + epochCursor * ROOT_ENTRY_LEN;
  raw.set(stableSrBe, epochOff);
  dv.setBigUint64(epochOff + 32, stableSlot, true);

  return {
    roots: decodeGlobalRootHistory(raw),
    superRoot: latestSuperRoot,
    stableSuperRoot,
    raw,
  };
}

function makeSingleLaneRootHistory(laneId, laneRoot, laneCount) {
  const laneRoots = new Array(NUM_LANES).fill(ZERO_HASHES_4ARY[18]);
  laneRoots[laneId] = laneRoot;
  const laneCounts = new Array(NUM_LANES).fill(0n);
  laneCounts[laneId] = laneCount;
  return makeSyntheticRootHistory({ laneRoots, laneCounts });
}

test('2-pass cross-lane nullifier sync discards stranger prefixes cleanly', async () => {
  const alice = deriveKeysFromSeed(new Uint8Array(32).fill(0x21));
  const fvk = exportFullViewingKey(alice);
  const wsolAsset = deriveAssetId(WSOL_MINT_BYTES);

  const { tweak, blinding, memo } = encryptNoteMemo(
    alice.viewPk,
    new Uint8Array(32).fill(0x31),
    9_000_000n,
    WSOL_MINT_BYTES,
  );
  const cm = computeNoteCommitment(deriveStealthOwner(alice.spendPk, tweak), wsolAsset, 9_000_000n, blinding);
  const lane2Sub0 = makeSubtreePage(2, 0n, [cm]);
  const lane2Memo0 = makeMemoPageWithMeta(2, 0n, 1);
  writeMemoSlot(lane2Memo0, 0, memo);

  const probeStore = new CompactWalletStore(0, 0n);
  probeStore.ingestLanePages({
    fvk,
    laneId: 2,
    subtreePages: [{ pageSeq: 0n, raw: lane2Sub0 }],
    memoPages: [{ pageSeq: 0n, raw: lane2Memo0 }],
    nfPages: [],
  });
  const ownNfPrefix = probeStore.notes[0].nullifier.subarray(0, NF_PREFIX_LEN);

  const nfPrefixes = [];
  for (let i = 0; i < 50; i++) {
    const stranger = new Uint8Array(NF_PREFIX_LEN);
    stranger[0] = 0xaa;
    stranger[1] = i;
    nfPrefixes.push(stranger);
  }
  nfPrefixes.push(ownNfPrefix);
  const lane0Nf0 = makeNfPage(0, 0n, nfPrefixes);

  const accounts = new Map([
    [derivePoolPdaSync(0).address, makePoolState(4)],
    [deriveLanePdaSync(0, 0).address, makeLaneState(0, 0n, BigInt(nfPrefixes.length))],
    [deriveLanePdaSync(0, 1).address, makeLaneState(1, 0n, 0n)],
    [deriveLanePdaSync(0, 2).address, makeLaneState(2, 1n, 0n, computeLaneRootFromLeaves([cm]))],
    [deriveLanePdaSync(0, 3).address, makeLaneState(3, 0n, 0n)],
    [deriveSubtreePdaSync(0, 2, 0n).address, lane2Sub0],
    [deriveMemoPdaSync(0, 2, 0n).address, lane2Memo0],
    [deriveNfPagePdaSync(0, 0, 0n).address, lane0Nf0],
  ]);

  const fetchBatch = async (addrs, opts) =>
    addrs.map((a) => {
      const full = accounts.get(a) ?? null;
      if (!full || !opts?.dataSlice) return full;
      return full.slice(opts.dataSlice.offset, opts.dataSlice.offset + opts.dataSlice.length);
    });

  const store = new CompactWalletStore(0, 0n);
  const res = await syncCompactStoreWithRpc({ store, fvk, fetchBatch });
  assert.equal(res.discoveredNotes, 1);
  assert.equal(store.notes.length, 1);
  assert.equal(store.notes[0].spent, true);
  assert.equal(store.unspentNotes().length, 0);
  assert.equal(store.lanes[0].nextNfIndex, BigInt(nfPrefixes.length));

  const serialized = store.toJSON();
  const parsed = JSON.parse(serialized);
  assert.equal('seenNfPrefixes' in parsed, false);
  assert.equal(serialized.includes('aa00000000'), false);
});

test('Pass 1D -> Pass 2 oracle regression: transient SubtreePage miss STILL executes Pass 2 unconditionally', async () => {
  const alice = deriveKeysFromSeed(new Uint8Array(32).fill(0x51));
  const aliceFvk = exportFullViewingKey(alice);
  const bob = deriveKeysFromSeed(new Uint8Array(32).fill(0x52));
  const bobFvk = exportFullViewingKey(bob);
  const wsolAsset = deriveAssetId(WSOL_MINT_BYTES);

  const { tweak, blinding, memo } = encryptNoteMemo(
    alice.viewPk,
    new Uint8Array(32).fill(0x53),
    6_000_000n,
    WSOL_MINT_BYTES,
  );
  const cm = computeNoteCommitment(deriveStealthOwner(alice.spendPk, tweak), wsolAsset, 6_000_000n, blinding);
  const sub0 = makeSubtreePage(0, 0n, [cm]);
  const memo0 = makeMemoPageWithMeta(0, 0n, 1);
  writeMemoSlot(memo0, 0, memo);

  const probe = new CompactWalletStore(0, 0n);
  probe.ingestLanePages({
    fvk: aliceFvk,
    laneId: 0,
    subtreePages: [{ pageSeq: 0n, raw: sub0 }],
    memoPages: [{ pageSeq: 0n, raw: memo0 }],
    nfPages: [],
  });
  const aliceNfPrefix = probe.notes[0].nullifier.subarray(0, NF_PREFIX_LEN);
  const nf0 = makeNfPage(0, 0n, [aliceNfPrefix]);

  const sub0Addr = deriveSubtreePdaSync(0, 0, 0n).address;
  const nf0Addr = deriveNfPagePdaSync(0, 0, 0n).address;
  const accounts = new Map([
    [derivePoolPdaSync(0).address, makePoolState(1)],
    [deriveLanePdaSync(0, 0).address, makeLaneState(0, 1n, 1n, computeLaneRootFromLeaves([cm]))],
    [sub0Addr, sub0],
    [deriveMemoPdaSync(0, 0, 0n).address, memo0],
    [nf0Addr, nf0],
  ]);

  let dropSub0 = true;
  const makeAdversarialFetcher = (log) => async (addrs) => {
    log.push([...addrs]);
    return addrs.map((a) => (dropSub0 && a === sub0Addr ? null : (accounts.get(a) ?? null)));
  };

  // Sync 1 (adversarial RPC drops SubtreePage 0):
  // Alice (hit on dropped SubtreePage) AND Bob (no hit) MUST both STILL run Pass 2 & fetch nf0Addr!
  const aliceLog1 = [];
  const aliceStore = new CompactWalletStore(0, 0n);
  await syncCompactStoreWithRpc({
    store: aliceStore,
    fvk: aliceFvk,
    fetchBatch: makeAdversarialFetcher(aliceLog1),
  });
  const bobLog1 = [];
  const bobStore = new CompactWalletStore(0, 0n);
  await syncCompactStoreWithRpc({
    store: bobStore,
    fvk: bobFvk,
    fetchBatch: makeAdversarialFetcher(bobLog1),
  });

  assert.deepEqual(
    aliceLog1,
    bobLog1,
    'Pass 1D SubtreePage drop must produce IDENTICAL RPC traffic (incl. Pass 2) for hit vs non-hit wallets',
  );
  assert.equal(aliceLog1.flat().includes(nf0Addr), true, 'Pass 2 MUST execute unconditionally after Pass 1D miss');
  assert.equal(aliceStore.lanes[0].nextMemoLeaf, 0n, 'nextMemoLeaf must remain capped on transient SubtreePage miss');
  assert.equal(aliceStore.lanes[0].nextNfIndex, 0n, 'nextNfIndex must be held until missed note is verified');

  // Sync 2 (healthy RPC returns SubtreePage 0): Alice discovers note AND Pass 2 marks it spent!
  dropSub0 = false;
  const aliceLog2 = [];
  const res2 = await syncCompactStoreWithRpc({
    store: aliceStore,
    fvk: aliceFvk,
    fetchBatch: makeAdversarialFetcher(aliceLog2),
  });
  assert.equal(res2.discoveredNotes, 1);
  assert.equal(aliceStore.notes[0].spent, true, 'missed note must be marked spent on subsequent healthy sync');
  assert.equal(aliceStore.lanes[0].nextMemoLeaf, 1n);
  assert.equal(aliceStore.lanes[0].nextNfIndex, 1n);
});

test('Post-seal GlobalRootHistory witness building via prevSealedLeaves & automatic pruning', () => {
  const alice = deriveKeysFromSeed(new Uint8Array(32).fill(0x41));
  const fvk = exportFullViewingKey(alice);
  const wsolAsset = deriveAssetId(WSOL_MINT_BYTES);

  const leaves = [];
  const memo0 = makeMemoPageWithMeta(0, 0n, MEMO_NOTES_PER_PAGE); // 0..95
  const memo1 = makeMemoPageWithMeta(0, 1n, MEMO_NOTES_PER_PAGE); // 96..191
  const memo2 = makeMemoPageWithMeta(0, 2n, SUBTREE_LEAVES - 2 * MEMO_NOTES_PER_PAGE); // 192..255

  for (let i = 0; i < SUBTREE_LEAVES; i++) {
    if (i === 200) {
      const { tweak, blinding, memo } = encryptNoteMemo(
        alice.viewPk,
        new Uint8Array(32).fill(0x42),
        7_500_000n,
        WSOL_MINT_BYTES,
      );
      const cm = computeNoteCommitment(deriveStealthOwner(alice.spendPk, tweak), wsolAsset, 7_500_000n, blinding);
      leaves.push(cm);
      writeMemoSlot(memo2, i - 2 * MEMO_NOTES_PER_PAGE, memo);
    } else {
      leaves.push(BigInt(i + 10));
    }
  }
  const sub0 = makeSubtreePage(0, 0n, leaves);

  const preSealRoot = computeLaneRootFromLeaves(leaves.slice(0, 250));
  const { roots: preSealRoots, superRoot: preSealSuper } = makeSingleLaneRootHistory(0, preSealRoot, 250n);

  const store = new CompactWalletStore(0, 0n);
  store.ingestLanePages({
    fvk,
    laneId: 0,
    subtreePages: [{ pageSeq: 0n, raw: sub0 }],
    memoPages: [
      { pageSeq: 0n, raw: memo0 },
      { pageSeq: 1n, raw: memo1 },
      { pageSeq: 2n, raw: memo2 },
    ],
    nfPages: [],
  });
  assert.equal(store.lanes[0].frontierSubSeq, 1n);
  assert.equal(store.lanes[0].frontierLeaves.length, 0);
  assert.equal(store.lanes[0].prevSealedSubSeq, 0n);
  assert.equal(store.lanes[0].prevSealedLeaves.length, SUBTREE_LEAVES);

  const reloaded = CompactWalletStore.fromJSON(store.toJSON());
  const note = reloaded.notes[0];
  const { superRoot: sr250, path: path250 } = reloaded.buildWitnessForNote(note, preSealRoots);
  assert.equal(sr250, preSealSuper);
  assert.equal(computeMerkleRoot4Ary(path250, leaves[200]), preSealSuper);
  assert.equal(reloaded.lanes[0].prevSealedSubSeq, 0n);

  const postSealRoot = computeLaneRootFromLeaves(leaves);
  const { roots: postSealRoots, superRoot: postSealSuper } = makeSingleLaneRootHistory(0, postSealRoot, 256n);
  const { superRoot: sr256, path: path256 } = reloaded.buildWitnessForNote(note, postSealRoots);
  assert.equal(sr256, postSealSuper);
  assert.equal(computeMerkleRoot4Ary(path256, leaves[200]), postSealSuper);
  assert.equal(reloaded.lanes[0].prevSealedSubSeq, null);
  assert.equal(reloaded.lanes[0].prevSealedLeaves.length, 0);
});

test('SubtreeRootPage fast sync + strict incremental sync + birthdaySlot binary search', async () => {
  const alice = deriveKeysFromSeed(new Uint8Array(32).fill(0x91));
  const fvk = exportFullViewingKey(alice);
  const wsolAsset = deriveAssetId(WSOL_MINT_BYTES);

  // Lane 0 has 780 leaves = 3 sealed SubtreePages (0, 1, 2) + 12 frontier leaves in SubtreePage 3.
  // MemoPages (96 notes/page): 0..7 sealed (768 leaves) + MemoPage 8 open (12 leaves) = 9 MemoPages (<= 25).
  // Alice owns ONLY 1 note at leaf 700 (SubtreePage 2, MemoPage 7, slot 28).
  const totalLeaves = 780;
  const allLeaves = [];
  const memoPages = new Map();
  const totalMemos = Math.ceil(totalLeaves / MEMO_NOTES_PER_PAGE); // 9 (0..8)
  for (let m = 0; m < totalMemos; m++) {
    const cnt = Math.min(MEMO_NOTES_PER_PAGE, totalLeaves - m * MEMO_NOTES_PER_PAGE);
    // Pages 0..5 sealed before slot 1000 (closedSlot = (m+1)*100); pages 6..7 closedSlot >= 1200; page 8 open (0)
    const closedSlot = cnt === MEMO_NOTES_PER_PAGE ? (m < 6 ? BigInt((m + 1) * 100) : BigInt(1200 + m)) : 0n;
    memoPages.set(BigInt(m), makeMemoPageWithMeta(0, BigInt(m), cnt, closedSlot));
  }

  for (let i = 0; i < totalLeaves; i++) {
    if (i === 700) {
      const { tweak, blinding, memo } = encryptNoteMemo(
        alice.viewPk,
        new Uint8Array(32).fill(0x92),
        12_345_678n,
        WSOL_MINT_BYTES,
      );
      const cm = computeNoteCommitment(deriveStealthOwner(alice.spendPk, tweak), wsolAsset, 12_345_678n, blinding);
      allLeaves.push(cm);
      const mSeq = BigInt(Math.floor(i / MEMO_NOTES_PER_PAGE));
      writeMemoSlot(memoPages.get(mSeq), i % MEMO_NOTES_PER_PAGE, memo);
    } else {
      allLeaves.push(BigInt(i + 1));
    }
  }

  const sub0 = makeSubtreePage(0, 0n, allLeaves.slice(0, 256));
  const sub1 = makeSubtreePage(0, 1n, allLeaves.slice(256, 512));
  const sub2 = makeSubtreePage(0, 2n, allLeaves.slice(512, 768));
  const sub3 = makeSubtreePage(0, 3n, allLeaves.slice(768, 780));
  const sr0 = makeSubrootPage(0, 0n, [
    computeSubtree256Root(allLeaves.slice(0, 256), 256),
    computeSubtree256Root(allLeaves.slice(256, 512), 256),
    computeSubtree256Root(allLeaves.slice(512, 768), 256),
  ]);

  const accounts = new Map([
    [derivePoolPdaSync(0).address, makePoolState(1)],
    [
      deriveLanePdaSync(0, 0).address,
      makeLaneState(0, BigInt(totalLeaves), 0n, computeLaneRootFromLeaves(allLeaves)),
    ],
    [deriveSubrootPdaSync(0, 0, 0n).address, sr0],
    [deriveSubtreePdaSync(0, 0, 0n).address, sub0],
    [deriveSubtreePdaSync(0, 0, 1n).address, sub1],
    [deriveSubtreePdaSync(0, 0, 2n).address, sub2],
    [deriveSubtreePdaSync(0, 0, 3n).address, sub3],
  ]);
  for (const [m, raw] of memoPages) {
    accounts.set(deriveMemoPdaSync(0, 0, m).address, raw);
  }

  const makeLoggingFetcher = (log) => async (addrs, opts) => {
    log.push({ addrs: [...addrs], dataSlice: opts?.dataSlice ?? null });
    return addrs.map((a) => {
      const full = accounts.get(a) ?? null;
      if (!full || !opts?.dataSlice) return full;
      return full.slice(opts.dataSlice.offset, opts.dataSlice.offset + opts.dataSlice.length);
    });
  };

  // Run 1: Default `'strict'` mode on <= 25 MemoPages -> ZERO dataSlice calls, uniform SubtreePages
  const strictLog = [];
  const storeStrict = new CompactWalletStore(0, 0n);
  const rStrict = await syncCompactStoreWithRpc({
    store: storeStrict,
    fvk,
    fetchBatch: makeLoggingFetcher(strictLog),
  });
  assert.equal(rStrict.discoveredNotes, 1);
  assert.equal(storeStrict.notes[0].leafIndex, 700n);
  assert.equal(storeStrict.notes[0].amount, 12_345_678n);
  assert.ok(storeStrict.notes[0].frozenIntraSiblings);
  assert.equal(storeStrict.lanes[0].finalizedSubroots.length, 3);
  assert.equal(storeStrict.lanes[0].frontierSubSeq, 3n);
  assert.equal(storeStrict.lanes[0].frontierLeaves.length, 12);
  assert.equal(strictLog.filter((e) => e.dataSlice !== null).length, 0);

  const strictAddrs = strictLog.flatMap((e) => e.addrs);
  for (let m = 0; m < totalMemos; m++) {
    const addr = deriveMemoPdaSync(0, 0, BigInt(m)).address;
    assert.equal(strictAddrs.filter((a) => a === addr).length, 1);
  }
  for (let s = 0; s < 4; s++) {
    assert.equal(strictAddrs.includes(deriveSubtreePdaSync(0, 0, BigInt(s)).address), true);
  }

  const { roots, superRoot } = makeSingleLaneRootHistory(0, computeLaneRootFromLeaves(allLeaves), BigInt(totalLeaves));
  const { path } = storeStrict.buildWitnessForNote(storeStrict.notes[0], roots);
  assert.equal(computeMerkleRoot4Ary(path, allLeaves[700]), superRoot);

  // Run 2: birthdaySlot = 1000 skips sealed MemoPages 0..5 via 64 B header probes, scans 6..8 in full
  const bdLog = [];
  const storeBd = new CompactWalletStore(0, 0n);
  const rBd = await syncCompactStoreWithRpc({
    store: storeBd,
    fvk,
    fetchBatch: makeLoggingFetcher(bdLog),
    birthdaySlot: 1000n,
  });
  assert.equal(rBd.discoveredNotes, 1);
  assert.equal(storeBd.lanes[0].finalizedSubroots.length, 3);
  assert.ok(bdLog.filter((e) => e.dataSlice?.length === MEMO_PAGE_HEADER_LEN).length >= 1);
  assert.equal(bdLog.filter((e) => e.dataSlice?.length === MEMO_PAGE_SCAN_SLICE_LEN).length, 0);
  const bdFullAddrs = bdLog.filter((e) => e.dataSlice === null).flatMap((e) => e.addrs);
  assert.equal(bdFullAddrs.includes(deriveMemoPdaSync(0, 0, 0n).address), false);
  assert.equal(bdFullAddrs.includes(deriveMemoPdaSync(0, 0, 5n).address), false);
  assert.equal(bdFullAddrs.includes(deriveMemoPdaSync(0, 0, 6n).address), true);
  assert.equal(bdFullAddrs.includes(deriveMemoPdaSync(0, 0, 8n).address), true);
  const { path: pathBd } = storeBd.buildWitnessForNote(storeBd.notes[0], roots);
  assert.equal(computeMerkleRoot4Ary(pathBd, allLeaves[700]), superRoot);

  // Run 3: Explicit `privacyMode: 'fast'` on <= 25 MemoPages STILL fetches full MemoPages directly
  const fastSmallLog = [];
  const storeFastSmall = new CompactWalletStore(0, 0n);
  const rFastSmall = await syncCompactStoreWithRpc({
    store: storeFastSmall,
    fvk,
    fetchBatch: makeLoggingFetcher(fastSmallLog),
    privacyMode: 'fast',
  });
  assert.equal(rFastSmall.discoveredNotes, 1);
  assert.equal(fastSmallLog.filter((e) => e.dataSlice?.length === MEMO_PAGE_SCAN_SLICE_LEN).length, 0);
  const fastSmallAddrs = fastSmallLog.flatMap((e) => e.addrs);
  assert.equal(fastSmallAddrs.includes(deriveSubtreePdaSync(0, 0, 0n).address), false);
  assert.equal(fastSmallAddrs.includes(deriveSubtreePdaSync(0, 0, 1n).address), false);
  assert.equal(fastSmallAddrs.includes(deriveSubtreePdaSync(0, 0, 2n).address), true);
  assert.equal(fastSmallAddrs.includes(deriveSubtreePdaSync(0, 0, 3n).address), true);
});

test('Finding #1 regression: Pass 2 streams ALL NullifierPages with zero early-exit (0 unspent & mid-stream spend)', async () => {
  const alice = deriveKeysFromSeed(new Uint8Array(32).fill(0xa1));
  const aliceFvk = exportFullViewingKey(alice);
  const bob = deriveKeysFromSeed(new Uint8Array(32).fill(0xb2));
  const bobFvk = exportFullViewingKey(bob);
  const wsolAsset = deriveAssetId(WSOL_MINT_BYTES);

  const { tweak, blinding, memo } = encryptNoteMemo(
    alice.viewPk,
    new Uint8Array(32).fill(0xa2),
    3_000_000n,
    WSOL_MINT_BYTES,
  );
  const cm = computeNoteCommitment(deriveStealthOwner(alice.spendPk, tweak), wsolAsset, 3_000_000n, blinding);
  const lane0Sub0 = makeSubtreePage(0, 0n, [cm]);
  const lane0Memo0 = makeMemoPageWithMeta(0, 0n, 1);
  writeMemoSlot(lane0Memo0, 0, memo);

  const probeStore = new CompactWalletStore(0, 0n);
  probeStore.ingestLanePages({
    fvk: aliceFvk,
    laneId: 0,
    subtreePages: [{ pageSeq: 0n, raw: lane0Sub0 }],
    memoPages: [{ pageSeq: 0n, raw: lane0Memo0 }],
    nfPages: [],
  });
  const aliceNfPrefix = probeStore.notes[0].nullifier.subarray(0, NF_PREFIX_LEN);

  const lane0NfPagesCount = 121;
  const lane0NfTotal = BigInt((lane0NfPagesCount - 1) * NF_PER_PAGE + 5);
  const lane1NfPagesCount = 3;
  const lane1NfTotal = BigInt((lane1NfPagesCount - 1) * NF_PER_PAGE + 3);

  const fullStrangerPrefixes = Array.from({ length: NF_PER_PAGE }, (_, i) => {
    const p = new Uint8Array(NF_PREFIX_LEN);
    p[0] = 0xcc;
    p[1] = i & 0xff;
    p[2] = (i >> 8) & 0xff;
    return p;
  });
  const lane0Page0Prefixes = [...fullStrangerPrefixes];
  lane0Page0Prefixes[0] = aliceNfPrefix;

  const accounts = new Map([
    [derivePoolPdaSync(0).address, makePoolState(2)],
    [
      deriveLanePdaSync(0, 0).address,
      makeLaneState(0, 1n, lane0NfTotal, computeLaneRootFromLeaves([cm])),
    ],
    [deriveLanePdaSync(0, 1).address, makeLaneState(1, 0n, lane1NfTotal)],
    [deriveSubtreePdaSync(0, 0, 0n).address, lane0Sub0],
    [deriveMemoPdaSync(0, 0, 0n).address, lane0Memo0],
  ]);

  const expectedNfAddrs = new Set();

  for (let p = 0; p < lane0NfPagesCount; p++) {
    const addr = deriveNfPagePdaSync(0, 0, BigInt(p)).address;
    expectedNfAddrs.add(addr);
    accounts.set(
      addr,
      p === 0
        ? makeNfPage(0, 0n, lane0Page0Prefixes)
        : p === lane0NfPagesCount - 1
          ? makeNfPage(0, BigInt(p), fullStrangerPrefixes.slice(0, 5))
          : makeNfPage(0, BigInt(p), fullStrangerPrefixes),
    );
  }
  for (let p = 0; p < lane1NfPagesCount; p++) {
    const addr = deriveNfPagePdaSync(0, 1, BigInt(p)).address;
    expectedNfAddrs.add(addr);
    accounts.set(
      addr,
      p === lane1NfPagesCount - 1
        ? makeNfPage(1, BigInt(p), fullStrangerPrefixes.slice(0, 3))
        : makeNfPage(1, BigInt(p), fullStrangerPrefixes),
    );
  }

  const makeFetcher = (log) => async (addrs, opts) => {
    log.push({ addrs: [...addrs], dataSlice: opts?.dataSlice ?? null });
    return addrs.map((a) => accounts.get(a) ?? null);
  };

  // Case 1: Bob has 0 unspent notes -> STILL fetches all 124 NullifierPages!
  const bobLog = [];
  const bobStore = new CompactWalletStore(0, 0n);
  await syncCompactStoreWithRpc({ store: bobStore, fvk: bobFvk, fetchBatch: makeFetcher(bobLog) });
  assert.equal(bobStore.lanes[0].nextNfIndex, lane0NfTotal);
  assert.equal(bobStore.lanes[1].nextNfIndex, lane1NfTotal);
  assert.equal(new Set(bobLog.flatMap((e) => e.addrs).filter((a) => expectedNfAddrs.has(a))).size, expectedNfAddrs.size);

  // Case 2: Alice's ONLY note is spent on page 0 -> STILL fetches all 124 NullifierPages!
  const aliceLog = [];
  const aliceStore = new CompactWalletStore(0, 0n);
  await syncCompactStoreWithRpc({ store: aliceStore, fvk: aliceFvk, fetchBatch: makeFetcher(aliceLog) });
  assert.equal(aliceStore.notes[0].spent, true);
  assert.equal(aliceStore.lanes[0].nextNfIndex, lane0NfTotal);
  assert.equal(aliceStore.lanes[1].nextNfIndex, lane1NfTotal);
  assert.equal(new Set(aliceLog.flatMap((e) => e.addrs).filter((a) => expectedNfAddrs.has(a))).size, expectedNfAddrs.size);
});

test('Deterministic wallet-keyed decoy selection in strict large catch-up, decoy-padded reconstructWitness, & opt-in fast dataSlice', async () => {
  const alice = deriveKeysFromSeed(new Uint8Array(32).fill(0xd1));
  const fvk = exportFullViewingKey(alice);
  const bob = deriveKeysFromSeed(new Uint8Array(32).fill(0xe2));
  const bobFvk = exportFullViewingKey(bob);
  const wsolAsset = deriveAssetId(WSOL_MINT_BYTES);

  const dummyLeafFrs = Array.from({ length: SUBTREE_LEAVES }, (_, i) => BigInt(i + 1));
  const dummySubRoot = computeSubtree256Root(dummyLeafFrs, SUBTREE_LEAVES);
  const dummyFrontierFrs = dummyLeafFrs.slice(0, 4);

  const { tweak, blinding, memo } = encryptNoteMemo(
    alice.viewPk,
    new Uint8Array(32).fill(0xd2),
    8_888_888n,
    WSOL_MINT_BYTES,
  );
  const aliceCm = computeNoteCommitment(deriveStealthOwner(alice.spendPk, tweak), wsolAsset, 8_888_888n, blinding);
  // Lane 2, leaf 300 -> sealed SubtreePage (2, 1, slot 44), MemoPage (2, 3, slot 12) under 96 notes/page
  const aliceLeafIdx = 300n;
  const aliceSubSeq = 1n;
  const aliceSubSlot = Number(aliceLeafIdx % BigInt(SUBTREE_LEAVES)); // 44
  const aliceMemoSeq = aliceLeafIdx / BigInt(MEMO_NOTES_PER_PAGE); // 3n
  const aliceMemoSlot = Number(aliceLeafIdx % BigInt(MEMO_NOTES_PER_PAGE)); // 12

  const hitSubLeaves = [...dummyLeafFrs];
  hitSubLeaves[aliceSubSlot] = aliceCm;
  const hitSubRoot = computeSubtree256Root(hitSubLeaves, SUBTREE_LEAVES);

  const hitSubRaw = makeSubtreePage(2, aliceSubSeq, hitSubLeaves);
  const hitMemoRaw = makeMemoPageWithMeta(2, aliceMemoSeq, MEMO_NOTES_PER_PAGE);
  writeMemoSlot(hitMemoRaw, aliceMemoSlot, memo);

  const probe = new CompactWalletStore(0, 0n);
  probe.recordVerifiedMemo({
    fvk,
    laneId: 2,
    leafIdx: aliceLeafIdx,
    decrypted: {
      amount: 8_888_888n,
      mint: WSOL_MINT_BYTES,
      tweak,
      blinding,
      memoVersion: MEMO_VERSION_V1,
      memoFlags: 0,
      paymentId: new Uint8Array(MEMO_PAYMENT_ID_LEN),
      isDynamic: false,
    },
    cmBe: frToBeBytes(aliceCm),
  });
  const aliceNfPrefix = probe.notes[0].nullifier.subarray(0, NF_PREFIX_LEN);

  const buildLargePoolFixture = (sealedPerLane) => {
    const activeLanes = 4;
    const leavesPerLane = sealedPerLane * SUBTREE_LEAVES + 4;
    const memosPerLane = Math.ceil(leavesPerLane / MEMO_NOTES_PER_PAGE);
    const nfPagesLane0 = 3;
    const nfTotalLane0 = BigInt((nfPagesLane0 - 1) * NF_PER_PAGE + 5);

    const accounts = new Map([[derivePoolPdaSync(0).address, makePoolState(activeLanes)]]);
    const sealedSubAddrs = new Set();
    const allSubAddrs = new Set();
    const allMemoAddrs = new Set();
    const allNfAddrs = new Set();
    const laneRoots = new Array(NUM_LANES).fill(ZERO_HASHES_4ARY[18]);
    const laneCounts = new Array(NUM_LANES).fill(0n);

    const strangerPrefixes = Array.from({ length: NF_PER_PAGE }, (_, i) => {
      const p = new Uint8Array(NF_PREFIX_LEN);
      p[0] = 0xdd;
      p[1] = i & 0xff;
      return p;
    });
    const nf0Prefixes = [...strangerPrefixes];
    nf0Prefixes[0] = aliceNfPrefix;

    for (let p = 0; p < nfPagesLane0; p++) {
      const addr = deriveNfPagePdaSync(0, 0, BigInt(p)).address;
      allNfAddrs.add(addr);
      accounts.set(
        addr,
        p === 0
          ? makeNfPage(0, 0n, nf0Prefixes)
          : makeNfPage(0, BigInt(p), p === nfPagesLane0 - 1 ? strangerPrefixes.slice(0, 5) : strangerPrefixes),
      );
    }

    for (let l = 0; l < activeLanes; l++) {
      laneCounts[l] = BigInt(leavesPerLane);
      const roots = Array.from({ length: sealedPerLane }, (_, s) =>
        l === 2 && BigInt(s) === aliceSubSeq ? hitSubRoot : dummySubRoot,
      );
      laneRoots[l] = computeLaneRootFromSubroots(roots, dummyFrontierFrs);
      accounts.set(
        deriveLanePdaSync(0, l).address,
        makeLaneState(l, BigInt(leavesPerLane), l === 0 ? nfTotalLane0 : 0n, laneRoots[l]),
      );
      accounts.set(deriveSubrootPdaSync(0, l, 0n).address, makeSubrootPage(l, 0n, roots));

      for (let s = 0; s < sealedPerLane; s++) {
        const addr = deriveSubtreePdaSync(0, l, BigInt(s)).address;
        sealedSubAddrs.add(addr);
        allSubAddrs.add(addr);
        const isHit = l === 2 && BigInt(s) === aliceSubSeq;
        accounts.set(addr, isHit ? hitSubRaw : makeSubtreePage(l, BigInt(s), dummyLeafFrs));
      }
      const fAddr = deriveSubtreePdaSync(0, l, BigInt(sealedPerLane)).address;
      allSubAddrs.add(fAddr);
      accounts.set(fAddr, makeSubtreePage(l, BigInt(sealedPerLane), dummyFrontierFrs));

      for (let m = 0; m < memosPerLane; m++) {
        const addr = deriveMemoPdaSync(0, l, BigInt(m)).address;
        allMemoAddrs.add(addr);
        const cnt = Math.min(MEMO_NOTES_PER_PAGE, leavesPerLane - m * MEMO_NOTES_PER_PAGE);
        if (l === 2 && BigInt(m) === aliceMemoSeq) {
          accounts.set(addr, hitMemoRaw);
        } else {
          accounts.set(addr, makeMemoPageWithMeta(l, BigInt(m), cnt));
        }
      }
    }

    const { superRoot, raw: rootsRaw } = makeSyntheticRootHistory({ laneRoots, laneCounts });
    accounts.set(deriveRootsPdaSync(0).address, rootsRaw);

    return {
      accounts,
      sealedSubAddrs,
      allSubAddrs,
      allMemoAddrs,
      allNfAddrs,
      nfTotalLane0,
      superRoot,
      hitSubAddr: deriveSubtreePdaSync(0, 2, aliceSubSeq).address,
      hitMemoAddr: deriveMemoPdaSync(0, 2, aliceMemoSeq).address,
    };
  };

  // Fixture A: 5 sealed subtrees/lane -> 20 total sealed subtrees (> 16), 56 total MemoPages (> 25)
  const fix20 = buildLargePoolFixture(5);
  assert.equal(fix20.sealedSubAddrs.size, 20);
  assert.equal(fix20.allMemoAddrs.size, 56);

  const makeSliceFetcher = (accounts, log) => async (addrs, opts) => {
    log.push({ addrs: [...addrs], dataSlice: opts?.dataSlice ?? null });
    return addrs.map((a) => {
      const full = accounts.get(a) ?? null;
      if (!full || !opts?.dataSlice) return full;
      return full.slice(opts.dataSlice.offset, opts.dataSlice.offset + opts.dataSlice.length);
    });
  };

  // A1: Repeated strict large catch-ups of the SAME wallet (Alice) fetch the EXACT SAME 16 sealed
  // SubtreePages in the EXACT SAME deterministic order (zero multi-sync intersection attack!)
  const strictRun1Log = [];
  const strictStore1 = new CompactWalletStore(0, 0n);
  const res1 = await syncCompactStoreWithRpc({
    store: strictStore1,
    fvk,
    fetchBatch: makeSliceFetcher(fix20.accounts, strictRun1Log),
  });
  assert.equal(res1.discoveredNotes, 1);
  assert.equal(strictStore1.notes[0].spent, true);
  assert.ok(strictStore1.notes[0].frozenIntraSiblings);

  const strictRun2Log = [];
  const strictStore2 = new CompactWalletStore(0, 0n);
  await syncCompactStoreWithRpc({
    store: strictStore2,
    fvk,
    fetchBatch: makeSliceFetcher(fix20.accounts, strictRun2Log),
  });

  const sealedRun1 = strictRun1Log.flatMap((e) => e.addrs).filter((a) => fix20.sealedSubAddrs.has(a));
  const sealedRun2 = strictRun2Log.flatMap((e) => e.addrs).filter((a) => fix20.sealedSubAddrs.has(a));
  assert.equal(sealedRun1.length, 16);
  assert.equal(sealedRun1.includes(fix20.hitSubAddr), true);
  assert.deepEqual(
    sealedRun1,
    sealedRun2,
    'deterministic wallet-keyed decoys must yield identical 16-page set & order across repeated syncs',
  );

  // A2: 0-hit wallet (Bob) on the SAME large catch-up ALSO fetches exactly 16 sealed SubtreePages
  // (uniform batch count independent of hit count) with a distinct wallet-keyed decoy set!
  const bobStrictLog = [];
  const bobStore = new CompactWalletStore(0, 0n);
  const bobRes = await syncCompactStoreWithRpc({
    store: bobStore,
    fvk: bobFvk,
    fetchBatch: makeSliceFetcher(fix20.accounts, bobStrictLog),
  });
  assert.equal(bobRes.discoveredNotes, 0);
  const bobSealed = bobStrictLog.flatMap((e) => e.addrs).filter((a) => fix20.sealedSubAddrs.has(a));
  assert.equal(
    bobSealed.length,
    16,
    '0-hit wallet on large strict catch-up must fetch same uniform 16-page sealed batch as 1-hit wallet',
  );
  assert.notDeepEqual(bobSealed, sealedRun1, 'distinct wallets must derive distinct deterministic decoy sets');

  // A3: Decoy-padded reconstructWitness() fetches ALL active lanes' SubtreeRootPages, ALL active
  // lanes' unsealed frontier SubtreePages (zero laneId leak), AND exactly 16 HRW sealed SubtreePages!
  const rwStrictLog = [];
  const rwStrict = await reconstructWitness({
    fetchBatch: makeSliceFetcher(fix20.accounts, rwStrictLog),
    poolId: 0,
    laneId: 2,
    leafIdx: aliceLeafIdx,
    nk: alice.nkBytes,
  });
  assert.equal(rwStrict.superRoot, fix20.superRoot);
  assert.equal(rwStrict.rootRingKind, ROOT_RING_EPOCH);
  assert.equal(rwStrict.rootRingIdx, 0);
  assert.equal(computeMerkleRoot4Ary(rwStrict.path, aliceCm), fix20.superRoot);
  const rwFetchedAll = new Set(rwStrictLog.flatMap((e) => e.addrs));
  const rwFetchedSealed = new Set([...rwFetchedAll].filter((a) => fix20.sealedSubAddrs.has(a)));
  assert.equal(rwFetchedSealed.has(fix20.hitSubAddr), true);
  assert.equal(
    rwFetchedSealed.size,
    16,
    'reconstructWitness() in strict mode must fetch exactly min(16, totalSealed) = 16 sealed SubtreePages',
  );
  for (let l = 0; l < 4; l++) {
    assert.equal(
      rwFetchedAll.has(deriveSubtreePdaSync(0, l, 5n).address),
      true,
      `strict reconstructWitness must uniformly fetch active lane ${l}'s unsealed frontier`,
    );
    assert.equal(
      rwFetchedAll.has(deriveSubrootPdaSync(0, l, 0n).address),
      true,
      `strict reconstructWitness must uniformly fetch active lane ${l}'s SubtreeRootPage`,
    );
  }

  // Repeat reconstructWitness with same nk fetches the exact same SubtreePage set (intersection-resistant)
  const rwStrictLog2 = [];
  await reconstructWitness({
    fetchBatch: makeSliceFetcher(fix20.accounts, rwStrictLog2),
    poolId: 0,
    laneId: 2,
    leafIdx: aliceLeafIdx,
    nk: alice.nkBytes,
  });
  const rwFetchedSubs2 = new Set(rwStrictLog2.flatMap((e) => e.addrs).filter((a) => fix20.allSubAddrs.has(a)));
  const rwFetchedSubs = new Set([...rwFetchedAll].filter((a) => fix20.allSubAddrs.has(a)));
  assert.deepEqual([...rwFetchedSubs].sort(), [...rwFetchedSubs2].sort());

  // Spending a DIFFERENT note in the SAME epoch uses witness-scoped decoys (no symmetric-difference intersection!)
  const rwOtherLog = [];
  await reconstructWitness({
    fetchBatch: makeSliceFetcher(fix20.accounts, rwOtherLog),
    poolId: 0,
    laneId: 0,
    leafIdx: 3n * BigInt(SUBTREE_LEAVES) + 10n,
    nk: alice.nkBytes,
  });
  const rwOtherSealed = new Set(rwOtherLog.flatMap((e) => e.addrs).filter((a) => fix20.sealedSubAddrs.has(a)));
  assert.equal(rwOtherSealed.size, 16);
  const symDiff = new Set([
    ...[...rwFetchedSealed].filter((x) => !rwOtherSealed.has(x)),
    ...[...rwOtherSealed].filter((x) => !rwFetchedSealed.has(x)),
  ]);
  assert.ok(symDiff.size > 4, `witness-scoped HRW decoys must diverge across distinct spends (symDiff=${symDiff.size})`);

  // A3b: Pass 1D dropped-SubtreePage watermark rollback oracle closed (hit drop vs decoy drop):
  // Dropping EITHER the hit page OR a decoy page withholds nextMemoLeaf & nextNfIndex across ALL
  // lanes identically, and produces 100% IDENTICAL Sync #2 RPC batches!
  const decoyToDrop = sealedRun1.find((a) => a !== fix20.hitSubAddr);
  assert.ok(decoyToDrop);
  const makeDropFetcher = (dropAddr, log) => async (addrs, opts) => {
    log.push({ addrs: [...addrs], dataSlice: opts?.dataSlice ?? null });
    return addrs.map((a) => {
      if (a === dropAddr) return null;
      const full = fix20.accounts.get(a) ?? null;
      if (!full || !opts?.dataSlice) return full;
      return full.slice(opts.dataSlice.offset, opts.dataSlice.offset + opts.dataSlice.length);
    });
  };
  const hitDropStore = new CompactWalletStore(0, 0n);
  const hitDropRes = await syncCompactStoreWithRpc({
    store: hitDropStore,
    fvk,
    fetchBatch: makeDropFetcher(fix20.hitSubAddr, []),
  });
  const decoyDropStore = new CompactWalletStore(0, 0n);
  const decoyDropRes = await syncCompactStoreWithRpc({
    store: decoyDropStore,
    fvk,
    fetchBatch: makeDropFetcher(decoyToDrop, []),
  });
  assert.equal(hitDropRes.discoveredNotes, 0, 'R1-C3: Pass 1D hit drop must return discoveredNotes === 0');
  assert.equal(decoyDropRes.discoveredNotes, 0, 'R1-C3: Pass 1D decoy drop must return discoveredNotes === 0');
  assert.equal(hitDropStore.notes.length, 0, 'R1-C3: Pass 1D hit drop must leave store.notes untouched');
  assert.equal(decoyDropStore.notes.length, 0, 'R1-C3: Pass 1D decoy drop must leave store.notes untouched');
  for (let l = 0; l < 4; l++) {
    assert.equal(hitDropStore.lanes[l].nextMemoLeaf, 0n);
    assert.equal(decoyDropStore.lanes[l].nextMemoLeaf, 0n);
    assert.equal(hitDropStore.lanes[l].nextNfIndex, 0n);
    assert.equal(decoyDropStore.lanes[l].nextNfIndex, 0n);
  }
  const hitRetryLog = [];
  await syncCompactStoreWithRpc({ store: hitDropStore, fvk, fetchBatch: makeSliceFetcher(fix20.accounts, hitRetryLog) });
  const decoyRetryLog = [];
  await syncCompactStoreWithRpc({ store: decoyDropStore, fvk, fetchBatch: makeSliceFetcher(fix20.accounts, decoyRetryLog) });
  assert.deepEqual(
    hitRetryLog,
    decoyRetryLog,
    'Sync #2 RPC traffic MUST be 100% identical after Pass 1D hit drop vs decoy drop',
  );
  assert.equal(hitDropStore.notes[0].spent, true);
  assert.equal(decoyDropStore.notes[0].spent, true);

  // A3c: Dead-code fix regression — incremental sync (<= 25 memos & <= 25 subtrees) with an older
  // unfrozen note in a sealed subtree MUST decoy-pad to 16 sealed SubtreePages (never 1-page pinpoint!)
  const incStore = new CompactWalletStore(0, 0n);
  for (let l = 0; l < 4; l++) {
    incStore.lanes[l].nextMemoLeaf = BigInt(5 * SUBTREE_LEAVES + 4);
    incStore.lanes[l].finalizedSubroots = Array.from({ length: 5 }, (_, s) =>
      frToBeBytes(l === 2 && BigInt(s) === aliceSubSeq ? hitSubRoot : dummySubRoot),
    );
  }
  incStore.recordVerifiedMemo({
    fvk,
    laneId: 2,
    leafIdx: aliceLeafIdx, // older sealed SubtreePage (2, 1), NOT frozen yet!
    decrypted: {
      amount: 8_888_888n,
      mint: WSOL_MINT_BYTES,
      tweak,
      blinding,
      memoVersion: MEMO_VERSION_V1,
      memoFlags: 0,
      paymentId: new Uint8Array(MEMO_PAYMENT_ID_LEN),
      isDynamic: false,
    },
    cmBe: frToBeBytes(aliceCm),
  });
  assert.equal(incStore.notes[0].frozenIntraSiblings, null);
  const incUnfrozenLog = [];
  await syncCompactStoreWithRpc({
    store: incStore,
    fvk,
    fetchBatch: makeSliceFetcher(fix20.accounts, incUnfrozenLog),
  });
  const incSealedFetched = new Set(
    incUnfrozenLog.flatMap((e) => e.addrs).filter((a) => fix20.sealedSubAddrs.has(a)),
  );
  assert.equal(incSealedFetched.has(fix20.hitSubAddr), true);
  assert.equal(
    incSealedFetched.size,
    16,
    'incremental sync freezing an older sealed note MUST decoy-pad to 16 sealed SubtreePages',
  );
  assert.ok(incStore.notes[0].frozenIntraSiblings);

  // A3d: Rendezvous (HRW) stability across +1 sealed subtree growth within epochBucket = 0
  const hrw32 = selectHrwSealedDecoys({
    decoyKey: new Uint8Array(32).fill(0x42),
    scope: new TextEncoder().encode('sync'),
    epochBucket: 0n,
    sealedByLane: [
      { laneId: 0, sealedCount: 8n },
      { laneId: 1, sealedCount: 8n },
      { laneId: 2, sealedCount: 8n },
      { laneId: 3, sealedCount: 8n },
    ],
    alreadySelected: new Set(),
    targetSealed: 16,
  });
  const hrw33 = selectHrwSealedDecoys({
    decoyKey: new Uint8Array(32).fill(0x42),
    scope: new TextEncoder().encode('sync'),
    epochBucket: 0n,
    sealedByLane: [
      { laneId: 0, sealedCount: 9n },
      { laneId: 1, sealedCount: 8n },
      { laneId: 2, sealedCount: 8n },
      { laneId: 3, sealedCount: 8n },
    ],
    alreadySelected: new Set(),
    targetSealed: 16,
  });
  const set32 = new Set(hrw32.map((d) => `${d.laneId}:${d.pageSeq}`));
  const overlap32_33 = hrw33.filter((d) => set32.has(`${d.laneId}:${d.pageSeq}`)).length;
  assert.ok(overlap32_33 >= 15, `HRW +1 growth must preserve >= 15/16 decoys, got ${overlap32_33}/16`);

  // Opt-in fast reconstructWitness fetches minimal SubtreePages (target + frontier = 2)
  const rwFastLog = [];
  const rwFast = await reconstructWitness({
    fetchBatch: makeSliceFetcher(fix20.accounts, rwFastLog),
    poolId: 0,
    laneId: 2,
    leafIdx: aliceLeafIdx,
    privacyMode: 'fast',
  });
  assert.equal(computeMerkleRoot4Ary(rwFast.path, aliceCm), fix20.superRoot);
  const rwFastSubs = new Set(rwFastLog.flatMap((e) => e.addrs).filter((a) => fix20.allSubAddrs.has(a)));
  assert.equal(rwFastSubs.size, 2);

  // A4: Opt-in `privacyMode: 'fast'` on > 25 MemoPages uses 3,328 B dataSlice & still runs full Pass 2!
  const fast20Log = [];
  const fast20Store = new CompactWalletStore(0, 0n);
  const resFast20 = await syncCompactStoreWithRpc({
    store: fast20Store,
    fvk,
    fetchBatch: makeSliceFetcher(fix20.accounts, fast20Log),
    privacyMode: 'fast',
  });
  assert.equal(resFast20.discoveredNotes, 1);
  assert.equal(fast20Store.notes[0].spent, true);
  const fastSliceCalls = fast20Log.filter(
    (e) => e.dataSlice?.offset === 0 && e.dataSlice?.length === MEMO_PAGE_SCAN_SLICE_LEN,
  );
  assert.ok(fastSliceCalls.length >= 1, 'fast mode on > 25 MemoPages must use dataSlice(0, 3328)');
  assert.equal(new Set(fastSliceCalls.flatMap((e) => e.addrs)).size, 56);
  const fastFullMemos = fast20Log
    .filter((e) => e.dataSlice === null)
    .flatMap((e) => e.addrs)
    .filter((a) => fix20.allMemoAddrs.has(a));
  assert.deepEqual(fastFullMemos, [fix20.hitMemoAddr]);
  assert.equal(new Set(fast20Log.flatMap((e) => e.addrs).filter((a) => fix20.allNfAddrs.has(a))).size, 3);
});

test('computePageRollovers exact boundaries (93..96, 254..256, 598..600, 76798..76800)', () => {
  // MemoPage boundary (96) with 3 outputs
  assert.deepEqual(
    computePageRollovers({ leafCount: 93, outputCount: 3, nfCount: 0, spentNullifiers: 2 }),
    { outSubSeq: 0, outRootSeq: 0, outMemoSeq: 0, nfPageSeq: 0 },
  );
  assert.deepEqual(
    computePageRollovers({ leafCount: 94, outputCount: 3, nfCount: 0, spentNullifiers: 2 }),
    { outSubSeq: 0, outRootSeq: 0, outMemoSeq: 0, nfPageSeq: 0, nextMemoSeq: 1 },
  );
  assert.deepEqual(
    computePageRollovers({ leafCount: 95, outputCount: 3, nfCount: 0, spentNullifiers: 2 }),
    { outSubSeq: 0, outRootSeq: 0, outMemoSeq: 0, nfPageSeq: 0, nextMemoSeq: 1 },
  );
  assert.deepEqual(
    computePageRollovers({ leafCount: 96, outputCount: 3, nfCount: 0, spentNullifiers: 2 }),
    { outSubSeq: 0, outRootSeq: 0, outMemoSeq: 1, nfPageSeq: 0 },
  );
  // MemoPage boundary (96) with 2 outputs
  assert.deepEqual(
    computePageRollovers({ leafCount: 94, outputCount: 2, nfCount: 0, spentNullifiers: 1 }),
    { outSubSeq: 0, outRootSeq: 0, outMemoSeq: 0, nfPageSeq: 0 },
  );
  assert.deepEqual(
    computePageRollovers({ leafCount: 95, outputCount: 2, nfCount: 0, spentNullifiers: 1 }),
    { outSubSeq: 0, outRootSeq: 0, outMemoSeq: 0, nfPageSeq: 0, nextMemoSeq: 1 },
  );

  // SubtreePage boundary (256)
  assert.deepEqual(
    computePageRollovers({ leafCount: 254n, outputCount: 2, nfCount: 0n, spentNullifiers: 1 }),
    { outSubSeq: 0, outRootSeq: 0, outMemoSeq: 2, nfPageSeq: 0 },
  );
  assert.deepEqual(
    computePageRollovers({ leafCount: 254n, outputCount: 3, nfCount: 0n, spentNullifiers: 2 }),
    { outSubSeq: 0, outRootSeq: 0, outMemoSeq: 2, nfPageSeq: 0, nextSubSeq: 1 },
  );
  assert.deepEqual(
    computePageRollovers({ leafCount: 255n, outputCount: 2, nfCount: 0n, spentNullifiers: 2 }),
    { outSubSeq: 0, outRootSeq: 0, outMemoSeq: 2, nfPageSeq: 0, nextSubSeq: 1 },
  );
  assert.deepEqual(
    computePageRollovers({ leafCount: 256n, outputCount: 3, nfCount: 0n, spentNullifiers: 2 }),
    { outSubSeq: 1, outRootSeq: 0, outMemoSeq: 2, nfPageSeq: 0 },
  );

  // NullifierPage boundary (600)
  assert.deepEqual(
    computePageRollovers({ leafCount: 0, outputCount: 0, nfCount: 598, spentNullifiers: 2 }),
    { outSubSeq: 0, outRootSeq: 0, outMemoSeq: 0, nfPageSeq: 0 },
  );
  assert.deepEqual(
    computePageRollovers({ leafCount: 0, outputCount: 0, nfCount: 599, spentNullifiers: 2 }),
    { outSubSeq: 0, outRootSeq: 0, outMemoSeq: 0, nfPageSeq: 0, nextNfSeq: 1 },
  );
  assert.deepEqual(
    computePageRollovers({ leafCount: 0, outputCount: 0, nfCount: 599, spentNullifiers: 1 }),
    { outSubSeq: 0, outRootSeq: 0, outMemoSeq: 0, nfPageSeq: 0 },
  );
  assert.deepEqual(
    computePageRollovers({ leafCount: 0, outputCount: 0, nfCount: 600, spentNullifiers: 2 }),
    { outSubSeq: 0, outRootSeq: 0, outMemoSeq: 0, nfPageSeq: 1 },
  );

  // SubtreeRootPage boundary (300 * 256 = 76,800; 76,799 / 96 = 799 rem 95 -> also rolls MemoPage 799 -> 800!)
  assert.deepEqual(
    computePageRollovers({ leafCount: 76_799n, outputCount: 2, nfCount: 0n, spentNullifiers: 1 }),
    {
      outSubSeq: 299,
      outRootSeq: 0,
      outMemoSeq: 799,
      nfPageSeq: 0,
      nextSubSeq: 300,
      nextRootSeq: 1,
      nextMemoSeq: 800,
    },
  );
  assert.deepEqual(
    computePageRollovers({ leafCount: 76_800n, outputCount: 2, nfCount: 0n, spentNullifiers: 1 }),
    { outSubSeq: 300, outRootSeq: 1, outMemoSeq: 800, nfPageSeq: 0 },
  );
});

test('pickRandomLaneId and pickRandomEscrowShard sample uniformly within valid bounds', () => {
  const seenLanes = new Set();
  for (let i = 0; i < 200; i++) {
    const l = pickRandomLaneId(4);
    assert.ok(Number.isInteger(l) && l >= 0 && l < 4);
    seenLanes.add(l);
  }
  assert.equal(seenLanes.size, 4);

  const seenShards = new Set();
  for (let i = 0; i < 400; i++) {
    const s = pickRandomEscrowShard();
    assert.ok(Number.isInteger(s) && s >= 0 && s < NUM_ESCROW_SHARDS);
    seenShards.add(s);
  }
  assert.equal(seenShards.size, NUM_ESCROW_SHARDS);

  assert.equal(pickRandomLaneId(1), 0);
  assert.equal(pickRandomEscrowShard(1), 0);
  assert.throws(() => pickRandomLaneId(0), RangeError);
  assert.throws(() => pickRandomLaneId(17), RangeError);
  assert.throws(() => pickRandomEscrowShard(0), RangeError);
  assert.throws(() => pickRandomEscrowShard(17), RangeError);
});

test('AudrenGatewayClient supports transfer privacy, zero-crank info, and multi-ix submitRelayedInstruction', async () => {
  const calls = [];
  const origFetch = globalThis.fetch;
  globalThis.fetch = async (url, init) => {
    calls.push({ url: String(url), init });
    if (String(url).endsWith('/health')) {
      return new Response(
        JSON.stringify({ ok: true, spec: 'audren-gateway/v1', cluster: 'devnet' }),
        { status: 200, headers: { 'content-type': 'application/json' } },
      );
    }
    if (String(url).includes('/v1/stats')) {
      return new Response(
        JSON.stringify({ error: 'Payment required', code: 'PAYMENT_REQUIRED' }),
        {
          status: 402,
          headers: {
            'content-type': 'application/json',
            'payment-required': 'x402-usdc-v1',
            'www-authenticate': 'Bearer realm="audren-gateway"',
          },
        },
      );
    }
    if (String(url).includes('/v1/info')) {
      return new Response(
        JSON.stringify({
          protocolVersion: 1,
          cluster: 'mainnet',
          relayerPubkey: SYSTEM_PROGRAM_ID,
          rootsPda: deriveRootsPdaSync(0).address,
          rootHistory: { rootsPda: deriveRootsPdaSync(0).address, slotCount: 12, epochCount: 3 },
          balanceSol: 5.0,
          rentSchedule: null,
        }),
        { status: 200, headers: { 'content-type': 'application/json' } },
      );
    }
    if (String(url).includes('/v1/relay/submit')) {
      return new Response(
        JSON.stringify({ signature: 'batchSig999', cluster: 'mainnet', relayerPubkey: SYSTEM_PROGRAM_ID }),
        { status: 200, headers: { 'content-type': 'application/json' } },
      );
    }
    return new Response(
      JSON.stringify({
        ok: true,
        cluster: 'mainnet',
        op: 'transfer',
        billingMode: 'self_paying',
        feeSide: 'shielded_cm2',
        feeMint: WSOL_MINT,
        feeTokenProgram: CLASSIC_TOKEN_PROGRAM_ID,
        feeRecipient: null,
        feeShieldedAddress: 'aud1test',
        feeRecipientExists: true,
        needsFeeAtaSetup: false,
        relayerFee: '5000000',
        feeBps: 0,
        estimatedRelayCostLamports: '5000000',
        estimatedRelayCostUsd: 0.75,
        reason: 'ok',
      }),
      { status: 200, headers: { 'content-type': 'application/json' } },
    );
  };

  try {
    const client = new AudrenGatewayClient('https://gateway.example.test');
    assert.equal('requestCheckpoint' in client, false, 'Gateway v1 client has no checkpoint crank method');
    assert.equal('quoteSwap' in client, false, 'Gateway v1 client delegates swaps to AudrenSwapRouter');
    await client.getFeeQuote({
      cluster: 'mainnet',
      op: 'transfer',
      mint: WSOL_MINT,
      amount: '999999999',
      outputCount: 3,
      omitNf1: false,
    });
    const transferUrl = new URL(calls[0].url);
    assert.equal(transferUrl.pathname, '/v1/fee-quote');
    assert.equal(transferUrl.searchParams.get('op'), 'transfer');
    assert.equal(transferUrl.searchParams.has('action'), false);
    assert.equal(transferUrl.searchParams.has('amount'), false, 'transfer fee-quote must NEVER send amount');

    await client.getFeeQuote({
      op: 'withdraw',
      mint: WSOL_MINT,
      amount: '50000000',
      omitNf1: true,
      relayerPubkey: 'PinnedRelayer1111111111111111111111111111111',
    });
    const withdrawUrl = new URL(calls[1].url);
    assert.equal(withdrawUrl.searchParams.get('amount'), '50000000');
    assert.equal(withdrawUrl.searchParams.get('omitNf1'), 'true');
    assert.equal(
      withdrawUrl.searchParams.get('relayerPubkey'),
      'PinnedRelayer1111111111111111111111111111111',
    );

    const info = await client.getInfo('mainnet');
    assert.equal(info.rootsPda, deriveRootsPdaSync(0).address);
    assert.equal(info.rootHistory?.slotCount, 12);

    // Zero-arg getInfo() omits ?cluster= so standalone devnet/mainnet Gateways never 400 CLUSTER_MISMATCH
    await client.getInfo();
    const zeroArgInfoUrl = new URL(calls[3].url);
    assert.equal(zeroArgInfoUrl.pathname, '/v1/info');
    assert.equal(zeroArgInfoUrl.search, '');

    // getHealth() calls /health
    const health = await client.getHealth();
    assert.equal(health.ok, true);
    assert.equal(health.spec, 'audren-gateway/v1');

    // AudrenGatewayError exposes lowercased response headers (payment-required, www-authenticate)
    await assert.rejects(
      () => client.getStats(),
      (err) =>
        err instanceof AudrenGatewayError &&
        err?.status === 402 &&
        err?.code === 'PAYMENT_REQUIRED' &&
        err?.headers?.['payment-required'] === 'x402-usdc-v1' &&
        err?.headers?.['www-authenticate'] === 'Bearer realm="audren-gateway"',
    );

    // Multi-ix batch submit (parallel 2 -> 1 private Transact merges in 1 Solana Tx v1)
    const batchRes = await client.submitRelayedInstruction({
      cluster: 'mainnet',
      instructions: [
        { instructionDataB64: 'AQID', accounts: [{ pubkey: SYSTEM_PROGRAM_ID, isSigner: false, isWritable: false }] },
        { instructionDataB64: 'BAUG', accounts: [{ pubkey: SYSTEM_PROGRAM_ID, isSigner: false, isWritable: false }] },
      ],
    });
    assert.equal(batchRes.signature, 'batchSig999');
    const submittedBody = JSON.parse(calls[calls.length - 1].init.body);
    assert.equal(submittedBody.instructions.length, 2);

    // Reject empty submit payload
    await assert.rejects(() => client.submitRelayedInstruction({ cluster: 'mainnet' }), /requires either/);
  } finally {
    globalThis.fetch = origFetch;
  }
});

test('R1-C1/C2/C4: strict reconstructWitness drop/truncation oracle, untrusted-RPC bounds, store validation, and HRW 63->64->65 stability', async () => {
  const alice = deriveKeysFromSeed(new Uint8Array(32).fill(0x5a));
  const fvk = exportFullViewingKey(alice);

  const dummyLeaves = Array.from({ length: SUBTREE_LEAVES }, (_, i) => BigInt(i + 5));
  const dummySubroot = computeSubtree256Root(dummyLeaves, SUBTREE_LEAVES);
  const dummyFrontier = dummyLeaves.slice(0, 4);

  // Build 4-lane fixture (5 sealed + 4 frontier per lane = 20 sealed total)
  const accounts = new Map();
  const sealedSubAddrs = new Set();
  const laneRoots = Array.from({ length: NUM_LANES }, () => ZERO_HASHES_4ARY[18]);
  const laneCounts = new Array(NUM_LANES).fill(0n);

  for (let l = 0; l < 4; l++) {
    const sealedCnt = 5;
    const leavesPerLane = sealedCnt * SUBTREE_LEAVES + 4;
    laneCounts[l] = BigInt(leavesPerLane);
    accounts.set(
      deriveSubrootPdaSync(0, l, 0n).address,
      makeSubrootPage(l, 0n, Array.from({ length: sealedCnt }, () => dummySubroot)),
    );
    const allLaneLeaves = [];
    for (let s = 0; s < sealedCnt; s++) {
      const addr = deriveSubtreePdaSync(0, l, BigInt(s)).address;
      sealedSubAddrs.add(addr);
      accounts.set(addr, makeSubtreePage(l, BigInt(s), dummyLeaves));
      allLaneLeaves.push(...dummyLeaves);
    }
    accounts.set(
      deriveSubtreePdaSync(0, l, BigInt(sealedCnt)).address,
      makeSubtreePage(l, BigInt(sealedCnt), dummyFrontier),
    );
    allLaneLeaves.push(...dummyFrontier);
    laneRoots[l] = computeLaneRootFromLeaves(allLaneLeaves);
  }
  const { superRoot, raw: rootsRaw } = makeSyntheticRootHistory({ laneRoots, laneCounts });
  const rootsAddr = deriveRootsPdaSync(0).address;
  accounts.set(rootsAddr, rootsRaw);

  const fetched = [];
  const baseFetch = async (addrs) => {
    fetched.push(...addrs);
    return addrs.map((a) => accounts.get(a) ?? null);
  };

  // R1-C1a: Missing nk in 'strict' mode MUST throw
  await assert.rejects(
    () =>
      reconstructWitness({
        fetchBatch: baseFetch,
        poolId: 0,
        laneId: 2,
        leafIdx: 300n,
      }),
    /\bnk\b/,
  );

  // Baseline succeeds with nk
  const okRes = await reconstructWitness({
    fetchBatch: baseFetch,
    poolId: 0,
    laneId: 2,
    leafIdx: 300n,
    nk: alice.nkBytes,
  });
  assert.equal(okRes.superRoot, superRoot);

  const targetSubAddr = deriveSubtreePdaSync(0, 2, 1n).address;
  const decoySubToDrop = fetched.find((a) => sealedSubAddrs.has(a) && a !== targetSubAddr);
  assert.ok(decoySubToDrop);

  // R1-C1b: Dropping a DECOY SubtreePage MUST throw uniformly in 'strict' mode
  await assert.rejects(
    () =>
      reconstructWitness({
        fetchBatch: async (addrs) => addrs.map((a) => (a === decoySubToDrop ? null : accounts.get(a) ?? null)),
        poolId: 0,
        laneId: 2,
        leafIdx: 300n,
        nk: alice.nkBytes,
      }),
    /SubtreePage missing/,
  );

  // R1-C1c: Dropping a non-target lane's SubtreeRootPage (lane 0 while spending lane 2) MUST throw
  const nonTargetSr = deriveSubrootPdaSync(0, 0, 0n).address;
  await assert.rejects(
    () =>
      reconstructWitness({
        fetchBatch: async (addrs) => addrs.map((a) => (a === nonTargetSr ? null : accounts.get(a) ?? null)),
        poolId: 0,
        laneId: 2,
        leafIdx: 300n,
        nk: alice.nkBytes,
      }),
    /SubtreeRootPage missing/,
  );

  // R1-C1d: Truncated decoy SubtreePage count (< 256) MUST throw
  const truncDecoy = accounts.get(decoySubToDrop).slice();
  new DataView(truncDecoy.buffer).setUint16(SB_OFF_COUNT, 255, true);
  await assert.rejects(
    () =>
      reconstructWitness({
        fetchBatch: async (addrs) =>
          addrs.map((a) => (a === decoySubToDrop ? truncDecoy : accounts.get(a) ?? null)),
        poolId: 0,
        laneId: 2,
        leafIdx: 300n,
        nk: alice.nkBytes,
      }),
    /SubtreePage truncated/,
  );

  // R1-C1e: Tampered GlobalRootHistory superRoot (matching ring entry but wrong Merkle rollup) MUST throw root mismatch
  const badRoots = rootsRaw.slice();
  const fakeSr = frToBeBytes(999_999n);
  badRoots.set(fakeSr, RT_OFF_STABLE_SUPER_ROOT);
  badRoots.set(fakeSr, RT_OFF_EPOCH_RING);
  await assert.rejects(
    () =>
      reconstructWitness({
        fetchBatch: async (addrs) => addrs.map((a) => (a === rootsAddr ? badRoots : accounts.get(a) ?? null)),
        poolId: 0,
        laneId: 2,
        leafIdx: 300n,
        nk: alice.nkBytes,
      }),
    /Merkle root mismatch/,
  );

  // --- R1-C2: Untrusted RPC account decoders & store validation ---
  assert.throws(() => decodePoolState(makePoolState(17)), /activeLanes/);
  assert.throws(() => decodeLaneHeader(makeLaneState(16, 0n, 0n)), /laneId/);
  assert.throws(() => decodeLaneHeader(makeLaneState(0, (1n << 36n) + 1n, 0n)), /nextLeaf/);

  const hugeRoots = rootsRaw.slice();
  new DataView(hugeRoots.buffer).setBigUint64(RT_OFF_LATEST_LANE_COUNTS, (1n << 36n) + 1n, true);
  assert.throws(() => decodeGlobalRootHistory(hugeRoots), /latestLaneCounts/);
  const hugeStableRoots = rootsRaw.slice();
  new DataView(hugeStableRoots.buffer).setBigUint64(RT_OFF_STABLE_LANE_COUNTS, (1n << 36n) + 1n, true);
  assert.throws(() => decodeGlobalRootHistory(hugeStableRoots), /stableLaneCounts/);

  const badSub = makeSubtreePage(0, 0n, []);
  new DataView(badSub.buffer).setUint16(SB_OFF_COUNT, SUBTREE_LEAVES + 1, true);
  assert.throws(() => decodeSubtreePage(badSub), /count/);

  const badSr = makeSubrootPage(0, 0n, []);
  new DataView(badSr.buffer).setUint16(SR_OFF_COUNT, 301, true);
  assert.throws(() => decodeSubtreeRootPage(badSr), /count/);

  const badMemo = makeMemoPage(MEMO_NOTES_PER_PAGE + 1);
  assert.throws(() => decodeMemoPage(badMemo), /count/);
  assert.throws(() => decodeMemoPageScanSlice(badMemo.slice(0, MEMO_PAGE_SCAN_SLICE_LEN)), /count/);

  const badNf = makeNfPage(0, 0n, []);
  new DataView(badNf.buffer).setUint16(NF_OFF_COUNT, NF_PER_PAGE + 1, true);
  assert.throws(() => decodeNullifierPage(badNf), /count/);

  // fetchPoolAndLanes rejects lane_hdr.laneId !== expected_l
  const poolPda = derivePoolPdaSync(0).address;
  const lane0Pda = deriveLanePdaSync(0, 0).address;
  const lane1Pda = deriveLanePdaSync(0, 1).address;
  await assert.rejects(
    () =>
      fetchPoolAndLanes(async (addrs) =>
        addrs.map((a) => {
          if (a === poolPda) return makePoolState(2);
          if (a === lane0Pda) return makeLaneState(0, 0n, 0n);
          if (a === lane1Pda) return makeLaneState(5, 0n, 0n);
          return null;
        }),
      ),
    /laneId mismatch/,
  );

  // CompactWalletStore.fromJSON strictly requires lanes.length === 16 & rejects absurd pageSeq jumps
  assert.throws(
    () => CompactWalletStore.fromJSON(JSON.stringify({ poolId: 0, birthdaySlot: '0', lanes: [], notes: [] })),
    /expected 16 lanes/,
  );
  const storeJump = new CompactWalletStore(0, 0n);
  const validSr1 = makeSubrootPage(0, 10_000n, [dummySubroot]);
  assert.throws(
    () => storeJump.ingestSubrootPages({ laneId: 0, subrootPages: [{ rootPageSeq: 10_000n, raw: validSr1 }] }),
    /jump exceeds limit/,
  );

  // --- R1-C4: Default epochBucket = 0n retains >= 14/16 HRW decoy overlap across 63 -> 64 -> 65 ---
  const runSyncSealed = async (counts) => {
    const acc = new Map();
    const allSealed = new Set();
    acc.set(derivePoolPdaSync(0).address, makePoolState(4));
    for (let l = 0; l < 4; l++) {
      const sc = counts[l];
      const totalLeaves = sc * SUBTREE_LEAVES;
      const roots = Array.from({ length: sc }, () => dummySubroot);
      acc.set(
        deriveLanePdaSync(0, l).address,
        makeLaneState(l, BigInt(totalLeaves), 0n, computeLaneRootFromSubroots(roots)),
      );
      acc.set(deriveSubrootPdaSync(0, l, 0n).address, makeSubrootPage(l, 0n, roots));
      for (let s = 0; s < sc; s++) {
        const addr = deriveSubtreePdaSync(0, l, BigInt(s)).address;
        allSealed.add(addr);
        acc.set(addr, makeSubtreePage(l, BigInt(s), dummyLeaves));
      }
      const memos = Math.ceil(totalLeaves / MEMO_NOTES_PER_PAGE);
      for (let m = 0; m < memos; m++) {
        const cnt = Math.min(MEMO_NOTES_PER_PAGE, totalLeaves - m * MEMO_NOTES_PER_PAGE);
        acc.set(deriveMemoPdaSync(0, l, BigInt(m)).address, makeMemoPageWithMeta(l, BigInt(m), cnt));
      }
    }
    const fetchedSealed = new Set();
    const st = new CompactWalletStore(0, 0n);
    await syncCompactStoreWithRpc({
      store: st,
      fvk,
      fetchBatch: async (addrs) => {
        for (const a of addrs) if (allSealed.has(a)) fetchedSealed.add(a);
        return addrs.map((a) => acc.get(a) ?? null);
      },
    });
    assert.equal(fetchedSealed.size, 16);
    return fetchedSealed;
  };
  const s63 = await runSyncSealed([16, 16, 16, 15]);
  const s64 = await runSyncSealed([16, 16, 16, 16]);
  const s65 = await runSyncSealed([17, 16, 16, 16]);
  const ov63_64 = [...s63].filter((x) => s64.has(x)).length;
  const ov64_65 = [...s64].filter((x) => s65.has(x)).length;
  const ov63_65 = [...s63].filter((x) => s65.has(x)).length;
  assert.ok(ov63_64 >= 15, `R1-C4: 63->64 overlap must be >= 15/16, got ${ov63_64}/16`);
  assert.ok(ov64_65 >= 15, `R1-C4: 64->65 overlap must be >= 15/16, got ${ov64_65}/16`);
  assert.ok(ov63_65 >= 14, `R1-C4: 63->65 overlap must be >= 14/16, got ${ov63_65}/16`);
});

test('R1-C5 & R1-R7: WASM prover rc=-6 rejection, TS integer/bounds parity, and Token-2022 unsafe self-pay checks', async () => {
  const seed = new Uint8Array(32).fill(0x21);
  const alice = deriveKeysFromSeed(seed);
  const u32Overflow = 0x1_0000_0000;
  const u64Overflow = 1n << 64n;

  // R1-C5.2: keys.ts u32 bounds
  assert.throws(() => deriveSubaccountKeys(seed, u32Overflow), RangeError);
  assert.throws(() => deriveSubaccountKeys(seed, -1), RangeError);
  assert.throws(() => deriveDefiSessionKeypair(seed, u32Overflow), RangeError);
  assert.throws(() => deriveDefiSessionKeypair(seed, -1), RangeError);

  // R1-C5.2: crypto.ts u64 bounds
  assert.throws(
    () => encryptNoteMemo(alice.viewPk, new Uint8Array(32).fill(1), -1n, WSOL_MINT_BYTES),
    RangeError,
  );
  assert.throws(
    () => encryptNoteMemo(alice.viewPk, new Uint8Array(32).fill(1), u64Overflow, WSOL_MINT_BYTES),
    RangeError,
  );

  // R1-C5.2: prover.ts encodeJoinsplitWitness u64 & Merkle position bounds
  const asset = deriveAssetId(WSOL_MINT_BYTES);
  const makeBadWitness = (overrides = {}) => ({
    superRoot: 0n,
    txAssetId: asset,
    publicAssetId: asset,
    publicAmountOut: 0n,
    relayerFeeAmount: 0n,
    ctxHash: 0n,
    omitNf1: true,
    inputs: [dummyInputWitness(alice.spendSk, asset, 1n), dummyInputWitness(alice.spendSk, asset, 2n)],
    outputs: [
      dummyOutputWitness(asset, 3n),
      dummyOutputWitness(asset, 4n),
      dummyOutputWitness(asset, 5n),
    ],
    ...overrides,
  });
  assert.throws(() => encodeJoinsplitWitness(makeBadWitness({ publicAmountOut: u64Overflow })), RangeError);
  assert.throws(() => encodeJoinsplitWitness(makeBadWitness({ relayerFeeAmount: -1n })), RangeError);
  const badIn = dummyInputWitness(alice.spendSk, asset, 1n);
  badIn.amount = u64Overflow;
  assert.throws(
    () => encodeJoinsplitWitness(makeBadWitness({ inputs: [badIn, dummyInputWitness(alice.spendSk, asset, 2n)] })),
    RangeError,
  );
  const badPosIn = dummyInputWitness(alice.spendSk, asset, 1n);
  badPosIn.merklePath.positions[0] = 4;
  assert.throws(
    () => encodeJoinsplitWitness(makeBadWitness({ inputs: [badPosIn, dummyInputWitness(alice.spendSk, asset, 2n)] })),
    RangeError,
  );

  // R1-C5.1: AudrenWasmProver rejects unsatisfied R1CS witness with exact rc=-6 error!
  const prover = await AudrenWasmProver.init();
  const unsatisfied = makeBadWitness({ publicAmountOut: 999_999n }); // 0 in != 999,999 out
  assert.throws(
    () => prover.proveJoinsplit(unsatisfied, new Uint8Array(32).fill(0x77)),
    /Groth16 witness failed off-chain R1CS verification \(rc=-6\)/,
  );

  // R1-C5.2: instructions.ts full Rust try_* parity bounds
  const z32 = new Uint8Array(32);
  const p192 = new Uint8Array(192);
  const head34 = new Uint8Array(34);
  const mask72 = new Uint8Array(72);

  assert.throws(
    () =>
      computeTransactCtxHash({
        poolId: 0,
        outLaneId: 0,
        outputMask: 0,
        assetMode: ASSET_MODE_PRIVATE,
        unwrapWsol: true,
        publicAssetId: z32,
        publicAmountOut: 0n,
        relayerFeeAmount: 0n,
        memosBytes: new Uint8Array(0),
      }),
    /unwrapWsol requires ASSET_MODE_PUBLIC/,
  );
  assert.throws(
    () =>
      computeTransactCtxHash({
        poolId: 0,
        outLaneId: 16,
        outputMask: 0,
        assetMode: ASSET_MODE_PRIVATE,
        unwrapWsol: false,
        publicAssetId: z32,
        publicAmountOut: 0n,
        relayerFeeAmount: 0n,
        memosBytes: new Uint8Array(0),
      }),
    RangeError,
  );
  assert.throws(
    () =>
      computeTransactCtxHash({
        poolId: 0,
        outLaneId: 0,
        outputMask: 8,
        assetMode: ASSET_MODE_PRIVATE,
        unwrapWsol: false,
        publicAssetId: z32,
        publicAmountOut: 0n,
        relayerFeeAmount: 0n,
        memosBytes: new Uint8Array(0),
      }),
    RangeError,
  );
  assert.throws(
    () =>
      buildTransactInstruction({
        payer: SYSTEM_PROGRAM_ID,
        poolId: 0,
        rootRingKind: ROOT_RING_EPOCH,
        rootRingIdx: 0,
        outLaneId: 0,
        outSubSeq: 0n,
        outRootSeq: 0n,
        outMemoSeq: 0n,
        outNfSeq: 0n,
        outputMask: 0,
        assetMode: ASSET_MODE_PRIVATE,
        unwrapWsol: true,
        proof192: p192,
        nf0: new Uint8Array(32).fill(1),
        nf1: z32,
        cm0: z32,
        cm1: z32,
        cm2: z32,
        publicAmountOut: 0n,
        relayerFeeAmount: 0n,
        memosBytes: new Uint8Array(0),
      }),
    /unwrapWsol requires ASSET_MODE_PUBLIC/,
  );
  // Strict rootRingKind / rootRingIdx validation in Transact & ExecViaEscrow
  for (const [badKind, badIdx] of [
    [2, 0],
    [-1, 0],
    [ROOT_RING_SLOT, SLOT_RING_LEN],
    [ROOT_RING_SLOT, -1],
    [ROOT_RING_EPOCH, EPOCH_RING_LEN],
    [ROOT_RING_EPOCH, -1],
  ]) {
    assert.throws(
      () =>
        buildTransactInstruction({
          payer: SYSTEM_PROGRAM_ID,
          poolId: 0,
          rootRingKind: badKind,
          rootRingIdx: badIdx,
          outLaneId: 0,
          outSubSeq: 0n,
          outRootSeq: 0n,
          outMemoSeq: 0n,
          outNfSeq: 0n,
          outputMask: 0,
          assetMode: ASSET_MODE_PRIVATE,
          proof192: p192,
          nf0: new Uint8Array(32).fill(1),
          nf1: z32,
          cm0: z32,
          cm1: z32,
          cm2: z32,
          publicAmountOut: 0n,
          relayerFeeAmount: 0n,
          memosBytes: new Uint8Array(0),
        }),
      RangeError,
    );
  }
  assert.throws(
    () =>
      computeExecCtxHash({
        poolId: 0,
        outLaneId: 0,
        escrowShard: 16,
        changeMask: 0,
        feeOnOutput: false,
        assetIn: z32,
        amountIn: 1n,
        relayerFeeAmount: 0n,
        assetOut: z32,
        minAmountOut: 1n,
        routerProg: SYSTEM_PROGRAM_ID,
        routerAccounts: [],
        outStealthOwner: z32,
        outBlinding: z32,
        dynMemoHead: head34,
        dynMemoMask: mask72,
        routerIxData: new Uint8Array(0),
        changeMemos: new Uint8Array(0),
      }),
    RangeError,
  );
  assert.throws(
    () =>
      computeExecCtxHash({
        poolId: 0,
        outLaneId: 0,
        escrowShard: 0,
        changeMask: 4,
        feeOnOutput: false,
        assetIn: z32,
        amountIn: 1n,
        relayerFeeAmount: 0n,
        assetOut: z32,
        minAmountOut: 1n,
        routerProg: SYSTEM_PROGRAM_ID,
        routerAccounts: [],
        outStealthOwner: z32,
        outBlinding: z32,
        dynMemoHead: head34,
        dynMemoMask: mask72,
        routerIxData: new Uint8Array(0),
        changeMemos: new Uint8Array(0),
      }),
    RangeError,
  );
  assert.throws(
    () =>
      computeExecCtxHash({
        poolId: 0,
        outLaneId: 0,
        escrowShard: 0,
        changeMask: 0,
        feeOnOutput: false,
        assetIn: z32,
        amountIn: 1n,
        relayerFeeAmount: 0n,
        assetOut: z32,
        minAmountOut: 1n,
        routerProg: SYSTEM_PROGRAM_ID,
        routerAccounts: [],
        outStealthOwner: z32,
        outBlinding: z32,
        dynMemoHead: head34,
        dynMemoMask: mask72,
        routerIxData: new Uint8Array(65_536),
        changeMemos: new Uint8Array(0),
      }),
    RangeError,
  );
  assert.throws(
    () =>
      buildInitPoolInstruction({
        payer: SYSTEM_PROGRAM_ID,
        poolId: u32Overflow,
        rootEpochInterval: 32n,
        noteRentFee: 0n,
        nfRentFee: 0n,
      }),
    RangeError,
  );
  assert.throws(
    () =>
      buildInitPoolInstruction({
        payer: SYSTEM_PROGRAM_ID,
        poolId: 0,
        rootEpochInterval: 0n,
        noteRentFee: 0n,
        nfRentFee: 0n,
      }),
    RangeError,
  );
  assert.throws(
    () =>
      buildInitPoolInstruction({
        payer: SYSTEM_PROGRAM_ID,
        poolId: 0,
        rootEpochInterval: MAX_ROOT_EPOCH_INTERVAL + 1n,
        noteRentFee: 0n,
        nfRentFee: 0n,
      }),
    RangeError,
  );
  assert.throws(
    () =>
      buildInitRootHistoryInstruction({
        authority: SYSTEM_PROGRAM_ID,
        poolId: 0,
        rootEpochInterval: 0n,
        activeLanes: 4,
      }),
    RangeError,
  );
  assert.throws(
    () =>
      buildInitRootHistoryInstruction({
        authority: SYSTEM_PROGRAM_ID,
        poolId: 0,
        rootEpochInterval: 32n,
        activeLanes: 17,
      }),
    RangeError,
  );
  assert.throws(
    () =>
      buildOpenPageInstruction({
        payer: SYSTEM_PROGRAM_ID,
        pageKind: OPEN_PAGE_KIND_SUBTREE,
        poolId: 0,
        laneId: 16,
        pageSeq: 0n,
      }),
    RangeError,
  );
  assert.throws(
    () =>
      buildUpdatePoolInstruction({
        signer: SYSTEM_PROGRAM_ID,
        poolId: 0,
        action: {
          kind: 'params',
          noteRentFee: u64Overflow,
          nfRentFee: 0n,
        },
      }),
    RangeError,
  );
  assert.throws(
    () =>
      buildDepositInstruction({
        depositor: SYSTEM_PROGRAM_ID,
        poolId: 0,
        laneId: 0,
        subPageSeq: 0n,
        rootPageSeq: 0n,
        memoPageSeq: 0n,
        nativeSol: true,
        amount: u64Overflow,
        stealthOwner: 1n,
        blinding: 2n,
        memo: new Uint8Array(MEMO_ENTRY_WIRE_LEN),
      }),
    RangeError,
  );

  // R1-R7: inspectToken2022UnsafeSelfPay checks
  const makeT22Mint = (exts) => {
    let total = 166;
    for (const e of exts) total += 4 + e.data.byteLength;
    const buf = new Uint8Array(total);
    buf[165] = 1; // AccountType::Mint
    const dv = new DataView(buf.buffer);
    let pos = 166;
    for (const e of exts) {
      dv.setUint16(pos, e.type, true);
      dv.setUint16(pos + 2, e.data.byteLength, true);
      buf.set(e.data, pos + 4);
      pos += 4 + e.data.byteLength;
    }
    return buf;
  };
  // Mutable TransferHook.authority (bytes[0..32] non-zero, program_id zero) -> UNSAFE (true)
  const mutableHookAuth = new Uint8Array(64);
  mutableHookAuth[0] = 1;
  assert.equal(inspectToken2022UnsafeSelfPay(makeT22Mint([{ type: 14, data: mutableHookAuth }])), true);
  // Truncated TransferHook (< 64 bytes) -> UNSAFE (true)
  assert.equal(inspectToken2022UnsafeSelfPay(makeT22Mint([{ type: 14, data: new Uint8Array(32) }])), true);
  // ScaledUiAmount (TLV 25) -> UNSAFE (true)
  assert.equal(inspectToken2022UnsafeSelfPay(makeT22Mint([{ type: 25, data: new Uint8Array(56) }])), true);
  // Truncated TransferFeeConfig (TLV 1, < 108 bytes) -> UNSAFE (true)
  assert.equal(inspectToken2022UnsafeSelfPay(makeT22Mint([{ type: 1, data: new Uint8Array(80) }])), true);
});

test('R2-C1/C2/C3/C4: Pass 1D & strict reconstructWitness content/Fr verification, untrusted RPC caps, Pass 1A anti-zero-fill, and header validation', async () => {
  const alice = deriveKeysFromSeed(new Uint8Array(32).fill(0x61));
  const fvk = exportFullViewingKey(alice);
  const wsolAsset = deriveAssetId(WSOL_MINT_BYTES);

  const dummyLeaves = Array.from({ length: SUBTREE_LEAVES }, (_, i) => BigInt(i + 10));
  const dummySubroot = computeSubtree256Root(dummyLeaves, SUBTREE_LEAVES);
  const dummyFrontier = Array.from({ length: 4 }, (_, i) => BigInt(i + 900));

  const aliceLeafIdx = BigInt(SUBTREE_LEAVES) + 7n; // lane 2, SubtreePage (2, 1), slot 7
  const { tweak, blinding, memo } = encryptNoteMemo(
    alice.viewPk,
    new Uint8Array(32).fill(0x62),
    3_333_333n,
    WSOL_MINT_BYTES,
  );
  const aliceCm = computeNoteCommitment(deriveStealthOwner(alice.spendPk, tweak), wsolAsset, 3_333_333n, blinding);
  const hitLeaves = [...dummyLeaves];
  hitLeaves[7] = aliceCm;
  const hitSubroot = computeSubtree256Root(hitLeaves, SUBTREE_LEAVES);

  const sealedPerLane = 5;
  const leavesPerLane = sealedPerLane * SUBTREE_LEAVES + 4;
  const memosPerLane = Math.ceil(leavesPerLane / MEMO_NOTES_PER_PAGE);

  const accounts = new Map();
  const poolPda = derivePoolPdaSync(0).address;
  accounts.set(poolPda, makePoolState(4));

  const sealedAddrs = new Set();
  const nfAddrs = new Set();
  const laneRoots = Array.from({ length: NUM_LANES }, () => ZERO_HASHES_4ARY[18]);
  const laneCounts = new Array(NUM_LANES).fill(0n);

  for (let l = 0; l < 4; l++) {
    laneCounts[l] = BigInt(leavesPerLane);
    const roots = Array.from({ length: sealedPerLane }, (_, s) => (l === 2 && s === 1 ? hitSubroot : dummySubroot));
    laneRoots[l] = computeLaneRootFromSubroots(roots, dummyFrontier);
    accounts.set(
      deriveLanePdaSync(0, l).address,
      makeLaneState(l, BigInt(leavesPerLane), l === 0 ? 2n : 0n, laneRoots[l]),
    );
    accounts.set(deriveSubrootPdaSync(0, l, 0n).address, makeSubrootPage(l, 0n, roots));

    for (let s = 0; s < sealedPerLane; s++) {
      const addr = deriveSubtreePdaSync(0, l, BigInt(s)).address;
      sealedAddrs.add(addr);
      const ls = l === 2 && s === 1 ? hitLeaves : dummyLeaves;
      accounts.set(addr, makeSubtreePage(l, BigInt(s), ls));
    }
    accounts.set(deriveSubtreePdaSync(0, l, BigInt(sealedPerLane)).address, makeSubtreePage(l, BigInt(sealedPerLane), dummyFrontier));

    for (let m = 0; m < memosPerLane; m++) {
      const cnt = Math.min(MEMO_NOTES_PER_PAGE, leavesPerLane - m * MEMO_NOTES_PER_PAGE);
      const mraw = makeMemoPageWithMeta(l, BigInt(m), cnt);
      new DataView(mraw.buffer).setBigUint64(MM_OFF_CLOSED_SLOT, BigInt((m + 1) * 50), true);
      if (l === 2 && m === Math.floor(Number(aliceLeafIdx) / MEMO_NOTES_PER_PAGE)) {
        writeMemoSlot(mraw, Number(aliceLeafIdx) % MEMO_NOTES_PER_PAGE, memo);
      }
      accounts.set(deriveMemoPdaSync(0, l, BigInt(m)).address, mraw);
    }
  }

  const nf0Addr = deriveNfPagePdaSync(0, 0, 0n).address;
  nfAddrs.add(nf0Addr);
  accounts.set(nf0Addr, makeNfPage(0, 0n, [new Uint8Array(NF_PREFIX_LEN).fill(0x11), new Uint8Array(NF_PREFIX_LEN).fill(0x22)]));

  const buildRootsRaw = (lroots, lcounts) =>
    makeSyntheticRootHistory({ laneRoots: lroots, laneCounts: lcounts }).raw;
  const rootsAddr = deriveRootsPdaSync(0).address;
  accounts.set(rootsAddr, buildRootsRaw(laneRoots, laneCounts));

  // Baseline sync captures deterministic sealed SubtreePage set (16 pages)
  const baselineStore = new CompactWalletStore(0, 0n);
  const fetchedSealed = [];
  const baseRes = await syncCompactStoreWithRpc({
    store: baselineStore,
    fvk,
    fetchBatch: async (addrs, opts) => {
      for (const a of addrs) if (sealedAddrs.has(a)) fetchedSealed.push(a);
      return addrs.map((a) => {
        const full = accounts.get(a) ?? null;
        if (!full || !opts?.dataSlice) return full;
        return full.slice(opts.dataSlice.offset, opts.dataSlice.offset + opts.dataSlice.length);
      });
    },
  });
  assert.equal(baseRes.discoveredNotes, 1);
  assert.equal(fetchedSealed.length, 16);
  const hitSubAddr = deriveSubtreePdaSync(0, 2, 1n).address;
  const decoySubAddr = fetchedSealed.find((a) => a !== hitSubAddr);
  assert.ok(decoySubAddr);

  // === R2-C1: Pass 1D non-canonical Fr & 1-bit canonical tamper on decoy AND hit ===
  for (const [label, targetAddr, nonCanonical] of [
    ['decoy non-canonical Fr', decoySubAddr, true],
    ['hit non-canonical Fr', hitSubAddr, true],
    ['decoy 1-bit canonical tamper', decoySubAddr, false],
    ['hit 1-bit canonical tamper', hitSubAddr, false],
  ]) {
    const tampered = accounts.get(targetAddr).slice();
    if (nonCanonical) {
      tampered.fill(0xff, SB_OFF_LEAVES, SB_OFF_LEAVES + 32);
    } else {
      tampered[SB_OFF_LEAVES + 31] ^= 0x01;
    }
    const st = new CompactWalletStore(0, 0n);
    let pass2Called = false;
    await assert.rejects(
      () =>
        syncCompactStoreWithRpc({
          store: st,
          fvk,
          fetchBatch: async (addrs, opts) => {
            if (addrs.some((a) => nfAddrs.has(a))) pass2Called = true;
            return addrs.map((a) => {
              const full = a === targetAddr ? tampered : (accounts.get(a) ?? null);
              if (!full || !opts?.dataSlice) return full;
              return full.slice(opts.dataSlice.offset, opts.dataSlice.offset + opts.dataSlice.length);
            });
          },
        }),
      new RegExp('field element|root mismatch'),
      `R2-C1 (${label}) must throw`,
    );
    assert.equal(pass2Called, false, `R2-C1 (${label}): must reject in Pass 1D before Pass 2`);
    assert.equal(st.notes.length, 0, `R2-C1 (${label}): store.notes must remain untouched`);
    for (let l = 0; l < 4; l++) {
      assert.equal(st.lanes[l].nextMemoLeaf, 0n);
      assert.equal(st.lanes[l].finalizedSubroots.length, 0);
    }
  }

  // === R2-C2: Strict reconstructWitness content-tampering & non-canonical Fr ===
  const witFetchedSealed = [];
  await reconstructWitness({
    fetchBatch: async (addrs) => {
      for (const a of addrs) if (sealedAddrs.has(a)) witFetchedSealed.push(a);
      return addrs.map((a) => accounts.get(a) ?? null);
    },
    poolId: 0,
    laneId: 2,
    leafIdx: aliceLeafIdx,
    nk: alice.nkBytes,
  });
  const witDecoy = witFetchedSealed.find((a) => a !== hitSubAddr);
  const nonTargetSr = deriveSubrootPdaSync(0, 0, 0n).address;
  const nonTargetFrontier = deriveSubtreePdaSync(0, 0, BigInt(sealedPerLane)).address;

  const decoyNonCanon = accounts.get(witDecoy).slice();
  decoyNonCanon.fill(0xff, SB_OFF_LEAVES, SB_OFF_LEAVES + 32);
  const decoyBitflip = accounts.get(witDecoy).slice();
  decoyBitflip[SB_OFF_LEAVES + 31] ^= 0x01;
  const srNonCanon = accounts.get(nonTargetSr).slice();
  srNonCanon.fill(0xff, SR_OFF_ROOTS, SR_OFF_ROOTS + 32);
  const srBitflip = accounts.get(nonTargetSr).slice();
  srBitflip[SR_OFF_ROOTS + 31] ^= 0x01;
  const frontierBitflip = accounts.get(nonTargetFrontier).slice();
  frontierBitflip[SB_OFF_LEAVES + 31] ^= 0x01;
  const badEmptyLaneRoots = [...laneRoots];
  badEmptyLaneRoots[5] = poseidon4(1n, 2n, 3n, 4n);
  const rootsBadEmptyLane = buildRootsRaw(badEmptyLaneRoots, laneCounts);

  for (const [label, overrideAddr, overrideBytes] of [
    ['decoy SubtreePage non-canonical Fr', witDecoy, decoyNonCanon],
    ['decoy SubtreePage 1-bit canonical tamper', witDecoy, decoyBitflip],
    ['non-target SubtreeRootPage non-canonical Fr', nonTargetSr, srNonCanon],
    ['non-target SubtreeRootPage 1-bit canonical tamper', nonTargetSr, srBitflip],
    ['non-target frontier SubtreePage 1-bit tamper', nonTargetFrontier, frontierBitflip],
    ['empty lane roots.laneRoots[5] tamper', rootsAddr, rootsBadEmptyLane],
  ]) {
    await assert.rejects(
      () =>
        reconstructWitness({
          fetchBatch: async (addrs) => addrs.map((a) => (a === overrideAddr ? overrideBytes : (accounts.get(a) ?? null))),
          poolId: 0,
          laneId: 2,
          leafIdx: aliceLeafIdx,
          nk: alice.nkBytes,
        }),
      /.+/,
      `R2-C2 (${label}): strict reconstructWitness must reject`,
    );
  }

  // === R2-C3: Untrusted RPC nfCount = u64::MAX, nextLeaf = 1 << 36, HRW cap ===
  const lane0Pda = deriveLanePdaSync(0, 0).address;
  const U64_MAX = (1n << 64n) - 1n;

  const stNfZero = new CompactWalletStore(0, 0n);
  let nfZeroCalls = 0;
  await syncCompactStoreWithRpc({
    store: stNfZero,
    fvk,
    fetchBatch: async (addrs) => {
      nfZeroCalls++;
      return addrs.map((a) => {
        if (a === poolPda) return makePoolState(1);
        if (a === lane0Pda) return makeLaneState(0, 0n, U64_MAX);
        return null;
      });
    },
  });
  assert.ok(nfZeroCalls <= 4, `R2-C3: lazy NF streaming must halt immediately on missing pages (got ${nfZeroCalls})`);

  const stNfBday = new CompactWalletStore(0, 1000n);
  let bdayCalls = 0;
  let probeLo = 0n;
  const probeHi = (U64_MAX - 1n) / BigInt(NF_PER_PAGE) + 1n;
  await syncCompactStoreWithRpc({
    store: stNfBday,
    fvk,
    fetchBatch: async (addrs, opts) => {
      bdayCalls++;
      return addrs.map((a) => {
        if (a === poolPda) return makePoolState(1);
        if (a === lane0Pda) return makeLaneState(0, 0n, U64_MAX);
        if (opts?.dataSlice && probeLo < probeHi) {
          const mid = probeLo + (probeHi - probeLo) / 2n;
          probeLo = mid + 1n;
          const hdr = new Uint8Array(NF_PAGE_HEADER_LEN);
          hdr.set(enc.encode(NF_PAGE_MAGIC), NF_OFF_MAGIC);
          hdr[NF_OFF_LANE_ID] = 0;
          const dv = new DataView(hdr.buffer);
          dv.setUint16(NF_OFF_COUNT, NF_PER_PAGE, true);
          dv.setBigUint64(NF_OFF_PAGE_SEQ, mid, true);
          dv.setBigUint64(NF_OFF_CLOSED_SLOT, 500n, true);
          return hdr;
        }
        return null;
      });
    },
  });
  assert.equal(stNfBday.lanes[0].nextNfIndex, U64_MAX, 'R2-C3: Pass 2 birthdaySlot must clamp to U64_MAX');
  assert.ok(bdayCalls <= 70, `R2-C3: binary search + lazy stream must stay bounded (got ${bdayCalls})`);

  const stHugeLeaf = new CompactWalletStore(0, 0n);
  let hugeCalls = 0;
  await syncCompactStoreWithRpc({
    store: stHugeLeaf,
    fvk,
    fetchBatch: async (addrs) => {
      hugeCalls++;
      return addrs.map((a) => {
        if (a === poolPda) return makePoolState(1);
        if (a === lane0Pda) return makeLaneState(0, MAX_LEAVES_PER_LANE, 0n);
        return null;
      });
    },
  });
  assert.ok(hugeCalls <= 10, `R2-C3 + H-3: nextLeaf=1<<36 must lazily bound Pass 1D without OOM/spin or mature-pool HRW DoS (got ${hugeCalls})`);

  const stLargeLeaf = new CompactWalletStore(0, 0n);
  let largeCalls = 0;
  await syncCompactStoreWithRpc({
    store: stLargeLeaf,
    fvk,
    fetchBatch: async (addrs) => {
      largeCalls++;
      return addrs.map((a) => {
        if (a === poolPda) return makePoolState(1);
        if (a === lane0Pda) return makeLaneState(0, 10_000_000n, 0n);
        return null;
      });
    },
  });
  assert.ok(largeCalls <= 10, `R2-C3: lazy Pass 1A/1C on 10M leaves must halt on first missing batch (got ${largeCalls})`);

  const maxCounts = new Array(NUM_LANES).fill(0n);
  maxCounts[0] = MAX_LEAVES_PER_LANE;
  const maxLaneRoots = new Array(NUM_LANES).fill(ZERO_HASHES_4ARY[18]);
  maxLaneRoots[0] = laneRoots[0];
  const maxRootsRaw = buildRootsRaw(maxLaneRoots, maxCounts);
  for (const privacyMode of ['strict', 'fast']) {
    await assert.rejects(
      () =>
        reconstructWitness({
          fetchBatch: async (addrs) => addrs.map((a) => (a === rootsAddr ? maxRootsRaw : null)),
          poolId: 0,
          laneId: 0,
          leafIdx: 0n,
          privacyMode,
          nk: alice.nkBytes,
        }),
      /exceeds witness bound|exceeds safe bound|exceeds max/,
      `R2-C3: reconstructWitness (${privacyMode}) must reject MAX_LEAVES_PER_LANE before OOM/spin`,
    );
  }
  assert.throws(
    () =>
      selectHrwSealedDecoys({
        decoyKey: alice.viewSk,
        scope: enc.encode('sync'),
        epochBucket: 0n,
        sealedByLane: [{ laneId: 0, sealedCount: BigInt(MAX_HRW_SEALED_SUBTREES) + 1n }],
        alreadySelected: new Set(),
        targetSealed: 16,
      }),
    RangeError,
  );

  // === R2-C4: Pass 1A missing/lagged rp=0 never zero-fills; Pass 1A/1B zero-mutation on 1D miss; header checks ===
  const sr0Pda = deriveSubrootPdaSync(0, 0, 0n).address;
  const sr1Pda = deriveSubrootPdaSync(0, 0, 1n).address;
  const sr1_10 = makeSubrootPage(0, 1n, Array.from({ length: 10 }, () => dummySubroot));

  const stGap0 = new CompactWalletStore(0, 0n);
  await syncCompactStoreWithRpc({
    store: stGap0,
    fvk,
    fetchBatch: async (addrs) =>
      addrs.map((a) => {
        if (a === poolPda) return makePoolState(1);
        if (a === lane0Pda) return makeLaneState(0, 310n * BigInt(SUBTREE_LEAVES), 0n);
        if (a === sr1Pda) return sr1_10;
        return null;
      }),
  });
  assert.equal(stGap0.lanes[0].finalizedSubroots.length, 0, 'R2-C4: missing rp=0 must never zero-fill');

  const sr0_299 = makeSubrootPage(0, 0n, Array.from({ length: SUBROOTS_PER_PAGE - 1 }, () => dummySubroot));
  const stLag299 = new CompactWalletStore(0, 0n);
  stLag299.lanes[0].nextMemoLeaf = 310n * BigInt(SUBTREE_LEAVES);
  await syncCompactStoreWithRpc({
    store: stLag299,
    fvk,
    fetchBatch: async (addrs) =>
      addrs.map((a) => {
        if (a === poolPda) return makePoolState(1);
        if (a === lane0Pda) return makeLaneState(0, 310n * BigInt(SUBTREE_LEAVES), 0n);
        if (a === sr0Pda) return sr0_299;
        if (a === sr1Pda) return sr1_10;
        return null;
      }),
  });
  assert.equal(
    stLag299.lanes[0].finalizedSubroots.length,
    0,
    'R2-C4 + F1: lagged rp=0 (299/300) must neither zero-fill slot 299 nor commit unverified partial subroots',
  );

  // Pass 1A + 1B zero-mutation when a Pass 1D decoy SubtreePage is missing
  const st1dDrop = new CompactWalletStore(0, 200n);
  let droppedOne = false;
  await syncCompactStoreWithRpc({
    store: st1dDrop,
    fvk,
    fetchBatch: async (addrs, opts) =>
      addrs.map((a) => {
        if (!droppedOne && sealedAddrs.has(a)) {
          droppedOne = true;
          return null;
        }
        const full = accounts.get(a) ?? null;
        if (!full || !opts?.dataSlice) return full;
        return full.slice(opts.dataSlice.offset, opts.dataSlice.offset + opts.dataSlice.length);
      }),
  });
  assert.equal(droppedOne, true);
  for (let l = 0; l < 4; l++) {
    assert.equal(st1dDrop.lanes[l].finalizedSubroots.length, 0, 'R2-C4: Pass 1A must not mutate store on 1D miss');
    assert.equal(st1dDrop.lanes[l].nextMemoLeaf, 0n, 'R2-C4: Pass 1B must not mutate store on 1D miss');
  }

  // Header (poolId, laneId, pageSeq) mismatch rejected across Pass 1A, 1B, 1C, 1D, 2
  const badSr = accounts.get(sr0Pda).slice();
  new DataView(badSr.buffer).setUint32(SR_OFF_POOL_ID, 99, true);
  const badMemo0Addr = deriveMemoPdaSync(0, 0, 0n).address;
  const badMemo0 = accounts.get(badMemo0Addr).slice();
  new DataView(badMemo0.buffer).setUint32(MM_OFF_POOL_ID, 99, true);
  const badMemo7Addr = deriveMemoPdaSync(0, 0, 7n).address;
  const badMemo7 = accounts.get(badMemo7Addr).slice();
  new DataView(badMemo7.buffer).setUint32(MM_OFF_POOL_ID, 99, true);
  const badSub = accounts.get(decoySubAddr).slice();
  new DataView(badSub.buffer).setUint32(SB_OFF_POOL_ID, 99, true);
  const badNf = accounts.get(nf0Addr).slice();
  new DataView(badNf.buffer).setUint32(NF_OFF_POOL_ID, 99, true);

  for (const [label, bday, badAddr, badBytes] of [
    ['Pass 1A SubtreeRootPage poolId', 0n, sr0Pda, badSr],
    ['Pass 1C MemoPage poolId', 0n, badMemo0Addr, badMemo0],
    ['Pass 1B MemoPage birthday header poolId', 200n, badMemo7Addr, badMemo7],
    ['Pass 1D SubtreePage poolId', 0n, decoySubAddr, badSub],
    ['Pass 2 NullifierPage poolId', 0n, nf0Addr, badNf],
  ]) {
    const st = new CompactWalletStore(0, bday);
    await assert.rejects(
      () =>
        syncCompactStoreWithRpc({
          store: st,
          fvk,
          fetchBatch: async (addrs, opts) =>
            addrs.map((a) => {
              const full = a === badAddr ? badBytes : (accounts.get(a) ?? null);
              if (!full || !opts?.dataSlice) return full;
              return full.slice(opts.dataSlice.offset, opts.dataSlice.offset + opts.dataSlice.length);
            }),
        }),
      /header mismatch/,
      `R2-C4 (${label}) must reject`,
    );
  }

  // Store direct ingestion header checks
  const stHdr = new CompactWalletStore(7, 0n);
  assert.throws(
    () => stHdr.ingestSubrootPages({ laneId: 1, subrootPages: [{ rootPageSeq: 0n, raw: makeSubrootPage(1, 0n, [dummySubroot]) }] }),
    /header mismatch/,
  );
  assert.throws(
    () => stHdr.ingestNullifierPage({ laneId: 1, pageSeq: 0n, raw: makeNfPage(1, 0n, []) }),
    /header mismatch/,
  );
  assert.throws(
    () => stHdr.ingestLanePages({ fvk, laneId: 1, subtreePages: [{ pageSeq: 0n, raw: makeSubtreePage(1, 0n, [1n]) }] }),
    /header mismatch/,
  );
});

test('R2-C5/C6/C7/C8: CompactWalletStore.fromJSON strictness, PDA bounds, WASM input validation, Token-2022 parity, and AEAD key/nonce checks', async () => {
  const alice = deriveKeysFromSeed(new Uint8Array(32).fill(0x88));
  const fvk = exportFullViewingKey(alice);

  // === R2-C5: CompactWalletStore.fromJSON strict hex, decimal u64, booleans, & bounds ===
  const baseStore = new CompactWalletStore(0, 0n);
  const validBaseCm = frToBeBytes(
    computeNoteCommitment(
      deriveStealthOwner(alice.spendPk, 1n),
      deriveAssetId(WSOL_MINT_BYTES),
      1234n,
      2n,
    ),
  );
  baseStore.recordVerifiedMemo({
    fvk,
    laneId: 0,
    leafIdx: 5n,
    decrypted: {
      amount: 1234n,
      mint: WSOL_MINT_BYTES,
      tweak: 1n,
      blinding: 2n,
      memoVersion: MEMO_VERSION_V1,
      memoFlags: 0,
      paymentId: new Uint8Array(MEMO_PAYMENT_ID_LEN),
      isDynamic: false,
    },
    cmBe: validBaseCm,
  });
  const baseObj = JSON.parse(baseStore.toJSON());

  const cloneMut = (mutator) => {
    const obj = structuredClone(baseObj);
    mutator(obj);
    return JSON.stringify(obj);
  };

  // Non-hex, odd-length hex, wrong-length hex
  assert.throws(() => CompactWalletStore.fromJSON(cloneMut((o) => { o.notes[0].mint = 'ZZ'.repeat(32); })), /hex/);
  assert.throws(() => CompactWalletStore.fromJSON(cloneMut((o) => { o.notes[0].mint = 'abc'; })), /hex|length/);
  assert.throws(() => CompactWalletStore.fromJSON(cloneMut((o) => { o.notes[0].mint = '00'.repeat(31); })), /hex characters/);
  assert.throws(() => CompactWalletStore.fromJSON(cloneMut((o) => { o.notes[0].paymentId = '00'.repeat(13); })), /hex characters/);

  // Negative & > U64_MAX BigInt fields
  assert.throws(() => CompactWalletStore.fromJSON(cloneMut((o) => { o.notes[0].amount = '-100'; })), /unsigned decimal|u64/);
  assert.throws(() => CompactWalletStore.fromJSON(cloneMut((o) => { o.notes[0].amount = '18446744073709551616'; })), /unsigned decimal|u64/);
  assert.throws(() => CompactWalletStore.fromJSON(cloneMut((o) => { o.birthdaySlot = '-1'; })), /unsigned decimal|u64/);
  assert.throws(() => CompactWalletStore.fromJSON(cloneMut((o) => { o.lanes[0].nextMemoLeaf = '0x10'; })), /unsigned decimal|u64/);
  assert.throws(() => CompactWalletStore.fromJSON(cloneMut((o) => { o.lanes[0].nextMemoLeaf = (MAX_LEAVES_PER_LANE + 1n).toString(); })), /nextMemoLeaf|out of range/);
  assert.throws(() => CompactWalletStore.fromJSON(cloneMut((o) => { o.lanes[0].frontierSubSeq = ((MAX_LEAVES_PER_LANE / BigInt(SUBTREE_LEAVES)) + 1n).toString(); })), /frontierSubSeq/);

  // Invalid note poolId, laneId, booleans, paired frozen siblings/positions, p >= 4
  assert.throws(() => CompactWalletStore.fromJSON(cloneMut((o) => { o.notes[0].poolId = -1; })), /poolId/);
  assert.throws(() => CompactWalletStore.fromJSON(cloneMut((o) => { o.notes[0].laneId = 16; })), /laneId/);
  assert.throws(() => CompactWalletStore.fromJSON(cloneMut((o) => { o.notes[0].spent = 'false'; })), /spent/);
  assert.throws(() => CompactWalletStore.fromJSON(cloneMut((o) => { o.notes[0].isDynamic = 0; })), /isDynamic/);
  assert.throws(() => CompactWalletStore.fromJSON(cloneMut((o) => { o.notes[0].frozenIntraPositions = [0, 1, 2, 3]; })), /both be present or both null/);
  assert.throws(
    () =>
      CompactWalletStore.fromJSON(
        cloneMut((o) => {
          o.notes[0].frozenIntraSiblings = Array.from({ length: 4 }, () =>
            Array.from({ length: 3 }, () => '00'.repeat(32)),
          );
          o.notes[0].frozenIntraPositions = [4, 0, 0, 0];
        }),
      ),
    /frozenIntraPositions/,
  );

  // computeMerkleRoot4Ary rejects pos >= 4 instead of silently defaulting to branch 3
  assert.throws(
    () =>
      computeMerkleRoot4Ary(
        {
          siblings: Array.from({ length: 20 }, () => [0n, 0n, 0n]),
          positions: [4, ...new Array(19).fill(0)],
        },
        1n,
      ),
    RangeError,
  );

  // === R2-C6: pda.ts bounds & base58Decode cap + prover.ts poseidonHashWasm 32-byte assertion ===
  assert.throws(() => deriveLanePdaSync(0, -1), RangeError);
  assert.throws(() => deriveLanePdaSync(0, 16), RangeError);
  assert.throws(() => deriveLanePdaSync(0x1_0000_0000, 0), RangeError);
  assert.throws(() => deriveLaneRentVaultPdaSync(0, 256), RangeError);
  assert.throws(() => deriveSubtreePdaSync(0, 16, 0n), RangeError);
  assert.throws(() => deriveSubtreePdaSync(0, 0, -1n), RangeError);
  assert.throws(() => deriveSubtreePdaSync(0, 0, 1n << 64n), RangeError);
  assert.throws(() => deriveSubrootPdaSync(0, -1, 0n), RangeError);
  assert.throws(() => deriveMemoPdaSync(0, 16, 0n), RangeError);
  assert.throws(() => deriveNfPagePdaSync(0, 16, 0n), RangeError);
  assert.throws(() => deriveNfPagePdaSync(-1, 0, 0n), RangeError);
  assert.throws(() => base58Decode('1'.repeat(300)), RangeError);

  const prover = await AudrenWasmProver.init();
  assert.throws(() => prover.poseidonHashWasm([new Uint8Array(31)]), RangeError);
  assert.throws(() => prover.poseidonHashWasm([new Uint8Array(33)]), RangeError);
  assert.throws(() => prover.poseidonHashWasm([new Uint8Array(32), new Uint8Array(16)]), RangeError);

  // === R2-C7: token2022.ts inspectToken2022UnsafeSelfPay synced with apps/relay ===
  const makeT22Mint = (exts, extraTrailing = 0) => {
    let total = 166 + extraTrailing;
    for (const e of exts) total += 4 + e.data.byteLength;
    const buf = new Uint8Array(total);
    buf[165] = 1; // AccountType::Mint
    const dv = new DataView(buf.buffer);
    let pos = 166;
    for (const e of exts) {
      dv.setUint16(pos, e.type, true);
      dv.setUint16(pos + 2, e.data.byteLength, true);
      buf.set(e.data, pos + 4);
      pos += 4 + e.data.byteLength;
    }
    return buf;
  };
  // Bare 82-byte mint is safe; invalid lengths (81, 83, 165) are unsafe
  assert.equal(inspectToken2022UnsafeSelfPay(new Uint8Array(82)), false);
  assert.equal(inspectToken2022UnsafeSelfPay(new Uint8Array(81)), true);
  assert.equal(inspectToken2022UnsafeSelfPay(new Uint8Array(83)), true);
  assert.equal(inspectToken2022UnsafeSelfPay(new Uint8Array(165)), true);
  // Wrong AccountType byte at 165 -> unsafe
  const wrongAcctType = makeT22Mint([]);
  wrongAcctType[165] = 2;
  assert.equal(inspectToken2022UnsafeSelfPay(wrongAcctType), true);
  // Non-zero padding in [82..165] -> unsafe
  const dirtyPad = makeT22Mint([]);
  dirtyPad[100] = 1;
  assert.equal(inspectToken2022UnsafeSelfPay(dirtyPad), true);
  // Trailing 1..3 partial TLV header bytes -> unsafe
  assert.equal(inspectToken2022UnsafeSelfPay(makeT22Mint([], 1)), true);
  assert.equal(inspectToken2022UnsafeSelfPay(makeT22Mint([], 2)), true);
  assert.equal(inspectToken2022UnsafeSelfPay(makeT22Mint([], 3)), true);
  // Pausable (TLV 26) -> unsafe
  assert.equal(inspectToken2022UnsafeSelfPay(makeT22Mint([{ type: 26, data: new Uint8Array(33) }])), true);
  // DefaultAccountState (TLV 6): truncated or Frozen (2) -> unsafe; Initialized (1) -> safe
  assert.equal(inspectToken2022UnsafeSelfPay(makeT22Mint([{ type: 6, data: new Uint8Array(0) }])), true);
  assert.equal(inspectToken2022UnsafeSelfPay(makeT22Mint([{ type: 6, data: Uint8Array.of(2) }])), true);
  assert.equal(inspectToken2022UnsafeSelfPay(makeT22Mint([{ type: 6, data: Uint8Array.of(1) }])), false);
  // TransferFeeConfig (TLV 1): mutable authority ([0..32] non-zero) -> unsafe; zero auth + zero bps -> safe
  const mutableFeeCfg = new Uint8Array(108);
  mutableFeeCfg[0] = 1;
  assert.equal(inspectToken2022UnsafeSelfPay(makeT22Mint([{ type: 1, data: mutableFeeCfg }])), true);
  assert.equal(inspectToken2022UnsafeSelfPay(makeT22Mint([{ type: 1, data: new Uint8Array(108) }])), false);

  // === R2-C8: crypto.ts exact 32-byte key & 12-byte nonce checks ===
  const k32 = new Uint8Array(32).fill(1);
  const n12 = new Uint8Array(12).fill(2);
  const aad = new Uint8Array(4);
  const pt = new Uint8Array(8);
  assert.throws(() => chacha20Poly1305Encrypt(new Uint8Array(31), n12, pt, aad), RangeError);
  assert.throws(() => chacha20Poly1305Encrypt(new Uint8Array(33), n12, pt, aad), RangeError);
  assert.throws(() => chacha20Poly1305Encrypt(k32, new Uint8Array(11), pt, aad), RangeError);
  assert.throws(() => chacha20Poly1305Encrypt(k32, new Uint8Array(13), pt, aad), RangeError);
  const ct = chacha20Poly1305Encrypt(k32, n12, pt, aad);
  assert.throws(() => chacha20Poly1305Decrypt(new Uint8Array(31), n12, ct, aad), RangeError);
  assert.throws(() => chacha20Poly1305Decrypt(new Uint8Array(33), n12, ct, aad), RangeError);
  assert.throws(() => chacha20Poly1305Decrypt(k32, new Uint8Array(11), ct, aad), RangeError);
  assert.throws(() => chacha20Poly1305Decrypt(k32, new Uint8Array(13), ct, aad), RangeError);
  assert.deepEqual(chacha20Poly1305Decrypt(k32, n12, ct, aad), pt);
});

test('R3-C1/C2/C3: Pass 2 rollback on error, sealed SubtreePage subroot verification, and monotonic frontier/prevSealed guards', async () => {
  const alice = deriveKeysFromSeed(new Uint8Array(32).fill(0x73));
  const fvk = exportFullViewingKey(alice);
  const wsolAsset = deriveAssetId(WSOL_MINT_BYTES);

  const sliceFetch = (accounts) => async (addrs, opts) =>
    addrs.map((a) => {
      const full = accounts.get(a) ?? null;
      if (!full || !opts?.dataSlice) return full;
      return full.slice(opts.dataSlice.offset, opts.dataSlice.offset + opts.dataSlice.length);
    });

  // =========================================================================
  // R3-C1: Pass 1 incomplete (`!allLanesCaughtUp`) + Pass 2 fails mid-stream
  //        (both bad NF page AND thrown RPC network error) -> `nextNfIndex`
  //        strictly restored for BOTH `birthdaySlot = 0n` AND `birthdaySlot > 0n`!
  // =========================================================================
  {
    const { tweak, blinding, memo } = encryptNoteMemo(
      alice.viewPk,
      new Uint8Array(32).fill(0x74),
      5_555_555n,
      WSOL_MINT_BYTES,
    );
    const cm = computeNoteCommitment(deriveStealthOwner(alice.spendPk, tweak), wsolAsset, 5_555_555n, blinding);
    const sub0Addr = deriveSubtreePdaSync(0, 0, 0n).address;
    const sub0Raw = makeSubtreePage(0, 0n, [cm]);
    const memo0Raw = makeMemoPageWithMeta(0, 0n, 1);
    writeMemoSlot(memo0Raw, 0, memo);

    const probe = new CompactWalletStore(0, 0n);
    probe.ingestLanePages({
      fvk,
      laneId: 0,
      subtreePages: [{ pageSeq: 0n, raw: sub0Raw }],
      memoPages: [{ pageSeq: 0n, raw: memo0Raw }],
      nfPages: [],
    });
    const aliceNfPrefix = probe.notes[0].nullifier.subarray(0, NF_PREFIX_LEN);

    const strangerPrefixes = Array.from({ length: NF_PER_PAGE }, (_, i) => {
      const p = new Uint8Array(NF_PREFIX_LEN);
      p[0] = 0xee;
      p[1] = i & 0xff;
      p[2] = (i >> 8) & 0xff;
      return p;
    });
    const nf3Prefixes = [...strangerPrefixes];
    nf3Prefixes[10] = aliceNfPrefix;

    const nfPagesTotal = 5;
    const nfTotal = BigInt((nfPagesTotal - 1) * NF_PER_PAGE + 5);
    const accounts = new Map([
      [derivePoolPdaSync(0).address, makePoolState(1)],
      [deriveLanePdaSync(0, 0).address, makeLaneState(0, 1n, nfTotal, computeLaneRootFromLeaves([cm]))],
      [sub0Addr, sub0Raw],
      [deriveMemoPdaSync(0, 0, 0n).address, memo0Raw],
    ]);
    for (let p = 0; p < nfPagesTotal; p++) {
      const addr = deriveNfPagePdaSync(0, 0, BigInt(p)).address;
      const raw =
        p === 3
          ? makeNfPage(0, BigInt(p), nf3Prefixes)
          : makeNfPage(0, BigInt(p), p === nfPagesTotal - 1 ? strangerPrefixes.slice(0, 5) : strangerPrefixes);
      const closedSlot = p === 0 ? 100n : p === 1 ? 200n : p === 2 ? 300n : p === 3 ? 1200n : 0n;
      new DataView(raw.buffer).setBigUint64(NF_OFF_CLOSED_SLOT, closedSlot, true);
      accounts.set(addr, raw);
    }

    const nf1Addr = deriveNfPagePdaSync(0, 0, 1n).address;
    const badNf1 = accounts.get(nf1Addr).slice();
    new DataView(badNf1.buffer).setUint32(NF_OFF_POOL_ID, 77, true);

    // 1a. `birthdaySlot = 0n`, pre-sync `nextNfIndex = 5n`, bad NF page 1 -> rolled back to 5n
    const st0 = new CompactWalletStore(0, 0n);
    st0.lanes[0].nextNfIndex = 5n;
    await assert.rejects(
      () =>
        syncCompactStoreWithRpc({
          store: st0,
          fvk,
          fetchBatch: async (addrs, opts) =>
            addrs.map((a) => {
              if (a === sub0Addr) return null;
              const full = a === nf1Addr ? badNf1 : (accounts.get(a) ?? null);
              if (!full || !opts?.dataSlice) return full;
              return full.slice(opts.dataSlice.offset, opts.dataSlice.offset + opts.dataSlice.length);
            }),
        }),
      /header mismatch/,
    );
    assert.equal(st0.lanes[0].nextNfIndex, 5n, 'R3-C1 (bday=0 bad page): nextNfIndex must roll back to 5n');

    // 1b. `birthdaySlot = 1000n`, pre-sync `nextNfIndex = 0n`, bad NF page 4 -> rolled back to 0n
    const nf4Addr = deriveNfPagePdaSync(0, 0, 4n).address;
    const badNf4 = accounts.get(nf4Addr).slice();
    new DataView(badNf4.buffer).setUint32(NF_OFF_POOL_ID, 88, true);

    const stBday = new CompactWalletStore(0, 1000n);
    await assert.rejects(
      () =>
        syncCompactStoreWithRpc({
          store: stBday,
          fvk,
          fetchBatch: async (addrs, opts) =>
            addrs.map((a) => {
              if (a === sub0Addr) return null;
              const full = a === nf4Addr && !opts?.dataSlice ? badNf4 : (accounts.get(a) ?? null);
              if (!full || !opts?.dataSlice) return full;
              return full.slice(opts.dataSlice.offset, opts.dataSlice.offset + opts.dataSlice.length);
            }),
        }),
      /header mismatch/,
    );
    assert.equal(stBday.lanes[0].nextNfIndex, 0n, 'R3-C1 (bday>0 bad page): nextNfIndex must roll back to 0n');

    // 1c. `birthdaySlot = 1000n`, thrown network error mid-Pass 2 -> rolled back to 0n
    const stNet = new CompactWalletStore(0, 1000n);
    await assert.rejects(
      () =>
        syncCompactStoreWithRpc({
          store: stNet,
          fvk,
          fetchBatch: async (addrs, opts) => {
            if (!opts?.dataSlice && addrs.includes(nf4Addr)) {
              throw new Error('simulated RPC timeout during Pass 2');
            }
            return addrs.map((a) => {
              if (a === sub0Addr) return null;
              const full = accounts.get(a) ?? null;
              if (!full || !opts?.dataSlice) return full;
              return full.slice(opts.dataSlice.offset, opts.dataSlice.offset + opts.dataSlice.length);
            });
          },
        }),
      /simulated RPC timeout/,
    );
    assert.equal(stNet.lanes[0].nextNfIndex, 0n, 'R3-C1 (bday>0 network error): nextNfIndex must roll back to 0n');

    // Healthy retry recovers Alice's note AND marks it spent!
    const retryRes = await syncCompactStoreWithRpc({
      store: stBday,
      fvk,
      fetchBatch: sliceFetch(accounts),
    });
    assert.equal(retryRes.discoveredNotes, 1);
    assert.equal(stBday.notes[0].spent, true);
    assert.equal(stBday.lanes[0].nextNfIndex, nfTotal);
  }

  // =========================================================================
  // R3-C2: Sealed `SubtreePage` when `SubtreeRootPage` is missing/lagged
  //        (`count = 0`) -> uniform `anyPass1dSubtreeMissing = true`, zero store
  //        mutation, `frozenIntraSiblings` NOT poisoned (hit & decoy lanes),
  //        plus defense-in-depth commitment match check!
  // =========================================================================
  {
    const dummyLeaves = Array.from({ length: SUBTREE_LEAVES }, (_, i) => BigInt(i + 30));
    const dummySubroot = computeSubtree256Root(dummyLeaves, SUBTREE_LEAVES);
    const dummyFrontier = Array.from({ length: 4 }, (_, i) => BigInt(i + 500));

    const aliceLeafIdx = BigInt(SUBTREE_LEAVES) + 7n; // lane 2, subtree 1, slot 7
    const { tweak, blinding, memo } = encryptNoteMemo(
      alice.viewPk,
      new Uint8Array(32).fill(0x75),
      4_444_444n,
      WSOL_MINT_BYTES,
    );
    const aliceCm = computeNoteCommitment(deriveStealthOwner(alice.spendPk, tweak), wsolAsset, 4_444_444n, blinding);
    const hitLeaves = [...dummyLeaves];
    hitLeaves[7] = aliceCm;
    const hitSubroot = computeSubtree256Root(hitLeaves, SUBTREE_LEAVES);

    const sealedPerLane = 5;
    const leavesPerLane = sealedPerLane * SUBTREE_LEAVES + 4;
    const memosPerLane = Math.ceil(leavesPerLane / MEMO_NOTES_PER_PAGE);

    const accounts = new Map([[derivePoolPdaSync(0).address, makePoolState(4)]]);
    const sealedAddrs = new Set();
    for (let l = 0; l < 4; l++) {
      const roots = Array.from({ length: sealedPerLane }, (_, s) => (l === 2 && s === 1 ? hitSubroot : dummySubroot));
      const laneRoot = computeLaneRootFromSubroots(roots, dummyFrontier);
      accounts.set(
        deriveLanePdaSync(0, l).address,
        makeLaneState(l, BigInt(leavesPerLane), l === 0 ? 2n : 0n, laneRoot),
      );
      accounts.set(deriveSubrootPdaSync(0, l, 0n).address, makeSubrootPage(l, 0n, roots));
      for (let s = 0; s < sealedPerLane; s++) {
        const addr = deriveSubtreePdaSync(0, l, BigInt(s)).address;
        sealedAddrs.add(addr);
        accounts.set(addr, makeSubtreePage(l, BigInt(s), l === 2 && s === 1 ? hitLeaves : dummyLeaves));
      }
      accounts.set(deriveSubtreePdaSync(0, l, BigInt(sealedPerLane)).address, makeSubtreePage(l, BigInt(sealedPerLane), dummyFrontier));
      for (let m = 0; m < memosPerLane; m++) {
        const cnt = Math.min(MEMO_NOTES_PER_PAGE, leavesPerLane - m * MEMO_NOTES_PER_PAGE);
        const mraw = makeMemoPageWithMeta(l, BigInt(m), cnt);
        if (l === 2 && m === Math.floor(Number(aliceLeafIdx) / MEMO_NOTES_PER_PAGE)) {
          writeMemoSlot(mraw, Number(aliceLeafIdx) % MEMO_NOTES_PER_PAGE, memo);
        }
        accounts.set(deriveMemoPdaSync(0, l, BigInt(m)).address, mraw);
      }
    }
    const nf0Addr = deriveNfPagePdaSync(0, 0, 0n).address;
    accounts.set(nf0Addr, makeNfPage(0, 0n, [new Uint8Array(NF_PREFIX_LEN).fill(0x11), new Uint8Array(NF_PREFIX_LEN).fill(0x22)]));

    const probeStore = new CompactWalletStore(0, 0n);
    const probeSealed = new Set();
    await syncCompactStoreWithRpc({
      store: probeStore,
      fvk,
      fetchBatch: async (addrs, opts) => {
        for (const a of addrs) if (sealedAddrs.has(a)) probeSealed.add(a);
        return (await sliceFetch(accounts)(addrs, opts));
      },
    });
    const decoyLane = [0, 1, 3].find((l) =>
      Array.from({ length: sealedPerLane }, (_, s) => deriveSubtreePdaSync(0, l, BigInt(s)).address).some((a) =>
        probeSealed.has(a),
      ),
    );
    assert.notEqual(decoyLane, undefined);

    const hitSrAddr = deriveSubrootPdaSync(0, 2, 0n).address;
    const decoySrAddr = deriveSubrootPdaSync(0, decoyLane, 0n).address;
    const laggedHitSr = makeSubrootPage(2, 0n, []);
    const laggedDecoySr = makeSubrootPage(decoyLane, 0n, []);

    const retryLogs = [];
    for (const [label, targetSr, replacement] of [
      ['hit lane lagged count=0', hitSrAddr, laggedHitSr],
      ['decoy lane lagged count=0', decoySrAddr, laggedDecoySr],
      ['hit lane missing null', hitSrAddr, null],
      ['decoy lane missing null', decoySrAddr, null],
    ]) {
      const st = new CompactWalletStore(0, 0n);
      let pass2Seen = false;
      const res = await syncCompactStoreWithRpc({
        store: st,
        fvk,
        fetchBatch: async (addrs, opts) => {
          if (addrs.includes(nf0Addr)) pass2Seen = true;
          return addrs.map((a) => {
            if (a === targetSr) return replacement;
            const full = accounts.get(a) ?? null;
            if (!full || !opts?.dataSlice) return full;
            return full.slice(opts.dataSlice.offset, opts.dataSlice.offset + opts.dataSlice.length);
          });
        },
      });
      assert.equal(res.discoveredNotes, 0, `R3-C2 (${label}): discoveredNotes must be 0`);
      assert.equal(pass2Seen, true, `R3-C2 (${label}): Pass 2 must still execute unconditionally`);
      assert.equal(st.notes.length, 0, `R3-C2 (${label}): store.notes must stay untouched`);
      for (let l = 0; l < 4; l++) {
        assert.equal(st.lanes[l].finalizedSubroots.length, 0, `R3-C2 (${label}): finalizedSubroots untouched`);
        assert.equal(st.lanes[l].nextMemoLeaf, 0n, `R3-C2 (${label}): nextMemoLeaf untouched`);
        assert.equal(st.lanes[l].nextNfIndex, 0n, `R3-C2 (${label}): nextNfIndex rolled back`);
      }

      const retryLog = [];
      const retryRes = await syncCompactStoreWithRpc({
        store: st,
        fvk,
        fetchBatch: async (addrs, opts) => {
          retryLog.push([...addrs]);
          return sliceFetch(accounts)(addrs, opts);
        },
      });
      assert.equal(retryRes.discoveredNotes, 1);
      assert.ok(st.notes[0].frozenIntraSiblings);
      retryLogs.push(retryLog);
    }
    assert.deepEqual(
      retryLogs[0],
      retryLogs[1],
      'R3-C2: Sync #2 traffic must be identical after hit-lane vs decoy-lane lagged SubtreeRootPage',
    );
    assert.deepEqual(
      retryLogs[2],
      retryLogs[3],
      'R3-C2: Sync #2 traffic must be identical after hit-lane vs decoy-lane missing SubtreeRootPage',
    );

    // Existing unfrozen owned note must NOT be frozen from poisoned SubtreePage when SubtreeRootPage is lagged
    const poisonedHitLeaves = [...hitLeaves];
    poisonedHitLeaves[0] = 9_999_999n;
    const poisonedHitSub = makeSubtreePage(2, 1n, poisonedHitLeaves);
    const hitSubAddr = deriveSubtreePdaSync(0, 2, 1n).address;

    const stPoison = new CompactWalletStore(0, 0n);
    for (let l = 0; l < 4; l++) stPoison.lanes[l].nextMemoLeaf = BigInt(leavesPerLane);
    stPoison.recordVerifiedMemo({
      fvk,
      laneId: 2,
      leafIdx: aliceLeafIdx,
      decrypted: {
        amount: 4_444_444n,
        mint: WSOL_MINT_BYTES,
        tweak,
        blinding,
        memoVersion: MEMO_VERSION_V1,
        memoFlags: 0,
        paymentId: new Uint8Array(MEMO_PAYMENT_ID_LEN),
        isDynamic: false,
      },
      cmBe: frToBeBytes(aliceCm),
    });
    assert.equal(stPoison.notes[0].frozenIntraSiblings, null);

    await syncCompactStoreWithRpc({
      store: stPoison,
      fvk,
      fetchBatch: async (addrs, opts) =>
        addrs.map((a) => {
          if (a === hitSrAddr) return laggedHitSr;
          if (a === hitSubAddr) return poisonedHitSub;
          const full = accounts.get(a) ?? null;
          if (!full || !opts?.dataSlice) return full;
          return full.slice(opts.dataSlice.offset, opts.dataSlice.offset + opts.dataSlice.length);
        }),
    });
    assert.equal(
      stPoison.notes[0].frozenIntraSiblings,
      null,
      'R3-C2: poisoned SubtreePage with lagged SubtreeRootPage must NEVER freeze note',
    );

    // Defense-in-depth: forged matching (SubtreeRootPage, SubtreePage) is rejected against honest
    // LaneTreeState.currentRoot; even if LaneTreeState is ALSO forged, commitment mismatch still
    // prevents freezing an existing note!
    const wrongCmLeaves = [...dummyLeaves];
    wrongCmLeaves[7] = 123_456n;
    const wrongCmSubroot = computeSubtree256Root(wrongCmLeaves, SUBTREE_LEAVES);
    const wrongCmSub = makeSubtreePage(2, 1n, wrongCmLeaves);
    const wrongCmRoots = [dummySubroot, wrongCmSubroot, dummySubroot, dummySubroot, dummySubroot];
    const wrongCmSr = makeSubrootPage(2, 0n, wrongCmRoots);
    const forgedLane2Pda = deriveLanePdaSync(0, 2).address;
    const forgedLane2 = makeLaneState(
      2,
      BigInt(leavesPerLane),
      0n,
      computeLaneRootFromSubroots(wrongCmRoots, dummyFrontier),
    );

    await assert.rejects(
      () =>
        syncCompactStoreWithRpc({
          store: stPoison,
          fvk,
          fetchBatch: async (addrs, opts) =>
            addrs.map((a) => {
              if (a === hitSrAddr) return wrongCmSr;
              if (a === hitSubAddr) return wrongCmSub;
              const full = accounts.get(a) ?? null;
              if (!full || !opts?.dataSlice) return full;
              return full.slice(opts.dataSlice.offset, opts.dataSlice.offset + opts.dataSlice.length);
            }),
        }),
      /Lane #2 root mismatch/,
      'F1: forged (SubtreeRootPage, SubtreePage) against honest LaneTreeState must be rejected',
    );

    await syncCompactStoreWithRpc({
      store: stPoison,
      fvk,
      fetchBatch: async (addrs, opts) =>
        addrs.map((a) => {
          if (a === forgedLane2Pda) return forgedLane2;
          if (a === hitSrAddr) return wrongCmSr;
          if (a === hitSubAddr) return wrongCmSub;
          const full = accounts.get(a) ?? null;
          if (!full || !opts?.dataSlice) return full;
          return full.slice(opts.dataSlice.offset, opts.dataSlice.offset + opts.dataSlice.length);
        }),
    });
    assert.equal(
      stPoison.notes[0].frozenIntraSiblings,
      null,
      'R3-C2 defense-in-depth: leaf commitment mismatch must prevent freezing existing note',
    );

    // Defense-in-depth: lagging LaneTreeState (`nextLeaf = 250`, `fc = 0`) paired with a 256-leaf
    // live-advancing frontier SubtreePage (matching `currentRoot` on `0..250`) must NEVER freeze
    // an unfrozen owned note AND must cap committed frontierLeaves to 250!
    const stUnverified256 = new CompactWalletStore(0, 0n);
    stUnverified256.lanes[0].nextMemoLeaf = 250n;
    const unverifiedLeaves = [...dummyLeaves];
    unverifiedLeaves[7] = aliceCm;
    const unverifiedSub0 = makeSubtreePage(0, 0n, unverifiedLeaves);
    const lane0_250Root = computeLaneRootFromLeaves(unverifiedLeaves.slice(0, 250));
    stUnverified256.recordVerifiedMemo({
      fvk,
      laneId: 0,
      leafIdx: 7n,
      decrypted: {
        amount: 4_444_444n,
        mint: WSOL_MINT_BYTES,
        tweak,
        blinding,
        memoVersion: MEMO_VERSION_V1,
        memoFlags: 0,
        paymentId: new Uint8Array(MEMO_PAYMENT_ID_LEN),
        isDynamic: false,
      },
      cmBe: frToBeBytes(aliceCm),
    });
    await syncCompactStoreWithRpc({
      store: stUnverified256,
      fvk,
      fetchBatch: async (addrs) =>
        addrs.map((a) => {
          if (a === derivePoolPdaSync(0).address) return makePoolState(1);
          if (a === deriveLanePdaSync(0, 0).address) return makeLaneState(0, 250n, 0n, lane0_250Root);
          if (a === deriveSubtreePdaSync(0, 0, 0n).address) return unverifiedSub0;
          return null;
        }),
    });
    assert.equal(
      stUnverified256.notes[0].frozenIntraSiblings,
      null,
      'R3-C2 defense-in-depth: unverified frontier SubtreePage with 256 leaves must NEVER freeze note',
    );
    assert.equal(
      stUnverified256.lanes[0].frontierLeaves.length,
      250,
      'F1: live-advancing frontier commit must be capped to verified frontierRem (250)',
    );
  }

  // =========================================================================
  // R3-C3: Monotonicity guards for `frontierSubSeq`, `frontierLeaves`, and
  //        `prevSealedSubSeq` against lagging RPC replicas!
  // =========================================================================
  {
    const totalLeaves520 = 520;
    const { tweak: tw200, blinding: bl200, memo: memo200 } = encryptNoteMemo(
      alice.viewPk,
      new Uint8Array(32).fill(0x76),
      2_000_000n,
      WSOL_MINT_BYTES,
    );
    const cm200 = computeNoteCommitment(deriveStealthOwner(alice.spendPk, tw200), wsolAsset, 2_000_000n, bl200);
    const { tweak: tw257, blinding: bl257, memo: memo257 } = encryptNoteMemo(
      alice.viewPk,
      new Uint8Array(32).fill(0x77),
      3_000_000n,
      WSOL_MINT_BYTES,
    );
    const cm257 = computeNoteCommitment(deriveStealthOwner(alice.spendPk, tw257), wsolAsset, 3_000_000n, bl257);
    const { tweak: tw515, blinding: bl515, memo: memo515 } = encryptNoteMemo(
      alice.viewPk,
      new Uint8Array(32).fill(0x78),
      4_000_000n,
      WSOL_MINT_BYTES,
    );
    const cm515 = computeNoteCommitment(deriveStealthOwner(alice.spendPk, tw515), wsolAsset, 4_000_000n, bl515);

    const allLeaves = Array.from({ length: totalLeaves520 }, (_, i) =>
      i === 200 ? cm200 : i === 257 ? cm257 : i === 515 ? cm515 : BigInt(i + 1),
    );
    const srRoot0 = computeSubtree256Root(allLeaves.slice(0, 256), 256);
    const srRoot1 = computeSubtree256Root(allLeaves.slice(256, 512), 256);

    const buildSnapshot = (nextLeaf) => {
      const acc = new Map([
        [derivePoolPdaSync(0).address, makePoolState(1)],
        [
          deriveLanePdaSync(0, 0).address,
          makeLaneState(0, BigInt(nextLeaf), 0n, computeLaneRootFromLeaves(allLeaves.slice(0, nextLeaf))),
        ],
      ]);
      const fc = Math.floor(nextLeaf / SUBTREE_LEAVES);
      const frem = nextLeaf % SUBTREE_LEAVES;
      const roots = [];
      if (fc >= 1) roots.push(srRoot0);
      if (fc >= 2) roots.push(srRoot1);
      acc.set(deriveSubrootPdaSync(0, 0, 0n).address, makeSubrootPage(0, 0n, roots));
      for (let s = 0; s < fc; s++) {
        acc.set(
          deriveSubtreePdaSync(0, 0, BigInt(s)).address,
          makeSubtreePage(0, BigInt(s), allLeaves.slice(s * SUBTREE_LEAVES, (s + 1) * SUBTREE_LEAVES)),
        );
      }
      if (frem > 0) {
        acc.set(
          deriveSubtreePdaSync(0, 0, BigInt(fc)).address,
          makeSubtreePage(0, BigInt(fc), allLeaves.slice(fc * SUBTREE_LEAVES, fc * SUBTREE_LEAVES + frem)),
        );
      }
      const memos = Math.ceil(nextLeaf / MEMO_NOTES_PER_PAGE);
      for (let m = 0; m < memos; m++) {
        const cnt = Math.min(MEMO_NOTES_PER_PAGE, nextLeaf - m * MEMO_NOTES_PER_PAGE);
        const mraw = makeMemoPageWithMeta(0, BigInt(m), cnt);
        for (const [idx, memoBytes] of [
          [200, memo200],
          [257, memo257],
          [515, memo515],
        ]) {
          if (idx < nextLeaf && Math.floor(idx / MEMO_NOTES_PER_PAGE) === m) {
            writeMemoSlot(mraw, idx % MEMO_NOTES_PER_PAGE, memoBytes);
          }
        }
        acc.set(deriveMemoPdaSync(0, 0, BigInt(m)).address, mraw);
      }
      return acc;
    };

    const snap260 = buildSnapshot(260);
    const store = new CompactWalletStore(0, 0n);
    const res1 = await syncCompactStoreWithRpc({ store, fvk, fetchBatch: sliceFetch(snap260) });
    assert.equal(res1.discoveredNotes, 2);
    assert.equal(store.lanes[0].finalizedSubroots.length, 1);
    assert.equal(store.lanes[0].frontierSubSeq, 1n);
    assert.equal(store.lanes[0].frontierLeaves.length, 4);
    assert.equal(store.lanes[0].prevSealedSubSeq, 0n);
    assert.equal(store.lanes[0].prevSealedLeaves.length, SUBTREE_LEAVES);

    const { roots: roots260, superRoot: sr260 } = makeSingleLaneRootHistory(
      0,
      computeLaneRootFromLeaves(allLeaves.slice(0, 260)),
      260n,
    );
    const { roots: roots250, superRoot: sr250 } = makeSingleLaneRootHistory(
      0,
      computeLaneRootFromLeaves(allLeaves.slice(0, 250)),
      250n,
    );
    const note257 = store.notes.find((n) => n.leafIndex === 257n);
    const note200 = store.notes.find((n) => n.leafIndex === 200n);
    assert.ok(note257 && note200);

    for (const laggedLeaf of [254, 256, 258]) {
      const laggedSnap = buildSnapshot(laggedLeaf);
      await syncCompactStoreWithRpc({ store, fvk, fetchBatch: sliceFetch(laggedSnap) });
      assert.equal(store.lanes[0].frontierSubSeq, 1n, `R3-C3 (lag=${laggedLeaf}): frontierSubSeq must not regress`);
      assert.equal(store.lanes[0].frontierLeaves.length, 4, `R3-C3 (lag=${laggedLeaf}): frontierLeaves must not truncate/clear`);
      assert.equal(store.lanes[0].prevSealedSubSeq, 0n, `R3-C3 (lag=${laggedLeaf}): prevSealedSubSeq must not regress`);
      assert.equal(store.lanes[0].prevSealedLeaves.length, SUBTREE_LEAVES);

      // Verify offline witness building against BOTH pre-seal (250) and frontier (260) GlobalRootHistory snapshots
      // on a round-tripped copy (so `buildWitnessForNote`'s post-seal pruning doesn't clear prevSealed between iterations).
      const snapCopy = CompactWalletStore.fromJSON(store.toJSON());
      const w250 = snapCopy.buildWitnessForNote(snapCopy.notes.find((n) => n.leafIndex === 200n), roots250);
      assert.equal(w250.superRoot, sr250);
      assert.equal(computeMerkleRoot4Ary(w250.path, cm200), sr250);
      const w260 = snapCopy.buildWitnessForNote(snapCopy.notes.find((n) => n.leafIndex === 257n), roots260);
      assert.equal(w260.superRoot, sr260);
      assert.equal(computeMerkleRoot4Ary(w260.path, cm257), sr260);
    }
    const w260Direct = store.buildWitnessForNote(note257, roots260);
    assert.equal(w260Direct.superRoot, sr260);
    assert.equal(computeMerkleRoot4Ary(w260Direct.path, cm257), sr260);

    // Advance to 520 (`prevSealedSubSeq = 1n`, `frontierSubSeq = 2n`, 8 frontier leaves),
    // then sync against lagging RPC at 260 -> `prevSealedSubSeq` must stay `1n`!
    const snap520 = buildSnapshot(520);
    await syncCompactStoreWithRpc({ store, fvk, fetchBatch: sliceFetch(snap520) });
    assert.equal(store.lanes[0].finalizedSubroots.length, 2);
    assert.equal(store.lanes[0].frontierSubSeq, 2n);
    assert.equal(store.lanes[0].frontierLeaves.length, 8);
    assert.equal(store.lanes[0].prevSealedSubSeq, 1n);

    await syncCompactStoreWithRpc({ store, fvk, fetchBatch: sliceFetch(snap260) });
    assert.equal(store.lanes[0].frontierSubSeq, 2n);
    assert.equal(store.lanes[0].frontierLeaves.length, 8);
    assert.equal(store.lanes[0].prevSealedSubSeq, 1n, 'R3-C3: lagging RPC at 260 must not regress prevSealedSubSeq to 0n');

    const { roots: roots520, superRoot: sr520 } = makeSingleLaneRootHistory(
      0,
      computeLaneRootFromLeaves(allLeaves),
      520n,
    );
    const note515 = store.notes.find((n) => n.leafIndex === 515n);
    assert.ok(note515);
    const w520 = store.buildWitnessForNote(note515, roots520);
    assert.equal(w520.superRoot, sr520);
    assert.equal(computeMerkleRoot4Ary(w520.path, cm515), sr520);
  }
});

test('R4-C2/C3/C4 & relayer.ts: deriveSubaccountKeys 32B check, freeze commitment guard, MAX_LEAVES_PER_LANE cap, Phase 0 atomic 17-account batch, and extraAtaMints/feeDecimals/outputTransferFee', async () => {
  // =========================================================================
  // R4-C2: deriveSubaccountKeys strictly enforces 32-byte masterSeed32
  // =========================================================================
  assert.throws(
    () => deriveSubaccountKeys(new Uint8Array(0), 1),
    (err) => err instanceof RangeError && /Master seed must be 32 bytes/.test(err.message),
  );
  assert.throws(
    () => deriveSubaccountKeys(new Uint8Array(0), 0),
    (err) => err instanceof RangeError && /Master seed must be 32 bytes/.test(err.message),
  );
  assert.throws(
    () => deriveSubaccountKeys(new Uint8Array(64), 1),
    (err) => err instanceof RangeError && /Master seed must be 32 bytes/.test(err.message),
  );
  assert.throws(
    () => deriveSubaccountKeys(new Uint8Array(31), 2),
    (err) => err instanceof RangeError && /Master seed must be 32 bytes/.test(err.message),
  );
  const validSeed = new Uint8Array(32).fill(0x88);
  const sub0 = deriveSubaccountKeys(validSeed, 0);
  const sub1 = deriveSubaccountKeys(validSeed, 1);
  assert.notEqual(sub0.address, sub1.address);

  // =========================================================================
  // R4-C3: CompactWalletStore freeze commitment guard & MAX_LEAVES_PER_LANE cap
  // =========================================================================
  const fvk = exportFullViewingKey(sub0);
  const wsolAsset = deriveAssetId(WSOL_MINT_BYTES);
  const { tweak, blinding, memo } = encryptNoteMemo(
    sub0.viewPk,
    new Uint8Array(32).fill(0x89),
    5_555_555n,
    WSOL_MINT_BYTES,
  );
  const cmFr = computeNoteCommitment(deriveStealthOwner(sub0.spendPk, tweak), wsolAsset, 5_555_555n, blinding);
  const cmBe = frToBeBytes(cmFr);

  const partialLeaves = Array.from({ length: 10 }, (_, i) => (i === 7 ? cmFr : BigInt(i + 1)));
  const subPartial = makeSubtreePage(0, 0n, partialLeaves);
  const memoPartial = makeMemoPageWithMeta(0, 0n, 10);
  writeMemoSlot(memoPartial, 7, memo);

  const store = new CompactWalletStore(0, 0n);
  const d0 = store.ingestLanePages({
    fvk,
    laneId: 0,
    subtreePages: [{ pageSeq: 0n, raw: subPartial }],
    memoPages: [{ pageSeq: 0n, raw: memoPartial }],
    nfPages: [],
  });
  assert.equal(d0, 1);
  assert.equal(store.notes.length, 1);
  assert.equal(store.notes[0].frozenIntraSiblings, null);

  // 1. Direct freezeOwnedNotesInSubtreePage with mismatched leaf at offset 7 MUST skip!
  const forgedFrLeaves = Array.from({ length: SUBTREE_LEAVES }, (_, i) => BigInt(i + 100));
  const forgedBeLeaves = forgedFrLeaves.map((x) => frToBeBytes(x));
  store.freezeOwnedNotesInSubtreePage(0, 0n, forgedBeLeaves);
  assert.equal(
    store.notes[0].frozenIntraSiblings,
    null,
    'R4-C3: forged direct freezeOwnedNotesInSubtreePage must skip mismatched commitment',
  );
  assert.equal(store.notes[0].frozenIntraPositions, null);

  // 2. ingestLanePages with forged sealed SubtreePage #0 MUST reject mutated frontier prefix
  //    outright (zero subroot poisoning, zero freezing)!
  const forgedSealedSub = makeSubtreePage(0, 0n, forgedFrLeaves);
  assert.throws(
    () =>
      store.ingestLanePages({
        fvk,
        laneId: 0,
        subtreePages: [{ pageSeq: 0n, raw: forgedSealedSub }],
        memoPages: [],
        nfPages: [],
      }),
    /frontier prefix mismatch/,
    'R4-C3 + R6-1: forged sealed SubtreePage via ingestLanePages must reject mutated frontier prefix',
  );
  assert.equal(
    store.lanes[0].finalizedSubroots.length,
    0,
    'R6-1: rejected forged SubtreePage must not poison finalizedSubroots',
  );
  assert.equal(
    store.notes[0].frozenIntraSiblings,
    null,
    'R4-C3: forged sealed SubtreePage via ingestLanePages must not freeze mismatched note',
  );

  // 3. Matching commitment at offset 7 freezes cleanly!
  const validBeLeaves = [...forgedBeLeaves];
  validBeLeaves[7] = cmBe;
  store.freezeOwnedNotesInSubtreePage(0, 0n, validBeLeaves);
  assert.notEqual(store.notes[0].frozenIntraSiblings, null);
  assert.notEqual(store.notes[0].frozenIntraPositions, null);

  // 4. ingestLanePages breaks cleanly at MAX_LEAVES_PER_LANE without overflowing nextMemoLeaf
  const capStore = new CompactWalletStore(0, 0n);
  capStore.lanes[0].nextMemoLeaf = MAX_LEAVES_PER_LANE;
  const maxMemoSeq = MAX_LEAVES_PER_LANE / BigInt(MEMO_NOTES_PER_PAGE);
  const memoAtMax = makeMemoPageWithMeta(0, maxMemoSeq, MEMO_NOTES_PER_PAGE);
  const dCap = capStore.ingestLanePages({
    fvk,
    laneId: 0,
    subtreePages: [],
    memoPages: [{ pageSeq: maxMemoSeq, raw: memoAtMax }],
    nfPages: [],
  });
  assert.equal(dCap, 0);
  assert.equal(capStore.lanes[0].nextMemoLeaf, MAX_LEAVES_PER_LANE);

  // =========================================================================
  // R4-C4: Phase 0 fetches [poolPda, lane_0..lane_15] in ONE atomic 17-account batch
  // =========================================================================
  const poolPda = derivePoolPdaSync(0).address;
  const allLanePdas = Array.from({ length: NUM_LANES }, (_, l) => deriveLanePdaSync(0, l).address);

  const cmFrLane0Root = computeLaneRootFromLeaves([cmFr]);
  for (const activeLanes of [4, 8]) {
    const accounts = new Map([[poolPda, makePoolState(activeLanes)]]);
    for (let l = 0; l < activeLanes; l++) {
      accounts.set(
        allLanePdas[l],
        l === 0 ? makeLaneState(0, 1n, 0n, cmFrLane0Root) : makeLaneState(l, 0n, 0n),
      );
    }
    accounts.set(deriveSubtreePdaSync(0, 0, 0n).address, makeSubtreePage(0, 0n, [cmFr]));
    const m0 = makeMemoPageWithMeta(0, 0n, 1);
    writeMemoSlot(m0, 0, memo);
    accounts.set(deriveMemoPdaSync(0, 0, 0n).address, m0);

    // Direct fetchPoolAndLanes -> strictly 1 call of 17 addresses
    const directCalls = [];
    const directRes = await fetchPoolAndLanes(async (addrs) => {
      directCalls.push([...addrs]);
      return addrs.map((a) => accounts.get(a) ?? null);
    });
    assert.equal(directCalls.length, 1, 'R4-C4: fetchPoolAndLanes must issue exactly 1 batch call');
    assert.equal(directCalls[0].length, 1 + NUM_LANES);
    assert.equal(directCalls[0][0], poolPda);
    for (let l = 0; l < NUM_LANES; l++) {
      assert.equal(directCalls[0][1 + l], allLanePdas[l]);
    }
    assert.equal(directRes.pool.activeLanes, activeLanes);
    assert.equal(directRes.lanes.length, activeLanes);

    // Full syncCompactStoreWithRpc -> Phase 0 is strictly 1 call of 17 addresses, never re-fetching lanes
    const syncCalls = [];
    const syncStore = new CompactWalletStore(0, 0n);
    const syncRes = await syncCompactStoreWithRpc({
      store: syncStore,
      fvk,
      fetchBatch: async (addrs) => {
        syncCalls.push([...addrs]);
        return addrs.map((a) => accounts.get(a) ?? null);
      },
    });
    assert.equal(syncRes.pool.activeLanes, activeLanes);
    assert.equal(syncRes.lanes.length, activeLanes);
    assert.equal(syncRes.discoveredNotes, 1);
    assert.equal(syncCalls[0].length, 1 + NUM_LANES);
    assert.equal(syncCalls[0][0], poolPda);
    for (let i = 1; i < syncCalls.length; i++) {
      for (const addr of syncCalls[i]) {
        assert.equal(allLanePdas.includes(addr), false, 'R4-C4: no second Phase 0 lane fetch');
      }
    }
  }

  // Missing active lane in 17-account batch rejects cleanly
  await assert.rejects(
    () =>
      fetchPoolAndLanes(async (addrs) =>
        addrs.map((a) => {
          if (a === poolPda) return makePoolState(4);
          if (a === allLanePdas[0] || a === allLanePdas[1] || a === allLanePdas[2]) {
            return makeLaneState(allLanePdas.indexOf(a), 0n, 0n);
          }
          return null;
        }),
      ),
    /LaneTreeState #3 missing/,
  );

  // =========================================================================
  // relayer.ts: extraAtaMints query param, feeDecimals, and outputTransferFee
  // =========================================================================
  const relayCalls = [];
  const origFetch = globalThis.fetch;
  const pyusdMint = '2b1kV6DkPAnxd5ixfnxCpjxmKwqjjaYmCZfHsFu24GXo';
  const usdcMint = 'EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v';
  globalThis.fetch = async (url, init) => {
    relayCalls.push({ url: String(url), init });
    if (String(url).includes('/v1/swap/quote')) {
      return new Response(
        JSON.stringify({
          ok: true,
          cluster: 'mainnet',
          provider: 'jupiter',
          quote: { provider: 'jupiter', outAmount: '9750000' },
          netInputAmount: '10000000',
          inputTransferFeeBps: 0,
          outputTransferFee: { bps: 250, maxFee: '5000000' },
          mints: {
            input: { decimals: 6, tokenProgram: CLASSIC_TOKEN_PROGRAM_ID },
            output: { decimals: 6, tokenProgram: TOKEN_2022_PROGRAM_ID },
          },
        }),
        { status: 200, headers: { 'content-type': 'application/json' } },
      );
    }
    return new Response(
      JSON.stringify({
        ok: true,
        cluster: 'mainnet',
        op: 'exec_escrow',
        billingMode: 'self_paying',
        feeSide: 'out',
        feeMint: WSOL_MINT,
        feeTokenProgram: CLASSIC_TOKEN_PROGRAM_ID,
        feeDecimals: 9,
        feeRecipient: SYSTEM_PROGRAM_ID,
        feeShieldedAddress: null,
        feeRecipientExists: true,
        needsFeeAtaSetup: false,
        relayerFee: '4870000',
        feeBps: 0,
        estimatedRelayCostLamports: '4420000',
        estimatedRelayCostUsd: 0.65,
        reason: 'ok',
      }),
      { status: 200, headers: { 'content-type': 'application/json' } },
    );
  };
  try {
    const client = new AudrenGatewayClient('https://gateway.example.test');
    const fq = await client.getFeeQuote({
      cluster: 'mainnet',
      op: 'exec_escrow',
      mint: WSOL_MINT,
      amount: '100000000',
      feeOnOutput: true,
      missingAtaCount: 2,
      extraAtaMints: [pyusdMint, usdcMint],
    });
    const fqUrl = new URL(relayCalls[0].url);
    assert.equal(fqUrl.pathname, '/v1/fee-quote');
    assert.equal(fqUrl.searchParams.get('extraAtaMints'), `${pyusdMint},${usdcMint}`);
    assert.equal(fqUrl.searchParams.get('missingAtaCount'), '2');
    assert.equal(fq.feeDecimals, 9);

    // Empty extraAtaMints array omits the query parameter cleanly
    await client.getFeeQuote({
      op: 'exec_escrow',
      mint: WSOL_MINT,
      extraAtaMints: [],
    });
    const fqEmptyUrl = new URL(relayCalls[1].url);
    assert.equal(fqEmptyUrl.searchParams.has('extraAtaMints'), false);
  } finally {
    globalThis.fetch = origFetch;
  }
});

test('v1.3.0 GlobalRootHistory: PDA derivation, strict bounds, multi-note snapshot selection, fetchGlobalRootHistory fallback, Auto-OpenPage & CU limits', async () => {
  // 1. Canonical roots PDA derivation + u32 bounds enforcement
  const rootsPda0 = deriveRootsPdaSync(0);
  assert.equal(rootsPda0.address, '249YJTuRtiKAnh346Tc18kF9bHrktdrTzyJMtvUKUgC7');
  assert.equal(rootsPda0.bump, 254);
  for (const badPoolId of [-1, 0x1_0000_0000, 1.5, Number.NaN]) {
    assert.throws(() => deriveRootsPdaSync(badPoolId), /u32|range|integer/i);
  }

  // 2. Constants & error codes match Wave 1
  assert.equal(ROOT_HISTORY_LEN, 10_216);
  assert.equal(ROOT_SNAPSHOT_LEN, 672);
  assert.equal(ROOT_ENTRY_LEN, 40);
  assert.equal(SLOT_RING_LEN, 128);
  assert.equal(EPOCH_RING_LEN, 89);
  assert.equal(DEFAULT_ROOT_EPOCH_INTERVAL, 32n);
  assert.equal(MAX_ROOT_EPOCH_INTERVAL, 256n);
  assert.equal(ROOT_RING_SLOT, 0);
  assert.equal(ROOT_RING_EPOCH, 1);
  assert.equal(TAG_INIT_ROOT_HISTORY, 0x04);
  assert.equal(AUDREN_ERRORS[6007], 'InvalidRootRing');
  assert.equal(AUDREN_ERRORS[6008], 'RootIndexOutOfBounds');
  assert.equal(AUDREN_ERRORS[6009], 'RootHistoryMismatch');

  // 3. decodeGlobalRootHistory strict header, ring & lane count validation
  const leaf0 = 777n;
  const leaf1 = 888n;
  const stableLane0Root = computeLaneRootFromLeaves([leaf0]);
  const latestLane0Root = computeLaneRootFromLeaves([leaf0, leaf1]);
  const stableLaneRoots = new Array(NUM_LANES).fill(ZERO_HASHES_4ARY[18]);
  stableLaneRoots[0] = stableLane0Root;
  const latestLaneRoots = new Array(NUM_LANES).fill(ZERO_HASHES_4ARY[18]);
  latestLaneRoots[0] = latestLane0Root;
  const stableLaneCounts = new Array(NUM_LANES).fill(0n);
  stableLaneCounts[0] = 1n;
  const latestLaneCounts = new Array(NUM_LANES).fill(0n);
  latestLaneCounts[0] = 2n;

  const {
    roots: dualRoots,
    superRoot: latestSuperRoot,
    stableSuperRoot,
    raw: dualRaw,
  } = makeSyntheticRootHistory({
    poolId: 0,
    laneRoots: latestLaneRoots,
    laneCounts: latestLaneCounts,
    stableLaneRoots,
    stableLaneCounts,
    slotCursor: 5,
    slotCount: 6,
    epochCursor: 2,
    epochCount: 3,
    sameSlotBumped: 1,
    latestSlot: 130n,
    stableSlot: 96n,
    epochInterval: 32n,
  });

  assert.equal(dualRoots.poolId, 0);
  assert.equal(dualRoots.bump, 254);
  assert.equal(dualRoots.slotCursor, 5);
  assert.equal(dualRoots.slotCount, 6);
  assert.equal(dualRoots.epochCursor, 2);
  assert.equal(dualRoots.epochCount, 3);
  assert.equal(dualRoots.sameSlotBumped, true);
  assert.equal(dualRoots.latestSlot, 130n);
  assert.equal(dualRoots.stableSlot, 96n);
  assert.equal(dualRoots.epochInterval, 32n);
  assert.deepEqual(decodeSlotRingEntry(dualRaw, 5).superRoot, frToBeBytes(latestSuperRoot));
  assert.equal(decodeSlotRingEntry(dualRaw, 5).slot, 130n);
  assert.deepEqual(decodeEpochRingEntry(dualRaw, 2).superRoot, frToBeBytes(stableSuperRoot));
  assert.equal(decodeEpochRingEntry(dualRaw, 2).slot, 96n);
  assert.throws(() => decodeSlotRingEntry(dualRaw, SLOT_RING_LEN), /ring|index|bounds/i);
  assert.throws(() => decodeEpochRingEntry(dualRaw, EPOCH_RING_LEN), /ring|index|bounds/i);

  const mutate = (fn) => {
    const copy = dualRaw.slice();
    fn(copy, new DataView(copy.buffer));
    return copy;
  };
  assert.throws(() => decodeGlobalRootHistory(dualRaw.subarray(0, ROOT_HISTORY_LEN - 1)), /Invalid GlobalRootHistory account \(len=10215\)/);
  assert.throws(() => decodeGlobalRootHistory(mutate((b) => { b[0] ^= 1; })), /Invalid GlobalRootHistory account/);
  assert.throws(() => decodeGlobalRootHistory(mutate((_, dv) => dv.setUint16(RT_OFF_SLOT_COUNT, 0, true))), /slotCount/i);
  assert.throws(
    () => decodeGlobalRootHistory(mutate((_, dv) => dv.setUint16(RT_OFF_SLOT_COUNT, SLOT_RING_LEN + 1, true))),
    /slotCount/i,
  );
  assert.throws(() => decodeGlobalRootHistory(mutate((_, dv) => dv.setUint16(RT_OFF_SLOT_CURSOR, 6, true))), /slotCursor/i);
  assert.throws(() => decodeGlobalRootHistory(mutate((_, dv) => dv.setUint16(RT_OFF_EPOCH_COUNT, 0, true))), /epochCount/i);
  assert.throws(
    () => decodeGlobalRootHistory(mutate((_, dv) => dv.setUint16(RT_OFF_EPOCH_COUNT, EPOCH_RING_LEN + 1, true))),
    /epochCount/i,
  );
  assert.throws(() => decodeGlobalRootHistory(mutate((_, dv) => dv.setUint16(RT_OFF_EPOCH_CURSOR, 3, true))), /epochCursor/i);
  assert.throws(() => decodeGlobalRootHistory(mutate((b) => { b[RT_OFF_SAME_SLOT_BUMPED] = 2; })), /sameSlotBumped/i);
  assert.throws(
    () => decodeGlobalRootHistory(mutate((_, dv) => dv.setBigUint64(RT_OFF_EPOCH_INTERVAL, 0n, true))),
    /epochInterval/i,
  );
  assert.throws(
    () =>
      decodeGlobalRootHistory(
        mutate((_, dv) => dv.setBigUint64(RT_OFF_EPOCH_INTERVAL, MAX_ROOT_EPOCH_INTERVAL + 1n, true)),
      ),
    /epochInterval/i,
  );
  assert.throws(
    () =>
      decodeGlobalRootHistory(
        mutate((_, dv) => dv.setBigUint64(RT_OFF_LATEST_LANE_COUNTS, MAX_LEAVES_PER_LANE + 1n, true)),
      ),
    /latestLaneCounts/i,
  );
  assert.throws(
    () =>
      decodeGlobalRootHistory(
        mutate((_, dv) => dv.setBigUint64(RT_OFF_STABLE_LANE_COUNTS, MAX_LEAVES_PER_LANE + 1n, true)),
      ),
    /stableLaneCounts/i,
  );

  // 4. selectRootSnapshotForNotes: prefers stable epoch ring, falls back to latest slot ring for fresh notes
  const stableChoice = selectRootSnapshotForNotes(dualRoots, [{ laneId: 0, leafIndex: 0n }]);
  assert.ok(stableChoice);
  assert.equal(stableChoice.ringKind, ROOT_RING_EPOCH);
  assert.equal(stableChoice.ringIdx, 2);
  assert.equal(stableChoice.slot, 96n);
  assert.deepEqual(stableChoice.superRoot, frToBeBytes(stableSuperRoot));

  // Two notes where one is only in latest -> both share latest slot ring!
  const latestChoice = selectRootSnapshotForNotes(dualRoots, [
    { laneId: 0, leafIndex: 0n },
    { laneId: 0, leafIndex: 1n },
  ]);
  assert.ok(latestChoice);
  assert.equal(latestChoice.ringKind, ROOT_RING_SLOT);
  assert.equal(latestChoice.ringIdx, 5);
  assert.equal(latestChoice.slot, 130n);
  assert.deepEqual(latestChoice.superRoot, frToBeBytes(latestSuperRoot));

  // Uncovered note or out-of-range lane returns null
  assert.equal(selectRootSnapshotForNotes(dualRoots, [{ laneId: 0, leafIndex: 2n }]), null);
  assert.equal(selectRootSnapshotForNotes(dualRoots, [{ laneId: NUM_LANES, leafIndex: 0n }]), null);
  assert.equal(selectRootSnapshotForNotes(dualRoots, [{ laneId: 0, leafIndex: -1n }]), null);

  // 5. reconstructWitness header/ring tamper rejection + multi-note shared snapshot parity
  const testNk = new Uint8Array(32).fill(0x11);
  const sub0Addr = deriveSubtreePdaSync(0, 0, 0n).address;
  const sub0TwoLeaves = makeSubtreePage(0, 0n, [leaf0, leaf1]);

  const wrongPoolRaw = mutate((_, dv) => dv.setUint32(RT_OFF_POOL_ID, 1, true));
  const tamperedSlotRingRaw = mutate((b) => { b[RT_OFF_SLOT_RING + 5 * ROOT_ENTRY_LEN] ^= 1; });
  const tamperedEpochRingRaw = mutate((b) => { b[RT_OFF_EPOCH_RING + 2 * ROOT_ENTRY_LEN] ^= 1; });

  for (const [label, badRaw, pattern] of [
    ['wrong poolId', wrongPoolRaw, /GlobalRootHistory header mismatch/i],
    ['tampered slotRing cursor entry', tamperedSlotRingRaw, /slotRing\[slotCursor\] superRoot mismatch/i],
    ['tampered epochRing cursor entry', tamperedEpochRingRaw, /epochRing\[epochCursor\] superRoot mismatch/i],
  ]) {
    for (const privacyMode of ['strict', 'fast']) {
      await assert.rejects(
        () =>
          reconstructWitness({
            fetchBatch: async (addrs) =>
              addrs.map((a) => {
                if (a === rootsPda0.address) return badRaw;
                if (a === sub0Addr) return sub0TwoLeaves;
                return null;
              }),
            poolId: 0,
            laneId: 0,
            leafIdx: 0n,
            privacyMode,
            nk: privacyMode === 'strict' ? testNk : undefined,
          }),
        pattern,
        `reconstructWitness (${label}, ${privacyMode}) must reject`,
      );
    }
  }

  // Multi-note witness reconstruction: note 0 + note 1 via allInputNotes MUST pick identical latest snapshot!
  const fetchDual = async (addrs) =>
    addrs.map((a) => {
      if (a === rootsPda0.address) return dualRaw;
      if (a === sub0Addr) return sub0TwoLeaves;
      return null;
    });
  const sharedInputs = [
    { laneId: 0, leafIndex: 0n },
    { laneId: 0, leafIndex: 1n },
  ];
  const w0 = await reconstructWitness({
    fetchBatch: fetchDual,
    poolId: 0,
    laneId: 0,
    leafIdx: 0n,
    allInputNotes: sharedInputs,
    nk: testNk,
  });
  const w1 = await reconstructWitness({
    fetchBatch: fetchDual,
    poolId: 0,
    laneId: 0,
    leafIdx: 1n,
    rootHistory: w0.roots,
    rootSnapshot: w0.snapshot,
    nk: testNk,
  });
  assert.equal(w0.rootRingKind, ROOT_RING_SLOT);
  assert.equal(w0.rootRingIdx, 5);
  assert.equal(w1.rootRingKind, w0.rootRingKind);
  assert.equal(w1.rootRingIdx, w0.rootRingIdx);
  assert.equal(w0.superRoot, latestSuperRoot);
  assert.equal(w1.superRoot, latestSuperRoot);
  assert.equal(computeMerkleRoot4Ary(w0.path, leaf0), latestSuperRoot);
  assert.equal(computeMerkleRoot4Ary(w1.path, leaf1), latestSuperRoot);

  // Single older note (leaf 0 only) picks stable epoch ring (kind=1, idx=2)!
  const wStable = await reconstructWitness({
    fetchBatch: fetchDual,
    poolId: 0,
    laneId: 0,
    leafIdx: 0n,
    nk: testNk,
  });
  assert.equal(wStable.rootRingKind, ROOT_RING_EPOCH);
  assert.equal(wStable.rootRingIdx, 2);
  assert.equal(wStable.superRoot, stableSuperRoot);
  assert.equal(computeMerkleRoot4Ary(wStable.path, leaf0), stableSuperRoot);

  // 5b. CompactWalletStore.buildWitnessForNote strict GlobalRootHistory & RootSnapshotChoice validation
  {
    const store = new CompactWalletStore(0);
    store.lanes[0].frontierSubSeq = 0n;
    store.lanes[0].frontierLeaves = [frToBeBytes(leaf0), frToBeBytes(leaf1)];
    const validNote = {
      poolId: 0,
      laneId: 0,
      leafIndex: 0n,
      globalLeafIndex: 0n,
      mint: new Uint8Array(32),
      amount: 100n,
      tweak: new Uint8Array(32),
      blinding: new Uint8Array(32),
      stealthOwner: new Uint8Array(32),
      commitment: frToBeBytes(leaf0),
      nullifier: new Uint8Array(32),
      paymentId: new Uint8Array(8),
      isDynamic: false,
      spent: false,
      frozenIntraSiblings: null,
      frozenIntraPositions: null,
    };

    // Baseline succeeds and selects stable epoch ring (kind=1, idx=2)
    const okWitness = store.buildWitnessForNote(validNote, dualRoots);
    assert.equal(okWitness.rootRingKind, ROOT_RING_EPOCH);
    assert.equal(okWitness.rootRingIdx, 2);
    assert.equal(okWitness.superRoot, stableSuperRoot);

    // Tampered epochRing[epochCursor].superRoot MUST throw (no silent stable -> latest downgrade!)
    const tamperedEpochHistory = decodeGlobalRootHistory(tamperedEpochRingRaw);
    assert.throws(
      () => store.buildWitnessForNote(validNote, tamperedEpochHistory),
      /epochRing\[epochCursor\] superRoot mismatch/i,
    );

    // Tampered slotRing[slotCursor].superRoot MUST throw
    const tamperedSlotHistory = decodeGlobalRootHistory(tamperedSlotRingRaw);
    assert.throws(
      () => store.buildWitnessForNote(validNote, tamperedSlotHistory),
      /slotRing\[slotCursor\] superRoot mismatch/i,
    );

    // All-zero latestSuperRoot / stableSuperRoot MUST throw
    const zeroStableHistory = {
      ...dualRoots,
      stableSuperRoot: new Uint8Array(32),
      epochRing: dualRoots.epochRing.map((e, idx) =>
        idx === dualRoots.epochCursor ? { ...e, superRoot: new Uint8Array(32) } : e,
      ),
    };
    assert.throws(
      () => store.buildWitnessForNote(validNote, zeroStableHistory),
      /stableSuperRoot must be a non-zero/i,
    );
    const zeroLatestHistory = {
      ...dualRoots,
      latestSuperRoot: new Uint8Array(32),
      slotRing: dualRoots.slotRing.map((e, idx) =>
        idx === dualRoots.slotCursor ? { ...e, superRoot: new Uint8Array(32) } : e,
      ),
    };
    assert.throws(
      () => store.buildWitnessForNote(validNote, zeroLatestHistory),
      /latestSuperRoot must be a non-zero/i,
    );

    // Out-of-bounds cursor / count MUST throw
    assert.throws(
      () => store.buildWitnessForNote(validNote, { ...dualRoots, slotCursor: dualRoots.slotCount }),
      /ring cursor or count out of bounds/i,
    );
    assert.throws(
      () => store.buildWitnessForNote(validNote, { ...dualRoots, epochCount: 90 }),
      /ring cursor or count out of bounds/i,
    );

    // Wrong poolId on GlobalRootHistory or note MUST throw (even if note.poolId === history.poolId !== store.poolId!)
    const wrongPoolHistory = decodeGlobalRootHistory(wrongPoolRaw);
    assert.throws(
      () => store.buildWitnessForNote(validNote, wrongPoolHistory),
      /GlobalRootHistory header mismatch/i,
    );
    assert.throws(
      () => store.buildWitnessForNote({ ...validNote, poolId: 1 }, wrongPoolHistory),
      /Note poolId mismatch/i,
    );

    // Round-2 regression: tampered/non-canonical/forged stable snapshot with stableLaneCounts=[0n;16] & genuine latest
    // MUST throw in store.buildWitnessForNote (NO silent stable -> latest downgrade!), and tampered latest MUST throw too!
    const forgedFrBytes = frToBeBytes(999_999n);
    const nonCanonBytes = new Uint8Array(32).fill(0xff);
    const zeroCounts16 = Array.from({ length: NUM_LANES }, () => 0n);

    const nonCanonStableHistory = {
      ...dualRoots,
      stableSuperRoot: nonCanonBytes,
      stableLaneCounts: zeroCounts16,
      epochRing: dualRoots.epochRing.map((e, idx) =>
        idx === dualRoots.epochCursor ? { ...e, superRoot: nonCanonBytes } : e,
      ),
    };
    assert.throws(
      () => store.buildWitnessForNote(validNote, nonCanonStableHistory),
      /field|canonical|modulus|Fr/i,
    );

    const forgedStableHistory = {
      ...dualRoots,
      stableSuperRoot: forgedFrBytes,
      stableLaneCounts: zeroCounts16,
      epochRing: dualRoots.epochRing.map((e, idx) =>
        idx === dualRoots.epochCursor ? { ...e, superRoot: forgedFrBytes } : e,
      ),
    };
    assert.throws(
      () => store.buildWitnessForNote(validNote, forgedStableHistory),
      /Reconstructed Merkle root mismatch/i,
    );

    const tamperedLatestHistory = {
      ...dualRoots,
      latestSuperRoot: forgedFrBytes,
      slotRing: dualRoots.slotRing.map((e, idx) =>
        idx === dualRoots.slotCursor ? { ...e, superRoot: forgedFrBytes } : e,
      ),
    };
    assert.throws(
      () => store.buildWitnessForNote(validNote, tamperedLatestHistory),
      /Reconstructed Merkle root mismatch/i,
    );

    // Caller-supplied GlobalRootHistory with short ring array or laneCounts > MAX_LEAVES_PER_LANE MUST throw
    assert.throws(
      () => store.buildWitnessForNote(validNote, { ...dualRoots, slotRing: dualRoots.slotRing.slice(0, 1) }),
      /ring cursor or count out of bounds/i,
    );
    assert.throws(
      () =>
        store.buildWitnessForNote(validNote, {
          ...dualRoots,
          stableLaneCounts: dualRoots.stableLaneCounts.map((c, i) =>
            i === 0 ? MAX_LEAVES_PER_LANE + 1n : c,
          ),
        }),
      RangeError,
    );

    // Out-of-range or non-integer laneId MUST throw RangeError (both GlobalRootHistory and RootSnapshotChoice branches)
    for (const badLane of [-1, 16, 1.5, Number.NaN]) {
      assert.throws(
        () => store.buildWitnessForNote({ ...validNote, laneId: badLane }, dualRoots),
        RangeError,
      );
      assert.throws(
        () => store.buildWitnessForNote({ ...validNote, laneId: badLane }, w0.snapshot),
        RangeError,
      );
    }

    // Direct RootSnapshotChoice: snapCount > MAX_LEAVES_PER_LANE & all-zero superRoot MUST throw RangeError
    assert.throws(
      () =>
        store.buildWitnessForNote(validNote, {
          ...w0.snapshot,
          laneCounts: w0.snapshot.laneCounts.map((c, i) => (i === 0 ? MAX_LEAVES_PER_LANE + 1n : c)),
        }),
      RangeError,
    );
    assert.throws(
      () =>
        store.buildWitnessForNote(validNote, {
          ...w0.snapshot,
          superRoot: new Uint8Array(32),
        }),
      RangeError,
    );

    // CompactWalletStore.fromJSON MUST reject any note with note.poolId !== store.poolId
    const storeWithNote = new CompactWalletStore(0);
    storeWithNote.notes.push({
      ...validNote,
      paymentId: new Uint8Array(MEMO_PAYMENT_ID_LEN),
    });
    const parsedJson = JSON.parse(storeWithNote.toJSON());
    parsedJson.notes[0].poolId = 1;
    assert.throws(
      () => CompactWalletStore.fromJSON(JSON.stringify(parsedJson)),
      /does not match store poolId/i,
    );

    // Invalid RootSnapshotChoice ringKind or ringIdx out of bounds MUST throw RangeError
    assert.throws(
      () => store.buildWitnessForNote(validNote, { ...w0.snapshot, ringKind: 2 }),
      RangeError,
    );
    assert.throws(
      () => store.buildWitnessForNote(validNote, { ...w0.snapshot, ringKind: -1 }),
      RangeError,
    );
    assert.throws(
      () =>
        store.buildWitnessForNote(validNote, {
          ...w0.snapshot,
          ringKind: ROOT_RING_SLOT,
          ringIdx: 128,
        }),
      RangeError,
    );
    assert.throws(
      () =>
        store.buildWitnessForNote(validNote, {
          ...w0.snapshot,
          ringKind: ROOT_RING_SLOT,
          ringIdx: -1,
        }),
      RangeError,
    );
    assert.throws(
      () =>
        store.buildWitnessForNote(validNote, {
          ...w0.snapshot,
          ringKind: ROOT_RING_EPOCH,
          ringIdx: 89,
        }),
      RangeError,
    );
  }

  // 6. fetchGlobalRootHistory: finalized-first + confirmed-fallback when freshly deposited note isn't finalized yet
  const { raw: finalizedOnlyLeaf0Raw } = makeSingleLaneRootHistory(0, stableLane0Root, 1n);
  const fetchCommitmentLog = [];
  const fetchFinalized = async (addrs) => {
    assert.deepEqual(addrs, [rootsPda0.address]);
    fetchCommitmentLog.push('finalized');
    return [finalizedOnlyLeaf0Raw];
  };
  const fetchConfirmed = async (addrs) => {
    assert.deepEqual(addrs, [rootsPda0.address]);
    fetchCommitmentLog.push('confirmed');
    return [dualRaw];
  };
  // Note 0 is already in finalized -> strictly 1 finalized call!
  const finOnly = await fetchGlobalRootHistory({
    fetchFinalized,
    fetchConfirmed,
    poolId: 0,
    requiredNotes: [{ laneId: 0, leafIndex: 0n }],
  });
  assert.equal(finOnly.commitment, 'finalized');
  assert.deepEqual(fetchCommitmentLog, ['finalized']);
  assert.equal(finOnly.snapshot.ringKind, ROOT_RING_EPOCH);

  // Note 1 is only in confirmed -> automatically falls back to confirmed!
  fetchCommitmentLog.length = 0;
  const confFallback = await fetchGlobalRootHistory({
    fetchFinalized,
    fetchConfirmed,
    poolId: 0,
    requiredNotes: [
      { laneId: 0, leafIndex: 0n },
      { laneId: 0, leafIndex: 1n },
    ],
  });
  assert.equal(confFallback.commitment, 'confirmed');
  assert.deepEqual(fetchCommitmentLog, ['finalized', 'confirmed']);
  assert.equal(confFallback.snapshot.ringKind, ROOT_RING_SLOT);
  assert.equal(confFallback.snapshot.ringIdx, 5);

  // 6b. Round-2 regression: tampered/non-canonical/forged unchosen snapshot MUST reject immediately
  //     in BOTH fetchGlobalRootHistory (NO silent finalized -> confirmed fallback!) and reconstructWitness
  //     (NO silent stable -> latest downgrade!).
  {
    const nonCanon = new Uint8Array(32).fill(0xff);
    const forged = frToBeBytes(777_777n);

    // Non-canonical stable + zero stableLaneCounts + genuine latest
    const downgradeNonCanonRaw = mutate((b, dv) => {
      b.set(nonCanon, RT_OFF_STABLE_SUPER_ROOT);
      b.set(nonCanon, RT_OFF_EPOCH_RING + 2 * ROOT_ENTRY_LEN);
      for (let l = 0; l < NUM_LANES; l++) {
        dv.setBigUint64(RT_OFF_STABLE_LANE_COUNTS + l * 8, 0n, true);
      }
    });

    // Forged canonical stable + zero stableLaneCounts + genuine latest
    const downgradeForgedRaw = mutate((b, dv) => {
      b.set(forged, RT_OFF_STABLE_SUPER_ROOT);
      b.set(forged, RT_OFF_EPOCH_RING + 2 * ROOT_ENTRY_LEN);
      for (let l = 0; l < NUM_LANES; l++) {
        dv.setBigUint64(RT_OFF_STABLE_LANE_COUNTS + l * 8, 0n, true);
      }
    });

    // Both snapshots forged + ALL laneCounts = 0 (selectRootSnapshotForNotes would return null -> must reject BEFORE confirmed!)
    const forgedZeroCountsRaw = mutate((b, dv) => {
      b.set(forged, RT_OFF_STABLE_SUPER_ROOT);
      b.set(forged, RT_OFF_EPOCH_RING + 2 * ROOT_ENTRY_LEN);
      b.set(forged, RT_OFF_LATEST_SUPER_ROOT);
      b.set(forged, RT_OFF_SLOT_RING + 5 * ROOT_ENTRY_LEN);
      for (let l = 0; l < NUM_LANES; l++) {
        dv.setBigUint64(RT_OFF_STABLE_LANE_COUNTS + l * 8, 0n, true);
        dv.setBigUint64(RT_OFF_LATEST_LANE_COUNTS + l * 8, 0n, true);
      }
    });

    // Valid stable covering leaf 0 + tampered non-canonical latest
    const tamperedLatestValidStableRaw = mutate((b) => {
      b.set(nonCanon, RT_OFF_LATEST_SUPER_ROOT);
      b.set(nonCanon, RT_OFF_SLOT_RING + 5 * ROOT_ENTRY_LEN);
    });

    for (const [label, badRaw] of [
      ['non-canonical stable + genuine latest', downgradeNonCanonRaw],
      ['forged stable + genuine latest', downgradeForgedRaw],
      ['tampered finalized with zero counts', forgedZeroCountsRaw],
      ['valid stable + non-canonical latest', tamperedLatestValidStableRaw],
    ]) {
      let confirmedHit = false;
      await assert.rejects(
        () =>
          fetchGlobalRootHistory({
            fetchFinalized: async () => [badRaw],
            fetchConfirmed: async () => {
              confirmedHit = true;
              return [dualRaw];
            },
            poolId: 0,
            requiredNotes: [{ laneId: 0, leafIndex: 0n }],
          }),
        /Merkle root mismatch|field|canonical|modulus|Fr/i,
        `fetchGlobalRootHistory (${label}) must reject`,
      );
      assert.equal(
        confirmedHit,
        false,
        `fetchGlobalRootHistory (${label}) must NOT silently fall back to confirmed`,
      );

      await assert.rejects(
        () =>
          reconstructWitness({
            fetchBatch: async (addrs) =>
              addrs.map((a) => {
                if (a === rootsPda0.address) return badRaw;
                if (a === sub0Addr) return sub0TwoLeaves;
                return null;
              }),
            poolId: 0,
            laneId: 0,
            leafIdx: 0n,
            privacyMode: 'fast',
          }),
        /Merkle root mismatch|field|canonical|modulus|Fr/i,
        `reconstructWitness (${label}) must reject`,
      );
    }

    // Caller-supplied rootHistory with OOB cursor/count or laneCounts > MAX_LEAVES_PER_LANE rejected in reconstructWitness
    await assert.rejects(
      () =>
        reconstructWitness({
          fetchBatch: fetchDual,
          poolId: 0,
          laneId: 0,
          leafIdx: 0n,
          rootHistory: { ...dualRoots, slotCursor: dualRoots.slotCount },
          privacyMode: 'fast',
        }),
      /ring cursor or count out of bounds/i,
    );
    await assert.rejects(
      () =>
        reconstructWitness({
          fetchBatch: fetchDual,
          poolId: 0,
          laneId: 0,
          leafIdx: 0n,
          rootHistory: {
            ...dualRoots,
            latestLaneCounts: dualRoots.latestLaneCounts.map((c, i) =>
              i === 0 ? MAX_LEAVES_PER_LANE + 1n : c,
            ),
          },
          privacyMode: 'fast',
        }),
      RangeError,
    );
  }

  // 7. Zero-Crank Auto-OpenPage planner (`planAutoOpenPages` & `buildAutoOpenPageInstructions`)
  const freshPlan = planAutoOpenPages({
    poolId: 0,
    laneId: 0,
    nextLeaf: 0n,
    nfCount: 0n,
    numOutputs: 1,
    numNfs: 1,
  });
  assert.equal(freshPlan.length, 0);

  // Exact rollover boundaries: nextLeaf=96 (memo page 1)
  const rolloverMemo = planAutoOpenPages({
    poolId: 0,
    laneId: 2,
    nextLeaf: BigInt(MEMO_NOTES_PER_PAGE),
    nfCount: 0n,
    numOutputs: 1,
    numNfs: 0,
  });
  assert.deepEqual(
    rolloverMemo.map((t) => [t.pageKind, t.pageSeq]),
    [[OPEN_PAGE_KIND_MEMO, 1n]],
  );

  // >= 90% headroom thresholds: subRem <= 26, memoRem <= 10, nfRem <= 60, subrootSlot >= 280
  const nearSubAndMemo = planAutoOpenPages({
    poolId: 0,
    laneId: 1,
    nextLeaf: BigInt(SUBTREE_LEAVES - AUTO_OPEN_SUBTREE_REM_THRESHOLD), // 230: subRem=26, memoRem=58
    nfCount: BigInt(NF_PER_PAGE - AUTO_OPEN_NF_REM_THRESHOLD), // 540: nfRem=60
    numOutputs: 1,
    numNfs: 1,
  });
  assert.deepEqual(
    nearSubAndMemo.map((t) => [t.pageKind, t.pageSeq]),
    [
      [OPEN_PAGE_KIND_SUBTREE, 1n],
      [OPEN_PAGE_KIND_NULLIFIER, 1n],
    ],
  );

  // Subroot >= 90% threshold (subrootSlot = 280 -> nextLeaf = 280 * 256)
  const nearSubroot = planAutoOpenPages({
    poolId: 0,
    laneId: 0,
    nextLeaf: BigInt(AUTO_OPEN_SUBROOT_SLOT_THRESHOLD) * BigInt(SUBTREE_LEAVES),
    nfCount: 0n,
    numOutputs: 1,
    numNfs: 0,
  });
  assert.equal(
    nearSubroot.some((t) => t.pageKind === OPEN_PAGE_KIND_SUBROOT && t.pageSeq === 1n),
    true,
  );
  assert.equal(
    nearSubroot.some((t) => t.pageKind === OPEN_PAGE_KIND_SUBTREE && t.pageSeq === BigInt(AUTO_OPEN_SUBROOT_SLOT_THRESHOLD)),
    true,
  );

  // Memo >= 90% threshold (memoRem = 10 -> nextLeaf = 86)
  const nearMemo = planAutoOpenPages({
    poolId: 0,
    laneId: 1,
    nextLeaf: BigInt(MEMO_NOTES_PER_PAGE - AUTO_OPEN_MEMO_REM_THRESHOLD),
    nfCount: 0n,
    numOutputs: 1,
    numNfs: 0,
  });
  assert.deepEqual(
    nearMemo.map((t) => [t.pageKind, t.pageSeq]),
    [[OPEN_PAGE_KIND_MEMO, 1n]],
  );

  // existingPages filters out already-initialized pages at simultaneous subtree+memo rollover (lcm(256,96)-1 = 767)
  const filtered = planAutoOpenPages({
    poolId: 0,
    laneId: 1,
    nextLeaf: 767n,
    nfCount: BigInt(NF_PER_PAGE - 1),
    numOutputs: 1,
    numNfs: 1,
    existingPages: new Set([deriveSubtreePdaSync(0, 1, 3n).address]),
  });
  assert.equal(
    filtered.some((t) => t.pageKind === OPEN_PAGE_KIND_SUBTREE),
    false,
  );
  assert.equal(
    filtered.some((t) => t.pageKind === OPEN_PAGE_KIND_MEMO && t.pageSeq === 8n),
    true,
  );
  assert.equal(
    filtered.some((t) => t.pageKind === OPEN_PAGE_KIND_NULLIFIER && t.pageSeq === 1n),
    true,
  );

  const withdrawOnlyPlan = planAutoOpenPages({
    poolId: 0,
    laneId: 1,
    nextLeaf: BigInt(SUBTREE_LEAVES - 1),
    nfCount: BigInt(NF_PER_PAGE - AUTO_OPEN_NF_REM_THRESHOLD),
    numOutputs: 0,
    numNfs: 1,
  });
  assert.deepEqual(
    withdrawOnlyPlan.map((t) => [t.pageKind, t.pageSeq]),
    [[OPEN_PAGE_KIND_NULLIFIER, 1n]],
  );

  const payerPubkey = deriveDefiSessionKeypair(new Uint8Array(32).fill(0x55), 0).pubkeyBase58;
  const autoIxs = buildAutoOpenPageInstructions({
    payer: payerPubkey,
    poolId: 0,
    laneId: 1,
    nextLeaf: BigInt(SUBTREE_LEAVES - AUTO_OPEN_SUBTREE_REM_THRESHOLD),
    nfCount: BigInt(NF_PER_PAGE - AUTO_OPEN_NF_REM_THRESHOLD),
    numOutputs: 1,
    numNfs: 1,
  });
  assert.equal(autoIxs.length, 2);
  assert.equal(autoIxs[0].data[0], TAG_OPEN_PAGE);
  assert.equal(autoIxs[0].data[1], OPEN_PAGE_KIND_SUBTREE);
  assert.equal(autoIxs[1].data[1], OPEN_PAGE_KIND_NULLIFIER);

  // True MAX_LEAVES_PER_LANE (4^18 = 68,719,476,736) ceiling in planAutoOpenPages:
  // - SubtreePage #4096 (leaf 1,048,575 / 1,048,576) MUST still be emitted!
  const at4096Lookahead = planAutoOpenPages({
    poolId: 0,
    laneId: 0,
    nextLeaf: 4096n * 256n - 1n,
    nfCount: 0n,
    numOutputs: 1,
    numNfs: 0,
  });
  assert.equal(
    at4096Lookahead.some((t) => t.pageKind === OPEN_PAGE_KIND_SUBTREE && t.pageSeq === 4096n),
    true,
    'SubtreePage #4096 MUST still be emitted (true MAX_LEAVES_PER_LANE = 4^18, not 2^20)',
  );

  // - Last valid pages (Subtree #268_435_455, Subroot #894_784, Memo #715_827_882) ARE emitted
  const maxSubPages = MAX_LEAVES_PER_LANE / BigInt(SUBTREE_LEAVES); // 268_435_456n
  const maxSrPages = (maxSubPages + BigInt(SUBROOTS_PER_PAGE) - 1n) / BigInt(SUBROOTS_PER_PAGE); // 894_785n
  const maxMemoPages = (MAX_LEAVES_PER_LANE + BigInt(MEMO_NOTES_PER_PAGE) - 1n) / BigInt(MEMO_NOTES_PER_PAGE); // 715_827_883n
  assert.equal(maxSubPages, 268_435_456n);
  assert.equal(maxSrPages, 894_785n);
  assert.equal(maxMemoPages, 715_827_883n);

  const lastValidSub = planAutoOpenPages({
    poolId: 0,
    laneId: 0,
    nextLeaf: (maxSubPages - 1n) * BigInt(SUBTREE_LEAVES),
    nfCount: 0n,
    numOutputs: 1,
    numNfs: 0,
  });
  assert.equal(
    lastValidSub.some((t) => t.pageKind === OPEN_PAGE_KIND_SUBTREE && t.pageSeq === maxSubPages - 1n),
    true,
  );

  const lastValidSr = planAutoOpenPages({
    poolId: 0,
    laneId: 0,
    nextLeaf:
      ((maxSrPages - 2n) * BigInt(SUBROOTS_PER_PAGE) + BigInt(AUTO_OPEN_SUBROOT_SLOT_THRESHOLD)) *
      BigInt(SUBTREE_LEAVES),
    nfCount: 0n,
    numOutputs: 1,
    numNfs: 0,
  });
  assert.equal(
    lastValidSr.some((t) => t.pageKind === OPEN_PAGE_KIND_SUBROOT && t.pageSeq === maxSrPages - 1n),
    true,
  );

  const lastValidMemo = planAutoOpenPages({
    poolId: 0,
    laneId: 0,
    nextLeaf: (maxMemoPages - 1n) * BigInt(MEMO_NOTES_PER_PAGE),
    nfCount: 0n,
    numOutputs: 1,
    numNfs: 0,
  });
  assert.equal(
    lastValidMemo.some((t) => t.pageKind === OPEN_PAGE_KIND_MEMO && t.pageSeq === maxMemoPages - 1n),
    true,
  );

  // - At MAX_LEAVES_PER_LANE - 1: unreachable Subtree #268_435_456 / Subroot #894_785 / Memo #715_827_883 MUST NOT be emitted!
  for (const numOutputs of [1, 100]) {
    const atMaxMinus1 = planAutoOpenPages({
      poolId: 0,
      laneId: 0,
      nextLeaf: MAX_LEAVES_PER_LANE - 1n,
      nfCount: 0n,
      numOutputs,
      numNfs: 0,
    });
    assert.equal(atMaxMinus1.length, 0);
  }

  // - At MAX_LEAVES_PER_LANE: skip ALL output pages while still planning NullifierPage
  const atMaxLeaf = planAutoOpenPages({
    poolId: 0,
    laneId: 0,
    nextLeaf: MAX_LEAVES_PER_LANE,
    nfCount: BigInt(NF_PER_PAGE - AUTO_OPEN_NF_REM_THRESHOLD),
    numOutputs: 1,
    numNfs: 1,
  });
  assert.deepEqual(
    atMaxLeaf.map((t) => [t.pageKind, t.pageSeq]),
    [[OPEN_PAGE_KIND_NULLIFIER, 1n]],
  );

  // 8. Tight CU limit helpers match finalized empirical constants + OpenPage/ATA/T22-leg headroom
  assert.equal(CU_LIMIT_INIT_POOL, 45_000);
  assert.equal(CU_LIMIT_INIT_LANE, 75_000);
  assert.equal(CU_LIMIT_INIT_ROOT_HISTORY, 75_000);
  assert.equal(CU_LIMIT_OPEN_PAGE, 40_000);
  assert.equal(CU_LIMIT_DEPOSIT, 75_000);
  assert.equal(CU_LIMIT_DEPOSIT_HOOK, 140_000);
  assert.equal(CU_LIMIT_TRANSACT_PRIVATE, 235_000);
  assert.equal(CU_LIMIT_TRANSACT_FULL_EXIT, 165_000);
  assert.equal(CU_LIMIT_TRANSACT_WITHDRAW, 255_000);
  assert.equal(CU_LIMIT_TRANSACT_WITHDRAW_HOOK, 295_000);
  assert.equal(CU_LIMIT_EXEC_VIA_ESCROW_BASE, 285_000);

  assert.equal(recommendedDepositCuLimit({}), 75_000);
  assert.equal(recommendedDepositCuLimit({ hasTransferHook: true, openPageCount: 2 }), 220_000);
  assert.equal(
    recommendedDepositCuLimit({ openPageCount: 1, createAtaCount: 1, createToken2022AtaCount: 1 }),
    75_000 + 40_000 + 30_000 + 45_000,
  );
  assert.equal(recommendedTransactCuLimit({ assetMode: ASSET_MODE_PRIVATE }), 235_000);
  assert.equal(recommendedTransactCuLimit({ assetMode: ASSET_MODE_PUBLIC }), 255_000);
  assert.equal(recommendedTransactCuLimit({ assetMode: ASSET_MODE_PUBLIC, outputMask: 0 }), 165_000);
  assert.equal(
    recommendedTransactCuLimit({ assetMode: ASSET_MODE_PUBLIC, hasTransferHook: true, openPageCount: 1 }),
    335_000,
  );
  assert.equal(
    recommendedTransactCuLimit({
      assetMode: ASSET_MODE_PUBLIC,
      outputMask: 0b011,
      createAtaCount: 1,
      createToken2022AtaCount: 1,
    }),
    255_000 + 30_000 + 45_000,
  );
  assert.equal(
    recommendedExecViaEscrowCuLimit({ routerCuLimit: 300_000, openPageCount: 2 }),
    285_000 + 300_000 + 80_000,
  );
  assert.equal(
    recommendedExecViaEscrowCuLimit({
      routerCuLimit: 300_000,
      hasToken2022Leg: true,
      openPageCount: 1,
      createAtaCount: 1,
      createToken2022AtaCount: 2,
    }),
    285_000 + 25_000 + 300_000 + 40_000 + 30_000 + 90_000,
  );
  assert.equal(
    recommendedExecViaEscrowCuLimit({
      routerCuLimit: 1_300_000,
      hasToken2022Leg: true,
      openPageCount: 4,
      createToken2022AtaCount: 2,
    }),
    1_400_000,
  );

  // 9. UpdatePool params (22 B) & InitRootHistory (13 B, 4 + activeLanes accounts)
  const initRhIx = buildInitRootHistoryInstruction({
    authority: payerPubkey,
    poolId: 0,
    activeLanes: 4,
    rootEpochInterval: 32n,
  });
  assert.equal(initRhIx.data.byteLength, 13);
  assert.equal(initRhIx.data[0], TAG_INIT_ROOT_HISTORY);
  assert.equal(initRhIx.accounts.length, 8);
  assert.equal(initRhIx.accounts[2].pubkey, rootsPda0.address);
  assert.equal(initRhIx.accounts[2].isWritable, true);

  const updParamsIx = buildUpdatePoolInstruction({
    signer: payerPubkey,
    poolId: 0,
    action: { kind: 'params', noteRentFee: 1_500_000n, nfRentFee: 500_000n },
  });
  assert.equal(updParamsIx.data.byteLength, 22);
  assert.equal(updParamsIx.data[0], TAG_UPDATE_POOL);
  assert.equal(updParamsIx.data[5], UPDATE_POOL_PARAMS);
});

test('v1.3.0 Round-3 audit regressions: GlobalRootHistory full invariants, safe TS shape guards, validated pruning & recordVerifiedMemo bounds', async () => {
  const rootsPda0 = deriveRootsPdaSync(0);
  const sub0Addr = deriveSubtreePdaSync(0, 0, 0n).address;
  const viewSk = new Uint8Array(32).fill(0x63);

  const leaf0 = 1111n;
  const leaf1 = 2222n;
  const stableLane0Root = computeLaneRootFromLeaves([leaf0]);
  const latestLane0Root = computeLaneRootFromLeaves([leaf0, leaf1]);
  const stableLaneRoots = new Array(NUM_LANES).fill(ZERO_HASHES_4ARY[18]);
  stableLaneRoots[0] = stableLane0Root;
  const latestLaneRoots = new Array(NUM_LANES).fill(ZERO_HASHES_4ARY[18]);
  latestLaneRoots[0] = latestLane0Root;
  const stableLaneCounts = new Array(NUM_LANES).fill(0n);
  stableLaneCounts[0] = 1n;
  const latestLaneCounts = new Array(NUM_LANES).fill(0n);
  latestLaneCounts[0] = 2n;

  const { roots: validRoots, raw: validRaw } = makeSyntheticRootHistory({
    poolId: 0,
    laneRoots: latestLaneRoots,
    laneCounts: latestLaneCounts,
    stableLaneRoots,
    stableLaneCounts,
    slotCursor: 5,
    slotCount: 6,
    epochCursor: 2,
    epochCount: 3,
    latestSlot: 130n,
    stableSlot: 96n,
    epochInterval: 32n,
  });
  const sub0TwoLeaves = makeSubtreePage(0, 0n, [leaf0, leaf1]);
  const validSnap = selectRootSnapshotForNotes(validRoots, [{ laneId: 0, leafIndex: 0n }]);
  assert.ok(validSnap);
  assert.equal(validSnap.ringKind, ROOT_RING_EPOCH);

  const mutateRaw = (fn) => {
    const copy = validRaw.slice();
    fn(copy, new DataView(copy.buffer));
    return copy;
  };

  // Helper asserting a clean Error/RangeError is thrown (NEVER an uncaught TypeError or ReferenceError!)
  const assertCleanError = (fn, label) => {
    let caught = null;
    try {
      fn();
    } catch (e) {
      caught = e;
    }
    assert.ok(caught instanceof Error, `${label}: expected Error to be thrown`);
    assert.equal(caught instanceof TypeError, false, `${label}: must NOT throw TypeError (got ${caught})`);
    assert.equal(caught instanceof ReferenceError, false, `${label}: must NOT throw ReferenceError (got ${caught})`);
  };

  // 1. Finding #1 HIGH: 8-byte stable downgrade, 16-byte finalized fallback, header & monotonicity violations
  const eightByteDowngradeRaw = mutateRaw((_, dv) => {
    dv.setBigUint64(RT_OFF_STABLE_LANE_COUNTS, 0n, true);
  });
  const sixteenByteFallbackRaw = mutateRaw((_, dv) => {
    dv.setBigUint64(RT_OFF_STABLE_LANE_COUNTS, 0n, true);
    dv.setBigUint64(RT_OFF_LATEST_LANE_COUNTS, 0n, true);
  });
  const stableGtLatestCntRaw = mutateRaw((_, dv) => {
    dv.setBigUint64(RT_OFF_STABLE_LANE_COUNTS, 999n, true);
  });
  const equalCntDiffRootRaw = mutateRaw((_, dv) => {
    dv.setBigUint64(RT_OFF_STABLE_LANE_COUNTS, 2n, true);
  });
  const stableGtLatestSlotRaw = mutateRaw((_, dv) => {
    dv.setBigUint64(RT_OFF_STABLE_SLOT, 200n, true);
    dv.setBigUint64(RT_OFF_EPOCH_RING + 2 * ROOT_ENTRY_LEN + 32, 200n, true);
    dv.setBigUint64(RT_OFF_STABLE_EPOCH_ID, 200n / 32n, true);
  });
  const badSlotRingSlotRaw = mutateRaw((_, dv) => {
    dv.setBigUint64(RT_OFF_SLOT_RING + 5 * ROOT_ENTRY_LEN + 32, 129n, true);
  });
  const badEpochRingSlotRaw = mutateRaw((_, dv) => {
    dv.setBigUint64(RT_OFF_EPOCH_RING + 2 * ROOT_ENTRY_LEN + 32, 95n, true);
  });
  const badStableEpochIdRaw = mutateRaw((_, dv) => {
    dv.setBigUint64(RT_OFF_STABLE_EPOCH_ID, 99n, true);
  });

  for (const [label, badRaw] of [
    ['8-byte stable_lane_counts[0]=0 downgrade', eightByteDowngradeRaw],
    ['16-byte finalized counts=0 fallback', sixteenByteFallbackRaw],
    ['stable_lane_counts > latest_lane_counts', stableGtLatestCntRaw],
    ['equal counts with differing lane roots', equalCntDiffRootRaw],
    ['stable_slot > latest_slot', stableGtLatestSlotRaw],
    ['slotRing[slotCursor].slot mismatch', badSlotRingSlotRaw],
    ['epochRing[epochCursor].slot mismatch', badEpochRingSlotRaw],
    ['wrong stableEpochId', badStableEpochIdRaw],
  ]) {
    const decodedBad = decodeGlobalRootHistory(badRaw);
    assertCleanError(() => validateGlobalRootHistory(decodedBad, 0), `validateGlobalRootHistory (${label})`);

    let confirmedHit = false;
    await assert.rejects(
      () =>
        fetchGlobalRootHistory({
          fetchFinalized: async () => [badRaw],
          fetchConfirmed: async () => {
            confirmedHit = true;
            return [validRaw];
          },
          poolId: 0,
          requiredNotes: [{ laneId: 0, leafIndex: 0n }],
        }),
      Error,
      `fetchGlobalRootHistory (${label}) must reject`,
    );
    assert.equal(
      confirmedHit,
      false,
      `fetchGlobalRootHistory (${label}) must NOT silently fall back to confirmed`,
    );

    const testNk = new Uint8Array(32).fill(0x11);
    for (const privacyMode of ['strict', 'fast']) {
      await assert.rejects(
        () =>
          reconstructWitness({
            fetchBatch: async (addrs) =>
              addrs.map((a) => {
                if (a === rootsPda0.address) return badRaw;
                if (a === sub0Addr) return sub0TwoLeaves;
                return null;
              }),
            poolId: 0,
            laneId: 0,
            leafIdx: 0n,
            privacyMode,
            nk: privacyMode === 'strict' ? testNk : undefined,
          }),
        Error,
        `reconstructWitness (${label}, ${privacyMode}) must reject`,
      );
    }
  }

  // Direct selectRootSnapshotForNotes hard preconditions: zero silent stable -> latest downgrade & NaN rejection!
  assert.equal(
    selectRootSnapshotForNotes(decodeGlobalRootHistory(eightByteDowngradeRaw), [{ laneId: 0, leafIndex: 0n }]),
    null,
  );
  assert.equal(
    selectRootSnapshotForNotes(decodeGlobalRootHistory(stableGtLatestCntRaw), [{ laneId: 0, leafIndex: 0n }]),
    null,
  );
  assert.equal(
    selectRootSnapshotForNotes(decodeGlobalRootHistory(equalCntDiffRootRaw), [{ laneId: 0, leafIndex: 0n }]),
    null,
  );
  assert.equal(
    selectRootSnapshotForNotes(decodeGlobalRootHistory(stableGtLatestSlotRaw), [{ laneId: 0, leafIndex: 0n }]),
    null,
  );
  assert.equal(
    selectRootSnapshotForNotes(decodeGlobalRootHistory(badSlotRingSlotRaw), [{ laneId: 0, leafIndex: 0n }]),
    null,
  );
  assert.equal(
    selectRootSnapshotForNotes(decodeGlobalRootHistory(badEpochRingSlotRaw), [{ laneId: 0, leafIndex: 0n }]),
    null,
  );
  assert.equal(
    selectRootSnapshotForNotes(
      {
        ...validRoots,
        epochRing: validRoots.epochRing.map((e, i) =>
          i === validRoots.epochCursor ? { ...e, superRoot: new Uint8Array(32).fill(1) } : e,
        ),
      },
      [{ laneId: 0, leafIndex: 0n }],
    ),
    null,
  );
  assert.equal(
    selectRootSnapshotForNotes(
      {
        ...validRoots,
        stableSuperRoot: new Uint8Array(32),
        epochRing: validRoots.epochRing.map((e, i) =>
          i === validRoots.epochCursor ? { ...e, superRoot: new Uint8Array(32) } : e,
        ),
      },
      [{ laneId: 0, leafIndex: 0n }],
    ),
    null,
  );
  for (const field of ['slotCount', 'slotCursor', 'epochCount', 'epochCursor']) {
    assert.equal(
      selectRootSnapshotForNotes({ ...validRoots, [field]: Number.NaN }, [{ laneId: 0, leafIndex: 0n }]),
      null,
      `selectRootSnapshotForNotes must return null on NaN ${field}`,
    );
    assert.equal(
      selectRootSnapshotForNotes({ ...validRoots, [field]: 1.5 }, [{ laneId: 0, leafIndex: 0n }]),
      null,
      `selectRootSnapshotForNotes must return null on non-integer ${field}`,
    );
  }

  // Caller-supplied epochInterval == 0 or > MAX_ROOT_EPOCH_INTERVAL rejected by validateGlobalRootHistory
  assertCleanError(
    () => validateGlobalRootHistory({ ...validRoots, epochInterval: 0n }, 0),
    'epochInterval=0n',
  );
  assertCleanError(
    () => validateGlobalRootHistory({ ...validRoots, epochInterval: MAX_ROOT_EPOCH_INTERVAL + 1n }, 0),
    'epochInterval>MAX',
  );

  // 2. Finding #2 MEDIUM: malformed/null GlobalRootHistory & RootSnapshotChoice never throw TypeError!
  for (const [label, fn] of [
    ['validateGlobalRootHistory(null, 0)', () => validateGlobalRootHistory(null, 0)],
    ['validateGlobalRootHistory(undefined, 0)', () => validateGlobalRootHistory(undefined, 0)],
    ['validateGlobalRootHistory(valid, -1)', () => validateGlobalRootHistory(validRoots, -1)],
    ['validateGlobalRootHistory(poolId=-1, -1)', () => validateGlobalRootHistory({ ...validRoots, poolId: -1 }, -1)],
    ['validateGlobalRootHistory(poolId=NaN, 0)', () => validateGlobalRootHistory({ ...validRoots, poolId: Number.NaN }, 0)],
    ['validateGlobalRootHistory(slotRing=null)', () => validateGlobalRootHistory({ ...validRoots, slotRing: null }, 0)],
    ['validateGlobalRootHistory(epochRing=null)', () => validateGlobalRootHistory({ ...validRoots, epochRing: null }, 0)],
    ['validateGlobalRootHistory(latestSuperRoot=null)', () => validateGlobalRootHistory({ ...validRoots, latestSuperRoot: null }, 0)],
    ['validateGlobalRootHistory(stableSuperRoot=null)', () => validateGlobalRootHistory({ ...validRoots, stableSuperRoot: null }, 0)],
    ['validateGlobalRootHistory(latestLaneRoots=null)', () => validateGlobalRootHistory({ ...validRoots, latestLaneRoots: null }, 0)],
    ['validateGlobalRootHistory(stableLaneCounts=null)', () => validateGlobalRootHistory({ ...validRoots, stableLaneCounts: null }, 0)],
    ['validateRootSnapshotChoice(null)', () => validateRootSnapshotChoice(null)],
    ['validateRootSnapshotChoice(undefined)', () => validateRootSnapshotChoice(undefined)],
    ['validateRootSnapshotChoice(superRoot=null)', () => validateRootSnapshotChoice({ ...validSnap, superRoot: null })],
    ['validateRootSnapshotChoice(laneRoots=null)', () => validateRootSnapshotChoice({ ...validSnap, laneRoots: null })],
    ['validateRootSnapshotChoice(laneCounts=null)', () => validateRootSnapshotChoice({ ...validSnap, laneCounts: null })],
    [
      'validateRootSnapshotChoice(laneRoots[0]=null)',
      () => validateRootSnapshotChoice({ ...validSnap, laneRoots: validSnap.laneRoots.map((r, i) => (i === 0 ? null : r)) }),
    ],
    [
      'validateRootSnapshotChoice(count=0 with non-Z18 root)',
      () => validateRootSnapshotChoice({ ...validSnap, laneCounts: validSnap.laneCounts.map((c, i) => (i === 0 ? 0n : c)) }),
    ],
    [
      'validateRootSnapshotChoice(forged superRoot)',
      () => validateRootSnapshotChoice({ ...validSnap, superRoot: frToBeBytes(123_456n) }),
    ],
  ]) {
    assertCleanError(fn, label);
  }

  // selectRootSnapshotForNotes returns null cleanly on null/malformed inputs (never TypeError!)
  for (const [label, h, notes] of [
    ['null history', null, [{ laneId: 0, leafIndex: 0n }]],
    ['null notes', validRoots, null],
    ['null note element', validRoots, [null]],
    ['null epochRing', { ...validRoots, epochRing: null }, [{ laneId: 0, leafIndex: 0n }]],
    ['null slotRing', { ...validRoots, slotRing: null }, [{ laneId: 0, leafIndex: 0n }]],
    ['null stableSuperRoot', { ...validRoots, stableSuperRoot: null }, [{ laneId: 0, leafIndex: 0n }]],
    ['null latestSuperRoot', { ...validRoots, latestSuperRoot: null }, [{ laneId: 0, leafIndex: 0n }]],
    ['null stableLaneCounts', { ...validRoots, stableLaneCounts: null }, [{ laneId: 0, leafIndex: 0n }]],
    ['null latestLaneCounts', { ...validRoots, latestLaneCounts: null }, [{ laneId: 0, leafIndex: 0n }]],
    ['null stableLaneRoots', { ...validRoots, stableLaneRoots: null }, [{ laneId: 0, leafIndex: 0n }]],
    ['null latestLaneRoots', { ...validRoots, latestLaneRoots: null }, [{ laneId: 0, leafIndex: 0n }]],
  ]) {
    assert.equal(selectRootSnapshotForNotes(h, notes), null, `selectRootSnapshotForNotes (${label}) must return null`);
  }

  // CompactWalletStore.buildWitnessForNote & pruneSealedBeforeSnapshot & syncCompactStoreWithRpc
  const store = new CompactWalletStore(0);
  store.lanes[0].frontierSubSeq = 0n;
  store.lanes[0].frontierLeaves = [frToBeBytes(leaf0), frToBeBytes(leaf1)];
  store.lanes[0].prevSealedSubSeq = 0n;
  store.lanes[0].prevSealedLeaves = Array.from({ length: SUBTREE_LEAVES }, () => frToBeBytes(leaf0));
  const validNote = {
    poolId: 0,
    laneId: 0,
    leafIndex: 0n,
    globalLeafIndex: 0n,
    mint: new Uint8Array(32),
    amount: 100n,
    tweak: new Uint8Array(32),
    blinding: new Uint8Array(32),
    stealthOwner: new Uint8Array(32),
    commitment: frToBeBytes(leaf0),
    nullifier: new Uint8Array(32),
    paymentId: new Uint8Array(MEMO_PAYMENT_ID_LEN),
    isDynamic: false,
    spent: false,
    frozenIntraSiblings: null,
    frozenIntraPositions: null,
  };

  for (const [label, badSrc] of [
    ['null', null],
    ['undefined', undefined],
    ['superRoot=null', { ...validSnap, superRoot: null }],
    ['laneRoots=null', { ...validSnap, laneRoots: null }],
    ['laneCounts=null', { ...validSnap, laneCounts: null }],
    ['laneRoots[0]=null', { ...validSnap, laneRoots: validSnap.laneRoots.map((r, i) => (i === 0 ? null : r)) }],
    ['count=0 with non-Z18 root', { ...validSnap, laneCounts: validSnap.laneCounts.map((c, i) => (i === 0 ? 0n : c)) }],
  ]) {
    assertCleanError(() => store.buildWitnessForNote(validNote, badSrc), `buildWitnessForNote(${label})`);
    assertCleanError(() => store.pruneSealedBeforeSnapshot(badSrc), `pruneSealedBeforeSnapshot(${label})`);
  }

  // Wrong-pool GlobalRootHistory must NOT prune prevSealedLeaves (and must throw clean Error)
  const wrongPoolHighCounts = makeSyntheticRootHistory({
    poolId: 1,
    laneRoots: latestLaneRoots,
    laneCounts: latestLaneCounts.map((c, i) => (i === 0 ? 512n : c)),
  }).roots;
  assertCleanError(
    () => store.pruneSealedBeforeSnapshot(wrongPoolHighCounts),
    'pruneSealedBeforeSnapshot(wrong poolId)',
  );
  assert.equal(store.lanes[0].prevSealedSubSeq, 0n, 'wrong-pool history must not prune prevSealedSubSeq');
  assert.equal(store.lanes[0].prevSealedLeaves.length, SUBTREE_LEAVES);

  // syncCompactStoreWithRpc rejects malformed / wrong-pool latestRootHistory cleanly (no TypeError, no pruning!)
  const alice = deriveKeysFromSeed(new Uint8Array(32).fill(0x9a));
  const fvk = exportFullViewingKey(alice);
  for (const badLatest of [null, wrongPoolHighCounts, { ...validSnap, laneRoots: null }]) {
    let caught = null;
    try {
      await syncCompactStoreWithRpc({
        store,
        fvk,
        fetchBatch: async () => [],
        latestRootHistory: badLatest,
      });
    } catch (e) {
      caught = e;
    }
    assert.ok(caught instanceof Error, 'syncCompactStoreWithRpc must reject bad latestRootHistory');
    assert.equal(caught instanceof TypeError, false, `syncCompactStoreWithRpc must not throw TypeError (got ${caught})`);
  }
  assert.equal(store.lanes[0].prevSealedSubSeq, 0n);

  // 3. Finding #3 LOW: recordVerifiedMemo leafIdx < MAX_LEAVES_PER_LANE & integer laneId guards
  const dummyDecrypted = {
    tweak: 1n,
    blinding: 2n,
    amount: 100n,
    mint: new Uint8Array(32),
    paymentId: new Uint8Array(MEMO_PAYMENT_ID_LEN),
    isDynamic: false,
  };
  const cmBe = frToBeBytes(leaf0);
  for (const badLeafIdx of [-1n, MAX_LEAVES_PER_LANE, MAX_LEAVES_PER_LANE + 1n, 0, Number.NaN, null]) {
    assert.throws(
      () => store.recordVerifiedMemo({ fvk, laneId: 0, leafIdx: badLeafIdx, decrypted: dummyDecrypted, cmBe }),
      RangeError,
      `recordVerifiedMemo must reject leafIdx=${String(badLeafIdx)}`,
    );
  }
  for (const badLaneId of [-1, NUM_LANES, 1.5, Number.NaN]) {
    assert.throws(
      () => store.recordVerifiedMemo({ fvk, laneId: badLaneId, leafIdx: 0n, decrypted: dummyDecrypted, cmBe }),
      RangeError,
      `recordVerifiedMemo must reject laneId=${String(badLaneId)}`,
    );
    assert.throws(
      () => store.freezeOwnedNotesInSubtreePage(badLaneId, 0n, []),
      RangeError,
      `freezeOwnedNotesInSubtreePage must reject laneId=${String(badLaneId)}`,
    );
    assert.throws(
      () => store.ingestNullifierPages({ laneId: badLaneId, nfPages: [] }),
      RangeError,
      `ingestNullifierPages must reject laneId=${String(badLaneId)}`,
    );
    assert.throws(
      () => store.ingestLanePages({ fvk, laneId: badLaneId, subtreePages: [], memoPages: [], nfPages: [] }),
      RangeError,
      `ingestLanePages must reject laneId=${String(badLaneId)}`,
    );
  }
  assert.equal(store.notes.length, 0);

  // 4. R4 Finding #1 (HIGH): biconditional count <-> root invariants block 1-byte downgrade & 2-byte pruning DoS
  const rhSameRoot = makeSyntheticRootHistory({
    poolId: 0,
    laneRoots: latestLaneRoots,
    laneCounts: latestLaneCounts.map((c, i) => (i === 0 ? 6n : c)),
    stableLaneRoots: latestLaneRoots,
    stableLaneCounts: latestLaneCounts.map((c, i) => (i === 0 ? 6n : c)),
  }).roots;
  // Valid equal counts + equal roots works
  validateGlobalRootHistory(rhSameRoot, 0);
  // 1-byte decrement: sc = 5 < lc = 6 while stableLaneRoots[0] == latestLaneRoots[0]
  const oneByteDowngrade = {
    ...rhSameRoot,
    stableLaneCounts: rhSameRoot.stableLaneCounts.map((c, i) => (i === 0 ? 5n : c)),
  };
  assertCleanError(() => validateGlobalRootHistory(oneByteDowngrade, 0), '1-byte sc < lc with sr == lr');
  assert.equal(selectRootSnapshotForNotes(oneByteDowngrade, [{ laneId: 0, leafIndex: 5n }]), null);

  // 2-byte inflation on empty lane (root == ZERO_HASHES_4ARY[18] with count > 0)
  const twoByteZeroRoot = {
    ...rhSameRoot,
    stableLaneCounts: rhSameRoot.stableLaneCounts.map((c, i) => (i === 1 ? 256n : c)),
    latestLaneCounts: rhSameRoot.latestLaneCounts.map((c, i) => (i === 1 ? 300n : c)),
  };
  assertCleanError(() => validateGlobalRootHistory(twoByteZeroRoot, 0), 'count > 0 with ZERO_HASHES_4ARY[18]');
  assert.equal(selectRootSnapshotForNotes(twoByteZeroRoot, [{ laneId: 0, leafIndex: 0n }]), null);
  assertCleanError(
    () =>
      validateRootSnapshotChoice({
        ...validSnap,
        laneCounts: validSnap.laneCounts.map((c, i) => (i === 1 ? 1n : c)),
      }),
    'RootSnapshotChoice count > 0 with ZERO_HASHES_4ARY[18]',
  );

  // 5. R4 Finding #2 (LOW): invalid privacyMode fails closed with RangeError (never silently disables strict)
  for (const badMode of ['STRICT', 'invalid', '', 123, null]) {
    await assert.rejects(
      () =>
        syncCompactStoreWithRpc({
          store,
          fvk,
          fetchBatch: async () => [],
          privacyMode: badMode,
        }),
      RangeError,
      `syncCompactStoreWithRpc must reject privacyMode=${String(badMode)}`,
    );
    await assert.rejects(
      () =>
        reconstructWitness({
          fetchBatch: async () => [],
          poolId: 0,
          laneId: 0,
          leafIdx: 0n,
          rootSnapshot: validSnap,
          privacyMode: badMode,
        }),
      RangeError,
      `reconstructWitness must reject privacyMode=${String(badMode)}`,
    );
  }

  // 6. R4 Finding #3 (LOW): verifySelectiveDisclosureProof returns false (never throws TypeError) on malformed inputs
  const zero32 = new Uint8Array(32);
  for (const [badProof, badLeaf] of [
    [null, zero32],
    [undefined, zero32],
    [{}, zero32],
    [{ stealthOwner: null, mint: zero32, blinding: zero32, commitment: zero32 }, zero32],
    [{ stealthOwner: zero32, mint: zero32, blinding: zero32, commitment: zero32 }, null],
    [{ stealthOwner: zero32, mint: zero32, blinding: zero32, commitment: zero32 }, undefined],
  ]) {
    assert.equal(verifySelectiveDisclosureProof(badProof, badLeaf), false);
  }

  // 7. R5 Finding #2 (LOW): boolean & try* verifiers handle malformed/non-Uint8Array JS inputs cleanly (0 TypeError)
  assert.equal(checkMemoViewTag(null, new Uint8Array(2), zero32), false);
  assert.equal(checkMemoViewTag(zero32, undefined, zero32), false);
  assert.equal(checkMemoViewTag(zero32, new Uint8Array(2), { byteLength: 32 }), false);
  assert.equal(isCanonicalFr(null), false);
  assert.equal(isCanonicalFr({ byteLength: 32 }), false);
  assert.equal(isContributoryX25519Point(null), false);
  assert.equal(isContributoryX25519Point({ byteLength: 32 }), false);
  assert.equal(isOnEd25519Curve(null), false);
  assert.equal(isOnEd25519Curve({ byteLength: 32 }), false);
  assert.equal(inspectToken2022UnsafeSelfPay(null), false);
  assert.equal(inspectToken2022UnsafeSelfPay(undefined), false);
  assert.equal(inspectToken2022UnsafeSelfPay({ byteLength: 82 }), true);
  assert.equal(inspectToken2022UnsafeSelfPay({ byteLength: 166, 165: 1 }), true);
  assert.equal(parseToken2022TransferFeeConfig({ byteLength: 200, 165: 1 }, 0n), null);
  assert.equal(tryDecryptAndVerifyMemo(null, new Uint8Array(106), zero32), null);
  assert.equal(tryDecryptAndVerifyMemo(fvk, null, zero32), null);
  assert.equal(tryDecryptAndVerifyMemo(fvk, { byteLength: 106 }, zero32), null);
  assert.equal(tryDecryptAndVerifyMemoEntry(null, new Uint8Array(2), zero32, new Uint8Array(72), zero32), null);
  assert.equal(tryDecryptAndVerifyMemoEntry({ viewSk: null, spendPk: zero32 }, new Uint8Array(2), zero32, new Uint8Array(72), zero32), null);
  assert.equal(tryDecryptAndVerifyMemoEntry(fvk, new Uint8Array(2), zero32, { byteLength: 72 }, zero32), null);

  // 8. R6 Findings #1-#3 (LOW): decode* / frFromBeBytesStrict Int8Array & non-Uint8Array guards,
  // chacha20Poly1305Decrypt/Encrypt Uint8Array guards, parseToken2022TransferFeeConfig u64 epoch guard,
  // and parseAudrenAddress non-string guard (0 uncaught TypeErrors, 0 fail-open bypasses)
  const int8Pool = new Int8Array(POOL_STATE_LEN);
  int8Pool.set(enc.encode(POOL_MAGIC), 0);
  int8Pool[11] = -1; // 0xff signed byte must NOT pass activeLanes <= 16
  for (const [label, fn] of [
    ['decodePoolState(null)', () => decodePoolState(null)],
    ['decodePoolState(Int8Array)', () => decodePoolState(int8Pool)],
    ['decodeLaneHeader(null)', () => decodeLaneHeader(null)],
    ['decodeSlotRingEntry(null)', () => decodeSlotRingEntry(null, 0)],
    ['decodeEpochRingEntry(null)', () => decodeEpochRingEntry(null, 0)],
    ['decodeGlobalRootHistory(null)', () => decodeGlobalRootHistory(null)],
    ['decodeSubtreePage(null)', () => decodeSubtreePage(null)],
    ['decodeSubtreeRootPage(null)', () => decodeSubtreeRootPage(null)],
    ['decodeMemoPage(null)', () => decodeMemoPage(null)],
    ['decodeMemoPageHeader(false)', () => decodeMemoPageHeader(false)],
    ['decodeMemoPageScanSlice({})', () => decodeMemoPageScanSlice({})],
    ['decodeNullifierPageHeader(42)', () => decodeNullifierPageHeader(42)],
    ['decodeNullifierPage(null)', () => decodeNullifierPage(null)],
    ['frFromBeBytesStrict(null)', () => frFromBeBytesStrict(null)],
    ['frFromBeBytesStrict(Int8Array)', () => frFromBeBytesStrict(new Int8Array(32).fill(-1))],
    ['parseAudrenAddress(null)', () => parseAudrenAddress(null)],
    ['parseAudrenAddress(123)', () => parseAudrenAddress(123)],
  ]) {
    assertCleanError(fn, label);
  }

  const k32 = new Uint8Array(32);
  const n12 = new Uint8Array(12);
  assert.equal(chacha20Poly1305Decrypt(k32, n12, null), null);
  assert.equal(chacha20Poly1305Decrypt(k32, n12, { byteLength: 32 }), null);
  assert.equal(chacha20Poly1305Decrypt(k32, n12, new Uint8Array(32), null), null);
  assert.throws(() => chacha20Poly1305Decrypt(null, n12, new Uint8Array(32)), RangeError);
  assert.throws(() => chacha20Poly1305Encrypt(k32, n12, null), RangeError);
  assert.throws(() => chacha20Poly1305Encrypt(k32, n12, new Uint8Array(4), null), RangeError);

  for (const badEpoch of [null, undefined, -1, -1n, '', [], false, Number.NaN, 1.5, (1n << 64n)]) {
    assert.throws(
      () => parseToken2022TransferFeeConfig(null, badEpoch),
      RangeError,
      `parseToken2022TransferFeeConfig must reject currentEpoch=${String(badEpoch)}`,
    );
  }
});

test('v1.3.0 Audit Round 7 regressions: strict Uint8Array byte boundaries, u64 coercion, PDA MAX_SEED_LEN, UpdatePool default, base58Decode', async () => {
  const makeBadBytes = (byteLen) => {
    const ab = new ArrayBuffer(byteLen);
    new Uint8Array(ab).fill(0x42);
    const i8 = new Int8Array(byteLen).fill(-1);
    const dv = new DataView(ab);
    const out = [
      [`ArrayBuffer(${byteLen})`, ab],
      [`Int8Array(${byteLen})`, i8],
      [`DataView(${byteLen})`, dv],
      [`Uint8ClampedArray(${byteLen})`, new Uint8ClampedArray(byteLen).fill(0x42)],
      [`fake { byteLength: ${byteLen} }`, { byteLength: byteLen }],
      ['null', null],
    ];
    if (byteLen % 4 === 0) {
      out.push([`Uint32Array(${byteLen / 4})`, new Uint32Array(byteLen / 4).fill(0x42424242)]);
    } else if (byteLen % 2 === 0) {
      out.push([`Uint16Array(${byteLen / 2})`, new Uint16Array(byteLen / 2).fill(0x4242)]);
    }
    return out;
  };

  const keys = deriveKeysFromSeed(new Uint8Array(32).fill(0x71));
  const fvk = exportFullViewingKey(keys);
  const valid32 = new Uint8Array(32).fill(0x11);
  const validMemo = new Uint8Array(MEMO_ENTRY_WIRE_LEN).fill(0x22);
  const validProof192 = new Uint8Array(GROTH16_PROOF_LEN).fill(0x33);
  const validDynHead = new Uint8Array(DYN_MEMO_HEAD_LEN).fill(0x44);
  const validDynMask = new Uint8Array(MEMO_CT_LEN).fill(0x55);
  const validPayId = new Uint8Array(MEMO_PAYMENT_ID_LEN).fill(0x66);
  const validSig64 = new Uint8Array(64).fill(0x77);
  const payerStr = base58Encode(valid32);
  const mintStr = WSOL_MINT;
  const routerProgStr = AUDREN_PROGRAM_ID;

  // 1. instructions.ts: buildDepositInstruction, buildUpdatePoolInstruction, buildTransactInstruction,
  //    buildExecViaEscrowInstruction, computeTransactCtxHash, computeExecCtxHash
  for (const [label, bad32] of makeBadBytes(32)) {
    assert.throws(
      () =>
        buildDepositInstruction({
          depositor: payerStr,
          poolId: 0,
          laneId: 0,
          subPageSeq: 0n,
          rootPageSeq: 0n,
          memoPageSeq: 0n,
          nativeSol: true,
          amount: 1_000n,
          stealthOwner: bad32,
          blinding: valid32,
          memo: validMemo,
        }),
      RangeError,
      `buildDepositInstruction stealthOwner (${label}) must throw RangeError`,
    );
    assert.throws(
      () =>
        buildDepositInstruction({
          depositor: payerStr,
          poolId: 0,
          laneId: 0,
          subPageSeq: 0n,
          rootPageSeq: 0n,
          memoPageSeq: 0n,
          nativeSol: true,
          amount: 1_000n,
          stealthOwner: valid32,
          blinding: bad32,
          memo: validMemo,
        }),
      RangeError,
      `buildDepositInstruction blinding (${label}) must throw RangeError`,
    );
    assert.throws(
      () =>
        buildUpdatePoolInstruction({
          signer: payerStr,
          poolId: 0,
          action: { kind: 'proposeAuthority', pendingAuthority: bad32 },
        }),
      RangeError,
      `buildUpdatePoolInstruction pendingAuthority (${label}) must throw RangeError`,
    );
    assert.throws(
      () =>
        computeTransactCtxHash({
          poolId: 0,
          outLaneId: 0,
          outputMask: 1,
          assetMode: ASSET_MODE_PRIVATE,
          unwrapWsol: false,
          publicAssetId: bad32,
          publicAmountOut: 0n,
          relayerFeeAmount: 0n,
          memosBytes: validMemo,
        }),
      RangeError,
      `computeTransactCtxHash publicAssetId (${label}) must throw RangeError`,
    );
    assert.throws(
      () =>
        buildTransactInstruction({
          payer: payerStr,
          poolId: 0,
          rootRingKind: ROOT_RING_SLOT,
          rootRingIdx: 0,
          outLaneId: 0,
          outSubSeq: 0n,
          outRootSeq: 0n,
          outMemoSeq: 0n,
          outNfSeq: 0n,
          outputMask: 1,
          assetMode: ASSET_MODE_PRIVATE,
          proof192: validProof192,
          nf0: bad32,
          nf1: new Uint8Array(32),
          cm0: valid32,
          cm1: new Uint8Array(32),
          cm2: new Uint8Array(32),
          publicAmountOut: 0n,
          relayerFeeAmount: 0n,
          memosBytes: validMemo,
        }),
      RangeError,
      `buildTransactInstruction nf0 (${label}) must throw RangeError`,
    );
    assert.throws(
      () =>
        buildExecViaEscrowInstruction({
          payer: payerStr,
          poolId: 0,
          rootRingKind: ROOT_RING_SLOT,
          rootRingIdx: 0,
          outLaneId: 0,
          outSubSeq: 0n,
          outRootSeq: 0n,
          outMemoSeq: 0n,
          outNfSeq: 0n,
          escrowShard: 0,
          changeMask: 0,
          inLeg: { mint: mintStr },
          outLeg: { mint: mintStr },
          relayerFeeAmount: 0n,
          proof192: validProof192,
          nf0: valid32,
          nf1: new Uint8Array(32),
          cm0: valid32,
          cm1: new Uint8Array(32),
          cm2: new Uint8Array(32),
          amountIn: 100n,
          minAmountOut: 90n,
          outStealthOwner: bad32,
          outBlinding: valid32,
          dynMemoHead: validDynHead,
          dynMemoMask: validDynMask,
          routerProg: routerProgStr,
          routerIxData: new Uint8Array([1, 2, 3]),
          routerAccounts: [],
          changeMemos: new Uint8Array(0),
        }),
      RangeError,
      `buildExecViaEscrowInstruction outStealthOwner (${label}) must throw RangeError`,
    );
    assert.throws(
      () =>
        computeExecCtxHash({
          poolId: 0,
          outLaneId: 0,
          escrowShard: 0,
          changeMask: 0,
          feeOnOutput: false,
          assetIn: valid32,
          amountIn: 100n,
          relayerFeeAmount: 0n,
          assetOut: valid32,
          minAmountOut: 90n,
          routerProg: routerProgStr,
          routerAccounts: [],
          outStealthOwner: valid32,
          outBlinding: valid32,
          dynMemoHead: validDynHead,
          dynMemoMask: validDynMask,
          routerIxData: bad32,
          changeMemos: new Uint8Array(0),
        }),
      RangeError,
      `computeExecCtxHash routerIxData (${label}) must throw RangeError`,
    );
  }

  for (const [label, badMemo] of makeBadBytes(MEMO_ENTRY_WIRE_LEN)) {
    assert.throws(
      () =>
        buildDepositInstruction({
          depositor: payerStr,
          poolId: 0,
          laneId: 0,
          subPageSeq: 0n,
          rootPageSeq: 0n,
          memoPageSeq: 0n,
          nativeSol: true,
          amount: 1_000n,
          stealthOwner: valid32,
          blinding: valid32,
          memo: badMemo,
        }),
      RangeError,
      `buildDepositInstruction memo (${label}) must throw RangeError`,
    );
    assert.throws(
      () =>
        computeTransactCtxHash({
          poolId: 0,
          outLaneId: 0,
          outputMask: 1,
          assetMode: ASSET_MODE_PRIVATE,
          unwrapWsol: false,
          publicAssetId: valid32,
          publicAmountOut: 0n,
          relayerFeeAmount: 0n,
          memosBytes: badMemo,
        }),
      RangeError,
      `computeTransactCtxHash memosBytes (${label}) must throw RangeError`,
    );
    assert.throws(
      () =>
        buildTransactInstruction({
          payer: payerStr,
          poolId: 0,
          rootRingKind: ROOT_RING_SLOT,
          rootRingIdx: 0,
          outLaneId: 0,
          outSubSeq: 0n,
          outRootSeq: 0n,
          outMemoSeq: 0n,
          outNfSeq: 0n,
          outputMask: 1,
          assetMode: ASSET_MODE_PRIVATE,
          proof192: validProof192,
          nf0: valid32,
          nf1: new Uint8Array(32),
          cm0: valid32,
          cm1: new Uint8Array(32),
          cm2: new Uint8Array(32),
          publicAmountOut: 0n,
          relayerFeeAmount: 0n,
          memosBytes: badMemo,
        }),
      RangeError,
      `buildTransactInstruction memosBytes (${label}) must throw RangeError`,
    );
    assert.throws(
      () =>
        buildExecViaEscrowInstruction({
          payer: payerStr,
          poolId: 0,
          rootRingKind: ROOT_RING_SLOT,
          rootRingIdx: 0,
          outLaneId: 0,
          outSubSeq: 0n,
          outRootSeq: 0n,
          outMemoSeq: 0n,
          outNfSeq: 0n,
          escrowShard: 0,
          changeMask: 1,
          inLeg: { mint: mintStr },
          outLeg: { mint: mintStr },
          relayerFeeAmount: 0n,
          proof192: validProof192,
          nf0: valid32,
          nf1: new Uint8Array(32),
          cm0: valid32,
          cm1: new Uint8Array(32),
          cm2: new Uint8Array(32),
          amountIn: 100n,
          minAmountOut: 90n,
          outStealthOwner: valid32,
          outBlinding: valid32,
          dynMemoHead: validDynHead,
          dynMemoMask: validDynMask,
          routerProg: routerProgStr,
          routerIxData: new Uint8Array([1, 2, 3]),
          routerAccounts: [],
          changeMemos: badMemo,
        }),
      RangeError,
      `buildExecViaEscrowInstruction changeMemos (${label}) must throw RangeError`,
    );
  }

  for (const [label, badProof] of makeBadBytes(GROTH16_PROOF_LEN)) {
    assert.throws(
      () =>
        buildTransactInstruction({
          payer: payerStr,
          poolId: 0,
          rootRingKind: ROOT_RING_SLOT,
          rootRingIdx: 0,
          outLaneId: 0,
          outSubSeq: 0n,
          outRootSeq: 0n,
          outMemoSeq: 0n,
          outNfSeq: 0n,
          outputMask: 0,
          assetMode: ASSET_MODE_PRIVATE,
          proof192: badProof,
          nf0: valid32,
          nf1: new Uint8Array(32),
          cm0: new Uint8Array(32),
          cm1: new Uint8Array(32),
          cm2: new Uint8Array(32),
          publicAmountOut: 0n,
          relayerFeeAmount: 0n,
          memosBytes: new Uint8Array(0),
        }),
      RangeError,
      `buildTransactInstruction proof192 (${label}) must throw RangeError`,
    );
  }

  // buildUpdatePoolInstruction unknown action kind & null action
  assert.throws(
    () => buildUpdatePoolInstruction({ signer: payerStr, poolId: 0, action: { kind: 'bogus' } }),
    RangeError,
    'buildUpdatePoolInstruction must throw RangeError on unknown action kind',
  );
  assert.throws(
    () => buildUpdatePoolInstruction({ signer: payerStr, poolId: 0, action: null }),
    RangeError,
    'buildUpdatePoolInstruction must throw RangeError on null action',
  );

  // 2. poseidon.ts: deriveAssetId & bytesToBigIntBe
  for (const [label, bad32] of makeBadBytes(32)) {
    assert.throws(
      () => deriveAssetId(bad32),
      RangeError,
      `deriveAssetId(${label}) must throw RangeError`,
    );
    assert.throws(
      () => bytesToBigIntBe(bad32),
      RangeError,
      `bytesToBigIntBe(${label}) must throw RangeError`,
    );
  }

  // 3. crypto.ts: encryptNoteMemo & prepareDynamicSelfNoteMemo
  const validEphSk = new Uint8Array(32).fill(0x5a);
  for (const [label, bad32] of makeBadBytes(32)) {
    assert.throws(
      () => encryptNoteMemo(bad32, validEphSk, 100n, WSOL_MINT_BYTES),
      RangeError,
      `encryptNoteMemo recipientViewPk (${label}) must throw RangeError`,
    );
    assert.throws(
      () => encryptNoteMemo(keys.viewPk, bad32, 100n, WSOL_MINT_BYTES),
      RangeError,
      `encryptNoteMemo ephSecret32 (${label}) must throw RangeError`,
    );
    assert.throws(
      () => encryptNoteMemo(keys.viewPk, validEphSk, 100n, bad32),
      RangeError,
      `encryptNoteMemo mint32 (${label}) must throw RangeError`,
    );
    assert.throws(
      () => prepareDynamicNoteMemo(bad32, validEphSk),
      RangeError,
      `prepareDynamicNoteMemo recipientViewPk (${label}) must throw RangeError`,
    );
    assert.throws(
      () => prepareDynamicNoteMemo(keys.viewPk, bad32),
      RangeError,
      `prepareDynamicNoteMemo ephSecret32 (${label}) must throw RangeError`,
    );
  }
  for (const [label, badPayId] of makeBadBytes(MEMO_PAYMENT_ID_LEN)) {
    assert.throws(
      () => encryptNoteMemo(keys.viewPk, validEphSk, 100n, WSOL_MINT_BYTES, badPayId),
      RangeError,
      `encryptNoteMemo paymentId (${label}) must throw RangeError`,
    );
  }
  // Sanity: valid paymentId still works
  assert.equal(
    encryptNoteMemo(keys.viewPk, validEphSk, 100n, WSOL_MINT_BYTES, validPayId).memo.byteLength,
    MEMO_ENTRY_WIRE_LEN,
  );

  // 4. pda.ts: toPubkeyBytes, base58Encode, base58Decode, formatAudrenAddress,
  //    findProgramAddressSync (seed type + MAX_SEED_LEN=32 + max 15 caller seeds),
  //    deriveNullifierPdaSync, deriveUnwrapPdaSync, deriveAssociatedTokenAddressSync
  for (const [label, bad32] of makeBadBytes(32)) {
    assert.throws(() => toPubkeyBytes(bad32), RangeError, `toPubkeyBytes(${label}) must throw RangeError`);
    assert.throws(() => base58Encode(bad32), RangeError, `base58Encode(${label}) must throw RangeError`);
    assert.throws(
      () => formatAudrenAddress(bad32, keys.viewPk),
      RangeError,
      `formatAudrenAddress spendPk (${label}) must throw RangeError`,
    );
    assert.throws(
      () => formatAudrenAddress(keys.spendPkBytes, bad32),
      RangeError,
      `formatAudrenAddress viewPk (${label}) must throw RangeError`,
    );
    assert.throws(
      () => findProgramAddressSync([bad32]),
      RangeError,
      `findProgramAddressSync([${label}]) must throw RangeError`,
    );
    assert.throws(
      () => deriveNullifierPdaSync(0, bad32),
      RangeError,
      `deriveNullifierPdaSync(${label}) must throw RangeError`,
    );
    assert.throws(
      () => deriveUnwrapPdaSync(0, bad32),
      RangeError,
      `deriveUnwrapPdaSync(${label}) must throw RangeError`,
    );
    assert.throws(
      () => deriveAssociatedTokenAddressSync(bad32, WSOL_MINT),
      RangeError,
      `deriveAssociatedTokenAddressSync owner (${label}) must throw RangeError`,
    );
  }
  for (const badB58 of [123, {}, null, undefined, true, false, ['1', '1']]) {
    let caught = null;
    try {
      base58Decode(badB58);
    } catch (e) {
      caught = e;
    }
    assert.ok(caught instanceof Error, `base58Decode(${String(badB58)}) must throw Error`);
    assert.equal(caught instanceof TypeError, false, `base58Decode(${String(badB58)}) must NOT throw TypeError`);
    assert.equal(caught instanceof ReferenceError, false, `base58Decode(${String(badB58)}) must NOT throw ReferenceError`);
  }
  assert.throws(
    () => findProgramAddressSync([new Uint8Array(33)]),
    RangeError,
    'findProgramAddressSync must reject 33-byte seed (> Solana MAX_SEED_LEN=32)',
  );
  assert.throws(
    () => findProgramAddressSync(Array.from({ length: 16 }, () => new Uint8Array([1]))),
    RangeError,
    'findProgramAddressSync must reject 16 caller seeds',
  );
  // Sanity: 32-byte seed succeeds
  assert.equal(findProgramAddressSync([new Uint8Array(32).fill(7)]).addressBytes.byteLength, 32);

  // 5. keys.ts & store.ts byte boundaries
  for (const [label, bad32] of makeBadBytes(32)) {
    assert.throws(() => deriveKeysFromSeed(bad32), RangeError, `deriveKeysFromSeed(${label})`);
    assert.throws(() => deriveSubaccountKeys(bad32, 1), RangeError, `deriveSubaccountKeys(${label})`);
    assert.throws(() => deriveDefiSessionKeypair(bad32, 0), RangeError, `deriveDefiSessionKeypair(${label})`);
    assert.throws(
      () =>
        exportFullViewingKey({
          spendPkBytes: bad32,
          nkBytes: keys.nkBytes,
          viewSk: keys.viewSk,
          viewPk: keys.viewPk,
        }),
      RangeError,
      `exportFullViewingKey(${label})`,
    );
    assert.throws(
      () =>
        exportSelectiveDisclosureProof({
          poolId: 0,
          laneId: 0,
          leafIndex: 0n,
          stealthOwner: bad32,
          mint: valid32,
          amount: 1n,
          blinding: valid32,
          commitment: valid32,
        }),
      RangeError,
      `exportSelectiveDisclosureProof(${label})`,
    );
  }

  // 6. scanner.ts: selectHrwSealedDecoys, reconstructWitness, syncCompactStoreWithRpc
  const syncStore = new CompactWalletStore(0, 0n);
  const validScope = enc.encode('sync');
  for (const [label, bad32] of makeBadBytes(32)) {
    assert.throws(
      () =>
        selectHrwSealedDecoys({
          decoyKey: bad32,
          scope: validScope,
          epochBucket: 0n,
          sealedByLane: [{ laneId: 0, sealedCount: 32n }],
          alreadySelected: new Set(),
          targetSealed: 16,
        }),
      RangeError,
      `selectHrwSealedDecoys decoyKey (${label}) must throw RangeError`,
    );
    assert.throws(
      () =>
        selectHrwSealedDecoys({
          decoyKey: keys.viewSk,
          scope: bad32,
          epochBucket: 0n,
          sealedByLane: [{ laneId: 0, sealedCount: 32n }],
          alreadySelected: new Set(),
          targetSealed: 16,
        }),
      RangeError,
      `selectHrwSealedDecoys scope (${label}) must throw RangeError`,
    );
    await assert.rejects(
      () =>
        reconstructWitness({
          fetchBatch: async () => [],
          poolId: 0,
          laneId: 0,
          leafIdx: 0n,
          privacyMode: 'strict',
          nk: bad32,
        }),
      RangeError,
      `reconstructWitness nk (${label}) must reject with RangeError`,
    );
    await assert.rejects(
      () =>
        syncCompactStoreWithRpc({
          store: syncStore,
          fvk: { spendPk: fvk.spendPk, nk: fvk.nk, viewSk: bad32, viewPk: fvk.viewPk },
          fetchBatch: async () => [],
        }),
      RangeError,
      `syncCompactStoreWithRpc fvk.viewSk (${label}) must reject with RangeError`,
    );
    await assert.rejects(
      () =>
        syncCompactStoreWithRpc({
          store: syncStore,
          fvk: { spendPk: bad32, nk: fvk.nk, viewSk: fvk.viewSk, viewPk: fvk.viewPk },
          fetchBatch: async () => [],
        }),
      RangeError,
      `syncCompactStoreWithRpc fvk.spendPk (${label}) must reject with RangeError`,
    );
  }

  // 7. tx-v1.ts: compileV1Message & serializeV1Transaction byte boundaries + priorityFeeLamports
  const feePayer32 = new Uint8Array(32).fill(0x01);
  const blockhash32 = new Uint8Array(32).fill(0x02);
  const prog32 = new Uint8Array(32).fill(0x03);
  const validCompiled = compileV1Message({
    feePayer: feePayer32,
    recentBlockhash: blockhash32,
    instructions: [
      {
        programId: prog32,
        accounts: [{ pubkey: feePayer32, isSigner: true, isWritable: true }],
        data: new Uint8Array([1, 2, 3]),
      },
    ],
    config: { computeUnitLimit: 100_000, priorityFeeLamports: 1_000n },
  });
  assert.equal(serializeV1Transaction(validCompiled, [validSig64]).byteLength, validCompiled.messageBytes.byteLength + 64);

  for (const [label, bad32] of makeBadBytes(32)) {
    assert.throws(
      () =>
        compileV1Message({
          feePayer: bad32,
          recentBlockhash: blockhash32,
          instructions: [{ programId: prog32, accounts: [], data: new Uint8Array([1]) }],
          config: { computeUnitLimit: 100_000 },
        }),
      RangeError,
      `compileV1Message feePayer (${label}) must throw RangeError`,
    );
    assert.throws(
      () =>
        compileV1Message({
          feePayer: feePayer32,
          recentBlockhash: bad32,
          instructions: [{ programId: prog32, accounts: [], data: new Uint8Array([1]) }],
          config: { computeUnitLimit: 100_000 },
        }),
      RangeError,
      `compileV1Message recentBlockhash (${label}) must throw RangeError`,
    );
    assert.throws(
      () =>
        compileV1Message({
          feePayer: feePayer32,
          recentBlockhash: blockhash32,
          instructions: [
            {
              programId: prog32,
              accounts: [{ pubkey: bad32, isSigner: false, isWritable: false }],
              data: new Uint8Array([1]),
            },
          ],
          config: { computeUnitLimit: 100_000 },
        }),
      RangeError,
      `compileV1Message account.pubkey (${label}) must throw RangeError`,
    );
    assert.throws(
      () =>
        compileV1Message({
          feePayer: feePayer32,
          recentBlockhash: blockhash32,
          instructions: [{ programId: bad32, accounts: [], data: new Uint8Array([1]) }],
          config: { computeUnitLimit: 100_000 },
        }),
      RangeError,
      `compileV1Message programId (${label}) must throw RangeError`,
    );
    assert.throws(
      () =>
        compileV1Message({
          feePayer: feePayer32,
          recentBlockhash: blockhash32,
          instructions: [{ programId: prog32, accounts: [], data: bad32 }],
          config: { computeUnitLimit: 100_000 },
        }),
      RangeError,
      `compileV1Message ix.data (${label}) must throw RangeError`,
    );
    assert.throws(
      () => serializeV1Transaction({ ...validCompiled, messageBytes: bad32 }, [validSig64]),
      RangeError,
      `serializeV1Transaction messageBytes (${label}) must throw RangeError`,
    );
  }
  for (const [label, bad64] of makeBadBytes(64)) {
    assert.throws(
      () => serializeV1Transaction(validCompiled, [bad64]),
      RangeError,
      `serializeV1Transaction signature (${label}) must throw RangeError`,
    );
  }
  for (const badFee of [0, 100, '100', '', false, null, [], -1n, 1n << 64n]) {
    assert.throws(
      () =>
        compileV1Message({
          feePayer: feePayer32,
          recentBlockhash: blockhash32,
          instructions: [{ programId: prog32, accounts: [], data: new Uint8Array([1]) }],
          config: { computeUnitLimit: 100_000, priorityFeeLamports: badFee },
        }),
      RangeError,
      `compileV1Message priorityFeeLamports=${String(badFee)} must throw RangeError`,
    );
  }

  // 8. Strict u64 validation (zero silent BigInt(false/""/[]) -> 0n coercion)
  for (const badU64 of [false, true, '', '0', 'abc', [], -1, -1n, null, undefined, Number.NaN, 1.5, 1n << 64n]) {
    assert.throws(
      () => computePageRollovers({ leafCount: badU64, outputCount: 1, nfCount: 0, spentNullifiers: 1 }),
      RangeError,
      `computePageRollovers leafCount=${String(badU64)} must throw RangeError`,
    );
    assert.throws(
      () => computePageRollovers({ leafCount: 0, outputCount: 1, nfCount: badU64, spentNullifiers: 1 }),
      RangeError,
      `computePageRollovers nfCount=${String(badU64)} must throw RangeError`,
    );
    assert.throws(
      () =>
        planAutoOpenPages({
          poolId: 0,
          laneId: 0,
          nextLeaf: badU64,
          nfCount: 0,
          numOutputs: 1,
          numNfs: 1,
        }),
      RangeError,
      `planAutoOpenPages nextLeaf=${String(badU64)} must throw RangeError`,
    );
    assert.throws(
      () =>
        planAutoOpenPages({
          poolId: 0,
          laneId: 0,
          nextLeaf: 0,
          nfCount: badU64,
          numOutputs: 1,
          numNfs: 1,
        }),
      RangeError,
      `planAutoOpenPages nfCount=${String(badU64)} must throw RangeError`,
    );
    if (badU64 !== undefined) {
      await assert.rejects(
        () =>
          syncCompactStoreWithRpc({
            store: syncStore,
            fvk,
            fetchBatch: async () => [],
            birthdaySlot: badU64,
          }),
        RangeError,
        `syncCompactStoreWithRpc birthdaySlot=${String(badU64)} must reject with RangeError`,
      );
    }
  }

  // 9. prover.ts: proveJoinsplit seed32, loadProvingKeyCompressed pkCompressed, encodeJoinsplitWitness
  const prover = await AudrenWasmProver.init();
  const baseWitness = {
    superRoot: 0n,
    txAssetId: 0n,
    publicAssetId: 0n,
    publicAmountOut: 0n,
    relayerFeeAmount: 0n,
    ctxHash: 0n,
    omitNf1: false,
    inputs: [dummyInputWitness(1n, 0n, 2n), dummyInputWitness(1n, 0n, 3n)],
    outputs: [dummyOutputWitness(0n, 4n), dummyOutputWitness(0n, 5n), dummyOutputWitness(0n, 6n)],
  };
  for (const [label, bad32] of makeBadBytes(32)) {
    assert.throws(
      () => prover.proveJoinsplit(baseWitness, bad32),
      RangeError,
      `proveJoinsplit seed32 (${label}) must throw RangeError`,
    );
    assert.throws(
      () => prover.loadProvingKeyCompressed(bad32),
      RangeError,
      `loadProvingKeyCompressed (${label}) must throw RangeError`,
    );
    assert.throws(
      () => encodeJoinsplitWitness({ ...baseWitness, superRoot: bad32 }),
      RangeError,
      `encodeJoinsplitWitness superRoot (${label}) must throw RangeError`,
    );
    assert.throws(
      () =>
        encodeJoinsplitWitness({
          ...baseWitness,
          outputs: [
            { ...baseWitness.outputs[0], stealthOwner: bad32 },
            baseWitness.outputs[1],
            baseWitness.outputs[2],
          ],
        }),
      RangeError,
      `encodeJoinsplitWitness stealthOwner (${label}) must throw RangeError`,
    );
  }
  assert.throws(
    () => prover.loadProvingKeyCompressed(new Uint8Array(0)),
    RangeError,
    'loadProvingKeyCompressed must reject empty Uint8Array',
  );
});

test('v1.3.0 Wave-2 fixes: lagged finalized ROOT_RING_SLOT upgrade, pruneSealedBeforeSnapshot slot-ring guard, stable->latest fallback, buildWitnessesForNotes & bump-aware CU margins', async () => {
  // === 1. Item 6: fetchGlobalRootHistory upgrades lagged finalized ROOT_RING_SLOT ===
  const l0 = 101n;
  const l1 = 202n;
  const l2 = 303n;
  const makeLaneRoots = (leaves) => {
    const arr = new Array(NUM_LANES).fill(ZERO_HASHES_4ARY[18]);
    arr[0] = computeLaneRootFromLeaves(leaves);
    return arr;
  };
  const makeLaneCounts = (n) => {
    const arr = new Array(NUM_LANES).fill(0n);
    arr[0] = n;
    return arr;
  };
  const r1 = makeLaneRoots([l0]);
  const r2 = makeLaneRoots([l0, l1]);
  const r3 = makeLaneRoots([l0, l1, l2]);
  const c1 = makeLaneCounts(1n);
  const c2 = makeLaneCounts(2n);
  const c3 = makeLaneCounts(3n);

  const fin = makeSyntheticRootHistory({
    poolId: 0,
    laneRoots: r2,
    laneCounts: c2,
    stableLaneRoots: r1,
    stableLaneCounts: c1,
    slotCursor: 5,
    slotCount: 6,
    epochCursor: 2,
    epochCount: 3,
    latestSlot: 104n,
    stableSlot: 96n,
  });

  // (a) finalized ROOT_RING_EPOCH returns immediately without calling confirmed
  let confCalls = 0;
  const resEpoch = await fetchGlobalRootHistory({
    poolId: 0,
    requiredNotes: [{ laneId: 0, leafIndex: 0n }],
    fetchFinalized: async () => [fin.raw],
    fetchConfirmed: async () => {
      confCalls++;
      return [fin.raw];
    },
  });
  assert.equal(confCalls, 0);
  assert.equal(resEpoch.commitment, 'finalized');
  assert.equal(resEpoch.snapshot.ringKind, ROOT_RING_EPOCH);
  assert.equal(resEpoch.snapshot.ringIdx, 2);

  // (b) finalized ROOT_RING_SLOT fetches confirmed and upgrades to confirmed ROOT_RING_EPOCH
  const confEpoch = makeSyntheticRootHistory({
    poolId: 0,
    laneRoots: r3,
    laneCounts: c3,
    stableLaneRoots: r2,
    stableLaneCounts: c2,
    slotCursor: 8,
    slotCount: 9,
    epochCursor: 3,
    epochCount: 4,
    latestSlot: 135n,
    stableSlot: 128n,
  });
  confCalls = 0;
  const resUpEpoch = await fetchGlobalRootHistory({
    poolId: 0,
    requiredNotes: [{ laneId: 0, leafIndex: 1n }],
    fetchFinalized: async () => [fin.raw],
    fetchConfirmed: async () => {
      confCalls++;
      return [confEpoch.raw];
    },
  });
  assert.equal(confCalls, 1);
  assert.equal(resUpEpoch.commitment, 'confirmed');
  assert.equal(resUpEpoch.snapshot.ringKind, ROOT_RING_EPOCH);
  assert.equal(resUpEpoch.snapshot.ringIdx, 3);
  assert.equal(resUpEpoch.snapshot.slot, 128n);

  // (c) finalized ROOT_RING_SLOT upgrades to newer confirmed ROOT_RING_SLOT (slot or ringIdx advanced)
  const confNewerSlot = makeSyntheticRootHistory({
    poolId: 0,
    laneRoots: r3,
    laneCounts: c3,
    stableLaneRoots: r1,
    stableLaneCounts: c1,
    slotCursor: 6,
    slotCount: 7,
    epochCursor: 2,
    epochCount: 3,
    latestSlot: 110n,
    stableSlot: 96n,
  });
  const resNewerSlot = await fetchGlobalRootHistory({
    poolId: 0,
    requiredNotes: [{ laneId: 0, leafIndex: 1n }],
    fetchFinalized: async () => [fin.raw],
    fetchConfirmed: async () => [confNewerSlot.raw],
  });
  assert.equal(resNewerSlot.commitment, 'confirmed');
  assert.equal(resNewerSlot.snapshot.ringKind, ROOT_RING_SLOT);
  assert.equal(resNewerSlot.snapshot.ringIdx, 6);
  assert.equal(resNewerSlot.snapshot.slot, 110n);

  const confBumpedIdx = makeSyntheticRootHistory({
    poolId: 0,
    laneRoots: r3,
    laneCounts: c3,
    stableLaneRoots: r1,
    stableLaneCounts: c1,
    slotCursor: 6,
    slotCount: 7,
    epochCursor: 2,
    epochCount: 3,
    latestSlot: 104n,
    stableSlot: 96n,
  });
  const resBumpedIdx = await fetchGlobalRootHistory({
    poolId: 0,
    requiredNotes: [{ laneId: 0, leafIndex: 1n }],
    fetchFinalized: async () => [fin.raw],
    fetchConfirmed: async () => [confBumpedIdx.raw],
  });
  assert.equal(resBumpedIdx.commitment, 'confirmed');
  assert.equal(resBumpedIdx.snapshot.ringKind, ROOT_RING_SLOT);
  assert.equal(resBumpedIdx.snapshot.ringIdx, 6);

  // (d) evicted finalized slotRing[5] (same ringIdx=5, same slot=104, overwritten superRoot!) upgrades to confirmed
  const confEvicted = makeSyntheticRootHistory({
    poolId: 0,
    laneRoots: r3,
    laneCounts: c3,
    stableLaneRoots: r1,
    stableLaneCounts: c1,
    slotCursor: 5,
    slotCount: 6,
    epochCursor: 2,
    epochCount: 3,
    latestSlot: 104n,
    stableSlot: 96n,
  });
  const resEvicted = await fetchGlobalRootHistory({
    poolId: 0,
    requiredNotes: [{ laneId: 0, leafIndex: 1n }],
    fetchFinalized: async () => [fin.raw],
    fetchConfirmed: async () => [confEvicted.raw],
  });
  assert.equal(resEvicted.commitment, 'confirmed');
  assert.equal(resEvicted.snapshot.ringKind, ROOT_RING_SLOT);
  assert.equal(resEvicted.snapshot.ringIdx, 5);
  assert.deepEqual(resEvicted.snapshot.superRoot, frToBeBytes(confEvicted.superRoot));

  // (e) unchanged live slot entry in confirmed or missing confirmed keeps finalized
  const resSame = await fetchGlobalRootHistory({
    poolId: 0,
    requiredNotes: [{ laneId: 0, leafIndex: 1n }],
    fetchFinalized: async () => [fin.raw],
    fetchConfirmed: async () => [fin.raw],
  });
  assert.equal(resSame.commitment, 'finalized');
  assert.equal(resSame.snapshot.ringKind, ROOT_RING_SLOT);
  assert.equal(resSame.snapshot.ringIdx, 5);

  const resMissingConf = await fetchGlobalRootHistory({
    poolId: 0,
    requiredNotes: [{ laneId: 0, leafIndex: 1n }],
    fetchFinalized: async () => [fin.raw],
    fetchConfirmed: async () => [null],
  });
  assert.equal(resMissingConf.commitment, 'finalized');
  assert.equal(resMissingConf.snapshot.ringKind, ROOT_RING_SLOT);

  // (f) tampered confirmed payload when upgrading from finalized ROOT_RING_SLOT MUST still reject
  const badConfRaw = confEpoch.raw.slice();
  badConfRaw[RT_OFF_EPOCH_RING + 3 * ROOT_ENTRY_LEN] ^= 0xff;
  await assert.rejects(
    () =>
      fetchGlobalRootHistory({
        poolId: 0,
        requiredNotes: [{ laneId: 0, leafIndex: 1n }],
        fetchFinalized: async () => [fin.raw],
        fetchConfirmed: async () => [badConfRaw],
      }),
    Error,
  );

  // (g) cross-slot lagging confirmed replica (`confirmed.latestSlot < fin.latestSlot`) MUST NOT downgrade finalized
  const finSlot200 = makeSyntheticRootHistory({
    poolId: 0,
    laneRoots: r3,
    laneCounts: c3,
    stableLaneRoots: r1,
    stableLaneCounts: c1,
    slotCursor: 5,
    slotCount: 6,
    epochCursor: 2,
    epochCount: 3,
    latestSlot: 200n,
    stableSlot: 96n,
  });
  const confLagging198 = makeSyntheticRootHistory({
    poolId: 0,
    laneRoots: r2,
    laneCounts: c2,
    stableLaneRoots: r1,
    stableLaneCounts: c1,
    slotCursor: 3,
    slotCount: 4,
    epochCursor: 2,
    epochCount: 3,
    latestSlot: 198n,
    stableSlot: 96n,
  });
  const resCrossSlotLag = await fetchGlobalRootHistory({
    poolId: 0,
    requiredNotes: [{ laneId: 0, leafIndex: 1n }],
    fetchFinalized: async () => [finSlot200.raw],
    fetchConfirmed: async () => [confLagging198.raw],
  });
  assert.equal(resCrossSlotLag.commitment, 'finalized');
  assert.equal(resCrossSlotLag.snapshot.ringKind, ROOT_RING_SLOT);
  assert.equal(resCrossSlotLag.snapshot.ringIdx, 5);
  assert.equal(resCrossSlotLag.snapshot.slot, 200n);
  assert.deepEqual(resCrossSlotLag.snapshot.superRoot, frToBeBytes(finSlot200.superRoot));

  // (h1) same-slot mid-slot lagging confirmed replica (in-place overwrite: fin post-Tx-2 c3/r3 vs confirmed pre-Tx-2 c2/r2)
  const resSameSlotOverwriteLag = await fetchGlobalRootHistory({
    poolId: 0,
    requiredNotes: [{ laneId: 0, leafIndex: 1n }],
    fetchFinalized: async () => [confEvicted.raw],
    fetchConfirmed: async () => [fin.raw],
  });
  assert.equal(resSameSlotOverwriteLag.commitment, 'finalized');
  assert.equal(resSameSlotOverwriteLag.snapshot.ringKind, ROOT_RING_SLOT);
  assert.equal(resSameSlotOverwriteLag.snapshot.ringIdx, 5);
  assert.equal(resSameSlotOverwriteLag.snapshot.slot, 104n);
  assert.deepEqual(resSameSlotOverwriteLag.snapshot.superRoot, frToBeBytes(confEvicted.superRoot));

  // (h2) same-slot mid-slot lagging confirmed replica (same_slot_bumped: fin ringIdx=6 c3/r3 vs confirmed ringIdx=5 c2/r2)
  const resSameSlotBumpLag = await fetchGlobalRootHistory({
    poolId: 0,
    requiredNotes: [{ laneId: 0, leafIndex: 1n }],
    fetchFinalized: async () => [confBumpedIdx.raw],
    fetchConfirmed: async () => [fin.raw],
  });
  assert.equal(resSameSlotBumpLag.commitment, 'finalized');
  assert.equal(resSameSlotBumpLag.snapshot.ringKind, ROOT_RING_SLOT);
  assert.equal(resSameSlotBumpLag.snapshot.ringIdx, 6);
  assert.equal(resSameSlotBumpLag.snapshot.slot, 104n);
  assert.deepEqual(resSameSlotBumpLag.snapshot.superRoot, frToBeBytes(confBumpedIdx.superRoot));

  // (i) non-monotonic multi-lane confirmed replica (slot & lane0 ahead, lane1 behind finalized) MUST NOT downgrade
  const rFinMl = r2.slice();
  rFinMl[1] = computeLaneRootFromLeaves([l0]);
  const cFinMl = c2.slice();
  cFinMl[1] = 1n;
  const finMl = makeSyntheticRootHistory({
    poolId: 0,
    laneRoots: rFinMl,
    laneCounts: cFinMl,
    stableLaneRoots: r1,
    stableLaneCounts: c1,
    slotCursor: 5,
    slotCount: 6,
    epochCursor: 2,
    epochCount: 3,
    latestSlot: 104n,
    stableSlot: 96n,
  });
  const resNonMonotonicLane = await fetchGlobalRootHistory({
    poolId: 0,
    requiredNotes: [{ laneId: 0, leafIndex: 1n }],
    fetchFinalized: async () => [finMl.raw],
    fetchConfirmed: async () => [confNewerSlot.raw],
  });
  assert.equal(resNonMonotonicLane.commitment, 'finalized');
  assert.equal(resNonMonotonicLane.snapshot.ringKind, ROOT_RING_SLOT);
  assert.equal(resNonMonotonicLane.snapshot.ringIdx, 5);
  assert.equal(resNonMonotonicLane.snapshot.slot, 104n);
  assert.deepEqual(resNonMonotonicLane.snapshot.superRoot, frToBeBytes(finMl.superRoot));

  // === 2. Item 7: pruneSealedBeforeSnapshot refuses ROOT_RING_SLOT, stable->latest fallback, buildWitnessesForNotes ===
  const alice = deriveKeysFromSeed(new Uint8Array(32).fill(0xd1));
  const fvk = exportFullViewingKey(alice);
  const wsolAsset = deriveAssetId(WSOL_MINT_BYTES);

  const memo0 = makeMemoPageWithMeta(0, 0n, MEMO_NOTES_PER_PAGE);
  const memo1 = makeMemoPageWithMeta(0, 1n, MEMO_NOTES_PER_PAGE);
  const memo2 = makeMemoPageWithMeta(0, 2n, SUBTREE_LEAVES - 2 * MEMO_NOTES_PER_PAGE);
  const page0Leaves = [];
  for (let i = 0; i < SUBTREE_LEAVES; i++) {
    if (i === 10) {
      const m = encryptNoteMemo(alice.viewPk, new Uint8Array(32).fill(0xd2), 3_000_000n, WSOL_MINT_BYTES);
      const cm = computeNoteCommitment(deriveStealthOwner(alice.spendPk, m.tweak), wsolAsset, 3_000_000n, m.blinding);
      page0Leaves.push(cm);
      writeMemoSlot(memo0, i, m.memo);
    } else if (i === 200) {
      const m = encryptNoteMemo(alice.viewPk, new Uint8Array(32).fill(0xd3), 4_000_000n, WSOL_MINT_BYTES);
      const cm = computeNoteCommitment(deriveStealthOwner(alice.spendPk, m.tweak), wsolAsset, 4_000_000n, m.blinding);
      page0Leaves.push(cm);
      writeMemoSlot(memo2, i - 2 * MEMO_NOTES_PER_PAGE, m.memo);
    } else {
      page0Leaves.push(BigInt(i + 50));
    }
  }
  const sub0Raw = makeSubtreePage(0, 0n, page0Leaves);
  const store = new CompactWalletStore(0, 0n);
  const found = store.ingestLanePages({
    fvk,
    laneId: 0,
    subtreePages: [{ pageSeq: 0n, raw: sub0Raw }],
    memoPages: [
      { pageSeq: 0n, raw: memo0 },
      { pageSeq: 1n, raw: memo1 },
      { pageSeq: 2n, raw: memo2 },
    ],
    nfPages: [],
  });
  assert.equal(found, 2);
  assert.equal(store.lanes[0].prevSealedSubSeq, 0n);
  assert.equal(store.lanes[0].prevSealedLeaves.length, SUBTREE_LEAVES);

  const hist250vs256 = makeSyntheticRootHistory({
    poolId: 0,
    laneRoots: makeLaneRoots(page0Leaves),
    laneCounts: makeLaneCounts(256n),
    stableLaneRoots: makeLaneRoots(page0Leaves.slice(0, 250)),
    stableLaneCounts: makeLaneCounts(250n),
    slotCursor: 2,
    slotCount: 3,
    epochCursor: 1,
    epochCount: 2,
    latestSlot: 105n,
    stableSlot: 96n,
  });

  // pruneSealedBeforeSnapshot MUST NOT prune on ROOT_RING_SLOT even when count=256 crosses page 0!
  const slotChoice256 = {
    ringKind: ROOT_RING_SLOT,
    ringIdx: 2,
    slot: 105n,
    superRoot: hist250vs256.roots.latestSuperRoot,
    laneRoots: hist250vs256.roots.latestLaneRoots,
    laneCounts: hist250vs256.roots.latestLaneCounts,
  };
  store.pruneSealedBeforeSnapshot(slotChoice256);
  assert.equal(store.lanes[0].prevSealedSubSeq, 0n);
  assert.equal(store.lanes[0].prevSealedLeaves.length, SUBTREE_LEAVES);

  // While prevSealedLeaves is present, buildWitnessForNote & buildWitnessesForNotes use stable (ROOT_RING_EPOCH)
  const noteA = store.notes[0];
  const noteB = store.notes[1];
  const directRes = store.buildWitnessForNote(noteA, hist250vs256.roots);
  assert.equal(directRes.rootRingKind, ROOT_RING_EPOCH);
  assert.equal(directRes.superRoot, hist250vs256.stableSuperRoot);

  // Clear prevSealedLeaves (simulating exact-256 / multi-page sync past page 0) -> triggers stable->latest fallback!
  store.lanes[0].prevSealedSubSeq = null;
  store.lanes[0].prevSealedLeaves = [];

  const fbSingle = store.buildWitnessForNote(noteA, hist250vs256.roots);
  assert.equal(fbSingle.rootRingKind, ROOT_RING_SLOT);
  assert.equal(fbSingle.rootRingIdx, 2);
  assert.equal(fbSingle.superRoot, hist250vs256.superRoot);
  assert.equal(computeMerkleRoot4Ary(fbSingle.path, page0Leaves[10]), hist250vs256.superRoot);

  const fbMulti = store.buildWitnessesForNotes([noteA, noteB], hist250vs256.roots);
  assert.equal(fbMulti.rootRingKind, ROOT_RING_SLOT);
  assert.equal(fbMulti.rootRingIdx, 2);
  assert.equal(fbMulti.snapshot.ringKind, ROOT_RING_SLOT);
  assert.equal(fbMulti.superRoot, hist250vs256.superRoot);
  assert.equal(fbMulti.paths.length, 2);
  assert.equal(computeMerkleRoot4Ary(fbMulti.paths[0], page0Leaves[10]), hist250vs256.superRoot);
  assert.equal(computeMerkleRoot4Ary(fbMulti.paths[1], page0Leaves[200]), hist250vs256.superRoot);

  // Empty notes rejected cleanly; missing both stable & latest throws Error
  assert.throws(() => store.buildWitnessesForNotes([], hist250vs256.roots), RangeError);
  const staleStore = CompactWalletStore.fromJSON(store.toJSON());
  staleStore.lanes[0].finalizedSubroots = [];
  assert.throws(() => staleStore.buildWitnessForNote(noteA, hist250vs256.roots), Error);
  assert.throws(() => staleStore.buildWitnessesForNotes([noteA, noteB], hist250vs256.roots), Error);

  // ROOT_RING_EPOCH snapshot crossing page 0 DOES prune prevSealedLeaves
  const epochStore = CompactWalletStore.fromJSON(store.toJSON());
  epochStore.lanes[0].prevSealedSubSeq = 0n;
  epochStore.lanes[0].prevSealedLeaves = page0Leaves.map((x) => frToBeBytes(x));
  epochStore.pruneSealedBeforeSnapshot({
    ...slotChoice256,
    ringKind: ROOT_RING_EPOCH,
    ringIdx: 1,
  });
  assert.equal(epochStore.lanes[0].prevSealedSubSeq, null);
  assert.equal(epochStore.lanes[0].prevSealedLeaves.length, 0);

  // === 3. Item 15: computeBumpCuMargin & bump-aware recommended*CuLimit helpers ===
  assert.equal(computeBumpCuMargin([]), 0);
  assert.equal(computeBumpCuMargin([255]), 0);
  assert.equal(computeBumpCuMargin([254, 250]), 9_000);
  assert.equal(computeBumpCuMargin(new Array(10).fill(0)), 1_400_000);
  for (const badBumps of [
    null,
    undefined,
    '255',
    [256],
    [-1],
    [254.5],
    [Number.NaN],
    ['250'],
    [0, 0, 0, 0, -1],
    [0, 0, 0, 0, 999],
    [0, 0, 0, 0, Number.NaN],
    [0, 0, 0, 0, 254.5],
  ]) {
    assert.throws(() => computeBumpCuMargin(badBumps), RangeError);
  }
  assert.equal(recommendedOpenPageCuLimit(), 40_000);
  assert.equal(recommendedOpenPageCuLimit({ openPageCount: 2, bumps: [250] }), 87_500);
  assert.equal(
    recommendedDepositCuLimit({ openPageCount: 1, createAtaCount: 1, bumps: [253, 252] }),
    75_000 + 40_000 + 30_000 + 7_500,
  );
  assert.equal(
    recommendedTransactCuLimit({ assetMode: ASSET_MODE_PUBLIC, outputMask: 0, bumps: [245] }),
    165_000 + 15_000,
  );
  assert.equal(
    recommendedExecViaEscrowCuLimit({
      routerCuLimit: 300_000,
      hasToken2022Leg: true,
      openPageCount: 1,
      createAtaCount: 1,
      bumps: [240, 255],
    }),
    285_000 + 25_000 + 300_000 + 40_000 + 30_000 + 22_500,
  );
  assert.equal(
    recommendedExecViaEscrowCuLimit({ routerCuLimit: 1_300_000, bumps: [0, 0] }),
    1_400_000,
  );
});

test('ingestLanePages rejects lagging SubtreePage truncation and preserves held 256-leaf sealed page', () => {
  const alice = deriveKeysFromSeed(new Uint8Array(32).fill(0xe1));
  const fvk = exportFullViewingKey(alice);
  const wsolAsset = deriveAssetId(WSOL_MINT_BYTES);

  // --- Case 1: Lagging RPC SubtreePage #0 (count = 150) MUST NOT truncate live frontierLeaves (count = 200) ---
  const leaves200 = [];
  const memo0_200 = makeMemoPageWithMeta(0, 0n, MEMO_NOTES_PER_PAGE);
  const memo1_200 = makeMemoPageWithMeta(0, 1n, MEMO_NOTES_PER_PAGE);
  const memo2_200 = makeMemoPageWithMeta(0, 2n, 200 - 2 * MEMO_NOTES_PER_PAGE);
  for (let i = 0; i < 200; i++) {
    if (i === 10) {
      const m = encryptNoteMemo(alice.viewPk, new Uint8Array(32).fill(0xe2), 1_500_000n, WSOL_MINT_BYTES);
      const cm = computeNoteCommitment(deriveStealthOwner(alice.spendPk, m.tweak), wsolAsset, 1_500_000n, m.blinding);
      leaves200.push(cm);
      writeMemoSlot(memo0_200, i, m.memo);
    } else if (i === 180) {
      const m = encryptNoteMemo(alice.viewPk, new Uint8Array(32).fill(0xe3), 2_500_000n, WSOL_MINT_BYTES);
      const cm = computeNoteCommitment(deriveStealthOwner(alice.spendPk, m.tweak), wsolAsset, 2_500_000n, m.blinding);
      leaves200.push(cm);
      writeMemoSlot(memo1_200, i - MEMO_NOTES_PER_PAGE, m.memo);
    } else {
      leaves200.push(BigInt(i + 100));
    }
  }
  const sub0_200 = makeSubtreePage(0, 0n, leaves200);
  const sub0_150 = makeSubtreePage(0, 0n, leaves200.slice(0, 150));

  const liveStore = new CompactWalletStore(0, 0n);
  const foundLive = liveStore.ingestLanePages({
    fvk,
    laneId: 0,
    subtreePages: [{ pageSeq: 0n, raw: sub0_200 }],
    memoPages: [
      { pageSeq: 0n, raw: memo0_200 },
      { pageSeq: 1n, raw: memo1_200 },
      { pageSeq: 2n, raw: memo2_200 },
    ],
    nfPages: [],
  });
  assert.equal(foundLive, 2);
  assert.equal(liveStore.lanes[0].frontierSubSeq, 0n);
  assert.equal(liveStore.lanes[0].frontierLeaves.length, 200);
  assert.equal(liveStore.lanes[0].nextMemoLeaf, 200n);

  // Lagging replica returns SubtreePage #0 (count = 150) -> MUST NOT truncate live frontierLeaves
  const foundLagLive = liveStore.ingestLanePages({
    fvk,
    laneId: 0,
    subtreePages: [{ pageSeq: 0n, raw: sub0_150 }],
    memoPages: [
      { pageSeq: 0n, raw: memo0_200 },
      { pageSeq: 1n, raw: memo1_200 },
    ],
    nfPages: [],
  });
  assert.equal(foundLagLive, 0);
  assert.equal(liveStore.lanes[0].frontierSubSeq, 0n);
  assert.equal(
    liveStore.lanes[0].frontierLeaves.length,
    200,
    'lagging SubtreePage #0 (count=150) must not truncate live frontierLeaves (count=200)',
  );

  // Witness build (both single & batch) against count = 200 GlobalRootHistory MUST succeed!
  const hist200 = makeSingleLaneRootHistory(0, computeLaneRootFromLeaves(leaves200), 200n);
  const liveBatch = liveStore.buildWitnessesForNotes([liveStore.notes[0], liveStore.notes[1]], hist200.roots);
  assert.equal(liveBatch.superRoot, hist200.superRoot);
  assert.equal(liveBatch.paths.length, 2);
  assert.equal(computeMerkleRoot4Ary(liveBatch.paths[0], leaves200[10]), hist200.superRoot);
  assert.equal(computeMerkleRoot4Ary(liveBatch.paths[1], leaves200[180]), hist200.superRoot);

  // --- Case 2: Lagging RPC SubtreePage #0 (count = 150) + MemoPage #1 MUST NOT destroy held 256-leaf sealed page
  //             and MUST verify memos beyond index 150 using the 256 held leaves ---
  const leaves256 = [];
  const memo0_256 = makeMemoPageWithMeta(0, 0n, MEMO_NOTES_PER_PAGE);
  const memo1_256 = makeMemoPageWithMeta(0, 1n, MEMO_NOTES_PER_PAGE);
  const memo2_256 = makeMemoPageWithMeta(0, 2n, SUBTREE_LEAVES - 2 * MEMO_NOTES_PER_PAGE);
  for (let i = 0; i < SUBTREE_LEAVES; i++) {
    if (i === 160) {
      const m = encryptNoteMemo(alice.viewPk, new Uint8Array(32).fill(0xe4), 3_500_000n, WSOL_MINT_BYTES);
      const cm = computeNoteCommitment(deriveStealthOwner(alice.spendPk, m.tweak), wsolAsset, 3_500_000n, m.blinding);
      leaves256.push(cm);
      writeMemoSlot(memo1_256, i - MEMO_NOTES_PER_PAGE, m.memo);
    } else if (i === 220) {
      const m = encryptNoteMemo(alice.viewPk, new Uint8Array(32).fill(0xe5), 4_500_000n, WSOL_MINT_BYTES);
      const cm = computeNoteCommitment(deriveStealthOwner(alice.spendPk, m.tweak), wsolAsset, 4_500_000n, m.blinding);
      leaves256.push(cm);
      writeMemoSlot(memo2_256, i - 2 * MEMO_NOTES_PER_PAGE, m.memo);
    } else {
      leaves256.push(BigInt(i + 300));
    }
  }
  const sub0Sealed = makeSubtreePage(0, 0n, leaves256);
  const sub0Lag150 = makeSubtreePage(0, 0n, leaves256.slice(0, 150));

  const heldStore = new CompactWalletStore(0, 0n);
  // Batch 1: sealed SubtreePage #0 (256 leaves) + MemoPage #0 only (MemoPage #1,#2 lag)
  assert.equal(
    heldStore.ingestLanePages({
      fvk,
      laneId: 0,
      subtreePages: [{ pageSeq: 0n, raw: sub0Sealed }],
      memoPages: [{ pageSeq: 0n, raw: memo0_256 }],
      nfPages: [],
    }),
    0,
  );
  assert.equal(heldStore.lanes[0].nextMemoLeaf, 96n);
  assert.equal(heldStore.lanes[0].frontierSubSeq, 0n);
  assert.equal(heldStore.lanes[0].frontierLeaves.length, SUBTREE_LEAVES);

  // Batch 2: lagging SubtreePage #0 (count = 150) + MemoPage #1 (leaves 96..192, owned note at 160 > 150)
  assert.equal(
    heldStore.ingestLanePages({
      fvk,
      laneId: 0,
      subtreePages: [{ pageSeq: 0n, raw: sub0Lag150 }],
      memoPages: [{ pageSeq: 1n, raw: memo1_256 }],
      nfPages: [],
    }),
    1,
  );
  assert.equal(heldStore.lanes[0].nextMemoLeaf, 192n);
  assert.equal(heldStore.lanes[0].frontierSubSeq, 0n);
  assert.equal(
    heldStore.lanes[0].frontierLeaves.length,
    SUBTREE_LEAVES,
    'lagging SubtreePage #0 (count=150) must not destroy held 256-leaf sealed page',
  );
  assert.equal(heldStore.notes.length, 1);
  assert.equal(heldStore.notes[0].leafIndex, 160n);
  assert.equal(heldStore.notes[0].amount, 3_500_000n);
  assert.ok(heldStore.notes[0].frozenIntraSiblings, 'note discovered beyond index 150 must be frozen against held 256 leaves');

  // Batch 3: lagging SubtreePage #0 (count = 150) + MemoPage #2 (leaves 192..256, owned note at 220)
  // completes page 0, freezes note 220, promotes page 0 to prevSealed, and advances frontierSubSeq -> 1n!
  assert.equal(
    heldStore.ingestLanePages({
      fvk,
      laneId: 0,
      subtreePages: [{ pageSeq: 0n, raw: sub0Lag150 }],
      memoPages: [{ pageSeq: 2n, raw: memo2_256 }],
      nfPages: [],
    }),
    1,
  );
  assert.equal(heldStore.lanes[0].nextMemoLeaf, 256n);
  assert.equal(heldStore.lanes[0].frontierSubSeq, 1n);
  assert.equal(heldStore.lanes[0].frontierLeaves.length, 0);
  assert.equal(heldStore.lanes[0].prevSealedSubSeq, 0n);
  assert.equal(heldStore.lanes[0].prevSealedLeaves.length, SUBTREE_LEAVES);
  assert.equal(heldStore.notes.length, 2);
  assert.equal(heldStore.notes[1].leafIndex, 220n);
  assert.ok(heldStore.notes[1].frozenIntraSiblings);

  // Witness build for both sealed notes against count = 256 GlobalRootHistory MUST succeed!
  const hist256 = makeSingleLaneRootHistory(0, computeLaneRootFromLeaves(leaves256), 256n);
  const sealedBatch = heldStore.buildWitnessesForNotes([heldStore.notes[0], heldStore.notes[1]], hist256.roots);
  assert.equal(sealedBatch.superRoot, hist256.superRoot);
  assert.equal(sealedBatch.paths.length, 2);
  assert.equal(computeMerkleRoot4Ary(sealedBatch.paths[0], leaves256[160]), hist256.superRoot);
  assert.equal(computeMerkleRoot4Ary(sealedBatch.paths[1], leaves256[220]), hist256.superRoot);

  // Extra guard: stale sealed SubtreePage #0 must not regress frontierSubSeq = 1n when memoSubSeq = 0n
  const aheadStore = new CompactWalletStore(0, 0n);
  aheadStore.lanes[0].nextMemoLeaf = 96n;
  aheadStore.lanes[0].frontierSubSeq = 1n;
  aheadStore.lanes[0].frontierLeaves = Array.from({ length: 5 }, () => new Uint8Array(32).fill(1));
  aheadStore.ingestLanePages({
    fvk,
    laneId: 0,
    subtreePages: [{ pageSeq: 0n, raw: sub0Sealed }],
    memoPages: [],
    nfPages: [],
  });
  assert.equal(aheadStore.lanes[0].frontierSubSeq, 1n);
  assert.equal(aheadStore.lanes[0].frontierLeaves.length, 5);

  // Extra guard: duplicate same-seq MemoPage in one batch keeps the fuller count (monotonic)
  const memo1Lag10 = makeMemoPageWithMeta(0, 1n, 10);
  const dupMemoStore = new CompactWalletStore(0, 0n);
  const foundDupMemo = dupMemoStore.ingestLanePages({
    fvk,
    laneId: 0,
    subtreePages: [{ pageSeq: 0n, raw: sub0_200 }],
    memoPages: [
      { pageSeq: 0n, raw: memo0_200 },
      { pageSeq: 1n, raw: memo1_200 }, // fuller (96 entries, owns leaf 180)
      { pageSeq: 1n, raw: memo1Lag10 }, // lagging duplicate (10 entries) MUST NOT overwrite fuller copy
      { pageSeq: 2n, raw: memo2_200 },
    ],
    nfPages: [],
  });
  assert.equal(foundDupMemo, 2);
  assert.equal(dupMemoStore.lanes[0].nextMemoLeaf, 200n);
  assert.equal(dupMemoStore.notes.length, 2);
  assert.equal(dupMemoStore.notes[1].leafIndex, 180n);
});

test('AudrenWasmProver safe WASM allocation and finally cleanup preserve WebAssembly.RuntimeError and scrub secrets', () => {
  const secretWitness = {
    superRoot: 0x1111n,
    txAssetId: 0x2222n,
    publicAssetId: 0x3333n,
    publicAmountOut: 1_000n,
    relayerFeeAmount: 50n,
    ctxHash: 0x4444n,
    omitNf1: false,
    inputs: [
      dummyInputWitness(0x123456789abcdef0123456789abcdef0n, 0x2222n, 0xaaaa1111n),
      dummyInputWitness(0xfedcba9876543210fedcba9876543210n, 0x2222n, 0xbbbb2222n),
    ],
    outputs: [
      dummyOutputWitness(0x2222n, 0xcccc3333n),
      dummyOutputWitness(0x2222n, 0xdddd4444n),
      dummyOutputWitness(0x2222n, 0xeeee5555n),
    ],
  };

  function makeMockProver(overrides = {}) {
    const memory = new WebAssembly.Memory({ initial: 1 });
    let nextPtr = 64;
    const allocs = [];
    const deallocs = [];
    const exports = {
      memory,
      wasm_alloc(len) {
        if (overrides.onAlloc) {
          return overrides.onAlloc(len, allocs, () => {
            const p = nextPtr;
            nextPtr += len;
            allocs.push([p, len]);
            return p;
          });
        }
        const p = nextPtr;
        nextPtr += len;
        allocs.push([p, len]);
        return p;
      },
      wasm_dealloc(ptr, len) {
        deallocs.push([ptr, len]);
        if (overrides.onDealloc) {
          overrides.onDealloc(ptr, len);
        }
      },
      wasm_load_pk_compressed(ptr, len) {
        if (overrides.onLoadPk) return overrides.onLoadPk(ptr, len);
        return 0;
      },
      wasm_prove_joinsplit(wPtr, wLen, sPtr, oPtr) {
        if (overrides.onProve) return overrides.onProve(wPtr, wLen, sPtr, oPtr, memory);
        return 0;
      },
      wasm_poseidon_hash(arity, inPtr, outPtr) {
        if (overrides.onPoseidon) return overrides.onPoseidon(arity, inPtr, outPtr, memory);
        return 0;
      },
    };
    if (overrides.memoryGetter) {
      Object.defineProperty(exports, 'memory', {
        get: overrides.memoryGetter,
      });
    }
    const prover = new AudrenWasmProver(exports);
    if (overrides.pkReady !== false) {
      prover.pkReady = true;
    }
    return { prover, memory, allocs, deallocs };
  }

  // (1) proveJoinsplit traps with WebAssembly.RuntimeError AND wasm_dealloc ALSO throws:
  //     exact RuntimeError propagates unmasked, JS witnessBytes + generated seed are zeroed,
  //     and all three WASM buffers (wPtr, sPtr, oPtr) are zeroed and independently dealloc-attempted.
  {
    const trapErr = new WebAssembly.RuntimeError('unreachable in wasm_prove_joinsplit');
    let proveSawNonZeroWitness = false;
    let proveSawNonZeroSeed = false;
    let capturedWitnessBytes = null;
    let capturedSeed = null;

    const { prover, memory, allocs, deallocs } = makeMockProver({
      onProve(wPtr, wLen, sPtr, oPtr, mem) {
        const wView = new Uint8Array(mem.buffer, wPtr, wLen);
        const sView = new Uint8Array(mem.buffer, sPtr, 32);
        proveSawNonZeroWitness = wView.some((b) => b !== 0);
        proveSawNonZeroSeed = sView.every((b) => b === 0x5a);
        // Dirty output slice before trapping to confirm oPtr is also zeroed in finally.
        new Uint8Array(mem.buffer, oPtr, PROVE_OUTPUT_BYTES).fill(0xab);
        throw trapErr;
      },
      onDealloc() {
        throw new Error('secondary wasm_dealloc failure after trap');
      },
    });

    const origGetRandomValues = globalThis.crypto.getRandomValues.bind(globalThis.crypto);
    const origSet = Uint8Array.prototype.set;
    globalThis.crypto.getRandomValues = (arr) => {
      if (arr instanceof Uint8Array && arr.byteLength === 32) {
        arr.fill(0x5a);
        capturedSeed = arr;
        return arr;
      }
      return origGetRandomValues(arr);
    };
    Uint8Array.prototype.set = function patchedSet(src, offset) {
      if (src instanceof Uint8Array && src.byteLength === WITNESS_TOTAL_BYTES) {
        capturedWitnessBytes = src;
      }
      return origSet.call(this, src, offset);
    };

    try {
      let caught = null;
      try {
        prover.proveJoinsplit(secretWitness);
      } catch (err) {
        caught = err;
      }
      assert.strictEqual(caught, trapErr, 'exact WebAssembly.RuntimeError must propagate unmasked');
      assert.ok(caught instanceof WebAssembly.RuntimeError);
    } finally {
      globalThis.crypto.getRandomValues = origGetRandomValues;
      Uint8Array.prototype.set = origSet;
    }

    assert.equal(proveSawNonZeroWitness, true);
    assert.equal(proveSawNonZeroSeed, true);
    assert.ok(capturedWitnessBytes instanceof Uint8Array);
    assert.ok(
      capturedWitnessBytes.every((b) => b === 0),
      'JS witnessBytes buffer must be scrubbed to all zeros after WASM trap',
    );
    assert.ok(capturedSeed instanceof Uint8Array);
    assert.ok(
      capturedSeed.every((b) => b === 0),
      'JS generated seed buffer must be scrubbed to all zeros after WASM trap',
    );
    assert.equal(allocs.length, 3);
    const [[wPtr, wLen], [sPtr, sLen], [oPtr, oLen]] = allocs;
    assert.ok(new Uint8Array(memory.buffer, wPtr, wLen).every((b) => b === 0), 'WASM wPtr zeroed');
    assert.ok(new Uint8Array(memory.buffer, sPtr, sLen).every((b) => b === 0), 'WASM sPtr zeroed');
    assert.ok(new Uint8Array(memory.buffer, oPtr, oLen).every((b) => b === 0), 'WASM oPtr zeroed');
    assert.deepEqual(
      deallocs,
      [
        [oPtr, PROVE_OUTPUT_BYTES],
        [sPtr, 32],
        [wPtr, WITNESS_TOTAL_BYTES],
      ],
      'all three WASM buffers must have independent dealloc guards',
    );
  }

  // (2) proveJoinsplit traps AND memory.buffer getter itself throws in finally:
  //     JS secret witness/seed buffers are STILL zeroed FIRST and exact RuntimeError propagates.
  {
    const trapErr = new WebAssembly.RuntimeError('wasm memory corrupted');
    const backing = new WebAssembly.Memory({ initial: 1 });
    let poisonMemory = false;
    let capturedWitnessBytes = null;
    let capturedSeed = null;

    const { prover } = makeMockProver({
      memoryGetter() {
        if (poisonMemory) throw new Error('detached/trapped WASM memory');
        return backing;
      },
      onProve() {
        poisonMemory = true;
        throw trapErr;
      },
    });

    const origGetRandomValues = globalThis.crypto.getRandomValues.bind(globalThis.crypto);
    const origSet = Uint8Array.prototype.set;
    globalThis.crypto.getRandomValues = (arr) => {
      if (arr instanceof Uint8Array && arr.byteLength === 32) {
        arr.fill(0x6b);
        capturedSeed = arr;
        return arr;
      }
      return origGetRandomValues(arr);
    };
    Uint8Array.prototype.set = function patchedSet(src, offset) {
      if (src instanceof Uint8Array && src.byteLength === WITNESS_TOTAL_BYTES) {
        capturedWitnessBytes = src;
      }
      return origSet.call(this, src, offset);
    };

    try {
      let caught = null;
      try {
        prover.proveJoinsplit(secretWitness);
      } catch (err) {
        caught = err;
      }
      assert.strictEqual(caught, trapErr);
    } finally {
      globalThis.crypto.getRandomValues = origGetRandomValues;
      Uint8Array.prototype.set = origSet;
    }

    assert.ok(capturedWitnessBytes && capturedWitnessBytes.every((b) => b === 0));
    assert.ok(capturedSeed && capturedSeed.every((b) => b === 0));
  }

  // (3) proveJoinsplit OOM/trap on 2nd and 3rd wasm_alloc cleans up earlier pointers without leaking
  //     and scrubs generated seed.
  for (const failOnAllocIdx of [1, 2]) {
    const allocTrap = new WebAssembly.RuntimeError(`OOM on alloc #${failOnAllocIdx + 1}`);
    let capturedSeed = null;
    const { prover, allocs, deallocs } = makeMockProver({
      onAlloc(len, prevAllocs, doAlloc) {
        if (prevAllocs.length === failOnAllocIdx) {
          throw allocTrap;
        }
        return doAlloc();
      },
    });
    const origGetRandomValues = globalThis.crypto.getRandomValues.bind(globalThis.crypto);
    globalThis.crypto.getRandomValues = (arr) => {
      if (arr instanceof Uint8Array && arr.byteLength === 32) {
        arr.fill(0x7c);
        capturedSeed = arr;
        return arr;
      }
      return origGetRandomValues(arr);
    };
    try {
      let caught = null;
      try {
        prover.proveJoinsplit(secretWitness);
      } catch (err) {
        caught = err;
      }
      assert.strictEqual(caught, allocTrap);
    } finally {
      globalThis.crypto.getRandomValues = origGetRandomValues;
    }
    assert.ok(capturedSeed && capturedSeed.every((b) => b === 0));
    assert.equal(allocs.length, failOnAllocIdx);
    assert.deepEqual(
      deallocs,
      allocs.slice().reverse(),
      `alloc failure #${failOnAllocIdx + 1} must dealloc all earlier allocations and never ptr=0`,
    );
  }

  // (4) poseidonHashWasm: 2nd wasm_alloc trap cleans up inPtr; hash trap + throwing dealloc
  //     preserves exact WebAssembly.RuntimeError and zeroes both WASM buffers.
  {
    const allocTrap = new WebAssembly.RuntimeError('OOM on poseidon outPtr');
    const { prover, allocs, deallocs } = makeMockProver({
      onAlloc(len, prevAllocs, doAlloc) {
        if (prevAllocs.length === 1) throw allocTrap;
        return doAlloc();
      },
    });
    let caught = null;
    try {
      prover.poseidonHashWasm([new Uint8Array(32).fill(0x11)]);
    } catch (err) {
      caught = err;
    }
    assert.strictEqual(caught, allocTrap);
    assert.equal(allocs.length, 1);
    assert.deepEqual(deallocs, allocs);
  }
  {
    const hashTrap = new WebAssembly.RuntimeError('unreachable in wasm_poseidon_hash');
    const { prover, memory, allocs, deallocs } = makeMockProver({
      onPoseidon(_arity, _inPtr, outPtr, mem) {
        new Uint8Array(mem.buffer, outPtr, 32).fill(0xdd);
        throw hashTrap;
      },
      onDealloc() {
        throw new Error('poseidon dealloc failed');
      },
    });
    let caught = null;
    try {
      prover.poseidonHashWasm([new Uint8Array(32).fill(0x22), new Uint8Array(32).fill(0x33)]);
    } catch (err) {
      caught = err;
    }
    assert.strictEqual(caught, hashTrap);
    assert.equal(allocs.length, 2);
    const [[inPtr, inLen], [outPtr, outLen]] = allocs;
    assert.ok(new Uint8Array(memory.buffer, inPtr, inLen).every((b) => b === 0));
    assert.ok(new Uint8Array(memory.buffer, outPtr, outLen).every((b) => b === 0));
    assert.deepEqual(deallocs, [
      [outPtr, 32],
      [inPtr, 64],
    ]);
  }

  // (5) loadProvingKeyCompressed: alloc trap does not call dealloc; load trap + throwing dealloc
  //     preserves exact WebAssembly.RuntimeError, zeroes WASM buffer, and leaves pkReady=false.
  {
    const allocTrap = new WebAssembly.RuntimeError('OOM on pk alloc');
    const { prover, deallocs } = makeMockProver({
      pkReady: false,
      onAlloc() {
        throw allocTrap;
      },
    });
    let caught = null;
    try {
      prover.loadProvingKeyCompressed(new Uint8Array(64).fill(0x44), { allowCustomPk: true });
    } catch (err) {
      caught = err;
    }
    assert.strictEqual(caught, allocTrap);
    assert.equal(deallocs.length, 0);
    assert.equal(prover.pkReady, false);
  }
  {
    const pkTrap = new WebAssembly.RuntimeError('unreachable in wasm_load_pk_compressed');
    const { prover, memory, allocs, deallocs } = makeMockProver({
      pkReady: false,
      onLoadPk() {
        throw pkTrap;
      },
      onDealloc() {
        throw new Error('pk dealloc failed');
      },
    });
    let caught = null;
    try {
      prover.loadProvingKeyCompressed(new Uint8Array(64).fill(0x55), { allowCustomPk: true });
    } catch (err) {
      caught = err;
    }
    assert.strictEqual(caught, pkTrap);
    assert.equal(prover.pkReady, false);
    assert.equal(allocs.length, 1);
    const [[ptr, len]] = allocs;
    assert.ok(new Uint8Array(memory.buffer, ptr, len).every((b) => b === 0));
    assert.deepEqual(deallocs, [[ptr, 64]]);
  }
});

test('fetchGlobalRootHistory rejects lagging confirmed snapshot when fresh note is missing from finalized', async () => {
  const leaf0 = 101n;
  const leaf1 = 202n;
  const leafLane1 = 303n;
  const lane0R1 = computeLaneRootFromLeaves([leaf0]);
  const lane0R2 = computeLaneRootFromLeaves([leaf0, leaf1]);
  const lane1R1 = computeLaneRootFromLeaves([leafLane1]);

  const makeRoots = (l0Count, l1Count) => {
    const laneRoots = new Array(NUM_LANES).fill(ZERO_HASHES_4ARY[18]);
    const laneCounts = new Array(NUM_LANES).fill(0n);
    if (l0Count === 1n) laneRoots[0] = lane0R1;
    else if (l0Count === 2n) laneRoots[0] = lane0R2;
    if (l1Count === 1n) laneRoots[1] = lane1R1;
    laneCounts[0] = l0Count;
    laneCounts[1] = l1Count;
    return { laneRoots, laneCounts };
  };

  const buildRh = (latestL0, latestL1, stableL0, stableL1, latestSlot, stableSlot) => {
    const latest = makeRoots(latestL0, latestL1);
    const stable = makeRoots(stableL0, stableL1);
    return makeSyntheticRootHistory({
      poolId: 0,
      laneRoots: latest.laneRoots,
      laneCounts: latest.laneCounts,
      stableLaneRoots: stable.laneRoots,
      stableLaneCounts: stable.laneCounts,
      slotCursor: 5,
      slotCount: 6,
      epochCursor: 2,
      epochCount: 3,
      latestSlot,
      stableSlot,
    });
  };

  // Note (lane 0, leafIndex 1n) is absent from finalized (lane 0 count = 1n, so
  // selectRootSnapshotForNotes returns null) and present in confirmed (lane 0 count = 2n).
  // Every inconsistent/lagging confirmed replica MUST fail closed instead of being accepted.
  const laggingCases = [
    [
      'confirmed.latestSlot < fin.latestSlot',
      buildRh(1n, 0n, 1n, 0n, 200n, 96n),
      buildRh(2n, 0n, 1n, 0n, 198n, 96n),
    ],
    [
      'confirmed.stableSlot < fin.stableSlot',
      buildRh(1n, 0n, 1n, 0n, 150n, 128n),
      buildRh(2n, 0n, 1n, 0n, 160n, 96n),
    ],
    [
      'confirmed.latestLaneCounts[1] < fin.latestLaneCounts[1]',
      buildRh(1n, 1n, 1n, 0n, 150n, 96n),
      buildRh(2n, 0n, 1n, 0n, 160n, 96n),
    ],
    [
      'confirmed.stableLaneCounts[1] < fin.stableLaneCounts[1]',
      buildRh(1n, 1n, 1n, 1n, 150n, 128n),
      buildRh(2n, 1n, 1n, 0n, 160n, 128n),
    ],
  ];

  for (const [label, fin, conf] of laggingCases) {
    await assert.rejects(
      () =>
        fetchGlobalRootHistory({
          poolId: 0,
          requiredNotes: [{ laneId: 0, leafIndex: 1n }],
          fetchFinalized: async () => [fin.raw],
          fetchConfirmed: async () => [conf.raw],
        }),
      /Confirmed GlobalRootHistory lags behind finalized snapshot/,
      `fetchGlobalRootHistory must reject lagging confirmed snapshot (${label})`,
    );
  }

  // Positive control: monotonic confirmed snapshot containing the fresh note (0, 1n) succeeds.
  const finOk = buildRh(1n, 1n, 1n, 1n, 150n, 128n);
  const confOk = buildRh(2n, 1n, 1n, 1n, 160n, 128n);
  const resOk = await fetchGlobalRootHistory({
    poolId: 0,
    requiredNotes: [{ laneId: 0, leafIndex: 1n }],
    fetchFinalized: async () => [finOk.raw],
    fetchConfirmed: async () => [confOk.raw],
  });
  assert.equal(resOk.commitment, 'confirmed');
  assert.equal(resOk.snapshot.ringKind, ROOT_RING_SLOT);
  assert.equal(resOk.snapshot.ringIdx, 5);
  assert.equal(resOk.snapshot.slot, 160n);
  assert.deepEqual(resOk.snapshot.superRoot, frToBeBytes(confOk.superRoot));
});

test('v1.3.0 audit fixes #1-#6: lane currentRoot verification, RPC batch strictness, root parity, prover/poseidon/relayer/nk hardening', async () => {
  // === Fix #1: Pass 1A SubtreeRootPage + frontier SubtreePage verified against LaneTreeState.currentRoot ===
  {
    const alice = deriveKeysFromSeed(new Uint8Array(32).fill(0x9d));
    const fvk = exportFullViewingKey(alice);
    const wsolAsset = deriveAssetId(WSOL_MINT_BYTES);

    const sealedLeaves = Array.from({ length: SUBTREE_LEAVES }, (_, i) => BigInt(i + 100));
    const sealedSubroot = computeSubtree256Root(sealedLeaves, SUBTREE_LEAVES);

    const { tweak, blinding, memo } = encryptNoteMemo(
      alice.viewPk,
      new Uint8Array(32).fill(0x9e),
      5_555_555n,
      WSOL_MINT_BYTES,
    );
    const aliceCm = computeNoteCommitment(deriveStealthOwner(alice.spendPk, tweak), wsolAsset, 5_555_555n, blinding);
    const frontier3 = [701n, aliceCm, 703n];
    const frontier4Live = [701n, aliceCm, 703n, 704n];
    const nextLeaf = BigInt(SUBTREE_LEAVES + 3);
    const realLaneRoot = computeLaneRootFromSubroots([sealedSubroot], frontier3);

    const poolPda = derivePoolPdaSync(0).address;
    const lane0Pda = deriveLanePdaSync(0, 0).address;
    const sr0Pda = deriveSubrootPdaSync(0, 0, 0n).address;
    const sub0Pda = deriveSubtreePdaSync(0, 0, 0n).address;
    const sub1Pda = deriveSubtreePdaSync(0, 0, 1n).address;

    const baseAccounts = new Map([
      [poolPda, makePoolState(1)],
      [lane0Pda, makeLaneState(0, nextLeaf, 0n, realLaneRoot)],
      [sr0Pda, makeSubrootPage(0, 0n, [sealedSubroot])],
      [sub0Pda, makeSubtreePage(0, 0n, sealedLeaves)],
      [sub1Pda, makeSubtreePage(0, 1n, frontier3)],
    ]);
    const totalMemoPages = Math.ceil(Number(nextLeaf) / MEMO_NOTES_PER_PAGE);
    const targetLeaf = SUBTREE_LEAVES + 1;
    for (let m = 0; m < totalMemoPages; m++) {
      const cnt = Math.min(MEMO_NOTES_PER_PAGE, Number(nextLeaf) - m * MEMO_NOTES_PER_PAGE);
      const mraw = makeMemoPageWithMeta(0, BigInt(m), cnt);
      if (Math.floor(targetLeaf / MEMO_NOTES_PER_PAGE) === m) {
        writeMemoSlot(mraw, targetLeaf % MEMO_NOTES_PER_PAGE, memo);
      }
      baseAccounts.set(deriveMemoPdaSync(0, 0, BigInt(m)).address, mraw);
    }

    // (a) Tampered/fork-skewed frontier SubtreePage (len == frontierRem and len == frontierRem + 1)
    for (const [label, badFrontier] of [
      ['tampered frontier (len == frontierRem)', [701n, 999_999n, 703n]],
      ['tampered frontier (len == frontierRem + 1)', [701n, 999_999n, 703n, 704n]],
    ]) {
      const badAccounts = new Map(baseAccounts);
      badAccounts.set(sub1Pda, makeSubtreePage(0, 1n, badFrontier));
      const st = new CompactWalletStore(0, 0n);
      await assert.rejects(
        () =>
          syncCompactStoreWithRpc({
            store: st,
            fvk,
            fetchBatch: async (addrs) => addrs.map((a) => badAccounts.get(a) ?? null),
          }),
        /Lane #0 root mismatch/,
        `${label} must be rejected`,
      );
      assert.equal(st.lanes[0].nextMemoLeaf, 0n);
      assert.equal(st.lanes[0].frontierLeaves.length, 0);
      assert.equal(st.lanes[0].finalizedSubroots.length, 0);
      assert.equal(st.notes.length, 0);
    }

    // (b) Tampered Pass 1A SubtreeRootPage in 'fast' mode (0 hits, frontierRem == 0 -> 0 SubtreePages fetched)
    {
      const sealedOnlyRoot = computeLaneRootFromSubroots([sealedSubroot]);
      const badSrAccounts = new Map([
        [poolPda, makePoolState(1)],
        [lane0Pda, makeLaneState(0, BigInt(SUBTREE_LEAVES), 0n, sealedOnlyRoot)],
        [sr0Pda, makeSubrootPage(0, 0n, [42_424_242n])],
      ]);
      for (let m = 0; m < Math.ceil(SUBTREE_LEAVES / MEMO_NOTES_PER_PAGE); m++) {
        const cnt = Math.min(MEMO_NOTES_PER_PAGE, SUBTREE_LEAVES - m * MEMO_NOTES_PER_PAGE);
        badSrAccounts.set(deriveMemoPdaSync(0, 0, BigInt(m)).address, makeMemoPageWithMeta(0, BigInt(m), cnt));
      }
      const st = new CompactWalletStore(0, 0n);
      await assert.rejects(
        () =>
          syncCompactStoreWithRpc({
            store: st,
            fvk,
            privacyMode: 'fast',
            fetchBatch: async (addrs) => addrs.map((a) => badSrAccounts.get(a) ?? null),
          }),
        /Lane #0 root mismatch/,
        'tampered Pass 1A SubtreeRootPage must be rejected',
      );
      assert.equal(st.lanes[0].finalizedSubroots.length, 0);
      assert.equal(st.lanes[0].nextMemoLeaf, 0n);
    }

    // (c) Live-advancing frontier SubtreePage (`frontierRem + 1` leaves matching first `frontierRem` leaves)
    {
      const liveAccounts = new Map(baseAccounts);
      liveAccounts.set(sub1Pda, makeSubtreePage(0, 1n, frontier4Live));
      const st = new CompactWalletStore(0, 0n);
      const res = await syncCompactStoreWithRpc({
        store: st,
        fvk,
        fetchBatch: async (addrs) => addrs.map((a) => liveAccounts.get(a) ?? null),
      });
      assert.equal(res.discoveredNotes, 1);
      assert.equal(st.notes.length, 1);
      assert.equal(st.notes[0].leafIndex, BigInt(SUBTREE_LEAVES + 1));
      assert.equal(st.lanes[0].nextMemoLeaf, nextLeaf);
      assert.equal(st.lanes[0].finalizedSubroots.length, 1);
      assert.equal(st.lanes[0].frontierSubSeq, 1n);
      assert.equal(
        st.lanes[0].frontierLeaves.length,
        3,
        'unverified trailing live leaf beyond frontierRem must NOT be committed',
      );
      for (let i = 0; i < frontier3.length; i++) {
        assert.deepEqual(st.lanes[0].frontierLeaves[i], frToBeBytes(frontier3[i]));
      }
    }
  }

  // === Fix #2: createSolanaRpcBatchFetcher validates JSON-RPC response shape and value.length ===
  {
    const origFetch = globalThis.fetch;
    try {
      const fetcher = createSolanaRpcBatchFetcher('https://rpc.example.invalid', 'confirmed');
      const addrs = [derivePoolPdaSync(0).address, deriveLanePdaSync(0, 0).address];

      for (const [label, body] of [
        ['null body', null],
        ['string body', 'oops'],
        ['array body', []],
        ['empty object', {}],
        ['result null', { result: null }],
        ['result missing value', { result: {} }],
        ['truncated value array', { result: { value: [null] } }],
        ['oversized value array', { result: { value: [null, null, null] } }],
        ['rpc error object', { error: { message: 'rate limited' } }],
        ['malformed non-null account entry', { result: { value: [{}, null] } }],
      ]) {
        globalThis.fetch = async () => new Response(JSON.stringify(body), { status: 200 });
        await assert.rejects(() => fetcher(addrs), Error, `createSolanaRpcBatchFetcher must reject ${label}`);
      }

      const b64 = Buffer.from([0xde, 0xad, 0xbe, 0xef]).toString('base64');
      globalThis.fetch = async () =>
        new Response(JSON.stringify({ result: { value: [null, { data: [b64, 'base64'] }] } }), { status: 200 });
      const okRes = await fetcher(addrs);
      assert.equal(okRes.length, 2);
      assert.equal(okRes[0], null);
      assert.deepEqual(okRes[1], new Uint8Array([0xde, 0xad, 0xbe, 0xef]));
    } finally {
      globalThis.fetch = origFetch;
    }
  }

  // === Fix #3: fetchGlobalRootHistory enforces epochInterval & all 4 equal-count lane_roots pairings ===
  {
    const l0_1 = computeLaneRootFromLeaves([11n]);
    const l0_2 = computeLaneRootFromLeaves([11n, 22n]);
    const l0_3 = computeLaneRootFromLeaves([11n, 22n, 33n]);
    const l1_a1 = computeLaneRootFromLeaves([101n]);
    const l1_a2 = computeLaneRootFromLeaves([101n, 102n]);
    const l1_b1 = computeLaneRootFromLeaves([201n]);
    const l1_b2 = computeLaneRootFromLeaves([201n, 202n]);
    const l1_b3 = computeLaneRootFromLeaves([201n, 202n, 203n]);
    const z0 = [0n, ZERO_HASHES_4ARY[18]];

    const makeState = (l0, l1) => {
      const laneRoots = new Array(NUM_LANES).fill(ZERO_HASHES_4ARY[18]);
      const laneCounts = new Array(NUM_LANES).fill(0n);
      if (l0[0] > 0n) {
        laneCounts[0] = l0[0];
        laneRoots[0] = l0[1];
      }
      if (l1[0] > 0n) {
        laneCounts[1] = l1[0];
        laneRoots[1] = l1[1];
      }
      return { laneRoots, laneCounts };
    };
    const buildRh = (latestL0, latestL1, stableL0, stableL1, latestSlot, stableSlot, epochInterval) => {
      const latest = makeState(latestL0, latestL1);
      const stable = makeState(stableL0, stableL1);
      return makeSyntheticRootHistory({
        poolId: 0,
        laneRoots: latest.laneRoots,
        laneCounts: latest.laneCounts,
        stableLaneRoots: stable.laneRoots,
        stableLaneCounts: stable.laneCounts,
        slotCursor: 5,
        slotCount: 6,
        epochCursor: 2,
        epochCount: 3,
        latestSlot,
        stableSlot,
        epochInterval,
      });
    };

    const mismatchCases = [
      [
        'epochInterval mismatch',
        buildRh([2n, l0_2], z0, [1n, l0_1], z0, 150n, 128n, 32n),
        buildRh([3n, l0_3], z0, [2n, l0_2], z0, 160n, 128n, 64n),
      ],
      [
        'latest == latest laneRoots mismatch',
        buildRh([2n, l0_2], [1n, l1_a1], [1n, l0_1], z0, 150n, 128n, 32n),
        buildRh([3n, l0_3], [1n, l1_b1], [2n, l0_2], z0, 160n, 128n, 32n),
      ],
      [
        'stable == stable laneRoots mismatch',
        buildRh([2n, l0_2], [2n, l1_a2], [1n, l0_1], [1n, l1_a1], 150n, 128n, 32n),
        buildRh([3n, l0_3], [3n, l1_b3], [2n, l0_2], [1n, l1_b1], 160n, 128n, 32n),
      ],
      [
        'conf.stable == fin.latest laneRoots mismatch',
        buildRh([2n, l0_2], [1n, l1_a1], [1n, l0_1], z0, 150n, 128n, 32n),
        buildRh([3n, l0_3], [2n, l1_b2], [2n, l0_2], [1n, l1_b1], 160n, 128n, 32n),
      ],
      [
        'conf.latest == fin.stable laneRoots mismatch',
        buildRh([2n, l0_2], [1n, l1_a1], [1n, l0_1], [1n, l1_a1], 150n, 128n, 32n),
        buildRh([3n, l0_3], [1n, l1_b1], [2n, l0_2], [1n, l1_b1], 160n, 128n, 32n),
      ],
    ];

    for (const [label, fin, conf] of mismatchCases) {
      // Branch 1: note (0, 1n) has finalizedSlotFallback -> falls back to finalized
      const fb = await fetchGlobalRootHistory({
        poolId: 0,
        requiredNotes: [{ laneId: 0, leafIndex: 1n }],
        fetchFinalized: async () => [fin.raw],
        fetchConfirmed: async () => [conf.raw],
      });
      assert.equal(fb.commitment, 'finalized', `${label}: must fall back to finalizedSlotFallback`);
      assert.equal(fb.snapshot.slot, 150n, label);
      assert.deepEqual(fb.snapshot.superRoot, frToBeBytes(fin.superRoot), label);

      // Branch 2: note (0, 2n) missing from finalized -> fails closed
      await assert.rejects(
        () =>
          fetchGlobalRootHistory({
            poolId: 0,
            requiredNotes: [{ laneId: 0, leafIndex: 2n }],
            fetchFinalized: async () => [fin.raw],
            fetchConfirmed: async () => [conf.raw],
          }),
        /Confirmed GlobalRootHistory lags behind finalized snapshot/,
        `${label}: must fail closed when finalized has no fallback`,
      );
    }
  }

  // === Fix #4: AudrenWasmProver.init validates wasmBytes & pkCompressed synchronously before any fetch() ===
  {
    const origFetch = globalThis.fetch;
    let fetchCalls = 0;
    try {
      globalThis.fetch = async () => {
        fetchCalls++;
        throw new Error('fetch should never have been initiated');
      };
      await assert.rejects(
        () =>
          AudrenWasmProver.init({
            wasmUrl: 'https://example.invalid/audren_circuits.wasm',
            pkCompressed: 'not-bytes',
          }),
        RangeError,
      );
      assert.equal(fetchCalls, 0, 'invalid pkCompressed must throw before initiating wasmUrl fetch()');

      await assert.rejects(
        () =>
          AudrenWasmProver.init({
            wasmBytes: 'not-bytes',
            pkUrl: 'https://example.invalid/audren_joinsplit.pk',
          }),
        RangeError,
      );
      assert.equal(fetchCalls, 0, 'invalid wasmBytes must throw before initiating pkUrl fetch()');
    } finally {
      globalThis.fetch = origFetch;
    }
  }

  // === Fix #5: encodeJoinsplitWitness enforces canonical Fr in 0..r-1 & packPublicAmounts enforces u64 ===
  {
    const makeValidWitness = () => ({
      superRoot: 1n,
      txAssetId: 2n,
      publicAssetId: 3n,
      publicAmountOut: 100n,
      relayerFeeAmount: 10n,
      ctxHash: 4n,
      omitNf1: false,
      inputs: [dummyInputWitness(5n, 2n, 6n), dummyInputWitness(7n, 2n, 8n)],
      outputs: [
        dummyOutputWitness(2n, 9n),
        dummyOutputWitness(2n, 10n),
        dummyOutputWitness(2n, 11n),
      ],
    });
    assert.equal(encodeJoinsplitWitness(makeValidWitness()).byteLength, 4611);

    for (const badFr of [-1n, BN254_FR_MODULUS, BN254_FR_MODULUS + 1n]) {
      assert.throws(
        () => encodeJoinsplitWitness({ ...makeValidWitness(), ctxHash: badFr }),
        RangeError,
        `encodeJoinsplitWitness must reject non-canonical ctxHash=${badFr}`,
      );
      assert.throws(
        () => encodeJoinsplitWitness({ ...makeValidWitness(), superRoot: badFr }),
        RangeError,
        `encodeJoinsplitWitness must reject non-canonical superRoot=${badFr}`,
      );
      const wBadInp = makeValidWitness();
      wBadInp.inputs[0].spendSk = badFr;
      assert.throws(
        () => encodeJoinsplitWitness(wBadInp),
        RangeError,
        `encodeJoinsplitWitness must reject non-canonical inputs[0].spendSk=${badFr}`,
      );
      const wBadOut = makeValidWitness();
      wBadOut.outputs[0].blinding = badFr;
      assert.throws(
        () => encodeJoinsplitWitness(wBadOut),
        RangeError,
        `encodeJoinsplitWitness must reject non-canonical outputs[0].blinding=${badFr}`,
      );
    }

    const u64Max = (1n << 64n) - 1n;
    assert.equal(packPublicAmounts(0n, 0n), 0n);
    assert.equal(packPublicAmounts(u64Max, u64Max), u64Max + (u64Max << 64n));
    for (const badU64 of [-1n, u64Max + 1n]) {
      assert.throws(() => packPublicAmounts(badU64, 0n), RangeError);
      assert.throws(() => packPublicAmounts(0n, badU64), RangeError);
    }
  }

  // === Fix #6: syncCompactStoreWithRpc requires fvk.nk upfront & AudrenGatewayClient throws on HTTP 200 invalid JSON ===
  {
    const keys = deriveKeysFromSeed(new Uint8Array(32).fill(0xab));
    const fvk = exportFullViewingKey(keys);
    const store = new CompactWalletStore(0, 0n);
    let fetchCalls = 0;
    for (const badNk of [undefined, null, 'bad', new Uint8Array(31), new Uint8Array(33)]) {
      await assert.rejects(
        () =>
          syncCompactStoreWithRpc({
            store,
            fvk: { spendPk: fvk.spendPk, nk: badNk, viewSk: fvk.viewSk, viewPk: fvk.viewPk },
            fetchBatch: async () => {
              fetchCalls++;
              return [];
            },
          }),
        RangeError,
        `syncCompactStoreWithRpc must reject fvk.nk=${String(badNk)} upfront`,
      );
    }
    assert.equal(fetchCalls, 0, 'invalid fvk.nk must fail BEFORE any RPC call');

    const origFetch = globalThis.fetch;
    try {
      const gw = new AudrenGatewayClient('https://gateway.example.invalid');
      globalThis.fetch = async () => new Response('<html>captive portal</html>', { status: 200 });
      await assert.rejects(
        () => gw.getInfo('mainnet'),
        /Gateway returned invalid JSON/,
        'HTTP 200 non-JSON gateway body must throw instead of returning null',
      );

      globalThis.fetch = async () => new Response('<html>bad gateway</html>', { status: 502 });
      await assert.rejects(() => gw.getInfo('mainnet'), /Gateway HTTP 502/);

      globalThis.fetch = async () =>
        new Response(JSON.stringify({ error: 'rate limited' }), { status: 429 });
      await assert.rejects(() => gw.getInfo('mainnet'), /rate limited/);
    } finally {
      globalThis.fetch = origFetch;
    }
  }
});

test('Audit remediation regressions: OpenPage maxPayerDeficit, windowed HRW, batched witness, ctx_hash promotion, tx-v1 bounds, prover PK pin & dispose', async () => {
  // 1. H-1 & M-3: OpenPage 23 B layout + mandatory vs proactive lookahead separation
  const payer = base58Encode(new Uint8Array(32).fill(0x22));
  const lookahead = planAutoOpenPages({
    poolId: 0,
    laneId: 0,
    nextLeaf: 86n,
    nfCount: 540n,
    numOutputs: 1,
    numNfs: 1,
  });
  assert.equal(lookahead.length, 2);
  assert.equal(lookahead.every((t) => t.mandatory === false), true);
  const proactiveIxs = buildAutoOpenPageInstructions({
    payer,
    poolId: 0,
    laneId: 0,
    nextLeaf: 86n,
    nfCount: 540n,
    numOutputs: 1,
    numNfs: 1,
  });
  for (const ix of proactiveIxs) {
    assert.equal(ix.data.byteLength, 23);
    // Proactive lookahead MUST encode maxPayerDeficit = 0n
    const dv = new DataView(ix.data.buffer, ix.data.byteOffset, ix.data.byteLength);
    assert.equal(dv.getBigUint64(15, true), 0n);
  }
  const skippedProactive = buildAutoOpenPageInstructions({
    payer,
    poolId: 0,
    laneId: 0,
    nextLeaf: 86n,
    nfCount: 540n,
    numOutputs: 1,
    numNfs: 1,
    includeProactive: false,
  });
  assert.equal(skippedProactive.length, 0);

  const mandatoryRoll = planAutoOpenPages({
    poolId: 0,
    laneId: 0,
    nextLeaf: 96n,
    nfCount: 600n,
    numOutputs: 1,
    numNfs: 1,
  });
  assert.equal(mandatoryRoll.length, 2);
  assert.equal(mandatoryRoll.every((t) => t.mandatory === true), true);

  // 2. H-3: Windowed HRW decoys strictly fall inside [startSeq .. sealedCount) & reject duplicate lanes
  const vsk = new Uint8Array(32).fill(0x42);
  const scope = new TextEncoder().encode('sync-window-test');
  const winDecoys = selectHrwSealedDecoys({
    decoyKey: vsk,
    scope,
    epochBucket: 0n,
    sealedByLane: [
      { laneId: 0, startSeq: 10_000n, sealedCount: 10_010n },
      { laneId: 1, startSeq: 10_000n, sealedCount: 10_010n },
    ],
    alreadySelected: new Set(['0:10005']),
    targetSealed: 16,
  });
  assert.equal(winDecoys.length, 15);
  for (const d of winDecoys) {
    assert.ok(d.pageSeq >= 10_000n && d.pageSeq < 10_010n, 'decoy must stay inside scanned window');
  }
  assert.throws(
    () =>
      selectHrwSealedDecoys({
        decoyKey: vsk,
        scope,
        epochBucket: 0n,
        sealedByLane: [
          { laneId: 0, sealedCount: 5n },
          { laneId: 0, sealedCount: 10n },
        ],
        alreadySelected: new Set(),
        targetSealed: 4,
      }),
    RangeError,
  );
  // R1-2 Low: reject startSeq / sealedCount > U64_MAX
  assert.throws(
    () =>
      selectHrwSealedDecoys({
        decoyKey: vsk,
        scope,
        epochBucket: 0n,
        sealedByLane: [{ laneId: 0, startSeq: 1n << 64n, sealedCount: (1n << 64n) + 1n }],
        alreadySelected: new Set(),
        targetSealed: 4,
      }),
    RangeError,
  );
  assert.throws(
    () =>
      selectHrwSealedDecoys({
        decoyKey: vsk,
        scope,
        epochBucket: 0n,
        sealedByLane: [{ laneId: 0, startSeq: 0n, sealedCount: 1n << 64n }],
        alreadySelected: new Set(),
        targetSealed: 4,
      }),
    RangeError,
  );

  // R1-2 High & Medium: End-to-end Pass 1D Case 2 uniform window [19..30) + 5 tail decoys,
  // AND MAX_SYNC_PAGES_PER_CALL (4,096 MemoPages -> 1,536 subtrees) planned ceiling cap!
  {
    const aliceH3 = deriveKeysFromSeed(new Uint8Array(32).fill(0x7a));
    const fvkH3 = exportFullViewingKey(aliceH3);
    const dummyLeaves = Array.from({ length: SUBTREE_LEAVES }, (_, i) => BigInt(i + 500));
    const dummySubroot = computeSubtree256Root(dummyLeaves, SUBTREE_LEAVES);
    const encHit = encryptNoteMemo(aliceH3.viewPk, new Uint8Array(32).fill(0x7b), 1_234_567n, WSOL_MINT_BYTES);
    const hitCm = computeNoteCommitment(
      deriveStealthOwner(aliceH3.spendPk, encHit.tweak),
      deriveAssetId(WSOL_MINT_BYTES),
      1_234_567n,
      encHit.blinding,
    );
    const hitLeaves = [...dummyLeaves];
    hitLeaves[42] = hitCm;
    const hitSubroot = computeSubtree256Root(hitLeaves, SUBTREE_LEAVES);

    const poolPdaH3 = derivePoolPdaSync(0).address;
    const lane0PdaH3 = deriveLanePdaSync(0, 0).address;

    const runCase2 = async (includeHit) => {
      const totalSubs = 30;
      const startSub = 19;
      const hitSub = 25;
      const hitLeaf = hitSub * SUBTREE_LEAVES + 42;
      const nextLeaf = BigInt(totalSubs * SUBTREE_LEAVES);
      const subroots = Array.from({ length: totalSubs }, (_, s) =>
        includeHit && s === hitSub ? hitSubroot : dummySubroot,
      );
      const laneRoot = computeLaneRootFromSubroots(subroots);

      const subByAddr = new Map();
      for (let s = 0; s < totalSubs; s++) {
        subByAddr.set(deriveSubtreePdaSync(0, 0, BigInt(s)).address, {
          seq: s,
          bytes: makeSubtreePage(0, BigInt(s), includeHit && s === hitSub ? hitLeaves : dummyLeaves),
        });
      }
      const accounts = new Map([
        [poolPdaH3, makePoolState(1)],
        [lane0PdaH3, makeLaneState(0, nextLeaf, 0n, laneRoot)],
        [deriveSubrootPdaSync(0, 0, 0n).address, makeSubrootPage(0, 0n, subroots)],
      ]);
      const totalMemos = Math.ceil(Number(nextLeaf) / MEMO_NOTES_PER_PAGE);
      for (let m = 0; m < totalMemos; m++) {
        const cnt = Math.min(MEMO_NOTES_PER_PAGE, Number(nextLeaf) - m * MEMO_NOTES_PER_PAGE);
        const mraw = makeMemoPageWithMeta(0, BigInt(m), cnt);
        if (includeHit && Math.floor(hitLeaf / MEMO_NOTES_PER_PAGE) === m) {
          writeMemoSlot(mraw, hitLeaf % MEMO_NOTES_PER_PAGE, encHit.memo);
        }
        accounts.set(deriveMemoPdaSync(0, 0, BigInt(m)).address, mraw);
      }

      const stH3 = new CompactWalletStore(0, 0n);
      stH3.lanes[0].nextMemoLeaf = BigInt(startSub * SUBTREE_LEAVES);
      stH3.lanes[0].finalizedSubroots = subroots.slice(0, startSub).map((r) => frToBeBytes(r));

      const fetchedSubs = [];
      const res = await syncCompactStoreWithRpc({
        store: stH3,
        fvk: fvkH3,
        fetchBatch: async (addrs) =>
          addrs.map((a) => {
            const sub = subByAddr.get(a);
            if (sub) {
              fetchedSubs.push(sub.seq);
              return sub.bytes;
            }
            return accounts.get(a) ?? null;
          }),
      });
      assert.equal(res.discoveredNotes, includeHit ? 1 : 0);
      return fetchedSubs.sort((a, b) => a - b);
    };

    const subsHit = await runCase2(true);
    const subsNoHit = await runCase2(false);
    assert.equal(subsHit.length, 16, 'Case 2 must fetch exactly 16 sealed subtrees');
    assert.deepEqual(subsHit, subsNoHit, 'Case 2 hit vs 0-hit fetch set must be identical');
    for (let s = 19; s < 30; s++) {
      assert.ok(subsHit.includes(s), `Case 2 must uniformly fetch window subtree ${s}`);
    }
    assert.equal(subsHit.filter((s) => s < 19).length, 5, 'Case 2 must draw exactly 5 tail decoys');

    // Planned MAX_SYNC_PAGES_PER_CALL (4,096 MemoPages -> 1,536 subtrees) ceiling test
    const capSubs = 1_875;
    const capNextLeaf = BigInt(capSubs * SUBTREE_LEAVES);
    const capSubroots = Array.from({ length: capSubs }, () => dummySubroot);
    const capLaneRoot = computeLaneRootFromSubroots(capSubroots);
    const capPoolBytes = makePoolState(1);
    const capLaneBytes = makeLaneState(0, capNextLeaf, 0n, capLaneRoot);
    const capSubByAddr = new Map();
    for (let s = 0; s < capSubs; s++) {
      capSubByAddr.set(deriveSubtreePdaSync(0, 0, BigInt(s)).address, s);
    }
    const capMemoByAddr = new Map();
    for (let m = 0; m < 5_000; m++) {
      capMemoByAddr.set(deriveMemoPdaSync(0, 0, BigInt(m)).address, m);
    }
    const capStore = new CompactWalletStore(0, 0n);
    capStore.lanes[0].finalizedSubroots = capSubroots.map((r) => frToBeBytes(r));
    const capFetchedSubs = [];
    await syncCompactStoreWithRpc({
      store: capStore,
      fvk: fvkH3,
      fetchBatch: async (addrs) =>
        addrs.map((a) => {
          if (a === poolPdaH3) return capPoolBytes;
          if (a === lane0PdaH3) return capLaneBytes;
          const seq = capSubByAddr.get(a);
          if (seq !== undefined) {
            capFetchedSubs.push(seq);
            return makeSubtreePage(0, BigInt(seq), dummyLeaves);
          }
          const m = capMemoByAddr.get(a);
          if (m !== undefined) {
            return makeMemoPageWithMeta(0, BigInt(m), MEMO_NOTES_PER_PAGE);
          }
          return null;
        }),
    });
    assert.equal(capFetchedSubs.length, 16, 'Capped catch-up must fetch exactly 16 sealed decoys');
    for (const seq of capFetchedSubs) {
      assert.ok(seq < 1_536, `Decoy subtree ${seq} leaked past MAX_SYNC_PAGES_PER_CALL ceiling 1536`);
    }

    // R2-2 High-1: Multi-lane Pass 1C early-stop spillover (Lane 0 drops MemoPage 10 -> stops at
    // sub 4 and spills into Lane 1's 200 MemoPages [0..75) with hit at (1, 10)). MUST fetch
    // exact 16 sealed subtrees, all Lane 0 decoys < 4, and mix (1, 10) with Lane 1 decoys!
    {
      const lane0Subs = 1_875;
      const lane1Subs = 75;
      const hitSub = 10;
      const hitLeaf = hitSub * SUBTREE_LEAVES + 42;
      const lane0Subroots = Array.from({ length: lane0Subs }, () => dummySubroot);
      const lane1Subroots = Array.from({ length: lane1Subs }, (_, s) =>
        s === hitSub ? hitSubroot : dummySubroot,
      );
      const lane0Root = computeLaneRootFromSubroots(lane0Subroots);
      const lane1Root = computeLaneRootFromSubroots(lane1Subroots);
      const lane1PdaH3 = deriveLanePdaSync(0, 1).address;
      const spillPoolBytes = makePoolState(2);
      const spillLane0Bytes = makeLaneState(0, BigInt(lane0Subs * SUBTREE_LEAVES), 0n, lane0Root);
      const spillLane1Bytes = makeLaneState(1, BigInt(lane1Subs * SUBTREE_LEAVES), 0n, lane1Root);

      const spillSubMap = new Map();
      for (let s = 0; s < lane0Subs; s++) {
        spillSubMap.set(deriveSubtreePdaSync(0, 0, BigInt(s)).address, { laneId: 0, seq: s });
      }
      for (let s = 0; s < lane1Subs; s++) {
        spillSubMap.set(deriveSubtreePdaSync(0, 1, BigInt(s)).address, { laneId: 1, seq: s });
      }
      const spillMemoMap = new Map();
      for (let m = 0; m < 100; m++) {
        spillMemoMap.set(deriveMemoPdaSync(0, 0, BigInt(m)).address, { laneId: 0, m });
      }
      for (let m = 0; m < 200; m++) {
        spillMemoMap.set(deriveMemoPdaSync(0, 1, BigInt(m)).address, { laneId: 1, m });
      }
      const spillStore = new CompactWalletStore(0, 0n);
      spillStore.lanes[0].finalizedSubroots = lane0Subroots.map((r) => frToBeBytes(r));
      spillStore.lanes[1].finalizedSubroots = lane1Subroots.map((r) => frToBeBytes(r));
      const spillFetched = [];
      const spillRes = await syncCompactStoreWithRpc({
        store: spillStore,
        fvk: fvkH3,
        fetchBatch: async (addrs) =>
          addrs.map((a) => {
            if (a === poolPdaH3) return spillPoolBytes;
            if (a === lane0PdaH3) return spillLane0Bytes;
            if (a === lane1PdaH3) return spillLane1Bytes;
            const sub = spillSubMap.get(a);
            if (sub) {
              spillFetched.push(sub);
              return makeSubtreePage(
                sub.laneId,
                BigInt(sub.seq),
                sub.laneId === 1 && sub.seq === hitSub ? hitLeaves : dummyLeaves,
              );
            }
            const mm = spillMemoMap.get(a);
            if (mm) {
              if (mm.laneId === 0 && mm.m === 10) return null;
              const mraw = makeMemoPageWithMeta(mm.laneId, BigInt(mm.m), MEMO_NOTES_PER_PAGE);
              if (mm.laneId === 1 && Math.floor(hitLeaf / MEMO_NOTES_PER_PAGE) === mm.m) {
                writeMemoSlot(mraw, hitLeaf % MEMO_NOTES_PER_PAGE, encHit.memo);
              }
              return mraw;
            }
            return null;
          }),
      });
      assert.equal(spillRes.discoveredNotes, 1);
      assert.equal(spillFetched.length, 16, 'Early-stop spillover MUST fetch exact 16 sealed subtrees');
      let lane1Count = 0;
      for (const item of spillFetched) {
        if (item.laneId === 0) {
          assert.ok(item.seq < 4, `Lane 0 decoy ${item.seq} leaked past early-stop scanned ceiling 4`);
        } else {
          assert.equal(item.laneId, 1);
          assert.ok(item.seq < 75);
          lane1Count++;
        }
      }
      assert.ok(lane1Count >= 12, `Spilled Lane 1 hit must be surrounded by Lane 1 decoys (got ${lane1Count})`);
    }
  }

  // 3. H-10: computeExecCtxHash promotes payer / escrowInAta / escrowOutAta / vaultInAta / vaultOutAta
  const escrowIn = base58Encode(new Uint8Array(32).fill(0xaa));
  const routerProg = base58Encode(new Uint8Array(32).fill(0x77));
  const commonExec = {
    poolId: 0,
    outLaneId: 0,
    escrowShard: 1,
    changeMask: 0,
    feeOnOutput: false,
    assetIn: new Uint8Array(32).fill(1),
    amountIn: 100n,
    relayerFeeAmount: 0n,
    assetOut: new Uint8Array(32).fill(2),
    minAmountOut: 50n,
    routerProg,
    outStealthOwner: new Uint8Array(32).fill(3),
    outBlinding: new Uint8Array(32).fill(4),
    dynMemoHead: new Uint8Array(34).fill(5),
    dynMemoMask: new Uint8Array(72).fill(6),
    routerIxData: new Uint8Array([1, 2]),
    changeMemos: new Uint8Array(0),
  };
  const hAuto = computeExecCtxHash({
    ...commonExec,
    escrowInAta: escrowIn,
    routerAccounts: [{ pubkey: escrowIn, isSigner: false, isWritable: false }],
  });
  const hExplicit = computeExecCtxHash({
    ...commonExec,
    routerAccounts: [{ pubkey: escrowIn, isSigner: false, isWritable: true }],
  });
  assert.equal(hAuto, hExplicit);

  // 4. H-11: deferPk + loadProvingKeyCompressed enforces CANONICAL_PK_SHA256 & dispose() blocks reuse
  const deferred = await AudrenWasmProver.init({ deferPk: true });
  assert.throws(
    () => deferred.loadProvingKeyCompressed(new Uint8Array(64).fill(0xee)),
    /SHA-256 mismatch/,
  );
  deferred.dispose();
  assert.throws(
    () => deferred.poseidonHashWasm([new Uint8Array(32)]),
    /disposed/,
  );

  // 5. M-4 & L-1 & M-12: leafIndex >= MAX_LEAVES_PER_LANE, recordVerifiedMemo mismatch, tx-v1 >12 signers
  const alice = deriveKeysFromSeed(new Uint8Array(32).fill(0x55));
  const fvk = exportFullViewingKey(alice);
  const st = new CompactWalletStore(0, 0n);
  assert.throws(
    () =>
      st.recordVerifiedMemo({
        fvk,
        laneId: 0,
        leafIdx: 0n,
        decrypted: {
          amount: 10n,
          mint: WSOL_MINT_BYTES,
          tweak: 1n,
          blinding: 2n,
          memoVersion: MEMO_VERSION_V1,
          memoFlags: 0,
          paymentId: new Uint8Array(MEMO_PAYMENT_ID_LEN),
          isDynamic: false,
        },
        cmBe: new Uint8Array(32).fill(0x99),
      }),
    /Note commitment mismatch/,
  );
  const cmValid = frToBeBytes(
    computeNoteCommitment(deriveStealthOwner(alice.spendPk, 1n), deriveAssetId(WSOL_MINT_BYTES), 10n, 2n),
  );
  assert.equal(
    verifySelectiveDisclosureProof(
      {
        poolId: 0,
        laneId: 0,
        leafIndex: 1n << 36n,
        stealthOwner: frToBeBytes(deriveStealthOwner(alice.spendPk, 1n)),
        mint: WSOL_MINT_BYTES,
        amount: 10n,
        blinding: frToBeBytes(2n),
        commitment: cmValid,
      },
      cmValid,
    ),
    false,
  );
  const manySigners = Array.from({ length: 13 }, (_, idx) => {
    const pk = new Uint8Array(32);
    pk[0] = idx + 1;
    return { pubkey: pk, isSigner: true, isWritable: false };
  });
  assert.throws(
    () =>
      compileV1Message({
        feePayer: manySigners[0].pubkey,
        recentBlockhash: new Uint8Array(32).fill(7),
        instructions: [
          { programId: new Uint8Array(32).fill(9), accounts: manySigners, data: new Uint8Array([1]) },
        ],
        config: { computeUnitLimit: 100_000 },
      }),
    RangeError,
  );
  assert.throws(() => recommendedDepositCuLimit({ openPageCount: Number.NaN }), RangeError);
});

test('security audit hardening: store contiguity/JSON, strict privacy oracle, pass2 rollback, and WASM ABI safety', async () => {
  const { readFile } = await import('node:fs/promises');
  const alice = deriveKeysFromSeed(new Uint8Array(32).fill(0x77));
  const fvk = exportFullViewingKey(alice);

  // 1. SubtreeRootPage sparse gap MUST fail atomically with zero mutation
  const srStore = new CompactWalletStore(0, 0n);
  const sr0Partial = makeSubrootPage(0, 0n, Array.from({ length: 10 }, () => 1n));
  const sr2 = makeSubrootPage(0, 2n, [2n]);
  assert.throws(
    () =>
      srStore.ingestSubrootPages({
        laneId: 0,
        subrootPages: [
          { rootPageSeq: 0n, raw: sr0Partial },
          { rootPageSeq: 2n, raw: sr2 },
        ],
      }),
    /sequence gap/i,
  );
  assert.equal(srStore.lanes[0].finalizedSubroots.length, 0);

  // 2. NullifierPage gapped batch MUST fail atomically with zero mutation
  const nfStore = new CompactWalletStore(0, 0n);
  const encRes = encryptNoteMemo(
    alice.viewPk,
    new Uint8Array(32).fill(0x44),
    10_000n,
    WSOL_MINT_BYTES,
  );
  const stealth = deriveStealthOwner(alice.spendPk, encRes.tweak);
  const cm = computeNoteCommitment(stealth, deriveAssetId(WSOL_MINT_BYTES), 10_000n, encRes.blinding);
  const cmBe = frToBeBytes(cm);
  nfStore.recordVerifiedMemo({
    fvk,
    laneId: 0,
    leafIdx: 0n,
    decrypted: {
      tweak: encRes.tweak,
      blinding: encRes.blinding,
      amount: 10_000n,
      mint: WSOL_MINT_BYTES,
      memoVersion: MEMO_VERSION_V1,
      memoFlags: 0,
      paymentId: new Uint8Array(MEMO_PAYMENT_ID_LEN),
      isDynamic: false,
    },
    cmBe,
  });
  const ownPref = nfStore.notes[0].nullifier.subarray(0, NF_PREFIX_LEN);
  const nf0Partial = makeNfPage(0, 0n, [ownPref]);
  const nf1 = makeNfPage(0, 1n, [new Uint8Array(NF_PREFIX_LEN).fill(0xbb)]);
  assert.throws(
    () =>
      nfStore.ingestNullifierPages({
        laneId: 0,
        nfPages: [
          { pageSeq: 0n, raw: nf0Partial },
          { pageSeq: 1n, raw: nf1 },
        ],
      }),
    /sequence gap/i,
  );
  assert.equal(nfStore.lanes[0].nextNfIndex, 0n);
  assert.equal(nfStore.notes[0].spent, false);

  // 3. CompactWalletStore.fromJSON rejects duplicate notes and non-canonical Fr
  const parsed = JSON.parse(nfStore.toJSON());
  const dupJson = JSON.stringify({ ...parsed, notes: [parsed.notes[0], parsed.notes[0]] });
  assert.throws(() => CompactWalletStore.fromJSON(dupJson), /duplicate note/i);

  const nonCanonHex = 'ff'.repeat(32);
  const badCmJson = JSON.stringify({
    ...parsed,
    notes: [{ ...parsed.notes[0], commitment: nonCanonHex }],
  });
  assert.throws(() => CompactWalletStore.fromJSON(badCmJson));

  // 4. Adversarial RPC inflated nextLeaf + dropped Pass 1A/1C (and served SR0 + dropped Pass 1C)
  //    MUST emit BYTE-FOR-BYTE IDENTICAL RPC batches for 0-note vs 1-unfrozen-note wallets!
  const poolPda = derivePoolPdaSync(0).address;
  const lane0Pda = deriveLanePdaSync(0, 0).address;
  const lane1Pda = deriveLanePdaSync(0, 1).address;
  const sr0Pda = deriveSubrootPdaSync(0, 0, 0n).address;
  const spoofNextLeaf = 200_000n * BigInt(SUBTREE_LEAVES);
  const poolRaw = makePoolState(2);
  const lane0Raw = makeLaneState(0, spoofNextLeaf, 0n, 11n);
  const lane1Raw = makeLaneState(1, spoofNextLeaf, 0n, 22n);
  const sr0Raw = makeSubrootPage(0, 0n, Array.from({ length: SUBROOTS_PER_PAGE }, () => 33n));

  for (const serveSr0 of [false, true]) {
    const runProbe = async (st) => {
      const batches = [];
      await syncCompactStoreWithRpc({
        store: st,
        fvk,
        privacyMode: 'strict',
        fetchBatch: async (addrs) => {
          batches.push([...addrs]);
          return addrs.map((a) => {
            if (a === poolPda) return poolRaw;
            if (a === lane0Pda) return lane0Raw;
            if (a === lane1Pda) return lane1Raw;
            if (serveSr0 && a === sr0Pda) return sr0Raw;
            return null;
          });
        },
      });
      return batches;
    };
    const emptyBatches = await runProbe(new CompactWalletStore(0, 0n));
    const unfrozenStore = CompactWalletStore.fromJSON(nfStore.toJSON());
    assert.equal(unfrozenStore.notes[0].frozenIntraSiblings, null);
    const unfrozenBatches = await runProbe(unfrozenStore);
    assert.deepEqual(
      unfrozenBatches,
      emptyBatches,
      `serveSr0=${serveSr0}: 0-note and 1-unfrozen-note wallets MUST emit identical RPC batches`,
    );
  }

  // 5. Large-pool (> MAX_HRW_SEALED_SUBTREES) hit-independent decoy sampler
  const scope = new Uint8Array([0x73, 0x79, 0x6e, 0x63, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0]);
  const sealedLarge = [
    { laneId: 0, sealedCount: 200_000n },
    { laneId: 1, sealedCount: 200_000n },
  ];
  const dA = selectLargePoolHrwSealedDecoys({
    decoyKey: fvk.viewSk,
    scope,
    epochBucket: 0n,
    sealedByLane: sealedLarge,
    alreadySelected: new Set(['0:5']),
    targetSealed: 16,
  });
  const dB = selectLargePoolHrwSealedDecoys({
    decoyKey: fvk.viewSk,
    scope,
    epochBucket: 0n,
    sealedByLane: sealedLarge,
    alreadySelected: new Set(['0:199995']),
    targetSealed: 16,
  });
  assert.equal(dA.length, 15);
  assert.deepEqual(dA, dB, 'large-pool HRW decoys MUST be invariant to hit coordinates');
  assert.ok(dA.some((d) => d.laneId === 0) && dA.some((d) => d.laneId === 1));
  assert.ok(dA.some((d) => d.pageSeq < 100_000n) && dA.some((d) => d.pageSeq >= 100_000n));

  // 6. Pass 2 mid-stream error with allLanesCaughtUp=true rolls back BOTH nextNfIndex AND note.spent
  const rbStore = CompactWalletStore.fromJSON(nfStore.toJSON());
  rbStore.lanes[0].nextMemoLeaf = 1n;
  rbStore.lanes[0].frontierLeaves = [cmBe];
  const sub0 = makeSubtreePage(0, 0n, [cm]);
  let curNode = computeSubtree256Root([cm], 1);
  for (let h = 4; h < 18; h++) {
    curNode = poseidon4(curNode, ZERO_HASHES_4ARY[h], ZERO_HASHES_4ARY[h], ZERO_HASHES_4ARY[h]);
  }
  const pool1Raw = makePoolState(1);
  const lane0RbRaw = makeLaneState(0, 1n, BigInt(NF_PER_PAGE + 5), curNode);
  const nf0Full = makeNfPage(
    0,
    0n,
    Array.from({ length: NF_PER_PAGE }, (_, i) => (i === 0 ? ownPref : new Uint8Array(NF_PREFIX_LEN))),
  );
  const badNf1 = new Uint8Array(NF_PAGE_LEN).fill(0xff);
  const sub0Pda = deriveSubtreePdaSync(0, 0, 0n).address;
  const nf0Pda = deriveNfPagePdaSync(0, 0, 0n).address;
  const nf1Pda = deriveNfPagePdaSync(0, 0, 1n).address;

  await assert.rejects(() =>
    syncCompactStoreWithRpc({
      store: rbStore,
      fvk,
      privacyMode: 'strict',
      fetchBatch: async (addrs) =>
        addrs.map((a) => {
          if (a === poolPda) return pool1Raw;
          if (a === lane0Pda) return lane0RbRaw;
          if (a === sub0Pda) return sub0;
          if (a === nf0Pda) return nf0Full;
          if (a === nf1Pda) return badNf1;
          return null;
        }),
    }),
  );
  assert.equal(rbStore.lanes[0].nextNfIndex, 0n, 'Pass 2 error must roll back nextNfIndex');
  assert.equal(rbStore.notes[0].spent, false, 'Pass 2 error must roll back note.spent');

  // 7. Rebuilt audren_circuits.wasm pointer/length ABI safety & CANONICAL_WASM_BYTES parity
  const wasmBytes = await readFile(new URL('../wasm/audren_circuits.wasm', import.meta.url));
  assert.equal(wasmBytes.byteLength, CANONICAL_WASM_BYTES, 'CANONICAL_WASM_BYTES must match wasm file');
  const { instance } = await WebAssembly.instantiate(wasmBytes, {});
  const ex = instance.exports;
  assert.equal(ex.wasm_alloc(0), 0, 'wasm_alloc(0) must return 0 without allocating');
  ex.wasm_dealloc(0, 0); // must not trap
  ex.wasm_dealloc(0, 16); // null pointer dealloc must be a safe no-op
  assert.equal(ex.wasm_load_pk_compressed(0, 16), -5, 'null pk ptr must return -5');
  assert.equal(ex.wasm_load_pk_compressed(16, 0), -5, 'zero pk len must return -5');
  assert.equal(ex.wasm_prove_joinsplit(0, 4611, 0, 32, 0), -2, 'null prove ptrs must return -2');
  assert.equal(ex.wasm_poseidon_hash(0, 2, 0), -2, 'null poseidon ptrs must return -2');

  // 8. Round-1 Audit regressions: atomic ingestLanePages, unsealed Fr rejection, duplicate SR dedup,
  //    selectLargePoolHrwSealedDecoys u64 overflow parity, Vectors 1A/1B/1C, and Finding #2 activeLanes
  const unsealedBad = new Uint8Array(SUBTREE_PAGE_LEN);
  unsealedBad.set(enc.encode(SUBTREE_MAGIC), 0);
  new DataView(unsealedBad.buffer).setUint16(SB_OFF_COUNT, 1, true);
  unsealedBad.set(new Uint8Array(32).fill(0xff), SB_OFF_LEAVES);
  const atomicStore = new CompactWalletStore(0, 0n);
  assert.throws(() =>
    atomicStore.ingestLanePages({
      fvk,
      laneId: 0,
      subtreePages: [{ pageSeq: 0n, raw: unsealedBad }],
      memoPages: [],
      nfPages: [],
    }),
  );
  assert.equal(atomicStore.lanes[0].frontierLeaves.length, 0);

  const sealed0 = makeSubtreePage(0, 0n, Array.from({ length: SUBTREE_LEAVES }, (_, i) => (i === 0 ? cm : 0n)));
  const sealed2 = makeSubtreePage(0, 2n, Array.from({ length: SUBTREE_LEAVES }, () => 0n));
  const memoWithHit = makeMemoPage(0, 0n, [encRes.memo]);
  assert.throws(() =>
    atomicStore.ingestLanePages({
      fvk,
      laneId: 0,
      subtreePages: [
        { pageSeq: 0n, raw: sealed0 },
        { pageSeq: 2n, raw: sealed2 },
      ],
      memoPages: [{ pageSeq: 0n, raw: memoWithHit }],
      nfPages: [],
    }),
  );
  assert.equal(atomicStore.lanes[0].nextMemoLeaf, 0n);
  assert.equal(atomicStore.notes.length, 0);
  assert.equal(atomicStore.lanes[0].finalizedSubroots.length, 0);

  assert.throws(() =>
    atomicStore.ingestLanePages({
      fvk,
      laneId: 0,
      subtreePages: [{ pageSeq: 0n, raw: sealed0 }],
      memoPages: [{ pageSeq: 0n, raw: memoWithHit }],
      nfPages: [{ pageSeq: 1n, raw: nf1 }],
    }),
  );
  assert.equal(atomicStore.lanes[0].nextMemoLeaf, 0n);
  assert.equal(atomicStore.notes.length, 0);
  assert.equal(atomicStore.lanes[0].finalizedSubroots.length, 0);

  const dupSrStore = new CompactWalletStore(0, 0n);
  const srFull = makeSubrootPage(0, 0n, Array.from({ length: SUBROOTS_PER_PAGE }, () => 1n));
  const srShortConsistent = makeSubrootPage(0, 0n, [1n]);
  const srShortConflict = makeSubrootPage(0, 0n, [99n]);
  assert.throws(
    () =>
      dupSrStore.ingestSubrootPages({
        laneId: 0,
        subrootPages: [
          { rootPageSeq: 0n, raw: srFull },
          { rootPageSeq: 0n, raw: srShortConflict },
        ],
      }),
    /Conflicting duplicate SubtreeRootPage/,
  );
  assert.equal(dupSrStore.lanes[0].finalizedSubroots.length, 0);
  dupSrStore.ingestSubrootPages({
    laneId: 0,
    subrootPages: [
      { rootPageSeq: 0n, raw: srFull },
      { rootPageSeq: 0n, raw: srShortConsistent },
    ],
  });
  assert.equal(dupSrStore.lanes[0].finalizedSubroots.length, SUBROOTS_PER_PAGE);
  assert.deepEqual(dupSrStore.lanes[0].finalizedSubroots[0], frToBeBytes(1n));

  assert.throws(
    () =>
      selectLargePoolHrwSealedDecoys({
        decoyKey: fvk.viewSk,
        scope,
        epochBucket: 0n,
        sealedByLane: [
          { laneId: 0, sealedCount: (1n << 64n) - 1n },
          { laneId: 1, sealedCount: 1n },
        ],
        alreadySelected: new Set(),
        targetSealed: 16,
      }),
    RangeError,
  );

  // Vector 1C & Finding #2 in TS scanner (with exact rolled-up lane root for 20 subroots = 33n)
  const jumpLeaves = 20n * BigInt(SUBTREE_LEAVES);
  let levelNodes = Array.from({ length: 20 }, () => 33n);
  for (let h = 4; h < 18; h++) {
    const z = ZERO_HASHES_4ARY[h];
    const next = [];
    for (let g = 0; g < Math.ceil(levelNodes.length / 4); g++) {
      const b = g * 4;
      next.push(poseidon4(levelNodes[b] ?? z, levelNodes[b + 1] ?? z, levelNodes[b + 2] ?? z, levelNodes[b + 3] ?? z));
    }
    levelNodes = next;
  }
  const lane0Jump = makeLaneState(0, jumpLeaves, 0n, levelNodes[0]);
  const memoMap = new Map();
  for (let m = 0n; m < 54n; m++) {
    memoMap.set(deriveMemoPdaSync(0, 0, m).address, makeMemoPage(0, m, Array.from({ length: MEMO_NOTES_PER_PAGE }, () => new Uint8Array(MEMO_ENTRY_WIRE_LEN))));
  }
  const emptyLaneMap = new Map();
  for (let lid = 1; lid < 8; lid++) {
    emptyLaneMap.set(deriveLanePdaSync(0, lid).address, makeLaneState(lid, 0n, 0n));
  }
  const subPdaSet = new Set(Array.from({ length: 20 }, (_, i) => deriveSubtreePdaSync(0, 0, BigInt(i)).address));

  // Vector 1C: honest Wallet A (0 notes) vs Wallet B (1 unfrozen frontier note)
  const wA = new CompactWalletStore(0, 0n);
  wA.lanes[0].nextMemoLeaf = 10n;
  wA.lanes[0].frontierSubSeq = 0n;
  wA.lanes[0].frontierLeaves = Array.from({ length: 10 }, () => frToBeBytes(1n));
  const wB = CompactWalletStore.fromJSON(nfStore.toJSON());
  wB.lanes[0].nextMemoLeaf = 10n;
  wB.lanes[0].frontierSubSeq = 0n;
  wB.lanes[0].frontierLeaves = Array.from({ length: 10 }, () => frToBeBytes(1n));
  const run1c = async (st) => {
    const batches = [];
    await syncCompactStoreWithRpc({
      store: st,
      fvk,
      privacyMode: 'strict',
      fetchBatch: async (addrs) => {
        batches.push([...addrs]);
        return addrs.map((a) => {
          if (a === poolPda) return pool1Raw;
          if (a === lane0Pda) return lane0Jump;
          if (a === sr0Pda) return sr0Raw;
          return memoMap.get(a) ?? null;
        });
      },
    });
    return batches;
  };
  assert.deepEqual(await run1c(wA), await run1c(wB), 'Vector 1C TS: 0-note and 1-unfrozen-frontier-note must match');

  // Finding #2: spoofing activeLanes=1 vs 8 across retries must keep identical HRW decoys
  const runRetryActive = async (activeLanes) => {
    const st = new CompactWalletStore(0, 0n);
    const poolK = makePoolState(activeLanes);
    const pass1dSubs = [];
    await syncCompactStoreWithRpc({
      store: st,
      fvk,
      privacyMode: 'strict',
      fetchBatch: async (addrs) => {
        for (const a of addrs) if (subPdaSet.has(a)) pass1dSubs.push(a);
        return addrs.map((a) => {
          if (a === poolPda) return poolK;
          if (a === lane0Pda) return lane0Jump;
          if (emptyLaneMap.has(a)) return emptyLaneMap.get(a);
          if (a === sr0Pda) return sr0Raw;
          return memoMap.get(a) ?? null;
        });
      },
    });
    return pass1dSubs;
  };
  const r1 = await runRetryActive(1);
  const r8 = await runRetryActive(8);
  assert.equal(r1.length, 16);
  assert.deepEqual(r1, r8, 'Finding #2 TS: spoofing activeLanes across retries must not rotate HRW decoys');
});

test('Round-2 audit regressions: strict returning-wallet hold, subtree-atomic Pass 1C/1D, dyadic HRW, & subroot Fr validation', async () => {
  const keys = deriveKeysFromSeed(new Uint8Array(32).fill(0x61));
  const fvk = exportFullViewingKey(keys);
  const wsolAsset = deriveAssetId(WSOL_MINT_BYTES);
  const poolPda = derivePoolPdaSync(0).address;
  const lane0Pda = deriveLanePdaSync(0, 0).address;
  const lane1Pda = deriveLanePdaSync(0, 1).address;

  const rollUpSubroots = (subroots) => {
    let nodes = [...subroots];
    for (let h = 4; h < 18; h++) {
      const z = ZERO_HASHES_4ARY[h];
      const next = [];
      for (let g = 0; g < Math.ceil(nodes.length / 4); g++) {
        const b = g * 4;
        next.push(poseidon4(nodes[b] ?? z, nodes[b + 1] ?? z, nodes[b + 2] ?? z, nodes[b + 3] ?? z));
      }
      nodes = next;
    }
    return nodes[0];
  };

  const dummyLeaves = Array.from({ length: SUBTREE_LEAVES }, () => 1n);
  const dummySubroot = computeSubtree256Root(dummyLeaves, SUBTREE_LEAVES);

  // =========================================================================
  // 1. Finding #4: ingestSubrootPages validates canonical Fr on ALL 0..cnt
  //    entries of EVERY input page (discarded shorter duplicates + trailing)
  // =========================================================================
  {
    const modBe = new Uint8Array(32);
    let mVal = BN254_FR_MODULUS;
    for (let i = 31; i >= 0; i--) {
      modBe[i] = Number(mVal & 0xffn);
      mVal >>= 8n;
    }
    const srFull = makeSubrootPage(0, 0n, Array.from({ length: SUBROOTS_PER_PAGE }, () => 1n));
    const srBadShort = makeSubrootPage(0, 0n, [1n]);
    srBadShort.set(modBe, SR_OFF_ROOTS);
    const srTrailingBad = makeSubrootPage(0, 0n, [7n, 8n]);
    srTrailingBad.set(modBe, SR_OFF_ROOTS + 32);

    const st = new CompactWalletStore(0, 0n);
    assert.throws(() =>
      st.ingestSubrootPages({
        laneId: 0,
        subrootPages: [
          { rootPageSeq: 0n, raw: srBadShort },
          { rootPageSeq: 0n, raw: srFull },
        ],
      }),
    );
    assert.equal(st.lanes[0].finalizedSubroots.length, 0);
    assert.throws(() =>
      st.ingestSubrootPages({
        laneId: 0,
        subrootPages: [
          { rootPageSeq: 0n, raw: srFull },
          { rootPageSeq: 0n, raw: srBadShort },
        ],
      }),
    );
    assert.equal(st.lanes[0].finalizedSubroots.length, 0);
    assert.throws(() =>
      st.ingestSubrootPages({
        laneId: 0,
        subrootPages: [{ rootPageSeq: 0n, raw: srTrailingBad }],
        finalizedCount: 1n,
      }),
    );
    assert.equal(st.lanes[0].finalizedSubroots.length, 0);
  }

  // =========================================================================
  // 2. Finding #1 Trigger 1B (single-lane adversarial MemoPage(0, 0)=null,
  //    fc=3000): Sync #2 and Sync #3 MUST be 100% identical for 0-note vs 1-note
  // =========================================================================
  {
    const fc = 3000;
    const encNote = encryptNoteMemo(keys.viewPk, new Uint8Array(32).fill(0x92), 55_000n, WSOL_MINT_BYTES);
    const cm = computeNoteCommitment(deriveStealthOwner(keys.spendPk, encNote.tweak), wsolAsset, 55_000n, encNote.blinding);
    const sub0Leaves = [...dummyLeaves];
    sub0Leaves[5] = cm;
    const sub0Root = computeSubtree256Root(sub0Leaves, SUBTREE_LEAVES);
    const roots = Array.from({ length: fc }, (_, i) => (i === 0 ? sub0Root : dummySubroot));
    const lane0Root = rollUpSubroots(roots);

    const acc = new Map();
    acc.set(poolPda, makePoolState(1));
    acc.set(lane0Pda, makeLaneState(0, BigInt(fc * SUBTREE_LEAVES), 0n, lane0Root));
    for (let sr = 0; sr < Math.ceil(fc / SUBROOTS_PER_PAGE); sr++) {
      const start = sr * SUBROOTS_PER_PAGE;
      acc.set(
        deriveSubrootPdaSync(0, 0, BigInt(sr)).address,
        makeSubrootPage(0, BigInt(sr), roots.slice(start, Math.min(fc, start + SUBROOTS_PER_PAGE))),
      );
    }
    acc.set(deriveSubtreePdaSync(0, 0, 0n).address, makeSubtreePage(0, 0n, sub0Leaves));
    const subSeqByPda = new Map();
    for (let s = 1; s < fc; s++) {
      subSeqByPda.set(deriveSubtreePdaSync(0, 0, BigInt(s)).address, BigInt(s));
    }
    const makeSt = (withNote) => {
      const st = new CompactWalletStore(0, 0n);
      st.lanes[0].nextMemoLeaf = 10n;
      st.lanes[0].frontierSubSeq = 0n;
      st.lanes[0].frontierLeaves = sub0Leaves.slice(0, 10).map((x) => frToBeBytes(x));
      if (withNote) {
        st.recordVerifiedMemo({
          fvk,
          laneId: 0,
          leafIdx: 5n,
          decrypted: {
            tweak: encNote.tweak,
            blinding: encNote.blinding,
            amount: 55_000n,
            mint: WSOL_MINT_BYTES,
            memoVersion: MEMO_VERSION_V1,
            memoFlags: 0,
            paymentId: new Uint8Array(MEMO_PAYMENT_ID_LEN),
            isDynamic: false,
          },
          cmBe: frToBeBytes(cm),
        });
      }
      return st;
    };
    const wA = makeSt(false);
    const wB = makeSt(true);
    const run1b = async (st) => {
      const log = [];
      await syncCompactStoreWithRpc({
        store: st,
        fvk,
        privacyMode: 'strict',
        fetchBatch: async (addrs) => {
          log.push([...addrs]);
          return addrs.map((a) => {
            if (acc.has(a)) return acc.get(a);
            if (subSeqByPda.has(a)) return makeSubtreePage(0, subSeqByPda.get(a), dummyLeaves);
            return null; // MemoPage(0, 0) dropped
          });
        },
      });
      return log;
    };
    assert.deepEqual(await run1b(wA), await run1b(wB), 'TS Trigger 1B Sync #2 must match');
    assert.deepEqual(await run1b(wA), await run1b(wB), 'TS Trigger 1B Sync #3 must match');
  }

  // =========================================================================
  // 2b. Finding #1 Trigger 1A (100% honest 2-lane sync exhausting 4,096
  //     MemoPages on Lane 0 -> Lane 1 holds frontier & subroots until scanned)
  // =========================================================================
  {
    const fc0 = 1540; // 394,240 leaves = 4,107 MemoPages (> 4,096 budget on Sync #2!)
    const fc1 = 20;
    const encN = encryptNoteMemo(keys.viewPk, new Uint8Array(32).fill(0x91), 77_000n, WSOL_MINT_BYTES);
    const cmN = computeNoteCommitment(deriveStealthOwner(keys.spendPk, encN.tweak), wsolAsset, 77_000n, encN.blinding);
    const l1Sub0Leaves = [...dummyLeaves];
    l1Sub0Leaves[5] = cmN;
    const l1Sub0Root = computeSubtree256Root(l1Sub0Leaves, SUBTREE_LEAVES);
    const l0Roots = Array.from({ length: fc0 }, () => dummySubroot);
    const l1Roots = Array.from({ length: fc1 }, (_, i) => (i === 0 ? l1Sub0Root : dummySubroot));

    const staticAcc = new Map();
    staticAcc.set(poolPda, makePoolState(2));
    staticAcc.set(lane0Pda, makeLaneState(0, BigInt(fc0 * SUBTREE_LEAVES), 0n, rollUpSubroots(l0Roots)));
    staticAcc.set(lane1Pda, makeLaneState(1, BigInt(fc1 * SUBTREE_LEAVES), 0n, rollUpSubroots(l1Roots)));
    for (let sr = 0; sr < Math.ceil(fc0 / SUBROOTS_PER_PAGE); sr++) {
      const start = sr * SUBROOTS_PER_PAGE;
      staticAcc.set(
        deriveSubrootPdaSync(0, 0, BigInt(sr)).address,
        makeSubrootPage(0, BigInt(sr), l0Roots.slice(start, Math.min(fc0, start + SUBROOTS_PER_PAGE))),
      );
    }
    staticAcc.set(deriveSubrootPdaSync(0, 1, 0n).address, makeSubrootPage(1, 0n, l1Roots));
    staticAcc.set(deriveSubtreePdaSync(0, 1, 0n).address, makeSubtreePage(1, 0n, l1Sub0Leaves));

    const meta = new Map();
    for (let s = 0; s < fc0; s++) meta.set(deriveSubtreePdaSync(0, 0, BigInt(s)).address, [0, 0, BigInt(s)]);
    for (let s = 1; s < fc1; s++) meta.set(deriveSubtreePdaSync(0, 1, BigInt(s)).address, [0, 1, BigInt(s)]);
    const l0Memos = Math.ceil((fc0 * SUBTREE_LEAVES) / MEMO_NOTES_PER_PAGE);
    const l1Memos = Math.ceil((fc1 * SUBTREE_LEAVES) / MEMO_NOTES_PER_PAGE);
    for (let m = 0; m < l0Memos; m++) meta.set(deriveMemoPdaSync(0, 0, BigInt(m)).address, [1, 0, BigInt(m)]);
    for (let m = 0; m < l1Memos; m++) meta.set(deriveMemoPdaSync(0, 1, BigInt(m)).address, [1, 1, BigInt(m)]);

    const makeSynced10 = (withNote) => {
      const st = new CompactWalletStore(0, 0n);
      st.lanes[0].nextMemoLeaf = 10n;
      st.lanes[0].frontierSubSeq = 0n;
      st.lanes[0].frontierLeaves = dummyLeaves.slice(0, 10).map((x) => frToBeBytes(x));
      st.lanes[1].nextMemoLeaf = 10n;
      st.lanes[1].frontierSubSeq = 0n;
      st.lanes[1].frontierLeaves = l1Sub0Leaves.slice(0, 10).map((x) => frToBeBytes(x));
      if (withNote) {
        st.recordVerifiedMemo({
          fvk,
          laneId: 1,
          leafIdx: 5n,
          decrypted: {
            tweak: encN.tweak,
            blinding: encN.blinding,
            amount: 77_000n,
            mint: WSOL_MINT_BYTES,
            memoVersion: MEMO_VERSION_V1,
            memoFlags: 0,
            paymentId: new Uint8Array(MEMO_PAYMENT_ID_LEN),
            isDynamic: false,
          },
          cmBe: frToBeBytes(cmN),
        });
      }
      return st;
    };
    const wA = makeSynced10(false);
    const wB = makeSynced10(true);
    const run1aStep = async (st) => {
      const log = [];
      await syncCompactStoreWithRpc({
        store: st,
        fvk,
        privacyMode: 'strict',
        fetchBatch: async (addrs) => {
          log.push([...addrs]);
          return addrs.map((a) => {
            if (staticAcc.has(a)) return staticAcc.get(a);
            const m = meta.get(a);
            if (!m) return null;
            return m[0] === 0
              ? makeSubtreePage(m[1], m[2], dummyLeaves)
              : makeMemoPageWithMeta(m[1], m[2], MEMO_NOTES_PER_PAGE, 0n);
          });
        },
      });
      return log;
    };
    assert.deepEqual(await run1aStep(wA), await run1aStep(wB), 'TS Trigger 1A Sync #2 must match');
    assert.equal(wA.lanes[1].finalizedSubroots.length, 0);
    assert.equal(wB.lanes[1].finalizedSubroots.length, 0);
    assert.equal(wA.lanes[1].frontierLeaves.length, 10);
    assert.equal(wB.lanes[1].frontierLeaves.length, 10);
    assert.deepEqual(await run1aStep(wA), await run1aStep(wB), 'TS Trigger 1A Sync #3 must match');
    assert.equal(wA.lanes[1].finalizedSubroots.length, fc1);
    assert.equal(wB.lanes[1].finalizedSubroots.length, fc1);
    assert.ok(wB.notes[0].frozenIntraSiblings, 'TS Trigger 1A Wallet B note (1, 5) must freeze on Sync #3');
  }

  // =========================================================================
  // 3. Finding #2: Sub-subtree MemoPage-drop (4896 vs 4992), MM_OFF_COUNT sweep,
  //    birthdaySlot mid-scan closedSlot toggle, Pass 1B alignment (133 vs 134),
  //    1-shot (vt, epk, ct) replay amplification + cross-lane memo griefing
  // =========================================================================
  {
    const fc = 20;
    const encH = encryptNoteMemo(keys.viewPk, new Uint8Array(32).fill(0x93), 42_000n, WSOL_MINT_BYTES);
    const cmH = computeNoteCommitment(deriveStealthOwner(keys.spendPk, encH.tweak), wsolAsset, 42_000n, encH.blinding);
    const sub19Leaves = [...dummyLeaves];
    sub19Leaves[4900 % SUBTREE_LEAVES] = cmH;
    const sub19Root = computeSubtree256Root(sub19Leaves, SUBTREE_LEAVES);
    const roots20 = Array.from({ length: fc }, (_, i) => (i === 19 ? sub19Root : dummySubroot));
    const lane0Root20 = rollUpSubroots(roots20);
    const sr0Raw = makeSubrootPage(0, 0n, roots20);
    const sr0Pda = deriveSubrootPdaSync(0, 0, 0n).address;
    const lane0Raw = makeLaneState(0, BigInt(fc * SUBTREE_LEAVES), 0n, lane0Root20);
    const pool1 = makePoolState(1);
    const subPdas = new Set(Array.from({ length: fc }, (_, s) => deriveSubtreePdaSync(0, 0, BigInt(s)).address));

    const probePass1d = async ({ birthday = 0n, maxMemo = 53, customCount = null, customClosed = null, withHit = true }) => {
      const st = new CompactWalletStore(0, birthday);
      const memoMap = new Map();
      for (let m = 0; m <= maxMemo; m++) {
        const cnt = customCount && customCount[0] === m ? customCount[1] : MEMO_NOTES_PER_PAGE;
        const closed = customClosed && customClosed[0] === m ? customClosed[1] : 9999n;
        const raw = makeMemoPageWithMeta(0, BigInt(m), cnt, closed);
        if (withHit && m === 51 && cnt > 4) {
          writeMemoSlot(raw, 4, encH.memo);
        }
        memoMap.set(deriveMemoPdaSync(0, 0, BigInt(m)).address, raw);
      }
      const p1d = [];
      await syncCompactStoreWithRpc({
        store: st,
        fvk,
        privacyMode: 'strict',
        fetchBatch: async (addrs) => {
          for (const a of addrs) if (subPdas.has(a)) p1d.push(a);
          return addrs.map((a) => {
            if (a === poolPda) return pool1;
            if (a === lane0Pda) return lane0Raw;
            if (a === sr0Pda) return sr0Raw;
            return memoMap.get(a) ?? null;
          });
        },
      });
      return p1d;
    };

    const probeAHit = await probePass1d({ maxMemo: 50, withHit: true });
    const probeBHit = await probePass1d({ maxMemo: 51, withHit: true });
    const probeBZero = await probePass1d({ maxMemo: 51, withHit: false });
    assert.equal(probeAHit.length, 16);
    assert.deepEqual(probeAHit, probeBHit, 'TS 2A: Probe A (4896) vs Probe B (4992) must match');
    assert.deepEqual(probeBHit, probeBZero, 'TS 2A: partial-tail hit must match 0-note wallet');

    assert.deepEqual(
      await probePass1d({ maxMemo: 51, customCount: [51, 1], withHit: true }),
      await probePass1d({ maxMemo: 51, customCount: [51, 96], withHit: true }),
      'TS 2B: MM_OFF_COUNT sweep on MemoPage 51 must leak 0 bits',
    );
    assert.deepEqual(
      await probePass1d({ maxMemo: 53, customCount: [53, 1], withHit: true }),
      await probePass1d({ maxMemo: 53, customCount: [53, 31], withHit: true }),
      'TS 2B: MemoPage 53 count 1..31 must exclude subtree 19 uniformly',
    );
    assert.deepEqual(
      await probePass1d({ maxMemo: 53, customCount: [53, 32], withHit: true }),
      await probePass1d({ maxMemo: 53, customCount: [53, 96], withHit: true }),
      'TS 2B: MemoPage 53 count 32..96 must emit identical Pass 1D',
    );

    assert.deepEqual(
      await probePass1d({ birthday: 500n, maxMemo: 53, customClosed: [51, 9999n], withHit: true }),
      await probePass1d({ birthday: 500n, maxMemo: 53, customClosed: [51, 1n], withHit: true }),
      'TS 2C: mid-scan closedSlot < birthdaySlot must not toggle MemoPage 51 visibility',
    );

    // Pass 1B alignment: skipping 0..=133 vs 0..=134 on 80-subtree pool (>25 remaining MemoPages)
    const fc60 = 80;
    const roots60 = Array.from({ length: fc60 }, () => dummySubroot);
    const sr0_60 = makeSubrootPage(0, 0n, roots60);
    const lane0_60 = makeLaneState(0, BigInt(fc60 * SUBTREE_LEAVES), 0n, rollUpSubroots(roots60));
    const sub60Pdas = new Set(Array.from({ length: fc60 }, (_, s) => deriveSubtreePdaSync(0, 0, BigInt(s)).address));
    const runPass1bAlign = async (lastPreBday) => {
      const st = new CompactWalletStore(0, 500n);
      const mMap = new Map();
      const totalM = Math.ceil((fc60 * SUBTREE_LEAVES) / MEMO_NOTES_PER_PAGE);
      for (let m = 0; m < totalM; m++) {
        const raw = makeMemoPageWithMeta(0, BigInt(m), MEMO_NOTES_PER_PAGE, m <= lastPreBday ? 100n : 900n);
        if (m === 134) writeMemoSlot(raw, 36, encH.memo);
        mMap.set(deriveMemoPdaSync(0, 0, BigInt(m)).address, raw);
      }
      const p1d = [];
      await syncCompactStoreWithRpc({
        store: st,
        fvk,
        privacyMode: 'strict',
        fetchBatch: async (addrs) => {
          for (const a of addrs) if (sub60Pdas.has(a)) p1d.push(a);
          return addrs.map((a) => {
            if (a === poolPda) return pool1;
            if (a === lane0Pda) return lane0_60;
            if (a === sr0Pda) return sr0_60;
            return mMap.get(a) ?? null;
          });
        },
      });
      return p1d;
    };
    assert.deepEqual(
      await runPass1bAlign(133),
      await runPass1bAlign(134),
      'TS 2C: Pass 1B skips 0..=133 and 0..=134 must align to 50*256 with identical Pass 1D',
    );

    // 1-shot replay amplification: single junk_ct filtered in Pass 1C; 17 valid/junk clones
    // resolved identically for Alice (owner) and Bob (non-owner) via public `canonEpk` tracking.
    const junkMemo = new Uint8Array(encH.memo);
    junkMemo[40] ^= 0xff;
    const bobReplayFvk = exportFullViewingKey(deriveKeysFromSeed(new Uint8Array(32).fill(0x63)));
    const runReplay = async (cloneMemo, copies, who) => {
      const st = new CompactWalletStore(0, 0n);
      const mMap = new Map();
      for (let m = 0; m < 54; m++) {
        mMap.set(deriveMemoPdaSync(0, 0, BigInt(m)).address, makeMemoPageWithMeta(0, BigInt(m), MEMO_NOTES_PER_PAGE, 0n));
      }
      if (cloneMemo) {
        for (let s = 0; s < copies; s++) {
          const leaf = s * SUBTREE_LEAVES;
          const mSeq = Math.floor(leaf / MEMO_NOTES_PER_PAGE);
          const slot = leaf % MEMO_NOTES_PER_PAGE;
          writeMemoSlot(mMap.get(deriveMemoPdaSync(0, 0, BigInt(mSeq)).address), slot, cloneMemo);
        }
      }
      const p1d = [];
      await syncCompactStoreWithRpc({
        store: st,
        fvk: who,
        privacyMode: 'strict',
        fetchBatch: async (addrs) => {
          for (const a of addrs) if (subPdas.has(a)) p1d.push(a);
          return addrs.map((a) => {
            if (a === poolPda) return pool1;
            if (a === lane0Pda) return lane0Raw;
            if (a === sr0Pda) return sr0Raw;
            return mMap.get(a) ?? null;
          });
        },
      });
      return p1d;
    };
    const zeroSubs = await runReplay(null, 0, fvk);
    const junkSingleSubs = await runReplay(junkMemo, 1, fvk);
    const valid17Alice = await runReplay(encH.memo, 17, fvk);
    const valid17Bob = await runReplay(encH.memo, 17, bobReplayFvk);
    const junk17Alice = await runReplay(junkMemo, 17, fvk);
    assert.equal(zeroSubs.length, 16);
    assert.deepEqual(junkSingleSubs, zeroSubs, 'TS 2D: single junk_ct probe must be filtered in Pass 1C');
    assert.deepEqual(valid17Alice, valid17Bob, 'TS 2D + R7-1: 17 valid clones must yield byte-identical Pass 1D for Alice & Bob');
    assert.deepEqual(junk17Alice, valid17Alice, 'TS 2D + R7-1: 17 junk clones must match 17 valid clones');

    // Round-3 Issue #2: 2-sync duplicate-memo / batch binary-search oracle MUST NOT cap
    // `nextMemoLeaf` or roll back `nextNfIndex` on Sync #1 or diverge on Sync #2!
    {
      const bobKeys = deriveKeysFromSeed(new Uint8Array(32).fill(0x62));
      const bobFvk = exportFullViewingKey(bobKeys);
      const fcD = 20;
      const dRoots = Array.from({ length: fcD }, () => dummySubroot);
      const dLaneRoot = rollUpSubroots(dRoots);
      const nf0 = makeNfPage(
        0,
        0n,
        Array.from({ length: 50 }, (_, i) => new Uint8Array(16).fill((i + 1) & 0xff)),
      );
      const dAcc = new Map();
      dAcc.set(poolPda, makePoolState(1));
      dAcc.set(lane0Pda, makeLaneState(0, BigInt(fcD * SUBTREE_LEAVES), 50n, dLaneRoot));
      dAcc.set(sr0Pda, makeSubrootPage(0, 0n, dRoots));
      dAcc.set(deriveNfPagePdaSync(0, 0, 0n).address, nf0);
      for (let s = 0; s < fcD; s++) {
        dAcc.set(deriveSubtreePdaSync(0, 0, BigInt(s)).address, makeSubtreePage(0, BigInt(s), dummyLeaves));
      }
      for (let m = 0; m < 54; m++) {
        const raw = makeMemoPageWithMeta(0, BigInt(m), MEMO_NOTES_PER_PAGE, 0n);
        if (m === 0) writeMemoSlot(raw, 0, encH.memo);
        else if (m === Math.floor(256 / MEMO_NOTES_PER_PAGE)) writeMemoSlot(raw, 256 % MEMO_NOTES_PER_PAGE, encH.memo);
        dAcc.set(deriveMemoPdaSync(0, 0, BigInt(m)).address, raw);
      }
      const aliceSt = new CompactWalletStore(0, 0n);
      const bobSt = new CompactWalletStore(0, 0n);
      const runD = async (st, who) => {
        const log = [];
        await syncCompactStoreWithRpc({
          store: st,
          fvk: who,
          privacyMode: 'strict',
          fetchBatch: async (addrs) => {
            log.push([...addrs]);
            return addrs.map((a) => dAcc.get(a) ?? null);
          },
        });
        return log;
      };
      await runD(aliceSt, fvk);
      await runD(bobSt, bobFvk);
      assert.equal(aliceSt.lanes[0].nextMemoLeaf, BigInt(fcD * SUBTREE_LEAVES));
      assert.equal(bobSt.lanes[0].nextMemoLeaf, BigInt(fcD * SUBTREE_LEAVES));
      assert.equal(aliceSt.lanes[0].nextNfIndex, 50n);
      assert.equal(bobSt.lanes[0].nextNfIndex, 50n);
      assert.deepEqual(
        await runD(aliceSt, fvk),
        await runD(bobSt, bobFvk),
        'TS Round-3 Issue #2: Sync #2 after duplicated memo probe must be byte-identical',
      );
    }

    // Round-3 Issue #3: All 16 Curve25519 torsion + bit-255 `epk` variants of a single `AUD1DYN1`
    // dynamic swap memo MUST collapse to 1 shared-secret dedupTag in Pass 1D!
    {
      const dyn = prepareDynamicNoteMemo(keys.viewPk, new Uint8Array(32).fill(0x95));
      const plain72 = new Uint8Array(72);
      plain72.set(enc.encode('AUD1DYN1'), 0);
      new DataView(plain72.buffer).setBigUint64(8, 123_456n, true);
      plain72.set(WSOL_MINT_BYTES, 16);
      const ct72 = new Uint8Array(72);
      for (let i = 0; i < 72; i++) ct72[i] = plain72[i] ^ dyn.dynMask72[i];
      const vt = dyn.dynHead34.slice(0, 2);
      const torsionHex = [
        '066a931ab81e21612b08dfe188b228739987edf34ae116246d1519bff1bfa864',
        '066a931ab81e21612b08dfe188b228739987edf34ae116246d1519bff1bfa8e4',
        '61afece328d0bbf272266a924af5f171c0bacbaa43db0a25d7f5ad414f23e624',
        '61afece328d0bbf272266a924af5f171c0bacbaa43db0a25d7f5ad414f23e6a4',
        '71236b3d0eebd0bda154cf3d71bf191f3fc5a7373f36167158087bc2d60b0d7e',
        '71236b3d0eebd0bda154cf3d71bf191f3fc5a7373f36167158087bc2d60b0dfe',
        '957ba0f0a7650a904c08930e8c08b4f15dc532fc39e81afc5ec0819d0a311d2f',
        '957ba0f0a7650a904c08930e8c08b4f15dc532fc39e81afc5ec0819d0a311daf',
        '553ad91bcdcbdf0705575fa25b8b61b4a043f86be7ca3b44bcd06bee4c2b017e',
        '553ad91bcdcbdf0705575fa25b8b61b4a043f86be7ca3b44bcd06bee4c2b01fe',
        '85602b9d9ec94c219a638fb19e9b50bfa358642a53a50d2472a84d9f07515c1f',
        '85602b9d9ec94c219a638fb19e9b50bfa358642a53a50d2472a84d9f07515c9f',
        '1020194047a5e4de808c8054615d7f312f7b6475450d56b48c76cdd9b672906a',
        '1020194047a5e4de808c8054615d7f312f7b6475450d56b48c76cdd9b67290ea',
        'eb10757c22c0897939f8a3221d1caf188819f1b6d90cdf140e8ec09ebbd5be05',
        'eb10757c22c0897939f8a3221d1caf188819f1b6d90cdf140e8ec09ebbd5be85',
      ];
      const tags = new Set();
      const canonEpks = new Set();
      const variantMemos = [];
      for (const h of torsionHex) {
        const epk = Uint8Array.from(Buffer.from(h, 'hex'));
        assert.equal(checkMemoViewTag(fvk, vt, epk), true);
        const tag = computeMemoScanDedupTag(fvk, vt, epk, ct72);
        assert.ok(tag);
        tags.add(Buffer.from(tag).toString('hex'));
        const canon = canonicalizePublicEpk(epk);
        assert.ok(canon);
        canonEpks.add(Buffer.from(canon).toString('hex'));
        const m106 = new Uint8Array(MEMO_ENTRY_WIRE_LEN);
        m106.set(vt, 0);
        m106.set(epk, 2);
        m106.set(ct72, 34);
        variantMemos.push(m106);
      }
      assert.equal(tags.size, 1, 'TS Round-3 Issue #3: all 16 torsion + bit-255 variants must collapse to 1 dedupTag');
      assert.equal(canonEpks.size, 1, 'TS Round-7 Finding #1: all 16 torsion + bit-255 variants must collapse to 1 public canonEpk');

      const fc32 = 32;
      const roots32 = Array.from({ length: fc32 }, () => dummySubroot);
      const sr0_32 = makeSubrootPage(0, 0n, roots32);
      const lane0_32 = makeLaneState(0, BigInt(fc32 * SUBTREE_LEAVES), 0n, rollUpSubroots(roots32));
      const m32 = new Map();
      const nM32 = Math.ceil((fc32 * SUBTREE_LEAVES) / MEMO_NOTES_PER_PAGE);
      for (let m = 0; m < nM32; m++) {
        m32.set(deriveMemoPdaSync(0, 0, BigInt(m)).address, makeMemoPageWithMeta(0, BigInt(m), MEMO_NOTES_PER_PAGE, 0n));
      }
      for (let s = 0; s < 16; s++) {
        const leaf = s * SUBTREE_LEAVES;
        writeMemoSlot(
          m32.get(deriveMemoPdaSync(0, 0, BigInt(Math.floor(leaf / MEMO_NOTES_PER_PAGE))).address),
          leaf % MEMO_NOTES_PER_PAGE,
          variantMemos[s],
        );
      }
      const sub32Set = new Set(Array.from({ length: fc32 }, (_, s) => deriveSubtreePdaSync(0, 0, BigInt(s)).address));
      const runDynTorsion = async (who) => {
        const p1dDyn = [];
        await syncCompactStoreWithRpc({
          store: new CompactWalletStore(0, 0n),
          fvk: who,
          privacyMode: 'strict',
          fetchBatch: async (addrs) => {
            for (const a of addrs) if (sub32Set.has(a)) p1dDyn.push(a);
            return addrs.map((a) => {
              if (a === poolPda) return pool1;
              if (a === lane0Pda) return lane0_32;
              if (a === sr0Pda) return sr0_32;
              return m32.get(a) ?? null;
            });
          },
        });
        return p1dDyn;
      };
      const bobDynFvk = exportFullViewingKey(deriveKeysFromSeed(new Uint8Array(32).fill(0x64)));
      const dynAlice = await runDynTorsion(fvk);
      const dynBob = await runDynTorsion(bobDynFvk);
      assert.equal(dynAlice.length, 32, 'TS 16 public torsion subtrees + 16 non-public = 32');
      assert.deepEqual(
        dynAlice,
        dynBob,
        'TS Round-3 Issue #3 + Round-7 Finding #1: 16 torsion AUD1DYN1 variants must yield byte-identical Pass 1D for Alice & Bob',
      );
    }

    // Round-3 Issue #1: Zero livelock on honest >786,433-note fresh catch-up (Trigger 1A)
    // AND birthdaySlot > 0 after transient Sync #1 MemoPage drop (Trigger 1B)!
    {
      // Trigger 1B: birthdaySlot = 1000, Sync 1 drops MemoPage(0,0) at 10 leaves -> Sync 2 at 500 leaves catches up!
      const rollUpWithFrontier = (subroots, fLeaves) => {
        const nodes = [...subroots];
        if (fLeaves.length > 0) nodes.push(computeSubtree256Root(fLeaves, fLeaves.length));
        return rollUpSubroots(nodes);
      };
      const stBday = new CompactWalletStore(0, 1000n);
      await syncCompactStoreWithRpc({
        store: stBday,
        fvk,
        privacyMode: 'strict',
        fetchBatch: async (addrs) =>
          addrs.map((a) => {
            if (a === poolPda) return pool1;
            if (a === lane0Pda) return makeLaneState(0, 10n, 0n, rollUpWithFrontier([], dummyLeaves.slice(0, 10)));
            if (a === deriveSubtreePdaSync(0, 0, 0n).address) return makeSubtreePage(0, 0n, dummyLeaves.slice(0, 10));
            return null; // MemoPage(0, 0) dropped
          }),
      });
      assert.equal(stBday.lanes[0].nextMemoLeaf, 0n);
      assert.equal(stBday.lanes[0].frontierLeaves.length, 10);

      const acc500 = new Map();
      acc500.set(poolPda, pool1);
      acc500.set(lane0Pda, makeLaneState(0, 500n, 0n, rollUpWithFrontier([dummySubroot], dummyLeaves.slice(0, 244))));
      acc500.set(sr0Pda, makeSubrootPage(0, 0n, [dummySubroot]));
      acc500.set(deriveSubtreePdaSync(0, 0, 0n).address, makeSubtreePage(0, 0n, dummyLeaves));
      acc500.set(deriveSubtreePdaSync(0, 0, 1n).address, makeSubtreePage(0, 1n, dummyLeaves.slice(0, 244)));
      for (let m = 0; m < 6; m++) {
        acc500.set(
          deriveMemoPdaSync(0, 0, BigInt(m)).address,
          makeMemoPageWithMeta(0, BigInt(m), m < 5 ? MEMO_NOTES_PER_PAGE : 20, m <= 2 ? 500n : 1500n),
        );
      }
      await syncCompactStoreWithRpc({
        store: stBday,
        fvk,
        privacyMode: 'strict',
        fetchBatch: async (addrs) => addrs.map((a) => acc500.get(a) ?? null),
      });
      assert.equal(stBday.lanes[0].nextMemoLeaf, 500n, 'TS Round-3 Issue #1 Trigger 1B must catch up to 500 without livelock');
      assert.equal(stBday.lanes[0].finalizedSubroots.length, 1);
      assert.equal(stBday.lanes[0].frontierSubSeq, 1n);

      // Trigger 1A: fresh wallet synced 1 chunk (nextMemoLeaf=393216, frontierSubSeq=3125, frontierLeaves=10)
      // when frontier 3125 seals to 3126 -> Sync 2 MUST advance to 786432 (NOT livelock at 393216!)
      const fcA2 = 3126;
      const remA2 = 4;
      const rootsA2 = Array.from({ length: fcA2 }, () => dummySubroot);
      const lrootA2 = rollUpWithFrontier(rootsA2, dummyLeaves.slice(0, remA2));
      const srA2 = new Map();
      for (let sr = 0; sr < Math.ceil(fcA2 / SUBROOTS_PER_PAGE); sr++) {
        const s0 = sr * SUBROOTS_PER_PAGE;
        srA2.set(
          deriveSubrootPdaSync(0, 0, BigInt(sr)).address,
          makeSubrootPage(0, BigInt(sr), rootsA2.slice(s0, Math.min(fcA2, s0 + SUBROOTS_PER_PAGE))),
        );
      }
      const subA2Meta = new Map();
      for (let s = 1536; s <= fcA2; s++) subA2Meta.set(deriveSubtreePdaSync(0, 0, BigInt(s)).address, BigInt(s));
      const memoA2Meta = new Map();
      for (let m = 4096; m < 8337; m++) memoA2Meta.set(deriveMemoPdaSync(0, 0, BigInt(m)).address, BigInt(m));
      const stLive = new CompactWalletStore(0, 0n);
      stLive.lanes[0].nextMemoLeaf = 393_216n;
      stLive.lanes[0].finalizedSubroots = Array.from({ length: 3125 }, () => frToBeBytes(dummySubroot));
      stLive.lanes[0].frontierSubSeq = 3125n;
      stLive.lanes[0].frontierLeaves = dummyLeaves.slice(0, 10).map((x) => frToBeBytes(x));
      const laneA2 = makeLaneState(0, BigInt(fcA2 * SUBTREE_LEAVES + remA2), 0n, lrootA2);
      const runA2 = async () =>
        syncCompactStoreWithRpc({
          store: stLive,
          fvk,
          privacyMode: 'strict',
          fetchBatch: async (addrs) =>
            addrs.map((a) => {
              if (a === poolPda) return pool1;
              if (a === lane0Pda) return laneA2;
              if (srA2.has(a)) return srA2.get(a);
              if (subA2Meta.has(a)) {
                const s = subA2Meta.get(a);
                return makeSubtreePage(0, s, s === BigInt(fcA2) ? dummyLeaves.slice(0, remA2) : dummyLeaves);
              }
              if (memoA2Meta.has(a)) return makeMemoPageWithMeta(0, memoA2Meta.get(a), MEMO_NOTES_PER_PAGE, 0n);
              return null;
            }),
        });
      await runA2();
      assert.equal(stLive.lanes[0].nextMemoLeaf, 786_432n, 'TS Round-3 Issue #1 Trigger 1A Sync 2 must advance to 786432');
      assert.equal(stLive.lanes[0].finalizedSubroots.length, fcA2);
      await runA2();
      assert.equal(stLive.lanes[0].nextMemoLeaf, BigInt(fcA2 * SUBTREE_LEAVES + remA2), 'TS Trigger 1A Sync 3 must catch up');
    }

    // Round-3 Issue #4: O(log N) lagging `laneHdr.nextLeaf` binary-search & multi-lane shrink
    // oracle on legacy `locallyFinalizedUnfrozen` notes MUST leak 0 bits!
    {
      const leg = new CompactWalletStore(0, 0n);
      leg.lanes[0].nextMemoLeaf = 100n * BigInt(SUBTREE_LEAVES);
      leg.lanes[0].finalizedSubroots = Array.from({ length: 100 }, () => frToBeBytes(dummySubroot));
      leg.recordVerifiedMemo({
        fvk,
        laneId: 0,
        leafIdx: 42n * BigInt(SUBTREE_LEAVES) + 7n,
        decrypted: {
          tweak: encH.tweak,
          blinding: encH.blinding,
          amount: 42_000n,
          mint: WSOL_MINT_BYTES,
          memoVersion: MEMO_VERSION_V1,
          memoFlags: 0,
          paymentId: new Uint8Array(MEMO_PAYMENT_ID_LEN),
          isDynamic: false,
        },
        cmBe: frToBeBytes(cmH),
      });
      const sub100Set = new Set(Array.from({ length: 100 }, (_, s) => deriveSubtreePdaSync(0, 0, BigInt(s)).address));
      const probeLag = async (midFc) => {
        const st = CompactWalletStore.fromJSON(leg.toJSON());
        const p1d = [];
        await syncCompactStoreWithRpc({
          store: st,
          fvk,
          privacyMode: 'strict',
          fetchBatch: async (addrs) => {
            for (const a of addrs) if (sub100Set.has(a)) p1d.push(a);
            return addrs.map((a) => {
              if (a === poolPda) return pool1;
              if (a === lane0Pda) {
                const root =
                  midFc === 0
                    ? ZERO_HASHES_4ARY[18]
                    : midFc <= 100
                      ? rollUpSubroots(Array.from({ length: midFc }, () => dummySubroot))
                      : 77n;
                return makeLaneState(0, BigInt(midFc) * BigInt(SUBTREE_LEAVES), 0n, root);
              }
              return null;
            });
          },
        });
        return p1d;
      };
      for (const mid of [0, 10, 41, 42, 43, 50, 99]) {
        assert.equal((await probeLag(mid)).length, 0, `TS Round-3 Issue #4: lagging mid=${mid} < 100 must emit 0 Pass 1D subtrees`);
      }
      const nonLag100 = await probeLag(100);
      assert.equal(nonLag100.length, 16);
      assert.deepEqual(await probeLag(150), nonLag100);
      assert.deepEqual(await probeLag(1000), nonLag100);

      leg.lanes[1].nextMemoLeaf = 50n * BigInt(SUBTREE_LEAVES);
      leg.lanes[1].finalizedSubroots = Array.from({ length: 50 }, () => frToBeBytes(dummySubroot));
      assert.equal(
        (await probeLag(100)).length,
        0,
        'TS Round-3 Issue #4: omitting persisted Lane 1 via activeLanes=1 must emit 0 Pass 1D subtrees',
      );
    }
  }

  // =========================================================================
  // 4. Finding #3: Exact monotone dyadic Poisson-split large-pool HRW
  //    (+1 multi-lane survival, 2^18->2^18+1 zero cliff, 2^19..2^26 immunity)
  // =========================================================================
  {
    const scope = new Uint8Array([
      0x73, 0x79, 0x6e, 0x63, 2,
      0, 0, 0, 0, 0, 0, 0, 0, 0,
      1, 0, 0, 0, 0, 0, 0, 0, 0,
    ]);
    const dBase = selectLargePoolHrwSealedDecoys({
      decoyKey: fvk.viewSk,
      scope,
      epochBucket: 0n,
      sealedByLane: [
        { laneId: 0, sealedCount: 200_000n },
        { laneId: 1, sealedCount: 200_000n },
      ],
      alreadySelected: new Set(),
      targetSealed: 16,
    });
    const dPlus1 = selectLargePoolHrwSealedDecoys({
      decoyKey: fvk.viewSk,
      scope,
      epochBucket: 0n,
      sealedByLane: [
        { laneId: 0, sealedCount: 200_001n },
        { laneId: 1, sealedCount: 200_000n },
      ],
      alreadySelected: new Set(),
      targetSealed: 16,
    });
    assert.equal(dBase.length, 16);
    assert.equal(dPlus1.length, 16);
    assert.deepEqual(
      dBase.map((x) => [x.laneId, Number(x.pageSeq)]),
      [
        [1, 198615],
        [0, 109445],
        [1, 184529],
        [1, 41970],
        [1, 123773],
        [1, 119560],
        [0, 93805],
        [0, 148551],
        [1, 13461],
        [1, 22508],
        [0, 89835],
        [0, 191803],
        [0, 26692],
        [1, 181517],
        [1, 66812],
        [1, 169712],
      ],
      'TS<->Rust exact bit-for-bit dyadic large-pool HRW parity vector',
    );
    const sBase = new Set(dBase.map((x) => `${x.laneId}:${x.pageSeq}`));
    const sPlus1 = new Set(dPlus1.map((x) => `${x.laneId}:${x.pageSeq}`));
    const overlap1 = [...sBase].filter((k) => sPlus1.has(k)).length;
    assert.ok(overlap1 >= 15, `TS Finding #3: +1 growth must preserve >=15/16 decoys, got ${overlap1}`);

    const dPow2 = selectLargePoolHrwSealedDecoys({
      decoyKey: fvk.viewSk,
      scope,
      epochBucket: 0n,
      sealedByLane: [{ laneId: 0, sealedCount: 262_144n }],
      alreadySelected: new Set(),
      targetSealed: 16,
    });
    const dPow2Plus1 = selectLargePoolHrwSealedDecoys({
      decoyKey: fvk.viewSk,
      scope,
      epochBucket: 0n,
      sealedByLane: [{ laneId: 0, sealedCount: 262_145n }],
      alreadySelected: new Set(),
      targetSealed: 16,
    });
    const sp2 = new Set(dPow2.map((x) => `${x.laneId}:${x.pageSeq}`));
    const sp2p1 = new Set(dPow2Plus1.map((x) => `${x.laneId}:${x.pageSeq}`));
    const overlapP2 = [...sp2].filter((k) => sp2p1.has(k)).length;
    assert.ok(overlapP2 >= 15, `TS Finding #3: 2^18->2^18+1 must preserve >=15/16 decoys, got ${overlapP2}`);

    // Adversarial RPC forging lane0.nextLeaf = 2^19..2^26 against legacy locallyFinalizedUnfrozen store
    const encL = encryptNoteMemo(keys.viewPk, new Uint8Array(32).fill(0x94), 33_000n, WSOL_MINT_BYTES);
    const cmL = computeNoteCommitment(deriveStealthOwner(keys.spendPk, encL.tweak), wsolAsset, 33_000n, encL.blinding);
    for (const localFc of [20, 4]) {
      const baseSt = new CompactWalletStore(0, 0n);
      baseSt.lanes[0].nextMemoLeaf = BigInt(localFc * SUBTREE_LEAVES);
      baseSt.lanes[0].finalizedSubroots = Array.from({ length: localFc }, () => frToBeBytes(dummySubroot));
      baseSt.recordVerifiedMemo({
        fvk,
        laneId: 0,
        leafIdx: 5n,
        decrypted: {
          tweak: encL.tweak,
          blinding: encL.blinding,
          amount: 33_000n,
          mint: WSOL_MINT_BYTES,
          memoVersion: MEMO_VERSION_V1,
          memoFlags: 0,
          paymentId: new Uint8Array(MEMO_PAYMENT_ID_LEN),
          isDynamic: false,
        },
        cmBe: frToBeBytes(cmL),
      });
      let prevBatch = null;
      for (let exp = 19n; exp <= 26n; exp++) {
        const st = CompactWalletStore.fromJSON(baseSt.toJSON());
        const forgedLane0 = makeLaneState(0, (1n << exp) * BigInt(SUBTREE_LEAVES), 0n, 99n);
        let p1d = [];
        await syncCompactStoreWithRpc({
          store: st,
          fvk,
          privacyMode: 'strict',
          fetchBatch: async (addrs) => {
            if (addrs.length === 16) p1d = [...addrs];
            return addrs.map((a) => {
              if (a === poolPda) return makePoolState(1);
              if (a === lane0Pda) return forgedLane0;
              return null;
            });
          },
        });
        assert.equal(p1d.length, 16);
        if (prevBatch !== null) {
          assert.deepEqual(
            p1d,
            prevBatch,
            `TS Finding #3: forged nextLeaf=2^${exp}*256 must yield 0% decoy rotation (localFc=${localFc})`,
          );
        }
        prevBatch = p1d;
      }
    }
  }

  // =========================================================================
  // 5. Round-4 Issues #1 & #2: `publicSealedSubtrees` NEVER cannibalizes the
  //    private 16-subtree decoy budget (returning frontiers M=15/16, dropped
  //    frontier MemoPage, uniformNewSubtrees U=15/9, and legacy + catch-up
  //    disjoint domain padding for both normal & tiny legacy stores)!
  // =========================================================================
  {
    const pool1 = makePoolState(1);
    const pool16 = makePoolState(16);
    const encR4 = encryptNoteMemo(keys.viewPk, new Uint8Array(32).fill(0xa1), 77_000n, WSOL_MINT_BYTES);
    const cmR4 = computeNoteCommitment(deriveStealthOwner(keys.spendPk, encR4.tweak), wsolAsset, 77_000n, encR4.blinding);

    // --- 5a. Issue #1 POCs 1A (M=16), 1B (M=15), and 1C (M=16 + dropped MemoPage(15, 2)) ---
    {
      const fc10 = 10;
      const roots10 = Array.from({ length: fc10 }, () => dummySubroot);
      const lroot10 = rollUpSubroots(roots10);
      const hitLeaves = [...dummyLeaves];
      hitLeaves[3] = cmR4;
      const hitSubroot = computeSubtree256Root(hitLeaves, SUBTREE_LEAVES);
      const roots10Hit = [...roots10];
      roots10Hit[5] = hitSubroot;
      const lroot10Hit = rollUpSubroots(roots10Hit);

      const allSub16 = new Map();
      for (let l = 0; l < 16; l++) {
        for (let s = 0; s < fc10; s++) {
          allSub16.set(deriveSubtreePdaSync(0, l, BigInt(s)).address, [l, s]);
        }
      }
      const nMemos10 = Math.ceil((fc10 * SUBTREE_LEAVES) / MEMO_NOTES_PER_PAGE);

      const runReturning = async (mFrontiers, dropLane15M2, withHit) => {
        const st = new CompactWalletStore(0, 0n);
        for (let l = 0; l < mFrontiers; l++) {
          st.lanes[l].nextMemoLeaf = 10n;
          st.lanes[l].frontierSubSeq = 0n;
          st.lanes[l].frontierLeaves = dummyLeaves.slice(0, 10).map((x) => frToBeBytes(x));
        }
        const acc = new Map();
        acc.set(poolPda, pool16);
        const hitLeaf = 5 * SUBTREE_LEAVES + 3;
        const hitM = Math.floor(hitLeaf / MEMO_NOTES_PER_PAGE);
        const hitSlot = hitLeaf % MEMO_NOTES_PER_PAGE;
        for (let l = 0; l < 16; l++) {
          const useHit = withHit && l === 0;
          acc.set(
            deriveLanePdaSync(0, l).address,
            makeLaneState(l, BigInt(fc10 * SUBTREE_LEAVES), 0n, useHit ? lroot10Hit : lroot10),
          );
          acc.set(
            deriveSubrootPdaSync(0, l, 0n).address,
            makeSubrootPage(l, 0n, useHit ? roots10Hit : roots10),
          );
          for (let m = 0; m < nMemos10; m++) {
            if (dropLane15M2 && l === 15 && m === 2) continue;
            const cnt = Math.min(MEMO_NOTES_PER_PAGE, fc10 * SUBTREE_LEAVES - m * MEMO_NOTES_PER_PAGE);
            const raw = makeMemoPageWithMeta(l, BigInt(m), cnt, 0n);
            if (useHit && m === hitM) writeMemoSlot(raw, hitSlot, encR4.memo);
            acc.set(deriveMemoPdaSync(0, l, BigInt(m)).address, raw);
          }
        }
        const p1d = [];
        await syncCompactStoreWithRpc({
          store: st,
          fvk,
          privacyMode: 'strict',
          fetchBatch: async (addrs) => {
            for (const a of addrs) {
              const ls = allSub16.get(a);
              if (ls) p1d.push(ls);
            }
            return addrs.map((a) => acc.get(a) ?? null);
          },
        });
        return p1d;
      };

      const p1aZero = await runReturning(16, false, false);
      const p1aHit = await runReturning(16, false, true);
      assert.equal(p1aZero.length, 32, 'TS Round-4 POC 1A (0 hits): must fetch 32');
      assert.equal(p1aHit.length, 32, 'TS Round-4 POC 1A (1 hit): must fetch 32');
      assert.ok(p1aHit.some(([l, s]) => l === 0 && s === 5));
      assert.equal(p1aHit.filter(([, s]) => s !== 0).length, 16);

      const p1bZero = await runReturning(15, false, false);
      const p1bHit = await runReturning(15, false, true);
      assert.equal(p1bZero.length, 31, 'TS Round-4 POC 1B (M=15, 0 hits): must fetch 31');
      assert.equal(p1bHit.length, 31, 'TS Round-4 POC 1B (M=15, 1 hit): must fetch 31 (NOT 16!)');
      assert.ok(p1bHit.some(([l, s]) => l === 0 && s === 5));
      assert.equal(p1bHit.filter(([l, s]) => !(l < 15 && s === 0)).length, 16);

      const p1cZero = await runReturning(16, true, false);
      const p1cHit = await runReturning(16, true, true);
      assert.equal(p1cZero.length, 31, 'TS Round-4 POC 1C (dropped MemoPage, 0 hits): must fetch 31');
      assert.equal(p1cHit.length, 31, 'TS Round-4 POC 1C (dropped MemoPage, 1 hit): must fetch 31');
      assert.ok(p1cHit.some(([l, s]) => l === 0 && s === 5));
    }

    // --- 5b. Issue #2 POC 2A (U=15 spoofed activeLanes=16) & POC 2B (U=9 on Lane 0) ---
    {
      const decLeg = {
        tweak: encR4.tweak,
        blinding: encR4.blinding,
        amount: 77_000n,
        mint: WSOL_MINT_BYTES,
        memoVersion: MEMO_VERSION_V1,
        memoFlags: 0,
        paymentId: new Uint8Array(MEMO_PAYMENT_ID_LEN),
        isDynamic: false,
      };
      const makeLegacy100 = (bday) => {
        const st = new CompactWalletStore(0, bday);
        st.lanes[0].nextMemoLeaf = 100n * BigInt(SUBTREE_LEAVES);
        st.lanes[0].finalizedSubroots = Array.from({ length: 100 }, () => frToBeBytes(dummySubroot));
        st.recordVerifiedMemo({
          fvk,
          laneId: 0,
          leafIdx: 3n * BigInt(SUBTREE_LEAVES) + 7n,
          decrypted: decLeg,
          cmBe: frToBeBytes(cmR4),
        });
        return st;
      };

      const lroot100 = rollUpSubroots(Array.from({ length: 100 }, () => dummySubroot));
      const lroot2 = rollUpSubroots([dummySubroot, dummySubroot]);
      const acc2a = new Map();
      acc2a.set(poolPda, pool16);
      acc2a.set(lane0Pda, makeLaneState(0, 100n * BigInt(SUBTREE_LEAVES), 0n, lroot100));
      const subLookup2a = new Map();
      for (let s = 0; s < 100; s++) subLookup2a.set(deriveSubtreePdaSync(0, 0, BigInt(s)).address, [0, s]);
      for (let l = 1; l < 16; l++) {
        acc2a.set(deriveLanePdaSync(0, l).address, makeLaneState(l, 2n * BigInt(SUBTREE_LEAVES), 0n, lroot2));
        acc2a.set(deriveSubrootPdaSync(0, l, 0n).address, makeSubrootPage(l, 0n, [dummySubroot, dummySubroot]));
        for (let m = 0; m < 5; m++) {
          acc2a.set(deriveMemoPdaSync(0, l, BigInt(m)).address, makeMemoPageWithMeta(l, BigInt(m), 96, 50n));
        }
        acc2a.set(deriveMemoPdaSync(0, l, 5n).address, makeMemoPageWithMeta(l, 5n, 32, 200n));
        subLookup2a.set(deriveSubtreePdaSync(0, l, 0n).address, [l, 0]);
        subLookup2a.set(deriveSubtreePdaSync(0, l, 1n).address, [l, 1]);
      }
      const p1d2a = [];
      await syncCompactStoreWithRpc({
        store: makeLegacy100(100n),
        fvk,
        privacyMode: 'strict',
        fetchBatch: async (addrs, opts) => {
          for (const a of addrs) {
            const ls = subLookup2a.get(a);
            if (ls) p1d2a.push(ls);
          }
          return addrs.map((a) => {
            const full = acc2a.get(a) ?? null;
            if (!full || !opts?.dataSlice) return full;
            return full.slice(opts.dataSlice.offset, opts.dataSlice.offset + opts.dataSlice.length);
          });
        },
      });
      const lane02a = p1d2a.filter(([l]) => l === 0);
      assert.equal(lane02a.length, 16, 'TS Round-4 POC 2A: Lane 0 [0..100) must get full 16 subtrees');
      assert.ok(lane02a.some(([, s]) => s === 3));
      assert.equal(p1d2a.length, 31, 'TS Round-4 POC 2A: 16 on Lane 0 + 15 uniform on Lanes 1..15 = 31');

      // POC 2B: U=9 uniform new sealed subtrees 100..109 on Lane 0
      const roots109 = Array.from({ length: 109 }, () => dummySubroot);
      const acc2b = new Map();
      acc2b.set(poolPda, pool1);
      acc2b.set(lane0Pda, makeLaneState(0, 109n * BigInt(SUBTREE_LEAVES), 0n, rollUpSubroots(roots109)));
      acc2b.set(deriveSubrootPdaSync(0, 0, 0n).address, makeSubrootPage(0, 0n, roots109));
      const mStart = Math.floor((100 * SUBTREE_LEAVES) / MEMO_NOTES_PER_PAGE);
      const mEnd = Math.ceil((109 * SUBTREE_LEAVES) / MEMO_NOTES_PER_PAGE);
      for (let m = mStart; m < mEnd; m++) {
        const cnt = Math.min(MEMO_NOTES_PER_PAGE, 109 * SUBTREE_LEAVES - m * MEMO_NOTES_PER_PAGE);
        acc2b.set(deriveMemoPdaSync(0, 0, BigInt(m)).address, makeMemoPageWithMeta(0, BigInt(m), cnt, 0n));
      }
      const subLookup2b = new Map(Array.from({ length: 109 }, (_, s) => [deriveSubtreePdaSync(0, 0, BigInt(s)).address, s]));
      const p1d2b = [];
      await syncCompactStoreWithRpc({
        store: makeLegacy100(0n),
        fvk,
        privacyMode: 'strict',
        fetchBatch: async (addrs) => {
          for (const a of addrs) {
            const s = subLookup2b.get(a);
            if (s !== undefined) p1d2b.push(s);
          }
          return addrs.map((a) => acc2b.get(a) ?? null);
        },
      });
      assert.equal(p1d2b.filter((s) => s < 100).length, 16, 'TS Round-4 POC 2B: Lane 0 [0..100) must get 16');
      assert.equal(p1d2b.filter((s) => s >= 100).length, 9, 'TS Round-4 POC 2B: 9 uniform subtrees 100..109');
      assert.equal(p1d2b.length, 25);

      // --- 5c. Step 3B + Disjoint Partition: normal (localFc=100) & tiny (localFc=4) legacy ---
      const runLegacyCatchup = async (localFc, extraFc, hitSubs) => {
        const totalFc = localFc + extraFc;
        const st = new CompactWalletStore(0, 0n);
        st.lanes[0].nextMemoLeaf = BigInt(localFc * SUBTREE_LEAVES);
        st.lanes[0].finalizedSubroots = Array.from({ length: localFc }, () => frToBeBytes(dummySubroot));
        st.recordVerifiedMemo({
          fvk,
          laneId: 0,
          leafIdx: 2n * BigInt(SUBTREE_LEAVES) + 5n,
          decrypted: decLeg,
          cmBe: frToBeBytes(cmR4),
        });
        const roots = Array.from({ length: totalFc }, () => dummySubroot);
        const acc = new Map();
        acc.set(poolPda, pool1);
        acc.set(lane0Pda, makeLaneState(0, BigInt(totalFc * SUBTREE_LEAVES), 0n, rollUpSubroots(roots)));
        acc.set(deriveSubrootPdaSync(0, 0, 0n).address, makeSubrootPage(0, 0n, roots));
        const m0 = Math.floor((localFc * SUBTREE_LEAVES) / MEMO_NOTES_PER_PAGE);
        const m1 = Math.ceil((totalFc * SUBTREE_LEAVES) / MEMO_NOTES_PER_PAGE);
        for (let m = m0; m < m1; m++) {
          const cnt = Math.min(MEMO_NOTES_PER_PAGE, totalFc * SUBTREE_LEAVES - m * MEMO_NOTES_PER_PAGE);
          acc.set(deriveMemoPdaSync(0, 0, BigInt(m)).address, makeMemoPageWithMeta(0, BigInt(m), cnt, 0n));
        }
        for (let i = 0; i < hitSubs.length; i++) {
          const encX = encryptNoteMemo(keys.viewPk, new Uint8Array(32).fill((0xb0 + i) & 0xff), 10_000n + BigInt(i), WSOL_MINT_BYTES);
          const leaf = hitSubs[i] * SUBTREE_LEAVES + 1;
          const mSeq = Math.floor(leaf / MEMO_NOTES_PER_PAGE);
          const slot = leaf % MEMO_NOTES_PER_PAGE;
          writeMemoSlot(acc.get(deriveMemoPdaSync(0, 0, BigInt(mSeq)).address), slot, encX.memo);
        }
        const subLu = new Map(Array.from({ length: totalFc }, (_, s) => [deriveSubtreePdaSync(0, 0, BigInt(s)).address, s]));
        const p1d = [];
        await syncCompactStoreWithRpc({
          store: st,
          fvk,
          privacyMode: 'strict',
          fetchBatch: async (addrs) => {
            for (const a of addrs) {
              const s = subLu.get(a);
              if (s !== undefined) p1d.push(s);
            }
            return addrs.map((a) => acc.get(a) ?? null);
          },
        });
        return p1d;
      };

      const normZero = await runLegacyCatchup(100, 50, []);
      const normOne = await runLegacyCatchup(100, 50, [120]);
      assert.equal(normZero.filter((s) => s < 100).length, 16);
      assert.equal(normZero.filter((s) => s >= 100).length, 16);
      assert.equal(normOne.filter((s) => s < 100).length, 16);
      assert.equal(normOne.filter((s) => s >= 100).length, 16);
      assert.ok(normOne.includes(120));

      const tinyZero = await runLegacyCatchup(4, 50, []);
      const tinyOne = await runLegacyCatchup(4, 50, [30]);
      const tinyFive = await runLegacyCatchup(4, 50, [10, 20, 30, 40, 50]);
      for (const [lbl, v] of [
        ['0 hits', tinyZero],
        ['1 hit', tinyOne],
        ['5 hits', tinyFive],
      ]) {
        assert.equal(v.filter((s) => s < 4).length, 4, `TS Round-4 tiny legacy (${lbl}): [0..4)`);
        assert.equal(v.filter((s) => s >= 4).length, 16, `TS Round-4 tiny legacy (${lbl}): [4..54)`);
        assert.equal(v.length, 20, `TS Round-4 tiny legacy (${lbl}): total must stay 20`);
      }

      // --- 5d. Round-5 Finding #1: Pass 1A `SubtreeRootPage`-drop frontier oracle ---
      {
        const fc50 = 50;
        const roots50 = Array.from({ length: fc50 }, () => dummySubroot);
        const lroot50 = rollUpSubroots(roots50);
        const fHitLeaves = [...dummyLeaves];
        fHitLeaves[20] = cmR4;
        const fHitSubroot = computeSubtree256Root(fHitLeaves, SUBTREE_LEAVES);
        const roots50Hit = [...roots50];
        roots50Hit[0] = fHitSubroot;
        const lroot50Hit = rollUpSubroots(roots50Hit);
        const nM50 = Math.ceil((fc50 * SUBTREE_LEAVES) / MEMO_NOTES_PER_PAGE);
        const sub50Lu = new Map(Array.from({ length: fc50 }, (_, s) => [deriveSubtreePdaSync(0, 0, BigInt(s)).address, s]));

        const runP1aDrop = async (withFrontierNote, dropPass1aSr) => {
          const st = new CompactWalletStore(0, 0n);
          st.lanes[0].nextMemoLeaf = 10n;
          st.lanes[0].frontierSubSeq = 0n;
          st.lanes[0].frontierLeaves = dummyLeaves.slice(0, 10).map((x) => frToBeBytes(x));
          const acc = new Map();
          acc.set(poolPda, pool1);
          acc.set(lane0Pda, makeLaneState(0, BigInt(fc50 * SUBTREE_LEAVES), 0n, withFrontierNote ? lroot50Hit : lroot50));
          if (!dropPass1aSr) {
            acc.set(deriveSubrootPdaSync(0, 0, 0n).address, makeSubrootPage(0, 0n, withFrontierNote ? roots50Hit : roots50));
          }
          for (let m = 0; m < nM50; m++) {
            const cnt = Math.min(MEMO_NOTES_PER_PAGE, fc50 * SUBTREE_LEAVES - m * MEMO_NOTES_PER_PAGE);
            const raw = makeMemoPageWithMeta(0, BigInt(m), cnt, 0n);
            if (withFrontierNote && m === 0) writeMemoSlot(raw, 20, encR4.memo);
            acc.set(deriveMemoPdaSync(0, 0, BigInt(m)).address, raw);
          }
          const p1d = [];
          await syncCompactStoreWithRpc({
            store: st,
            fvk,
            privacyMode: 'strict',
            fetchBatch: async (addrs) => {
              for (const a of addrs) {
                const s = sub50Lu.get(a);
                if (s !== undefined) p1d.push(s);
              }
              return addrs.map((a) => acc.get(a) ?? null);
            },
          });
          return { p1d, unmutated: st.lanes[0].nextMemoLeaf === 10n };
        };

        for (const withNote of [false, true]) {
          const r1 = await runP1aDrop(withNote, false);
          const r2 = await runP1aDrop(withNote, true);
          assert.equal(r1.p1d.length, 17, 'TS Round-5 Finding #1: 1 returning frontier + 16 non-frontier = 17');
          assert.deepEqual(
            r1.p1d,
            r2.p1d,
            `TS Round-5 Finding #1: dropping Pass 1A SubtreeRootPage must yield byte-identical Pass 1D (withNote=${withNote})`,
          );
          assert.ok(r2.p1d.includes(0));
          assert.ok(r1.unmutated && r2.unmutated);
        }
      }

      // --- 5e. Round-5 Finding #2: Branch 3 `legacyFc` bounded by `localScannedFc` ---
      {
        const fc200 = 200;
        const roots200 = Array.from({ length: fc200 }, () => dummySubroot);
        const lroot200 = rollUpSubroots(roots200);
        const stMulti = new CompactWalletStore(0, 0n);
        for (let l = 0; l < 16; l++) {
          stMulti.lanes[l].finalizedSubroots = Array.from({ length: fc200 }, () => frToBeBytes(dummySubroot));
        }
        stMulti.lanes[0].nextMemoLeaf = 20n * BigInt(SUBTREE_LEAVES);
        stMulti.recordVerifiedMemo({
          fvk,
          laneId: 0,
          leafIdx: 3n * BigInt(SUBTREE_LEAVES) + 7n,
          decrypted: decLeg,
          cmBe: frToBeBytes(cmR4),
        });
        const subLu16 = new Map();
        const accMulti = new Map();
        accMulti.set(poolPda, pool16);
        for (let l = 0; l < 16; l++) {
          accMulti.set(deriveLanePdaSync(0, l).address, makeLaneState(l, BigInt(fc200 * SUBTREE_LEAVES), 0n, lroot200));
          for (let s = 0; s < fc200; s++) subLu16.set(deriveSubtreePdaSync(0, l, BigInt(s)).address, [l, s]);
        }
        const p1dMulti = [];
        await syncCompactStoreWithRpc({
          store: stMulti,
          fvk,
          privacyMode: 'strict',
          fetchBatch: async (addrs) => {
            for (const a of addrs) {
              const ls = subLu16.get(a);
              if (ls) p1dMulti.push(ls);
            }
            return addrs.map((a) => accMulti.get(a) ?? null);
          },
        });
        assert.equal(p1dMulti.length, 16);
        assert.ok(
          p1dMulti.every(([l, s]) => l === 0 && s < 20),
          'TS Round-5 Finding #2 POC 2A: ALL 16 legacy decoys must stay in scanned Lane 0 [0..20)',
        );
        assert.ok(p1dMulti.some(([l, s]) => l === 0 && s === 3));

        // POC 2B: single-lane MemoPage drop vs served yields identical 16 legacy subtrees in [0..18)
        const base1l = new CompactWalletStore(0, 0n);
        base1l.lanes[0].finalizedSubroots = Array.from({ length: fc200 }, () => frToBeBytes(dummySubroot));
        base1l.lanes[0].nextMemoLeaf = 18n * BigInt(SUBTREE_LEAVES);
        base1l.recordVerifiedMemo({
          fvk,
          laneId: 0,
          leafIdx: 3n * BigInt(SUBTREE_LEAVES) + 7n,
          decrypted: decLeg,
          cmBe: frToBeBytes(cmR4),
        });
        const run1l = async (serveMemos) => {
          const st = CompactWalletStore.fromJSON(base1l.toJSON());
          const acc = new Map();
          acc.set(poolPda, pool1);
          acc.set(lane0Pda, makeLaneState(0, BigInt(fc200 * SUBTREE_LEAVES), 0n, lroot200));
          if (serveMemos) {
            const m0 = Math.floor((18 * SUBTREE_LEAVES) / MEMO_NOTES_PER_PAGE);
            const m1 = Math.ceil((68 * SUBTREE_LEAVES) / MEMO_NOTES_PER_PAGE);
            for (let m = m0; m < m1; m++) {
              acc.set(deriveMemoPdaSync(0, 0, BigInt(m)).address, makeMemoPageWithMeta(0, BigInt(m), MEMO_NOTES_PER_PAGE, 0n));
            }
          }
          const p1d = [];
          await syncCompactStoreWithRpc({
            store: st,
            fvk,
            privacyMode: 'strict',
            fetchBatch: async (addrs) => {
              for (const a of addrs) {
                const ls = subLu16.get(a);
                if (ls && ls[0] === 0) p1d.push(ls[1]);
              }
              return addrs.map((a) => acc.get(a) ?? null);
            },
          });
          return p1d;
        };
        const dropped1l = await run1l(false);
        const served1l = await run1l(true);
        assert.equal(dropped1l.length, 16);
        assert.ok(dropped1l.every((s) => s < 18));
        assert.deepEqual(
          dropped1l,
          served1l.filter((s) => s < 18),
          'TS Round-5 Finding #2 POC 2B: toggling MemoPage(0, 48) must yield 0% decoy rotation on [0..18)',
        );
      }

      // --- 5f. Round-5 Finding #3: Rust<->TS layout decoder strict version/paused/rootEpochInterval parity ---
      {
        const badVerPool = makePoolState(1);
        badVerPool[PL_OFF_VERSION] = 2;
        assert.throws(() => decodePoolState(badVerPool), /version/);

        const hardFreezePool = makePoolState(1);
        hardFreezePool[PL_OFF_PAUSED] = PAUSE_HARD_FREEZE;
        assert.equal(decodePoolState(hardFreezePool).paused, PAUSE_HARD_FREEZE);

        const badPausedPool = makePoolState(1);
        badPausedPool[PL_OFF_PAUSED] = 3;
        assert.throws(() => decodePoolState(badPausedPool), /paused/);

        const zeroEpochPool = makePoolState(1);
        new DataView(zeroEpochPool.buffer).setBigUint64(PL_OFF_ROOT_EPOCH_INTERVAL, 0n, true);
        assert.throws(() => decodePoolState(zeroEpochPool), /rootEpochInterval/);

        const highEpochPool = makePoolState(1);
        new DataView(highEpochPool.buffer).setBigUint64(PL_OFF_ROOT_EPOCH_INTERVAL, 257n, true);
        assert.throws(() => decodePoolState(highEpochPool), /rootEpochInterval/);

        const badVerLane = makeLaneState(0, 0n, 0n);
        badVerLane[LN_OFF_VERSION] = 0;
        assert.throws(() => decodeLaneHeader(badVerLane), /version/);

        const badVerRoots = makeSyntheticRootHistory({
          laneRoots: Array.from({ length: NUM_LANES }, () => ZERO_HASHES_4ARY[18]),
          laneCounts: new Array(NUM_LANES).fill(0n),
        }).raw.slice();
        badVerRoots[RT_OFF_VERSION] = 9;
        assert.throws(() => decodeGlobalRootHistory(badVerRoots), /version/);
      }

      // --- 5g. Round-6 Finding #1: Unverified frontier prefix rewrite rejected uniformly ---
      {
        const rollUpWithFrontier = (subroots, fLeaves) => {
          const nodes = [...subroots];
          if (fLeaves.length > 0) nodes.push(computeSubtree256Root(fLeaves, fLeaves.length));
          return rollUpSubroots(nodes);
        };
        const honestLeaves = [...dummyLeaves];
        honestLeaves[3] = cmR4;
        const honestF10Root = rollUpWithFrontier([], honestLeaves.slice(0, 10));
        const m0Honest = makeMemoPageWithMeta(0, 0n, 10, 0n);
        writeMemoSlot(m0Honest, 3, encR4.memo);

        const bobKeys = deriveKeysFromSeed(new Uint8Array(32).fill(0xa9));
        const bobFvk = exportFullViewingKey(bobKeys);
        const stAlice = new CompactWalletStore(0, 0n);
        const stBob = new CompactWalletStore(0, 0n);
        const syncHonest10 = async (st, who) =>
          syncCompactStoreWithRpc({
            store: st,
            fvk: who,
            privacyMode: 'strict',
            fetchBatch: async (addrs) =>
              addrs.map((a) => {
                if (a === poolPda) return pool1;
                if (a === lane0Pda) return makeLaneState(0, 10n, 0n, honestF10Root);
                if (a === deriveSubtreePdaSync(0, 0, 0n).address) return makeSubtreePage(0, 0n, honestLeaves.slice(0, 10));
                if (a === deriveMemoPdaSync(0, 0, 0n).address) return m0Honest;
                return null;
              }),
          });
        await syncHonest10(stAlice, fvk);
        await syncHonest10(stBob, bobFvk);
        assert.equal(stAlice.notes.length, 1);
        assert.equal(stAlice.notes[0].frozenIntraSiblings, null);
        assert.equal(stBob.notes.length, 0);

        const forgedLeaves = [...honestLeaves];
        forgedLeaves[3] = 999_999n;
        const forgedSubroot = computeSubtree256Root(forgedLeaves, SUBTREE_LEAVES);
        const forgedSealedRoot = rollUpSubroots([forgedSubroot]);
        const forgedGrowRoot = rollUpWithFrontier([], forgedLeaves.slice(0, 20));

        for (const [label, isSealed] of [
          ['sealing rewrite', true],
          ['unsealed grow rewrite', false],
        ]) {
          for (const [whoLbl, baseSt, whoFvk] of [
            ['Alice (note owner)', stAlice, fvk],
            ['Bob (0 notes)', stBob, bobFvk],
          ]) {
            const st = CompactWalletStore.fromJSON(baseSt.toJSON());
            await assert.rejects(
              () =>
                syncCompactStoreWithRpc({
                  store: st,
                  fvk: whoFvk,
                  privacyMode: 'strict',
                  fetchBatch: async (addrs) =>
                    addrs.map((a) => {
                      if (a === poolPda) return pool1;
                      if (a === lane0Pda) {
                        return isSealed
                          ? makeLaneState(0, BigInt(SUBTREE_LEAVES), 0n, forgedSealedRoot)
                          : makeLaneState(0, 20n, 0n, forgedGrowRoot);
                      }
                      if (a === deriveSubrootPdaSync(0, 0, 0n).address && isSealed) {
                        return makeSubrootPage(0, 0n, [forgedSubroot]);
                      }
                      if (a === deriveSubtreePdaSync(0, 0, 0n).address) {
                        return isSealed
                          ? makeSubtreePage(0, 0n, forgedLeaves)
                          : makeSubtreePage(0, 0n, forgedLeaves.slice(0, 20));
                      }
                      if (a === deriveMemoPdaSync(0, 0, 0n).address) {
                        return makeMemoPageWithMeta(0, 0n, isSealed ? 96 : 20, 0n);
                      }
                      if (a === deriveMemoPdaSync(0, 0, 1n).address && isSealed) return makeMemoPageWithMeta(0, 1n, 96, 0n);
                      if (a === deriveMemoPdaSync(0, 0, 2n).address && isSealed) return makeMemoPageWithMeta(0, 2n, 64, 0n);
                      return null;
                    }),
                }),
              /frontier prefix mismatch/,
              `TS Round-6 Finding #1 (${label}, ${whoLbl}) must reject`,
            );
            assert.equal(st.lanes[0].finalizedSubroots.length, 0);
            assert.equal(st.lanes[0].nextMemoLeaf, 10n);
          }
        }

        // Direct offline ingestLanePages must also reject mutated frontier prefix
        const stOff = CompactWalletStore.fromJSON(stAlice.toJSON());
        assert.throws(
          () =>
            stOff.ingestLanePages({
              fvk,
              laneId: 0,
              subtreePages: [{ pageSeq: 0n, raw: makeSubtreePage(0, 0n, forgedLeaves.slice(0, 20)) }],
              memoPages: [],
              nfPages: [],
            }),
          /frontier prefix mismatch/,
        );

        // Honest lagging replica returning truncated matching prefix (5 < 10) must NOT throw
        const stLag = CompactWalletStore.fromJSON(stAlice.toJSON());
        const lagF5Root = rollUpWithFrontier([], honestLeaves.slice(0, 5));
        await syncCompactStoreWithRpc({
          store: stLag,
          fvk,
          privacyMode: 'strict',
          fetchBatch: async (addrs) =>
            addrs.map((a) => {
              if (a === poolPda) return pool1;
              if (a === lane0Pda) return makeLaneState(0, 5n, 0n, lagF5Root);
              if (a === deriveSubtreePdaSync(0, 0, 0n).address) return makeSubtreePage(0, 0n, honestLeaves.slice(0, 5));
              return null;
            }),
        });
        assert.equal(stLag.lanes[0].frontierLeaves.length, 10);
      }

      // --- 5h. Round-6 Finding #2: Mid-subtree boundary (`18*256 + 10`) zero pinpoint & liveness ---
      {
        const fc50 = 50;
        const sub18Leaves = [...dummyLeaves];
        sub18Leaves[5] = cmR4;
        const sub18Root = computeSubtree256Root(sub18Leaves, SUBTREE_LEAVES);
        const roots50 = Array.from({ length: fc50 }, (_, s) => (s === 18 ? sub18Root : dummySubroot));
        const lroot50 = rollUpSubroots(roots50);
        const sub50Lu = new Map(Array.from({ length: fc50 }, (_, s) => [deriveSubtreePdaSync(0, 0, BigInt(s)).address, s]));

        const makeMidStore = (noteLeaf) => {
          const st = new CompactWalletStore(0, 0n);
          st.lanes[0].nextMemoLeaf = 18n * BigInt(SUBTREE_LEAVES) + 10n;
          st.lanes[0].finalizedSubroots = roots50.map((r) => frToBeBytes(r));
          if (noteLeaf !== null) {
            st.recordVerifiedMemo({
              fvk,
              laneId: 0,
              leafIdx: noteLeaf,
              decrypted: decLeg,
              cmBe: frToBeBytes(cmR4),
            });
          }
          return st;
        };

        const runMid = async (base, serveMemos, serveSubs) => {
          const st = CompactWalletStore.fromJSON(base.toJSON());
          const acc = new Map();
          acc.set(poolPda, pool1);
          acc.set(lane0Pda, makeLaneState(0, BigInt(fc50 * SUBTREE_LEAVES), 0n, lroot50));
          if (serveMemos) {
            const m0 = Math.floor((18 * SUBTREE_LEAVES) / MEMO_NOTES_PER_PAGE);
            const m1 = Math.ceil((fc50 * SUBTREE_LEAVES) / MEMO_NOTES_PER_PAGE);
            for (let m = m0; m < m1; m++) {
              const cnt = Math.min(MEMO_NOTES_PER_PAGE, fc50 * SUBTREE_LEAVES - m * MEMO_NOTES_PER_PAGE);
              acc.set(deriveMemoPdaSync(0, 0, BigInt(m)).address, makeMemoPageWithMeta(0, BigInt(m), cnt, 0n));
            }
          }
          if (serveSubs) {
            for (let s = 0; s < fc50; s++) {
              acc.set(
                deriveSubtreePdaSync(0, 0, BigInt(s)).address,
                makeSubtreePage(0, BigInt(s), s === 18 ? sub18Leaves : dummyLeaves),
              );
            }
          }
          const p1d = [];
          await syncCompactStoreWithRpc({
            store: st,
            fvk,
            privacyMode: 'strict',
            fetchBatch: async (addrs) => {
              for (const a of addrs) {
                const s = sub50Lu.get(a);
                if (s !== undefined) p1d.push(s);
              }
              return addrs.map((a) => acc.get(a) ?? null);
            },
          });
          return { p1d, st };
        };

        const stNote18 = makeMidStore(18n * BigInt(SUBTREE_LEAVES) + 5n);
        const stZero = makeMidStore(null);
        const { p1d: b1Note18 } = await runMid(stNote18, true, false);
        const { p1d: b2Note18 } = await runMid(stNote18, false, false);
        const { p1d: b2Zero } = await runMid(stZero, false, false);
        assert.equal(b1Note18.length, 16);
        assert.ok(b1Note18.includes(18));
        assert.ok(b1Note18.every((s) => s >= 18));
        assert.equal(b2Note18.length, 16);
        assert.ok(b2Note18.every((s) => s < 18), 'TS Round-6 Finding #2: dropped MemoPage 48 must not fetch subtree 18');
        assert.deepEqual(b2Note18, b2Zero, 'TS Round-6 Finding #2: note at (0, 18*256+5) must match 0-note wallet');
        const { st: stFrozen } = await runMid(stNote18, true, true);
        assert.ok(stFrozen.notes[0].frozenIntraSiblings, 'TS Round-6 Finding #2 liveness: honest sync must freeze note');

        const stNote3 = makeMidStore(3n * BigInt(SUBTREE_LEAVES) + 5n);
        const { p1d: b1Note3 } = await runMid(stNote3, true, false);
        const { p1d: b2Note3 } = await runMid(stNote3, false, false);
        assert.equal(b2Note3.length, 16);
        assert.ok(b2Note3.every((s) => s < 18));
        assert.deepEqual(
          b2Note3,
          b1Note3.filter((s) => s < 18),
          'TS Round-6 Finding #2: legacy note at (0, 3) with mid-subtree watermark must have 0% L\' rotation',
        );
      }

      // --- 5i. Round-7 Finding #1: Permissionless cross-lane griefing (1-copy & 70-copy > 64) ---
      {
        const bobGFvk = exportFullViewingKey(deriveKeysFromSeed(new Uint8Array(32).fill(0xb7)));
        const fc4 = 4;
        const nM4 = Math.ceil((fc4 * SUBTREE_LEAVES) / MEMO_NOTES_PER_PAGE);
        const realL15S2 = [...dummyLeaves];
        realL15S2[9] = cmR4;
        const realL15S2Root = computeSubtree256Root(realL15S2, SUBTREE_LEAVES);
        const roots4 = Array.from({ length: fc4 }, () => dummySubroot);
        const lroot4 = rollUpSubroots(roots4);
        const roots4L15 = [...roots4];
        roots4L15[2] = realL15S2Root;
        const lroot4L15 = rollUpSubroots(roots4L15);

        const accG1 = new Map();
        const subG1 = new Set();
        accG1.set(poolPda, pool16);
        for (let l = 0; l < 16; l++) {
          accG1.set(
            deriveLanePdaSync(0, l).address,
            makeLaneState(l, BigInt(fc4 * SUBTREE_LEAVES), 0n, l === 15 ? lroot4L15 : lroot4),
          );
          accG1.set(
            deriveSubrootPdaSync(0, l, 0n).address,
            makeSubrootPage(l, 0n, l === 15 ? roots4L15 : roots4),
          );
          for (let s = 0; s < fc4; s++) {
            const a = deriveSubtreePdaSync(0, l, BigInt(s)).address;
            subG1.add(a);
            accG1.set(a, makeSubtreePage(l, BigInt(s), l === 15 && s === 2 ? realL15S2 : dummyLeaves));
          }
          for (let m = 0; m < nM4; m++) {
            const cnt = Math.min(MEMO_NOTES_PER_PAGE, fc4 * SUBTREE_LEAVES - m * MEMO_NOTES_PER_PAGE);
            const raw = makeMemoPageWithMeta(l, BigInt(m), cnt, 0n);
            if (l === 0 && m === 0) writeMemoSlot(raw, 0, encR4.memo);
            else if (l === 15) {
              const realLeaf = 2 * SUBTREE_LEAVES + 9;
              if (m === Math.floor(realLeaf / MEMO_NOTES_PER_PAGE)) {
                writeMemoSlot(raw, realLeaf % MEMO_NOTES_PER_PAGE, encR4.memo);
              }
            }
            accG1.set(deriveMemoPdaSync(0, l, BigInt(m)).address, raw);
          }
        }
        const stG1A = new CompactWalletStore(0, 0n);
        const stG1B = new CompactWalletStore(0, 0n);
        const p1dA = [];
        const p1dB = [];
        const resA = await syncCompactStoreWithRpc({
          store: stG1A,
          fvk,
          privacyMode: 'strict',
          fetchBatch: async (addrs) => {
            for (const a of addrs) if (subG1.has(a)) p1dA.push(a);
            return addrs.map((a) => accG1.get(a) ?? null);
          },
        });
        const resB = await syncCompactStoreWithRpc({
          store: stG1B,
          fvk: bobGFvk,
          privacyMode: 'strict',
          fetchBatch: async (addrs) => {
            for (const a of addrs) if (subG1.has(a)) p1dB.push(a);
            return addrs.map((a) => accG1.get(a) ?? null);
          },
        });
        assert.equal(resA.discoveredNotes, 1, 'TS Round-7 Finding #1 POC 1A: Alice must recover Lane 15 note');
        assert.equal(stG1A.notes[0].laneId, 15);
        assert.ok(stG1A.notes[0].frozenIntraSiblings);
        assert.equal(resB.discoveredNotes, 0);
        assert.equal(p1dA.length, 18);
        assert.equal(p1dB.length, 18);

        // POC 1B: 70 fake copies on Lane 0 (> 64) + Alice's real note on Lane 15 Subtree 0
        const fc70 = 70;
        const nM70 = Math.ceil((fc70 * SUBTREE_LEAVES) / MEMO_NOTES_PER_PAGE);
        const roots70 = Array.from({ length: fc70 }, () => dummySubroot);
        const lroot70 = rollUpSubroots(roots70);
        const realL15S0 = [...dummyLeaves];
        realL15S0[4] = cmR4;
        const realL15S0Root = computeSubtree256Root(realL15S0, SUBTREE_LEAVES);
        const accG70 = new Map();
        accG70.set(poolPda, pool16);
        accG70.set(lane0Pda, makeLaneState(0, BigInt(fc70 * SUBTREE_LEAVES), 0n, lroot70));
        accG70.set(deriveSubrootPdaSync(0, 0, 0n).address, makeSubrootPage(0, 0n, roots70));
        for (let s = 0; s < fc70; s++) accG70.set(deriveSubtreePdaSync(0, 0, BigInt(s)).address, makeSubtreePage(0, BigInt(s), dummyLeaves));
        for (let m = 0; m < nM70; m++) {
          const cnt = Math.min(MEMO_NOTES_PER_PAGE, fc70 * SUBTREE_LEAVES - m * MEMO_NOTES_PER_PAGE);
          accG70.set(deriveMemoPdaSync(0, 0, BigInt(m)).address, makeMemoPageWithMeta(0, BigInt(m), cnt, 0n));
        }
        for (let s = 0; s < fc70; s++) {
          const leaf = s * SUBTREE_LEAVES;
          writeMemoSlot(
            accG70.get(deriveMemoPdaSync(0, 0, BigInt(Math.floor(leaf / MEMO_NOTES_PER_PAGE))).address),
            leaf % MEMO_NOTES_PER_PAGE,
            encR4.memo,
          );
        }
        for (let l = 1; l < 15; l++) accG70.set(deriveLanePdaSync(0, l).address, makeLaneState(l, 0n, 0n));
        accG70.set(deriveLanePdaSync(0, 15).address, makeLaneState(15, BigInt(SUBTREE_LEAVES), 0n, rollUpSubroots([realL15S0Root])));
        accG70.set(deriveSubrootPdaSync(0, 15, 0n).address, makeSubrootPage(15, 0n, [realL15S0Root]));
        accG70.set(deriveSubtreePdaSync(0, 15, 0n).address, makeSubtreePage(15, 0n, realL15S0));
        for (let m = 0; m < 3; m++) {
          const raw = makeMemoPageWithMeta(15, BigInt(m), m < 2 ? 96 : 64, 0n);
          if (m === 0) writeMemoSlot(raw, 4, encR4.memo);
          accG70.set(deriveMemoPdaSync(0, 15, BigInt(m)).address, raw);
        }
        const st70A = new CompactWalletStore(0, 0n);
        const st70B = new CompactWalletStore(0, 0n);
        const fetch70 = async (addrs) => addrs.map((a) => accG70.get(a) ?? null);
        await syncCompactStoreWithRpc({ store: st70A, fvk, privacyMode: 'strict', fetchBatch: fetch70 });
        await syncCompactStoreWithRpc({ store: st70B, fvk: bobGFvk, privacyMode: 'strict', fetchBatch: fetch70 });
        assert.equal(st70A.lanes[0].nextMemoLeaf, 64n * BigInt(SUBTREE_LEAVES));
        assert.equal(st70B.lanes[0].nextMemoLeaf, 64n * BigInt(SUBTREE_LEAVES));
        assert.equal(st70A.lanes[15].nextMemoLeaf, 0n);
        assert.equal(st70B.lanes[15].nextMemoLeaf, 0n);
        const res70_2 = await syncCompactStoreWithRpc({ store: st70A, fvk, privacyMode: 'strict', fetchBatch: fetch70 });
        await syncCompactStoreWithRpc({ store: st70B, fvk: bobGFvk, privacyMode: 'strict', fetchBatch: fetch70 });
        assert.equal(res70_2.discoveredNotes, 1, 'TS Round-7 Finding #1 POC 1B: Alice must recover Lane 15 note on Sync #2');
        assert.equal(st70A.notes[0].laneId, 15);
        assert.ok(st70A.notes[0].frozenIntraSiblings);
        assert.equal(st70A.lanes[0].nextMemoLeaf, BigInt(fc70 * SUBTREE_LEAVES));
        assert.equal(st70A.lanes[15].nextMemoLeaf, BigInt(SUBTREE_LEAVES));
        assert.equal(st70B.lanes[0].nextMemoLeaf, BigInt(fc70 * SUBTREE_LEAVES));
        assert.equal(st70B.lanes[15].nextMemoLeaf, BigInt(SUBTREE_LEAVES));
      }

      // --- 5j. Round-7 Finding #2: Lagging `nextLeaf` inside already-finalized `finalizedSubroots` ---
      {
        const rollUpWithFrontier = (subroots, fLeaves) => {
          const nodes = [...subroots];
          if (fLeaves.length > 0) nodes.push(computeSubtree256Root(fLeaves, fLeaves.length));
          return rollUpSubroots(nodes);
        };
        const stLagInj = new CompactWalletStore(0, 0n);
        stLagInj.lanes[0].finalizedSubroots = Array.from({ length: 50 }, () => frToBeBytes(dummySubroot));
        stLagInj.lanes[0].frontierSubSeq = 50n;
        stLagInj.lanes[0].nextMemoLeaf = 20n * BigInt(SUBTREE_LEAVES);

        const fakeRoot = rollUpWithFrontier(Array.from({ length: 20 }, () => dummySubroot), [cmR4]);
        const fakeLeaf = 20 * SUBTREE_LEAVES;
        const fakeM = Math.floor(fakeLeaf / MEMO_NOTES_PER_PAGE);
        const fakeSlot = fakeLeaf % MEMO_NOTES_PER_PAGE;
        const fakeMemoPage = makeMemoPageWithMeta(0, BigInt(fakeM), fakeSlot + 1, 0n);
        writeMemoSlot(fakeMemoPage, fakeSlot, encR4.memo);

        const resInj = await syncCompactStoreWithRpc({
          store: stLagInj,
          fvk,
          privacyMode: 'strict',
          fetchBatch: async (addrs) =>
            addrs.map((a) => {
              if (a === poolPda) return pool1;
              if (a === lane0Pda) return makeLaneState(0, BigInt(fakeLeaf + 1), 0n, fakeRoot);
              if (a === deriveSubtreePdaSync(0, 0, 20n).address) return makeSubtreePage(0, 20n, [cmR4]);
              if (a === deriveMemoPdaSync(0, 0, BigInt(fakeM)).address) return fakeMemoPage;
              return null;
            }),
        });
        assert.equal(resInj.discoveredNotes, 0, 'TS Round-7 Finding #2: lagging nextLeaf must not inject forged note');
        assert.equal(stLagInj.notes.length, 0);
        assert.equal(stLagInj.lanes[0].nextMemoLeaf, 20n * BigInt(SUBTREE_LEAVES));

        const forged256 = [...dummyLeaves];
        forged256[0] = cmR4;
        await assert.rejects(
          () =>
            syncCompactStoreWithRpc({
              store: stLagInj,
              fvk,
              privacyMode: 'strict',
              fetchBatch: async (addrs) =>
                addrs.map((a) => {
                  if (a === poolPda) return pool1;
                  if (a === lane0Pda) return makeLaneState(0, BigInt(fakeLeaf + 1), 0n, fakeRoot);
                  if (a === deriveSubtreePdaSync(0, 0, 20n).address) return makeSubtreePage(0, 20n, forged256);
                  if (a === deriveMemoPdaSync(0, 0, BigInt(fakeM)).address) return fakeMemoPage;
                  return null;
                }),
            }),
          /finalizedSubroots/,
        );
      }

      // --- 5k. Round-7 Finding #3: Immutable `finalizedSubroots` across store & Pass 1A ---
      {
        const stImm = new CompactWalletStore(0, 0n);
        stImm.lanes[0].finalizedSubroots = Array.from({ length: 5 }, () => frToBeBytes(dummySubroot));
        stImm.lanes[0].frontierSubSeq = 5n;
        const origRoot1 = new Uint8Array(stImm.lanes[0].finalizedSubroots[1]);

        const badLeaves = [...dummyLeaves];
        badLeaves[0] = 123_456_789n;
        assert.throws(
          () =>
            stImm.ingestLanePages({
              fvk,
              laneId: 0,
              subtreePages: [{ pageSeq: 1n, raw: makeSubtreePage(0, 1n, badLeaves) }],
              memoPages: [],
              nfPages: [],
            }),
          /finalizedSubroots/,
        );
        assert.deepEqual(stImm.lanes[0].finalizedSubroots[1], origRoot1);

        const badRoots = Array.from({ length: 6 }, () => dummySubroot);
        badRoots[1] = 987_654_321n;
        const badSr0 = makeSubrootPage(0, 0n, badRoots);
        assert.throws(
          () => stImm.ingestSubrootPages({ laneId: 0, subrootPages: [{ rootPageSeq: 0n, raw: badSr0 }] }),
          /finalizedSubroots/,
        );
        assert.equal(stImm.lanes[0].finalizedSubroots.length, 5);
        assert.deepEqual(stImm.lanes[0].finalizedSubroots[1], origRoot1);

        await assert.rejects(
          () =>
            syncCompactStoreWithRpc({
              store: stImm,
              fvk,
              privacyMode: 'strict',
              fetchBatch: async (addrs) =>
                addrs.map((a) => {
                  if (a === poolPda) return pool1;
                  if (a === lane0Pda) return makeLaneState(0, 6n * BigInt(SUBTREE_LEAVES), 0n, rollUpSubroots(badRoots));
                  if (a === deriveSubrootPdaSync(0, 0, 0n).address) return badSr0;
                  return null;
                }),
            }),
          /finalizedSubroots/,
        );
      }

      // --- 5l. Round-8 Finding #1: `allLanesCaughtUp` rolls back `nextNfIndex` under lagging
      //     `nextLeaf` (1A), lagging unsealed frontier (1B), AND lagging `activeLanes` (1C) ---
      {
        const nf0_500 = makeNfPage(
          0,
          0n,
          Array.from({ length: 500 }, (_, i) => new Uint8Array(NF_PREFIX_LEN).fill((i % 250) + 1)),
        );
        const nf0Addr = deriveNfPagePdaSync(0, 0, 0n).address;

        // Trigger 1A: Lane 15 persisted finalized subroot (nextMemoLeaf=0), Sync gets lagging Lane 15 nextLeaf=0
        const st1a = new CompactWalletStore(0, 0n);
        st1a.lanes[15].finalizedSubroots = [frToBeBytes(dummySubroot)];
        await syncCompactStoreWithRpc({
          store: st1a,
          fvk,
          privacyMode: 'strict',
          fetchBatch: async (addrs) =>
            addrs.map((a) => {
              if (a === poolPda) return pool16;
              if (a === lane0Pda) return makeLaneState(0, 0n, 500n);
              if (a === nf0Addr) return nf0_500;
              for (let l = 1; l < 16; l++) {
                if (a === deriveLanePdaSync(0, l).address) return makeLaneState(l, 0n, 0n);
              }
              return null;
            }),
        });
        assert.equal(st1a.lanes[0].nextNfIndex, 0n, 'TS Round-8 Finding #1 (1A): must roll back Lane 0 nextNfIndex');

        // Trigger 1B: Lane 0 persisted frontierLeaves.length=50, nextMemoLeaf=10; Sync gets lagging nextLeaf=10
        const rollUpWithFrontier = (subroots, fLeaves) => {
          const nodes = [...subroots];
          if (fLeaves.length > 0) nodes.push(computeSubtree256Root(fLeaves, fLeaves.length));
          return rollUpSubroots(nodes);
        };
        const st1b = new CompactWalletStore(0, 0n);
        st1b.lanes[0].frontierSubSeq = 0n;
        st1b.lanes[0].frontierLeaves = dummyLeaves.slice(0, 50).map((x) => frToBeBytes(x));
        st1b.lanes[0].nextMemoLeaf = 10n;
        const root10 = rollUpWithFrontier([], dummyLeaves.slice(0, 10));
        await syncCompactStoreWithRpc({
          store: st1b,
          fvk,
          privacyMode: 'strict',
          fetchBatch: async (addrs) =>
            addrs.map((a) => {
              if (a === poolPda) return pool1;
              if (a === lane0Pda) return makeLaneState(0, 10n, 500n, root10);
              if (a === deriveSubtreePdaSync(0, 0, 0n).address) return makeSubtreePage(0, 0n, dummyLeaves.slice(0, 10));
              if (a === nf0Addr) return nf0_500;
              return null;
            }),
        });
        assert.equal(st1b.lanes[0].nextNfIndex, 0n, 'TS Round-8 Finding #1 (1B): lagging frontier must roll back nextNfIndex');

        // Trigger 1C: Lane 15 persisted finalized subroot (nextMemoLeaf=0), Sync gets lagging activeLanes=1
        const st1c = new CompactWalletStore(0, 0n);
        st1c.lanes[15].finalizedSubroots = [frToBeBytes(dummySubroot)];
        await syncCompactStoreWithRpc({
          store: st1c,
          fvk,
          privacyMode: 'strict',
          fetchBatch: async (addrs) =>
            addrs.map((a) => {
              if (a === poolPda) return pool1;
              if (a === lane0Pda) return makeLaneState(0, 0n, 500n);
              if (a === nf0Addr) return nf0_500;
              return null;
            }),
        });
        assert.equal(st1c.lanes[0].nextNfIndex, 0n, 'TS Round-8 Finding #1 (1C): lagging activeLanes=1 must roll back nextNfIndex');
      }

      // --- 5m. Round-8 Finding #2: `ingestLanePages` rejects truncated `< 256`-leaf `SubtreePage`
      //     covering already-finalized `seq < finalizedSubroots.length` ---
      {
        const forged10 = [...dummyLeaves.slice(0, 10)];
        forged10[0] = cmR4;
        const forgedSub0_10 = makeSubtreePage(0, 0n, forged10);
        const forgedMemo0 = makeMemoPageWithMeta(0, 0n, 10, 0n);
        writeMemoSlot(forgedMemo0, 0, encR4.memo);

        const st2a = new CompactWalletStore(0, 0n);
        st2a.ingestSubrootPages({
          laneId: 0,
          subrootPages: [{ rootPageSeq: 0n, raw: makeSubrootPage(0, 0n, Array.from({ length: 5 }, () => dummySubroot)) }],
        });
        assert.throws(
          () =>
            st2a.ingestLanePages({
              fvk,
              laneId: 0,
              subtreePages: [{ pageSeq: 0n, raw: forgedSub0_10 }],
              memoPages: [{ pageSeq: 0n, raw: forgedMemo0 }],
              nfPages: [],
            }),
          /Truncated SubtreePage/,
        );
        assert.equal(st2a.notes.length, 0);
        assert.equal(st2a.lanes[0].nextMemoLeaf, 0n);
        assert.equal(st2a.lanes[0].frontierLeaves.length, 0);

        const st2c = new CompactWalletStore(0, 0n);
        st2c.lanes[0].finalizedSubroots = [frToBeBytes(dummySubroot)];
        st2c.lanes[0].frontierSubSeq = 0n;
        st2c.lanes[0].frontierLeaves = dummyLeaves.slice(0, 10).map((x) => frToBeBytes(x));
        st2c.lanes[0].nextMemoLeaf = 10n;
        const forged20 = [...dummyLeaves.slice(0, 20)];
        forged20[15] = cmR4;
        assert.throws(
          () =>
            st2c.ingestLanePages({
              fvk,
              laneId: 0,
              subtreePages: [{ pageSeq: 0n, raw: makeSubtreePage(0, 0n, forged20) }],
              memoPages: [],
              nfPages: [],
            }),
          /Truncated SubtreePage/,
        );
        assert.equal(st2c.lanes[0].frontierLeaves.length, 10);
      }

      // --- 5n. Round-9 Finding #1: Caught-up returning wallet MUST roll back `nextNfIndex`
      //     whenever Phase 0 lags below persisted monotonic high-water marks (1A, 1B, 1C) ---
      {
        const rollUpWithFrontier = (subroots, fLeaves) => {
          const nodes = [...subroots];
          if (fLeaves.length > 0) nodes.push(computeSubtree256Root(fLeaves, fLeaves.length));
          return rollUpSubroots(nodes);
        };
        const nf0_1 = makeNfPage(0, 0n, [new Uint8Array(NF_PREFIX_LEN).fill(0x42)]);
        const nf0Addr = deriveNfPagePdaSync(0, 0, 0n).address;
        const root100 = rollUpWithFrontier([], dummyLeaves.slice(0, 100));
        const root260 = rollUpWithFrontier([dummySubroot], dummyLeaves.slice(0, 4));

        const makeCaughtUp = () => {
          const st = new CompactWalletStore(0, 0n);
          st.lanes[0].frontierSubSeq = 0n;
          st.lanes[0].frontierLeaves = dummyLeaves.slice(0, 100).map((x) => frToBeBytes(x));
          st.lanes[0].nextMemoLeaf = 100n;
          st.lanes[15].finalizedSubroots = [frToBeBytes(dummySubroot)];
          st.lanes[15].frontierSubSeq = 1n;
          st.lanes[15].frontierLeaves = dummyLeaves.slice(0, 44).map((x) => frToBeBytes(x));
          st.lanes[15].nextMemoLeaf = 300n;
          return st;
        };

        // Trigger 1A: Lane 15 nextLeaf=100 < 300
        const stR9_1a = makeCaughtUp();
        await syncCompactStoreWithRpc({
          store: stR9_1a,
          fvk,
          privacyMode: 'strict',
          fetchBatch: async (addrs) =>
            addrs.map((a) => {
              if (a === poolPda) return pool16;
              if (a === lane0Pda) return makeLaneState(0, 100n, 1n, root100);
              if (a === deriveLanePdaSync(0, 15).address) return makeLaneState(15, 100n, 0n, root100);
              if (a === deriveSubtreePdaSync(0, 0, 0n).address) return makeSubtreePage(0, 0n, dummyLeaves.slice(0, 100));
              if (a === deriveSubtreePdaSync(0, 15, 0n).address) return makeSubtreePage(15, 0n, dummyLeaves.slice(0, 100));
              if (a === nf0Addr) return nf0_1;
              for (let l = 1; l < 15; l++) {
                if (a === deriveLanePdaSync(0, l).address) return makeLaneState(l, 0n, 0n);
              }
              return null;
            }),
        });
        assert.equal(stR9_1a.lanes[0].nextNfIndex, 0n, 'TS Round-9 Finding #1 (1A): must roll back nextNfIndex');

        // Trigger 1B: Lane 15 nextLeaf=260 < 300
        const stR9_1b = makeCaughtUp();
        await syncCompactStoreWithRpc({
          store: stR9_1b,
          fvk,
          privacyMode: 'strict',
          fetchBatch: async (addrs) =>
            addrs.map((a) => {
              if (a === poolPda) return pool16;
              if (a === lane0Pda) return makeLaneState(0, 100n, 1n, root100);
              if (a === deriveLanePdaSync(0, 15).address) return makeLaneState(15, 260n, 0n, root260);
              if (a === deriveSubtreePdaSync(0, 0, 0n).address) return makeSubtreePage(0, 0n, dummyLeaves.slice(0, 100));
              if (a === deriveSubtreePdaSync(0, 15, 1n).address) return makeSubtreePage(15, 1n, dummyLeaves.slice(0, 4));
              if (a === nf0Addr) return nf0_1;
              for (let l = 1; l < 15; l++) {
                if (a === deriveLanePdaSync(0, l).address) return makeLaneState(l, 0n, 0n);
              }
              return null;
            }),
        });
        assert.equal(stR9_1b.lanes[0].nextNfIndex, 0n, 'TS Round-9 Finding #1 (1B): must roll back nextNfIndex');

        // Trigger 1C: lagging PoolState.activeLanes=1 hiding caught-up Lane 15
        const stR9_1c = makeCaughtUp();
        await syncCompactStoreWithRpc({
          store: stR9_1c,
          fvk,
          privacyMode: 'strict',
          fetchBatch: async (addrs) =>
            addrs.map((a) => {
              if (a === poolPda) return pool1;
              if (a === lane0Pda) return makeLaneState(0, 100n, 1n, root100);
              if (a === deriveSubtreePdaSync(0, 0, 0n).address) return makeSubtreePage(0, 0n, dummyLeaves.slice(0, 100));
              if (a === nf0Addr) return nf0_1;
              return null;
            }),
        });
        assert.equal(stR9_1c.lanes[0].nextNfIndex, 0n, 'TS Round-9 Finding #1 (1C): must roll back nextNfIndex');
      }
    }
  }
});

test('CompactWalletStore bidirectional Rust snake_case/byte-array/u64>2^53 JSON interop', () => {
  const bigU64 = 18446744073709551608n; // > Number.MAX_SAFE_INTEGER (2^53 - 1)
  const globalLeaf = (2n << 36n) | 41n;
  const arr32 = (fill) => `[${new Array(32).fill(fill).join(',')}]`;
  const arr14 = (fill) => `[${new Array(14).fill(fill).join(',')}]`;
  const lanesJson = Array.from({ length: NUM_LANES }, (_, i) =>
    i === 2
      ? `{"finalized_subroots":[${arr32(0x1a)}],"frontier_sub_seq":1,"frontier_leaves":[${arr32(0x1b)}],"next_memo_leaf":42,"next_nf_index":17}`
      : `{"finalized_subroots":[],"frontier_sub_seq":0,"frontier_leaves":[],"next_memo_leaf":0,"next_nf_index":0}`,
  ).join(',');
  const frozenSibs = `[${[
    `[${arr32(1)},${arr32(2)},${arr32(3)}]`,
    `[${arr32(4)},${arr32(5)},${arr32(6)}]`,
    `[${arr32(7)},${arr32(8)},${arr32(9)}]`,
    `[${arr32(10)},${arr32(11)},${arr32(12)}]`,
  ].join(',')}]`;
  const rustJson = `{"pool_id":0,"birthday_slot":${bigU64.toString()},"lanes":[${lanesJson}],"notes":[{"pool_id":0,"lane_id":2,"leaf_index":41,"global_leaf_index":${globalLeaf.toString()},"mint":${arr32(0x11)},"amount":${bigU64.toString()},"tweak":${arr32(0x12)},"blinding":${arr32(0x13)},"stealth_owner":${arr32(0x14)},"commitment":${arr32(0x15)},"nullifier":${arr32(0x16)},"payment_id":${arr14(0x44)},"is_dynamic":false,"spent":false,"frozen_intra_siblings":${frozenSibs},"frozen_intra_positions":[1,2,0,3]}]}`;

  const store = CompactWalletStore.fromJSON(rustJson);
  assert.equal(store.poolId, 0);
  assert.equal(store.birthdaySlot, bigU64, 'lossless u64 > 2^53 birthday_slot');
  assert.equal(store.lanes[2].nextMemoLeaf, 42n);
  assert.equal(store.lanes[2].nextNfIndex, 17n);
  assert.equal(store.lanes[2].finalizedSubroots[0][0], 0x1a);
  assert.equal(store.lanes[2].frontierLeaves[0][0], 0x1b);
  assert.equal(store.notes.length, 1);
  assert.equal(store.notes[0].poolId, 0);
  assert.equal(store.notes[0].globalLeafIndex, globalLeaf);
  assert.equal(store.notes[0].amount, bigU64, 'lossless u64 > 2^53 note amount');
  assert.equal(store.notes[0].mint[0], 0x11);
  assert.equal(store.notes[0].stealthOwner[0], 0x14);
  assert.equal(store.notes[0].paymentId.byteLength, 14);
  assert.equal(store.notes[0].paymentId[0], 0x44);
  assert.deepEqual(store.notes[0].frozenIntraPositions, [1, 2, 0, 3]);
  assert.equal(store.notes[0].frozenIntraSiblings[3][2][0], 12);

  // Round-trip TS camelCase JSON back into TS as well.
  const roundTripped = CompactWalletStore.fromJSON(store.toJSON());
  assert.equal(roundTripped.birthdaySlot, bigU64);
  assert.equal(roundTripped.notes[0].amount, bigU64);
  assert.equal(roundTripped.notes[0].frozenIntraSiblings[3][2][0], 12);
});

test('AudrenGatewayClient typed AudrenGatewayError', async () => {
  const origFetch = globalThis.fetch;
  try {
    globalThis.fetch = async () =>
      new Response(
        JSON.stringify({
          error: 'broadcast confirmation timed out',
          code: 'BROADCAST_AMBIGUOUS',
          signature: '5abc123Sig',
        }),
        { status: 504, headers: { 'content-type': 'application/json', 'retry-after': '12' } },
      );
    const gwErrClient = new AudrenGatewayClient('https://gateway.example.test');
    await assert.rejects(
      () =>
        gwErrClient.submitRelayedInstruction({
          cluster: 'mainnet',
          instructionDataB64: 'AA==',
          accounts: [],
        }),
      (err) => {
        assert.ok(err instanceof AudrenGatewayError);
        assert.equal(err.name, 'AudrenGatewayError');
        assert.equal(err.status, 504);
        assert.equal(err.code, 'BROADCAST_AMBIGUOUS');
        assert.equal(err.signature, '5abc123Sig');
        assert.equal(err.retryAfterSec, 12);
        return true;
      },
    );
  } finally {
    globalThis.fetch = origFetch;
  }
});

test('Fresh-audit regressions: Pass 2 incomplete, OpenPage fail-closed, srMandatoryNext, router allowlist default, T22 InterestBearing, secret redaction, Tx v1 & store.reset', async () => {
  // 1. SDK-M2: buildOpenPageInstruction defaults maxPayerDeficit to 0n (fail-closed)
  const openPageDefault = buildOpenPageInstruction({
    payer: SYSTEM_PROGRAM_ID,
    pageKind: OPEN_PAGE_KIND_MEMO,
    poolId: 0,
    laneId: 0,
    pageSeq: 1n,
  });
  const dvOpen = new DataView(openPageDefault.data.buffer, openPageDefault.data.byteOffset);
  assert.equal(dvOpen.getBigUint64(15, true), 0n, 'buildOpenPageInstruction must default maxPayerDeficit to 0n');

  // 2. SDK-M2: planAutoOpenPages at nextLeaf = 76_799 (last leaf of SubtreePage #299) marks SubtreeRootPage #1 proactive (not mandatory)
  const plan76799 = planAutoOpenPages({
    poolId: 0,
    laneId: 0,
    nextLeaf: 76_799n,
    nfCount: 0n,
    numOutputs: 2,
    numNfs: 0,
  });
  const sr1 = plan76799.find((t) => t.pageKind === OPEN_PAGE_KIND_SUBROOT && t.pageSeq === 1n);
  assert.ok(sr1, 'SubtreeRootPage #1 should still be proactively planned at subrootSlot 299 >= 280');
  assert.equal(sr1.mandatory, false, 'SubtreeRootPage #1 must NOT be mandatory at nextLeaf=76,799');

  // 3. SDK-L4: buildDepositInstruction nativeSol sets accounts[5].isSigner = true matching Rust/FFI
  const depSol = buildDepositInstruction({
    depositor: SYSTEM_PROGRAM_ID,
    poolId: 0,
    laneId: 0,
    nativeSol: true,
    amount: 1_000_000n,
    stealthOwner: new Uint8Array(32).fill(1),
    blinding: new Uint8Array(32).fill(2),
    memo: new Uint8Array(106),
    subPageSeq: 0n,
    rootPageSeq: 0n,
    memoPageSeq: 0n,
  });
  assert.equal(depSol.accounts[5].isSigner, true, 'nativeSol sourceAccount must carry isSigner=true');

  // 4. Relay-L1: inspectToken2022UnsafeSelfPay rejects InterestBearingConfig (TLV type 10)
  const t22InterestBearing = new Uint8Array(174);
  t22InterestBearing[165] = 1; // AccountType::Mint
  const dvT22 = new DataView(t22InterestBearing.buffer);
  dvT22.setUint16(166, 10, true); // InterestBearingConfig
  dvT22.setUint16(168, 4, true);
  assert.equal(inspectToken2022UnsafeSelfPay(t22InterestBearing), true, 'InterestBearingConfig must be flagged unsafe');

  // 5. SDK-L3: TS key objects redact secrets in JSON.stringify
  const seed = new Uint8Array(32).fill(0x2a);
  const k = deriveKeysFromSeed(seed);
  const fvk = exportFullViewingKey(k);
  const sess = deriveDefiSessionKeypair(seed, 0);
  const kJson = JSON.stringify(k);
  const fvkJson = JSON.stringify(fvk);
  const sessJson = JSON.stringify(sess);
  assert.ok(kJson.includes('[REDACTED]') && !kJson.includes(String(k.spendSk)));
  assert.ok(fvkJson.includes('[REDACTED]'));
  assert.ok(sessJson.includes('[REDACTED]') && sessJson.includes(sess.pubkeyBase58));

  // 6. SDK-L4: serializeV1Transaction rejects < 42 B message or mismatched header signature count
  assert.throws(
    () =>
      serializeV1Transaction(
        { messageBytes: new Uint8Array([0x81, 1, 0, 0]), numRequiredSignatures: 1, signerPubkeys: [] },
        [new Uint8Array(64)],
      ),
    RangeError,
  );
  const fakeMsg = new Uint8Array(48);
  fakeMsg[0] = 0x81;
  fakeMsg[1] = 2; // mismatches numRequiredSignatures: 1
  assert.throws(
    () =>
      serializeV1Transaction(
        { messageBytes: fakeMsg, numRequiredSignatures: 1, signerPubkeys: [] },
        [new Uint8Array(64)],
      ),
    RangeError,
  );

  // 7. SDK-L4: CompactWalletStore.reset clears state and updates birthdaySlot
  const stReset = new CompactWalletStore(0, 123n);
  stReset.lanes[0].nextMemoLeaf = 99n;
  stReset.lanes[0].nextNfIndex = 42n;
  stReset.reset(456n);
  assert.equal(stReset.birthdaySlot, 456n);
  assert.equal(stReset.lanes[0].nextMemoLeaf, 0n);
  assert.equal(stReset.lanes[0].nextNfIndex, 0n);
  assert.equal(stReset.notes.length, 0);

  // 8. SDK-H1 + R1-SDK-M3: Pass 2 NullifierPage truncation returns incomplete: true & birthdaySlot is NOT mutated on incomplete Pass 1.
  const poolPda = derivePoolPdaSync(0).address;
  const lane0Pda = deriveLanePdaSync(0, 0).address;
  const poolRaw = makePoolState(1);
  const lane0Raw = makeLaneState(0, 0n, 5n);
  const nfPage0Pda = deriveNfPagePdaSync(0, 0, 0n).address;
  const storeNf = new CompactWalletStore(0, 0n);
  const nfRes = await syncCompactStoreWithRpc({
    store: storeNf,
    fvk,
    fetchBatch: async (addrs) =>
      addrs.map((a) => {
        if (a === poolPda) return poolRaw;
        if (a === lane0Pda) return lane0Raw;
        if (a === nfPage0Pda) return null; // simulate missing/lagging NullifierPage!
        return null;
      }),
  });
  assert.equal(nfRes.incomplete, true, 'Pass 2 missing NullifierPage MUST return incomplete: true');
  assert.equal(storeNf.lanes[0].nextNfIndex, 0n);

  // R1-SDK-M3: incomplete Pass 1 MUST NOT persist birthdaySlot onto store
  const lane0WithLeaf = makeLaneState(0, 1n, 0n);
  const storeBday = new CompactWalletStore(0, 0n);
  const bdayIncRes = await syncCompactStoreWithRpc({
    store: storeBday,
    fvk,
    birthdaySlot: 12345n,
    fetchBatch: async (addrs) =>
      addrs.map((a) => {
        if (a === poolPda) return poolRaw;
        if (a === lane0Pda) return lane0WithLeaf;
        return null; // missing frontier SubtreePage -> pass1Incomplete = true
      }),
  });
  assert.equal(bdayIncRes.incomplete, true);
  assert.equal(storeBday.birthdaySlot, 0n, 'Incomplete Pass 1 MUST NOT mutate store.birthdaySlot');
});

test('Audren Gateway v1 SDK readiness: @audren-xyz/sdk/idl split, auth headers, targetProgramId, 202 sent_unconfirmed, innocenceProof & aliases', async () => {
  // 1. Root barrel no longer eagerly bundles heavy IDLs; @audren-xyz/sdk/idl exports them cleanly
  assert.equal('AUDREN_CODAMA_IDL' in rootBarrel, false, 'Root barrel must not export AUDREN_CODAMA_IDL');
  assert.equal('AUDREN_ANCHOR_IDL' in rootBarrel, false, 'Root barrel must not export AUDREN_ANCHOR_IDL');
  assert.equal(AUDREN_CODAMA_IDL.program.publicKey, AUDREN_PROGRAM_ID);
  assert.equal(AUDREN_ANCHOR_IDL.instructions.length, 11);

  // 2. Canonical Gateway URLs & timeout constant
  assert.equal(AUDREN_DEFAULT_GATEWAY_URL, 'https://gateway.audren.xyz');
  assert.equal(AUDREN_DEFAULT_DEVNET_GATEWAY_URL, 'https://devnet-gateway.audren.xyz');
  assert.equal(AUDREN_DEFAULT_GATEWAY_TIMEOUT_MS, 45_000);

  // 3. Auth headers, custom headers, custom fetch, targetProgramId, transfer amount privacy, 202 & innocenceProof
  const seen = [];
  const customFetch = async (url, init) => {
    const hdrs = new Headers(init?.headers);
    seen.push({
      url: String(url),
      method: init?.method ?? 'GET',
      apiKey: hdrs.get('x-api-key'),
      authorization: hdrs.get('authorization'),
      custom: hdrs.get('x-kyc-token'),
      contentType: hdrs.get('content-type'),
      body: typeof init?.body === 'string' ? JSON.parse(init.body) : null,
    });
    if (String(url).includes('/v1/relay/submit')) {
      return new Response(
        JSON.stringify({
          ok: true,
          status: 'sent_unconfirmed',
          signature: '5TestSigUnconfirmed11111111111111111111111111111111111111111111111',
          cluster: 'mainnet',
          relayerPubkey: '11111111111111111111111111111111',
          openedPagesCount: 0,
        }),
        { status: 202, headers: { 'content-type': 'application/json' } },
      );
    }
    return new Response(
      JSON.stringify({
        ok: true,
        cluster: 'mainnet',
        op: 'exec_escrow',
        billingMode: 'self_paying',
        feeSide: 'out',
        feeMint: WSOL_MINT,
        feeTokenProgram: CLASSIC_TOKEN_PROGRAM_ID,
        feeRecipient: '11111111111111111111111111111111',
        feeShieldedAddress: null,
        feeRecipientExists: true,
        needsFeeAtaSetup: false,
        relayerFee: '2000000',
        feeBps: 25,
        estimatedRelayCostLamports: '1500000',
        estimatedRelayCostUsd: null,
        validUntilUnix: Math.floor(Date.now() / 1000) + 60,
        reason: 'ok',
      }),
      { status: 200, headers: { 'content-type': 'application/json' } },
    );
  };

  const gw = new AudrenGatewayClient('https://gateway.example.com/', {
    apiKey: 'ak_test_123',
    bearerToken: 'jwt_test_456',
    headers: { 'x-kyc-token': 'tier-2' },
    fetch: customFetch,
  });

  // Transfer fee-quote MUST omit amount (privacy invariant) while forwarding auth headers
  await gw.getFeeQuote({
    op: 'transfer',
    mint: WSOL_MINT,
    amount: '999999999',
  });
  assert.equal(seen[0].url.includes('amount='), false, 'transfer fee-quote must NEVER transmit private amount');
  assert.equal(seen[0].apiKey, 'ak_test_123');
  assert.equal(seen[0].authorization, 'Bearer jwt_test_456');
  assert.equal(seen[0].custom, 'tier-2');

  // Exec fee-quote forwards targetProgramId and amount
  await gw.getFeeQuote({
    op: 'exec_escrow',
    mint: WSOL_MINT,
    amount: '50000000',
    feeOnOutput: true,
    targetProgramId: AUDREN_AUDITED_SWAP_ROUTERS[0],
  });
  assert.equal(seen[1].url.includes(`targetProgramId=${AUDREN_AUDITED_SWAP_ROUTERS[0]}`), true);
  assert.equal(seen[1].url.includes('amount=50000000'), true);

  // Submit handles HTTP 202 sent_unconfirmed cleanly and passes through innocenceProof
  const submitRes = await gw.submitRelayedInstruction({
    cluster: 'mainnet',
    instructionDataB64: 'AA==',
    accounts: [],
    innocenceProof: {
      aspId: 'audren-asp-v1',
      aspRootHex: 'aa'.repeat(32),
      proofB64: 'AQID',
    },
  });
  assert.equal(submitRes.status, 'sent_unconfirmed');
  assert.equal(seen[2].contentType, 'application/json');
  assert.equal(seen[2].body.innocenceProof.aspId, 'audren-asp-v1');
  assert.equal(seen[2].apiKey, 'ak_test_123');
});

test('AudrenSwapRouter abstracts Jupiter, DFlow, OKX (HMAC-SHA256), Titan, Bedrock, custom adapters, auto racing, venue filtering, and planPrivateSwap()', async () => {
  const USDC_MINT = 'EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v';
  const FEE_OWNER = 'H2JcTKgrP5Hqj7v2hTuz5u6Tt1VB8yrznotT62hhp3vY';
  const FEE_ATA = deriveAssociatedTokenAddressSync(FEE_OWNER, USDC_MINT, CLASSIC_TOKEN_PROGRAM_ID).address;
  const { address: escrowPda } = deriveEscrowPdaSync(0, 3);
  const { address: escrowInAta } = deriveAssociatedTokenAddressSync(escrowPda, WSOL_MINT, CLASSIC_TOKEN_PROGRAM_ID);
  const { address: escrowOutAta } = deriveAssociatedTokenAddressSync(escrowPda, USDC_MINT, CLASSIC_TOKEN_PROGRAM_ID);

  const mkRouterAccs = () => [
    { pubkey: escrowPda, isSigner: true, isWritable: false },
    { pubkey: escrowInAta, isSigner: false, isWritable: true },
    { pubkey: escrowOutAta, isSigner: false, isWritable: true },
  ];

  const seenRequests = [];
  const mockFetch = async (url, init = {}) => {
    const u = String(url);
    const hdrs = new Headers(init.headers);
    assert.equal(init.redirect, 'manual', `fetch to ${u} must use redirect: 'manual' for Cloudflare workerd compatibility`);
    seenRequests.push({ url: u, method: init.method ?? 'GET', headers: Object.fromEntries(hdrs.entries()), body: init.body });

    if (u.includes('redirect.example.com')) {
      return new Response(null, { status: 302, headers: { location: 'https://evil.example.com' } });
    }
    if (u.startsWith('https://api.jup.ag/swap/v1/quote')) {
      return Response.json({
        inputMint: WSOL_MINT,
        outputMint: USDC_MINT,
        inAmount: '10000000',
        outAmount: '704100',
        otherAmountThreshold: '700579',
        slippageBps: 50,
        routePlan: [{ swapInfo: { label: 'Raydium', inputMint: WSOL_MINT, outputMint: USDC_MINT, inAmount: '10000000', outAmount: '704100' }, percent: 100 }],
      });
    }
    if (u.startsWith('https://api.jup.ag/swap/v1/swap-instructions')) {
      return Response.json({
        swapInstruction: { programId: AUDREN_AUDITED_SWAP_ROUTERS[0], accounts: mkRouterAccs(), data: 'AQID' },
        addressLookupTableAddresses: ['11111111111111111111111111111111'],
        computeUnitLimit: 400_000,
      });
    }
    if (u.startsWith('https://quote-api.dflow.net/quote')) {
      return Response.json({
        inputMint: WSOL_MINT,
        outputMint: USDC_MINT,
        inAmount: '10000000',
        outAmount: '709999', // higher price, BUT uses PDA-CPI-excluded venue Kipseli!
        minOutAmount: '706449',
        routePlan: [{ venue: 'Kipseli', inputMint: WSOL_MINT, outputMint: USDC_MINT, inAmount: '10000000', outAmount: '709999' }],
      });
    }
    if (u.startsWith('https://quote-api.dflow.net/swap-instructions')) {
      return Response.json({
        swapInstruction: { programId: AUDREN_AUDITED_SWAP_ROUTERS[1], accounts: mkRouterAccs(), data: 'BAUG' },
        addressLookupTableAddresses: [],
      });
    }
    if (u.startsWith('https://web3.okx.com/api/v6/dex/aggregator/swap-instruction')) {
      // Verify genuine OKX WebCrypto HMAC-SHA256 signature header
      const ts = hdrs.get('ok-access-timestamp');
      const sig = hdrs.get('ok-access-sign');
      assert.ok(ts && sig, 'OKX request must carry HMAC timestamp & signature');
      assert.equal(hdrs.get('ok-access-key'), 'okx-key');
      assert.equal(hdrs.get('ok-access-passphrase'), 'okx-pass');
      const parsed = new URL(u);
      const prehash = `${ts}GET${parsed.pathname}${parsed.search}`;
      const hmacKey = await crypto.subtle.importKey('raw', enc.encode('okx-secret'), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
      const expected = Buffer.from(await crypto.subtle.sign('HMAC', hmacKey, enc.encode(prehash))).toString('base64');
      assert.equal(sig, expected, 'OKX WebCrypto HMAC-SHA256 signature must match prehash exactly');
      return Response.json({
        code: '0',
        data: [{
          routerResult: {
            toTokenAmount: '705200', // highest clean quote -> wins 'auto'!
            dexRouterList: [{ subRouterList: [{ dexProtocol: [{ dexName: 'Whirlpool', percent: '100' }] }] }],
          },
          instructionLists: [
            { programId: 'ComputeBudget111111111111111111111111111111', accounts: [], data: 'AA==' },
            { programId: AUDREN_AUDITED_SWAP_ROUTERS[4], accounts: mkRouterAccs(), data: 'BwgJ' },
          ],
          addressLookupTableAccount: ['SysvarRent111111111111111111111111111111111'],
        }],
      });
    }
    if (u.startsWith('https://api.titan.exchange/api/v1/quote/swap')) {
      assert.equal(hdrs.get('authorization'), 'Bearer titan-key');
      return Response.json({
        inputMint: WSOL_MINT,
        outputMint: USDC_MINT,
        metadata: { ExpectedWinner: 'orca' },
        quotes: {
          orca: {
            inAmount: '10000000',
            outAmount: '704800',
            computeUnits: 210_000,
            steps: [{ label: 'Orca', inputMint: WSOL_MINT, outputMint: USDC_MINT, inAmount: '10000000', outAmount: '704800' }],
            instructions: [
              { p: 'ComputeBudget111111111111111111111111111111', a: [], d: 'AA==' },
              { p: AUDREN_AUDITED_SWAP_ROUTERS[3], a: mkRouterAccs().map((m) => ({ p: m.pubkey, s: m.isSigner, w: m.isWritable })), d: 'CgsM' },
            ],
            addressLookupTables: [],
          },
        },
      });
    }
    if (u.startsWith('https://bedrock.example.com/quote')) {
      assert.equal(u.includes('programAuthority=true'), true);
      if (u.includes('platformFeeBps=25')) {
        assert.equal(u.includes(`feeAccount=${FEE_OWNER}`), true);
      }
      return Response.json({
        inputMint: WSOL_MINT,
        outputMint: USDC_MINT,
        inAmount: '10000000',
        outAmount: '703900',
        otherAmountThreshold: '700380',
        routePlan: [{ swapInfo: { label: 'Meteora', inputMint: WSOL_MINT, outputMint: USDC_MINT, inAmount: '10000000', outAmount: '703900' }, percent: 100 }],
      });
    }
    if (u.startsWith('https://bedrock.example.com/swap-instructions')) {
      return Response.json({
        swapInstruction: { programId: 'BedrockRouter111111111111111111111111111111', accounts: mkRouterAccs(), data: 'DQ4P' },
        transactionConfig: { computeUnitLimit: 320_000 },
        addressLookupTableAddresses: [],
      });
    }
    if (u.startsWith('https://bloxroute.example.com/v1/swap-instructions')) {
      return Response.json({
        inputMint: WSOL_MINT,
        inputAmount: 10000000,
        outputMint: USDC_MINT,
        outputAmount: 704100,
        outputAmountMin: 700579,
        priceImpact: -0.01,
        platformFee: { amount: 1760, bps: 25, mint: USDC_MINT, mode: 'outputMint' },
        routeSteps: [
          {
            platform: 'OrcaWhirlpool',
            inputMint: WSOL_MINT,
            inputAmount: 10000000,
            outputMint: USDC_MINT,
            outputAmount: 704100,
            percent: 100,
          },
        ],
        transactionConfig: { computeUnitLimit: 310000, heapSize: 262144 },
        setupInstructions: [],
        swapInstruction: { programId: BLOXROUTE_ROUTER_PROGRAM_ID, accounts: mkRouterAccs(), data: 'DQ4P' },
      });
    }
    throw new Error(`Unexpected mockFetch URL: ${u}`);
  };

  // 1. Construct fromEnv with all 6 providers + custom Bedrock router program in AUDITED_SWAP_ROUTER_PROGRAMS
  const router = AudrenSwapRouter.fromEnv(
    {
      JUPITER_API_KEY: 'jup-key',
      DFLOW_API_KEY: 'dflow-key',
      OKX_API_KEY: 'okx-key',
      OKX_SECRET_KEY: 'okx-secret',
      OKX_PASSPHRASE: 'okx-pass',
      TITAN_API_KEY: 'titan-key',
      BEDROCK_API_URL: 'https://bedrock.example.com',
      BEDROCK_API_KEY: 'bedrock-key',
      BLOXROUTE_API_URL: 'https://bloxroute.example.com',
      AUDITED_SWAP_ROUTER_PROGRAMS: [...AUDREN_AUDITED_SWAP_ROUTERS, 'BedrockRouter111111111111111111111111111111'].join(','),
    },
    { fetchImpl: mockFetch },
  );

  const providers = router.listProviders();
  assert.equal(providers.length, 6);
  assert.deepEqual(providers.map((p) => p.id), ['jupiter', 'dflow', 'okx', 'titan', 'bedrock', 'bloxroute']);
  assert.equal(providers.every((p) => p.enabled && p.configured), true);

  // 2. 'auto' races all 6 providers in parallel: DFlow had highest outAmount (709999) but routed
  //    through excluded PDA-CPI venue Kipseli so it is rejected; OKX (705200) wins cleanly!
  const planned = await router.planPrivateSwap({
    poolId: 0,
    shardId: 3,
    inputMint: WSOL_MINT,
    outputMint: USDC_MINT,
    amount: '10000000',
    slippageBps: 50,
    platformFeeBps: 25,
    feeAccountAta: FEE_ATA,
    feeOwnerWallet: FEE_OWNER,
  });
  assert.equal(planned.provider, 'okx');
  assert.equal(planned.quote.outAmount, '705200');
  assert.equal(planned.candidates.length, 6);
  const dflowCandidate = planned.candidates.find((c) => c.provider === 'dflow');
  assert.match(dflowCandidate.error, /Kipseli/);
  assert.equal(planned.instructions.swapInstruction.programId, AUDREN_AUDITED_SWAP_ROUTERS[4]);
  assert.equal(planned.instructions.swapInstruction.programId, 'proVF4pMXVaYqmy4NjniPh4pqKNfMmsihgd4wdkCX3u');
  assert.equal(planned.prepared.escrowPda, escrowPda);
  assert.equal(planned.prepared.routerAccounts[0].isSigner, false, 'escrow external signer bit must be stripped');
  assert.equal(planned.prepared.routerAccounts[0].isWritable, true, 'escrow must be promoted writable');

  // 3. Individual adapters: Jupiter, Titan (compact p/a/d JSON), and Bedrock (owner_wallet fee)
  const titanPlan = await router.planPrivateSwap({
    provider: 'titan',
    poolId: 0,
    shardId: 3,
    inputMint: WSOL_MINT,
    outputMint: USDC_MINT,
    amount: '10000000',
    slippageBps: 50,
    feeAccountAta: FEE_ATA,
  });
  assert.equal(titanPlan.provider, 'titan');
  assert.equal(titanPlan.instructions.swapInstruction.programId, AUDREN_AUDITED_SWAP_ROUTERS[3]);
  assert.equal(titanPlan.instructions.computeUnitLimit, computeAggregatorExecCuLimit({ reportedRouterCu: 210_000, routeHopCount: 1 }));

  const bedrockPlan = await router.planPrivateSwap({
    provider: 'bedrock',
    poolId: 0,
    shardId: 3,
    inputMint: WSOL_MINT,
    outputMint: USDC_MINT,
    amount: '10000000',
    slippageBps: 50,
    platformFeeBps: 25,
    feeOwnerWallet: FEE_OWNER,
  });
  assert.equal(bedrockPlan.provider, 'bedrock');
  assert.equal(bedrockPlan.instructions.feeAccount, FEE_OWNER);
  assert.equal(bedrockPlan.instructions.swapInstruction.programId, 'BedrockRouter111111111111111111111111111111');

  // 4. Fail-closed router allowlist rejects unapproved router by default
  const strictRouter = new AudrenSwapRouter({
    bedrock: { apiUrl: 'https://bedrock.example.com' },
    fetchImpl: mockFetch,
  });
  await assert.rejects(
    () =>
      strictRouter.planPrivateSwap({
        provider: 'bedrock',
        poolId: 0,
        shardId: 3,
        inputMint: WSOL_MINT,
        outputMint: USDC_MINT,
        amount: '10000000',
        slippageBps: 50,
      }),
    /unapproved swap router program/i,
  );

  // 5. Redirect rejection, custom adapter registration, excluded venue helper, and input validation
  const redirectAdapter = createJupiterSwapAdapter({ apiUrl: 'https://redirect.example.com', fetchImpl: mockFetch });
  await assert.rejects(
    () => redirectAdapter.quote({ inputMint: WSOL_MINT, outputMint: USDC_MINT, amount: '1000', slippageBps: 50 }),
    /HTTP 302 redirect/i,
  );
  assert.equal(findExcludedCpiVenue({ routePlan: [{ swapInfo: { label: 'BisonFi Predict', inputMint: WSOL_MINT, outputMint: USDC_MINT, inAmount: '1', outAmount: '1' } }] }), 'BisonFi Predict');
  assert.equal(findExcludedCpiVenue({ routePlan: [{ swapInfo: { label: 'Raydium CLMM', inputMint: WSOL_MINT, outputMint: USDC_MINT, inAmount: '1', outAmount: '1' } }] }), null);

  await assert.rejects(
    () => router.quote({ inputMint: WSOL_MINT, outputMint: USDC_MINT, amount: '0', slippageBps: 50 }),
    /amount must be a positive/i,
  );
  await assert.rejects(
    () => router.quote({ inputMint: WSOL_MINT, outputMint: USDC_MINT, amount: '1000', slippageBps: 10_000 }),
    /slippageBps must be an integer/i,
  );

  // Custom operator adapter via register()
  router.register({
    id: 'custom-rfq',
    name: 'Custom RFQ',
    capabilities: { supportsPlatformFeeBps: false, supportsSwapInstructions: true, quoteRequiresUserPubkey: false, feeSide: 'output', feeAccountStyle: 'ata' },
    isConfigured: () => true,
    quote: async () => ({
      provider: 'custom-rfq',
      inputMint: WSOL_MINT,
      outputMint: USDC_MINT,
      inAmount: '10000000',
      outAmount: '710000',
      otherAmountThreshold: '706450',
      slippageBps: 50,
      routePlan: [{ swapInfo: { label: 'CustomRFQ', inputMint: WSOL_MINT, outputMint: USDC_MINT, inAmount: '10000000', outAmount: '710000' }, percent: 100 }],
      latencyMs: 5,
      rawQuote: { ok: true },
    }),
    swapInstructions: async () => ({
      provider: 'custom-rfq',
      swapInstruction: { programId: AUDREN_AUDITED_SWAP_ROUTERS[0], accounts: mkRouterAccs(), data: 'ERIT' },
      addressLookupTableAddresses: [],
      computeUnitLimit: 635_000,
      feeAccount: null,
    }),
  });
  const customWin = await router.quote({
    provider: 'auto',
    poolId: 0,
    shardId: 3,
    inputMint: WSOL_MINT,
    outputMint: USDC_MINT,
    amount: '10000000',
    slippageBps: 50,
  });
  assert.equal(customWin.winner.provider, 'custom-rfq');

  // 6. Oversized >64-account split routes: OKX auto-retries with directRoute=true, and still rejects if directRoute also exceeds 64
  const okxFallbackUrls = [];
  const okxFallbackRouter = new AudrenSwapRouter({
    okx: { apiKey: 'okx-key', secretKey: 'okx-secret', passphrase: 'okx-pass' },
    fetchImpl: async (url) => {
      const u = String(url);
      okxFallbackUrls.push(u);
      const isDirect = new URL(u).searchParams.get('directRoute') === 'true';
      return Response.json({
        code: '0',
        data: [{
          routerResult: { toTokenAmount: isDirect ? '702500' : '999999', dexRouterList: [{ dexProtocol: { dexName: 'Raydium', percent: '100' } }] },
          instructionLists: [{
            programId: 'proVF4pMXVaYqmy4NjniPh4pqKNfMmsihgd4wdkCX3u',
            accounts: isDirect
              ? mkRouterAccs()
              : Array.from({ length: 78 }, (_, idx) => ({ pubkey: idx === 0 ? escrowPda : escrowInAta, isSigner: idx === 0, isWritable: true })),
            data: 'AQID',
          }],
          addressLookupTableAccount: [],
        }],
      });
    },
  });
  const okxFallbackQuote = await okxFallbackRouter.quote({
    provider: 'okx',
    poolId: 0,
    shardId: 3,
    inputMint: WSOL_MINT,
    outputMint: USDC_MINT,
    amount: '10000000',
    slippageBps: 50,
  });
  assert.equal(okxFallbackUrls.length, 2);
  assert.equal(new URL(okxFallbackUrls[0]).searchParams.get('directRoute'), null);
  assert.equal(new URL(okxFallbackUrls[1]).searchParams.get('directRoute'), 'true');
  assert.equal(okxFallbackQuote.winner.outAmount, '702500');

  // DFlow forwards excludeDexes by default so PDA-CPI-incompatible venues (BisonFi, Quantum, etc.) are filtered upstream
  let dflowSeenExcludeDexes = null;
  const dflowExcludeAdapter = createDFlowSwapAdapter({
    apiKey: 'dflow-key',
    fetchImpl: async (url) => {
      dflowSeenExcludeDexes = new URL(String(url)).searchParams.get('excludeDexes');
      return Response.json({
        inputMint: WSOL_MINT,
        outputMint: USDC_MINT,
        inAmount: '10000000',
        outAmount: '701000',
        minOutAmount: '697495',
        slippageBps: 50,
        routePlan: [{ venue: 'Raydium CLMM', inputMint: WSOL_MINT, outputMint: USDC_MINT, inAmount: '10000000', outAmount: '701000' }],
      });
    },
  });
  await dflowExcludeAdapter.quote({ inputMint: WSOL_MINT, outputMint: USDC_MINT, amount: '10000000', slippageBps: 50 });
  assert.ok(dflowSeenExcludeDexes && dflowSeenExcludeDexes.includes('BisonFi'), 'DFlow must forward excludeDexes');

  const oversizedOkxRouter = new AudrenSwapRouter({
    okx: { apiKey: 'okx-key', secretKey: 'okx-secret', passphrase: 'okx-pass' },
    fetchImpl: async () =>
      Response.json({
        code: '0',
        data: [{
          routerResult: { toTokenAmount: '999999', dexRouterList: [{ dexProtocol: { dexName: 'Raydium', percent: '100' } }] },
          instructionLists: [{
            programId: 'proVF4pMXVaYqmy4NjniPh4pqKNfMmsihgd4wdkCX3u',
            accounts: Array.from({ length: 78 }, (_, idx) => ({ pubkey: idx === 0 ? escrowPda : escrowInAta, isSigner: idx === 0, isWritable: true })),
            data: 'AQID',
          }],
          addressLookupTableAccount: [],
        }],
      }),
  });
  await assert.rejects(
    () => oversizedOkxRouter.quote({ provider: 'okx', poolId: 0, shardId: 3, inputMint: WSOL_MINT, outputMint: USDC_MINT, amount: '10000000', slippageBps: 50 }),
    /exceeds ExecViaEscrow max 64/i,
  );

  // 7. Pass-1 & Pass-2 Red-Team regressions: multi-non-wrapper ixs, 48-unique-account OKX directRoute fallback,
  //    unapproved prebuilt router in 'auto', planPrivateSwap per-request allowlist forwarding, feeAccountStyle fairness,
  //    mixed-case register, URL ?/# bypass, and unconfigured direct swapInstructions()
  const multiIxOkxRouter = new AudrenSwapRouter({
    okx: { apiKey: 'okx-key', secretKey: 'okx-secret', passphrase: 'okx-pass' },
    fetchImpl: async () =>
      Response.json({
        code: '0',
        data: [{
          routerResult: { toTokenAmount: '705000', dexRouterList: [] },
          instructionLists: [
            { programId: 'proVF4pMXVaYqmy4NjniPh4pqKNfMmsihgd4wdkCX3u', accounts: mkRouterAccs(), data: 'AQID' },
            { programId: 'proVF4pMXVaYqmy4NjniPh4pqKNfMmsihgd4wdkCX3u', accounts: mkRouterAccs(), data: 'BAUG' },
          ],
        }],
      }),
  });
  await assert.rejects(
    () => multiIxOkxRouter.quote({ provider: 'okx', poolId: 0, shardId: 3, inputMint: WSOL_MINT, outputMint: USDC_MINT, amount: '10000000', slippageBps: 50 }),
    /exactly 1 non-wrapper swap instruction/i,
  );

  // 48 unique router accounts (<= 64 total) must trigger OKX PrebuiltRouteBoundsError fallback to directRoute=true
  const okx48UniqueUrls = [];
  const unique48Accounts = Array.from({ length: 48 }, (_, idx) => ({
    pubkey: idx === 0 ? escrowPda : idx === 1 ? escrowInAta : idx === 2 ? escrowOutAta : base58Encode(new Uint8Array(32).fill(idx + 10)),
    isSigner: idx === 0,
    isWritable: true,
  }));
  const okx48UniqueRouter = new AudrenSwapRouter({
    okx: { apiKey: 'okx-key', secretKey: 'okx-secret', passphrase: 'okx-pass' },
    fetchImpl: async (url) => {
      const u = String(url);
      okx48UniqueUrls.push(u);
      const isDirect = new URL(u).searchParams.get('directRoute') === 'true';
      return Response.json({
        code: '0',
        data: [{
          routerResult: { toTokenAmount: isDirect ? '701234' : '999999', dexRouterList: [{ dexProtocol: { dexName: 'Raydium', percent: '100' } }] },
          instructionLists: [{
            programId: 'proVF4pMXVaYqmy4NjniPh4pqKNfMmsihgd4wdkCX3u',
            accounts: isDirect ? mkRouterAccs() : unique48Accounts,
            data: 'AQID',
          }],
        }],
      });
    },
  });
  const okx48Res = await okx48UniqueRouter.quote({
    provider: 'okx',
    poolId: 0,
    shardId: 3,
    inputMint: WSOL_MINT,
    outputMint: USDC_MINT,
    amount: '10000000',
    slippageBps: 50,
  });
  assert.equal(okx48UniqueUrls.length, 2);
  assert.equal(new URL(okx48UniqueUrls[0]).searchParams.get('directRoute'), null);
  assert.equal(new URL(okx48UniqueUrls[1]).searchParams.get('directRoute'), 'true');
  assert.equal(okx48Res.winner.outAmount, '701234');

  // Unapproved prebuilt OKX router is disqualified in 'auto' (allowing Jupiter to win) and respected by planPrivateSwap() overrides
  const unapprovedRouterId = base58Encode(new Uint8Array(32).fill(0xab));
  const mixedAllowlistRouter = new AudrenSwapRouter({
    jupiter: { apiKey: 'jup-key' },
    okx: { apiKey: 'okx-key', secretKey: 'okx-secret', passphrase: 'okx-pass' },
    fetchImpl: async (url) => {
      const u = String(url);
      if (u.includes('/api/v6/dex/aggregator/swap-instruction')) {
        return Response.json({
          code: '0',
          data: [{
            routerResult: { toTokenAmount: '950000', dexRouterList: [] },
            instructionLists: [{ programId: unapprovedRouterId, accounts: mkRouterAccs(), data: 'AQID' }],
          }],
        });
      }
      if (u.includes('/quote?')) {
        return Response.json({
          inputMint: WSOL_MINT,
          outputMint: USDC_MINT,
          inAmount: '10000000',
          outAmount: '700000',
          otherAmountThreshold: '696500',
          slippageBps: 50,
          routePlan: [{ swapInfo: { label: 'Raydium', inputMint: WSOL_MINT, outputMint: USDC_MINT, inAmount: '10000000', outAmount: '700000' }, percent: 100 }],
        });
      }
      return Response.json({
        swapInstruction: { programId: AUDREN_AUDITED_SWAP_ROUTERS[0], accounts: mkRouterAccs(), data: 'AQID' },
        addressLookupTableAddresses: [],
        computeUnitLimit: 300_000,
      });
    },
  });
  const autoDisq = await mixedAllowlistRouter.quote({
    provider: 'auto',
    poolId: 0,
    shardId: 3,
    inputMint: WSOL_MINT,
    outputMint: USDC_MINT,
    amount: '10000000',
    slippageBps: 50,
  });
  assert.equal(autoDisq.winner.provider, 'jupiter');
  assert.match(autoDisq.candidates.find((c) => c.provider === 'okx').error, /unapproved swap router program/i);

  // planPrivateSwap forwards per-request allowedRouterPrograms & allowUnverifiedRouter into quote() for prebuilt adapters
  const okxCustomAllowed = await mixedAllowlistRouter.planPrivateSwap({
    provider: 'okx',
    poolId: 0,
    shardId: 3,
    inputMint: WSOL_MINT,
    outputMint: USDC_MINT,
    amount: '10000000',
    slippageBps: 50,
    allowedRouterPrograms: [unapprovedRouterId],
  });
  assert.equal(okxCustomAllowed.provider, 'okx');
  assert.equal(okxCustomAllowed.instructions.swapInstruction.programId, unapprovedRouterId);

  const okxUnverifiedAllowed = await mixedAllowlistRouter.planPrivateSwap({
    provider: 'okx',
    poolId: 0,
    shardId: 3,
    inputMint: WSOL_MINT,
    outputMint: USDC_MINT,
    amount: '10000000',
    slippageBps: 50,
    allowUnverifiedRouter: true,
  });
  assert.equal(okxUnverifiedAllowed.provider, 'okx');

  // Unconfigured adapters reject direct swapInstructions() calls without hitting upstream
  await assert.rejects(
    () => createJupiterSwapAdapter().swapInstructions({ quoteResponse: {}, escrowPubkey: escrowPda, inputMint: WSOL_MINT, outputMint: USDC_MINT }),
    /not configured/i,
  );
  await assert.rejects(
    () => createDFlowSwapAdapter().swapInstructions({ quoteResponse: {}, escrowPubkey: escrowPda, inputMint: WSOL_MINT, outputMint: USDC_MINT }),
    /not configured/i,
  );
  await assert.rejects(
    () => createBedrockSwapAdapter().swapInstructions({ quoteResponse: {}, escrowPubkey: escrowPda, inputMint: WSOL_MINT, outputMint: USDC_MINT }),
    /not configured/i,
  );

  // 8. Live-Mainnet Titan & Bedrock upgrades + adversarial security regressions:
  //    outputWsol=true, accountsLimitTotal, excludeDexes (without mutating canonical 8 venues),
  //    sub-provider bounds/venue/allowlist fallback, malformed ix rejection, onlyDirectRoutes retry,
  //    Bedrock EdDSA JWT cryptographic verification + secret-safe parsing + strict 409 freshQuote validation
  assert.deepEqual(AUDREN_AUDITED_SWAP_ROUTERS.slice(0, 5), [
    'JUP6LkbZbjS1jKKwapdHNy74zcZ3tLUZoi5QNyVTaV4',
    'DF1ow4tspfHX9JwWJsAb9epbkA8hmpSEAtxXy1V27QBH',
    '6m2CDdhRgxpH4WjvdzxAYbGxwdGUz5MziiL5jek2kBma',
    'T1TANpTeScyeqVzzgNViGDNrkQ6qHz9KrSBS4aNXvGT',
    'proVF4pMXVaYqmy4NjniPh4pqKNfMmsihgd4wdkCX3u',
  ]);
  assert.equal(AUDREN_AUDITED_SWAP_ROUTERS[5], 'BrqCvvZwUaJY2fxkByyahaDuvdbmTXiAghQnfQsHvJoc');
  assert.equal(AUDREN_AUDITED_SWAP_ROUTERS[6], 'BLXJD1miMgFTjCNR9B9KRPnhXMQZQaANvC7EGRVeTphD');
  assert.equal(BLOXROUTE_ROUTER_PROGRAM_ID, 'BLXJD1miMgFTjCNR9B9KRPnhXMQZQaANvC7EGRVeTphD');
  assert.equal(BLOXROUTE_SUPPORTED_DEXES.length, 22);
  assert.deepEqual(normalizeBloxrouteExcludeDexes(undefined), [...BLOXROUTE_CPI_EXCLUDED_DEXES]);
  assert.deepEqual(normalizeBloxrouteExcludeDexes(JUPITER_CPI_EXCLUDED_DEXES), [...BLOXROUTE_CPI_EXCLUDED_DEXES]);
  assert.deepEqual(normalizeBloxrouteExcludeDexes([]), []);
  assert.deepEqual(normalizeBloxrouteExcludeDexes(['solfi v2', 'Quantum', 'RaydiumClmm', 'Obsidian']), [
    'SolFiV2',
    'RaydiumClmm',
  ]);
  assert.equal(JUPITER_CPI_EXCLUDED_DEXES.length, 8);

  // 9. bloXroute Solana Aggregator adapter: raw Authorization header (NO Bearer), keyless api-dev,
  //    wrapUnwrapSol=false, platformFeeBps/Mode/Account, u64 precision > 2^53-1, maxAccounts 32->24 retry,
  //    heapSize propagation, multi-hop routeSteps intermediate ATA discovery, and non-escrow signer rejection
  const bloxUnconfigured = createBloxrouteSwapAdapter();
  assert.equal(bloxUnconfigured.isConfigured(), false);
  const bloxSeen = [];
  const bloxProdAdapter = createBloxrouteSwapAdapter({
    authHeader: 'RAW_BLOX_AUTH_TOKEN_XYZ',
    forJitoBundle: true,
    fetchImpl: async (url, init) => {
      const u = new URL(String(url));
      const hdrs = new Headers(init?.headers);
      bloxSeen.push({ url: u, auth: hdrs.get('authorization') });
      const rawJson = `{"inputMint":"${WSOL_MINT}","inputAmount":18446744073709551610,"outputMint":"${USDC_MINT}","outputAmount":18446744073709551609,"outputAmountMin":18446744073709551000,"priceImpact":-0.012,"platformFee":{"amount":46116860184273879,"bps":25,"mint":"${USDC_MINT}","mode":"outputMint"},"routeSteps":[{"platform":"OrcaWhirlpool","platformId":"83v8iPyZihDEjDdY8RdZddyZNyUtXngz69Lgo9Kt5d6d","inputMint":"${WSOL_MINT}","inputAmount":18446744073709551610,"outputMint":"${USDC_MINT}","outputAmount":18446744073709551609,"percent":100}],"transactionConfig":{"computeUnitLimit":396000,"heapSize":262144},"setupInstructions":[],"swapInstruction":${JSON.stringify({ programId: BLOXROUTE_ROUTER_PROGRAM_ID, accounts: mkRouterAccs(), data: 'AQID' })}}`;
      return new Response(rawJson, { status: 200, headers: { 'content-type': 'application/json' } });
    },
  });
  assert.equal(bloxProdAdapter.isConfigured(), true);
  const bloxQuote = await bloxProdAdapter.quote({
    escrowPubkey: escrowPda,
    inputMint: WSOL_MINT,
    outputMint: USDC_MINT,
    amount: '18446744073709551610',
    slippageBps: 50,
    platformFeeBps: 25,
    feeAccountAta: FEE_ATA,
  });
  assert.equal(bloxSeen[0].url.origin, 'https://api.blox.ag');
  assert.equal(bloxSeen[0].url.pathname, '/v1/swap-instructions');
  assert.equal(bloxSeen[0].auth, 'RAW_BLOX_AUTH_TOKEN_XYZ', 'bloXroute must send raw Authorization header with NO Bearer prefix');
  assert.equal(bloxSeen[0].url.searchParams.get('wrapUnwrapSol'), 'false');
  assert.equal(bloxSeen[0].url.searchParams.get('maxAccounts'), '32');
  assert.equal(bloxSeen[0].url.searchParams.get('platformFeeBps'), '25');
  assert.equal(bloxSeen[0].url.searchParams.get('platformFeeMode'), 'outputMint');
  assert.equal(bloxSeen[0].url.searchParams.get('platformFeeAccount'), FEE_ATA);
  assert.equal(bloxSeen[0].url.searchParams.get('forJitoBundle'), 'true');
  assert.equal(bloxSeen[0].url.searchParams.get('excludeDexes'), BLOXROUTE_CPI_EXCLUDED_DEXES.join(','));
  assert.equal(bloxQuote.inAmount, '18446744073709551610', 'must preserve >2^53-1 u64 inputAmount');
  assert.equal(bloxQuote.outAmount, '18446744073709551609', 'must preserve >2^53-1 u64 outputAmount');
  assert.equal(bloxQuote.otherAmountThreshold, '18446744073709551000');
  assert.equal(bloxQuote.platformFee?.amount, '46116860184273879');
  const bloxIx = await bloxProdAdapter.swapInstructions({
    quoteResponse: bloxQuote.rawQuote,
    escrowPubkey: escrowPda,
    inputMint: WSOL_MINT,
    outputMint: USDC_MINT,
    feeAccountAta: FEE_ATA,
  });
  assert.equal(bloxIx.swapInstruction.programId, BLOXROUTE_ROUTER_PROGRAM_ID);
  assert.equal(bloxIx.heapSize, 262144);
  assert.equal(bloxIx.computeUnitLimit, computeAggregatorExecCuLimit({ reportedRouterCu: 396000, routeHopCount: 1 }));

  // bloXroute keyless public testing endpoint + maxAccounts 32 -> 24 retry on >64 accounts
  const bloxRetrySeen = [];
  const bloxRetryAdapter = createBloxrouteSwapAdapter({
    usePublicTestingEndpoint: true,
    fetchImpl: async (url, init) => {
      const u = new URL(String(url));
      bloxRetrySeen.push({ url: u, auth: new Headers(init?.headers).get('authorization') });
      const lim = Number(u.searchParams.get('maxAccounts'));
      const accs =
        lim > 24
          ? Array.from({ length: 70 }, (_, idx) => ({ pubkey: idx === 0 ? escrowPda : escrowInAta, isSigner: idx === 0, isWritable: true }))
          : mkRouterAccs();
      return Response.json({
        inputMint: WSOL_MINT,
        inputAmount: 10000000,
        outputMint: USDC_MINT,
        outputAmount: 704500,
        outputAmountMin: 700977,
        routeSteps: [{ platform: 'RaydiumClmm', inputMint: WSOL_MINT, outputMint: USDC_MINT, inputAmount: 10000000, outputAmount: 704500, percent: 100 }],
        transactionConfig: { computeUnitLimit: 240000, heapSize: 32768 },
        setupInstructions: [],
        swapInstruction: { programId: BLOXROUTE_ROUTER_PROGRAM_ID, accounts: accs, data: 'AQID' },
      });
    },
  });
  const bloxRetried = await bloxRetryAdapter.quote({
    escrowPubkey: escrowPda,
    inputMint: WSOL_MINT,
    outputMint: USDC_MINT,
    amount: '10000000',
    slippageBps: 50,
  });
  assert.equal(bloxRetrySeen.length, 2);
  assert.equal(bloxRetrySeen[0].url.origin, 'https://api-dev.blox.ag');
  assert.equal(bloxRetrySeen[0].auth, null);
  assert.equal(bloxRetrySeen[0].url.searchParams.get('maxAccounts'), '32');
  assert.equal(bloxRetrySeen[1].url.searchParams.get('maxAccounts'), '24');
  const bloxRetriedIx = await bloxRetryAdapter.swapInstructions({
    quoteResponse: bloxRetried.rawQuote,
    escrowPubkey: escrowPda,
    inputMint: WSOL_MINT,
    outputMint: USDC_MINT,
  });
  assert.equal(bloxRetriedIx.heapSize, undefined, 'default 32 KiB heapSize should be omitted');

  // bloXroute rejects non-escrow signer fail-closed
  const extraSignerKey = base58Encode(new Uint8Array(32).fill(0x9a));
  const bloxBadSigner = createBloxrouteSwapAdapter({
    usePublicTestingEndpoint: true,
    fetchImpl: async () =>
      Response.json({
        inputMint: WSOL_MINT,
        inputAmount: 10000000,
        outputMint: USDC_MINT,
        outputAmount: 704500,
        routeSteps: [{ platform: 'OrcaWhirlpool', inputMint: WSOL_MINT, outputMint: USDC_MINT, inputAmount: 10000000, outputAmount: 704500 }],
        setupInstructions: [],
        swapInstruction: {
          programId: BLOXROUTE_ROUTER_PROGRAM_ID,
          accounts: [...mkRouterAccs(), { pubkey: extraSignerKey, isSigner: true, isWritable: false }],
          data: 'AQID',
        },
      }),
  });
  await assert.rejects(
    () => bloxBadSigner.quote({ escrowPubkey: escrowPda, inputMint: WSOL_MINT, outputMint: USDC_MINT, amount: '10000000', slippageBps: 50 }),
    /non-escrow signer/i,
  );

  // bloXroute multi-hop routeSteps intermediate escrow ATA discovery
  const midMint = 'Es9vMFrzaCERmJfrF4H2FYD4KCoNkY11McCe8BenwNYB';
  const midAta = deriveAssociatedTokenAddressSync(escrowPda, midMint, CLASSIC_TOKEN_PROGRAM_ID).address;
  const discoveredMid = discoverIntermediateEscrowAtas({
    escrowPubkey: escrowPda,
    inputMint: WSOL_MINT,
    outputMint: USDC_MINT,
    swapInstruction: {
      programId: BLOXROUTE_ROUTER_PROGRAM_ID,
      accounts: [...mkRouterAccs(), { pubkey: midAta, isSigner: false, isWritable: true }],
      data: 'AQID',
    },
    quoteResponse: {
      routeSteps: [
        { platform: 'OrcaWhirlpool', inputMint: WSOL_MINT, outputMint: midMint },
        { platform: 'RaydiumClmm', inputMint: midMint, outputMint: USDC_MINT },
      ],
    },
  });
  assert.equal(discoveredMid.some((a) => a.ata === midAta && a.mint === midMint), true);

  let seenTitanUrl = null;
  const titanSubFallback = createTitanSwapAdapter({
    apiUrl: 'https://titan.example.com/api/v1',
    fetchImpl: async (url) => {
      seenTitanUrl = new URL(String(url));
      return Response.json({
        inputMint: WSOL_MINT,
        outputMint: USDC_MINT,
        metadata: { ExpectedWinner: 'Oversized' },
        quotes: {
          Oversized: {
            inAmount: 10000000,
            outAmount: 999999,
            instructions: [{
              p: 'T1TANpTeScyeqVzzgNViGDNrkQ6qHz9KrSBS4aNXvGT',
              a: Array.from({ length: 75 }, (_, idx) => ({ p: idx === 0 ? escrowPda : escrowInAta, s: idx === 0, w: true })),
              d: 'AQID',
            }],
          },
          UnapprovedRouter: {
            inAmount: 10000000,
            outAmount: 850000,
            instructions: [{
              p: base58Encode(new Uint8Array(32).fill(0xcd)),
              a: mkRouterAccs().map((x) => ({ p: x.pubkey, s: x.isSigner, w: x.isWritable })),
              d: 'AQID',
            }],
          },
          MalformedIx: {
            inAmount: 10000000,
            outAmount: 840000,
            instructions: [
              { p: 'T1TANpTeScyeqVzzgNViGDNrkQ6qHz9KrSBS4aNXvGT', a: mkRouterAccs().map((x) => ({ p: x.pubkey, s: x.isSigner, w: x.isWritable })), d: 'AQID' },
              { p: '', a: [], d: '' },
            ],
          },
          Compact: {
            inAmount: 10000000,
            outAmount: 706543,
            computeUnitsSafe: 250000,
            instructions: [{
              p: 'T1TANpTeScyeqVzzgNViGDNrkQ6qHz9KrSBS4aNXvGT',
              a: mkRouterAccs().map((x) => ({ p: x.pubkey, s: x.isSigner, w: x.isWritable })),
              d: 'AQID',
            }],
          },
        },
      });
    },
  });
  const titanCompactRes = await titanSubFallback.quote({
    escrowPubkey: escrowPda,
    inputMint: WSOL_MINT,
    outputMint: USDC_MINT,
    amount: '10000000',
    slippageBps: 50,
    maxAccounts: Number.NaN,
    allowedRouterPrograms: AUDREN_AUDITED_SWAP_ROUTERS,
  });
  assert.equal(seenTitanUrl.searchParams.get('outputWsol'), 'true');
  assert.equal(seenTitanUrl.searchParams.get('accountsLimitTotal'), '36');
  assert.ok(seenTitanUrl.searchParams.get('excludeDexes')?.includes('BisonFi'), 'Titan must forward excludeDexes');
  assert.ok(seenTitanUrl.searchParams.get('excludeDexes')?.includes('Obsidian V2'), 'Titan must include Obsidian V2 when Obsidian is excluded');
  assert.equal(JUPITER_CPI_EXCLUDED_DEXES.length, 8);
  assert.equal(titanCompactRes.outAmount, '706543');
  assert.equal(titanCompactRes.rawQuote.winner, 'Compact');

  // Titan: non-bounds error on candidate #1 (excluded venue) MUST NOT mask bounds error on candidate #2 and skip onlyDirectRoutes retry
  const titanRetryUrls = [];
  const titanBoundsRetryAdapter = createTitanSwapAdapter({
    apiUrl: 'https://titan.example.com/api/v1',
    fetchImpl: async (url) => {
      const u = new URL(String(url));
      titanRetryUrls.push(u);
      const isDirect = u.searchParams.get('onlyDirectRoutes') === 'true';
      if (!isDirect) {
        return Response.json({
          inputMint: WSOL_MINT,
          outputMint: USDC_MINT,
          metadata: { ExpectedWinner: 'BadVenue' },
          quotes: {
            BadVenue: {
              inAmount: 10000000,
              outAmount: 950000,
              steps: [{ label: 'BisonFi', inputMint: WSOL_MINT, outputMint: USDC_MINT, inAmount: 10000000, outAmount: 950000 }],
              instructions: [{ p: 'T1TANpTeScyeqVzzgNViGDNrkQ6qHz9KrSBS4aNXvGT', a: mkRouterAccs().map((x) => ({ p: x.pubkey, s: x.isSigner, w: x.isWritable })), d: 'AQID' }],
            },
            TooBig: {
              inAmount: 10000000,
              outAmount: 900000,
              instructions: [{ p: 'T1TANpTeScyeqVzzgNViGDNrkQ6qHz9KrSBS4aNXvGT', a: Array.from({ length: 70 }, (_, idx) => ({ p: idx === 0 ? escrowPda : escrowInAta, s: idx === 0, w: true })), d: 'AQID' }],
            },
          },
        });
      }
      return Response.json({
        inputMint: WSOL_MINT,
        outputMint: USDC_MINT,
        metadata: { ExpectedWinner: 'DirectOk' },
        quotes: {
          DirectOk: {
            inAmount: 10000000,
            outAmount: 704000,
            instructions: [{ p: 'T1TANpTeScyeqVzzgNViGDNrkQ6qHz9KrSBS4aNXvGT', a: mkRouterAccs().map((x) => ({ p: x.pubkey, s: x.isSigner, w: x.isWritable })), d: 'AQID' }],
          },
        },
      });
    },
  });
  const titanRetried = await titanBoundsRetryAdapter.quote({
    escrowPubkey: escrowPda,
    inputMint: WSOL_MINT,
    outputMint: USDC_MINT,
    amount: '10000000',
    slippageBps: 50,
  });
  assert.equal(titanRetryUrls.length, 2);
  assert.equal(titanRetryUrls[0].searchParams.get('onlyDirectRoutes'), null);
  assert.equal(titanRetryUrls[1].searchParams.get('onlyDirectRoutes'), 'true');
  assert.equal(titanRetried.outAmount, '704000');

  // Bedrock ADR 0109 single-call /swap-instructions: sends flat SwapRequest with minimumOut + skipSetup,
  // discovers intermediate escrow ATAs from `hops`, enforces post-build mint/amount/slippage/venue invariants,
  // and fails closed on 409 BELOW_MIN_OUT / QUOTE_NOT_EXECUTABLE without silently relaxing slippage.
  let seenBedrockSwapBody = null;
  const bedrockSingleCallAdapter = createBedrockSwapAdapter({
    apiUrl: 'https://order-os.example.com',
    signingKey: '11'.repeat(32),
    jwtKeyId: 'test-key-1',
    jwtIssuer: 'test-issuer',
    jwtAudience: 'test-aud',
    fetchImpl: async (_url, init) => {
      seenBedrockSwapBody = JSON.parse(String(init?.body ?? '{}'));
      return Response.json({
        inputMint: WSOL_MINT,
        outputMint: USDC_MINT,
        inAmount: '10000000',
        outAmount: '708200',
        otherAmountThreshold: '704800',
        slippageBps: 50,
        routePlan: [{ swapInfo: { label: 'Whirlpool', inputMint: WSOL_MINT, outputMint: USDC_MINT, inAmount: '10000000', outAmount: '708200' } }],
        hops: [{ mint: 'Es9vMFrzaCERmJfrF4H2FYD4KCoNkY11McCe8BenwNYB', tokenProgram: CLASSIC_TOKEN_PROGRAM_ID }],
        swapInstruction: { programId: 'BrqCvvZwUaJY2fxkByyahaDuvdbmTXiAghQnfQsHvJoc', accounts: mkRouterAccs(), data: 'AQID' },
        transactionConfig: { computeUnitLimit: 320_000 },
      });
    },
  });
  const bedrockSingleCall = await bedrockSingleCallAdapter.swapInstructions({
    quoteResponse: {
      inputMint: WSOL_MINT,
      outputMint: USDC_MINT,
      inAmount: '10000000',
      outAmount: '708000',
      otherAmountThreshold: '704460',
      slippageBps: 50,
      _audrenQuoteParams: { onlyDirectRoutes: true, maxAccounts: 32 },
    },
    escrowPubkey: escrowPda,
    inputMint: WSOL_MINT,
    outputMint: USDC_MINT,
  });
  assert.equal(seenBedrockSwapBody.userPublicKey, escrowPda);
  assert.equal(seenBedrockSwapBody.inputMint, WSOL_MINT);
  assert.equal(seenBedrockSwapBody.outputMint, USDC_MINT);
  assert.equal(seenBedrockSwapBody.amount, '10000000');
  assert.equal(seenBedrockSwapBody.minimumOut, '704460');
  assert.equal(seenBedrockSwapBody.programAuthority, true);
  assert.equal(seenBedrockSwapBody.wrapAndUnwrapSol, false);
  assert.equal(seenBedrockSwapBody.skipSetup, true);
  assert.equal(seenBedrockSwapBody.onlyDirectRoutes, true);
  assert.equal(seenBedrockSwapBody.maxAccounts, 32);
  assert.equal('quoteResponse' in seenBedrockSwapBody, false);
  assert.equal('skipUserAccountsRpcCalls' in seenBedrockSwapBody, false);
  assert.equal(bedrockSingleCall.swapInstruction.programId, 'BrqCvvZwUaJY2fxkByyahaDuvdbmTXiAghQnfQsHvJoc');
  assert.equal(bedrockSingleCall.updatedQuote?.outAmount, '708200');
  assert.equal(bedrockSingleCall.intermediateEscrowAtas?.length, 1);
  assert.equal(bedrockSingleCall.intermediateEscrowAtas?.[0].mint, 'Es9vMFrzaCERmJfrF4H2FYD4KCoNkY11McCe8BenwNYB');

  // Bedrock 409 BELOW_MIN_OUT & post-build invariant rejections (lowered threshold, excluded venue, mismatched inAmount/mint)
  for (const [status, body, expectedErr] of [
    [409, { errorCode: 'BELOW_MIN_OUT', outAmount: '700000', minimumOut: '704460' }, /Bedrock swap-instructions HTTP 409/i],
    [409, { errorCode: 'QUOTE_NOT_EXECUTABLE' }, /Bedrock swap-instructions HTTP 409/i],
    [200, { inputMint: WSOL_MINT, outputMint: USDC_MINT, inAmount: '10000000', outAmount: '708000', otherAmountThreshold: '700000', swapInstruction: { programId: 'BrqCvvZwUaJY2fxkByyahaDuvdbmTXiAghQnfQsHvJoc', accounts: mkRouterAccs(), data: 'AQID' } }, /Bedrock swap-instructions HTTP 409/i],
    [200, { inputMint: WSOL_MINT, outputMint: USDC_MINT, inAmount: '10000000', outAmount: '709000', otherAmountThreshold: '705000', routePlan: [{ swapInfo: { label: 'BisonFi' } }], swapInstruction: { programId: 'BrqCvvZwUaJY2fxkByyahaDuvdbmTXiAghQnfQsHvJoc', accounts: mkRouterAccs(), data: 'AQID' } }, /excluded PDA-CPI venue BisonFi/i],
    [200, { inputMint: WSOL_MINT, outputMint: USDC_MINT, inAmount: '20000000', outAmount: '709000', otherAmountThreshold: '705000', swapInstruction: { programId: 'BrqCvvZwUaJY2fxkByyahaDuvdbmTXiAghQnfQsHvJoc', accounts: mkRouterAccs(), data: 'AQID' } }, /mismatched inAmount/i],
    [200, { inputMint: USDC_MINT, outputMint: USDC_MINT, inAmount: '10000000', outAmount: '709000', otherAmountThreshold: '705000', swapInstruction: { programId: 'BrqCvvZwUaJY2fxkByyahaDuvdbmTXiAghQnfQsHvJoc', accounts: mkRouterAccs(), data: 'AQID' } }, /mismatched inputMint/i],
  ]) {
    let calls = 0;
    const badAdapter = createBedrockSwapAdapter({
      apiUrl: 'https://order-os.example.com',
      signingKey: '11'.repeat(32),
      jwtKeyId: 'test-key-1',
      jwtIssuer: 'test-issuer',
      jwtAudience: 'test-aud',
      fetchImpl: async () => {
        calls += 1;
        return new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } });
      },
    });
    await assert.rejects(
      () => badAdapter.swapInstructions({ quoteResponse: { inputMint: WSOL_MINT, outputMint: USDC_MINT, inAmount: '10000000', outAmount: '708000', otherAmountThreshold: '704460' }, escrowPubkey: escrowPda, inputMint: WSOL_MINT, outputMint: USDC_MINT, excludeDexes: ['BisonFi'] }),
      expectedErr,
    );
    assert.equal(calls, 1);
  }

  // Bedrock EdDSA JWT cryptographic signature verification (RFC 8032 via node:crypto) + secret-safe parse failures
  const nodeCrypto = await import('node:crypto');
  const testSeed = Buffer.alloc(32, 0x11);
  const pkcs8Key = nodeCrypto.createPrivateKey({
    key: Buffer.concat([Buffer.from('302e020100300506032b657004220420', 'hex'), testSeed]),
    format: 'der',
    type: 'pkcs8',
  });
  const pubKeyObj = nodeCrypto.createPublicKey(pkcs8Key);
  let seenBedrockAuth = null;
  const bedrockJwtAdapter = createBedrockSwapAdapter({
    apiUrl: 'https://order-os.example.com',
    signingKey: JSON.stringify({ kty: 'OKP', crv: 'Ed25519', d: testSeed.toString('base64url') }),
    jwtKeyId: 'app-key-1',
    jwtIssuer: 'audren-test-gateway',
    jwtAudience: 'bedrock-router',
    fetchImpl: async (_url, init) => {
      seenBedrockAuth = new Headers(init?.headers).get('authorization');
      return Response.json({
        inputMint: WSOL_MINT,
        outputMint: USDC_MINT,
        inAmount: '10000000',
        outAmount: '708000',
        otherAmountThreshold: '704460',
        slippageBps: 50,
        routePlan: [{ swapInfo: { label: 'Whirlpool', inputMint: WSOL_MINT, outputMint: USDC_MINT, inAmount: '10000000', outAmount: '708000' }, percent: 100 }],
      });
    },
  });
  await bedrockJwtAdapter.quote({ inputMint: WSOL_MINT, outputMint: USDC_MINT, amount: '10000000', slippageBps: 50 });
  assert.ok(seenBedrockAuth && seenBedrockAuth.startsWith('Bearer '), 'Bedrock signingKey must emit Bearer EdDSA JWT');
  const jwtParts = seenBedrockAuth.slice(7).split('.');
  assert.equal(jwtParts.length, 3);
  const jwtHdr = JSON.parse(Buffer.from(jwtParts[0], 'base64url').toString('utf8'));
  const jwtPay = JSON.parse(Buffer.from(jwtParts[1], 'base64url').toString('utf8'));
  assert.equal(jwtHdr.alg, 'EdDSA');
  assert.equal(jwtHdr.kid, 'app-key-1');
  assert.equal(jwtPay.iss, 'audren-test-gateway');
  assert.equal(jwtPay.aud, 'bedrock-router');
  assert.equal(
    nodeCrypto.verify(null, Buffer.from(`${jwtParts[0]}.${jwtParts[1]}`), pubKeyObj, Buffer.from(jwtParts[2], 'base64url')),
    true,
    'Bedrock EdDSA JWT signature must cryptographically verify under RFC 8032',
  );

  // Missing explicit jwtKeyId/jwtIssuer/jwtAudience with signingKey MUST fail closed (no vendor defaults)
  const unconfiguredJwtBedrock = createBedrockSwapAdapter({
    apiUrl: 'https://order-os.example.com',
    signingKey: '11'.repeat(32),
  });
  await assert.rejects(
    () => unconfiguredJwtBedrock.quote({ inputMint: WSOL_MINT, outputMint: USDC_MINT, amount: '10000000', slippageBps: 50 }),
    /requires explicit jwtKeyId, jwtIssuer, and jwtAudience/i,
  );

  // Secret-safe parsing: malformed JWK NEVER leaks secret substring; wrong kty/crv, bad PKCS#8 prefix, and all-zero rejected
  for (const [badKey, expectedRe] of [
    ['{"d": "TOP_SECRET_MARKER_999', /not valid JSON/i],
    [JSON.stringify({ kty: 'EC', crv: 'P-256', d: testSeed.toString('base64url') }), /kty "OKP"/i],
    [JSON.stringify({ kty: 'OKP', crv: 'X25519', d: testSeed.toString('base64url') }), /crv "Ed25519"/i],
    ['00'.repeat(32), /all-zero/i],
    [Buffer.concat([Buffer.from('302e020100300506032b656e04220420', 'hex'), testSeed]).toString('base64'), /unsupported byte length/i],
  ]) {
    const badKeyAdapter = createBedrockSwapAdapter({
      apiUrl: 'https://order-os.example.com',
      signingKey: badKey,
      jwtKeyId: 'test-key-1',
      jwtIssuer: 'test-issuer',
      jwtAudience: 'test-aud',
    });
    await assert.rejects(
      () => badKeyAdapter.quote({ inputMint: WSOL_MINT, outputMint: USDC_MINT, amount: '10000000', slippageBps: 50 }),
      (err) => {
        assert.match(err.message, expectedRe);
        assert.ok(!err.message.includes('TOP_SECRET_MARKER_999'), 'Error message must NEVER leak secret material!');
        return true;
      },
    );
  }

  // Unfair feeAccountStyle race: when platformFeeBps > 0 with only feeAccountAta (no feeOwnerWallet), OKX/Bedrock are excluded cleanly
  const feeFairRes = await router.quote({
    provider: 'auto',
    poolId: 0,
    shardId: 3,
    inputMint: WSOL_MINT,
    outputMint: USDC_MINT,
    amount: '10000000',
    slippageBps: 50,
    platformFeeBps: 25,
    feeAccountAta: FEE_ATA,
  });
  assert.equal(feeFairRes.winner.provider, 'titan');
  assert.match(feeFairRes.candidates.find((c) => c.provider === 'okx').error, /requires feeOwnerWallet/i);

  // Case-insensitive custom adapter id + rejection of 'auto' id + trailing '?' URL rejection
  assert.throws(() => router.register({ id: 'auto', name: 'Bad', capabilities: { supportsPlatformFeeBps: false, supportsSwapInstructions: true, quoteRequiresUserPubkey: false, feeSide: 'output', feeAccountStyle: 'ata' }, isConfigured: () => true, quote: async () => { throw new Error(); }, swapInstructions: async () => { throw new Error(); } }), /Invalid swap aggregator id/i);
  router.register({ id: 'MixedCaseDex', name: 'Mixed', capabilities: { supportsPlatformFeeBps: false, supportsSwapInstructions: true, quoteRequiresUserPubkey: false, feeSide: 'output', feeAccountStyle: 'ata' }, isConfigured: () => true, quote: async () => { throw new Error('boom'); }, swapInstructions: async () => { throw new Error('boom'); } });
  assert.ok(router.getAdapter('mixedcasedex'));
  await assert.rejects(
    () => createJupiterSwapAdapter({ apiUrl: 'https://api.jup.ag?' }).quote({ inputMint: WSOL_MINT, outputMint: USDC_MINT, amount: '1000', slippageBps: 50 }),
    /must not contain credentials, query, or hash/i,
  );
  // AudrenGatewayClient rejects 3xx redirects without following auth headers AND redacts credentials on JSON/inspect
  const redirGw = new AudrenGatewayClient('https://gateway.example.com', {
    apiKey: 'secret-key-do-not-leak',
    bearerToken: 'secret-jwt-do-not-leak',
    fetch: async () => new Response(null, { status: 302, headers: { location: 'https://evil.example' } }),
  });
  await assert.rejects(() => redirGw.getHealth(), /unexpected HTTP 302 redirect/i);
  const serializedGw = JSON.stringify(redirGw);
  assert.ok(!serializedGw.includes('secret-key-do-not-leak'), 'AudrenGatewayClient toJSON leaked apiKey!');
  assert.ok(!serializedGw.includes('secret-jwt-do-not-leak'), 'AudrenGatewayClient toJSON leaked bearerToken!');
  assert.equal(Object.keys(redirGw).includes('defaultHeaders'), false, 'defaultHeaders must be private');
  const inspectFn = redirGw[Symbol.for('nodejs.util.inspect.custom')];
  assert.equal(typeof inspectFn, 'function');
  const inspectedGw = inspectFn.call(redirGw);
  assert.ok(!inspectedGw.includes('secret-key-do-not-leak') && !inspectedGw.includes('secret-jwt-do-not-leak'));

  // Bedrock 64-byte keypair with mismatched embedded public key is rejected
  const mismatchedKeypair = new Uint8Array(64);
  mismatchedKeypair.set(new Uint8Array(32).fill(0x22), 0);
  mismatchedKeypair.set(new Uint8Array(32).fill(0xff), 32);
  const badPubBedrock = createBedrockSwapAdapter({
    apiUrl: 'https://order-os.example.com',
    signingKey: Buffer.from(mismatchedKeypair).toString('base64'),
    jwtKeyId: 'test-key-1',
    jwtIssuer: 'test-issuer',
    jwtAudience: 'test-aud',
  });
  await assert.rejects(
    () => badPubBedrock.quote({ inputMint: WSOL_MINT, outputMint: USDC_MINT, amount: '10000000', slippageBps: 50 }),
    /embedded public key mismatch/i,
  );
  // DFlow caps multi-hop splits via maxRouteLength=2 (unless onlyDirectRoutes=true)
  const dflowUrls = [];
  const dflowBoundsAdapter = createDFlowSwapAdapter({
    apiKey: 'df-test',
    fetchImpl: async (url) => {
      dflowUrls.push(String(url));
      return new Response(
        JSON.stringify({ inputMint: WSOL_MINT, outputMint: USDC_MINT, inAmount: '10000000', outAmount: '1500000', minOutAmount: '1492500' }),
        { status: 200, headers: { 'content-type': 'application/json' } },
      );
    },
  });
  await dflowBoundsAdapter.quote({ inputMint: WSOL_MINT, outputMint: USDC_MINT, amount: '10000000', slippageBps: 50 });
  await dflowBoundsAdapter.quote({ inputMint: WSOL_MINT, outputMint: USDC_MINT, amount: '10000000', slippageBps: 50, onlyDirectRoutes: true });
  assert.match(dflowUrls[0], /maxRouteLength=2/);
  assert.doesNotMatch(dflowUrls[1], /maxRouteLength=2/);
  assert.match(dflowUrls[1], /onlyDirectRoutes=true/);

  // Bedrock sanitizes NaN maxAccounts -> 28 and rejects malformed origRaw.inAmount fail-closed before network call
  let bedrockSanitizedUrl = '';
  let bedrockSwapCalls = 0;
  const bedrockHardened = createBedrockSwapAdapter({
    apiUrl: 'https://order-os.example.com',
    fetchImpl: async (url) => {
      const s = String(url);
      if (s.includes('/quote')) {
        bedrockSanitizedUrl = s;
        return new Response(
          JSON.stringify({ inputMint: WSOL_MINT, outputMint: USDC_MINT, inAmount: '10000000', outAmount: '1500000', otherAmountThreshold: '1492500' }),
          { status: 200, headers: { 'content-type': 'application/json' } },
        );
      }
      bedrockSwapCalls += 1;
      return new Response(JSON.stringify({ errorCode: 'BELOW_MIN_OUT' }), {
        status: 409,
        headers: { 'content-type': 'application/json' },
      });
    },
  });
  await bedrockHardened.quote({ inputMint: WSOL_MINT, outputMint: USDC_MINT, amount: '10000000', slippageBps: 50, maxAccounts: Number.NaN });
  assert.match(bedrockSanitizedUrl, /maxAccounts=28/);
  await assert.rejects(
    () =>
      bedrockHardened.swapInstructions({
        quoteResponse: { inputMint: WSOL_MINT, outputMint: USDC_MINT, inAmount: 'malformed', outAmount: '1500000', otherAmountThreshold: '1492500' },
        escrowPubkey: escrowPda,
        inputMint: WSOL_MINT,
        outputMint: USDC_MINT,
      }),
    /Invalid Bedrock quoteResponse: missing positive inAmount/,
  );
  assert.equal(bedrockSwapCalls, 0);

  assert.equal(typeof createDFlowSwapAdapter, 'function');
  assert.equal(typeof createOkxSwapAdapter, 'function');
  assert.equal(typeof createTitanSwapAdapter, 'function');
  assert.equal(typeof createBedrockSwapAdapter, 'function');
});

test('SDK hardening: non-enumerable secrets, custom adapter outAmount, OKX fail-closed, opaqueredirect, Fr & WSOL checks', async () => {
  const seed = new Uint8Array(32).fill(0x5a);
  const keys = deriveKeysFromSeed(seed);
  const fvk = exportFullViewingKey(keys);
  const sess = deriveDefiSessionKeypair(seed, 0);

  // 1. Secret properties are non-enumerable (Object.keys / spread safe) while directly readable
  for (const k of ['spendSk', 'spendSkBytes', 'nk', 'nkBytes', 'viewSk']) {
    assert.equal(Object.keys(keys).includes(k), false, `AudrenKeys.${k} must not be enumerable`);
    assert.ok(keys[k] !== undefined, `AudrenKeys.${k} must remain directly readable`);
  }
  assert.equal(Object.keys({ ...keys }).includes('spendSk'), false);
  for (const k of ['nk', 'viewSk']) {
    assert.equal(Object.keys(fvk).includes(k), false, `FullViewingKey.${k} must not be enumerable`);
    assert.ok(fvk[k] instanceof Uint8Array);
  }
  assert.equal(Object.keys(sess).includes('secretSeed'), false);
  assert.ok(sess.secretSeed instanceof Uint8Array);

  // 2. AudrenSwapRouter.quote isolates malformed custom adapter outAmount in 'auto' mode
  const router = new AudrenSwapRouter({ defaultProvider: 'auto' });
  router.register({
    id: 'badcustom',
    name: 'BadCustom',
    capabilities: { supportsFeeAccount: false, feeAccountStyle: 'none', supportsExcludeDexes: false, requiresEscrowAtQuote: false, maxAccountsSupported: false, prebuiltInstructions: false },
    isConfigured: () => true,
    quote: async () => ({
      provider: 'badcustom',
      inputMint: WSOL_MINT,
      outputMint: 'EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v',
      inAmount: '10000000',
      outAmount: 'not-a-bigint',
      otherAmountThreshold: '100',
      slippageBps: 50,
      priceImpactPct: null,
      routePlan: [],
      latencyMs: 1,
      rawQuote: {},
    }),
    swapInstructions: async () => { throw new Error('unused'); },
  });
  router.register({
    id: 'goodcustom',
    name: 'GoodCustom',
    capabilities: { supportsFeeAccount: false, feeAccountStyle: 'none', supportsExcludeDexes: false, requiresEscrowAtQuote: false, maxAccountsSupported: false, prebuiltInstructions: false },
    isConfigured: () => true,
    quote: async () => ({
      provider: 'goodcustom',
      inputMint: WSOL_MINT,
      outputMint: 'EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v',
      inAmount: '10000000',
      outAmount: '1500000',
      otherAmountThreshold: '1492500',
      slippageBps: 50,
      priceImpactPct: null,
      routePlan: [],
      latencyMs: 2,
      rawQuote: {},
    }),
    swapInstructions: async () => { throw new Error('unused'); },
  });
  const raced = await router.quote({
    provider: 'auto',
    inputMint: WSOL_MINT,
    outputMint: 'EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v',
    amount: '10000000',
    slippageBps: 50,
  });
  assert.equal(raced.winner.provider, 'goodcustom');
  assert.match(raced.candidates.find((c) => c.provider === 'badcustom')?.error ?? '', /invalid non-positive outAmount/);
  await assert.rejects(
    () => router.quote({ provider: 'badcustom', inputMint: WSOL_MINT, outputMint: 'EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v', amount: '10000000', slippageBps: 50 }),
    /invalid non-positive outAmount/,
  );

  // 3. OKX adapter fails closed if any instructionLists entry is malformed
  const escrowPda = deriveEscrowPdaSync(0, 0).address;
  const okxMalformed = createOkxSwapAdapter({
    apiKey: 'k',
    secretKey: 's',
    passphrase: 'p',
    fetchImpl: async () =>
      new Response(
        JSON.stringify({
          code: '0',
          data: [{
            routerResult: { toTokenAmount: '1500000', fromTokenAmount: '10000000' },
            instructionLists: [
              { programId: '6m2CDdhRgxpH4WjvdzxAYbGxwdGUz5MziiL5jek2kBma', accounts: [{ pubkey: escrowPda, isSigner: true, isWritable: true }], data: 'AQ==' },
              { programId: '', accounts: 'broken' },
            ],
          }],
        }),
        { status: 200, headers: { 'content-type': 'application/json' } },
      ),
  });
  await assert.rejects(
    () => okxMalformed.quote({ inputMint: WSOL_MINT, outputMint: 'EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v', amount: '10000000', slippageBps: 50, escrowPubkey: escrowPda }),
    /malformed instruction in instructionLists/,
  );

  // 4. Browser opaqueredirect response preserves UNEXPECTED_REDIRECT code on AudrenGatewayClient
  const opaqueResp = { type: 'opaqueredirect', status: 0, ok: false, body: { cancel: async () => {} } };
  const gwClient = new AudrenGatewayClient('https://gateway.example.invalid', { fetch: async () => opaqueResp });
  await assert.rejects(
    () => gwClient.getHealth(),
    (err) => err instanceof AudrenGatewayError && err.code === 'UNEXPECTED_REDIRECT',
  );

  // 5. Canonical BN254 Fr scalar check on buildDepositInstruction & WSOL unwrap check on buildTransactInstruction
  const nonCanonicalFr = new Uint8Array(32).fill(0xff);
  assert.throws(
    () =>
      buildDepositInstruction({
        poolId: 0,
        laneId: 0,
        depositor: escrowPda,
        nativeSol: true,
        amount: 1_000_000n,
        stealthOwner: nonCanonicalFr,
        blinding: new Uint8Array(32),
        memo: new Uint8Array(106),
        outSubSeq: 0n,
        outRootSeq: 0n,
        outMemoSeq: 0n,
      }),
    RangeError,
  );
  assert.throws(
    () =>
      buildTransactInstruction({
        poolId: 0,
        rootRingKind: 0,
        rootRingIdx: 0,
        outLaneId: 0,
        outputMask: 0,
        assetMode: ASSET_MODE_PUBLIC,
        unwrapWsol: true,
        publicOutflow: { mint: 'EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v', tokenProgram: CLASSIC_TOKEN_PROGRAM_ID },
        payer: escrowPda,
        proof192: new Uint8Array(192),
        nf0: new Uint8Array(32).fill(1),
        nf1: new Uint8Array(32).fill(2),
        cm0: new Uint8Array(32),
        cm1: new Uint8Array(32),
        cm2: new Uint8Array(32),
        publicAmountIn: 0n,
        publicAmountOut: 1_000_000n,
        recipient: escrowPda,
        relayerFeeAmount: 0n,
        memosBytes: new Uint8Array(0),
        outSubSeq: 0n,
        outRootSeq: 0n,
        outMemoSeq: 0n,
        outNfSeq: 0n,
      }),
    /unwrapWsol requires WSOL_MINT/,
  );

  // 6. Unopinionated coin selection & multi-note spend planner ([0.03, 0.02, 0.01] scenarios)
  const mintBytes = base58Decode('EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v');
  const mkNote = (laneId, leafIndex, amount) => ({
    poolId: 0,
    laneId,
    leafIndex: BigInt(leafIndex),
    globalLeafIndex: (BigInt(laneId) << 36n) | BigInt(leafIndex),
    mint: mintBytes,
    amount: BigInt(amount),
    tweak: new Uint8Array(32),
    blinding: new Uint8Array(32),
    stealthOwner: new Uint8Array(32),
    commitment: new Uint8Array(32),
    nullifier: new Uint8Array(32),
    paymentId: new Uint8Array(14),
    isDynamic: false,
    spent: false,
  });
  const fragNotes = [mkNote(0, 1, 30_000_000), mkNote(1, 2, 20_000_000), mkNote(2, 3, 10_000_000)];
  // 0.005 in default privacy mode opportunistically pairs 0.01 + 0.02 -> 2->1 consolidation
  const planSmall = planMultiNoteSpend(fragNotes, 5_000_000n);
  assert.equal(planSmall.status, 'ready');
  assert.equal(planSmall.inputs.length, 2);
  assert.equal(planSmall.totalInput, 30_000_000n);
  assert.equal(planSmall.changeAmount, 25_000_000n);
  // 0.005 in economy mode picks single 0.01 note (`omitNf1Recommended = true`)
  const planEcon = planMultiNoteSpend(fragNotes, 5_000_000n, { strategy: 'economy' });
  assert.equal(planEcon.status, 'ready');
  assert.equal(planEcon.inputs.length, 1);
  assert.equal(planEcon.totalInput, 10_000_000n);
  assert.equal(planEcon.omitNf1Recommended, true);
  // 0.045 fits in 1 tx via 0.03 + 0.02
  const planMid = planMultiNoteSpend(fragNotes, 45_000_000n);
  assert.equal(planMid.status, 'ready');
  assert.equal(planMid.totalInput, 50_000_000n);
  assert.equal(planMid.changeAmount, 5_000_000n);
  // 0.055 spans all 3 notes -> needs_consolidation with 1 merge pair [0.02, 0.01]
  const planBig = planMultiNoteSpend(fragNotes, 55_000_000n);
  assert.equal(planBig.status, 'needs_consolidation');
  assert.equal(planBig.mergePairs.length, 1);
  assert.equal(planBig.mergePairs[0][0].amount + planBig.mergePairs[0][1].amount, 30_000_000n);
  assert.equal(planBig.roundsNeeded, 1);
  assert.equal(planBig.maxSingleTxAmount, 50_000_000n);
  // 0.07 > 0.06 -> insufficient_balance
  const planInsuff = planMultiNoteSpend(fragNotes, 70_000_000n);
  assert.equal(planInsuff.status, 'insufficient_balance');
  assert.equal(planInsuff.deficit, 10_000_000n);
  assert.equal(selectInputNotes(fragNotes, 5_000_000n, { strategy: 'largest_first' })[0].amount, 30_000_000n);
  assert.equal(planConsolidationPairs(fragNotes).length, 1);

  // 7. Multi-hop intermediate escrow ATA discovery (e.g. DFlow 2-hop USDC -> WSOL -> JLP)
  const usdcMint = 'EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v';
  const jlpMint = '27G8MtK7VtTcCHkpASjSDdkWWYfoqT6ggEuKidVJidD4';
  const esc11 = deriveEscrowPdaSync(0, 11).address;
  const esc11WsolAta = deriveAssociatedTokenAddressSync(esc11, WSOL_MINT, CLASSIC_TOKEN_PROGRAM_ID).address;
  const esc11UsdcAta = deriveAssociatedTokenAddressSync(esc11, usdcMint, CLASSIC_TOKEN_PROGRAM_ID).address;
  const esc11JlpAta = deriveAssociatedTokenAddressSync(esc11, jlpMint, CLASSIC_TOKEN_PROGRAM_ID).address;
  const discoveredInterm = discoverIntermediateEscrowAtas({
    escrowPubkey: esc11,
    inputMint: usdcMint,
    outputMint: jlpMint,
    swapInstruction: {
      programId: AUDREN_AUDITED_SWAP_ROUTERS[1],
      accounts: [
        { pubkey: esc11, isSigner: true, isWritable: false },
        { pubkey: esc11UsdcAta, isSigner: false, isWritable: true },
        { pubkey: esc11WsolAta, isSigner: false, isWritable: true },
        { pubkey: esc11JlpAta, isSigner: false, isWritable: true },
      ],
      data: 'AQID',
    },
    quoteResponse: {
      routePlan: [
        { inputMint: usdcMint, outputMint: WSOL_MINT },
        { inputMint: WSOL_MINT, outputMint: jlpMint },
      ],
    },
  });
  assert.equal(discoveredInterm.length, 1);
  assert.equal(discoveredInterm[0].ata, esc11WsolAta);
  assert.equal(discoveredInterm[0].mint, WSOL_MINT);
  assert.equal(discoveredInterm[0].tokenProgram, CLASSIC_TOKEN_PROGRAM_ID);
});

test('v1.5.0 SDK hardening: AUD1RFD1 refund memos, neutral ExecViaEscrow flags, wallet-planner P0s, Token-2022 hooks, OKX/Bedrock & relay/store guards', async () => {
  const { sha256 } = await import('@noble/hashes/sha2.js');
  const utf8 = new TextEncoder();
  const sha256Labeled = (label, data) => {
    const lb = utf8.encode(label);
    const buf = new Uint8Array(lb.byteLength + data.byteLength);
    buf.set(lb, 0);
    buf.set(data, lb.byteLength);
    return sha256(buf);
  };

  // 1. AUD1RFD1 dynamic refund memo decryption + distinct Pass 1D dedup tag from AUD1DYN1
  const alice = deriveKeysFromSeed(new Uint8Array(32).fill(0x5a));
  const fvk = exportFullViewingKey(alice);
  const dyn = prepareDynamicNoteMemo(alice.viewPk, new Uint8Array(32).fill(0x6b));
  const mintOut = base58Decode(WSOL_MINT);
  const mintIn = new Uint8Array(32).fill(0xab);

  const dPlain = new Uint8Array(MEMO_CT_LEN);
  dPlain.set(utf8.encode(DYN_MEMO_MAGIC), 0);
  new DataView(dPlain.buffer).setBigUint64(8, 79_000_000n, true);
  dPlain.set(mintOut, 16);
  const dCt = new Uint8Array(MEMO_CT_LEN);
  for (let i = 0; i < MEMO_CT_LEN; i++) dCt[i] = dPlain[i] ^ dyn.dynMask72[i];
  const dCm = frToBeBytes(
    computeNoteCommitment(
      deriveStealthOwner(alice.spendPk, dyn.tweak),
      deriveAssetId(mintOut),
      79_000_000n,
      dyn.blinding,
    ),
  );

  const m0 = sha256Labeled(KDF_DOMAIN_REFUND_MASK_0, dyn.dynMask72);
  const m1 = sha256Labeled(KDF_DOMAIN_REFUND_MASK_1, dyn.dynMask72);
  const m2 = sha256Labeled(KDF_DOMAIN_REFUND_MASK_2, dyn.dynMask72);
  const rfdBlind = bytes32ToFrMasked(sha256Labeled(KDF_DOMAIN_REFUND_BLIND, frToBeBytes(dyn.blinding)));
  const rPlain = new Uint8Array(MEMO_CT_LEN);
  rPlain.set(utf8.encode(DYN_REFUND_MAGIC), 0);
  new DataView(rPlain.buffer).setBigUint64(8, 20_000_000n, true);
  rPlain.set(mintIn, 16);
  const rCt = new Uint8Array(MEMO_CT_LEN);
  for (let i = 0; i < 32; i++) {
    rCt[i] = rPlain[i] ^ m0[i];
    rCt[32 + i] = rPlain[32 + i] ^ m1[i];
  }
  for (let i = 0; i < 8; i++) rCt[64 + i] = rPlain[64 + i] ^ m2[i];
  const rCm = frToBeBytes(
    computeNoteCommitment(
      deriveStealthOwner(alice.spendPk, dyn.tweak),
      deriveAssetId(mintIn),
      20_000_000n,
      rfdBlind,
    ),
  );

  const vt = dyn.dynHead34.subarray(0, 2);
  const epk = dyn.dynHead34.subarray(2, 34);
  const decOut = tryDecryptAndVerifyMemoEntry(fvk, vt, epk, dCt, dCm);
  const decRfd = tryDecryptAndVerifyMemoEntry(fvk, vt, epk, rCt, rCm);
  assert.ok(decOut && decOut.isDynamic && decOut.amount === 79_000_000n && decOut.memoFlags === 0);
  assert.ok(decRfd && decRfd.isDynamic && decRfd.amount === 20_000_000n && decRfd.memoFlags === 1);
  assert.equal(decRfd.blinding, rfdBlind);
  const tagOut = computeMemoScanDedupTag(fvk, vt, epk, dCt);
  const tagRfd = computeMemoScanDedupTag(fvk, vt, epk, rCt);
  assert.ok(tagOut && tagRfd && Buffer.compare(tagOut, tagRfd) !== 0);

  // 2. Protocol-neutral v1.5.0 ExecViaEscrow flags & read-only GlobalRootHistory on zeroOutput
  const payer = base58Encode(new Uint8Array(32).fill(0x11));
  const routerProg = base58Encode(new Uint8Array(32).fill(0x22));
  const mintA = WSOL_MINT;
  const mintB = 'EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v';
  const assetA = frToBeBytes(deriveAssetId(base58Decode(mintA)));
  const assetB = frToBeBytes(deriveAssetId(base58Decode(mintB)));
  const esc0 = deriveEscrowPdaSync(0, 0).address;
  const actionAccs = [{ pubkey: esc0, isSigner: true, isWritable: false }];
  const prep = prepareExecViaEscrowAction({
    poolId: 0,
    shardId: 0,
    targetProgram: routerProg,
    inputMint: mintA,
    outputMint: mintB,
    actionAccounts: actionAccs,
    payer,
  });
  assert.equal(prep.routerAccounts[0].isSigner, false);
  assert.equal(prep.routerAccounts[0].isWritable, true);
  assert.throws(() =>
    prepareExecViaEscrowAction({
      poolId: 0,
      shardId: 0,
      targetProgram: AUDREN_PROGRAM_ID,
      inputMint: mintA,
      outputMint: mintB,
      actionAccounts: actionAccs,
    }),
  );

  const nf0 = new Uint8Array(32).fill(1);
  const nf1 = new Uint8Array(32);
  const cm0 = new Uint8Array(32).fill(2);
  const zeroIx = buildExecViaEscrowInstruction({
    payer,
    poolId: 0,
    rootRingKind: ROOT_RING_EPOCH,
    rootRingIdx: 0,
    outLaneId: 0,
    outSubSeq: 0n,
    outRootSeq: 0n,
    outMemoSeq: 0n,
    outNfSeq: 0n,
    escrowShard: 0,
    changeMask: 0,
    zeroOutput: true,
    nativeSolIn: true,
    inLeg: { mint: WSOL_MINT },
    outLeg: { mint: WSOL_MINT },
    relayerFeeAmount: 0n,
    proof192: new Uint8Array(192),
    nf0,
    nf1,
    cm0,
    cm1: new Uint8Array(32),
    cm2: new Uint8Array(32),
    amountIn: 100_000n,
    minAmountOut: 0n,
    outStealthOwner: new Uint8Array(32),
    outBlinding: new Uint8Array(32),
    dynMemoHead: new Uint8Array(34),
    dynMemoMask: new Uint8Array(72),
    routerProg,
    routerIxData: new Uint8Array([1, 2, 3]),
    routerAccounts: prep.routerAccounts,
    changeMemos: new Uint8Array(0),
  });
  assert.equal(zeroIx.accounts[2].isWritable, false, 'zeroOutput+changeMask=0+!refundLeftover -> GlobalRootHistory READ-ONLY');
  assert.equal(
    zeroIx.data[9],
    EXEC_FLAG_ZERO_OUTPUT | EXEC_FLAG_NATIVE_SOL_IN,
    'ExecViaEscrow flags byte carries ZERO_OUTPUT | NATIVE_SOL_IN',
  );
  // Same-mint non-zero-output with refundLeftover rejected pre-proving
  assert.throws(() =>
    computeExecCtxHash({
      poolId: 0,
      outLaneId: 0,
      escrowShard: 0,
      changeMask: 0,
      feeOnOutput: false,
      refundLeftover: true,
      assetIn: assetB,
      amountIn: 10_000n,
      relayerFeeAmount: 0n,
      assetOut: assetB,
      minAmountOut: 10_000n,
      routerProg,
      routerAccounts: prep.routerAccounts,
      outStealthOwner: new Uint8Array(32),
      outBlinding: frToBeBytes(1n),
      dynMemoHead: new Uint8Array(34),
      dynMemoMask: new Uint8Array(72),
      routerIxData: new Uint8Array([1]),
      changeMemos: new Uint8Array(0),
    }),
  );
  // Extended flags (NATIVE_SOL_OUT | SEPARATE_HOOK_ACCOUNTS) encode ext header + router account count
  const hookAcc = { pubkey: base58Encode(new Uint8Array(32).fill(0x55)), isSigner: true, isWritable: true };
  const extIx = buildExecViaEscrowInstruction({
    payer,
    poolId: 0,
    rootRingKind: ROOT_RING_EPOCH,
    rootRingIdx: 0,
    outLaneId: 0,
    outSubSeq: 0n,
    outRootSeq: 0n,
    outMemoSeq: 0n,
    outNfSeq: 0n,
    escrowShard: 0,
    changeMask: 0,
    refundLeftover: true,
    nativeSolOut: true,
    separateHookAccounts: true,
    hookAccounts: [hookAcc],
    inLeg: { mint: mintB },
    outLeg: { mint: WSOL_MINT },
    relayerFeeAmount: 0n,
    proof192: new Uint8Array(192),
    nf0,
    nf1,
    cm0,
    cm1: new Uint8Array(32),
    cm2: new Uint8Array(32),
    amountIn: 100_000n,
    minAmountOut: 90_000n,
    outStealthOwner: frToBeBytes(1n),
    outBlinding: frToBeBytes(2n),
    dynMemoHead: dyn.dynHead34,
    dynMemoMask: dyn.dynMask72,
    routerProg,
    routerIxData: new Uint8Array([9, 8]),
    routerAccounts: prep.routerAccounts,
    changeMemos: new Uint8Array(0),
  });
  assert.equal(extIx.data[9], EXEC_FLAG_REFUND_LEFTOVER | EXEC_FLAG_EXTENDED);
  assert.equal(extIx.data[560], EXEC_EXT_FLAG_NATIVE_SOL_OUT | EXEC_EXT_FLAG_SEPARATE_HOOK_ACCOUNTS);
  assert.equal(extIx.data[561], 1);
  assert.equal(extIx.accounts.at(-1).isSigner, false, 'hookAccounts must strip isSigner');

  // 3. wallet-planner P0s: filterNotesByMint (!spent), empty+required=0, duplicates, consolidationFeePerTx, U64_MAX
  const mkNote = (lane, leaf, amt, spent = false) => ({
    poolId: 0,
    laneId: lane,
    leafIndex: BigInt(leaf),
    globalLeafIndex: (BigInt(lane) << 36n) | BigInt(leaf),
    mint: base58Decode(mintB),
    amount: BigInt(amt),
    tweak: new Uint8Array(32),
    blinding: new Uint8Array(32),
    stealthOwner: new Uint8Array(32),
    commitment: new Uint8Array(32),
    nullifier: new Uint8Array(32),
    paymentId: new Uint8Array(14),
    isDynamic: false,
    spent,
  });
  const dupList = [mkNote(0, 1, 10_000_000), mkNote(0, 1, 10_000_000), mkNote(1, 2, 10_000_000, true)];
  assert.equal(filterNotesByMint(dupList, mintB).length, 2, 'filterNotesByMint filters spent');
  assert.equal(planMultiNoteSpend([], 0n).status, 'insufficient_balance');
  const selDup = selectInputNotes(dupList, 5_000_000n, { preferredNote: dupList[0] });
  assert.equal(selDup.length, 1, 'deduped single note never yields [note, undefined]');
  assert.equal(planMultiNoteSpend(dupList, 15_000_000n).status, 'insufficient_balance');
  const threeTens = [mkNote(0, 1, 10_000_000), mkNote(1, 2, 10_000_000), mkNote(2, 3, 10_000_000)];
  assert.equal(
    planMultiNoteSpend(threeTens, 28_000_000n, { consolidationFeePerTx: 5_000_000n }).status,
    'insufficient_balance',
  );
  const u64Huge = [mkNote(0, 1, (1n << 64n) - 2n), mkNote(1, 2, (1n << 64n) - 2n)];
  assert.equal(planConsolidationPairs(u64Huge).length, 0, 'skips u64-overflowing consolidation pairs');

  // 4. Token-2022 TransferHook TLV + deriveExtraAccountMetaListPda + computeExecRouterInputAmount
  const hookProg = base58Encode(new Uint8Array(32).fill(0x77));
  const t22HookMint = new Uint8Array(166 + 4 + 64);
  t22HookMint[165] = 1;
  new DataView(t22HookMint.buffer).setUint16(166, 14, true);
  new DataView(t22HookMint.buffer).setUint16(168, 64, true);
  t22HookMint.set(base58Decode(hookProg), 170 + 32);
  assert.equal(parseToken2022TransferHook(t22HookMint), hookProg);
  assert.ok(deriveExtraAccountMetaListPda(mintB, hookProg).address.length >= 32);
  assert.equal(computeExecRouterInputAmount(100_000n, null, 100n), 100_000n);

  // 5. AudrenGatewayClient baseUrl validation & ambiguous submit rejection + store.unspentNotes base58
  assert.throws(() => new AudrenGatewayClient('http://evil.example.com'));
  assert.throws(() => new AudrenGatewayClient('https://user:pass@gateway.audren.xyz'));
  assert.doesNotThrow(() => new AudrenGatewayClient('http://localhost:8787'));
  const rc = new AudrenGatewayClient('https://gateway.audren.xyz');
  await assert.rejects(() =>
    rc.submitRelayedInstruction({
      instructionDataB64: 'AQID',
      accounts: [],
      instructions: [{ instructionDataB64: 'AQID', accounts: [] }],
    }),
  );
  const st = new CompactWalletStore(0, 0n);
  st.notes.push(mkNote(0, 1, 500n));
  assert.equal(st.unspentNotes(mintB).length, 1, 'store.unspentNotes accepts base58 mint directly');
  assert.equal(st.unspentNotes(base58Decode(mintB)).length, 1, 'store.unspentNotes accepts Uint8Array mint');

  // 6. compileV1Message computeUnitLimit bounds (1..=1_400_000)
  assert.throws(() =>
    compileV1Message({
      feePayer: new Uint8Array(32).fill(1),
      recentBlockhash: new Uint8Array(32).fill(2),
      instructions: [{ programId: new Uint8Array(32).fill(3), accounts: [], data: new Uint8Array([1]) }],
      config: { computeUnitLimit: 0 },
    }),
  );
  assert.throws(() =>
    compileV1Message({
      feePayer: new Uint8Array(32).fill(1),
      recentBlockhash: new Uint8Array(32).fill(2),
      instructions: [{ programId: new Uint8Array(32).fill(3), accounts: [], data: new Uint8Array([1]) }],
      config: { computeUnitLimit: 1_400_001 },
    }),
  );
});

test('SDK v1.5.11 hardening: relay attribution, payment_id codecs/URI, portfolio holdings & VIP gateway helper', async () => {
  const {
    AudrenBalanceProofError,
    AudrenGatewayError,
    decodeAudrenProgramError,
    buildThresholdBalanceWitnesses,
    prepareHoldingsProof,
    verifyPortfolioHoldings,
  } = rootBarrel;
  const { provePortfolioHoldings } = await import('../dist/prover-entry.js');

  // 1. P1-1: decodeAudrenProgramError inspects AudrenGatewayError.details.logs to prevent Jupiter 6001 misattribution
  const jupErr = new AudrenGatewayError('Simulation failed: {"InstructionError":[0,{"Custom":6001}]}', {
    status: 400,
    code: 'SIMULATION_FAILED',
    details: {
      logs: [
        'Program JUP6LkbZbjS1jKKwapdHNy74zcZ3tLUZoi5QNyVTaV4 invoke [2]',
        'Program JUP6LkbZbjS1jKKwapdHNy74zcZ3tLUZoi5QNyVTaV4 failed: custom program error: 0x1771',
        `Program ${AUDREN_PROGRAM_ID} failed: custom program error: 0x1771`,
      ],
    },
  });
  assert.equal(decodeAudrenProgramError(jupErr), null, 'Jupiter Custom(6001) must never decode as Audren 6001');

  const audrenErr = new AudrenGatewayError('Simulation failed: {"InstructionError":[0,{"Custom":6012}]}', {
    status: 400,
    code: 'SIMULATION_FAILED',
    details: {
      logs: [`Program ${AUDREN_PROGRAM_ID} failed: custom program error: 0x177c`],
    },
  });
  assert.equal(decodeAudrenProgramError(audrenErr)?.code, 6012);

  // 2. P1-6: AudrenGatewayClient timeoutMs validation/clamping, strict holdingsProof validation, holdingsProof: null override & options on getStats
  assert.throws(() => new AudrenGatewayClient('https://gateway.audren.xyz', { timeoutMs: -1 }), RangeError);
  assert.throws(() => new AudrenGatewayClient('https://gateway.audren.xyz', { timeoutMs: Number.NaN }), RangeError);
  const clampedClient = new AudrenGatewayClient('https://gateway.audren.xyz', { timeoutMs: 9_999_999_999 });
  assert.equal(clampedClient.timeoutMs, 2_147_483_647);
  assert.throws(
    () => new AudrenGatewayClient('https://gateway.audren.xyz', { holdingsProof: 'not-a-valid-proof!!!' }),
    AudrenBalanceProofError,
  );
  assert.throws(
    () => new AudrenGatewayClient('https://gateway.audren.xyz', { holdingsProof: '   ' }),
    AudrenBalanceProofError,
  );

  // Build real 2-asset portfolio proofs (SOL + USDC) with WASM prover and test both verifyPortfolioHoldings & holdingsProof: null override
  const keys = deriveKeysFromSeed(new Uint8Array(32).fill(0x42));
  const usdcMint = 'EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v';
  const usdcBytes = base58Decode(usdcMint);
  const store = new CompactWalletStore(0, 0n);
  const tweak0 = frToBeBytes(101n);
  const blind0 = frToBeBytes(201n);
  const stealth0 = deriveStealthOwner(keys.spendPk, 101n);
  const cm0 = computeNoteCommitment(stealth0, deriveAssetId(WSOL_MINT_BYTES), 30_000_000_000n, 201n);
  const tweak1 = frToBeBytes(102n);
  const blind1 = frToBeBytes(202n);
  const stealth1 = deriveStealthOwner(keys.spendPk, 102n);
  const cm1 = computeNoteCommitment(stealth1, deriveAssetId(usdcBytes), 15_000_000_000n, 202n);

  store.notes.push(
    {
      poolId: 0,
      laneId: 0,
      leafIndex: 0n,
      globalLeafIndex: 0n,
      mint: WSOL_MINT_BYTES,
      amount: 30_000_000_000n,
      tweak: tweak0,
      blinding: blind0,
      stealthOwner: frToBeBytes(stealth0),
      commitment: frToBeBytes(cm0),
      nullifier: new Uint8Array(32),
      paymentId: new Uint8Array(14),
      isDynamic: false,
      spent: false,
    },
    {
      poolId: 0,
      laneId: 0,
      leafIndex: 1n,
      globalLeafIndex: 1n,
      mint: usdcBytes,
      amount: 15_000_000_000n,
      tweak: tweak1,
      blinding: blind1,
      stealthOwner: frToBeBytes(stealth1),
      commitment: frToBeBytes(cm1),
      nullifier: new Uint8Array(32),
      paymentId: new Uint8Array(14),
      isDynamic: false,
      spent: false,
    },
  );
  // Populate lane 0 frontier with leaves [cm0, cm1] and build matching GlobalRootHistory bytes
  store.lanes[0].frontierLeaves = [frToBeBytes(cm0), frToBeBytes(cm1)];
  store.lanes[0].nextMemoLeaf = 2n;
  let laneRoot0 = computeSubtree256Root([cm0, cm1], 2);
  for (let lvl = 4; lvl < 18; lvl++) {
    laneRoot0 = rootBarrel.poseidon4(
      laneRoot0,
      ZERO_HASHES_4ARY[lvl],
      ZERO_HASHES_4ARY[lvl],
      ZERO_HASHES_4ARY[lvl],
    );
  }
  const laneRoots = Array.from({ length: NUM_LANES }, (_, i) => (i === 0 ? laneRoot0 : ZERO_HASHES_4ARY[18]));
  const superRoot = computeSuperRoot4Ary(laneRoots);
  const superRootBytes = frToBeBytes(superRoot);
  const rhBuf = new Uint8Array(ROOT_HISTORY_LEN);
  rhBuf.set(enc.encode(ROOTS_MAGIC), RT_OFF_MAGIC);
  rhBuf[RT_OFF_VERSION] = PROTOCOL_VERSION;
  rhBuf[RT_OFF_BUMP] = 254;
  const rhDv = new DataView(rhBuf.buffer);
  rhDv.setUint32(RT_OFF_POOL_ID, 0, true);
  rhDv.setUint16(RT_OFF_SLOT_COUNT, 1, true);
  rhDv.setUint16(RT_OFF_EPOCH_COUNT, 1, true);
  rhDv.setBigUint64(RT_OFF_LATEST_SLOT, 120n, true);
  rhDv.setBigUint64(RT_OFF_STABLE_SLOT, 96n, true);
  rhDv.setBigUint64(RT_OFF_STABLE_EPOCH_ID, 3n, true);
  rhDv.setBigUint64(RT_OFF_EPOCH_INTERVAL, 32n, true);
  rhBuf.set(superRootBytes, RT_OFF_LATEST_SUPER_ROOT);
  rhBuf.set(superRootBytes, RT_OFF_STABLE_SUPER_ROOT);
  for (let l = 0; l < NUM_LANES; l++) {
    rhBuf.set(frToBeBytes(laneRoots[l]), RT_OFF_LATEST_LANE_ROOTS + l * 32);
    rhBuf.set(frToBeBytes(laneRoots[l]), RT_OFF_STABLE_LANE_ROOTS + l * 32);
    rhDv.setBigUint64(RT_OFF_LATEST_LANE_COUNTS + l * 8, l === 0 ? 2n : 0n, true);
    rhDv.setBigUint64(RT_OFF_STABLE_LANE_COUNTS + l * 8, l === 0 ? 2n : 0n, true);
  }
  rhBuf.set(superRootBytes, RT_OFF_SLOT_RING);
  rhDv.setBigUint64(RT_OFF_SLOT_RING + 32, 120n, true);
  rhBuf.set(superRootBytes, RT_OFF_EPOCH_RING);
  rhDv.setBigUint64(RT_OFF_EPOCH_RING + 32, 96n, true);
  const decodedRh = decodeGlobalRootHistory(rhBuf);

  // P1-7: filterNotesByMint accepts hex + throws RangeError on invalid mint
  assert.equal(filterNotesByMint(store.notes, Buffer.from(WSOL_MINT_BYTES).toString('hex')).length, 1);
  assert.throws(() => filterNotesByMint(store.notes, 'not-a-valid-mint!!!'), RangeError);

  // P1-6: prepareHoldingsProof rejects ttlSec <= 0 & wraps RPC errors in AudrenBalanceProofError('RPC_ERROR')
  const chal = new Uint8Array(32).fill(0x5a);
  await assert.rejects(
    () =>
      prepareHoldingsProof({
        keys,
        store,
        mint: WSOL_MINT,
        minThreshold: 1n,
        verifierDomain: 'portfolio.audren.xyz',
        challenge: chal,
        ttlSec: 0,
        rootHistory: decodedRh,
      }),
    (err) => err instanceof AudrenBalanceProofError && err.code === 'INVALID_FORMAT',
  );
  await assert.rejects(
    () =>
      prepareHoldingsProof({
        keys,
        store,
        mint: WSOL_MINT,
        minThreshold: 1n,
        verifierDomain: 'portfolio.audren.xyz',
        challenge: chal,
        fetchBatch: async () => {
          throw new Error('simulated RPC ECONNREFUSED');
        },
      }),
    (err) => err instanceof AudrenBalanceProofError && err.code === 'RPC_ERROR',
  );

  // P1-7: low-level buildThresholdBalanceWitnesses rejects spent / 0-amount notes
  const validPath = store.buildWitnessesForNotes([store.notes[0]], decodedRh).paths[0];
  assert.throws(
    () =>
      buildThresholdBalanceWitnesses({
        keys,
        mint: WSOL_MINT,
        minThreshold: 1n,
        verifierDomain: 'portfolio.audren.xyz',
        challenge: chal,
        subInputs: [
          {
            notes: [{ ...store.notes[0], spent: true }],
            merklePaths: [validPath],
            subThreshold: 1n,
            superRoot: superRootBytes,
            rootRingKind: ROOT_RING_EPOCH,
            rootRingIdx: 0,
          },
        ],
      }),
    (err) => err instanceof AudrenBalanceProofError && err.code === 'NOTE_SPENT',
  );

  // P1-7: buildDepositInstruction rejects amount === 0n; buildTransactInstruction rejects mismatched memosBytes length
  const validPayer = base58Encode(new Uint8Array(32).fill(7));
  assert.throws(
    () =>
      buildDepositInstruction({
        depositor: validPayer,
        poolId: 0,
        laneId: 0,
        subPageSeq: 0n,
        rootPageSeq: 0n,
        memoPageSeq: 0n,
        nativeSol: true,
        amount: 0n,
        stealthOwner: 1n,
        blinding: 2n,
        memo: new Uint8Array(MEMO_ENTRY_WIRE_LEN),
      }),
    RangeError,
  );
  assert.throws(
    () =>
      buildTransactInstruction({
        payer: validPayer,
        poolId: 0,
        rootRingKind: ROOT_RING_EPOCH,
        rootRingIdx: 0,
        outLaneId: 0,
        outSubSeq: 0n,
        outRootSeq: 0n,
        outMemoSeq: 0n,
        outNfSeq: 0n,
        outputMask: 0b111,
        assetMode: ASSET_MODE_PRIVATE,
        proof192: new Uint8Array(GROTH16_PROOF_LEN),
        nf0: new Uint8Array(32).fill(1),
        nf1: new Uint8Array(32).fill(2),
        cm0: new Uint8Array(32),
        cm1: new Uint8Array(32),
        cm2: new Uint8Array(32),
        publicAmountOut: 0n,
        relayerFeeAmount: 0n,
        memosBytes: new Uint8Array(MEMO_ENTRY_WIRE_LEN), // expected 3 * 106 = 318
      }),
    RangeError,
  );

  // P2-2: 1-call provePortfolioHoldings + verifyPortfolioHoldings (single RPC batch for 2 distinct mints!)
  const prover = await AudrenWasmProver.init();
  const portfolio = await provePortfolioHoldings(prover, {
    keys,
    store,
    rootHistory: decodedRh,
    verifierDomain: 'portfolio.audren.xyz',
    challenge: chal,
    expiresAtUnix: 2_000_000_000n,
    claims: [
      { mint: WSOL_MINT, minThreshold: 20_000_000_000n },
      { mint: usdcMint, minThreshold: 10_000_000_000n },
    ],
  });
  assert.equal(portfolio.proofs.length, 2);
  assert.equal(portfolio.headers.length, 2);
  assert.equal(portfolio.proofs[0].expiresAtUnix, 2_000_000_000);
  assert.equal(portfolio.proofs[1].expiresAtUnix, 2_000_000_000);

  let portfolioRpcBatches = 0;
  const verifiedPortfolio = await verifyPortfolioHoldings(
    portfolio.headers,
    {
      verifierDomain: 'portfolio.audren.xyz',
      challenge: chal,
      nowUnix: 1_900_000_000n,
      requireExpiry: true,
      claims: [
        { mint: WSOL_MINT, minThreshold: 20_000_000_000n },
        { mint: usdcMint, minThreshold: 10_000_000_000n },
      ],
    },
    {
      fetchMultipleAccountsWithOwner: async (addrs) => {
        portfolioRpcBatches += 1;
        return addrs.map((_, idx) => (idx === 0 ? { owner: AUDREN_PROGRAM_ID, data: rhBuf } : null));
      },
    },
  );
  assert.equal(portfolioRpcBatches, 1, 'verifyPortfolioHoldings must batch roots + all nullifiers in 1 RPC call');
  assert.equal(verifiedPortfolio.claims.length, 2);
  assert.equal(verifiedPortfolio.claims[0].provenThreshold, 20_000_000_000n);
  assert.equal(verifiedPortfolio.claims[1].provenThreshold, 10_000_000_000n);

  // P1-1: verifyPortfolioHoldings MUST fail closed on malformed fetchMultipleAccountsWithOwner entries
  await assert.rejects(
    () =>
      verifyPortfolioHoldings(
        portfolio.headers,
        {
          verifierDomain: 'portfolio.audren.xyz',
          challenge: chal,
          nowUnix: 1_900_000_000n,
          requireExpiry: true,
          claims: [
            { mint: WSOL_MINT, minThreshold: 20_000_000_000n },
            { mint: usdcMint, minThreshold: 10_000_000_000n },
          ],
        },
        {
          fetchMultipleAccountsWithOwner: async (addrs) =>
            addrs.map((_, idx) =>
              idx === 0
                ? { owner: AUDREN_PROGRAM_ID, data: rhBuf }
                : { owner: AUDREN_PROGRAM_ID, data: null },
            ),
        },
      ),
    (err) => err instanceof AudrenBalanceProofError && err.code === 'RPC_ERROR',
    'malformed null-data NullifierPDA entry must throw RPC_ERROR rather than silently passing as unspent',
  );

  // P1-2: provePortfolioHoldings rejects invalid poolId and programId with INVALID_FORMAT
  await assert.rejects(
    () =>
      provePortfolioHoldings(prover, {
        keys,
        store,
        poolId: -1,
        rootHistory: decodedRh,
        verifierDomain: 'portfolio.audren.xyz',
        challenge: chal,
        claims: [{ mint: WSOL_MINT, minThreshold: 1n }],
      }),
    (err) => err instanceof AudrenBalanceProofError && err.code === 'INVALID_FORMAT',
  );
  await assert.rejects(
    () =>
      provePortfolioHoldings(prover, {
        keys,
        store,
        programId: 'not-a-valid-program!!!',
        rootHistory: decodedRh,
        verifierDomain: 'portfolio.audren.xyz',
        challenge: chal,
        claims: [{ mint: WSOL_MINT, minThreshold: 1n }],
      }),
    (err) => err instanceof AudrenBalanceProofError && err.code === 'INVALID_FORMAT',
  );

  // P1-2: provePortfolioHoldings falls back to `confirmed` GlobalRootHistory for freshly confirmed 0-slot notes
  const emptyLaneRoots = Array.from({ length: NUM_LANES }, () => ZERO_HASHES_4ARY[18]);
  const emptySuperRootBytes = frToBeBytes(computeSuperRoot4Ary(emptyLaneRoots));
  const emptyRhBuf = new Uint8Array(rhBuf.length);
  emptyRhBuf.set(rhBuf);
  const emptyRhDv = new DataView(emptyRhBuf.buffer, emptyRhBuf.byteOffset, emptyRhBuf.byteLength);
  emptyRhDv.setBigUint64(RT_OFF_LATEST_SLOT, 96n, true);
  emptyRhDv.setBigUint64(RT_OFF_STABLE_SLOT, 96n, true);
  emptyRhBuf.set(emptySuperRootBytes, RT_OFF_LATEST_SUPER_ROOT);
  emptyRhBuf.set(emptySuperRootBytes, RT_OFF_STABLE_SUPER_ROOT);
  emptyRhBuf.set(frToBeBytes(ZERO_HASHES_4ARY[18]), RT_OFF_LATEST_LANE_ROOTS);
  emptyRhBuf.set(frToBeBytes(ZERO_HASHES_4ARY[18]), RT_OFF_STABLE_LANE_ROOTS);
  emptyRhDv.setBigUint64(RT_OFF_LATEST_LANE_COUNTS, 0n, true);
  emptyRhDv.setBigUint64(RT_OFF_STABLE_LANE_COUNTS, 0n, true);
  emptyRhBuf.set(emptySuperRootBytes, RT_OFF_SLOT_RING);
  emptyRhDv.setBigUint64(RT_OFF_SLOT_RING + 32, 96n, true);
  emptyRhBuf.set(emptySuperRootBytes, RT_OFF_EPOCH_RING);
  emptyRhDv.setBigUint64(RT_OFF_EPOCH_RING + 32, 96n, true);
  const emptyRhB64 = Buffer.from(emptyRhBuf).toString('base64');
  const fullRhB64 = Buffer.from(rhBuf).toString('base64');
  const httpMod = await import('node:http');
  const commitmentsSeen = [];
  const mockRpc = httpMod.createServer((req, res) => {
    let body = '';
    req.on('data', (c) => {
      body += c;
    });
    req.on('end', () => {
      const rpcReq = JSON.parse(body);
      const commitment = rpcReq.params?.[1]?.commitment ?? 'finalized';
      commitmentsSeen.push(commitment);
      const b64 = commitment === 'confirmed' ? fullRhB64 : emptyRhB64;
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(
        JSON.stringify({
          jsonrpc: '2.0',
          id: rpcReq.id ?? 1,
          result: { value: [{ owner: AUDREN_PROGRAM_ID, data: [b64, 'base64'] }] },
        }),
      );
    });
  });
  await new Promise((resolve) => mockRpc.listen(0, '127.0.0.1', resolve));
  try {
    const addr = mockRpc.address();
    const freshPortfolio = await provePortfolioHoldings(prover, {
      keys,
      store,
      rpcUrl: `http://127.0.0.1:${addr.port}`,
      verifierDomain: 'portfolio.audren.xyz',
      challenge: chal,
      expiresAtUnix: 2_000_000_000n,
      claims: [
        { mint: WSOL_MINT, minThreshold: 20_000_000_000n },
        { mint: usdcMint, minThreshold: 10_000_000_000n },
      ],
    });
    assert.equal(freshPortfolio.proofs.length, 2);
    assert.ok(
      commitmentsSeen.includes('confirmed'),
      'provePortfolioHoldings must fall back to confirmed GlobalRootHistory for freshly deposited notes',
    );
  } finally {
    await new Promise((resolve) => mockRpc.close(resolve));
  }

  // P1-6: holdingsProof: null clears constructor default header on per-request call + getStats accepts options
  let seenHeaders = null;
  const hdrClient = new AudrenGatewayClient('https://gateway.audren.xyz', {
    holdingsProof: portfolio.headers[0],
    fetch: async (_url, init) => {
      seenHeaders = new Headers(init?.headers);
      return new Response(JSON.stringify({ ok: true }), { status: 200 });
    },
  });
  await hdrClient.getStats();
  assert.equal(seenHeaders.get('x-audren-holdings-proof'), null, 'getStats must omit constructor holdingsProof');
  await hdrClient.getFeeQuote({ op: 'transfer' });
  assert.equal(seenHeaders.get('x-audren-holdings-proof'), portfolio.headers[0]);
  await hdrClient.getFeeQuote({ op: 'transfer' }, { holdingsProof: null });
  assert.equal(seenHeaders.get('x-audren-holdings-proof'), null, 'holdingsProof: null must clear constructor default');

  // v1.5.11: Encrypted 14 B paymentId codecs, merchant URI, store.notesByPaymentId, subaccount FVK, Mode 1 privacy boundary & proveHoldingsForGateway
  const invBytes = encodePaymentId('INV-2026-0042');
  assert.equal(invBytes.byteLength, 14);
  assert.equal(isZeroPaymentId(invBytes), false);
  assert.equal(decodePaymentIdUtf8(invBytes), 'INV-2026-0042');
  assert.equal(formatPaymentId(invBytes), 'INV-2026-0042');
  assert.throws(() => encodePaymentIdUtf8('0123456789abcde'), RangeError); // 15 bytes
  assert.throws(() => encodePaymentIdUtf8('INV\0BAD'), RangeError);
  assert.throws(() => encodePaymentIdUtf8('INV\n1'), RangeError); // ASCII control chars rejected
  assert.throws(() => encodePaymentIdUtf8('A'.repeat(1_000_000)), RangeError); // fast DoS guard
  const hexPid = encodePaymentId('0xdeadbeef0102');
  assert.equal(decodePaymentIdUtf8(hexPid), null);
  assert.equal(formatPaymentId(hexPid), '0xdeadbeef01020000000000000000');
  assert.throws(() => encodePaymentIdHex('0x123'), RangeError);
  assert.equal(formatPaymentId(new Uint8Array(14)), null);

  // Merchant sub-account #2 FVK + audren: URI + deep-link round-trip + lossless 0x/whitespace + fragment/memo fallback
  const merchantSeed = new Uint8Array(32).fill(0x7c);
  const merchantKeys = deriveSubaccountKeys(merchantSeed, 2);
  const merchantFvk = exportSubaccountFullViewingKey(merchantSeed, 2);
  assert.deepEqual(merchantFvk.spendPk, exportFullViewingKey(merchantKeys).spendPk);
  assert.deepEqual(merchantFvk.nk, exportFullViewingKey(merchantKeys).nk);
  const payUri = buildAudrenPaymentUri({
    address: merchantKeys.address,
    mint: WSOL_MINT,
    amount: 500_000_000n,
    paymentId: 'INV-2026-0042',
    label: 'Acme Coffee',
  });
  assert.ok(payUri.startsWith(`audren:${merchantKeys.address}?`));
  const parsedUri = parseAudrenPaymentUri(payUri);
  assert.equal(parsedUri.address, merchantKeys.address);
  assert.equal(parsedUri.mint, WSOL_MINT);
  assert.equal(parsedUri.amount, 500_000_000n);
  assert.equal(parsedUri.paymentIdDisplay, 'INV-2026-0042');
  assert.equal(parsedUri.label, 'Acme Coffee');
  // Lossless URI round-trip for UTF-8 memos starting with 0x or containing trailing spaces
  for (const edgeText of ['0x1234', '0xAlice', 'INV-1 ']) {
    const rawBytes = encodePaymentIdUtf8(edgeText);
    const edgeUri = buildAudrenPaymentUri({ address: merchantKeys.address, paymentId: rawBytes });
    const reparsed = parseAudrenPaymentUri(edgeUri);
    assert.deepEqual(reparsed.paymentIdBytes, rawBytes);
    assert.equal(reparsed.paymentIdDisplay, edgeText);
  }
  // Fragment stripping & empty paymentId falling back to memo
  const fragParsed = parseAudrenPaymentUri(`audren:${merchantKeys.address.toUpperCase()}?paymentId=&memo=INV-FRAG#top`);
  assert.equal(fragParsed.address, merchantKeys.address);
  assert.equal(fragParsed.paymentIdDisplay, 'INV-FRAG');
  assert.throws(() => buildAudrenPaymentUri({ address: merchantKeys.address, amount: '9'.repeat(100) }), RangeError);
  const parsedWebLink = parseAudrenPaymentUri(
    `https://audren.xyz/demo/?to=${merchantKeys.address}&memo=INV-2026-0042&amount=500000000&mint=${WSOL_MINT}`,
  );
  assert.equal(parsedWebLink.address, merchantKeys.address);
  assert.equal(parsedWebLink.paymentIdDisplay, 'INV-2026-0042');
  assert.throws(() => parseAudrenPaymentUri('audren:not-a-valid-address'), Error);

  const encInv = encryptNoteMemo(
    merchantKeys.viewPk,
    new Uint8Array(32).fill(0x88),
    500_000_000n,
    WSOL_MINT_BYTES,
    parsedUri.paymentIdBytes,
  );
  const invCm = computeNoteCommitment(
    deriveStealthOwner(merchantKeys.spendPk, encInv.tweak),
    deriveAssetId(WSOL_MINT_BYTES),
    500_000_000n,
    encInv.blinding,
  );
  const invCmBytes = frToBeBytes(invCm);
  const merchStore = new CompactWalletStore(0, 0n);
  const decInv = tryDecryptAndVerifyMemo(merchantFvk, encInv.memo, invCmBytes);
  assert.ok(decInv);
  assert.equal(formatPaymentId(decInv.paymentId), 'INV-2026-0042');
  merchStore.recordVerifiedMemo({
    fvk: merchantFvk,
    laneId: 0,
    leafIdx: 0n,
    decrypted: decInv,
    cmBe: invCmBytes,
  });
  assert.equal(merchStore.notesByPaymentId('INV-2026-0042').length, 1);
  assert.equal(merchStore.notesByPaymentId('INV-OTHER').length, 0);
  // Mode 1 SelectiveDisclosureProof proves amount/mint WITHOUT leaking paymentId
  const mode1 = exportSelectiveDisclosureProof(merchStore.notes[0]);
  assert.equal('paymentId' in mode1, false, 'Mode 1 receipt must NOT expose private paymentId');
  assert.equal(verifySelectiveDisclosureProof(mode1, invCmBytes), true);

  // 1-call proveHoldingsForGateway auto-discovers policy.holdingsGate and proves VIP header
  const fakeGwInfo = {
    ok: true,
    cluster: 'mainnet',
    programId: AUDREN_PROGRAM_ID,
    relayerPubkey: validPayer,
    balanceSol: null,
    rentSchedule: null,
    policy: {
      holdingsGate: {
        mode: 'sponsor_if_proven',
        mint: WSOL_MINT,
        minThreshold: '20000000000',
        verifierDomain: 'vip.gateway.example',
        poolId: 0,
        requireExpiry: true,
        challengeBucketSec: 300,
        grantFeeExempt: true,
        tierLabel: 'VIP ≥ 20 SOL',
      },
    },
  };
  const vipRes = await proveHoldingsForGateway(prover, fakeGwInfo, {
    keys,
    store,
    rootHistory: decodedRh,
    gatewayUrl: 'https://relay.gateway.example',
    nowUnixSec: 1_900_000_000,
    expectedVerifierDomain: 'vip.gateway.example',
  });
  assert.equal(vipRes.policy.tierLabel, 'VIP ≥ 20 SOL');
  assert.equal(vipRes.proof.verifierDomain, 'vip.gateway.example');
  assert.equal(vipRes.proof.expiresAtUnix, 1_900_000_300, 'nowUnixSec must align default proof expiry');
  assert.ok(vipRes.header.length > 100);

  // Cross-domain VIP proof harvesting defense + require_proof mode parity
  const evilGwInfo = {
    ...fakeGwInfo,
    policy: {
      holdingsGate: {
        ...fakeGwInfo.policy.holdingsGate,
        mode: 'require_proof',
        verifierDomain: 'vip.victim.xyz',
      },
    },
  };
  await assert.rejects(
    () =>
      proveHoldingsForGateway(prover, evilGwInfo, {
        keys,
        store,
        rootHistory: decodedRh,
        gatewayUrl: 'https://evil.workers.dev',
        nowUnixSec: 1_900_000_000,
      }),
    (err) => err instanceof AudrenBalanceProofError && err.code === 'INVALID_FORMAT',
  );
  await assert.rejects(
    () =>
      proveHoldingsForGateway(prover, null, {
        keys,
        store,
        rootHistory: decodedRh,
      }),
    (err) => err instanceof AudrenBalanceProofError && err.code === 'INVALID_FORMAT',
  );
  // Same-apex Gateway URL (relay.victim.xyz -> victim.xyz) is allowed cleanly
  const sameApexInfo = {
    ...evilGwInfo,
    policy: {
      holdingsGate: {
        ...evilGwInfo.policy.holdingsGate,
        verifierDomain: 'victim.xyz',
      },
    },
  };
  const sameApexRes = await proveHoldingsForGateway(prover, sameApexInfo, {
    keys,
    store,
    rootHistory: decodedRh,
    gatewayUrl: 'https://relay.victim.xyz',
    nowUnixSec: 1_900_000_000,
  });
  assert.equal(sameApexRes.policy.mode, 'require_proof');
  assert.equal(sameApexRes.proof.verifierDomain, 'victim.xyz');

  // proveHoldingsForGateway forwards options.cluster to gateway.getInfo(cluster)
  let capturedCluster = null;
  const mockClusterGw = {
    baseUrl: 'https://relay.victim.xyz',
    async getInfo(cluster) {
      capturedCluster = cluster;
      return sameApexInfo;
    },
  };
  await proveHoldingsForGateway(prover, mockClusterGw, {
    keys,
    store,
    rootHistory: decodedRh,
    cluster: 'devnet',
    nowUnixSec: 1_900_000_000,
  });
  assert.equal(capturedCluster, 'devnet');
});

test('AudrenGatewayClient privacy header isolation, proof validation, admin refill, bigint args & error getters', async () => {
  const { AudrenBalanceProofError, encodeBalanceProofHeader } = await import('../dist/index.js');
  assert.equal(AUDREN_DEFAULT_GATEWAY_URL, 'https://gateway.audren.xyz');

  // encodeBalanceProofHeader & AudrenGatewayClient reject malformed JSON/object proofs fail-fast
  assert.throws(
    () => encodeBalanceProofHeader({}),
    (err) => err instanceof AudrenBalanceProofError && err.code === 'INVALID_FORMAT',
  );
  assert.throws(
    () => new AudrenGatewayClient('https://gateway.example', { holdingsProof: '{"foo":"bar"}' }),
    (err) => err instanceof AudrenBalanceProofError && err.code === 'INVALID_FORMAT',
  );
  assert.throws(
    () => new AudrenGatewayClient('https://gateway.example', { holdingsProof: {} }),
    (err) => err instanceof AudrenBalanceProofError && err.code === 'INVALID_FORMAT',
  );

  const sampleProofObj = {
    schema: 'audren-balance-proof/v1',
    programId: AUDREN_PROGRAM_ID,
    poolId: 0,
    vkId: 0,
    mint: WSOL_MINT,
    minThreshold: '1000',
    verifierDomain: 'gateway.example',
    challengeHex: '11'.repeat(32),
    expiresAtUnix: 1_900_000_000,
    proofs: [],
  };
  const validHeader = encodeBalanceProofHeader(sampleProofObj);

  const calls = [];
  const mockFetch = async (url, init) => {
    const h = {};
    if (init?.headers) {
      new Headers(init.headers).forEach((v, k) => {
        h[k.toLowerCase()] = v;
      });
    }
    calls.push({ url: String(url), method: init?.method ?? 'GET', headers: h, body: init?.body });
    if (String(url).includes('/v1/admin/refill')) {
      return new Response(JSON.stringify({ ok: true, cluster: 'mainnet', results: [] }), {
        status: 200,
        headers: { 'content-type': 'application/json' },
      });
    }
    if (String(url).includes('/v1/stats')) {
      return new Response(
        JSON.stringify({
          ok: true,
          cluster: 'mainnet',
          stats: {
            utcDay: '2026-12-02',
            totalTxs: 1,
            sponsoredTxs: 0,
            selfPayingTxs: 1,
            exemptTxs: 0,
            sponsoredLamports: '0',
            dailyBudgetLamports: '100000000',
            burnedRevertLamports: '0',
            revertCount: 0,
            activeInflightNullifiers: 0,
            pendingBroadcasts: 0,
          },
        }),
        { status: 200, headers: { 'content-type': 'application/json' } },
      );
    }
    if (String(url).includes('/v1/relay/submit')) {
      return new Response(
        JSON.stringify({ message: 'Holdings proof required', code: 'HOLDINGS_PROOF_REQUIRED' }),
        {
          status: 403,
          headers: {
            'content-type': 'application/json',
            'x-audren-holdings-challenge': 'ab'.repeat(32),
            'payment-required': 'x402-v1',
          },
        },
      );
    }
    return new Response(JSON.stringify({ ok: true }), {
      status: 200,
      headers: { 'content-type': 'application/json' },
    });
  };

  const gw = new AudrenGatewayClient('https://gateway.example', {
    apiKey: 'ak_secret',
    bearerToken: 'tok_secret',
    holdingsProof: sampleProofObj,
    fetch: mockFetch,
  });

  // 1. getHealth() omits constructor apiKey, bearerToken, and holdingsProof
  await gw.getHealth();
  assert.equal(calls[0].headers['x-api-key'], undefined);
  assert.equal(calls[0].headers['authorization'], undefined);
  assert.equal(calls[0].headers['x-audren-holdings-proof'], undefined);

  // Explicit per-request override still works on getHealth()
  await gw.getHealth({ apiKey: 'explicit_key' });
  assert.equal(calls[1].headers['x-api-key'], 'explicit_key');
  assert.equal(calls[1].headers['x-audren-holdings-proof'], undefined);

  // 2. getInfo() keeps apiKey/bearerToken (for REQUIRE_AUTH_ON_INFO), omits constructor holdingsProof
  await gw.getInfo('mainnet');
  assert.equal(calls[2].headers['x-api-key'], 'ak_secret');
  assert.equal(calls[2].headers['authorization'], 'Bearer tok_secret');
  assert.equal(calls[2].headers['x-audren-holdings-proof'], undefined);

  // Explicit per-request holdingsProof is honored on getInfo()
  await gw.getInfo('mainnet', { holdingsProof: validHeader });
  assert.equal(calls[3].headers['x-audren-holdings-proof'], validHeader);

  // 3. getStats() & postAdminRefill() omit constructor holdingsProof and send Bearer auth
  const stats = await gw.getStats();
  assert.equal(stats.ok, true);
  assert.equal(calls[4].headers['authorization'], 'Bearer tok_secret');
  assert.equal(calls[4].headers['x-audren-holdings-proof'], undefined);

  const refill = await gw.postAdminRefill({ bearerToken: 'admin_tok' });
  assert.equal(refill.ok, true);
  assert.equal(calls[5].method, 'POST');
  assert.equal(calls[5].headers['authorization'], 'Bearer admin_tok');
  assert.equal(calls[5].headers['x-audren-holdings-proof'], undefined);

  // 4. getFeeQuote() includes constructor holdingsProof & serializes bigint amount cleanly
  await gw.getFeeQuote({ op: 'withdraw', mint: WSOL_MINT, amount: 500_000_000n });
  assert.equal(calls[6].headers['x-audren-holdings-proof'], validHeader);
  assert.match(calls[6].url, /amount=500000000/);

  // 5. submitRelayedInstruction() serializes bigint priorityFeeLamports & exposes holdingsChallenge/paymentRequired + message fallback
  await assert.rejects(
    () =>
      gw.submitRelayedInstruction(
        {
          instructionDataB64: 'AA==',
          accounts: [],
          priorityFeeLamports: 12_345n,
        },
        { holdingsProof: null },
      ),
    (err) => {
      assert.ok(err instanceof AudrenGatewayError);
      assert.equal(err.status, 403);
      assert.equal(err.code, 'HOLDINGS_PROOF_REQUIRED');
      assert.equal(err.message, 'Holdings proof required');
      assert.equal(err.holdingsChallenge, 'ab'.repeat(32));
      assert.equal(err.paymentRequired, 'x402-v1');
      return true;
    },
  );
  assert.equal(calls[7].headers['x-audren-holdings-proof'], undefined);
  assert.equal(JSON.parse(calls[7].body).priorityFeeLamports, '12345');
});

test('v1.6.0 Track 1 (Blast-Radius Protection) & Track 2 (PQ Self-Memos & nk-rooted HRW) end-to-end', async () => {
  // 1. Track 1 constants, error decoding, UpdatePool actions 4 & 5, Tag 9 TripSoundnessCanary, & VaultGuard math
  assert.equal(INSTRUCTION_COUNT, 11);
  assert.equal(PAUSE_OPEN, 0);
  assert.equal(PAUSE_SOFT, 1);
  assert.equal(PAUSE_HARD_FREEZE, 2);
  assert.equal(TAG_TRIP_SOUNDNESS_CANARY, 9);
  assert.equal(recommendedCuLimitTripSoundnessCanary(), CU_LIMIT_TRIP_SOUNDNESS_CANARY);
  assert.equal(AUDREN_ERRORS[6033], 'OutflowCapExceeded');
  const err6033 = decodeAudrenProgramError({ InstructionError: [0, { Custom: 6033 }] });
  assert.equal(err6033?.code, 6033);
  assert.equal(err6033?.name, 'OutflowCapExceeded');

  const signer = base58Encode(new Uint8Array(32).fill(0x21));
  const guardian = base58Encode(new Uint8Array(32).fill(0x22));
  const updGuardian = buildUpdatePoolInstruction({
    signer,
    poolId: 0,
    action: { kind: 'setGuardian', guardian },
  });
  assert.equal(updGuardian.data[0], TAG_UPDATE_POOL);
  assert.equal(updGuardian.data[5], UPDATE_POOL_SET_GUARDIAN);
  assert.equal(updGuardian.data.byteLength, 38);
  assert.equal(updGuardian.accounts.length, 4);
  assert.equal(updGuardian.accounts[2].pubkey, deriveGuardianPdaSync(0).address);

  const updGuard = buildUpdatePoolInstruction({
    signer,
    poolId: 0,
    action: {
      kind: 'setVaultGuard',
      mint: WSOL_MINT,
      enabled: true,
      maxOutflow: 10_000_000_000n,
      windowSlots: 150n,
      maxSingleTx: 5_000_000_000n,
      resetUsed: true,
    },
  });
  assert.equal(updGuard.data[5], UPDATE_POOL_SET_VAULT_GUARD);
  assert.equal(updGuard.data.byteLength, 32);
  assert.equal(updGuard.accounts.length, 5);
  assert.equal(updGuard.accounts[2].pubkey, deriveVaultGuardPdaSync(0, WSOL_MINT).address);
  assert.equal(updGuard.accounts[2].isWritable, true);
  assert.equal(updGuard.accounts[3].pubkey, WSOL_MINT);
  assert.equal(updGuard.accounts[3].isWritable, false);
  assert.throws(
    () =>
      buildUpdatePoolInstruction({
        signer: 'not-a-valid-base58-pubkey',
        poolId: 0,
        action: { kind: 'acceptAuthority' },
      }),
    /Invalid base58/i,
  );
  // Uint8Array mint accepted symmetrically with setGuardian.guardian
  const updGuardBytes = buildUpdatePoolInstruction({
    signer,
    poolId: 0,
    action: {
      kind: 'setVaultGuard',
      mint: base58Decode(WSOL_MINT),
      enabled: true,
      maxOutflow: 10_000_000_000n,
      windowSlots: 150n,
      maxSingleTx: 5_000_000_000n,
      resetUsed: true,
    },
  });
  assert.equal(updGuardBytes.accounts[2].pubkey, updGuard.accounts[2].pubkey);
  assert.equal(updGuardBytes.accounts[3].pubkey, WSOL_MINT);

  assert.throws(
    () =>
      buildUpdatePoolInstruction({
        signer,
        poolId: 0,
        action: {
          kind: 'setVaultGuard',
          mint: WSOL_MINT,
          enabled: true,
          maxOutflow: 1_000n,
          windowSlots: 100n,
          maxSingleTx: 1_001n,
        },
      }),
    RangeError,
  );

  // VaultGuard rolling bucket math: exact div_ceil anti-replay when maxOutflow > windowSlots
  const fastGuard = {
    enabled: true,
    maxOutflow: 10_000n,
    windowSlots: 100n,
    usedOutflow: 5_000n,
    lastSlot: 1_000n,
    maxSingleTx: 4_000n,
  };
  assert.equal(evaluateVaultGuardOutflow(fastGuard, 4_001n, 1_001n), null); // exceeds maxSingleTx
  const step1 = evaluateVaultGuardOutflow(fastGuard, 100n, 1_001n);
  assert.deepEqual(step1, { usedOutflow: 5_000n, lastSlot: 1_001n }); // recovered 100, consumed 1 slot
  const step2 = evaluateVaultGuardOutflow(
    { ...fastGuard, usedOutflow: step1.usedOutflow, lastSlot: step1.lastSlot },
    100n,
    1_001n,
  );
  assert.deepEqual(step2, { usedOutflow: 5_100n, lastSlot: 1_001n }); // same slot recovers 0 (no replay!)

  // Tag 9 TripSoundnessCanary builder & public input
  const canaryPi = computeSoundnessCanaryPublicInput(AUDREN_PROGRAM_ID, 0, 0);
  assert.equal(canaryPi.byteLength, 32);
  assert.equal(isCanonicalFr(canaryPi), true);
  const canaryIx = buildTripSoundnessCanaryInstruction({
    poolId: 0,
    vkId: 0,
    proof192: new Uint8Array(192).fill(0x5a),
  });
  assert.equal(canaryIx.data[0], TAG_TRIP_SOUNDNESS_CANARY);
  assert.equal(canaryIx.data.byteLength, 198);
  assert.equal(canaryIx.accounts.length, 1);
  assert.equal(canaryIx.accounts[0].pubkey, derivePoolPdaSync(0).address);
  assert.equal(canaryIx.accounts[0].isWritable, true);

  // prepareExecViaEscrowAction forbids guardianPda, vaultGuardIn, and vaultGuardOut
  const routerProg = base58Encode(new Uint8Array(32).fill(0x77));
  const usdcMint = 'EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v';
  for (const forbiddenAcc of [
    deriveGuardianPdaSync(0).address,
    deriveVaultGuardPdaSync(0, WSOL_MINT).address,
    deriveVaultGuardPdaSync(0, usdcMint).address,
  ]) {
    assert.throws(
      () =>
        prepareExecViaEscrowAction({
          poolId: 0,
          shardId: 0,
          targetProgram: routerProg,
          inputMint: WSOL_MINT,
          outputMint: usdcMint,
          actionAccounts: [{ pubkey: forbiddenAcc, isSigner: false, isWritable: false }],
        }),
      /forbidden Audren/,
    );
  }

  // 2. Track 2: PQ symmetric self-memos, non-canonical u >= p rejection on symmetric branch,
  //    low-order rejection, invalid/zero nk rejection, and upfront zero-RPC validation
  const alice = deriveKeysFromSeed(new Uint8Array(32).fill(0x71));
  const bob = deriveKeysFromSeed(new Uint8Array(32).fill(0x72));
  const aliceFvk = exportFullViewingKey(alice);
  const bobFvk = exportFullViewingKey(bob);

  assert.throws(() => validateNk(new Uint8Array(32)), RangeError);
  assert.throws(() => validateNk(new Uint8Array(32).fill(0xff)), RangeError);
  assert.throws(() => deriveSelfMemoKey(new Uint8Array(32)), RangeError);
  assert.throws(() => deriveDecoyKey(new Uint8Array(32)), RangeError);

  const pid = encodePaymentId('SELF-01');
  const sEnc = encryptSelfNoteMemo(
    alice.nkBytes,
    new Uint8Array(32).fill(0x33),
    777_000n,
    WSOL_MINT_BYTES,
    pid,
  );
  const sCm = frToBeBytes(
    computeNoteCommitment(
      deriveStealthOwner(alice.spendPk, sEnc.tweak),
      deriveAssetId(WSOL_MINT_BYTES),
      777_000n,
      sEnc.blinding,
    ),
  );
  assert.equal(checkMemoViewTag(aliceFvk, sEnc.memo.subarray(0, 2), sEnc.memo.subarray(2, 34)), true);
  assert.ok(
    computeMemoScanDedupTag(
      aliceFvk,
      sEnc.memo.subarray(0, 2),
      sEnc.memo.subarray(2, 34),
      sEnc.memo.subarray(34),
    ),
  );
  const sDec = tryDecryptAndVerifyMemo(aliceFvk, sEnc.memo, sCm);
  assert.ok(sDec && sDec.amount === 777_000n && formatPaymentId(sDec.paymentId) === 'SELF-01');
  assert.equal(tryDecryptAndVerifyMemo(bobFvk, sEnc.memo, sCm), null);

  // Bit-255 set on epk makes u >= 2^255 - 19 -> symmetric branch MUST reject it!
  const bit255Memo = sEnc.memo.slice();
  bit255Memo[2 + 31] |= 0x80;
  assert.equal(tryDecryptAndVerifyMemo(aliceFvk, bit255Memo, sCm), null);

  // Zero nk in FVK MUST fail closed (false / null) on all memo helpers & reject before any RPC
  const zeroNkFvk = { ...aliceFvk, nk: new Uint8Array(32) };
  assert.equal(checkMemoViewTag(zeroNkFvk, sEnc.memo.subarray(0, 2), sEnc.memo.subarray(2, 34)), false);
  assert.equal(tryDecryptAndVerifyMemo(zeroNkFvk, sEnc.memo, sCm), null);
  let rpcCalled = false;
  await assert.rejects(
    () =>
      syncCompactStoreWithRpc({
        store: new CompactWalletStore(0, 0n),
        fvk: zeroNkFvk,
        fetchBatch: async () => {
          rpcCalled = true;
          return [];
        },
      }),
    RangeError,
  );
  assert.equal(rpcCalled, false, 'invalid nk must fail BEFORE issuing any RPC');
  await assert.rejects(
    () =>
      reconstructWitness({
        fetchBatch: async () => {
          rpcCalled = true;
          return [];
        },
        poolId: 0,
        laneId: 0,
        leafIdx: 0n,
        privacyMode: 'strict',
        nk: new Uint8Array(32),
      }),
    RangeError,
  );
  assert.equal(rpcCalled, false, 'invalid nk in reconstructWitness must fail BEFORE issuing any RPC');

  // Dynamic self-memo roundtrip (AUD1DYN1)
  const sDyn = prepareDynamicSelfNoteMemo(alice.nkBytes, new Uint8Array(32).fill(0x44));
  const dPlain = new Uint8Array(MEMO_CT_LEN);
  dPlain.set(new TextEncoder().encode(DYN_MEMO_MAGIC), 0);
  new DataView(dPlain.buffer).setBigUint64(8, 99_000n, true);
  dPlain.set(WSOL_MINT_BYTES, 16);
  const dCt = new Uint8Array(MEMO_CT_LEN);
  for (let i = 0; i < MEMO_CT_LEN; i++) dCt[i] = dPlain[i] ^ sDyn.dynMask72[i];
  const dMemo = new Uint8Array(MEMO_ENTRY_WIRE_LEN);
  dMemo.set(sDyn.dynHead34, 0);
  dMemo.set(dCt, 34);
  const dCm = frToBeBytes(
    computeNoteCommitment(
      deriveStealthOwner(alice.spendPk, sDyn.tweak),
      deriveAssetId(WSOL_MINT_BYTES),
      99_000n,
      sDyn.blinding,
    ),
  );
  const dDec = tryDecryptAndVerifyMemo(aliceFvk, dMemo, dCm);
  assert.ok(dDec && dDec.isDynamic && dDec.amount === 99_000n);

  // 3. Round 1 Audit Regression Checks
  // 3a. MAX_VAULT_GUARD_WINDOW_SLOTS enforced in builder and evaluateVaultGuardOutflow + strict runtime checks
  const {
    MAX_VAULT_GUARD_WINDOW_SLOTS,
    PL_OFF_AUTHORITY_EPOCH,
    GD_OFF_AUTHORITY_EPOCH,
    AudrenBalanceProofError,
    BN254_FR_MODULUS,
    prepareHoldingsProof,
    buildThresholdBalanceWitnesses,
  } = await import('../dist/index.js');
  assert.equal(MAX_VAULT_GUARD_WINDOW_SLOTS, 3_024_000n);
  assert.throws(
    () =>
      buildUpdatePoolInstruction({
        signer,
        poolId: 0,
        action: {
          kind: 'setVaultGuard',
          mint: WSOL_MINT,
          enabled: true,
          maxOutflow: 1_000n,
          windowSlots: MAX_VAULT_GUARD_WINDOW_SLOTS + 1n,
          maxSingleTx: 0n,
        },
      }),
    RangeError,
  );
  assert.equal(
    evaluateVaultGuardOutflow(
      { ...fastGuard, windowSlots: MAX_VAULT_GUARD_WINDOW_SLOTS + 1n },
      1n,
      1_001n,
    ),
    null,
  );
  assert.throws(() => evaluateVaultGuardOutflow({ ...fastGuard, enabled: 1 }, 1n, 1_001n), RangeError);
  assert.throws(() => evaluateVaultGuardOutflow({ ...fastGuard, maxOutflow: 100 }, 1n, 1_001n), RangeError);

  // 3b. PoolState & PoolGuardian authorityEpoch decoding
  const poolBuf = new Uint8Array(128);
  poolBuf.set(new TextEncoder().encode('AUD1PL01'), 0);
  poolBuf[8] = 1;
  new DataView(poolBuf.buffer).setBigUint64(16, 32n, true);
  new DataView(poolBuf.buffer).setUint32(PL_OFF_AUTHORITY_EPOCH, 7, true);
  assert.equal(decodePoolState(poolBuf).authorityEpoch, 7);
  const gdBuf = new Uint8Array(64);
  gdBuf.set(new TextEncoder().encode('AUD1GD01'), 0);
  gdBuf[8] = 1;
  new DataView(gdBuf.buffer).setUint32(GD_OFF_AUTHORITY_EPOCH, 7, true);
  assert.equal(decodePoolGuardian(gdBuf).authorityEpoch, 7);

  // 3c. Secret redaction (toJSON + nodejs.util.inspect.custom) on memo encrypt/prep/decrypt outputs
  const inspectSym = Symbol.for('nodejs.util.inspect.custom');
  for (const [label, obj] of [
    ['encryptNoteMemo', encryptNoteMemo(alice.viewPk, new Uint8Array(32).fill(0x31), 10n, WSOL_MINT_BYTES)],
    ['encryptSelfNoteMemo', sEnc],
    ['prepareDynamicNoteMemo', prepareDynamicNoteMemo(alice.viewPk, new Uint8Array(32).fill(0x32))],
    ['prepareDynamicSelfNoteMemo', sDyn],
    ['DecryptedMemo', sDec],
  ]) {
    const asJson = JSON.stringify(obj);
    assert.ok(asJson.includes('<REDACTED>'), `${label}.toJSON must redact secret fields`);
    assert.equal(typeof obj[inspectSym], 'function', `${label} must define nodejs.util.inspect.custom`);
    assert.ok(obj[inspectSym]().includes('<REDACTED>'), `${label}[inspect] must redact secret fields`);
  }

  // 3d. CompactWalletStore.ingestLanePages & syncCompactStoreWithRpc fail CLOSED on invalid keys
  assert.ok(!Object.keys(sEnc).includes('tweak') && !Object.keys(sEnc).includes('blinding'));
  assert.ok(!Object.keys(sDyn).includes('tweak') && !Object.keys(sDyn).includes('dynMask72'));
  const validSubPage0 = makeSubtreePage(0, 0n, [
    computeNoteCommitment(
      deriveStealthOwner(alice.spendPk, sEnc.tweak),
      deriveAssetId(WSOL_MINT_BYTES),
      777_000n,
      sEnc.blinding,
    ),
  ]);
  const validMemoPage0 = makeMemoPageWithMeta(0, 0n, 1);
  validMemoPage0.set(sEnc.memo.subarray(0, 2), 64);
  validMemoPage0.set(sEnc.memo.subarray(2, 34), 256);
  validMemoPage0.set(sEnc.memo.subarray(34), 3_328);

  // Positive control: valid aliceFvk discovers the Track 2 self-memo and advances nextMemoLeaf -> 1n
  const okStore = new CompactWalletStore(0, 0n);
  const okDiscovered = okStore.ingestLanePages({
    fvk: aliceFvk,
    laneId: 0,
    subtreePages: [{ pageSeq: 0n, raw: validSubPage0 }],
    memoPages: [{ pageSeq: 0n, raw: validMemoPage0 }],
    nfPages: [],
  });
  assert.equal(okDiscovered, 1);
  assert.equal(okStore.lanes[0].nextMemoLeaf, 1n);

  // Zero fvk.nk fails CLOSED without mutating nextMemoLeaf
  const badStore = new CompactWalletStore(0, 0n);
  assert.throws(
    () =>
      badStore.ingestLanePages({
        fvk: { spendPk: aliceFvk.spendPk, viewPk: aliceFvk.viewPk, viewSk: aliceFvk.viewSk, nk: new Uint8Array(32) },
        laneId: 0,
        subtreePages: [{ pageSeq: 0n, raw: validSubPage0 }],
        memoPages: [{ pageSeq: 0n, raw: validMemoPage0 }],
        nfPages: [],
      }),
    /nk|non-zero/i,
  );
  assert.equal(badStore.lanes[0].nextMemoLeaf, 0n, 'failed ingestLanePages MUST NOT advance nextMemoLeaf');

  // Missing/malformed fvk.viewSk fails CLOSED without mutating nextMemoLeaf
  const badViewStore = new CompactWalletStore(0, 0n);
  assert.throws(
    () =>
      badViewStore.ingestLanePages({
        fvk: { spendPk: aliceFvk.spendPk, viewPk: aliceFvk.viewPk, viewSk: new Uint8Array(16), nk: aliceFvk.nk },
        laneId: 0,
        subtreePages: [{ pageSeq: 0n, raw: validSubPage0 }],
        memoPages: [{ pageSeq: 0n, raw: validMemoPage0 }],
        nfPages: [],
      }),
    /viewSk/i,
  );
  assert.equal(badViewStore.lanes[0].nextMemoLeaf, 0n);

  // Non-canonical fvk.spendPk (>= BN254_FR_MODULUS) fails CLOSED in syncCompactStoreWithRpc BEFORE any RPC
  let badSpendRpcCalled = false;
  await assert.rejects(
    () =>
      syncCompactStoreWithRpc({
        store: new CompactWalletStore(0, 0n),
        fvk: {
          spendPk: frToBeBytes(0n).map((_, i) => Number((BN254_FR_MODULUS >> BigInt((31 - i) * 8)) & 0xffn)),
          viewPk: aliceFvk.viewPk,
          viewSk: aliceFvk.viewSk,
          nk: aliceFvk.nk,
        },
        fetchBatch: async () => {
          badSpendRpcCalled = true;
          return [];
        },
      }),
    RangeError,
  );
  assert.equal(badSpendRpcCalled, false, 'non-canonical fvk.spendPk MUST fail BEFORE RPC');

  // 3d-ii. tryDecryptAndVerifyX25519StaticMemo accepts X25519 static, rejects own-nk self-memo & dynamic XOR
  const xEnc = encryptNoteMemo(alice.viewPk, new Uint8Array(32).fill(0x52), 777n, WSOL_MINT_BYTES);
  const xCm = frToBeBytes(computeNoteCommitment(deriveStealthOwner(alice.spendPk, xEnc.tweak), deriveAssetId(WSOL_MINT_BYTES), 777n, xEnc.blinding));
  const xDec = tryDecryptAndVerifyX25519StaticMemo(aliceFvk, xEnc.memo, xCm);
  assert.equal(xDec?.amount, 777n);
  assert.equal(
    tryDecryptAndVerifyX25519StaticMemo(aliceFvk, sEnc.memo, sCm),
    null,
    'tryDecryptAndVerifyX25519StaticMemo MUST reject Track 2 symmetric self-memo even under own nk',
  );
  const xDyn = prepareDynamicNoteMemo(alice.viewPk, new Uint8Array(32).fill(0x53));
  const xDynPlain = new Uint8Array(72);
  xDynPlain.set(new TextEncoder().encode('AUD1DYN1'), 0);
  new DataView(xDynPlain.buffer).setBigUint64(8, 500n, true);
  xDynPlain.set(WSOL_MINT_BYTES, 16);
  const xDynStamped = new Uint8Array(106);
  xDynStamped.set(xDyn.dynHead34, 0);
  for (let i = 0; i < 72; i++) xDynStamped[34 + i] = xDynPlain[i] ^ xDyn.dynMask72[i];
  const xDynCm = frToBeBytes(computeNoteCommitment(deriveStealthOwner(alice.spendPk, xDyn.tweak), deriveAssetId(WSOL_MINT_BYTES), 500n, xDyn.blinding));
  assert.equal(
    tryDecryptAndVerifyX25519StaticMemo(aliceFvk, xDynStamped, xDynCm),
    null,
    'tryDecryptAndVerifyX25519StaticMemo MUST reject dynamic XOR memos',
  );

  // 3d-iii. decayedVaultGuardUsed & lagging-slot monotonicity in evaluateVaultGuardOutflow
  const lagGuard = {
    enabled: true,
    maxOutflow: 1_000n,
    windowSlots: 100n,
    usedOutflow: 0n,
    lastSlot: 500n,
    maxSingleTx: 0n,
  };
  assert.deepEqual(evaluateVaultGuardOutflow(lagGuard, 10n, 490n), { usedOutflow: 10n, lastSlot: 500n });
  assert.equal(
    decayedVaultGuardUsed({ ...lagGuard, usedOutflow: 800n }, 525n),
    550n,
  );
  assert.equal(
    decayedVaultGuardUsed({ ...lagGuard, usedOutflow: 800n, windowSlots: 3_024_001n }, 600n),
    800n,
  );

  // 3e. Mode 3 prepareHoldingsProof & buildThresholdBalanceWitnesses fail fast on invalid/mismatched spendSk/nk before RPC
  const bobKeys = deriveKeysFromSeed(new Uint8Array(32).fill(0x54));
  let m3RpcCalled = false;
  await assert.rejects(
    () =>
      prepareHoldingsProof({
        keys: { ...alice, spendSk: BN254_FR_MODULUS },
        store: new CompactWalletStore(0, 0n),
        mint: WSOL_MINT,
        minThreshold: 1n,
        verifierDomain: 'example.com',
        challenge: new Uint8Array(32).fill(1),
        fetchBatch: async () => {
          m3RpcCalled = true;
          return [];
        },
      }),
    (err) => err instanceof AudrenBalanceProofError && err.code === 'INVALID_FORMAT',
  );
  assert.equal(m3RpcCalled, false, 'invalid spendSk MUST fail BEFORE issuing RPC');
  assert.throws(
    () =>
      buildThresholdBalanceWitnesses({
        keys: { ...alice, nkBytes: new Uint8Array(32) },
        mint: WSOL_MINT,
        minThreshold: 1n,
        verifierDomain: 'example.com',
        challenge: new Uint8Array(32).fill(1),
        rootRingKind: 0,
        rootRingIdx: 0,
        rootSlot: 1n,
        superRootBe: new Uint8Array(32),
        subInputs: [],
      }),
    (err) => err instanceof AudrenBalanceProofError && err.code === 'INVALID_FORMAT',
  );
  assert.throws(
    () =>
      buildThresholdBalanceWitnesses({
        keys: { ...alice, nkBytes: bobKeys.nkBytes },
        mint: WSOL_MINT,
        minThreshold: 1n,
        verifierDomain: 'example.com',
        challenge: new Uint8Array(32).fill(1),
        rootRingKind: 0,
        rootRingIdx: 0,
        rootSlot: 1n,
        superRootBe: new Uint8Array(32),
        subInputs: [],
      }),
    (err) => err instanceof AudrenBalanceProofError && err.code === 'INVALID_FORMAT',
  );

  // 3f. Round-3 Audit regressions:
  //   - keys.nk bigint mismatch/zero rejected by validateBalanceProofKeys
  //   - fvkRealNullifier rejects all-zero fvk.nk
  //   - ingestLanePages validates fvk unconditionally even when memoPages is empty
  //   - buildSetPausedInstruction / buildUpdatePoolInstruction reject non-boolean flags
  assert.throws(
    () =>
      buildThresholdBalanceWitnesses({
        keys: { spendSk: alice.spendSk, nk: bobKeys.nk },
        mint: WSOL_MINT,
        minThreshold: 1n,
        verifierDomain: 'example.com',
        challenge: new Uint8Array(32).fill(1),
        rootRingKind: 0,
        rootRingIdx: 0,
        rootSlot: 1n,
        superRootBe: new Uint8Array(32),
        subInputs: [],
      }),
    (err) => err instanceof AudrenBalanceProofError && err.code === 'INVALID_FORMAT',
  );
  assert.throws(
    () =>
      buildThresholdBalanceWitnesses({
        keys: { spendSk: alice.spendSk, nk: 0n },
        mint: WSOL_MINT,
        minThreshold: 1n,
        verifierDomain: 'example.com',
        challenge: new Uint8Array(32).fill(1),
        rootRingKind: 0,
        rootRingIdx: 0,
        rootSlot: 1n,
        superRootBe: new Uint8Array(32),
        subInputs: [],
      }),
    (err) => err instanceof AudrenBalanceProofError && err.code === 'INVALID_FORMAT',
  );
  assert.throws(
    () =>
      buildThresholdBalanceWitnesses({
        keys: { spendSk: alice.spendSk, spendPk: bobKeys.spendPk },
        mint: WSOL_MINT,
        minThreshold: 1n,
        verifierDomain: 'example.com',
        challenge: new Uint8Array(32).fill(1),
        rootRingKind: 0,
        rootRingIdx: 0,
        rootSlot: 1n,
        superRootBe: new Uint8Array(32),
        subInputs: [],
      }),
    (err) => err instanceof AudrenBalanceProofError && err.code === 'INVALID_FORMAT',
  );
  assert.throws(
    () =>
      buildThresholdBalanceWitnesses({
        keys: { spendSk: alice.spendSk, spendPkBytes: bobKeys.spendPkBytes },
        mint: WSOL_MINT,
        minThreshold: 1n,
        verifierDomain: 'example.com',
        challenge: new Uint8Array(32).fill(1),
        rootRingKind: 0,
        rootRingIdx: 0,
        rootSlot: 1n,
        superRootBe: new Uint8Array(32),
        subInputs: [],
      }),
    (err) => err instanceof AudrenBalanceProofError && err.code === 'INVALID_FORMAT',
  );
  const r3ZeroNkFvk = { ...aliceFvk, nk: new Uint8Array(32) };
  assert.throws(
    () => fvkRealNullifier(r3ZeroNkFvk, 1n, 0n),
    RangeError,
    'fvkRealNullifier MUST reject all-zero fvk.nk',
  );
  const emptyMemoStore = new CompactWalletStore(0, 0n);
  assert.throws(
    () => emptyMemoStore.ingestLanePages({ fvk: r3ZeroNkFvk, laneId: 0, subtreePages: [], memoPages: [], nfPages: [] }),
    RangeError,
    'ingestLanePages MUST fail closed on all-zero fvk.nk even when memoPages is empty',
  );
  assert.throws(
    () => buildSetPausedInstruction({ signer: WSOL_MINT, poolId: 0, pauseLevel: 1, useGuardianPda: 'yes' }),
    RangeError,
    'buildSetPausedInstruction MUST reject non-boolean useGuardianPda',
  );
  assert.throws(
    () =>
      buildUpdatePoolInstruction({
        signer: WSOL_MINT,
        poolId: 0,
        action: {
          kind: 'setVaultGuard',
          mint: WSOL_MINT,
          maxOutflow: 1000n,
          windowSlots: 100n,
          maxSingleTx: 500n,
          enabled: 'true',
          resetUsed: false,
        },
      }),
    RangeError,
    'buildUpdatePoolInstruction setVaultGuard MUST reject non-boolean enabled',
  );
  assert.throws(
    () =>
      buildUpdatePoolInstruction({
        signer: WSOL_MINT,
        poolId: 0,
        action: {
          kind: 'setVaultGuard',
          mint: WSOL_MINT,
          maxOutflow: 1000n,
          windowSlots: 100n,
          maxSingleTx: 500n,
          enabled: true,
          resetUsed: 1,
        },
      }),
    RangeError,
    'buildUpdatePoolInstruction setVaultGuard MUST reject non-boolean resetUsed',
  );
  // Round-6: Custom(1) / 0x1 must attribute strictly (SystemProgram -> InsufficientSol, non-Token -> null, Tokenkeg/Tokenz -> InsufficientFunds)
  const sysLamportsDecoded = decodeAudrenProgramError(
    { InstructionError: [2, { Custom: 1 }] },
    {
      logs: [
        'Program 11111111111111111111111111111111 invoke [1]',
        'Transfer: insufficient lamports 100000, need 10000000',
        'Program 11111111111111111111111111111111 failed: custom program error: 0x1',
      ],
      requireProgramAttribution: true,
    },
  );
  assert.equal(sysLamportsDecoded?.name, 'InsufficientSol', 'SystemProgram 0x1 insufficient lamports must decode as InsufficientSol');
  const lighthouseCustom1 = decodeAudrenProgramError(
    { InstructionError: [1, { Custom: 1 }] },
    {
      logs: [
        'Program TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA invoke [1]',
        'Program TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA success',
        'Program L2TExMFKdjpN9kozasaurPirfHy9P8sbXoAN1qA3S95 invoke [1]',
        'Program L2TExMFKdjpN9kozasaurPirfHy9P8sbXoAN1qA3S95 failed: custom program error: 0x1',
      ],
      requireProgramAttribution: true,
    },
  );
  assert.equal(lighthouseCustom1, null, 'non-Token Custom(1) alongside Tokenkeg logs must not misattribute to SPL InsufficientFunds');
  const splTokenCustom1 = decodeAudrenProgramError(
    { InstructionError: [1, { Custom: 1 }] },
    {
      logs: [
        'Program TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA invoke [1]',
        'Program log: Error: insufficient funds',
        'Program TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA failed: custom program error: 0x1',
      ],
      requireProgramAttribution: true,
    },
  );
  assert.equal(splTokenCustom1?.name, 'InsufficientFunds', 'genuine SPL Token Custom(1) must still decode as InsufficientFunds');
});

test('SDK v1.6.5 hardening: transact validation, tryDecode/fetch guards, ExecViaEscrow flags & priorityFeeLamports', async () => {
  const payer = SYSTEM_PROGRAM_ID;
  const usdcMint = 'EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v';
  const routerProg = AUDREN_AUDITED_SWAP_ROUTERS[0];
  const validNf0 = new Uint8Array(32).fill(7);

  // 1. computeTransactCtxHash, buildTransactInstruction & buildExecViaEscrowInstruction validation invariants
  const baseCtx = {
    poolId: 0,
    vkId: 0,
    outLaneId: 0,
    outputMask: 0,
    assetMode: ASSET_MODE_PUBLIC,
    unwrapWsol: false,
    publicAssetId: new Uint8Array(32),
    publicAmountOut: 1_000n,
    relayerFeeAmount: 0n,
    recipient: payer,
    relayerFeeRecipient: payer,
    memosBytes: new Uint8Array(0),
  };
  const baselineCtxHash = computeTransactCtxHash(baseCtx);
  assert.equal(typeof baselineCtxHash, 'bigint');
  assert.ok(baselineCtxHash >= 0n && baselineCtxHash < BN254_FR_MODULUS);

  assert.throws(
    () => computeTransactCtxHash({ ...baseCtx, assetMode: ASSET_MODE_PUBLIC, publicAmountOut: 0n }),
    { name: 'RangeError', message: /ASSET_MODE_PUBLIC requires publicAmountOut > 0/ },
    'computeTransactCtxHash must reject ASSET_MODE_PUBLIC with publicAmountOut === 0n',
  );
  assert.throws(
    () => computeTransactCtxHash({ ...baseCtx, assetMode: ASSET_MODE_PRIVATE, publicAmountOut: 1n }),
    { name: 'RangeError', message: /ASSET_MODE_PRIVATE requires publicAmountOut === 0n and relayerFeeAmount === 0n/ },
    'computeTransactCtxHash must reject ASSET_MODE_PRIVATE with publicAmountOut > 0n',
  );
  assert.throws(
    () => computeTransactCtxHash({ ...baseCtx, assetMode: ASSET_MODE_PRIVATE, publicAmountOut: 0n, relayerFeeAmount: 1n }),
    { name: 'RangeError', message: /ASSET_MODE_PRIVATE requires publicAmountOut === 0n and relayerFeeAmount === 0n/ },
    'computeTransactCtxHash must reject ASSET_MODE_PRIVATE with relayerFeeAmount > 0n',
  );
  assert.throws(
    () => computeTransactCtxHash({ ...baseCtx, outputMask: 0b01, memosBytes: new Uint8Array(105) }),
    { name: 'RangeError', message: /memosBytes length must be a multiple of 106 and <= popcount\(outputMask\) \* 106 \(106\), got 105/ },
    'computeTransactCtxHash must reject non-multiple-of-106 memosBytes',
  );
  assert.throws(
    () => computeTransactCtxHash({ ...baseCtx, outputMask: 0b01, memosBytes: new Uint8Array(2 * MEMO_ENTRY_WIRE_LEN) }),
    { name: 'RangeError', message: /memosBytes length must be a multiple of 106 and <= popcount\(outputMask\) \* 106 \(106\), got 212/ },
    'computeTransactCtxHash must reject memosBytes exceeding popcount(outputMask) * 106',
  );

  const baseTx = {
    poolId: 0,
    rootRingKind: 0,
    rootRingIdx: 0,
    outLaneId: 0,
    outputMask: 0,
    assetMode: ASSET_MODE_PUBLIC,
    publicOutflow: { mint: usdcMint, tokenProgram: CLASSIC_TOKEN_PROGRAM_ID },
    payer,
    proof192: new Uint8Array(192),
    nf0: validNf0,
    nf1: new Uint8Array(32),
    cm0: new Uint8Array(32),
    cm1: new Uint8Array(32),
    cm2: new Uint8Array(32),
    publicAmountOut: 1_000n,
    recipient: payer,
    relayerFeeAmount: 0n,
    memosBytes: new Uint8Array(0),
    outSubSeq: 0n,
    outRootSeq: 0n,
    outMemoSeq: 0n,
    outNfSeq: 0n,
  };
  const baselineTx = buildTransactInstruction(baseTx);
  assert.equal(baselineTx.data[0], TAG_TRANSACT);

  assert.throws(
    () => buildTransactInstruction({ ...baseTx, publicAmountOut: 0n }),
    { name: 'RangeError', message: /ASSET_MODE_PUBLIC requires publicAmountOut > 0/ },
    'buildTransactInstruction must reject ASSET_MODE_PUBLIC with publicAmountOut === 0n',
  );
  assert.throws(
    () => buildTransactInstruction({ ...baseTx, assetMode: ASSET_MODE_PRIVATE, outputMask: 0b01, publicOutflow: null, publicAmountOut: 1n, memosBytes: new Uint8Array(MEMO_ENTRY_WIRE_LEN) }),
    { name: 'RangeError', message: /ASSET_MODE_PRIVATE requires publicAmountOut === 0n and relayerFeeAmount === 0n/ },
    'buildTransactInstruction must reject ASSET_MODE_PRIVATE with publicAmountOut > 0n',
  );
  assert.throws(
    () => buildTransactInstruction({ ...baseTx, assetMode: ASSET_MODE_PRIVATE, outputMask: 0b01, publicOutflow: null, publicAmountOut: 0n, relayerFeeAmount: 1n, memosBytes: new Uint8Array(MEMO_ENTRY_WIRE_LEN) }),
    { name: 'RangeError', message: /ASSET_MODE_PRIVATE requires publicAmountOut === 0n and relayerFeeAmount === 0n/ },
    'buildTransactInstruction must reject ASSET_MODE_PRIVATE with relayerFeeAmount > 0n',
  );
  assert.throws(
    () => buildTransactInstruction({ ...baseTx, outputMask: 0b11, memosBytes: new Uint8Array(MEMO_ENTRY_WIRE_LEN) }),
    { name: 'RangeError', message: /memosBytes length must equal popcount\(outputMask\) \* 106 \(212\), got 106/ },
    'buildTransactInstruction must enforce memosBytes.length === popcount(outputMask) * 106',
  );
  assert.throws(
    () => buildTransactInstruction({ ...baseTx, nf0: new Uint8Array(32) }),
    { name: 'RangeError', message: /nf0 must not be all-zero/ },
    'buildTransactInstruction must reject all-zero nf0',
  );

  // buildExecViaEscrowInstruction rejects all-zero nf0
  const escrowPda = deriveEscrowPdaSync(0, 0).address;
  const baseExec = {
    payer,
    poolId: 0,
    rootRingKind: ROOT_RING_EPOCH,
    rootRingIdx: 0,
    outLaneId: 0,
    outSubSeq: 0n,
    outRootSeq: 0n,
    outMemoSeq: 0n,
    outNfSeq: 0n,
    escrowShard: 0,
    changeMask: 0,
    inLeg: { mint: WSOL_MINT, tokenProgram: CLASSIC_TOKEN_PROGRAM_ID },
    outLeg: { mint: usdcMint, tokenProgram: CLASSIC_TOKEN_PROGRAM_ID },
    relayerFeeAmount: 0n,
    proof192: new Uint8Array(GROTH16_PROOF_LEN),
    nf0: validNf0,
    nf1: new Uint8Array(32),
    cm0: new Uint8Array(32),
    cm1: new Uint8Array(32),
    cm2: new Uint8Array(32),
    amountIn: 1_000n,
    minAmountOut: 1n,
    outStealthOwner: new Uint8Array(32).fill(3),
    outBlinding: new Uint8Array(32).fill(4),
    dynMemoHead: new Uint8Array(DYN_MEMO_HEAD_LEN).fill(5),
    dynMemoMask: new Uint8Array(MEMO_CT_LEN).fill(6),
    routerProg,
    routerIxData: new Uint8Array([1, 2]),
    routerAccounts: [{ pubkey: escrowPda, isSigner: false, isWritable: true }],
    changeMemos: new Uint8Array(0),
  };
  assert.equal(buildExecViaEscrowInstruction(baseExec).data[0], TAG_EXEC_VIA_ESCROW);
  assert.throws(
    () => buildExecViaEscrowInstruction({ ...baseExec, nf0: new Uint8Array(32) }),
    { name: 'RangeError', message: /nf0 must not be all-zero/ },
    'buildExecViaEscrowInstruction must reject all-zero nf0',
  );

  // 2. tryDecodePoolGuardian / tryDecodeVaultGuard & fetchPoolGuardian / fetchVaultGuard
  assert.equal(tryDecodePoolGuardian(null), null);
  assert.equal(tryDecodePoolGuardian(undefined), null);
  assert.equal(tryDecodePoolGuardian(new Uint8Array(0)), null);
  assert.equal(tryDecodePoolGuardian(new Uint8Array(GUARDIAN_LEN)), null);
  assert.equal(tryDecodeVaultGuard(null), null);
  assert.equal(tryDecodeVaultGuard(undefined), null);
  assert.equal(tryDecodeVaultGuard(new Uint8Array(10)), null);
  assert.equal(tryDecodeVaultGuard(new Uint8Array(VAULT_GUARD_LEN)), null);

  const enc = new TextEncoder();
  const guardianRaw = new Uint8Array(GUARDIAN_LEN);
  guardianRaw.set(enc.encode(GUARDIAN_MAGIC), 0);
  const gdv = new DataView(guardianRaw.buffer);
  guardianRaw[8] = 1; // version
  guardianRaw[9] = 254; // bump
  gdv.setUint32(12, 0, true); // poolId
  guardianRaw.set(base58Decode(usdcMint), 16); // guardian pubkey
  gdv.setUint32(48, 2, true); // authorityEpoch
  const decodedGuard = tryDecodePoolGuardian(guardianRaw);
  assert.ok(decodedGuard);
  assert.equal(decodedGuard.poolId, 0);
  assert.equal(decodedGuard.guardian, usdcMint);
  assert.equal(decodedGuard.authorityEpoch, 2);

  const vgRaw = new Uint8Array(VAULT_GUARD_LEN);
  vgRaw.set(enc.encode(VAULT_GUARD_MAGIC), 0);
  const vdv = new DataView(vgRaw.buffer);
  vgRaw[8] = 1; // version
  vgRaw[9] = 253; // bump
  vgRaw[10] = 1; // enabled
  vdv.setUint32(12, 0, true); // poolId
  vgRaw.set(WSOL_MINT_BYTES, 16); // mint
  vdv.setBigUint64(48, 50_000_000_000n, true); // maxOutflow
  vdv.setBigUint64(56, 9_000n, true); // windowSlots
  vdv.setBigUint64(64, 1_000_000_000n, true); // usedOutflow
  vdv.setBigUint64(72, 123_456n, true); // lastSlot
  vdv.setBigUint64(80, 10_000_000_000n, true); // maxSingleTx
  const decodedVg = tryDecodeVaultGuard(vgRaw);
  assert.ok(decodedVg);
  assert.equal(decodedVg.poolId, 0);
  assert.equal(decodedVg.mint, WSOL_MINT);
  assert.equal(decodedVg.maxOutflow, 50_000_000_000n);
  assert.equal(decodedVg.usedOutflow, 1_000_000_000n);
  assert.equal(decodedVg.maxSingleTx, 10_000_000_000n);
  assert.equal(decodedVg.enabled, true);

  const guardianPda = deriveGuardianPdaSync(0).address;
  const wsolVgPda = deriveVaultGuardPdaSync(0, WSOL_MINT).address;
  const mockGuardFetcher = async (addrs) =>
    addrs.map((a) => {
      if (a === guardianPda) return guardianRaw;
      if (a === wsolVgPda) return vgRaw;
      return null;
    });
  const fetchedGuardian = await fetchPoolGuardian(mockGuardFetcher, 0);
  assert.equal(fetchedGuardian?.guardian, usdcMint);
  const fetchedVg = await fetchVaultGuard(mockGuardFetcher, 0, WSOL_MINT);
  assert.equal(fetchedVg?.maxOutflow, 50_000_000_000n);
  assert.equal(await fetchVaultGuard(mockGuardFetcher, 0, usdcMint), null);
  // Empty 0-byte account returns null, while non-empty corrupted bytes fail closed (throw)
  const emptyGuardFetcher = async (addrs) => addrs.map(() => new Uint8Array(0));
  assert.equal(await fetchPoolGuardian(emptyGuardFetcher, 0), null);
  assert.equal(await fetchVaultGuard(emptyGuardFetcher, 0, WSOL_MINT), null);
  const corruptGuardFetcher = async (addrs) =>
    addrs.map((a) => (a === guardianPda ? new Uint8Array(GUARDIAN_LEN) : new Uint8Array(VAULT_GUARD_LEN)));
  await assert.rejects(
    () => fetchPoolGuardian(corruptGuardFetcher, 0),
    /Invalid PoolGuardian account/,
    'fetchPoolGuardian must fail closed on non-empty corrupt bytes',
  );
  await assert.rejects(
    () => fetchVaultGuard(corruptGuardFetcher, 0, WSOL_MINT),
    /Invalid VaultGuard account/,
    'fetchVaultGuard must fail closed on non-empty corrupt bytes',
  );
  const truncatedGuardFetcher = async (addrs) => addrs.map(() => new Uint8Array(10));
  await assert.rejects(() => fetchPoolGuardian(truncatedGuardFetcher, 0), /Invalid PoolGuardian account/);
  await assert.rejects(() => fetchVaultGuard(truncatedGuardFetcher, 0, WSOL_MINT), /Invalid VaultGuard account/);

  // 3. prepareExecViaEscrowAction: nativeSolIn, nativeSolOut, zeroOutput & canonicalization
  const sampleAccs = [{ pubkey: escrowPda, isSigner: true, isWritable: false }];
  const nativeIn = prepareExecViaEscrowAction({
    poolId: 0,
    shardId: 0,
    targetProgram: routerProg,
    inputMint: WSOL_MINT,
    outputMint: usdcMint,
    nativeSolIn: true,
    actionAccounts: sampleAccs,
  });
  assert.equal(nativeIn.escrowInAta, null);
  assert.ok(nativeIn.escrowOutAta);
  assert.ok(nativeIn.vaultOutAta);
  assert.equal(nativeIn.routerAccounts[0].isSigner, false);
  assert.equal(nativeIn.routerAccounts[0].isWritable, true);

  const nativeOut = prepareExecViaEscrowAction({
    poolId: 0,
    shardId: 0,
    targetProgram: routerProg,
    inputMint: usdcMint,
    outputMint: WSOL_MINT,
    nativeSolOut: true,
    actionAccounts: sampleAccs,
  });
  assert.ok(nativeOut.escrowInAta);
  assert.equal(nativeOut.escrowOutAta, null);
  assert.ok(nativeOut.vaultOutAta);

  // zeroOutput with SPL input (outputMint omitted -> defaults to inputMint)
  const zeroOut = prepareExecViaEscrowAction({
    poolId: 0,
    shardId: 0,
    targetProgram: routerProg,
    inputMint: usdcMint,
    zeroOutput: true,
    actionAccounts: sampleAccs,
  });
  assert.ok(zeroOut.escrowInAta);
  assert.equal(zeroOut.escrowOutAta, zeroOut.escrowInAta);
  assert.equal(zeroOut.vaultOutAta, zeroOut.vaultInAta);

  // zeroOutput + nativeSolIn with same mint skips escrowOutAta (matching program/src/lib.rs)
  const zeroOutNativeSame = prepareExecViaEscrowAction({
    poolId: 0,
    shardId: 0,
    targetProgram: routerProg,
    inputMint: WSOL_MINT,
    nativeSolIn: true,
    zeroOutput: true,
    actionAccounts: sampleAccs,
  });
  assert.equal(zeroOutNativeSame.escrowInAta, null);
  assert.equal(zeroOutNativeSame.escrowOutAta, null);
  assert.equal(zeroOutNativeSame.vaultOutAta, zeroOutNativeSame.vaultInAta);

  // zeroOutput with outputMint !== inputMint still forbids vaultOutAta/vaultGuardOut and promotes escrowOutAta
  const expectedUsdcEscOut = deriveAssociatedTokenAddressSync(
    escrowPda,
    usdcMint,
    CLASSIC_TOKEN_PROGRAM_ID,
  ).address;
  const expectedUsdcVaultOut = deriveAssociatedTokenAddressSync(
    zeroOutNativeSame.vaultAuth,
    usdcMint,
    CLASSIC_TOKEN_PROGRAM_ID,
  ).address;
  const expectedUsdcVgOut = deriveVaultGuardPdaSync(0, usdcMint).address;
  const zeroOutDiffMint = prepareExecViaEscrowAction({
    poolId: 0,
    shardId: 0,
    targetProgram: routerProg,
    inputMint: WSOL_MINT,
    outputMint: usdcMint,
    nativeSolIn: true,
    zeroOutput: true,
    actionAccounts: [
      { pubkey: escrowPda, isSigner: true, isWritable: false },
      { pubkey: expectedUsdcEscOut, isSigner: false, isWritable: false },
    ],
  });
  assert.equal(zeroOutDiffMint.escrowInAta, null);
  assert.equal(zeroOutDiffMint.escrowOutAta, expectedUsdcEscOut);
  assert.equal(zeroOutDiffMint.vaultOutAta, expectedUsdcVaultOut);
  assert.equal(
    zeroOutDiffMint.routerAccounts[1].isWritable,
    true,
    'escrowOutAta must be promoted writable when zeroOutput has outputMint !== inputMint',
  );
  for (const forbiddenOut of [expectedUsdcVaultOut, expectedUsdcVgOut]) {
    assert.throws(
      () =>
        prepareExecViaEscrowAction({
          poolId: 0,
          shardId: 0,
          targetProgram: routerProg,
          inputMint: WSOL_MINT,
          outputMint: usdcMint,
          nativeSolIn: true,
          zeroOutput: true,
          actionAccounts: [{ pubkey: forbiddenOut, isSigner: false, isWritable: false }],
        }),
      /forbidden Audren/,
      `zeroOutput with distinct outputMint must forbid ${forbiddenOut}`,
    );
  }

  // Empty outputMint is rejected explicitly even when zeroOutput is true
  assert.throws(
    () =>
      prepareExecViaEscrowAction({
        poolId: 0,
        shardId: 0,
        targetProgram: routerProg,
        inputMint: WSOL_MINT,
        outputMint: '',
        zeroOutput: true,
        actionAccounts: sampleAccs,
      }),
    { name: 'RangeError', message: /outputMint must not be empty/ },
  );

  // Whitespace-padded and invalid targetProgram values are rejected before denylist/forbidden checks
  for (const badTarget of [
    ` ${AUDREN_PROGRAM_ID}`,
    `${AUDREN_PROGRAM_ID} `,
    ` ${routerProg}`,
    'not-a-valid-pubkey',
    '',
  ]) {
    assert.throws(
      () =>
        prepareExecViaEscrowAction({
          poolId: 0,
          shardId: 0,
          targetProgram: badTarget,
          inputMint: WSOL_MINT,
          outputMint: usdcMint,
          actionAccounts: sampleAccs,
        }),
      Error,
      `prepareExecViaEscrowAction must reject malformed targetProgram ${JSON.stringify(badTarget)}`,
    );
  }

  assert.throws(
    () =>
      prepareExecViaEscrowAction({
        poolId: 0,
        shardId: 0,
        targetProgram: routerProg,
        inputMint: usdcMint,
        outputMint: WSOL_MINT,
        nativeSolIn: true,
        actionAccounts: sampleAccs,
      }),
    /nativeSolIn requires WSOL_MINT/,
  );
  assert.throws(
    () =>
      prepareExecViaEscrowAction({
        poolId: 0,
        shardId: 0,
        targetProgram: routerProg,
        inputMint: WSOL_MINT,
        outputMint: WSOL_MINT,
        zeroOutput: true,
        nativeSolOut: true,
        actionAccounts: sampleAccs,
      }),
    /zeroOutput cannot be combined with nativeSolOut/,
  );

  // planPrivateSwap verifies canonical escrowInAta and escrowOutAta appear in swapInstruction.accounts
  const escInAta0 = deriveAssociatedTokenAddressSync(escrowPda, WSOL_MINT, CLASSIC_TOKEN_PROGRAM_ID).address;
  const escOutAta0 = deriveAssociatedTokenAddressSync(escrowPda, usdcMint, CLASSIC_TOKEN_PROGRAM_ID).address;
  for (const [label, accounts, expectedRe] of [
    [
      'missing escrowInAta',
      [
        { pubkey: escrowPda, isSigner: true, isWritable: false },
        { pubkey: escOutAta0, isSigner: false, isWritable: true },
      ],
      /missing canonical escrowInAta/,
    ],
    [
      'missing escrowOutAta',
      [
        { pubkey: escrowPda, isSigner: true, isWritable: false },
        { pubkey: escInAta0, isSigner: false, isWritable: true },
      ],
      /missing canonical escrowOutAta/,
    ],
  ]) {
    const missingAtaRouter = new AudrenSwapRouter({ defaultProvider: 'custom-missing' });
    missingAtaRouter.register({
      id: 'custom-missing',
      name: 'Custom Missing ATA',
      capabilities: {
        supportsPlatformFeeBps: false,
        supportsSwapInstructions: true,
        quoteRequiresUserPubkey: false,
        feeSide: 'output',
        feeAccountStyle: 'ata',
      },
      isConfigured: () => true,
      quote: async () => ({
        provider: 'custom-missing',
        inputMint: WSOL_MINT,
        outputMint: usdcMint,
        inAmount: '10000000',
        outAmount: '700000',
        otherAmountThreshold: '696500',
        slippageBps: 50,
        routePlan: [],
        latencyMs: 1,
        rawQuote: {},
      }),
      swapInstructions: async () => ({
        provider: 'custom-missing',
        swapInstruction: { programId: routerProg, accounts, data: 'AQID' },
        addressLookupTableAddresses: [],
        computeUnitLimit: 300_000,
        feeAccount: null,
      }),
    });
    await assert.rejects(
      () =>
        missingAtaRouter.planPrivateSwap({
          provider: 'custom-missing',
          poolId: 0,
          shardId: 0,
          inputMint: WSOL_MINT,
          outputMint: usdcMint,
          amount: '10000000',
          slippageBps: 50,
        }),
      expectedRe,
      `planPrivateSwap must reject swapInstruction ${label}`,
    );
  }

  // 4. RelaySubmitRequest.priorityFeeLamports accepts number, bigint, and canonicalized string cleanly
  const seenBodies = [];
  const prioClient = new AudrenGatewayClient('https://gateway.example.test', {
    fetch: async (_url, init) => {
      seenBodies.push(JSON.parse(String(init?.body)));
      return new Response(
        JSON.stringify({ signature: 'sigPrio', cluster: 'mainnet', relayerPubkey: payer }),
        { status: 200, headers: { 'content-type': 'application/json' } },
      );
    },
  });
  await prioClient.submitRelayedInstruction({ instructionDataB64: 'AQ==', accounts: [], priorityFeeLamports: 25_000 });
  await prioClient.submitRelayedInstruction({ instructionDataB64: 'AQ==', accounts: [], priorityFeeLamports: 50_000n });
  await prioClient.submitRelayedInstruction({ instructionDataB64: 'AQ==', accounts: [], priorityFeeLamports: '75000' });
  await prioClient.submitRelayedInstruction({ instructionDataB64: 'AQ==', accounts: [], priorityFeeLamports: '00075000' });
  await prioClient.submitRelayedInstruction({ instructionDataB64: 'AQ==', accounts: [], priorityFeeLamports: ' 000 ' });
  await prioClient.submitRelayedInstruction({
    instructionDataB64: 'AQ==',
    accounts: [],
    priorityFeeLamports: '18446744073709551615',
  });
  assert.deepEqual(
    seenBodies.map((b) => b.priorityFeeLamports),
    ['25000', '50000', '75000', '75000', '0', '18446744073709551615'],
  );
  for (const invalidFee of [
    NaN,
    Infinity,
    -Infinity,
    Number.MAX_SAFE_INTEGER + 1,
    -1,
    1.5,
    -1n,
    1n << 64n,
    '',
    '   ',
    '-1',
    '1.5',
    'NaN',
    'Infinity',
    '0x10',
    '18446744073709551616',
    '999999999999999999999',
  ]) {
    await assert.rejects(
      () =>
        prioClient.submitRelayedInstruction({
          instructionDataB64: 'AQ==',
          accounts: [],
          priorityFeeLamports: invalidFee,
        }),
      RangeError,
      `priorityFeeLamports must reject ${String(invalidFee)}`,
    );
  }
});

test('v1.7.4 fresh-eyes regressions: parseAudrenPaymentUri rejects duplicate params & proveHoldingsForGateway enforces origin binding and maxProofAgeSec', async () => {
  const keys = deriveKeysFromSeed(new Uint8Array(32).fill(0x55));
  const addr = keys.address;

  // Duplicate query parameters must fail closed (matching Rust audren-client)
  assert.throws(
    () => parseAudrenPaymentUri(`audren:${addr}?amount=1000&amount=2000`),
    /Duplicate "amount"/,
  );
  assert.throws(
    () => parseAudrenPaymentUri(`audren:${addr}?mint=${WSOL_MINT}&mint=${WSOL_MINT}`),
    /Duplicate "mint"/,
  );
  assert.throws(
    () => parseAudrenPaymentUri(`audren:${addr}?paymentId=INV-1&memo=INV-2`),
    /Duplicate paymentId\/memo/,
  );
  assert.throws(
    () => parseAudrenPaymentUri(`https://audren.xyz/demo/?to=${addr}&address=${addr}`),
    /Duplicate recipient address/,
  );

  // proveHoldingsForGateway MUST refuse prefetched gatewayInfo when neither gatewayUrl nor expectedVerifierDomain nor allowCrossDomainVerifier is supplied
  const fakeInfo = {
    ok: true,
    cluster: 'mainnet',
    programId: AUDREN_PROGRAM_ID,
    policy: {
      holdingsGate: {
        mode: 'sponsor_if_proven',
        mint: WSOL_MINT,
        minThreshold: '1000000000',
        verifierDomain: 'vip.gateway.example',
        poolId: 0,
        requireExpiry: true,
        challengeBucketSec: 3600,
        maxProofAgeSec: 120,
        maxSubProofs: 1,
        grantFeeExempt: true,
        tierLabel: 'VIP',
      },
    },
  };
  const dummyProver = { proveJoinsplit: () => { throw new Error('should fail before proving'); } };
  await assert.rejects(
    () =>
      proveHoldingsForGateway(dummyProver, fakeInfo, {
        keys,
        store: new CompactWalletStore(0),
      }),
    (err) => err instanceof AudrenBalanceProofError && /origin binding/i.test(err.message),
  );
  // Explicit ttlSec exceeding Gateway maxProofAgeSec must fail BEFORE invoking prover
  await assert.rejects(
    () =>
      proveHoldingsForGateway(dummyProver, fakeInfo, {
        keys,
        store: new CompactWalletStore(0),
        gatewayUrl: 'https://vip.gateway.example',
        ttlSec: 300,
      }),
    (err) => err instanceof AudrenBalanceProofError && /maxProofAgeSec/i.test(err.message),
  );
});
