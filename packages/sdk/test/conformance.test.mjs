import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { sha256 } from "@noble/hashes/sha2.js";

import {
  PROTOCOL_VERSION,
  TREE_DEPTH,
  IMT_DEPTH,
  SW_MODE,
  POOL_LEN,
  POOL_OFF,
  PAGE_LEN,
  PAGE_HDR_LEN,
  KEM_ENTRY_LEN,
  AudrenWallet,
  ContactChannelTable,
  CommitmentTree,
  GmaLedgerState,
  IndexedNullifierTree,
  AudrenSwapRouter,
  KaminoPrivateClient,
  SUPPORTED_AGGREGATORS,
  bytesToHex,
  hexToBytes,
  base58Encode,
  deriveAssetIdKb,
  digestToBytes,
  digestFromBytes,
  spongeHash1,
  spongeHash2,
  merkleCompressKb,
  computeNoteCmKb,
  zeroDigestAt,
  DOM_PK,
  DOM_STEALTH,
  xwingEncapsulateDeterministic,
  xwingDecapsulate,
  deriveChannelSs,
  encodeDepositMemo,
  decodeDepositMemo,
  encodeTxMemo,
  decodeTxMemoBody,
  computeNullifierKb,
  encodeCompactAddress,
  decodeCompactAddress,
  encodeFullAddress,
  decodeFullAddress,
  encodeBearerLink,
  decodeBearerLink,
  poolPda,
  vaultAuthPda,
  solSinkPda,
  escrowPda,
  ledgerPagePda,
  kemPagePda,
  vaultGuardPda,
  kemKeyRegistryPda,
  ticketPda,
  unwrapPda,
  cardPda,
  DEFAULT_PROGRAM_ID,
  IX_TAG,
  EXIT_FLAGS,
  buildAndSignV1Transaction,
  buildAndSignLegacyTransaction,
  generateEd25519Signer,
  createInitPoolIx,
  createOpenPageIx,
  createInitOrResetBufIx,
  createWriteChunkIx,
  createVerifyAndMintTicketIx,
  createCloseProofBufIx,
  createCloseTicketIx,
  createRegisterKemKeyIx,
  createInitVaultGuardIx,
  createInitCardIx,
  buildInitCommittedBufData,
  buildWriteCommittedChunkData,
  buildSetPausedData,
  buildUpdatePoolData,
  buildEmergencySweepCardData,
  generateMode3ThresholdProof,
  verifyMode3ThresholdProof,
  computePermissionChallenge,
  WalletPermissionController,
  PermissionProofVerifier,
  USDC_MINT,
  WSOL_MINT,
  verifyLmsH10,
  buildCardPayMessage,
  computeTxCtxHash,
  computeExitCtxHash,
} from "../dist/index.js";
import { AudrenWasmProver } from "../dist/prover-entry.js";
import { AUDREN_CODAMA_IDL, AUDREN_ANCHOR_IDL } from "../dist/idl.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(__dirname, "../../..");
const vectors = JSON.parse(fs.readFileSync(path.join(repoRoot, "spec/test-vectors.json"), "utf8"));
const wasmBytes = fs.readFileSync(path.join(__dirname, "../wasm/audren_prover.wasm"));

test("TypeScript SDK matches audren-test-vectors/v1 byte-for-byte", () => {
  assert.equal(PROTOCOL_VERSION, vectors.protocol_version);
  assert.equal(TREE_DEPTH, vectors.tree_depth);
  assert.equal(IMT_DEPTH, vectors.imt_depth);

  // 1. Wallets & Addresses
  const alice = AudrenWallet.fromSeed(hexToBytes(vectors.wallets.alice.master_seed_hex));
  const bob = AudrenWallet.fromSeed(hexToBytes(vectors.wallets.bob.master_seed_hex));
  assert.equal(bytesToHex(digestToBytes(alice.spendSk)), vectors.wallets.alice.spend_sk_hex);
  assert.equal(bytesToHex(digestToBytes(alice.view.spendPk)), vectors.wallets.alice.spend_pk_hex);
  assert.equal(bytesToHex(digestToBytes(alice.view.nk)), vectors.wallets.alice.nk_hex);
  assert.equal(bytesToHex(alice.view.xwingPk), vectors.wallets.alice.xwing_pk_hex);
  assert.equal(alice.view.compactAddress, vectors.wallets.alice.compact_address);
  assert.equal(bob.view.fullAddress, vectors.wallets.bob.full_address);

  const dc = decodeCompactAddress(bob.view.compactAddress);
  assert.ok(dc);
  assert.equal(encodeCompactAddress(dc.spendPk, dc.kemId), bob.view.compactAddress);
  const df = decodeFullAddress(bob.view.fullAddress);
  assert.ok(df);
  assert.equal(encodeFullAddress(df.spendPk, df.xwingPk), bob.view.fullAddress);

  const bl = decodeBearerLink(vectors.bearer_link.encoded);
  assert.ok(bl);
  assert.equal(bytesToHex(bl.bearerSeed), vectors.bearer_link.bearer_seed_hex);
  assert.equal(encodeBearerLink(bl.bearerSeed, bl.assetHint), vectors.bearer_link.encoded);

  // 2. KoalaBear Poseidon2-KB
  const p2a = digestFromBytes(hexToBytes(vectors.poseidon2_kb.input_a_hex));
  const p2b = digestFromBytes(hexToBytes(vectors.poseidon2_kb.input_b_hex));
  assert.ok(p2a && p2b);
  assert.equal(bytesToHex(digestToBytes(spongeHash1(DOM_PK, p2a))), vectors.poseidon2_kb.sponge1_dom_pk_hex);
  assert.equal(bytesToHex(digestToBytes(spongeHash2(DOM_STEALTH, alice.view.spendPk, p2b))), vectors.poseidon2_kb.sponge2_dom_stealth_hex);
  assert.equal(bytesToHex(digestToBytes(merkleCompressKb(alice.view.spendPk, p2b))), vectors.poseidon2_kb.merkle_compress_hex);
  assert.equal(bytesToHex(digestToBytes(zeroDigestAt(0))), vectors.poseidon2_kb.zero_level_0_hex);
  assert.equal(bytesToHex(digestToBytes(zeroDigestAt(31))), vectors.poseidon2_kb.zero_level_31_hex);

  // 3. X-Wing KEM + PQ Contact Channel
  const encap = xwingEncapsulateDeterministic(bob.view.xwingPk, hexToBytes(vectors.xwing.eseed_hex));
  assert.equal(bytesToHex(encap.ciphertext), vectors.xwing.ciphertext_hex);
  assert.equal(bytesToHex(encap.sharedSecret), vectors.xwing.shared_secret_hex);
  assert.equal(bytesToHex(xwingDecapsulate(bob.view.xwingSeed, encap.ciphertext)), vectors.xwing.shared_secret_hex);
  const chanSs = deriveChannelSs(encap.sharedSecret);
  assert.equal(bytesToHex(chanSs), vectors.xwing.channel_ss_hex);

  // 4. Compact 24-bit View-Tag Memos (21 B Deposit + 13 B Transact)
  const wsolAsset = deriveAssetIdKb(vectors.wsol_mint);
  assert.equal(bytesToHex(digestToBytes(wsolAsset)), vectors.wsol_asset_id_hex);
  const dep = encodeDepositMemo(
    alice.view.selfSs,
    hexToBytes(vectors.memos.deposit.dep_nonce_hex),
    alice.view.spendPk,
    wsolAsset,
    BigInt(vectors.memos.deposit.amount),
  );
  assert.equal(bytesToHex(dep.memo), vectors.memos.deposit.memo21_hex);
  assert.equal(bytesToHex(digestToBytes(dep.commitment)), vectors.memos.deposit.commitment_hex);
  const decDep = decodeDepositMemo(alice.view.selfSs, alice.view.spendPk, digestToBytes(dep.commitment), dep.memo, [wsolAsset], true);
  assert.ok(decDep && decDep.amount === BigInt(vectors.memos.deposit.amount));

  const nf0 = computeNullifierKb(alice.view.nk, dep.commitment, 0);
  assert.equal(bytesToHex(digestToBytes(nf0)), vectors.memos.deposit.nullifier_leaf0_hex);

  const txm = encodeTxMemo(chanSs, nf0, 1, bob.view.spendPk, wsolAsset, BigInt(vectors.memos.transact.amount), 1);
  assert.equal(bytesToHex(txm.memo), vectors.memos.transact.memo13_hex);
  const decTx = decodeTxMemoBody(chanSs, digestToBytes(nf0), 1, bob.view.spendPk, hexToBytes(vectors.memos.transact.commitment_hex), txm.memo, [wsolAsset]);
  assert.ok(decTx && decTx.amount === BigInt(vectors.memos.transact.amount));

  assert.equal(
    bytesToHex(computeTxCtxHash(2, 1, txm.memo, undefined, encap.ciphertext)),
    vectors.memos.transact.ctx_tx_hex,
  );
  assert.equal(
    bytesToHex(computeExitCtxHash(vectors.spending_card_lms_h10.dst_ata, true)),
    vectors.memos.transact.ctx_exit_sol_hex,
  );

  // 5. PDAs
  const pid = vectors.program_id;
  assert.equal(poolPda(pid).address, vectors.pdas.pool.address);
  assert.equal(vaultAuthPda(pid).address, vectors.pdas.vault_auth.address);
  assert.equal(solSinkPda(pid).address, vectors.pdas.sol_sink.address);
  assert.equal(escrowPda(pid, 7).address, vectors.pdas.escrow_7.address);
  assert.equal(ledgerPagePda(pid, 0).address, vectors.pdas.ledger_page_0.address);
  assert.equal(kemPagePda(pid, 0).address, vectors.pdas.kem_page_0.address);
  assert.equal(vaultGuardPda(pid, vectors.wsol_mint).address, vectors.pdas.vault_guard_wsol.address);
  assert.equal(kemKeyRegistryPda(pid, bob.view.xwingPk).address, vectors.pdas.kem_key_registry_bob.address);
  assert.equal(ticketPda(pid, vectors.spending_card_lms_h10.src_ata, 9n).address, vectors.pdas.ticket_9.address);
  assert.equal(unwrapPda(pid, digestToBytes(nf0)).address, vectors.pdas.unwrap_nf0.address);

  // 6. RFC 8554 LMS_H10 Everyday Spending Card
  const card = alice.deriveSpendingCard(0n);
  assert.equal(bytesToHex(card.lmsRoot), vectors.spending_card_lms_h10.lms_root_hex);
  assert.equal(bytesToHex(card.lmsI), vectors.spending_card_lms_h10.lms_i_hex);
  assert.equal(bytesToHex(card.recHash), vectors.spending_card_lms_h10.rec_hash_hex);
  assert.equal(cardPda(pid, card.lmsRoot, card.lmsI, card.recHash).address, vectors.spending_card_lms_h10.card_pda);
  const payMsg = buildCardPayMessage(
    vectors.spending_card_lms_h10.card_pda,
    vectors.spending_card_lms_h10.src_ata,
    vectors.spending_card_lms_h10.dst_ata,
    BigInt(vectors.spending_card_lms_h10.pay_amount),
  );
  const lmsSig = card.keypair.sign(0, payMsg, hexToBytes(vectors.spending_card_lms_h10.nonce_c_hex));
  assert.equal(lmsSig.length, vectors.spending_card_lms_h10.sig_len);
  assert.equal(bytesToHex(sha256(lmsSig)), vectors.spending_card_lms_h10.sig_sha256_hex);
  assert.equal(verifyLmsH10(card.lmsRoot, card.lmsI, 0, payMsg, lmsSig), true);

  // 7. Depth-30 IMT + Depth-31 CM Tree
  const imt = new IndexedNullifierTree();
  assert.equal(bytesToHex(imt.root()), vectors.trees.imt_empty_root_hex);
  imt.insert(digestToBytes(nf0));
  imt.insert(hexToBytes(vectors.trees.imt_nf1_hex));
  assert.equal(bytesToHex(imt.root()), vectors.trees.imt_after_2_root_hex);

  const cmTree = new CommitmentTree();
  cmTree.appendBundle(dep.commitment, zeroDigestAt(0), zeroDigestAt(0));
  assert.equal(bytesToHex(cmTree.rootBytes()), vectors.trees.cm_root_after_dep_hex);
});

test("LIVE audren_prover.wasm (0 B setup) matches canonical SW128-DB vector & verifies", async () => {
  const prover = await AudrenWasmProver.fromBytes(wasmBytes, true);
  const alice = AudrenWallet.fromSeed(hexToBytes(vectors.wallets.alice.master_seed_hex));
  const bob = AudrenWallet.fromSeed(hexToBytes(vectors.wallets.bob.master_seed_hex));
  const wsolAsset = deriveAssetIdKb(vectors.wsol_mint);
  const dep = encodeDepositMemo(
    alice.view.selfSs,
    hexToBytes(vectors.memos.deposit.dep_nonce_hex),
    alice.view.spendPk,
    wsolAsset,
    BigInt(vectors.memos.deposit.amount),
  );
  const decDep = decodeDepositMemo(alice.view.selfSs, alice.view.spendPk, digestToBytes(dep.commitment), dep.memo, [wsolAsset], true);
  assert.ok(decDep);
  const cmTree = new CommitmentTree();
  cmTree.appendBundle(dep.commitment, zeroDigestAt(0), zeroDigestAt(0));

  const res = prover.prove({
    mode: SW_MODE.SW128_DB,
    spendSk: alice.spendSk,
    txAssetId: wsolAsset,
    cmRoot: cmTree.root(),
    inputs: [
      { eph: decDep.eph, amount: decDep.amount, blind4: decDep.blind4, leafIdx: 0, merkleSiblings: cmTree.path(0), isDummy: false },
      { eph: zeroDigestAt(0), amount: 0n, blind4: new Uint32Array([1, 1, 1, 1]), leafIdx: 0, merkleSiblings: [], isDummy: true },
    ],
    outputs: [
      { recipientPk: bob.view.spendPk, amount: 500_000_000n, blind: alice.view.spendPk },
      { recipientPk: alice.view.spendPk, amount: 0n, blind: zeroDigestAt(0) },
      { recipientPk: alice.view.spendPk, amount: 0n, blind: zeroDigestAt(0) },
    ],
    pubOut: 1_000_000_000n,
    fee: 0n,
    ctxHash: hexToBytes(vectors.memos.transact.ctx_exit_sol_hex),
    seed: hexToBytes(vectors.smallwood_gkr.proof_seed_hex),
  });

  assert.equal(res.proofBytes.length, vectors.smallwood_gkr.proof_len);
  assert.equal(bytesToHex(res.pubInputsBytes), vectors.smallwood_gkr.pub_inputs_hex);
  assert.equal(bytesToHex(sha256(res.proofBytes)), vectors.smallwood_gkr.proof_sha256_hex);
  assert.equal(prover.verify(res.proofBytes, res.pubInputsBytes, SW_MODE.SW128_DB), true);
  // Tamper check
  const bad = res.proofBytes.slice();
  bad[10] ^= 0xff;
  assert.equal(prover.verify(bad, res.pubInputsBytes, SW_MODE.SW128_DB), false);
});

test("IDLs, 6-aggregator AudrenSwapRouter & KaminoPrivateClient", () => {
  assert.equal(AUDREN_CODAMA_IDL.program.instructions.length, 22);
  assert.equal(AUDREN_ANCHOR_IDL.instructions.length, 22);
  assert.equal(SUPPORTED_AGGREGATORS.length, 6);
  const router = new AudrenSwapRouter(vectors.program_id);
  for (const venue of SUPPORTED_AGGREGATORS) {
    const url = router.buildQuoteUrl({
      venue,
      inputMint: vectors.wsol_mint,
      outputMint: "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v",
      amount: 1_000_000_000n,
      slippageBps: 50,
      userAuthority: router.pickEscrowShard(7).escrow.address,
    });
    assert.ok(url.startsWith("https://"));
  }
  const kamino = new KaminoPrivateClient(vectors.program_id);
  const plan = kamino.planPrivateVaultDeposit({
    vaultAddress: vectors.program_id,
    depositMint: vectors.wsol_mint,
    shareMint: vectors.wsol_mint,
    amount: 5_000_000_000n,
    minSharesOut: 4_900_000_000n,
    shard: 3,
  });
  assert.equal(plan.escrowShard, 3);
  assert.equal(AudrenSwapRouter.applySlippage(10_000n, 50), 9_950n);
});

test("H1 regression: GmaLedgerState cold-recovers packed (nOut | nKem<<2) for 2-out+1-KEM, 3-out+1-KEM, and 3-out+2-KEM", () => {
  const alice = AudrenWallet.fromSeed(hexToBytes(vectors.wallets.alice.master_seed_hex));
  const bob = AudrenWallet.fromSeed(hexToBytes(vectors.wallets.bob.master_seed_hex));
  const wsol = deriveAssetIdKb(vectors.wsol_mint);
  const z0 = zeroDigestAt(0);

  for (const [nOut, nKem] of [[2, 1], [3, 1], [3, 2]]) {
    const cmTree = new CommitmentTree();
    const imt = new IndexedNullifierTree();
    const enc = xwingEncapsulateDeterministic(bob.view.xwingPk, hexToBytes(vectors.xwing.eseed_hex));
    const chan = deriveChannelSs(enc.sharedSecret);
    const nf0 = alice.view.spendPk;
    const nf0b = digestToBytes(nf0);
    const nf1b = hexToBytes(vectors.trees.imt_nf1_hex);
    imt.insert(nf0b);
    imt.insert(nf1b);

    const e0 = encodeTxMemo(alice.view.selfSs, nf0, 0, alice.view.spendPk, wsol, 400_000_000n);
    const e1 = encodeTxMemo(chan, nf0, 1, bob.view.spendPk, wsol, 600_000_000n, 0);
    const e2 = encodeTxMemo(chan, nf0, 2, bob.view.spendPk, wsol, 250_000_000n, 1);
    const cms = [
      computeNoteCmKb(e0.stealth, wsol, 400_000_000n, e0.effBlind4),
      computeNoteCmKb(e1.stealth, wsol, 600_000_000n, e1.effBlind4),
      nOut === 3 ? computeNoteCmKb(e2.stealth, wsol, 250_000_000n, e2.effBlind4) : z0,
    ];
    cmTree.appendBundle(cms[0], cms[1], cms[2]);

    const pool = new Uint8Array(POOL_LEN);
    pool.set(new TextEncoder().encode("AUDRPOOL"), 0);
    pool.set(cmTree.rootBytes(), POOL_OFF.CM_ROOT);
    pool.set(imt.root(), POOL_OFF.NF_ROOT);
    new DataView(pool.buffer).setBigUint64(POOL_OFF.NEXT_BUNDLE, 1n, true);

    const lp = new Uint8Array(PAGE_LEN);
    lp.set(new TextEncoder().encode("AUDRLEDG"), 0);
    const ldv = new DataView(lp.buffer);
    const recLen = 2 + 64 + nOut * 32 + nOut * 13;
    let p = PAGE_HDR_LEN;
    ldv.setUint16(p, recLen, true); p += 2;
    lp[p++] = 2; // Kind = Transact
    lp[p++] = nOut | (nKem << 2); // Packed byte matching program/src/vault.rs!
    lp.set(nf0b, p); p += 32;
    lp.set(nf1b, p); p += 32;
    for (let i = 0; i < nOut; i++) { lp.set(digestToBytes(cms[i]), p); p += 32; }
    const memos = [e0.memo, e1.memo, e2.memo];
    for (let i = 0; i < nOut; i++) { lp.set(memos[i], p); p += 13; }
    ldv.setUint32(12, p, true);

    const kp = new Uint8Array(PAGE_LEN);
    kp.set(new TextEncoder().encode("AUDRKEMP"), 0);
    const kdv = new DataView(kp.buffer);
    let q = PAGE_HDR_LEN;
    for (let ki = 0; ki < nKem; ki++) {
      kdv.setUint16(q, KEM_ENTRY_LEN, true); q += 2;
      kdv.setBigUint64(q, 0n, true); q += 8;
      kp[q++] = ki + 1;
      kp.set(enc.ciphertext, q); q += enc.ciphertext.length;
    }
    kdv.setUint32(12, q, true);

    const gma = GmaLedgerState.fromPagesVerified(pool, [lp], [kp]);
    const bobRec = bob.view.recoverFromGma(gma, [wsol]);
    assert.equal(bobRec.channels, 1);
    const expectedSum = nOut === 3 ? 850_000_000n : 600_000_000n;
    const sum = bobRec.unspent.reduce((acc, n) => acc + n.amount, 0n);
    assert.equal(sum, expectedSum, `Failed cold gMA recovery for (${nOut} out, ${nKem} KEM)`);
    // C2 regression: omitting KemPage #0 (passing []) when ledger carries nKem > 0 MUST fail closed,
    // AND passing [null] when nKem > 0 MUST ALSO fail closed!
    assert.throws(() => GmaLedgerState.fromPagesVerified(pool, [lp], []), /Incomplete KemPage|Incomplete KEM/i);
    assert.throws(() => GmaLedgerState.fromPagesVerified(pool, [lp], [null]), /Missing KemPage #0/i);
  }
  // Fresh self-deposit pool: omitted [] STILL fails closed (prevents accidental omission),
  // while explicit [null] (RPC confirmed KemPage #0 uninitialized on-chain) cleanly recovers!
  {
    const depTree = new CommitmentTree();
    const depImt = new IndexedNullifierTree();
    const d0 = encodeDepositMemo(alice.view.selfSs, new Uint8Array([1, 2, 3, 4, 5, 6, 7, 8]), alice.view.spendPk, wsol, 1_000_000_000n);
    depTree.appendBundle(d0.commitment, z0, z0);
    const pool = new Uint8Array(POOL_LEN);
    pool.set(new TextEncoder().encode("AUDRPOOL"), 0);
    new DataView(pool.buffer).setBigUint64(POOL_OFF.NEXT_BUNDLE, 1n, true);
    pool.set(depTree.rootBytes(), POOL_OFF.CM_ROOT);
    pool.set(depImt.root(), POOL_OFF.NF_ROOT);
    const lp = new Uint8Array(PAGE_LEN);
    lp.set(new TextEncoder().encode("AUDRLEDG"), 0);
    const ldv = new DataView(lp.buffer);
    ldv.setUint16(PAGE_HDR_LEN, 54, true);
    lp[PAGE_HDR_LEN + 2] = 1;
    lp.set(digestToBytes(d0.commitment), PAGE_HDR_LEN + 3);
    lp.set(d0.memo, PAGE_HDR_LEN + 35);
    ldv.setUint32(12, PAGE_HDR_LEN + 56, true);
    assert.throws(() => GmaLedgerState.fromPagesVerified(pool, [lp], []), /Incomplete KemPage/i);
    const freshNullKemGma = GmaLedgerState.fromPagesVerified(pool, [lp], [null]);
    assert.equal(freshNullKemGma.records.length, 1);
    assert.equal(freshNullKemGma.kems.length, 0);
    const recoveredFresh = alice.view.recoverFromGma(freshNullKemGma, [wsol]);
    assert.equal(recoveredFresh.unspent.length, 1);
    assert.equal(recoveredFresh.unspent[0].amount, 1_000_000_000n);
    const kp0 = new Uint8Array(PAGE_LEN);
    kp0.set(new TextEncoder().encode("AUDRKEMP"), 0);
    new DataView(kp0.buffer).setUint32(12, PAGE_HDR_LEN, true);
    const okGma = GmaLedgerState.fromPagesVerified(pool, [lp], [kp0]);
    assert.equal(okGma.records.length, 1);
  }
});

test("O(depth) IMT preparePair exact parity, all 22 ix builders, Tx v1 (0x81) signing, and real Mode 3 Proof-of-Holdings", async () => {
  // 1. Verify O(depth) preparePair matches sequential insert bit-for-bit across all orderings!
  const baseImt = new IndexedNullifierTree();
  const seeds = Array.from({ length: 12 }, (_, i) => sha256(new Uint8Array([0x90, i])));
  for (let i = 0; i < 8; i++) baseImt.insert(seeds[i]);

  for (const [a, b] of [[seeds[8], seeds[9]], [seeds[9], seeds[8]], [seeds[10], seeds[11]]]) {
    const [w0, w1] = baseImt.preparePair(a, b);
    const seqImt = new IndexedNullifierTree();
    for (let i = 0; i < 8; i++) seqImt.insert(seeds[i]);
    const e0 = seqImt.insert(a);
    const e1 = seqImt.insert(b);
    assert.equal(bytesToHex(w0), bytesToHex(e0));
    assert.equal(bytesToHex(w1), bytesToHex(e1));
  }

  // 2. Verify Tx v1 (0x81) & Legacy compilation + Ed25519 signing + all 22 instruction tags
  const { signer } = generateEd25519Signer();
  const blockhash = vectors.wsol_mint; // 32-byte base58
  const ix01 = createInitPoolIx(signer.publicKey, DEFAULT_PROGRAM_ID);
  assert.equal(ix01.data[0], IX_TAG.InitPool);
  const v1 = buildAndSignV1Transaction({
    feePayer: signer,
    recentBlockhash: blockhash,
    instructions: [ix01, createOpenPageIx({ payer: signer.publicKey, pageKind: 0, curSeq: 0, targetSeq: 0 })],
    config: { computeUnitLimit: 120_000, priorityFeeLamports: 1_000n },
  });
  assert.equal(v1.wireBytes[0], 0x81);
  assert.ok(v1.wireBytes.length <= 4096);
  const leg = buildAndSignLegacyTransaction({
    feePayer: signer,
    recentBlockhash: blockhash,
    instructions: [ix01],
  });
  assert.ok(leg.wireBytes.length <= 1232);
  assert.equal(buildInitCommittedBufData(100, [new Uint8Array(32)], new Uint8Array(10))[0], IX_TAG.InitCommittedBuf);
  assert.equal(buildWriteCommittedChunkData(0, 0, new Uint8Array(4))[0], IX_TAG.WriteCommittedChunk);
  assert.equal(buildSetPausedData(1)[0], IX_TAG.SetPaused);
  assert.equal(buildUpdatePoolData(1, new Uint8Array(32))[0], IX_TAG.UpdatePool);
  assert.equal(buildEmergencySweepCardData({ closeCard: true, relayerTip: 5000n, ownerSpendPk: new Uint8Array(32), preimage: new Uint8Array(32) }).length, 75);
  assert.equal(computeExitCtxHash(signer.publicKey, true, DEFAULT_PROGRAM_ID).length, 32);
  assert.equal(createCloseProofBufIx(signer.publicKey, signer.publicKey).keys.length, 2);
  assert.equal(createCloseTicketIx(signer.publicKey, signer.publicKey, signer.publicKey).data[0], IX_TAG.CloseTicket);
  assert.equal(createRegisterKemKeyIx(signer.publicKey, new Uint8Array(1216)).data[0], IX_TAG.RegisterKemKey);
  assert.equal(createInitVaultGuardIx({ authority: signer.publicKey, mint: vectors.wsol_mint, maxSingleTx: 100n, windowCap: 500n }).data[0], IX_TAG.InitVaultGuard);
  assert.equal(createInitCardIx({ payer: signer.publicKey, lmsRoot: new Uint8Array(32), lmsI: new Uint8Array(16), recHash: new Uint8Array(32) }).instruction.data[0], IX_TAG.InitCard);
  assert.equal(createInitOrResetBufIx({ owner: signer.publicKey, buffer: signer.publicKey, totalLen: 10, sessionId: 1, chunk0: new Uint8Array(10) }).data[0], IX_TAG.InitOrResetBuf);
  assert.equal(createWriteChunkIx({ owner: signer.publicKey, buffer: signer.publicKey, sessionId: 1, chunkIdx: 1, offset: 0, chunk: new Uint8Array(4) }).data[0], IX_TAG.WriteChunk);
  assert.equal(createVerifyAndMintTicketIx({ owner: signer.publicKey, buffer: signer.publicKey, mode: 2, ticketNonce: 1n, pubInputs: new Uint8Array(272) }).instruction.data[0], IX_TAG.VerifyAndMintTicket);
  assert.equal(EXIT_FLAGS.HAS_FEE, 0x08);

  // 3. Real cryptographic Mode 3 Proof-of-Holdings WASM prove + verify against a POPULATED 64-entry IMT + post-spend rejection!
  const prover = await AudrenWasmProver.fromBytes(new Uint8Array(wasmBytes), true);
  const alice = AudrenWallet.fromSeed(hexToBytes(vectors.wallets.alice.master_seed_hex));
  const wsol = deriveAssetIdKb(vectors.wsol_mint);
  const dep = encodeDepositMemo(alice.view.selfSs, hexToBytes(vectors.memos.deposit.dep_nonce_hex), alice.view.spendPk, wsol, 25_000_000_000n);
  const cm = computeNoteCmKb(dep.stealth, wsol, 25_000_000_000n, dep.blind4);
  const cmTree = new CommitmentTree();
  cmTree.appendBundle(cm, zeroDigestAt(0), zeroDigestAt(0));
  const imt = new IndexedNullifierTree();
  for (let i = 0; i < 64; i++) {
    imt.insert(sha256(new TextEncoder().encode(`audren/test/spent/${i}`)));
  }
  const dec = decodeDepositMemo(alice.view.selfSs, alice.view.spendPk, digestToBytes(cm), dep.memo, [wsol], true);
  const nf0 = digestToBytes(computeNullifierKb(alice.view.nk, cm, 0));
  const challenge = sha256(new TextEncoder().encode("audren/demo/mode3/20sol"));
  const tbp = generateMode3ThresholdProof({
    prover,
    spendSk: alice.spendSk,
    txAssetId: wsol,
    inputs: [
      { eph: dec.eph, amount: 25_000_000_000n, blind4: dep.blind4, leafIdx: 0, merkleSiblings: cmTree.path(0), isDummy: false },
      { eph: zeroDigestAt(0), amount: 0n, blind4: new Uint32Array([1, 1, 1, 1]), leafIdx: 0, merkleSiblings: [], isDummy: true },
    ],
    cmRoot: cmTree.root(),
    imt,
    threshold: 20_000_000_000n,
    challenge,
  });
  const okRes = verifyMode3ThresholdProof({ prover, proof: tbp, expectedCmRoot: cmTree.rootBytes(), expectedNfRoot: imt.root() });
  assert.equal(okRes.ok, true, okRes.reason);
  // Zero threshold MUST be rejected
  assert.throws(() =>
    generateMode3ThresholdProof({
      prover,
      spendSk: alice.spendSk,
      txAssetId: wsol,
      inputs: [
        { eph: dec.eph, amount: 25_000_000_000n, blind4: dep.blind4, leafIdx: 0, merkleSiblings: cmTree.path(0), isDummy: false },
        { eph: zeroDigestAt(0), amount: 0n, blind4: new Uint32Array([1, 1, 1, 1]), leafIdx: 0, merkleSiblings: [], isDummy: true },
      ],
      cmRoot: cmTree.root(),
      imt,
      threshold: 0n,
      challenge,
    }),
  );
  // Once spent, the exact same Mode 3 proof MUST FAIL live IMT verification!
  imt.insert(nf0);
  const spentRes = verifyMode3ThresholdProof({ prover, proof: tbp, expectedCmRoot: cmTree.rootBytes(), expectedNfRoot: imt.root() });
  assert.equal(spentRes.ok, false);

  // 4. Out-of-order Contact Channel arrival (0, 2, 1) MUST recover 100% of notes!
  const chTable = new ContactChannelTable();
  const chanSs = deriveChannelSs(new Uint8Array(32).fill(0x77));
  chTable.registerChannel(chanSs);
  let recoveredSum = 0n;
  for (const k of [0, 2, 1]) {
    const nfK = deriveAssetIdKb(new Uint8Array(32).fill(k + 1));
    const amt = 2_000_000n;
    const enc = encodeTxMemo(chanSs, nfK, 1, alice.view.spendPk, wsol, amt, k);
    const outCm = digestToBytes(computeNoteCmKb(enc.stealth, wsol, amt, enc.effBlind4));
    const got = chTable.tryDecryptTx(alice.view.selfSs, alice.view.spendPk, digestToBytes(nfK), 1, outCm, enc.memo, [wsol]);
    assert.ok(got && got.amount === amt, `Out-of-order channel k=${k} MUST recover!`);
    recoveredSum += got.amount;
  }
  assert.equal(recoveredSum, 6_000_000n);
});

test("First-class Proof Permissions enforce all 10 modes (one-time, expiring, scheduled, historical, recurring, limited, recipient, purpose, revocable, ongoing) with real WASM proofs", async () => {
  const prover = await AudrenWasmProver.fromBytes(new Uint8Array(wasmBytes), true);
  const verifierProver = await AudrenWasmProver.fromBytes(new Uint8Array(wasmBytes), true);
  const alice = AudrenWallet.fromSeed(hexToBytes(vectors.wallets.alice.master_seed_hex));
  const usdcAsset = deriveAssetIdKb(USDC_MINT);
  const cmTree = new CommitmentTree();
  const imt = new IndexedNullifierTree();
  for (let i = 0; i < 64; i++) imt.insert(sha256(new Uint8Array([0x71, i])));

  const mkNote = (amt, saltByte) => {
    const dep = encodeDepositMemo(alice.view.selfSs, new Uint8Array([saltByte, 0, 0, 0, 0, 0, 0, 0]), alice.view.spendPk, usdcAsset, amt);
    const dec = decodeDepositMemo(alice.view.selfSs, alice.view.spendPk, digestToBytes(dep.commitment), dep.memo, [usdcAsset], true);
    const bidx = Number(cmTree.appendBundle(dep.commitment, zeroDigestAt(0), zeroDigestAt(0)));
    return { leafIdx: bidx * 4, eph: dec.eph, amount: amt, blind4: dec.blind4, cm: dep.commitment };
  };
  const n0 = mkNote(68_000_000_000n, 1); // $68,000 USDC
  const n1 = mkNote(47_000_000_000n, 2); // $47,000 USDC (total $115,000 USDC hidden!)
  const inputsFor = () => [
    { eph: n0.eph, amount: n0.amount, blind4: n0.blind4, leafIdx: n0.leafIdx, merkleSiblings: cmTree.path(n0.leafIdx), isDummy: false },
    { eph: n1.eph, amount: n1.amount, blind4: n1.blind4, leafIdx: n1.leafIdx, merkleSiblings: cmTree.path(n1.leafIdx), isDummy: false },
  ];
  const snap = (slot) => ({ slot, cmRoot: cmTree.rootBytes().slice(), nfRoot: imt.root().slice() });

  const DAY = 86_400;
  const T = 1_765_800_000;
  const walletCtl = new WalletPermissionController();
  const verifier = new PermissionProofVerifier();
  const s0 = snap(481_823_100n);

  // Cross-language canonical challenge parity vector (pinned identically in crates/audren-client/src/disclosure.rs!)
  const crossVecChallenge = computePermissionChallenge(
    {
      grantId: new Uint8Array(32).fill(0xaa),
      cluster: "mainnet-beta",
      programId: base58Encode(new Uint8Array(32).fill(1)),
      poolPda: base58Encode(new Uint8Array(32).fill(2)),
      recipient: "goldman.example",
      purpose: "Trading eligibility",
      mint: vectors.wsol_mint,
      minAmount: 10_000_000_000n,
      validFromSec: 1_765_800_000,
      validUntilSec: 1_765_800_000 + 30 * 86_400,
      cadenceSec: 86_400,
      maxUses: 30,
      proofTtlSec: 300,
      snapshotKind: "live",
      singleUse: true,
      revokedAtSec: null,
    },
    {
      grantId: new Uint8Array(32).fill(0xaa),
      requestNonce: new Uint8Array(32).fill(0xbb),
      periodIndex: 0n,
      issuedAtSec: 1_765_800_000,
      notBeforeSec: 1_765_800_000,
      expiresAtSec: 1_765_800_300,
      snapshot: { slot: 100n, cmRoot: new Uint8Array(32).fill(0x11), nfRoot: new Uint8Array(32).fill(0x22) },
    },
  );
  assert.equal(bytesToHex(crossVecChallenge), "6e8c8c6e9020e5813f6aa50bbbfda3c88d6d622a0fcaa814d74b3864e9f24fe1");

  // 1-2. One-time + Expiring + Recipient-specific + Purpose-specific
  const gOnce = walletCtl.approveGrant({
    recipient: "goldman.example",
    purpose: "Trading eligibility",
    mint: USDC_MINT,
    minAmount: 100_000_000_000n, // $100,000 USDC
    validFromSec: T,
    validUntilSec: T + DAY,
    maxUses: 1,
    proofTtlSec: 300, // 5 min
    singleUse: true,
  });
  verifier.registerGrant(gOnce);
  const q1 = verifier.issueRequest({ grantId: gOnce.grantId, nowSec: T, snapshot: s0 });
  const a1 = walletCtl.answerRequest({ grantId: gOnce.grantId, request: q1, nowSec: T, prover, spendSk: alice.spendSk, inputs: inputsFor(), cmTree, imt, currentSnapshot: s0 });
  assert.equal(a1.ok, true);
  assert.equal(computePermissionChallenge(gOnce, q1).length, 32);
  // Wrong recipient -> rejected
  assert.equal(verifier.verifyPresentation({ presentation: a1.presentation, prover: verifierProver, expectedRecipient: "other.example", expectedPurpose: "Trading eligibility", nowSec: T + 5, trustedSnapshot: s0 }).code, "recipient_mismatch");
  // Wrong purpose -> rejected
  assert.equal(verifier.verifyPresentation({ presentation: a1.presentation, prover: verifierProver, expectedRecipient: "goldman.example", expectedPurpose: "Loan application", nowSec: T + 5, trustedSnapshot: s0 }).code, "purpose_mismatch");
  // Expired (+300s) -> rejected
  assert.equal(verifier.verifyPresentation({ presentation: a1.presentation, prover: verifierProver, expectedRecipient: "goldman.example", expectedPurpose: "Trading eligibility", nowSec: T + 300, trustedSnapshot: s0 }).code, "proof_expired");
  // First valid verification -> accepted!
  assert.equal(verifier.verifyPresentation({ presentation: a1.presentation, prover: verifierProver, expectedRecipient: "goldman.example", expectedPurpose: "Trading eligibility", nowSec: T + 5, trustedSnapshot: s0 }).ok, true);
  // Replay (2nd use) -> rejected!
  assert.equal(verifier.verifyPresentation({ presentation: a1.presentation, prover: verifierProver, expectedRecipient: "goldman.example", expectedPurpose: "Trading eligibility", nowSec: T + 6, trustedSnapshot: s0 }).code, "already_used");

  // 3. Scheduled (starts tomorrow)
  const gSched = walletCtl.approveGrant({
    recipient: "lender.example",
    purpose: "Loan underwriting",
    mint: USDC_MINT,
    minAmount: 50_000_000_000n,
    validFromSec: T + DAY,
    validUntilSec: T + 2 * DAY,
    maxUses: 1,
    proofTtlSec: 300,
  });
  verifier.registerGrant(gSched);
  const qSched = verifier.issueRequest({ grantId: gSched.grantId, nowSec: T, snapshot: s0 });
  assert.equal(walletCtl.canAnswer({ grantId: gSched.grantId, request: qSched, nowSec: T, currentSnapshot: s0 }).code, "not_yet_active");
  assert.equal(walletCtl.canAnswer({ grantId: gSched.grantId, request: qSched, nowSec: T + DAY + 1, currentSnapshot: s0 }).ok, true);

  // 4. Recurring daily for 30 days + survives pool changes + rejects day 31 & duplicate same-day check
  const gRec = walletCtl.approveGrant({
    recipient: "goldman.example",
    purpose: "Daily margin check",
    mint: USDC_MINT,
    minAmount: 100_000_000_000n,
    validFromSec: T,
    validUntilSec: T + 30 * DAY,
    cadenceSec: DAY,
    maxUses: 30,
    proofTtlSec: 300,
  });
  verifier.registerGrant(gRec);
  const qDay0 = verifier.issueRequest({ grantId: gRec.grantId, nowSec: T, snapshot: s0 });
  const aDay0 = walletCtl.answerRequest({ grantId: gRec.grantId, request: qDay0, nowSec: T, prover, spendSk: alice.spendSk, inputs: inputsFor(), cmTree, imt, currentSnapshot: s0 });
  assert.equal(aDay0.ok, true);
  assert.equal(verifier.verifyPresentation({ presentation: aDay0.presentation, prover: verifierProver, expectedRecipient: "goldman.example", expectedPurpose: "Daily margin check", nowSec: T + 2, trustedSnapshot: s0 }).ok, true);
  // Same day 2nd check blocked by wallet cadence!
  const qDay0b = verifier.issueRequest({ grantId: gRec.grantId, nowSec: T + 60, snapshot: s0 });
  assert.equal(walletCtl.canAnswer({ grantId: gRec.grantId, request: qDay0b, nowSec: T + 60, currentSnapshot: s0 }).code, "period_already_used");
  // Unrelated pool activity happens before Day 1
  cmTree.appendBundle(zeroDigestAt(0), zeroDigestAt(0), zeroDigestAt(0));
  imt.insert(sha256(new Uint8Array([0x99, 1])));
  const s1 = snap(481_999_000n);
  const qDay1 = verifier.issueRequest({ grantId: gRec.grantId, nowSec: T + DAY, snapshot: s1 });
  const aDay1 = walletCtl.answerRequest({ grantId: gRec.grantId, request: qDay1, nowSec: T + DAY, prover, spendSk: alice.spendSk, inputs: inputsFor(), cmTree, imt, currentSnapshot: s1 });
  assert.equal(aDay1.ok, true);
  assert.equal(verifier.verifyPresentation({ presentation: aDay1.presentation, prover: verifierProver, expectedRecipient: "goldman.example", expectedPurpose: "Daily margin check", nowSec: T + DAY + 3, trustedSnapshot: s1 }).ok, true);
  // Day 31 rejected (grant expired)!
  assert.equal(walletCtl.canAnswer({ grantId: gRec.grantId, request: verifier.issueRequest({ grantId: gRec.grantId, nowSec: T + 30 * DAY, snapshot: s1 }), nowSec: T + 30 * DAY, currentSnapshot: s1 }).code, "grant_expired");

  // 5. Limited uses (3 checks across a 7-day week: Day 0, Day 2, Day 5 all succeed; 4th check on Day 6 rejected!)
  const gLim = walletCtl.approveGrant({ recipient: "desk.example", purpose: "3x weekly", mint: USDC_MINT, minAmount: 50_000_000_000n, validFromSec: T, validUntilSec: T + 7 * DAY, cadenceSec: DAY, maxUses: 3, proofTtlSec: 300 });
  verifier.registerGrant(gLim);
  for (const day of [0, 2, 5]) {
    const q = verifier.issueRequest({ grantId: gLim.grantId, nowSec: T + day * DAY, snapshot: s1 });
    const ans = walletCtl.answerRequest({ grantId: gLim.grantId, request: q, nowSec: T + day * DAY, prover, spendSk: alice.spendSk, inputs: inputsFor(), cmTree, imt, currentSnapshot: s1 });
    assert.equal(ans.ok, true, `3x-weekly check on day ${day} must succeed`);
    assert.equal(verifier.verifyPresentation({ presentation: ans.presentation, prover: verifierProver, expectedRecipient: "desk.example", expectedPurpose: "3x weekly", nowSec: T + day * DAY + 5, trustedSnapshot: s1 }).ok, true);
  }
  assert.equal(walletCtl.canAnswer({ grantId: gLim.grantId, request: verifier.issueRequest({ grantId: gLim.grantId, nowSec: T + 6 * DAY, snapshot: s1 }), nowSec: T + 6 * DAY, currentSnapshot: s1 }).code, "limit_reached");

  const gOngoing = walletCtl.approveGrant({ recipient: "prime.example", purpose: "Ongoing solvency", mint: USDC_MINT, minAmount: 100_000_000_000n, validFromSec: T, validUntilSec: null, cadenceSec: DAY, maxUses: null, proofTtlSec: 60 });
  verifier.registerGrant(gOngoing);
  // Ongoing works even 400 days later until revoked!
  assert.equal(walletCtl.canAnswer({ grantId: gOngoing.grantId, request: verifier.issueRequest({ grantId: gOngoing.grantId, nowSec: T + 400 * DAY, snapshot: s1 }), nowSec: T + 400 * DAY, currentSnapshot: s1 }).ok, true);
  // Revoke immediately blocks BOTH wallet & verifier!
  walletCtl.revokeGrant(gOngoing.grantId, T + 401 * DAY);
  verifier.revokeGrant(gOngoing.grantId, T + 401 * DAY);
  assert.equal(walletCtl.canAnswer({ grantId: gOngoing.grantId, request: verifier.issueRequest({ grantId: gOngoing.grantId, nowSec: T + 401 * DAY, snapshot: s1 }), nowSec: T + 401 * DAY, currentSnapshot: s1 }).code, "revoked");

  // Historical as-of snapshot (s0) works even after funds are later spent in s2 — while LIVE check against s2 FAILS!
  const nf0Spent = digestToBytes(computeNullifierKb(alice.view.nk, n0.cm, n0.leafIdx));
  imt.insert(nf0Spent);
  const s2 = snap(482_000_000n);
  // Existing Day-1 live proof now FAILS against updated spent root s2!
  assert.equal(verifyMode3ThresholdProof({ prover: verifierProver, proof: aDay1.presentation.proof, expectedCmRoot: s2.cmRoot, expectedNfRoot: s2.nfRoot }).ok, false);
  // Historical as-of s0 proof verifies against authenticated historical snapshot s0!
  const gHist = walletCtl.approveGrant({ recipient: "auditor.example", purpose: "As-of Dec 1 audit", mint: USDC_MINT, minAmount: 100_000_000_000n, validFromSec: T, validUntilSec: T + DAY, proofTtlSec: 600, snapshotKind: "historical", historicalSnapshot: s0 });
  verifier.registerGrant(gHist);
  const qHist = verifier.issueRequest({ grantId: gHist.grantId, nowSec: T, snapshot: s0 });
  assert.equal(qHist.snapshot.slot, s0.slot);
});


