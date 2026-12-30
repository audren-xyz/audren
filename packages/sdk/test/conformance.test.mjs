import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { sha256 } from "@noble/hashes/sha2.js";

import {
  AudrenWallet,
  CARD_MAX_TAPS,
  CH_DIR_INIT_TO_RESP,
  DEFAULT_PROGRAM_ID,
  EPOCH_CAPACITY,
  IMT_DEPTH,
  IX_TAG,
  ImtClient,
  IncomingViewingKey,
  MERKLE_DEPTH_4ARY,
  NATIVE_SOL_ASSET,
  PROTOCOL_VERSION,
  RedundantForestClient,
  SPEND_FLAGS,
  SUITE_1IN_UNION,
  SUITE_2IN_UNION,
  WSOL_MINT,
  assetIdToBytes,
  assetVaultPda,
  base58Decode,
  base58Encode,
  bytesToHex,
  cardAtaPda,
  cardPda,
  chacha20Poly1305DecryptDetached,
  chacha20Poly1305EncryptDetached,
  checkpointRingPda,
  computeForestSnapshotHash,
  computePermissionChallenge,
  computeSpendCtx,
  createBearerClaimLink,
  createPaymentReceipt,
  ctPagePda,
  decodeBearerLink,
  decodeCompactAddress,
  decodeFullAddress,
  decodeIvk,
  decodeTxViewKey,
  defiTicketPda,
  deriveAssetId,
  deriveBearerNoteKeys,
  deriveCardSwapRand16,
  deriveCardTapRand16,
  deriveDefiEphemeral,
  deriveNativeSolAssetId,
  digestFromSeed,
  digestToBytes,
  encodeDefiRecBundle,
  encodeTxViewKey,
  escrowAuthPda,
  hashDefiRecBundle,
  hashMerkle4ary,
  hashNoteU64,
  hashNullifier,
  hashPk,
  hexToBytes,
  imtShardOf,
  imtShardPda,
  leafPagePda,
  maspPoolPda,
  memoPagePda,
  nfPagePda,
  openSelfBackupWithKey,
  poolConfigPda,
  proofBufPda,
  proofStatePda,
  rootHistPda,
  sealSelfBackupDeterministic,
  sendStealthXwingDeterministic,
  sha256Slices,
  stealthDirPda,
  utf8,
  vaultAtaPda,
  vaultAuthPda,
  verifyCardReclaimSig,
  verifyCardSig,
  verifyCardSwapSig,
  xwingDecapsulate,
  xwingDerivePublicKey,
  xwingEncapsulateDeterministic,
} from "../dist/index.js";
import { AudrenWasmProver } from "../dist/prover-entry.js";
import { AUDREN_ANCHOR_IDL, AUDREN_CODAMA_IDL } from "../dist/idl.js";
import { interopVectors } from "./interop-vectors.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(__dirname, "../../..");
const vectors = JSON.parse(fs.readFileSync(path.join(repoRoot, "spec/test-vectors.json"), "utf8"));
const wasmBytes = fs.readFileSync(path.join(__dirname, "../wasm/audren_prover.wasm"));

test("RFC 8439 ChaCha20-Poly1305 golden KAT", () => {
  const key = hexToBytes("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f");
  const nonce = hexToBytes("070000004041424344454647");
  const aad = hexToBytes("50515253c0c1c2c3c4c5c6c7");
  const pt = utf8("Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.");
  const { ciphertext, tag } = chacha20Poly1305EncryptDetached(key, nonce, aad, pt);
  assert.equal(
    bytesToHex(ciphertext),
    "d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d63dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b3692ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc3ff4def08e4b7a9de576d26586cec64b6116",
  );
  assert.equal(bytesToHex(tag), "1ae10b594f09e26a7e902ecbd0600691");
  const dec = chacha20Poly1305DecryptDetached(key, nonce, aad, ciphertext, tag);
  assert.ok(dec && bytesToHex(dec) === bytesToHex(pt));
  const badTag = tag.slice();
  badTag[0] ^= 1;
  assert.equal(chacha20Poly1305DecryptDetached(key, nonce, aad, ciphertext, badTag), null);
});

test("Official IETF draft-connolly-cfrg-xwing-kem-11 KATs (all 3 test vectors)", () => {
  const kats = [
    {
      sk: "7f9c2ba4e88f827d616045507605853ed73b8093f6efbc88eb1a6eacfa66ef26",
      eseed:
        "3cb1eea988004b93103cfb0aeefd2a686e01fa4a58e8a3639ca8a1e3f9ae57e2" +
        "35b8cc873c23dc62b8d260169afa2f75ab916a58d974918835d25e6a435085b2",
      pkSha256: "2e816deebcd76c5c80d0cd2d174478871658e8e2ff42bc9d4a6e486372e856bb",
      ctSha256: "17cd532d657e44c897ca6583e548a5424fc70bf54f99515a4d2bcf99e3469f33",
      ss: "d2df0522128f09dd8e2c92b1e905c793d8f57a54c3da25861f10bf4ca613e384",
    },
    {
      sk: "badfd6dfaac359a5efbb7bcc4b59d538df9a04302e10c8bc1cbf1a0b3a5120ea",
      eseed:
        "17cda7cfad765f5623474d368ccca8af0007cd9f5e4c849f167a580b14aabdef" +
        "aee7eef47cb0fca9767be1fda69419dfb927e9df07348b196691abaeb580b32d",
      pkSha256: "c42ba5f8430d7d2c83739338203819f090e8303ce9c8b02107c272bfa5376916",
      ctSha256: "1661ea86d608a1924ba30840cb0a65f13ae051e3aec9cf0f064efc0bc92f2154",
      ss: "f2e86241c64d60f6649fbc6c5b7d17180b780a3f34355e64a85749949c45f150",
    },
    {
      sk: "ef58538b8d23f87732ea63b02b4fa0f4873360e2841928cd60dd4cee8cc0d4c9",
      eseed:
        "22a96188d032675c8ac850933c7aff1533b94c834adbb69c6115bad4692d8619" +
        "f90b0cdf8a7b9c264029ac185b70b83f2801f2f4b3f70c593ea3aeeb613a7f1b",
      pkSha256: "6b080d6b84f095342092fa7a22423e58bd681397ad0ef00eac92bd254db4fa95",
      ctSha256: "d3ca5578500344b5896cffc4fd740c9311946b82951df155e6fd86a7966b43c6",
      ss: "953f7f4e8c5b5049bdc771d1dffada0dd961477d1a2ae0988baa7ea6898d893f",
    },
  ];
  for (const [idx, k] of kats.entries()) {
    const sk = hexToBytes(k.sk);
    const pk = xwingDerivePublicKey(sk);
    assert.equal(bytesToHex(sha256Slices(pk)), k.pkSha256, `KAT #${idx + 1} pk sha256`);
    const { sharedSecret, ciphertext } = xwingEncapsulateDeterministic(pk, hexToBytes(k.eseed));
    assert.equal(bytesToHex(sha256Slices(ciphertext)), k.ctSha256, `KAT #${idx + 1} ct sha256`);
    assert.equal(bytesToHex(sharedSecret), k.ss, `KAT #${idx + 1} ss enc`);
    const dec = xwingDecapsulate(sk, ciphertext);
    assert.equal(bytesToHex(dec), k.ss, `KAT #${idx + 1} ss dec`);
  }
});

const alice = AudrenWallet.fromSeed(hexToBytes(vectors.wallets.alice.master_seed_hex));
const bob = AudrenWallet.fromSeed(hexToBytes(vectors.wallets.bob.master_seed_hex));
const WSOL = { mint: WSOL_MINT, decimals: 9 };
const wsolId = deriveAssetId(WSOL.mint, WSOL.decimals);
const rho0 = digestFromSeed("vec-rho|", utf8("0"));
const amount0 = BigInt(vectors.poseidon2_kb.amount0);
const nf0Bytes = digestToBytes(hashNullifier(alice.nk, rho0, 0));
const hex = (digest) => bytesToHex(digestToBytes(digest));

// Each part of the vectors has its own test, so a difference names the format that differs.

test("vectors: protocol constants", () => {
  assert.equal(vectors.protocol_version, PROTOCOL_VERSION);
  assert.equal(MERKLE_DEPTH_4ARY, vectors.merkle_depth_4ary);
  assert.equal(EPOCH_CAPACITY, vectors.epoch_capacity);
  assert.equal(IMT_DEPTH, vectors.imt_depth);
  assert.equal(CARD_MAX_TAPS, vectors.card_max_taps);
  assert.equal(DEFAULT_PROGRAM_ID, vectors.program_id);
});

test("vectors: wallet keys and the long address", () => {
  for (const [wallet, v] of [[alice, vectors.wallets.alice], [bob, vectors.wallets.bob]]) {
    assert.equal(hex(wallet.spendSk), v.spend_sk_hex);
    assert.equal(hex(wallet.nk), v.nk_hex);
    assert.equal(hex(wallet.ownerPk), v.owner_pk_hex);
    assert.equal(hex(hashPk(wallet.spendSk, wallet.nk)), v.owner_pk_hex);
    assert.equal(bytesToHex(wallet.selfBackupKey), v.self_backup_key_hex);
    assert.equal(bytesToHex(wallet.xwingPk), v.xwing_pk_hex);
    assert.ok(decodeFullAddress(wallet.fullAddress()));
    assert.ok(decodeIvk(wallet.ivkBech32()));
    assert.equal(IncomingViewingKey.fromBech32(wallet.ivkBech32()).toBech32(), wallet.ivkBech32());
  }
});

test("vectors: asset ids", () => {
  assert.equal(bytesToHex(assetIdToBytes(deriveNativeSolAssetId())), vectors.assets.native_sol_asset_id_hex);
  assert.equal(bytesToHex(assetIdToBytes(wsolId)), vectors.assets.wsol_asset_id_hex);
});

test("vectors: key id, addresses and viewing keys", () => {
  for (const [wallet, v] of [[alice, vectors.wallets.alice], [bob, vectors.wallets.bob]]) {
    assert.equal(wallet.fullAddress(), v.full_address);
    assert.equal(wallet.ivkBech32(), v.ivk_bech32);
    assert.equal(bytesToHex(wallet.keyId), v.key_id_hex);
  }
  const address = bob.compactAddress(vectors.wallets.bob.dir_owner);
  assert.equal(address, vectors.wallets.bob.compact_address);
  const decoded = decodeCompactAddress(address);
  assert.deepEqual([bytesToHex(decoded.keyId), decoded.solanaOwner], [bytesToHex(bob.keyId), vectors.wallets.bob.dir_owner]);
});

test("vectors: Poseidon2 over KoalaBear", () => {
  assert.equal(hex(rho0), vectors.poseidon2_kb.rho0_hex);
  assert.equal(bytesToHex(nf0Bytes), vectors.poseidon2_kb.nf0_pos0_hex);
  const cm0 = hashNoteU64(alice.ownerPk, rho0, amount0, wsolId);
  assert.equal(hex(cm0), vectors.poseidon2_kb.cm0_hex);
  assert.equal(hex(hashMerkle4ary(0, cm0, alice.ownerPk, bob.ownerPk, rho0)), vectors.poseidon2_kb.merkle_4ary_l0_hex);
});

/** The first payment of the vectors and a later one on the channel it opened. */
function contactPayments() {
  const v = vectors.xwing_and_channels;
  const first = sendStealthXwingDeterministic(
    bob.ownerPk, bob.xwingPk, BigInt(v.amount), wsolId, hexToBytes(v.coins_hex), hexToBytes(v.inv_ref_hex),
  );
  first.channel.rotate();
  first.channel.rotate();
  const later = first.channel.sealPaymentDeterministic(
    CH_DIR_INIT_TO_RESP, hexToBytes(v.channel_rot2_nonce_hex), BigInt(v.channel_rot2_amount), wsolId, hexToBytes(v.channel_rot2_inv_ref_hex),
  );
  return { first, later };
}

/** The deposit of the vectors with its encrypted backup. */
const selfBackup = () =>
  sealSelfBackupDeterministic(
    alice.selfBackupKey, alice.ownerPk, amount0, wsolId,
    hexToBytes(vectors.self_backup_and_defi.sb_nonce_hex), hexToBytes(vectors.self_backup_and_defi.sb_inv_ref_hex),
  );

test("vectors: X-Wing mail and Contact Channel", () => {
  const v = vectors.xwing_and_channels;
  const { first, later } = contactPayments();
  assert.equal(hex(first.rho), v.rho_hex);
  const received = bob.exportIvk().receiveStealthXwing(first.mail1166, first.cm);
  assert.ok(received && received.note.amount === BigInt(v.amount));
  assert.equal(bytesToHex(received.note.invRef), v.inv_ref_hex);
  const again = received.channel.openPaymentAnyEpoch(CH_DIR_INIT_TO_RESP, later.viewTag, later.memo55, 8, later.cm);
  assert.ok(again && again.rotEpoch === 2 && again.note.amount === BigInt(v.channel_rot2_amount));
  assert.equal(bytesToHex(again.note.invRef), v.channel_rot2_inv_ref_hex);

  assert.equal(hex(first.cm), v.cm_hex);
  assert.equal(bytesToHex(first.mail1166), v.mail_1166_hex);
  assert.equal(hex(later.rho), v.channel_rot2_rho_hex);
  assert.equal(hex(later.cm), v.channel_rot2_cm_hex);
  assert.equal(bytesToHex(later.viewTag), v.channel_rot2_vt_hex);
  assert.equal(bytesToHex(later.memo55), v.channel_rot2_memo55_hex);
});

test("vectors: self backup", () => {
  const v = vectors.self_backup_and_defi;
  const sb = selfBackup();
  const opened = alice.exportFvk().openSelfBackup(sb.viewTag, sb.backup55, sb.cm);
  assert.ok(opened && opened.amount === amount0);
  assert.equal(bytesToHex(opened.invRef), v.sb_inv_ref_hex);
  assert.ok(openSelfBackupWithKey(alice.selfBackupKey, alice.ownerPk, sb.viewTag, sb.backup55, sb.cm));

  assert.equal(hex(sb.rho), v.sb_rho_hex);
  assert.equal(bytesToHex(sb.viewTag), v.sb_vt_hex);
  assert.equal(hex(sb.cm), v.sb_cm_hex);
  assert.equal(bytesToHex(sb.backup55), v.sb_memo55_hex);
});

test("vectors: recovery bundle of a private swap", () => {
  const v = vectors.self_backup_and_defi;
  const rec = encodeDefiRecBundle(deriveDefiEphemeral(alice.spendSk, alice.defiViewKey, hexToBytes(v.defi_nonce_hex)));
  assert.equal(bytesToHex(rec), v.defi_rec_146_hex);
  assert.equal(bytesToHex(hashDefiRecBundle(rec)), v.defi_rec_hash_hex);
});

test("vectors: escrow salt and cancel key of a private swap", () => {
  const v = vectors.self_backup_and_defi;
  const keys = deriveDefiEphemeral(alice.spendSk, alice.defiViewKey, hexToBytes(v.defi_nonce_hex));
  assert.equal(bytesToHex(keys.escrowSalt), v.escrow_salt_hex);
  assert.equal(bytesToHex(keys.cancelKey), v.cancel_key_hex);
  assert.equal(bytesToHex(keys.cancelHash), v.cancel_hash_hex);
});

test("vectors: claim link", () => {
  const v = vectors.bearer;
  const seed = hexToBytes(v.seed_hex);
  const keys = deriveBearerNoteKeys(seed);
  assert.equal(hex(keys.wallet.ownerPk), v.owner_pk_hex);
  assert.equal(hex(keys.rho), v.rho_hex);
  const { link, assetHint } = createBearerClaimLink(WSOL, seed);
  assert.ok(decodeBearerLink(link));
  assert.equal(link, v.link);
  assert.equal(bytesToHex(assetHint), v.hint_hex);
});

const sc = vectors.spending_card;
const vectorCard = (nextTap) =>
  alice.deriveSpendingCard({
    cardNumber: BigInt(sc.card_number), cluster: "mainnet-beta", assetKind: sc.asset_kind, mintKey: WSOL_MINT,
    reclaimDest: sc.reclaim_dest, inactivitySlots: BigInt(sc.inactivity_slots), nextTap,
  });
const anyRelayer = new Uint8Array(32);
const pay = { recipient: sc.merchant_ata, relayer: anyRelayer, amount: 5_000_000n, fee: 0n, flags: 0, expirySlot: 10_000n };
const swap = {
  dstAta: sc.merchant_ata, routerProg: sc.router_prog, boundPayer: anyRelayer, maxIn: 10_000_000n, minOut: 9_500_000n, flags: 0,
  expirySlot: 10_000n, routerIxHash: sha256Slices(utf8("vec-router-ix")), routerAccsHash: sha256Slices(utf8("vec-router-accs")),
};
const persistNextTap = () => {};

test("Card signatures verify, and the same payment always gets the same signature", async () => {
  const card = vectorCard(0);
  const of = { cardId: card.cardId, configHash: card.configHash, expectedRoot: card.root };
  const paid = await card.signTapPersisted({ ...pay, leafIdx: 0, persistNextTap });
  assert.equal(verifyCardSig({ ...of, ...pay, leafIdx: 0, proof: paid.proof }), true);
  assert.equal(verifyCardSig({ ...of, ...pay, amount: 5_000_001n, leafIdx: 0, proof: paid.proof }), false);
  const swapped = await card.signSwapPersisted({ ...swap, leafIdx: 1, persistNextTap });
  assert.equal(verifyCardSwapSig({ ...of, ...swap, leafIdx: 1, proof: swapped.proof }), true);
  assert.equal(
    verifyCardReclaimSig({ ...of, expectedRecoveryRoot: card.recoveryRoot, reclaimDest: sc.reclaim_dest, sig: card.signReclaim() }),
    true,
  );
  // A retry or a second device repeats the signature, so a relayer holding both copies has nothing extra to work with.
  const signDefault = async () => (await vectorCard(5).signTapPersisted({ ...pay, leafIdx: 5, persistNextTap })).proof;
  const [first, second] = [await signDefault(), await signDefault()];
  assert.equal(bytesToHex(first), bytesToHex(second));
  assert.equal(verifyCardSig({ ...of, ...pay, leafIdx: 5, proof: first }), true);
});

test("vectors: Card", async () => {
  const card = vectorCard(0);
  assert.equal(bytesToHex(card.cardId), sc.card_id_hex);
  assert.equal(bytesToHex(card.root), sc.wots_root_hex);
  assert.equal(bytesToHex(card.recoveryRoot), sc.recovery_root_hex);
  assert.equal(bytesToHex(card.hint), sc.hint_hex);
  assert.equal(bytesToHex(card.configHash), sc.config_hash_hex);
  assert.equal(card.address, sc.card_pda);
  assert.equal(cardPda(vectors.program_id, card.cardId, card.configHash).bump, sc.card_bump);
  const ata = cardAtaPda(vectors.program_id, card.address);
  assert.deepEqual([ata.address, ata.bump], [sc.card_ata, sc.card_ata_bump]);
  const paid = await card.signTapPersisted({ ...pay, leafIdx: 0, persistNextTap });
  assert.equal(bytesToHex(paid.proof), sc.pay_tap0_proof_896_hex);
  const swapped = await card.signSwapPersisted({ ...swap, leafIdx: 1, persistNextTap });
  assert.equal(bytesToHex(swapped.proof), sc.swap_tap1_proof_896_hex);
  assert.equal(bytesToHex(card.signReclaim()), sc.reclaim_sig_576_hex);
});

test("vectors: randomness of Card signatures", () => {
  const { tap, swap: sw } = vectors.card_signing_rand16;
  const b = hexToBytes;
  assert.equal(
    bytesToHex(
      deriveCardTapRand16(
        b(tap.card_seed_hex), b(tap.card_id_hex), b(tap.config_hash_hex), Number(tap.leaf_idx), BigInt(tap.expiry_slot),
        b(tap.recipient_hex), b(tap.relayer_hex), BigInt(tap.amount), BigInt(tap.fee), Number(tap.flags),
      ),
    ),
    tap.rand16_hex,
  );
  assert.equal(
    bytesToHex(
      deriveCardSwapRand16(
        b(sw.card_seed_hex), b(sw.card_id_hex), b(sw.config_hash_hex), Number(sw.leaf_idx), BigInt(sw.expiry_slot),
        b(sw.dst_ata_hex), b(sw.router_prog_hex), b(sw.bound_payer_hex), BigInt(sw.max_in), BigInt(sw.min_out), Number(sw.flags),
        b(sw.router_ix_hash_hex), b(sw.router_accs_hash_hex),
      ),
    ),
    sw.rand16_hex,
  );
});

test("vectors: account addresses", () => {
  const pid = vectors.program_id;
  const v = vectors.pdas;
  const dirOwner = base58Decode(vectors.wallets.bob.dir_owner);
  const salt = deriveDefiEphemeral(alice.spendSk, alice.defiViewKey, hexToBytes(vectors.self_backup_and_defi.defi_nonce_hex)).escrowSalt;
  const shard = imtShardOf(nf0Bytes);
  assert.equal(shard, v.imt_shard_0.shard);
  for (const [name, { address, bump }] of Object.entries({
    pool_config_0: poolConfigPda(pid, 0),
    masp_pool_0: maspPoolPda(pid, 0),
    root_hist_0: rootHistPda(pid, 0),
    checkpoint_ring_0: checkpointRingPda(pid, 0),
    imt_shard_0: imtShardPda(pid, 0, shard),
    asset_vault_wsol: assetVaultPda(pid, 0, wsolId),
    vault_auth_wsol: vaultAuthPda(pid, 0, wsolId),
    vault_ata_wsol: vaultAtaPda(pid, 0, wsolId),
    leaf_page_0: leafPagePda(pid, 0, 0),
    nf_page_0: nfPagePda(pid, 0, 0),
    memo_page_0: memoPagePda(pid, 0, 0),
    ct_page_0: ctPagePda(pid, 0, 0),
    stealth_dir_bob: stealthDirPda(pid, dirOwner),
    proof_buf_42: proofBufPda(pid, dirOwner, 42n),
    proof_state_42: proofStatePda(pid, dirOwner, 42n),
    escrow_auth_nf0: escrowAuthPda(pid, 0, nf0Bytes, salt),
    defi_ticket_nf0: defiTicketPda(pid, 0, nf0Bytes),
  })) {
    assert.deepEqual([address, bump], [v[name].address, v[name].bump], name);
  }
});

/** The pool of the vectors: five notes, the first of them `selfBackup()`. */
function vectorForest() {
  const { first, later } = contactPayments();
  const cm0 = hashNoteU64(alice.ownerPk, rho0, amount0, wsolId);
  const forest = new RedundantForestClient();
  for (const cm of [selfBackup().cm, first.cm, later.cm, cm0, hashMerkle4ary(0, cm0, alice.ownerPk, bob.ownerPk, rho0)]) forest.append(cm);
  return forest;
}

const spendCtx = () =>
  computeSpendCtx({
    programId: vectors.program_id, epoch: 0, suiteId: SUITE_1IN_UNION, flags: SPEND_FLAGS.HAS_CHG, targetSeq: 5, pubAmount: 1_000_000_000n,
    relayerFee: 0n, recipient: sc.merchant_ata, assetVault: assetVaultPda(vectors.program_id, 0, wsolId).address,
  });

test("vectors: forest, nullifier shard, spend context and permission challenge", () => {
  const v = vectors.forest_imt_and_proof;
  const forest = vectorForest();
  const forestHash = computeForestSnapshotHash(forest.forestRoots(), forest.forestBasePos());
  assert.equal(bytesToHex(forestHash), v.forest_snapshot_hash_hex);

  const imt = new ImtClient();
  assert.equal(bytesToHex(imt.buildWitness(nf0Bytes)), v.imt_wit_nf0_hex);
  imt.claim(nf0Bytes);
  assert.equal(bytesToHex(imt.shardFor(nf0Bytes).root()), v.imt_shard_root_after_nf0_hex);
  assert.equal(bytesToHex(spendCtx()), v.spend_ctx_hex);

  const day = 86_400;
  const from = 1_765_800_000;
  const challenge = computePermissionChallenge(
    {
      grantId: new Uint8Array(32).fill(0xaa), cluster: "mainnet-beta", programId: vectors.program_id, poolPda: maspPoolPda(vectors.program_id, 0).address,
      epoch: 0, recipient: "goldman.example", purpose: "Trading eligibility", ...WSOL, attempt: 0, minAmount: 10_000_000_000n, validFromSec: from,
      validUntilSec: from + 30 * day, cadenceSec: day, maxUses: 30, proofTtlSec: 300, snapshotKind: "live", singleUse: true, revokedAtSec: null,
    },
    {
      grantId: new Uint8Array(32).fill(0xaa), requestNonce: new Uint8Array(32).fill(0xbb), periodIndex: 0n, issuedAtSec: from, notBeforeSec: from,
      expiresAtSec: from + 300, snapshot: { slot: 100n, epoch: 0, forestSeq: 5, forestHash, imtShards: imt.snapshotFor([nf0Bytes]) },
    },
  );
  assert.equal(bytesToHex(challenge), v.permission_challenge_hex);
});

async function proveVectorSpend() {
  const prover = await AudrenWasmProver.fromBytes(new Uint8Array(wasmBytes), true);
  const forest = vectorForest();
  const sb = selfBackup();
  const chg = sealSelfBackupDeterministic(alice.selfBackupKey, alice.ownerPk, 500_000_000n, wsolId, new Uint8Array(12).fill(0x77));
  const statement = {
    suiteId: SUITE_1IN_UNION, forestRoots: forest.forestRoots(), forestBasePos: forest.forestBasePos(), domainCtx: spendCtx(), hasChg: true,
    pubTotal: 1_000_000_000n, pubAsset: wsolId,
  };
  const proved = prover.proveSpend({
    ...statement, in1: forest.witnessFor(alice.spendSk, alice.nk, sb.rho, amount0, wsolId, 0), chgOwnerPk: alice.ownerPk, chgRho: chg.rho,
    chgAmount: 500_000_000n, seed: sha256Slices(utf8("audren/pq/vector/sw_seed")),
  });
  return { prover, statement, sb, chg, proved };
}

test("the WASM prover makes a spend proof that verifies, and refuses a changed one", async () => {
  const { prover, statement, sb, chg, proved } = await proveVectorSpend();
  assert.equal(bytesToHex(proved.nf1), hex(hashNullifier(alice.nk, sb.rho, 0)));
  assert.equal(bytesToHex(proved.cmChg), hex(chg.cm));
  const verify = (proofBytes) => prover.verifySpend({ ...statement, hasBob: false, nf1: proved.nf1, cmChg: proved.cmChg, proofBytes });
  assert.equal(verify(proved.proofBytes), true);
  const tampered = proved.proofBytes.slice();
  tampered[12] ^= 0xff;
  assert.equal(verify(tampered), false);

  assert.equal(prover.runSandboxSuite(SUITE_1IN_UNION, false).verified, true);
  assert.equal(prover.runSandboxSuite(SUITE_2IN_UNION, true).verified, true);
  assert.equal(prover.runSandboxWalletOp(6), true);
  prover.clearSecrets();
});

test("vectors: the WASM prover makes the proof of the Rust prover, bit for bit", async () => {
  const v = vectors.forest_imt_and_proof;
  const { proved } = await proveVectorSpend();
  assert.equal(bytesToHex(proved.nf1), v.sw_union_nf1_hex);
  assert.equal(bytesToHex(proved.cmChg), v.sw_union_cm_chg_hex);
  assert.equal(proved.proofBytes.length, v.sw_union_proof_len);
  assert.equal(bytesToHex(sha256(proved.proofBytes)), v.sw_union_proof_sha256_hex);
});

test("vectors: every shared case has the same values in TypeScript and Rust", async () => {
  const computed = await interopVectors(await AudrenWasmProver.fromBytes(new Uint8Array(wasmBytes), false));
  // The account's own hash also covers the frontier, which only the program keeps.
  const steps = vectors.interop.nullifier_shard.steps.map(({ account_sha256, ...step }) => step);
  assert.deepEqual(computed, { ...vectors.interop, nullifier_shard: { ...vectors.interop.nullifier_shard, steps } });
});

test("the generated IDLs name every instruction", () => {
  const names = (idl) => idl.map((ix) => ix.name).sort();
  assert.deepEqual(names(AUDREN_CODAMA_IDL.program.instructions), names(AUDREN_ANCHOR_IDL.instructions));
  assert.deepEqual(names(AUDREN_ANCHOR_IDL.instructions).length, Object.keys(IX_TAG).length);
});

test("a transaction view key is the same text in every SDK", () => {
  // The tests of the mobile bindings (crates/audren-ffi) pin the same two texts.
  const receipt = {
    cluster: "mainnet-beta", programId: DEFAULT_PROGRAM_ID, epoch: 0, globalPos: 0, ownerPk: alice.ownerPk, rho: rho0,
  };
  const key = encodeTxViewKey(createPaymentReceipt({ ...receipt, amount: amount0, asset: WSOL, invRef: "INV-2026-01" }));
  assert.equal(key, "audtx1qgzqqqqqqqqqqqqqqqhkskgqqqqqqp5m3ptla2upsnakslmrgcvvqdw6csuacxht8d2e3g8sqqqqqqqppyqdc86fpwfzxggwmj0muln5gzcx82t83et2xz7gpazzm2364rxuw3az7v945tqw9f05pkyhf4gj68e6jxwly5swy43ylgm3rejem0lzddy5u43dxgcryd3dxqcsgt4uhk");
  const decoded = decodeTxViewKey(key);
  assert.deepEqual(
    [decoded.cluster, decoded.amountAtomic, decoded.mint, decoded.decimals, decoded.attempt],
    ["mainnet-beta", amount0.toString(), WSOL_MINT, 9, 0],
  );
  assert.equal(decoded.commitmentHex, hex(hashNoteU64(alice.ownerPk, rho0, amount0, wsolId)));

  // Every optional field at once: another program, a signature, and a reference shorter than its 11 bytes.
  const full = createPaymentReceipt({
    ...receipt, cluster: "devnet", programId: base58Encode(new Uint8Array(32).fill(0xee)), amount: 500_000_000n, asset: NATIVE_SOL_ASSET,
    invRef: "INV-Q4-01", txSignature: base58Encode(new Uint8Array(64).fill(0x55)),
  });
  assert.equal(encodeTxViewKey(full), "audtx1qgwsqqqqqqqqqqqqqpju68gqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqpyqdc86fpwfzxggwmj0muln5gzcx82t83et2xz7gpazzm2364rxuw3az7v945tqw9f05pkyhf4gj68e6jxwly5swy43ylgm3rejem0lzddy5u43d2y6z6vp3qqq924242424242424242424242424242424242424242424242424242424242424242424242424242424242424242424242424242hhwamhwamhwamhwamhwamhwamhwamhwamhwamhwamhwamhwamhwuzk8mcp");
});
