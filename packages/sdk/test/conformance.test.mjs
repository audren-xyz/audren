import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { sha256 } from "@noble/hashes/sha2.js";

import {
  ASSET_KIND,
  CARD_MAX_TAPS,
  CH_DIR_INIT_TO_RESP,
  DEFAULT_PROGRAM_ID,
  EPOCH_CAPACITY,
  IMT_DEPTH,
  MERKLE_DEPTH_4ARY,
  PROTOCOL_VERSION,
  SPEND_FLAGS,
  SUITE_1IN_UNION,
  SUITE_2IN_UNION,
  SUPPORTED_AGGREGATORS,
  SYSTEM_PROGRAM_ID,
  WSOL_MINT,
  AudrenSwapRouter,
  AudrenWallet,
  FullViewingKey,
  ImtClient,
  IncomingViewingKey,
  KaminoPrivateClient,
  RedundantForestClient,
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
  computeCardConfigHash,
  computeForestSnapshotHash,
  computePermissionChallenge,
  computeSpendCtx,
  createBearerClaimLink,
  createPaymentReceipt,
  ctPagePda,
  decodeBearerLink,
  decodeCompactAddress,
  decodeFullAddress,
  decodeFvk,
  decodeIvk,
  decodeTxViewKey,
  defiTicketPda,
  deriveAssetId,
  deriveBearerNoteKeys,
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
  deriveCardSwapRand16,
  deriveCardTapRand16,
  hexToBytes,
  imtShardPda,
  leafPagePda,
  maspPoolPda,
  memoPagePda,
  nfPagePda,
  openSelfBackup,
  openSelfBackupWithViewKey,
  poolConfigPda,
  proofBufPda,
  proofStatePda,
  receiveStealthXwing,
  receiveStealthXwingWithViewKeys,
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
  verifyImtNonMembershipBytes,
  xwingDecapsulate,
  xwingDerivePublicKey,
  xwingEncapsulateDeterministic,
} from "../dist/index.js";
import { AudrenWasmProver } from "../dist/prover-entry.js";
import { AUDREN_ANCHOR_IDL, AUDREN_CODAMA_IDL } from "../dist/idl.js";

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

test("TypeScript SDK matches audren-test-vectors/v1 byte-for-byte", async () => {
  assert.equal(PROTOCOL_VERSION, vectors.protocol_version);
  assert.equal(MERKLE_DEPTH_4ARY, vectors.merkle_depth_4ary);
  assert.equal(EPOCH_CAPACITY, vectors.epoch_capacity);
  assert.equal(IMT_DEPTH, vectors.imt_depth);
  assert.equal(CARD_MAX_TAPS, vectors.card_max_taps);
  assert.equal(DEFAULT_PROGRAM_ID, vectors.program_id);

  // 1. Assets
  const solAsset = deriveNativeSolAssetId();
  const wsolAsset = deriveAssetId(vectors.assets.wsol_mint);
  assert.equal(bytesToHex(assetIdToBytes(solAsset)), vectors.assets.native_sol_asset_id_hex);
  assert.equal(bytesToHex(assetIdToBytes(wsolAsset)), vectors.assets.wsol_asset_id_hex);

  // 2. Wallets, 3-Tier Keys (`spendSk`, `nk`, `audfvk1`, `audivk1`) & Bech32m Addresses
  const alice = AudrenWallet.fromSeed(hexToBytes(vectors.wallets.alice.master_seed_hex));
  const bob = AudrenWallet.fromSeed(hexToBytes(vectors.wallets.bob.master_seed_hex));
  assert.equal(bytesToHex(digestToBytes(alice.spendSk)), vectors.wallets.alice.spend_sk_hex);
  assert.equal(bytesToHex(digestToBytes(alice.nk)), vectors.wallets.alice.nk_hex);
  assert.equal(bytesToHex(digestToBytes(alice.ownerPk)), vectors.wallets.alice.owner_pk_hex);
  assert.equal(bytesToHex(alice.selfBackupKey), vectors.wallets.alice.self_backup_key_hex);
  assert.equal(bytesToHex(alice.xwingPk), vectors.wallets.alice.xwing_pk_hex);
  assert.equal(bytesToHex(alice.kemId), vectors.wallets.alice.kem_id_hex);
  assert.equal(alice.fullAddress(), vectors.wallets.alice.full_address);
  assert.equal(alice.fvkBech32(), vectors.wallets.alice.fvk_bech32);
  assert.equal(alice.ivkBech32(), vectors.wallets.alice.ivk_bech32);
  assert.ok(decodeFvk(alice.fvkBech32()));
  assert.ok(decodeIvk(alice.ivkBech32()));
  assert.equal(FullViewingKey.fromBech32(alice.fvkBech32()).toBech32(), alice.fvkBech32());
  assert.equal(IncomingViewingKey.fromBech32(alice.ivkBech32()).toBech32(), alice.ivkBech32());

  assert.equal(bytesToHex(digestToBytes(bob.spendSk)), vectors.wallets.bob.spend_sk_hex);
  assert.equal(bytesToHex(digestToBytes(bob.nk)), vectors.wallets.bob.nk_hex);
  assert.equal(bytesToHex(digestToBytes(bob.ownerPk)), vectors.wallets.bob.owner_pk_hex);
  assert.equal(bytesToHex(bob.selfBackupKey), vectors.wallets.bob.self_backup_key_hex);
  assert.equal(bytesToHex(bob.xwingPk), vectors.wallets.bob.xwing_pk_hex);
  assert.equal(bytesToHex(bob.kemId), vectors.wallets.bob.kem_id_hex);
  assert.equal(bob.fvkBech32(), vectors.wallets.bob.fvk_bech32);
  assert.equal(bob.ivkBech32(), vectors.wallets.bob.ivk_bech32);
  const bobDirOwner = base58Decode(vectors.wallets.bob.dir_owner);
  assert.equal(bob.compactAddress(bobDirOwner), vectors.wallets.bob.compact_address);
  assert.equal(bob.fullAddress(), vectors.wallets.bob.full_address);
  assert.ok(decodeCompactAddress(bob.compactAddress(bobDirOwner)));
  assert.ok(decodeFullAddress(bob.fullAddress()));

  // 3. Verbatim Plonky3 Poseidon2-KoalaBear-t32 (with two-round SHA-256 tweaks & split nk!)
  assert.equal(bytesToHex(digestToBytes(hashPk(alice.spendSk, alice.nk))), vectors.wallets.alice.owner_pk_hex);
  const rho0 = digestFromSeed("vec-rho|", utf8("0"));
  assert.equal(bytesToHex(digestToBytes(rho0)), vectors.poseidon2_kb.rho0_hex);
  const amount0 = BigInt(vectors.poseidon2_kb.amount0);
  const cm0 = hashNoteU64(alice.ownerPk, rho0, amount0, wsolAsset);
  assert.equal(bytesToHex(digestToBytes(cm0)), vectors.poseidon2_kb.cm0_hex);
  const nf0 = hashNullifier(alice.nk, rho0, 0);
  const nf0Bytes = digestToBytes(nf0);
  assert.equal(bytesToHex(nf0Bytes), vectors.poseidon2_kb.nf0_pos0_hex);
  const m4 = hashMerkle4ary(0, cm0, alice.ownerPk, bob.ownerPk, rho0);
  assert.equal(bytesToHex(digestToBytes(m4)), vectors.poseidon2_kb.merkle_4ary_l0_hex);

  // 4. Hybrid X-Wing (1,166 B mail) + Rotatable 55 B ContactChannel (rot_epoch = 2, 88-bit inv_ref) + IVK/FVK!
  const invRef1 = hexToBytes(vectors.xwing_and_channels.inv_ref_hex);
  const xw = sendStealthXwingDeterministic(
    bob.ownerPk,
    bob.xwingPk,
    BigInt(vectors.xwing_and_channels.amount),
    wsolAsset,
    hexToBytes(vectors.xwing_and_channels.coins_hex),
    invRef1,
  );
  assert.equal(bytesToHex(digestToBytes(xw.rho)), vectors.xwing_and_channels.rho_hex);
  assert.equal(bytesToHex(digestToBytes(xw.cm)), vectors.xwing_and_channels.cm_hex);
  assert.equal(bytesToHex(xw.mail1166), vectors.xwing_and_channels.mail_1166_hex);
  const bobIvk = bob.exportIvk();
  const decXw = bobIvk.receiveStealthXwing(xw.mail1166, xw.cm);
  assert.ok(decXw && decXw.note.amount === BigInt(vectors.xwing_and_channels.amount));
  assert.equal(bytesToHex(decXw.note.invRef), vectors.xwing_and_channels.inv_ref_hex);

  xw.channel.rotate();
  xw.channel.rotate();
  const invRef2 = hexToBytes(vectors.xwing_and_channels.channel_rot2_inv_ref_hex);
  const chPay = xw.channel.sealPaymentDeterministic(
    CH_DIR_INIT_TO_RESP,
    hexToBytes(vectors.xwing_and_channels.channel_rot2_nonce_hex),
    BigInt(vectors.xwing_and_channels.channel_rot2_amount),
    wsolAsset,
    invRef2,
  );
  assert.equal(bytesToHex(digestToBytes(chPay.rho)), vectors.xwing_and_channels.channel_rot2_rho_hex);
  assert.equal(bytesToHex(digestToBytes(chPay.cm)), vectors.xwing_and_channels.channel_rot2_cm_hex);
  assert.equal(bytesToHex(chPay.viewTag), vectors.xwing_and_channels.channel_rot2_vt_hex);
  assert.equal(bytesToHex(chPay.memo55), vectors.xwing_and_channels.channel_rot2_memo55_hex);
  const recoveredCh = decXw.channel.openPaymentAnyEpoch(CH_DIR_INIT_TO_RESP, chPay.viewTag, chPay.memo55, 8, chPay.cm);
  assert.ok(recoveredCh && recoveredCh.rotEpoch === 2 && recoveredCh.note.amount === 250_000_000n);
  assert.equal(bytesToHex(recoveredCh.note.invRef), vectors.xwing_and_channels.channel_rot2_inv_ref_hex);

  // 5. 55 B SelfBackup (incl. watch-only FullViewingKey & 88-bit inv_ref!) + 146 B Ephemeral DeFi Bundle
  const sbInvRef = hexToBytes(vectors.self_backup_and_defi.sb_inv_ref_hex);
  const sb = sealSelfBackupDeterministic(
    alice.selfBackupKey,
    alice.ownerPk,
    amount0,
    wsolAsset,
    hexToBytes(vectors.self_backup_and_defi.sb_nonce_hex),
    sbInvRef,
  );
  assert.equal(bytesToHex(digestToBytes(sb.rho)), vectors.self_backup_and_defi.sb_rho_hex);
  assert.equal(bytesToHex(digestToBytes(sb.cm)), vectors.self_backup_and_defi.sb_cm_hex);
  assert.equal(bytesToHex(sb.viewTag), vectors.self_backup_and_defi.sb_vt_hex);
  assert.equal(bytesToHex(sb.backup55), vectors.self_backup_and_defi.sb_memo55_hex);
  const aliceFvk = alice.exportFvk();
  const decSbRo = aliceFvk.openSelfBackup(sb.viewTag, sb.backup55, sb.cm);
  assert.ok(decSbRo && decSbRo.amount === amount0);
  assert.equal(bytesToHex(decSbRo.invRef), vectors.self_backup_and_defi.sb_inv_ref_hex);
  assert.ok(openSelfBackup(alice.selfBackupKey, alice.ownerPk, sb.viewTag, sb.backup55, sb.cm));

  const defiB = deriveDefiEphemeral(alice.spendSk, alice.defiViewKey, hexToBytes(vectors.self_backup_and_defi.defi_nonce_hex));
  const defiRec = encodeDefiRecBundle(defiB);
  assert.equal(bytesToHex(defiRec), vectors.self_backup_and_defi.defi_rec_146_hex);
  assert.equal(bytesToHex(hashDefiRecBundle(defiRec)), vectors.self_backup_and_defi.defi_rec_hash_hex);

  // 6. Bearer Claim Link (`audb1...`)
  const bSeed = hexToBytes(vectors.bearer.seed_hex);
  const bCreated = createBearerClaimLink(WSOL_MINT, bSeed);
  const bDerived = deriveBearerNoteKeys(bSeed);
  assert.equal(bCreated.link, vectors.bearer.link);
  assert.equal(bytesToHex(bCreated.assetHint), vectors.bearer.hint_hex);
  assert.equal(bytesToHex(digestToBytes(bDerived.wallet.ownerPk)), vectors.bearer.owner_pk_hex);
  assert.equal(bytesToHex(digestToBytes(bDerived.rho)), vectors.bearer.rho_hex);
  assert.ok(decodeBearerLink(bCreated.link));

  // 7. 1,024-Tap WOTS+ Spending Card (`CardPay`, `CardSwap`, `576 B` Stateless `CardReclaim`)
  const pid = vectors.program_id;
  const sc = vectors.spending_card;
  const card = alice.deriveSpendingCard({
    cardNonce: BigInt(sc.card_nonce),
    assetKind: sc.asset_kind,
    mintKey: WSOL_MINT,
    reclaimDest: sc.reclaim_dest,
    inactivitySlots: BigInt(sc.inactivity_slots),
    persistedNextTap: 0,
  });
  assert.equal(bytesToHex(card.cardId), sc.card_id_hex);
  assert.equal(bytesToHex(card.root), sc.wots_root_hex);
  assert.equal(bytesToHex(card.recoveryRoot), sc.recovery_root_hex);
  const cfgHash = computeCardConfigHash({
    assetKind: sc.asset_kind,
    mintKey: WSOL_MINT,
    wotsRoot: card.root,
    recoveryRoot: card.recoveryRoot,
    reclaimDest: sc.reclaim_dest,
    inactivitySlots: BigInt(sc.inactivity_slots),
  });
  assert.equal(bytesToHex(cfgHash), sc.config_hash_hex);
  const cPda = cardPda(pid, card.cardId, cfgHash);
  const cAta = cardAtaPda(pid, cPda.address);
  assert.equal(cPda.address, sc.card_pda);
  assert.equal(cPda.bump, sc.card_bump);
  assert.equal(cAta.address, sc.card_ata);
  assert.equal(cAta.bump, sc.card_ata_bump);

  const payRes = await card.signTapPersisted({
    cardPda: cPda.address,
    leafIdx: 0,
    recipient: sc.merchant_ata,
    relayer: new Uint8Array(32),
    amount: 5_000_000n,
    fee: 0n,
    flags: 0,
    expirySlot: 10_000n,
    rand16: new Uint8Array(16).fill(0x99),
    persistNextTap: () => {},
  });
  assert.equal(bytesToHex(payRes.proof), sc.pay_tap0_proof_896_hex);
  assert.equal(
    verifyCardSig({
      cardId: card.cardId,
      cardPda: cPda.address,
      expectedRoot: card.root,
      leafIdx: 0,
      expirySlot: 10_000n,
      recipient: sc.merchant_ata,
      relayer: new Uint8Array(32),
      amount: 5_000_000n,
      fee: 0n,
      flags: 0,
      proof: payRes.proof,
    }),
    true,
  );

  // Default signing is deterministic: the same payment signed twice (a retry, a second device) gives one
  // signature, so a relayer holding both copies has nothing extra to work with.
  const signDefault = async () => {
    const fresh = alice.deriveSpendingCard({
      cardNonce: BigInt(sc.card_nonce),
      assetKind: sc.asset_kind,
      mintKey: WSOL_MINT,
      reclaimDest: sc.reclaim_dest,
      inactivitySlots: BigInt(sc.inactivity_slots),
      persistedNextTap: 5,
    });
    return fresh.signTapPersisted({
      cardPda: cPda.address, leafIdx: 5, recipient: sc.merchant_ata, relayer: new Uint8Array(32),
      amount: 5_000_000n, fee: 0n, flags: 0, expirySlot: 10_000n, persistNextTap: () => {},
    });
  };
  const [detA, detB] = [await signDefault(), await signDefault()];
  assert.equal(bytesToHex(detA.proof), bytesToHex(detB.proof));
  assert.equal(
    verifyCardSig({
      cardId: card.cardId, cardPda: cPda.address, expectedRoot: card.root, leafIdx: 5, expirySlot: 10_000n,
      recipient: sc.merchant_ata, relayer: new Uint8Array(32), amount: 5_000_000n, fee: 0n, flags: 0, proof: detA.proof,
    }),
    true,
  );

  // Cross-language pin: the signing randomness is derived exactly as in the Rust client and the mobile bindings.
  const r16 = vectors.card_signing_rand16;
  const hx = (h) => hexToBytes(h);
  assert.equal(
    bytesToHex(
      deriveCardTapRand16(
        hx(r16.tap.card_seed_hex), hx(r16.tap.card_id_hex), hx(r16.tap.card_pda_hex), Number(r16.tap.leaf_idx),
        BigInt(r16.tap.expiry_slot), hx(r16.tap.recipient_hex), hx(r16.tap.relayer_hex),
        BigInt(r16.tap.amount), BigInt(r16.tap.fee), Number(r16.tap.flags),
      ),
    ),
    r16.tap.rand16_hex,
  );
  assert.equal(
    bytesToHex(
      deriveCardSwapRand16(
        hx(r16.swap.card_seed_hex), hx(r16.swap.card_id_hex), hx(r16.swap.card_pda_hex), Number(r16.swap.leaf_idx),
        BigInt(r16.swap.expiry_slot), hx(r16.swap.dst_ata_hex), hx(r16.swap.router_prog_hex), hx(r16.swap.bound_payer_hex),
        BigInt(r16.swap.max_in), BigInt(r16.swap.min_out), Number(r16.swap.flags),
        hx(r16.swap.router_ix_hash_hex), hx(r16.swap.router_accs_hash_hex),
      ),
    ),
    r16.swap.rand16_hex,
  );
  // The signer itself emits that randomness for the vector's payment.
  const vecCard = alice.deriveSpendingCard({
    cardNonce: BigInt(sc.card_nonce), assetKind: sc.asset_kind, mintKey: WSOL_MINT, reclaimDest: sc.reclaim_dest,
    inactivitySlots: BigInt(sc.inactivity_slots), persistedNextTap: Number(r16.tap.leaf_idx),
  });
  const vecTap = await vecCard.signTapPersisted({
    cardPda: hx(r16.tap.card_pda_hex), leafIdx: Number(r16.tap.leaf_idx), recipient: hx(r16.tap.recipient_hex),
    relayer: hx(r16.tap.relayer_hex), amount: BigInt(r16.tap.amount), fee: BigInt(r16.tap.fee),
    flags: Number(r16.tap.flags), expirySlot: BigInt(r16.tap.expiry_slot), persistNextTap: () => {},
  });
  assert.equal(bytesToHex(vecTap.proof.subarray(0, 16)), r16.tap.rand16_hex);

  const rIxH = sha256Slices(utf8("vec-router-ix"));
  const rAccH = sha256Slices(utf8("vec-router-accs"));
  const swapRes = await card.signSwapPersisted({
    cardPda: cPda.address,
    leafIdx: 1,
    dstAta: sc.merchant_ata,
    routerProg: sc.router_prog,
    boundPayer: new Uint8Array(32),
    maxIn: 10_000_000n,
    minOut: 9_500_000n,
    flags: 0,
    expirySlot: 10_000n,
    routerIxHash: rIxH,
    routerAccsHash: rAccH,
    rand16: new Uint8Array(16).fill(0xaa),
    persistNextTap: () => {},
  });
  assert.equal(bytesToHex(swapRes.proof), sc.swap_tap1_proof_896_hex);
  assert.equal(
    verifyCardSwapSig({
      cardId: card.cardId,
      cardPda: cPda.address,
      expectedRoot: card.root,
      leafIdx: 1,
      expirySlot: 10_000n,
      dstAta: sc.merchant_ata,
      routerProg: sc.router_prog,
      boundPayer: new Uint8Array(32),
      maxIn: 10_000_000n,
      minOut: 9_500_000n,
      flags: 0,
      routerIxHash: rIxH,
      routerAccsHash: rAccH,
      proof: swapRes.proof,
    }),
    true,
  );

  const reclaimSig = card.signReclaim(cPda.address, sc.reclaim_dest);
  assert.equal(bytesToHex(reclaimSig), sc.reclaim_sig_576_hex);
  assert.equal(
    verifyCardReclaimSig({
      cardId: card.cardId,
      cardPda: cPda.address,
      expectedRecoveryRoot: card.recoveryRoot,
      reclaimDest: sc.reclaim_dest,
      sig: reclaimSig,
    }),
    true,
  );

  // 8. All 19 Canonical PDAs
  const s1 = nf0Bytes[0];
  assert.equal(poolConfigPda(pid, 0).address, vectors.pdas.pool_config_0.address);
  assert.equal(maspPoolPda(pid, 0).address, vectors.pdas.masp_pool_0.address);
  assert.equal(rootHistPda(pid, 0).address, vectors.pdas.root_hist_0.address);
  assert.equal(checkpointRingPda(pid, 0).address, vectors.pdas.checkpoint_ring_0.address);
  assert.equal(imtShardPda(pid, 0, s1).address, vectors.pdas.imt_shard_0.address);
  assert.equal(assetVaultPda(pid, 0, wsolAsset).address, vectors.pdas.asset_vault_wsol.address);
  assert.equal(vaultAuthPda(pid, 0, wsolAsset).address, vectors.pdas.vault_auth_wsol.address);
  assert.equal(vaultAtaPda(pid, 0, wsolAsset).address, vectors.pdas.vault_ata_wsol.address);
  assert.equal(leafPagePda(pid, 0, 0).address, vectors.pdas.leaf_page_0.address);
  assert.equal(nfPagePda(pid, 0, 0).address, vectors.pdas.nf_page_0.address);
  assert.equal(memoPagePda(pid, 0, 0).address, vectors.pdas.memo_page_0.address);
  assert.equal(ctPagePda(pid, 0, 0).address, vectors.pdas.ct_page_0.address);
  assert.equal(stealthDirPda(pid, bobDirOwner).address, vectors.pdas.stealth_dir_bob.address);
  assert.equal(proofBufPda(pid, bobDirOwner, 42n).address, vectors.pdas.proof_buf_42.address);
  assert.equal(proofStatePda(pid, bobDirOwner, 42n).address, vectors.pdas.proof_state_42.address);
  assert.equal(escrowAuthPda(pid, 0, nf0Bytes).address, vectors.pdas.escrow_auth_nf0.address);
  assert.equal(defiTicketPda(pid, 0, nf0Bytes).address, vectors.pdas.defi_ticket_nf0.address);

  // 9. O(1) Redundant Forest + Depth-30 IMT + SpendCtx + PermissionChallenge + LIVE WASM Prover Bit-For-Bit!
  const forest = new RedundantForestClient();
  const gp0 = forest.append(sb.cm);
  forest.append(xw.cm);
  forest.append(chPay.cm);
  forest.append(cm0);
  forest.append(m4);
  const fRoots = forest.forestRoots();
  const fBp = forest.forestBasePos();
  const fHash = computeForestSnapshotHash(fRoots, fBp);
  assert.equal(bytesToHex(fHash), vectors.forest_imt_and_proof.forest_snapshot_hash_hex);

  const imt = new ImtClient();
  const witNf0 = imt.buildWitnessAndInsert(nf0Bytes);
  assert.equal(bytesToHex(witNf0), vectors.forest_imt_and_proof.imt_wit_nf0_hex);
  assert.equal(bytesToHex(imt.shards[s1].root()), vectors.forest_imt_and_proof.imt_shard_root_after_nf0_hex);
  imt.insert(sha256Slices(utf8("audren/pq/vector/nf1")));

  const ctxSpend = computeSpendCtx({
    programId: pid,
    epoch: 0,
    suiteId: SUITE_1IN_UNION,
    flags: SPEND_FLAGS.HAS_CHG,
    targetSeq: 5,
    pubAmount: 1_000_000_000n,
    relayerFee: 0n,
    recipient: sc.merchant_ata,
    assetVault: assetVaultPda(pid, 0, wsolAsset).address,
  });
  assert.equal(bytesToHex(ctxSpend), vectors.forest_imt_and_proof.spend_ctx_hex);

  const permCh = computePermissionChallenge(
    {
      grantId: new Uint8Array(32).fill(0xaa),
      cluster: "mainnet-beta",
      programId: pid,
      poolPda: maspPoolPda(pid, 0).address,
      epoch: 0,
      recipient: "goldman.example",
      purpose: "Trading eligibility",
      mint: WSOL_MINT,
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
      snapshot: {
        slot: 100n,
        epoch: 0,
        forestSeq: 5,
        forestHash: fHash,
        imtShards: [{ shardId: s1, nextIdx: imt.shards[s1].nextIdx(), root: imt.shards[s1].root() }],
      },
    },
  );
  assert.equal(bytesToHex(permCh), vectors.forest_imt_and_proof.permission_challenge_v2_hex);

  // 10. LIVE Node V8 WASM Prover reproduces Rust zero-conjecture SUITE_1IN_UNION proof SHA-256 bit-for-bit!
  const prover = await AudrenWasmProver.fromBytes(new Uint8Array(wasmBytes), true);
  const chg = sealSelfBackupDeterministic(alice.selfBackupKey, alice.ownerPk, 500_000_000n, wsolAsset, new Uint8Array(12).fill(0x77));
  const inW = forest.witnessFor(alice.spendSk, alice.nk, sb.rho, amount0, wsolAsset, gp0);
  const proved = prover.proveSpend({
    suiteId: SUITE_1IN_UNION,
    forestRoots: fRoots,
    forestBasePos: fBp,
    domainCtx: ctxSpend,
    in1: inW,
    chgOwnerPk: alice.ownerPk,
    chgRho: chg.rho,
    chgAmount: 500_000_000n,
    hasChg: true,
    pubTotal: 1_000_000_000n,
    pubAsset: wsolAsset,
    seed: sha256Slices(utf8("audren/pq/vector/sw_seed")),
  });
  assert.equal(proved.proofBytes.length, vectors.forest_imt_and_proof.sw_union_proof_len);
  assert.equal(bytesToHex(proved.nf1), vectors.forest_imt_and_proof.sw_union_nf1_hex);
  assert.equal(bytesToHex(proved.cmChg), vectors.forest_imt_and_proof.sw_union_cm_chg_hex);
  assert.equal(bytesToHex(sha256(proved.proofBytes)), vectors.forest_imt_and_proof.sw_union_proof_sha256_hex);

  assert.equal(
    prover.verifySpend({
      suiteId: SUITE_1IN_UNION,
      forestRoots: fRoots,
      forestBasePos: fBp,
      domainCtx: ctxSpend,
      nf1: proved.nf1,
      cmChg: proved.cmChg,
      hasChg: true,
      hasBob: false,
      pubTotal: 1_000_000_000n,
      pubAsset: wsolAsset,
      proofBytes: proved.proofBytes,
    }),
    true,
  );
  const tampered = proved.proofBytes.slice();
  tampered[12] ^= 0xff;
  assert.equal(
    prover.verifySpend({
      suiteId: SUITE_1IN_UNION,
      forestRoots: fRoots,
      forestBasePos: fBp,
      domainCtx: ctxSpend,
      nf1: proved.nf1,
      cmChg: proved.cmChg,
      hasChg: true,
      hasBob: false,
      pubTotal: 1_000_000_000n,
      pubAsset: wsolAsset,
      proofBytes: tampered,
    }),
    false,
  );

  // Verify isolated sandbox suites + IDLs + DeFi helpers
  assert.equal(AUDREN_CODAMA_IDL.program.instructions.length, 22);
  assert.equal(AUDREN_ANCHOR_IDL.instructions.length, 22);
  assert.equal(SUPPORTED_AGGREGATORS.length, 6);
  const sbUnion = prover.runSandboxSuite(SUITE_1IN_UNION, false);
  const sb2In = prover.runSandboxSuite(SUITE_2IN_UNION, true);
  assert.equal(sbUnion.verified, true);
  assert.equal(sb2In.verified, true);
  assert.equal(prover.runSandboxWalletOp(6), true);
  prover.clearSecrets();

  const router = new AudrenSwapRouter(pid);
  assert.ok(router.deriveEscrowAuthority(0, nf0Bytes).address === vectors.pdas.escrow_auth_nf0.address);
  const kamino = new KaminoPrivateClient(pid);
  assert.equal(
    kamino.planPrivateLendingSupply({
      epoch: 0,
      nf1: nf0Bytes,
      reserveAddress: pid,
      liquidityMint: WSOL_MINT,
      collateralMint: WSOL_MINT,
      amount: 1_000_000n,
      minCollateralOut: 950_000n,
    }).escrowAuthorityPda,
    vectors.pdas.escrow_auth_nf0.address,
  );
  assert.equal(
    kamino.planPrivateVaultDeposit({
      epoch: 0,
      nf1: nf0Bytes,
      vaultAddress: pid,
      depositMint: WSOL_MINT,
      shareMint: WSOL_MINT,
      amount: 1_000_000n,
      minSharesOut: 950_000n,
      ephemeralSigner: pid,
    }).authority,
    pid,
  );

  // Verify IMT read-only helper
  const imtCheck = new ImtClient();
  const w0 = imtCheck.buildWitness(nf0Bytes);
  assert.equal(verifyImtNonMembershipBytes(imtCheck.shards[s1].root(), imtCheck.shards[s1].nextIdx(), nf0Bytes, w0), true);
  imtCheck.insert(nf0Bytes);
  assert.equal(verifyImtNonMembershipBytes(imtCheck.shards[s1].root(), imtCheck.shards[s1].nextIdx(), nf0Bytes, w0), false);

  // Verify byte-for-byte cross-language Scoped Single-TX View Key (`audtx1…`) parity (TS == Rust/FFI == Swift == Kotlin)
  const expectedAudtx1 =
    "audtx1qyzqqqqqqqqqqqqqqqhkskgqqqqqqp5m3ptla2upsnakslmrgcvvqdw6csuacxht8d2e3g8sqqqqqqqpms05jzujyvssahylhel8gs9svw5k0rjk5v9usr6y9k4r42xdcar69ucttgkqu2jlgrvfwn23950n4yva7ffquftzf73hz8n9nkl7y66ffetz6v3sxgmz6vp3635nyx";
  const txKey = encodeTxViewKey(
    createPaymentReceipt({
      cluster: "mainnet-beta",
      programId: pid,
      epoch: 0,
      globalPos: 0,
      ownerPk: alice.ownerPk,
      rho: rho0,
      amount: amount0,
      mint: WSOL_MINT,
      invRef: "INV-2026-01",
    }),
  );
  assert.equal(txKey, expectedAudtx1);
  const decTxKey = decodeTxViewKey(txKey);
  assert.ok(decTxKey);
  assert.equal(decTxKey.cluster, "mainnet-beta");
  assert.equal(decTxKey.amountAtomic, amount0.toString());
  assert.equal(decTxKey.commitmentHex, vectors.poseidon2_kb.cm0_hex);

  // Full-flags Native SOL (`[0;32]`) + short 9-byte invRef (`INV-Q4-01`) + HAS_TX_SIG + HAS_CUSTOM_PID parity
  const expectedFullFlags =
    "audtx1qywsqqqqqqqqqqqqqpju68gqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqms05jzujyvssahylhel8gs9svw5k0rjk5v9usr6y9k4r42xdcar69ucttgkqu2jlgrvfwn23950n4yva7ffquftzf73hz8n9nkl7y66ffetz65f595crzqqq2424242424242424242424242424242424242424242424242424242424242424242424242424242424242424242424242424240wamhwamhwamhwamhwamhwamhwamhwamhwamhwamhwamhwamhwaccs40l5";
  const fullFlagsKey = encodeTxViewKey(
    createPaymentReceipt({
      cluster: "devnet",
      programId: base58Encode(new Uint8Array(32).fill(0xee)),
      epoch: 0,
      globalPos: 0,
      ownerPk: alice.ownerPk,
      rho: rho0,
      amount: 500_000_000n,
      mint: SYSTEM_PROGRAM_ID,
      invRef: "INV-Q4-01",
      txSignature: base58Encode(new Uint8Array(64).fill(0x55)),
    }),
  );
  assert.equal(fullFlagsKey, expectedFullFlags);
});
