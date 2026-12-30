// The fixed cases of `interop` in spec/test-vectors.json, computed again here. Rust writes that file, so equal values mean
// that both languages derive, encode, sign and hash the same.
import { ed25519 } from "@noble/curves/ed25519.js";
import * as sdk from "../dist/index.js";
import { ProgramShard } from "./program-shard.mjs";

const fill = (b, n = 32) => new Uint8Array(n).fill(b);
const hex = sdk.bytesToHex;
const sha = (b) => hex(sdk.sha256Slices(b));
const dig = (d) => hex(sdk.digestToBytes(d));
const id = (a) => hex(sdk.assetIdToBytes(a));
const key = (b) => sdk.base58Encode(fill(b));

/** `prover` is an `AudrenWasmProver`. */
export async function interopVectors(prover) {
  const pid = sdk.DEFAULT_PROGRAM_ID;
  const wallet = sdk.AudrenWallet.fromSeed(fill(1));
  const bob = sdk.AudrenWallet.fromSeed(fill(2));
  const out = { about: "fill(n) is 32 bytes of n." };

  out.cluster_ids = { mainnet_hex: hex(sdk.clusterId("mainnet-beta")), devnet_hex: hex(sdk.clusterId("devnet")) };
  out.asset_ids = [
    { mint: sdk.SYSTEM_PROGRAM_ID, decimals: 9, attempt: 0 },
    { mint: sdk.WSOL_MINT, decimals: 9, attempt: 0 },
    { mint: key(1), decimals: 6, attempt: 0 },
    { mint: key(1), decimals: 6, attempt: 1 },
    { mint: key(1), decimals: 9, attempt: 0 },
  ].map((a) => ({ ...a, asset_id_hex: id(sdk.deriveAssetId(a.mint, a.decimals, a.attempt)) }));

  const solanaSecret = fill(3);
  const solanaOwner = sdk.base58Encode(ed25519.getPublicKey(solanaSecret));
  const dirKeys = { owner: solanaOwner, ownerPk: wallet.ownerPk, xwingPk: wallet.xwingPk, cluster: "mainnet-beta" };
  const text = sdk.directoryText(dirKeys);
  out.receiving_keys = {
    wallet_seed: "fill(1)", solana_secret_seed: "fill(3)", solana_owner: solanaOwner,
    owner_pk_hex: dig(wallet.ownerPk), xwing_pk_sha256: sha(wallet.xwingPk),
    key_id_raw_bytes_01_02_hex: hex(sdk.deriveKeyId(fill(1), fill(2, 1216))),
    key_id_hex: hex(wallet.keyId), directory_text_mainnet: text,
    directory_signature_hex: hex(ed25519.sign(sdk.utf8(text), solanaSecret)),
    register_instruction_data_sha256: sha(sdk.ixRegisterStealthDir({ ...dirKeys, signature: ed25519.sign(sdk.utf8(text), solanaSecret) }).data),
    aud1: wallet.compactAddress(solanaOwner), audpq1_sha256: sha(sdk.utf8(wallet.fullAddress())),
  };

  const salt = fill(4, 11);
  const scope = { cluster: "mainnet-beta", epoch: 0 };
  const invRef = fill(6, 11);
  const contact = (() => {
    const coins = sdk.deriveFirstContactCoins(fill(1), sdk.digestToBytes(bob.ownerPk), bob.xwingPk, salt, scope);
    const sent = sdk.sendStealthXwingDeterministic(bob.ownerPk, bob.xwingPk, 1_000_000n, sdk.deriveNativeSolAssetId(), coins, invRef);
    return { coins, sent };
  })();
  out.first_contact = {
    sender_seed: "fill(1)", recipient_seed: "fill(2)", salt_hex: hex(salt), cluster: "mainnet-beta", epoch: 0,
    coins_hex: hex(contact.coins), amount: "1000000", asset: "native SOL", inv_ref_hex: hex(invRef),
    rho_hex: dig(contact.sent.rho), cm_hex: dig(contact.sent.cm), mail_sha256: sha(contact.sent.mail1166),
  };

  const terms = { cluster: "devnet", assetKind: sdk.ASSET_KIND.SPL_TOKEN, mintKey: fill(7), reclaimDest: fill(8), inactivitySlots: 432_000n };
  const card = sdk.PqSpendingCard.fromSeed({ masterSeed: fill(1), cardNumber: 0x0102030405060708n, terms });
  const tap = { leafIdx: 0, recipient: fill(9), relayer: fill(10), amount: 5_000_000n, fee: 5_000n, flags: 1, expirySlot: 10_000n };
  const signed = await card.signTapPersisted({ ...tap, persistNextTap: () => {} });
  const swap = {
    leafIdx: 1, dstAta: fill(11), routerProg: fill(12), boundPayer: fill(0), maxIn: 10_000_000n, minOut: 9_500_000n, flags: 0, expirySlot: 10_000n,
    routerIxHash: fill(13), routerAccsHash: fill(14),
  };
  const signedSwap = await card.signSwapPersisted({ ...swap, persistNextTap: () => {} });
  out.card = {
    wallet_seed: "fill(1)", card_number: "0x0102030405060708", cluster: "devnet", asset_kind: 1, mint: "fill(7)", reclaim_dest: "fill(8)", inactivity_slots: 432000,
    card_id_hex: hex(card.cardId), wots_root_hex: hex(card.root), recovery_root_hex: hex(card.recoveryRoot), hint_hex: hex(card.hint),
    config_hash_hex: hex(card.configHash), address: card.address, card_ata: sdk.cardAtaPda(pid, card.address).address,
    tap: { leaf_idx: 0, recipient: "fill(9)", relayer: "fill(10)", amount: 5000000, fee: 5000, flags: 1, expiry_slot: 10000,
      rand16_hex: hex(signed.proof.subarray(0, 16)), proof_896_sha256: sha(signed.proof) },
    swap: { leaf_idx: 1, dst_ata: "fill(11)", router_prog: "fill(12)", bound_payer: "fill(0)", max_in: 10000000, min_out: 9500000, flags: 0, expiry_slot: 10000,
      router_ix_hash: "fill(13)", router_accs_hash: "fill(14)", rand16_hex: hex(signedSwap.proof.subarray(0, 16)), proof_896_sha256: sha(signedSwap.proof) },
    reclaim_signature_576_sha256: sha(card.signReclaim()),
  };

  const nonce = fill(5, 12);
  const defi = sdk.deriveDefiEphemeral(wallet.spendSk, wallet.defiViewKey, nonce);
  const nf = fill(9);
  const rec = sdk.encodeDefiRecBundle(defi);
  out.private_swap = {
    wallet_seed: "fill(1)", defi_nonce_hex: hex(nonce), escrow_salt_hex: hex(defi.escrowSalt), cancel_key_hex: hex(defi.cancelKey), cancel_hash_hex: hex(defi.cancelHash),
    rec_bundle_sha256: sha(rec), nf1: "fill(9)", escrow_auth: sdk.escrowAuthPda(pid, 0, nf, defi.escrowSalt).address, defi_ticket: sdk.defiTicketPda(pid, 0, nf).address,
  };

  out.claim_link = {
    wallet_seed: "fill(1)", link_index: 0, cluster: "mainnet-beta", epoch: 0,
    bearer_seed_hex: hex(sdk.deriveSenderBearerSeed(fill(1), 0n, scope)),
    link: sdk.createSenderBearerClaimLink(fill(1), 0n, sdk.NATIVE_SOL_ASSET, scope).link,
  };

  // One shard, claimed and folded step by step by an independent model of the program (test/program-shard.mjs), with witnesses of the SDK.
  const nfs = [0x11, 0x22, 0x33, 0x44].map((b) => { const n = fill(b); n[0] = 5; return n; });
  const shard = new ProgramShard(5);
  const mirror = () => sdk.ImtShardClient.fromNullifiers(shard.history.map((n) => new Uint8Array(n)), shard.folded);
  const steps = [];
  const note = (step, extra = {}) => {
    const parsed = sdk.parseImtShard(shard.account());
    if (hex(mirror().root()) !== hex(shard.root()) || hex(parsed.root) !== hex(shard.root())) throw new Error("mirror and model differ");
    steps.push({ step, ...extra, claimed: shard.claimed, folded: shard.folded, root_hex: hex(shard.root()), pending_hex: parsed.pending.map(hex) });
  };
  const claim = (i, witness, why) => { shard.claim(nfs[i], witness); note(`claim nullifier ${i} ${why}`, { witness_hex: hex(witness) }); };
  const fold = (max) => {
    const witnesses = mirror().foldWitnesses(max);
    const ix = sdk.ixFoldNullifiers({ epoch: 0, shard: 5, witnesses });
    shard.foldInstruction(ix.data);
    note(`fold ${witnesses.length}`, { instruction_data_sha256: sha(ix.data), instruction_data_len: ix.data.length, witnesses_hex: witnesses.map(hex) });
  };
  const empty = mirror();
  const [w0, w1] = [empty.buildWitness(nfs[0]), empty.buildWitness(nfs[1])];
  note("empty shard");
  claim(0, w0, "with a witness of the empty shard: goes into the tree at once");
  claim(1, w1, "with a witness of the empty shard, older than claim 0: waits");
  claim(2, mirror().buildWitness(nfs[2]), "with a current witness while claim 1 waits: waits too");
  fold(1);
  claim(3, mirror().buildWitness(nfs[3]), "with a current witness: waits behind claim 2");
  fold(31);
  out.nullifier_shard = { shard_id: 5, epoch: 0, nullifiers_hex: nfs.map(hex), steps };

  const snapshot = { slot: 100n, epoch: 0, forestSeq: 5, forestHash: fill(15), imtShards: [
    { shardId: 9, nextIdx: 2, root: fill(17), pending: [] }, { shardId: 5, nextIdx: 3, root: fill(16), pending: [nfs[2], nfs[3]] }] };
  out.permission = {
    imt_snapshot: "shards {5, next_idx 3, root fill(16), pending nullifiers 2 and 3 of nullifier_shard} and {9, next_idx 2, root fill(17), none pending}",
    imt_snapshot_digest_hex: hex(sdk.computeImtRootsDigest(snapshot.imtShards)),
    challenge_input: "grant_id fill(0xaa), cluster mainnet-beta, pool = masp_pool(0), epoch 0, recipient goldman.example, purpose 'Trading eligibility', mint fill(1) with 6 decimals and attempt 1, min_amount 10000000000, valid_from 1765800000, valid_until +30 days, cadence 86400, max_uses 30, proof_ttl 300, live, single_use; request_nonce fill(0xbb), period 0, issued = not_before = 1765800000, expires 1765800300; snapshot slot 100, forest_seq 5, forest_hash fill(15), the shards above",
    challenge_hex: hex(sdk.computePermissionChallenge({
      grantId: fill(0xaa), cluster: "mainnet-beta", programId: pid, poolPda: sdk.maspPoolPda(pid, 0).address, epoch: 0, recipient: "goldman.example", purpose: "Trading eligibility",
      mint: key(1), decimals: 6, attempt: 1, minAmount: 10_000_000_000n, validFromSec: 1_765_800_000, validUntilSec: 1_765_800_000 + 30 * 86_400, cadenceSec: 86_400, maxUses: 30,
      proofTtlSec: 300, snapshotKind: "live", singleUse: true, revokedAtSec: null,
    }, { grantId: fill(0xaa), requestNonce: fill(0xbb), periodIndex: 0n, issuedAtSec: 1_765_800_000, notBeforeSec: 1_765_800_000, expiresAtSec: 1_765_800_300, snapshot })),
  };

  const rho = sdk.digestFromSeed("vec-rho|", sdk.utf8("0"));
  out.payment_receipt = {
    owner: "wallet fill(1)", rho_hex: dig(rho), cluster: "mainnet-beta", epoch: 0, global_pos: 7, amount: "1500000000", mint: "fill(1)", decimals: 6, attempt: 1, inv_ref: "INV-2026-01",
    audtx1: sdk.encodeTxViewKey(sdk.createPaymentReceipt({ cluster: "mainnet-beta", programId: pid, epoch: 0, globalPos: 7, ownerPk: wallet.ownerPk, rho, amount: 1_500_000_000n,
      asset: { mint: key(1), decimals: 6, attempt: 1 }, invRef: "INV-2026-01" })),
  };

  const audfvk1 = await sdk.proveFvk(prover, wallet.identity);
  out.viewing_keys = { wallet_seed: "fill(1)", audfvk1_len: audfvk1.length, audfvk1_sha256: sha(sdk.utf8(audfvk1)), audivk1: wallet.ivkBech32() };

  const p = (x) => x.address;
  const asset1 = sdk.deriveAssetId(fill(1), 6);
  out.pdas = {
    pool_config_0: p(sdk.poolConfigPda(pid, 0)), masp_pool_0: p(sdk.maspPoolPda(pid, 0)), root_hist_0: p(sdk.rootHistPda(pid, 0)), checkpoint_ring_0: p(sdk.checkpointRingPda(pid, 0)),
    imt_shard_0_5: p(sdk.imtShardPda(pid, 0, 5)), asset_vault_mint_01: p(sdk.assetVaultPda(pid, 0, asset1)), vault_auth_mint_01: p(sdk.vaultAuthPda(pid, 0, asset1)), vault_ata_mint_01: p(sdk.vaultAtaPda(pid, 0, asset1)),
    leaf_page_0: p(sdk.leafPagePda(pid, 0, 0)), nf_page_0: p(sdk.nfPagePda(pid, 0, 0)), memo_page_0: p(sdk.memoPagePda(pid, 0, 0)), ct_page_0: p(sdk.ctPagePda(pid, 0, 0)),
    stealth_dir: p(sdk.stealthDirPda(pid, solanaOwner)), proof_buf_42: p(sdk.proofBufPda(pid, solanaOwner, 42n)), proof_state_42: p(sdk.proofStatePda(pid, solanaOwner, 42n)),
  };
  return out;
}
