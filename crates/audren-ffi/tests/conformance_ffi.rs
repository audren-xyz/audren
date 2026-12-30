//! `audren-ffi` against `spec/test-vectors.json` and against hosts, payers and RPC endpoints that get things wrong.

use std::path::PathBuf;

use audren_ffi::*;
use audren_prover::{digest_from_bytes, digest_to_bytes, sha256_slices, Digest, RedundantForestClient};
use ed25519_dalek::{Signer, SigningKey};
use serde_json::Value;
use solana_address::Address;

fn hex_dec(s: &str) -> Vec<u8> {
    assert_eq!(s.len() % 2, 0);
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
}

fn hex_enc(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn vectors() -> Value {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../spec/test-vectors.json");
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

/// A text field.
fn st(o: &Value, k: &str) -> String {
    o[k].as_str().unwrap_or_else(|| panic!("{k} is not a text")).to_string()
}

/// The bytes of a hex field.
fn hx(o: &Value, k: &str) -> Vec<u8> {
    hex_dec(&st(o, k))
}

/// A number, written as a number or as a text.
fn num(o: &Value, k: &str) -> u64 {
    o[k].as_u64().or_else(|| o[k].as_str()?.parse().ok()).unwrap_or_else(|| panic!("{k} is not a number"))
}

fn arr32(b: &[u8]) -> [u8; 32] {
    b.try_into().unwrap()
}

fn base58_32(text: &str) -> [u8; 32] {
    arr32(&bs58::decode(text).into_vec().unwrap())
}

fn digest(b: &[u8]) -> Digest {
    digest_from_bytes(&arr32(b)).unwrap()
}

fn pid() -> String {
    Address::new_from_array(audren_core::DEFAULT_PROGRAM_ID).to_string()
}

fn key(b: u8) -> String {
    Address::new_from_array([b; 32]).to_string()
}

fn wsol() -> FfiAsset {
    FfiAsset { mint_bytes: audren_core::WSOL_MINT.to_vec(), decimals: 9, attempt: 0 }
}

fn sol() -> FfiAsset {
    FfiAsset { mint_bytes: vec![0; 32], decimals: 9, attempt: 0 }
}

fn asset_id(asset: &FfiAsset) -> Vec<u8> {
    audren_derive_asset_id(asset.clone()).unwrap()
}

fn seed_of(v: &Value, wallet: &str) -> Vec<u8> {
    hx(&v["wallets"][wallet], "master_seed_hex")
}

fn keys_of(w: &FfiWalletKeys) -> FfiReceivingKeys {
    FfiReceivingKeys { owner_pk: w.owner_pk.clone(), xwing_pk: w.xwing_pk.clone() }
}

#[test]
fn constants_wallets_and_hashes_match_the_vectors() {
    let v = vectors();
    let c = audren_protocol_constants();
    assert_eq!((c.protocol_version, num(&v, "protocol_version")), (2, 2));
    assert_eq!(u64::from(c.merkle_depth_4ary), num(&v, "merkle_depth_4ary"));
    assert_eq!(u64::from(c.epoch_capacity), num(&v, "epoch_capacity"));
    assert_eq!(u64::from(c.imt_depth), num(&v, "imt_depth"));
    assert_eq!((u64::from(c.imt_shards), u64::from(c.imt_ring)), (num(&v, "imt_shards"), num(&v, "imt_ring")));
    assert_eq!(u64::from(c.card_max_taps), num(&v, "card_max_taps"));
    assert_eq!(st(&v, "program_id"), pid());

    for (name, w) in ["alice", "bob"].map(|name| (name, audren_wallet_from_seed(seed_of(&v, name)).unwrap())) {
        let expected = &v["wallets"][name];
        assert_eq!(hex_enc(&w.nk), st(expected, "nk_hex"));
        assert_eq!(hex_enc(&w.owner_pk), st(expected, "owner_pk_hex"));
        assert_eq!(hex_enc(&w.xwing_pk), st(expected, "xwing_pk_hex"));
        assert_eq!(hex_enc(&w.key_id), st(expected, "key_id_hex"));
        assert_eq!(audren_key_id(keys_of(&w)).unwrap(), w.key_id);
        assert_eq!(w.full_address, st(expected, "full_address"));
        assert_eq!(audren_encode_full_address(keys_of(&w)).unwrap(), w.full_address);
        assert_eq!(audren_decode_full_address(w.full_address.clone()).unwrap(), keys_of(&w));
        assert_eq!(w.ivk_bech32, st(expected, "ivk_bech32"));
        assert_eq!(audren_encode_ivk(audren_decode_ivk(w.ivk_bech32.clone()).unwrap()).unwrap(), w.ivk_bech32);
        // `Debug` and `Display` (what Kotlin `toString()` and Swift `description` print) leak no viewing key.
        for printed in [format!("{w:?}"), format!("{w}")] {
            assert!(printed.contains("<REDACTED>"));
            assert!(!printed.contains(&w.ivk_bech32) && !printed.contains(&format!("{:?}", w.fvk)));
        }
        // `spend_sk` is never part of the wallet record; it only leaves through its dedicated export.
        let spend_sk = audren_export_spend_key(seed_of(&v, name)).unwrap();
        assert_eq!(hex_enc(&spend_sk), st(expected, "spend_sk_hex"));
        assert_eq!(audren_hash_pk(spend_sk, w.nk.clone()).unwrap(), w.owner_pk, "owner_pk = H(spend_sk, nk)");
    }

    // Asset ids: decimals and attempt are part of them.
    for a in v["interop"]["asset_ids"].as_array().unwrap() {
        let asset = FfiAsset {
            mint_bytes: bs58::decode(st(a, "mint")).into_vec().unwrap(),
            decimals: num(a, "decimals") as u8,
            attempt: num(a, "attempt") as u8,
        };
        assert_eq!(hex_enc(&asset_id(&asset)), st(a, "asset_id_hex"));
    }
    for impossible in [
        FfiAsset { decimals: 6, ..sol() },
        FfiAsset { attempt: 1, ..sol() },
        FfiAsset { attempt: 4, ..wsol() },
        FfiAsset { mint_bytes: vec![1; 31], ..wsol() },
    ] {
        assert!(matches!(audren_derive_asset_id(impossible), Err(AudrenFfiError::InvalidInput { .. })));
    }
    for (name, field) in [("mainnet-beta", "mainnet_hex"), ("devnet", "devnet_hex")] {
        let id = audren_cluster_id(name.into()).unwrap();
        assert_eq!(hex_enc(&id), st(&v["interop"]["cluster_ids"], field));
        assert_eq!(audren_cluster_id(bs58::encode(&id).into_string()).unwrap(), id, "the genesis hash names it as well");
    }
    assert!(audren_cluster_id("localnet".into()).is_err(), "every local validator has another genesis hash");

    let p2 = &v["poseidon2_kb"];
    let alice = audren_wallet_from_seed(seed_of(&v, "alice")).unwrap();
    let bob = audren_wallet_from_seed(seed_of(&v, "bob")).unwrap();
    let rho0 = hx(p2, "rho0_hex");
    let cm0 = audren_hash_note(alice.owner_pk.clone(), rho0.clone(), num(p2, "amount0"), asset_id(&wsol())).unwrap();
    assert_eq!(hex_enc(&cm0), st(p2, "cm0_hex"));
    let nf0 = audren_hash_nullifier(alice.nk.clone(), rho0.clone(), 0).unwrap();
    assert_eq!(hex_enc(&nf0), st(p2, "nf0_pos0_hex"));
    let alice_xwing = alice.xwing_pk;
    let m4 = audren_hash_merkle_4ary(0, cm0, alice.owner_pk, bob.owner_pk, rho0).unwrap();
    assert_eq!(hex_enc(&m4), st(p2, "merkle_4ary_l0_hex"));

    // `ff…ff` is no key: a note paid to it would be lost.
    let impossible = audren_prover::address::encode_full_address(&[0xFF; 32], alice_xwing.as_slice().try_into().unwrap());
    assert!(matches!(audren_decode_full_address(impossible), Err(AudrenFfiError::InvalidInput { .. })));
    assert!(audren_wallet_from_seed(vec![1u8; 31]).is_err());
    assert!(audren_decode_compact_address("not_a_valid_addr".into()).is_err());
}

#[test]
fn a_presented_viewing_key_is_refused_unless_its_proof_holds() {
    let v = vectors();
    let alice = audren_wallet_from_seed(seed_of(&v, "alice")).unwrap();
    let text = audren_export_fvk(seed_of(&v, "alice")).unwrap();
    assert_eq!(text, st(&v["wallets"]["alice"], "fvk_bech32"));
    assert_eq!(audren_decode_fvk(text.clone()).unwrap(), alice.fvk);

    // The nullifier key of another wallet in it would make every spent note look unspent.
    let bob = audren_wallet_from_seed(seed_of(&v, "bob")).unwrap();
    let (mut bytes, proof) = audren_prover::address::decode_fvk(&text).unwrap();
    bytes[32..64].copy_from_slice(&bob.nk);
    let forged = audren_prover::address::encode_fvk(&bytes, &proof);
    assert!(matches!(audren_decode_fvk(forged), Err(AudrenFfiError::InvalidInput { .. })));
    assert!(audren_decode_fvk(alice.ivk_bech32).is_err());
}

/// A `StealthDir` account as the program writes it.
fn directory_entry(owner: &str, keys: &FfiReceivingKeys, signature: &[u8]) -> FfiAccount {
    let mut d = vec![0u8; audren_core::STEALTH_DIR_SIZE];
    d[0..8].copy_from_slice(&audren_core::MAGIC_DIR);
    d[8..40].copy_from_slice(&bs58::decode(owner).into_vec().unwrap());
    d[40..72].copy_from_slice(&keys.owner_pk);
    d[72] = audren_core::KEM_MODE_XWING;
    d[audren_core::STEALTH_DIR_SIG_OFF..][..64].copy_from_slice(signature);
    d[audren_core::STEALTH_DIR_HDR..].copy_from_slice(&keys.xwing_pk);
    FfiAccount { owner: pid(), data: d }
}

#[test]
fn receiving_keys_come_back_only_after_the_check_an_rpc_cannot_fake() {
    let v = vectors();
    let expected = &v["interop"]["receiving_keys"];
    let wallet = audren_wallet_from_seed(vec![1; 32]).unwrap();
    let (keys, solana) = (keys_of(&wallet), SigningKey::from_bytes(&[3; 32]));
    let owner = st(expected, "solana_owner");
    assert_eq!(bs58::encode(solana.verifying_key().to_bytes()).into_string(), owner);

    let text = |keys: &FfiReceivingKeys, cluster: &str| {
        audren_directory_text(owner.clone(), pid(), cluster.into(), keys.clone()).unwrap()
    };
    assert_eq!(text(&keys, "mainnet-beta"), st(expected, "directory_text_mainnet"));
    let sign = |text: String| solana.sign(text.as_bytes()).to_bytes().to_vec();
    let signature = sign(text(&keys, "mainnet-beta"));
    assert_eq!(hex_enc(&signature), st(expected, "directory_signature_hex"));
    let verifies = |cluster: &str, keys: &FfiReceivingKeys, signature: &[u8]| {
        audren_verify_directory_signature(owner.clone(), pid(), cluster.into(), keys.clone(), signature.to_vec()).unwrap()
    };
    let mallory = keys_of(&audren_wallet_from_seed(vec![0x66; 32]).unwrap());
    assert!(verifies("mainnet-beta", &keys, &signature));
    assert!(!verifies("devnet", &keys, &signature) && !verifies("mainnet-beta", &mallory, &signature));

    let compact = audren_encode_compact_address(wallet.key_id.clone(), owner.clone()).unwrap();
    assert_eq!(compact, st(expected, "aud1"));
    let decoded = audren_decode_compact_address(compact.clone()).unwrap();
    assert_eq!(decoded, FfiCompactAddress { key_id: wallet.key_id.clone(), solana_owner: owner.clone() });

    let lookup = |to: &str, entry: Option<FfiAccount>| audren_recipient_keys(to.into(), pid(), "mainnet-beta".into(), entry);
    let refused = |to: &str, entry: Option<FfiAccount>| match lookup(to, entry) {
        Err(AudrenFfiError::Recipient { code, reason }) => {
            assert!(reason.len() > 20, "a sentence for the user: {reason}");
            code
        }
        other => panic!("expected a Recipient error, got {other:?}"),
    };
    let entry_address = audren_pda_stealth_dir(pid(), owner.clone()).unwrap().address;
    let honest = directory_entry(&owner, &keys, &signature);
    for to in [&owner, &compact] {
        assert_eq!(audren_recipient_directory_entry(to.clone(), pid()).unwrap(), Some(entry_address.clone()));
        assert_eq!(lookup(to, Some(honest.clone())).unwrap(), keys);
        assert_eq!(refused(to, None), "NotRegistered");
        let lamports_only = FfiAccount { owner: "11111111111111111111111111111111".into(), data: vec![] };
        assert_eq!(refused(to, Some(lamports_only)), "NotRegistered");
        for forged in [
            directory_entry(&owner, &mallory, &signature),
            directory_entry(&key(9), &keys, &signature),
            FfiAccount { owner: key(9), ..honest.clone() },
            FfiAccount { data: vec![], ..honest.clone() },
        ] {
            assert_eq!(refused(to, Some(forged)), "KeysNotGenuine");
        }
    }
    // The signature decides for a Solana address. An `aud1…` address names the keys itself.
    let unsigned = directory_entry(&owner, &keys, &[7; 64]);
    assert_eq!(refused(&owner, Some(unsigned.clone())), "KeysNotGenuine");
    assert_eq!(lookup(&compact, Some(unsigned)).unwrap(), keys);
    let for_devnet = directory_entry(&owner, &keys, &sign(text(&keys, "devnet")));
    assert_eq!(refused(&owner, Some(for_devnet)), "KeysNotGenuine");
    // The long address needs no account.
    assert_eq!(audren_recipient_directory_entry(wallet.full_address.clone(), pid()).unwrap(), None);
    assert_eq!(lookup(&wallet.full_address, None).unwrap(), keys);
    assert_eq!(refused(&wallet.ivk_bech32, None), "ViewingKey");
    assert_eq!(refused("hello", None), "NotAnAddress");

    let bob = &v["wallets"]["bob"];
    let of_bob = audren_decode_compact_address(st(bob, "compact_address")).unwrap();
    assert_eq!((hex_enc(&of_bob.key_id), of_bob.solana_owner), (st(bob, "key_id_hex"), st(bob, "dir_owner")));
}

#[test]
fn every_first_contact_has_its_own_keys_and_the_sender_can_find_it_again() {
    let v = vectors();
    let xw = &v["xwing_and_channels"];
    let bob = audren_wallet_from_seed(seed_of(&v, "bob")).unwrap();
    let received = audren_xwing_receive(seed_of(&v, "bob"), hx(xw, "mail_1166_hex"), hx(xw, "cm_hex")).unwrap();
    assert_eq!((received.amount, hex_enc(&received.inv_ref)), (num(xw, "amount"), st(xw, "inv_ref_hex")));
    // A mail is only opened against the on-chain commitment: any other leaf rejects it.
    assert!(audren_xwing_receive(seed_of(&v, "bob"), hx(xw, "mail_1166_hex"), hx(&v["poseidon2_kb"], "cm0_hex")).is_err());

    let send = || {
        audren_send_first_contact(
            seed_of(&v, "alice"), pid(), "mainnet-beta".into(), 0, keys_of(&bob), 5_000, asset_id(&wsol()), Some(b"INV-2026-01".to_vec()),
        )
        .unwrap()
    };
    let (a, b) = (send(), send());
    assert_ne!((&a.mail_1166, &a.rho, &a.salt_11), (&b.mail_1166, &b.rho, &b.salt_11));
    let note = audren_xwing_receive(seed_of(&v, "bob"), a.mail_1166.clone(), a.commitment.clone()).unwrap();
    assert_eq!((note.amount, note.inv_ref.as_slice(), &note.rho), (5_000, &b"INV-2026-01"[..], &a.rho));
    // The seed and the salt give the same mail again: this is how a recovery finds the payment.
    let recipient = audren_client::AudrenWallet::from_seed(seed_of(&v, "bob").try_into().unwrap()).public_address();
    let scope = audren_client::KeyScope { program_id: &audren_core::DEFAULT_PROGRAM_ID, cluster: "mainnet-beta", epoch: 0 };
    let salt: [u8; 11] = a.salt_11.clone().try_into().unwrap();
    let coins = audren_client::derive_first_contact_coins(&scope, &arr32(&seed_of(&v, "alice")), &recipient, &salt).unwrap();
    let (_, _, again, _) = audren_prover::send_stealth_xwing_deterministic(
        &recipient.owner_pk, &recipient.xwing_pk, 5_000, audren_prover::derive_asset_id(&audren_core::WSOL_MINT, 9, 0), *b"INV-2026-01", *coins,
    )
    .unwrap();
    assert_eq!(a.mail_1166, again);
    assert!(!format!("{a:?}{a}").contains(&format!("{:?}", a.salt_11)));
}

#[test]
fn self_backups_and_swap_keys_match_the_vectors() {
    let v = vectors();
    let sbv = &v["self_backup_and_defi"];
    let alice = audren_wallet_from_seed(seed_of(&v, "alice")).unwrap();
    let (amount, wsol_id) = (num(&v["poseidon2_kb"], "amount0"), asset_id(&wsol()));
    let seal = |nonce: Option<Vec<u8>>| {
        audren_self_backup_seal(alice.fvk.clone(), amount, wsol_id.clone(), Some(hx(sbv, "sb_inv_ref_hex")), nonce).unwrap()
    };
    let sb = seal(Some(hx(sbv, "sb_nonce_hex")));
    assert_eq!(hex_enc(&sb.memo_55), st(sbv, "sb_memo55_hex"));
    assert_eq!(hex_enc(&sb.commitment), st(sbv, "sb_cm_hex"));
    let open = |sb: &FfiSelfBackupResult, leaf: Vec<u8>| {
        audren_self_backup_open(alice.fvk.clone(), sb.view_tag.clone(), sb.memo_55.clone(), leaf)
    };
    let note = open(&sb, sb.commitment.clone()).unwrap();
    assert_eq!((note.amount, hex_enc(&note.inv_ref)), (amount, st(sbv, "sb_inv_ref_hex")));
    assert!(open(&sb, hx(&v["poseidon2_kb"], "cm0_hex")).is_err());
    // Without a nonce every memo uses fresh OS randomness, so two seals of the same note never share `rho` or key and nonce.
    let (a, b) = (seal(None), seal(None));
    assert_ne!((&a.memo_55, &a.rho), (&b.memo_55, &b.rho));
    assert!(open(&a, a.commitment.clone()).is_ok());
    assert!(audren_self_backup_seal(vec![1; 191], 1, wsol_id, None, None).is_err());

    let keys = |nonce: Option<Vec<u8>>| audren_derive_defi_ephemeral(seed_of(&v, "alice"), nonce).unwrap();
    let defi = keys(Some(hx(sbv, "defi_nonce_hex")));
    assert_eq!(hex_enc(&defi.rec_bundle_146), st(sbv, "defi_rec_146_hex"));
    assert_eq!(hex_enc(&defi.rec_bundle_hash), st(sbv, "defi_rec_hash_hex"));
    assert_eq!(hex_enc(&defi.escrow_salt), st(sbv, "escrow_salt_hex"));
    assert_eq!(hex_enc(&defi.cancel_key), st(sbv, "cancel_key_hex"));
    assert_eq!(hex_enc(&defi.cancel_hash), st(sbv, "cancel_hash_hex"));
    assert!(!format!("{defi:?}{defi}").contains(&format!("{:?}", defi.cancel_key)));
    let (a, b) = (keys(None), keys(None));
    assert_ne!((&a.defi_nonce, &a.dst_rho, &a.escrow_salt), (&b.defi_nonce, &b.dst_rho, &b.escrow_salt));
    assert_eq!(keys(Some(a.defi_nonce.clone())).cancel_key, a.cancel_key, "the returned nonce gives the same keys again");

    let link = &v["interop"]["claim_link"];
    let made = audren_create_sender_bearer_link(vec![1; 32], pid(), st(link, "cluster"), 0, num(link, "link_index"), sol()).unwrap();
    assert_eq!(hex_enc(&made.bearer_seed), st(link, "bearer_seed_hex"));
    let opened = audren_decode_bearer_link(st(&v["bearer"], "link")).unwrap();
    assert_eq!(hex_enc(&opened.owner_pk), st(&v["bearer"], "owner_pk_hex"));
    // Another cluster, epoch or number is another link.
    let mut seeds = vec![made.bearer_seed.clone()];
    for (cluster, epoch, index) in [("devnet", 0, 0), ("mainnet-beta", 1, 0), ("mainnet-beta", 0, 1)] {
        let other = audren_create_sender_bearer_link(vec![1; 32], pid(), cluster.into(), epoch, index, sol()).unwrap();
        assert!(!seeds.contains(&other.bearer_seed));
        seeds.push(other.bearer_seed);
    }
    assert!(audren_create_sender_bearer_link(vec![1; 32], pid(), "  ".into(), 0, 0, sol()).is_err());
    for printed in [format!("{made:?}"), format!("{made}")] {
        assert!(printed.contains("<REDACTED>") && !printed.contains(&made.link));
    }
}

fn card_terms(o: &Value) -> FfiCardTerms {
    FfiCardTerms {
        program_id: pid(),
        cluster: st(o, "cluster"),
        asset_kind: num(o, "asset_kind") as u8,
        mint_bytes: audren_core::WSOL_MINT.to_vec(),
        reclaim_dest: st(o, "reclaim_dest"),
        inactivity_slots: num(o, "inactivity_slots"),
    }
}

fn tap(leaf_idx: u16, recipient: &str, amount: u64) -> FfiCardTap {
    FfiCardTap { leaf_idx, recipient: recipient.into(), amount, expiry_slot: 10_000, relayer: None, fee: 0, flags: 0 }
}

#[test]
fn card_keys_and_signatures_match_the_vectors() {
    let v = vectors();
    let sc = &v["spending_card"];
    let (seed, number, terms) = (seed_of(&v, "alice"), num(sc, "card_number"), card_terms(sc));
    let card = audren_card_derive(seed.clone(), terms.clone(), Some(number)).unwrap();
    assert_eq!((card.card_number, &card.terms), (number, &terms));
    for (bytes, field) in [
        (&card.card_id, "card_id_hex"),
        (&card.wots_root, "wots_root_hex"),
        (&card.recovery_root, "recovery_root_hex"),
        (&card.config_hash, "config_hash_hex"),
        (&card.hint, "hint_hex"),
    ] {
        assert_eq!(hex_enc(bytes), st(sc, field), "{field}");
    }
    assert_eq!((&card.card_pda, u64::from(card.card_bump)), (&st(sc, "card_pda"), num(sc, "card_bump")));
    assert_eq!((&card.card_ata, u64::from(card.card_ata_bump)), (&st(sc, "card_ata"), num(sc, "card_ata_bump")));

    let sign = |next_tap: u16, tap: FfiCardTap| audren_card_sign_tap(seed.clone(), number, terms.clone(), next_tap, tap);
    let verify = |card: &FfiCard, tap: FfiCardTap, proof: &[u8]| {
        let (id, config, root) = (card.card_id.clone(), card.config_hash.clone(), card.wots_root.clone());
        audren_card_verify_tap(id, config, root, tap, proof.to_vec()).unwrap()
    };
    let merchant = st(sc, "merchant_ata");
    let first = tap(0, &merchant, 5_000_000);
    let proof = sign(0, first.clone()).unwrap();
    assert_eq!(hex_enc(&proof), st(sc, "pay_tap0_proof_896_hex"));
    assert_eq!(proof, sign(0, first.clone()).unwrap(), "the same payment gets the same bytes");
    assert!(verify(&card, first.clone(), &proof));
    for changed in [
        tap(0, &merchant, 5_000_001),
        tap(1, &merchant, 5_000_000),
        tap(0, &key(9), 5_000_000),
        FfiCardTap { relayer: Some(key(9)), ..first.clone() },
        FfiCardTap { fee: 1, ..first.clone() },
        FfiCardTap { flags: 1, ..first.clone() },
        FfiCardTap { expiry_slot: 10_001, ..first.clone() },
    ] {
        assert!(!verify(&card, changed, &proof));
    }
    // Once the host has stored `leaf_idx + 1`, that leaf signs nothing any more.
    for (next_tap, tap) in [(1, first.clone()), (1, tap(0, &merchant, 6_000_000)), (5, tap(4, &merchant, 1)), (0, tap(1_024, &merchant, 1))] {
        assert!(matches!(sign(next_tap, tap), Err(AudrenFfiError::StateError { .. })));
    }
    assert_ne!(sign(1, tap(1, &merchant, 6_000_000)).unwrap()[..16], proof[..16]);

    let swap = FfiCardSwap {
        leaf_idx: 1,
        dst_ata: merchant.clone(),
        router_prog: st(sc, "router_prog"),
        max_in: 1_000,
        min_out: 900,
        router_ix_hash: vec![3; 32],
        router_accs_hash: vec![4; 32],
        expiry_slot: 10_000,
        bound_payer: None,
        flags: 0,
    };
    let sign_swap = |next_tap: u16, swap: &FfiCardSwap| audren_card_sign_swap(seed.clone(), number, terms.clone(), next_tap, swap.clone());
    let swap_proof = sign_swap(1, &swap).unwrap();
    let verify_swap = |swap: &FfiCardSwap, proof: &[u8]| {
        audren_card_verify_swap(card.card_id.clone(), card.config_hash.clone(), card.wots_root.clone(), swap.clone(), proof.to_vec()).unwrap()
    };
    assert!(verify_swap(&swap, &swap_proof));
    assert!(!verify_swap(&FfiCardSwap { min_out: 899, ..swap.clone() }, &swap_proof));
    assert!(sign_swap(2, &swap).is_err(), "swaps and taps share one counter");

    // The randomness of a signature is its first 16 bytes, and the same in every SDK.
    let (r_tap, r_swap) = (&v["card_signing_rand16"]["tap"], &v["card_signing_rand16"]["swap"]);
    for o in [r_tap, r_swap] {
        assert_eq!((hx(o, "card_id_hex"), hx(o, "config_hash_hex")), (card.card_id.clone(), card.config_hash.clone()));
    }
    let r_tap_message = FfiCardTap {
        leaf_idx: num(r_tap, "leaf_idx") as u16,
        recipient: st(r_tap, "recipient"),
        amount: num(r_tap, "amount"),
        expiry_slot: num(r_tap, "expiry_slot"),
        relayer: Some(st(r_tap, "relayer")),
        fee: num(r_tap, "fee"),
        flags: num(r_tap, "flags") as u8,
    };
    // The program takes neither of these two `flags`, so nothing is signed, and a signature of the bare key does not count.
    assert!(matches!(sign(0, r_tap_message.clone()), Err(AudrenFfiError::InvalidInput { .. })));
    let (mint, dest) = (arr32(&terms.mint_bytes), base58_32(&terms.reclaim_dest));
    let core_terms = audren_prover::CardTerms {
        program_id: &audren_core::DEFAULT_PROGRAM_ID, cluster_id: &audren_core::CLUSTER_ID_MAINNET, asset_kind: terms.asset_kind,
        mint: &mint, reclaim_dest: &dest, inactivity_slots: terms.inactivity_slots,
    };
    let mut bare = audren_prover::PqSpendingCard::new(audren_prover::HostSha256, &arr32(&seed), number, &core_terms, 0);
    let (recipient, relayer) = (base58_32(&r_tap_message.recipient), base58_32(r_tap_message.relayer.as_ref().unwrap()));
    let message = audren_prover::CardTap {
        leaf_idx: r_tap_message.leaf_idx, expiry_slot: r_tap_message.expiry_slot, recipient: &recipient, relayer: &relayer,
        amount: r_tap_message.amount, fee: r_tap_message.fee, flags: r_tap_message.flags,
    };
    let proof = bare.sign_tap(audren_prover::HostSha256, &message, |_| Ok::<_, ()>(())).unwrap();
    assert_eq!(hex_enc(&proof[..16]), st(r_tap, "rand16_hex"));
    assert!(!verify(&card, r_tap_message, &proof), "signed by the right key, and refused by the program");
    let r_swap_message = FfiCardSwap {
        leaf_idx: num(r_swap, "leaf_idx") as u16,
        dst_ata: st(r_swap, "dst_ata"),
        router_prog: st(r_swap, "router_prog"),
        max_in: num(r_swap, "max_in"),
        min_out: num(r_swap, "min_out"),
        router_ix_hash: hx(r_swap, "router_ix_hash_hex"),
        router_accs_hash: hx(r_swap, "router_accs_hash_hex"),
        expiry_slot: num(r_swap, "expiry_slot"),
        bound_payer: Some(st(r_swap, "bound_payer")),
        flags: num(r_swap, "flags") as u8,
    };
    assert!(matches!(sign_swap(0, &r_swap_message), Err(AudrenFfiError::InvalidInput { .. })));

    let reclaim = audren_card_sign_reclaim(seed.clone(), number, terms.clone()).unwrap();
    assert_eq!(hex_enc(&reclaim), st(sc, "reclaim_sig_576_hex"));
    let reclaims = |config: &[u8], dest: &str| {
        audren_card_verify_reclaim(card.card_id.clone(), config.to_vec(), card.recovery_root.clone(), dest.into(), reclaim.clone()).unwrap()
    };
    assert!(reclaims(&card.config_hash, &terms.reclaim_dest));
    assert!(!reclaims(&card.config_hash, &key(9)) && !reclaims(&[9; 32], &terms.reclaim_dest));

    // Every term is part of the keys: the Card with the same number elsewhere shares none of them.
    for other in [
        FfiCardTerms { cluster: "devnet".into(), ..terms.clone() },
        FfiCardTerms { program_id: key(9), ..terms.clone() },
        FfiCardTerms { reclaim_dest: key(9), ..terms.clone() },
        FfiCardTerms { inactivity_slots: 201, ..terms.clone() },
        FfiCardTerms { mint_bytes: vec![9; 32], ..terms.clone() },
        FfiCardTerms { asset_kind: 2, ..terms.clone() },
    ] {
        let elsewhere = audren_card_derive(seed.clone(), other.clone(), Some(number)).unwrap();
        assert!(elsewhere.card_id != card.card_id && elsewhere.wots_root != card.wots_root && elsewhere.recovery_root != card.recovery_root);
        let copied = audren_card_sign_tap(seed.clone(), number, other, 0, first.clone()).unwrap();
        assert!(!verify(&card, first.clone(), &copied));
    }
    // A new Card gets a random number.
    let new = || audren_card_derive(seed.clone(), terms.clone(), None).unwrap().card_number;
    assert_ne!(new(), new());
    for wrong in [
        FfiCardTerms { asset_kind: 0, ..terms.clone() },
        FfiCardTerms { mint_bytes: vec![0; 32], ..terms.clone() },
        FfiCardTerms { asset_kind: 3, ..terms.clone() },
        FfiCardTerms { cluster: "localnet".into(), ..terms.clone() },
    ] {
        assert!(matches!(audren_card_derive(seed.clone(), wrong, Some(number)), Err(AudrenFfiError::InvalidInput { .. })));
    }
}

/// The program always refuses these (`litesvm_a_tap_names_the_account_of_the_fee_or_its_only_payer` in `audren-client`), so they are
/// not signed: the host would have to count the leaf as used.
#[test]
fn a_card_signs_only_what_the_program_can_accept() {
    let v = vectors();
    let (seed, terms) = (seed_of(&v, "alice"), card_terms(&v["spending_card"]));
    let card = audren_card_derive(seed.clone(), terms.clone(), Some(3)).unwrap();
    let sign = |tap: &FfiCardTap| audren_card_sign_tap(seed.clone(), 3, terms.clone(), 0, tap.clone());
    let with = |relayer: Option<u8>, amount, fee, flags| FfiCardTap { relayer: relayer.map(key), fee, flags, ..tap(0, &key(9), amount) };
    for (accepted, tap) in [
        (true, with(None, 5, 0, 0)),
        (true, with(None, 5, 0, 1)),
        (true, with(None, 0, 0, 1)),
        (true, with(Some(8), 5, 0, 2)),
        (true, with(Some(8), 5, 1, 0)),
        (true, with(Some(8), 0, 1, 1)),
        (false, with(None, 0, 0, 0)),
        (false, with(Some(8), 5, 0, 0)),
        (false, with(None, 5, 0, 2)),
        (false, with(None, 5, 1, 0)),
        (false, with(Some(8), 5, 1, 2)),
        (false, with(None, 5, 0, 4)),
        (false, with(Some(8), u64::MAX, 1, 0)),
        (false, FfiCardTap { recipient: card.card_ata.clone(), ..with(None, 5, 0, 0) }),
        (false, FfiCardTap { recipient: card.card_pda.clone(), ..with(None, 5, 0, 0) }),
    ] {
        match sign(&tap) {
            Ok(proof) => {
                assert!(accepted, "{tap:?}");
                let (id, config, root) = (card.card_id.clone(), card.config_hash.clone(), card.wots_root.clone());
                assert!(audren_card_verify_tap(id, config, root, tap, proof).unwrap());
            }
            Err(AudrenFfiError::InvalidInput { reason }) => assert!(!accepted && reason.ends_with("Nothing was signed"), "{tap:?}: {reason}"),
            Err(other) => panic!("{tap:?}: {other}"),
        }
    }

    let swap = |bound_payer: Option<u8>, flags| FfiCardSwap {
        leaf_idx: 0,
        dst_ata: key(9),
        router_prog: key(10),
        max_in: 1_000,
        min_out: 900,
        router_ix_hash: vec![3; 32],
        router_accs_hash: vec![4; 32],
        expiry_slot: 10_000,
        bound_payer: bound_payer.map(key),
        flags,
    };
    let sign = |terms: &FfiCardTerms, swap: FfiCardSwap| audren_card_sign_swap(seed.clone(), 3, terms.clone(), 0, swap);
    for (accepted, swap) in [
        (true, swap(None, 0)),
        (true, swap(None, 5)),
        (true, swap(Some(8), 2)),
        (false, swap(Some(8), 0)),
        (false, swap(None, 2)),
        (false, swap(None, 8)),
        (false, FfiCardSwap { max_in: 0, ..swap(None, 0) }),
        (false, FfiCardSwap { min_out: 0, ..swap(None, 0) }),
        (false, FfiCardSwap { router_prog: pid(), ..swap(None, 0) }),
        (false, FfiCardSwap { dst_ata: card.card_ata.clone(), ..swap(None, 0) }),
    ] {
        match sign(&terms, swap.clone()) {
            Ok(proof) => {
                assert!(accepted, "{swap:?}");
                let (id, config, root) = (card.card_id.clone(), card.config_hash.clone(), card.wots_root.clone());
                assert!(audren_card_verify_swap(id, config, root, swap, proof).unwrap());
            }
            Err(AudrenFfiError::InvalidInput { reason }) => assert!(!accepted && reason.ends_with("Nothing was signed"), "{swap:?}: {reason}"),
            Err(other) => panic!("{swap:?}: {other}"),
        }
    }
    let of_sol = FfiCardTerms { asset_kind: 0, mint_bytes: vec![0; 32], ..terms.clone() };
    assert!(sign(&of_sol, swap(None, 0)).is_err(), "a SOL Card has no token to swap");
}

#[test]
fn a_counter_above_the_next_leaf_is_no_proof_of_payment_and_none_against_it() {
    use FfiCardTapStatus::{Landed, NotLanded, Unknown};
    for (account_next_tap, leaf_7) in [(0, NotLanded), (7, NotLanded), (8, Landed), (9, Unknown), (1_024, Unknown)] {
        assert_eq!(audren_card_tap_status(Some(account_next_tap), 7), leaf_7, "{account_next_tap}");
    }
    assert_eq!(audren_card_tap_status(Some(1_024), 1_023), Landed);
    // The payment may have closed the Card itself.
    assert_eq!(audren_card_tap_status(None, 7), Unknown);
}

#[test]
fn a_card_swap_into_the_pool_is_signed_for_the_note_it_makes() {
    use audren_client::ix::{ix_card_swap_reshield, AccountMeta, CardSwapReshieldParams};
    let keys = audren_derive_defi_ephemeral(vec![5; 32], None).unwrap();
    let bundle = audren_client::AudrenWallet::from_seed([5; 32]).derive_defi_ephemeral(keys.defi_nonce.clone().try_into().unwrap()).unwrap();
    let token = FfiAsset { mint_bytes: vec![7; 32], decimals: 6, attempt: 0 };
    let parts = |asset: &FfiAsset, n_router| audren_card_reshield(pid(), 3, asset.clone(), keys.rec_bundle_146.clone(), n_router);
    let made = parts(&token, 2).unwrap();
    assert_eq!(made.vault_ata, audren_pda_vault_ata(pid(), 3, asset_id(&token)).unwrap().address);

    // The instruction of the Rust client, which `audren-client` sends to the program with the same hash signed.
    let [some, spl] = [Address::new_from_array([9; 32]), Address::new_from_array(audren_core::SPL_TOKEN_PROGRAM_ID)];
    let ix = ix_card_swap_reshield(&CardSwapReshieldParams {
        pid: &Address::new_from_array(audren_core::DEFAULT_PROGRAM_ID), payer: &some, card_pda: &some, card_ata: &some, src_mint: &some,
        src_mint_writable: false, src_tok_prog: &spl, dst_asset: audren_prover::AssetRef::new([7; 32], 6), dst_tok_prog: &spl,
        router_prog: &some, router_accs: &[AccountMeta::new(some, false), AccountMeta::new(spl, false)], flags: 4, leaf_idx: 0, max_in: 1,
        min_out: 1, expiry_slot: 1, proof: &[0; 896], router_ix_data: b"route", epoch: 3, owner_pk: &bundle.ephem_pk, rho: &bundle.dst_rho,
        defi_nonce: bundle.defi_nonce, view_tag: bundle.view_tag_dst, mask_16: bundle.mask_dst, leaf_page_id: 0, memo_page_id: 0,
        deposit_attester: None,
    })
    .unwrap();
    assert!(ix.data.ends_with(&[&b"route"[..], &made.tail_100].concat()));
    assert_eq!(ix.accounts[3].pubkey.to_string(), made.vault_ata);
    let signed = audren_client::compute_card_swap_reshield_dst(
        audren_prover::HostSha256, ix.accounts[3].pubkey.as_array(), 3, &digest_to_bytes(&bundle.ephem_pk), &digest_to_bytes(&bundle.dst_rho),
        &bundle.defi_nonce, &bundle.view_tag_dst, &bundle.mask_dst,
    );
    assert_eq!(made.dst_ata, Address::new_from_array(signed).to_string());
    assert!(parts(&sol(), 2).is_err(), "a swap pays out a token");
    assert!(parts(&token, 0).is_err() && parts(&token, 65).is_err());
    assert!(audren_card_reshield(pid(), 3, token, vec![0; 146], 2).is_err(), "a note nobody owns");
}

/// One cluster has one set of keys, however the host writes its name.
#[test]
fn every_spelling_of_a_cluster_gives_the_same_keys() {
    let v = vectors();
    let (seed, bob) = (seed_of(&v, "alice"), audren_wallet_from_seed(seed_of(&v, "bob")).unwrap());
    let link = |cluster: &str| audren_create_sender_bearer_link(seed.clone(), pid(), cluster.into(), 0, 0, sol()).unwrap().link;
    let aliases = v["cluster_aliases"].as_array().unwrap();
    assert!(aliases.len() > 10);
    for alias in aliases {
        let (input, canonical) = (st(alias, "input"), st(alias, "canonical"));
        assert_eq!(audren_canonical_cluster_name(input.clone()), canonical, "{input:?}");
        assert_eq!(link(&input), link(&canonical), "{input:?}");
        let id = |cluster: &str| audren_cluster_id(cluster.into()).ok();
        assert_eq!(id(&input), id(&canonical), "{input:?}");
        if id(&input).is_some() {
            let card = |cluster: &str| {
                let terms = FfiCardTerms { cluster: cluster.into(), ..card_terms(&v["spending_card"]) };
                audren_card_derive(seed.clone(), terms, Some(1)).unwrap()
            };
            assert_eq!(card(&input), card(&canonical), "{input:?}");
        }
        let sent = audren_send_first_contact(seed.clone(), pid(), input.clone(), 0, keys_of(&bob), 5, asset_id(&sol()), None).unwrap();
        let ledger = ledger_accounts(&[digest(&sent.commitment)], &[], &[(0, &sent.mail_1166)]);
        let found =
            audren_recover_outgoing_payments(seed.clone(), pid(), canonical, keys_of(&bob), ledger, 4, vec![sent.salt_11], None).unwrap();
        assert_eq!(found.channels.len(), 1, "{input:?}");
    }
    assert_ne!(link("mainnet"), link("devnet"));
}

#[test]
fn a_spend_with_half_an_output_note_is_refused() {
    let seed = vec![0x91; 32];
    let wallet = audren_wallet_from_seed(seed.clone()).unwrap();
    let note = audren_self_backup_seal(wallet.fvk.clone(), 10, asset_id(&sol()), None, None).unwrap();
    let spend_sk = audren_export_spend_key(seed).unwrap();
    type Output = (Option<Vec<u8>>, Option<Vec<u8>>, u64);
    let prove = |chg: Output, bob: Output, pub_total| {
        audren_prove_spend(
            1, vec![1; 32], vec![note.commitment.clone()], spend_sk.clone(), wallet.nk.clone(), note.rho.clone(), 10, asset_id(&sol()), 0,
            chg.0, chg.1, chg.2, bob.0, bob.1, bob.2, pub_total, asset_id(&sol()), None,
        )
    };
    let (owner, rho) = (Some(wallet.owner_pk.clone()), Some(note.rho.clone()));
    let spent = prove((owner.clone(), rho.clone(), 6), (None, None, 0), 4).unwrap();
    assert_eq!(spent.cm_chg, audren_hash_note(wallet.owner_pk.clone(), note.rho.clone(), 6, asset_id(&sol())).unwrap());
    for half in [(owner.clone(), None, 6), (None, rho.clone(), 6), (None, None, 6), (None, rho.clone(), 0), (owner.clone(), None, 0)] {
        for (chg, bob, name) in [(half.clone(), (None, None, 0), "chg_rho"), ((None, None, 0), half.clone(), "bob_rho")] {
            match prove(chg, bob, 4) {
                Err(AudrenFfiError::InvalidInput { reason }) => assert!(reason.contains(name), "{reason}"),
                other => panic!("{name}: {:?}", other.map(|_| "a proof")),
            }
        }
    }
    // The 5 would have been left out without a word.
    assert!(prove((None, None, 5), (None, None, 0), 10).is_err());
}

#[test]
fn the_seed_finds_its_own_cards_and_no_copy_of_them() {
    let seed = vec![0x91u8; 32];
    let terms = |cluster: &str| FfiCardTerms {
        program_id: pid(),
        cluster: cluster.into(),
        asset_kind: 1,
        mint_bytes: vec![0x22; 32],
        reclaim_dest: key(0x33),
        inactivity_slots: 864_000,
    };
    // The account the program makes for these public values.
    let account = |card: &FfiCard, wots_root: &[u8], next_tap: u16| {
        let (program, dest) = (audren_core::DEFAULT_PROGRAM_ID, [0x33; 32]);
        let cluster_id = arr32(&audren_cluster_id(card.terms.cluster.clone()).unwrap());
        let config = audren_prover::CardTerms {
            program_id: &program, cluster_id: &cluster_id, asset_kind: 1, mint: &[0x22; 32], reclaim_dest: &dest, inactivity_slots: 864_000,
        }
        .config_hash(
            audren_prover::HostSha256, &arr32(&card.card_id), &arr32(wots_root), &arr32(&card.recovery_root), card.hint.as_slice().try_into().unwrap(),
        );
        let mut d = vec![0u8; audren_protocol_constants().card_account_size as usize];
        d[0..8].copy_from_slice(&audren_core::MAGIC_CARD);
        d[8..40].copy_from_slice(&card.card_id);
        d[40..72].copy_from_slice(wots_root);
        d[72..74].copy_from_slice(&[1, 6]);
        d[76..78].copy_from_slice(&next_tap.to_le_bytes());
        d[80..112].fill(0x22);
        d[144..176].copy_from_slice(&card.recovery_root);
        d[176..208].fill(0x33);
        d[208..216].copy_from_slice(&864_000u64.to_le_bytes());
        d[216..224].copy_from_slice(&900_000u64.to_le_bytes());
        d[256..288].copy_from_slice(&config);
        d[288..304].copy_from_slice(&card.hint);
        d
    };
    let find = |cluster: &str, accounts: Vec<Vec<u8>>| audren_find_spending_cards(seed.clone(), pid(), cluster.into(), accounts);

    let card = audren_card_derive(seed.clone(), terms("mainnet-beta"), None).unwrap();
    let own = account(&card, &card.wots_root, 7);
    assert_eq!(&own[256..288], &card.config_hash[..]);
    let stranger = audren_card_derive(vec![0x92; 32], terms("mainnet-beta"), Some(1)).unwrap();
    // Same public values, but somebody else holds the keys that pay.
    let look_alike = account(&card, &[0x66; 32], 0);
    let mut closed = vec![0u8; audren_core::CARD_TOMBSTONE_SIZE];
    closed[0..8].copy_from_slice(&audren_core::MAGIC_CARD_CLOSED);
    let all = vec![account(&stranger, &stranger.wots_root, 0), look_alike.clone(), closed, account(&card, &card.wots_root, 5), own.clone()];
    let found = find("mainnet-beta", all).unwrap();
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].card, card, "number, terms and address, from the seed and the accounts alone");
    assert_eq!((found[0].account_next_tap, found[0].account_remaining_taps), (7, 1_017), "the newest of two copies");
    assert_eq!((found[0].decimals, found[0].reclaim_after_slot), (6, 900_000));
    let reclaim = audren_card_sign_reclaim(seed.clone(), found[0].card.card_number, found[0].card.terms.clone()).unwrap();
    assert!(audren_card_verify_reclaim(card.card_id.clone(), card.config_hash.clone(), card.recovery_root.clone(), key(0x33), reclaim).unwrap());

    assert!(find("mainnet-beta", vec![look_alike]).unwrap().is_empty());
    assert!(find("devnet", vec![own.clone()]).unwrap().is_empty(), "a Card of another cluster is another Card");
    assert!(matches!(find("mainnet-beta", vec![own[..303].to_vec()]), Err(AudrenFfiError::MalformedAccount { .. })));
    assert!(matches!(find("devnt", vec![own]), Err(AudrenFfiError::InvalidInput { .. })));
}

#[test]
fn every_address_matches_the_vectors() {
    let v = vectors();
    let (sc, sbv, dir_owner) = (&v["spending_card"], &v["self_backup_and_defi"], st(&v["wallets"]["bob"], "dir_owner"));
    let (id, nf0) = (asset_id(&wsol()), hx(&v["poseidon2_kb"], "nf0_pos0_hex"));
    let shard = num(&v["pdas"]["imt_shard_0"], "shard") as u8;
    assert_eq!(shard, nf0[0] & 63);
    let pdas = [
        ("pool_config_0", audren_pda_pool_config(pid(), 0)),
        ("masp_pool_0", audren_pda_masp_pool(pid(), 0)),
        ("root_hist_0", audren_pda_root_hist(pid(), 0)),
        ("checkpoint_ring_0", audren_pda_checkpoint_ring(pid(), 0)),
        ("imt_shard_0", audren_pda_imt_shard(pid(), 0, shard)),
        ("asset_vault_wsol", audren_pda_asset_vault(pid(), 0, id.clone())),
        ("vault_auth_wsol", audren_pda_vault_auth(pid(), 0, id.clone())),
        ("vault_ata_wsol", audren_pda_vault_ata(pid(), 0, id)),
        ("leaf_page_0", audren_pda_leaf_page(pid(), 0, 0)),
        ("nf_page_0", audren_pda_nf_page(pid(), 0, 0)),
        ("memo_page_0", audren_pda_memo_page(pid(), 0, 0)),
        ("ct_page_0", audren_pda_ct_page(pid(), 0, 0)),
        ("proof_buf_42", audren_pda_proof_buf(pid(), dir_owner.clone(), 42)),
        ("proof_state_42", audren_pda_proof_state(pid(), dir_owner.clone(), 42)),
        ("stealth_dir_bob", audren_pda_stealth_dir(pid(), dir_owner)),
        ("escrow_auth_nf0", audren_pda_escrow_auth(pid(), 0, nf0.clone(), hx(sbv, "escrow_salt_hex"))),
        ("defi_ticket_nf0", audren_pda_defi_ticket(pid(), 0, nf0)),
        ("card_0", audren_pda_card(pid(), hx(sc, "card_id_hex"), hx(sc, "config_hash_hex"))),
        ("card_ata_0", audren_pda_card_ata(pid(), st(sc, "card_pda"))),
    ];
    assert_eq!(v["pdas"].as_object().unwrap().len(), pdas.len(), "every address in the file is checked");
    for (name, pda) in pdas {
        let pda = pda.unwrap();
        assert_eq!((pda.address, u64::from(pda.bump)), (st(&v["pdas"][name], "address"), num(&v["pdas"][name], "bump")), "{name}");
    }
    assert!(audren_pda_masp_pool("invalid-base58!".into(), 0).is_err());
    assert!(audren_pda_imt_shard(pid(), 0, 64).is_err());
}

#[test]
fn every_part_of_a_spend_changes_its_context() {
    let v = vectors();
    let merchant = st(&v["spending_card"], "merchant_ata");
    let vault = st(&v["pdas"]["asset_vault_wsol"], "address");
    let ctx_vector = audren_compute_spend_ctx(
        pid(), 0, 1, 2, 5, 1_000_000_000, 0, Some(merchant), None, Some(vault), None, None, None, None, None,
    )
    .unwrap();
    assert_eq!(hex_enc(&ctx_vector), st(&v["forest_imt_and_proof"], "spend_ctx_hex"));
    use audren_core::{
        SPEND_FLAG_BOUND_RELAYER, SPEND_FLAG_HAS_BOB, SPEND_FLAG_HAS_BOB_CH55, SPEND_FLAG_HAS_BOB_XWING, SPEND_FLAG_HAS_CHG, SPEND_FLAG_HAS_SB55,
    };
    let outputs = SPEND_FLAG_HAS_CHG | SPEND_FLAG_HAS_BOB;
    let ctx = |sb55: Option<Vec<u8>>, bob_ch55: Option<Vec<u8>>, bob_xwing: Option<Vec<u8>>, relayer: Option<String>, valid_until| {
        let flag = |given: bool, flag: u8| if given { flag } else { 0 };
        let flags = outputs
            | flag(sb55.is_some(), SPEND_FLAG_HAS_SB55)
            | flag(bob_ch55.is_some(), SPEND_FLAG_HAS_BOB_CH55)
            | flag(bob_xwing.is_some(), SPEND_FLAG_HAS_BOB_XWING)
            | flag(relayer.is_some(), SPEND_FLAG_BOUND_RELAYER);
        audren_compute_spend_ctx(
            pid(), 0, 1, flags, u32::MAX, 0, 0, None, None, None, sb55, bob_ch55, bob_xwing, relayer, valid_until,
        )
        .unwrap()
    };
    let mut seen = vec![ctx(None, None, None, None, None)];
    for changed in [
        ctx(None, None, None, None, Some(123_456)),
        ctx(Some(vec![0x33u8; 58]), None, None, None, Some(123_456)),
        ctx(None, Some(vec![0x33u8; 58]), None, None, Some(123_456)),
        ctx(None, None, Some(vec![0x33u8; 1_166]), None, Some(123_456)),
        ctx(None, None, None, Some(pid()), Some(123_456)),
    ] {
        assert!(!seen.contains(&changed));
        seen.push(changed);
    }

    // A context over zeros in place of what is missing would let a proof through that no instruction can use.
    let refused = |flags: u8, amount: u64, fee: u64, [to, fee_to, vault]: [bool; 3], backup: Option<usize>, [memo, mail]: [bool; 2]| {
        let made = audren_compute_spend_ctx(
            pid(), 0, 1, flags, u32::MAX, amount, fee, to.then(|| key(1)), fee_to.then(|| key(2)), vault.then(|| key(3)),
            backup.map(|len| vec![1; len]), memo.then(|| vec![1; 58]), mail.then(|| vec![1; 1_166]), None, None,
        );
        match made {
            Ok(_) => false,
            Err(AudrenFfiError::InvalidInput { .. }) => true,
            Err(other) => panic!("{other}"),
        }
    };
    let (all, no_memo) = ([true; 3], [false; 2]);
    assert!(!refused(outputs, 5, 1, all, None, no_memo));
    assert!(refused(outputs, 5, 1, [false, true, true], None, no_memo), "no recipient");
    assert!(refused(outputs, 5, 1, [true, false, true], None, no_memo), "no account for the fee");
    assert!(refused(outputs, 5, 1, [true, true, false], None, no_memo), "no vault");
    assert!(refused(outputs | SPEND_FLAG_HAS_BOB_CH55 | SPEND_FLAG_HAS_BOB_XWING, 5, 1, all, None, [true, true]), "two memos for one person");
    assert!(refused(outputs, 5, 1, all, None, [true, false]), "a memo without its flag");
    assert!(refused(outputs | SPEND_FLAG_HAS_BOB_CH55, 5, 1, all, None, no_memo), "a flag without its memo");
    assert!(refused(outputs | SPEND_FLAG_HAS_SB55, 5, 1, all, Some(57), no_memo), "a memo that is cut off");
    assert!(!refused(outputs | SPEND_FLAG_HAS_SB55, 5, 1, all, Some(58), no_memo));
}

#[test]
fn a_receipt_or_bundle_is_verified_only_against_the_chain() {
    let v = vectors();
    let alice = audren_wallet_from_seed(seed_of(&v, "alice")).unwrap();
    let asset0 = asset_id(&sol());
    let note_r = audren_self_backup_seal(
        alice.fvk.clone(), 123_456, asset0.clone(), None, Some(vec![0x77; 12]),
    ).unwrap();
    let cm0 = audren_hash_note(alice.owner_pk.clone(), note_r.rho.clone(), 123_456, asset0.clone()).unwrap();
    let rcpt0 = FfiPaymentReceiptInput {
        epoch: 0, global_pos: 0, owner_pk: alice.owner_pk.clone(), rho: note_r.rho.clone(),
        amount: 123_456, asset: sol(), inv_ref_11: vec![], commitment: cm0.clone(),
    };
    // Mode 1: preimage consistency is not verification; verification needs the on-chain leaf.
    let mut fabricated = rcpt0.clone();
    fabricated.amount = 9_000_000_000_000;
    fabricated.commitment = audren_hash_note(alice.owner_pk.clone(), note_r.rho.clone(), 9_000_000_000_000, asset0.clone()).unwrap();
    assert!(audren_payment_receipt_is_preimage_consistent(rcpt0.clone()).unwrap());
    assert!(audren_payment_receipt_is_preimage_consistent(fabricated.clone()).unwrap());
    let page0 = ledger_accounts(&[digest(&cm0)], &[], &[]).leaf_pages.remove(0);
    // The token: a receipt names it in full, the chain only by a 62-bit id. The vault says which token the id is.
    let other = FfiAsset { mint_bytes: vec![7; 32], decimals: 6, attempt: 0 };
    let vault = |epoch: u32, asset: &FfiAsset| asset_vault(epoch, asset);
    let named = |vault: Vec<u8>, id: &[u8]| audren_asset_of_vault(vault, 0, id.to_vec()).unwrap();
    assert_eq!(named(vault(0, &sol()), &asset0), Some(sol()));
    let second = FfiAsset { attempt: 1, ..other.clone() };
    assert_eq!(named(vault(0, &second), &asset_id(&second)), Some(second.clone()));
    assert_eq!(named(vault(0, &other), &asset0), None, "a vault for another id");
    assert_eq!(named(vault(1, &sol()), &asset0), None, "a vault of another epoch");
    assert_eq!(named(vec![], &asset0), None, "no vault, no such token in the pool");
    // A mint or decimals made up by an RPC do not give the id the vault is stored under.
    for (at, value) in [(21, 8), (32, 9), (27, 1)] {
        let mut made_up = vault(0, &other);
        made_up[at] = value;
        assert!(matches!(audren_asset_of_vault(made_up, 0, asset_id(&other)), Err(AudrenFfiError::MalformedAccount { .. })), "byte {at}");
    }
    assert!(audren_asset_of_vault(vec![1; 8], 0, asset0.clone()).is_err());
    let paid = |vault: Vec<u8>| audren_verify_payment_receipt(rcpt0.clone(), page0.clone(), vault).unwrap();
    assert!(paid(vault(0, &sol())));
    let known = vault(0, &sol());
    assert!(!audren_verify_payment_receipt(fabricated.clone(), page0.clone(), known.clone()).unwrap(), "fabricated receipt has no matching on-chain leaf");
    assert!(!audren_verify_payment_receipt(rcpt0.clone(), vec![], known.clone()).unwrap(), "a lamport-only address has no page data");
    assert!(!paid(vault(0, &other)) && !paid(vault(1, &sol())) && !paid(vec![]));
    let of_token = |asset: FfiAsset| audren_verify_payment_receipt(FfiPaymentReceiptInput { asset, ..rcpt0.clone() }, page0.clone(), known.clone()).unwrap();
    assert!(!of_token(FfiAsset { decimals: 6, ..sol() }) && !of_token(other.clone()));
    let mut wrong_pos = rcpt0.clone();
    wrong_pos.global_pos = 1;
    assert!(!audren_verify_payment_receipt(wrong_pos, page0.clone(), known.clone()).unwrap(), "position is bound to the page slot");

    // Bundle verification authenticates the LeafPages against the MaspPool roots.
    let pool = ledger_accounts(&[digest(&cm0)], &[], &[]).pool_data;
    let bundle_version = audren_client::disclosure::SELECTIVE_DISCLOSURE_BUNDLE_VERSION.to_string();
    // The auditor keeps one floors record per epoch, the same record a wallet recovery returns.
    let pool_floors = |min_next_seq: u32| FfiSnapshotFloors {
        epoch: 0,
        min_next_seq,
        min_nf_count: 0,
        min_active_memo_page: 4,
        min_active_ct_page: 2,
    };
    let verify_bundle = |version: &str, receipts: Vec<FfiPaymentReceiptInput>, pages: Vec<Vec<u8>>, floor: Option<u32>| {
        audren_verify_selective_disclosure_bundle(version.into(), "FFI Audit".into(), receipts, pool.clone(), pages, vec![known.clone()], 0, floor.map(pool_floors))
    };
    let ok_b = verify_bundle(&bundle_version, vec![rcpt0.clone()], vec![page0.clone()], Some(1)).unwrap();
    assert!(ok_b.ok && ok_b.verified_count == 1 && ok_b.totals_by_asset[0].total_atomic == "123456" && ok_b.totals_by_asset[0].asset == sol());
    let refused = [vec![], vec![vec![]], vec![vault(0, &other)], vec![vault(1, &sol())]];
    for (vaults, ok) in refused.into_iter().map(|v| (v, false)).chain([(vec![vault(0, &other), known.clone()], true)]) {
        let b = audren_verify_selective_disclosure_bundle(
            bundle_version.clone(), "FFI Audit".into(), vec![rcpt0.clone()], pool.clone(), vec![page0.clone()], vaults, 0, None,
        )
        .unwrap();
        assert_eq!((b.ok, b.totals_by_asset.len(), b.failed_index), if ok { (true, 1, None) } else { (false, 0, Some(0)) });
        assert_eq!(b.reason.is_some_and(|r| r.contains("AssetVault")), !ok);
    }
    // The floors to store afterwards: this pool's counters, page counters carried over.
    assert_eq!(ok_b.floors, pool_floors(1));
    let first = verify_bundle(&bundle_version, vec![rcpt0.clone()], vec![page0.clone()], None).unwrap();
    assert_eq!(first.floors, FfiSnapshotFloors { epoch: 0, min_next_seq: 1, min_nf_count: 0, min_active_memo_page: 0, min_active_ct_page: 0 });
    // The pool of epoch 0 is not an answer to a verification against epoch 1, and floors recorded
    // for another epoch do not bound this one.
    assert!(matches!(
        audren_verify_selective_disclosure_bundle(bundle_version.clone(), "FFI Audit".into(), vec![rcpt0.clone()], pool.clone(), vec![page0.clone()], vec![], 1, None),
        Err(AudrenFfiError::MalformedAccount { reason }) if reason.contains("different epoch")
    ));
    let other_epoch = audren_verify_selective_disclosure_bundle(
        bundle_version.clone(), "FFI Audit".into(), vec![rcpt0.clone()], pool.clone(), vec![page0.clone()],
        vec![known.clone()],
        0,
        Some(FfiSnapshotFloors { epoch: 1, ..pool_floors(9) }),
    )
    .unwrap();
    assert!(other_epoch.ok);
    assert_eq!(other_epoch.floors, first.floors);
    // The supplied version string is what gets checked.
    let old_b = verify_bundle("audren-disclosure-bundle/v0", vec![rcpt0.clone()], vec![page0.clone()], None).unwrap();
    assert!(!old_b.ok && old_b.reason.as_deref() == Some("Unsupported selective disclosure bundle version"));
    // Fabricated receipt: preimage-consistent, never "verified".
    let fab_check = audren_check_selective_disclosure_bundle_preimages(bundle_version.clone(), "FFI Audit".into(), vec![fabricated.clone()]).unwrap();
    assert!(fab_check.consistent && fab_check.claimed_totals_by_asset[0].total_atomic == "9000000000000");
    let fab_b = verify_bundle(&bundle_version, vec![fabricated], vec![page0.clone()], None).unwrap();
    assert!(!fab_b.ok && fab_b.verified_count == 0 && fab_b.totals_by_asset.is_empty());
    // Leaf pages that do not reproduce the pool roots, or a pool behind the caller's floor, are errors.
    let mut forged_page = page0.clone();
    forged_page[audren_core::LEAF_PAGE_HDR] ^= 1;
    // Each cause has its own error variant.
    assert!(matches!(
        verify_bundle(&bundle_version, vec![rcpt0.clone()], vec![forged_page], None),
        Err(AudrenFfiError::InconsistentSnapshot { .. })
    ));
    assert!(matches!(
        verify_bundle(&bundle_version, vec![rcpt0.clone()], vec![], None),
        Err(AudrenFfiError::MalformedAccount { .. })
    ));
    assert!(matches!(
        verify_bundle(&bundle_version, vec![rcpt0.clone()], vec![page0.clone()], Some(2)),
        Err(AudrenFfiError::StaleSnapshot { .. })
    ));
    let mut cloned_ep1 = rcpt0.clone();
    cloned_ep1.epoch = 1;
    let inflation_b = audren_check_selective_disclosure_bundle_preimages(bundle_version.clone(), "Cross-Epoch Clone".into(), vec![rcpt0.clone(), cloned_ep1]).unwrap();
    assert!(!inflation_b.consistent && inflation_b.failed_index == Some(1), "Same commitment cloned across epochs MUST be rejected");
    let dup_b = verify_bundle(&bundle_version, vec![rcpt0.clone(), rcpt0], vec![page0.clone()], None).unwrap();
    assert!(!dup_b.ok && dup_b.failed_index == Some(1));
}

#[test]
fn a_recovery_returns_its_counters_and_refuses_older_ones() {
    // A pool with one leaf whose memo family has rolled over once (page 0 full, page 1 not created yet) and whose mail family
    // has not. The floors a recovery returns are the four counters of that snapshot, field for field, and they are applied
    // field for field when passed back.
    let v = vectors();
    let full_page: Vec<Memo> = vec![(0, 0, [0; 3], [0; 55]); audren_core::COMPACT_MEMO_CAP];
    let one_leaf = ledger_accounts(&[digest(&hx(&v["poseidon2_kb"], "cm0_hex"))], &full_page, &[]);
    let ledger_with = |floors: Option<FfiSnapshotFloors>| FfiLedgerAccounts {
        memo_pages: vec![one_leaf.memo_pages[0].clone(), None],
        floors,
        ..one_leaf.clone()
    };
    let seed_a = seed_of(&v, "alice");
    let plan = audren_plan_ledger_fetch(one_leaf.pool_data.clone(), one_leaf.cfg_data.clone(), 0, None).unwrap();
    assert_eq!((plan.leaf_page_count, plan.memo_page_count, plan.ct_page_count, plan.nf_page_count), (1, 2, 1, 0));
    assert_eq!(plan.imt_shard_count, 64);
    let recovered = audren_gma_recover_wallet(seed_a.clone(), ledger_with(None), 4, None).unwrap();
    let floors = FfiSnapshotFloors { epoch: 0, min_next_seq: 1, min_nf_count: 0, min_active_memo_page: 1, min_active_ct_page: 0 };
    assert_eq!(recovered.floors, floors);
    assert_eq!(audren_gma_recover_wallet(seed_a.clone(), ledger_with(Some(floors.clone())), 4, None).unwrap().floors, floors);
    for behind in [
        FfiSnapshotFloors { min_next_seq: 2, ..floors.clone() },
        FfiSnapshotFloors { min_nf_count: 1, ..floors.clone() },
        FfiSnapshotFloors { min_active_memo_page: 2, ..floors.clone() },
        FfiSnapshotFloors { min_active_ct_page: 1, ..floors.clone() },
    ] {
        assert!(
            matches!(
                audren_gma_recover_wallet(seed_a.clone(), ledger_with(Some(behind.clone())), 4, None),
                Err(AudrenFfiError::StaleSnapshot { .. })
            ),
            "{behind:?}"
        );
        assert!(audren_gma_recover_wallet(seed_a.clone(), ledger_with(Some(FfiSnapshotFloors { epoch: 1, ..behind })), 4, None).is_ok());
    }
}

#[test]
fn a_route_is_hashed_with_the_flags_the_program_sees() {
    // Router spec hashing: a route that lists one account four times (writable once, read-only
    // three times), marks the authority a writable account and lists a token account read-only
    // that the transaction itself marks writable.
    let racc = |b: u8, is_writable: bool| FfiRouterAccount { pubkey: key(b), is_writable };
    let listed = vec![racc(1, true), racc(1, false), racc(9, true), racc(1, false), racc(2, false), racc(1, false), racc(3, false)];
    let spec = audren_hash_router_spec(b"route".to_vec(), listed.clone(), vec![key(2)], key(9)).unwrap();
    assert_eq!(
        spec.accounts,
        vec![racc(1, true), racc(1, true), racc(9, false), racc(1, true), racc(2, true), racc(1, true), racc(3, false)]
    );
    let keys: Vec<u8> = [1u8, 1, 9, 1, 2, 1, 3].iter().flat_map(|b| [*b; 32]).collect();
    assert_eq!(spec.router_accs_hash, sha256_slices(&[&keys, &[1u8, 1, 0, 1, 1, 1, 0]]).to_vec());
    assert_eq!(spec.router_ix_hash, sha256_slices(&[b"route"]).to_vec());
    // Hashing the returned accounts again changes nothing; the flags as listed hash differently.
    let again = audren_hash_router_spec(b"route".to_vec(), spec.accounts.clone(), vec![key(2)], key(9)).unwrap();
    assert_eq!((again.router_accs_hash.clone(), again.accounts), (spec.router_accs_hash.clone(), spec.accounts.clone()));
    assert_ne!(spec.router_accs_hash, sha256_slices(&[&keys, &[1u8, 0, 1, 0, 0, 0, 0]]).to_vec());
    assert!(audren_hash_router_spec(vec![], listed, vec![], "not-an-address".into()).is_err());
    // The same route the Swift and Kotlin suites hash, with the same expected bytes.
    // The System Program is listed writable: Solana never lets a transaction write it, so it counts as read-only.
    let pid = pid();
    let (wsol, usdc, system, pid_s) = (
        "So11111111111111111111111111111111111111112",
        "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v",
        "11111111111111111111111111111111",
        pid.as_str(),
    );
    let named = |k: &str, is_writable: bool| FfiRouterAccount { pubkey: k.to_string(), is_writable };
    let shared = audren_hash_router_spec(
        b"route".to_vec(),
        vec![named(wsol, true), named(wsol, false), named(pid_s, true), named(wsol, false), named(usdc, false), named(system, true)],
        vec![usdc.to_string()],
        pid_s.to_string(),
    )
    .unwrap();
    assert_eq!(hex_enc(&shared.router_accs_hash), "c59e64c662b6ec84fc07de1bdb96bb174ac95089674d01a06573c7463be53d2d");
    assert_eq!(hex_enc(&shared.router_ix_hash), "8a84e406c08ac9594f47222406598f7598e15c55f8044b04813e28c9dee70976");
}

#[test]
fn own_swap_tickets_are_found_among_all_of_the_program() {
    let ticket_size = audren_protocol_constants().defi_ticket_size as usize;
    assert_eq!(ticket_size, audren_core::DEFI_TICKET_SIZE);
    let seed = vec![0x42u8; 32];
    let keys = audren_derive_defi_ephemeral(seed.clone(), None).unwrap();
    let ticket = |epoch: u32, nf1: &[u8]| {
        let mut d = vec![0u8; ticket_size];
        d[0..8].copy_from_slice(&audren_core::MAGIC_TKT);
        d[8..12].copy_from_slice(&epoch.to_le_bytes());
        d[32..40].copy_from_slice(&4_242u64.to_le_bytes());
        d[56..88].copy_from_slice(nf1);
        d[344..356].copy_from_slice(&keys.defi_nonce);
        d[audren_core::DEFI_TICKET_SALT_OFF..][..32].copy_from_slice(&keys.escrow_salt);
        d[audren_core::DEFI_TICKET_CANCEL_HASH_OFF..][..32].copy_from_slice(&keys.cancel_hash);
        d
    };
    let own_nf = vec![0xAAu8; 32];
    let parsed = audren_parse_defi_ticket(ticket(0, &own_nf)).unwrap();
    assert_eq!((parsed.epoch, parsed.expiry_slot, &parsed.nf1), (0, 4_242, &own_nf));
    // The seed and the ticket alone give the key that cancels it.
    let again = audren_derive_defi_ephemeral(seed, Some(parsed.defi_nonce)).unwrap();
    assert_eq!((&again.cancel_key, again.cancel_hash, again.escrow_salt), (&keys.cancel_key, parsed.cancel_hash, parsed.escrow_salt));
    for no_ticket in [vec![], vec![0u8; ticket_size]] {
        assert!(matches!(audren_parse_defi_ticket(no_ticket), Err(AudrenFfiError::MalformedAccount { .. })));
    }

    let all = vec![ticket(0, &[0xBB; 32]), ticket(1, &own_nf), vec![], vec![0u8; ticket_size], ticket(0, &own_nf)];
    let mine = audren_match_defi_tickets(pid(), 0, all.clone(), vec![own_nf.clone(), vec![0xCC; 32]]).unwrap();
    assert_eq!(mine.len(), 1);
    assert_eq!((mine[0].ticket.epoch, &mine[0].ticket.nf1), (0, &own_nf), "a ticket of another epoch never matches");
    assert_eq!(mine[0].ticket_pda, audren_pda_defi_ticket(pid(), 0, own_nf.clone()).unwrap().address);
    assert_eq!(mine[0].escrow_auth_pda, audren_pda_escrow_auth(pid(), 0, own_nf, keys.escrow_salt.clone()).unwrap().address);
    assert!(audren_match_defi_tickets(pid(), 0, all, vec![]).unwrap().is_empty());
}

#[test]
fn a_view_key_for_one_payment_names_its_token_program_and_cluster() {
    let v = vectors();
    let expected = &v["interop"]["payment_receipt"];
    let owner_pk = audren_wallet_from_seed(vec![1; 32]).unwrap().owner_pk;
    let asset = FfiAsset { mint_bytes: vec![1; 32], decimals: num(expected, "decimals") as u8, attempt: num(expected, "attempt") as u8 };
    let encode = |cluster: &str, program: String, asset: FfiAsset, inv_ref: &[u8], signature| {
        audren_encode_tx_view_key(
            cluster.into(), program, 0, 7, num(expected, "amount"), asset, owner_pk.clone(), hx(expected, "rho_hex"), Some(inv_ref.to_vec()), signature,
        )
    };
    let text = encode("mainnet-beta", pid(), asset.clone(), b"INV-2026-01", None).unwrap();
    assert_eq!(text, st(expected, "audtx1"));
    let decoded = audren_decode_tx_view_key(text.clone()).unwrap();
    assert!(format!("{decoded:?}").contains("<REDACTED>"));
    assert_eq!((decoded.cluster.as_str(), decoded.amount, decoded.global_pos, &decoded.asset), ("mainnet-beta", 1_500_000_000, 7, &asset));
    assert_eq!(audren_inv_ref_text(decoded.inv_ref.clone()), "INV-2026-01");
    assert_eq!(audren_inv_ref_text("INV\u{202e}7\n\0\0".as_bytes().to_vec()), "INV7");

    let page = |cm: &[u8]| {
        let mut leaves = vec![digest(&owner_pk); 8];
        leaves[7] = digest(cm);
        ledger_accounts(&leaves, &[], &[]).leaf_pages.remove(0)
    };
    let verify = |text: &str, page: Vec<u8>, vault: Vec<u8>, program: Option<String>, cluster: Option<&str>| {
        audren_verify_tx_view_key_leaf_page(text.into(), page, vault, program, cluster.map(Into::into))
    };
    let (paid, vault) = (page(&decoded.commitment), asset_vault(0, &asset));
    assert!(verify(&text, paid.clone(), vault.clone(), None, None).unwrap());
    assert!(verify(&text, paid.clone(), vault.clone(), None, Some("mainnet")).unwrap());
    assert!(!verify(&text, paid.clone(), vault.clone(), None, Some("devnet")).unwrap(), "a mainnet key never verifies on another cluster");
    assert!(verify(&text, paid.clone(), vault.clone(), None, Some("testnet")).is_err());
    assert!(!verify(&text, paid.clone(), vec![], None, None).unwrap(), "without its vault the token is unknown");
    let first_attempt = FfiAsset { attempt: 0, ..asset.clone() };
    assert!(!verify(&text, paid.clone(), asset_vault(0, &first_attempt), None, None).unwrap());
    assert!(!verify(&text, page(&hx(&v["poseidon2_kb"], "cm0_hex")), vault.clone(), None, None).unwrap());

    // Custom program, another cluster, a short reference, a transaction signature and native SOL.
    let custom = encode("devnet", key(9), sol(), b"INV-Q4-01", Some(vec![0x55; 64])).unwrap();
    let decoded = audren_decode_tx_view_key(custom.clone()).unwrap();
    assert_eq!((decoded.program_id, &decoded.asset, decoded.tx_signature), (key(9), &sol(), Some(vec![0x55; 64])));
    let (paid, vault) = (page(&decoded.commitment), asset_vault(0, &sol()));
    assert!(verify(&custom, paid.clone(), vault.clone(), Some(key(9)), Some("devnet")).unwrap());
    assert!(!verify(&custom, paid.clone(), vault.clone(), None, Some("devnet")).unwrap(), "another program must be asked for");
    assert!(!verify(&custom, paid, vault, Some(key(9)), None).unwrap(), "the default cluster is mainnet-beta");
    assert!(encode("devnet", pid(), FfiAsset { decimals: 6, ..sol() }, b"", None).is_err());
}

/// The `AssetVault` of a token.
fn asset_vault(epoch: u32, asset: &FfiAsset) -> Vec<u8> {
    let mut d = vec![0u8; audren_core::ASSET_VAULT_SIZE];
    d[0..8].copy_from_slice(&audren_core::MAGIC_VAULT);
    d[8..12].copy_from_slice(&epoch.to_le_bytes());
    d[12..20].copy_from_slice(&asset_id(asset));
    d[20] = u8::from(asset.mint_bytes != [0; 32]);
    d[21] = asset.decimals;
    d[audren_core::VAULT_ATTEMPT_OFF] = asset.attempt;
    d[32..64].copy_from_slice(&asset.mint_bytes);
    d
}

type Memo = (u32, u8, [u8; 3], [u8; 55]);

/// The accounts of a pool that holds exactly `leaves`, with these `(global_pos, flags, view_tag, payload)`
/// memos and `(global_pos, mail)` mails, at most eight.
fn ledger_accounts(leaves: &[Digest], memos: &[Memo], mails: &[(u32, &[u8])]) -> FfiLedgerAccounts {
    let forest = RedundantForestClient::from_leaf_commitments(leaves).unwrap();
    let mut pool = vec![0u8; audren_core::MASP_POOL_SIZE];
    pool[0..8].copy_from_slice(&audren_core::MAGIC_POOL);
    pool[14] = forest.state.sealed_count;
    pool[16..20].copy_from_slice(&forest.state.next_seq.to_le_bytes());
    pool[20..20 + audren_core::MERKLE_DEPTH_4ARY].copy_from_slice(&forest.state.digits);
    for (i, bp) in forest.state.active_base_pos.iter().enumerate() {
        pool[audren_core::MASP_ACT_BP_OFF + i * 4..][..4].copy_from_slice(&bp.to_le_bytes());
    }
    for (i, r) in forest.state.roots.iter().enumerate() {
        pool[audren_core::MASP_ROOTS_OFF + i * 32..][..32].copy_from_slice(&digest_to_bytes(r));
    }
    let mut leaf_page = vec![0u8; audren_core::LEAF_PAGE_SIZE];
    leaf_page[0..8].copy_from_slice(&audren_core::MAGIC_LEAF);
    leaf_page[16] = leaves.len() as u8;
    for (i, cm) in leaves.iter().enumerate() {
        leaf_page[audren_core::LEAF_PAGE_HDR + i * 32..][..32].copy_from_slice(&digest_to_bytes(cm));
    }
    let memo_page = (!memos.is_empty()).then(|| {
        let mut page = vec![0u8; audren_core::COMPACT_MEMO_PAGE_SIZE];
        page[0..8].copy_from_slice(&audren_core::MAGIC_CMP);
        page[16..18].copy_from_slice(&(memos.len() as u16).to_le_bytes());
        for (i, (global_pos, flags, view_tag, payload)) in memos.iter().enumerate() {
            let entry = &mut page[audren_core::COMPACT_MEMO_HDR + i * audren_core::COMPACT_MEMO_ENTRY..];
            entry[1..5].copy_from_slice(&global_pos.to_le_bytes());
            entry[5] = *flags;
            entry[6..9].copy_from_slice(view_tag);
            entry[9..9 + payload.len()].copy_from_slice(payload);
        }
        page
    });
    let ct_page = (!mails.is_empty()).then(|| {
        let mut page = vec![0u8; audren_core::CT_PAGE_SIZE];
        page[0..8].copy_from_slice(&audren_core::MAGIC_CTP);
        let used = audren_core::CT_PAGE_HDR + mails.len() * audren_core::CT_REC_TOTAL;
        page[16..18].copy_from_slice(&(used as u16).to_le_bytes());
        page[18] = mails.len() as u8;
        for (record, (global_pos, mail)) in page[audren_core::CT_PAGE_HDR..].chunks_exact_mut(audren_core::CT_REC_TOTAL).zip(mails) {
            record[0..2].copy_from_slice(&(mail.len() as u16).to_le_bytes());
            record[3] = audren_core::KEM_MODE_XWING;
            record[4..8].copy_from_slice(&global_pos.to_le_bytes());
            record[8..11].copy_from_slice(&mail[audren_core::XWING_CT_LEN..audren_core::XWING_CT_LEN + 3]);
            record[audren_core::CT_REC_HDR..].copy_from_slice(mail);
        }
        page
    });
    // `PoolConfig` counts the records and chains them, so nobody can leave one out.
    let head = |tag: &[u8], page: &Option<Vec<u8>>, header: usize, len: usize, count: usize| {
        let records = page.iter().flat_map(|page| page[header..].chunks_exact(len)).take(count);
        (0u32..).zip(records).fold([0u8; 32], |head, (i, record)| {
            audren_client::trees::compute_history_chain_step(tag, &audren_core::DEFAULT_PROGRAM_ID, 0, i, &head, record)
        })
    };
    let mut cfg = vec![0u8; audren_core::POOL_CONFIG_SIZE];
    let mut put = |at: usize, bytes: &[u8]| cfg[at..at + bytes.len()].copy_from_slice(bytes);
    put(0, &audren_core::MAGIC_CFG);
    put(160, &((memos.len() / audren_core::COMPACT_MEMO_CAP) as u32).to_le_bytes());
    let memo_head = head(audren_core::DOM_MEMO_CHAIN, &memo_page, audren_core::COMPACT_MEMO_HDR, audren_core::COMPACT_MEMO_ENTRY, memos.len());
    let mail_head = head(audren_core::DOM_MAIL_CHAIN, &ct_page, audren_core::CT_PAGE_HDR, audren_core::CT_REC_TOTAL, mails.len());
    put(audren_core::POOL_CFG_MEMO_HEAD_OFF, &memo_head);
    put(audren_core::POOL_CFG_CT_HEAD_OFF, &mail_head);
    put(audren_core::POOL_CFG_AUTH_MEMO_COUNT_OFF, &(memos.len() as u32).to_le_bytes());
    put(audren_core::POOL_CFG_AUTH_CT_COUNT_OFF, &(mails.len() as u32).to_le_bytes());
    put(audren_core::POOL_CFG_AUTH_VERSION_OFF, &[audren_core::POOL_CFG_AUTH_VERSION_V1]);
    put(audren_core::POOL_CFG_CLUSTER_ID_OFF, &audren_core::CLUSTER_ID_DEVNET);
    FfiLedgerAccounts {
        epoch: 0,
        pool_data: pool,
        cfg_data: cfg,
        leaf_pages: vec![leaf_page],
        memo_pages: vec![memo_page],
        ct_pages: vec![ct_page],
        nf_pages: vec![],
        imt_shards: vec![],
        floors: None,
    }
}

#[test]
fn a_recovery_that_ran_out_of_channel_trials_says_so() {
    let seed = [0x92u8; 32];
    let bob = audren_client::AudrenWallet::from_seed(seed);
    let asset = audren_prover::native_sol_asset_id();
    let (_, cm, mail, channel) = audren_prover::send_stealth_xwing_deterministic(
        &bob.owner_pk(), &bob.public_address().xwing_pk, 5, asset, [0; 11], [1; 64],
    )
    .unwrap();
    let (_, repeat_cm, view_tag, payload) =
        channel.seal_payment_deterministic(audren_prover::CH_DIR_INIT_TO_RESP, [1; 12], 7, asset, [0; 11]).unwrap();
    let ledger =
        ledger_accounts(&[cm, repeat_cm], &[(1, audren_core::MEMO_FLAG_CONTACT_CH, view_tag, payload)], &[(0, &mail)]);

    let scan = |max_channel_trials: Option<u64>| {
        audren_gma_recover_wallet(seed.to_vec(), ledger.clone(), 8, max_channel_trials).unwrap()
    };
    let amounts = |r: &FfiGmaScanResult| r.unspent_notes.iter().map(|n| n.amount).collect::<Vec<_>>();
    let stopped = scan(Some(0));
    assert_eq!((amounts(&stopped), stopped.channel_scan_complete), (vec![5], false));
    let finished = scan(Some(stopped.channel_trials_needed));
    assert_eq!((amounts(&finished), finished.channel_scan_complete), (vec![5, 7], true));
    let default = scan(None);
    assert_eq!((amounts(&default), default.channel_scan_complete), (vec![5, 7], true));
}

#[test]
fn a_payment_beyond_the_rotation_limit_is_reported_and_can_be_searched_for() {
    let seed = [0x93u8; 32];
    let bob = audren_client::AudrenWallet::from_seed(seed);
    let asset = audren_prover::native_sol_asset_id();
    let (_, cm, mail, mut channel) = audren_prover::send_stealth_xwing_deterministic(
        &bob.owner_pk(), &bob.public_address().xwing_pk, 5, asset, [0; 11], [1; 64],
    )
    .unwrap();
    let (mut leaves, mut memos) = (vec![cm], vec![]);
    for (rotation, amount) in [(900, 7), (1_500, 8)] {
        while channel.rot_epoch < rotation {
            channel.rotate();
        }
        let (_, cm, view_tag, payload) =
            channel.seal_payment_deterministic(audren_prover::CH_DIR_INIT_TO_RESP, [1; 12], amount, asset, [0; 11]).unwrap();
        memos.push((leaves.len() as u32, audren_core::MEMO_FLAG_CONTACT_CH, view_tag, payload));
        leaves.push(cm);
    }
    let ledger = ledger_accounts(&leaves, &memos, &[(0, &mail)]);
    let scan = |max_channel_rotations| {
        let r = audren_gma_recover_wallet(seed.to_vec(), ledger.clone(), max_channel_rotations, None).unwrap();
        assert!(r.channel_scan_complete);
        (r.unspent_notes.iter().map(|n| n.amount).collect::<Vec<_>>(), r.channels_at_rotation_limit)
    };
    assert_eq!(scan(100), (vec![5], 0), "a gap of 899 rotations");
    assert_eq!(scan(1_024), (vec![5, 7], 1), "no rotation after 1,024 was searched");
    assert_eq!(scan(2_000), (vec![5, 7, 8], 1), "up to rotation 2,000, which is less than 2,000 after the last payment");
}

#[test]
fn the_seed_and_the_change_notes_find_what_was_paid_to_somebody() {
    let v = vectors();
    let (alice, bob) = (seed_of(&v, "alice"), audren_wallet_from_seed(seed_of(&v, "bob")).unwrap());
    let fvk = audren_wallet_from_seed(alice.clone()).unwrap().fvk;
    let sol_id = asset_id(&sol());
    let send = |amount, reference: &[u8]| {
        audren_send_first_contact(alice.clone(), pid(), "mainnet-beta".into(), 0, keys_of(&bob), amount, sol_id.clone(), Some(reference.to_vec())).unwrap()
    };
    // The first payment has change, whose memo keeps the salt. The later one spends a whole note, so its salt is in the backup only.
    let first = send(5_000, b"INV-1\0\0\0\0\0\0");
    let change = audren_self_backup_seal(fvk, 1, sol_id.clone(), Some(first.salt_11.clone()), None).unwrap();
    let whole = send(9_000, b"INV-3\0\0\0\0\0\0");
    // A second payment on the first channel, as the sender's wallet makes it.
    let recipient = audren_client::AudrenWallet::from_seed(arr32(&seed_of(&v, "bob"))).public_address();
    let scope = audren_client::KeyScope { program_id: &audren_core::DEFAULT_PROGRAM_ID, cluster: "mainnet-beta", epoch: 0 };
    let coins =
        audren_client::derive_first_contact_coins(&scope, &arr32(&alice), &recipient, first.salt_11.as_slice().try_into().unwrap()).unwrap();
    let asset = audren_prover::native_sol_asset_id();
    let (_, _, _, channel) =
        audren_prover::send_stealth_xwing_deterministic(&recipient.owner_pk, &recipient.xwing_pk, 5_000, asset, *b"INV-1\0\0\0\0\0\0", *coins).unwrap();
    let (_, repeat_cm, view_tag, payload) =
        channel.seal_payment_deterministic(audren_prover::CH_DIR_INIT_TO_RESP, [1; 12], 7_000, asset, *b"INV-2\0\0\0\0\0\0").unwrap();

    let ledger = ledger_accounts(
        &[digest(&first.commitment), digest(&change.commitment), repeat_cm, digest(&whole.commitment)],
        &[
            (1, audren_core::MEMO_FLAG_SPEND_CHG_SB, change.view_tag.try_into().unwrap(), change.memo_55.try_into().unwrap()),
            (2, audren_core::MEMO_FLAG_CONTACT_CH, view_tag, payload),
        ],
        &[(0, &first.mail_1166), (3, &whole.mail_1166)],
    );
    let find = |cluster: &str, to: &FfiReceivingKeys, backup_salts: Vec<Vec<u8>>, trials: Option<u64>| {
        audren_recover_outgoing_payments(alice.clone(), pid(), cluster.into(), to.clone(), ledger.clone(), 4, backup_salts, trials)
    };
    let shown = |p: &FfiOutgoingPayment| (p.global_pos, p.note.amount, audren_inv_ref_text(p.note.inv_ref.clone()));
    let paid = |r: &FfiOutgoingPayments| -> Vec<Vec<_>> {
        r.channels.iter().map(|c| std::iter::once(&c.first_payment).chain(&c.repeat_payments).map(shown).collect()).collect()
    };
    let on_first = vec![(0, 5_000, "INV-1".to_string()), (2, 7_000, "INV-2".to_string())];
    let from_seed = find("mainnet-beta", &keys_of(&bob), vec![], None).unwrap();
    assert_eq!((paid(&from_seed), from_seed.complete), (vec![on_first.clone()], true));
    assert_eq!(from_seed.channels[0].salt_11, first.salt_11);
    for printed in [format!("{from_seed:?}"), from_seed.channels[0].to_string()] {
        assert!(!printed.contains(&format!("{:?}", first.salt_11)) && !printed.contains(&format!("{:?}", first.rho)));
    }
    let with_backup = find("mainnet", &keys_of(&bob), vec![whole.salt_11.clone()], None).unwrap();
    assert_eq!((paid(&with_backup), with_backup.complete), (vec![vec![(3, 9_000, "INV-3".to_string())], on_first], true), "newest first");

    let stopped = find("mainnet-beta", &keys_of(&bob), vec![], Some(0)).unwrap();
    assert_eq!((paid(&stopped)[0].len(), stopped.complete), (1, false), "the budget ran out before the second payment");
    let stranger = keys_of(&audren_wallet_from_seed(vec![0x66; 32]).unwrap());
    for (cluster, to) in [("devnet", &keys_of(&bob)), ("mainnet-beta", &stranger)] {
        let none = find(cluster, to, vec![whole.salt_11.clone()], None).unwrap();
        assert!(none.channels.is_empty() && none.complete);
    }
    assert!(find("mainnet-beta", &keys_of(&bob), vec![vec![1; 10]], None).is_err());
    assert!(find("", &keys_of(&bob), vec![], None).is_err());
}

#[test]
fn a_scan_for_claim_links_ends_at_the_gap_and_nowhere_else() {
    let seed = vec![0x78u8; 32];
    let link = audren_create_sender_bearer_link(seed.clone(), pid(), "localnet".into(), 0, 16_390, sol()).unwrap();
    let funding = audren_seal_bearer_funding_memo(link.bearer_seed.clone(), 500, asset_id(&sol()), None, None).unwrap();
    let memo = (0, 0, funding.view_tag.clone().try_into().unwrap(), funding.memo_55.clone().try_into().unwrap());
    let ledger = ledger_accounts(&[digest(&funding.commitment)], &[memo], &[]);
    let scan = |start, gap| {
        let r = audren_scan_sender_bearer_links(seed.clone(), pid(), "localnet".into(), ledger.clone(), start, gap)?;
        Ok::<_, AudrenFfiError>((r.links.iter().map(|l| l.link_index).collect::<Vec<_>>(), r.next_unused_index))
    };
    assert_eq!(scan(0, 16_391).unwrap(), (vec![16_390], 16_391), "16,390 unused indexes are no reason to stop");
    assert_eq!(scan(0, 16_390).unwrap(), (vec![], 0));
    assert_eq!(scan(16_380, 11).unwrap(), (vec![16_390], 16_391));
    assert!(matches!(scan(0, 0), Err(AudrenFfiError::InvalidInput { .. })));
}

#[test]
fn a_claim_link_funded_with_its_memo_is_found_and_its_index_is_used_up() {
    let seed = vec![0x77u8; 32];
    let asset = asset_id(&sol());
    let link = audren_create_sender_bearer_link(seed.clone(), pid(), "localnet".into(), 0, 0, sol()).unwrap();
    let scan = |rho: Vec<u8>, memos: &[Memo]| {
        let cm = audren_hash_note(link.owner_pk.clone(), rho, 500, asset.clone()).unwrap();
        let ledger = ledger_accounts(&[digest(&cm)], memos, &[]);
        audren_scan_sender_bearer_links(seed.clone(), pid(), "localnet".into(), ledger, 0, 20).unwrap()
    };

    // Funded with the raw `rho`: the sender cannot see the link and would hand it out a second time.
    let lost = scan(link.rho.clone(), &[]);
    assert_eq!((lost.links.len(), lost.next_unused_index), (0, 0));

    let seal = |amount, nonce: Option<Vec<u8>>| {
        audren_seal_bearer_funding_memo(link.bearer_seed.clone(), amount, asset.clone(), None, nonce)
    };
    let funding = seal(500, None).unwrap();
    let memo = (0, 0, funding.view_tag.clone().try_into().unwrap(), funding.memo_55.clone().try_into().unwrap());
    let found = scan(funding.rho.clone(), &[memo]);
    assert_eq!((found.links.len(), found.next_unused_index), (1, 1));
    assert_eq!((found.links[0].status.as_str(), &found.links[0].link), ("claimable", &link.link));

    // The link string alone is enough to top the link up: it decodes to the same seed.
    let opened = audren_decode_bearer_link(link.link.clone()).unwrap();
    assert_eq!((&opened.bearer_seed, &opened.owner_pk), (&link.bearer_seed, &link.owner_pk));
    // Byte-for-byte the SelfBackup memo of the link's own wallet, as in the TypeScript SDK.
    let wallet = audren_wallet_from_seed(sha256_slices(&[b"AUDR-BEARER-ID|", &link.bearer_seed]).to_vec()).unwrap();
    let expected = audren_self_backup_seal(wallet.fvk, 500, asset.clone(), None, Some(vec![1; 12])).unwrap();
    let sealed = seal(500, Some(vec![1; 12])).unwrap();
    assert_eq!((sealed.rho, sealed.memo_55), (expected.rho, expected.memo_55));
    assert!(seal(0, None).is_err());
}

#[test]
fn a_receipt_for_nothing_is_never_paid() {
    let bob = audren_client::AudrenWallet::from_seed([0x92; 32]);
    let rho = audren_prover::digest_from_seed(audren_prover::HostSha256, b"test|", &[1; 32]);
    let paid = |amount: u64| {
        let r = audren_client::disclosure::PaymentReceipt::build(0, 0, &bob.owner_pk(), &rho, amount, audren_prover::AssetRef::NATIVE_SOL);
        let page = ledger_accounts(&[digest(&r.commitment)], &[], &[]).leaf_pages.remove(0);
        let input = FfiPaymentReceiptInput {
            epoch: 0,
            global_pos: 0,
            owner_pk: r.owner_pk.to_vec(),
            rho: r.rho.to_vec(),
            amount,
            asset: sol(),
            inv_ref_11: vec![],
            commitment: r.commitment.to_vec(),
        };
        audren_verify_payment_receipt(input, page, asset_vault(0, &sol())).unwrap()
    };
    assert!(paid(1));
    assert!(!paid(0));
}
