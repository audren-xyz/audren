//! Cross-SDK LiteSVM Integration Proof: drives the REAL compiled sBPFv3 `target/deploy/audren.so`
//! purely through `audren_ffi::*` UniFFI exports (the exact same ABI called by Swift & Kotlin!).

use std::path::PathBuf;

use agave_feature_set::FeatureSet;
use audren_core::{
    DEP_FLAG_NATIVE_SOL, FLAG_KEEP_BUFFER_OPEN, POOL_OFF_KEM_SEQ, POOL_OFF_LEDGER_SEQ,
    SPL_TOKEN_PROGRAM_ID, SYSTEM_PROGRAM_ID, WSOL_MINT,
};
use audren_ffi::*;
use litesvm::LiteSVM;
use solana_account::Account;
use solana_address::Address;
use solana_instruction::{AccountMeta, Instruction};
use solana_keypair::Keypair;
use solana_message::{
    v1::{self, TransactionConfig},
    VersionedMessage,
};
use solana_program_pack::Pack;
use solana_rent::Rent;
use solana_signer::Signer;
use solana_transaction::versioned::VersionedTransaction;

fn sys_id() -> Address { Address::new_from_array(SYSTEM_PROGRAM_ID) }
fn spl_id() -> Address { Address::new_from_array(SPL_TOKEN_PROGRAM_ID) }
fn wsol_id() -> Address { Address::new_from_array(WSOL_MINT) }
fn addr_from_bytes(b: &[u8]) -> Address { Address::new_from_array(b.try_into().unwrap()) }

fn send(svm: &mut LiteSVM, payer: &Keypair, extra: &[&Keypair], ixs: &[Instruction], cu: u32) {
    let cfg = TransactionConfig {
        compute_unit_limit: Some(cu),
        priority_fee: None,
        loaded_accounts_data_size_limit: Some(4 * 1024 * 1024),
        heap_size: None,
    };
    let msg = v1::Message::try_compile_with_config(&payer.pubkey(), ixs, svm.latest_blockhash(), cfg).unwrap();
    let mut s: Vec<&Keypair> = vec![payer];
    s.extend_from_slice(extra);
    let tx = VersionedTransaction::try_new(VersionedMessage::V1(msg), &s).unwrap();
    svm.send_transaction(tx).expect("cross-SDK FFI tx must succeed");
}

fn make_tok(svm: &mut LiteSVM, acc: Address, mint: Address, owner: Address, amt: u64) {
    let rent = svm.minimum_balance_for_rent_exemption(165);
    let mut t = spl_token_2022_interface::state::Account {
        mint,
        owner,
        amount: amt,
        state: spl_token_2022_interface::state::AccountState::Initialized,
        is_native: if mint == wsol_id() { Some(rent).into() } else { None.into() },
        ..Default::default()
    };
    if mint == wsol_id() { t.amount = amt; }
    let mut d = vec![0u8; 165];
    spl_token_2022_interface::state::Account::pack(t, &mut d).unwrap();
    let lam = if mint == wsol_id() { rent + amt } else { rent };
    svm.set_account(acc, Account { lamports: lam, data: d, owner: spl_id(), executable: false, rent_epoch: 0 }).unwrap();
}

#[test]
fn cross_sdk_ffi_executes_vault_gma_and_lms_card_on_real_sbf_program() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).parent().unwrap().parent().unwrap().to_path_buf();
    let mut fs = FeatureSet::all_enabled();
    fs.deactivate(&agave_feature_set::blake3_syscall_enabled::id());
    let mut svm = LiteSVM::new().with_feature_set(fs).with_sigverify(true);
    svm.set_sysvar(&Rent { lamports_per_byte: 2575, ..Default::default() });

    let pid = Keypair::new().pubkey();
    let pid_s = pid.to_string();
    svm.add_program(pid, &std::fs::read(root.join("target/deploy/audren.so")).unwrap()).unwrap();

    let payer = Keypair::new();
    svm.airdrop(&payer.pubkey(), 100_000_000_000).unwrap();

    // 1. InitPool + canonical WSOL Vault ATA via FFI PDA helpers
    let pool = addr_from_bytes(&derive_pool_pda(pid_s.clone()).unwrap().bytes);
    let vault_auth = addr_from_bytes(&derive_vault_auth_pda(pid_s.clone()).unwrap().bytes);
    let lp0 = addr_from_bytes(&derive_ledger_page_pda(pid_s.clone(), 0).unwrap().bytes);
    let kp0 = addr_from_bytes(&derive_kem_page_pda(pid_s.clone(), 0).unwrap().bytes);
    let ata_prog = Address::new_from_array(audren_core::ASSOCIATED_TOKEN_PROGRAM_ID);
    let (vault_wsol, _) = Address::find_program_address(&[vault_auth.as_ref(), spl_id().as_ref(), wsol_id().as_ref()], &ata_prog);
    make_tok(&mut svm, vault_wsol, wsol_id(), vault_auth, 0);
    let mint_usdc = Keypair::new().pubkey();
    for (m_addr, dec) in [(wsol_id(), 9u8), (mint_usdc, 6u8)] {
        let m = spl_token_2022_interface::state::Mint { decimals: dec, supply: 1_000_000_000, is_initialized: true, ..Default::default() };
        let mut md = vec![0u8; 82];
        spl_token_2022_interface::state::Mint::pack(m, &mut md).unwrap();
        svm.set_account(m_addr, Account { lamports: 1_461_600, data: md, owner: spl_id(), executable: false, rent_epoch: 0 }).unwrap();
    }

    send(&mut svm, &payer, &[], &[Instruction {
        program_id: pid,
        accounts: vec![AccountMeta::new(payer.pubkey(), true), AccountMeta::new(pool, false), AccountMeta::new_readonly(sys_id(), false)],
        data: vec![0x01],
    }], 100_000);
    // Pre-open KemPage #0 (canonical pool initialization matching live Mainnet & Devnet pools)
    send(&mut svm, &payer, &[], &[Instruction {
        program_id: pid,
        accounts: vec![
            AccountMeta::new(payer.pubkey(), true),
            AccountMeta::new_readonly(pool, false),
            AccountMeta::new(kp0, false),
            AccountMeta::new(kp0, false),
            AccountMeta::new_readonly(sys_id(), false),
        ],
        data: vec![0x03, 1, 0, 0, 0, 0],
    }], 100_000);

    // 2. Derive Alice & Bob wallets via FFI + Deposit 2 SOL via `build_deposit_ix_data`
    let alice = derive_wallet_from_seed(vec![0x11; 32]).unwrap();
    let bob = derive_wallet_from_seed(vec![0x22; 32]).unwrap();
    let wsol_asset = derive_asset_id(wsol_id().to_string()).unwrap();

    let dep = encode_deposit_memo_ffi(alice.self_ss.clone(), 7u64.to_le_bytes().to_vec(), alice.spend_pk.clone(), wsol_asset.clone(), 2_000_000_000, false).unwrap();
    let dep_ix = build_deposit_ix_data(DEP_FLAG_NATIVE_SOL, dep.stealth, dep.blind4, 2_000_000_000, dep.memo21, None, None).unwrap();
    send(&mut svm, &payer, &[], &[Instruction {
        program_id: pid,
        accounts: vec![
            AccountMeta::new(payer.pubkey(), true), AccountMeta::new(pool, false), AccountMeta::new_readonly(sys_id(), false),
            AccountMeta::new_readonly(wsol_id(), false), AccountMeta::new(vault_wsol, false), AccountMeta::new_readonly(spl_id(), false),
            AccountMeta::new(lp0, false), AccountMeta::new_readonly(sys_id(), false),
        ],
        data: dep_ix,
    }], 250_000);

    // 3. Zero-indexer `gMA` cold scan via FFI + `prove_joinsplit` + `0x08` + `0x09`
    let pool_d = svm.get_account(&pool).unwrap().data;
    let l_seq = u32::from_le_bytes(pool_d[POOL_OFF_LEDGER_SEQ..POOL_OFF_LEDGER_SEQ + 4].try_into().unwrap());
    let k_seq = u32::from_le_bytes(pool_d[POOL_OFF_KEM_SEQ..POOL_OFF_KEM_SEQ + 4].try_into().unwrap());
    let _ = (l_seq, k_seq);
    let lp0_d = svm.get_account(&lp0).unwrap().data;
    let kp0_d = svm.get_account(&kp0).unwrap().data;

    let alice_vk = FfiViewKey {
        spend_pk: alice.spend_pk.clone(),
        nk: alice.nk.clone(),
        self_ss: alice.self_ss.clone(),
        xwing_seed: alice.xwing_seed.clone(),
        xwing_pk: alice.xwing_pk.clone(),
    };
    // C2 regression: omitting KemPage #0 MUST fail closed on non-empty pool!
    assert!(scan_gma_ledger_verified(pool_d.clone(), vec![lp0_d.clone()], vec![], alice_vk.clone(), vec![wsol_asset.clone()]).is_err());
    let scan = scan_gma_ledger_verified(pool_d.clone(), vec![lp0_d.clone()], vec![kp0_d], alice_vk, vec![wsol_asset.clone()]).unwrap();
    assert_eq!(scan.unspent_notes.len(), 1);
    let n0 = &scan.unspent_notes[0];
    assert_eq!(n0.amount, 2_000_000_000);

    let encap = xwing_encapsulate(bob.xwing_pk.clone()).unwrap();
    let e0 = encode_tx_memo_ffi(alice.self_ss.clone(), n0.nullifier.clone(), 0, alice.spend_pk.clone(), wsol_asset.clone(), 1_200_000_000, false).unwrap();
    let e1 = encode_tx_memo_ffi(encap.channel_ss.clone(), n0.nullifier.clone(), 1, bob.spend_pk.clone(), wsol_asset.clone(), 800_000_000, true).unwrap();
    let mut memos = Vec::new();
    memos.extend_from_slice(&e0.memo13);
    memos.extend_from_slice(&e1.memo13);
    let ctx_h = compute_tx_ctx_hash(2, 1, memos.clone(), None, encap.ciphertext.clone()).unwrap();
    let path = compute_cm_merkle_path(pool_d.clone(), vec![lp0_d.clone()], n0.leaf_idx).unwrap();
    let z0 = zero_commitment_digest(0).unwrap();

    let js = prove_joinsplit(
        2,
        alice.spend_sk.clone(),
        wsol_asset.clone(),
        scan.cm_root.clone(),
        vec![
            FfiInputWitness { eph: n0.eph.clone(), amount: n0.amount, blind4: n0.blind4.clone(), leaf_idx: n0.leaf_idx, merkle_siblings: path, is_dummy: false },
            FfiInputWitness { eph: z0.clone(), amount: 0, blind4: vec![1, 0, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0], leaf_idx: 0, merkle_siblings: vec![], is_dummy: true },
        ],
        vec![
            FfiOutputWitness { recipient_pk: e0.stealth, amount: 1_200_000_000, blind: e0.raw_blind },
            FfiOutputWitness { recipient_pk: e1.stealth, amount: 800_000_000, blind: e1.raw_blind },
            FfiOutputWitness { recipient_pk: z0.clone(), amount: 0, blind: z0 },
        ],
        0,
        0,
        ctx_h,
        None,
    )
    .unwrap();
    assert!(verify_joinsplit(2, js.proof_bytes.clone(), js.pub_inputs_bytes.clone()).unwrap());

    // Upload proof + 1 X-Wing CT into pooled buffer -> 0x08 -> 0x09
    let buf = Keypair::new();
    let buf_space = 48 + 36_000;
    let buf_rent = svm.minimum_balance_for_rent_exemption(buf_space);
    let create_ix = Instruction {
        program_id: sys_id(),
        accounts: vec![AccountMeta::new(payer.pubkey(), true), AccountMeta::new(buf.pubkey(), true)],
        data: bincode_sys_create(buf_rent, buf_space as u64, pid),
    };
    send(&mut svm, &payer, &[&buf], &[create_ix], 50_000);
    let mut payload = js.proof_bytes.clone();
    payload.extend_from_slice(&encap.ciphertext);
    let sid = 1u32.to_le_bytes();
    let mut init_b = vec![0x04];
    init_b.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    init_b.extend_from_slice(&sid);
    init_b.push(0u8); // chunk_idx = 0
    let first_end = payload.len().min(3400);
    init_b.extend_from_slice(&payload[..first_end]);
    send(&mut svm, &payer, &[], &[Instruction { program_id: pid, accounts: vec![AccountMeta::new(payer.pubkey(), true), AccountMeta::new(buf.pubkey(), false)], data: init_b }], 50_000);
    let mut off = first_end;
    let mut ci = 1u8;
    while off + 3400 < payload.len() {
        let mut wc = vec![0x05];
        wc.extend_from_slice(&sid);
        wc.push(ci);
        wc.extend_from_slice(&(off as u32).to_le_bytes());
        wc.extend_from_slice(&payload[off..off + 3400]);
        send(&mut svm, &payer, &[], &[Instruction { program_id: pid, accounts: vec![AccountMeta::new(payer.pubkey(), true), AccountMeta::new(buf.pubkey(), false)], data: wc }], 50_000);
        off += 3400;
        ci += 1;
    }
    let tk_res = derive_ticket_pda(pid_s.clone(), payer.pubkey().to_string(), 1).unwrap();
    let tk = addr_from_bytes(&tk_res.bytes);
    let mut d08 = vec![0x08, 2 | FLAG_KEEP_BUFFER_OPEN | audren_core::VERIFY_FLAG_HAS_AUX];
    d08.extend_from_slice(&1u64.to_le_bytes());
    d08.push(tk_res.bump);
    d08.extend_from_slice(&[0u8; 32]);
    d08.extend_from_slice(&js.pub_inputs_bytes);
    d08.extend_from_slice(&(encap.ciphertext.len() as u16).to_le_bytes());
    d08.extend_from_slice(&(off as u32).to_le_bytes());
    d08.extend_from_slice(&payload[off..]);
    send(&mut svm, &payer, &[], &[Instruction { program_id: pid, accounts: vec![AccountMeta::new(payer.pubkey(), true), AccountMeta::new(buf.pubkey(), false), AccountMeta::new(tk, false), AccountMeta::new_readonly(sys_id(), false)], data: d08 }], 1_400_000);

    let imt_w = compute_imt_pair_witnesses(pool_d, vec![lp0_d], js.nf0, js.nf1).unwrap();
    let kp0 = addr_from_bytes(&derive_kem_page_pda(pid_s.clone(), 0).unwrap().bytes);
    let mut d09 = vec![0x09, 2, 1, FLAG_KEEP_BUFFER_OPEN];
    d09.extend_from_slice(&memos);
    d09.extend_from_slice(&imt_w.witness0);
    d09.extend_from_slice(&imt_w.witness1);
    send(&mut svm, &payer, &[], &[Instruction {
        program_id: pid,
        accounts: vec![
            AccountMeta::new(payer.pubkey(), true), AccountMeta::new(pool, false), AccountMeta::new(tk, false),
            AccountMeta::new(payer.pubkey(), false), AccountMeta::new(lp0, false), AccountMeta::new_readonly(sys_id(), false),
            AccountMeta::new(buf.pubkey(), false), AccountMeta::new(kp0, false),
        ],
        data: d09,
    }], 350_000);

    // 4. Bob cold-scans via FFI and recovers 0.8 SOL!
    let bob_vk = FfiViewKey {
        spend_pk: bob.spend_pk,
        nk: bob.nk,
        self_ss: bob.self_ss,
        xwing_seed: bob.xwing_seed,
        xwing_pk: bob.xwing_pk,
    };
    let bob_scan = scan_gma_ledger_verified(
        svm.get_account(&pool).unwrap().data,
        vec![svm.get_account(&lp0).unwrap().data],
        vec![svm.get_account(&kp0).unwrap().data],
        bob_vk,
        vec![wsol_asset],
    )
    .unwrap();
    assert_eq!(bob_scan.discovered_channels, 1);
    assert_eq!(bob_scan.unspent_notes.len(), 1);
    assert_eq!(bob_scan.unspent_notes[0].amount, 800_000_000);

    // 5. Everyday 1-TX LMS_H10 Card payment purely via FFI!
    let card = derive_spending_card_ffi(vec![0x11; 32], 0).unwrap();
    let card_res = derive_card_pda(pid_s, card.lms_root.clone(), card.lms_i.clone(), card.rec_hash.clone()).unwrap();
    let card_addr = addr_from_bytes(&card_res.bytes);
    send(&mut svm, &payer, &[], &[Instruction {
        program_id: pid,
        accounts: vec![AccountMeta::new(payer.pubkey(), true), AccountMeta::new(card_addr, false), AccountMeta::new_readonly(sys_id(), false)],
        data: build_init_card_ix_data(card.lms_root, card.lms_i.clone(), card.rec_hash).unwrap(),
    }], 60_000);
    let c_ata = Keypair::new().pubkey();
    let m_ata = Keypair::new().pubkey();
    make_tok(&mut svm, c_ata, mint_usdc, card_addr, 10_000_000);
    make_tok(&mut svm, m_ata, mint_usdc, payer.pubkey(), 0);
    let sig = lms_card_sign_pay(card.card_seed, card.lms_i, 0, card_res.address, c_ata.to_string(), m_ata.to_string(), 5_000_000, None).unwrap();
    send(&mut svm, &payer, &[], &[Instruction {
        program_id: pid,
        accounts: vec![AccountMeta::new(payer.pubkey(), true), AccountMeta::new(card_addr, false), AccountMeta::new(c_ata, false), AccountMeta::new(m_ata, false), AccountMeta::new_readonly(spl_id(), false)],
        data: build_card_pay_ix_data(0, 5_000_000, sig).unwrap(),
    }], 150_000);
    let paid = u64::from_le_bytes(svm.get_account(&m_ata).unwrap().data[64..72].try_into().unwrap());
    assert_eq!(paid, 5_000_000);
}

fn bincode_sys_create(lamports: u64, space: u64, owner: Address) -> Vec<u8> {
    let mut d = Vec::with_capacity(52);
    d.extend_from_slice(&0u32.to_le_bytes());
    d.extend_from_slice(&lamports.to_le_bytes());
    d.extend_from_slice(&space.to_le_bytes());
    d.extend_from_slice(owner.as_ref());
    d
}
