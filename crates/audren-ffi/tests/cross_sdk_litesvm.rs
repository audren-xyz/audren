//! Cross-SDK Live LiteSVM 0.18.3 Settlement Test:
//! Proves that wallets, SelfBackups, SmallWood+GKR proofs, WOTS+ Spending Card signatures,
//! and Zero-Indexer gMA Recovery executed strictly via `audren-ffi` (identical to Swift & Kotlin)
//! settle cleanly on the real `target/deploy/audren.so` sBPFv3 binary!

use std::path::PathBuf;

use audren_client::ix::{
    ix_card_pay, ix_card_reclaim, ix_deposit_masp, ix_init_compact_memo_page, ix_init_leaf_page,
    ix_init_masp_epoch, ix_init_spending_card, ix_register_asset_vault, ix_spend_masp,
    ix_write_proof_chunk, plan_proof_chunks, SpendMaspParams,
};
use audren_client::pda;
use audren_core::{
    ASSET_NATIVE_SOL, BPF_LOADER_UPGRADEABLE_ID, CARD_PROOF_LEN, CARD_RECLAIM_SIG_LEN,
    DEFAULT_PROGRAM_ID, SPEND_FLAG_AUTO_CLOSE_PROOF, SPEND_FLAG_HAS_CHG, SPEND_FLAG_HAS_SB55,
    SPEND_FLAG_PROOF_IN_ACC, SUITE_1IN_UNION,
};
use audren_ffi::*;
use audren_prover::{digest_from_bytes, ImtClient};
use litesvm::LiteSVM;
use solana_account::Account;
use solana_address::Address;
use solana_instruction::Instruction;
use solana_keypair::Keypair;
use solana_message::Message;
use solana_signer::Signer;
use solana_transaction::Transaction;

const COMPUTE_BUDGET_ID: Address = Address::from_str_const("ComputeBudget111111111111111111111111111111");

fn send_ixs(svm: &mut LiteSVM, payer: &Keypair, ixs: Vec<Instruction>) -> u64 {
    let mut heap = [0u8; 5];
    heap[0] = 1;
    heap[1..5].copy_from_slice(&(256u32 * 1024).to_le_bytes());
    let mut cu = [0u8; 5];
    cu[0] = 2;
    cu[1..5].copy_from_slice(&1_400_000u32.to_le_bytes());
    let mut all = vec![
        Instruction::new_with_bytes(COMPUTE_BUDGET_ID, &heap, vec![]),
        Instruction::new_with_bytes(COMPUTE_BUDGET_ID, &cu, vec![]),
    ];
    all.extend(ixs);
    let msg = Message::new(&all, Some(&payer.pubkey()));
    let tx = Transaction::new(&[payer], msg, svm.latest_blockhash());
    svm.send_transaction(tx).expect("tx succeeded").compute_units_consumed
}

#[test]
fn ffi_artifacts_settle_live_on_sbpfv3_program() {
    let mut svm = LiteSVM::new();
    svm.warp_to_slot(100);
    let pid = Address::new_from_array(DEFAULT_PROGRAM_ID);
    let pid_str = pid.to_string();
    let elf = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .join("target/deploy/audren.so");
    svm.add_program_from_file(pid, elf).expect("load audren.so");

    let auth = Keypair::new();
    let guardian = Keypair::new();
    svm.airdrop(&auth.pubkey(), 50_000_000_000).unwrap();
    let (pd_pda, _) = pda::program_data_pda(&pid);
    let mut pd = vec![0u8; 45];
    pd[0..4].copy_from_slice(&3u32.to_le_bytes());
    pd[12] = 1;
    pd[13..45].copy_from_slice(auth.pubkey().as_ref());
    svm.set_account(
        pd_pda,
        Account {
            lamports: 10_000_000,
            data: pd,
            owner: Address::new_from_array(BPF_LOADER_UPGRADEABLE_ID),
            executable: false,
            rent_epoch: 0,
        },
    )
    .unwrap();

    send_ixs(
        &mut svm,
        &auth,
        vec![
            ix_init_masp_epoch(&pid, &auth.pubkey(), 0, 100, 10, &guardian.pubkey()),
            ix_init_leaf_page(&pid, &auth.pubkey(), 0, 0),
            ix_init_compact_memo_page(&pid, &auth.pubkey(), 0, 0),
            ix_register_asset_vault(&pid, &auth.pubkey(), 0, ASSET_NATIVE_SOL, None, None, false, true, 1, 0, 0, 0, 0, None),
        ],
    );

    // 1. Derive Alice wallet & SelfBackup strictly via `audren_ffi`!
    let alice_seed = vec![0x42u8; 32];
    let alice = audren_wallet_from_seed(alice_seed.clone()).unwrap();
    let sol_asset_bytes = audren_derive_asset_id(vec![0u8; 32]).unwrap();
    let sol_asset = audren_prover::derive_asset_id(&[0u8; 32]);
    let sb0 = audren_self_backup_seal(
        alice.fvk_bech32.clone(), 2_000_000_000, sol_asset_bytes.clone(), vec![0u8; 11], vec![1u8; 12],
    )
    .unwrap();
    send_ixs(
        &mut svm,
        &auth,
        vec![ix_deposit_masp(
            &pid, &auth.pubkey(), 0, ASSET_NATIVE_SOL, None, None, None, 2_000_000_000,
            &digest_from_bytes(&<[u8; 32]>::try_from(alice.owner_pk.as_slice()).unwrap()).unwrap(),
            &digest_from_bytes(&<[u8; 32]>::try_from(sb0.rho.as_slice()).unwrap()).unwrap(),
            0, Some((sb0.view_tag.try_into().unwrap(), sb0.memo_55.try_into().unwrap(), 0)), None, None,
        )],
    );

    // 2. Recover via `audren_gma_recover_wallet` (exact Swift/Kotlin path!)
    let scan = audren_gma_recover_wallet(
        alice_seed.clone(),
        svm.get_account(&pda::masp_pool_pda(&pid, 0).0).unwrap().data,
        svm.get_account(&pda::pool_config_pda(&pid, 0).0).unwrap().data,
        vec![svm.get_account(&pda::leaf_page_pda(&pid, 0, 0).0).unwrap().data],
        vec![Some(svm.get_account(&pda::memo_page_pda(&pid, 0, 0).0).unwrap().data)],
        vec![None],
        vec![],
        8,
    )
    .unwrap();
    assert_eq!(scan.unspent_notes.len(), 1);
    assert_eq!(scan.unspent_notes[0].amount, 2_000_000_000);

    // 3. Init SOL Spending Card via `audren_ffi` + fund it privately from Vault via `audren_prove_spend`!
    let reclaim_dest = Keypair::new().pubkey();
    let merchant = Keypair::new().pubkey();
    let cder = audren_card_derive(
        pid_str.clone(), alice_seed.clone(), 0, ASSET_NATIVE_SOL, vec![0u8; 32], reclaim_dest.to_string(), 200,
    )
    .unwrap();
    let (init_c_ix, card_pda, _) = ix_init_spending_card(
        &pid, &auth.pubkey(), ASSET_NATIVE_SOL, true, None, None,
        &cder.card_id.clone().try_into().unwrap(),
        &cder.wots_root.clone().try_into().unwrap(),
        &cder.recovery_root.clone().try_into().unwrap(),
        &reclaim_dest, 200,
    );
    assert_eq!(card_pda.to_string(), cder.card_pda);
    send_ixs(&mut svm, &auth, vec![init_c_ix]);

    let sb_chg = audren_self_backup_seal(
        alice.fvk_bech32.clone(), 1_500_000_000, sol_asset_bytes.clone(), vec![0u8; 11], vec![2u8; 12],
    )
    .unwrap();
    let sflags = SPEND_FLAG_PROOF_IN_ACC | SPEND_FLAG_HAS_CHG | SPEND_FLAG_HAS_SB55 | SPEND_FLAG_AUTO_CLOSE_PROOF;
    let vt_chg: [u8; 3] = sb_chg.view_tag.try_into().unwrap();
    let m_chg: [u8; 55] = sb_chg.memo_55.try_into().unwrap();
    let sol_vault = pda::asset_vault_pda(&pid, 0, sol_asset).0;
    let ctx = audren_client::ix::compute_spend_ctx(
        &pid, 0, SUITE_1IN_UNION, sflags, u32::MAX, 500_000_000, 0,
        Some(&card_pda), None, Some(&sol_vault), Some((&vt_chg, &m_chg)), None, None, None,
    );
    let pf_res = audren_prove_spend(
        SUITE_1IN_UNION, ctx.to_vec(), vec![sb0.commitment],
        alice.spend_sk.clone(), alice.nk.clone(), sb0.rho, 2_000_000_000, sol_asset_bytes.clone(), 0,
        Some(alice.owner_pk.clone()), Some(sb_chg.rho), 1_500_000_000,
        None, None, 0, 500_000_000, sol_asset_bytes, Some(vec![0x55; 32]),
    )
    .unwrap();
    let (chunks, tail) = plan_proof_chunks(&pf_res.proof, 3_600, 3_200);
    let buf_len = (pf_res.proof.len() - tail.len()) as u16;
    for (off, ch) in chunks {
        send_ixs(&mut svm, &auth, vec![ix_write_proof_chunk(&pid, &auth.pubkey(), 77, off as u16, buf_len, &ch)]);
    }
    let pbuf = pda::proof_buf_pda(&pid, &auth.pubkey(), 77).0;
    let nf1_arr: [u8; 32] = pf_res.nf1.try_into().unwrap();
    let imt = ImtClient::new();
    let wit1 = imt.build_witness(&nf1_arr).unwrap();
    let spend_cu = send_ixs(
        &mut svm,
        &auth,
        vec![ix_spend_masp(&SpendMaspParams {
            pid: &pid, payer: &auth.pubkey(), epoch: 0, suite_id: SUITE_1IN_UNION,
            target_seq: None, use_checkpoint: false, live_next_seq: 1, live_nf_count: 0, nf1: nf1_arr, imt_wit1: &wit1,
            cm_chg: Some(digest_from_bytes(&<[u8; 32]>::try_from(sb_chg.commitment.as_slice()).unwrap()).unwrap()),
            cm_bob: None, pub_amount: 500_000_000, relayer_fee: 0,
            asset_kind: ASSET_NATIVE_SOL, asset_id: sol_asset, mint: None, token_prog: None,
            recipient: Some(&card_pda), fee_dest: None,
            sb55: Some((vt_chg, m_chg)), bob_ch55: None, bob_xwing: None,
            memo_page1: Some(0), memo_page2: None, ct_page: None,
            proof_buf: Some((&pbuf, true)), proof_inline: &tail, bound_relayer: None,
            valid_until_slot: None,
        })],
    );

    // 4. Tap Spending Card (`0x0F CardPay`) + Stateless Cold Reclaim (`0x11 CardReclaim mode=0`) via `audren_ffi`!
    let tap_pf: [u8; CARD_PROOF_LEN] = audren_card_sign_tap(
        pid_str.clone(), alice_seed.clone(), 0, ASSET_NATIVE_SOL, vec![0u8; 32],
        reclaim_dest.to_string(), 200, 0, merchant.to_string(), None, 100_000_000, 0, 0, 500, Some(vec![0x33; 16]),
    )
    .unwrap()
    .try_into()
    .unwrap();
    let tap_cu = send_ixs(
        &mut svm, &auth,
        vec![ix_card_pay(&pid, &auth.pubkey(), &card_pda, ASSET_NATIVE_SOL, None, None, false, None, &merchant, None, 0, 0, 100_000_000, 0, 500, &tap_pf)],
    );
    assert_eq!(svm.get_account(&merchant).unwrap().lamports, 100_000_000);

    let rec_sig: [u8; CARD_RECLAIM_SIG_LEN] = audren_card_sign_reclaim(
        pid_str, alice_seed, 0, ASSET_NATIVE_SOL, vec![0u8; 32], reclaim_dest.to_string(), 200,
    )
    .unwrap()
    .try_into()
    .unwrap();
    let rec_cu = send_ixs(
        &mut svm, &auth,
        vec![ix_card_reclaim(&pid, &auth.pubkey(), &card_pda, ASSET_NATIVE_SOL, None, None, false, None, &reclaim_dest, Some(&rec_sig))],
    );
    let rec_bal = svm.get_account(&reclaim_dest).unwrap().lamports;
    assert!(rec_bal > 400_000_000, "reclaim_dest receives 0.4 SOL + reclaimed excess CardAccount rent, got {rec_bal}");
    println!("[cross_sdk_litesvm] FFI -> sBPFv3 settled live! Spend={spend_cu} CU | CardPay={tap_cu} CU | ColdReclaim={rec_cu} CU");
}
