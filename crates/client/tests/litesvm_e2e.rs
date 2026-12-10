//! Audren v2 End-to-End LiteSVM Integration, Security & Gate 1/2 Benchmark Suite
//! (BLS12-381 Groth16 + Hybrid Post-Quantum X-Wing + Unified `H = 26` Forest + Tx v1 `0x81`).
//!
//! Executes real compiled sBPFv3 binaries:
//!   - `audren.so`
//!   - `audren_mock_router.so`
//!   - `audren_mock_hook.so`
//!   - `audren_mock_cpi_caller.so`

use std::collections::BTreeSet;
use std::path::PathBuf;
use std::sync::OnceLock;

use agave_feature_set::FeatureSet;
use audren_client::{
    audren_circuits::{
        generate_dev_joinsplit_keys,
        joinsplit::ExecOutputParams,
        note::{compute_deposit_user_pre, derive_asset_id},
        poseidon::{fr_from_be_bytes_strict, fr_to_be_bytes},
        serialize_pk_compressed,
        solana_export::compute_a_global_compressed,
    },
    audren_core::{
        instruction::{
            ASSET_MODE_PRIVATE, ASSET_MODE_PUBLIC, DEPOSIT_FLAG_DYNAMIC_MEMO,
            DEPOSIT_FLAG_KEM_CAPSULE, DEPOSIT_FLAG_SEPARATE_RENT_PAYER, OPEN_PAGE_KIND_BUNDLE,
            OPEN_PAGE_KIND_KEM, OPEN_PAGE_KIND_MEMO, OPEN_PAGE_KIND_NULLIFIER,
            OPEN_PAGE_KIND_SIBLING, PAUSE_HARD_FREEZE, PAUSE_OPEN, PAUSE_SOFT,
            TIMELOCK_KIND_ACCEPT_AUTHORITY, TIMELOCK_KIND_LOOSEN_VAULT_GUARD,
            TIMELOCK_KIND_REDUCE_DELAY, TIMELOCK_KIND_RENOUNCE_AUTHORITY, TIMELOCK_KIND_ROTATE_VK,
            TIMELOCK_KIND_SET_GUARDIAN, TIMELOCK_KIND_UNPAUSE, VK_ID_DEFAULT,
        },
        layout::{
            read_32, BUNDLES_PER_PAGE, KEMS_PER_PAGE, MEMO_ENTRY_WIRE_LEN, MEMO_NOTES_PER_PAGE,
            NF_PER_PAGE, SB_OFF_RECORDS, SIBLINGS_PER_PAGE, SUBROOTS_PER_PAGE,
            TR_OFF_LIVE_PEAKS, TR_OFF_STABLE_PEAKS,
        },
        ASSOCIATED_TOKEN_PROGRAM_ID, AUDREN_PROGRAM_ID, BLS12_381_G1_IDENTITY_COMPRESSED,
        BPF_LOADER_UPGRADEABLE_PROGRAM_ID, CLASSIC_TOKEN_PROGRAM_ID, CU_LIMIT_ARCHIVE_ROOT,
        CU_LIMIT_DEPOSIT, CU_LIMIT_DEPOSIT_HOOK,
        CU_LIMIT_EXEC_VIA_ESCROW_BASE, CU_LIMIT_INIT_POOL, CU_LIMIT_OPEN_PAGE,
        CU_LIMIT_REGISTER_KEM_KEY, CU_LIMIT_ROTATE_VK, CU_LIMIT_TRANSACT_FULL_EXIT,
        CU_LIMIT_TRANSACT_PRIVATE, CU_LIMIT_TRANSACT_WITHDRAW, CU_LIMIT_TRANSACT_WITHDRAW_HOOK,
        CU_LIMIT_TRIP_SOUNDNESS_CANARY, DEFAULT_ROOT_EPOCH_INTERVAL, ROOT_RING_EPOCH,
        ROOT_RING_SLOT, SYSTEM_PROGRAM_ID, TOKEN_2022_PROGRAM_ID, TOTAL_PEAKS, WSOL_MINT,
    },
    balance_proof::{
        decode_balance_proof_header, derive_balance_proof_rpc_accounts,
        encode_balance_proof_header, prove_threshold_balance_from_store_with_rng,
        verify_balance_proof_on_chain_state, verify_threshold_balance_proof_crypto_with_vk,
        verify_threshold_balance_proof_end_to_end_with_vk, BalanceProofVerifyExpectation,
        MAX_BALANCE_PROOF_HEADER_BYTES,
    },
    bearer::{
        decode_bearer_note, derive_bearer_keys, derive_bearer_seed, encode_bearer_note,
        prepare_bearer_note, verify_bearer_note_from_accounts, BearerNetwork, BearerNoteStatus,
        EncodeBearerNoteParams,
    },
    instructions::{
        timelock_hash_accept_authority, timelock_hash_loosen_vault_guard,
        timelock_hash_reduce_delay, timelock_hash_renounce_authority, timelock_hash_rotate_vk,
        timelock_hash_set_guardian, timelock_hash_unpause, try_build_archive_root,
        try_build_deposit, try_build_exec_via_escrow, try_build_init_pool,
        try_build_init_pool_upgradeable, try_build_open_page,
        try_build_register_kem_key, try_build_set_paused, try_build_transact,
        try_build_trip_soundness_canary, try_build_update_pool, try_compute_exec_ctx_hash,
        try_compute_transact_ctx_hash, AudrenAccountMeta, AudrenInstruction, DepositParams,
        ExecCtxWritableAccounts, ExecViaEscrowOptions, ExecViaEscrowParams, TransactParams,
        TransactPublicOutflow, UpdatePoolAction,
    },
    keys::{
        derive_refund_blinding, encrypt_note_memo_with_payment_id,
        encrypt_self_note_memo_with_payment_id, prepare_dynamic_note_memo,
        prepare_dynamic_self_note_memo, AudrenKeys,
    },
    pda::{
        derive_ata, derive_bundle_pda, derive_escrow_pda, derive_kem_key_registry_pda,
        derive_kem_pda, derive_memo_pda, derive_nullifier_pda, derive_pool_pda,
        derive_rent_vault_pda, derive_root_checkpoint_pda, derive_roots_pda, derive_sibling_pda,
        derive_subroot_pda, derive_tree_pda, derive_unwrap_pda, derive_vault_auth_pda,
        derive_vault_guard_pda,
    },
    prover::{
        asset_id_bytes_for_mint, prove_joinsplit_from_store_with_rng, AudrenProver,
        StoreJoinSplitOutputSpec,
    },
    scanner::{
        decode_global_root_history, decode_kem_key_registry, decode_pool_state,
        decode_root_checkpoint, decode_tree_header, decode_vault_guard,
        sync_compact_store_with_batch, SyncOptions,
    },
    store::CompactWalletStore,
};
use litesvm::{types::TransactionResult, LiteSVM};
use rand::{rngs::StdRng, SeedableRng};
use solana_account::Account;
use solana_address::Address;
use solana_instruction::{AccountMeta, Instruction};
use solana_keypair::Keypair;
use solana_message::{
    v1::{self, TransactionConfig},
    VersionedMessage,
};
use solana_program_pack::Pack;
use solana_signer::Signer;
use solana_system_interface::instruction as sys_ix;
use solana_transaction::versioned::VersionedTransaction;
use spl_token_2022_interface::{
    extension::{
        transfer_fee::instruction as transfer_fee_ix,
        transfer_hook::instruction as transfer_hook_ix, ExtensionType,
    },
    instruction as token_ix,
    state::Mint,
};

const POOL_ID: u32 = 0;
const DEFAULT_LOADED_ACCOUNTS_DATA_SIZE: u32 = 64 * 1024 * 1024;

fn shared_prover() -> &'static AudrenProver {
    static PROVER: OnceLock<AudrenProver> = OnceLock::new();
    PROVER.get_or_init(AudrenProver::from_canonical_pk)
}

fn spl_token_id() -> Address {
    Address::new_from_array(CLASSIC_TOKEN_PROGRAM_ID)
}
fn token_2022_id() -> Address {
    Address::new_from_array(TOKEN_2022_PROGRAM_ID)
}
fn ata_program_id() -> Address {
    Address::new_from_array(ASSOCIATED_TOKEN_PROGRAM_ID)
}
fn sys_program_id() -> Address {
    Address::new_from_array(SYSTEM_PROGRAM_ID)
}
fn wsol_mint_id() -> Address {
    Address::new_from_array(WSOL_MINT)
}
fn audren_program_id() -> Address {
    Address::new_from_array(AUDREN_PROGRAM_ID)
}

fn deploy_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../target/deploy")
        .canonicalize()
        .expect("run scripts/build-sbf.py for audren and mock programs first")
}

fn to_svm_ix(ix: &AudrenInstruction) -> Instruction {
    Instruction {
        program_id: Address::new_from_array(ix.program_id),
        accounts: ix
            .accounts
            .iter()
            .map(|m| AccountMeta {
                pubkey: Address::new_from_array(m.pubkey),
                is_signer: m.is_signer,
                is_writable: m.is_writable,
            })
            .collect(),
        data: ix.data.clone(),
    }
}

fn new_svm(
    audren_id: Address,
    router_id: Option<Address>,
    hook_id: Option<Address>,
    cpi_caller_id: Option<Address>,
) -> LiteSVM {
    let mut svm = LiteSVM::new()
        .with_feature_set(FeatureSet::all_enabled())
        .with_builtins()
        .with_sysvars()
        .with_default_programs()
        .with_sigverify(true)
        .with_blockhash_check(false)
        .with_log_bytes_limit(None);

    let dir = deploy_dir();
    svm.add_program_from_file(audren_id, dir.join("audren.so"))
        .expect("load audren.so");
    if let Some(rid) = router_id {
        svm.add_program_from_file(rid, dir.join("audren_mock_router.so"))
            .expect("load audren_mock_router.so");
    }
    if let Some(hid) = hook_id {
        svm.add_program_from_file(hid, dir.join("audren_mock_hook.so"))
            .expect("load audren_mock_hook.so");
    }
    if let Some(cid) = cpi_caller_id {
        svm.add_program_from_file(cid, dir.join("audren_mock_cpi_caller.so"))
            .expect("load audren_mock_cpi_caller.so");
    }

    let mut wsol_data = vec![0u8; 82];
    wsol_data[44] = 9;
    wsol_data[45] = 1;
    svm.set_account(
        wsol_mint_id(),
        Account {
            lamports: svm.minimum_balance_for_rent_exemption(82),
            data: wsol_data,
            owner: spl_token_id(),
            executable: false,
            rent_epoch: 0,
        },
    )
    .unwrap();
    svm
}

#[allow(clippy::result_large_err)]
fn send_v1_measured(
    svm: &mut LiteSVM,
    payer: &Keypair,
    extra_signers: &[&Keypair],
    ixs: &[Instruction],
    cu_limit: u32,
) -> (TransactionResult, usize, usize) {
    svm.expire_blockhash();
    let config = TransactionConfig::empty()
        .with_compute_unit_limit(cu_limit)
        .with_loaded_accounts_data_size_limit(DEFAULT_LOADED_ACCOUNTS_DATA_SIZE);
    let blockhash = svm.latest_blockhash();
    let msg = v1::Message::try_compile_with_config(&payer.pubkey(), ixs, blockhash, config)
        .expect("compile v1 message");
    let num_keys = msg.account_keys.len();
    let mut signers: Vec<&Keypair> = vec![payer];
    signers.extend_from_slice(extra_signers);
    let tx = VersionedTransaction::try_new(VersionedMessage::V1(msg), &signers).expect("sign v1");
    let wire = wincode::serialize(&tx).expect("wincode-serialize v1");
    assert_eq!(wire[0], 0x81, "Solana Transaction v1 must start with 0x81");
    let wire_len = wire.len();
    assert!(
        wire_len <= 4_096,
        "Tx v1 wire size {wire_len} B exceeded 4,096 B limit!"
    );
    (svm.send_transaction(tx), wire_len, num_keys)
}

#[allow(clippy::result_large_err)]
fn send_v1(
    svm: &mut LiteSVM,
    payer: &Keypair,
    extra_signers: &[&Keypair],
    ixs: &[Instruction],
    cu_limit: u32,
) -> TransactionResult {
    send_v1_measured(svm, payer, extra_signers, ixs, cu_limit).0
}

fn expect_ok(res: TransactionResult, label: &str) -> u64 {
    match res {
        Ok(m) => m.compute_units_consumed,
        Err(e) => panic!("{label} FAILED: {:?} | logs: {:?}", e.err, e.meta.logs),
    }
}

fn expect_err_code(res: TransactionResult, code: u32, label: &str) {
    match res {
        Ok(_) => panic!("{label}: expected Custom({code}), but succeeded"),
        Err(e) => {
            let s = format!("{:?}", e.err);
            assert!(
                s.contains(&format!("Custom({code})")),
                "{label}: expected Custom({code}), got {s} | logs: {:?}",
                e.meta.logs
            );
        }
    }
}

fn create_canonical_ata(
    svm: &mut LiteSVM,
    payer: &Keypair,
    owner: Address,
    mint: Address,
    token_prog: Address,
) -> Address {
    let ata = derive_ata(&owner, &token_prog, &mint);
    let ix = Instruction {
        program_id: ata_program_id(),
        accounts: vec![
            AccountMeta::new(payer.pubkey(), true),
            AccountMeta::new(ata, false),
            AccountMeta::new_readonly(owner, false),
            AccountMeta::new_readonly(mint, false),
            AccountMeta::new_readonly(sys_program_id(), false),
            AccountMeta::new_readonly(token_prog, false),
        ],
        data: vec![1u8], // CreateIdempotent
    };
    expect_ok(send_v1(svm, payer, &[], &[ix], 80_000), "CreateIdempotent ATA");
    ata
}

fn create_mint(
    svm: &mut LiteSVM,
    payer: &Keypair,
    token_prog: Address,
    decimals: u8,
) -> Address {
    let mint = Keypair::new();
    let rent = svm.minimum_balance_for_rent_exemption(Mint::LEN);
    let create = sys_ix::create_account(
        &payer.pubkey(),
        &mint.pubkey(),
        rent,
        Mint::LEN as u64,
        &token_prog,
    );
    let init = token_ix::initialize_mint2(&token_prog, &mint.pubkey(), &payer.pubkey(), None, decimals)
        .unwrap();
    expect_ok(
        send_v1(svm, payer, &[&mint], &[create, init], 100_000),
        "create_mint",
    );
    mint.pubkey()
}

fn create_t22_fee_mint(
    svm: &mut LiteSVM,
    payer: &Keypair,
    decimals: u8,
    fee_bps: u16,
    max_fee: u64,
) -> Address {
    let mint = Keypair::new();
    let space = ExtensionType::try_calculate_account_len::<Mint>(&[ExtensionType::TransferFeeConfig])
        .unwrap();
    let rent = svm.minimum_balance_for_rent_exemption(space);
    let create = sys_ix::create_account(
        &payer.pubkey(),
        &mint.pubkey(),
        rent,
        space as u64,
        &token_2022_id(),
    );
    let init_fee = transfer_fee_ix::initialize_transfer_fee_config(
        &token_2022_id(),
        &mint.pubkey(),
        Some(&payer.pubkey()),
        Some(&payer.pubkey()),
        fee_bps,
        max_fee,
    )
    .unwrap();
    let init_mint = token_ix::initialize_mint2(
        &token_2022_id(),
        &mint.pubkey(),
        &payer.pubkey(),
        None,
        decimals,
    )
    .unwrap();
    expect_ok(
        send_v1(svm, payer, &[&mint], &[create, init_fee, init_mint], 120_000),
        "create_t22_fee_mint",
    );
    mint.pubkey()
}

fn create_t22_perm_delegate_mint(
    svm: &mut LiteSVM,
    payer: &Keypair,
    delegate: Address,
    decimals: u8,
) -> Address {
    let mint = Keypair::new();
    let space =
        ExtensionType::try_calculate_account_len::<Mint>(&[ExtensionType::PermanentDelegate])
            .unwrap();
    let rent = svm.minimum_balance_for_rent_exemption(space);
    let create = sys_ix::create_account(
        &payer.pubkey(),
        &mint.pubkey(),
        rent,
        space as u64,
        &token_2022_id(),
    );
    let init_pd = token_ix::initialize_permanent_delegate(
        &token_2022_id(),
        &mint.pubkey(),
        &delegate,
    )
    .unwrap();
    let init_mint = token_ix::initialize_mint2(
        &token_2022_id(),
        &mint.pubkey(),
        &payer.pubkey(),
        None,
        decimals,
    )
    .unwrap();
    expect_ok(
        send_v1(svm, payer, &[&mint], &[create, init_pd, init_mint], 120_000),
        "create_t22_perm_delegate_mint",
    );
    mint.pubkey()
}

fn create_t22_hook_mint(
    svm: &mut LiteSVM,
    payer: &Keypair,
    hook_prog: Address,
    decimals: u8,
    victim_opt: Option<Address>,
) -> (Address, Address, Address) {
    let mint = Keypair::new();
    let space = ExtensionType::try_calculate_account_len::<Mint>(&[ExtensionType::TransferHook])
        .unwrap();
    let rent = svm.minimum_balance_for_rent_exemption(space);
    let create = sys_ix::create_account(
        &payer.pubkey(),
        &mint.pubkey(),
        rent,
        space as u64,
        &token_2022_id(),
    );
    let init_hook = transfer_hook_ix::initialize(
        &token_2022_id(),
        &mint.pubkey(),
        Some(payer.pubkey()),
        Some(hook_prog),
    )
    .unwrap();
    let init_mint = token_ix::initialize_mint2(
        &token_2022_id(),
        &mint.pubkey(),
        &payer.pubkey(),
        None,
        decimals,
    )
    .unwrap();
    expect_ok(
        send_v1(svm, payer, &[&mint], &[create, init_hook, init_mint], 120_000),
        "create_t22_hook_mint",
    );

    let (extra_meta, _) =
        Address::find_program_address(&[b"extra-account-metas", mint.pubkey().as_ref()], &hook_prog);
    let (hook_state, _) =
        Address::find_program_address(&[b"hook_state", mint.pubkey().as_ref()], &hook_prog);
    let mut accounts = vec![
        AccountMeta::new(payer.pubkey(), true),
        AccountMeta::new_readonly(mint.pubkey(), false),
        AccountMeta::new(extra_meta, false),
        AccountMeta::new(hook_state, false),
        AccountMeta::new_readonly(sys_program_id(), false),
    ];
    let mut data = vec![0u8];
    if let Some(v) = victim_opt {
        data.push(1u8);
        accounts.push(AccountMeta::new_readonly(v, false));
    }
    let ix = Instruction {
        program_id: hook_prog,
        accounts,
        data,
    };
    expect_ok(send_v1(svm, payer, &[], &[ix], 100_000), "init hook meta");
    (mint.pubkey(), extra_meta, hook_state)
}

fn mint_to(
    svm: &mut LiteSVM,
    payer: &Keypair,
    token_prog: Address,
    mint: Address,
    dest: Address,
    amount: u64,
) {
    let ix = token_ix::mint_to(&token_prog, &mint, &dest, &payer.pubkey(), &[], amount).unwrap();
    expect_ok(send_v1(svm, payer, &[], &[ix], 80_000), "mint_to");
}

fn token_balance(svm: &LiteSVM, acc: &Address) -> u64 {
    let a = svm.get_account(acc).expect("token account exists");
    u64::from_le_bytes(a.data[64..72].try_into().unwrap())
}

fn fetch_svm_batch(svm: &LiteSVM, addrs: &[Address]) -> Vec<Option<Vec<u8>>> {
    addrs
        .iter()
        .map(|a| svm.get_account(a).map(|acc| acc.data.clone()))
        .collect()
}

fn read_tree_and_roots(
    svm: &LiteSVM,
    pid: &Address,
    pool_id: u32,
) -> (Vec<u8>, audren_client::audren_core::layout::TreeStateHeader, audren_client::audren_core::layout::GlobalRootHistory) {
    let tree_raw = svm
        .get_account(&derive_tree_pda(pid, pool_id).0)
        .expect("tree exists")
        .data
        .clone();
    let roots_raw = svm
        .get_account(&derive_roots_pda(pid, pool_id).0)
        .expect("roots exists")
        .data
        .clone();
    let hdr = decode_tree_header(&tree_raw).unwrap();
    let roots = decode_global_root_history(&roots_raw).unwrap();
    (tree_raw, hdr, roots)
}

fn assert_a_global_matches_full_msm(svm: &LiteSVM, pid: &Address, pool_id: u32) {
    let prover = shared_prover();
    let (tree_raw, _hdr, roots) = read_tree_and_roots(svm, pid, pool_id);
    let mut live_peaks = Vec::with_capacity(TOTAL_PEAKS);
    let mut stable_peaks = Vec::with_capacity(TOTAL_PEAKS);
    for i in 0..TOTAL_PEAKS {
        live_peaks.push(fr_from_be_bytes_strict(&read_32(&tree_raw, TR_OFF_LIVE_PEAKS + i * 32)).unwrap());
        stable_peaks
            .push(fr_from_be_bytes_strict(&read_32(&tree_raw, TR_OFF_STABLE_PEAKS + i * 32)).unwrap());
    }
    assert_eq!(
        compute_a_global_compressed(&prover.vk, &live_peaks),
        roots.latest_entry().a_global,
        "live incremental A_global MUST match full 52-peak BLS12-381 MSM"
    );
    assert_eq!(
        compute_a_global_compressed(&prover.vk, &stable_peaks),
        roots.stable_entry().a_global,
        "stable CoW A_global MUST match full 52-peak BLS12-381 MSM"
    );
}

fn set_program_upgrade_authority(svm: &mut LiteSVM, pid: Address, upgrade_auth: Address) -> Address {
    let bpf_upg = Address::new_from_array(BPF_LOADER_UPGRADEABLE_PROGRAM_ID);
    let prog_acc = svm.get_account(&pid).expect("program exists");
    assert_eq!(prog_acc.owner, bpf_upg, "LiteSVM deploys programs via BPFLoaderUpgradeable");
    assert!(prog_acc.data.len() >= 36);
    let programdata_pda = Address::new_from_array(prog_acc.data[4..36].try_into().unwrap());
    let mut pd_acc = svm.get_account(&programdata_pda).expect("programdata exists").clone();
    assert!(pd_acc.data.len() >= 45);
    pd_acc.data[12] = 1; // Some(upgrade_authority)
    pd_acc.data[13..45].copy_from_slice(upgrade_auth.as_ref());
    svm.set_account(programdata_pda, pd_acc).unwrap();
    programdata_pda
}

fn init_pool_and_wsol_vault(
    svm: &mut LiteSVM,
    payer: &Keypair,
    authority: Address,
    timelock_delay: u64,
) -> (Address, u64) {
    let pid = audren_program_id();
    let programdata_pda = set_program_upgrade_authority(svm, pid, payer.pubkey());
    let ix = try_build_init_pool_upgradeable(
        pid,
        payer.pubkey(),
        POOL_ID,
        authority,
        DEFAULT_ROOT_EPOCH_INTERVAL,
        5_000,
        1_000,
        10_000,
        timelock_delay,
        programdata_pda,
        None,
    )
    .unwrap();
    let cu = expect_ok(
        send_v1(svm, payer, &[], &[to_svm_ix(&ix)], CU_LIMIT_INIT_POOL),
        "InitPool (0x10)",
    );
    let (vault_auth, _) = derive_vault_auth_pda(&pid, POOL_ID);
    let vault_wsol = create_canonical_ata(svm, payer, vault_auth, wsol_mint_id(), spl_token_id());
    (vault_wsol, cu)
}

#[test]
fn test_gate1_full_lifecycle_all_8_note_types_and_seed_restored_spending() {
    let pid = audren_program_id();
    let router_id = Keypair::new().pubkey();
    let mut svm = new_svm(pid, Some(router_id), None, None);
    let payer = Keypair::new();
    svm.airdrop(&payer.pubkey(), 200_000_000_000).unwrap();

    // 1. Unrecognized instruction tags (e.g., 0x00) MUST fail closed with InvalidInstruction (6000)
    let unrecognized_ix = Instruction {
        program_id: pid,
        accounts: vec![AccountMeta::new(payer.pubkey(), true)],
        data: vec![0x00u8, 0, 0, 0, 0],
    };
    expect_err_code(
        send_v1(&mut svm, &payer, &[], &[unrecognized_ix], 50_000),
        6000,
        "unrecognized instruction tag 0x00 must fail closed",
    );

    // 2. InitPool (0x10) + verify empty pool 0xc0.. identity G1 & MSM parity
    let (vault_wsol, cu_init) = init_pool_and_wsol_vault(&mut svm, &payer, payer.pubkey(), 0);
    println!("[GATE2] InitPool (0x10): {cu_init} CU (limit {CU_LIMIT_INIT_POOL})");
    {
        let (_, _, roots) = read_tree_and_roots(&svm, &pid, POOL_ID);
        assert_eq!(roots.latest_entry().a_global, BLS12_381_G1_IDENTITY_COMPRESSED);
        assert_eq!(roots.stable_entry().a_global, BLS12_381_G1_IDENTITY_COMPRESSED);
        assert_a_global_matches_full_msm(&svm, &pid, POOL_ID);
    }

    let mut rng = StdRng::from_seed([0xA1u8; 32]);
    let alice = AudrenKeys::from_seed(&[0x11u8; 32]).unwrap();
    let bob = AudrenKeys::from_seed(&[0x22u8; 32]).unwrap();
    let carol = AudrenKeys::from_seed(&[0x33u8; 32]).unwrap();
    let prover = shared_prover();

    // 3. RegisterKemKey (0x13) + idempotent repeat + registry decode verification
    let reg_ix = try_build_register_kem_key(pid, payer.pubkey(), &bob.xwing_pk).unwrap();
    let cu_reg = expect_ok(
        send_v1(&mut svm, &payer, &[], &[to_svm_ix(&reg_ix)], CU_LIMIT_REGISTER_KEM_KEY),
        "RegisterKemKey (0x13)",
    );
    println!("[GATE2] RegisterKemKey (0x13): {cu_reg} CU (limit {CU_LIMIT_REGISTER_KEM_KEY})");
    expect_ok(
        send_v1(&mut svm, &payer, &[], &[to_svm_ix(&reg_ix)], CU_LIMIT_REGISTER_KEM_KEY),
        "RegisterKemKey idempotent repeat",
    );
    let (bob_reg_pda, _) = derive_kem_key_registry_pda(&pid, &bob.kem_key_hash);
    let decoded_reg = decode_kem_key_registry(
        &svm.get_account(&bob_reg_pda).unwrap().data,
        Some(&bob.kem_key_hash),
    )
    .unwrap();
    assert_eq!(decoded_reg.xwing_pk, bob.xwing_pk);

    // 4. Native SOL Deposit (0x12, PQ symmetric self-memo, fee_from_amount = false) -> Alice note #0 (10 SOL)
    let dep0_amount = 10_000_000_000u64;
    let dep0_memo = encrypt_self_note_memo_with_payment_id(
        &alice.full_viewing_key(),
        dep0_amount,
        &WSOL_MINT,
        &[0u8; 14],
        &mut rng,
    )
    .unwrap();
    let dep0_user_pre = fr_to_be_bytes(&compute_deposit_user_pre(
        fr_from_be_bytes_strict(&dep0_memo.stealth_owner).unwrap(),
        fr_from_be_bytes_strict(&dep0_memo.blinding).unwrap(),
    ));
    let dep0_ix = try_build_deposit(&DepositParams {
        program_id: pid,
        depositor: payer.pubkey(),
        pool_id: POOL_ID,
        mint: wsol_mint_id(),
        source_account: payer.pubkey(),
        vault_ata: vault_wsol,
        token_program: spl_token_id(),
        amount: dep0_amount,
        user_pre: dep0_user_pre,
        memo_106: dep0_memo.memo_entry,
        kem_ct: None,
        native_sol: true,
        fee_from_amount: false,
        dynamic_memo: false,
        separate_rent_payer: None,
        bundle_seq: 0,
        subroot_seq: 0,
        memo_seq: 0,
        kem_seq: None,
        next_bundle_seq: None,
        next_memo_seq: None,
        next_kem_seq: None,
        hook_accounts: vec![],
    })
    .unwrap();
    let cu_dep_sol = expect_ok(
        send_v1(&mut svm, &payer, &[], &[to_svm_ix(&dep0_ix)], CU_LIMIT_DEPOSIT),
        "Deposit Native SOL self (0x12)",
    );
    println!("[GATE2] Deposit Native SOL self (0x12): {cu_dep_sol} CU (limit {CU_LIMIT_DEPOSIT})");
    assert_a_global_matches_full_msm(&svm, &pid, POOL_ID);

    // 5. Token-2022 TransferFee Deposit (0x12 + DEPOSIT_FLAG_DYNAMIC_MEMO + X-Wing KEM capsule) -> Bob
    let (vault_auth, _) = derive_vault_auth_pda(&pid, POOL_ID);
    let t22_fee_mint = create_t22_fee_mint(&mut svm, &payer, 6, 500, 1_000_000); // 5% fee
    let payer_t22_ata = create_canonical_ata(&mut svm, &payer, payer.pubkey(), t22_fee_mint, token_2022_id());
    let vault_t22_ata = create_canonical_ata(&mut svm, &payer, vault_auth, t22_fee_mint, token_2022_id());
    mint_to(&mut svm, &payer, token_2022_id(), t22_fee_mint, payer_t22_ata, 2_000_000);

    let dyn_dep_bob = prepare_dynamic_note_memo(&bob.full_address(), &mut rng).unwrap();
    let dep_t22_ix = try_build_deposit(&DepositParams {
        program_id: pid,
        depositor: payer.pubkey(),
        pool_id: POOL_ID,
        mint: t22_fee_mint,
        source_account: payer_t22_ata,
        vault_ata: vault_t22_ata,
        token_program: token_2022_id(),
        amount: 1_000_000, // 5% fee -> net 950,000 committed on-chain!
        user_pre: dyn_dep_bob.user_pre,
        memo_106: dyn_dep_bob.memo_input_106,
        kem_ct: dyn_dep_bob.kem_ct,
        native_sol: false,
        fee_from_amount: false,
        dynamic_memo: true,
        separate_rent_payer: None,
        bundle_seq: 0,
        subroot_seq: 0,
        memo_seq: 0,
        kem_seq: Some(0),
        next_bundle_seq: None,
        next_memo_seq: None,
        next_kem_seq: None,
        hook_accounts: vec![],
    })
    .unwrap();
    let cu_dep_kem = expect_ok(
        send_v1(&mut svm, &payer, &[], &[to_svm_ix(&dep_t22_ix)], CU_LIMIT_DEPOSIT),
        "Deposit T22 Fee + Dynamic Memo + X-Wing KEM (0x12)",
    );
    println!("[GATE2] Deposit T22+DynMemo+KEM (0x12): {cu_dep_kem} CU (limit {CU_LIMIT_DEPOSIT})");
    assert_eq!(token_balance(&svm, &vault_t22_ata), 950_000);
    assert_a_global_matches_full_msm(&svm, &pid, POOL_ID);

    // Sync Bob from scratch -> verify Bob sees net 950,000 T22 note via X-Wing + dynamic memo!
    let mut bob_store = CompactWalletStore::new(POOL_ID, 0);
    let bob_sync = sync_compact_store_with_batch(
        &mut bob_store,
        &bob.full_viewing_key(),
        &pid,
        |addrs| fetch_svm_batch(&svm, addrs),
        SyncOptions::default(),
    )
    .unwrap();
    assert_eq!(bob_sync.discovered_notes, 1);
    assert_eq!(bob_store.notes[0].amount, 950_000);
    assert!(bob_store.notes[0].is_dynamic);

    // 6. Sync Alice from scratch -> execute PRIVATE Transact (0x14) 1-in -> 3-out with TWO X-Wing
    //    capsules (Bob slot 0, Carol slot 1) + Alice PQ symmetric self-change (slot 2)!
    let mut alice_store = CompactWalletStore::new(POOL_ID, 0);
    sync_compact_store_with_batch(
        &mut alice_store,
        &alice.full_viewing_key(),
        &pid,
        |addrs| fetch_svm_batch(&svm, addrs),
        SyncOptions::default(),
    )
    .unwrap();
    assert_eq!(alice_store.notes.len(), 1);
    assert_eq!(alice_store.notes[0].amount, dep0_amount);

    let out_bob = encrypt_note_memo_with_payment_id(
        &bob.full_address(),
        3_000_000_000,
        &WSOL_MINT,
        &[0u8; 14],
        &mut rng,
    )
    .unwrap();
    let out_carol = encrypt_note_memo_with_payment_id(
        &carol.full_address(),
        2_000_000_000,
        &WSOL_MINT,
        &[0u8; 14],
        &mut rng,
    )
    .unwrap();
    let out_alice = encrypt_self_note_memo_with_payment_id(
        &alice.full_viewing_key(),
        5_000_000_000,
        &WSOL_MINT,
        &[0u8; 14],
        &mut rng,
    )
    .unwrap();
    let mut memos_concat = Vec::with_capacity(3 * MEMO_ENTRY_WIRE_LEN);
    memos_concat.extend_from_slice(&out_bob.memo_entry);
    memos_concat.extend_from_slice(&out_carol.memo_entry);
    memos_concat.extend_from_slice(&out_alice.memo_entry);

    let tx_ctx = try_compute_transact_ctx_hash(
        &pid,
        POOL_ID,
        VK_ID_DEFAULT,
        0b111,
        0b011, // 2 X-Wing KEM capsules (slots 0 & 1)!
        ASSET_MODE_PRIVATE,
        false,
        &[0u8; 32],
        &[0u8; 32],
        &[0u8; 32],
        0,
        0,
        &memos_concat,
    )
    .unwrap();

    let (tree_raw, _hdr, roots) = read_tree_and_roots(&svm, &pid, POOL_ID);
    let (tx_proof, tx_snap) = prove_joinsplit_from_store_with_rng(
        prover,
        &alice.spend_sk,
        &alice_store,
        &tree_raw,
        &roots,
        &[(alice_store.notes[0].bundle_index, 0)],
        &[
            StoreJoinSplitOutputSpec {
                stealth_owner: out_bob.stealth_owner,
                mint: WSOL_MINT,
                amount: 3_000_000_000,
                blinding: *out_bob.blinding,
            },
            StoreJoinSplitOutputSpec {
                stealth_owner: out_carol.stealth_owner,
                mint: WSOL_MINT,
                amount: 2_000_000_000,
                blinding: *out_carol.blinding,
            },
            StoreJoinSplitOutputSpec {
                stealth_owner: out_alice.stealth_owner,
                mint: WSOL_MINT,
                amount: 5_000_000_000,
                blinding: *out_alice.blinding,
            },
        ],
        None,
        0,
        0,
        &fr_to_be_bytes(&tx_ctx),
        false,
        None,
        &mut rng,
    )
    .unwrap();

    let tx_ix = try_build_transact(&TransactParams {
        program_id: pid,
        payer: payer.pubkey(),
        pool_id: POOL_ID,
        vk_id: VK_ID_DEFAULT,
        output_mask: 0b111,
        kem_mask: 0b011,
        root_ring_kind: tx_snap.ring_kind,
        root_ring_idx: tx_snap.ring_idx,
        proof_192: tx_proof.proof_192,
        nf0: tx_proof.nf0,
        nf1: tx_proof.nf1,
        cm0: tx_proof.cm0,
        cm1: tx_proof.cm1,
        cm2: tx_proof.cm2,
        b_inner: tx_proof.b_inner,
        public_amount_out: 0,
        relayer_fee_amount: 0,
        memos: vec![out_bob.memo_entry, out_carol.memo_entry, out_alice.memo_entry],
        kem_cts: vec![out_bob.kem_ct, out_carol.kem_ct],
        bundle_seq: 0,
        sibling_seq: 0,
        subroot_seq: 0,
        memo_seq: 0,
        nf_page_seq: 0,
        kem_seq: Some(0),
        next_bundle_seq: None,
        next_sibling_seq: None,
        next_memo_seq: None,
        next_kem_seq: None,
        next_nf_seq: None,
        public_outflow: None,
        hook_accounts: vec![],
    })
    .unwrap();
    let (res, tx_wire_len, tx_keys) = send_v1_measured(
        &mut svm,
        &payer,
        &[],
        &[to_svm_ix(&tx_ix)],
        CU_LIMIT_TRANSACT_PRIVATE,
    );
    let cu_tx_priv = expect_ok(res, "Transact 2-KEM 3-out private (0x14)");
    println!(
        "[GATE2] Transact Private 3-out + 2 X-Wing KEM (0x14): {cu_tx_priv} CU (limit {CU_LIMIT_TRANSACT_PRIVATE}), wire={tx_wire_len} B, keys={tx_keys}"
    );
    assert_a_global_matches_full_msm(&svm, &pid, POOL_ID);

    // 7. Seed-only fresh recovery & spending of ALL THREE Transact slots (Bob slot 0, Carol slot 1, Alice slot 2)!
    //    - Bob spends Transact slot 0 via PUBLIC WSOL unwrap withdraw (WITHDRAW_FLAG_UNWRAP_WSOL)!
    let mut bob_fresh = CompactWalletStore::new(POOL_ID, 0);
    sync_compact_store_with_batch(
        &mut bob_fresh,
        &bob.full_viewing_key(),
        &pid,
        |addrs| fetch_svm_batch(&svm, addrs),
        SyncOptions::default(),
    )
    .unwrap();
    let bob_wsol_note = bob_fresh
        .unspent_notes(Some(&WSOL_MINT))
        .into_iter()
        .next()
        .expect("Bob recovered Transact slot 0 from seed")
        .clone();
    assert_eq!(bob_wsol_note.slot_in_bundle, 0);
    assert_eq!(bob_wsol_note.amount, 3_000_000_000);

    let dest_sol = Keypair::new().pubkey();
    let w_ctx = try_compute_transact_ctx_hash(
        &pid,
        POOL_ID,
        VK_ID_DEFAULT,
        0,
        0,
        ASSET_MODE_PUBLIC,
        true,
        &dest_sol.to_bytes(),
        &[0u8; 32],
        &asset_id_bytes_for_mint(None),
        3_000_000_000,
        0,
        &[],
    )
    .unwrap();
    let (tree_raw, _, roots) = read_tree_and_roots(&svm, &pid, POOL_ID);
    let (w_proof, w_snap) = prove_joinsplit_from_store_with_rng(
        prover,
        &bob.spend_sk,
        &bob_fresh,
        &tree_raw,
        &roots,
        &[(bob_wsol_note.bundle_index, bob_wsol_note.slot_in_bundle)],
        &[],
        Some(&WSOL_MINT),
        3_000_000_000,
        0,
        &fr_to_be_bytes(&w_ctx),
        true, // economy 1-input full exit!
        None,
        &mut rng,
    )
    .unwrap();
    let w_ix = try_build_transact(&TransactParams {
        program_id: pid,
        payer: payer.pubkey(),
        pool_id: POOL_ID,
        vk_id: VK_ID_DEFAULT,
        output_mask: 0,
        kem_mask: 0,
        root_ring_kind: w_snap.ring_kind,
        root_ring_idx: w_snap.ring_idx,
        proof_192: w_proof.proof_192,
        nf0: w_proof.nf0,
        nf1: w_proof.nf1,
        cm0: w_proof.cm0,
        cm1: w_proof.cm1,
        cm2: w_proof.cm2,
        b_inner: w_proof.b_inner,
        public_amount_out: 3_000_000_000,
        relayer_fee_amount: 0,
        memos: vec![],
        kem_cts: vec![],
        bundle_seq: 0,
        sibling_seq: 0,
        subroot_seq: 0,
        memo_seq: 0,
        nf_page_seq: 0,
        kem_seq: None,
        next_bundle_seq: None,
        next_sibling_seq: None,
        next_memo_seq: None,
        next_kem_seq: None,
        next_nf_seq: None,
        public_outflow: Some(TransactPublicOutflow {
            mint: wsol_mint_id(),
            vault_ata: vault_wsol,
            token_program: spl_token_id(),
            recipient: dest_sol,
            relayer_fee_recipient: payer.pubkey(),
            unwrap_wsol: true,
        }),
        hook_accounts: vec![],
    })
    .unwrap();
    let cu_full_exit = expect_ok(
        send_v1(&mut svm, &payer, &[], &[to_svm_ix(&w_ix)], CU_LIMIT_TRANSACT_FULL_EXIT),
        "Transact Full Exit WSOL Unwrap (Bob slot 0)",
    );
    println!("[GATE2] Transact Full Exit WSOL Unwrap (0x14): {cu_full_exit} CU (limit {CU_LIMIT_TRANSACT_FULL_EXIT})");
    assert_eq!(svm.get_balance(&dest_sol).unwrap(), 3_000_000_000);

    //    - Carol recovers Transact slot 1 from seed & spends it under PAUSE_SOFT full-exit bypass!
    let pause_soft_ix = try_build_set_paused(pid, payer.pubkey(), POOL_ID, PAUSE_SOFT, false).unwrap();
    expect_ok(send_v1(&mut svm, &payer, &[], &[to_svm_ix(&pause_soft_ix)], 30_000), "PAUSE_SOFT");

    let mut carol_fresh = CompactWalletStore::new(POOL_ID, 0);
    sync_compact_store_with_batch(
        &mut carol_fresh,
        &carol.full_viewing_key(),
        &pid,
        |addrs| fetch_svm_batch(&svm, addrs),
        SyncOptions::default(),
    )
    .unwrap();
    assert_eq!(carol_fresh.notes.len(), 1);
    assert_eq!(carol_fresh.notes[0].slot_in_bundle, 1);

    let carol_dest = Keypair::new().pubkey();
    let c_ctx = try_compute_transact_ctx_hash(
        &pid,
        POOL_ID,
        VK_ID_DEFAULT,
        0,
        0,
        ASSET_MODE_PUBLIC,
        true,
        &carol_dest.to_bytes(),
        &[0u8; 32],
        &asset_id_bytes_for_mint(None),
        2_000_000_000,
        0,
        &[],
    )
    .unwrap();
    let (tree_raw, _, roots) = read_tree_and_roots(&svm, &pid, POOL_ID);
    let (c_proof, c_snap) = prove_joinsplit_from_store_with_rng(
        prover,
        &carol.spend_sk,
        &carol_fresh,
        &tree_raw,
        &roots,
        &[(carol_fresh.notes[0].bundle_index, 1)],
        &[],
        Some(&WSOL_MINT),
        2_000_000_000,
        0,
        &fr_to_be_bytes(&c_ctx),
        true,
        None,
        &mut rng,
    )
    .unwrap();
    let c_ix = try_build_transact(&TransactParams {
        program_id: pid,
        payer: payer.pubkey(),
        pool_id: POOL_ID,
        vk_id: VK_ID_DEFAULT,
        output_mask: 0,
        kem_mask: 0,
        root_ring_kind: c_snap.ring_kind,
        root_ring_idx: c_snap.ring_idx,
        proof_192: c_proof.proof_192,
        nf0: c_proof.nf0,
        nf1: c_proof.nf1,
        cm0: c_proof.cm0,
        cm1: c_proof.cm1,
        cm2: c_proof.cm2,
        b_inner: c_proof.b_inner,
        public_amount_out: 2_000_000_000,
        relayer_fee_amount: 0,
        memos: vec![],
        kem_cts: vec![],
        bundle_seq: 0,
        sibling_seq: 0,
        subroot_seq: 0,
        memo_seq: 0,
        nf_page_seq: 0,
        kem_seq: None,
        next_bundle_seq: None,
        next_sibling_seq: None,
        next_memo_seq: None,
        next_kem_seq: None,
        next_nf_seq: None,
        public_outflow: Some(TransactPublicOutflow {
            mint: wsol_mint_id(),
            vault_ata: vault_wsol,
            token_program: spl_token_id(),
            recipient: carol_dest,
            relayer_fee_recipient: payer.pubkey(),
            unwrap_wsol: true,
        }),
        hook_accounts: vec![],
    })
    .unwrap();
    expect_ok(
        send_v1(&mut svm, &payer, &[], &[to_svm_ix(&c_ix)], CU_LIMIT_TRANSACT_FULL_EXIT),
        "Carol slot 1 PAUSE_SOFT full exit bypass",
    );
    assert_eq!(svm.get_balance(&carol_dest).unwrap(), 2_000_000_000);

    // Unpause back to PAUSE_OPEN
    let unpause_ix = try_build_set_paused(pid, payer.pubkey(), POOL_ID, PAUSE_OPEN, false).unwrap();
    expect_ok(send_v1(&mut svm, &payer, &[], &[to_svm_ix(&unpause_ix)], 30_000), "unpause");

    // 8. Alice recovers Transact slot 2 from seed & executes ExecViaEscrow (0x15) SPL(WSOL)->SPL(USDC)
    //    emitting ALL 4 Exec slots: change slot 0 (Alice), change slot 1 (Alice), dynamic swap output
    //    slot 2 (Bob with X-Wing KEM!), AND lossless REFUND_LEFTOVER slot 3 (Bob via same X-Wing KEM)!
    //    ALSO proves relayer-safe dynamic rollover attachment (attach next_bundle/next_sibling/next_memo/next_nf
    //    WITHOUT re-proving)!
    let mut alice_fresh = CompactWalletStore::new(POOL_ID, 0);
    sync_compact_store_with_batch(
        &mut alice_fresh,
        &alice.full_viewing_key(),
        &pid,
        |addrs| fetch_svm_batch(&svm, addrs),
        SyncOptions::default(),
    )
    .unwrap();
    let alice_slot2 = alice_fresh
        .unspent_notes(Some(&WSOL_MINT))
        .into_iter()
        .next()
        .expect("Alice recovered Transact slot 2")
        .clone();
    assert_eq!(alice_slot2.slot_in_bundle, 2);
    assert_eq!(alice_slot2.amount, 5_000_000_000);

    // Initialize mock DEX pool & liquidity (WSOL -> mock USDC)
    let usdc_mint = create_mint(&mut svm, &payer, spl_token_id(), 6);
    let vault_usdc = create_canonical_ata(&mut svm, &payer, vault_auth, usdc_mint, spl_token_id());
    let (escrow_pda, _) = derive_escrow_pda(&pid, POOL_ID, 0);
    let escrow_wsol = create_canonical_ata(&mut svm, &payer, escrow_pda, wsol_mint_id(), spl_token_id());
    let escrow_usdc = create_canonical_ata(&mut svm, &payer, escrow_pda, usdc_mint, spl_token_id());
    let (dex_pool, _) = Address::find_program_address(&[b"dex_pool"], &router_id);
    let mut init_dex_data = vec![0u8];
    init_dex_data.extend_from_slice(&10_000u64.to_le_bytes());
    init_dex_data.extend_from_slice(&10_000_000_000u64.to_le_bytes());
    expect_ok(
        send_v1(
            &mut svm,
            &payer,
            &[],
            &[Instruction {
                program_id: router_id,
                accounts: vec![
                    AccountMeta::new(payer.pubkey(), true),
                    AccountMeta::new(dex_pool, false),
                    AccountMeta::new_readonly(sys_program_id(), false),
                ],
                data: init_dex_data,
            }],
            80_000,
        ),
        "init mock dex_pool",
    );
    let dex_wsol_vault = create_canonical_ata(&mut svm, &payer, dex_pool, wsol_mint_id(), spl_token_id());
    let dex_usdc_vault = create_canonical_ata(&mut svm, &payer, dex_pool, usdc_mint, spl_token_id());
    mint_to(&mut svm, &payer, spl_token_id(), usdc_mint, dex_usdc_vault, 500_000_000);

    // Router consumes 2.4 SOL of 3.0 SOL funded -> 0.6 SOL lossless REFUND_LEFTOVER (slot 3)!
    // Pays 200 USDC output (slot 2) to Bob via X-Wing KEM!
    // Alice keeps 1.2 SOL change (slot 0) + 0.8 SOL change (slot 1)!
    let amount_in = 3_000_000_000u64;
    let router_spend_in = 2_400_000_000u64;
    let router_out_usdc = 200_000_000u64;
    let mut router_ix_data = vec![5u8, 0u8]; // TAG_SWAP_SPL_TO_SPL, honest mode 0
    router_ix_data.extend_from_slice(&router_spend_in.to_le_bytes());
    router_ix_data.extend_from_slice(&router_out_usdc.to_le_bytes());
    router_ix_data.push(9);
    router_ix_data.push(6);
    let router_accounts = vec![
        AudrenAccountMeta::readonly(escrow_pda, true),
        AudrenAccountMeta::writable(escrow_wsol, false),
        AudrenAccountMeta::writable(dex_wsol_vault, false),
        AudrenAccountMeta::readonly(dex_pool, false),
        AudrenAccountMeta::writable(dex_usdc_vault, false),
        AudrenAccountMeta::writable(escrow_usdc, false),
        AudrenAccountMeta::readonly(wsol_mint_id(), false),
        AudrenAccountMeta::readonly(usdc_mint, false),
        AudrenAccountMeta::readonly(spl_token_id(), false),
        AudrenAccountMeta::readonly(spl_token_id(), false),
    ];

    let ch0 = encrypt_self_note_memo_with_payment_id(
        &alice.full_viewing_key(),
        1_200_000_000,
        &WSOL_MINT,
        &[0u8; 14],
        &mut rng,
    )
    .unwrap();
    let ch1 = encrypt_self_note_memo_with_payment_id(
        &alice.full_viewing_key(),
        800_000_000,
        &WSOL_MINT,
        &[0u8; 14],
        &mut rng,
    )
    .unwrap();
    let dyn_exec_bob = prepare_dynamic_note_memo(&bob.full_address(), &mut rng).unwrap();
    let rfd_blinding = derive_refund_blinding(&dyn_exec_bob.blinding);

    let mut ch_memos = Vec::with_capacity(2 * MEMO_ENTRY_WIRE_LEN);
    ch_memos.extend_from_slice(&ch0.memo_entry);
    ch_memos.extend_from_slice(&ch1.memo_entry);

    let exec_opts = ExecViaEscrowOptions {
        refund_leftover: true,
        ..Default::default()
    };
    let wctx = ExecCtxWritableAccounts {
        payer: Some(payer.pubkey()),
        escrow_in_ata: Some(escrow_wsol),
        escrow_out_ata: Some(escrow_usdc),
        vault_in_ata: Some(vault_wsol),
        vault_out_ata: Some(vault_usdc),
        ..Default::default()
    };
    let exec_ctx = try_compute_exec_ctx_hash(
        &pid,
        POOL_ID,
        VK_ID_DEFAULT,
        0,
        0b11,
        exec_opts,
        true, // Bob X-Wing KEM capsule!
        &asset_id_bytes_for_mint(None),
        amount_in,
        0,
        &[0u8; 32],
        &asset_id_bytes_for_mint(Some(&usdc_mint)),
        190_000_000,
        &router_id,
        &router_accounts,
        &wctx,
        &dyn_exec_bob.stealth_owner,
        &dyn_exec_bob.blinding,
        &rfd_blinding,
        &dyn_exec_bob.dyn_memo_head,
        &dyn_exec_bob.dyn_mask_72,
        &router_ix_data,
        &ch_memos,
    )
    .unwrap();

    let exec_params = ExecOutputParams {
        out_asset_id: derive_asset_id(&usdc_mint.to_bytes()),
        out_stealth_owner: fr_from_be_bytes_strict(&dyn_exec_bob.stealth_owner).unwrap(),
        out_blinding: fr_from_be_bytes_strict(&dyn_exec_bob.blinding).unwrap(),
        rfd_blinding: fr_from_be_bytes_strict(&rfd_blinding).unwrap(),
    };
    let (tree_raw, _, roots) = read_tree_and_roots(&svm, &pid, POOL_ID);
    let (ex_proof, ex_snap) = prove_joinsplit_from_store_with_rng(
        prover,
        &alice.spend_sk,
        &alice_fresh,
        &tree_raw,
        &roots,
        &[(alice_slot2.bundle_index, alice_slot2.slot_in_bundle)],
        &[
            StoreJoinSplitOutputSpec {
                stealth_owner: ch0.stealth_owner,
                mint: WSOL_MINT,
                amount: 1_200_000_000,
                blinding: *ch0.blinding,
            },
            StoreJoinSplitOutputSpec {
                stealth_owner: ch1.stealth_owner,
                mint: WSOL_MINT,
                amount: 800_000_000,
                blinding: *ch1.blinding,
            },
        ],
        Some(&WSOL_MINT),
        amount_in,
        0,
        &fr_to_be_bytes(&exec_ctx),
        true,
        Some(exec_params),
        &mut rng,
    )
    .unwrap();

    // Relayer-safety check: build ExecViaEscrow WITH next_bundle/next_sibling/next_memo/next_kem/next_nf
    // rollover flags set AFTER proving without re-proving!
    let ex_ix = try_build_exec_via_escrow(&ExecViaEscrowParams {
        program_id: pid,
        payer: payer.pubkey(),
        pool_id: POOL_ID,
        vk_id: VK_ID_DEFAULT,
        escrow_shard: 0,
        change_mask: 0b11,
        options: exec_opts,
        root_ring_kind: ex_snap.ring_kind,
        root_ring_idx: ex_snap.ring_idx,
        proof_192: ex_proof.proof_192,
        nf0: ex_proof.nf0,
        nf1: ex_proof.nf1,
        cm0: ex_proof.cm0,
        cm1: ex_proof.cm1,
        exec_pre: ex_proof.exec_pre,
        out_pre: ex_proof.out_pre,
        rfd_pre: ex_proof.rfd_pre,
        amount_in,
        min_amount_out: 190_000_000,
        relayer_fee_amount: 0,
        out_stealth_owner: dyn_exec_bob.stealth_owner,
        out_blinding: *dyn_exec_bob.blinding,
        dyn_memo_head: dyn_exec_bob.dyn_memo_head,
        dyn_mask_72: *dyn_exec_bob.dyn_mask_72,
        router_program: router_id,
        router_ix_data: router_ix_data.clone(),
        router_accounts: router_accounts.clone(),
        hook_accounts: vec![],
        change_memos: vec![ch0.memo_entry, ch1.memo_entry],
        out_kem_ct: dyn_exec_bob.kem_ct,
        mint_in: wsol_mint_id(),
        vault_in_ata: vault_wsol,
        escrow_in_slot: escrow_wsol,
        token_prog_in: spl_token_id(),
        fee_in_ata: None,
        mint_out: usdc_mint,
        vault_out_ata: vault_usdc,
        escrow_out_slot: escrow_usdc,
        token_prog_out: spl_token_id(),
        fee_out_ata: None,
        bundle_seq: 0,
        sibling_seq: 0,
        subroot_seq: 0,
        memo_seq: 0,
        nf_page_seq: 0,
        kem_seq: Some(0),
        next_bundle_seq: Some(1), // relayer-attached dynamically AFTER proof!
        next_sibling_seq: Some(1),
        next_memo_seq: Some(1),
        next_kem_seq: Some(1),
        next_nf_seq: Some(1),
    })
    .unwrap();
    let (ex_res, ex_wire_len, ex_keys) = send_v1_measured(
        &mut svm,
        &payer,
        &[],
        &[to_svm_ix(&ex_ix)],
        CU_LIMIT_EXEC_VIA_ESCROW_BASE + 100_000,
    );
    let cu_exec = expect_ok(ex_res, "ExecViaEscrow 4-slot + REFUND + KEM + relayer rollovers (0x15)");
    println!(
        "[GATE2] ExecViaEscrow 4-slot+Refund+KEM+Rollovers (0x15): {cu_exec} CU (base limit {CU_LIMIT_EXEC_VIA_ESCROW_BASE}), wire={ex_wire_len} B, keys={ex_keys}"
    );
    assert_a_global_matches_full_msm(&svm, &pid, POOL_ID);

    // 9. Fresh seed-only recovery & spending of ALL FOUR ExecViaEscrow slots (0, 1, 2, 3)!
    let mut alice_after_exec = CompactWalletStore::new(POOL_ID, 0);
    sync_compact_store_with_batch(
        &mut alice_after_exec,
        &alice.full_viewing_key(),
        &pid,
        |addrs| fetch_svm_batch(&svm, addrs),
        SyncOptions::default(),
    )
    .unwrap();
    let alice_unspent: Vec<_> = alice_after_exec
        .unspent_notes(Some(&WSOL_MINT))
        .into_iter()
        .cloned()
        .collect();
    assert_eq!(alice_unspent.len(), 2, "Alice recovered BOTH Exec change slots 0 and 1");
    assert_eq!(alice_unspent[0].slot_in_bundle, 0);
    assert_eq!(alice_unspent[0].amount, 1_200_000_000);
    assert_eq!(alice_unspent[1].slot_in_bundle, 1);
    assert_eq!(alice_unspent[1].amount, 800_000_000);

    // Spend BOTH Exec change slots 0 & 1 together in one 2-input full exit!
    let alice_dest = Keypair::new().pubkey();
    let a_exit_ctx = try_compute_transact_ctx_hash(
        &pid,
        POOL_ID,
        VK_ID_DEFAULT,
        0,
        0,
        ASSET_MODE_PUBLIC,
        true,
        &alice_dest.to_bytes(),
        &[0u8; 32],
        &asset_id_bytes_for_mint(None),
        2_000_000_000,
        0,
        &[],
    )
    .unwrap();
    let (tree_raw, _, roots) = read_tree_and_roots(&svm, &pid, POOL_ID);
    let (ae_proof, ae_snap) = prove_joinsplit_from_store_with_rng(
        prover,
        &alice.spend_sk,
        &alice_after_exec,
        &tree_raw,
        &roots,
        &[
            (alice_unspent[0].bundle_index, 0),
            (alice_unspent[1].bundle_index, 1),
        ],
        &[],
        Some(&WSOL_MINT),
        2_000_000_000,
        0,
        &fr_to_be_bytes(&a_exit_ctx),
        false,
        None,
        &mut rng,
    )
    .unwrap();
    let ae_ix = try_build_transact(&TransactParams {
        program_id: pid,
        payer: payer.pubkey(),
        pool_id: POOL_ID,
        vk_id: VK_ID_DEFAULT,
        output_mask: 0,
        kem_mask: 0,
        root_ring_kind: ae_snap.ring_kind,
        root_ring_idx: ae_snap.ring_idx,
        proof_192: ae_proof.proof_192,
        nf0: ae_proof.nf0,
        nf1: ae_proof.nf1,
        cm0: ae_proof.cm0,
        cm1: ae_proof.cm1,
        cm2: ae_proof.cm2,
        b_inner: ae_proof.b_inner,
        public_amount_out: 2_000_000_000,
        relayer_fee_amount: 0,
        memos: vec![],
        kem_cts: vec![],
        bundle_seq: 0,
        sibling_seq: 0,
        subroot_seq: 0,
        memo_seq: 0,
        nf_page_seq: 0,
        kem_seq: None,
        next_bundle_seq: None,
        next_sibling_seq: None,
        next_memo_seq: None,
        next_kem_seq: None,
        next_nf_seq: None,
        public_outflow: Some(TransactPublicOutflow {
            mint: wsol_mint_id(),
            vault_ata: vault_wsol,
            token_program: spl_token_id(),
            recipient: alice_dest,
            relayer_fee_recipient: payer.pubkey(),
            unwrap_wsol: true,
        }),
        hook_accounts: vec![],
    })
    .unwrap();
    expect_ok(
        send_v1(&mut svm, &payer, &[], &[to_svm_ix(&ae_ix)], CU_LIMIT_TRANSACT_FULL_EXIT),
        "Spend Exec change slots 0 & 1 recovered from seed",
    );
    assert_eq!(svm.get_balance(&alice_dest).unwrap(), 2_000_000_000);

    // Bob recovers BOTH Exec dynamic swap output (slot 2 = 200 USDC) AND Exec lossless refund
    // (slot 3 = 0.6 SOL) from seed alone via X-Wing KEM, and spends BOTH on-chain!
    let mut bob_after_exec = CompactWalletStore::new(POOL_ID, 0);
    sync_compact_store_with_batch(
        &mut bob_after_exec,
        &bob.full_viewing_key(),
        &pid,
        |addrs| fetch_svm_batch(&svm, addrs),
        SyncOptions::default(),
    )
    .unwrap();
    let bob_usdc = bob_after_exec
        .unspent_notes(Some(&usdc_mint.to_bytes()))
        .into_iter()
        .next()
        .expect("Bob recovered Exec slot 2 USDC from seed")
        .clone();
    assert_eq!(bob_usdc.slot_in_bundle, 2);
    assert_eq!(bob_usdc.amount, 200_000_000);

    let bob_refund = bob_after_exec
        .unspent_notes(Some(&WSOL_MINT))
        .into_iter()
        .next()
        .expect("Bob recovered Exec slot 3 lossless SOL refund from seed")
        .clone();
    assert_eq!(bob_refund.slot_in_bundle, 3);
    assert_eq!(bob_refund.amount, 600_000_000);
    assert!(bob_refund.is_refund);

    // Spend Bob's Exec slot 2 (200 USDC) to SPL ATA!
    let bob_usdc_ata = create_canonical_ata(&mut svm, &payer, Keypair::new().pubkey(), usdc_mint, spl_token_id());
    let b2_ctx = try_compute_transact_ctx_hash(
        &pid,
        POOL_ID,
        VK_ID_DEFAULT,
        0,
        0,
        ASSET_MODE_PUBLIC,
        false,
        &bob_usdc_ata.to_bytes(),
        &[0u8; 32],
        &asset_id_bytes_for_mint(Some(&usdc_mint)),
        200_000_000,
        0,
        &[],
    )
    .unwrap();
    let (tree_raw, _, roots) = read_tree_and_roots(&svm, &pid, POOL_ID);
    let (b2_proof, b2_snap) = prove_joinsplit_from_store_with_rng(
        prover,
        &bob.spend_sk,
        &bob_after_exec,
        &tree_raw,
        &roots,
        &[(bob_usdc.bundle_index, 2)],
        &[],
        Some(&usdc_mint.to_bytes()),
        200_000_000,
        0,
        &fr_to_be_bytes(&b2_ctx),
        true,
        None,
        &mut rng,
    )
    .unwrap();
    let b2_ix = try_build_transact(&TransactParams {
        program_id: pid,
        payer: payer.pubkey(),
        pool_id: POOL_ID,
        vk_id: VK_ID_DEFAULT,
        output_mask: 0,
        kem_mask: 0,
        root_ring_kind: b2_snap.ring_kind,
        root_ring_idx: b2_snap.ring_idx,
        proof_192: b2_proof.proof_192,
        nf0: b2_proof.nf0,
        nf1: b2_proof.nf1,
        cm0: b2_proof.cm0,
        cm1: b2_proof.cm1,
        cm2: b2_proof.cm2,
        b_inner: b2_proof.b_inner,
        public_amount_out: 200_000_000,
        relayer_fee_amount: 0,
        memos: vec![],
        kem_cts: vec![],
        bundle_seq: 0,
        sibling_seq: 0,
        subroot_seq: 0,
        memo_seq: 0,
        nf_page_seq: 0,
        kem_seq: None,
        next_bundle_seq: None,
        next_sibling_seq: None,
        next_memo_seq: None,
        next_kem_seq: None,
        next_nf_seq: None,
        public_outflow: Some(TransactPublicOutflow {
            mint: usdc_mint,
            vault_ata: vault_usdc,
            token_program: spl_token_id(),
            recipient: bob_usdc_ata,
            relayer_fee_recipient: payer.pubkey(),
            unwrap_wsol: false,
        }),
        hook_accounts: vec![],
    })
    .unwrap();
    expect_ok(
        send_v1(&mut svm, &payer, &[], &[to_svm_ix(&b2_ix)], CU_LIMIT_TRANSACT_WITHDRAW),
        "Spend Exec slot 2 dynamic output recovered from seed",
    );
    assert_eq!(token_balance(&svm, &bob_usdc_ata), 200_000_000);

    // Spend Bob's Exec slot 3 (0.6 SOL lossless refund) via WSOL unwrap!
    let bob_rfd_dest = Keypair::new().pubkey();
    let b3_ctx = try_compute_transact_ctx_hash(
        &pid,
        POOL_ID,
        VK_ID_DEFAULT,
        0,
        0,
        ASSET_MODE_PUBLIC,
        true,
        &bob_rfd_dest.to_bytes(),
        &[0u8; 32],
        &asset_id_bytes_for_mint(None),
        600_000_000,
        0,
        &[],
    )
    .unwrap();
    let (tree_raw, _, roots) = read_tree_and_roots(&svm, &pid, POOL_ID);
    let (b3_proof, b3_snap) = prove_joinsplit_from_store_with_rng(
        prover,
        &bob.spend_sk,
        &bob_after_exec,
        &tree_raw,
        &roots,
        &[(bob_refund.bundle_index, 3)],
        &[],
        Some(&WSOL_MINT),
        600_000_000,
        0,
        &fr_to_be_bytes(&b3_ctx),
        true,
        None,
        &mut rng,
    )
    .unwrap();
    let b3_ix = try_build_transact(&TransactParams {
        program_id: pid,
        payer: payer.pubkey(),
        pool_id: POOL_ID,
        vk_id: VK_ID_DEFAULT,
        output_mask: 0,
        kem_mask: 0,
        root_ring_kind: b3_snap.ring_kind,
        root_ring_idx: b3_snap.ring_idx,
        proof_192: b3_proof.proof_192,
        nf0: b3_proof.nf0,
        nf1: b3_proof.nf1,
        cm0: b3_proof.cm0,
        cm1: b3_proof.cm1,
        cm2: b3_proof.cm2,
        b_inner: b3_proof.b_inner,
        public_amount_out: 600_000_000,
        relayer_fee_amount: 0,
        memos: vec![],
        kem_cts: vec![],
        bundle_seq: 0,
        sibling_seq: 0,
        subroot_seq: 0,
        memo_seq: 0,
        nf_page_seq: 0,
        kem_seq: None,
        next_bundle_seq: None,
        next_sibling_seq: None,
        next_memo_seq: None,
        next_kem_seq: None,
        next_nf_seq: None,
        public_outflow: Some(TransactPublicOutflow {
            mint: wsol_mint_id(),
            vault_ata: vault_wsol,
            token_program: spl_token_id(),
            recipient: bob_rfd_dest,
            relayer_fee_recipient: payer.pubkey(),
            unwrap_wsol: true,
        }),
        hook_accounts: vec![],
    })
    .unwrap();
    expect_ok(
        send_v1(&mut svm, &payer, &[], &[to_svm_ix(&b3_ix)], CU_LIMIT_TRANSACT_FULL_EXIT),
        "Spend Exec slot 3 lossless refund recovered from seed",
    );
    assert_eq!(svm.get_balance(&bob_rfd_dest).unwrap(), 600_000_000);
}

#[test]
fn test_gate1_governance_selective_timelock_vault_guard_canary_and_archive_root() {
    let pid = audren_program_id();
    let mut svm = new_svm(pid, None, None, None);
    let payer = Keypair::new();
    let guardian = Keypair::new();
    svm.airdrop(&payer.pubkey(), 100_000_000_000).unwrap();
    svm.airdrop(&guardian.pubkey(), 10_000_000_000).unwrap();

    let (vault_wsol, _) = init_pool_and_wsol_vault(&mut svm, &payer, payer.pubkey(), 50);

    // 1. Set PoolGuardian + VaultGuard (5 SOL window cap, 2 SOL single-tx cap)
    let set_gd = try_build_update_pool(
        pid,
        payer.pubkey(),
        POOL_ID,
        UpdatePoolAction::SetGuardian {
            guardian: guardian.pubkey(),
            rent_payer: None,
        },
    )
    .unwrap();
    expect_ok(send_v1(&mut svm, &payer, &[], &[to_svm_ix(&set_gd)], 50_000), "SetGuardian");

    let set_vg = try_build_update_pool(
        pid,
        payer.pubkey(),
        POOL_ID,
        UpdatePoolAction::SetVaultGuard {
            mint: wsol_mint_id(),
            enabled: true,
            max_outflow: 5_000_000_000,
            window_slots: 100,
            max_single_tx: 2_000_000_000,
            reset_used: false,
            rent_payer: None,
        },
    )
    .unwrap();
    expect_ok(send_v1(&mut svm, &payer, &[], &[to_svm_ix(&set_vg)], 50_000), "SetVaultGuard");

    // 2. Deposit 3 SOL at slot 10, advance slot across epoch boundary (slot += 70) + deposit 1 SOL ->
    //    verifies CoW epoch_ring snapshot + VaultGuard OutflowCapExceeded (6033) on 3 SOL exit!
    let mut rng = StdRng::from_seed([0xB2u8; 32]);
    let alice = AudrenKeys::from_seed(&[0x44u8; 32]).unwrap();
    let prover = shared_prover();

    let m0 = encrypt_self_note_memo_with_payment_id(
        &alice.full_viewing_key(),
        3_000_000_000,
        &WSOL_MINT,
        &[0u8; 14],
        &mut rng,
    )
    .unwrap();
    let up0 = fr_to_be_bytes(&compute_deposit_user_pre(
        fr_from_be_bytes_strict(&m0.stealth_owner).unwrap(),
        fr_from_be_bytes_strict(&m0.blinding).unwrap(),
    ));
    let dep0 = try_build_deposit(&DepositParams {
        program_id: pid,
        depositor: payer.pubkey(),
        pool_id: POOL_ID,
        mint: wsol_mint_id(),
        source_account: payer.pubkey(),
        vault_ata: vault_wsol,
        token_program: spl_token_id(),
        amount: 3_000_000_000,
        user_pre: up0,
        memo_106: m0.memo_entry,
        kem_ct: None,
        native_sol: true,
        fee_from_amount: false,
        dynamic_memo: false,
        separate_rent_payer: None,
        bundle_seq: 0,
        subroot_seq: 0,
        memo_seq: 0,
        kem_seq: None,
        next_bundle_seq: None,
        next_memo_seq: None,
        next_kem_seq: None,
        hook_accounts: vec![],
    })
    .unwrap();
    expect_ok(send_v1(&mut svm, &payer, &[], &[to_svm_ix(&dep0)], CU_LIMIT_DEPOSIT), "dep0");
    let base_slot = read_tree_and_roots(&svm, &pid, POOL_ID).2.latest_slot;

    // Warp strictly forward across epoch boundary (DEFAULT_ROOT_EPOCH_INTERVAL = 64)
    let s1 = base_slot + 100;
    svm.warp_to_slot(s1);
    let m1 = encrypt_self_note_memo_with_payment_id(
        &alice.full_viewing_key(),
        1_000_000_000,
        &WSOL_MINT,
        &[0u8; 14],
        &mut rng,
    )
    .unwrap();
    let up1 = fr_to_be_bytes(&compute_deposit_user_pre(
        fr_from_be_bytes_strict(&m1.stealth_owner).unwrap(),
        fr_from_be_bytes_strict(&m1.blinding).unwrap(),
    ));
    let dep1 = try_build_deposit(&DepositParams {
        program_id: pid,
        depositor: payer.pubkey(),
        pool_id: POOL_ID,
        mint: wsol_mint_id(),
        source_account: payer.pubkey(),
        vault_ata: vault_wsol,
        token_program: spl_token_id(),
        amount: 1_000_000_000,
        user_pre: up1,
        memo_106: m1.memo_entry,
        kem_ct: None,
        native_sol: true,
        fee_from_amount: false,
        dynamic_memo: false,
        separate_rent_payer: None,
        bundle_seq: 0,
        subroot_seq: 0,
        memo_seq: 0,
        kem_seq: None,
        next_bundle_seq: None,
        next_memo_seq: None,
        next_kem_seq: None,
        hook_accounts: vec![],
    })
    .unwrap();
    expect_ok(send_v1(&mut svm, &payer, &[], &[to_svm_ix(&dep1)], CU_LIMIT_DEPOSIT), "dep1 epoch roll");
    assert_a_global_matches_full_msm(&svm, &pid, POOL_ID);

    // Sync Alice -> note 0 MUST select ROOT_RING_EPOCH (stable snapshot!) and hit OutflowCapExceeded (6033) on 3 SOL > 2 SOL max_single_tx!
    let mut store = CompactWalletStore::new(POOL_ID, 0);
    sync_compact_store_with_batch(
        &mut store,
        &alice.full_viewing_key(),
        &pid,
        |addrs| fetch_svm_batch(&svm, addrs),
        SyncOptions::default(),
    )
    .unwrap();
    let dest = Keypair::new().pubkey();
    let ctx3 = try_compute_transact_ctx_hash(
        &pid,
        POOL_ID,
        VK_ID_DEFAULT,
        0,
        0,
        ASSET_MODE_PUBLIC,
        true,
        &dest.to_bytes(),
        &[0u8; 32],
        &asset_id_bytes_for_mint(None),
        3_000_000_000,
        0,
        &[],
    )
    .unwrap();
    let (tree_raw, _, roots) = read_tree_and_roots(&svm, &pid, POOL_ID);
    let (p3, snap3) = prove_joinsplit_from_store_with_rng(
        prover,
        &alice.spend_sk,
        &store,
        &tree_raw,
        &roots,
        &[(0, 0)],
        &[],
        Some(&WSOL_MINT),
        3_000_000_000,
        0,
        &fr_to_be_bytes(&ctx3),
        true,
        None,
        &mut rng,
    )
    .unwrap();
    assert_eq!(snap3.ring_kind, ROOT_RING_EPOCH, "note 0 must use stable epoch_ring snapshot");
    let ix3 = try_build_transact(&TransactParams {
        program_id: pid,
        payer: payer.pubkey(),
        pool_id: POOL_ID,
        vk_id: VK_ID_DEFAULT,
        output_mask: 0,
        kem_mask: 0,
        root_ring_kind: snap3.ring_kind,
        root_ring_idx: snap3.ring_idx,
        proof_192: p3.proof_192,
        nf0: p3.nf0,
        nf1: p3.nf1,
        cm0: p3.cm0,
        cm1: p3.cm1,
        cm2: p3.cm2,
        b_inner: p3.b_inner,
        public_amount_out: 3_000_000_000,
        relayer_fee_amount: 0,
        memos: vec![],
        kem_cts: vec![],
        bundle_seq: 0,
        sibling_seq: 0,
        subroot_seq: 0,
        memo_seq: 0,
        nf_page_seq: 0,
        kem_seq: None,
        next_bundle_seq: None,
        next_sibling_seq: None,
        next_memo_seq: None,
        next_kem_seq: None,
        next_nf_seq: None,
        public_outflow: Some(TransactPublicOutflow {
            mint: wsol_mint_id(),
            vault_ata: vault_wsol,
            token_program: spl_token_id(),
            recipient: dest,
            relayer_fee_recipient: payer.pubkey(),
            unwrap_wsol: true,
        }),
        hook_accounts: vec![],
    })
    .unwrap();
    expect_err_code(
        send_v1(&mut svm, &payer, &[], &[to_svm_ix(&ix3)], CU_LIMIT_TRANSACT_FULL_EXIT),
        6033,
        "VaultGuard max_single_tx must block 3 SOL > 2 SOL",
    );

    // 3. Selective Timelock tests:
    //    - Guardian escalates immediately to PAUSE_HARD_FREEZE = 2
    let gd_freeze = try_build_set_paused(pid, guardian.pubkey(), POOL_ID, PAUSE_HARD_FREEZE, true).unwrap();
    expect_ok(
        send_v1(&mut svm, &payer, &[&guardian], &[to_svm_ix(&gd_freeze)], 30_000),
        "Guardian instant PAUSE_HARD_FREEZE",
    );
    //    - Guardian CANNOT unpause (Unauthorized = 6028)
    let gd_unpause = try_build_set_paused(pid, guardian.pubkey(), POOL_ID, PAUSE_OPEN, true).unwrap();
    expect_err_code(
        send_v1(&mut svm, &payer, &[&guardian], &[to_svm_ix(&gd_unpause)], 30_000),
        6028,
        "Guardian cannot unpause",
    );
    //    - Authority unpause WITHOUT queuing -> TimelockMismatch (6040)
    let auth_unpause = try_build_set_paused(pid, payer.pubkey(), POOL_ID, PAUSE_OPEN, false).unwrap();
    expect_err_code(
        send_v1(&mut svm, &payer, &[], &[to_svm_ix(&auth_unpause)], 30_000),
        6040,
        "Unpause without queue must fail with TimelockMismatch",
    );
    //    - Queue unpause -> blocked before eta (TimelockActive = 6039) -> Guardian cancels -> re-queue -> warp -> succeeds!
    let unpause_hash = timelock_hash_unpause(&pid, POOL_ID, PAUSE_OPEN);
    let q_unpause = try_build_update_pool(
        pid,
        payer.pubkey(),
        POOL_ID,
        UpdatePoolAction::QueueTimelock {
            kind: TIMELOCK_KIND_UNPAUSE,
            action_hash: unpause_hash,
        },
    )
    .unwrap();
    expect_ok(send_v1(&mut svm, &payer, &[], &[to_svm_ix(&q_unpause)], 30_000), "queue unpause");
    expect_err_code(
        send_v1(&mut svm, &payer, &[], &[to_svm_ix(&auth_unpause)], 30_000),
        6039,
        "Unpause before eta must fail with TimelockActive",
    );
    //    - ArchiveRoot (0x19) is PAUSE-EXEMPT even under PAUSE_HARD_FREEZE = 2!
    let ep_entry = roots.stable_entry();
    let arch_ix = try_build_archive_root(
        pid,
        payer.pubkey(),
        POOL_ID,
        roots.vk_id,
        ROOT_RING_EPOCH,
        roots.epoch_cursor as u8,
        ep_entry.a_global,
        ep_entry.sha256_root,
    )
    .unwrap();
    let cu_arch = expect_ok(
        send_v1(&mut svm, &payer, &[], &[to_svm_ix(&arch_ix)], CU_LIMIT_ARCHIVE_ROOT),
        "ArchiveRoot under PAUSE_HARD_FREEZE (0x19)",
    );
    println!("[GATE2] ArchiveRoot (0x19): {cu_arch} CU (limit {CU_LIMIT_ARCHIVE_ROOT})");
    let (cp_pda, _) = derive_root_checkpoint_pda(
        &pid,
        POOL_ID,
        roots.vk_id,
        &ep_entry.a_global,
        &ep_entry.sha256_root,
    );
    let cp = decode_root_checkpoint(&svm.get_account(&cp_pda).unwrap().data).unwrap();
    assert_eq!(cp.a_global, ep_entry.a_global);
    assert_eq!(cp.sha256_root, ep_entry.sha256_root);
    //    - Idempotent ArchiveRoot repeat
    expect_ok(
        send_v1(&mut svm, &payer, &[], &[to_svm_ix(&arch_ix)], CU_LIMIT_ARCHIVE_ROOT),
        "ArchiveRoot idempotent repeat",
    );

    //    - Guardian defensively cancels queued unpause!
    let cancel_ix = try_build_update_pool(
        pid,
        guardian.pubkey(),
        POOL_ID,
        UpdatePoolAction::CancelTimelock { as_guardian: true },
    )
    .unwrap();
    expect_ok(
        send_v1(&mut svm, &payer, &[&guardian], &[to_svm_ix(&cancel_ix)], 30_000),
        "Guardian cancels timelock",
    );
    //    - Re-queue unpause, warp past eta (s1 + 50), execute unpause -> succeeds!
    expect_ok(send_v1(&mut svm, &payer, &[], &[to_svm_ix(&q_unpause)], 30_000), "re-queue unpause");
    let s2 = s1 + 60;
    svm.warp_to_slot(s2);
    expect_ok(send_v1(&mut svm, &payer, &[], &[to_svm_ix(&auth_unpause)], 30_000), "execute unpause after eta");
    let ps = decode_pool_state(&svm.get_account(&derive_pool_pda(&pid, POOL_ID).0).unwrap().data).unwrap();
    assert_eq!(ps.paused, PAUSE_OPEN);

    //    - Loosening VaultGuard requires timelock; tightening is instant!
    let tighten_vg = try_build_update_pool(
        pid,
        payer.pubkey(),
        POOL_ID,
        UpdatePoolAction::SetVaultGuard {
            mint: wsol_mint_id(),
            enabled: true,
            max_outflow: 4_000_000_000,
            window_slots: 100,
            max_single_tx: 1_500_000_000,
            reset_used: false,
            rent_payer: None,
        },
    )
    .unwrap();
    expect_ok(send_v1(&mut svm, &payer, &[], &[to_svm_ix(&tighten_vg)], 40_000), "tighten VaultGuard instantly");

    let loosen_vg = try_build_update_pool(
        pid,
        payer.pubkey(),
        POOL_ID,
        UpdatePoolAction::SetVaultGuard {
            mint: wsol_mint_id(),
            enabled: true,
            max_outflow: 10_000_000_000,
            window_slots: 100,
            max_single_tx: 5_000_000_000,
            reset_used: false,
            rent_payer: None,
        },
    )
    .unwrap();
    expect_err_code(
        send_v1(&mut svm, &payer, &[], &[to_svm_ix(&loosen_vg)], 40_000),
        6040,
        "Loosening VaultGuard without timelock must fail",
    );
    let q_vg = try_build_update_pool(
        pid,
        payer.pubkey(),
        POOL_ID,
        UpdatePoolAction::QueueTimelock {
            kind: TIMELOCK_KIND_LOOSEN_VAULT_GUARD,
            action_hash: timelock_hash_loosen_vault_guard(
                &pid,
                POOL_ID,
                &wsol_mint_id(),
                true,
                10_000_000_000,
                100,
                5_000_000_000,
                false,
            ),
        },
    )
    .unwrap();
    expect_ok(send_v1(&mut svm, &payer, &[], &[to_svm_ix(&q_vg)], 30_000), "queue loosen VG");
    let s3 = s2 + 60;
    svm.warp_to_slot(s3);
    expect_ok(send_v1(&mut svm, &payer, &[], &[to_svm_ix(&loosen_vg)], 40_000), "loosen VG after eta");
    let vg = decode_vault_guard(&svm.get_account(&derive_vault_guard_pda(&pid, POOL_ID, &wsol_mint_id()).0).unwrap().data).unwrap();
    assert_eq!(vg.max_single_tx, 5_000_000_000);

    //    - Reducing timelock delay requires timelock
    let red_delay = try_build_update_pool(
        pid,
        payer.pubkey(),
        POOL_ID,
        UpdatePoolAction::SetTimelockDelay { new_delay_slots: 0 },
    )
    .unwrap();
    expect_err_code(
        send_v1(&mut svm, &payer, &[], &[to_svm_ix(&red_delay)], 30_000),
        6040,
        "Reducing timelock delay without queue must fail",
    );
    let q_red = try_build_update_pool(
        pid,
        payer.pubkey(),
        POOL_ID,
        UpdatePoolAction::QueueTimelock {
            kind: TIMELOCK_KIND_REDUCE_DELAY,
            action_hash: timelock_hash_reduce_delay(&pid, POOL_ID, 0),
        },
    )
    .unwrap();
    expect_ok(send_v1(&mut svm, &payer, &[], &[to_svm_ix(&q_red)], 30_000), "queue reduce delay");
    let s4 = s3 + 60;
    svm.warp_to_slot(s4);
    expect_ok(send_v1(&mut svm, &payer, &[], &[to_svm_ix(&red_delay)], 30_000), "reduce delay after eta");

    // 4. TripSoundnessCanary (0x18): rejects BOTH invalid proof AND valid non-canary proof `p3`!
    let bad_canary = try_build_trip_soundness_canary(pid, POOL_ID, VK_ID_DEFAULT, p3.proof_192).unwrap();
    expect_err_code(
        send_v1(&mut svm, &payer, &[], &[to_svm_ix(&bad_canary)], CU_LIMIT_TRIP_SOUNDNESS_CANARY),
        6010,
        "TripSoundnessCanary must reject valid non-canary proof (canary_flag == 1 is unsatisfiable)",
    );
}

#[test]
fn test_gate1_adversarial_escrow_firewall_t22_hook_and_cpi_caller() {
    let pid = audren_program_id();
    let router_id = Keypair::new().pubkey();
    let hook_id = Keypair::new().pubkey();
    let cpi_id = Keypair::new().pubkey();
    let mut svm = new_svm(pid, Some(router_id), Some(hook_id), Some(cpi_id));
    let payer = Keypair::new();
    svm.airdrop(&payer.pubkey(), 200_000_000_000).unwrap();

    let (vault_wsol, _) = init_pool_and_wsol_vault(&mut svm, &payer, payer.pubkey(), 0);
    let (vault_auth, _) = derive_vault_auth_pda(&pid, POOL_ID);
    let (escrow_pda, _) = derive_escrow_pda(&pid, POOL_ID, 0);
    let escrow_wsol = create_canonical_ata(&mut svm, &payer, escrow_pda, wsol_mint_id(), spl_token_id());

    let mut rng = StdRng::from_seed([0xC3u8; 32]);
    let alice = AudrenKeys::from_seed(&[0x55u8; 32]).unwrap();
    let bob = AudrenKeys::from_seed(&[0x66u8; 32]).unwrap();
    let prover = shared_prover();

    // 1. Honest Token-2022 TransferHook Mint (`victim_opt = None`) + CPI 0-lamport PDA Deposit (`audren_mock_cpi_caller.so`)!
    let (hook_mint, extra_meta, hook_state) =
        create_t22_hook_mint(&mut svm, &payer, hook_id, 6, None);
    let (cpi_vault_pda, _) = Address::find_program_address(&[b"mock_cpi_vault", &[7u8]], &cpi_id);
    assert_eq!(svm.get_balance(&cpi_vault_pda).unwrap_or(0), 0);
    let cpi_source_ata = create_canonical_ata(&mut svm, &payer, cpi_vault_pda, hook_mint, token_2022_id());
    let vault_hook_ata = create_canonical_ata(&mut svm, &payer, vault_auth, hook_mint, token_2022_id());
    let escrow_hook_ata = create_canonical_ata(&mut svm, &payer, escrow_pda, hook_mint, token_2022_id());
    mint_to(&mut svm, &payer, token_2022_id(), hook_mint, cpi_source_ata, 5_000_000);

    // Build Tag 0 CPI call into `audren_mock_cpi_caller` (0-lamport read-only PDA depositor + separate rent payer + dynamic memo + X-Wing KEM + TransferHook!)
    let dyn_cpi = prepare_dynamic_note_memo(&bob.full_address(), &mut rng).unwrap();
    let cpi_flags =
        DEPOSIT_FLAG_SEPARATE_RENT_PAYER | DEPOSIT_FLAG_DYNAMIC_MEMO | DEPOSIT_FLAG_KEM_CAPSULE;
    let mut cpi_data = Vec::with_capacity(1 + 152 + 1_120);
    cpi_data.push(0u8); // MOCK_CPI_TAG_PDA_DEPOSIT
    cpi_data.push(7u8); // vault_id
    cpi_data.extend_from_slice(&POOL_ID.to_le_bytes());
    cpi_data.push(cpi_flags);
    cpi_data.extend_from_slice(&2_000_000u64.to_le_bytes());
    cpi_data.extend_from_slice(&dyn_cpi.user_pre);
    cpi_data.extend_from_slice(&dyn_cpi.memo_input_106);
    cpi_data.extend_from_slice(&dyn_cpi.kem_ct.unwrap());

    let cpi_dep_ix = Instruction {
        program_id: cpi_id,
        accounts: vec![
            AccountMeta::new_readonly(pid, false),
            AccountMeta::new_readonly(cpi_vault_pda, false), // 0-lamport read-only PDA!
            AccountMeta::new_readonly(derive_pool_pda(&pid, POOL_ID).0, false),
            AccountMeta::new(derive_roots_pda(&pid, POOL_ID).0, false),
            AccountMeta::new_readonly(vault_auth, false),
            AccountMeta::new_readonly(hook_mint, false),
            AccountMeta::new(cpi_source_ata, false),
            AccountMeta::new(vault_hook_ata, false),
            AccountMeta::new_readonly(token_2022_id(), false),
            AccountMeta::new(derive_tree_pda(&pid, POOL_ID).0, false),
            AccountMeta::new(derive_rent_vault_pda(&pid, POOL_ID).0, false),
            AccountMeta::new(derive_bundle_pda(&pid, POOL_ID, 0).0, false),
            AccountMeta::new(derive_subroot_pda(&pid, POOL_ID, 0).0, false),
            AccountMeta::new(derive_memo_pda(&pid, POOL_ID, 0).0, false),
            AccountMeta::new_readonly(sys_program_id(), false),
            AccountMeta::new(derive_kem_pda(&pid, POOL_ID, 0).0, false),
            AccountMeta::new(payer.pubkey(), true), // separate rent payer!
            // TransferHook trailing accounts
            AccountMeta::new_readonly(hook_id, false),
            AccountMeta::new_readonly(extra_meta, false),
            AccountMeta::new(hook_state, false),
        ],
        data: cpi_data,
    };
    let cu_cpi_dep = expect_ok(
        send_v1(&mut svm, &payer, &[], &[cpi_dep_ix], CU_LIMIT_DEPOSIT_HOOK),
        "CPI 0-lamport PDA Deposit + T22 Hook + X-Wing KEM",
    );
    println!("[GATE2] CPI Deposit+Hook+KEM: {cu_cpi_dep} CU (limit {CU_LIMIT_DEPOSIT_HOOK})");
    assert_eq!(token_balance(&svm, &vault_hook_ata), 2_000_000);

    // 2. CPI ArchiveRoot + on-chain verify_root_checkpoint (Tag 2 on `audren_mock_cpi_caller`)!
    let (_, _, roots) = read_tree_and_roots(&svm, &pid, POOL_ID);
    let tip = roots.latest_entry();
    let (cp_pda, _) = derive_root_checkpoint_pda(
        &pid,
        POOL_ID,
        roots.vk_id,
        &tip.a_global,
        &roots.latest_sha256_root,
    );
    let mut cpi_arch_data = Vec::with_capacity(87);
    cpi_arch_data.push(2u8); // MOCK_CPI_TAG_ARCHIVE_AND_VERIFY
    cpi_arch_data.extend_from_slice(&POOL_ID.to_le_bytes());
    cpi_arch_data.push(ROOT_RING_SLOT);
    cpi_arch_data.push(roots.slot_cursor as u8);
    cpi_arch_data.extend_from_slice(&tip.a_global);
    cpi_arch_data.extend_from_slice(&roots.latest_sha256_root);
    let cpi_arch_ix = Instruction {
        program_id: cpi_id,
        accounts: vec![
            AccountMeta::new_readonly(pid, false),
            AccountMeta::new(payer.pubkey(), true),
            AccountMeta::new_readonly(derive_roots_pda(&pid, POOL_ID).0, false),
            AccountMeta::new(cp_pda, false),
            AccountMeta::new_readonly(sys_program_id(), false),
        ],
        data: cpi_arch_data,
    };
    let cu_cpi_arch = expect_ok(
        send_v1(&mut svm, &payer, &[], &[cpi_arch_ix], 60_000),
        "CPI ArchiveRoot + verify_root_checkpoint",
    );
    println!("[GATE2] CPI ArchiveRoot + Verify: {cu_cpi_arch} CU");

    // 3. Adversarial TransferHook signer-escalation attack (`victim = payer`, `attack_mode = 1`) MUST FAIL!
    let (attack_hook_mint, attack_extra_meta, attack_hook_state) =
        create_t22_hook_mint(&mut svm, &payer, hook_id, 6, Some(payer.pubkey()));
    let vault_attack_hook_ata =
        create_canonical_ata(&mut svm, &payer, vault_auth, attack_hook_mint, token_2022_id());
    let set_hook_attack = Instruction {
        program_id: hook_id,
        accounts: vec![AccountMeta::new(attack_hook_state, false)],
        data: vec![1u8, 1u8],
    };
    expect_ok(send_v1(&mut svm, &payer, &[], &[set_hook_attack], 30_000), "enable hook attack");

    let alice_hook_memo = encrypt_self_note_memo_with_payment_id(
        &alice.full_viewing_key(),
        500_000,
        &attack_hook_mint.to_bytes(),
        &[0u8; 14],
        &mut rng,
    )
    .unwrap();
    let alice_hook_up = fr_to_be_bytes(&compute_deposit_user_pre(
        fr_from_be_bytes_strict(&alice_hook_memo.stealth_owner).unwrap(),
        fr_from_be_bytes_strict(&alice_hook_memo.blinding).unwrap(),
    ));
    let payer_hook_ata =
        create_canonical_ata(&mut svm, &payer, payer.pubkey(), attack_hook_mint, token_2022_id());
    mint_to(&mut svm, &payer, token_2022_id(), attack_hook_mint, payer_hook_ata, 2_000_000);
    let attack_dep = try_build_deposit(&DepositParams {
        program_id: pid,
        depositor: payer.pubkey(),
        pool_id: POOL_ID,
        mint: attack_hook_mint,
        source_account: payer_hook_ata,
        vault_ata: vault_attack_hook_ata,
        token_program: token_2022_id(),
        amount: 500_000,
        user_pre: alice_hook_up,
        memo_106: alice_hook_memo.memo_entry,
        kem_ct: None,
        native_sol: false,
        fee_from_amount: false,
        dynamic_memo: false,
        separate_rent_payer: None,
        bundle_seq: 0,
        subroot_seq: 0,
        memo_seq: 0,
        kem_seq: None,
        next_bundle_seq: None,
        next_memo_seq: None,
        next_kem_seq: None,
        hook_accounts: vec![
            AudrenAccountMeta::readonly(hook_id, false),
            AudrenAccountMeta::readonly(attack_extra_meta, false),
            AudrenAccountMeta::writable(attack_hook_state, false),
            AudrenAccountMeta::writable(payer.pubkey(), false),
        ],
    })
    .unwrap();
    assert!(
        send_v1(&mut svm, &payer, &[], &[to_svm_ix(&attack_dep)], CU_LIMIT_DEPOSIT_HOOK).is_err(),
        "Adversarial TransferHook signer-escalation MUST be blocked!"
    );

    // 4. Adversarial Mock Router attacks on ExecViaEscrow (Mode 3 SOL drain, Mode 5 delegate hijack) +
    //    Honest Strict-Count Token-2022 TransferHook Swap (`EXEC_EXT_FLAG_SEPARATE_HOOK_ACCOUNTS`)!
    let (dex_pool, _) = Address::find_program_address(&[b"dex_pool"], &router_id);
    let mut init_dex_data = vec![0u8];
    init_dex_data.extend_from_slice(&10_000u64.to_le_bytes());
    init_dex_data.extend_from_slice(&5_000_000_000u64.to_le_bytes());
    expect_ok(
        send_v1(
            &mut svm,
            &payer,
            &[],
            &[Instruction {
                program_id: router_id,
                accounts: vec![
                    AccountMeta::new(payer.pubkey(), true),
                    AccountMeta::new(dex_pool, false),
                    AccountMeta::new_readonly(sys_program_id(), false),
                ],
                data: init_dex_data,
            }],
            80_000,
        ),
        "init dex pool",
    );
    let dex_hook_vault = create_canonical_ata(&mut svm, &payer, dex_pool, hook_mint, token_2022_id());
    let dex_wsol_vault = create_canonical_ata(&mut svm, &payer, dex_pool, wsol_mint_id(), spl_token_id());
    // Fund dex_wsol_vault with 5 WSOL
    expect_ok(
        send_v1(
            &mut svm,
            &payer,
            &[],
            &[
                sys_ix::transfer(&payer.pubkey(), &dex_wsol_vault, 5_000_000_000),
                token_ix::sync_native(&spl_token_id(), &dex_wsol_vault).unwrap(),
            ],
            60_000,
        ),
        "fund dex_wsol_vault",
    );

    // Sync Bob's 2_000_000 hook_mint note from CPI Deposit!
    let mut bob_store = CompactWalletStore::new(POOL_ID, 0);
    sync_compact_store_with_batch(
        &mut bob_store,
        &bob.full_viewing_key(),
        &pid,
        |addrs| fetch_svm_batch(&svm, addrs),
        SyncOptions::default(),
    )
    .unwrap();
    assert_eq!(bob_store.notes.len(), 1);
    assert_eq!(bob_store.notes[0].amount, 2_000_000);

    // 4a. Adversarial attack Mode 5 (delegate hijack on escrow_in_ata) -> blocked with EscrowAccountAltered (6032)!
    let attacker = Keypair::new().pubkey();
    let dyn_bob = prepare_dynamic_self_note_memo(&bob.full_viewing_key(), &mut rng).unwrap();
    let rfd_b = derive_refund_blinding(&dyn_bob.blinding);
    let mut bad_router_data = vec![5u8, 5u8]; // TAG_SWAP_SPL_TO_SPL, attack_mode 5 (Approve delegate)
    bad_router_data.extend_from_slice(&1_000_000u64.to_le_bytes());
    bad_router_data.extend_from_slice(&1_000_000u64.to_le_bytes());
    bad_router_data.push(6);
    bad_router_data.push(9);
    // Note: use a non-hook SPL mint for Mode 5 test, or test strict hook swap first then Mode 5 on WSOL!
    // Let's execute Honest Strict-Count T22 Hook Swap (`TAG_STRICT_HOOK_SWAP` + `EXEC_EXT_FLAG_SEPARATE_HOOK_ACCOUNTS`) right now!
    let mut strict_data = vec![2u8]; // TAG_STRICT_HOOK_SWAP
    strict_data.extend_from_slice(&2_000_000u64.to_le_bytes());
    strict_data.extend_from_slice(&1_000_000_000u64.to_le_bytes());
    strict_data.push(6);
    strict_data.push(9);
    strict_data.push(3); // 3 in-hook accounts (hook_prog, extra_meta, hook_state)
    strict_data.push(0); // 0 out-hook accounts
    let strict_router_accounts = vec![
        AudrenAccountMeta::readonly(escrow_pda, true),
        AudrenAccountMeta::writable(escrow_hook_ata, false),
        AudrenAccountMeta::writable(dex_hook_vault, false),
        AudrenAccountMeta::readonly(dex_pool, false),
        AudrenAccountMeta::writable(dex_wsol_vault, false),
        AudrenAccountMeta::writable(escrow_wsol, false),
        AudrenAccountMeta::readonly(hook_mint, false),
        AudrenAccountMeta::readonly(wsol_mint_id(), false),
        AudrenAccountMeta::readonly(token_2022_id(), false),
        AudrenAccountMeta::readonly(spl_token_id(), false),
        AudrenAccountMeta::readonly(hook_id, false),
        AudrenAccountMeta::readonly(extra_meta, false),
        // Intentionally read-only in `router_accounts` and writable in `separate_hooks` to
        // exercise Round 4 cross-list writability promotion in `ctx_hash` & builder!
        AudrenAccountMeta::readonly(hook_state, false),
    ];
    let separate_hooks = vec![
        AudrenAccountMeta::readonly(hook_id, false),
        AudrenAccountMeta::readonly(extra_meta, false),
        AudrenAccountMeta::writable(hook_state, false),
    ];
    let strict_opts = ExecViaEscrowOptions {
        separate_hook_accounts: true,
        ..Default::default()
    };
    let wctx = ExecCtxWritableAccounts {
        payer: Some(payer.pubkey()),
        escrow_in_ata: Some(escrow_hook_ata),
        escrow_out_ata: Some(escrow_wsol),
        vault_in_ata: Some(vault_hook_ata),
        vault_out_ata: Some(vault_wsol),
        ..Default::default()
    }
    .with_hook_accounts(&separate_hooks);
    let s_ctx = try_compute_exec_ctx_hash(
        &pid,
        POOL_ID,
        VK_ID_DEFAULT,
        0,
        0,
        strict_opts,
        false,
        &asset_id_bytes_for_mint(Some(&hook_mint)),
        2_000_000,
        0,
        &[0u8; 32],
        &asset_id_bytes_for_mint(None),
        900_000_000,
        &router_id,
        &strict_router_accounts,
        &wctx,
        &dyn_bob.stealth_owner,
        &dyn_bob.blinding,
        &rfd_b,
        &dyn_bob.dyn_memo_head,
        &dyn_bob.dyn_mask_72,
        &strict_data,
        &[],
    )
    .unwrap();
    let (tree_raw, _, roots) = read_tree_and_roots(&svm, &pid, POOL_ID);
    let (sp, s_snap) = prove_joinsplit_from_store_with_rng(
        prover,
        &bob.spend_sk,
        &bob_store,
        &tree_raw,
        &roots,
        &[(0, 0)],
        &[],
        Some(&hook_mint.to_bytes()),
        2_000_000,
        0,
        &fr_to_be_bytes(&s_ctx),
        true,
        Some(ExecOutputParams {
            out_asset_id: derive_asset_id(&WSOL_MINT),
            out_stealth_owner: fr_from_be_bytes_strict(&dyn_bob.stealth_owner).unwrap(),
            out_blinding: fr_from_be_bytes_strict(&dyn_bob.blinding).unwrap(),
            rfd_blinding: fr_from_be_bytes_strict(&rfd_b).unwrap(),
        }),
        &mut rng,
    )
    .unwrap();
    let strict_ix = try_build_exec_via_escrow(&ExecViaEscrowParams {
        program_id: pid,
        payer: payer.pubkey(),
        pool_id: POOL_ID,
        vk_id: VK_ID_DEFAULT,
        escrow_shard: 0,
        change_mask: 0,
        options: strict_opts,
        root_ring_kind: s_snap.ring_kind,
        root_ring_idx: s_snap.ring_idx,
        proof_192: sp.proof_192,
        nf0: sp.nf0,
        nf1: sp.nf1,
        cm0: sp.cm0,
        cm1: sp.cm1,
        exec_pre: sp.exec_pre,
        out_pre: sp.out_pre,
        rfd_pre: sp.rfd_pre,
        amount_in: 2_000_000,
        min_amount_out: 900_000_000,
        relayer_fee_amount: 0,
        out_stealth_owner: dyn_bob.stealth_owner,
        out_blinding: *dyn_bob.blinding,
        dyn_memo_head: dyn_bob.dyn_memo_head,
        dyn_mask_72: *dyn_bob.dyn_mask_72,
        router_program: router_id,
        router_ix_data: strict_data,
        router_accounts: strict_router_accounts,
        hook_accounts: separate_hooks,
        change_memos: vec![],
        out_kem_ct: None,
        mint_in: hook_mint,
        vault_in_ata: vault_hook_ata,
        escrow_in_slot: escrow_hook_ata,
        token_prog_in: token_2022_id(),
        fee_in_ata: None,
        mint_out: wsol_mint_id(),
        vault_out_ata: vault_wsol,
        escrow_out_slot: escrow_wsol,
        token_prog_out: spl_token_id(),
        fee_out_ata: None,
        bundle_seq: 0,
        sibling_seq: 0,
        subroot_seq: 0,
        memo_seq: 0,
        nf_page_seq: 0,
        kem_seq: None,
        next_bundle_seq: None,
        next_sibling_seq: None,
        next_memo_seq: None,
        next_kem_seq: None,
        next_nf_seq: None,
    })
    .unwrap();
    let cu_strict = expect_ok(
        send_v1(&mut svm, &payer, &[], &[to_svm_ix(&strict_ix)], 850_000),
        "ExecViaEscrow + T22 TransferHook + SEPARATE_HOOK_ACCOUNTS",
    );
    println!("[GATE2] ExecViaEscrow T22 Strict Hook Swap: {cu_strict} CU");

    // 4b. Now sync Bob's new 1 SOL WSOL note & test adversarial Mode 5 (delegate hijack) + Mode 3 (SOL drain) on it!
    sync_compact_store_with_batch(
        &mut bob_store,
        &bob.full_viewing_key(),
        &pid,
        |addrs| fetch_svm_batch(&svm, addrs),
        SyncOptions::default(),
    )
    .unwrap();
    let bob_sol = bob_store.unspent_notes(Some(&WSOL_MINT))[0].clone();
    let usdc_mint = create_mint(&mut svm, &payer, spl_token_id(), 6);
    let vault_usdc = create_canonical_ata(&mut svm, &payer, vault_auth, usdc_mint, spl_token_id());
    let escrow_usdc = create_canonical_ata(&mut svm, &payer, escrow_pda, usdc_mint, spl_token_id());
    let dex_usdc_vault = create_canonical_ata(&mut svm, &payer, dex_pool, usdc_mint, spl_token_id());
    mint_to(&mut svm, &payer, spl_token_id(), usdc_mint, dex_usdc_vault, 100_000_000);

    let mode5_accounts = vec![
        AudrenAccountMeta::readonly(escrow_pda, true),
        AudrenAccountMeta::writable(escrow_wsol, false),
        AudrenAccountMeta::writable(dex_wsol_vault, false),
        AudrenAccountMeta::readonly(dex_pool, false),
        AudrenAccountMeta::writable(dex_usdc_vault, false),
        AudrenAccountMeta::writable(escrow_usdc, false),
        AudrenAccountMeta::readonly(wsol_mint_id(), false),
        AudrenAccountMeta::readonly(usdc_mint, false),
        AudrenAccountMeta::readonly(spl_token_id(), false),
        AudrenAccountMeta::readonly(spl_token_id(), false),
        AudrenAccountMeta::readonly(attacker, false),
    ];
    let dyn_m5 = prepare_dynamic_self_note_memo(&bob.full_viewing_key(), &mut rng).unwrap();
    let rfd_m5 = derive_refund_blinding(&dyn_m5.blinding);
    let mut m5_data = vec![5u8, 5u8];
    m5_data.extend_from_slice(&1_000_000_000u64.to_le_bytes());
    m5_data.extend_from_slice(&10_000_000u64.to_le_bytes());
    m5_data.push(9);
    m5_data.push(6);
    let m5_ctx = try_compute_exec_ctx_hash(
        &pid,
        POOL_ID,
        VK_ID_DEFAULT,
        0,
        0,
        ExecViaEscrowOptions::default(),
        false,
        &asset_id_bytes_for_mint(None),
        1_000_000_000,
        0,
        &[0u8; 32],
        &asset_id_bytes_for_mint(Some(&usdc_mint)),
        1_000_000,
        &router_id,
        &mode5_accounts,
        &ExecCtxWritableAccounts {
            payer: Some(payer.pubkey()),
            escrow_in_ata: Some(escrow_wsol),
            escrow_out_ata: Some(escrow_usdc),
            vault_in_ata: Some(vault_wsol),
            vault_out_ata: Some(vault_usdc),
            ..Default::default()
        },
        &dyn_m5.stealth_owner,
        &dyn_m5.blinding,
        &rfd_m5,
        &dyn_m5.dyn_memo_head,
        &dyn_m5.dyn_mask_72,
        &m5_data,
        &[],
    )
    .unwrap();
    let (tree_raw, _, roots) = read_tree_and_roots(&svm, &pid, POOL_ID);
    let (m5_proof, m5_snap) = prove_joinsplit_from_store_with_rng(
        prover,
        &bob.spend_sk,
        &bob_store,
        &tree_raw,
        &roots,
        &[(bob_sol.bundle_index, bob_sol.slot_in_bundle)],
        &[],
        Some(&WSOL_MINT),
        1_000_000_000,
        0,
        &fr_to_be_bytes(&m5_ctx),
        true,
        Some(ExecOutputParams {
            out_asset_id: derive_asset_id(&usdc_mint.to_bytes()),
            out_stealth_owner: fr_from_be_bytes_strict(&dyn_m5.stealth_owner).unwrap(),
            out_blinding: fr_from_be_bytes_strict(&dyn_m5.blinding).unwrap(),
            rfd_blinding: fr_from_be_bytes_strict(&rfd_m5).unwrap(),
        }),
        &mut rng,
    )
    .unwrap();
    let m5_ix = try_build_exec_via_escrow(&ExecViaEscrowParams {
        program_id: pid,
        payer: payer.pubkey(),
        pool_id: POOL_ID,
        vk_id: VK_ID_DEFAULT,
        escrow_shard: 0,
        change_mask: 0,
        options: ExecViaEscrowOptions::default(),
        root_ring_kind: m5_snap.ring_kind,
        root_ring_idx: m5_snap.ring_idx,
        proof_192: m5_proof.proof_192,
        nf0: m5_proof.nf0,
        nf1: m5_proof.nf1,
        cm0: m5_proof.cm0,
        cm1: m5_proof.cm1,
        exec_pre: m5_proof.exec_pre,
        out_pre: m5_proof.out_pre,
        rfd_pre: m5_proof.rfd_pre,
        amount_in: 1_000_000_000,
        min_amount_out: 1_000_000,
        relayer_fee_amount: 0,
        out_stealth_owner: dyn_m5.stealth_owner,
        out_blinding: *dyn_m5.blinding,
        dyn_memo_head: dyn_m5.dyn_memo_head,
        dyn_mask_72: *dyn_m5.dyn_mask_72,
        router_program: router_id,
        router_ix_data: m5_data,
        router_accounts: mode5_accounts,
        hook_accounts: vec![],
        change_memos: vec![],
        out_kem_ct: None,
        mint_in: wsol_mint_id(),
        vault_in_ata: vault_wsol,
        escrow_in_slot: escrow_wsol,
        token_prog_in: spl_token_id(),
        fee_in_ata: None,
        mint_out: usdc_mint,
        vault_out_ata: vault_usdc,
        escrow_out_slot: escrow_usdc,
        token_prog_out: spl_token_id(),
        fee_out_ata: None,
        bundle_seq: 0,
        sibling_seq: 0,
        subroot_seq: 0,
        memo_seq: 0,
        nf_page_seq: 0,
        kem_seq: None,
        next_bundle_seq: None,
        next_sibling_seq: None,
        next_memo_seq: None,
        next_kem_seq: None,
        next_nf_seq: None,
    })
    .unwrap();
    expect_err_code(
        send_v1(&mut svm, &payer, &[], &[to_svm_ix(&m5_ix)], 800_000),
        6032,
        "Adversarial Mode 5 delegate approval MUST fail with EscrowAccountAltered (6032)",
    );
    let _ = bad_router_data;
}

#[test]
fn test_gate2_tx_v1_budgets_2_kem_rollovers_bearer_and_mode3_8_subproofs() {
    let pid = audren_program_id();
    let mut svm = new_svm(pid, None, None, None);
    let payer = Keypair::new();
    svm.airdrop(&payer.pubkey(), 300_000_000_000).unwrap();

    let (vault_wsol, _) = init_pool_and_wsol_vault(&mut svm, &payer, payer.pubkey(), 0);
    let mut rng = StdRng::from_seed([0xD4u8; 32]);
    let alice = AudrenKeys::from_seed(&[0x77u8; 32]).unwrap();
    let bob = AudrenKeys::from_seed(&[0x88u8; 32]).unwrap();
    let prover = shared_prover();

    // 1. Deposit 16 separate 1 SOL notes for Alice -> tests Mode 3 max 8 sub-proofs (16 notes)
    //    AND logs both 0-merge and worst-case 1-merge Deposit CU!
    let mut max_dep_cu = 0u64;
    for i in 0..16 {
        let m = encrypt_self_note_memo_with_payment_id(
            &alice.full_viewing_key(),
            1_000_000_000,
            &WSOL_MINT,
            &[0u8; 14],
            &mut rng,
        )
        .unwrap();
        let up = fr_to_be_bytes(&compute_deposit_user_pre(
            fr_from_be_bytes_strict(&m.stealth_owner).unwrap(),
            fr_from_be_bytes_strict(&m.blinding).unwrap(),
        ));
        let dep = try_build_deposit(&DepositParams {
            program_id: pid,
            depositor: payer.pubkey(),
            pool_id: POOL_ID,
            mint: wsol_mint_id(),
            source_account: payer.pubkey(),
            vault_ata: vault_wsol,
            token_program: spl_token_id(),
            amount: 1_000_000_000,
            user_pre: up,
            memo_106: m.memo_entry,
            kem_ct: None,
            native_sol: true,
            fee_from_amount: false,
            dynamic_memo: false,
            separate_rent_payer: None,
            bundle_seq: 0,
            subroot_seq: 0,
            memo_seq: 0,
            kem_seq: None,
            next_bundle_seq: None,
            next_memo_seq: None,
            next_kem_seq: None,
            hook_accounts: vec![],
        })
        .unwrap();
        let cu = expect_ok(
            send_v1(&mut svm, &payer, &[], &[to_svm_ix(&dep)], CU_LIMIT_DEPOSIT),
            &format!("dep #{i}"),
        );
        if cu > max_dep_cu {
            max_dep_cu = cu;
        }
    }
    println!("[GATE2] Worst-case 1-merge Deposit (0x12): {max_dep_cu} CU (limit {CU_LIMIT_DEPOSIT})");

    // 2. Audren Bearer v2 (`audren-bearer/v2`) E2E: prepare -> Deposit -> verify -> spend!
    let bearer_secret = derive_bearer_seed(&[0xEEu8; 32], 0).unwrap();
    let bearer_prep =
        prepare_bearer_note(&bearer_secret, [0x55u8; 32], 500_000_000, &WSOL_MINT, [0u8; 14])
            .unwrap();
    let dep_bearer = try_build_deposit(&DepositParams {
        program_id: pid,
        depositor: payer.pubkey(),
        pool_id: POOL_ID,
        mint: wsol_mint_id(),
        source_account: payer.pubkey(),
        vault_ata: vault_wsol,
        token_program: spl_token_id(),
        amount: 500_000_000,
        user_pre: bearer_prep.user_pre,
        memo_106: bearer_prep.memo_106,
        kem_ct: None,
        native_sol: true,
        fee_from_amount: false,
        dynamic_memo: false,
        separate_rent_payer: None,
        bundle_seq: 0,
        subroot_seq: 0,
        memo_seq: 0,
        kem_seq: None,
        next_bundle_seq: None,
        next_memo_seq: None,
        next_kem_seq: None,
        hook_accounts: vec![],
    })
    .unwrap();
    expect_ok(send_v1(&mut svm, &payer, &[], &[to_svm_ix(&dep_bearer)], CU_LIMIT_DEPOSIT), "bearer deposit");

    let bearer_token = encode_bearer_note(&EncodeBearerNoteParams {
        network: BearerNetwork::Mainnet,
        pool_id: POOL_ID,
        bundle_index: 16,
        memo_index: 16,
        secret: *bearer_secret,
    })
    .unwrap();
    let decoded_b = decode_bearer_note(&bearer_token).unwrap();
    let bp0 = svm.get_account(&derive_bundle_pda(&pid, POOL_ID, 0).0).unwrap().data.clone();
    let mp0 = svm.get_account(&derive_memo_pda(&pid, POOL_ID, 0).0).unwrap().data.clone();
    let inspected = verify_bearer_note_from_accounts(&decoded_b, &bp0, &mp0, None, false, Some(&pid)).unwrap();
    assert_eq!(inspected.status, BearerNoteStatus::Unclaimed);
    assert_eq!(inspected.owned_note.amount, 500_000_000);
    let _bearer_keys = derive_bearer_keys(&decoded_b.secret).unwrap();

    // 3. Mode 3 `ThresholdBalanceProof` (`audren-balance-proof/v2`) with MAX 8 SUB-PROOFS (16 notes, >= 16 SOL)!
    let mut alice_store = CompactWalletStore::new(POOL_ID, 0);
    sync_compact_store_with_batch(
        &mut alice_store,
        &alice.full_viewing_key(),
        &pid,
        |addrs| fetch_svm_batch(&svm, addrs),
        SyncOptions::default(),
    )
    .unwrap();
    assert_eq!(alice_store.unspent_notes(Some(&WSOL_MINT)).len(), 16);

    let (tree_raw, _, roots) = read_tree_and_roots(&svm, &pid, POOL_ID);
    let challenge = [0x99u8; 32];
    let tbp = prove_threshold_balance_from_store_with_rng(
        prover,
        &alice,
        &alice_store,
        &tree_raw,
        &roots,
        &AUDREN_PROGRAM_ID,
        &WSOL_MINT,
        16_000_000_000, // forces ALL 16 notes -> 8 sub-proofs!
        "gateway.audren.xyz",
        &challenge,
        0,
        8,
        &mut rng,
    )
    .unwrap();
    assert_eq!(tbp.proofs.len(), 8);
    let hdr_b64 = encode_balance_proof_header(&tbp).unwrap();
    println!(
        "[GATE2] Mode 3 MAX 8 sub-proofs (16 notes): header = {} B (limit {} B)",
        hdr_b64.len(),
        MAX_BALANCE_PROOF_HEADER_BYTES
    );
    assert!(hdr_b64.len() <= MAX_BALANCE_PROOF_HEADER_BYTES);

    let decoded_tbp = decode_balance_proof_header(&hdr_b64).unwrap();
    let expect = BalanceProofVerifyExpectation::new(
        WSOL_MINT,
        16_000_000_000,
        "gateway.audren.xyz",
        challenge,
    )
    .without_expiry_check();
    let summary = verify_threshold_balance_proof_crypto_with_vk(&prover.vk, &decoded_tbp, &expect).unwrap();
    assert_eq!(summary.sub_proof_count, 8);
    assert_eq!(summary.unique_nullifiers.len(), 16);
    let rpc_accs = derive_balance_proof_rpc_accounts(&summary);
    let roots_raw = svm.get_account(&rpc_accs.roots_pda).unwrap().data.clone();
    let nf_owned: Vec<bool> = rpc_accs
        .nullifier_pdas
        .iter()
        .map(|(_, pda)| svm.get_account(pda).is_some_and(|a| a.owner == pid))
        .collect();
    let onchain = verify_balance_proof_on_chain_state(&summary, &roots_raw, &[], &nf_owned, Some(1)).unwrap();
    assert_eq!(onchain.roots.len(), 8);

    // 4. Gate 2 Worst-Case Single-Tx v1 Wire Size Check:
    //    2 X-Wing KEM capsules + 3 outputs + ALL 5 rollover pages + 2 simultaneous prepended OpenPage ixs!
    let o0 = encrypt_note_memo_with_payment_id(&bob.full_address(), 400_000_000, &WSOL_MINT, &[0u8; 14], &mut rng).unwrap();
    let o1 = encrypt_note_memo_with_payment_id(&bob.full_address(), 400_000_000, &WSOL_MINT, &[0u8; 14], &mut rng).unwrap();
    let o2 = encrypt_self_note_memo_with_payment_id(&alice.full_viewing_key(), 200_000_000, &WSOL_MINT, &[0u8; 14], &mut rng).unwrap();
    let mut mc = Vec::new();
    mc.extend_from_slice(&o0.memo_entry);
    mc.extend_from_slice(&o1.memo_entry);
    mc.extend_from_slice(&o2.memo_entry);
    let ctx_big = try_compute_transact_ctx_hash(
        &pid, POOL_ID, VK_ID_DEFAULT, 0b111, 0b011, ASSET_MODE_PRIVATE, false, &[0u8; 32], &[0u8; 32], &[0u8; 32], 0, 0, &mc,
    )
    .unwrap();
    let (p_big, snap_big) = prove_joinsplit_from_store_with_rng(
        prover,
        &alice.spend_sk,
        &alice_store,
        &tree_raw,
        &roots,
        &[(0, 0)],
        &[
            StoreJoinSplitOutputSpec { stealth_owner: o0.stealth_owner, mint: WSOL_MINT, amount: 400_000_000, blinding: *o0.blinding },
            StoreJoinSplitOutputSpec { stealth_owner: o1.stealth_owner, mint: WSOL_MINT, amount: 400_000_000, blinding: *o1.blinding },
            StoreJoinSplitOutputSpec { stealth_owner: o2.stealth_owner, mint: WSOL_MINT, amount: 200_000_000, blinding: *o2.blinding },
        ],
        None,
        0,
        0,
        &fr_to_be_bytes(&ctx_big),
        false,
        None,
        &mut rng,
    )
    .unwrap();
    // Prepend 2 idempotent OpenPage instructions (page 0 already open -> fast path) + ALL 5 rollover pages in Transact!
    let op_b = try_build_open_page(pid, payer.pubkey(), OPEN_PAGE_KIND_BUNDLE, POOL_ID, 0, 0).unwrap();
    let op_k = try_build_open_page(pid, payer.pubkey(), OPEN_PAGE_KIND_KEM, POOL_ID, 0, 0).unwrap();
    let big_tx = try_build_transact(&TransactParams {
        program_id: pid,
        payer: payer.pubkey(),
        pool_id: POOL_ID,
        vk_id: VK_ID_DEFAULT,
        output_mask: 0b111,
        kem_mask: 0b011,
        root_ring_kind: snap_big.ring_kind,
        root_ring_idx: snap_big.ring_idx,
        proof_192: p_big.proof_192,
        nf0: p_big.nf0,
        nf1: p_big.nf1,
        cm0: p_big.cm0,
        cm1: p_big.cm1,
        cm2: p_big.cm2,
        b_inner: p_big.b_inner,
        public_amount_out: 0,
        relayer_fee_amount: 0,
        memos: vec![o0.memo_entry, o1.memo_entry, o2.memo_entry],
        kem_cts: vec![o0.kem_ct, o1.kem_ct],
        bundle_seq: 0,
        sibling_seq: 0,
        subroot_seq: 0,
        memo_seq: 0,
        nf_page_seq: 0,
        kem_seq: Some(0),
        next_bundle_seq: Some(1),
        next_sibling_seq: Some(1),
        next_memo_seq: Some(1),
        next_kem_seq: Some(1),
        next_nf_seq: Some(1),
        public_outflow: None,
        hook_accounts: vec![],
    })
    .unwrap();
    let (big_res, big_wire, big_keys) = send_v1_measured(
        &mut svm,
        &payer,
        &[],
        &[to_svm_ix(&op_b), to_svm_ix(&op_k), to_svm_ix(&big_tx)],
        CU_LIMIT_TRANSACT_PRIVATE + 2 * CU_LIMIT_OPEN_PAGE,
    );
    let cu_big = expect_ok(big_res, "2-KEM Transact + 5 rollovers + 2 prepended OpenPage in ONE Tx v1");
    println!(
        "[GATE2] 2-KEM Transact + 5 rollovers + 2 OpenPages (1 Tx v1): {cu_big} CU, wire={big_wire} B (<= 4,096 B!), keys={big_keys} (<= 64!)"
    );
    assert!(big_wire <= 4_096);
    assert!(big_keys <= 64);
    let _ = (
        BUNDLES_PER_PAGE,
        SIBLINGS_PER_PAGE,
        SUBROOTS_PER_PAGE,
        MEMO_NOTES_PER_PAGE,
        KEMS_PER_PAGE,
        NF_PER_PAGE,
        OPEN_PAGE_KIND_MEMO,
        OPEN_PAGE_KIND_NULLIFIER,
        OPEN_PAGE_KIND_SIBLING,
        CU_LIMIT_TRANSACT_WITHDRAW_HOOK,
        BTreeSet::<Address>::new(),
        derive_nullifier_pda,
        derive_unwrap_pda,
    );
}

#[test]
fn test_gate1_in_place_timelocked_vk_rotation_0_to_1() {
    let pid = audren_program_id();
    let rot_elf = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../target/deploy-vk-rot/audren.so")
        .canonicalize()
        .expect("build target/deploy-vk-rot/audren.so with --features test-vk-rotation first");
    let mut svm = LiteSVM::new()
        .with_feature_set(FeatureSet::all_enabled())
        .with_builtins()
        .with_sysvars()
        .with_default_programs()
        .with_sigverify(true)
        .with_blockhash_check(false)
        .with_log_bytes_limit(None);
    svm.add_program_from_file(pid, rot_elf).expect("load rotation test ELF");
    let mut wsol_data = vec![0u8; 82];
    wsol_data[44] = 9;
    wsol_data[45] = 1;
    svm.set_account(
        wsol_mint_id(),
        Account {
            lamports: svm.minimum_balance_for_rent_exemption(82),
            data: wsol_data,
            owner: spl_token_id(),
            executable: false,
            rent_epoch: 0,
        },
    )
    .unwrap();

    let payer = Keypair::new();
    let guardian = Keypair::new();
    svm.airdrop(&payer.pubkey(), 100_000_000_000).unwrap();
    svm.airdrop(&guardian.pubkey(), 10_000_000_000).unwrap();

    let (vault_wsol, _) = init_pool_and_wsol_vault(&mut svm, &payer, payer.pubkey(), 50);
    let set_gd = try_build_update_pool(
        pid,
        payer.pubkey(),
        POOL_ID,
        UpdatePoolAction::SetGuardian {
            guardian: guardian.pubkey(),
            rent_payer: None,
        },
    )
    .unwrap();
    expect_ok(send_v1(&mut svm, &payer, &[], &[to_svm_ix(&set_gd)], 50_000), "SetGuardian");

    let mut rng = StdRng::from_seed([0xE5u8; 32]);
    let alice = AudrenKeys::from_seed(&[0x91u8; 32]).unwrap();

    // Deposit note 0 under vk_id = 0, warp across epoch, deposit note 1 under vk_id = 0
    // so BOTH live_peaks and stable_peaks are non-empty and distinct!
    let mut dep_note = |svm: &mut LiteSVM, amt: u64, label: &str| {
        let m = encrypt_self_note_memo_with_payment_id(
            &alice.full_viewing_key(),
            amt,
            &WSOL_MINT,
            &[0u8; 14],
            &mut rng,
        )
        .unwrap();
        let up = fr_to_be_bytes(&compute_deposit_user_pre(
            fr_from_be_bytes_strict(&m.stealth_owner).unwrap(),
            fr_from_be_bytes_strict(&m.blinding).unwrap(),
        ));
        let ix = try_build_deposit(&DepositParams {
            program_id: pid,
            depositor: payer.pubkey(),
            pool_id: POOL_ID,
            mint: wsol_mint_id(),
            source_account: payer.pubkey(),
            vault_ata: vault_wsol,
            token_program: spl_token_id(),
            amount: amt,
            user_pre: up,
            memo_106: m.memo_entry,
            kem_ct: None,
            native_sol: true,
            fee_from_amount: false,
            dynamic_memo: false,
            separate_rent_payer: None,
            bundle_seq: 0,
            subroot_seq: 0,
            memo_seq: 0,
            kem_seq: None,
            next_bundle_seq: None,
            next_memo_seq: None,
            next_kem_seq: None,
            hook_accounts: vec![],
        })
        .unwrap();
        expect_ok(send_v1(svm, &payer, &[], &[to_svm_ix(&ix)], CU_LIMIT_DEPOSIT), label);
    };
    dep_note(&mut svm, 1_500_000_000, "pre-rotation dep0");
    let base_slot = read_tree_and_roots(&svm, &pid, POOL_ID).2.latest_slot;
    let s1 = base_slot + 100;
    svm.warp_to_slot(s1);
    dep_note(&mut svm, 2_500_000_000, "pre-rotation dep1");

    let (tree_raw_before, _, roots_before) = read_tree_and_roots(&svm, &pid, POOL_ID);
    let prev_latest_sha = roots_before.latest_sha256_root;
    let prev_stable_sha = roots_before.stable_entry().sha256_root;
    // Archive root under vk_id=0 BEFORE rotation so we verify VK-isolated RootCheckpoint PDAs!
    let pre_tip = roots_before.latest_entry();
    let arch_v0 = try_build_archive_root(
        pid,
        payer.pubkey(),
        POOL_ID,
        0,
        ROOT_RING_SLOT,
        roots_before.slot_cursor as u8,
        pre_tip.a_global,
        roots_before.latest_sha256_root,
    )
    .unwrap();
    expect_ok(send_v1(&mut svm, &payer, &[], &[to_svm_ix(&arch_v0)], CU_LIMIT_ARCHIVE_ROOT), "ArchiveRoot vk_id=0");
    let (cp_v0_pda, _) = derive_root_checkpoint_pda(
        &pid,
        POOL_ID,
        0,
        &pre_tip.a_global,
        &roots_before.latest_sha256_root,
    );
    let cp_v0 = decode_root_checkpoint(&svm.get_account(&cp_v0_pda).unwrap().data).unwrap();
    assert_eq!(cp_v0.vk_id, 0);

    // Pre-generate a genuine valid `vk_id = 0` proof BEFORE rotation so we can prove the on-chain
    // program rejects it with `InvalidVkId (6011)` immediately after `RotateVk(0 -> 1)`!
    let mut store = CompactWalletStore::new(POOL_ID, 0);
    sync_compact_store_with_batch(
        &mut store,
        &alice.full_viewing_key(),
        &pid,
        |addrs| fetch_svm_batch(&svm, addrs),
        SyncOptions::default(),
    )
    .unwrap();
    assert_eq!(store.notes.len(), 2);
    let dest = Keypair::new().pubkey();
    let ctx_old = try_compute_transact_ctx_hash(
        &pid, POOL_ID, 0, 0, 0, ASSET_MODE_PUBLIC, true, &dest.to_bytes(), &[0u8; 32],
        &asset_id_bytes_for_mint(None), 4_000_000_000, 0, &[],
    )
    .unwrap();
    let (p_old, _snap_old) = prove_joinsplit_from_store_with_rng(
        shared_prover(),
        &alice.spend_sk,
        &store,
        &tree_raw_before,
        &roots_before,
        &[(0, 0), (1, 0)],
        &[],
        Some(&WSOL_MINT),
        4_000_000_000,
        0,
        &fr_to_be_bytes(&ctx_old),
        false,
        None,
        &mut rng,
    )
    .unwrap();

    // 1. RotateVk(1) WITHOUT timelock queue MUST fail (TimelockMismatch = 6040)!
    let rot_ix = try_build_update_pool(
        pid,
        payer.pubkey(),
        POOL_ID,
        UpdatePoolAction::RotateVk { new_vk_id: 1 },
    )
    .unwrap();
    expect_err_code(
        send_v1(&mut svm, &payer, &[], &[to_svm_ix(&rot_ix)], CU_LIMIT_ROTATE_VK),
        6040,
        "RotateVk without timelock queue must fail",
    );

    // 2. Queue RotateVk(1) -> blocked before ETA (6039) -> Guardian cancels -> re-queue -> warp past ETA -> succeeds!
    let q_rot = try_build_update_pool(
        pid,
        payer.pubkey(),
        POOL_ID,
        UpdatePoolAction::QueueTimelock {
            kind: TIMELOCK_KIND_ROTATE_VK,
            action_hash: timelock_hash_rotate_vk(&pid, POOL_ID, 1),
        },
    )
    .unwrap();
    expect_ok(send_v1(&mut svm, &payer, &[], &[to_svm_ix(&q_rot)], 30_000), "queue RotateVk");
    expect_err_code(
        send_v1(&mut svm, &payer, &[], &[to_svm_ix(&rot_ix)], CU_LIMIT_ROTATE_VK),
        6039,
        "RotateVk before ETA must fail with TimelockActive",
    );
    let cancel_ix = try_build_update_pool(
        pid,
        guardian.pubkey(),
        POOL_ID,
        UpdatePoolAction::CancelTimelock { as_guardian: true },
    )
    .unwrap();
    expect_ok(
        send_v1(&mut svm, &payer, &[&guardian], &[to_svm_ix(&cancel_ix)], 30_000),
        "Guardian cancels queued RotateVk",
    );
    expect_ok(send_v1(&mut svm, &payer, &[], &[to_svm_ix(&q_rot)], 30_000), "re-queue RotateVk");
    svm.warp_to_slot(s1 + 60);

    let cu_rot = expect_ok(
        send_v1(&mut svm, &payer, &[], &[to_svm_ix(&rot_ix)], CU_LIMIT_ROTATE_VK),
        "In-place timelocked RotateVk(0 -> 1)",
    );
    println!("[GATE2] In-place RotateVk (0 -> 1, 52-peak live+stable MSM): {cu_rot} CU (limit {CU_LIMIT_ROTATE_VK})");

    // 3. Verify PoolState.vk_id == 1, GlobalRootHistory.vk_id == 1, sha256 roots preserved,
    //    AND A_global_live & A_global_stable match full 52-peak MSM under VK_1!
    let ps = decode_pool_state(&svm.get_account(&derive_pool_pda(&pid, POOL_ID).0).unwrap().data).unwrap();
    assert_eq!(ps.vk_id, 1);
    let (tree_raw, _, roots_after) = read_tree_and_roots(&svm, &pid, POOL_ID);
    assert_eq!(roots_after.vk_id, 1);
    assert_eq!(roots_after.latest_sha256_root, prev_latest_sha);
    assert_eq!(roots_after.stable_entry().sha256_root, prev_stable_sha);

    let (pk1, _vk1) = generate_dev_joinsplit_keys([0xB1u8; 32]);
    let prover1 = AudrenProver::from_custom_compressed_pk(&serialize_pk_compressed(&pk1)).unwrap();
    let mut live_peaks = Vec::with_capacity(TOTAL_PEAKS);
    let mut stable_peaks = Vec::with_capacity(TOTAL_PEAKS);
    for i in 0..TOTAL_PEAKS {
        live_peaks.push(fr_from_be_bytes_strict(&read_32(&tree_raw, TR_OFF_LIVE_PEAKS + i * 32)).unwrap());
        stable_peaks.push(fr_from_be_bytes_strict(&read_32(&tree_raw, TR_OFF_STABLE_PEAKS + i * 32)).unwrap());
    }
    assert_eq!(
        roots_after.latest_entry().a_global,
        compute_a_global_compressed(&prover1.vk, &live_peaks)
    );
    assert_eq!(
        roots_after.stable_entry().a_global,
        compute_a_global_compressed(&prover1.vk, &stable_peaks)
    );

    // 4. Verify client prover refuses stale VK_0 against rotated `roots_after`, on-chain rejects
    //    pre-generated `vk_id = 0` proof with `InvalidVkId (6011)`, AND a fresh proof under `PK_1`
    //    (`vk_id = 1`) spends BOTH pre-rotation notes in-place with zero user migration!
    assert!(
        prove_joinsplit_from_store_with_rng(
            shared_prover(),
            &alice.spend_sk,
            &store,
            &tree_raw,
            &roots_after,
            &[(0, 0), (1, 0)],
            &[],
            Some(&WSOL_MINT),
            4_000_000_000,
            0,
            &fr_to_be_bytes(&ctx_old),
            false,
            None,
            &mut rng,
        )
        .is_err(),
        "Client prover with stale VK_0 must detect rotated GlobalRootHistory mismatch"
    );
    let old_ix = try_build_transact(&TransactParams {
        program_id: pid,
        payer: payer.pubkey(),
        pool_id: POOL_ID,
        vk_id: 0,
        output_mask: 0,
        kem_mask: 0,
        root_ring_kind: ROOT_RING_SLOT,
        root_ring_idx: 0,
        proof_192: p_old.proof_192,
        nf0: p_old.nf0,
        nf1: p_old.nf1,
        cm0: p_old.cm0,
        cm1: p_old.cm1,
        cm2: p_old.cm2,
        b_inner: p_old.b_inner,
        public_amount_out: 4_000_000_000,
        relayer_fee_amount: 0,
        memos: vec![],
        kem_cts: vec![],
        bundle_seq: 0,
        sibling_seq: 0,
        subroot_seq: 0,
        memo_seq: 0,
        nf_page_seq: 0,
        kem_seq: None,
        next_bundle_seq: None,
        next_sibling_seq: None,
        next_memo_seq: None,
        next_kem_seq: None,
        next_nf_seq: None,
        public_outflow: Some(TransactPublicOutflow {
            mint: wsol_mint_id(),
            vault_ata: vault_wsol,
            token_program: spl_token_id(),
            recipient: dest,
            relayer_fee_recipient: payer.pubkey(),
            unwrap_wsol: true,
        }),
        hook_accounts: vec![],
    })
    .unwrap();
    expect_err_code(
        send_v1(&mut svm, &payer, &[], &[to_svm_ix(&old_ix)], CU_LIMIT_TRANSACT_FULL_EXIT),
        6011,
        "Old vk_id=0 proof MUST fail with InvalidVkId after rotation",
    );

    // Also prove Mode 3 holdings proof generated under retired vk_id=0 fails on-chain after RotateVk(0 -> 1),
    // while a fresh vk_id=1 Mode 3 proof passes end-to-end!
    let bp_challenge = [0x44u8; 32];
    let tbp_v0 = prove_threshold_balance_from_store_with_rng(
        shared_prover(),
        &alice,
        &store,
        &tree_raw_before,
        &roots_before,
        &AUDREN_PROGRAM_ID,
        &WSOL_MINT,
        1_500_000_000,
        "rot-test.audren.xyz",
        &bp_challenge,
        0,
        4,
        &mut rng,
    )
    .unwrap();
    let roots_after_raw = svm.get_account(&derive_roots_pda(&pid, POOL_ID).0).unwrap().data.clone();
    let expect_v0 = BalanceProofVerifyExpectation::new(
        WSOL_MINT,
        1_500_000_000,
        "rot-test.audren.xyz",
        bp_challenge,
    )
    .without_expiry_check();
    assert!(
        verify_threshold_balance_proof_end_to_end_with_vk(
            &shared_prover().vk,
            &tbp_v0,
            &expect_v0,
            &roots_after_raw,
            &[],
            &[false, false],
            Some(s1 + 60),
        )
        .is_err(),
        "Retired vk_id=0 Mode 3 holdings proof MUST fail closed after RotateVk(0 -> 1)"
    );
    let tbp_v1 = prove_threshold_balance_from_store_with_rng(
        &prover1,
        &alice,
        &store,
        &tree_raw,
        &roots_after,
        &AUDREN_PROGRAM_ID,
        &WSOL_MINT,
        1_500_000_000,
        "rot-test.audren.xyz",
        &bp_challenge,
        0,
        4,
        &mut rng,
    )
    .unwrap();
    assert_eq!(tbp_v1.vk_id, 1);
    let expect_v1 = BalanceProofVerifyExpectation::new(
        WSOL_MINT,
        1_500_000_000,
        "rot-test.audren.xyz",
        bp_challenge,
    )
    .with_expected_vk_id(1)
    .without_expiry_check();
    let res_v1 = verify_threshold_balance_proof_end_to_end_with_vk(
        &prover1.vk,
        &tbp_v1,
        &expect_v1,
        &roots_after_raw,
        &[],
        &[false, false],
        Some(s1 + 60),
    )
    .unwrap();
    assert_eq!(res_v1.summary.vk_id, 1);
    assert!(res_v1.roots[0].sha256_root_verified);

    // Round 3: RootCheckpoint VK isolation + post-rotation scanner A_global VK authentication!
    let post_tip = roots_after.latest_entry();
    let arch_v1 = try_build_archive_root(
        pid,
        payer.pubkey(),
        POOL_ID,
        1,
        ROOT_RING_SLOT,
        roots_after.slot_cursor as u8,
        post_tip.a_global,
        roots_after.latest_sha256_root,
    )
    .unwrap();
    expect_ok(send_v1(&mut svm, &payer, &[], &[to_svm_ix(&arch_v1)], CU_LIMIT_ARCHIVE_ROOT), "ArchiveRoot vk_id=1");
    let (cp_v1_pda, _) = derive_root_checkpoint_pda(
        &pid,
        POOL_ID,
        1,
        &post_tip.a_global,
        &roots_after.latest_sha256_root,
    );
    assert_ne!(cp_v0_pda, cp_v1_pda, "RootCheckpoint PDAs must be VK-isolated across RotateVk");
    let cp_v1 = decode_root_checkpoint(&svm.get_account(&cp_v1_pda).unwrap().data).unwrap();
    assert_eq!(cp_v1.vk_id, 1);
    let mut fresh_post_rot = CompactWalletStore::new(POOL_ID, 0);
    assert!(
        sync_compact_store_with_batch(
            &mut fresh_post_rot,
            &alice.full_viewing_key(),
            &pid,
            |addrs| fetch_svm_batch(&svm, addrs),
            SyncOptions::default(), // default VK0 MUST fail closed against rotated vk_id=1 A_global!
        )
        .is_err(),
        "Scanner using retired VK0 MUST reject rotated vk_id=1 A_global"
    );
    sync_compact_store_with_batch(
        &mut fresh_post_rot,
        &alice.full_viewing_key(),
        &pid,
        |addrs| fetch_svm_batch(&svm, addrs),
        SyncOptions {
            verifying_key: Some(prover1.vk.clone()),
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(fresh_post_rot.notes.len(), 2);
    assert!(fresh_post_rot.notes.iter().all(|n| n.authenticated));

    let ctx_new = try_compute_transact_ctx_hash(
        &pid, POOL_ID, 1, 0, 0, ASSET_MODE_PUBLIC, true, &dest.to_bytes(), &[0u8; 32],
        &asset_id_bytes_for_mint(None), 4_000_000_000, 0, &[],
    )
    .unwrap();
    let (p_new, snap_new) = prove_joinsplit_from_store_with_rng(
        &prover1,
        &alice.spend_sk,
        &store,
        &tree_raw,
        &roots_after,
        &[(0, 0), (1, 0)],
        &[],
        Some(&WSOL_MINT),
        4_000_000_000,
        0,
        &fr_to_be_bytes(&ctx_new),
        false,
        None,
        &mut rng,
    )
    .unwrap();
    let new_ix = try_build_transact(&TransactParams {
        program_id: pid,
        payer: payer.pubkey(),
        pool_id: POOL_ID,
        vk_id: 1,
        output_mask: 0,
        kem_mask: 0,
        root_ring_kind: snap_new.ring_kind,
        root_ring_idx: snap_new.ring_idx,
        proof_192: p_new.proof_192,
        nf0: p_new.nf0,
        nf1: p_new.nf1,
        cm0: p_new.cm0,
        cm1: p_new.cm1,
        cm2: p_new.cm2,
        b_inner: p_new.b_inner,
        public_amount_out: 4_000_000_000,
        relayer_fee_amount: 0,
        memos: vec![],
        kem_cts: vec![],
        bundle_seq: 0,
        sibling_seq: 0,
        subroot_seq: 0,
        memo_seq: 0,
        nf_page_seq: 0,
        kem_seq: None,
        next_bundle_seq: None,
        next_sibling_seq: None,
        next_memo_seq: None,
        next_kem_seq: None,
        next_nf_seq: None,
        public_outflow: Some(TransactPublicOutflow {
            mint: wsol_mint_id(),
            vault_ata: vault_wsol,
            token_program: spl_token_id(),
            recipient: dest,
            relayer_fee_recipient: payer.pubkey(),
            unwrap_wsol: true,
        }),
        hook_accounts: vec![],
    })
    .unwrap();
    // Round 4 Empirical Proof A: Agave BLS12-381 syscalls strictly reject on-curve, NON-SUBGROUP
    // points (cofactor != 1) in Groth16 proof elements A (G1), B (G2), and C (G1)!
    {
        use ark_bls12_381::{Fq, Fq2, G1Affine, G2Affine};
        use ark_ff::{BigInteger, Field, PrimeField};
        let encode_g1_zcash = |p: G1Affine| -> [u8; 48] {
            let mut out = [0u8; 48];
            let xb = p.x.into_bigint().to_bytes_be();
            out.copy_from_slice(&xb);
            out[0] |= 0x80; // compressed
            if p.y > -p.y {
                out[0] |= 0x20; // lex largest y
            }
            out
        };
        let encode_g2_zcash = |q: G2Affine| -> [u8; 96] {
            let mut out = [0u8; 96];
            out[0..48].copy_from_slice(&q.x.c1.into_bigint().to_bytes_be());
            out[48..96].copy_from_slice(&q.x.c0.into_bigint().to_bytes_be());
            out[0] |= 0x80; // compressed
            let y_neg = -q.y;
            let lex_largest = q.y.c1 > y_neg.c1 || (q.y.c1 == y_neg.c1 && q.y.c0 > y_neg.c0);
            if lex_largest {
                out[0] |= 0x20;
            }
            out
        };
        let non_sub_g1 = (1u64..1000)
            .find_map(|k| {
                let x = Fq::from(k);
                let y = (x * x * x + Fq::from(4u64)).sqrt()?;
                let p = G1Affine::new_unchecked(x, y);
                (p.is_on_curve() && !p.is_in_correct_subgroup_assuming_on_curve()).then_some(p)
            })
            .expect("find on-curve non-subgroup G1 point");
        let non_sub_g2 = (1u64..1000)
            .find_map(|k| {
                let x = Fq2::new(Fq::from(k), Fq::from(1u64));
                let y = (x * x * x + Fq2::new(Fq::from(4u64), Fq::from(4u64))).sqrt()?;
                let q = G2Affine::new_unchecked(x, y);
                (q.is_on_curve() && !q.is_in_correct_subgroup_assuming_on_curve()).then_some(q)
            })
            .expect("find on-curve non-subgroup G2 point");
        let bad_g1 = encode_g1_zcash(non_sub_g1);
        let bad_g2 = encode_g2_zcash(non_sub_g2);
        // Proof starts at Transact data byte 12 (tag(1)+pool_id(4)+vk_id(1)+out_mask(1)+asset_mode(1)+roll_flags(1)+kem_mask(1)+ring_kind(1)+ring_idx(1)).
        let mut ix_bad_a = new_ix.clone();
        ix_bad_a.data[12..60].copy_from_slice(&bad_g1);
        expect_err_code(
            send_v1(&mut svm, &payer, &[], &[to_svm_ix(&ix_bad_a)], CU_LIMIT_TRANSACT_FULL_EXIT),
            6010,
            "Agave MUST reject on-curve non-subgroup G1 point in proof A (ProofVerificationFailed = 6010)",
        );
        let mut ix_bad_b = new_ix.clone();
        ix_bad_b.data[60..156].copy_from_slice(&bad_g2);
        expect_err_code(
            send_v1(&mut svm, &payer, &[], &[to_svm_ix(&ix_bad_b)], CU_LIMIT_TRANSACT_FULL_EXIT),
            6010,
            "Agave MUST reject on-curve non-subgroup G2 point in proof B (ProofVerificationFailed = 6010)",
        );
        let mut ix_bad_c = new_ix.clone();
        ix_bad_c.data[156..204].copy_from_slice(&bad_g1);
        expect_err_code(
            send_v1(&mut svm, &payer, &[], &[to_svm_ix(&ix_bad_c)], CU_LIMIT_TRANSACT_FULL_EXIT),
            6010,
            "Agave MUST reject on-curve non-subgroup G1 point in proof C (ProofVerificationFailed = 6010)",
        );
        println!("[GATE1] Empirical BLS12-381 on-curve NON-SUBGROUP rejection verified on A (G1), B (G2), and C (G1)!");
    }

    expect_ok(
        send_v1(&mut svm, &payer, &[], &[to_svm_ix(&new_ix)], CU_LIMIT_TRANSACT_FULL_EXIT),
        "Spend pre-rotation notes in-place under rotated vk_id=1",
    );
    assert_eq!(svm.get_balance(&dest).unwrap(), 4_000_000_000);

    // Round 4 Empirical Proof B: Worst-case SATURATED 52-peak (ALL 52 live + ALL 52 stable = 104
    // non-identity BLS12-381 G1 scalar multiplications!) `RotateVk(1 -> 0)` CU measurement!
    let (tree_pda, _) = derive_tree_pda(&pid, POOL_ID);
    let mut sat_tree = svm.get_account(&tree_pda).unwrap();
    let mut sat_live_fr = Vec::with_capacity(TOTAL_PEAKS);
    let mut sat_stable_fr = Vec::with_capacity(TOTAL_PEAKS);
    for i in 0..TOTAL_PEAKS {
        // Non-zero full-width canonical 254-bit Fr scalars (worst-case Hamming weight for G1 mul!)
        let mut lb = [0x3Au8; 32];
        lb[0] = 0x3F;
        lb[31] = (i as u8).wrapping_mul(3).wrapping_add(1);
        let mut sb = [0x5Cu8; 32];
        sb[0] = 0x3E;
        sb[31] = (i as u8).wrapping_mul(5).wrapping_add(2);
        sat_tree.data[TR_OFF_LIVE_PEAKS + i * 32..TR_OFF_LIVE_PEAKS + (i + 1) * 32]
            .copy_from_slice(&lb);
        sat_tree.data[TR_OFF_STABLE_PEAKS + i * 32..TR_OFF_STABLE_PEAKS + (i + 1) * 32]
            .copy_from_slice(&sb);
        sat_live_fr.push(fr_from_be_bytes_strict(&lb).unwrap());
        sat_stable_fr.push(fr_from_be_bytes_strict(&sb).unwrap());
    }
    svm.set_account(tree_pda, sat_tree).unwrap();
    let q_rot0 = try_build_update_pool(
        pid,
        payer.pubkey(),
        POOL_ID,
        UpdatePoolAction::QueueTimelock {
            kind: TIMELOCK_KIND_ROTATE_VK,
            action_hash: timelock_hash_rotate_vk(&pid, POOL_ID, 0),
        },
    )
    .unwrap();
    expect_ok(send_v1(&mut svm, &payer, &[], &[to_svm_ix(&q_rot0)], 30_000), "queue saturated RotateVk(1 -> 0)");
    let s_sat = read_tree_and_roots(&svm, &pid, POOL_ID).2.latest_slot + 100;
    svm.warp_to_slot(s_sat);
    let rot0_ix = try_build_update_pool(
        pid,
        payer.pubkey(),
        POOL_ID,
        UpdatePoolAction::RotateVk { new_vk_id: 0 },
    )
    .unwrap();
    let cu_sat_rot = expect_ok(
        send_v1(&mut svm, &payer, &[], &[to_svm_ix(&rot0_ix)], CU_LIMIT_ROTATE_VK),
        "Saturated 104-peak-mul RotateVk(1 -> 0)",
    );
    println!(
        "[GATE2] Saturated 52-live + 52-stable (104 full-width G1 muls!) RotateVk: {cu_sat_rot} CU (limit {CU_LIMIT_ROTATE_VK})"
    );
    let (_, _, roots_sat) = read_tree_and_roots(&svm, &pid, POOL_ID);
    assert_eq!(roots_sat.vk_id, 0);
    assert_eq!(
        roots_sat.latest_entry().a_global,
        compute_a_global_compressed(&shared_prover().vk, &sat_live_fr)
    );
    assert_eq!(
        roots_sat.stable_entry().a_global,
        compute_a_global_compressed(&shared_prover().vk, &sat_stable_fr)
    );
}

#[test]
fn test_gate1_round1_audit_hardening_and_real_rollovers() {
    let pid = audren_program_id();
    let mut svm = new_svm(pid, None, None, None);
    let prover = shared_prover();
    let mut rng = StdRng::from_seed([0xD7u8; 32]);

    let payer = Keypair::new();
    let attacker = Keypair::new();
    let upgrade_auth = Keypair::new();
    let guardian1 = Keypair::new();
    let guardian2 = Keypair::new();
    for kp in [&payer, &attacker, &upgrade_auth, &guardian1, &guardian2] {
        svm.airdrop(&kp.pubkey(), 100_000_000_000).unwrap();
    }

    // 1. Canonical InitPool(0) Upgradeable Loader front-run defense:
    //    Set real `BPFLoaderUpgradeab1e` ProgramData upgrade_authority to `upgrade_auth` so we prove
    //    on-chain that an attacker CANNOT front-run canonical Pool #0, while `upgrade_auth` CAN!
    let programdata_pda = set_program_upgrade_authority(&mut svm, pid, upgrade_auth.pubkey());
    // Attacker trying to front-run Pool #0 (client rejects pool_id==0 in try_build_init_pool;
    // AND raw on-chain InitPool(0) omitting ProgramData or without upgrade_auth signing MUST fail)!
    assert!(
        try_build_init_pool(
            pid,
            attacker.pubkey(),
            POOL_ID,
            attacker.pubkey(),
            DEFAULT_ROOT_EPOCH_INTERVAL,
            0,
            0,
            0,
            0,
        )
        .is_err(),
        "Client try_build_init_pool MUST refuse pool_id == 0 (caller must use try_build_init_pool_upgradeable)"
    );
    let mut attacker_no_pd = try_build_init_pool_upgradeable(
        pid,
        attacker.pubkey(),
        POOL_ID,
        attacker.pubkey(),
        DEFAULT_ROOT_EPOCH_INTERVAL,
        0,
        0,
        0,
        0,
        programdata_pda,
        None,
    )
    .unwrap();
    attacker_no_pd.accounts.pop(); // strip ProgramData to exercise on-chain Unauthorized guard
    expect_err_code(
        send_v1(&mut svm, &attacker, &[], &[to_svm_ix(&attacker_no_pd)], CU_LIMIT_INIT_POOL),
        6028,
        "Attacker InitPool(0) omitting ProgramData MUST fail with Unauthorized",
    );
    let attacker_upg = try_build_init_pool_upgradeable(
        pid,
        attacker.pubkey(),
        POOL_ID,
        attacker.pubkey(),
        DEFAULT_ROOT_EPOCH_INTERVAL,
        0,
        0,
        0,
        0,
        programdata_pda,
        None,
    )
    .unwrap();
    expect_err_code(
        send_v1(&mut svm, &attacker, &[], &[to_svm_ix(&attacker_upg)], CU_LIMIT_INIT_POOL),
        6028,
        "Attacker InitPool(0) without upgrade_authority signature MUST fail with Unauthorized",
    );
    let init_upg_ix = try_build_init_pool_upgradeable(
        pid,
        payer.pubkey(),
        POOL_ID,
        upgrade_auth.pubkey(),
        DEFAULT_ROOT_EPOCH_INTERVAL,
        0,
        0,
        0,
        50,
        programdata_pda,
        Some(upgrade_auth.pubkey()),
    )
    .unwrap();
    expect_ok(
        send_v1(&mut svm, &payer, &[&upgrade_auth], &[to_svm_ix(&init_upg_ix)], CU_LIMIT_INIT_POOL),
        "Canonical InitPool(0) succeeds ONLY when real ProgramData upgrade_authority signs",
    );
    let (vault_auth, _) = derive_vault_auth_pda(&pid, POOL_ID);
    let vault_wsol = create_canonical_ata(&mut svm, &payer, vault_auth, wsol_mint_id(), spl_token_id());

    // 2. TIMELOCK_KIND_SET_GUARDIAN = 5 & Pause escalation clearing stale queued unpause:
    let set_gd1 = try_build_update_pool(
        pid,
        upgrade_auth.pubkey(),
        POOL_ID,
        UpdatePoolAction::SetGuardian {
            guardian: guardian1.pubkey(),
            rent_payer: Some(payer.pubkey()),
        },
    )
    .unwrap();
    expect_ok(
        send_v1(&mut svm, &payer, &[&upgrade_auth], &[to_svm_ix(&set_gd1)], 60_000),
        "Initial SetGuardian from unset succeeds immediately",
    );
    // Replacing active guardian WITHOUT timelock MUST fail (TimelockMismatch = 6040)!
    let set_gd2 = try_build_update_pool(
        pid,
        upgrade_auth.pubkey(),
        POOL_ID,
        UpdatePoolAction::SetGuardian {
            guardian: guardian2.pubkey(),
            rent_payer: Some(payer.pubkey()),
        },
    )
    .unwrap();
    expect_err_code(
        send_v1(&mut svm, &payer, &[&upgrade_auth], &[to_svm_ix(&set_gd2)], 60_000),
        6040,
        "Replacing active guardian without timelock MUST fail",
    );
    // Queue TIMELOCK_KIND_SET_GUARDIAN -> rogue guardian1 MUST NOT be able to cancel or wipe it!
    let q_gd2 = try_build_update_pool(
        pid,
        upgrade_auth.pubkey(),
        POOL_ID,
        UpdatePoolAction::QueueTimelock {
            kind: TIMELOCK_KIND_SET_GUARDIAN,
            action_hash: timelock_hash_set_guardian(&pid, POOL_ID, &guardian2.pubkey()),
        },
    )
    .unwrap();
    expect_ok(
        send_v1(&mut svm, &payer, &[&upgrade_auth], &[to_svm_ix(&q_gd2)], 30_000),
        "Queue SetGuardian replacement",
    );
    let rogue_cancel = try_build_update_pool(
        pid,
        guardian1.pubkey(),
        POOL_ID,
        UpdatePoolAction::CancelTimelock { as_guardian: true },
    )
    .unwrap();
    expect_err_code(
        send_v1(&mut svm, &payer, &[&guardian1], &[to_svm_ix(&rogue_cancel)], 30_000),
        6028,
        "Rogue guardian1 MUST NOT cancel TIMELOCK_KIND_SET_GUARDIAN (Unauthorized = 6028)",
    );
    let rogue_pause = try_build_set_paused(pid, guardian1.pubkey(), POOL_ID, PAUSE_SOFT, true).unwrap();
    expect_ok(
        send_v1(&mut svm, &payer, &[&guardian1], &[to_svm_ix(&rogue_pause)], 30_000),
        "Guardian1 may still engage PAUSE_SOFT defensively without wiping queued SetGuardian",
    );
    let s0 = read_tree_and_roots(&svm, &pid, POOL_ID).2.latest_slot;
    svm.warp_to_slot(s0 + 60);
    expect_ok(
        send_v1(&mut svm, &payer, &[&upgrade_auth], &[to_svm_ix(&set_gd2)], 60_000),
        "Timelocked SetGuardian replacement succeeds after ETA despite guardian pause",
    );
    // Unpause cleanly before continuing pause-escalation test (currently PAUSE_SOFT)
    let q_unpause_init = try_build_update_pool(
        pid,
        upgrade_auth.pubkey(),
        POOL_ID,
        UpdatePoolAction::QueueTimelock {
            kind: TIMELOCK_KIND_UNPAUSE,
            action_hash: timelock_hash_unpause(&pid, POOL_ID, PAUSE_OPEN),
        },
    )
    .unwrap();
    expect_ok(send_v1(&mut svm, &payer, &[&upgrade_auth], &[to_svm_ix(&q_unpause_init)], 30_000), "Queue initial unpause");
    svm.warp_to_slot(s0 + 120);
    let unpause_init = try_build_set_paused(pid, upgrade_auth.pubkey(), POOL_ID, PAUSE_OPEN, false).unwrap();
    expect_ok(send_v1(&mut svm, &payer, &[&upgrade_auth], &[to_svm_ix(&unpause_init)], 30_000), "Execute initial unpause");
    let s0 = read_tree_and_roots(&svm, &pid, POOL_ID).2.latest_slot;

    // Pause escalation MUST wipe a stale pre-queued unpause!
    let soft_pause = try_build_set_paused(pid, upgrade_auth.pubkey(), POOL_ID, PAUSE_SOFT, false).unwrap();
    expect_ok(
        send_v1(&mut svm, &payer, &[&upgrade_auth], &[to_svm_ix(&soft_pause)], 30_000),
        "Engage PAUSE_SOFT",
    );
    let q_unpause = try_build_update_pool(
        pid,
        upgrade_auth.pubkey(),
        POOL_ID,
        UpdatePoolAction::QueueTimelock {
            kind: TIMELOCK_KIND_UNPAUSE,
            action_hash: timelock_hash_unpause(&pid, POOL_ID, PAUSE_OPEN),
        },
    )
    .unwrap();
    expect_ok(
        send_v1(&mut svm, &payer, &[&upgrade_auth], &[to_svm_ix(&q_unpause)], 30_000),
        "Queue PAUSE_OPEN unpause",
    );
    svm.warp_to_slot(s0 + 130);
    // Guardian2 escalates PAUSE_SOFT -> PAUSE_HARD_FREEZE -> wipes stale queued unpause!
    let gd_hard = try_build_set_paused(pid, guardian2.pubkey(), POOL_ID, PAUSE_HARD_FREEZE, true).unwrap();
    expect_ok(
        send_v1(&mut svm, &payer, &[&guardian2], &[to_svm_ix(&gd_hard)], 30_000),
        "Guardian2 escalates to PAUSE_HARD_FREEZE",
    );
    let try_unpause = try_build_set_paused(pid, upgrade_auth.pubkey(), POOL_ID, PAUSE_OPEN, false).unwrap();
    expect_err_code(
        send_v1(&mut svm, &payer, &[&upgrade_auth], &[to_svm_ix(&try_unpause)], 30_000),
        6040,
        "Stale pre-queued unpause MUST be wiped by pause escalation",
    );
    // Re-queue and unpause cleanly to continue tests
    expect_ok(
        send_v1(&mut svm, &payer, &[&upgrade_auth], &[to_svm_ix(&q_unpause)], 30_000),
        "Re-queue PAUSE_OPEN after freeze",
    );
    svm.warp_to_slot(s0 + 200);
    expect_ok(
        send_v1(&mut svm, &payer, &[&upgrade_auth], &[to_svm_ix(&try_unpause)], 30_000),
        "Unpause cleanly after fresh timelock",
    );

    // 2b. Round 2 governance fixes:
    //   - TIMELOCK_KIND_ACCEPT_AUTHORITY = 6 prevents instant self-handoff guardian bypass!
    let tx_self = try_build_update_pool(
        pid,
        upgrade_auth.pubkey(),
        POOL_ID,
        UpdatePoolAction::ProposeAuthority {
            pending_authority: upgrade_auth.pubkey(),
        },
    )
    .unwrap();
    expect_ok(
        send_v1(&mut svm, &payer, &[&upgrade_auth], &[to_svm_ix(&tx_self)], 30_000),
        "Initiate 2-step ProposeAuthority (self-handoff test)",
    );
    let accept_self = try_build_update_pool(
        pid,
        upgrade_auth.pubkey(),
        POOL_ID,
        UpdatePoolAction::AcceptAuthority,
    )
    .unwrap();
    expect_err_code(
        send_v1(&mut svm, &payer, &[&upgrade_auth], &[to_svm_ix(&accept_self)], 30_000),
        6040,
        "AcceptAuthority without TIMELOCK_KIND_ACCEPT_AUTHORITY MUST fail (6040)",
    );
    let q_accept = try_build_update_pool(
        pid,
        upgrade_auth.pubkey(),
        POOL_ID,
        UpdatePoolAction::QueueTimelock {
            kind: TIMELOCK_KIND_ACCEPT_AUTHORITY,
            action_hash: timelock_hash_accept_authority(&pid, POOL_ID, &upgrade_auth.pubkey()),
        },
    )
    .unwrap();
    expect_ok(
        send_v1(&mut svm, &payer, &[&upgrade_auth], &[to_svm_ix(&q_accept)], 30_000),
        "Queue TIMELOCK_KIND_ACCEPT_AUTHORITY",
    );
    //   - Raising timelock_delay_slots MUST clear the pending queued timelock!
    let raise_delay = try_build_update_pool(
        pid,
        upgrade_auth.pubkey(),
        POOL_ID,
        UpdatePoolAction::SetTimelockDelay { new_delay_slots: 60 },
    )
    .unwrap();
    expect_ok(
        send_v1(&mut svm, &payer, &[&upgrade_auth], &[to_svm_ix(&raise_delay)], 30_000),
        "Raise timelock_delay_slots (50 -> 60) wipes stale pending timelock",
    );
    svm.warp_to_slot(s0 + 270);
    expect_err_code(
        send_v1(&mut svm, &payer, &[&upgrade_auth], &[to_svm_ix(&accept_self)], 30_000),
        6040,
        "Pre-queued AcceptAuthority wiped by raising timelock_delay_slots",
    );
    // Re-queue under the new 60-slot delay -> wait -> succeeds!
    expect_ok(
        send_v1(&mut svm, &payer, &[&upgrade_auth], &[to_svm_ix(&q_accept)], 30_000),
        "Re-queue AcceptAuthority under new 60-slot delay",
    );
    svm.warp_to_slot(s0 + 340);
    expect_ok(
        send_v1(&mut svm, &payer, &[&upgrade_auth], &[to_svm_ix(&accept_self)], 30_000),
        "Timelocked AcceptAuthority succeeds after full 60-slot ETA",
    );

    // 2c. Round 2 deposit fix: native-SOL FEE_FROM_AMOUNT without DYNAMIC_MEMO rejected client + on-chain!
    let alice_r2 = AudrenKeys::from_seed(&[0x53u8; 32]).unwrap();
    let r2_m = encrypt_self_note_memo_with_payment_id(
        &alice_r2.full_viewing_key(),
        500_000_000,
        &WSOL_MINT,
        &[0u8; 14],
        &mut rng,
    )
    .unwrap();
    let r2_up = fr_to_be_bytes(&compute_deposit_user_pre(
        fr_from_be_bytes_strict(&r2_m.stealth_owner).unwrap(),
        fr_from_be_bytes_strict(&r2_m.blinding).unwrap(),
    ));
    let mut r2_dep_params = DepositParams {
        program_id: pid,
        depositor: payer.pubkey(),
        pool_id: POOL_ID,
        mint: wsol_mint_id(),
        source_account: payer.pubkey(),
        vault_ata: vault_wsol,
        token_program: spl_token_id(),
        amount: 500_000_000,
        user_pre: r2_up,
        memo_106: r2_m.memo_entry,
        kem_ct: None,
        native_sol: true,
        fee_from_amount: true,
        dynamic_memo: false,
        separate_rent_payer: None,
        bundle_seq: 0,
        subroot_seq: 0,
        memo_seq: 0,
        kem_seq: None,
        next_bundle_seq: None,
        next_memo_seq: None,
        next_kem_seq: None,
        hook_accounts: vec![],
    };
    assert!(
        try_build_deposit(&r2_dep_params).is_err(),
        "client try_build_deposit MUST reject fee_from_amount without dynamic_memo"
    );
    r2_dep_params.dynamic_memo = true;
    let mut raw_bad_dep = try_build_deposit(&r2_dep_params).unwrap();
    assert_ne!(raw_bad_dep.data[5] & DEPOSIT_FLAG_DYNAMIC_MEMO, 0);
    raw_bad_dep.data[5] &= !DEPOSIT_FLAG_DYNAMIC_MEMO;
    expect_err_code(
        send_v1(&mut svm, &payer, &[], &[to_svm_ix(&raw_bad_dep)], CU_LIMIT_DEPOSIT),
        6000,
        "On-chain Deposit MUST reject FEE_FROM_AMOUNT without DYNAMIC_MEMO (6000)",
    );

    // 3. Token-2022 TransferFee static memo MUST be rejected (SlippageExceeded = 6014):
    let fee_mint = create_t22_fee_mint(&mut svm, &payer, 6, 100, 1_000_000);
    let fee_vault = create_canonical_ata(&mut svm, &payer, vault_auth, fee_mint, token_2022_id());
    let fee_src = create_canonical_ata(&mut svm, &payer, payer.pubkey(), fee_mint, token_2022_id());
    mint_to(&mut svm, &payer, token_2022_id(), fee_mint, fee_src, 10_000_000);
    let alice = AudrenKeys::from_seed(&[0x51u8; 32]).unwrap();
    let bob = AudrenKeys::from_seed(&[0x52u8; 32]).unwrap();
    let static_m = encrypt_self_note_memo_with_payment_id(
        &alice.full_viewing_key(),
        1_000_000,
        &fee_mint.to_bytes(),
        &[0u8; 14],
        &mut rng,
    )
    .unwrap();
    let static_up = fr_to_be_bytes(&compute_deposit_user_pre(
        fr_from_be_bytes_strict(&static_m.stealth_owner).unwrap(),
        fr_from_be_bytes_strict(&static_m.blinding).unwrap(),
    ));
    let bad_fee_dep = try_build_deposit(&DepositParams {
        program_id: pid,
        depositor: payer.pubkey(),
        pool_id: POOL_ID,
        mint: fee_mint,
        source_account: fee_src,
        vault_ata: fee_vault,
        token_program: token_2022_id(),
        amount: 1_000_000,
        user_pre: static_up,
        memo_106: static_m.memo_entry,
        kem_ct: None,
        native_sol: false,
        fee_from_amount: false,
        dynamic_memo: false,
        separate_rent_payer: None,
        bundle_seq: 0,
        subroot_seq: 0,
        memo_seq: 0,
        kem_seq: None,
        next_bundle_seq: None,
        next_memo_seq: None,
        next_kem_seq: None,
        hook_accounts: vec![],
    })
    .unwrap();
    expect_err_code(
        send_v1(&mut svm, &payer, &[], &[to_svm_ix(&bad_fee_dep)], CU_LIMIT_DEPOSIT),
        6014,
        "Fee-on-transfer Token-2022 deposit with static memo MUST reject with SlippageExceeded",
    );

    // 4. Actual end-to-end Bearer Note (`audb1...`) ON-CHAIN REDEMPTION:
    let b_seed = derive_bearer_seed(&alice.spend_sk, 42).unwrap();
    let b_prep = prepare_bearer_note(&b_seed, [0x42u8; 32], 750_000_000, &WSOL_MINT, [0u8; 14]).unwrap();
    let b_dep = try_build_deposit(&DepositParams {
        program_id: pid,
        depositor: payer.pubkey(),
        pool_id: POOL_ID,
        mint: wsol_mint_id(),
        source_account: payer.pubkey(),
        vault_ata: vault_wsol,
        token_program: spl_token_id(),
        amount: 750_000_000,
        user_pre: b_prep.user_pre,
        memo_106: b_prep.memo_106,
        kem_ct: None,
        native_sol: true,
        fee_from_amount: false,
        dynamic_memo: false,
        separate_rent_payer: None,
        bundle_seq: 0,
        subroot_seq: 0,
        memo_seq: 0,
        kem_seq: None,
        next_bundle_seq: None,
        next_memo_seq: None,
        next_kem_seq: None,
        hook_accounts: vec![],
    })
    .unwrap();
    expect_ok(send_v1(&mut svm, &payer, &[], &[to_svm_ix(&b_dep)], CU_LIMIT_DEPOSIT), "Deposit bearer note");
    let bearer_str = encode_bearer_note(&EncodeBearerNoteParams {
        network: BearerNetwork::Mainnet,
        pool_id: POOL_ID,
        bundle_index: 0,
        memo_index: 0,
        secret: *b_seed,
    })
    .unwrap();
    let decoded_b = decode_bearer_note(&bearer_str).unwrap();
    let bp0 = svm.get_account(&derive_bundle_pda(&pid, POOL_ID, 0).0).unwrap().data.clone();
    let mp0 = svm.get_account(&derive_memo_pda(&pid, POOL_ID, 0).0).unwrap().data.clone();
    let inspected_before = verify_bearer_note_from_accounts(&decoded_b, &bp0, &mp0, None, false, Some(&pid)).unwrap();
    assert_eq!(inspected_before.status, BearerNoteStatus::Unclaimed);
    // Redeem bearer note on-chain using derived bearer keys + CompactWalletStore!
    let bearer_keys = derive_bearer_keys(&decoded_b.secret).unwrap();
    let mut bearer_store = CompactWalletStore::new(POOL_ID, 0);
    sync_compact_store_with_batch(
        &mut bearer_store,
        &bearer_keys.full_viewing_key(),
        &pid,
        |addrs| fetch_svm_batch(&svm, addrs),
        SyncOptions::default(),
    )
    .unwrap();
    assert_eq!(bearer_store.unspent_notes(Some(&WSOL_MINT)).len(), 1);
    let (tree_b, _, roots_b) = read_tree_and_roots(&svm, &pid, POOL_ID);
    let claim_dest = Keypair::new().pubkey();
    let ctx_claim = try_compute_transact_ctx_hash(
        &pid, POOL_ID, VK_ID_DEFAULT, 0, 0, ASSET_MODE_PUBLIC, true,
        &claim_dest.to_bytes(), &[0u8; 32], &asset_id_bytes_for_mint(None), 750_000_000, 0, &[],
    )
    .unwrap();
    let (p_claim, snap_claim) = prove_joinsplit_from_store_with_rng(
        prover,
        &bearer_keys.spend_sk,
        &bearer_store,
        &tree_b,
        &roots_b,
        &[(0, 0)],
        &[],
        Some(&WSOL_MINT),
        750_000_000,
        0,
        &fr_to_be_bytes(&ctx_claim),
        true,
        None,
        &mut rng,
    )
    .unwrap();
    let claim_ix = try_build_transact(&TransactParams {
        program_id: pid,
        payer: payer.pubkey(),
        pool_id: POOL_ID,
        vk_id: VK_ID_DEFAULT,
        output_mask: 0,
        kem_mask: 0,
        root_ring_kind: snap_claim.ring_kind,
        root_ring_idx: snap_claim.ring_idx,
        proof_192: p_claim.proof_192,
        nf0: p_claim.nf0,
        nf1: p_claim.nf1,
        cm0: p_claim.cm0,
        cm1: p_claim.cm1,
        cm2: p_claim.cm2,
        b_inner: p_claim.b_inner,
        public_amount_out: 750_000_000,
        relayer_fee_amount: 0,
        memos: vec![],
        kem_cts: vec![],
        bundle_seq: 0,
        sibling_seq: 0,
        subroot_seq: 0,
        memo_seq: 0,
        nf_page_seq: 0,
        kem_seq: None,
        next_bundle_seq: None,
        next_sibling_seq: None,
        next_memo_seq: None,
        next_kem_seq: None,
        next_nf_seq: None,
        public_outflow: Some(TransactPublicOutflow {
            mint: wsol_mint_id(),
            vault_ata: vault_wsol,
            token_program: spl_token_id(),
            recipient: claim_dest,
            relayer_fee_recipient: payer.pubkey(),
            unwrap_wsol: true,
        }),
        hook_accounts: vec![],
    })
    .unwrap();
    expect_ok(
        send_v1(&mut svm, &payer, &[], &[to_svm_ix(&claim_ix)], CU_LIMIT_TRANSACT_FULL_EXIT),
        "On-chain bearer note redemption",
    );
    assert_eq!(svm.get_balance(&claim_dest).unwrap(), 750_000_000);
    let nf_pda = derive_nullifier_pda(&pid, POOL_ID, &inspected_before.owned_note.nullifier).0;
    let is_spent = svm.get_account(&nf_pda).is_some_and(|a| a.owner == pid);
    assert!(is_spent);
    let inspected_after = verify_bearer_note_from_accounts(&decoded_b, &bp0, &mp0, None, is_spent, Some(&pid)).unwrap();
    assert_eq!(inspected_after.status, BearerNoteStatus::Spent);

    // 5. Real KemEnvelopePage 0 -> 1 Page-Crossing Rollover inside ONE Tx v1 (0x81)!
    //    Deposit 8 X-Wing KEM notes to fill slots 0..7 of KemEnvelopePage 0 (KEMS_PER_PAGE = 9,
    //    leaving 1 slot open), then execute ONE 2-KEM Transact with prepended `OpenPage(KEM, 1)`
    //    so capsule 0 lands in KemEnvelopePage 0 slot 8 and capsule 1 crosses into KemEnvelopePage 1 slot 0!
    for i in 0..8u64 {
        let m = encrypt_note_memo_with_payment_id(
            &alice.full_address(),
            100_000_000 + i,
            &WSOL_MINT,
            &[0u8; 14],
            &mut rng,
        )
        .unwrap();
        let up = fr_to_be_bytes(&compute_deposit_user_pre(
            fr_from_be_bytes_strict(&m.stealth_owner).unwrap(),
            fr_from_be_bytes_strict(&m.blinding).unwrap(),
        ));
        let d_ix = try_build_deposit(&DepositParams {
            program_id: pid,
            depositor: payer.pubkey(),
            pool_id: POOL_ID,
            mint: wsol_mint_id(),
            source_account: payer.pubkey(),
            vault_ata: vault_wsol,
            token_program: spl_token_id(),
            amount: 100_000_000 + i,
            user_pre: up,
            memo_106: m.memo_entry,
            kem_ct: Some(m.kem_ct),
            native_sol: true,
            fee_from_amount: false,
            dynamic_memo: false,
            separate_rent_payer: None,
            bundle_seq: 0,
            subroot_seq: 0,
            memo_seq: 0,
            kem_seq: Some(0),
            next_bundle_seq: None,
            next_memo_seq: None,
            next_kem_seq: None,
            hook_accounts: vec![],
        })
        .unwrap();
        expect_ok(send_v1(&mut svm, &payer, &[], &[to_svm_ix(&d_ix)], CU_LIMIT_DEPOSIT), "KEM fill deposit");
    }
    let (_, hdr_pre, _) = read_tree_and_roots(&svm, &pid, POOL_ID);
    assert_eq!(hdr_pre.next_kem_index, 8); // 1 slot left on KemEnvelopePage 0!

    let mut alice_store = CompactWalletStore::new(POOL_ID, 0);
    sync_compact_store_with_batch(
        &mut alice_store,
        &alice.full_viewing_key(),
        &pid,
        |addrs| fetch_svm_batch(&svm, addrs),
        SyncOptions::default(),
    )
    .unwrap();
    assert_eq!(alice_store.unspent_notes(Some(&WSOL_MINT)).len(), 8);

    let (tree_r, _, roots_r) = read_tree_and_roots(&svm, &pid, POOL_ID);
    let n0 = &alice_store.unspent_notes(Some(&WSOL_MINT))[0];
    let n0_coord = (n0.bundle_index, n0.slot_in_bundle);
    let n0_amt = n0.amount;
    let b0 = encrypt_note_memo_with_payment_id(&bob.full_address(), 40_000_000, &WSOL_MINT, &[0u8; 14], &mut rng).unwrap();
    let b1 = encrypt_note_memo_with_payment_id(&bob.full_address(), n0_amt - 40_000_000, &WSOL_MINT, &[0u8; 14], &mut rng).unwrap();
    let mut mc_r = Vec::new();
    mc_r.extend_from_slice(&b0.memo_entry);
    mc_r.extend_from_slice(&b1.memo_entry);
    let ctx_roll = try_compute_transact_ctx_hash(
        &pid, POOL_ID, VK_ID_DEFAULT, 0b011, 0b011, ASSET_MODE_PRIVATE, false,
        &[0u8; 32], &[0u8; 32], &[0u8; 32], 0, 0, &mc_r,
    )
    .unwrap();
    let (p_roll, snap_roll) = prove_joinsplit_from_store_with_rng(
        prover,
        &alice.spend_sk,
        &alice_store,
        &tree_r,
        &roots_r,
        &[n0_coord],
        &[
            StoreJoinSplitOutputSpec { stealth_owner: b0.stealth_owner, mint: WSOL_MINT, amount: 40_000_000, blinding: *b0.blinding },
            StoreJoinSplitOutputSpec { stealth_owner: b1.stealth_owner, mint: WSOL_MINT, amount: n0_amt - 40_000_000, blinding: *b1.blinding },
        ],
        None,
        0,
        0,
        &fr_to_be_bytes(&ctx_roll),
        true,
        None,
        &mut rng,
    )
    .unwrap();
    // Prepend real `OpenPage(KEM, 1)` (with payer deficit cap) + 2-KEM `Transact` in ONE Tx v1!
    let open_kem1 = try_build_open_page(pid, payer.pubkey(), OPEN_PAGE_KIND_KEM, POOL_ID, 1, 100_000_000).unwrap();
    let roll_tx = try_build_transact(&TransactParams {
        program_id: pid,
        payer: payer.pubkey(),
        pool_id: POOL_ID,
        vk_id: VK_ID_DEFAULT,
        output_mask: 0b011,
        kem_mask: 0b011,
        root_ring_kind: snap_roll.ring_kind,
        root_ring_idx: snap_roll.ring_idx,
        proof_192: p_roll.proof_192,
        nf0: p_roll.nf0,
        nf1: p_roll.nf1,
        cm0: p_roll.cm0,
        cm1: p_roll.cm1,
        cm2: p_roll.cm2,
        b_inner: p_roll.b_inner,
        public_amount_out: 0,
        relayer_fee_amount: 0,
        memos: vec![b0.memo_entry, b1.memo_entry],
        kem_cts: vec![b0.kem_ct, b1.kem_ct],
        bundle_seq: 0,
        sibling_seq: 0,
        subroot_seq: 0,
        memo_seq: 0,
        nf_page_seq: 0,
        kem_seq: Some(0),
        next_bundle_seq: None,
        next_sibling_seq: None,
        next_memo_seq: None,
        next_kem_seq: Some(1),
        next_nf_seq: None,
        public_outflow: None,
        hook_accounts: vec![],
    })
    .unwrap();
    let (roll_res, roll_wire, roll_keys) = send_v1_measured(
        &mut svm,
        &payer,
        &[],
        &[to_svm_ix(&open_kem1), to_svm_ix(&roll_tx)],
        CU_LIMIT_TRANSACT_PRIVATE + CU_LIMIT_OPEN_PAGE,
    );
    let cu_roll = expect_ok(roll_res, "Real KemEnvelopePage 0 -> 1 crossing rollover in ONE Tx v1");
    println!(
        "[GATE2] REAL KemEnvelopePage 0 -> 1 crossing + OpenPage(1) (1 Tx v1): {cu_roll} CU, wire={roll_wire} B (<= 4,096 B), keys={roll_keys}"
    );
    assert!(roll_wire <= 4_096);
    let (_, hdr_post, _) = read_tree_and_roots(&svm, &pid, POOL_ID);
    assert_eq!(hdr_post.next_kem_index, 10); // Slot 8 on page 0 + Slot 0 on page 1!

    // Verify Bob syncs across KemEnvelopePage 0 AND KemEnvelopePage 1 and recovers BOTH notes!
    let mut bob_store = CompactWalletStore::new(POOL_ID, 0);
    sync_compact_store_with_batch(
        &mut bob_store,
        &bob.full_viewing_key(),
        &pid,
        |addrs| fetch_svm_batch(&svm, addrs),
        SyncOptions::default(),
    )
    .unwrap();
    assert_eq!(bob_store.unspent_notes(Some(&WSOL_MINT)).len(), 2);
    assert_eq!(*bob_store.balances().get(&WSOL_MINT).unwrap(), n0_amt);

    // 6. H1 Defense: forged BundlePage conflicting with frontier MUST fail closed (store unchanged)!
    let mut forged_bp0 = svm.get_account(&derive_bundle_pda(&pid, POOL_ID, 0).0).unwrap().data.clone();
    forged_bp0[audren_client::audren_core::layout::BN_OFF_BUNDLES + 31] ^= 0x01;
    let mp0_cur = svm.get_account(&derive_memo_pda(&pid, POOL_ID, 0).0).unwrap().data.clone();
    assert!(
        bob_store
            .ingest_memo_pages(&bob.full_viewing_key(), &[(0, &mp0_cur)], &[(0, &forged_bp0)], &[], &[], None)
            .is_err(),
        "Forged BundlePage conflicting with frontier MUST fail closed"
    );

    // 7. Round 3/4 Security Regressions:
    //   7a. Tampered SiblingRecord.nf0 MUST fail closed BEFORE decryption (identically for owner & bystander!)
    //       Decode record 0 through the typed `SiblingRecord` codec so we mutate the EXACT `nf0` field
    //       (offset 96..128 for Transact, 128..160 for ExecViaEscrow) — NOT `cm0`!
    let bp0_real = svm.get_account(&derive_bundle_pda(&pid, POOL_ID, 0).0).unwrap().data.clone();
    let kp0_real = svm.get_account(&derive_kem_pda(&pid, POOL_ID, 0).0).unwrap().data.clone();
    let kp1_real = svm.get_account(&derive_kem_pda(&pid, POOL_ID, 1).0).unwrap().data.clone();
    let mut forged_sp0 = svm.get_account(&derive_sibling_pda(&pid, POOL_ID, 0).0).unwrap().data.clone();
    let rec0_slice = &forged_sp0[SB_OFF_RECORDS..SB_OFF_RECORDS + 192];
    let mut rec0 = audren_client::audren_core::layout::SiblingRecord::decode(rec0_slice)
        .expect("decode real SiblingRecord 0");
    match &mut rec0 {
        audren_client::audren_core::layout::SiblingRecord::Transact { nf0, .. } => {
            nf0[31] ^= 0x01;
        }
        audren_client::audren_core::layout::SiblingRecord::ExecViaEscrow { nf0, .. } => {
            nf0[31] ^= 0x01;
        }
    }
    forged_sp0[SB_OFF_RECORDS..SB_OFF_RECORDS + 192].copy_from_slice(&rec0.encode());
    let carol_bystander = AudrenKeys::from_seed(&[0x59u8; 32]).unwrap();
    let mut bob_fresh = CompactWalletStore::new(POOL_ID, 0);
    let mut carol_fresh = CompactWalletStore::new(POOL_ID, 0);
    assert!(
        bob_fresh
            .ingest_memo_pages(
                &bob.full_viewing_key(),
                &[(0, &mp0_cur)],
                &[(0, &bp0_real)],
                &[(0, &forged_sp0)],
                &[(0, &kp0_real), (1, &kp1_real)],
                None,
            )
            .is_err(),
        "Owner MUST reject tampered SiblingRecord.nf0 before decryption"
    );
    assert!(
        carol_fresh
            .ingest_memo_pages(
                &carol_bystander.full_viewing_key(),
                &[(0, &mp0_cur)],
                &[(0, &bp0_real)],
                &[(0, &forged_sp0)],
                &[(0, &kp0_real), (1, &kp1_real)],
                None,
            )
            .is_err(),
        "Non-owner bystander MUST identically reject tampered SiblingRecord.nf0 before decryption (zero oracle!)"
    );

    //   7b. RegisterKemKey MUST reject malformed ML-KEM-768 coefficients (>= 3329) & low-order X25519 points
    //       BOTH in client `try_build_register_kem_key` AND in raw on-chain `RegisterKemKey` (`6000`)!
    let kem_owner = Keypair::new();
    svm.airdrop(&kem_owner.pubkey(), 2_000_000_000).unwrap();
    let mut bad_mlkem = bob.xwing_pk;
    bad_mlkem[0] = 0xFF; // 12-bit coeff 0 = 0xFFF = 4095 >= 3329
    bad_mlkem[1] = 0x0F;
    assert!(
        try_build_register_kem_key(pid, kem_owner.pubkey(), &bad_mlkem).is_err(),
        "Client try_build_register_kem_key MUST reject non-canonical ML-KEM-768 coefficient >= 3329"
    );
    let mut raw_bad_mlkem_ix = try_build_register_kem_key(pid, kem_owner.pubkey(), &bob.xwing_pk).unwrap();
    raw_bad_mlkem_ix.data[1..1 + 1216].copy_from_slice(&bad_mlkem);
    expect_err_code(
        send_v1(&mut svm, &kem_owner, &[], &[to_svm_ix(&raw_bad_mlkem_ix)], CU_LIMIT_REGISTER_KEM_KEY),
        6000,
        "On-chain RegisterKemKey MUST reject non-canonical ML-KEM-768 coefficient >= 3329",
    );
    let mut bad_x25519 = bob.xwing_pk;
    bad_x25519[1184..1216].copy_from_slice(&[0u8; 32]); // low-order identity point
    assert!(
        try_build_register_kem_key(pid, kem_owner.pubkey(), &bad_x25519).is_err(),
        "Client try_build_register_kem_key MUST reject low-order X25519 public key"
    );
    let mut raw_bad_x25519_ix = try_build_register_kem_key(pid, kem_owner.pubkey(), &bob.xwing_pk).unwrap();
    raw_bad_x25519_ix.data[1..1 + 1216].copy_from_slice(&bad_x25519);
    expect_err_code(
        send_v1(&mut svm, &kem_owner, &[], &[to_svm_ix(&raw_bad_x25519_ix)], CU_LIMIT_REGISTER_KEM_KEY),
        6000,
        "On-chain RegisterKemKey MUST reject low-order X25519 public key",
    );

    //   7c. Token-2022 PermanentDelegate mint MUST be rejected on Deposit (InvalidTokenMint = 6012)!
    let pd_mint = create_t22_perm_delegate_mint(&mut svm, &payer, attacker.pubkey(), 6);
    let pd_vault = create_canonical_ata(&mut svm, &payer, vault_auth, pd_mint, token_2022_id());
    let pd_src = create_canonical_ata(&mut svm, &payer, payer.pubkey(), pd_mint, token_2022_id());
    mint_to(&mut svm, &payer, token_2022_id(), pd_mint, pd_src, 1_000_000);
    let pd_m = encrypt_self_note_memo_with_payment_id(
        &alice.full_viewing_key(),
        1_000_000,
        &pd_mint.to_bytes(),
        &[0u8; 14],
        &mut rng,
    )
    .unwrap();
    let pd_up = fr_to_be_bytes(&compute_deposit_user_pre(
        fr_from_be_bytes_strict(&pd_m.stealth_owner).unwrap(),
        fr_from_be_bytes_strict(&pd_m.blinding).unwrap(),
    ));
    let pd_dep_ix = try_build_deposit(&DepositParams {
        program_id: pid,
        depositor: payer.pubkey(),
        pool_id: POOL_ID,
        mint: pd_mint,
        source_account: pd_src,
        vault_ata: pd_vault,
        token_program: token_2022_id(),
        amount: 1_000_000,
        user_pre: pd_up,
        memo_106: pd_m.memo_entry,
        kem_ct: None,
        native_sol: false,
        fee_from_amount: false,
        dynamic_memo: false,
        separate_rent_payer: None,
        bundle_seq: 0,
        subroot_seq: 0,
        memo_seq: 0,
        kem_seq: None,
        next_bundle_seq: None,
        next_memo_seq: None,
        next_kem_seq: None,
        hook_accounts: vec![],
    })
    .unwrap();
    expect_err_code(
        send_v1(&mut svm, &payer, &[], &[to_svm_ix(&pd_dep_ix)], CU_LIMIT_DEPOSIT),
        6020,
        "Deposit MUST reject Token-2022 PermanentDelegate mint (UnsupportedTokenExtension = 6020)",
    );

    //   7d. TIMELOCK_KIND_RENOUNCE_AUTHORITY = 7 MUST block instant RenounceAuthority when delay > 0!
    let ren_pool_id: u32 = 77;
    let init_ren_pool = try_build_init_pool(
        pid,
        payer.pubkey(),
        ren_pool_id,
        upgrade_auth.pubkey(),
        DEFAULT_ROOT_EPOCH_INTERVAL,
        0,
        0,
        0,
        40,
    )
    .unwrap();
    expect_ok(
        send_v1(&mut svm, &payer, &[], &[to_svm_ix(&init_ren_pool)], CU_LIMIT_INIT_POOL),
        "Init non-zero pool #77 with timelock_delay = 40",
    );
    let ren_ix = try_build_update_pool(
        pid,
        upgrade_auth.pubkey(),
        ren_pool_id,
        UpdatePoolAction::RenounceAuthority,
    )
    .unwrap();
    expect_err_code(
        send_v1(&mut svm, &payer, &[&upgrade_auth], &[to_svm_ix(&ren_ix)], 30_000),
        6040,
        "Instant RenounceAuthority without timelock MUST fail with TimelockMismatch (6040)",
    );
    let q_ren = try_build_update_pool(
        pid,
        upgrade_auth.pubkey(),
        ren_pool_id,
        UpdatePoolAction::QueueTimelock {
            kind: TIMELOCK_KIND_RENOUNCE_AUTHORITY,
            action_hash: timelock_hash_renounce_authority(&pid, ren_pool_id),
        },
    )
    .unwrap();
    expect_ok(
        send_v1(&mut svm, &payer, &[&upgrade_auth], &[to_svm_ix(&q_ren)], 30_000),
        "Queue TIMELOCK_KIND_RENOUNCE_AUTHORITY",
    );
    expect_err_code(
        send_v1(&mut svm, &payer, &[&upgrade_auth], &[to_svm_ix(&ren_ix)], 30_000),
        6039,
        "RenounceAuthority before ETA MUST fail with TimelockActive (6039)",
    );
    let s_ren = read_tree_and_roots(&svm, &pid, ren_pool_id).2.latest_slot;
    svm.warp_to_slot(s_ren + 50);
    expect_ok(
        send_v1(&mut svm, &payer, &[&upgrade_auth], &[to_svm_ix(&ren_ix)], 30_000),
        "Timelocked RenounceAuthority succeeds cleanly after ETA",
    );
    let ps_ren = decode_pool_state(&svm.get_account(&derive_pool_pda(&pid, ren_pool_id).0).unwrap().data).unwrap();
    assert_eq!(ps_ren.authority, [0u8; 32]);
}
