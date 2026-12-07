//! End-to-End LiteSVM Integration & Security Regression Suite for Audren v1
//! (sBPFv3 + BN254 Groth16 + Transaction v1 `0x81`).
//!
//! Executes real compiled `audren.so`, `audren_mock_router.so`, and `audren_mock_hook.so`
//! sBPFv3 binaries inside LiteSVM (`agave-feature-set 4.3.2`) over real Solana Transaction v1
//! (`0x81`, `4,096 B`) wire messages.

use std::collections::BTreeSet;
use std::path::PathBuf;

use agave_feature_set::FeatureSet;
use ark_bn254::Fr;
use audren_client::{
    audren_circuits::{
        joinsplit::{JoinSplitInputWitness, JoinSplitOutputWitness},
        merkle::{zero_hashes_4ary, MerklePath4Ary},
        note::derive_stealth_owner,
        poseidon::fr_to_be_bytes,
    },
    audren_core::{
        instruction::{
            ASSET_MODE_PRIVATE, ASSET_MODE_PUBLIC, DEPOSIT_FLAG_DYNAMIC_MEMO,
            DEPOSIT_FLAG_SEPARATE_RENT_PAYER, OPEN_PAGE_KIND_MEMO, OPEN_PAGE_KIND_SUBROOT,
            OPEN_PAGE_KIND_SUBTREE, PAUSE_HARD_FREEZE, PAUSE_OPEN, PAUSE_SOFT, VK_ID_DEFAULT,
        },
        layout::{
            read_32, read_u16, read_u64, GlobalRootHistory, LaneTreeHeader, PoolGuardian,
            PoolState, RootCheckpoint, VaultGuard, LN_OFF_NEXT_LEAF, MEMO_CT_LEN,
            MEMO_NOTES_PER_PAGE, MEMO_PAGE_LEN, MM_OFF_CIPHERTEXTS, MM_OFF_COUNT,
            MM_OFF_EPHEMERAL_PKS, MM_OFF_VIEW_TAGS, PL_OFF_PENDING_AUTHORITY, PL_OFF_RESERVED_24,
            ROOT_HISTORY_LEN, SB_OFF_LEAVES, SUBROOT_PAGE_LEN, SUBTREE_LEAVES, SUBTREE_PAGE_LEN,
        },
        ASSOCIATED_TOKEN_PROGRAM_ID, AUDREN_PROGRAM_ID, CLASSIC_TOKEN_PROGRAM_ID,
        CU_LIMIT_ARCHIVE_ROOT, CU_LIMIT_DEPOSIT, CU_LIMIT_DEPOSIT_HOOK,
        CU_LIMIT_EXEC_VIA_ESCROW_BASE, CU_LIMIT_INIT_LANE, CU_LIMIT_INIT_POOL,
        CU_LIMIT_INIT_ROOT_HISTORY, CU_LIMIT_OPEN_PAGE, CU_LIMIT_TRANSACT_FULL_EXIT,
        CU_LIMIT_TRANSACT_PRIVATE, CU_LIMIT_TRANSACT_WITHDRAW, CU_LIMIT_TRANSACT_WITHDRAW_HOOK,
        CU_LIMIT_TRIP_SOUNDNESS_CANARY, DEFAULT_ROOT_EPOCH_INTERVAL, EPOCH_RING_LEN, NUM_LANES,
        PROTOCOL_VERSION, ROOT_RING_EPOCH, ROOT_RING_SLOT, SLOT_RING_LEN, SYSTEM_PROGRAM_ID,
        TOKEN_2022_PROGRAM_ID, WSOL_MINT,
    },
    balance_proof::{
        balance_proof_rpc_accounts, prove_threshold_balance,
        verify_threshold_balance_proof_crypto, verify_threshold_balance_proof_on_chain,
        verify_threshold_balance_proof_on_chain_at_slot,
        verify_threshold_balance_proof_on_chain_with_checkpoints, BalanceProofVerifyExpectation,
        RootVerificationSource, ThresholdSubProofWitnessInput,
    },
    instructions::{
        build_archive_root, build_auto_open_page_ixs, build_deposit, build_deposit_with_options,
        build_exec_via_escrow, build_init_lane, build_init_pool, build_init_root_history,
        build_open_page, build_set_paused, build_transact, build_trip_soundness_canary,
        build_update_pool, compute_exec_ctx_hash, compute_page_rollovers,
        compute_soundness_canary_public_input, compute_transact_ctx_hash,
        deterministic_note_rent_fee, plan_auto_open_pages, recommended_cu_limit_archive_root,
        recommended_cu_limit_deposit, recommended_cu_limit_exec_via_escrow,
        recommended_cu_limit_init_lane, recommended_cu_limit_init_pool,
        recommended_cu_limit_init_root_history, recommended_cu_limit_open_page,
        recommended_cu_limit_transact, recommended_cu_limit_trip_soundness_canary,
        try_build_exec_via_escrow_v2, try_compute_exec_ctx_hash_v2, AudrenAccountMeta,
        AudrenInstruction, ExecViaEscrowOptions, UpdatePoolAction,
    },
    keys::{
        check_memo_view_tag, encrypt_note_memo, encrypt_note_memo_with_payment_id,
        encrypt_self_note_memo_with_payment_id, prepare_dynamic_deposit_for_recipient,
        prepare_dynamic_note_memo, prepare_dynamic_self_deposit, prepare_dynamic_self_note_memo,
        try_decrypt_and_verify_memo_entry, AudrenAddress, AudrenKeys,
    },
    pda::{
        derive_ata, derive_escrow_pda, derive_guardian_pda, derive_lane_pda, derive_lane_rent_pda,
        derive_memo_pda, derive_nf_page_pda, derive_nullifier_pda, derive_pool_pda,
        derive_root_checkpoint_pda, derive_roots_pda, derive_subtree_pda, derive_unwrap_pda,
        derive_vault_auth_pda, derive_vault_guard_pda,
    },
    prover::{asset_id_bytes_for_mint, asset_id_for_mint, AudrenProver},
    router::prepare_escrow_accounts_for_audren,
    scanner::{decode_global_root_history, reconstruct_witness_for_notes, reconstruct_witness_with},
    store::CompactWalletStore,
};
use litesvm::{types::TransactionResult, LiteSVM};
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
use solana_system_interface::instruction as sys_ix;
use solana_transaction::versioned::VersionedTransaction;
use spl_token_2022_interface::{
    extension::{
        transfer_fee::instruction as transfer_fee_ix,
        transfer_hook::instruction as transfer_hook_ix, ExtensionType,
    },
    instruction as token_ix,
    state::{Account as TokenAccount, Mint},
};

const POOL_ID: u32 = 0;
const ROOT_EPOCH_INTERVAL: u64 = DEFAULT_ROOT_EPOCH_INTERVAL;
const DEFAULT_LOADED_ACCOUNTS_DATA_SIZE: u32 = 64 * 1024 * 1024;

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

fn deploy_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../target/deploy")
        .canonicalize()
        .expect("run scripts/build-sbf.py for audren, mock-router, and mock-hook first")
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

    // Seed canonical Solana genesis WSOL Mint (82 B, decimals = 9, is_initialized = 1)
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
fn send_v1(
    svm: &mut LiteSVM,
    payer: &Keypair,
    extra_signers: &[&Keypair],
    ixs: &[Instruction],
    cu_limit: u32,
) -> TransactionResult {
    svm.expire_blockhash();
    let config = TransactionConfig::empty()
        .with_compute_unit_limit(cu_limit)
        .with_loaded_accounts_data_size_limit(DEFAULT_LOADED_ACCOUNTS_DATA_SIZE);
    let blockhash = svm.latest_blockhash();
    let msg = v1::Message::try_compile_with_config(&payer.pubkey(), ixs, blockhash, config)
        .expect("compile v1 message");
    let mut signers: Vec<&Keypair> = vec![payer];
    signers.extend_from_slice(extra_signers);
    let tx = VersionedTransaction::try_new(VersionedMessage::V1(msg), &signers).expect("sign v1");
    let wire = wincode::serialize(&tx).expect("wincode-serialize v1");
    assert_eq!(wire[0], 0x81, "Solana Transaction v1 must start with 0x81");
    svm.send_transaction(tx)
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
    expect_ok(send_v1(svm, payer, &[], &[ix], 200_000), "create canonical ATA");
    ata
}

fn create_spl_mint(svm: &mut LiteSVM, payer: &Keypair, decimals: u8) -> Address {
    let mint = Keypair::new();
    let rent = svm.minimum_balance_for_rent_exemption(Mint::LEN);
    let ixs = vec![
        sys_ix::create_account(
            &payer.pubkey(),
            &mint.pubkey(),
            rent,
            Mint::LEN as u64,
            &spl_token_id(),
        ),
        token_ix::initialize_mint(&spl_token_id(), &mint.pubkey(), &payer.pubkey(), None, decimals)
            .unwrap(),
    ];
    expect_ok(send_v1(svm, payer, &[&mint], &ixs, 200_000), "create SPL mint");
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
    let space = ExtensionType::try_calculate_account_len::<Mint>(&[
        ExtensionType::TransferFeeConfig,
    ])
    .unwrap();
    let rent = svm.minimum_balance_for_rent_exemption(space);
    let ixs = vec![
        sys_ix::create_account(
            &payer.pubkey(),
            &mint.pubkey(),
            rent,
            space as u64,
            &token_2022_id(),
        ),
        transfer_fee_ix::initialize_transfer_fee_config(
            &token_2022_id(),
            &mint.pubkey(),
            Some(&payer.pubkey()),
            Some(&payer.pubkey()),
            fee_bps,
            max_fee,
        )
        .unwrap(),
        token_ix::initialize_mint(
            &token_2022_id(),
            &mint.pubkey(),
            &payer.pubkey(),
            None,
            decimals,
        )
        .unwrap(),
    ];
    expect_ok(send_v1(svm, payer, &[&mint], &ixs, 250_000), "create T22 fee mint");
    mint.pubkey()
}

fn create_t22_hook_mint(
    svm: &mut LiteSVM,
    payer: &Keypair,
    decimals: u8,
    hook_prog: Address,
) -> Address {
    let mint = Keypair::new();
    let space = ExtensionType::try_calculate_account_len::<Mint>(&[
        ExtensionType::TransferHook,
    ])
    .unwrap();
    let rent = svm.minimum_balance_for_rent_exemption(space);
    let ixs = vec![
        sys_ix::create_account(
            &payer.pubkey(),
            &mint.pubkey(),
            rent,
            space as u64,
            &token_2022_id(),
        ),
        transfer_hook_ix::initialize(
            &token_2022_id(),
            &mint.pubkey(),
            Some(payer.pubkey()),
            Some(hook_prog),
        )
        .unwrap(),
        token_ix::initialize_mint(
            &token_2022_id(),
            &mint.pubkey(),
            &payer.pubkey(),
            None,
            decimals,
        )
        .unwrap(),
    ];
    expect_ok(send_v1(svm, payer, &[&mint], &ixs, 250_000), "create T22 hook mint");
    mint.pubkey()
}

/// Create a NON-CANONICAL (random Keypair-addressed) token account owned by `owner`.
/// Used for user source/DEX accounts and for adversarial non-canonical ATA injection tests.
fn create_non_canonical_token_acc(
    svm: &mut LiteSVM,
    payer: &Keypair,
    mint: Address,
    owner: Address,
    token_prog: Address,
    exts: &[ExtensionType],
) -> Address {
    let acc = Keypair::new();
    let space = if exts.is_empty() {
        TokenAccount::LEN
    } else {
        ExtensionType::try_calculate_account_len::<TokenAccount>(exts).unwrap()
    };
    let rent = svm.minimum_balance_for_rent_exemption(space);
    let ixs = vec![
        sys_ix::create_account(
            &payer.pubkey(),
            &acc.pubkey(),
            rent,
            space as u64,
            &token_prog,
        ),
        token_ix::initialize_account3(&token_prog, &acc.pubkey(), &mint, &owner).unwrap(),
    ];
    expect_ok(
        send_v1(svm, payer, &[&acc], &ixs, 200_000),
        "create non-canonical token account",
    );
    acc.pubkey()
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
    expect_ok(send_v1(svm, payer, &[], &[ix], 200_000), "mint_to");
}

fn token_balance(svm: &LiteSVM, acc: &Address) -> u64 {
    read_u64(&svm.get_account(acc).expect("token acc").data, 64)
}

fn lane_next_leaf(svm: &LiteSVM, program_id: &Address, lane: u8) -> u64 {
    let (pda, _) = derive_lane_pda(program_id, POOL_ID, lane);
    read_u64(&svm.get_account(&pda).unwrap().data, LN_OFF_NEXT_LEAF)
}

fn dex_pool_pda(router_id: &Address) -> Address {
    Address::find_program_address(&[b"dex_pool"], router_id).0
}

fn dex_init_ix(
    router_id: Address,
    payer: Address,
    rate_bps: u64,
    liquidity_lamports: u64,
) -> Instruction {
    let mut data = Vec::with_capacity(17);
    data.push(0u8);
    data.extend_from_slice(&rate_bps.to_le_bytes());
    data.extend_from_slice(&liquidity_lamports.to_le_bytes());
    Instruction {
        program_id: router_id,
        accounts: vec![
            AccountMeta::new(payer, true),
            AccountMeta::new(dex_pool_pda(&router_id), false),
            AccountMeta::new_readonly(sys_program_id(), false),
        ],
        data,
    }
}

fn dex_swap_spl_to_spl_data(
    attack_mode: u8,
    amount_in: u64,
    out_amount: u64,
    dec_in: u8,
    dec_out: u8,
) -> Vec<u8> {
    let mut d = Vec::with_capacity(20);
    d.push(5u8);
    d.push(attack_mode);
    d.extend_from_slice(&amount_in.to_le_bytes());
    d.extend_from_slice(&out_amount.to_le_bytes());
    d.push(dec_in);
    d.push(dec_out);
    d
}

/// Bootstrap Pool #0 (with `GlobalRootHistory`) + `initial_lanes` active lanes + canonical WSOL `vault_ata`.
fn bootstrap_pool(
    svm: &mut LiteSVM,
    program_id: Address,
    payer: &Keypair,
    initial_lanes: u8,
) -> Address {
    expect_ok(
        send_v1(
            svm,
            payer,
            &[],
            &[to_svm_ix(&build_init_pool(
                program_id,
                payer.pubkey(),
                POOL_ID,
                ROOT_EPOCH_INTERVAL,
                2_000_000,
                500_000,
            ))],
            300_000,
        ),
        "InitPool",
    );
    for l in 0..initial_lanes {
        expect_ok(
            send_v1(
                svm,
                payer,
                &[],
                &[to_svm_ix(&build_init_lane(program_id, payer.pubkey(), POOL_ID, l))],
                300_000,
            ),
            "InitLane",
        );
    }
    let (va, _) = derive_vault_auth_pda(&program_id, POOL_ID);
    create_canonical_ata(svm, payer, va, wsol_mint_id(), spl_token_id())
}

// ----------------------------------------------------------------------------
// TEST 1: Dynamic active_lanes (0 -> 4 -> 8 -> 16), super_root continuity,
//         CompactWalletStore offline witness reload, Mode 1 & Mode 2 viewing,
//         payment_id round-trip, and double-spend rejection
// ----------------------------------------------------------------------------
#[test]
fn test_dynamic_lanes_expansion_and_compact_wallet_store() {
    let program_id = Address::new_from_array(AUDREN_PROGRAM_ID);
    let mut svm = new_svm(program_id, None, None);
    let prover = AudrenProver::from_canonical_pk();
    let payer = Keypair::new();
    let non_auth = Keypair::new();
    svm.airdrop(&payer.pubkey(), 200_000_000_000).unwrap();
    svm.airdrop(&non_auth.pubkey(), 10_000_000_000).unwrap();
    svm.warp_to_slot(104); // epoch 13

    expect_ok(
        send_v1(
            &mut svm,
            &payer,
            &[],
            &[to_svm_ix(&build_init_pool(
                program_id,
                payer.pubkey(),
                POOL_ID,
                ROOT_EPOCH_INTERVAL,
                2_000_000,
                500_000,
            ))],
            300_000,
        ),
        "InitPool",
    );

    let (pool_pda, _) = derive_pool_pda(&program_id, POOL_ID);
    let pool0 = PoolState::decode(&svm.get_account(&pool_pda).unwrap().data).unwrap();
    assert_eq!(pool0.version, PROTOCOL_VERSION);
    assert_eq!(pool0.active_lanes, 0);

    // Non-authority InitLane blocked (6028); out-of-order lane skip blocked (6003)
    expect_err_code(
        send_v1(
            &mut svm,
            &non_auth,
            &[],
            &[to_svm_ix(&build_init_lane(program_id, non_auth.pubkey(), POOL_ID, 0))],
            250_000,
        ),
        6028,
        "non-authority InitLane",
    );
    expect_err_code(
        send_v1(
            &mut svm,
            &payer,
            &[],
            &[to_svm_ix(&build_init_lane(program_id, payer.pubkey(), POOL_ID, 1))],
            250_000,
        ),
        6003,
        "out-of-order InitLane",
    );

    for l in 0..4u8 {
        expect_ok(
            send_v1(
                &mut svm,
                &payer,
                &[],
                &[to_svm_ix(&build_init_lane(program_id, payer.pubkey(), POOL_ID, l))],
                250_000,
            ),
            "InitLane 0..4",
        );
    }

    let (va, _) = derive_vault_auth_pda(&program_id, POOL_ID);
    let vault_wsol = create_canonical_ata(&mut svm, &payer, va, wsol_mint_id(), spl_token_id());

    let alice = AudrenKeys::from_seed(&[0xA1u8; 32]);
    let fvk = alice.full_viewing_key();
    let asset_wsol = asset_id_for_mint(None);

    // Inactive lane 4 deposit blocked (6003)
    let (tw_bad, bl_bad, memo_bad) =
        encrypt_note_memo(&alice.view_pk, [0x09; 32], 5_000_000, &WSOL_MINT).unwrap();
    expect_err_code(
        send_v1(
            &mut svm,
            &payer,
            &[],
            &[to_svm_ix(&build_deposit(
                program_id,
                payer.pubkey(),
                POOL_ID,
                wsol_mint_id(),
                payer.pubkey(),
                vault_wsol,
                spl_token_id(),
                4,
                0,
                0,
                0,
                None,
                None,
                true,
                false,
                5_000_000,
                derive_stealth_owner(alice.spend_pk, tw_bad),
                bl_bad,
                &memo_bad,
                &[],
            ))],
            200_000,
        ),
        6003,
        "deposit on inactive lane",
    );

    // Deposit Native SOL via unified `Deposit(DEPOSIT_FLAG_NATIVE_SOL)` into lanes 0..4
    let sample_payment_id = [0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80, 1, 2, 3, 4, 5, 6];
    for l in 0..4u8 {
        let (tw, bl, memo) = encrypt_note_memo_with_payment_id(
            &alice.view_pk,
            [0x10 + l; 32],
            25_000_000,
            &WSOL_MINT,
            sample_payment_id,
        )
        .unwrap();
        expect_ok(
            send_v1(
                &mut svm,
                &payer,
                &[],
                &[to_svm_ix(&build_deposit(
                    program_id,
                    payer.pubkey(),
                    POOL_ID,
                    wsol_mint_id(),
                    payer.pubkey(),
                    vault_wsol,
                    spl_token_id(),
                    l,
                    0,
                    0,
                    0,
                    None,
                    None,
                    true,
                    false,
                    25_000_000,
                    derive_stealth_owner(alice.spend_pk, tw),
                    bl,
                    &memo,
                    &[],
                ))],
                200_000,
            ),
            "deposit native SOL 4-lane",
        );
    }
    assert_eq!(token_balance(&svm, &vault_wsol), 100_000_000);

    let (roots_pda, _) = derive_roots_pda(&program_id, POOL_ID);
    let roots4 = decode_global_root_history(&svm.get_account(&roots_pda).unwrap().data).unwrap();
    assert_eq!(roots4.version, PROTOCOL_VERSION);
    let zeros = zero_hashes_4ary();
    for l in 4..NUM_LANES {
        assert_eq!(roots4.latest_lane_roots[l], fr_to_be_bytes(&zeros[18]));
    }

    // Expand 4 -> 8 -> 16 and verify bit-for-bit super_root continuity with zero external crank!
    for l in 4..8u8 {
        expect_ok(
            send_v1(
                &mut svm,
                &payer,
                &[],
                &[to_svm_ix(&build_init_lane(program_id, payer.pubkey(), POOL_ID, l))],
                250_000,
            ),
            "InitLane 4..8",
        );
    }
    let roots8 = decode_global_root_history(&svm.get_account(&roots_pda).unwrap().data).unwrap();
    assert_eq!(roots4.latest_super_root, roots8.latest_super_root);

    for l in 8..16u8 {
        expect_ok(
            send_v1(
                &mut svm,
                &payer,
                &[],
                &[to_svm_ix(&build_init_lane(program_id, payer.pubkey(), POOL_ID, l))],
                250_000,
            ),
            "InitLane 8..16",
        );
    }
    let roots16 = decode_global_root_history(&svm.get_account(&roots_pda).unwrap().data).unwrap();
    assert_eq!(roots8.latest_super_root, roots16.latest_super_root);

    // Immediately deposit into newly expanded Lane 4 & Lane 15 and verify instant spendability!
    for expanded_lane in [4u8, 15u8] {
        let (tw_e, bl_e, memo_e) =
            encrypt_note_memo(&alice.view_pk, [0x40 + expanded_lane; 32], 10_000_000, &WSOL_MINT)
                .unwrap();
        expect_ok(
            send_v1(
                &mut svm,
                &payer,
                &[],
                &[to_svm_ix(&build_deposit(
                    program_id,
                    payer.pubkey(),
                    POOL_ID,
                    wsol_mint_id(),
                    payer.pubkey(),
                    vault_wsol,
                    spl_token_id(),
                    expanded_lane,
                    0,
                    0,
                    0,
                    None,
                    None,
                    true,
                    false,
                    10_000_000,
                    derive_stealth_owner(alice.spend_pk, tw_e),
                    bl_e,
                    &memo_e,
                    &[],
                ))],
                200_000,
            ),
            "deposit into expanded lane 4/15",
        );
        let (path_e, rk_e, ri_e, sr_e) = reconstruct_witness_with(
            |a| svm.get_account(a).map(|x| x.data),
            &program_id,
            POOL_ID,
            expanded_lane,
            0,
            alice.full_viewing_key().nk,
        )
        .unwrap();
        let (tw_eo, bl_eo, memo_eo) =
            encrypt_note_memo(&alice.view_pk, [0x50 + expanded_lane; 32], 10_000_000, &WSOL_MINT)
                .unwrap();
        let ctx_e = compute_transact_ctx_hash(
            &program_id,
            POOL_ID,
            VK_ID_DEFAULT,
            expanded_lane,
            0b001,
            ASSET_MODE_PRIVATE,
            false,
            None,
            None,
            &[0u8; 32],
            0,
            0,
            &memo_eo,
        );
        let b_e = prover.build_and_prove(
            sr_e,
            asset_wsol,
            Fr::from(0u64),
            0,
            0,
            ctx_e,
            true,
            [
                JoinSplitInputWitness {
                    spend_sk: alice.spend_sk,
                    tweak: tw_e,
                    asset_id: asset_wsol,
                    amount: 10_000_000,
                    blinding: bl_e,
                    is_dummy: false,
                    merkle_path: path_e,
                },
                JoinSplitInputWitness {
                    spend_sk: alice.spend_sk,
                    tweak: Fr::from(0u64),
                    asset_id: asset_wsol,
                    amount: 0,
                    blinding: Fr::from(888u64),
                    is_dummy: true,
                    merkle_path: MerklePath4Ary::default(),
                },
            ],
            [
                JoinSplitOutputWitness {
                    stealth_owner: derive_stealth_owner(alice.spend_pk, tw_eo),
                    asset_id: asset_wsol,
                    amount: 10_000_000,
                    blinding: bl_eo,
                },
                JoinSplitOutputWitness::dummy(asset_wsol, Fr::from(2u64)),
                JoinSplitOutputWitness::dummy(asset_wsol, Fr::from(3u64)),
            ],
            [0x5A + expanded_lane; 32],
        );
        expect_ok(
            send_v1(
                &mut svm,
                &payer,
                &[],
                &[to_svm_ix(&build_transact(
                    program_id,
                    payer.pubkey(),
                    POOL_ID,
                    VK_ID_DEFAULT,
                    rk_e,
                    ri_e,
                    expanded_lane,
                    0,
                    0,
                    0,
                    0,
                    0b001,
                    ASSET_MODE_PRIVATE,
                    false,
                    None,
                    (None, None, None),
                    &b_e.proof_192,
                    &b_e.nf0,
                    &b_e.nf1,
                    &b_e.cm0,
                    &b_e.cm1,
                    &b_e.cm2,
                    0,
                    0,
                    payer.pubkey(),
                    payer.pubkey(),
                    &memo_eo,
                    &[],
                ))],
                300_000,
            ),
            "instant spend on expanded lane 4/15",
        );
    }
    let roots_after_exp =
        decode_global_root_history(&svm.get_account(&roots_pda).unwrap().data).unwrap();

    // Sync CompactWalletStore via sequential page ingestion, persist to JSON, reload, and spend
    // a 4-lane note under GlobalRootHistory into newly activated lane 14!
    let mut store = CompactWalletStore::new(POOL_ID, 0);
    for l in 0..4u8 {
        let sub_data = svm
            .get_account(&derive_subtree_pda(&program_id, POOL_ID, l, 0).0)
            .unwrap()
            .data;
        let memo_data = svm
            .get_account(&derive_memo_pda(&program_id, POOL_ID, l, 0).0)
            .unwrap()
            .data;
        let nf_data = svm
            .get_account(&derive_nf_page_pda(&program_id, POOL_ID, l, 0).0)
            .unwrap()
            .data;
        let found = store
            .ingest_lane_pages(&fvk, l, &[(0, &sub_data)], &[(0, &memo_data)], &[(0, &nf_data)])
            .unwrap();
        assert_eq!(found, 1);
    }
    assert_eq!(store.balances().get(&WSOL_MINT), Some(&100_000_000));
    assert_eq!(store.notes[0].payment_id, sample_payment_id);

    // Mode 1 SelectiveDisclosureProof verifies against SubtreePage leaf with zero keys
    let note0 = store.notes[0].clone();
    let sd_proof = note0.selective_disclosure_proof();
    let sub0_data = svm
        .get_account(&derive_subtree_pda(&program_id, POOL_ID, note0.lane_id, 0).0)
        .unwrap()
        .data;
    let onchain_leaf = read_32(&sub0_data, SB_OFF_LEAVES + (note0.leaf_index as usize) * 32);
    assert!(sd_proof.verify_against_leaf(&onchain_leaf));

    // Persist CompactWalletStore to JSON & reload -> reconstruct offline witness -> spend into lane 14!
    let persisted = store.to_json_bytes().unwrap();
    let reloaded = CompactWalletStore::from_json_bytes(&persisted).unwrap();
    let (choice0, super_root, path0) = reloaded
        .build_witness_from_root_history(&note0, &roots_after_exp)
        .unwrap();

    let (tw_o, bl_o, memo_o) =
        encrypt_note_memo(&alice.view_pk, [0x71; 32], 25_000_000, &WSOL_MINT).unwrap();
    let ctx = compute_transact_ctx_hash(
        &program_id,
        POOL_ID,
        VK_ID_DEFAULT,
        14,
        0b001,
        ASSET_MODE_PRIVATE,
        false,
        None,
        None,
        &[0u8; 32],
        0,
        0,
        &memo_o,
    );
    let bundle = prover.build_and_prove(
        super_root,
        asset_wsol,
        Fr::from(0u64),
        0,
        0,
        ctx,
        true,
        [
            JoinSplitInputWitness {
                spend_sk: alice.spend_sk,
                tweak: note0.tweak_fr().unwrap(),
                asset_id: asset_wsol,
                amount: note0.amount,
                blinding: note0.blinding_fr().unwrap(),
                is_dummy: false,
                merkle_path: path0,
            },
            JoinSplitInputWitness {
                spend_sk: alice.spend_sk,
                tweak: Fr::from(0u64),
                asset_id: asset_wsol,
                amount: 0,
                blinding: Fr::from(777u64),
                is_dummy: true,
                merkle_path: MerklePath4Ary::default(),
            },
        ],
        [
            JoinSplitOutputWitness {
                stealth_owner: derive_stealth_owner(alice.spend_pk, tw_o),
                asset_id: asset_wsol,
                amount: 25_000_000,
                blinding: bl_o,
            },
            JoinSplitOutputWitness::dummy(asset_wsol, Fr::from(2u64)),
            JoinSplitOutputWitness::dummy(asset_wsol, Fr::from(3u64)),
        ],
        [0x55; 32],
    );

    // Advance 1 slot so `slot_ring[choice0.ring_idx]` stays preserved across the spend,
    // letting the exact replay below reach the NullifierPDA double-spend guard (`Custom(6012)`)!
    svm.warp_to_slot(105);
    let spend_cu = expect_ok(
        send_v1(
            &mut svm,
            &payer,
            &[],
            &[to_svm_ix(&build_transact(
                program_id,
                payer.pubkey(),
                POOL_ID,
                VK_ID_DEFAULT,
                choice0.ring_kind,
                choice0.ring_idx,
                14,
                0,
                0,
                0,
                0,
                0b001,
                ASSET_MODE_PRIVATE,
                false,
                None,
                (None, None, None),
                &bundle.proof_192,
                &bundle.nf0,
                &bundle.nf1,
                &bundle.cm0,
                &bundle.cm1,
                &bundle.cm2,
                0,
                0,
                payer.pubkey(),
                payer.pubkey(),
                &memo_o,
                &[],
            ))],
            300_000,
        ),
        "cross-expansion Transact into lane 14",
    );

    // Double-spend of exact same note blocked (6012)!
    expect_err_code(
        send_v1(
            &mut svm,
            &payer,
            &[],
            &[to_svm_ix(&build_transact(
                program_id,
                payer.pubkey(),
                POOL_ID,
                VK_ID_DEFAULT,
                choice0.ring_kind,
                choice0.ring_idx,
                14,
                0,
                0,
                0,
                0,
                0b001,
                ASSET_MODE_PRIVATE,
                false,
                None,
                (None, None, None),
                &bundle.proof_192,
                &bundle.nf0,
                &bundle.nf1,
                &bundle.cm0,
                &bundle.cm1,
                &bundle.cm2,
                0,
                0,
                payer.pubkey(),
                payer.pubkey(),
                &memo_o,
                &[],
            ))],
            300_000,
        ),
        6012,
        "double spend",
    );

    // Verify FVK watch-only store detects the spend on lane 14!
    let mut store2 = reloaded;
    let sub14 = svm
        .get_account(&derive_subtree_pda(&program_id, POOL_ID, 14, 0).0)
        .unwrap()
        .data;
    let memo14 = svm
        .get_account(&derive_memo_pda(&program_id, POOL_ID, 14, 0).0)
        .unwrap()
        .data;
    let nf14 = svm
        .get_account(&derive_nf_page_pda(&program_id, POOL_ID, 14, 0).0)
        .unwrap()
        .data;
    let new_notes = store2
        .ingest_lane_pages(&fvk, 14, &[(0, &sub14)], &[(0, &memo14)], &[(0, &nf14)])
        .unwrap();
    assert_eq!(new_notes, 1);
    assert!(store2.notes[0].spent, "FVK must mark spent note via NullifierPage");
    assert_eq!(store2.balances().get(&WSOL_MINT), Some(&100_000_000));
    println!(
        "  [TEST 1 PASSED] 4->8->16 expansion (Lane 4 & 15 instant spend) | Cross-lane Spend={spend_cu} CU"
    );
}

// ----------------------------------------------------------------------------
// TEST 2: Zero-dust DEPOSIT_FLAG_NATIVE_SOL | DEPOSIT_FLAG_FEE_FROM_AMOUNT,
//         WITHDRAW_FLAG_UNWRAP_WSOL, DefiSessionKeypair 0-lamport recipient,
//         and Pause Escape Hatch
// ----------------------------------------------------------------------------
#[test]
fn test_zero_dust_sweep_wsol_unwrap_and_pause_escape() {
    let program_id = Address::new_from_array(AUDREN_PROGRAM_ID);
    let mut svm = new_svm(program_id, None, None);
    let prover = AudrenProver::from_canonical_pk();
    let payer = Keypair::new();
    let relayer = Keypair::new();
    svm.airdrop(&payer.pubkey(), 200_000_000_000).unwrap();
    svm.airdrop(&relayer.pubkey(), 50_000_000_000).unwrap();
    svm.warp_to_slot(104);
    let vault_wsol = bootstrap_pool(&mut svm, program_id, &payer, 4);

    let master_seed = [0x42u8; 32];
    let alice = AudrenKeys::from_seed(&master_seed);
    let session0 = AudrenKeys::derive_defi_session_keypair(&master_seed, 0);
    let session_addr = Address::new_from_array(session0.pubkey);
    assert!(svm.get_account(&session_addr).is_none());

    // Zero-dust sweep from a disposable wallet -> exact 0 final lamports!
    let sweeper = Keypair::new();
    let sweep_start = 10_000_000u64;
    svm.airdrop(&sweeper.pubkey(), sweep_start).unwrap();
    let per_note_fee = deterministic_note_rent_fee(
        2_000_000,
        svm.minimum_balance_for_rent_exemption(SUBTREE_PAGE_LEN),
        svm.minimum_balance_for_rent_exemption(SUBROOT_PAGE_LEN),
        svm.minimum_balance_for_rent_exemption(MEMO_PAGE_LEN),
    );
    let tx_fee = 5_000u64;
    let gross_sweep = sweep_start - tx_fee;
    let net_sweep = gross_sweep - per_note_fee;
    let (tw_s, bl_s, memo_s) =
        encrypt_note_memo(&alice.view_pk, [0x21; 32], net_sweep, &WSOL_MINT).unwrap();
    expect_ok(
        send_v1(
            &mut svm,
            &sweeper,
            &[],
            &[to_svm_ix(&build_deposit(
                program_id,
                sweeper.pubkey(),
                POOL_ID,
                wsol_mint_id(),
                sweeper.pubkey(),
                vault_wsol,
                spl_token_id(),
                0,
                0,
                0,
                0,
                None,
                None,
                true,
                true,
                gross_sweep,
                derive_stealth_owner(alice.spend_pk, tw_s),
                bl_s,
                &memo_s,
                &[],
            ))],
            200_000,
        ),
        "zero-dust fee_from_amount sweep",
    );
    assert_eq!(
        svm.get_account(&sweeper.pubkey()).map(|a| a.lamports).unwrap_or(0),
        0,
        "sweeper must end at exact 0 lamports"
    );

    // Deposit 2.0 WSOL (SPL path) into lane 1
    let payer_wsol =
        create_non_canonical_token_acc(&mut svm, &payer, wsol_mint_id(), payer.pubkey(), spl_token_id(), &[]);
    expect_ok(
        send_v1(
            &mut svm,
            &payer,
            &[],
            &[
                sys_ix::transfer(&payer.pubkey(), &payer_wsol, 2_000_000_000),
                Instruction {
                    program_id: spl_token_id(),
                    accounts: vec![AccountMeta::new(payer_wsol, false)],
                    data: vec![17u8], // SyncNative
                },
            ],
            200_000,
        ),
        "wrap 2 WSOL",
    );

    let wsol_asset = asset_id_for_mint(Some(&wsol_mint_id()));
    let (tw_w, bl_w, memo_w) =
        encrypt_note_memo(&alice.view_pk, [0x22; 32], 2_000_000_000, &WSOL_MINT).unwrap();
    expect_ok(
        send_v1(
            &mut svm,
            &payer,
            &[],
            &[to_svm_ix(&build_deposit(
                program_id,
                payer.pubkey(),
                POOL_ID,
                wsol_mint_id(),
                payer_wsol,
                vault_wsol,
                spl_token_id(),
                1,
                0,
                0,
                0,
                None,
                None,
                false,
                false,
                2_000_000_000,
                derive_stealth_owner(alice.spend_pk, tw_w),
                bl_w,
                &memo_w,
                &[],
            ))],
            200_000,
        ),
        "deposit 2 WSOL",
    );

    // Relayed partial WSOL unwrap (instant spend, zero external checkpoint!):
    // 0.9 SOL -> fresh 0-lamport session0, 0.01 SOL -> relayer, 1.09 WSOL change -> alice
    let (path_w, rk_w, ri_w, sr) = reconstruct_witness_with(
        |a| svm.get_account(a).map(|x| x.data),
        &program_id,
        POOL_ID,
        1,
        0,
        alice.full_viewing_key().nk,
    )
    .unwrap();
    let (tw_chg, bl_chg, memo_chg) =
        encrypt_note_memo(&alice.view_pk, [0x23; 32], 1_090_000_000, &WSOL_MINT).unwrap();
    let ctx_uw = compute_transact_ctx_hash(
        &program_id,
        POOL_ID,
        VK_ID_DEFAULT,
        1,
        0b001,
        ASSET_MODE_PUBLIC,
        true,
        Some(&session_addr),
        Some(&relayer.pubkey()),
        &fr_to_be_bytes(&wsol_asset),
        900_000_000,
        10_000_000,
        &memo_chg,
    );
    let b_uw = prover.build_and_prove(
        sr,
        wsol_asset,
        wsol_asset,
        900_000_000,
        10_000_000,
        ctx_uw,
        true,
        [
            JoinSplitInputWitness {
                spend_sk: alice.spend_sk,
                tweak: tw_w,
                asset_id: wsol_asset,
                amount: 2_000_000_000,
                blinding: bl_w,
                is_dummy: false,
                merkle_path: path_w,
            },
            JoinSplitInputWitness {
                spend_sk: alice.spend_sk,
                tweak: Fr::from(0u64),
                asset_id: wsol_asset,
                amount: 0,
                blinding: Fr::from(99u64),
                is_dummy: true,
                merkle_path: MerklePath4Ary::default(),
            },
        ],
        [
            JoinSplitOutputWitness {
                stealth_owner: derive_stealth_owner(alice.spend_pk, tw_chg),
                asset_id: wsol_asset,
                amount: 1_090_000_000,
                blinding: bl_chg,
            },
            JoinSplitOutputWitness::dummy(wsol_asset, Fr::from(2u64)),
            JoinSplitOutputWitness::dummy(wsol_asset, Fr::from(3u64)),
        ],
        [0x61; 32],
    );

    // Verify output_mask != 0 MUST reject READ-ONLY roots_acc (Custom 6002)!
    let mut bad_ro_ix = to_svm_ix(&build_transact(
        program_id,
        relayer.pubkey(),
        POOL_ID,
        VK_ID_DEFAULT,
        rk_w,
        ri_w,
        1,
        0,
        0,
        0,
        0,
        0b001,
        ASSET_MODE_PUBLIC,
        true,
        Some((wsol_mint_id(), vault_wsol, spl_token_id())),
        (None, None, None),
        &b_uw.proof_192,
        &b_uw.nf0,
        &b_uw.nf1,
        &b_uw.cm0,
        &b_uw.cm1,
        &b_uw.cm2,
        900_000_000,
        10_000_000,
        session_addr,
        relayer.pubkey(),
        &memo_chg,
        &[],
    ));
    assert!(bad_ro_ix.accounts[2].is_writable);
    bad_ro_ix.accounts[2].is_writable = false;
    expect_err_code(
        send_v1(&mut svm, &relayer, &[], &[bad_ro_ix], 300_000),
        6002,
        "output_mask != 0 with read-only roots_acc MUST be rejected",
    );

    let cu_uw = expect_ok(
        send_v1(
            &mut svm,
            &relayer,
            &[],
            &[to_svm_ix(&build_transact(
                program_id,
                relayer.pubkey(),
                POOL_ID,
                VK_ID_DEFAULT,
                rk_w,
                ri_w,
                1,
                0,
                0,
                0,
                0,
                0b001,
                ASSET_MODE_PUBLIC,
                true,
                Some((wsol_mint_id(), vault_wsol, spl_token_id())),
                (None, None, None),
                &b_uw.proof_192,
                &b_uw.nf0,
                &b_uw.nf1,
                &b_uw.cm0,
                &b_uw.cm1,
                &b_uw.cm2,
                900_000_000,
                10_000_000,
                session_addr,
                relayer.pubkey(),
                &memo_chg,
                &[],
            ))],
            300_000,
        ),
        "relayed partial WSOL unwrap -> 0-SOL DeFi session",
    );
    assert_eq!(svm.get_account(&session_addr).unwrap().lamports, 900_000_000);
    assert_eq!(
        svm.get_account(&derive_unwrap_pda(&program_id, POOL_ID, &b_uw.nf0).0)
            .map(|a| a.lamports)
            .unwrap_or(0),
        0,
        "ephemeral audren_unwrap PDA must be destroyed"
    );

    // Pause pool + warp +500_000 idle slots with ZERO crank:
    // FULL WSOL unwrap exit (output_mask == 0) with READ-ONLY roots_acc bypasses pause AND idle expiry!
    expect_ok(
        send_v1(
            &mut svm,
            &payer,
            &[],
            &[to_svm_ix(&build_set_paused(program_id, payer.pubkey(), POOL_ID, PAUSE_SOFT, false))],
            100_000,
        ),
        "SetPaused(true)",
    );
    svm.warp_to_slot(500_104); // +500_000 idle slots! Zero checkpoint crank!

    let (path_chg, rk_chg, ri_chg, sr2) = reconstruct_witness_with(
        |a| svm.get_account(a).map(|x| x.data),
        &program_id,
        POOL_ID,
        1,
        1,
        alice.full_viewing_key().nk,
    )
    .unwrap();
    let ctx_full = compute_transact_ctx_hash(
        &program_id,
        POOL_ID,
        VK_ID_DEFAULT,
        1,
        0,
        ASSET_MODE_PUBLIC,
        true,
        Some(&session_addr),
        Some(&relayer.pubkey()),
        &fr_to_be_bytes(&wsol_asset),
        1_080_000_000,
        10_000_000,
        &[],
    );
    let b_full = prover.build_and_prove(
        sr2,
        wsol_asset,
        wsol_asset,
        1_080_000_000,
        10_000_000,
        ctx_full,
        true,
        [
            JoinSplitInputWitness {
                spend_sk: alice.spend_sk,
                tweak: tw_chg,
                asset_id: wsol_asset,
                amount: 1_090_000_000,
                blinding: bl_chg,
                is_dummy: false,
                merkle_path: path_chg,
            },
            JoinSplitInputWitness {
                spend_sk: alice.spend_sk,
                tweak: Fr::from(0u64),
                asset_id: wsol_asset,
                amount: 0,
                blinding: Fr::from(100u64),
                is_dummy: true,
                merkle_path: MerklePath4Ary::default(),
            },
        ],
        [
            JoinSplitOutputWitness::dummy(wsol_asset, Fr::from(1u64)),
            JoinSplitOutputWitness::dummy(wsol_asset, Fr::from(2u64)),
            JoinSplitOutputWitness::dummy(wsol_asset, Fr::from(3u64)),
        ],
        [0x62; 32],
    );
    let full_exit_ix = to_svm_ix(&build_transact(
        program_id,
        relayer.pubkey(),
        POOL_ID,
        VK_ID_DEFAULT,
        rk_chg,
        ri_chg,
        1,
        0,
        0,
        0,
        0,
        0,
        ASSET_MODE_PUBLIC,
        true,
        Some((wsol_mint_id(), vault_wsol, spl_token_id())),
        (None, None, None),
        &b_full.proof_192,
        &b_full.nf0,
        &b_full.nf1,
        &b_full.cm0,
        &b_full.cm1,
        &b_full.cm2,
        1_080_000_000,
        10_000_000,
        session_addr,
        relayer.pubkey(),
        &[],
        &[],
    ));
    assert!(
        !full_exit_ix.accounts[2].is_writable,
        "full exit (output_mask == 0) MUST mark GlobalRootHistory READ-ONLY"
    );
    let cu_full = expect_ok(
        send_v1(&mut svm, &relayer, &[], &[full_exit_ix], 300_000),
        "pause-exempt FULL WSOL unwrap exit after +500_000 idle slots (read-only roots_acc)",
    );
    assert_eq!(svm.get_account(&session_addr).unwrap().lamports, 1_980_000_000);
    assert_eq!(token_balance(&svm, &vault_wsol), net_sweep);
    println!("  [TEST 2 PASSED] WSOL partial={cu_uw} CU | paused full exit={cu_full} CU");
}

// ----------------------------------------------------------------------------
// TEST 3: Token-2022 TransferFee net-delta + active TransferHook + ExecViaEscrow
//         firewall (adversarial CPI) + EXEC_FLAG_FEE_ON_OUTPUT (WSOL -> T22 2.5%)
// ----------------------------------------------------------------------------
#[test]
fn test_t22_hook_exec_firewall_and_fee_on_output() {
    let program_id = Address::new_from_array(AUDREN_PROGRAM_ID);
    let router_id = Keypair::new().pubkey();
    let hook_id = Keypair::new().pubkey();
    let mut svm = new_svm(program_id, Some(router_id), Some(hook_id));
    let prover = AudrenProver::from_canonical_pk();

    let payer = Keypair::new();
    let relayer = Keypair::new();
    svm.airdrop(&payer.pubkey(), 200_000_000_000).unwrap();
    svm.airdrop(&relayer.pubkey(), 50_000_000_000).unwrap();
    svm.warp_to_slot(104);
    let vault_wsol = bootstrap_pool(&mut svm, program_id, &payer, 4);

    let alice = AudrenKeys::from_seed(&[0x55u8; 32]);
    let fvk = alice.full_viewing_key();
    let (va, _) = derive_vault_auth_pda(&program_id, POOL_ID);
    let (esc0, _) = derive_escrow_pda(&program_id, POOL_ID, 0);
    svm.airdrop(&esc0, 2_000_000).unwrap();

    // 1. Active Token-2022 TransferHook deposit into canonical vault ATA
    let hook_mint = create_t22_hook_mint(&mut svm, &payer, 6, hook_id);
    let extra_meta_pda =
        Address::find_program_address(&[b"extra-account-metas", hook_mint.as_ref()], &hook_id).0;
    let hook_state_pda =
        Address::find_program_address(&[b"hook_state", hook_mint.as_ref()], &hook_id).0;
    expect_ok(
        send_v1(
            &mut svm,
            &payer,
            &[],
            &[Instruction {
                program_id: hook_id,
                accounts: vec![
                    AccountMeta::new(payer.pubkey(), true),
                    AccountMeta::new_readonly(hook_mint, false),
                    AccountMeta::new(extra_meta_pda, false),
                    AccountMeta::new(hook_state_pda, false),
                    AccountMeta::new_readonly(sys_program_id(), false),
                ],
                data: vec![0u8],
            }],
            200_000,
        ),
        "init mock TransferHook extra metas",
    );
    let payer_hk = create_canonical_ata(&mut svm, &payer, payer.pubkey(), hook_mint, token_2022_id());
    let vault_hk = create_canonical_ata(&mut svm, &payer, va, hook_mint, token_2022_id());
    mint_to(&mut svm, &payer, token_2022_id(), hook_mint, payer_hk, 50_000_000);
    let (tw_hk, bl_hk, memo_hk) =
        encrypt_note_memo(&alice.view_pk, [0x31; 32], 20_000_000, &hook_mint.to_bytes()).unwrap();
    let (roots_pda, _) = derive_roots_pda(&program_id, POOL_ID);
    let cu_hk_dep = expect_ok(
        send_v1(
            &mut svm,
            &payer,
            &[],
            &[to_svm_ix(&build_deposit(
                program_id,
                payer.pubkey(),
                POOL_ID,
                hook_mint,
                payer_hk,
                vault_hk,
                token_2022_id(),
                0,
                0,
                0,
                0,
                None,
                None,
                false,
                false,
                20_000_000,
                derive_stealth_owner(alice.spend_pk, tw_hk),
                bl_hk,
                &memo_hk,
                &[
                    AudrenAccountMeta::readonly(extra_meta_pda, false),
                    AudrenAccountMeta::writable(hook_state_pda, false),
                    // Pass roots_pda in trailing accounts to prove TransferHook CPI filters it out!
                    AudrenAccountMeta::writable(roots_pda, false),
                    AudrenAccountMeta::readonly(hook_id, false),
                ],
            ))],
            250_000,
        ),
        "Deposit active TransferHook (filtering roots_acc)",
    );
    assert_eq!(token_balance(&svm, &vault_hk), 20_000_000);

    // 2. Setup mock DEX + Classic SPL USDC + WSOL + Token-2022 2.5% TransferFee mint
    let usdc_mint = create_spl_mint(&mut svm, &payer, 6);
    let t22_mint = create_t22_fee_mint(&mut svm, &payer, 6, 250, 50_000_000);
    let dex_pool = dex_pool_pda(&router_id);
    expect_ok(
        send_v1(
            &mut svm,
            &payer,
            &[],
            &[dex_init_ix(router_id, payer.pubkey(), 10_000, 10_000_000_000)],
            200_000,
        ),
        "init mock router",
    );
    let dex_t22 = create_canonical_ata(&mut svm, &payer, dex_pool, t22_mint, token_2022_id());
    let vault_t22 = create_canonical_ata(&mut svm, &payer, va, t22_mint, token_2022_id());
    let esc0_t22 = create_canonical_ata(&mut svm, &payer, esc0, t22_mint, token_2022_id());
    let relayer_t22 = create_canonical_ata(&mut svm, &payer, relayer.pubkey(), t22_mint, token_2022_id());
    mint_to(&mut svm, &payer, token_2022_id(), t22_mint, dex_t22, 500_000_000);

    let vault_usdc = create_canonical_ata(&mut svm, &payer, va, usdc_mint, spl_token_id());
    let esc0_usdc = create_canonical_ata(&mut svm, &payer, esc0, usdc_mint, spl_token_id());
    let dex_usdc = create_canonical_ata(&mut svm, &payer, dex_pool, usdc_mint, spl_token_id());
    let payer_usdc = create_canonical_ata(&mut svm, &payer, payer.pubkey(), usdc_mint, spl_token_id());
    mint_to(&mut svm, &payer, spl_token_id(), usdc_mint, payer_usdc, 200_000_000);

    let esc0_wsol = create_canonical_ata(&mut svm, &payer, esc0, wsol_mint_id(), spl_token_id());
    let dex_wsol = create_canonical_ata(&mut svm, &payer, dex_pool, wsol_mint_id(), spl_token_id());

    // Deposit 100M lamports Native SOL (shielded as WSOL) on lane 1 + 100M USDC on lane 2
    let (tw_s, bl_s, memo_s) =
        encrypt_note_memo(&alice.view_pk, [0x41; 32], 100_000_000, &WSOL_MINT).unwrap();
    expect_ok(
        send_v1(
            &mut svm,
            &payer,
            &[],
            &[to_svm_ix(&build_deposit(
                program_id,
                payer.pubkey(),
                POOL_ID,
                wsol_mint_id(),
                payer.pubkey(),
                vault_wsol,
                spl_token_id(),
                1,
                0,
                0,
                0,
                None,
                None,
                true,
                false,
                100_000_000,
                derive_stealth_owner(alice.spend_pk, tw_s),
                bl_s,
                &memo_s,
                &[],
            ))],
            200_000,
        ),
        "deposit 100M Native SOL",
    );
    let (tw_u, bl_u, memo_u) =
        encrypt_note_memo(&alice.view_pk, [0x42; 32], 100_000_000, &usdc_mint.to_bytes()).unwrap();
    expect_ok(
        send_v1(
            &mut svm,
            &payer,
            &[],
            &[to_svm_ix(&build_deposit(
                program_id,
                payer.pubkey(),
                POOL_ID,
                usdc_mint,
                payer_usdc,
                vault_usdc,
                spl_token_id(),
                2,
                0,
                0,
                0,
                None,
                None,
                false,
                false,
                100_000_000,
                derive_stealth_owner(alice.spend_pk, tw_u),
                bl_u,
                &memo_u,
                &[],
            ))],
            200_000,
        ),
        "deposit 100M USDC",
    );
    // 3. Adversarial CPI check: Mode 1 escrow Assign hijack MUST be blocked with Custom(6031),
    //    AND passing GlobalRootHistory (`roots_pda`) inside `router_accounts` MUST be blocked with Custom(6021)!
    let (path_u, rk_u, ri_u, sr_u) = reconstruct_witness_with(
        |a| svm.get_account(a).map(|x| x.data),
        &program_id,
        POOL_ID,
        2,
        0,
        alice.full_viewing_key().nk,
    )
    .unwrap();
    let asset_wsol = asset_id_for_mint(None);
    let asset_usdc = asset_id_for_mint(Some(&usdc_mint));
    let asset_t22 = asset_id_for_mint(Some(&t22_mint));

    let (dtw, dbl, dhead, dmask) = prepare_dynamic_note_memo(&alice.view_pk, [0x45; 32]).unwrap();
    let ost = fr_to_be_bytes(&derive_stealth_owner(alice.spend_pk, dtw));
    let obl = fr_to_be_bytes(&dbl);
    let hijack_data = dex_swap_spl_to_spl_data(1, 50_000_000, 50_000_000, 6, 6);
    let hijack_accs = vec![
        AudrenAccountMeta::writable(esc0, false),
        AudrenAccountMeta::writable(esc0_usdc, false),
        AudrenAccountMeta::writable(dex_usdc, false),
        AudrenAccountMeta::writable(dex_pool, false),
        AudrenAccountMeta::writable(dex_t22, false),
        AudrenAccountMeta::writable(esc0_t22, false),
        AudrenAccountMeta::readonly(usdc_mint, false),
        AudrenAccountMeta::readonly(t22_mint, false),
        AudrenAccountMeta::readonly(spl_token_id(), false),
        AudrenAccountMeta::readonly(token_2022_id(), false),
        AudrenAccountMeta::readonly(sys_program_id(), false),
        AudrenAccountMeta::readonly(router_id, false),
    ];
    let ctx_hj = compute_exec_ctx_hash(
        &program_id,
        POOL_ID,
        VK_ID_DEFAULT,
        3,
        0,
        0,
        false,
        &fr_to_be_bytes(&asset_usdc),
        50_000_000,
        0,
        None,
        &fr_to_be_bytes(&asset_t22),
        1,
        &router_id,
        &hijack_accs,
        &[],
        &ost,
        &obl,
        &dhead,
        &dmask,
        &hijack_data,
        &[],
    );
    let b_hj = prover.build_and_prove(
        sr_u,
        asset_usdc,
        asset_usdc,
        50_000_000,
        0,
        ctx_hj,
        true,
        [
            JoinSplitInputWitness {
                spend_sk: alice.spend_sk,
                tweak: tw_u,
                asset_id: asset_usdc,
                amount: 100_000_000,
                blinding: bl_u,
                is_dummy: false,
                merkle_path: path_u.clone(),
            },
            JoinSplitInputWitness {
                spend_sk: alice.spend_sk,
                tweak: Fr::from(0u64),
                asset_id: asset_usdc,
                amount: 0,
                blinding: Fr::from(10u64),
                is_dummy: true,
                merkle_path: MerklePath4Ary::default(),
            },
        ],
        [
            JoinSplitOutputWitness {
                stealth_owner: derive_stealth_owner(alice.spend_pk, Fr::from(11u64)),
                asset_id: asset_usdc,
                amount: 50_000_000,
                blinding: Fr::from(12u64),
            },
            JoinSplitOutputWitness::dummy(asset_usdc, Fr::from(2u64)),
            JoinSplitOutputWitness::dummy(asset_usdc, Fr::from(3u64)),
        ],
        [0x70; 32],
    );
    expect_err_code(
        send_v1(
            &mut svm,
            &relayer,
            &[],
            &[to_svm_ix(&build_exec_via_escrow(
                program_id,
                relayer.pubkey(),
                POOL_ID,
                VK_ID_DEFAULT,
                rk_u,
                ri_u,
                3,
                0,
                0,
                0,
                0,
                0,
                0,
                false,
                (usdc_mint, vault_usdc, esc0_usdc, spl_token_id()),
                (t22_mint, vault_t22, esc0_t22, token_2022_id()),
                0,
                None,
                (None, None, None),
                &b_hj.proof_192,
                &b_hj.nf0,
                &b_hj.nf1,
                &b_hj.cm0,
                &b_hj.cm1,
                &b_hj.cm2,
                50_000_000,
                1,
                &ost,
                &obl,
                &dhead,
                &dmask,
                router_id,
                &hijack_data,
                hijack_accs,
                &[],
                &[],
            ))],
            400_000,
        ),
        6031,
        "Mode 1 escrow Assign hijack blocked",
    );

    // 3b. Adversarial CPI check: passing GlobalRootHistory (`roots_pda`) in `router_accounts` MUST fail with Custom(6021)!
    let roots_in_router_accs = vec![
        AudrenAccountMeta::writable(esc0, false),
        AudrenAccountMeta::writable(esc0_usdc, false),
        AudrenAccountMeta::writable(dex_usdc, false),
        AudrenAccountMeta::writable(dex_pool, false),
        AudrenAccountMeta::writable(dex_t22, false),
        AudrenAccountMeta::writable(esc0_t22, false),
        AudrenAccountMeta::readonly(usdc_mint, false),
        AudrenAccountMeta::readonly(t22_mint, false),
        AudrenAccountMeta::readonly(spl_token_id(), false),
        AudrenAccountMeta::readonly(token_2022_id(), false),
        AudrenAccountMeta::writable(roots_pda, false),
    ];
    let honest_u2t_data = dex_swap_spl_to_spl_data(0, 50_000_000, 50_000_000, 6, 6);
    let ctx_roots_atk = compute_exec_ctx_hash(
        &program_id,
        POOL_ID,
        VK_ID_DEFAULT,
        3,
        0,
        0,
        false,
        &fr_to_be_bytes(&asset_usdc),
        50_000_000,
        0,
        None,
        &fr_to_be_bytes(&asset_t22),
        1,
        &router_id,
        &roots_in_router_accs,
        &[],
        &ost,
        &obl,
        &dhead,
        &dmask,
        &honest_u2t_data,
        &[],
    );
    let b_roots_atk = prover.build_and_prove(
        sr_u,
        asset_usdc,
        asset_usdc,
        50_000_000,
        0,
        ctx_roots_atk,
        true,
        [
            JoinSplitInputWitness {
                spend_sk: alice.spend_sk,
                tweak: tw_u,
                asset_id: asset_usdc,
                amount: 100_000_000,
                blinding: bl_u,
                is_dummy: false,
                merkle_path: path_u,
            },
            JoinSplitInputWitness {
                spend_sk: alice.spend_sk,
                tweak: Fr::from(0u64),
                asset_id: asset_usdc,
                amount: 0,
                blinding: Fr::from(10u64),
                is_dummy: true,
                merkle_path: MerklePath4Ary::default(),
            },
        ],
        [
            JoinSplitOutputWitness {
                stealth_owner: derive_stealth_owner(alice.spend_pk, Fr::from(11u64)),
                asset_id: asset_usdc,
                amount: 50_000_000,
                blinding: Fr::from(12u64),
            },
            JoinSplitOutputWitness::dummy(asset_usdc, Fr::from(2u64)),
            JoinSplitOutputWitness::dummy(asset_usdc, Fr::from(3u64)),
        ],
        [0x71; 32],
    );
    expect_err_code(
        send_v1(
            &mut svm,
            &relayer,
            &[],
            &[to_svm_ix(&build_exec_via_escrow(
                program_id,
                relayer.pubkey(),
                POOL_ID,
                VK_ID_DEFAULT,
                rk_u,
                ri_u,
                3,
                0,
                0,
                0,
                0,
                0,
                0,
                false,
                (usdc_mint, vault_usdc, esc0_usdc, spl_token_id()),
                (t22_mint, vault_t22, esc0_t22, token_2022_id()),
                0,
                None,
                (None, None, None),
                &b_roots_atk.proof_192,
                &b_roots_atk.nf0,
                &b_roots_atk.nf1,
                &b_roots_atk.cm0,
                &b_roots_atk.cm1,
                &b_roots_atk.cm2,
                50_000_000,
                1,
                &ost,
                &obl,
                &dhead,
                &dmask,
                router_id,
                &honest_u2t_data,
                roots_in_router_accs,
                &[],
                &[],
            ))],
            400_000,
        ),
        6021,
        "ExecViaEscrow passing GlobalRootHistory in router_accounts blocked (6021)",
    );

    // 4. Positive EXEC_FLAG_FEE_ON_OUTPUT: WSOL (100M) -> Token-2022 2.5% TransferFee
    //    Router sends 100M gross -> escrow gets 97.5M -> relayer fee 5M (relayer nets 4,875,000) ->
    //    remaining 92.5M swept -> vault nets 90,187,500 committed & FVK recovered!
    let (path_s, rk_s, ri_s, sr_s) = reconstruct_witness_with(
        |a| svm.get_account(a).map(|x| x.data),
        &program_id,
        POOL_ID,
        1,
        0,
        alice.full_viewing_key().nk,
    )
    .unwrap();
    let (dtw2, dbl2, dhead2, dmask2) = prepare_dynamic_note_memo(&alice.view_pk, [0x49; 32]).unwrap();
    let ost2 = fr_to_be_bytes(&derive_stealth_owner(alice.spend_pk, dtw2));
    let obl2 = fr_to_be_bytes(&dbl2);
    let w2t_data = dex_swap_spl_to_spl_data(0, 100_000_000, 100_000_000, 9, 6);
    // Regression check for Jupiter ZeroFi behavior: router marks `escrow` as `is_signer: true,
    // is_writable: false`, while Solana promotes `escrow` writable tx-wide.
    let w2t_accs_raw = vec![
        AudrenAccountMeta::readonly(esc0, true),
        AudrenAccountMeta::writable(esc0_wsol, false),
        AudrenAccountMeta::writable(dex_wsol, false),
        AudrenAccountMeta::writable(dex_pool, false),
        AudrenAccountMeta::writable(dex_t22, false),
        AudrenAccountMeta::writable(esc0_t22, false),
        AudrenAccountMeta::readonly(wsol_mint_id(), false),
        AudrenAccountMeta::readonly(t22_mint, false),
        AudrenAccountMeta::readonly(spl_token_id(), false),
        AudrenAccountMeta::readonly(token_2022_id(), false),
    ];
    let w2t_accs = prepare_escrow_accounts_for_audren(&w2t_accs_raw, &esc0, &[esc0_wsol, esc0_t22]);
    assert!(!w2t_accs[0].is_signer, "escrow signer bit must be stripped");
    assert!(w2t_accs[0].is_writable, "escrow must be promoted writable tx-wide");
    let ctx_w2t = compute_exec_ctx_hash(
        &program_id,
        POOL_ID,
        VK_ID_DEFAULT,
        3,
        0,
        0,
        true,
        &asset_id_bytes_for_mint(None),
        100_000_000,
        5_000_000,
        Some(&relayer_t22),
        &fr_to_be_bytes(&asset_t22),
        90_187_500,
        &router_id,
        &w2t_accs_raw,
        &[],
        &ost2,
        &obl2,
        &dhead2,
        &dmask2,
        &w2t_data,
        &[],
    );
    let ctx_w2t_norm = compute_exec_ctx_hash(
        &program_id,
        POOL_ID,
        VK_ID_DEFAULT,
        3,
        0,
        0,
        true,
        &asset_id_bytes_for_mint(None),
        100_000_000,
        5_000_000,
        Some(&relayer_t22),
        &fr_to_be_bytes(&asset_t22),
        90_187_500,
        &router_id,
        &w2t_accs,
        &[],
        &ost2,
        &obl2,
        &dhead2,
        &dmask2,
        &w2t_data,
        &[],
    );
    assert_eq!(ctx_w2t, ctx_w2t_norm);
    let b_w2t = prover.build_and_prove(
        sr_s,
        asset_wsol,
        asset_wsol,
        100_000_000,
        0,
        ctx_w2t,
        true,
        [
            JoinSplitInputWitness {
                spend_sk: alice.spend_sk,
                tweak: tw_s,
                asset_id: asset_wsol,
                amount: 100_000_000,
                blinding: bl_s,
                is_dummy: false,
                merkle_path: path_s,
            },
            JoinSplitInputWitness {
                spend_sk: alice.spend_sk,
                tweak: Fr::from(0u64),
                asset_id: asset_wsol,
                amount: 0,
                blinding: Fr::from(19u64),
                is_dummy: true,
                merkle_path: MerklePath4Ary::default(),
            },
        ],
        [
            JoinSplitOutputWitness::dummy(asset_wsol, Fr::from(1u64)),
            JoinSplitOutputWitness::dummy(asset_wsol, Fr::from(2u64)),
            JoinSplitOutputWitness::dummy(asset_wsol, Fr::from(3u64)),
        ],
        [0x79; 32],
    );
    let leaf_before = lane_next_leaf(&svm, &program_id, 3);
    let cu_w2t = expect_ok(
        send_v1(
            &mut svm,
            &relayer,
            &[],
            &[to_svm_ix(&build_exec_via_escrow(
                program_id,
                relayer.pubkey(),
                POOL_ID,
                VK_ID_DEFAULT,
                rk_s,
                ri_s,
                3,
                0,
                0,
                0,
                0,
                0,
                0,
                true,
                (wsol_mint_id(), vault_wsol, esc0_wsol, spl_token_id()),
                (t22_mint, vault_t22, esc0_t22, token_2022_id()),
                5_000_000,
                Some(relayer_t22),
                (None, None, None),
                &b_w2t.proof_192,
                &b_w2t.nf0,
                &b_w2t.nf1,
                &b_w2t.cm0,
                &b_w2t.cm1,
                &b_w2t.cm2,
                100_000_000,
                90_187_500,
                &ost2,
                &obl2,
                &dhead2,
                &dmask2,
                router_id,
                &w2t_data,
                w2t_accs,
                &[],
                &[],
            ))],
            400_000,
        ),
        "WSOL -> Token-2022 2.5% TransferFee with EXEC_FLAG_FEE_ON_OUTPUT",
    );
    assert_eq!(token_balance(&svm, &relayer_t22), 4_875_000);
    assert_eq!(token_balance(&svm, &vault_t22), 90_187_500);
    assert_eq!(token_balance(&svm, &esc0_t22), 0);
    assert_eq!(token_balance(&svm, &esc0_wsol), 0);

    // Verify FVK recovers the exact dynamic Token-2022 note from XOR-masked 72 B MemoPage + SubtreePage!
    let sub3 = svm
        .get_account(&derive_subtree_pda(&program_id, POOL_ID, 3, 0).0)
        .unwrap()
        .data;
    let memo3 = svm
        .get_account(&derive_memo_pda(&program_id, POOL_ID, 3, 0).0)
        .unwrap()
        .data;
    let slot = leaf_before as usize;
    let cm_be = read_32(&sub3, SB_OFF_LEAVES + slot * 32);
    let vt = [
        memo3[MM_OFF_VIEW_TAGS + slot * 2],
        memo3[MM_OFF_VIEW_TAGS + slot * 2 + 1],
    ];
    let epk = read_32(&memo3, MM_OFF_EPHEMERAL_PKS + slot * 32);
    let ct: [u8; MEMO_CT_LEN] = memo3
        [MM_OFF_CIPHERTEXTS + slot * MEMO_CT_LEN..MM_OFF_CIPHERTEXTS + (slot + 1) * MEMO_CT_LEN]
        .try_into()
        .unwrap();
    let dec = try_decrypt_and_verify_memo_entry(&fvk, vt, &epk, &ct, &cm_be).unwrap();
    assert!(dec.is_dynamic);
    assert_eq!(dec.amount, 90_187_500);
    assert_eq!(dec.mint, t22_mint.to_bytes());
    println!(
        "  [TEST 3 PASSED] TransferHook Deposit={cu_hk_dep} CU | WSOL->T22 Fee-on-Output={cu_w2t} CU"
    );
}

// ----------------------------------------------------------------------------
// REGRESSION (a): Non-canonical ATA injection DoS rejected (Custom 6020)
//                 across Deposit, Transact, and ExecViaEscrow
// ----------------------------------------------------------------------------
#[test]
fn test_regression_a_non_canonical_ata_rejected_across_all_instructions() {
    let program_id = Address::new_from_array(AUDREN_PROGRAM_ID);
    let router_id = Keypair::new().pubkey();
    let mut svm = new_svm(program_id, Some(router_id), None);
    let prover = AudrenProver::from_canonical_pk();
    let payer = Keypair::new();
    svm.airdrop(&payer.pubkey(), 200_000_000_000).unwrap();
    svm.warp_to_slot(104);
    let canon_vault_wsol = bootstrap_pool(&mut svm, program_id, &payer, 4);

    let (va, _) = derive_vault_auth_pda(&program_id, POOL_ID);
    let (esc0, _) = derive_escrow_pda(&program_id, POOL_ID, 0);
    let usdc_mint = create_spl_mint(&mut svm, &payer, 6);
    let canon_vault_usdc = create_canonical_ata(&mut svm, &payer, va, usdc_mint, spl_token_id());
    let canon_esc0_usdc = create_canonical_ata(&mut svm, &payer, esc0, usdc_mint, spl_token_id());
    let canon_esc0_wsol = create_canonical_ata(&mut svm, &payer, esc0, wsol_mint_id(), spl_token_id());
    let payer_usdc = create_canonical_ata(&mut svm, &payer, payer.pubkey(), usdc_mint, spl_token_id());
    mint_to(&mut svm, &payer, spl_token_id(), usdc_mint, payer_usdc, 200_000_000);

    // Attacker creates VALID `vault_auth`-owned & `escrow`-owned NON-CANONICAL token accounts!
    let rogue_vault_wsol =
        create_non_canonical_token_acc(&mut svm, &payer, wsol_mint_id(), va, spl_token_id(), &[]);
    let rogue_vault_usdc =
        create_non_canonical_token_acc(&mut svm, &payer, usdc_mint, va, spl_token_id(), &[]);
    let rogue_esc0_usdc =
        create_non_canonical_token_acc(&mut svm, &payer, usdc_mint, esc0, spl_token_id(), &[]);
    let rogue_esc0_wsol =
        create_non_canonical_token_acc(&mut svm, &payer, wsol_mint_id(), esc0, spl_token_id(), &[]);
    // Pre-fund rogue_vault_usdc so balance check alone would pass if canonical ATA check were absent!
    mint_to(&mut svm, &payer, spl_token_id(), usdc_mint, rogue_vault_usdc, 100_000_000);

    let alice = AudrenKeys::from_seed(&[0xB1u8; 32]);
    let (tw_s, bl_s, memo_s) =
        encrypt_note_memo(&alice.view_pk, [0xB2; 32], 50_000_000, &WSOL_MINT).unwrap();
    let (tw_u, bl_u, memo_u) =
        encrypt_note_memo(&alice.view_pk, [0xB3; 32], 50_000_000, &usdc_mint.to_bytes()).unwrap();

    // 1. Deposit (Native SOL) with non-canonical vault WSOL account -> MUST fail with 6020!
    expect_err_code(
        send_v1(
            &mut svm,
            &payer,
            &[],
            &[to_svm_ix(&build_deposit(
                program_id,
                payer.pubkey(),
                POOL_ID,
                wsol_mint_id(),
                payer.pubkey(),
                rogue_vault_wsol,
                spl_token_id(),
                0,
                0,
                0,
                0,
                None,
                None,
                true,
                false,
                50_000_000,
                derive_stealth_owner(alice.spend_pk, tw_s),
                bl_s,
                &memo_s,
                &[],
            ))],
            200_000,
        ),
        6020,
        "Deposit(NATIVE_SOL) non-canonical vault ATA rejected",
    );

    // 2. Deposit (SPL) with non-canonical vault USDC account -> MUST fail with 6020!
    expect_err_code(
        send_v1(
            &mut svm,
            &payer,
            &[],
            &[to_svm_ix(&build_deposit(
                program_id,
                payer.pubkey(),
                POOL_ID,
                usdc_mint,
                payer_usdc,
                rogue_vault_usdc,
                spl_token_id(),
                0,
                0,
                0,
                0,
                None,
                None,
                false,
                false,
                50_000_000,
                derive_stealth_owner(alice.spend_pk, tw_u),
                bl_u,
                &memo_u,
                &[],
            ))],
            200_000,
        ),
        6020,
        "Deposit(SPL) non-canonical vault ATA rejected",
    );

    // Legitimately deposit USDC into canonical vault ATA (immediately reflected in GlobalRootHistory!)
    expect_ok(
        send_v1(
            &mut svm,
            &payer,
            &[],
            &[to_svm_ix(&build_deposit(
                program_id,
                payer.pubkey(),
                POOL_ID,
                usdc_mint,
                payer_usdc,
                canon_vault_usdc,
                spl_token_id(),
                0,
                0,
                0,
                0,
                None,
                None,
                false,
                false,
                50_000_000,
                derive_stealth_owner(alice.spend_pk, tw_u),
                bl_u,
                &memo_u,
                &[],
            ))],
            200_000,
        ),
        "canonical Deposit(SPL)",
    );

    // 3. Transact (ASSET_MODE_PUBLIC) with non-canonical vault USDC account -> MUST fail with 6020!
    let (path, rk_a, ri_a, sr) = reconstruct_witness_with(
        |a| svm.get_account(a).map(|x| x.data),
        &program_id,
        POOL_ID,
        0,
        0,
        alice.full_viewing_key().nk,
    )
    .unwrap();
    let asset_usdc = asset_id_for_mint(Some(&usdc_mint));
    let ctx_wd = compute_transact_ctx_hash(
        &program_id,
        POOL_ID,
        VK_ID_DEFAULT,
        1,
        0,
        ASSET_MODE_PUBLIC,
        false,
        Some(&payer_usdc),
        None,
        &fr_to_be_bytes(&asset_usdc),
        50_000_000,
        0,
        &[],
    );
    let b_wd = prover.build_and_prove(
        sr,
        asset_usdc,
        asset_usdc,
        50_000_000,
        0,
        ctx_wd,
        true,
        [
            JoinSplitInputWitness {
                spend_sk: alice.spend_sk,
                tweak: tw_u,
                asset_id: asset_usdc,
                amount: 50_000_000,
                blinding: bl_u,
                is_dummy: false,
                merkle_path: path.clone(),
            },
            JoinSplitInputWitness {
                spend_sk: alice.spend_sk,
                tweak: Fr::from(0u64),
                asset_id: asset_usdc,
                amount: 0,
                blinding: Fr::from(1u64),
                is_dummy: true,
                merkle_path: MerklePath4Ary::default(),
            },
        ],
        [
            JoinSplitOutputWitness::dummy(asset_usdc, Fr::from(2u64)),
            JoinSplitOutputWitness::dummy(asset_usdc, Fr::from(3u64)),
            JoinSplitOutputWitness::dummy(asset_usdc, Fr::from(4u64)),
        ],
        [0x81; 32],
    );
    expect_err_code(
        send_v1(
            &mut svm,
            &payer,
            &[],
            &[to_svm_ix(&build_transact(
                program_id,
                payer.pubkey(),
                POOL_ID,
                VK_ID_DEFAULT,
                rk_a,
                ri_a,
                1,
                0,
                0,
                0,
                0,
                0,
                ASSET_MODE_PUBLIC,
                false,
                Some((usdc_mint, rogue_vault_usdc, spl_token_id())),
                (None, None, None),
                &b_wd.proof_192,
                &b_wd.nf0,
                &b_wd.nf1,
                &b_wd.cm0,
                &b_wd.cm1,
                &b_wd.cm2,
                50_000_000,
                0,
                payer_usdc,
                payer.pubkey(),
                &[],
                &[],
            ))],
            300_000,
        ),
        6020,
        "Transact(PUBLIC) non-canonical vault ATA rejected",
    );

    // 4. ExecViaEscrow with ANY non-canonical vault or escrow ATA -> ALL 4 MUST fail with 6020!
    let (dtw, dbl, dhead, dmask) = prepare_dynamic_note_memo(&alice.view_pk, [0x82; 32]).unwrap();
    let ost = fr_to_be_bytes(&derive_stealth_owner(alice.spend_pk, dtw));
    let obl = fr_to_be_bytes(&dbl);
    let dummy_router_accs = vec![AudrenAccountMeta::writable(esc0, false)];
    let bad_legs = [
        (
            "non-canonical vault_in_ata",
            (usdc_mint, rogue_vault_usdc, canon_esc0_usdc, spl_token_id()),
            (wsol_mint_id(), canon_vault_wsol, canon_esc0_wsol, spl_token_id()),
        ),
        (
            "non-canonical escrow_in_ata",
            (usdc_mint, canon_vault_usdc, rogue_esc0_usdc, spl_token_id()),
            (wsol_mint_id(), canon_vault_wsol, canon_esc0_wsol, spl_token_id()),
        ),
        (
            "non-canonical vault_out_ata",
            (usdc_mint, canon_vault_usdc, canon_esc0_usdc, spl_token_id()),
            (wsol_mint_id(), rogue_vault_wsol, canon_esc0_wsol, spl_token_id()),
        ),
        (
            "non-canonical escrow_out_ata",
            (usdc_mint, canon_vault_usdc, canon_esc0_usdc, spl_token_id()),
            (wsol_mint_id(), canon_vault_wsol, rogue_esc0_wsol, spl_token_id()),
        ),
    ];
    for (label, in_leg, out_leg) in bad_legs {
        expect_err_code(
            send_v1(
                &mut svm,
                &payer,
                &[],
                &[to_svm_ix(&build_exec_via_escrow(
                    program_id,
                    payer.pubkey(),
                    POOL_ID,
                    VK_ID_DEFAULT,
                    rk_a,
                    ri_a,
                    1,
                    0,
                    0,
                    0,
                    0,
                    0,
                    0,
                    false,
                    in_leg,
                    out_leg,
                    0,
                    None,
                    (None, None, None),
                    &b_wd.proof_192,
                    &b_wd.nf0,
                    &b_wd.nf1,
                    &b_wd.cm0,
                    &b_wd.cm1,
                    &b_wd.cm2,
                    50_000_000,
                    1,
                    &ost,
                    &obl,
                    &dhead,
                    &dmask,
                    router_id,
                    &[0u8; 4],
                    dummy_router_accs.clone(),
                    &[],
                    &[],
                ))],
                300_000,
            ),
            6020,
            label,
        );
    }
    println!("  [REGRESSION (a) PASSED] Non-canonical ATA rejected across Deposit, Transact, and all 4 ExecViaEscrow legs");
}

// ----------------------------------------------------------------------------
// REGRESSION (b): SysvarRent exemption_threshold = 0.5 / 0.25 / 0.0 in LiteSVM
//                 + zero-rent `>= 1` lamport PDA & NullifierPDA anti-reaping floor
// ----------------------------------------------------------------------------
#[test]
fn test_regression_b_sysvar_rent_fractional_and_zero_thresholds() {
    let program_id = Address::new_from_array(AUDREN_PROGRAM_ID);
    let prover = AudrenProver::from_canonical_pk();
    const LPBY: u64 = 3_480;

    for (threshold, exp_pool_rent, exp_memo_rent) in [
        (0.5f64, 445_440u64, 18_040_320u64),
        (0.25f64, 222_720u64, 9_020_160u64),
        (0.0f64, 0u64, 0u64),
    ] {
        let mut svm = new_svm(program_id, None, None);
        #[allow(deprecated)]
        let custom_rent = Rent {
            lamports_per_byte: LPBY,
            exemption_threshold: threshold.to_le_bytes(),
            burn_percent: 50,
        };
        svm.set_sysvar(&custom_rent);
        let payer = Keypair::new();
        svm.airdrop(&payer.pubkey(), 100_000_000_000).unwrap();
        svm.warp_to_slot(104);

        // Even at `exemption_threshold == 0.0`, NO pre-airdrop is required: `create_pda_safe` and
        // `ix_open_page` enforce a `>= 1` lamport floor so Solana never reaps PoolState, LaneRentVault,
        // pages, GlobalRootHistory, or NullifierPDA!
        let (pool_pda, _) = derive_pool_pda(&program_id, POOL_ID);
        let (roots_pda, _) = derive_roots_pda(&program_id, POOL_ID);
        let (lane_rent_pda, _) = derive_lane_rent_pda(&program_id, POOL_ID, 0);
        let (memo1_pda, _) = derive_memo_pda(&program_id, POOL_ID, 0, 1);

        let vault_wsol = bootstrap_pool(&mut svm, program_id, &payer, 1);
        let pool_lamports = svm.get_account(&pool_pda).unwrap().lamports;
        let expected_pool_actual = exp_pool_rent.max(1);
        assert_eq!(
            pool_lamports, expected_pool_actual,
            "PoolState lamports mismatch at exemption_threshold={threshold}"
        );
        assert!(
            svm.get_account(&roots_pda).unwrap().lamports >= 1,
            "GlobalRootHistory must survive at >= 1 lamport at exemption_threshold={threshold}"
        );

        let alice = AudrenKeys::from_seed(&[0xC1u8; 32]);
        let (tw, bl, memo) =
            encrypt_note_memo(&alice.view_pk, [0xC2; 32], 5_000_000, &WSOL_MINT).unwrap();
        expect_ok(
            send_v1(
                &mut svm,
                &payer,
                &[],
                &[to_svm_ix(&build_deposit(
                    program_id,
                    payer.pubkey(),
                    POOL_ID,
                    wsol_mint_id(),
                    payer.pubkey(),
                    vault_wsol,
                    spl_token_id(),
                    0,
                    0,
                    0,
                    0,
                    None,
                    None,
                    true,
                    false,
                    5_000_000,
                    derive_stealth_owner(alice.spend_pk, tw),
                    bl,
                    &memo,
                    &[],
                ))],
                200_000,
            ),
            "Deposit under custom Rent sysvar",
        );
        if exp_pool_rent == 0 {
            // `collect_lane_rent_fee` clamps `min_vault` and every `page_rent` with `.max(1)`
            // so `target_balance = 5`, `live_per_note = 3`, raising `LaneRentVault` from 1 -> 4 lamports!
            assert_eq!(
                svm.get_account(&lane_rent_pda).unwrap().lamports,
                4,
                "zero-rent collect_lane_rent_fee must fund LaneRentVault (1 -> 4 lamports)"
            );
        }

        // At next_leaf=1 (< 86), pre-opening MemoPage 1 must be rejected with PageSeqOutOfRange (6029)
        expect_err_code(
            send_v1(
                &mut svm,
                &payer,
                &[],
                &[to_svm_ix(&build_open_page(
                    program_id,
                    payer.pubkey(),
                    OPEN_PAGE_KIND_MEMO,
                    POOL_ID,
                    0,
                    1,
                    u64::MAX,
                ))],
                200_000,
            ),
            6029,
            "OpenPage(MEMO, 1) below >=90% lookahead must fail with 6029",
        );

        // Temporarily advance lane0 next_leaf to 86 (>= 90% MemoPage threshold) to exercise
        // OpenPage(MEMO, 1) under custom Rent sysvar, then restore lane0 before Transact/sweep.
        let (lane0_pda, _) = derive_lane_pda(&program_id, POOL_ID, 0);
        let orig_lane0 = svm.get_account(&lane0_pda).unwrap();
        {
            let mut bumped = orig_lane0.clone();
            bumped.data[LN_OFF_NEXT_LEAF..LN_OFF_NEXT_LEAF + 8]
                .copy_from_slice(&86u64.to_le_bytes());
            svm.set_account(lane0_pda, bumped).unwrap();
        }
        expect_ok(
            send_v1(
                &mut svm,
                &payer,
                &[],
                &[to_svm_ix(&build_open_page(
                    program_id,
                    payer.pubkey(),
                    OPEN_PAGE_KIND_MEMO,
                    POOL_ID,
                    0,
                    1,
                    u64::MAX,
                ))],
                200_000,
            ),
            "OpenPage(MEMO, 1) under custom Rent sysvar",
        );
        svm.set_account(lane0_pda, orig_lane0).unwrap();
        let memo1_lamports = svm.get_account(&memo1_pda).unwrap().lamports;
        let expected_memo_actual = exp_memo_rent.max(1);
        assert_eq!(
            memo1_lamports, expected_memo_actual,
            "MemoPage lamports mismatch at exemption_threshold={threshold}"
        );
        assert!(
            svm.get_account(&lane_rent_pda).unwrap().lamports >= 1,
            "LaneRentVault sentinel must never be drained to 0 lamports"
        );
        if exp_pool_rent == 0 {
            assert_eq!(
                svm.get_account(&lane_rent_pda).unwrap().lamports,
                3,
                "zero-rent OpenPage(MEMO, 1) must be 100% subsidized by LaneRentVault (4 -> 3 lamports)"
            );
        }

        // Zero-rent NullifierPDA anti-reaping check: spend the note via Transact, verify NullifierPDA
        // survives with `lamports == 1`, and verify double-spend replay is rejected with Custom(6012)!
        if exp_pool_rent == 0 {
            let (path, rk_z, ri_z, sr) = reconstruct_witness_with(
                |a| svm.get_account(a).map(|x| x.data),
                &program_id,
                POOL_ID,
                0,
                0,
                alice.full_viewing_key().nk,
            )
            .unwrap();
            let asset_wsol = asset_id_for_mint(None);
            let (tw_out, bl_out, memo_out) =
                encrypt_note_memo(&alice.view_pk, [0xC3; 32], 5_000_000, &WSOL_MINT).unwrap();
            let ctx = compute_transact_ctx_hash(
                &program_id,
                POOL_ID,
                VK_ID_DEFAULT,
                0,
                0b001,
                ASSET_MODE_PRIVATE,
                false,
                None,
                None,
                &[0u8; 32],
                0,
                0,
                &memo_out,
            );
            let bundle = prover.build_and_prove(
                sr,
                asset_wsol,
                Fr::from(0u64),
                0,
                0,
                ctx,
                true,
                [
                    JoinSplitInputWitness {
                        spend_sk: alice.spend_sk,
                        tweak: tw,
                        asset_id: asset_wsol,
                        amount: 5_000_000,
                        blinding: bl,
                        is_dummy: false,
                        merkle_path: path,
                    },
                    JoinSplitInputWitness {
                        spend_sk: alice.spend_sk,
                        tweak: Fr::from(0u64),
                        asset_id: asset_wsol,
                        amount: 0,
                        blinding: Fr::from(1u64),
                        is_dummy: true,
                        merkle_path: MerklePath4Ary::default(),
                    },
                ],
                [
                    JoinSplitOutputWitness {
                        stealth_owner: derive_stealth_owner(alice.spend_pk, tw_out),
                        asset_id: asset_wsol,
                        amount: 5_000_000,
                        blinding: bl_out,
                    },
                    JoinSplitOutputWitness::dummy(asset_wsol, Fr::from(2u64)),
                    JoinSplitOutputWitness::dummy(asset_wsol, Fr::from(3u64)),
                ],
                [0xC4; 32],
            );
            let tx_ix = to_svm_ix(&build_transact(
                program_id,
                payer.pubkey(),
                POOL_ID,
                VK_ID_DEFAULT,
                rk_z,
                ri_z,
                0,
                0,
                0,
                0,
                0,
                0b001,
                ASSET_MODE_PRIVATE,
                false,
                None,
                (None, None, None),
                &bundle.proof_192,
                &bundle.nf0,
                &bundle.nf1,
                &bundle.cm0,
                &bundle.cm1,
                &bundle.cm2,
                0,
                0,
                payer.pubkey(),
                payer.pubkey(),
                &memo_out,
                &[],
            ));
            expect_ok(
                send_v1(&mut svm, &payer, &[], std::slice::from_ref(&tx_ix), 350_000),
                "Transact creating NullifierPDA under zero-rent sysvar",
            );
            let (nf0_pda, _) = derive_nullifier_pda(&program_id, POOL_ID, &bundle.nf0);
            let nf0_acc = svm
                .get_account(&nf0_pda)
                .expect("NullifierPDA MUST survive at >= 1 lamport on zero-rent cluster");
            assert_eq!(nf0_acc.lamports, 1);
            assert_eq!(nf0_acc.owner, program_id);
            expect_err_code(
                send_v1(&mut svm, &payer, &[], &[tx_ix], 350_000),
                6012,
                "NullifierPDA replay on zero-rent cluster MUST fail (not reaped)",
            );

            // Zero-rent `DEPOSIT_FLAG_NATIVE_SOL | DEPOSIT_FLAG_FEE_FROM_AMOUNT` parity:
            // `deterministic_note_rent_fee` clamps `sub_rent`, `sr_rent`, and `memo_rent` with
            // `.max(1)`, deducting exact `1 + 1 + 1 = 3` lamports (matching `collect_lane_rent_fee`).
            let zero_rent_fee = deterministic_note_rent_fee(
                2_000_000,
                svm.minimum_balance_for_rent_exemption(SUBTREE_PAGE_LEN),
                svm.minimum_balance_for_rent_exemption(SUBROOT_PAGE_LEN),
                svm.minimum_balance_for_rent_exemption(MEMO_PAGE_LEN),
            );
            assert_eq!(
                zero_rent_fee, 3,
                "deterministic_note_rent_fee must equal 1+1+1=3 on a zero-rent cluster"
            );
            let sweeper = Keypair::new();
            let sweep_start = 10_000_000u64;
            svm.airdrop(&sweeper.pubkey(), sweep_start).unwrap();
            let pre_vault_bal = token_balance(&svm, &vault_wsol);
            let pre_lane_rent_lamports = svm.get_account(&lane_rent_pda).unwrap().lamports;
            let gross_sweep = sweep_start - 5_000;
            let net_sweep = gross_sweep - zero_rent_fee;
            let (tw_z, bl_z, memo_z) =
                encrypt_note_memo(&alice.view_pk, [0xC5; 32], net_sweep, &WSOL_MINT).unwrap();
            expect_ok(
                send_v1(
                    &mut svm,
                    &sweeper,
                    &[],
                    &[to_svm_ix(&build_deposit(
                        program_id,
                        sweeper.pubkey(),
                        POOL_ID,
                        wsol_mint_id(),
                        sweeper.pubkey(),
                        vault_wsol,
                        spl_token_id(),
                        0,
                        0,
                        0,
                        0,
                        None,
                        None,
                        true,
                        true,
                        gross_sweep,
                        derive_stealth_owner(alice.spend_pk, tw_z),
                        bl_z,
                        &memo_z,
                        &[],
                    ))],
                    200_000,
                ),
                "Deposit(NATIVE_SOL | FEE_FROM_AMOUNT) under zero-rent sysvar",
            );
            assert_eq!(
                svm.get_account(&sweeper.pubkey()).map(|a| a.lamports).unwrap_or(0),
                0,
                "zero-rent fee_from_amount sweep must leave sweeper at exact 0 lamports"
            );
            assert_eq!(
                svm.get_account(&lane_rent_pda).unwrap().lamports - pre_lane_rent_lamports,
                3,
                "zero-rent Deposit(FEE_FROM_AMOUNT) must deduct exact 3 lamports into LaneRentVault"
            );
            assert_eq!(
                token_balance(&svm, &vault_wsol) - pre_vault_bal,
                net_sweep,
                "zero-rent Deposit(FEE_FROM_AMOUNT) must wrap exact gross_sweep - 3 lamports"
            );
            let mut z_store = CompactWalletStore::new(POOL_ID, 0);
            let sub0_z = svm
                .get_account(&derive_subtree_pda(&program_id, POOL_ID, 0, 0).0)
                .unwrap()
                .data;
            let memo0_z = svm
                .get_account(&derive_memo_pda(&program_id, POOL_ID, 0, 0).0)
                .unwrap()
                .data;
            let z_found = z_store
                .ingest_lane_pages(
                    &alice.full_viewing_key(),
                    0,
                    &[(0, &sub0_z)],
                    &[(0, &memo0_z)],
                    &[],
                )
                .unwrap();
            assert_eq!(
                z_found, 3,
                "expected 3 notes on lane 0 (initial deposit + transact output + zero-rent sweep)"
            );
            assert_eq!(
                z_store.notes[2].amount, net_sweep,
                "committed leaf & decrypted memo must match exact gross_sweep - 3 lamports"
            );
        }
    }
    println!("  [REGRESSION (b) PASSED] SysvarRent 0.5/0.25/0.0, zero-rent >=1 lamport NullifierPDA floor & 3-lamport FEE_FROM_AMOUNT parity verified");
}

// ----------------------------------------------------------------------------
// REGRESSION (c): Deposit(DEPOSIT_FLAG_NATIVE_SOL) with stray pre-donated lamports
//                 on canonical WSOL `vault_ata` commits exact `net_sol` (matching memo!)
// ----------------------------------------------------------------------------
#[test]
fn test_regression_c_native_sol_deposit_with_stray_donated_lamports() {
    let program_id = Address::new_from_array(AUDREN_PROGRAM_ID);
    let mut svm = new_svm(program_id, None, None);
    let payer = Keypair::new();
    let donor = Keypair::new();
    svm.airdrop(&payer.pubkey(), 100_000_000_000).unwrap();
    svm.airdrop(&donor.pubkey(), 10_000_000_000).unwrap();
    svm.warp_to_slot(104);
    let vault_wsol = bootstrap_pool(&mut svm, program_id, &payer, 4);

    // Attacker pre-donates 777_777 raw lamports directly to canonical WSOL `vault_ata` BEFORE deposit!
    let stray_donation = 777_777u64;
    expect_ok(
        send_v1(
            &mut svm,
            &donor,
            &[],
            &[sys_ix::transfer(&donor.pubkey(), &vault_wsol, stray_donation)],
            100_000,
        ),
        "donate stray lamports to vault WSOL ATA",
    );
    assert_eq!(token_balance(&svm, &vault_wsol), 0, "before SyncNative token balance is still 0");

    let alice = AudrenKeys::from_seed(&[0xD1u8; 32]);
    let fvk = alice.full_viewing_key();
    let deposit_amount = 50_000_000u64;
    let (tw, bl, memo) =
        encrypt_note_memo(&alice.view_pk, [0xD2; 32], deposit_amount, &WSOL_MINT).unwrap();
    expect_ok(
        send_v1(
            &mut svm,
            &payer,
            &[],
            &[to_svm_ix(&build_deposit(
                program_id,
                payer.pubkey(),
                POOL_ID,
                wsol_mint_id(),
                payer.pubkey(),
                vault_wsol,
                spl_token_id(),
                0,
                0,
                0,
                0,
                None,
                None,
                true,
                false,
                deposit_amount,
                derive_stealth_owner(alice.spend_pk, tw),
                bl,
                &memo,
                &[],
            ))],
            200_000,
        ),
        "Deposit(NATIVE_SOL) with stray pre-donated lamports",
    );

    // SyncNative wrapped BOTH deposit_amount AND stray_donation, leaving surplus backing in vault,
    // while the committed leaf & memo match EXACTLY `deposit_amount` (zero unrecoverable commitment drift)!
    assert_eq!(token_balance(&svm, &vault_wsol), deposit_amount + stray_donation);
    let mut store = CompactWalletStore::new(POOL_ID, 0);
    let sub0 = svm
        .get_account(&derive_subtree_pda(&program_id, POOL_ID, 0, 0).0)
        .unwrap()
        .data;
    let memo0 = svm
        .get_account(&derive_memo_pda(&program_id, POOL_ID, 0, 0).0)
        .unwrap()
        .data;
    let found = store
        .ingest_lane_pages(&fvk, 0, &[(0, &sub0)], &[(0, &memo0)], &[])
        .unwrap();
    assert_eq!(found, 1);
    assert_eq!(store.notes[0].amount, deposit_amount);
    assert_eq!(store.notes[0].mint, WSOL_MINT);

    // Also verify `DEPOSIT_FLAG_NATIVE_SOL | DEPOSIT_FLAG_FEE_FROM_AMOUNT` with another stray donation!
    expect_ok(
        send_v1(
            &mut svm,
            &donor,
            &[],
            &[sys_ix::transfer(&donor.pubkey(), &vault_wsol, 333_333)],
            100_000,
        ),
        "second stray donation",
    );
    let sweeper = Keypair::new();
    let sweep_start = 15_000_000u64;
    svm.airdrop(&sweeper.pubkey(), sweep_start).unwrap();
    let per_note_fee = deterministic_note_rent_fee(
        2_000_000,
        svm.minimum_balance_for_rent_exemption(SUBTREE_PAGE_LEN),
        svm.minimum_balance_for_rent_exemption(SUBROOT_PAGE_LEN),
        svm.minimum_balance_for_rent_exemption(MEMO_PAGE_LEN),
    );
    let gross_sweep = sweep_start - 5_000;
    let net_sweep = gross_sweep - per_note_fee;
    let (tw2, bl2, memo2) =
        encrypt_note_memo(&alice.view_pk, [0xD3; 32], net_sweep, &WSOL_MINT).unwrap();
    expect_ok(
        send_v1(
            &mut svm,
            &sweeper,
            &[],
            &[to_svm_ix(&build_deposit(
                program_id,
                sweeper.pubkey(),
                POOL_ID,
                wsol_mint_id(),
                sweeper.pubkey(),
                vault_wsol,
                spl_token_id(),
                0,
                0,
                0,
                0,
                None,
                None,
                true,
                true,
                gross_sweep,
                derive_stealth_owner(alice.spend_pk, tw2),
                bl2,
                &memo2,
                &[],
            ))],
            200_000,
        ),
        "zero-dust sweep with stray donation",
    );
    assert_eq!(svm.get_account(&sweeper.pubkey()).map(|a| a.lamports).unwrap_or(0), 0);
    let sub0_after = svm
        .get_account(&derive_subtree_pda(&program_id, POOL_ID, 0, 0).0)
        .unwrap()
        .data;
    let memo0_after = svm
        .get_account(&derive_memo_pda(&program_id, POOL_ID, 0, 0).0)
        .unwrap()
        .data;
    let found2 = store
        .ingest_lane_pages(&fvk, 0, &[(0, &sub0_after)], &[(0, &memo0_after)], &[])
        .unwrap();
    assert_eq!(found2, 1);
    assert_eq!(store.notes[1].amount, net_sweep);
    println!("  [REGRESSION (c) PASSED] Stray pre-donated lamports on WSOL vault_ata preserve exact net_sol commitment");
}

// ----------------------------------------------------------------------------
// REGRESSION (d): UpdatePool (UpdateParams, 2-step ProposeAuthority / AcceptAuthority,
//                 RenounceAuthority, and renounce-while-paused rejected!)
// ----------------------------------------------------------------------------
#[test]
fn test_regression_d_update_pool_governance_and_renounce_while_paused_blocked() {
    let program_id = Address::new_from_array(AUDREN_PROGRAM_ID);
    let mut svm = new_svm(program_id, None, None);
    let auth1 = Keypair::new();
    let auth2 = Keypair::new();
    let rando = Keypair::new();
    for kp in [&auth1, &auth2, &rando] {
        svm.airdrop(&kp.pubkey(), 100_000_000_000).unwrap();
    }
    svm.warp_to_slot(104);
    bootstrap_pool(&mut svm, program_id, &auth1, 2);
    let (pool_pda, _) = derive_pool_pda(&program_id, POOL_ID);

    // 1. UpdateParams: non-authority rejected (6028); valid succeeds while keeping root_epoch_interval immutable!
    expect_err_code(
        send_v1(
            &mut svm,
            &rando,
            &[],
            &[to_svm_ix(&build_update_pool(
                program_id,
                rando.pubkey(),
                POOL_ID,
                UpdatePoolAction::UpdateParams {
                    note_rent_fee: 1_000_000,
                    nf_rent_fee: 250_000,
                },
            ))],
            100_000,
        ),
        6028,
        "non-authority UpdateParams",
    );
    expect_ok(
        send_v1(
            &mut svm,
            &auth1,
            &[],
            &[to_svm_ix(&build_update_pool(
                program_id,
                auth1.pubkey(),
                POOL_ID,
                UpdatePoolAction::UpdateParams {
                    note_rent_fee: 1_111_111,
                    nf_rent_fee: 222_222,
                },
            ))],
            100_000,
        ),
        "valid UpdateParams keeping immutable root_epoch_interval",
    );
    let ps = PoolState::decode(&svm.get_account(&pool_pda).unwrap().data).unwrap();
    assert_eq!(ps.root_epoch_interval, ROOT_EPOCH_INTERVAL);
    assert_eq!(ps.note_rent_fee, 1_111_111);
    assert_eq!(ps.nf_rent_fee, 222_222);

    // 2. Two-step ProposeAuthority -> AcceptAuthority
    expect_ok(
        send_v1(
            &mut svm,
            &auth1,
            &[],
            &[to_svm_ix(&build_update_pool(
                program_id,
                auth1.pubkey(),
                POOL_ID,
                UpdatePoolAction::ProposeAuthority {
                    pending_authority: auth2.pubkey(),
                },
            ))],
            100_000,
        ),
        "ProposeAuthority(auth2)",
    );
    let ps2 = PoolState::decode(&svm.get_account(&pool_pda).unwrap().data).unwrap();
    assert_eq!(ps2.authority, auth1.pubkey().to_bytes());
    assert_eq!(ps2.pending_authority, auth2.pubkey().to_bytes());

    // Wrong signer AcceptAuthority rejected (6028)
    expect_err_code(
        send_v1(
            &mut svm,
            &rando,
            &[],
            &[to_svm_ix(&build_update_pool(
                program_id,
                rando.pubkey(),
                POOL_ID,
                UpdatePoolAction::AcceptAuthority,
            ))],
            100_000,
        ),
        6028,
        "wrong signer AcceptAuthority",
    );

    // auth2 accepts -> becomes authority and pending_authority clears to zero!
    expect_ok(
        send_v1(
            &mut svm,
            &auth2,
            &[],
            &[to_svm_ix(&build_update_pool(
                program_id,
                auth2.pubkey(),
                POOL_ID,
                UpdatePoolAction::AcceptAuthority,
            ))],
            100_000,
        ),
        "AcceptAuthority(auth2)",
    );
    let ps3 = PoolState::decode(&svm.get_account(&pool_pda).unwrap().data).unwrap();
    assert_eq!(ps3.authority, auth2.pubkey().to_bytes());
    assert_eq!(ps3.pending_authority, [0u8; 32]);

    // Old auth1 is now unauthorized (6028)
    expect_err_code(
        send_v1(
            &mut svm,
            &auth1,
            &[],
            &[to_svm_ix(&build_set_paused(program_id, auth1.pubkey(), POOL_ID, PAUSE_SOFT, false))],
            100_000,
        ),
        6028,
        "old authority SetPaused rejected",
    );

    // 3. RenounceAuthority while paused MUST be rejected with Custom(6027) (PoolPaused)!
    expect_ok(
        send_v1(
            &mut svm,
            &auth2,
            &[],
            &[to_svm_ix(&build_set_paused(program_id, auth2.pubkey(), POOL_ID, PAUSE_SOFT, false))],
            100_000,
        ),
        "auth2 SetPaused(true)",
    );
    expect_err_code(
        send_v1(
            &mut svm,
            &auth2,
            &[],
            &[to_svm_ix(&build_update_pool(
                program_id,
                auth2.pubkey(),
                POOL_ID,
                UpdatePoolAction::RenounceAuthority,
            ))],
            100_000,
        ),
        6027,
        "RenounceAuthority while paused MUST be blocked",
    );

    // Unpause -> RenounceAuthority succeeds -> authority = [0; 32], all admin ops permanently locked!
    expect_ok(
        send_v1(
            &mut svm,
            &auth2,
            &[],
            &[to_svm_ix(&build_set_paused(program_id, auth2.pubkey(), POOL_ID, PAUSE_OPEN, false))],
            100_000,
        ),
        "auth2 SetPaused(false)",
    );
    expect_ok(
        send_v1(
            &mut svm,
            &auth2,
            &[],
            &[to_svm_ix(&build_update_pool(
                program_id,
                auth2.pubkey(),
                POOL_ID,
                UpdatePoolAction::RenounceAuthority,
            ))],
            100_000,
        ),
        "RenounceAuthority when unpaused",
    );
    let ps4 = PoolState::decode(&svm.get_account(&pool_pda).unwrap().data).unwrap();
    assert_eq!(ps4.authority, [0u8; 32]);
    assert_eq!(ps4.pending_authority, [0u8; 32]);

    expect_err_code(
        send_v1(
            &mut svm,
            &auth2,
            &[],
            &[to_svm_ix(&build_set_paused(program_id, auth2.pubkey(), POOL_ID, PAUSE_SOFT, false))],
            100_000,
        ),
        6028,
        "SetPaused after renounce",
    );
    expect_err_code(
        send_v1(
            &mut svm,
            &auth2,
            &[],
            &[to_svm_ix(&build_init_lane(program_id, auth2.pubkey(), POOL_ID, 2))],
            250_000,
        ),
        6028,
        "InitLane after renounce",
    );
    expect_err_code(
        send_v1(
            &mut svm,
            &auth2,
            &[],
            &[to_svm_ix(&build_update_pool(
                program_id,
                auth2.pubkey(),
                POOL_ID,
                UpdatePoolAction::UpdateParams {
                    note_rent_fee: 0,
                    nf_rent_fee: 0,
                },
            ))],
            100_000,
        ),
        6028,
        "UpdateParams after renounce",
    );
    expect_err_code(
        send_v1(
            &mut svm,
            &auth2,
            &[],
            &[to_svm_ix(&build_update_pool(
                program_id,
                auth2.pubkey(),
                POOL_ID,
                UpdatePoolAction::AcceptAuthority,
            ))],
            100_000,
        ),
        6028,
        "AcceptAuthority after renounce MUST be rejected",
    );
    // Even if a renounced pool (`authority == [0; 32]`) somehow carried a stale
    // `pending_authority`, `AcceptAuthority` MUST still fail with `Unauthorized`.
    {
        let mut pool_acc = svm.get_account(&pool_pda).unwrap();
        pool_acc.data[PL_OFF_PENDING_AUTHORITY..PL_OFF_PENDING_AUTHORITY + 32]
            .copy_from_slice(&auth2.pubkey().to_bytes());
        svm.set_account(pool_pda, pool_acc).unwrap();
    }
    expect_err_code(
        send_v1(
            &mut svm,
            &auth2,
            &[],
            &[to_svm_ix(&build_update_pool(
                program_id,
                auth2.pubkey(),
                POOL_ID,
                UpdatePoolAction::AcceptAuthority,
            ))],
            100_000,
        ),
        6028,
        "AcceptAuthority on renounced pool with synthetic pending_authority MUST be rejected",
    );
    println!("  [REGRESSION (d) PASSED] UpdatePool params, root_epoch_interval immutability, 2-step authority transfer, renounce-while-paused, and renounced AcceptAuthority guards verified");
}

// ----------------------------------------------------------------------------
// REGRESSION (e) & (f): X25519 low-order points (`[0;32]` & order-8) AND
//                       BIP-350 Bech32m `aud1...` typo/mixed-case/bad-version
//                       PLUS 96-note `MemoPage` rollover boundary on-chain!
// ----------------------------------------------------------------------------
#[test]
fn test_regression_e_f_low_order_x25519_bech32m_and_96_note_memo_rollover() {
    // (e) X25519 low-order rejection
    let alice = AudrenKeys::from_seed(&[0xE1u8; 32]);
    let fvk = alice.full_viewing_key();
    let zero_epk = [0u8; 32];
    let order_8_epk: [u8; 32] = [
        0xe0, 0xeb, 0x7a, 0x7c, 0x3b, 0x41, 0xb8, 0xae, 0x16, 0x56, 0xe3, 0xfa, 0xf1, 0x9f, 0xc4,
        0x6a, 0xda, 0x09, 0x8d, 0xeb, 0x9c, 0x32, 0xb1, 0xfd, 0x86, 0x62, 0x05, 0x16, 0x5f, 0x49,
        0xb8, 0x00,
    ];
    for low_epk in [&zero_epk, &order_8_epk] {
        assert!(encrypt_note_memo(low_epk, [0xE2; 32], 1_000, &WSOL_MINT).is_err());
        assert!(prepare_dynamic_note_memo(low_epk, [0xE2; 32]).is_err());
        assert!(!check_memo_view_tag(&fvk, [0, 0], low_epk));
        assert!(try_decrypt_and_verify_memo_entry(
            &fvk,
            [0, 0],
            low_epk,
            &[0u8; MEMO_CT_LEN],
            &[0u8; 32]
        )
        .is_none());
    }

    // (f) Bech32m `aud1...` typo, mixed-case, and bad-version rejection
    let encoded = alice.address().encode().unwrap();
    assert_eq!(encoded.len(), 114);
    assert_eq!(AudrenAddress::decode(&encoded).unwrap(), alice.address());
    assert_eq!(
        AudrenAddress::decode(&encoded.to_ascii_uppercase()).unwrap(),
        alice.address()
    );
    let mut typo = encoded.as_bytes().to_vec();
    typo[42] = if typo[42] == b'z' { b'r' } else { b'z' };
    assert!(AudrenAddress::decode(&String::from_utf8(typo).unwrap()).is_err());
    let mut mixed = encoded.as_bytes().to_vec();
    mixed[5] = mixed[5].to_ascii_uppercase();
    assert!(AudrenAddress::decode(&String::from_utf8(mixed).unwrap()).is_err());
    assert!(AudrenAddress::decode("aud1invalidversion").is_err());

    // On-chain 96-note `MemoPage` rollover test (leaf 95 -> leaf 96 -> MemoPage 1)
    let program_id = Address::new_from_array(AUDREN_PROGRAM_ID);
    let mut svm = new_svm(program_id, None, None);
    let prover = AudrenProver::from_canonical_pk();
    let payer = Keypair::new();
    svm.airdrop(&payer.pubkey(), 200_000_000_000).unwrap();
    svm.warp_to_slot(104);
    let vault_wsol = bootstrap_pool(&mut svm, program_id, &payer, 1);

    // Premature OpenPage(MEMO, 1) at next_leaf=0 must be rejected with PageSeqOutOfRange (6029)
    expect_err_code(
        send_v1(
            &mut svm,
            &payer,
            &[],
            &[to_svm_ix(&build_open_page(
                program_id,
                payer.pubkey(),
                OPEN_PAGE_KIND_MEMO,
                POOL_ID,
                0,
                1,
                u64::MAX,
            ))],
            200_000,
        ),
        6029,
        "Premature OpenPage(MEMO, 1) at 0% occupancy must fail with 6029",
    );

    // Fill 95 deposits (leaves 0..95) into MemoPage 0; open MemoPage 1 once >= 90% full (i == 86)
    let mut first_tw = Fr::from(0u64);
    let mut first_bl = Fr::from(0u64);
    for i in 0u64..95u64 {
        if i == 86 {
            expect_ok(
                send_v1(
                    &mut svm,
                    &payer,
                    &[],
                    &[to_svm_ix(&build_open_page(
                        program_id,
                        payer.pubkey(),
                        OPEN_PAGE_KIND_MEMO,
                        POOL_ID,
                        0,
                        1,
                        u64::MAX,
                    ))],
                    200_000,
                ),
                "OpenPage(MEMO, 1) at >=90% occupancy",
            );
        }
        let mut eph = [0x11u8; 32];
        eph[0] = (i & 0xff) as u8;
        let (tw, bl, memo) =
            encrypt_note_memo(&alice.view_pk, eph, 1_000_000, &WSOL_MINT).unwrap();
        if i == 0 {
            first_tw = tw;
            first_bl = bl;
        }
        expect_ok(
            send_v1(
                &mut svm,
                &payer,
                &[],
                &[to_svm_ix(&build_deposit(
                    program_id,
                    payer.pubkey(),
                    POOL_ID,
                    wsol_mint_id(),
                    payer.pubkey(),
                    vault_wsol,
                    spl_token_id(),
                    0,
                    0,
                    0,
                    0,
                    None,
                    None,
                    true,
                    false,
                    1_000_000,
                    derive_stealth_owner(alice.spend_pk, tw),
                    bl,
                    &memo,
                    &[],
                ))],
                200_000,
            ),
            "fill MemoPage 0",
        );
    }
    let memo0_pda = derive_memo_pda(&program_id, POOL_ID, 0, 0).0;
    let memo1_pda = derive_memo_pda(&program_id, POOL_ID, 0, 1).0;
    assert_eq!(read_u16(&svm.get_account(&memo0_pda).unwrap().data, MM_OFF_COUNT), 95);
    assert_eq!(read_u16(&svm.get_account(&memo1_pda).unwrap().data, MM_OFF_COUNT), 0);

    // Execute a 2-output private Transact crossing leaf 95 -> leaf 96 immediately (zero checkpoint)!
    let plan = compute_page_rollovers(95, 2, 0, 1);
    assert_eq!(plan.out_memo_seq, 0);
    assert_eq!(plan.next_memo_seq, Some(1));

    let (path0, rk_m, ri_m, sr) = reconstruct_witness_with(
        |a| svm.get_account(a).map(|x| x.data),
        &program_id,
        POOL_ID,
        0,
        0,
        alice.full_viewing_key().nk,
    )
    .unwrap();
    let asset_wsol = asset_id_for_mint(None);
    let (tw_a, bl_a, memo_a) =
        encrypt_note_memo(&alice.view_pk, [0x91; 32], 600_000, &WSOL_MINT).unwrap();
    let (tw_b, bl_b, memo_b) =
        encrypt_note_memo(&alice.view_pk, [0x92; 32], 400_000, &WSOL_MINT).unwrap();
    let mut memos_2 = Vec::with_capacity(212);
    memos_2.extend_from_slice(&memo_a);
    memos_2.extend_from_slice(&memo_b);
    let ctx_roll = compute_transact_ctx_hash(
        &program_id,
        POOL_ID,
        VK_ID_DEFAULT,
        0,
        0b011,
        ASSET_MODE_PRIVATE,
        false,
        None,
        None,
        &[0u8; 32],
        0,
        0,
        &memos_2,
    );
    let b_roll = prover.build_and_prove(
        sr,
        asset_wsol,
        Fr::from(0u64),
        0,
        0,
        ctx_roll,
        true,
        [
            JoinSplitInputWitness {
                spend_sk: alice.spend_sk,
                tweak: first_tw,
                asset_id: asset_wsol,
                amount: 1_000_000,
                blinding: first_bl,
                is_dummy: false,
                merkle_path: path0,
            },
            JoinSplitInputWitness {
                spend_sk: alice.spend_sk,
                tweak: Fr::from(0u64),
                asset_id: asset_wsol,
                amount: 0,
                blinding: Fr::from(5u64),
                is_dummy: true,
                merkle_path: MerklePath4Ary::default(),
            },
        ],
        [
            JoinSplitOutputWitness {
                stealth_owner: derive_stealth_owner(alice.spend_pk, tw_a),
                asset_id: asset_wsol,
                amount: 600_000,
                blinding: bl_a,
            },
            JoinSplitOutputWitness {
                stealth_owner: derive_stealth_owner(alice.spend_pk, tw_b),
                asset_id: asset_wsol,
                amount: 400_000,
                blinding: bl_b,
            },
            JoinSplitOutputWitness::dummy(asset_wsol, Fr::from(3u64)),
        ],
        [0x93; 32],
    );
    expect_ok(
        send_v1(
            &mut svm,
            &payer,
            &[],
            &[to_svm_ix(&build_transact(
                program_id,
                payer.pubkey(),
                POOL_ID,
                VK_ID_DEFAULT,
                rk_m,
                ri_m,
                0,
                plan.out_sub_seq,
                plan.out_root_seq,
                plan.out_memo_seq,
                plan.nf_page_seq,
                0b011,
                ASSET_MODE_PRIVATE,
                false,
                None,
                (plan.next_sub_seq, plan.next_memo_seq, plan.next_nf_seq),
                &b_roll.proof_192,
                &b_roll.nf0,
                &b_roll.nf1,
                &b_roll.cm0,
                &b_roll.cm1,
                &b_roll.cm2,
                0,
                0,
                payer.pubkey(),
                payer.pubkey(),
                &memos_2,
                &[],
            ))],
            350_000,
        ),
        "2-output Transact rollover across 96-note MemoPage boundary",
    );
    assert_eq!(
        read_u16(&svm.get_account(&memo0_pda).unwrap().data, MM_OFF_COUNT),
        MEMO_NOTES_PER_PAGE as u16
    );
    assert_eq!(read_u16(&svm.get_account(&memo1_pda).unwrap().data, MM_OFF_COUNT), 1);
    let _ = (OPEN_PAGE_KIND_SUBTREE, LaneTreeHeader::decode, SUBTREE_LEAVES);
    println!("  [REGRESSIONS (e), (f) & 96-note MemoPage rollover PASSED]");
}

// ----------------------------------------------------------------------------
// REGRESSION (g): v1.2.1 On-Chain Hardening Suite
//   (g1) Economy-mode `nf1 = SYSTEM_PROGRAM_ID` + Token-2022 `TransferHook` referencing
//        `SYSTEM_PROGRAM_ID` (verifies SYSTEM_PROGRAM_ID is NOT stripped when !has_nf1)
//   (g2) `recipient` / `relayer_fee_recipient` aliasing `nf0`, `nf1`, `vault_ata`, or
//        non-canonical `vault_auth`-owned token account rejected (Custom 6002)
//   (g3) `!unwrap_wsol` Token-2022 `TransferFee` + `relayer_fee` exact vault solvency delta
//        check AND `OpenPage(SUBROOT, 0)` idempotency
// ----------------------------------------------------------------------------
#[test]
fn test_regression_g_v121_security_hardening() {
    let program_id = Address::new_from_array(AUDREN_PROGRAM_ID);
    let hook_id = Keypair::new().pubkey();
    let mut svm = new_svm(program_id, None, Some(hook_id));
    let prover = AudrenProver::from_canonical_pk();
    let payer = Keypair::new();
    let relayer = Keypair::new();
    let recipient_wallet = Keypair::new();
    for kp in [&payer, &relayer, &recipient_wallet] {
        svm.airdrop(&kp.pubkey(), 200_000_000_000).unwrap();
    }
    svm.warp_to_slot(104);
    let vault_wsol = bootstrap_pool(&mut svm, program_id, &payer, 4);
    let (va, _) = derive_vault_auth_pda(&program_id, POOL_ID);
    let alice = AudrenKeys::from_seed(&[0xF1u8; 32]);

    // --- (g3-a) OpenPage(SUBROOT, 0) idempotency (`page_seq <= cur_seq` succeeds as no-op) ---
    expect_ok(
        send_v1(
            &mut svm,
            &payer,
            &[],
            &[to_svm_ix(&build_open_page(
                program_id,
                payer.pubkey(),
                OPEN_PAGE_KIND_SUBROOT,
                POOL_ID,
                0,
                0,
                0,
            ))],
            200_000,
        ),
        "OpenPage(SUBROOT, 0) idempotency",
    );

    // --- (g1) Economy-mode `nf1 = SYSTEM_PROGRAM_ID` with Token-2022 TransferHook referencing SYSTEM_PROGRAM_ID ---
    let hook_mint = create_t22_hook_mint(&mut svm, &payer, 6, hook_id);
    let (extra_meta_pda, _) =
        Address::find_program_address(&[b"extra-account-metas", hook_mint.as_ref()], &hook_id);
    let (hook_state_pda, _) =
        Address::find_program_address(&[b"hook_state", hook_mint.as_ref()], &hook_id);
    // Init 2-entry ExtraAccountMetaList: [0] hook_state_pda (wr), [1] SYSTEM_PROGRAM_ID (patched to ro)
    expect_ok(
        send_v1(
            &mut svm,
            &payer,
            &[],
            &[Instruction {
                program_id: hook_id,
                accounts: vec![
                    AccountMeta::new(payer.pubkey(), true),
                    AccountMeta::new_readonly(hook_mint, false),
                    AccountMeta::new(extra_meta_pda, false),
                    AccountMeta::new(hook_state_pda, false),
                    AccountMeta::new_readonly(sys_program_id(), false),
                    AccountMeta::new_readonly(sys_program_id(), false),
                ],
                data: vec![0u8, 1u8],
            }],
            200_000,
        ),
        "init 2-entry TransferHook extra metas with SYSTEM_PROGRAM_ID",
    );
    // Patch entry 1's `is_writable` byte (offset 85) from 1 -> 0 so Token-2022 expects readonly SYSTEM_PROGRAM_ID
    let mut meta_acc = svm.get_account(&extra_meta_pda).unwrap();
    assert_eq!(&meta_acc.data[52..84], sys_program_id().as_ref());
    meta_acc.data[85] = 0;
    svm.set_account(extra_meta_pda, meta_acc).unwrap();

    let payer_hk = create_canonical_ata(&mut svm, &payer, payer.pubkey(), hook_mint, token_2022_id());
    let vault_hk = create_canonical_ata(&mut svm, &payer, va, hook_mint, token_2022_id());
    let recip_hk = create_canonical_ata(&mut svm, &payer, recipient_wallet.pubkey(), hook_mint, token_2022_id());
    let relayer_hk = create_canonical_ata(&mut svm, &payer, relayer.pubkey(), hook_mint, token_2022_id());
    mint_to(&mut svm, &payer, token_2022_id(), hook_mint, payer_hk, 50_000_000);

    let hook_metas = vec![
        AudrenAccountMeta::readonly(extra_meta_pda, false),
        AudrenAccountMeta::writable(hook_state_pda, false),
        AudrenAccountMeta::readonly(sys_program_id(), false),
        AudrenAccountMeta::readonly(hook_id, false),
    ];
    let (tw_hk, bl_hk, memo_hk) =
        encrypt_note_memo(&alice.view_pk, [0xF2; 32], 40_000_000, &hook_mint.to_bytes()).unwrap();
    expect_ok(
        send_v1(
            &mut svm,
            &payer,
            &[],
            &[to_svm_ix(&build_deposit(
                program_id,
                payer.pubkey(),
                POOL_ID,
                hook_mint,
                payer_hk,
                vault_hk,
                token_2022_id(),
                0,
                0,
                0,
                0,
                None,
                None,
                false,
                false,
                40_000_000,
                derive_stealth_owner(alice.spend_pk, tw_hk),
                bl_hk,
                &memo_hk,
                &hook_metas,
            ))],
            250_000,
        ),
        "Deposit TransferHook mint referencing SYSTEM_PROGRAM_ID",
    );
    assert_eq!(read_u64(&svm.get_account(&hook_state_pda).unwrap().data, 0), 1);

    // Also deposit Native SOL (lane 1), Classic SPL USDC (lane 2), and Token-2022 TransferFee (lane 3)
    let usdc_mint = create_spl_mint(&mut svm, &payer, 6);
    let payer_usdc = create_canonical_ata(&mut svm, &payer, payer.pubkey(), usdc_mint, spl_token_id());
    let vault_usdc = create_canonical_ata(&mut svm, &payer, va, usdc_mint, spl_token_id());
    let recip_usdc = create_canonical_ata(&mut svm, &payer, recipient_wallet.pubkey(), usdc_mint, spl_token_id());
    let relayer_usdc = create_canonical_ata(&mut svm, &payer, relayer.pubkey(), usdc_mint, spl_token_id());
    let rogue_vault_usdc =
        create_non_canonical_token_acc(&mut svm, &payer, usdc_mint, va, spl_token_id(), &[]);
    mint_to(&mut svm, &payer, spl_token_id(), usdc_mint, payer_usdc, 100_000_000);

    let t22_fee_mint = create_t22_fee_mint(&mut svm, &payer, 6, 250, 50_000_000);
    let payer_t22 = create_canonical_ata(&mut svm, &payer, payer.pubkey(), t22_fee_mint, token_2022_id());
    let vault_t22 = create_canonical_ata(&mut svm, &payer, va, t22_fee_mint, token_2022_id());
    let recip_t22 = create_canonical_ata(&mut svm, &payer, recipient_wallet.pubkey(), t22_fee_mint, token_2022_id());
    let relayer_t22 = create_canonical_ata(&mut svm, &payer, relayer.pubkey(), t22_fee_mint, token_2022_id());
    mint_to(&mut svm, &payer, token_2022_id(), t22_fee_mint, payer_t22, 100_000_000);

    let (tw_sol, bl_sol, memo_sol) =
        encrypt_note_memo(&alice.view_pk, [0xF3; 32], 50_000_000, &WSOL_MINT).unwrap();
    expect_ok(
        send_v1(
            &mut svm,
            &payer,
            &[],
            &[to_svm_ix(&build_deposit(
                program_id,
                payer.pubkey(),
                POOL_ID,
                wsol_mint_id(),
                payer.pubkey(),
                vault_wsol,
                spl_token_id(),
                1,
                0,
                0,
                0,
                None,
                None,
                true,
                false,
                50_000_000,
                derive_stealth_owner(alice.spend_pk, tw_sol),
                bl_sol,
                &memo_sol,
                &[],
            ))],
            200_000,
        ),
        "Deposit Native SOL lane 1",
    );
    let (tw_u, bl_u, memo_u) =
        encrypt_note_memo(&alice.view_pk, [0xF4; 32], 50_000_000, &usdc_mint.to_bytes()).unwrap();
    expect_ok(
        send_v1(
            &mut svm,
            &payer,
            &[],
            &[to_svm_ix(&build_deposit(
                program_id,
                payer.pubkey(),
                POOL_ID,
                usdc_mint,
                payer_usdc,
                vault_usdc,
                spl_token_id(),
                2,
                0,
                0,
                0,
                None,
                None,
                false,
                false,
                50_000_000,
                derive_stealth_owner(alice.spend_pk, tw_u),
                bl_u,
                &memo_u,
                &[],
            ))],
            200_000,
        ),
        "Deposit SPL USDC lane 2",
    );
    // T22 2.5% TransferFee: 40_000_000 gross -> 39_000_000 net received by vault_t22!
    let (tw_t22, bl_t22, memo_t22) =
        encrypt_note_memo(&alice.view_pk, [0xF5; 32], 39_000_000, &t22_fee_mint.to_bytes()).unwrap();
    expect_ok(
        send_v1(
            &mut svm,
            &payer,
            &[],
            &[to_svm_ix(&build_deposit(
                program_id,
                payer.pubkey(),
                POOL_ID,
                t22_fee_mint,
                payer_t22,
                vault_t22,
                token_2022_id(),
                3,
                0,
                0,
                0,
                None,
                None,
                false,
                false,
                40_000_000,
                derive_stealth_owner(alice.spend_pk, tw_t22),
                bl_t22,
                &memo_t22,
                &[],
            ))],
            200_000,
        ),
        "Deposit T22 TransferFee lane 3",
    );
    assert_eq!(token_balance(&svm, &vault_t22), 39_000_000);

    // Execute economy-mode (`omit_nf1 = true` => `nf1_acc = SYSTEM_PROGRAM_ID`) Transact withdraw
    // on the TransferHook mint referencing SYSTEM_PROGRAM_ID (instant via GlobalRootHistory)!
    let (path_hk, rk_hk, ri_hk, sr) = reconstruct_witness_with(
        |a| svm.get_account(a).map(|x| x.data),
        &program_id,
        POOL_ID,
        0,
        0,
        alice.full_viewing_key().nk,
    )
    .unwrap();
    let asset_hk = asset_id_for_mint(Some(&hook_mint));
    let (tw_chg, bl_chg, memo_chg) =
        encrypt_note_memo(&alice.view_pk, [0xF6; 32], 18_000_000, &hook_mint.to_bytes()).unwrap();
    let ctx_hk = compute_transact_ctx_hash(
        &program_id,
        POOL_ID,
        VK_ID_DEFAULT,
        0,
        0b001,
        ASSET_MODE_PUBLIC,
        false,
        Some(&recip_hk),
        Some(&relayer_hk),
        &fr_to_be_bytes(&asset_hk),
        20_000_000,
        2_000_000,
        &memo_chg,
    );
    let b_hk = prover.build_and_prove(
        sr,
        asset_hk,
        asset_hk,
        20_000_000,
        2_000_000,
        ctx_hk,
        true, // economy mode: nf1 = [0; 32] -> nf1_acc = SYSTEM_PROGRAM_ID!
        [
            JoinSplitInputWitness {
                spend_sk: alice.spend_sk,
                tweak: tw_hk,
                asset_id: asset_hk,
                amount: 40_000_000,
                blinding: bl_hk,
                is_dummy: false,
                merkle_path: path_hk,
            },
            JoinSplitInputWitness {
                spend_sk: alice.spend_sk,
                tweak: Fr::from(0u64),
                asset_id: asset_hk,
                amount: 0,
                blinding: Fr::from(7u64),
                is_dummy: true,
                merkle_path: MerklePath4Ary::default(),
            },
        ],
        [
            JoinSplitOutputWitness {
                stealth_owner: derive_stealth_owner(alice.spend_pk, tw_chg),
                asset_id: asset_hk,
                amount: 18_000_000,
                blinding: bl_chg,
            },
            JoinSplitOutputWitness::dummy(asset_hk, Fr::from(2u64)),
            JoinSplitOutputWitness::dummy(asset_hk, Fr::from(3u64)),
        ],
        [0xF7; 32],
    );
    assert_eq!(b_hk.nf1, [0u8; 32]);
    expect_ok(
        send_v1(
            &mut svm,
            &relayer,
            &[],
            &[to_svm_ix(&build_transact(
                program_id,
                relayer.pubkey(),
                POOL_ID,
                VK_ID_DEFAULT,
                rk_hk,
                ri_hk,
                0,
                0,
                0,
                0,
                0,
                0b001,
                ASSET_MODE_PUBLIC,
                false,
                Some((hook_mint, vault_hk, token_2022_id())),
                (None, None, None),
                &b_hk.proof_192,
                &b_hk.nf0,
                &b_hk.nf1,
                &b_hk.cm0,
                &b_hk.cm1,
                &b_hk.cm2,
                20_000_000,
                2_000_000,
                recip_hk,
                relayer_hk,
                &memo_chg,
                &hook_metas,
            ))],
            400_000,
        ),
        "Economy-mode Transact withdraw with TransferHook referencing SYSTEM_PROGRAM_ID",
    );
    assert_eq!(token_balance(&svm, &vault_hk), 18_000_000);
    assert_eq!(token_balance(&svm, &recip_hk), 20_000_000);
    assert_eq!(token_balance(&svm, &relayer_hk), 2_000_000);
    assert_eq!(
        read_u64(&svm.get_account(&hook_state_pda).unwrap().data, 0),
        3,
        "hook must execute on both recipient and relayer_fee transfers"
    );

    // Full-exit (`output_mask == 0`) TransferHook withdraw where unused page slots `[7..=9]`
    // (`subtree_acc`, `subroot_acc`, `memo_acc`) are passed as dummy `SYSTEM_PROGRAM_ID`:
    // gating those entries in `blocked` on `num_outputs > 0` preserves `SYSTEM_PROGRAM_ID`
    // for the TransferHook CPI instead of falsely stripping it!
    let (path_hk_fe, rk_hk_fe, ri_hk_fe, sr_hk_fe) = reconstruct_witness_with(
        |a| svm.get_account(a).map(|x| x.data),
        &program_id,
        POOL_ID,
        0,
        1,
        alice.full_viewing_key().nk,
    )
    .unwrap();
    let ctx_hk_fe = compute_transact_ctx_hash(
        &program_id,
        POOL_ID,
        VK_ID_DEFAULT,
        0,
        0,
        ASSET_MODE_PUBLIC,
        false,
        Some(&recip_hk),
        None,
        &fr_to_be_bytes(&asset_hk),
        18_000_000,
        0,
        &[],
    );
    let b_hk_fe = prover.build_and_prove(
        sr_hk_fe,
        asset_hk,
        asset_hk,
        18_000_000,
        0,
        ctx_hk_fe,
        true,
        [
            JoinSplitInputWitness {
                spend_sk: alice.spend_sk,
                tweak: tw_chg,
                asset_id: asset_hk,
                amount: 18_000_000,
                blinding: bl_chg,
                is_dummy: false,
                merkle_path: path_hk_fe,
            },
            JoinSplitInputWitness {
                spend_sk: alice.spend_sk,
                tweak: Fr::from(0u64),
                asset_id: asset_hk,
                amount: 0,
                blinding: Fr::from(8u64),
                is_dummy: true,
                merkle_path: MerklePath4Ary::default(),
            },
        ],
        [
            JoinSplitOutputWitness::dummy(asset_hk, Fr::from(4u64)),
            JoinSplitOutputWitness::dummy(asset_hk, Fr::from(5u64)),
            JoinSplitOutputWitness::dummy(asset_hk, Fr::from(6u64)),
        ],
        [0xF8; 32],
    );
    let mut fe_hk_ix = to_svm_ix(&build_transact(
        program_id,
        relayer.pubkey(),
        POOL_ID,
        VK_ID_DEFAULT,
        rk_hk_fe,
        ri_hk_fe,
        0,
        0,
        0,
        0,
        0,
        0,
        ASSET_MODE_PUBLIC,
        false,
        Some((hook_mint, vault_hk, token_2022_id())),
        (None, None, None),
        &b_hk_fe.proof_192,
        &b_hk_fe.nf0,
        &b_hk_fe.nf1,
        &b_hk_fe.cm0,
        &b_hk_fe.cm1,
        &b_hk_fe.cm2,
        18_000_000,
        0,
        recip_hk,
        relayer_hk,
        &[],
        &hook_metas,
    ));
    // Place dummy `SYSTEM_PROGRAM_ID` in unused output page slots (7=subtree, 8=subroot, 9=memo)
    fe_hk_ix.accounts[7] = AccountMeta::new_readonly(sys_program_id(), false);
    fe_hk_ix.accounts[8] = AccountMeta::new_readonly(sys_program_id(), false);
    fe_hk_ix.accounts[9] = AccountMeta::new_readonly(sys_program_id(), false);
    expect_ok(
        send_v1(&mut svm, &relayer, &[], &[fe_hk_ix], 400_000),
        "Full-exit TransferHook withdraw with dummy SYSTEM_PROGRAM_ID page slots",
    );
    assert_eq!(token_balance(&svm, &vault_hk), 0);
    assert_eq!(token_balance(&svm, &recip_hk), 38_000_000);
    assert_eq!(
        read_u64(&svm.get_account(&hook_state_pda).unwrap().data, 0),
        4,
        "hook must execute on full-exit withdraw even with dummy SYSTEM_PROGRAM_ID page slots"
    );

    // --- (g2) Aliasing checks: recipient / relayer_fee_recipient aliasing nf0, nf1, vault_ata,
    //          or non-canonical vault_auth-owned token account MUST be rejected with Custom(6002)! ---
    let (path_sol, rk_sol, ri_sol, sr_sol) = reconstruct_witness_with(
        |a| svm.get_account(a).map(|x| x.data),
        &program_id,
        POOL_ID,
        1,
        0,
        alice.full_viewing_key().nk,
    )
    .unwrap();
    let asset_wsol = asset_id_for_mint(None);
    // Compute the exact 2-nullifier PDAs (omit_nf1 = false) so we can alias them cleanly!
    let dummy_in1 = JoinSplitInputWitness {
        spend_sk: alice.spend_sk,
        tweak: Fr::from(0u64),
        asset_id: asset_wsol,
        amount: 0,
        blinding: Fr::from(99u64),
        is_dummy: true,
        merkle_path: MerklePath4Ary::default(),
    };
    let probe_circuit = audren_client::audren_circuits::joinsplit::JoinSplit4AryCircuit::new_with_options(
        sr_sol,
        asset_wsol,
        asset_wsol,
        45_000_000,
        5_000_000,
        Fr::from(0u64),
        false,
        [
            JoinSplitInputWitness {
                spend_sk: alice.spend_sk,
                tweak: tw_sol,
                asset_id: asset_wsol,
                amount: 50_000_000,
                blinding: bl_sol,
                is_dummy: false,
                merkle_path: path_sol.clone(),
            },
            dummy_in1.clone(),
        ],
        [
            JoinSplitOutputWitness::dummy(asset_wsol, Fr::from(1u64)),
            JoinSplitOutputWitness::dummy(asset_wsol, Fr::from(2u64)),
            JoinSplitOutputWitness::dummy(asset_wsol, Fr::from(3u64)),
        ],
    );
    let probe_pub = probe_circuit.public_inputs();
    let nf0_sol_pda = derive_nullifier_pda(&program_id, POOL_ID, &fr_to_be_bytes(&probe_pub.nullifiers[0])).0;
    let nf1_sol_pda = derive_nullifier_pda(&program_id, POOL_ID, &fr_to_be_bytes(&probe_pub.nullifiers[1])).0;

    for (label, rec_addr, fee_addr) in [
        ("unwrap recipient == nf0", nf0_sol_pda, relayer.pubkey()),
        ("unwrap recipient == nf1", nf1_sol_pda, relayer.pubkey()),
        ("unwrap fee_recipient == nf0", recipient_wallet.pubkey(), nf0_sol_pda),
        ("unwrap fee_recipient == nf1", recipient_wallet.pubkey(), nf1_sol_pda),
    ] {
        let ctx_alias = compute_transact_ctx_hash(
            &program_id,
            POOL_ID,
            VK_ID_DEFAULT,
            1,
            0,
            ASSET_MODE_PUBLIC,
            true,
            Some(&rec_addr),
            Some(&fee_addr),
            &fr_to_be_bytes(&asset_wsol),
            45_000_000,
            5_000_000,
            &[],
        );
        let b_alias = prover.build_and_prove(
            sr_sol,
            asset_wsol,
            asset_wsol,
            45_000_000,
            5_000_000,
            ctx_alias,
            false,
            [
                JoinSplitInputWitness {
                    spend_sk: alice.spend_sk,
                    tweak: tw_sol,
                    asset_id: asset_wsol,
                    amount: 50_000_000,
                    blinding: bl_sol,
                    is_dummy: false,
                    merkle_path: path_sol.clone(),
                },
                dummy_in1.clone(),
            ],
            [
                JoinSplitOutputWitness::dummy(asset_wsol, Fr::from(1u64)),
                JoinSplitOutputWitness::dummy(asset_wsol, Fr::from(2u64)),
                JoinSplitOutputWitness::dummy(asset_wsol, Fr::from(3u64)),
            ],
            [0xF8; 32],
        );
        expect_err_code(
            send_v1(
                &mut svm,
                &relayer,
                &[],
                &[to_svm_ix(&build_transact(
                    program_id,
                    relayer.pubkey(),
                    POOL_ID,
                    VK_ID_DEFAULT,
                    rk_sol,
                    ri_sol,
                    1,
                    0,
                    0,
                    0,
                    0,
                    0,
                    ASSET_MODE_PUBLIC,
                    true,
                    Some((wsol_mint_id(), vault_wsol, spl_token_id())),
                    (None, None, None),
                    &b_alias.proof_192,
                    &b_alias.nf0,
                    &b_alias.nf1,
                    &b_alias.cm0,
                    &b_alias.cm1,
                    &b_alias.cm2,
                    45_000_000,
                    5_000_000,
                    rec_addr,
                    fee_addr,
                    &[],
                    &[],
                ))],
                400_000,
            ),
            6002,
            label,
        );
    }

    // SPL !unwrap_wsol aliasing checks: vault_ata & rogue vault_auth-owned token account rejected (6002)
    let (path_u, rk_u, ri_u, sr_u) = reconstruct_witness_with(
        |a| svm.get_account(a).map(|x| x.data),
        &program_id,
        POOL_ID,
        2,
        0,
        alice.full_viewing_key().nk,
    )
    .unwrap();
    let asset_usdc = asset_id_for_mint(Some(&usdc_mint));
    for (label, rec_addr, fee_addr) in [
        ("SPL recipient == vault_ata", vault_usdc, relayer_usdc),
        ("SPL fee_recipient == vault_ata", recip_usdc, vault_usdc),
        ("SPL recipient owned by vault_auth", rogue_vault_usdc, relayer_usdc),
        ("SPL fee_recipient owned by vault_auth", recip_usdc, rogue_vault_usdc),
    ] {
        let ctx_spl = compute_transact_ctx_hash(
            &program_id,
            POOL_ID,
            VK_ID_DEFAULT,
            2,
            0,
            ASSET_MODE_PUBLIC,
            false,
            Some(&rec_addr),
            Some(&fee_addr),
            &fr_to_be_bytes(&asset_usdc),
            45_000_000,
            5_000_000,
            &[],
        );
        let b_spl = prover.build_and_prove(
            sr_u,
            asset_usdc,
            asset_usdc,
            45_000_000,
            5_000_000,
            ctx_spl,
            true,
            [
                JoinSplitInputWitness {
                    spend_sk: alice.spend_sk,
                    tweak: tw_u,
                    asset_id: asset_usdc,
                    amount: 50_000_000,
                    blinding: bl_u,
                    is_dummy: false,
                    merkle_path: path_u.clone(),
                },
                JoinSplitInputWitness {
                    spend_sk: alice.spend_sk,
                    tweak: Fr::from(0u64),
                    asset_id: asset_usdc,
                    amount: 0,
                    blinding: Fr::from(4u64),
                    is_dummy: true,
                    merkle_path: MerklePath4Ary::default(),
                },
            ],
            [
                JoinSplitOutputWitness::dummy(asset_usdc, Fr::from(1u64)),
                JoinSplitOutputWitness::dummy(asset_usdc, Fr::from(2u64)),
                JoinSplitOutputWitness::dummy(asset_usdc, Fr::from(3u64)),
            ],
            [0xF9; 32],
        );
        expect_err_code(
            send_v1(
                &mut svm,
                &relayer,
                &[],
                &[to_svm_ix(&build_transact(
                    program_id,
                    relayer.pubkey(),
                    POOL_ID,
                    VK_ID_DEFAULT,
                    rk_u,
                    ri_u,
                    2,
                    0,
                    0,
                    0,
                    0,
                    0,
                    ASSET_MODE_PUBLIC,
                    false,
                    Some((usdc_mint, vault_usdc, spl_token_id())),
                    (None, None, None),
                    &b_spl.proof_192,
                    &b_spl.nf0,
                    &b_spl.nf1,
                    &b_spl.cm0,
                    &b_spl.cm1,
                    &b_spl.cm2,
                    45_000_000,
                    5_000_000,
                    rec_addr,
                    fee_addr,
                    &[],
                    &[],
                ))],
                400_000,
            ),
            6002,
            label,
        );
    }

    // --- (g3-b) !unwrap_wsol Token-2022 TransferFee + relayer_fee exact vault solvency delta ---
    let (path_t22, rk_t22, ri_t22, sr_t22) = reconstruct_witness_with(
        |a| svm.get_account(a).map(|x| x.data),
        &program_id,
        POOL_ID,
        3,
        0,
        alice.full_viewing_key().nk,
    )
    .unwrap();
    let asset_t22 = asset_id_for_mint(Some(&t22_fee_mint));
    let ctx_t22 = compute_transact_ctx_hash(
        &program_id,
        POOL_ID,
        VK_ID_DEFAULT,
        3,
        0,
        ASSET_MODE_PUBLIC,
        false,
        Some(&recip_t22),
        Some(&relayer_t22),
        &fr_to_be_bytes(&asset_t22),
        35_000_000,
        4_000_000,
        &[],
    );
    let b_t22 = prover.build_and_prove(
        sr_t22,
        asset_t22,
        asset_t22,
        35_000_000,
        4_000_000,
        ctx_t22,
        true,
        [
            JoinSplitInputWitness {
                spend_sk: alice.spend_sk,
                tweak: tw_t22,
                asset_id: asset_t22,
                amount: 39_000_000,
                blinding: bl_t22,
                is_dummy: false,
                merkle_path: path_t22,
            },
            JoinSplitInputWitness {
                spend_sk: alice.spend_sk,
                tweak: Fr::from(0u64),
                asset_id: asset_t22,
                amount: 0,
                blinding: Fr::from(6u64),
                is_dummy: true,
                merkle_path: MerklePath4Ary::default(),
            },
        ],
        [
            JoinSplitOutputWitness::dummy(asset_t22, Fr::from(1u64)),
            JoinSplitOutputWitness::dummy(asset_t22, Fr::from(2u64)),
            JoinSplitOutputWitness::dummy(asset_t22, Fr::from(3u64)),
        ],
        [0xFA; 32],
    );
    let vault_before = token_balance(&svm, &vault_t22);
    expect_ok(
        send_v1(
            &mut svm,
            &relayer,
            &[],
            &[to_svm_ix(&build_transact(
                program_id,
                relayer.pubkey(),
                POOL_ID,
                VK_ID_DEFAULT,
                rk_t22,
                ri_t22,
                3,
                0,
                0,
                0,
                0,
                0,
                ASSET_MODE_PUBLIC,
                false,
                Some((t22_fee_mint, vault_t22, token_2022_id())),
                (None, None, None),
                &b_t22.proof_192,
                &b_t22.nf0,
                &b_t22.nf1,
                &b_t22.cm0,
                &b_t22.cm1,
                &b_t22.cm2,
                35_000_000,
                4_000_000,
                recip_t22,
                relayer_t22,
                &[],
                &[],
            ))],
            400_000,
        ),
        "!unwrap_wsol Token-2022 TransferFee withdraw passes exact vault solvency delta",
    );
    let vault_after = token_balance(&svm, &vault_t22);
    assert_eq!(vault_before - vault_after, 39_000_000);
    // 2.5% Token-2022 TransferFee withheld on each transfer: 35M -> 34,125,000; 4M -> 3,900,000
    assert_eq!(token_balance(&svm, &recip_t22), 34_125_000);
    assert_eq!(token_balance(&svm, &relayer_t22), 3_900_000);
    println!("  [REGRESSION (g) PASSED] Economy TransferHook+SYSTEM_PROGRAM_ID, recipient/fee aliasing, and !unwrap_wsol solvency delta verified");
}

#[test]
fn litesvm_r1_frozen_escrow_ata_and_confidential_transfer_ext_blocked() {
    let program_id = Address::new_from_array(AUDREN_PROGRAM_ID);
    let router_id = Keypair::new().pubkey();
    let mut svm = new_svm(program_id, Some(router_id), None);
    let prover = AudrenProver::from_canonical_pk();

    let payer = Keypair::new();
    let relayer = Keypair::new();
    let attacker = Keypair::new();
    svm.airdrop(&payer.pubkey(), 20_000_000_000).unwrap();
    svm.airdrop(&relayer.pubkey(), 5_000_000_000).unwrap();
    svm.airdrop(&attacker.pubkey(), 1_000_000_000).unwrap();

    svm.warp_to_slot(104); // epoch 13
    let _vault_wsol = bootstrap_pool(&mut svm, program_id, &payer, 4);
    let alice = AudrenKeys::from_seed(&[0x59u8; 32]);
    let (va, _) = derive_vault_auth_pda(&program_id, POOL_ID);
    let (esc0, _) = derive_escrow_pda(&program_id, POOL_ID, 0);
    svm.airdrop(&esc0, 2_000_000).unwrap();

    // Setup honest mock DEX + input/output SPL mints
    let usdc_mint = create_spl_mint(&mut svm, &payer, 6);
    let out_mint = create_spl_mint(&mut svm, &payer, 6);
    let dex_pool = dex_pool_pda(&router_id);
    expect_ok(
        send_v1(
            &mut svm,
            &payer,
            &[],
            &[dex_init_ix(router_id, payer.pubkey(), 10_000, 10_000_000_000)],
            200_000,
        ),
        "init mock router",
    );

    let vault_usdc = create_canonical_ata(&mut svm, &payer, va, usdc_mint, spl_token_id());
    let esc0_usdc = create_canonical_ata(&mut svm, &payer, esc0, usdc_mint, spl_token_id());
    let dex_usdc = create_canonical_ata(&mut svm, &payer, dex_pool, usdc_mint, spl_token_id());
    let payer_usdc = create_canonical_ata(&mut svm, &payer, payer.pubkey(), usdc_mint, spl_token_id());
    mint_to(&mut svm, &payer, spl_token_id(), usdc_mint, payer_usdc, 200_000_000);

    let vault_out = create_canonical_ata(&mut svm, &payer, va, out_mint, spl_token_id());
    let esc0_out = create_canonical_ata(&mut svm, &payer, esc0, out_mint, spl_token_id());
    let dex_out = create_canonical_ata(&mut svm, &payer, dex_pool, out_mint, spl_token_id());
    mint_to(&mut svm, &payer, spl_token_id(), out_mint, dex_out, 200_000_000);

    // Deposit 100M USDC on lane 0 (instantly included in GlobalRootHistory)
    let (tw_u, bl_u, memo_u) =
        encrypt_note_memo(&alice.view_pk, [0x61; 32], 100_000_000, &usdc_mint.to_bytes()).unwrap();
    expect_ok(
        send_v1(
            &mut svm,
            &payer,
            &[],
            &[to_svm_ix(&build_deposit(
                program_id,
                payer.pubkey(),
                POOL_ID,
                usdc_mint,
                payer_usdc,
                vault_usdc,
                spl_token_id(),
                0,
                0,
                0,
                0,
                None,
                None,
                false,
                false,
                100_000_000,
                derive_stealth_owner(alice.spend_pk, tw_u),
                bl_u,
                &memo_u,
                &[],
            ))],
            200_000,
        ),
        "deposit 100M USDC",
    );

    let (path_u, rk_r1, ri_r1, sr) = reconstruct_witness_with(
        |a| svm.get_account(a).map(|x| x.data),
        &program_id,
        POOL_ID,
        0,
        0,
        alice.full_viewing_key().nk,
    )
    .unwrap();
    let asset_usdc = asset_id_for_mint(Some(&usdc_mint));
    let asset_out = asset_id_for_mint(Some(&out_mint));

    // =========================================================================
    // R1-P1: Frozen SPL Token accounts (`data[108] == 2`)
    // =========================================================================
    // Create a Classic SPL mint WITH a freeze_authority so we can genuinely freeze ATAs via SPL Token!
    let freezable_mint_kp = Keypair::new();
    let mint_rent = svm.minimum_balance_for_rent_exemption(Mint::LEN);
    expect_ok(
        send_v1(
            &mut svm,
            &payer,
            &[&freezable_mint_kp],
            &[
                sys_ix::create_account(
                    &payer.pubkey(),
                    &freezable_mint_kp.pubkey(),
                    mint_rent,
                    Mint::LEN as u64,
                    &spl_token_id(),
                ),
                token_ix::initialize_mint(
                    &spl_token_id(),
                    &freezable_mint_kp.pubkey(),
                    &payer.pubkey(),
                    Some(&payer.pubkey()),
                    6,
                )
                .unwrap(),
            ],
            200_000,
        ),
        "create freezable SPL mint",
    );
    let freezable_mint = freezable_mint_kp.pubkey();
    let esc0_frozen = create_canonical_ata(&mut svm, &payer, esc0, freezable_mint, spl_token_id());
    let va_frozen = create_canonical_ata(&mut svm, &payer, va, freezable_mint, spl_token_id());
    expect_ok(
        send_v1(
            &mut svm,
            &payer,
            &[],
            &[
                token_ix::freeze_account(
                    &spl_token_id(),
                    &esc0_frozen,
                    &freezable_mint,
                    &payer.pubkey(),
                    &[],
                )
                .unwrap(),
                token_ix::freeze_account(
                    &spl_token_id(),
                    &va_frozen,
                    &freezable_mint,
                    &payer.pubkey(),
                    &[],
                )
                .unwrap(),
            ],
            200_000,
        ),
        "freeze esc0 and vault_auth ATAs",
    );
    assert_eq!(svm.get_account(&esc0_frozen).unwrap().data[108], 2);
    assert_eq!(svm.get_account(&va_frozen).unwrap().data[108], 2);
    let frozen_rent_before = svm.get_account(&esc0_frozen).unwrap().lamports;

    // R1-P1a: Mode 7 CloseAccount rent theft on frozen unrelated `escrow`-owned ATA -> Custom(6032)!
    let (dtw1, dbl1, dhead1, dmask1) = prepare_dynamic_note_memo(&alice.view_pk, [0x62; 32]).unwrap();
    let ost1 = fr_to_be_bytes(&derive_stealth_owner(alice.spend_pk, dtw1));
    let obl1 = fr_to_be_bytes(&dbl1);
    let close_frozen_data = dex_swap_spl_to_spl_data(7, 50_000_000, 50_000_000, 6, 6);
    let close_frozen_accs = vec![
        AudrenAccountMeta::writable(esc0, false),
        AudrenAccountMeta::writable(esc0_usdc, false),
        AudrenAccountMeta::writable(dex_usdc, false),
        AudrenAccountMeta::writable(dex_pool, false),
        AudrenAccountMeta::writable(dex_out, false),
        AudrenAccountMeta::writable(esc0_out, false),
        AudrenAccountMeta::readonly(usdc_mint, false),
        AudrenAccountMeta::readonly(out_mint, false),
        AudrenAccountMeta::readonly(spl_token_id(), false),
        AudrenAccountMeta::readonly(spl_token_id(), false),
        AudrenAccountMeta::writable(esc0_frozen, false),
        AudrenAccountMeta::readonly(spl_token_id(), false),
        AudrenAccountMeta::writable(attacker.pubkey(), false),
    ];
    let ctx_p1a = compute_exec_ctx_hash(
        &program_id,
        POOL_ID,
        VK_ID_DEFAULT,
        1,
        0,
        0,
        false,
        &fr_to_be_bytes(&asset_usdc),
        50_000_000,
        0,
        None,
        &fr_to_be_bytes(&asset_out),
        1,
        &router_id,
        &close_frozen_accs,
        &[],
        &ost1,
        &obl1,
        &dhead1,
        &dmask1,
        &close_frozen_data,
        &[],
    );
    let b_p1a = prover.build_and_prove(
        sr,
        asset_usdc,
        asset_usdc,
        50_000_000,
        0,
        ctx_p1a,
        true,
        [
            JoinSplitInputWitness {
                spend_sk: alice.spend_sk,
                tweak: tw_u,
                asset_id: asset_usdc,
                amount: 100_000_000,
                blinding: bl_u,
                is_dummy: false,
                merkle_path: path_u.clone(),
            },
            JoinSplitInputWitness {
                spend_sk: alice.spend_sk,
                tweak: Fr::from(0u64),
                asset_id: asset_usdc,
                amount: 0,
                blinding: Fr::from(10u64),
                is_dummy: true,
                merkle_path: MerklePath4Ary::default(),
            },
        ],
        [
            JoinSplitOutputWitness {
                stealth_owner: derive_stealth_owner(alice.spend_pk, Fr::from(11u64)),
                asset_id: asset_usdc,
                amount: 50_000_000,
                blinding: Fr::from(12u64),
            },
            JoinSplitOutputWitness::dummy(asset_usdc, Fr::from(2u64)),
            JoinSplitOutputWitness::dummy(asset_usdc, Fr::from(3u64)),
        ],
        [0x71; 32],
    );
    expect_err_code(
        send_v1(
            &mut svm,
            &relayer,
            &[],
            &[to_svm_ix(&build_exec_via_escrow(
                program_id,
                relayer.pubkey(),
                POOL_ID,
                VK_ID_DEFAULT,
                rk_r1,
                ri_r1,
                1,
                0,
                0,
                0,
                0,
                0,
                0,
                false,
                (usdc_mint, vault_usdc, esc0_usdc, spl_token_id()),
                (out_mint, vault_out, esc0_out, spl_token_id()),
                0,
                None,
                (None, None, None),
                &b_p1a.proof_192,
                &b_p1a.nf0,
                &b_p1a.nf1,
                &b_p1a.cm0,
                &b_p1a.cm1,
                &b_p1a.cm2,
                50_000_000,
                1,
                &ost1,
                &obl1,
                &dhead1,
                &dmask1,
                router_id,
                &close_frozen_data,
                close_frozen_accs,
                &[],
                &[],
            ))],
            400_000,
        ),
        6032,
        "R1-P1a: frozen unrelated escrow ATA passed to ExecViaEscrow CloseAccount must be rejected (6032)",
    );
    assert_eq!(
        svm.get_account(&esc0_frozen).unwrap().lamports,
        frozen_rent_before,
        "R1-P1a: frozen escrow ATA rent must remain intact"
    );

    // R1-P1b: Frozen `vault_auth`-owned ATA passed in `router_accounts` -> Custom(6021)!
    let honest_data = dex_swap_spl_to_spl_data(0, 50_000_000, 50_000_000, 6, 6);
    let frozen_va_accs = vec![
        AudrenAccountMeta::writable(esc0, false),
        AudrenAccountMeta::writable(esc0_usdc, false),
        AudrenAccountMeta::writable(dex_usdc, false),
        AudrenAccountMeta::writable(dex_pool, false),
        AudrenAccountMeta::writable(dex_out, false),
        AudrenAccountMeta::writable(esc0_out, false),
        AudrenAccountMeta::readonly(usdc_mint, false),
        AudrenAccountMeta::readonly(out_mint, false),
        AudrenAccountMeta::readonly(spl_token_id(), false),
        AudrenAccountMeta::readonly(spl_token_id(), false),
        AudrenAccountMeta::readonly(va_frozen, false),
    ];
    let ctx_p1b = compute_exec_ctx_hash(
        &program_id,
        POOL_ID,
        VK_ID_DEFAULT,
        1,
        0,
        0,
        false,
        &fr_to_be_bytes(&asset_usdc),
        50_000_000,
        0,
        None,
        &fr_to_be_bytes(&asset_out),
        1,
        &router_id,
        &frozen_va_accs,
        &[],
        &ost1,
        &obl1,
        &dhead1,
        &dmask1,
        &honest_data,
        &[],
    );
    let b_p1b = prover.build_and_prove(
        sr,
        asset_usdc,
        asset_usdc,
        50_000_000,
        0,
        ctx_p1b,
        true,
        [
            JoinSplitInputWitness {
                spend_sk: alice.spend_sk,
                tweak: tw_u,
                asset_id: asset_usdc,
                amount: 100_000_000,
                blinding: bl_u,
                is_dummy: false,
                merkle_path: path_u.clone(),
            },
            JoinSplitInputWitness {
                spend_sk: alice.spend_sk,
                tweak: Fr::from(0u64),
                asset_id: asset_usdc,
                amount: 0,
                blinding: Fr::from(10u64),
                is_dummy: true,
                merkle_path: MerklePath4Ary::default(),
            },
        ],
        [
            JoinSplitOutputWitness {
                stealth_owner: derive_stealth_owner(alice.spend_pk, Fr::from(11u64)),
                asset_id: asset_usdc,
                amount: 50_000_000,
                blinding: Fr::from(12u64),
            },
            JoinSplitOutputWitness::dummy(asset_usdc, Fr::from(2u64)),
            JoinSplitOutputWitness::dummy(asset_usdc, Fr::from(3u64)),
        ],
        [0x72; 32],
    );
    expect_err_code(
        send_v1(
            &mut svm,
            &relayer,
            &[],
            &[to_svm_ix(&build_exec_via_escrow(
                program_id,
                relayer.pubkey(),
                POOL_ID,
                VK_ID_DEFAULT,
                rk_r1,
                ri_r1,
                1,
                0,
                0,
                0,
                0,
                0,
                0,
                false,
                (usdc_mint, vault_usdc, esc0_usdc, spl_token_id()),
                (out_mint, vault_out, esc0_out, spl_token_id()),
                0,
                None,
                (None, None, None),
                &b_p1b.proof_192,
                &b_p1b.nf0,
                &b_p1b.nf1,
                &b_p1b.cm0,
                &b_p1b.cm1,
                &b_p1b.cm2,
                50_000_000,
                1,
                &ost1,
                &obl1,
                &dhead1,
                &dmask1,
                router_id,
                &honest_data,
                frozen_va_accs,
                &[],
                &[],
            ))],
            400_000,
        ),
        6021,
        "R1-P1b: frozen vault_auth-owned ATA in router_accounts must be rejected (6021)",
    );

    // =========================================================================
    // Audit Hardening: Non-in/out watched escrow ATA balance & lamport guards
    // =========================================================================
    // Mode 13: Router tries to sweep unsolicited tokens from an unrelated third-party escrow ATA -> Custom(6032)!
    let other_mint = create_spl_mint(&mut svm, &payer, 6);
    let esc0_other = create_canonical_ata(&mut svm, &payer, esc0, other_mint, spl_token_id());
    let attacker_other =
        create_canonical_ata(&mut svm, &payer, attacker.pubkey(), other_mint, spl_token_id());
    mint_to(&mut svm, &payer, spl_token_id(), other_mint, esc0_other, 50_000);
    let sweep_other_data = dex_swap_spl_to_spl_data(13, 50_000_000, 50_000_000, 6, 6);
    let sweep_other_accs = vec![
        AudrenAccountMeta::writable(esc0, false),
        AudrenAccountMeta::writable(esc0_usdc, false),
        AudrenAccountMeta::writable(dex_usdc, false),
        AudrenAccountMeta::writable(dex_pool, false),
        AudrenAccountMeta::writable(dex_out, false),
        AudrenAccountMeta::writable(esc0_out, false),
        AudrenAccountMeta::readonly(usdc_mint, false),
        AudrenAccountMeta::readonly(out_mint, false),
        AudrenAccountMeta::readonly(spl_token_id(), false),
        AudrenAccountMeta::readonly(spl_token_id(), false),
        AudrenAccountMeta::writable(esc0_other, false),
        AudrenAccountMeta::readonly(other_mint, false),
        AudrenAccountMeta::readonly(spl_token_id(), false),
        AudrenAccountMeta::writable(attacker_other, false),
    ];
    let ctx_m13 = compute_exec_ctx_hash(
        &program_id,
        POOL_ID,
        VK_ID_DEFAULT,
        1,
        0,
        0,
        false,
        &fr_to_be_bytes(&asset_usdc),
        50_000_000,
        0,
        None,
        &fr_to_be_bytes(&asset_out),
        1,
        &router_id,
        &sweep_other_accs,
        &[],
        &ost1,
        &obl1,
        &dhead1,
        &dmask1,
        &sweep_other_data,
        &[],
    );
    let b_m13 = prover.build_and_prove(
        sr,
        asset_usdc,
        asset_usdc,
        50_000_000,
        0,
        ctx_m13,
        true,
        [
            JoinSplitInputWitness {
                spend_sk: alice.spend_sk,
                tweak: tw_u,
                asset_id: asset_usdc,
                amount: 100_000_000,
                blinding: bl_u,
                is_dummy: false,
                merkle_path: path_u.clone(),
            },
            JoinSplitInputWitness {
                spend_sk: alice.spend_sk,
                tweak: Fr::from(0u64),
                asset_id: asset_usdc,
                amount: 0,
                blinding: Fr::from(10u64),
                is_dummy: true,
                merkle_path: MerklePath4Ary::default(),
            },
        ],
        [
            JoinSplitOutputWitness {
                stealth_owner: derive_stealth_owner(alice.spend_pk, Fr::from(11u64)),
                asset_id: asset_usdc,
                amount: 50_000_000,
                blinding: Fr::from(12u64),
            },
            JoinSplitOutputWitness::dummy(asset_usdc, Fr::from(2u64)),
            JoinSplitOutputWitness::dummy(asset_usdc, Fr::from(3u64)),
        ],
        [0x73; 32],
    );
    expect_err_code(
        send_v1(
            &mut svm,
            &relayer,
            &[],
            &[to_svm_ix(&build_exec_via_escrow(
                program_id,
                relayer.pubkey(),
                POOL_ID,
                VK_ID_DEFAULT,
                rk_r1,
                ri_r1,
                1,
                0,
                0,
                0,
                0,
                0,
                0,
                false,
                (usdc_mint, vault_usdc, esc0_usdc, spl_token_id()),
                (out_mint, vault_out, esc0_out, spl_token_id()),
                0,
                None,
                (None, None, None),
                &b_m13.proof_192,
                &b_m13.nf0,
                &b_m13.nf1,
                &b_m13.cm0,
                &b_m13.cm1,
                &b_m13.cm2,
                50_000_000,
                1,
                &ost1,
                &obl1,
                &dhead1,
                &dmask1,
                router_id,
                &sweep_other_data,
                sweep_other_accs,
                &[],
                &[],
            ))],
            400_000,
        ),
        6032,
        "Mode 13: router sweep of unrelated third-party escrow ATA balance MUST be rejected (6032)",
    );
    assert_eq!(token_balance(&svm, &esc0_other), 50_000);

    // Mode 14: Router closes + cleanly recreates an empty unrelated escrow ATA to skim excess
    //          lamports (owner/mint/amount/len stay identical -> caught ONLY by lamport guard!)
    let skim_mint = create_spl_mint(&mut svm, &payer, 6);
    let esc0_skim = create_canonical_ata(&mut svm, &payer, esc0, skim_mint, spl_token_id());
    expect_ok(
        send_v1(
            &mut svm,
            &payer,
            &[],
            &[
                sys_ix::transfer(&payer.pubkey(), &esc0_skim, 100_000),
                sys_ix::transfer(&payer.pubkey(), &esc0, 3_000_000),
            ],
            100_000,
        ),
        "fund excess lamports on esc0_skim and rent float on esc0",
    );
    let skim_lamports_before = svm.get_account(&esc0_skim).unwrap().lamports;
    let skim_data = dex_swap_spl_to_spl_data(14, 50_000_000, 50_000_000, 6, 6);
    let skim_accs = vec![
        AudrenAccountMeta::writable(esc0, false),
        AudrenAccountMeta::writable(esc0_usdc, false),
        AudrenAccountMeta::writable(dex_usdc, false),
        AudrenAccountMeta::writable(dex_pool, false),
        AudrenAccountMeta::writable(dex_out, false),
        AudrenAccountMeta::writable(esc0_out, false),
        AudrenAccountMeta::readonly(usdc_mint, false),
        AudrenAccountMeta::readonly(out_mint, false),
        AudrenAccountMeta::readonly(spl_token_id(), false),
        AudrenAccountMeta::readonly(spl_token_id(), false),
        AudrenAccountMeta::writable(esc0_skim, false),
        AudrenAccountMeta::readonly(skim_mint, false),
        AudrenAccountMeta::readonly(spl_token_id(), false),
        AudrenAccountMeta::writable(attacker.pubkey(), false),
        AudrenAccountMeta::readonly(sys_program_id(), false),
        AudrenAccountMeta::readonly(ata_program_id(), false),
    ];
    let ctx_m14 = compute_exec_ctx_hash(
        &program_id,
        POOL_ID,
        VK_ID_DEFAULT,
        1,
        0,
        0,
        false,
        &fr_to_be_bytes(&asset_usdc),
        50_000_000,
        0,
        None,
        &fr_to_be_bytes(&asset_out),
        1,
        &router_id,
        &skim_accs,
        &[],
        &ost1,
        &obl1,
        &dhead1,
        &dmask1,
        &skim_data,
        &[],
    );
    let b_m14 = prover.build_and_prove(
        sr,
        asset_usdc,
        asset_usdc,
        50_000_000,
        0,
        ctx_m14,
        true,
        [
            JoinSplitInputWitness {
                spend_sk: alice.spend_sk,
                tweak: tw_u,
                asset_id: asset_usdc,
                amount: 100_000_000,
                blinding: bl_u,
                is_dummy: false,
                merkle_path: path_u.clone(),
            },
            JoinSplitInputWitness {
                spend_sk: alice.spend_sk,
                tweak: Fr::from(0u64),
                asset_id: asset_usdc,
                amount: 0,
                blinding: Fr::from(10u64),
                is_dummy: true,
                merkle_path: MerklePath4Ary::default(),
            },
        ],
        [
            JoinSplitOutputWitness {
                stealth_owner: derive_stealth_owner(alice.spend_pk, Fr::from(11u64)),
                asset_id: asset_usdc,
                amount: 50_000_000,
                blinding: Fr::from(12u64),
            },
            JoinSplitOutputWitness::dummy(asset_usdc, Fr::from(2u64)),
            JoinSplitOutputWitness::dummy(asset_usdc, Fr::from(3u64)),
        ],
        [0x74; 32],
    );
    expect_err_code(
        send_v1(
            &mut svm,
            &relayer,
            &[],
            &[to_svm_ix(&build_exec_via_escrow(
                program_id,
                relayer.pubkey(),
                POOL_ID,
                VK_ID_DEFAULT,
                rk_r1,
                ri_r1,
                1,
                0,
                0,
                0,
                0,
                0,
                0,
                false,
                (usdc_mint, vault_usdc, esc0_usdc, spl_token_id()),
                (out_mint, vault_out, esc0_out, spl_token_id()),
                0,
                None,
                (None, None, None),
                &b_m14.proof_192,
                &b_m14.nf0,
                &b_m14.nf1,
                &b_m14.cm0,
                &b_m14.cm1,
                &b_m14.cm2,
                50_000_000,
                1,
                &ost1,
                &obl1,
                &dhead1,
                &dmask1,
                router_id,
                &skim_data,
                skim_accs,
                &[],
                &[],
            ))],
            400_000,
        ),
        6032,
        "Mode 14: close+recreate excess-lamport skim on watched escrow ATA MUST be rejected (6032)",
    );
    assert_eq!(svm.get_account(&esc0_skim).unwrap().lamports, skim_lamports_before);

    // =========================================================================
    // R1-P2: Token-2022 `ConfidentialTransferAccount` (`TLV 5`) on escrow & vault ATAs
    // =========================================================================
    let ct_mint_kp = Keypair::new();
    let ct_mint_rent = svm.minimum_balance_for_rent_exemption(Mint::LEN);
    expect_ok(
        send_v1(
            &mut svm,
            &payer,
            &[&ct_mint_kp],
            &[
                sys_ix::create_account(
                    &payer.pubkey(),
                    &ct_mint_kp.pubkey(),
                    ct_mint_rent,
                    Mint::LEN as u64,
                    &token_2022_id(),
                ),
                token_ix::initialize_mint(
                    &token_2022_id(),
                    &ct_mint_kp.pubkey(),
                    &payer.pubkey(),
                    None,
                    6,
                )
                .unwrap(),
            ],
            200_000,
        ),
        "create Token-2022 mint for ConfidentialTransferAccount test",
    );
    let ct_mint = ct_mint_kp.pubkey();
    let payer_ct = create_canonical_ata(&mut svm, &payer, payer.pubkey(), ct_mint, token_2022_id());
    let vault_ct = create_canonical_ata(&mut svm, &payer, va, ct_mint, token_2022_id());
    let esc0_ct = create_canonical_ata(&mut svm, &payer, esc0, ct_mint, token_2022_id());
    mint_to(&mut svm, &payer, token_2022_id(), ct_mint, payer_ct, 100_000_000);

    let attach_ct_ext = |svm: &mut LiteSVM, addr: Address| {
        let mut acc = svm.get_account(&addr).unwrap();
        // Token-2022 Account base (165 B) + AccountType::Account (1 B = 2) + TLV(type=5, len=295)
        let mut ext_data = Vec::with_capacity(166 + 4 + 295);
        ext_data.extend_from_slice(&acc.data[..165]);
        ext_data.push(2u8); // AccountType::Account
        ext_data.extend_from_slice(&5u16.to_le_bytes()); // ConfidentialTransferAccount
        ext_data.extend_from_slice(&295u16.to_le_bytes());
        ext_data.extend_from_slice(&[0u8; 295]); // allow_non_confidential_credits = 0 at offset 262
        acc.lamports = svm.minimum_balance_for_rent_exemption(ext_data.len());
        acc.data = ext_data;
        svm.set_account(addr, acc).unwrap();
    };
    attach_ct_ext(&mut svm, esc0_ct);

    // R1-P2a: Canonical `escrow_out_ata` carrying TLV 5 (`ConfidentialTransferAccount`) -> Custom(6020)!
    let asset_ct = asset_id_for_mint(Some(&ct_mint));
    let ct_out_accs = vec![
        AudrenAccountMeta::writable(esc0, false),
        AudrenAccountMeta::writable(esc0_usdc, false),
        AudrenAccountMeta::writable(dex_usdc, false),
        AudrenAccountMeta::writable(dex_pool, false),
        AudrenAccountMeta::writable(dex_out, false),
        AudrenAccountMeta::writable(esc0_ct, false),
        AudrenAccountMeta::readonly(usdc_mint, false),
        AudrenAccountMeta::readonly(ct_mint, false),
        AudrenAccountMeta::readonly(spl_token_id(), false),
        AudrenAccountMeta::readonly(token_2022_id(), false),
    ];
    let ctx_p2a = compute_exec_ctx_hash(
        &program_id,
        POOL_ID,
        VK_ID_DEFAULT,
        1,
        0,
        0,
        false,
        &fr_to_be_bytes(&asset_usdc),
        50_000_000,
        0,
        None,
        &fr_to_be_bytes(&asset_ct),
        1,
        &router_id,
        &ct_out_accs,
        &[],
        &ost1,
        &obl1,
        &dhead1,
        &dmask1,
        &honest_data,
        &[],
    );
    let b_p2a = prover.build_and_prove(
        sr,
        asset_usdc,
        asset_usdc,
        50_000_000,
        0,
        ctx_p2a,
        true,
        [
            JoinSplitInputWitness {
                spend_sk: alice.spend_sk,
                tweak: tw_u,
                asset_id: asset_usdc,
                amount: 100_000_000,
                blinding: bl_u,
                is_dummy: false,
                merkle_path: path_u.clone(),
            },
            JoinSplitInputWitness {
                spend_sk: alice.spend_sk,
                tweak: Fr::from(0u64),
                asset_id: asset_usdc,
                amount: 0,
                blinding: Fr::from(10u64),
                is_dummy: true,
                merkle_path: MerklePath4Ary::default(),
            },
        ],
        [
            JoinSplitOutputWitness {
                stealth_owner: derive_stealth_owner(alice.spend_pk, Fr::from(11u64)),
                asset_id: asset_usdc,
                amount: 50_000_000,
                blinding: Fr::from(12u64),
            },
            JoinSplitOutputWitness::dummy(asset_usdc, Fr::from(2u64)),
            JoinSplitOutputWitness::dummy(asset_usdc, Fr::from(3u64)),
        ],
        [0x73; 32],
    );
    expect_err_code(
        send_v1(
            &mut svm,
            &relayer,
            &[],
            &[to_svm_ix(&build_exec_via_escrow(
                program_id,
                relayer.pubkey(),
                POOL_ID,
                VK_ID_DEFAULT,
                rk_r1,
                ri_r1,
                1,
                0,
                0,
                0,
                0,
                0,
                0,
                false,
                (usdc_mint, vault_usdc, esc0_usdc, spl_token_id()),
                (ct_mint, vault_ct, esc0_ct, token_2022_id()),
                0,
                None,
                (None, None, None),
                &b_p2a.proof_192,
                &b_p2a.nf0,
                &b_p2a.nf1,
                &b_p2a.cm0,
                &b_p2a.cm1,
                &b_p2a.cm2,
                50_000_000,
                1,
                &ost1,
                &obl1,
                &dhead1,
                &dmask1,
                router_id,
                &honest_data,
                ct_out_accs,
                &[],
                &[],
            ))],
            400_000,
        ),
        6020,
        "R1-P2a: canonical escrow_out_ata with ConfidentialTransferAccount (TLV 5) must be rejected (6020)",
    );

    // R1-P2b: Unrelated writable `escrow`-owned ATA carrying TLV 5 in `router_accounts` -> Custom(6032)!
    let ct_router_accs = vec![
        AudrenAccountMeta::writable(esc0, false),
        AudrenAccountMeta::writable(esc0_usdc, false),
        AudrenAccountMeta::writable(dex_usdc, false),
        AudrenAccountMeta::writable(dex_pool, false),
        AudrenAccountMeta::writable(dex_out, false),
        AudrenAccountMeta::writable(esc0_out, false),
        AudrenAccountMeta::readonly(usdc_mint, false),
        AudrenAccountMeta::readonly(out_mint, false),
        AudrenAccountMeta::readonly(spl_token_id(), false),
        AudrenAccountMeta::readonly(spl_token_id(), false),
        AudrenAccountMeta::writable(esc0_ct, false),
    ];
    let ctx_p2b = compute_exec_ctx_hash(
        &program_id,
        POOL_ID,
        VK_ID_DEFAULT,
        1,
        0,
        0,
        false,
        &fr_to_be_bytes(&asset_usdc),
        50_000_000,
        0,
        None,
        &fr_to_be_bytes(&asset_out),
        1,
        &router_id,
        &ct_router_accs,
        &[],
        &ost1,
        &obl1,
        &dhead1,
        &dmask1,
        &honest_data,
        &[],
    );
    let b_p2b = prover.build_and_prove(
        sr,
        asset_usdc,
        asset_usdc,
        50_000_000,
        0,
        ctx_p2b,
        true,
        [
            JoinSplitInputWitness {
                spend_sk: alice.spend_sk,
                tweak: tw_u,
                asset_id: asset_usdc,
                amount: 100_000_000,
                blinding: bl_u,
                is_dummy: false,
                merkle_path: path_u.clone(),
            },
            JoinSplitInputWitness {
                spend_sk: alice.spend_sk,
                tweak: Fr::from(0u64),
                asset_id: asset_usdc,
                amount: 0,
                blinding: Fr::from(10u64),
                is_dummy: true,
                merkle_path: MerklePath4Ary::default(),
            },
        ],
        [
            JoinSplitOutputWitness {
                stealth_owner: derive_stealth_owner(alice.spend_pk, Fr::from(11u64)),
                asset_id: asset_usdc,
                amount: 50_000_000,
                blinding: Fr::from(12u64),
            },
            JoinSplitOutputWitness::dummy(asset_usdc, Fr::from(2u64)),
            JoinSplitOutputWitness::dummy(asset_usdc, Fr::from(3u64)),
        ],
        [0x74; 32],
    );
    expect_err_code(
        send_v1(
            &mut svm,
            &relayer,
            &[],
            &[to_svm_ix(&build_exec_via_escrow(
                program_id,
                relayer.pubkey(),
                POOL_ID,
                VK_ID_DEFAULT,
                rk_r1,
                ri_r1,
                1,
                0,
                0,
                0,
                0,
                0,
                0,
                false,
                (usdc_mint, vault_usdc, esc0_usdc, spl_token_id()),
                (out_mint, vault_out, esc0_out, spl_token_id()),
                0,
                None,
                (None, None, None),
                &b_p2b.proof_192,
                &b_p2b.nf0,
                &b_p2b.nf1,
                &b_p2b.cm0,
                &b_p2b.cm1,
                &b_p2b.cm2,
                50_000_000,
                1,
                &ost1,
                &obl1,
                &dhead1,
                &dmask1,
                router_id,
                &honest_data,
                ct_router_accs,
                &[],
                &[],
            ))],
            400_000,
        ),
        6032,
        "R1-P2b: writable escrow ATA with ConfidentialTransferAccount (TLV 5) in router_accounts must be rejected (6032)",
    );

    // R1-P2c: Canonical `vault_ata` carrying TLV 5 (`ConfidentialTransferAccount`) on Deposit -> Custom(6020)!
    attach_ct_ext(&mut svm, vault_ct);
    let (tw_ct, bl_ct, memo_ct) =
        encrypt_note_memo(&alice.view_pk, [0x63; 32], 10_000_000, &ct_mint.to_bytes()).unwrap();
    expect_err_code(
        send_v1(
            &mut svm,
            &payer,
            &[],
            &[to_svm_ix(&build_deposit(
                program_id,
                payer.pubkey(),
                POOL_ID,
                ct_mint,
                payer_ct,
                vault_ct,
                token_2022_id(),
                1,
                0,
                0,
                0,
                None,
                None,
                false,
                false,
                10_000_000,
                derive_stealth_owner(alice.spend_pk, tw_ct),
                bl_ct,
                &memo_ct,
                &[],
            ))],
            200_000,
        ),
        6020,
        "R1-P2c: Deposit into vault_ata carrying ConfidentialTransferAccount (TLV 5) must be rejected (6020)",
    );

    println!("  [REGRESSION R1-P1 & R1-P2 PASSED] Frozen escrow/vault ATAs & Token-2022 ConfidentialTransferAccount (TLV 5) blocked on-chain");

    // =========================================================================
    // R2-P1: ElGamal Registry program (`ELGAMAL_REGISTRY_PROGRAM_ID`) blocked
    //        as `router_prog` (6030), inside `router_accounts` (6021), and as
    //        owner of any account in `router_accounts` (6021).
    // =========================================================================
    let elgamal_reg_id = Address::new_from_array(audren_core::ELGAMAL_REGISTRY_PROGRAM_ID);
    // Register an executable program account at `elgamal_reg_id` so the explicit
    // denylist (not merely `!router_prog.executable()`) is exercised.
    let reg_prog_acc = svm.get_account(&router_id).unwrap();
    svm.set_account(elgamal_reg_id, reg_prog_acc).unwrap();

    let elgamal_reg_pda = Keypair::new().pubkey();
    let mut reg_pda_acc = svm.get_account(&esc0_usdc).unwrap();
    reg_pda_acc.owner = elgamal_reg_id;
    reg_pda_acc.data = vec![0u8; 64];
    reg_pda_acc.executable = false;
    svm.set_account(elgamal_reg_pda, reg_pda_acc).unwrap();

    let base_honest_accs = vec![
        AudrenAccountMeta::writable(esc0, false),
        AudrenAccountMeta::writable(esc0_usdc, false),
        AudrenAccountMeta::writable(dex_usdc, false),
        AudrenAccountMeta::writable(dex_pool, false),
        AudrenAccountMeta::writable(dex_out, false),
        AudrenAccountMeta::writable(esc0_out, false),
        AudrenAccountMeta::readonly(usdc_mint, false),
        AudrenAccountMeta::readonly(out_mint, false),
        AudrenAccountMeta::readonly(spl_token_id(), false),
        AudrenAccountMeta::readonly(spl_token_id(), false),
    ];

    // R2-P1a: `router_prog == ELGAMAL_REGISTRY_PROGRAM_ID` -> Custom(6030) (`InvalidTargetProgram`)
    let ctx_r2_p1a = compute_exec_ctx_hash(
        &program_id,
        POOL_ID,
        VK_ID_DEFAULT,
        1,
        0,
        0,
        false,
        &fr_to_be_bytes(&asset_usdc),
        50_000_000,
        0,
        None,
        &fr_to_be_bytes(&asset_out),
        1,
        &elgamal_reg_id,
        &base_honest_accs,
        &[],
        &ost1,
        &obl1,
        &dhead1,
        &dmask1,
        &honest_data,
        &[],
    );
    let b_r2_p1a = prover.build_and_prove(
        sr,
        asset_usdc,
        asset_usdc,
        50_000_000,
        0,
        ctx_r2_p1a,
        true,
        [
            JoinSplitInputWitness {
                spend_sk: alice.spend_sk,
                tweak: tw_u,
                asset_id: asset_usdc,
                amount: 100_000_000,
                blinding: bl_u,
                is_dummy: false,
                merkle_path: path_u.clone(),
            },
            JoinSplitInputWitness {
                spend_sk: alice.spend_sk,
                tweak: Fr::from(0u64),
                asset_id: asset_usdc,
                amount: 0,
                blinding: Fr::from(10u64),
                is_dummy: true,
                merkle_path: MerklePath4Ary::default(),
            },
        ],
        [
            JoinSplitOutputWitness {
                stealth_owner: derive_stealth_owner(alice.spend_pk, Fr::from(11u64)),
                asset_id: asset_usdc,
                amount: 50_000_000,
                blinding: Fr::from(12u64),
            },
            JoinSplitOutputWitness::dummy(asset_usdc, Fr::from(2u64)),
            JoinSplitOutputWitness::dummy(asset_usdc, Fr::from(3u64)),
        ],
        [0x75; 32],
    );
    expect_err_code(
        send_v1(
            &mut svm,
            &relayer,
            &[],
            &[to_svm_ix(&build_exec_via_escrow(
                program_id,
                relayer.pubkey(),
                POOL_ID,
                VK_ID_DEFAULT,
                rk_r1,
                ri_r1,
                1,
                0,
                0,
                0,
                0,
                0,
                0,
                false,
                (usdc_mint, vault_usdc, esc0_usdc, spl_token_id()),
                (out_mint, vault_out, esc0_out, spl_token_id()),
                0,
                None,
                (None, None, None),
                &b_r2_p1a.proof_192,
                &b_r2_p1a.nf0,
                &b_r2_p1a.nf1,
                &b_r2_p1a.cm0,
                &b_r2_p1a.cm1,
                &b_r2_p1a.cm2,
                50_000_000,
                1,
                &ost1,
                &obl1,
                &dhead1,
                &dmask1,
                elgamal_reg_id,
                &honest_data,
                base_honest_accs.clone(),
                &[],
                &[],
            ))],
            400_000,
        ),
        6030,
        "R2-P1a: ExecViaEscrow with ELGAMAL_REGISTRY_PROGRAM_ID as router_prog must be rejected (6030)",
    );

    // R2-P1b: `ELGAMAL_REGISTRY_PROGRAM_ID` inside `router_accounts` -> Custom(6021) (`ForbiddenRouterAccount`)
    let mut reg_in_accs = base_honest_accs.clone();
    reg_in_accs.push(AudrenAccountMeta::readonly(elgamal_reg_id, false));
    let ctx_r2_p1b = compute_exec_ctx_hash(
        &program_id,
        POOL_ID,
        VK_ID_DEFAULT,
        1,
        0,
        0,
        false,
        &fr_to_be_bytes(&asset_usdc),
        50_000_000,
        0,
        None,
        &fr_to_be_bytes(&asset_out),
        1,
        &router_id,
        &reg_in_accs,
        &[],
        &ost1,
        &obl1,
        &dhead1,
        &dmask1,
        &honest_data,
        &[],
    );
    let b_r2_p1b = prover.build_and_prove(
        sr,
        asset_usdc,
        asset_usdc,
        50_000_000,
        0,
        ctx_r2_p1b,
        true,
        [
            JoinSplitInputWitness {
                spend_sk: alice.spend_sk,
                tweak: tw_u,
                asset_id: asset_usdc,
                amount: 100_000_000,
                blinding: bl_u,
                is_dummy: false,
                merkle_path: path_u.clone(),
            },
            JoinSplitInputWitness {
                spend_sk: alice.spend_sk,
                tweak: Fr::from(0u64),
                asset_id: asset_usdc,
                amount: 0,
                blinding: Fr::from(10u64),
                is_dummy: true,
                merkle_path: MerklePath4Ary::default(),
            },
        ],
        [
            JoinSplitOutputWitness {
                stealth_owner: derive_stealth_owner(alice.spend_pk, Fr::from(11u64)),
                asset_id: asset_usdc,
                amount: 50_000_000,
                blinding: Fr::from(12u64),
            },
            JoinSplitOutputWitness::dummy(asset_usdc, Fr::from(2u64)),
            JoinSplitOutputWitness::dummy(asset_usdc, Fr::from(3u64)),
        ],
        [0x76; 32],
    );
    expect_err_code(
        send_v1(
            &mut svm,
            &relayer,
            &[],
            &[to_svm_ix(&build_exec_via_escrow(
                program_id,
                relayer.pubkey(),
                POOL_ID,
                VK_ID_DEFAULT,
                rk_r1,
                ri_r1,
                1,
                0,
                0,
                0,
                0,
                0,
                0,
                false,
                (usdc_mint, vault_usdc, esc0_usdc, spl_token_id()),
                (out_mint, vault_out, esc0_out, spl_token_id()),
                0,
                None,
                (None, None, None),
                &b_r2_p1b.proof_192,
                &b_r2_p1b.nf0,
                &b_r2_p1b.nf1,
                &b_r2_p1b.cm0,
                &b_r2_p1b.cm1,
                &b_r2_p1b.cm2,
                50_000_000,
                1,
                &ost1,
                &obl1,
                &dhead1,
                &dmask1,
                router_id,
                &honest_data,
                reg_in_accs,
                &[],
                &[],
            ))],
            400_000,
        ),
        6021,
        "R2-P1b: ELGAMAL_REGISTRY_PROGRAM_ID inside router_accounts must be rejected (6021)",
    );

    // R2-P1c: Account owned by `ELGAMAL_REGISTRY_PROGRAM_ID` inside `router_accounts` -> Custom(6021)
    let mut reg_pda_accs = base_honest_accs;
    reg_pda_accs.push(AudrenAccountMeta::writable(elgamal_reg_pda, false));
    let ctx_r2_p1c = compute_exec_ctx_hash(
        &program_id,
        POOL_ID,
        VK_ID_DEFAULT,
        1,
        0,
        0,
        false,
        &fr_to_be_bytes(&asset_usdc),
        50_000_000,
        0,
        None,
        &fr_to_be_bytes(&asset_out),
        1,
        &router_id,
        &reg_pda_accs,
        &[],
        &ost1,
        &obl1,
        &dhead1,
        &dmask1,
        &honest_data,
        &[],
    );
    let b_r2_p1c = prover.build_and_prove(
        sr,
        asset_usdc,
        asset_usdc,
        50_000_000,
        0,
        ctx_r2_p1c,
        true,
        [
            JoinSplitInputWitness {
                spend_sk: alice.spend_sk,
                tweak: tw_u,
                asset_id: asset_usdc,
                amount: 100_000_000,
                blinding: bl_u,
                is_dummy: false,
                merkle_path: path_u,
            },
            JoinSplitInputWitness {
                spend_sk: alice.spend_sk,
                tweak: Fr::from(0u64),
                asset_id: asset_usdc,
                amount: 0,
                blinding: Fr::from(10u64),
                is_dummy: true,
                merkle_path: MerklePath4Ary::default(),
            },
        ],
        [
            JoinSplitOutputWitness {
                stealth_owner: derive_stealth_owner(alice.spend_pk, Fr::from(11u64)),
                asset_id: asset_usdc,
                amount: 50_000_000,
                blinding: Fr::from(12u64),
            },
            JoinSplitOutputWitness::dummy(asset_usdc, Fr::from(2u64)),
            JoinSplitOutputWitness::dummy(asset_usdc, Fr::from(3u64)),
        ],
        [0x77; 32],
    );
    expect_err_code(
        send_v1(
            &mut svm,
            &relayer,
            &[],
            &[to_svm_ix(&build_exec_via_escrow(
                program_id,
                relayer.pubkey(),
                POOL_ID,
                VK_ID_DEFAULT,
                rk_r1,
                ri_r1,
                1,
                0,
                0,
                0,
                0,
                0,
                0,
                false,
                (usdc_mint, vault_usdc, esc0_usdc, spl_token_id()),
                (out_mint, vault_out, esc0_out, spl_token_id()),
                0,
                None,
                (None, None, None),
                &b_r2_p1c.proof_192,
                &b_r2_p1c.nf0,
                &b_r2_p1c.nf1,
                &b_r2_p1c.cm0,
                &b_r2_p1c.cm1,
                &b_r2_p1c.cm2,
                50_000_000,
                1,
                &ost1,
                &obl1,
                &dhead1,
                &dmask1,
                router_id,
                &honest_data,
                reg_pda_accs,
                &[],
                &[],
            ))],
            400_000,
        ),
        6021,
        "R2-P1c: account owned by ELGAMAL_REGISTRY_PROGRAM_ID inside router_accounts must be rejected (6021)",
    );

    println!("  [REGRESSION R2-P1 PASSED] ElGamal Registry program & owned PDAs blocked in ExecViaEscrow (6030 / 6021)");
}

// ----------------------------------------------------------------------------
// V1.3.0 TEST A: Instant spendability, slot_ring 128-entry wrap under >130-slot
//                deposit spam, epoch_ring survival, error codes 6007/6008, and
//                zero wall-clock idle expiry (+500_000 idle slots)
// ----------------------------------------------------------------------------
#[test]
fn test_v130_slot_ring_wrap_epoch_ring_survival_and_zero_idle_expiry() {
    let program_id = Address::new_from_array(AUDREN_PROGRAM_ID);
    let mut svm = new_svm(program_id, None, None);
    let prover = AudrenProver::from_canonical_pk();
    let payer = Keypair::new();
    svm.airdrop(&payer.pubkey(), 200_000_000_000).unwrap();
    svm.warp_to_slot(100);
    let vault_wsol = bootstrap_pool(&mut svm, program_id, &payer, 4);
    let (roots_pda, _) = derive_roots_pda(&program_id, POOL_ID);
    let alice = AudrenKeys::from_seed(&[0x31u8; 32]);
    let asset_wsol = asset_id_for_mint(None);

    // 1. Instant spendability after Deposit AND after Transact change in the VERY SAME slot (100)!
    let (tw0, bl0, memo0) =
        encrypt_note_memo(&alice.view_pk, [0x32; 32], 10_000_000, &WSOL_MINT).unwrap();
    expect_ok(
        send_v1(
            &mut svm,
            &payer,
            &[],
            &[to_svm_ix(&build_deposit(
                program_id,
                payer.pubkey(),
                POOL_ID,
                wsol_mint_id(),
                payer.pubkey(),
                vault_wsol,
                spl_token_id(),
                0,
                0,
                0,
                0,
                None,
                None,
                true,
                false,
                10_000_000,
                derive_stealth_owner(alice.spend_pk, tw0),
                bl0,
                &memo0,
                &[],
            ))],
            200_000,
        ),
        "instant Deposit at slot 100",
    );

    let (path0, rk0, ri0, sr0) = reconstruct_witness_with(
        |a| svm.get_account(a).map(|x| x.data),
        &program_id,
        POOL_ID,
        0,
        0,
        alice.full_viewing_key().nk,
    )
    .unwrap();
    let (tw_chg, bl_chg, memo_chg) =
        encrypt_note_memo(&alice.view_pk, [0x33; 32], 10_000_000, &WSOL_MINT).unwrap();
    let ctx0 = compute_transact_ctx_hash(
        &program_id,
        POOL_ID,
        VK_ID_DEFAULT,
        0,
        0b001,
        ASSET_MODE_PRIVATE,
        false,
        None,
        None,
        &[0u8; 32],
        0,
        0,
        &memo_chg,
    );
    let b0 = prover.build_and_prove(
        sr0,
        asset_wsol,
        Fr::from(0u64),
        0,
        0,
        ctx0,
        true,
        [
            JoinSplitInputWitness {
                spend_sk: alice.spend_sk,
                tweak: tw0,
                asset_id: asset_wsol,
                amount: 10_000_000,
                blinding: bl0,
                is_dummy: false,
                merkle_path: path0,
            },
            JoinSplitInputWitness {
                spend_sk: alice.spend_sk,
                tweak: Fr::from(0u64),
                asset_id: asset_wsol,
                amount: 0,
                blinding: Fr::from(11u64),
                is_dummy: true,
                merkle_path: MerklePath4Ary::default(),
            },
        ],
        [
            JoinSplitOutputWitness {
                stealth_owner: derive_stealth_owner(alice.spend_pk, tw_chg),
                asset_id: asset_wsol,
                amount: 10_000_000,
                blinding: bl_chg,
            },
            JoinSplitOutputWitness::dummy(asset_wsol, Fr::from(2u64)),
            JoinSplitOutputWitness::dummy(asset_wsol, Fr::from(3u64)),
        ],
        [0x34; 32],
    );
    expect_ok(
        send_v1(
            &mut svm,
            &payer,
            &[],
            &[to_svm_ix(&build_transact(
                program_id,
                payer.pubkey(),
                POOL_ID,
                VK_ID_DEFAULT,
                rk0,
                ri0,
                0,
                0,
                0,
                0,
                0,
                0b001,
                ASSET_MODE_PRIVATE,
                false,
                None,
                (None, None, None),
                &b0.proof_192,
                &b0.nf0,
                &b0.nf1,
                &b0.cm0,
                &b0.cm1,
                &b0.cm2,
                0,
                0,
                payer.pubkey(),
                payer.pubkey(),
                &memo_chg,
                &[],
            ))],
            300_000,
        ),
        "instant spend of Deposit in same slot 100",
    );

    // Spend the change note IMMEDIATELY in the VERY SAME slot 100!
    let (path_c, rk_c, ri_c, sr_c) = reconstruct_witness_with(
        |a| svm.get_account(a).map(|x| x.data),
        &program_id,
        POOL_ID,
        0,
        1,
        alice.full_viewing_key().nk,
    )
    .unwrap();
    let (tw_c2, bl_c2, memo_c2) =
        encrypt_note_memo(&alice.view_pk, [0x35; 32], 10_000_000, &WSOL_MINT).unwrap();
    let ctx_c = compute_transact_ctx_hash(
        &program_id,
        POOL_ID,
        VK_ID_DEFAULT,
        0,
        0b001,
        ASSET_MODE_PRIVATE,
        false,
        None,
        None,
        &[0u8; 32],
        0,
        0,
        &memo_c2,
    );
    let b_c = prover.build_and_prove(
        sr_c,
        asset_wsol,
        Fr::from(0u64),
        0,
        0,
        ctx_c,
        true,
        [
            JoinSplitInputWitness {
                spend_sk: alice.spend_sk,
                tweak: tw_chg,
                asset_id: asset_wsol,
                amount: 10_000_000,
                blinding: bl_chg,
                is_dummy: false,
                merkle_path: path_c,
            },
            JoinSplitInputWitness {
                spend_sk: alice.spend_sk,
                tweak: Fr::from(0u64),
                asset_id: asset_wsol,
                amount: 0,
                blinding: Fr::from(12u64),
                is_dummy: true,
                merkle_path: MerklePath4Ary::default(),
            },
        ],
        [
            JoinSplitOutputWitness {
                stealth_owner: derive_stealth_owner(alice.spend_pk, tw_c2),
                asset_id: asset_wsol,
                amount: 10_000_000,
                blinding: bl_c2,
            },
            JoinSplitOutputWitness::dummy(asset_wsol, Fr::from(2u64)),
            JoinSplitOutputWitness::dummy(asset_wsol, Fr::from(3u64)),
        ],
        [0x36; 32],
    );
    expect_ok(
        send_v1(
            &mut svm,
            &payer,
            &[],
            &[to_svm_ix(&build_transact(
                program_id,
                payer.pubkey(),
                POOL_ID,
                VK_ID_DEFAULT,
                rk_c,
                ri_c,
                0,
                0,
                0,
                0,
                0,
                0b001,
                ASSET_MODE_PRIVATE,
                false,
                None,
                (None, None, None),
                &b_c.proof_192,
                &b_c.nf0,
                &b_c.nf1,
                &b_c.cm0,
                &b_c.cm1,
                &b_c.cm2,
                0,
                0,
                payer.pubkey(),
                payer.pubkey(),
                &memo_c2,
                &[],
            ))],
            300_000,
        ),
        "instant spend of Transact change note in same slot 100",
    );

    // 2. slot_ring 128-entry wrapping under 135 distinct slots of deposit spam:
    //    Deposit Note A at slot 200 (epoch 6 -> rolls epoch_ring!).
    svm.warp_to_slot(200);
    let leaf_a = lane_next_leaf(&svm, &program_id, 0);
    let (tw_a, bl_a, memo_a) =
        encrypt_note_memo(&alice.view_pk, [0x37; 32], 20_000_000, &WSOL_MINT).unwrap();
    expect_ok(
        send_v1(
            &mut svm,
            &payer,
            &[],
            &[to_svm_ix(&build_deposit(
                program_id,
                payer.pubkey(),
                POOL_ID,
                wsol_mint_id(),
                payer.pubkey(),
                vault_wsol,
                spl_token_id(),
                0,
                0,
                0,
                0,
                None,
                None,
                true,
                false,
                20_000_000,
                derive_stealth_owner(alice.spend_pk, tw_a),
                bl_a,
                &memo_a,
                &[],
            ))],
            200_000,
        ),
        "deposit Note A at epoch boundary slot 200",
    );
    let roots_at_a = decode_global_root_history(&svm.get_account(&roots_pda).unwrap().data).unwrap();
    let slot_idx_a = roots_at_a.slot_cursor as u8;
    let epoch_idx_a = roots_at_a.epoch_cursor as u8;
    assert_eq!(roots_at_a.latest_super_root, roots_at_a.stable_super_root);

    let (path_a, rk_a, ri_a, sr_a) = reconstruct_witness_with(
        |a| svm.get_account(a).map(|x| x.data),
        &program_id,
        POOL_ID,
        0,
        leaf_a,
        alice.full_viewing_key().nk,
    )
    .unwrap();
    assert_eq!(rk_a, ROOT_RING_EPOCH);
    assert_eq!(ri_a, epoch_idx_a);

    // Spam 135 distinct slots across lanes 1, 2, 3 (45/lane -> zero rollover, > 128 slot_ring entries!)
    for i in 0u64..135u64 {
        svm.warp_to_slot(201 + i);
        let spam_lane = 1u8 + (i % 3) as u8;
        let mut eph = [0x66u8; 32];
        eph[0] = (i & 0xff) as u8;
        eph[1] = (i >> 8) as u8;
        let (tw_s, bl_s, memo_s) =
            encrypt_note_memo(&alice.view_pk, eph, 1_000_000, &WSOL_MINT).unwrap();
        expect_ok(
            send_v1(
                &mut svm,
                &payer,
                &[],
                &[to_svm_ix(&build_deposit(
                    program_id,
                    payer.pubkey(),
                    POOL_ID,
                    wsol_mint_id(),
                    payer.pubkey(),
                    vault_wsol,
                    spl_token_id(),
                    spam_lane,
                    0,
                    0,
                    0,
                    None,
                    None,
                    true,
                    false,
                    1_000_000,
                    derive_stealth_owner(alice.spend_pk, tw_s),
                    bl_s,
                    &memo_s,
                    &[],
                ))],
                200_000,
            ),
            "spam deposit to wrap slot_ring",
        );
    }
    let roots_after_spam =
        decode_global_root_history(&svm.get_account(&roots_pda).unwrap().data).unwrap();
    assert_eq!(roots_after_spam.slot_count as usize, SLOT_RING_LEN);
    assert!(
        (roots_after_spam.epoch_count as usize) < EPOCH_RING_LEN,
        "epoch_ring must still retain Note A's epoch entry"
    );
    assert_ne!(
        roots_after_spam.slot_ring[slot_idx_a as usize].super_root,
        roots_at_a.latest_super_root,
        "slot_ring[slot_idx_a] must have been overwritten by >128 distinct slots of spam"
    );
    assert_eq!(
        roots_after_spam.epoch_ring[epoch_idx_a as usize].super_root,
        roots_at_a.stable_super_root,
        "epoch_ring[epoch_idx_a] must remain intact"
    );

    let (tw_ao, bl_ao, memo_ao) =
        encrypt_note_memo(&alice.view_pk, [0x38; 32], 20_000_000, &WSOL_MINT).unwrap();
    let ctx_a = compute_transact_ctx_hash(
        &program_id,
        POOL_ID,
        VK_ID_DEFAULT,
        0,
        0b001,
        ASSET_MODE_PRIVATE,
        false,
        None,
        None,
        &[0u8; 32],
        0,
        0,
        &memo_ao,
    );
    let b_a = prover.build_and_prove(
        sr_a,
        asset_wsol,
        Fr::from(0u64),
        0,
        0,
        ctx_a,
        true,
        [
            JoinSplitInputWitness {
                spend_sk: alice.spend_sk,
                tweak: tw_a,
                asset_id: asset_wsol,
                amount: 20_000_000,
                blinding: bl_a,
                is_dummy: false,
                merkle_path: path_a,
            },
            JoinSplitInputWitness {
                spend_sk: alice.spend_sk,
                tweak: Fr::from(0u64),
                asset_id: asset_wsol,
                amount: 0,
                blinding: Fr::from(13u64),
                is_dummy: true,
                merkle_path: MerklePath4Ary::default(),
            },
        ],
        [
            JoinSplitOutputWitness {
                stealth_owner: derive_stealth_owner(alice.spend_pk, tw_ao),
                asset_id: asset_wsol,
                amount: 20_000_000,
                blinding: bl_ao,
            },
            JoinSplitOutputWitness::dummy(asset_wsol, Fr::from(2u64)),
            JoinSplitOutputWitness::dummy(asset_wsol, Fr::from(3u64)),
        ],
        [0x39; 32],
    );

    // Invalid root_ring_kind (2) -> Custom(6007) InvalidRootRing!
    let mut bad_ring_ix = to_svm_ix(&build_transact(
        program_id,
        payer.pubkey(),
        POOL_ID,
        VK_ID_DEFAULT,
        ROOT_RING_EPOCH,
        epoch_idx_a,
        0,
        0,
        0,
        0,
        0,
        0b001,
        ASSET_MODE_PRIVATE,
        false,
        None,
        (None, None, None),
        &b_a.proof_192,
        &b_a.nf0,
        &b_a.nf1,
        &b_a.cm0,
        &b_a.cm1,
        &b_a.cm2,
        0,
        0,
        payer.pubkey(),
        payer.pubkey(),
        &memo_ao,
        &[],
    ));
    bad_ring_ix.data[10] = 2; // payload offset 9 -> raw ix data offset 10
    expect_err_code(
        send_v1(&mut svm, &payer, &[], &[bad_ring_ix], 300_000),
        6007,
        "InvalidRootRing (kind=2) MUST return Custom(6007)",
    );

    // Out-of-bounds epoch_ring index -> Custom(6008) RootIndexOutOfBounds!
    let mut bad_idx_ix = to_svm_ix(&build_transact(
        program_id,
        payer.pubkey(),
        POOL_ID,
        VK_ID_DEFAULT,
        ROOT_RING_EPOCH,
        epoch_idx_a,
        0,
        0,
        0,
        0,
        0,
        0b001,
        ASSET_MODE_PRIVATE,
        false,
        None,
        (None, None, None),
        &b_a.proof_192,
        &b_a.nf0,
        &b_a.nf1,
        &b_a.cm0,
        &b_a.cm1,
        &b_a.cm2,
        0,
        0,
        payer.pubkey(),
        payer.pubkey(),
        &memo_ao,
        &[],
    ));
    bad_idx_ix.data[11] = roots_after_spam.epoch_count as u8;
    expect_err_code(
        send_v1(&mut svm, &payer, &[], &[bad_idx_ix], 300_000),
        6008,
        "RootIndexOutOfBounds MUST return Custom(6008)",
    );

    // Evicted slot_ring entry -> Custom(6010) ProofVerificationFailed!
    expect_err_code(
        send_v1(
            &mut svm,
            &payer,
            &[],
            &[to_svm_ix(&build_transact(
                program_id,
                payer.pubkey(),
                POOL_ID,
                VK_ID_DEFAULT,
                ROOT_RING_SLOT,
                slot_idx_a,
                0,
                0,
                0,
                0,
                0,
                0b001,
                ASSET_MODE_PRIVATE,
                false,
                None,
                (None, None, None),
                &b_a.proof_192,
                &b_a.nf0,
                &b_a.nf1,
                &b_a.cm0,
                &b_a.cm1,
                &b_a.cm2,
                0,
                0,
                payer.pubkey(),
                payer.pubkey(),
                &memo_ao,
                &[],
            ))],
            300_000,
        ),
        6010,
        "evicted slot_ring entry MUST fail with ProofVerificationFailed (6010)",
    );

    // Preserved epoch_ring entry -> SUCCEEDS!
    expect_ok(
        send_v1(
            &mut svm,
            &payer,
            &[],
            &[to_svm_ix(&build_transact(
                program_id,
                payer.pubkey(),
                POOL_ID,
                VK_ID_DEFAULT,
                ROOT_RING_EPOCH,
                epoch_idx_a,
                0,
                0,
                0,
                0,
                0,
                0b001,
                ASSET_MODE_PRIVATE,
                false,
                None,
                (None, None, None),
                &b_a.proof_192,
                &b_a.nf0,
                &b_a.nf1,
                &b_a.cm0,
                &b_a.cm1,
                &b_a.cm2,
                0,
                0,
                payer.pubkey(),
                payer.pubkey(),
                &memo_ao,
                &[],
            ))],
            300_000,
        ),
        "epoch_ring entry survives >130 distinct slots of slot_ring spam",
    );

    // 3. Zero wall-clock idle expiry: deposit Note B (epoch_ring) and Note C (slot_ring-only),
    //    warp +500_000 idle slots -> BOTH slot_ring and epoch_ring remain valid with zero crank!
    svm.warp_to_slot(416); // new epoch (416 / 32 = 13)
    let leaf_b = lane_next_leaf(&svm, &program_id, 0);
    let (tw_b, bl_b, memo_b) =
        encrypt_note_memo(&alice.view_pk, [0x3A; 32], 15_000_000, &WSOL_MINT).unwrap();
    expect_ok(
        send_v1(
            &mut svm,
            &payer,
            &[],
            &[to_svm_ix(&build_deposit(
                program_id,
                payer.pubkey(),
                POOL_ID,
                wsol_mint_id(),
                payer.pubkey(),
                vault_wsol,
                spl_token_id(),
                0,
                0,
                0,
                0,
                None,
                None,
                true,
                false,
                15_000_000,
                derive_stealth_owner(alice.spend_pk, tw_b),
                bl_b,
                &memo_b,
                &[],
            ))],
            200_000,
        ),
        "deposit Note B (epoch_ring)",
    );

    svm.warp_to_slot(417); // same epoch 13 -> only in slot_ring!
    let leaf_c = lane_next_leaf(&svm, &program_id, 0);
    let (tw_c, bl_c, memo_c) =
        encrypt_note_memo(&alice.view_pk, [0x3B; 32], 12_000_000, &WSOL_MINT).unwrap();
    expect_ok(
        send_v1(
            &mut svm,
            &payer,
            &[],
            &[to_svm_ix(&build_deposit(
                program_id,
                payer.pubkey(),
                POOL_ID,
                wsol_mint_id(),
                payer.pubkey(),
                vault_wsol,
                spl_token_id(),
                0,
                0,
                0,
                0,
                None,
                None,
                true,
                false,
                12_000_000,
                derive_stealth_owner(alice.spend_pk, tw_c),
                bl_c,
                &memo_c,
                &[],
            ))],
            200_000,
        ),
        "deposit Note C (slot_ring only)",
    );

    // Warp +500_000 slots with ZERO transactions and ZERO cranks!
    svm.warp_to_slot(500_417);

    let (path_b, rk_b, ri_b, sr_b) = reconstruct_witness_with(
        |a| svm.get_account(a).map(|x| x.data),
        &program_id,
        POOL_ID,
        0,
        leaf_b,
        alice.full_viewing_key().nk,
    )
    .unwrap();
    assert_eq!(rk_b, ROOT_RING_EPOCH, "Note B should select stable epoch_ring");

    let (path_cc, rk_cc, ri_cc, sr_cc) = reconstruct_witness_with(
        |a| svm.get_account(a).map(|x| x.data),
        &program_id,
        POOL_ID,
        0,
        leaf_c,
        alice.full_viewing_key().nk,
    )
    .unwrap();
    assert_eq!(rk_cc, ROOT_RING_SLOT, "Note C must fall back to latest slot_ring");

    // Spend Note B (epoch_ring) & Note C (slot_ring) after +500_000 idle slots!
    let recipient_idle = Keypair::new().pubkey();
    for (label, rk, ri, sr, path, tw, bl, amt, seed_byte) in [
        ("epoch_ring after +500_000 idle slots", rk_b, ri_b, sr_b, path_b, tw_b, bl_b, 15_000_000u64, 0x3Cu8),
        ("slot_ring after +500_000 idle slots", rk_cc, ri_cc, sr_cc, path_cc, tw_c, bl_c, 12_000_000u64, 0x3Du8),
    ] {
        let ctx_idle = compute_transact_ctx_hash(
            &program_id,
            POOL_ID,
            VK_ID_DEFAULT,
            0,
            0,
            ASSET_MODE_PUBLIC,
            true,
            Some(&recipient_idle),
            None,
            &fr_to_be_bytes(&asset_wsol),
            amt,
            0,
            &[],
        );
        let b_idle = prover.build_and_prove(
            sr,
            asset_wsol,
            asset_wsol,
            amt,
            0,
            ctx_idle,
            true,
            [
                JoinSplitInputWitness {
                    spend_sk: alice.spend_sk,
                    tweak: tw,
                    asset_id: asset_wsol,
                    amount: amt,
                    blinding: bl,
                    is_dummy: false,
                    merkle_path: path,
                },
                JoinSplitInputWitness {
                    spend_sk: alice.spend_sk,
                    tweak: Fr::from(0u64),
                    asset_id: asset_wsol,
                    amount: 0,
                    blinding: Fr::from(14u64),
                    is_dummy: true,
                    merkle_path: MerklePath4Ary::default(),
                },
            ],
            [
                JoinSplitOutputWitness::dummy(asset_wsol, Fr::from(1u64)),
                JoinSplitOutputWitness::dummy(asset_wsol, Fr::from(2u64)),
                JoinSplitOutputWitness::dummy(asset_wsol, Fr::from(3u64)),
            ],
            [seed_byte; 32],
        );
        expect_ok(
            send_v1(
                &mut svm,
                &payer,
                &[],
                &[to_svm_ix(&build_transact(
                    program_id,
                    payer.pubkey(),
                    POOL_ID,
                    VK_ID_DEFAULT,
                    rk,
                    ri,
                    0,
                    0,
                    0,
                    0,
                    0,
                    0,
                    ASSET_MODE_PUBLIC,
                    true,
                    Some((wsol_mint_id(), vault_wsol, spl_token_id())),
                    (None, None, None),
                    &b_idle.proof_192,
                    &b_idle.nf0,
                    &b_idle.nf1,
                    &b_idle.cm0,
                    &b_idle.cm1,
                    &b_idle.cm2,
                    amt,
                    0,
                    recipient_idle,
                    payer.pubkey(),
                    &[],
                    &[],
                ))],
                300_000,
            ),
            label,
        );
    }
    assert_eq!(svm.get_balance(&recipient_idle).unwrap(), 27_000_000);

    // Verify `update_global_root_history` rejects any regressed Clock::slot (`now < prev_latest_slot`)
    // with `AudrenError::RootHistoryMismatch` (`6009`).
    let (roots_pda_reg, _) = derive_roots_pda(&program_id, POOL_ID);
    let latest_slot_before =
        GlobalRootHistory::decode(&svm.get_account(&roots_pda_reg).unwrap().data)
            .unwrap()
            .latest_slot;
    assert!(latest_slot_before > 0);
    let (lane3_pda, _) = derive_lane_pda(&program_id, POOL_ID, 3);
    let lane3_hdr = LaneTreeHeader::decode(&svm.get_account(&lane3_pda).unwrap().data).unwrap();
    let lane3_roll = compute_page_rollovers(lane3_hdr.next_leaf, 1, lane3_hdr.nf_count, 0);
    svm.warp_to_slot(latest_slot_before - 1);
    let (tw_reg, bl_reg, memo_reg) =
        encrypt_note_memo(&alice.view_pk, [0x9F; 32], 1_000_000, &WSOL_MINT).unwrap();
    expect_err_code(
        send_v1(
            &mut svm,
            &payer,
            &[],
            &[to_svm_ix(&build_deposit(
                program_id,
                payer.pubkey(),
                POOL_ID,
                wsol_mint_id(),
                payer.pubkey(),
                vault_wsol,
                spl_token_id(),
                3,
                lane3_roll.out_sub_seq,
                lane3_roll.out_root_seq,
                lane3_roll.out_memo_seq,
                lane3_roll.next_sub_seq,
                lane3_roll.next_memo_seq,
                true,
                false,
                1_000_000,
                derive_stealth_owner(alice.spend_pk, tw_reg),
                bl_reg,
                &memo_reg,
                &[],
            ))],
            200_000,
        ),
        6009,
        "update_global_root_history must reject clock slot regression with RootHistoryMismatch (6009)",
    );

    println!("  [V1.3.0 TEST A PASSED] Instant spend, 128-slot wrap vs epoch_ring survival, 6007/6008/6009 errors, and +500k idle slot zero-expiry verified");
}

// ----------------------------------------------------------------------------
// V1.3.0 TEST B: Same-slot 4-instruction batched Transact merge proving against
//                slot_ring[slot_cursor] (Challenge #3 same_slot_bumped guard) +
//                multi-note shared witness fallback (Challenge #2)
// ----------------------------------------------------------------------------
#[test]
fn test_v130_same_slot_batched_4_transacts_and_multi_note_witness() {
    let program_id = Address::new_from_array(AUDREN_PROGRAM_ID);
    let mut svm = new_svm(program_id, None, None);
    let prover = AudrenProver::from_canonical_pk();
    let payer = Keypair::new();
    svm.airdrop(&payer.pubkey(), 200_000_000_000).unwrap();
    svm.warp_to_slot(1_000);
    let vault_wsol = bootstrap_pool(&mut svm, program_id, &payer, 4);
    let (roots_pda, _) = derive_roots_pda(&program_id, POOL_ID);
    let alice = AudrenKeys::from_seed(&[0x44u8; 32]);
    let asset_wsol = asset_id_for_mint(None);

    // Deposit 4 notes on Lane 0 all in slot 1_001 (new slot > init slot 1_000 -> same_slot_bumped == 0)
    svm.warp_to_slot(1_001);
    let mut in_notes = Vec::new();
    for i in 0u8..4u8 {
        let (tw, bl, memo) =
            encrypt_note_memo(&alice.view_pk, [0x45 + i; 32], 5_000_000, &WSOL_MINT).unwrap();
        expect_ok(
            send_v1(
                &mut svm,
                &payer,
                &[],
                &[to_svm_ix(&build_deposit(
                    program_id,
                    payer.pubkey(),
                    POOL_ID,
                    wsol_mint_id(),
                    payer.pubkey(),
                    vault_wsol,
                    spl_token_id(),
                    0,
                    0,
                    0,
                    0,
                    None,
                    None,
                    true,
                    false,
                    5_000_000,
                    derive_stealth_owner(alice.spend_pk, tw),
                    bl,
                    &memo,
                    &[],
                ))],
                200_000,
            ),
            "deposit 4 same-slot notes",
        );
        in_notes.push((i as u64, tw, bl));
    }

    let roots_pre = decode_global_root_history(&svm.get_account(&roots_pda).unwrap().data).unwrap();
    assert_eq!(roots_pre.latest_slot, 1_001);
    assert!(!roots_pre.same_slot_bumped);
    let pre_cursor = roots_pre.slot_cursor;

    // Build 4 Transact instructions ALL proving against slot_ring[pre_cursor] in the EXACT SAME slot 1_001!
    let (paths_4, rk_4, ri_4, sr_4) = reconstruct_witness_for_notes(
        |a| svm.get_account(a).map(|x| x.data),
        &program_id,
        POOL_ID,
        &[(0, 0), (0, 1), (0, 2), (0, 3)],
        audren_client::scanner::WitnessOptions {
            privacy_mode: audren_client::scanner::SyncPrivacyMode::Strict,
            nk: Some(alice.full_viewing_key().nk),
            decoy_epoch_bucket: None,
        },
    )
    .unwrap();
    assert_eq!(rk_4, ROOT_RING_SLOT);
    assert_eq!(ri_4, pre_cursor as u8);

    let mut batch_ixs = Vec::with_capacity(4);
    for (idx, ((_, tw, bl), path)) in in_notes.into_iter().zip(paths_4).enumerate() {
        let (tw_o, bl_o, memo_o) =
            encrypt_note_memo(&alice.view_pk, [0x50 + idx as u8; 32], 5_000_000, &WSOL_MINT)
                .unwrap();
        let ctx = compute_transact_ctx_hash(
            &program_id,
            POOL_ID,
            VK_ID_DEFAULT,
            1,
            0b001,
            ASSET_MODE_PRIVATE,
            false,
            None,
            None,
            &[0u8; 32],
            0,
            0,
            &memo_o,
        );
        let b = prover.build_and_prove(
            sr_4,
            asset_wsol,
            Fr::from(0u64),
            0,
            0,
            ctx,
            true,
            [
                JoinSplitInputWitness {
                    spend_sk: alice.spend_sk,
                    tweak: tw,
                    asset_id: asset_wsol,
                    amount: 5_000_000,
                    blinding: bl,
                    is_dummy: false,
                    merkle_path: path,
                },
                JoinSplitInputWitness {
                    spend_sk: alice.spend_sk,
                    tweak: Fr::from(0u64),
                    asset_id: asset_wsol,
                    amount: 0,
                    blinding: Fr::from(20u64 + idx as u64),
                    is_dummy: true,
                    merkle_path: MerklePath4Ary::default(),
                },
            ],
            [
                JoinSplitOutputWitness {
                    stealth_owner: derive_stealth_owner(alice.spend_pk, tw_o),
                    asset_id: asset_wsol,
                    amount: 5_000_000,
                    blinding: bl_o,
                },
                JoinSplitOutputWitness::dummy(asset_wsol, Fr::from(2u64)),
                JoinSplitOutputWitness::dummy(asset_wsol, Fr::from(3u64)),
            ],
            [0x5A + idx as u8; 32],
        );
        batch_ixs.push(to_svm_ix(&build_transact(
            program_id,
            payer.pubkey(),
            POOL_ID,
            VK_ID_DEFAULT,
            rk_4,
            ri_4,
            1,
            0,
            0,
            0,
            0,
            0b001,
            ASSET_MODE_PRIVATE,
            false,
            None,
            (None, None, None),
            &b.proof_192,
            &b.nf0,
            &b.nf1,
            &b.cm0,
            &b.cm1,
            &b.cm2,
            0,
            0,
            payer.pubkey(),
            payer.pubkey(),
            &memo_o,
            &[],
        )));
    }
    let batch_cu = expect_ok(
        send_v1(&mut svm, &payer, &[], &batch_ixs, 1_400_000),
        "4 batched same-slot Transact instructions in 1 Tx v1 (same_slot_bumped guard)",
    );
    let roots_post = decode_global_root_history(&svm.get_account(&roots_pda).unwrap().data).unwrap();
    assert!(roots_post.same_slot_bumped);
    assert_eq!(roots_post.slot_cursor, (pre_cursor + 1) % SLOT_RING_LEN as u16);
    assert_eq!(lane_next_leaf(&svm, &program_id, 1), 4);

    // Challenge #2: 2-input JoinSplit combining an older stable-epoch note (Lane 2) AND a brand-new
    // slot-only note (Lane 3) using reconstruct_witness_for_notes!
    svm.warp_to_slot(1_056); // new epoch 33 -> snapshots Lane 2 note into epoch_ring
    let (tw_old, bl_old, memo_old) =
        encrypt_note_memo(&alice.view_pk, [0x61; 32], 7_000_000, &WSOL_MINT).unwrap();
    expect_ok(
        send_v1(
            &mut svm,
            &payer,
            &[],
            &[to_svm_ix(&build_deposit(
                program_id,
                payer.pubkey(),
                POOL_ID,
                wsol_mint_id(),
                payer.pubkey(),
                vault_wsol,
                spl_token_id(),
                2,
                0,
                0,
                0,
                None,
                None,
                true,
                false,
                7_000_000,
                derive_stealth_owner(alice.spend_pk, tw_old),
                bl_old,
                &memo_old,
                &[],
            ))],
            200_000,
        ),
        "deposit older note on lane 2 (stable epoch)",
    );

    svm.warp_to_slot(1_057); // same epoch 33 -> Lane 3 note is ONLY in slot_ring (latest)!
    let (tw_new, bl_new, memo_new) =
        encrypt_note_memo(&alice.view_pk, [0x62; 32], 8_000_000, &WSOL_MINT).unwrap();
    expect_ok(
        send_v1(
            &mut svm,
            &payer,
            &[],
            &[to_svm_ix(&build_deposit(
                program_id,
                payer.pubkey(),
                POOL_ID,
                wsol_mint_id(),
                payer.pubkey(),
                vault_wsol,
                spl_token_id(),
                3,
                0,
                0,
                0,
                None,
                None,
                true,
                false,
                8_000_000,
                derive_stealth_owner(alice.spend_pk, tw_new),
                bl_new,
                &memo_new,
                &[],
            ))],
            200_000,
        ),
        "deposit newer note on lane 3 (slot_ring only)",
    );

    let (paths_2, rk_2, ri_2, sr_2) = reconstruct_witness_for_notes(
        |a| svm.get_account(a).map(|x| x.data),
        &program_id,
        POOL_ID,
        &[(2, 0), (3, 0)],
        audren_client::scanner::WitnessOptions {
            privacy_mode: audren_client::scanner::SyncPrivacyMode::Strict,
            nk: Some(alice.full_viewing_key().nk),
            decoy_epoch_bucket: None,
        },
    )
    .unwrap();
    assert_eq!(
        rk_2, ROOT_RING_SLOT,
        "mixed stable+latest 2-note batch MUST fall back to latest slot_ring"
    );
    let (tw_m, bl_m, memo_m) =
        encrypt_note_memo(&alice.view_pk, [0x63; 32], 15_000_000, &WSOL_MINT).unwrap();
    let ctx_m = compute_transact_ctx_hash(
        &program_id,
        POOL_ID,
        VK_ID_DEFAULT,
        2,
        0b001,
        ASSET_MODE_PRIVATE,
        false,
        None,
        None,
        &[0u8; 32],
        0,
        0,
        &memo_m,
    );
    let b_m = prover.build_and_prove(
        sr_2,
        asset_wsol,
        Fr::from(0u64),
        0,
        0,
        ctx_m,
        false, // 2 real inputs!
        [
            JoinSplitInputWitness {
                spend_sk: alice.spend_sk,
                tweak: tw_old,
                asset_id: asset_wsol,
                amount: 7_000_000,
                blinding: bl_old,
                is_dummy: false,
                merkle_path: paths_2[0].clone(),
            },
            JoinSplitInputWitness {
                spend_sk: alice.spend_sk,
                tweak: tw_new,
                asset_id: asset_wsol,
                amount: 8_000_000,
                blinding: bl_new,
                is_dummy: false,
                merkle_path: paths_2[1].clone(),
            },
        ],
        [
            JoinSplitOutputWitness {
                stealth_owner: derive_stealth_owner(alice.spend_pk, tw_m),
                asset_id: asset_wsol,
                amount: 15_000_000,
                blinding: bl_m,
            },
            JoinSplitOutputWitness::dummy(asset_wsol, Fr::from(2u64)),
            JoinSplitOutputWitness::dummy(asset_wsol, Fr::from(3u64)),
        ],
        [0x64; 32],
    );
    expect_ok(
        send_v1(
            &mut svm,
            &payer,
            &[],
            &[to_svm_ix(&build_transact(
                program_id,
                payer.pubkey(),
                POOL_ID,
                VK_ID_DEFAULT,
                rk_2,
                ri_2,
                2,
                0,
                0,
                0,
                0,
                0b001,
                ASSET_MODE_PRIVATE,
                false,
                None,
                (None, None, None),
                &b_m.proof_192,
                &b_m.nf0,
                &b_m.nf1,
                &b_m.cm0,
                &b_m.cm1,
                &b_m.cm2,
                0,
                0,
                payer.pubkey(),
                payer.pubkey(),
                &memo_m,
                &[],
            ))],
            350_000,
        ),
        "2-input JoinSplit merging stable-epoch + latest-slot notes",
    );
    println!(
        "  [V1.3.0 TEST B PASSED] 4-ix same-slot batch ({batch_cu} CU total) & mixed stable+latest 2-note witness verified"
    );
}

// ----------------------------------------------------------------------------
// V1.3.0 TEST C: One-shot `InitRootHistory` (Tag 4) migration on a legacy
//                populated 4-lane Pool #0 with zero lost notes
// ----------------------------------------------------------------------------
#[test]
fn test_v130_init_root_history_legacy_pool_migration() {
    let program_id = Address::new_from_array(AUDREN_PROGRAM_ID);
    let mut svm = new_svm(program_id, None, None);
    let prover = AudrenProver::from_canonical_pk();
    let authority = Keypair::new();
    let rando = Keypair::new();
    svm.airdrop(&authority.pubkey(), 200_000_000_000).unwrap();
    svm.airdrop(&rando.pubkey(), 50_000_000_000).unwrap();
    svm.warp_to_slot(500);
    let vault_wsol = bootstrap_pool(&mut svm, program_id, &authority, 4);

    let alice = AudrenKeys::from_seed(&[0x71u8; 32]);
    let asset_wsol = asset_id_for_mint(None);
    let mut legacy_notes = Vec::new();
    for lane in 0u8..4u8 {
        let amt = 10_000_000 + (lane as u64) * 1_000_000;
        let (tw, bl, memo) =
            encrypt_note_memo(&alice.view_pk, [0x72 + lane; 32], amt, &WSOL_MINT).unwrap();
        expect_ok(
            send_v1(
                &mut svm,
                &authority,
                &[],
                &[to_svm_ix(&build_deposit(
                    program_id,
                    authority.pubkey(),
                    POOL_ID,
                    wsol_mint_id(),
                    authority.pubkey(),
                    vault_wsol,
                    spl_token_id(),
                    lane,
                    0,
                    0,
                    0,
                    None,
                    None,
                    true,
                    false,
                    amt,
                    derive_stealth_owner(alice.spend_pk, tw),
                    bl,
                    &memo,
                    &[],
                ))],
                200_000,
            ),
            "seed legacy note on lane 0..4",
        );
        legacy_notes.push((lane, amt, tw, bl));
    }

    // Simulate exact pre-v1.3.0 Mainnet/Devnet Pool #0 state:
    // delete `roots_pda` and restore legacy `max_ckpt_age = 1536` bytes in `PL_OFF_RESERVED_24`!
    let (pool_pda, _) = derive_pool_pda(&program_id, POOL_ID);
    let (roots_pda, _) = derive_roots_pda(&program_id, POOL_ID);
    svm.set_account(roots_pda, Account::default()).unwrap();
    {
        let mut p_acc = svm.get_account(&pool_pda).unwrap();
        p_acc.data[PL_OFF_RESERVED_24..PL_OFF_RESERVED_24 + 8]
            .copy_from_slice(&1_536u64.to_le_bytes());
        svm.set_account(pool_pda, p_acc).unwrap();
    }

    // 1. Non-authority rejected (6028)
    expect_err_code(
        send_v1(
            &mut svm,
            &rando,
            &[],
            &[to_svm_ix(&build_init_root_history(
                program_id,
                rando.pubkey(),
                POOL_ID,
                32,
                4,
            ))],
            100_000,
        ),
        6028,
        "non-authority InitRootHistory MUST fail (6028)",
    );

    // 2. root_epoch_interval == 0 or > 256 rejected (6000)
    for bad_interval in [0u64, 257u64] {
        let mut bad_ix = to_svm_ix(&build_init_root_history(
            program_id,
            authority.pubkey(),
            POOL_ID,
            32,
            4,
        ));
        bad_ix.data[5..13].copy_from_slice(&bad_interval.to_le_bytes());
        expect_err_code(
            send_v1(&mut svm, &authority, &[], &[bad_ix], 100_000),
            6000,
            "invalid root_epoch_interval MUST fail (6000)",
        );
    }

    // 3. Wrong lane count rejected (6000)
    expect_err_code(
        send_v1(
            &mut svm,
            &authority,
            &[],
            &[to_svm_ix(&build_init_root_history(
                program_id,
                authority.pubkey(),
                POOL_ID,
                32,
                3,
            ))],
            100_000,
        ),
        6000,
        "wrong lane count InitRootHistory MUST fail (6000)",
    );

    // 4. Authority runs InitRootHistory(32, 4) -> SUCCEEDS!
    let cu_migrate = expect_ok(
        send_v1(
            &mut svm,
            &authority,
            &[],
            &[to_svm_ix(&build_init_root_history(
                program_id,
                authority.pubkey(),
                POOL_ID,
                DEFAULT_ROOT_EPOCH_INTERVAL,
                4,
            ))],
            recommended_cu_limit_init_root_history(),
        ),
        "authority InitRootHistory migration",
    );
    let pool_after = svm.get_account(&pool_pda).unwrap().data;
    assert_eq!(
        &pool_after[PL_OFF_RESERVED_24..PL_OFF_RESERVED_24 + 8],
        &[0u8; 8],
        "InitRootHistory must zero legacy PL_OFF_RESERVED_24"
    );
    let ps_after = PoolState::decode(&pool_after).unwrap();
    assert_eq!(ps_after.root_epoch_interval, DEFAULT_ROOT_EPOCH_INTERVAL);
    let rh_after = decode_global_root_history(&svm.get_account(&roots_pda).unwrap().data).unwrap();
    assert_eq!(rh_after.latest_lane_counts[0..4], [1, 1, 1, 1]);
    assert_eq!(rh_after.stable_lane_counts[0..4], [1, 1, 1, 1]);

    // 5. Second call MUST fail (strictly one-shot: roots_acc already exists -> Custom 6002)!
    expect_err_code(
        send_v1(
            &mut svm,
            &authority,
            &[],
            &[to_svm_ix(&build_init_root_history(
                program_id,
                authority.pubkey(),
                POOL_ID,
                DEFAULT_ROOT_EPOCH_INTERVAL,
                4,
            ))],
            100_000,
        ),
        6002,
        "second InitRootHistory MUST fail (one-shot)",
    );

    // 6. Immediately spend ALL 4 pre-existing legacy notes across lanes 0, 1, 2, 3!
    let recipient = Keypair::new().pubkey();
    let mut expected_total = 0u64;
    for (lane, amt, tw, bl) in legacy_notes {
        expected_total += amt;
        let (path, rk, ri, sr) = reconstruct_witness_with(
            |a| svm.get_account(a).map(|x| x.data),
            &program_id,
            POOL_ID,
            lane,
            0,
            alice.full_viewing_key().nk,
        )
        .unwrap();
        let ctx = compute_transact_ctx_hash(
            &program_id,
            POOL_ID,
            VK_ID_DEFAULT,
            lane,
            0,
            ASSET_MODE_PUBLIC,
            true,
            Some(&recipient),
            None,
            &fr_to_be_bytes(&asset_wsol),
            amt,
            0,
            &[],
        );
        let b = prover.build_and_prove(
            sr,
            asset_wsol,
            asset_wsol,
            amt,
            0,
            ctx,
            true,
            [
                JoinSplitInputWitness {
                    spend_sk: alice.spend_sk,
                    tweak: tw,
                    asset_id: asset_wsol,
                    amount: amt,
                    blinding: bl,
                    is_dummy: false,
                    merkle_path: path,
                },
                JoinSplitInputWitness {
                    spend_sk: alice.spend_sk,
                    tweak: Fr::from(0u64),
                    asset_id: asset_wsol,
                    amount: 0,
                    blinding: Fr::from(30u64 + lane as u64),
                    is_dummy: true,
                    merkle_path: MerklePath4Ary::default(),
                },
            ],
            [
                JoinSplitOutputWitness::dummy(asset_wsol, Fr::from(1u64)),
                JoinSplitOutputWitness::dummy(asset_wsol, Fr::from(2u64)),
                JoinSplitOutputWitness::dummy(asset_wsol, Fr::from(3u64)),
            ],
            [0x7A + lane; 32],
        );
        expect_ok(
            send_v1(
                &mut svm,
                &authority,
                &[],
                &[to_svm_ix(&build_transact(
                    program_id,
                    authority.pubkey(),
                    POOL_ID,
                    VK_ID_DEFAULT,
                    rk,
                    ri,
                    lane,
                    0,
                    0,
                    0,
                    0,
                    0,
                    ASSET_MODE_PUBLIC,
                    true,
                    Some((wsol_mint_id(), vault_wsol, spl_token_id())),
                    (None, None, None),
                    &b.proof_192,
                    &b.nf0,
                    &b.nf1,
                    &b.cm0,
                    &b.cm1,
                    &b.cm2,
                    amt,
                    0,
                    recipient,
                    authority.pubkey(),
                    &[],
                    &[],
                ))],
                300_000,
            ),
            "spend pre-existing legacy note after InitRootHistory migration",
        );
    }
    assert_eq!(svm.get_balance(&recipient).unwrap(), expected_total);
    println!(
        "  [V1.3.0 TEST C PASSED] InitRootHistory ({cu_migrate} CU) migrated 4-lane legacy Pool #0; all 4 pre-existing notes spent cleanly"
    );
}

// ----------------------------------------------------------------------------
// V1.3.0 TEST D: Auto-OpenPage (>= 90% lookahead & exact rollover in same Tx v1,
//                100% LaneRentVault subsidy) + Empirical CU Measurement Table
// ----------------------------------------------------------------------------
#[test]
fn test_v130_auto_open_page_lookahead_and_empirical_cu_budgets() {
    let program_id = Address::new_from_array(AUDREN_PROGRAM_ID);
    let router_id = Keypair::new().pubkey();
    let hook_id = Keypair::new().pubkey();
    let mut svm = new_svm(program_id, Some(router_id), Some(hook_id));
    let prover = AudrenProver::from_canonical_pk();
    let payer = Keypair::new();
    let relayer = Keypair::new();
    let recipient = Keypair::new();
    svm.airdrop(&payer.pubkey(), 200_000_000_000).unwrap();
    svm.airdrop(&relayer.pubkey(), 50_000_000_000).unwrap();
    svm.warp_to_slot(2_000);

    // Measure InitPool, InitLane, OpenPage
    let cu_init_pool = expect_ok(
        send_v1(
            &mut svm,
            &payer,
            &[],
            &[to_svm_ix(&build_init_pool(
                program_id,
                payer.pubkey(),
                POOL_ID,
                ROOT_EPOCH_INTERVAL,
                2_000_000,
                500_000,
            ))],
            600_000,
        ),
        "CU: InitPool",
    );
    let mut cu_init_lane = 0u64;
    for l in 0u8..4u8 {
        cu_init_lane = cu_init_lane.max(expect_ok(
            send_v1(
                &mut svm,
                &payer,
                &[],
                &[to_svm_ix(&build_init_lane(program_id, payer.pubkey(), POOL_ID, l))],
                600_000,
            ),
            "CU: InitLane",
        ));
    }
    let (va, _) = derive_vault_auth_pda(&program_id, POOL_ID);
    let (esc0, _) = derive_escrow_pda(&program_id, POOL_ID, 0);
    svm.airdrop(&esc0, 2_000_000).unwrap();
    let vault_wsol = create_canonical_ata(&mut svm, &payer, va, wsol_mint_id(), spl_token_id());
    let alice = AudrenKeys::from_seed(&[0x81u8; 32]);
    let asset_wsol = asset_id_for_mint(None);

    // 1. Auto-OpenPage >= 90% lookahead on Lane 0: fill 86 leaves (memo_rem = 96 - 86 = 10 <= 10!)
    let mut cu_deposit_sol = 0u64;
    let mut lane0_note0 = None;
    let mut lane0_note1 = None;
    for i in 0u64..86u64 {
        let mut eph = [0x82u8; 32];
        eph[0] = (i & 0xff) as u8;
        let (tw, bl, memo) =
            encrypt_note_memo(&alice.view_pk, eph, 2_000_000, &WSOL_MINT).unwrap();
        if i == 0 {
            lane0_note0 = Some((tw, bl));
        } else if i == 1 {
            lane0_note1 = Some((tw, bl));
        }
        let cu = expect_ok(
            send_v1(
                &mut svm,
                &payer,
                &[],
                &[to_svm_ix(&build_deposit(
                    program_id,
                    payer.pubkey(),
                    POOL_ID,
                    wsol_mint_id(),
                    payer.pubkey(),
                    vault_wsol,
                    spl_token_id(),
                    0,
                    0,
                    0,
                    0,
                    None,
                    None,
                    true,
                    false,
                    2_000_000,
                    derive_stealth_owner(alice.spend_pk, tw),
                    bl,
                    &memo,
                    &[],
                ))],
                600_000,
            ),
            "fill Lane 0 to 86 leaves",
        );
        cu_deposit_sol = cu_deposit_sol.max(cu);
    }

    let memo1_pda = derive_memo_pda(&program_id, POOL_ID, 0, 1).0;
    assert!(svm.get_account(&memo1_pda).is_none());
    let mut existing_pages = BTreeSet::new();
    for pda in [
        derive_subtree_pda(&program_id, POOL_ID, 0, 0).0,
        audren_client::pda::derive_subroot_pda(&program_id, POOL_ID, 0, 0).0,
        derive_memo_pda(&program_id, POOL_ID, 0, 0).0,
        derive_nf_page_pda(&program_id, POOL_ID, 0, 0).0,
    ] {
        if svm.get_account(&pda).is_some_and(|a| !a.data.is_empty()) {
            existing_pages.insert(pda);
        }
    }
    let specs =
        plan_auto_open_pages(&program_id, POOL_ID, 0, 86, 0, 1, 0, &existing_pages).unwrap();
    assert_eq!(specs.len(), 1);
    assert_eq!(specs[0].page_kind, OPEN_PAGE_KIND_MEMO);
    assert_eq!(specs[0].page_seq, 1);

    // Prepend Auto-OpenPage(MEMO, 1) in the SAME Tx v1 as Deposit #86!
    // Verify LaneRentVault subsidizes 100% of MemoPage 1 rent!
    let lane0_rent_pda = derive_lane_rent_pda(&program_id, POOL_ID, 0).0;
    let rent_vault_before = svm.get_account(&lane0_rent_pda).unwrap().lamports;
    let memo_rent_needed = svm.minimum_balance_for_rent_exemption(MEMO_PAGE_LEN);
    assert!(
        rent_vault_before > memo_rent_needed,
        "LaneRentVault must have accumulated enough fees by leaf 86 to 100% subsidize MemoPage 1"
    );
    let payer_before = svm.get_balance(&payer.pubkey()).unwrap();
    let auto_ixs =
        build_auto_open_page_ixs(program_id, payer.pubkey(), POOL_ID, 0, 86, 0, 1, 0, &existing_pages)
            .unwrap();
    let (tw86, bl86, memo86) =
        encrypt_note_memo(&alice.view_pk, [0x86; 32], 2_000_000, &WSOL_MINT).unwrap();
    let mut tx_ixs: Vec<Instruction> = auto_ixs.iter().map(to_svm_ix).collect();
    tx_ixs.push(to_svm_ix(&build_deposit(
        program_id,
        payer.pubkey(),
        POOL_ID,
        wsol_mint_id(),
        payer.pubkey(),
        vault_wsol,
        spl_token_id(),
        0,
        0,
        0,
        0,
        None,
        None,
        true,
        false,
        2_000_000,
        derive_stealth_owner(alice.spend_pk, tw86),
        bl86,
        &memo86,
        &[],
    )));
    // H-1 regression checks at next_leaf = 86 (MemoPage 0 at 86/96 >= 90%, SubtreePage 0 at 86/256 < 90%):
    // 1. cur_seq + 2 (MemoPage 2) is unconditionally rejected with PageSeqOutOfRange (6029)
    expect_err_code(
        send_v1(
            &mut svm,
            &payer,
            &[],
            &[to_svm_ix(&build_open_page(
                program_id,
                payer.pubkey(),
                OPEN_PAGE_KIND_MEMO,
                POOL_ID,
                0,
                2,
                u64::MAX,
            ))],
            CU_LIMIT_OPEN_PAGE,
        ),
        6029,
        "H-1: OpenPage(MEMO, cur_seq+2) must fail with PageSeqOutOfRange (6029)",
    );
    // 2. SubtreePage 1 at 86/256 (< 230/256) is rejected with PageSeqOutOfRange (6029)
    expect_err_code(
        send_v1(
            &mut svm,
            &payer,
            &[],
            &[to_svm_ix(&build_open_page(
                program_id,
                payer.pubkey(),
                OPEN_PAGE_KIND_SUBTREE,
                POOL_ID,
                0,
                1,
                u64::MAX,
            ))],
            CU_LIMIT_OPEN_PAGE,
        ),
        6029,
        "H-1: OpenPage(SUBTREE, 1) below 230/256 must fail with PageSeqOutOfRange (6029)",
    );
    // 3. TOCTOU protection: if LaneRentVault is underfunded, proactive max_payer_deficit = 0 reverts
    //    cleanly with InsufficientVaultBalance (6017) without draining payer!
    {
        let (rv0_pda, _) = derive_lane_rent_pda(&program_id, POOL_ID, 0);
        let orig_rv = svm.get_account(&rv0_pda).unwrap();
        let mut drained_rv = orig_rv.clone();
        drained_rv.lamports =
            svm.minimum_balance_for_rent_exemption(audren_core::layout::SENTINEL_LEN);
        svm.set_account(rv0_pda, drained_rv).unwrap();
        let payer_pre_toctou = svm.get_balance(&payer.pubkey()).unwrap();
        expect_err_code(
            send_v1(
                &mut svm,
                &payer,
                &[],
                &[to_svm_ix(&build_open_page(
                    program_id,
                    payer.pubkey(),
                    OPEN_PAGE_KIND_MEMO,
                    POOL_ID,
                    0,
                    1,
                    0,
                ))],
                CU_LIMIT_OPEN_PAGE,
            ),
            6017,
            "H-1: OpenPage with max_payer_deficit=0 on drained LaneRentVault must fail with 6017",
        );
        let payer_post_toctou = svm.get_balance(&payer.pubkey()).unwrap();
        assert!(
            payer_pre_toctou.saturating_sub(payer_post_toctou) <= 10_000,
            "H-1: failed max_payer_deficit=0 OpenPage must not debit page rent from payer"
        );
        svm.set_account(rv0_pda, orig_rv).unwrap();
    }

    let cu_auto_dep = expect_ok(
        send_v1(
            &mut svm,
            &payer,
            &[],
            &tx_ixs,
            recommended_cu_limit_deposit(false, auto_ixs.len()),
        ),
        "Auto-OpenPage(MEMO, 1) + Deposit #86 in 1 Tx v1",
    );
    assert!(svm.get_account(&memo1_pda).is_some());
    let payer_after = svm.get_balance(&payer.pubkey()).unwrap();
    let payer_delta = payer_before - payer_after;
    assert!(
        payer_delta < 2_000_000 + 2_000_000 + 10_000,
        "payer must NOT pay MemoPage 1 rent ({memo_rent_needed}); actual delta={payer_delta}"
    );
    // Idempotent hit on already-open MemoPage 1 MUST succeed even with max_payer_deficit = 0
    expect_ok(
        send_v1(
            &mut svm,
            &payer,
            &[],
            &[to_svm_ix(&build_open_page(
                program_id,
                payer.pubkey(),
                OPEN_PAGE_KIND_MEMO,
                POOL_ID,
                0,
                1,
                0,
            ))],
            CU_LIMIT_OPEN_PAGE,
        ),
        "H-1: idempotent OpenPage(MEMO, 1) with max_payer_deficit=0 succeeds",
    );
    assert_eq!(CU_LIMIT_OPEN_PAGE, 40_000);
    assert_eq!(CU_LIMIT_TRANSACT_FULL_EXIT, 165_000);
    let mut cu_open_page = 0u64;

    // 2. Measure Classic SPL Deposit, Token-2022 TransferFee+TransferHook Deposit,
    //    Transact Private 2in/3out, Transact Withdraw SPL, Transact Withdraw WSOL Unwrap,
    //    Transact Full Exit (read-only roots), Transact Withdraw T22 Hook, and ExecViaEscrow!
    let usdc_mint = create_spl_mint(&mut svm, &payer, 6);
    let vault_usdc = create_canonical_ata(&mut svm, &payer, va, usdc_mint, spl_token_id());
    let payer_usdc = create_canonical_ata(&mut svm, &payer, payer.pubkey(), usdc_mint, spl_token_id());
    let recip_usdc = create_canonical_ata(&mut svm, &payer, recipient.pubkey(), usdc_mint, spl_token_id());
    let relayer_usdc = create_canonical_ata(&mut svm, &payer, relayer.pubkey(), usdc_mint, spl_token_id());
    mint_to(&mut svm, &payer, spl_token_id(), usdc_mint, payer_usdc, 200_000_000);

    let (tw_u, bl_u, memo_u) =
        encrypt_note_memo(&alice.view_pk, [0x91; 32], 50_000_000, &usdc_mint.to_bytes()).unwrap();
    let cu_deposit_spl = expect_ok(
        send_v1(
            &mut svm,
            &payer,
            &[],
            &[to_svm_ix(&build_deposit(
                program_id,
                payer.pubkey(),
                POOL_ID,
                usdc_mint,
                payer_usdc,
                vault_usdc,
                spl_token_id(),
                1,
                0,
                0,
                0,
                None,
                None,
                false,
                false,
                50_000_000,
                derive_stealth_owner(alice.spend_pk, tw_u),
                bl_u,
                &memo_u,
                &[],
            ))],
            600_000,
        ),
        "CU: Deposit SPL",
    );

    // Token-2022 TransferFee + TransferHook combined mint!
    let t22_fh_kp = Keypair::new();
    let fh_space = ExtensionType::try_calculate_account_len::<Mint>(&[
        ExtensionType::TransferFeeConfig,
        ExtensionType::TransferHook,
    ])
    .unwrap();
    let fh_rent = svm.minimum_balance_for_rent_exemption(fh_space);
    expect_ok(
        send_v1(
            &mut svm,
            &payer,
            &[&t22_fh_kp],
            &[
                sys_ix::create_account(
                    &payer.pubkey(),
                    &t22_fh_kp.pubkey(),
                    fh_rent,
                    fh_space as u64,
                    &token_2022_id(),
                ),
                transfer_fee_ix::initialize_transfer_fee_config(
                    &token_2022_id(),
                    &t22_fh_kp.pubkey(),
                    Some(&payer.pubkey()),
                    Some(&payer.pubkey()),
                    250,
                    50_000_000,
                )
                .unwrap(),
                transfer_hook_ix::initialize(
                    &token_2022_id(),
                    &t22_fh_kp.pubkey(),
                    Some(payer.pubkey()),
                    Some(hook_id),
                )
                .unwrap(),
                token_ix::initialize_mint(
                    &token_2022_id(),
                    &t22_fh_kp.pubkey(),
                    &payer.pubkey(),
                    None,
                    6,
                )
                .unwrap(),
            ],
            300_000,
        ),
        "create T22 TransferFee+TransferHook mint",
    );
    let fh_mint = t22_fh_kp.pubkey();
    let fh_extra = Address::find_program_address(&[b"extra-account-metas", fh_mint.as_ref()], &hook_id).0;
    let fh_state = Address::find_program_address(&[b"hook_state", fh_mint.as_ref()], &hook_id).0;
    expect_ok(
        send_v1(
            &mut svm,
            &payer,
            &[],
            &[Instruction {
                program_id: hook_id,
                accounts: vec![
                    AccountMeta::new(payer.pubkey(), true),
                    AccountMeta::new_readonly(fh_mint, false),
                    AccountMeta::new(fh_extra, false),
                    AccountMeta::new(fh_state, false),
                    AccountMeta::new_readonly(sys_program_id(), false),
                ],
                data: vec![0u8],
            }],
            200_000,
        ),
        "init T22 Fee+Hook extra metas",
    );
    let payer_fh = create_canonical_ata(&mut svm, &payer, payer.pubkey(), fh_mint, token_2022_id());
    let vault_fh = create_canonical_ata(&mut svm, &payer, va, fh_mint, token_2022_id());
    let recip_fh = create_canonical_ata(&mut svm, &payer, recipient.pubkey(), fh_mint, token_2022_id());
    let relayer_fh = create_canonical_ata(&mut svm, &payer, relayer.pubkey(), fh_mint, token_2022_id());
    mint_to(&mut svm, &payer, token_2022_id(), fh_mint, payer_fh, 100_000_000);
    let fh_metas = vec![
        AudrenAccountMeta::readonly(fh_extra, false),
        AudrenAccountMeta::writable(fh_state, false),
        AudrenAccountMeta::readonly(hook_id, false),
    ];
    let (tw_fh, bl_fh, memo_fh) =
        encrypt_note_memo(&alice.view_pk, [0x92; 32], 39_000_000, &fh_mint.to_bytes()).unwrap();
    let cu_deposit_t22_fh = expect_ok(
        send_v1(
            &mut svm,
            &payer,
            &[],
            &[to_svm_ix(&build_deposit(
                program_id,
                payer.pubkey(),
                POOL_ID,
                fh_mint,
                payer_fh,
                vault_fh,
                token_2022_id(),
                2,
                0,
                0,
                0,
                None,
                None,
                false,
                false,
                40_000_000,
                derive_stealth_owner(alice.spend_pk, tw_fh),
                bl_fh,
                &memo_fh,
                &fh_metas,
            ))],
            600_000,
        ),
        "CU: Deposit T22 Fee+Hook",
    );

    // Transact Private 2in/3out (worst-case 2 nullifiers + 3 outputs!)
    let (tw0, bl0) = lane0_note0.unwrap();
    let (tw1, bl1) = lane0_note1.unwrap();
    let (paths_2in, rk_p, ri_p, sr_p) = reconstruct_witness_for_notes(
        |a| svm.get_account(a).map(|x| x.data),
        &program_id,
        POOL_ID,
        &[(0, 0), (0, 1)],
        audren_client::scanner::WitnessOptions {
            privacy_mode: audren_client::scanner::SyncPrivacyMode::Strict,
            nk: Some(alice.full_viewing_key().nk),
            decoy_epoch_bucket: None,
        },
    )
    .unwrap();
    let (tw_o0, bl_o0, memo_o0) =
        encrypt_note_memo(&alice.view_pk, [0xA1; 32], 1_500_000, &WSOL_MINT).unwrap();
    let (tw_o1, bl_o1, memo_o1) =
        encrypt_note_memo(&alice.view_pk, [0xA2; 32], 1_500_000, &WSOL_MINT).unwrap();
    let (tw_o2, bl_o2, memo_o2) =
        encrypt_note_memo(&alice.view_pk, [0xA3; 32], 1_000_000, &WSOL_MINT).unwrap();
    let mut memos_3 = Vec::with_capacity(318);
    memos_3.extend_from_slice(&memo_o0);
    memos_3.extend_from_slice(&memo_o1);
    memos_3.extend_from_slice(&memo_o2);
    let ctx_2in3out = compute_transact_ctx_hash(
        &program_id,
        POOL_ID,
        VK_ID_DEFAULT,
        3,
        0b111,
        ASSET_MODE_PRIVATE,
        false,
        None,
        None,
        &[0u8; 32],
        0,
        0,
        &memos_3,
    );
    let b_2in3out = prover.build_and_prove(
        sr_p,
        asset_wsol,
        Fr::from(0u64),
        0,
        0,
        ctx_2in3out,
        false,
        [
            JoinSplitInputWitness {
                spend_sk: alice.spend_sk,
                tweak: tw0,
                asset_id: asset_wsol,
                amount: 2_000_000,
                blinding: bl0,
                is_dummy: false,
                merkle_path: paths_2in[0].clone(),
            },
            JoinSplitInputWitness {
                spend_sk: alice.spend_sk,
                tweak: tw1,
                asset_id: asset_wsol,
                amount: 2_000_000,
                blinding: bl1,
                is_dummy: false,
                merkle_path: paths_2in[1].clone(),
            },
        ],
        [
            JoinSplitOutputWitness {
                stealth_owner: derive_stealth_owner(alice.spend_pk, tw_o0),
                asset_id: asset_wsol,
                amount: 1_500_000,
                blinding: bl_o0,
            },
            JoinSplitOutputWitness {
                stealth_owner: derive_stealth_owner(alice.spend_pk, tw_o1),
                asset_id: asset_wsol,
                amount: 1_500_000,
                blinding: bl_o1,
            },
            JoinSplitOutputWitness {
                stealth_owner: derive_stealth_owner(alice.spend_pk, tw_o2),
                asset_id: asset_wsol,
                amount: 1_000_000,
                blinding: bl_o2,
            },
        ],
        [0xA4; 32],
    );
    let cu_transact_2in3out = expect_ok(
        send_v1(
            &mut svm,
            &relayer,
            &[],
            &[to_svm_ix(&build_transact(
                program_id,
                relayer.pubkey(),
                POOL_ID,
                VK_ID_DEFAULT,
                rk_p,
                ri_p,
                3,
                0,
                0,
                0,
                0,
                0b111,
                ASSET_MODE_PRIVATE,
                false,
                None,
                (None, None, None),
                &b_2in3out.proof_192,
                &b_2in3out.nf0,
                &b_2in3out.nf1,
                &b_2in3out.cm0,
                &b_2in3out.cm1,
                &b_2in3out.cm2,
                0,
                0,
                relayer.pubkey(),
                relayer.pubkey(),
                &memos_3,
                &[],
            ))],
            600_000,
        ),
        "CU: Transact Private 2in/3out",
    );

    // Transact Withdraw SPL (partial 1in/1out + relayer fee)
    let (path_u, rk_u, ri_u, sr_u) = reconstruct_witness_with(
        |a| svm.get_account(a).map(|x| x.data),
        &program_id,
        POOL_ID,
        1,
        0,
        alice.full_viewing_key().nk,
    )
    .unwrap();
    let asset_usdc = asset_id_for_mint(Some(&usdc_mint));
    let (tw_uc, bl_uc, memo_uc) =
        encrypt_note_memo(&alice.view_pk, [0xA5; 32], 20_000_000, &usdc_mint.to_bytes()).unwrap();
    let ctx_wd_spl = compute_transact_ctx_hash(
        &program_id,
        POOL_ID,
        VK_ID_DEFAULT,
        1,
        0b001,
        ASSET_MODE_PUBLIC,
        false,
        Some(&recip_usdc),
        Some(&relayer_usdc),
        &fr_to_be_bytes(&asset_usdc),
        28_000_000,
        2_000_000,
        &memo_uc,
    );
    let b_wd_spl = prover.build_and_prove(
        sr_u,
        asset_usdc,
        asset_usdc,
        28_000_000,
        2_000_000,
        ctx_wd_spl,
        true,
        [
            JoinSplitInputWitness {
                spend_sk: alice.spend_sk,
                tweak: tw_u,
                asset_id: asset_usdc,
                amount: 50_000_000,
                blinding: bl_u,
                is_dummy: false,
                merkle_path: path_u,
            },
            JoinSplitInputWitness {
                spend_sk: alice.spend_sk,
                tweak: Fr::from(0u64),
                asset_id: asset_usdc,
                amount: 0,
                blinding: Fr::from(41u64),
                is_dummy: true,
                merkle_path: MerklePath4Ary::default(),
            },
        ],
        [
            JoinSplitOutputWitness {
                stealth_owner: derive_stealth_owner(alice.spend_pk, tw_uc),
                asset_id: asset_usdc,
                amount: 20_000_000,
                blinding: bl_uc,
            },
            JoinSplitOutputWitness::dummy(asset_usdc, Fr::from(2u64)),
            JoinSplitOutputWitness::dummy(asset_usdc, Fr::from(3u64)),
        ],
        [0xA6; 32],
    );
    let cu_transact_wd_spl = expect_ok(
        send_v1(
            &mut svm,
            &relayer,
            &[],
            &[to_svm_ix(&build_transact(
                program_id,
                relayer.pubkey(),
                POOL_ID,
                VK_ID_DEFAULT,
                rk_u,
                ri_u,
                1,
                0,
                0,
                0,
                0,
                0b001,
                ASSET_MODE_PUBLIC,
                false,
                Some((usdc_mint, vault_usdc, spl_token_id())),
                (None, None, None),
                &b_wd_spl.proof_192,
                &b_wd_spl.nf0,
                &b_wd_spl.nf1,
                &b_wd_spl.cm0,
                &b_wd_spl.cm1,
                &b_wd_spl.cm2,
                28_000_000,
                2_000_000,
                recip_usdc,
                relayer_usdc,
                &memo_uc,
                &[],
            ))],
            600_000,
        ),
        "CU: Transact Withdraw SPL",
    );

    // Transact Withdraw WSOL Unwrap (partial 1in/1out + relayer fee)
    let (path_uw, rk_uw, ri_uw, sr_uw) = reconstruct_witness_with(
        |a| svm.get_account(a).map(|x| x.data),
        &program_id,
        POOL_ID,
        3,
        0,
        alice.full_viewing_key().nk,
    )
    .unwrap();
    let (tw_uwc, bl_uwc, memo_uwc) =
        encrypt_note_memo(&alice.view_pk, [0xA7; 32], 500_000, &WSOL_MINT).unwrap();
    let ctx_wd_uw = compute_transact_ctx_hash(
        &program_id,
        POOL_ID,
        VK_ID_DEFAULT,
        3,
        0b001,
        ASSET_MODE_PUBLIC,
        true,
        Some(&recipient.pubkey()),
        Some(&relayer.pubkey()),
        &fr_to_be_bytes(&asset_wsol),
        900_000,
        100_000,
        &memo_uwc,
    );
    let b_wd_uw = prover.build_and_prove(
        sr_uw,
        asset_wsol,
        asset_wsol,
        900_000,
        100_000,
        ctx_wd_uw,
        true,
        [
            JoinSplitInputWitness {
                spend_sk: alice.spend_sk,
                tweak: tw_o0,
                asset_id: asset_wsol,
                amount: 1_500_000,
                blinding: bl_o0,
                is_dummy: false,
                merkle_path: path_uw,
            },
            JoinSplitInputWitness {
                spend_sk: alice.spend_sk,
                tweak: Fr::from(0u64),
                asset_id: asset_wsol,
                amount: 0,
                blinding: Fr::from(42u64),
                is_dummy: true,
                merkle_path: MerklePath4Ary::default(),
            },
        ],
        [
            JoinSplitOutputWitness {
                stealth_owner: derive_stealth_owner(alice.spend_pk, tw_uwc),
                asset_id: asset_wsol,
                amount: 500_000,
                blinding: bl_uwc,
            },
            JoinSplitOutputWitness::dummy(asset_wsol, Fr::from(2u64)),
            JoinSplitOutputWitness::dummy(asset_wsol, Fr::from(3u64)),
        ],
        [0xA8; 32],
    );
    let cu_transact_wd_unwrap = expect_ok(
        send_v1(
            &mut svm,
            &relayer,
            &[],
            &[to_svm_ix(&build_transact(
                program_id,
                relayer.pubkey(),
                POOL_ID,
                VK_ID_DEFAULT,
                rk_uw,
                ri_uw,
                3,
                0,
                0,
                0,
                0,
                0b001,
                ASSET_MODE_PUBLIC,
                true,
                Some((wsol_mint_id(), vault_wsol, spl_token_id())),
                (None, None, None),
                &b_wd_uw.proof_192,
                &b_wd_uw.nf0,
                &b_wd_uw.nf1,
                &b_wd_uw.cm0,
                &b_wd_uw.cm1,
                &b_wd_uw.cm2,
                900_000,
                100_000,
                recipient.pubkey(),
                relayer.pubkey(),
                &memo_uwc,
                &[],
            ))],
            600_000,
        ),
        "CU: Transact Withdraw WSOL Unwrap",
    );

    // Transact Full Exit (output_mask == 0, READ-ONLY roots_acc)
    let (path_fe, rk_fe, ri_fe, sr_fe) = reconstruct_witness_with(
        |a| svm.get_account(a).map(|x| x.data),
        &program_id,
        POOL_ID,
        3,
        1,
        alice.full_viewing_key().nk,
    )
    .unwrap();
    let ctx_fe = compute_transact_ctx_hash(
        &program_id,
        POOL_ID,
        VK_ID_DEFAULT,
        3,
        0,
        ASSET_MODE_PUBLIC,
        true,
        Some(&recipient.pubkey()),
        Some(&relayer.pubkey()),
        &fr_to_be_bytes(&asset_wsol),
        1_400_000,
        100_000,
        &[],
    );
    let b_fe = prover.build_and_prove(
        sr_fe,
        asset_wsol,
        asset_wsol,
        1_400_000,
        100_000,
        ctx_fe,
        true,
        [
            JoinSplitInputWitness {
                spend_sk: alice.spend_sk,
                tweak: tw_o1,
                asset_id: asset_wsol,
                amount: 1_500_000,
                blinding: bl_o1,
                is_dummy: false,
                merkle_path: path_fe,
            },
            JoinSplitInputWitness {
                spend_sk: alice.spend_sk,
                tweak: Fr::from(0u64),
                asset_id: asset_wsol,
                amount: 0,
                blinding: Fr::from(43u64),
                is_dummy: true,
                merkle_path: MerklePath4Ary::default(),
            },
        ],
        [
            JoinSplitOutputWitness::dummy(asset_wsol, Fr::from(1u64)),
            JoinSplitOutputWitness::dummy(asset_wsol, Fr::from(2u64)),
            JoinSplitOutputWitness::dummy(asset_wsol, Fr::from(3u64)),
        ],
        [0xA9; 32],
    );
    let cu_transact_full_exit = expect_ok(
        send_v1(
            &mut svm,
            &relayer,
            &[],
            &[to_svm_ix(&build_transact(
                program_id,
                relayer.pubkey(),
                POOL_ID,
                VK_ID_DEFAULT,
                rk_fe,
                ri_fe,
                3,
                0,
                0,
                0,
                0,
                0,
                ASSET_MODE_PUBLIC,
                true,
                Some((wsol_mint_id(), vault_wsol, spl_token_id())),
                (None, None, None),
                &b_fe.proof_192,
                &b_fe.nf0,
                &b_fe.nf1,
                &b_fe.cm0,
                &b_fe.cm1,
                &b_fe.cm2,
                1_400_000,
                100_000,
                recipient.pubkey(),
                relayer.pubkey(),
                &[],
                &[],
            ))],
            600_000,
        ),
        "CU: Transact Full Exit read-only roots",
    );

    // Transact Withdraw T22 TransferFee + TransferHook
    let (path_fh, rk_fh, ri_fh, sr_fh) = reconstruct_witness_with(
        |a| svm.get_account(a).map(|x| x.data),
        &program_id,
        POOL_ID,
        2,
        0,
        alice.full_viewing_key().nk,
    )
    .unwrap();
    let asset_fh = asset_id_for_mint(Some(&fh_mint));
    let ctx_fh = compute_transact_ctx_hash(
        &program_id,
        POOL_ID,
        VK_ID_DEFAULT,
        2,
        0,
        ASSET_MODE_PUBLIC,
        false,
        Some(&recip_fh),
        Some(&relayer_fh),
        &fr_to_be_bytes(&asset_fh),
        35_000_000,
        4_000_000,
        &[],
    );
    let b_fh = prover.build_and_prove(
        sr_fh,
        asset_fh,
        asset_fh,
        35_000_000,
        4_000_000,
        ctx_fh,
        true,
        [
            JoinSplitInputWitness {
                spend_sk: alice.spend_sk,
                tweak: tw_fh,
                asset_id: asset_fh,
                amount: 39_000_000,
                blinding: bl_fh,
                is_dummy: false,
                merkle_path: path_fh,
            },
            JoinSplitInputWitness {
                spend_sk: alice.spend_sk,
                tweak: Fr::from(0u64),
                asset_id: asset_fh,
                amount: 0,
                blinding: Fr::from(44u64),
                is_dummy: true,
                merkle_path: MerklePath4Ary::default(),
            },
        ],
        [
            JoinSplitOutputWitness::dummy(asset_fh, Fr::from(1u64)),
            JoinSplitOutputWitness::dummy(asset_fh, Fr::from(2u64)),
            JoinSplitOutputWitness::dummy(asset_fh, Fr::from(3u64)),
        ],
        [0xAA; 32],
    );
    let cu_transact_wd_hook = expect_ok(
        send_v1(
            &mut svm,
            &relayer,
            &[],
            &[to_svm_ix(&build_transact(
                program_id,
                relayer.pubkey(),
                POOL_ID,
                VK_ID_DEFAULT,
                rk_fh,
                ri_fh,
                2,
                0,
                0,
                0,
                0,
                0,
                ASSET_MODE_PUBLIC,
                false,
                Some((fh_mint, vault_fh, token_2022_id())),
                (None, None, None),
                &b_fh.proof_192,
                &b_fh.nf0,
                &b_fh.nf1,
                &b_fh.cm0,
                &b_fh.cm1,
                &b_fh.cm2,
                35_000_000,
                4_000_000,
                recip_fh,
                relayer_fh,
                &[],
                &fh_metas,
            ))],
            600_000,
        ),
        "CU: Transact Withdraw T22 Hook",
    );

    // ExecViaEscrow (WSOL -> SPL USDC via mock router)
    let dex_pool = dex_pool_pda(&router_id);
    expect_ok(
        send_v1(
            &mut svm,
            &payer,
            &[],
            &[dex_init_ix(router_id, payer.pubkey(), 10_000, 10_000_000_000)],
            200_000,
        ),
        "init mock router for CU bench",
    );
    let esc0_wsol = create_canonical_ata(&mut svm, &payer, esc0, wsol_mint_id(), spl_token_id());
    let dex_wsol = create_canonical_ata(&mut svm, &payer, dex_pool, wsol_mint_id(), spl_token_id());
    let esc0_usdc = create_canonical_ata(&mut svm, &payer, esc0, usdc_mint, spl_token_id());
    let dex_usdc = create_canonical_ata(&mut svm, &payer, dex_pool, usdc_mint, spl_token_id());
    mint_to(&mut svm, &payer, spl_token_id(), usdc_mint, dex_usdc, 50_000_000);

    let (path_ex, rk_ex, ri_ex, sr_ex) = reconstruct_witness_with(
        |a| svm.get_account(a).map(|x| x.data),
        &program_id,
        POOL_ID,
        3,
        2,
        alice.full_viewing_key().nk,
    )
    .unwrap();
    let (dtw, dbl, dhead, dmask) = prepare_dynamic_note_memo(&alice.view_pk, [0xAB; 32]).unwrap();
    let ost = fr_to_be_bytes(&derive_stealth_owner(alice.spend_pk, dtw));
    let obl = fr_to_be_bytes(&dbl);
    let swap_data = dex_swap_spl_to_spl_data(0, 1_000_000, 1_000_000, 9, 6);
    let swap_accs = vec![
        AudrenAccountMeta::writable(esc0, false),
        AudrenAccountMeta::writable(esc0_wsol, false),
        AudrenAccountMeta::writable(dex_wsol, false),
        AudrenAccountMeta::writable(dex_pool, false),
        AudrenAccountMeta::writable(dex_usdc, false),
        AudrenAccountMeta::writable(esc0_usdc, false),
        AudrenAccountMeta::readonly(wsol_mint_id(), false),
        AudrenAccountMeta::readonly(usdc_mint, false),
        AudrenAccountMeta::readonly(spl_token_id(), false),
        AudrenAccountMeta::readonly(spl_token_id(), false),
    ];
    let ctx_ex = compute_exec_ctx_hash(
        &program_id,
        POOL_ID,
        VK_ID_DEFAULT,
        3,
        0,
        0,
        false,
        &asset_id_bytes_for_mint(None),
        1_000_000,
        0,
        None,
        &fr_to_be_bytes(&asset_usdc),
        1_000_000,
        &router_id,
        &swap_accs,
        &[],
        &ost,
        &obl,
        &dhead,
        &dmask,
        &swap_data,
        &[],
    );
    let b_ex = prover.build_and_prove(
        sr_ex,
        asset_wsol,
        asset_wsol,
        1_000_000,
        0,
        ctx_ex,
        true,
        [
            JoinSplitInputWitness {
                spend_sk: alice.spend_sk,
                tweak: tw_o2,
                asset_id: asset_wsol,
                amount: 1_000_000,
                blinding: bl_o2,
                is_dummy: false,
                merkle_path: path_ex,
            },
            JoinSplitInputWitness {
                spend_sk: alice.spend_sk,
                tweak: Fr::from(0u64),
                asset_id: asset_wsol,
                amount: 0,
                blinding: Fr::from(45u64),
                is_dummy: true,
                merkle_path: MerklePath4Ary::default(),
            },
        ],
        [
            JoinSplitOutputWitness::dummy(asset_wsol, Fr::from(1u64)),
            JoinSplitOutputWitness::dummy(asset_wsol, Fr::from(2u64)),
            JoinSplitOutputWitness::dummy(asset_wsol, Fr::from(3u64)),
        ],
        [0xAC; 32],
    );
    let cu_exec = expect_ok(
        send_v1(
            &mut svm,
            &relayer,
            &[],
            &[to_svm_ix(&build_exec_via_escrow(
                program_id,
                relayer.pubkey(),
                POOL_ID,
                VK_ID_DEFAULT,
                rk_ex,
                ri_ex,
                3,
                0,
                0,
                0,
                0,
                0,
                0,
                false,
                (wsol_mint_id(), vault_wsol, esc0_wsol, spl_token_id()),
                (usdc_mint, vault_usdc, esc0_usdc, spl_token_id()),
                0,
                None,
                (None, None, None),
                &b_ex.proof_192,
                &b_ex.nf0,
                &b_ex.nf1,
                &b_ex.cm0,
                &b_ex.cm1,
                &b_ex.cm2,
                1_000_000,
                1_000_000,
                &ost,
                &obl,
                &dhead,
                &dmask,
                router_id,
                &swap_data,
                swap_accs,
                &[],
                &[],
            ))],
            600_000,
        ),
        "CU: ExecViaEscrow",
    );

    // Also measure worst-case 256-leaf SubtreePage seal boundary Deposit (leaf 255 -> 256)
    // and worst-case 2in/2out Withdraw WSOL Unwrap + 2in/2out Withdraw SPL + 2in/2out T22 Hook!
    let mut lane0_note_a = None;
    let mut lane0_note_b = None;
    let mut lane0_note_c = None;
    let mut lane0_note_d = None;
    let mut lane0_note_e = None;
    let mut lane0_note_f = None;
    let mut lane0_note_g = None;
    let mut lane0_note_h = None;
    let mut lane0_note_i = None;
    let mut lane0_note_j = None;
    let mut cu_deposit_sol_seal_256 = 0u64;
    for i in 87u64..256u64 {
        if i == 182 {
            // Standalone OpenPage CU measurement at >=90% MemoPage 1 occupancy (182 % 96 == 86)
            cu_open_page = expect_ok(
                send_v1(
                    &mut svm,
                    &payer,
                    &[],
                    &[to_svm_ix(&build_open_page(
                        program_id,
                        payer.pubkey(),
                        OPEN_PAGE_KIND_MEMO,
                        POOL_ID,
                        0,
                        2,
                        u64::MAX,
                    ))],
                    CU_LIMIT_OPEN_PAGE,
                ),
                "CU: OpenPage(MEMO, 2) at >=90% occupancy",
            );
        }
        if i == 230 {
            expect_ok(
                send_v1(
                    &mut svm,
                    &payer,
                    &[],
                    &[to_svm_ix(&build_open_page(
                        program_id,
                        payer.pubkey(),
                        OPEN_PAGE_KIND_SUBTREE,
                        POOL_ID,
                        0,
                        1,
                        u64::MAX,
                    ))],
                    CU_LIMIT_OPEN_PAGE,
                ),
                "OpenPage(SUBTREE, 1) at >=90% occupancy (230/256)",
            );
        }
        let mut eph = [0xD0u8; 32];
        eph[0] = (i & 0xff) as u8;
        eph[1] = (i >> 8) as u8;
        let (tw, bl, memo) =
            encrypt_note_memo(&alice.view_pk, eph, 2_000_000, &WSOL_MINT).unwrap();
        match i {
            100 => lane0_note_a = Some((i, tw, bl)),
            101 => lane0_note_b = Some((i, tw, bl)),
            102 => lane0_note_c = Some((i, tw, bl)),
            103 => lane0_note_d = Some((i, tw, bl)),
            104 => lane0_note_e = Some((i, tw, bl)),
            105 => lane0_note_f = Some((i, tw, bl)),
            106 => lane0_note_g = Some((i, tw, bl)),
            107 => lane0_note_h = Some((i, tw, bl)),
            108 => lane0_note_i = Some((i, tw, bl)),
            109 => lane0_note_j = Some((i, tw, bl)),
            _ => {}
        }
        let sub_seq = i / (SUBTREE_LEAVES as u64);
        let memo_seq = i / (MEMO_NOTES_PER_PAGE as u64);
        let cu = expect_ok(
            send_v1(
                &mut svm,
                &payer,
                &[],
                &[to_svm_ix(&build_deposit(
                    program_id,
                    payer.pubkey(),
                    POOL_ID,
                    wsol_mint_id(),
                    payer.pubkey(),
                    vault_wsol,
                    spl_token_id(),
                    0,
                    sub_seq,
                    0,
                    memo_seq,
                    None,
                    None,
                    true,
                    false,
                    2_000_000,
                    derive_stealth_owner(alice.spend_pk, tw),
                    bl,
                    &memo,
                    &[],
                ))],
                600_000,
            ),
            "fill Lane 0 to 256-leaf seal boundary",
        );
        if i == 255 {
            cu_deposit_sol_seal_256 = cu;
        }
    }

    // Worst-case Transact Withdraw WSOL Unwrap (2in/2out + relayer fee)
    let ((la_idx, tw_la, bl_la), (lb_idx, tw_lb, bl_lb)) =
        (lane0_note_a.unwrap(), lane0_note_b.unwrap());
    let (paths_uw2, rk_uw2, ri_uw2, sr_uw2) = reconstruct_witness_for_notes(
        |a| svm.get_account(a).map(|x| x.data),
        &program_id,
        POOL_ID,
        &[(0, la_idx), (0, lb_idx)],
        audren_client::scanner::WitnessOptions {
            privacy_mode: audren_client::scanner::SyncPrivacyMode::Strict,
            nk: Some(alice.full_viewing_key().nk),
            decoy_epoch_bucket: None,
        },
    )
    .unwrap();
    let (tw_u2a, bl_u2a, memo_u2a) =
        encrypt_note_memo(&alice.view_pk, [0xD1; 32], 1_000_000, &WSOL_MINT).unwrap();
    let (tw_u2b, bl_u2b, memo_u2b) =
        encrypt_note_memo(&alice.view_pk, [0xD2; 32], 1_000_000, &WSOL_MINT).unwrap();
    let mut memos_u2 = Vec::with_capacity(212);
    memos_u2.extend_from_slice(&memo_u2a);
    memos_u2.extend_from_slice(&memo_u2b);
    let ctx_uw2 = compute_transact_ctx_hash(
        &program_id,
        POOL_ID,
        VK_ID_DEFAULT,
        3,
        0b011,
        ASSET_MODE_PUBLIC,
        true,
        Some(&recipient.pubkey()),
        Some(&relayer.pubkey()),
        &fr_to_be_bytes(&asset_wsol),
        1_800_000,
        200_000,
        &memos_u2,
    );
    let b_uw2 = prover.build_and_prove(
        sr_uw2,
        asset_wsol,
        asset_wsol,
        1_800_000,
        200_000,
        ctx_uw2,
        false,
        [
            JoinSplitInputWitness {
                spend_sk: alice.spend_sk,
                tweak: tw_la,
                asset_id: asset_wsol,
                amount: 2_000_000,
                blinding: bl_la,
                is_dummy: false,
                merkle_path: paths_uw2[0].clone(),
            },
            JoinSplitInputWitness {
                spend_sk: alice.spend_sk,
                tweak: tw_lb,
                asset_id: asset_wsol,
                amount: 2_000_000,
                blinding: bl_lb,
                is_dummy: false,
                merkle_path: paths_uw2[1].clone(),
            },
        ],
        [
            JoinSplitOutputWitness {
                stealth_owner: derive_stealth_owner(alice.spend_pk, tw_u2a),
                asset_id: asset_wsol,
                amount: 1_000_000,
                blinding: bl_u2a,
            },
            JoinSplitOutputWitness {
                stealth_owner: derive_stealth_owner(alice.spend_pk, tw_u2b),
                asset_id: asset_wsol,
                amount: 1_000_000,
                blinding: bl_u2b,
            },
            JoinSplitOutputWitness::dummy(asset_wsol, Fr::from(3u64)),
        ],
        [0xD3; 32],
    );
    let cu_transact_wd_unwrap_2in2out = expect_ok(
        send_v1(
            &mut svm,
            &relayer,
            &[],
            &[to_svm_ix(&build_transact(
                program_id,
                relayer.pubkey(),
                POOL_ID,
                VK_ID_DEFAULT,
                rk_uw2,
                ri_uw2,
                3,
                0,
                0,
                0,
                0,
                0b011,
                ASSET_MODE_PUBLIC,
                true,
                Some((wsol_mint_id(), vault_wsol, spl_token_id())),
                (None, None, None),
                &b_uw2.proof_192,
                &b_uw2.nf0,
                &b_uw2.nf1,
                &b_uw2.cm0,
                &b_uw2.cm1,
                &b_uw2.cm2,
                1_800_000,
                200_000,
                recipient.pubkey(),
                relayer.pubkey(),
                &memos_u2,
                &[],
            ))],
            600_000,
        ),
        "CU: Transact Withdraw WSOL Unwrap 2in/2out",
    );

    // Worst-case Transact Withdraw WSOL Unwrap (2in/3out, output_mask = 0b111, DISTINCT fee_recipient != payer)
    let fee_treasury = Keypair::new();
    svm.airdrop(&fee_treasury.pubkey(), 1_000_000).unwrap();
    let recip_bal_before_3o = svm.get_balance(&recipient.pubkey()).unwrap();
    let fee_bal_before_3o = svm.get_balance(&fee_treasury.pubkey()).unwrap();
    let ((lc_idx, tw_lc, bl_lc), (ld_idx, tw_ld, bl_ld)) =
        (lane0_note_c.unwrap(), lane0_note_d.unwrap());
    let (paths_uw3, rk_uw3, ri_uw3, sr_uw3) = reconstruct_witness_for_notes(
        |a| svm.get_account(a).map(|x| x.data),
        &program_id,
        POOL_ID,
        &[(0, lc_idx), (0, ld_idx)],
        audren_client::scanner::WitnessOptions {
            privacy_mode: audren_client::scanner::SyncPrivacyMode::Strict,
            nk: Some(alice.full_viewing_key().nk),
            decoy_epoch_bucket: None,
        },
    )
    .unwrap();
    let (tw_u3a, bl_u3a, memo_u3a) =
        encrypt_note_memo(&alice.view_pk, [0xE1; 32], 1_000_000, &WSOL_MINT).unwrap();
    let (tw_u3b, bl_u3b, memo_u3b) =
        encrypt_note_memo(&alice.view_pk, [0xE2; 32], 1_000_000, &WSOL_MINT).unwrap();
    let (tw_u3c, bl_u3c, memo_u3c) =
        encrypt_note_memo(&alice.view_pk, [0xE3; 32], 800_000, &WSOL_MINT).unwrap();
    let mut memos_u3 = Vec::with_capacity(318);
    memos_u3.extend_from_slice(&memo_u3a);
    memos_u3.extend_from_slice(&memo_u3b);
    memos_u3.extend_from_slice(&memo_u3c);
    let ctx_uw3 = compute_transact_ctx_hash(
        &program_id,
        POOL_ID,
        VK_ID_DEFAULT,
        3,
        0b111,
        ASSET_MODE_PUBLIC,
        true,
        Some(&recipient.pubkey()),
        Some(&fee_treasury.pubkey()),
        &fr_to_be_bytes(&asset_wsol),
        1_000_000,
        200_000,
        &memos_u3,
    );
    let b_uw3 = prover.build_and_prove(
        sr_uw3,
        asset_wsol,
        asset_wsol,
        1_000_000,
        200_000,
        ctx_uw3,
        false,
        [
            JoinSplitInputWitness {
                spend_sk: alice.spend_sk,
                tweak: tw_lc,
                asset_id: asset_wsol,
                amount: 2_000_000,
                blinding: bl_lc,
                is_dummy: false,
                merkle_path: paths_uw3[0].clone(),
            },
            JoinSplitInputWitness {
                spend_sk: alice.spend_sk,
                tweak: tw_ld,
                asset_id: asset_wsol,
                amount: 2_000_000,
                blinding: bl_ld,
                is_dummy: false,
                merkle_path: paths_uw3[1].clone(),
            },
        ],
        [
            JoinSplitOutputWitness {
                stealth_owner: derive_stealth_owner(alice.spend_pk, tw_u3a),
                asset_id: asset_wsol,
                amount: 1_000_000,
                blinding: bl_u3a,
            },
            JoinSplitOutputWitness {
                stealth_owner: derive_stealth_owner(alice.spend_pk, tw_u3b),
                asset_id: asset_wsol,
                amount: 1_000_000,
                blinding: bl_u3b,
            },
            JoinSplitOutputWitness {
                stealth_owner: derive_stealth_owner(alice.spend_pk, tw_u3c),
                asset_id: asset_wsol,
                amount: 800_000,
                blinding: bl_u3c,
            },
        ],
        [0xE4; 32],
    );
    let cu_transact_wd_unwrap_2in3out_fee = expect_ok(
        send_v1(
            &mut svm,
            &relayer,
            &[],
            &[to_svm_ix(&build_transact(
                program_id,
                relayer.pubkey(),
                POOL_ID,
                VK_ID_DEFAULT,
                rk_uw3,
                ri_uw3,
                3,
                0,
                0,
                0,
                0,
                0b111,
                ASSET_MODE_PUBLIC,
                true,
                Some((wsol_mint_id(), vault_wsol, spl_token_id())),
                (None, None, None),
                &b_uw3.proof_192,
                &b_uw3.nf0,
                &b_uw3.nf1,
                &b_uw3.cm0,
                &b_uw3.cm1,
                &b_uw3.cm2,
                1_000_000,
                200_000,
                recipient.pubkey(),
                fee_treasury.pubkey(),
                &memos_u3,
                &[],
            ))],
            600_000,
        ),
        "CU: Transact Withdraw WSOL Unwrap 2in/3out + distinct fee_recipient",
    );
    assert_eq!(
        svm.get_balance(&recipient.pubkey()).unwrap(),
        recip_bal_before_3o + 1_000_000
    );
    assert_eq!(
        svm.get_balance(&fee_treasury.pubkey()).unwrap(),
        fee_bal_before_3o + 200_000
    );

    // Worst-case Transact Full Exit WSOL Unwrap (2in/0out, READ-ONLY roots, DISTINCT fee_recipient != payer)
    let recip_bal_before_fe2 = svm.get_balance(&recipient.pubkey()).unwrap();
    let fee_bal_before_fe2 = svm.get_balance(&fee_treasury.pubkey()).unwrap();
    let ((li_idx, tw_li, bl_li), (lj_idx, tw_lj, bl_lj)) =
        (lane0_note_i.unwrap(), lane0_note_j.unwrap());
    let (paths_fe_wsol2, rk_few2, ri_few2, sr_few2) = reconstruct_witness_for_notes(
        |a| svm.get_account(a).map(|x| x.data),
        &program_id,
        POOL_ID,
        &[(0, li_idx), (0, lj_idx)],
        audren_client::scanner::WitnessOptions {
            privacy_mode: audren_client::scanner::SyncPrivacyMode::Strict,
            nk: Some(alice.full_viewing_key().nk),
            decoy_epoch_bucket: None,
        },
    )
    .unwrap();
    let ctx_few2 = compute_transact_ctx_hash(
        &program_id,
        POOL_ID,
        VK_ID_DEFAULT,
        3,
        0,
        ASSET_MODE_PUBLIC,
        true,
        Some(&recipient.pubkey()),
        Some(&fee_treasury.pubkey()),
        &fr_to_be_bytes(&asset_wsol),
        3_800_000,
        200_000,
        &[],
    );
    let b_few2 = prover.build_and_prove(
        sr_few2,
        asset_wsol,
        asset_wsol,
        3_800_000,
        200_000,
        ctx_few2,
        false,
        [
            JoinSplitInputWitness {
                spend_sk: alice.spend_sk,
                tweak: tw_li,
                asset_id: asset_wsol,
                amount: 2_000_000,
                blinding: bl_li,
                is_dummy: false,
                merkle_path: paths_fe_wsol2[0].clone(),
            },
            JoinSplitInputWitness {
                spend_sk: alice.spend_sk,
                tweak: tw_lj,
                asset_id: asset_wsol,
                amount: 2_000_000,
                blinding: bl_lj,
                is_dummy: false,
                merkle_path: paths_fe_wsol2[1].clone(),
            },
        ],
        [
            JoinSplitOutputWitness::dummy(asset_wsol, Fr::from(1u64)),
            JoinSplitOutputWitness::dummy(asset_wsol, Fr::from(2u64)),
            JoinSplitOutputWitness::dummy(asset_wsol, Fr::from(3u64)),
        ],
        [0xF5; 32],
    );
    let fe_wsol2_ix = to_svm_ix(&build_transact(
        program_id,
        relayer.pubkey(),
        POOL_ID,
        VK_ID_DEFAULT,
        rk_few2,
        ri_few2,
        3,
        0,
        0,
        0,
        0,
        0,
        ASSET_MODE_PUBLIC,
        true,
        Some((wsol_mint_id(), vault_wsol, spl_token_id())),
        (None, None, None),
        &b_few2.proof_192,
        &b_few2.nf0,
        &b_few2.nf1,
        &b_few2.cm0,
        &b_few2.cm1,
        &b_few2.cm2,
        3_800_000,
        200_000,
        recipient.pubkey(),
        fee_treasury.pubkey(),
        &[],
        &[],
    ));
    assert!(
        !fe_wsol2_ix.accounts[2].is_writable,
        "2in/0out WSOL full exit must mark GlobalRootHistory READ-ONLY"
    );
    let cu_transact_full_exit_wsol_2in_fee = expect_ok(
        send_v1(&mut svm, &relayer, &[], &[fe_wsol2_ix], CU_LIMIT_TRANSACT_FULL_EXIT),
        "CU: Transact Full Exit WSOL 2in/0out + distinct fee_recipient",
    );
    assert_eq!(
        svm.get_balance(&recipient.pubkey()).unwrap(),
        recip_bal_before_fe2 + 3_800_000
    );
    assert_eq!(
        svm.get_balance(&fee_treasury.pubkey()).unwrap(),
        fee_bal_before_fe2 + 200_000
    );

    // Worst-case Transact Full Exit non-hook Token-2022 TransferFee (2in/0out, READ-ONLY roots, relayer fee > 0)
    let t22_fee_mint = create_t22_fee_mint(&mut svm, &payer, 6, 250, 5_000_000);
    let vault_t22f = create_canonical_ata(&mut svm, &payer, va, t22_fee_mint, token_2022_id());
    let payer_t22f =
        create_canonical_ata(&mut svm, &payer, payer.pubkey(), t22_fee_mint, token_2022_id());
    let recip_t22f =
        create_canonical_ata(&mut svm, &payer, recipient.pubkey(), t22_fee_mint, token_2022_id());
    let relayer_t22f =
        create_canonical_ata(&mut svm, &payer, relayer.pubkey(), t22_fee_mint, token_2022_id());
    mint_to(&mut svm, &payer, token_2022_id(), t22_fee_mint, payer_t22f, 40_000_000);
    let asset_t22f = asset_id_for_mint(Some(&t22_fee_mint));
    let t22f_idx0 = lane_next_leaf(&svm, &program_id, 1);
    let (tw_tf0, bl_tf0, memo_tf0) =
        encrypt_note_memo(&alice.view_pk, [0xF6; 32], 19_500_000, &t22_fee_mint.to_bytes()).unwrap();
    let (tw_tf1, bl_tf1, memo_tf1) =
        encrypt_note_memo(&alice.view_pk, [0xF7; 32], 19_500_000, &t22_fee_mint.to_bytes()).unwrap();
    for (tw, bl, memo) in [(tw_tf0, bl_tf0, &memo_tf0), (tw_tf1, bl_tf1, &memo_tf1)] {
        expect_ok(
            send_v1(
                &mut svm,
                &payer,
                &[],
                &[to_svm_ix(&build_deposit(
                    program_id,
                    payer.pubkey(),
                    POOL_ID,
                    t22_fee_mint,
                    payer_t22f,
                    vault_t22f,
                    token_2022_id(),
                    1,
                    0,
                    0,
                    0,
                    None,
                    None,
                    false,
                    false,
                    20_000_000,
                    derive_stealth_owner(alice.spend_pk, tw),
                    bl,
                    memo,
                    &[],
                ))],
                600_000,
            ),
            "deposit non-hook T22 TransferFee notes for 2in/0out full exit",
        );
    }
    let (paths_t22f, rk_t22f, ri_t22f, sr_t22f) = reconstruct_witness_for_notes(
        |a| svm.get_account(a).map(|x| x.data),
        &program_id,
        POOL_ID,
        &[(1, t22f_idx0), (1, t22f_idx0 + 1)],
        audren_client::scanner::WitnessOptions {
            privacy_mode: audren_client::scanner::SyncPrivacyMode::Strict,
            nk: Some(alice.full_viewing_key().nk),
            decoy_epoch_bucket: None,
        },
    )
    .unwrap();
    let ctx_t22f = compute_transact_ctx_hash(
        &program_id,
        POOL_ID,
        VK_ID_DEFAULT,
        1,
        0,
        ASSET_MODE_PUBLIC,
        false,
        Some(&recip_t22f),
        Some(&relayer_t22f),
        &fr_to_be_bytes(&asset_t22f),
        35_000_000,
        4_000_000,
        &[],
    );
    let b_t22f = prover.build_and_prove(
        sr_t22f,
        asset_t22f,
        asset_t22f,
        35_000_000,
        4_000_000,
        ctx_t22f,
        false,
        [
            JoinSplitInputWitness {
                spend_sk: alice.spend_sk,
                tweak: tw_tf0,
                asset_id: asset_t22f,
                amount: 19_500_000,
                blinding: bl_tf0,
                is_dummy: false,
                merkle_path: paths_t22f[0].clone(),
            },
            JoinSplitInputWitness {
                spend_sk: alice.spend_sk,
                tweak: tw_tf1,
                asset_id: asset_t22f,
                amount: 19_500_000,
                blinding: bl_tf1,
                is_dummy: false,
                merkle_path: paths_t22f[1].clone(),
            },
        ],
        [
            JoinSplitOutputWitness::dummy(asset_t22f, Fr::from(1u64)),
            JoinSplitOutputWitness::dummy(asset_t22f, Fr::from(2u64)),
            JoinSplitOutputWitness::dummy(asset_t22f, Fr::from(3u64)),
        ],
        [0xF8; 32],
    );
    let fe_t22f_ix = to_svm_ix(&build_transact(
        program_id,
        relayer.pubkey(),
        POOL_ID,
        VK_ID_DEFAULT,
        rk_t22f,
        ri_t22f,
        1,
        0,
        0,
        0,
        0,
        0,
        ASSET_MODE_PUBLIC,
        false,
        Some((t22_fee_mint, vault_t22f, token_2022_id())),
        (None, None, None),
        &b_t22f.proof_192,
        &b_t22f.nf0,
        &b_t22f.nf1,
        &b_t22f.cm0,
        &b_t22f.cm1,
        &b_t22f.cm2,
        35_000_000,
        4_000_000,
        recip_t22f,
        relayer_t22f,
        &[],
        &[],
    ));
    assert!(
        !fe_t22f_ix.accounts[2].is_writable,
        "2in/0out non-hook T22 full exit must mark GlobalRootHistory READ-ONLY"
    );
    let cu_transact_full_exit_t22_fee_2in = expect_ok(
        send_v1(&mut svm, &relayer, &[], &[fe_t22f_ix], CU_LIMIT_TRANSACT_FULL_EXIT),
        "CU: Transact Full Exit non-hook T22 TransferFee 2in/0out",
    );
    assert_eq!(token_balance(&svm, &recip_t22f), 34_125_000);
    assert_eq!(token_balance(&svm, &relayer_t22f), 3_900_000);
    assert_eq!(token_balance(&svm, &vault_t22f), 0);

    // Worst-case Transact Withdraw T22 Fee+Hook (2in/2out + relayer fee)
    let (tw_fh2a, bl_fh2a, memo_fh2a) =
        encrypt_note_memo(&alice.view_pk, [0xD4; 32], 19_500_000, &fh_mint.to_bytes()).unwrap();
    let (tw_fh2b, bl_fh2b, memo_fh2b) =
        encrypt_note_memo(&alice.view_pk, [0xD5; 32], 19_500_000, &fh_mint.to_bytes()).unwrap();
    for (tw, bl, memo) in [(tw_fh2a, bl_fh2a, &memo_fh2a), (tw_fh2b, bl_fh2b, &memo_fh2b)] {
        expect_ok(
            send_v1(
                &mut svm,
                &payer,
                &[],
                &[to_svm_ix(&build_deposit(
                    program_id,
                    payer.pubkey(),
                    POOL_ID,
                    fh_mint,
                    payer_fh,
                    vault_fh,
                    token_2022_id(),
                    2,
                    0,
                    0,
                    0,
                    None,
                    None,
                    false,
                    false,
                    20_000_000,
                    derive_stealth_owner(alice.spend_pk, tw),
                    bl,
                    memo,
                    &fh_metas,
                ))],
                600_000,
            ),
            "deposit T22 Fee+Hook notes for 2in/2out withdraw",
        );
    }
    let (paths_fh2, rk_fh2, ri_fh2, sr_fh2) = reconstruct_witness_for_notes(
        |a| svm.get_account(a).map(|x| x.data),
        &program_id,
        POOL_ID,
        &[(2, 1), (2, 2)],
        audren_client::scanner::WitnessOptions {
            privacy_mode: audren_client::scanner::SyncPrivacyMode::Strict,
            nk: Some(alice.full_viewing_key().nk),
            decoy_epoch_bucket: None,
        },
    )
    .unwrap();
    let (tw_fho0, bl_fho0, memo_fho0) =
        encrypt_note_memo(&alice.view_pk, [0xD6; 32], 5_000_000, &fh_mint.to_bytes()).unwrap();
    let (tw_fho1, bl_fho1, memo_fho1) =
        encrypt_note_memo(&alice.view_pk, [0xD7; 32], 5_000_000, &fh_mint.to_bytes()).unwrap();
    let mut memos_fh2 = Vec::with_capacity(212);
    memos_fh2.extend_from_slice(&memo_fho0);
    memos_fh2.extend_from_slice(&memo_fho1);
    let ctx_fh2 = compute_transact_ctx_hash(
        &program_id,
        POOL_ID,
        VK_ID_DEFAULT,
        2,
        0b011,
        ASSET_MODE_PUBLIC,
        false,
        Some(&recip_fh),
        Some(&relayer_fh),
        &fr_to_be_bytes(&asset_fh),
        27_000_000,
        2_000_000,
        &memos_fh2,
    );
    let b_fh2 = prover.build_and_prove(
        sr_fh2,
        asset_fh,
        asset_fh,
        27_000_000,
        2_000_000,
        ctx_fh2,
        false,
        [
            JoinSplitInputWitness {
                spend_sk: alice.spend_sk,
                tweak: tw_fh2a,
                asset_id: asset_fh,
                amount: 19_500_000,
                blinding: bl_fh2a,
                is_dummy: false,
                merkle_path: paths_fh2[0].clone(),
            },
            JoinSplitInputWitness {
                spend_sk: alice.spend_sk,
                tweak: tw_fh2b,
                asset_id: asset_fh,
                amount: 19_500_000,
                blinding: bl_fh2b,
                is_dummy: false,
                merkle_path: paths_fh2[1].clone(),
            },
        ],
        [
            JoinSplitOutputWitness {
                stealth_owner: derive_stealth_owner(alice.spend_pk, tw_fho0),
                asset_id: asset_fh,
                amount: 5_000_000,
                blinding: bl_fho0,
            },
            JoinSplitOutputWitness {
                stealth_owner: derive_stealth_owner(alice.spend_pk, tw_fho1),
                asset_id: asset_fh,
                amount: 5_000_000,
                blinding: bl_fho1,
            },
            JoinSplitOutputWitness::dummy(asset_fh, Fr::from(3u64)),
        ],
        [0xD8; 32],
    );
    let cu_transact_wd_hook_2in2out = expect_ok(
        send_v1(
            &mut svm,
            &relayer,
            &[],
            &[to_svm_ix(&build_transact(
                program_id,
                relayer.pubkey(),
                POOL_ID,
                VK_ID_DEFAULT,
                rk_fh2,
                ri_fh2,
                2,
                0,
                0,
                0,
                0,
                0b011,
                ASSET_MODE_PUBLIC,
                false,
                Some((fh_mint, vault_fh, token_2022_id())),
                (None, None, None),
                &b_fh2.proof_192,
                &b_fh2.nf0,
                &b_fh2.nf1,
                &b_fh2.cm0,
                &b_fh2.cm1,
                &b_fh2.cm2,
                27_000_000,
                2_000_000,
                recip_fh,
                relayer_fh,
                &memos_fh2,
                &fh_metas,
            ))],
            600_000,
        ),
        "CU: Transact Withdraw T22 Hook 2in/2out",
    );

    // Worst-case Transact Withdraw T22 Fee+Hook (2in/3out, output_mask = 0b111 + relayer fee)
    mint_to(&mut svm, &payer, token_2022_id(), fh_mint, payer_fh, 40_000_000);
    let fh3_idx0 = lane_next_leaf(&svm, &program_id, 2);
    let (tw_fh3a, bl_fh3a, memo_fh3a) =
        encrypt_note_memo(&alice.view_pk, [0xE5; 32], 19_500_000, &fh_mint.to_bytes()).unwrap();
    let (tw_fh3b, bl_fh3b, memo_fh3b) =
        encrypt_note_memo(&alice.view_pk, [0xE6; 32], 19_500_000, &fh_mint.to_bytes()).unwrap();
    for (tw, bl, memo) in [(tw_fh3a, bl_fh3a, &memo_fh3a), (tw_fh3b, bl_fh3b, &memo_fh3b)] {
        expect_ok(
            send_v1(
                &mut svm,
                &payer,
                &[],
                &[to_svm_ix(&build_deposit(
                    program_id,
                    payer.pubkey(),
                    POOL_ID,
                    fh_mint,
                    payer_fh,
                    vault_fh,
                    token_2022_id(),
                    2,
                    0,
                    0,
                    0,
                    None,
                    None,
                    false,
                    false,
                    20_000_000,
                    derive_stealth_owner(alice.spend_pk, tw),
                    bl,
                    memo,
                    &fh_metas,
                ))],
                600_000,
            ),
            "deposit T22 Fee+Hook notes for 2in/3out withdraw",
        );
    }
    let (paths_fh3, rk_fh3, ri_fh3, sr_fh3) = reconstruct_witness_for_notes(
        |a| svm.get_account(a).map(|x| x.data),
        &program_id,
        POOL_ID,
        &[(2, fh3_idx0), (2, fh3_idx0 + 1)],
        audren_client::scanner::WitnessOptions {
            privacy_mode: audren_client::scanner::SyncPrivacyMode::Strict,
            nk: Some(alice.full_viewing_key().nk),
            decoy_epoch_bucket: None,
        },
    )
    .unwrap();
    let (tw_fh3o0, bl_fh3o0, memo_fh3o0) =
        encrypt_note_memo(&alice.view_pk, [0xE7; 32], 5_000_000, &fh_mint.to_bytes()).unwrap();
    let (tw_fh3o1, bl_fh3o1, memo_fh3o1) =
        encrypt_note_memo(&alice.view_pk, [0xE8; 32], 5_000_000, &fh_mint.to_bytes()).unwrap();
    let (tw_fh3o2, bl_fh3o2, memo_fh3o2) =
        encrypt_note_memo(&alice.view_pk, [0xE9; 32], 5_000_000, &fh_mint.to_bytes()).unwrap();
    let mut memos_fh3 = Vec::with_capacity(318);
    memos_fh3.extend_from_slice(&memo_fh3o0);
    memos_fh3.extend_from_slice(&memo_fh3o1);
    memos_fh3.extend_from_slice(&memo_fh3o2);
    let ctx_fh3 = compute_transact_ctx_hash(
        &program_id,
        POOL_ID,
        VK_ID_DEFAULT,
        2,
        0b111,
        ASSET_MODE_PUBLIC,
        false,
        Some(&recip_fh),
        Some(&relayer_fh),
        &fr_to_be_bytes(&asset_fh),
        22_000_000,
        2_000_000,
        &memos_fh3,
    );
    let b_fh3 = prover.build_and_prove(
        sr_fh3,
        asset_fh,
        asset_fh,
        22_000_000,
        2_000_000,
        ctx_fh3,
        false,
        [
            JoinSplitInputWitness {
                spend_sk: alice.spend_sk,
                tweak: tw_fh3a,
                asset_id: asset_fh,
                amount: 19_500_000,
                blinding: bl_fh3a,
                is_dummy: false,
                merkle_path: paths_fh3[0].clone(),
            },
            JoinSplitInputWitness {
                spend_sk: alice.spend_sk,
                tweak: tw_fh3b,
                asset_id: asset_fh,
                amount: 19_500_000,
                blinding: bl_fh3b,
                is_dummy: false,
                merkle_path: paths_fh3[1].clone(),
            },
        ],
        [
            JoinSplitOutputWitness {
                stealth_owner: derive_stealth_owner(alice.spend_pk, tw_fh3o0),
                asset_id: asset_fh,
                amount: 5_000_000,
                blinding: bl_fh3o0,
            },
            JoinSplitOutputWitness {
                stealth_owner: derive_stealth_owner(alice.spend_pk, tw_fh3o1),
                asset_id: asset_fh,
                amount: 5_000_000,
                blinding: bl_fh3o1,
            },
            JoinSplitOutputWitness {
                stealth_owner: derive_stealth_owner(alice.spend_pk, tw_fh3o2),
                asset_id: asset_fh,
                amount: 5_000_000,
                blinding: bl_fh3o2,
            },
        ],
        [0xEA; 32],
    );
    let cu_transact_wd_hook_2in3out = expect_ok(
        send_v1(
            &mut svm,
            &relayer,
            &[],
            &[to_svm_ix(&build_transact(
                program_id,
                relayer.pubkey(),
                POOL_ID,
                VK_ID_DEFAULT,
                rk_fh3,
                ri_fh3,
                2,
                0,
                0,
                0,
                0,
                0b111,
                ASSET_MODE_PUBLIC,
                false,
                Some((fh_mint, vault_fh, token_2022_id())),
                (None, None, None),
                &b_fh3.proof_192,
                &b_fh3.nf0,
                &b_fh3.nf1,
                &b_fh3.cm0,
                &b_fh3.cm1,
                &b_fh3.cm2,
                22_000_000,
                2_000_000,
                recip_fh,
                relayer_fh,
                &memos_fh3,
                &fh_metas,
            ))],
            600_000,
        ),
        "CU: Transact Withdraw T22 Hook 2in/3out",
    );

    // Worst-case ExecViaEscrow: 2in / change_mask = 0b11 (2 change + 1 dynamic out) / relayer_fee > 0
    let ((le_idx, tw_le, bl_le), (lf_idx, tw_lf, bl_lf)) =
        (lane0_note_e.unwrap(), lane0_note_f.unwrap());
    let (paths_ex2, rk_ex2, ri_ex2, sr_ex2) = reconstruct_witness_for_notes(
        |a| svm.get_account(a).map(|x| x.data),
        &program_id,
        POOL_ID,
        &[(0, le_idx), (0, lf_idx)],
        audren_client::scanner::WitnessOptions {
            privacy_mode: audren_client::scanner::SyncPrivacyMode::Strict,
            nk: Some(alice.full_viewing_key().nk),
            decoy_epoch_bucket: None,
        },
    )
    .unwrap();
    let (tw_ec0, bl_ec0, memo_ec0) =
        encrypt_note_memo(&alice.view_pk, [0xEB; 32], 1_000_000, &WSOL_MINT).unwrap();
    let (tw_ec1, bl_ec1, memo_ec1) =
        encrypt_note_memo(&alice.view_pk, [0xEC; 32], 1_000_000, &WSOL_MINT).unwrap();
    let mut chg_memos_2 = Vec::with_capacity(212);
    chg_memos_2.extend_from_slice(&memo_ec0);
    chg_memos_2.extend_from_slice(&memo_ec1);
    let (dtw_ex2, dbl_ex2, dhead_ex2, dmask_ex2) =
        prepare_dynamic_note_memo(&alice.view_pk, [0xED; 32]).unwrap();
    let ost_ex2 = fr_to_be_bytes(&derive_stealth_owner(alice.spend_pk, dtw_ex2));
    let obl_ex2 = fr_to_be_bytes(&dbl_ex2);
    let swap_data_ex2 = dex_swap_spl_to_spl_data(0, 2_000_000, 2_000_000, 9, 6);
    let swap_accs_ex2 = vec![
        AudrenAccountMeta::writable(esc0, false),
        AudrenAccountMeta::writable(esc0_wsol, false),
        AudrenAccountMeta::writable(dex_wsol, false),
        AudrenAccountMeta::writable(dex_pool, false),
        AudrenAccountMeta::writable(dex_usdc, false),
        AudrenAccountMeta::writable(esc0_usdc, false),
        AudrenAccountMeta::readonly(wsol_mint_id(), false),
        AudrenAccountMeta::readonly(usdc_mint, false),
        AudrenAccountMeta::readonly(spl_token_id(), false),
        AudrenAccountMeta::readonly(spl_token_id(), false),
    ];
    let ctx_ex2 = compute_exec_ctx_hash(
        &program_id,
        POOL_ID,
        VK_ID_DEFAULT,
        3,
        0,
        0b11,
        true,
        &asset_id_bytes_for_mint(None),
        2_000_000,
        200_000,
        Some(&relayer_usdc),
        &fr_to_be_bytes(&asset_usdc),
        1_800_000,
        &router_id,
        &swap_accs_ex2,
        &[],
        &ost_ex2,
        &obl_ex2,
        &dhead_ex2,
        &dmask_ex2,
        &swap_data_ex2,
        &chg_memos_2,
    );
    let b_ex2 = prover.build_and_prove(
        sr_ex2,
        asset_wsol,
        asset_wsol,
        2_000_000,
        0,
        ctx_ex2,
        false,
        [
            JoinSplitInputWitness {
                spend_sk: alice.spend_sk,
                tweak: tw_le,
                asset_id: asset_wsol,
                amount: 2_000_000,
                blinding: bl_le,
                is_dummy: false,
                merkle_path: paths_ex2[0].clone(),
            },
            JoinSplitInputWitness {
                spend_sk: alice.spend_sk,
                tweak: tw_lf,
                asset_id: asset_wsol,
                amount: 2_000_000,
                blinding: bl_lf,
                is_dummy: false,
                merkle_path: paths_ex2[1].clone(),
            },
        ],
        [
            JoinSplitOutputWitness {
                stealth_owner: derive_stealth_owner(alice.spend_pk, tw_ec0),
                asset_id: asset_wsol,
                amount: 1_000_000,
                blinding: bl_ec0,
            },
            JoinSplitOutputWitness {
                stealth_owner: derive_stealth_owner(alice.spend_pk, tw_ec1),
                asset_id: asset_wsol,
                amount: 1_000_000,
                blinding: bl_ec1,
            },
            JoinSplitOutputWitness::dummy(asset_wsol, Fr::from(3u64)),
        ],
        [0xEE; 32],
    );
    let relayer_usdc_before_ex2 = token_balance(&svm, &relayer_usdc);
    let vault_usdc_before_ex2 = token_balance(&svm, &vault_usdc);
    let cu_exec_2in_2chg_fee = expect_ok(
        send_v1(
            &mut svm,
            &relayer,
            &[],
            &[to_svm_ix(&build_exec_via_escrow(
                program_id,
                relayer.pubkey(),
                POOL_ID,
                VK_ID_DEFAULT,
                rk_ex2,
                ri_ex2,
                3,
                0,
                0,
                0,
                0,
                0,
                0b11,
                true,
                (wsol_mint_id(), vault_wsol, esc0_wsol, spl_token_id()),
                (usdc_mint, vault_usdc, esc0_usdc, spl_token_id()),
                200_000,
                Some(relayer_usdc),
                (None, None, None),
                &b_ex2.proof_192,
                &b_ex2.nf0,
                &b_ex2.nf1,
                &b_ex2.cm0,
                &b_ex2.cm1,
                &b_ex2.cm2,
                2_000_000,
                1_800_000,
                &ost_ex2,
                &obl_ex2,
                &dhead_ex2,
                &dmask_ex2,
                router_id,
                &swap_data_ex2,
                swap_accs_ex2.clone(),
                &[],
                &chg_memos_2,
            ))],
            600_000,
        ),
        "CU: ExecViaEscrow 2in/2chg + relayer_fee (10 router accs)",
    );
    assert_eq!(token_balance(&svm, &relayer_usdc), relayer_usdc_before_ex2 + 200_000);
    assert_eq!(token_balance(&svm, &vault_usdc), vault_usdc_before_ex2 + 1_800_000);

    // Worst-case ExecViaEscrow with 30 router accounts (10 mock router + 20 extra readonly route accounts)
    let ((lg_idx, tw_lg, bl_lg), (lh_idx, tw_lh, bl_lh)) =
        (lane0_note_g.unwrap(), lane0_note_h.unwrap());
    let (paths_ex3, rk_ex3, ri_ex3, sr_ex3) = reconstruct_witness_for_notes(
        |a| svm.get_account(a).map(|x| x.data),
        &program_id,
        POOL_ID,
        &[(0, lg_idx), (0, lh_idx)],
        audren_client::scanner::WitnessOptions {
            privacy_mode: audren_client::scanner::SyncPrivacyMode::Strict,
            nk: Some(alice.full_viewing_key().nk),
            decoy_epoch_bucket: None,
        },
    )
    .unwrap();
    let (tw_ec2, bl_ec2, memo_ec2) =
        encrypt_note_memo(&alice.view_pk, [0xF1; 32], 1_000_000, &WSOL_MINT).unwrap();
    let (tw_ec3, bl_ec3, memo_ec3) =
        encrypt_note_memo(&alice.view_pk, [0xF2; 32], 1_000_000, &WSOL_MINT).unwrap();
    let mut chg_memos_3 = Vec::with_capacity(212);
    chg_memos_3.extend_from_slice(&memo_ec2);
    chg_memos_3.extend_from_slice(&memo_ec3);
    let (dtw_ex3, dbl_ex3, dhead_ex3, dmask_ex3) =
        prepare_dynamic_note_memo(&alice.view_pk, [0xF3; 32]).unwrap();
    let ost_ex3 = fr_to_be_bytes(&derive_stealth_owner(alice.spend_pk, dtw_ex3));
    let obl_ex3 = fr_to_be_bytes(&dbl_ex3);
    let mut swap_accs_ex3 = swap_accs_ex2;
    for _ in 0..20 {
        swap_accs_ex3.push(AudrenAccountMeta::readonly(Keypair::new().pubkey(), false));
    }
    let ctx_ex3 = compute_exec_ctx_hash(
        &program_id,
        POOL_ID,
        VK_ID_DEFAULT,
        3,
        0,
        0b11,
        true,
        &asset_id_bytes_for_mint(None),
        2_000_000,
        200_000,
        Some(&relayer_usdc),
        &fr_to_be_bytes(&asset_usdc),
        1_800_000,
        &router_id,
        &swap_accs_ex3,
        &[],
        &ost_ex3,
        &obl_ex3,
        &dhead_ex3,
        &dmask_ex3,
        &swap_data_ex2,
        &chg_memos_3,
    );
    let b_ex3 = prover.build_and_prove(
        sr_ex3,
        asset_wsol,
        asset_wsol,
        2_000_000,
        0,
        ctx_ex3,
        false,
        [
            JoinSplitInputWitness {
                spend_sk: alice.spend_sk,
                tweak: tw_lg,
                asset_id: asset_wsol,
                amount: 2_000_000,
                blinding: bl_lg,
                is_dummy: false,
                merkle_path: paths_ex3[0].clone(),
            },
            JoinSplitInputWitness {
                spend_sk: alice.spend_sk,
                tweak: tw_lh,
                asset_id: asset_wsol,
                amount: 2_000_000,
                blinding: bl_lh,
                is_dummy: false,
                merkle_path: paths_ex3[1].clone(),
            },
        ],
        [
            JoinSplitOutputWitness {
                stealth_owner: derive_stealth_owner(alice.spend_pk, tw_ec2),
                asset_id: asset_wsol,
                amount: 1_000_000,
                blinding: bl_ec2,
            },
            JoinSplitOutputWitness {
                stealth_owner: derive_stealth_owner(alice.spend_pk, tw_ec3),
                asset_id: asset_wsol,
                amount: 1_000_000,
                blinding: bl_ec3,
            },
            JoinSplitOutputWitness::dummy(asset_wsol, Fr::from(3u64)),
        ],
        [0xF4; 32],
    );
    let cu_exec_2in_2chg_fee_30accs = expect_ok(
        send_v1(
            &mut svm,
            &relayer,
            &[],
            &[to_svm_ix(&build_exec_via_escrow(
                program_id,
                relayer.pubkey(),
                POOL_ID,
                VK_ID_DEFAULT,
                rk_ex3,
                ri_ex3,
                3,
                0,
                0,
                0,
                0,
                0,
                0b11,
                true,
                (wsol_mint_id(), vault_wsol, esc0_wsol, spl_token_id()),
                (usdc_mint, vault_usdc, esc0_usdc, spl_token_id()),
                200_000,
                Some(relayer_usdc),
                (None, None, None),
                &b_ex3.proof_192,
                &b_ex3.nf0,
                &b_ex3.nf1,
                &b_ex3.cm0,
                &b_ex3.cm1,
                &b_ex3.cm2,
                2_000_000,
                1_800_000,
                &ost_ex3,
                &obl_ex3,
                &dhead_ex3,
                &dmask_ex3,
                router_id,
                &swap_data_ex2,
                swap_accs_ex3,
                &[],
                &chg_memos_3,
            ))],
            600_000,
        ),
        "CU: ExecViaEscrow 2in/2chg + relayer_fee (30 router accs)",
    );

    // Also measure InitRootHistory (4 populated lanes) and worst-case InitRootHistory (16 active lanes)
    let (roots_pda_cu, _) = derive_roots_pda(&program_id, POOL_ID);
    svm.set_account(roots_pda_cu, Account::default()).unwrap();
    let cu_init_root_history = expect_ok(
        send_v1(
            &mut svm,
            &payer,
            &[],
            &[to_svm_ix(&build_init_root_history(
                program_id,
                payer.pubkey(),
                POOL_ID,
                ROOT_EPOCH_INTERVAL,
                4,
            ))],
            600_000,
        ),
        "CU: InitRootHistory (4 lanes)",
    );

    // Expand pool to all 16 active lanes and measure worst-case InitRootHistory (16 lanes)
    for l in 4u8..16u8 {
        expect_ok(
            send_v1(
                &mut svm,
                &payer,
                &[],
                &[to_svm_ix(&build_init_lane(program_id, payer.pubkey(), POOL_ID, l))],
                600_000,
            ),
            "InitLane 4..16 for InitRootHistory 16-lane CU bench",
        );
    }
    svm.set_account(roots_pda_cu, Account::default()).unwrap();
    let cu_init_root_history_16 = expect_ok(
        send_v1(
            &mut svm,
            &payer,
            &[],
            &[to_svm_ix(&build_init_root_history(
                program_id,
                payer.pubkey(),
                POOL_ID,
                ROOT_EPOCH_INTERVAL,
                16,
            ))],
            600_000,
        ),
        "CU: InitRootHistory (16 lanes)",
    );
    let roots_16 =
        GlobalRootHistory::decode(&svm.get_account(&roots_pda_cu).unwrap().data).unwrap();
    assert_eq!(roots_16.latest_lane_counts[0], 256);

    let _ = (
        GlobalRootHistory::decode,
        ROOT_HISTORY_LEN,
        recommended_cu_limit_init_pool,
        recommended_cu_limit_init_lane,
        recommended_cu_limit_open_page,
        recommended_cu_limit_transact,
        recommended_cu_limit_exec_via_escrow,
    );

    let rows: [(&str, u64, u32); 21] = [
        ("InitPool", cu_init_pool, CU_LIMIT_INIT_POOL),
        ("InitLane", cu_init_lane, CU_LIMIT_INIT_LANE),
        ("InitRootHistory (4 lanes)", cu_init_root_history, CU_LIMIT_INIT_ROOT_HISTORY),
        ("InitRootHistory (16 lanes)", cu_init_root_history_16, CU_LIMIT_INIT_ROOT_HISTORY),
        ("OpenPage (MEMO)", cu_open_page, CU_LIMIT_OPEN_PAGE),
        ("Deposit (Native SOL)", cu_deposit_sol, CU_LIMIT_DEPOSIT),
        ("Deposit (SOL 256-leaf seal)", cu_deposit_sol_seal_256, CU_LIMIT_DEPOSIT),
        ("Auto-OpenPage + Deposit", cu_auto_dep, recommended_cu_limit_deposit(false, 1)),
        ("Deposit (Classic SPL)", cu_deposit_spl, CU_LIMIT_DEPOSIT),
        ("Deposit (T22 Fee+Hook)", cu_deposit_t22_fh, CU_LIMIT_DEPOSIT_HOOK),
        ("Transact (Private 2in/3out)", cu_transact_2in3out, CU_LIMIT_TRANSACT_PRIVATE),
        ("Transact (Withdraw SPL 1in/1o)", cu_transact_wd_spl, CU_LIMIT_TRANSACT_WITHDRAW),
        ("Transact (Withdraw WSOL 1in/1o)", cu_transact_wd_unwrap, CU_LIMIT_TRANSACT_WITHDRAW),
        ("Transact (Withdraw WSOL 2in/2o)", cu_transact_wd_unwrap_2in2out, CU_LIMIT_TRANSACT_WITHDRAW),
        ("Transact (Withdraw WSOL 2in/3o+f)", cu_transact_wd_unwrap_2in3out_fee, CU_LIMIT_TRANSACT_WITHDRAW),
        ("Transact (Full Exit 1in/0o RO)", cu_transact_full_exit, CU_LIMIT_TRANSACT_FULL_EXIT),
        ("Transact (Full Exit WSOL 2in+f)", cu_transact_full_exit_wsol_2in_fee, CU_LIMIT_TRANSACT_FULL_EXIT),
        ("Transact (Full Exit T22Fee 2in)", cu_transact_full_exit_t22_fee_2in, CU_LIMIT_TRANSACT_FULL_EXIT),
        ("Transact (Withdraw T22 1in/0o)", cu_transact_wd_hook, CU_LIMIT_TRANSACT_WITHDRAW_HOOK),
        ("Transact (Withdraw T22 2in/2o)", cu_transact_wd_hook_2in2out, CU_LIMIT_TRANSACT_WITHDRAW_HOOK),
        ("Transact (Withdraw T22 2in/3o)", cu_transact_wd_hook_2in3out, CU_LIMIT_TRANSACT_WITHDRAW_HOOK),
    ];
    println!("\n  === EMPIRICAL LITESVM CU MEASUREMENT TABLE ===");
    let mut over_budget = Vec::new();
    for (name, measured, budget) in rows {
        let status = if measured <= budget as u64 { "OK" } else { "OVER BUDGET!" };
        println!("  | {name:<34} | measured={measured:>7} | budget={budget:>7} | {status}");
        if measured > budget as u64 {
            over_budget.push((name, measured, budget));
        }
    }
    for (name, measured) in [
        ("ExecViaEscrow (1in/0chg/0fee)", cu_exec),
        ("ExecViaEscrow (2in/2chg+fee,10a)", cu_exec_2in_2chg_fee),
        ("ExecViaEscrow (2in/2chg+fee,30a)", cu_exec_2in_2chg_fee_30accs),
    ] {
        let status = if measured <= CU_LIMIT_EXEC_VIA_ESCROW_BASE as u64 {
            "OK (incl. mock router CPI)"
        } else {
            "OVER BASE!"
        };
        println!(
            "  | {name:<34} | measured={measured:>7} | base  ={:>7} | {status}",
            CU_LIMIT_EXEC_VIA_ESCROW_BASE
        );
        if measured > CU_LIMIT_EXEC_VIA_ESCROW_BASE as u64 {
            over_budget.push((name, measured, CU_LIMIT_EXEC_VIA_ESCROW_BASE));
        }
    }
    println!("  ================================================\n");
    assert!(
        over_budget.is_empty(),
        "Some instructions exceeded tight CU_LIMIT_* budgets: {over_budget:?}"
    );
    println!("  [V1.3.0 TEST D PASSED] Auto-OpenPage >=90% lookahead (100% subsidized) & all CU limits verified");
}

// ----------------------------------------------------------------------------
// V1.4.0 TEST: ExecViaEscrow discrete-lot CLOB leftover-dust sweep (Manifest /
//              OpenBook V2 / Phoenix) + 0-spend no-op EscrowNotDrained (6022)
//              + under-fill SlippageExceeded (6014)!
// ----------------------------------------------------------------------------
#[test]
fn test_v140_exec_via_escrow_clob_leftover_dust_sweep_and_zero_spend_reject() {
    let program_id = Address::new_from_array(AUDREN_PROGRAM_ID);
    let router_id = Keypair::new().pubkey();
    let mut svm = new_svm(program_id, Some(router_id), None);
    let prover = AudrenProver::from_canonical_pk();

    let payer = Keypair::new();
    let relayer = Keypair::new();
    svm.airdrop(&payer.pubkey(), 200_000_000_000).unwrap();
    svm.airdrop(&relayer.pubkey(), 20_000_000_000).unwrap();
    svm.warp_to_slot(200);

    let _vault_wsol = bootstrap_pool(&mut svm, program_id, &payer, 4);
    let (va, _) = derive_vault_auth_pda(&program_id, POOL_ID);
    let (esc0, _) = derive_escrow_pda(&program_id, POOL_ID, 0);

    let mint_in = create_spl_mint(&mut svm, &payer, 6);
    let mint_out = create_spl_mint(&mut svm, &payer, 6);
    let dex_pool = dex_pool_pda(&router_id);
    expect_ok(
        send_v1(
            &mut svm,
            &payer,
            &[],
            &[dex_init_ix(router_id, payer.pubkey(), 10_000, 10_000_000_000)],
            200_000,
        ),
        "init mock router for CLOB dust test",
    );

    let vault_in = create_canonical_ata(&mut svm, &payer, va, mint_in, spl_token_id());
    let esc0_in = create_canonical_ata(&mut svm, &payer, esc0, mint_in, spl_token_id());
    let dex_in = create_canonical_ata(&mut svm, &payer, dex_pool, mint_in, spl_token_id());
    let payer_in = create_canonical_ata(&mut svm, &payer, payer.pubkey(), mint_in, spl_token_id());
    mint_to(&mut svm, &payer, spl_token_id(), mint_in, payer_in, 200_000_000);

    let vault_out = create_canonical_ata(&mut svm, &payer, va, mint_out, spl_token_id());
    let esc0_out = create_canonical_ata(&mut svm, &payer, esc0, mint_out, spl_token_id());
    let dex_out = create_canonical_ata(&mut svm, &payer, dex_pool, mint_out, spl_token_id());
    mint_to(&mut svm, &payer, spl_token_id(), mint_out, dex_out, 500_000_000);

    // Seed pre-existing griefed dust (77 units) inside `esc0_in` to prove exact baseline restoration!
    mint_to(&mut svm, &payer, spl_token_id(), mint_in, esc0_in, 77);

    let alice = AudrenKeys::from_seed(&[0xC1u8; 32]);
    let (tw, bl, memo) =
        encrypt_note_memo(&alice.view_pk, [0xC2; 32], 100_000_000, &mint_in.to_bytes()).unwrap();
    expect_ok(
        send_v1(
            &mut svm,
            &payer,
            &[],
            &[to_svm_ix(&build_deposit(
                program_id,
                payer.pubkey(),
                POOL_ID,
                mint_in,
                payer_in,
                vault_in,
                spl_token_id(),
                0,
                0,
                0,
                0,
                None,
                None,
                false,
                false,
                100_000_000,
                derive_stealth_owner(alice.spend_pk, tw),
                bl,
                &memo,
                &[],
            ))],
            200_000,
        ),
        "deposit 100M mint_in",
    );
    assert_eq!(token_balance(&svm, &vault_in), 100_000_000);

    let (path, rk, ri, sr) = reconstruct_witness_with(
        |a| svm.get_account(a).map(|x| x.data),
        &program_id,
        POOL_ID,
        0,
        0,
        alice.full_viewing_key().nk,
    )
    .unwrap();
    let asset_in = asset_id_for_mint(Some(&mint_in));
    let asset_out = asset_id_for_mint(Some(&mint_out));
    let router_accs = vec![
        AudrenAccountMeta::writable(esc0, false),
        AudrenAccountMeta::writable(esc0_in, false),
        AudrenAccountMeta::writable(dex_in, false),
        AudrenAccountMeta::writable(dex_pool, false),
        AudrenAccountMeta::writable(dex_out, false),
        AudrenAccountMeta::writable(esc0_out, false),
        AudrenAccountMeta::readonly(mint_in, false),
        AudrenAccountMeta::readonly(mint_out, false),
        AudrenAccountMeta::readonly(spl_token_id(), false),
        AudrenAccountMeta::readonly(spl_token_id(), false),
    ];

    let (dtw, dbl, dhead, dmask) = prepare_dynamic_note_memo(&alice.view_pk, [0xC3; 32]).unwrap();
    let ost = fr_to_be_bytes(&derive_stealth_owner(alice.spend_pk, dtw));
    let obl = fr_to_be_bytes(&dbl);

    // 1. Adversarial 0-spend no-op CPI (leaves 100% of `amount_in = 25_000_000` untouched in `esc0_in`)
    //    MUST still be rejected with `EscrowNotDrained (6022)`!
    let noop_data = dex_swap_spl_to_spl_data(0, 0, 24_900_000, 6, 6);
    let ctx_noop = compute_exec_ctx_hash(
        &program_id,
        POOL_ID,
        VK_ID_DEFAULT,
        1,
        0,
        0,
        false,
        &fr_to_be_bytes(&asset_in),
        25_000_000,
        0,
        None,
        &fr_to_be_bytes(&asset_out),
        24_000_000,
        &router_id,
        &router_accs,
        &[],
        &ost,
        &obl,
        &dhead,
        &dmask,
        &noop_data,
        &[],
    );
    let b_noop = prover.build_and_prove(
        sr,
        asset_in,
        asset_in,
        25_000_000,
        0,
        ctx_noop,
        true,
        [
            JoinSplitInputWitness {
                spend_sk: alice.spend_sk,
                tweak: tw,
                asset_id: asset_in,
                amount: 100_000_000,
                blinding: bl,
                is_dummy: false,
                merkle_path: path.clone(),
            },
            JoinSplitInputWitness {
                spend_sk: alice.spend_sk,
                tweak: Fr::from(0u64),
                asset_id: asset_in,
                amount: 0,
                blinding: Fr::from(1u64),
                is_dummy: true,
                merkle_path: MerklePath4Ary::default(),
            },
        ],
        [
            JoinSplitOutputWitness {
                stealth_owner: derive_stealth_owner(alice.spend_pk, Fr::from(11u64)),
                asset_id: asset_in,
                amount: 75_000_000,
                blinding: Fr::from(12u64),
            },
            JoinSplitOutputWitness::dummy(asset_in, Fr::from(2u64)),
            JoinSplitOutputWitness::dummy(asset_in, Fr::from(3u64)),
        ],
        [0xC4; 32],
    );
    expect_err_code(
        send_v1(
            &mut svm,
            &relayer,
            &[],
            &[to_svm_ix(&build_exec_via_escrow(
                program_id,
                relayer.pubkey(),
                POOL_ID,
                VK_ID_DEFAULT,
                rk,
                ri,
                1,
                0,
                0,
                0,
                0,
                0,
                0,
                false,
                (mint_in, vault_in, esc0_in, spl_token_id()),
                (mint_out, vault_out, esc0_out, spl_token_id()),
                0,
                None,
                (None, None, None),
                &b_noop.proof_192,
                &b_noop.nf0,
                &b_noop.nf1,
                &b_noop.cm0,
                &b_noop.cm1,
                &b_noop.cm2,
                25_000_000,
                24_000_000,
                &ost,
                &obl,
                &dhead,
                &dmask,
                router_id,
                &noop_data,
                router_accs.clone(),
                &[],
                &[],
            ))],
            400_000,
        ),
        6022,
        "0-spend no-op CPI MUST fail with EscrowNotDrained (6022)",
    );

    // 2. Discrete-lot CLOB partial-lot fill (Manifest / OpenBook V2 / Phoenix style):
    //    `ExecViaEscrow` funds 25,000,000; CLOB consumes 24,999,842 and leaves 158 rounding dust
    //    in `esc0_in` while delivering 24,950,000 >= min_amount_out (24,000,000)!
    //    Program sweeps 158 back into `vault_in`, restoring `esc0_in` strictly to baseline (77).
    let (ch_tw, ch_bl, ch_memo) =
        encrypt_note_memo(&alice.view_pk, [0xC5; 32], 75_000_000, &mint_in.to_bytes()).unwrap();
    let clob_data = dex_swap_spl_to_spl_data(0, 24_999_842, 24_950_000, 6, 6);
    let ctx_clob = compute_exec_ctx_hash(
        &program_id,
        POOL_ID,
        VK_ID_DEFAULT,
        1,
        0,
        1,
        false,
        &fr_to_be_bytes(&asset_in),
        25_000_000,
        0,
        None,
        &fr_to_be_bytes(&asset_out),
        24_000_000,
        &router_id,
        &router_accs,
        &[],
        &ost,
        &obl,
        &dhead,
        &dmask,
        &clob_data,
        &ch_memo,
    );
    let b_clob = prover.build_and_prove(
        sr,
        asset_in,
        asset_in,
        25_000_000,
        0,
        ctx_clob,
        true,
        [
            JoinSplitInputWitness {
                spend_sk: alice.spend_sk,
                tweak: tw,
                asset_id: asset_in,
                amount: 100_000_000,
                blinding: bl,
                is_dummy: false,
                merkle_path: path,
            },
            JoinSplitInputWitness {
                spend_sk: alice.spend_sk,
                tweak: Fr::from(0u64),
                asset_id: asset_in,
                amount: 0,
                blinding: Fr::from(1u64),
                is_dummy: true,
                merkle_path: MerklePath4Ary::default(),
            },
        ],
        [
            JoinSplitOutputWitness {
                stealth_owner: derive_stealth_owner(alice.spend_pk, ch_tw),
                asset_id: asset_in,
                amount: 75_000_000,
                blinding: ch_bl,
            },
            JoinSplitOutputWitness::dummy(asset_in, Fr::from(2u64)),
            JoinSplitOutputWitness::dummy(asset_in, Fr::from(3u64)),
        ],
        [0xC6; 32],
    );
    let cu_clob = expect_ok(
        send_v1(
            &mut svm,
            &relayer,
            &[],
            &[to_svm_ix(&build_exec_via_escrow(
                program_id,
                relayer.pubkey(),
                POOL_ID,
                VK_ID_DEFAULT,
                rk,
                ri,
                1,
                0,
                0,
                0,
                0,
                0,
                1,
                false,
                (mint_in, vault_in, esc0_in, spl_token_id()),
                (mint_out, vault_out, esc0_out, spl_token_id()),
                0,
                None,
                (None, None, None),
                &b_clob.proof_192,
                &b_clob.nf0,
                &b_clob.nf1,
                &b_clob.cm0,
                &b_clob.cm1,
                &b_clob.cm2,
                25_000_000,
                24_000_000,
                &ost,
                &obl,
                &dhead,
                &dmask,
                router_id,
                &clob_data,
                router_accs,
                &[],
                &ch_memo,
            ))],
            400_000,
        ),
        "Discrete-lot CLOB fill leaving 158 rounding dust MUST succeed via atomic dust sweep",
    );
    assert_eq!(token_balance(&svm, &esc0_in), 77, "escrow_in_ata MUST return strictly to pre-CPI baseline");
    assert_eq!(token_balance(&svm, &vault_in), 75_000_158, "vault_in_ata MUST recover 158 CLOB rounding dust");
    assert_eq!(token_balance(&svm, &dex_in), 24_999_842, "CLOB received exact lot-filled input");
    assert_eq!(token_balance(&svm, &vault_out), 24_950_000, "vault_out_ata received full output");
    assert_eq!(token_balance(&svm, &esc0_out), 0, "escrow_out_ata drained cleanly");
    println!("  [V1.4.0 CLOB TEST PASSED] Manifest/CLOB 158-unit rounding dust swept atomically ({cu_clob} CU); 0-spend no-op rejected with 6022");
}

// ============================================================================
// TEST 16: v1.5.0 Protocol-Neutral ExecViaEscrow Comprehensive Suite
//   (1) 20% partial fill WITHOUT EXEC_FLAG_REFUND_LEFTOVER -> REJECTS 6022 (closes H-1 silent burn!)
//   (2) 20% partial fill WITH EXEC_FLAG_REFUND_LEFTOVER -> mints BOTH AUD1DYN1 + AUD1RFD1,
//       FVK decrypts both with distinct dedup tags, AND Alice spends refunded note in Groth16 Transact!
//   (3) Same-mint yield/lending (USDC -> USDC, +5% yield, escrow_in_ata == escrow_out_ata)
//   (4) EXEC_FLAG_ZERO_OUTPUT (loan repay / burn / margin: read-only GlobalRootHistory + 0 notes)
//       AND EXEC_FLAG_ZERO_OUTPUT | EXEC_FLAG_REFUND_LEFTOVER (partial repay refunding unused input)
//   (5) EXEC_FLAG_NATIVE_SOL_IN | EXEC_FLAG_REFUND_LEFTOVER (WSOL -> SOL -> SPL + SOL refund)
//       AND EXEC_EXT_FLAG_NATIVE_SOL_OUT | EXEC_FLAG_FEE_ON_OUTPUT (SPL -> SOL -> WSOL with stray lamports)
//   (6) EXEC_EXT_FLAG_SEPARATE_HOOK_ACCOUNTS against TAG_STRICT_HOOK_SWAP (Token-2022 TransferHook,
//       zero router_accounts pollution, hook invoked across all 4 transfers!)
// ============================================================================
#[test]
fn test_v150_protocol_neutral_exec_via_escrow_suite() {
    let program_id = Address::new_from_array(AUDREN_PROGRAM_ID);
    let router_id = Keypair::new().pubkey();
    let hook_id = Keypair::new().pubkey();
    let mut svm = new_svm(program_id, Some(router_id), Some(hook_id));
    let prover = AudrenProver::from_canonical_pk();

    let payer = Keypair::new();
    let relayer = Keypair::new();
    svm.airdrop(&payer.pubkey(), 300_000_000_000).unwrap();
    svm.airdrop(&relayer.pubkey(), 100_000_000_000).unwrap();
    svm.warp_to_slot(250);
    let vault_wsol = bootstrap_pool(&mut svm, program_id, &payer, 4);

    let alice = AudrenKeys::from_seed(&[0xD5u8; 32]);
    let fvk = alice.full_viewing_key();
    let (va, _) = derive_vault_auth_pda(&program_id, POOL_ID);
    let (esc0, _) = derive_escrow_pda(&program_id, POOL_ID, 0);
    svm.airdrop(&esc0, 5_000_000).unwrap();

    // Init mock router with 10_000 bps (1:1) and 50 SOL liquidity
    let dex_pool = dex_pool_pda(&router_id);
    expect_ok(
        send_v1(
            &mut svm,
            &payer,
            &[],
            &[dex_init_ix(router_id, payer.pubkey(), 10_000, 50_000_000_000)],
            200_000,
        ),
        "init v1.5.0 mock router",
    );

    let usdc = create_spl_mint(&mut svm, &payer, 6);
    let usdt = create_spl_mint(&mut svm, &payer, 6);
    let payer_usdc = create_canonical_ata(&mut svm, &payer, payer.pubkey(), usdc, spl_token_id());
    let vault_usdc = create_canonical_ata(&mut svm, &payer, va, usdc, spl_token_id());
    let esc0_usdc = create_canonical_ata(&mut svm, &payer, esc0, usdc, spl_token_id());
    let dex_usdc = create_canonical_ata(&mut svm, &payer, dex_pool, usdc, spl_token_id());

    let vault_usdt = create_canonical_ata(&mut svm, &payer, va, usdt, spl_token_id());
    let esc0_usdt = create_canonical_ata(&mut svm, &payer, esc0, usdt, spl_token_id());
    let dex_usdt = create_canonical_ata(&mut svm, &payer, dex_pool, usdt, spl_token_id());
    let relayer_wsol = create_canonical_ata(&mut svm, &payer, relayer.pubkey(), wsol_mint_id(), spl_token_id());
    let recip_usdc = create_canonical_ata(&mut svm, &payer, payer.pubkey(), usdc, spl_token_id());

    mint_to(&mut svm, &payer, spl_token_id(), usdc, payer_usdc, 500_000_000);
    mint_to(&mut svm, &payer, spl_token_id(), usdc, dex_usdc, 500_000_000);
    mint_to(&mut svm, &payer, spl_token_id(), usdt, dex_usdt, 500_000_000);

    // Deposit 100M USDC (lane 0, leaf 0), 100M USDC (lane 0, leaf 1), 100M USDC (lane 0, leaf 2),
    // and 100M SOL (lane 0, leaf 3)
    let mut deps_usdc = Vec::new();
    for i in 0..3u8 {
        let (tw, bl, memo) =
            encrypt_note_memo(&alice.view_pk, [0xD0 + i; 32], 100_000_000, &usdc.to_bytes()).unwrap();
        expect_ok(
            send_v1(
                &mut svm,
                &payer,
                &[],
                &[to_svm_ix(&build_deposit(
                    program_id,
                    payer.pubkey(),
                    POOL_ID,
                    usdc,
                    payer_usdc,
                    vault_usdc,
                    spl_token_id(),
                    0,
                    0,
                    0,
                    0,
                    None,
                    None,
                    false,
                    false,
                    100_000_000,
                    derive_stealth_owner(alice.spend_pk, tw),
                    bl,
                    &memo,
                    &[],
                ))],
                200_000,
            ),
            "deposit USDC note",
        );
        deps_usdc.push((tw, bl));
    }
    let (tw_sol, bl_sol, memo_sol) =
        encrypt_note_memo(&alice.view_pk, [0xD9; 32], 100_000_000, &WSOL_MINT).unwrap();
    expect_ok(
        send_v1(
            &mut svm,
            &payer,
            &[],
            &[to_svm_ix(&build_deposit(
                program_id,
                payer.pubkey(),
                POOL_ID,
                wsol_mint_id(),
                payer.pubkey(),
                vault_wsol,
                spl_token_id(),
                0,
                0,
                0,
                0,
                None,
                None,
                true,
                false,
                100_000_000,
                derive_stealth_owner(alice.spend_pk, tw_sol),
                bl_sol,
                &memo_sol,
                &[],
            ))],
            200_000,
        ),
        "deposit WSOL note",
    );

    let asset_usdc = asset_id_for_mint(Some(&usdc));
    let asset_usdt = asset_id_for_mint(Some(&usdt));
    let asset_wsol = asset_id_for_mint(Some(&wsol_mint_id()));
    let router_usdc_usdt = vec![
        AudrenAccountMeta::writable(esc0, false),
        AudrenAccountMeta::writable(esc0_usdc, false),
        AudrenAccountMeta::writable(dex_usdc, false),
        AudrenAccountMeta::writable(dex_pool, false),
        AudrenAccountMeta::writable(dex_usdt, false),
        AudrenAccountMeta::writable(esc0_usdt, false),
        AudrenAccountMeta::readonly(usdc, false),
        AudrenAccountMeta::readonly(usdt, false),
        AudrenAccountMeta::readonly(spl_token_id(), false),
        AudrenAccountMeta::readonly(spl_token_id(), false),
    ];

    // --- (1) 20% partial fill (80M filled, 20M leftover > 10 bps cap) WITHOUT REFUND_LEFTOVER -> REJECT 6022! ---
    let (path0, rk0, ri0, sr0) = reconstruct_witness_with(
        |a| svm.get_account(a).map(|x| x.data),
        &program_id,
        POOL_ID,
        0,
        0,
        alice.full_viewing_key().nk,
    )
    .unwrap();
    let (dtw1, dbl1, dhead1, dmask1) = prepare_dynamic_note_memo(&alice.view_pk, [0xE1; 32]).unwrap();
    let ost1 = fr_to_be_bytes(&derive_stealth_owner(alice.spend_pk, dtw1));
    let obl1 = fr_to_be_bytes(&dbl1);
    let partial_data = dex_swap_spl_to_spl_data(0, 80_000_000, 79_000_000, 6, 6);
    let ctx_burn = try_compute_exec_ctx_hash_v2(
        &program_id,
        POOL_ID,
        VK_ID_DEFAULT,
        1,
        0,
        0,
        ExecViaEscrowOptions::default(),
        &fr_to_be_bytes(&asset_usdc),
        100_000_000,
        0,
        None,
        &fr_to_be_bytes(&asset_usdt),
        75_000_000,
        &router_id,
        &router_usdc_usdt,
        None,
        &[],
        &ost1,
        &obl1,
        &dhead1,
        &dmask1,
        &partial_data,
        &[],
    )
    .unwrap();
    let b_burn = prover.build_and_prove(
        sr0,
        asset_usdc,
        asset_usdc,
        100_000_000,
        0,
        ctx_burn,
        true,
        [
            JoinSplitInputWitness {
                spend_sk: alice.spend_sk,
                tweak: deps_usdc[0].0,
                asset_id: asset_usdc,
                amount: 100_000_000,
                blinding: deps_usdc[0].1,
                is_dummy: false,
                merkle_path: path0.clone(),
            },
            JoinSplitInputWitness {
                spend_sk: alice.spend_sk,
                tweak: Fr::from(0u64),
                asset_id: asset_usdc,
                amount: 0,
                blinding: Fr::from(1u64),
                is_dummy: true,
                merkle_path: MerklePath4Ary::default(),
            },
        ],
        [
            JoinSplitOutputWitness::dummy(asset_usdc, Fr::from(1u64)),
            JoinSplitOutputWitness::dummy(asset_usdc, Fr::from(2u64)),
            JoinSplitOutputWitness::dummy(asset_usdc, Fr::from(3u64)),
        ],
        [0xE2; 32],
    );
    expect_err_code(
        send_v1(
            &mut svm,
            &relayer,
            &[],
            &[to_svm_ix(&try_build_exec_via_escrow_v2(
                program_id,
                relayer.pubkey(),
                POOL_ID,
                VK_ID_DEFAULT,
                rk0,
                ri0,
                1,
                0,
                0,
                0,
                0,
                0,
                0,
                ExecViaEscrowOptions::default(),
                (usdc, vault_usdc, esc0_usdc, spl_token_id()),
                (usdt, vault_usdt, esc0_usdt, spl_token_id()),
                0,
                None,
                (None, None, None),
                &b_burn.proof_192,
                &b_burn.nf0,
                &b_burn.nf1,
                &b_burn.cm0,
                &b_burn.cm1,
                &b_burn.cm2,
                100_000_000,
                75_000_000,
                &ost1,
                &obl1,
                &dhead1,
                &dmask1,
                router_id,
                &partial_data,
                router_usdc_usdt.clone(),
                &[],
                &[],
                &[],
            )
            .unwrap())],
            450_000,
        ),
        6022,
        "20% partial fill without REFUND_LEFTOVER MUST revert 6022 (never silently burn!)",
    );

    // --- (2) Same 20% partial fill WITH EXEC_FLAG_REFUND_LEFTOVER -> lossless AUD1DYN1 + AUD1RFD1! ---
    let opt_rfd = ExecViaEscrowOptions {
        refund_leftover: true,
        ..Default::default()
    };
    let ctx_rfd = try_compute_exec_ctx_hash_v2(
        &program_id,
        POOL_ID,
        VK_ID_DEFAULT,
        1,
        0,
        0,
        opt_rfd,
        &fr_to_be_bytes(&asset_usdc),
        100_000_000,
        0,
        None,
        &fr_to_be_bytes(&asset_usdt),
        75_000_000,
        &router_id,
        &router_usdc_usdt,
        None,
        &[],
        &ost1,
        &obl1,
        &dhead1,
        &dmask1,
        &partial_data,
        &[],
    )
    .unwrap();
    let b_rfd = prover.build_and_prove(
        sr0,
        asset_usdc,
        asset_usdc,
        100_000_000,
        0,
        ctx_rfd,
        true,
        [
            JoinSplitInputWitness {
                spend_sk: alice.spend_sk,
                tweak: deps_usdc[0].0,
                asset_id: asset_usdc,
                amount: 100_000_000,
                blinding: deps_usdc[0].1,
                is_dummy: false,
                merkle_path: path0,
            },
            JoinSplitInputWitness {
                spend_sk: alice.spend_sk,
                tweak: Fr::from(0u64),
                asset_id: asset_usdc,
                amount: 0,
                blinding: Fr::from(1u64),
                is_dummy: true,
                merkle_path: MerklePath4Ary::default(),
            },
        ],
        [
            JoinSplitOutputWitness::dummy(asset_usdc, Fr::from(1u64)),
            JoinSplitOutputWitness::dummy(asset_usdc, Fr::from(2u64)),
            JoinSplitOutputWitness::dummy(asset_usdc, Fr::from(3u64)),
        ],
        [0xE3; 32],
    );
    let cu_rfd = expect_ok(
        send_v1(
            &mut svm,
            &relayer,
            &[],
            &[to_svm_ix(&try_build_exec_via_escrow_v2(
                program_id,
                relayer.pubkey(),
                POOL_ID,
                VK_ID_DEFAULT,
                rk0,
                ri0,
                1,
                0,
                0,
                0,
                0,
                0,
                0,
                opt_rfd,
                (usdc, vault_usdc, esc0_usdc, spl_token_id()),
                (usdt, vault_usdt, esc0_usdt, spl_token_id()),
                0,
                None,
                (None, None, None),
                &b_rfd.proof_192,
                &b_rfd.nf0,
                &b_rfd.nf1,
                &b_rfd.cm0,
                &b_rfd.cm1,
                &b_rfd.cm2,
                100_000_000,
                75_000_000,
                &ost1,
                &obl1,
                &dhead1,
                &dmask1,
                router_id,
                &partial_data,
                router_usdc_usdt.clone(),
                &[],
                &[],
                &[],
            )
            .unwrap())],
            500_000,
        ),
        "20% partial fill WITH EXEC_FLAG_REFUND_LEFTOVER",
    );
    assert_eq!(token_balance(&svm, &vault_usdt), 79_000_000);
    assert_eq!(token_balance(&svm, &vault_usdc), 220_000_000, "20M leftover swept back to vault_usdc");
    // Verify BOTH lane 1 leaf 0 (AUD1RFD1 20M USDC) AND leaf 1 (AUD1DYN1 79M USDT) decrypt & verify!
    let memo_l1 = svm.get_account(&derive_memo_pda(&program_id, POOL_ID, 1, 0).0).unwrap().data;
    let sub_l1 = svm.get_account(&derive_subtree_pda(&program_id, POOL_ID, 1, 0).0).unwrap().data;
    assert_eq!(read_u16(&memo_l1, MM_OFF_COUNT), 2);
    let dec_rfd = try_decrypt_and_verify_memo_entry(
        &fvk,
        [memo_l1[MM_OFF_VIEW_TAGS], memo_l1[MM_OFF_VIEW_TAGS + 1]],
        &read_32(&memo_l1, MM_OFF_EPHEMERAL_PKS),
        memo_l1[MM_OFF_CIPHERTEXTS..MM_OFF_CIPHERTEXTS + MEMO_CT_LEN].try_into().unwrap(),
        &read_32(&sub_l1, SB_OFF_LEAVES),
    )
    .expect("AUD1RFD1 refund note must decrypt & verify");
    assert_eq!(dec_rfd.amount, 20_000_000);
    assert_eq!(dec_rfd.mint, usdc.to_bytes());
    assert_eq!(dec_rfd.memo_flags, 1);
    let dec_out = try_decrypt_and_verify_memo_entry(
        &fvk,
        [memo_l1[MM_OFF_VIEW_TAGS + 2], memo_l1[MM_OFF_VIEW_TAGS + 3]],
        &read_32(&memo_l1, MM_OFF_EPHEMERAL_PKS + 32),
        memo_l1[MM_OFF_CIPHERTEXTS + MEMO_CT_LEN..MM_OFF_CIPHERTEXTS + 2 * MEMO_CT_LEN].try_into().unwrap(),
        &read_32(&sub_l1, SB_OFF_LEAVES + 32),
    )
    .expect("AUD1DYN1 output note must decrypt & verify");
    assert_eq!(dec_out.amount, 79_000_000);
    assert_eq!(dec_out.mint, usdt.to_bytes());

    // Spend the refunded AUD1RFD1 note (lane 1, leaf 0) right away via full-exit Transact!
    let (path_rfd, rk_rfd, ri_rfd, sr_rfd) = reconstruct_witness_with(
        |a| svm.get_account(a).map(|x| x.data),
        &program_id,
        POOL_ID,
        1,
        0,
        alice.full_viewing_key().nk,
    )
    .unwrap();
    let ctx_spend_rfd = compute_transact_ctx_hash(
        &program_id,
        POOL_ID,
        VK_ID_DEFAULT,
        1,
        0,
        ASSET_MODE_PUBLIC,
        false,
        Some(&recip_usdc),
        None,
        &fr_to_be_bytes(&asset_usdc),
        20_000_000,
        0,
        &[],
    );
    let b_spend_rfd = prover.build_and_prove(
        sr_rfd,
        asset_usdc,
        asset_usdc,
        20_000_000,
        0,
        ctx_spend_rfd,
        true,
        [
            JoinSplitInputWitness {
                spend_sk: alice.spend_sk,
                tweak: dec_rfd.tweak,
                asset_id: asset_usdc,
                amount: 20_000_000,
                blinding: dec_rfd.blinding,
                is_dummy: false,
                merkle_path: path_rfd,
            },
            JoinSplitInputWitness {
                spend_sk: alice.spend_sk,
                tweak: Fr::from(0u64),
                asset_id: asset_usdc,
                amount: 0,
                blinding: Fr::from(1u64),
                is_dummy: true,
                merkle_path: MerklePath4Ary::default(),
            },
        ],
        [
            JoinSplitOutputWitness::dummy(asset_usdc, Fr::from(1u64)),
            JoinSplitOutputWitness::dummy(asset_usdc, Fr::from(2u64)),
            JoinSplitOutputWitness::dummy(asset_usdc, Fr::from(3u64)),
        ],
        [0xE4; 32],
    );
    expect_ok(
        send_v1(
            &mut svm,
            &relayer,
            &[],
            &[to_svm_ix(&build_transact(
                program_id,
                relayer.pubkey(),
                POOL_ID,
                VK_ID_DEFAULT,
                rk_rfd,
                ri_rfd,
                1,
                0,
                0,
                0,
                0,
                0,
                ASSET_MODE_PUBLIC,
                false,
                Some((usdc, vault_usdc, spl_token_id())),
                (None, None, None),
                &b_spend_rfd.proof_192,
                &b_spend_rfd.nf0,
                &b_spend_rfd.nf1,
                &b_spend_rfd.cm0,
                &b_spend_rfd.cm1,
                &b_spend_rfd.cm2,
                20_000_000,
                0,
                recip_usdc,
                Address::default(),
                &[],
                &[],
            ))],
            300_000,
        ),
        "Spend lossless AUD1RFD1 refunded note via Groth16 Transact",
    );
    assert_eq!(token_balance(&svm, &vault_usdc), 200_000_000);

    // --- (3) Same-mint yield/lending: USDC -> USDC (+5% yield, escrow_in_ata == escrow_out_ata!) ---
    let (path1, rk1, ri1, sr1) = reconstruct_witness_with(
        |a| svm.get_account(a).map(|x| x.data),
        &program_id,
        POOL_ID,
        0,
        1,
        alice.full_viewing_key().nk,
    )
    .unwrap();
    let router_same = vec![
        AudrenAccountMeta::writable(esc0, false),
        AudrenAccountMeta::writable(esc0_usdc, false),
        AudrenAccountMeta::writable(dex_usdc, false),
        AudrenAccountMeta::writable(dex_pool, false),
        AudrenAccountMeta::writable(dex_usdc, false),
        AudrenAccountMeta::writable(esc0_usdc, false),
        AudrenAccountMeta::readonly(usdc, false),
        AudrenAccountMeta::readonly(usdc, false),
        AudrenAccountMeta::readonly(spl_token_id(), false),
        AudrenAccountMeta::readonly(spl_token_id(), false),
    ];
    let same_data = dex_swap_spl_to_spl_data(0, 100_000_000, 105_000_000, 6, 6);
    let (dtw_sm, dbl_sm, dhead_sm, dmask_sm) =
        prepare_dynamic_note_memo(&alice.view_pk, [0xE5; 32]).unwrap();
    let ost_sm = fr_to_be_bytes(&derive_stealth_owner(alice.spend_pk, dtw_sm));
    let obl_sm = fr_to_be_bytes(&dbl_sm);
    let ctx_sm = try_compute_exec_ctx_hash_v2(
        &program_id,
        POOL_ID,
        VK_ID_DEFAULT,
        2,
        0,
        0,
        ExecViaEscrowOptions::default(),
        &fr_to_be_bytes(&asset_usdc),
        100_000_000,
        0,
        None,
        &fr_to_be_bytes(&asset_usdc),
        104_000_000,
        &router_id,
        &router_same,
        None,
        &[],
        &ost_sm,
        &obl_sm,
        &dhead_sm,
        &dmask_sm,
        &same_data,
        &[],
    )
    .unwrap();
    let b_sm = prover.build_and_prove(
        sr1,
        asset_usdc,
        asset_usdc,
        100_000_000,
        0,
        ctx_sm,
        true,
        [
            JoinSplitInputWitness {
                spend_sk: alice.spend_sk,
                tweak: deps_usdc[1].0,
                asset_id: asset_usdc,
                amount: 100_000_000,
                blinding: deps_usdc[1].1,
                is_dummy: false,
                merkle_path: path1,
            },
            JoinSplitInputWitness {
                spend_sk: alice.spend_sk,
                tweak: Fr::from(0u64),
                asset_id: asset_usdc,
                amount: 0,
                blinding: Fr::from(1u64),
                is_dummy: true,
                merkle_path: MerklePath4Ary::default(),
            },
        ],
        [
            JoinSplitOutputWitness::dummy(asset_usdc, Fr::from(1u64)),
            JoinSplitOutputWitness::dummy(asset_usdc, Fr::from(2u64)),
            JoinSplitOutputWitness::dummy(asset_usdc, Fr::from(3u64)),
        ],
        [0xE6; 32],
    );
    let cu_same = expect_ok(
        send_v1(
            &mut svm,
            &relayer,
            &[],
            &[to_svm_ix(&try_build_exec_via_escrow_v2(
                program_id,
                relayer.pubkey(),
                POOL_ID,
                VK_ID_DEFAULT,
                rk1,
                ri1,
                2,
                0,
                0,
                0,
                0,
                0,
                0,
                ExecViaEscrowOptions::default(),
                (usdc, vault_usdc, esc0_usdc, spl_token_id()),
                (usdc, vault_usdc, esc0_usdc, spl_token_id()),
                0,
                None,
                (None, None, None),
                &b_sm.proof_192,
                &b_sm.nf0,
                &b_sm.nf1,
                &b_sm.cm0,
                &b_sm.cm1,
                &b_sm.cm2,
                100_000_000,
                104_000_000,
                &ost_sm,
                &obl_sm,
                &dhead_sm,
                &dmask_sm,
                router_id,
                &same_data,
                router_same.clone(),
                &[],
                &[],
                &[],
            )
            .unwrap())],
            450_000,
        ),
        "Same-mint USDC->USDC +5% yield ExecViaEscrow",
    );
    assert_eq!(token_balance(&svm, &vault_usdc), 205_000_000);
    assert_eq!(token_balance(&svm, &esc0_usdc), 0);

    // --- (4) EXEC_FLAG_ZERO_OUTPUT (loan repayment: 100M USDC consumed, 0 output, roots_acc READ-ONLY!) ---
    let (path2, rk2, ri2, sr2) = reconstruct_witness_with(
        |a| svm.get_account(a).map(|x| x.data),
        &program_id,
        POOL_ID,
        0,
        2,
        alice.full_viewing_key().nk,
    )
    .unwrap();
    let repay_data = dex_swap_spl_to_spl_data(0, 100_000_000, 0, 6, 6);
    let opt_zero = ExecViaEscrowOptions {
        zero_output: true,
        ..Default::default()
    };
    let ctx_zero = try_compute_exec_ctx_hash_v2(
        &program_id,
        POOL_ID,
        VK_ID_DEFAULT,
        3,
        0,
        0,
        opt_zero,
        &fr_to_be_bytes(&asset_usdc),
        100_000_000,
        0,
        None,
        &fr_to_be_bytes(&asset_usdc),
        0,
        &router_id,
        &router_same,
        None,
        &[],
        &[0u8; 32],
        &[0u8; 32],
        &[0u8; 34],
        &[0u8; 72],
        &repay_data,
        &[],
    )
    .unwrap();
    let b_zero = prover.build_and_prove(
        sr2,
        asset_usdc,
        asset_usdc,
        100_000_000,
        0,
        ctx_zero,
        true,
        [
            JoinSplitInputWitness {
                spend_sk: alice.spend_sk,
                tweak: deps_usdc[2].0,
                asset_id: asset_usdc,
                amount: 100_000_000,
                blinding: deps_usdc[2].1,
                is_dummy: false,
                merkle_path: path2,
            },
            JoinSplitInputWitness {
                spend_sk: alice.spend_sk,
                tweak: Fr::from(0u64),
                asset_id: asset_usdc,
                amount: 0,
                blinding: Fr::from(1u64),
                is_dummy: true,
                merkle_path: MerklePath4Ary::default(),
            },
        ],
        [
            JoinSplitOutputWitness::dummy(asset_usdc, Fr::from(1u64)),
            JoinSplitOutputWitness::dummy(asset_usdc, Fr::from(2u64)),
            JoinSplitOutputWitness::dummy(asset_usdc, Fr::from(3u64)),
        ],
        [0xE7; 32],
    );
    let zero_ix = to_svm_ix(
        &try_build_exec_via_escrow_v2(
            program_id,
            relayer.pubkey(),
            POOL_ID,
            VK_ID_DEFAULT,
            rk2,
            ri2,
            3,
            0,
            0,
            0,
            0,
            0,
            0,
            opt_zero,
            (usdc, vault_usdc, esc0_usdc, spl_token_id()),
            (usdc, vault_usdc, esc0_usdc, spl_token_id()),
            0,
            None,
            (None, None, None),
            &b_zero.proof_192,
            &b_zero.nf0,
            &b_zero.nf1,
            &b_zero.cm0,
            &b_zero.cm1,
            &b_zero.cm2,
            100_000_000,
            0,
            &[0u8; 32],
            &[0u8; 32],
            &[0u8; 34],
            &[0u8; 72],
            router_id,
            &repay_data,
            router_same,
            &[],
            &[],
            &[],
        )
        .unwrap(),
    );
    assert!(
        !zero_ix.accounts[2].is_writable,
        "ZERO_OUTPUT with change_mask=0 & !refund_leftover MUST mark GlobalRootHistory READ-ONLY!"
    );
    let cu_zero = expect_ok(
        send_v1(&mut svm, &relayer, &[], &[zero_ix], 400_000),
        "EXEC_FLAG_ZERO_OUTPUT loan repayment (0 output, read-only GlobalRootHistory)",
    );
    assert_eq!(token_balance(&svm, &vault_usdc), 105_000_000);
    assert_eq!(
        read_u64(&svm.get_account(&derive_lane_pda(&program_id, POOL_ID, 3).0).unwrap().data, LN_OFF_NEXT_LEAF),
        0,
        "ZERO_OUTPUT appended 0 notes"
    );

    // --- (5a) EXEC_FLAG_NATIVE_SOL_IN | EXEC_FLAG_REFUND_LEFTOVER (WSOL->SOL->USDT with 15M SOL refund!) ---
    let (path_sol, rk_sol, ri_sol, sr_sol) = reconstruct_witness_with(
        |a| svm.get_account(a).map(|x| x.data),
        &program_id,
        POOL_ID,
        0,
        3,
        alice.full_viewing_key().nk,
    )
    .unwrap();
    let (dtw_si, dbl_si, dhead_si, dmask_si) =
        prepare_dynamic_note_memo(&alice.view_pk, [0xE8; 32]).unwrap();
    let ost_si = fr_to_be_bytes(&derive_stealth_owner(alice.spend_pk, dtw_si));
    let obl_si = fr_to_be_bytes(&dbl_si);
    // TAG_SWAP_SOL_TO_SPL (4): amount_in=100M, out=85M USDT, dec=6, leave_dust=15M lamports
    let mut sol_in_data = Vec::with_capacity(26);
    sol_in_data.push(4u8);
    sol_in_data.extend_from_slice(&100_000_000u64.to_le_bytes());
    sol_in_data.extend_from_slice(&85_000_000u64.to_le_bytes());
    sol_in_data.push(6u8);
    sol_in_data.extend_from_slice(&15_000_000u64.to_le_bytes());
    let router_sol_in = vec![
        AudrenAccountMeta::writable(esc0, false),
        AudrenAccountMeta::writable(dex_pool, false),
        AudrenAccountMeta::writable(dex_usdt, false),
        AudrenAccountMeta::writable(esc0_usdt, false),
        AudrenAccountMeta::readonly(usdt, false),
        AudrenAccountMeta::readonly(spl_token_id(), false),
        AudrenAccountMeta::readonly(sys_program_id(), false),
    ];
    let opt_sol_in = ExecViaEscrowOptions {
        refund_leftover: true,
        native_sol_in: true,
        ..Default::default()
    };
    let ctx_sol_in = try_compute_exec_ctx_hash_v2(
        &program_id,
        POOL_ID,
        VK_ID_DEFAULT,
        3,
        0,
        0,
        opt_sol_in,
        &fr_to_be_bytes(&asset_wsol),
        100_000_000,
        0,
        None,
        &fr_to_be_bytes(&asset_usdt),
        80_000_000,
        &router_id,
        &router_sol_in,
        None,
        &[],
        &ost_si,
        &obl_si,
        &dhead_si,
        &dmask_si,
        &sol_in_data,
        &[],
    )
    .unwrap();
    let b_sol_in = prover.build_and_prove(
        sr_sol,
        asset_wsol,
        asset_wsol,
        100_000_000,
        0,
        ctx_sol_in,
        true,
        [
            JoinSplitInputWitness {
                spend_sk: alice.spend_sk,
                tweak: tw_sol,
                asset_id: asset_wsol,
                amount: 100_000_000,
                blinding: bl_sol,
                is_dummy: false,
                merkle_path: path_sol,
            },
            JoinSplitInputWitness {
                spend_sk: alice.spend_sk,
                tweak: Fr::from(0u64),
                asset_id: asset_wsol,
                amount: 0,
                blinding: Fr::from(1u64),
                is_dummy: true,
                merkle_path: MerklePath4Ary::default(),
            },
        ],
        [
            JoinSplitOutputWitness::dummy(asset_wsol, Fr::from(1u64)),
            JoinSplitOutputWitness::dummy(asset_wsol, Fr::from(2u64)),
            JoinSplitOutputWitness::dummy(asset_wsol, Fr::from(3u64)),
        ],
        [0xE9; 32],
    );
    let (unwrap_pda_si, _) = derive_unwrap_pda(&program_id, POOL_ID, &b_sol_in.nf0);
    let cu_sol_in = expect_ok(
        send_v1(
            &mut svm,
            &relayer,
            &[],
            &[to_svm_ix(&try_build_exec_via_escrow_v2(
                program_id,
                relayer.pubkey(),
                POOL_ID,
                VK_ID_DEFAULT,
                rk_sol,
                ri_sol,
                3,
                0,
                0,
                0,
                0,
                0,
                0,
                opt_sol_in,
                (wsol_mint_id(), vault_wsol, unwrap_pda_si, spl_token_id()),
                (usdt, vault_usdt, esc0_usdt, spl_token_id()),
                0,
                None,
                (None, None, None),
                &b_sol_in.proof_192,
                &b_sol_in.nf0,
                &b_sol_in.nf1,
                &b_sol_in.cm0,
                &b_sol_in.cm1,
                &b_sol_in.cm2,
                100_000_000,
                80_000_000,
                &ost_si,
                &obl_si,
                &dhead_si,
                &dmask_si,
                router_id,
                &sol_in_data,
                router_sol_in,
                &[],
                &[],
                &[],
            )
            .unwrap())],
            500_000,
        ),
        "EXEC_FLAG_NATIVE_SOL_IN | EXEC_FLAG_REFUND_LEFTOVER (15M SOL refund)",
    );
    assert_eq!(token_balance(&svm, &vault_wsol), 15_000_000, "15M leftover SOL wrapped back into vault_wsol");
    assert_eq!(svm.get_account(&esc0).unwrap().lamports, 5_000_000, "escrow lamports restored strictly");
    assert_eq!(
        read_u64(&svm.get_account(&derive_lane_pda(&program_id, POOL_ID, 3).0).unwrap().data, LN_OFF_NEXT_LEAF),
        2,
        "both AUD1DYN1 USDT + AUD1RFD1 WSOL notes minted on lane 3"
    );

    // --- (5b) EXEC_EXT_FLAG_NATIVE_SOL_OUT | EXEC_FLAG_FEE_ON_OUTPUT (USDT->Native SOL->WSOL)
    //          WITH 7_777_777 pre-donated stray lamports on vault_wsol to prove immune to lamport theft! ---
    expect_ok(
        send_v1(
            &mut svm,
            &payer,
            &[],
            &[sys_ix::transfer(&payer.pubkey(), &vault_wsol, 7_777_777)],
            50_000,
        ),
        "donate 7_777_777 unsynced stray lamports to vault_wsol",
    );
    let (path_u, rk_u, ri_u, sr_u) = reconstruct_witness_with(
        |a| svm.get_account(a).map(|x| x.data),
        &program_id,
        POOL_ID,
        1,
        1,
        alice.full_viewing_key().nk,
    )
    .unwrap();
    // TAG_SWAP_SPL_TO_SOL (3): amount_in=79_000_000 USDT, dec=6 -> pays 79_000_000 native SOL to esc0!
    let mut sol_out_data = Vec::with_capacity(10);
    sol_out_data.push(3u8);
    sol_out_data.extend_from_slice(&79_000_000u64.to_le_bytes());
    sol_out_data.push(6u8);
    let router_sol_out = vec![
        AudrenAccountMeta::writable(esc0, false),
        AudrenAccountMeta::writable(esc0_usdt, false),
        AudrenAccountMeta::writable(dex_usdt, false),
        AudrenAccountMeta::writable(dex_pool, false),
        AudrenAccountMeta::readonly(usdt, false),
        AudrenAccountMeta::readonly(spl_token_id(), false),
    ];
    let opt_sol_out = ExecViaEscrowOptions {
        fee_on_output: true,
        native_sol_out: true,
        ..Default::default()
    };
    let (dtw_so, dbl_so, dhead_so, dmask_so) =
        prepare_dynamic_note_memo(&alice.view_pk, [0xEA; 32]).unwrap();
    let ost_so = fr_to_be_bytes(&derive_stealth_owner(alice.spend_pk, dtw_so));
    let obl_so = fr_to_be_bytes(&dbl_so);
    let ctx_sol_out = try_compute_exec_ctx_hash_v2(
        &program_id,
        POOL_ID,
        VK_ID_DEFAULT,
        2,
        0,
        0,
        opt_sol_out,
        &fr_to_be_bytes(&asset_usdt),
        79_000_000,
        2_000_000,
        Some(&relayer_wsol),
        &fr_to_be_bytes(&asset_wsol),
        77_000_000,
        &router_id,
        &router_sol_out,
        None,
        &[],
        &ost_so,
        &obl_so,
        &dhead_so,
        &dmask_so,
        &sol_out_data,
        &[],
    )
    .unwrap();
    let b_sol_out = prover.build_and_prove(
        sr_u,
        asset_usdt,
        asset_usdt,
        79_000_000,
        0,
        ctx_sol_out,
        true,
        [
            JoinSplitInputWitness {
                spend_sk: alice.spend_sk,
                tweak: dec_out.tweak,
                asset_id: asset_usdt,
                amount: 79_000_000,
                blinding: dec_out.blinding,
                is_dummy: false,
                merkle_path: path_u,
            },
            JoinSplitInputWitness {
                spend_sk: alice.spend_sk,
                tweak: Fr::from(0u64),
                asset_id: asset_usdt,
                amount: 0,
                blinding: Fr::from(1u64),
                is_dummy: true,
                merkle_path: MerklePath4Ary::default(),
            },
        ],
        [
            JoinSplitOutputWitness::dummy(asset_usdt, Fr::from(1u64)),
            JoinSplitOutputWitness::dummy(asset_usdt, Fr::from(2u64)),
            JoinSplitOutputWitness::dummy(asset_usdt, Fr::from(3u64)),
        ],
        [0xEB; 32],
    );
    let cu_sol_out = expect_ok(
        send_v1(
            &mut svm,
            &relayer,
            &[],
            &[to_svm_ix(&try_build_exec_via_escrow_v2(
                program_id,
                relayer.pubkey(),
                POOL_ID,
                VK_ID_DEFAULT,
                rk_u,
                ri_u,
                2,
                0,
                0,
                0,
                0,
                0,
                0,
                opt_sol_out,
                (usdt, vault_usdt, esc0_usdt, spl_token_id()),
                (wsol_mint_id(), vault_wsol, esc0, spl_token_id()),
                2_000_000,
                Some(relayer_wsol),
                (None, None, None),
                &b_sol_out.proof_192,
                &b_sol_out.nf0,
                &b_sol_out.nf1,
                &b_sol_out.cm0,
                &b_sol_out.cm1,
                &b_sol_out.cm2,
                79_000_000,
                77_000_000,
                &ost_so,
                &obl_so,
                &dhead_so,
                &dmask_so,
                router_id,
                &sol_out_data,
                router_sol_out,
                &[],
                &[],
                &[],
            )
            .unwrap())],
            450_000,
        ),
        "EXEC_EXT_FLAG_NATIVE_SOL_OUT | EXEC_FLAG_FEE_ON_OUTPUT (immune to stray lamports)",
    );
    assert_eq!(token_balance(&svm, &relayer_wsol), 2_000_000, "relayer received exact 2M WSOL fee");
    // Verify committed note amount on lane 2 leaf 1 is strictly 77_000_000 (NOT 77_000_000 + 7_777_777!)
    let memo_l2 = svm.get_account(&derive_memo_pda(&program_id, POOL_ID, 2, 0).0).unwrap().data;
    let sub_l2 = svm.get_account(&derive_subtree_pda(&program_id, POOL_ID, 2, 0).0).unwrap().data;
    let dec_so = try_decrypt_and_verify_memo_entry(
        &fvk,
        [memo_l2[MM_OFF_VIEW_TAGS + 2], memo_l2[MM_OFF_VIEW_TAGS + 3]],
        &read_32(&memo_l2, MM_OFF_EPHEMERAL_PKS + 32),
        memo_l2[MM_OFF_CIPHERTEXTS + MEMO_CT_LEN..MM_OFF_CIPHERTEXTS + 2 * MEMO_CT_LEN].try_into().unwrap(),
        &read_32(&sub_l2, SB_OFF_LEAVES + 32),
    )
    .expect("NATIVE_SOL_OUT dynamic WSOL note must decrypt & verify");
    assert_eq!(
        dec_so.amount, 77_000_000,
        "committed WSOL note MUST equal exact user_gross_out (77M), immune to 7.77M stray lamports!"
    );

    // --- (6) EXEC_EXT_FLAG_SEPARATE_HOOK_ACCOUNTS against TAG_STRICT_HOOK_SWAP (Token-2022 TransferHook!) ---
    let hook_mint = create_t22_hook_mint(&mut svm, &payer, 6, hook_id);
    let extra_meta_pda =
        Address::find_program_address(&[b"extra-account-metas", hook_mint.as_ref()], &hook_id).0;
    let hook_state_pda =
        Address::find_program_address(&[b"hook_state", hook_mint.as_ref()], &hook_id).0;
    expect_ok(
        send_v1(
            &mut svm,
            &payer,
            &[],
            &[Instruction {
                program_id: hook_id,
                accounts: vec![
                    AccountMeta::new(payer.pubkey(), true),
                    AccountMeta::new_readonly(hook_mint, false),
                    AccountMeta::new(extra_meta_pda, false),
                    AccountMeta::new(hook_state_pda, false),
                    AccountMeta::new_readonly(sys_program_id(), false),
                ],
                data: vec![0u8],
            }],
            200_000,
        ),
        "init hook_mint extra metas for ExecViaEscrow",
    );
    let payer_hk = create_canonical_ata(&mut svm, &payer, payer.pubkey(), hook_mint, token_2022_id());
    let vault_hk = create_canonical_ata(&mut svm, &payer, va, hook_mint, token_2022_id());
    let esc0_hk = create_canonical_ata(&mut svm, &payer, esc0, hook_mint, token_2022_id());
    let dex_hk = create_canonical_ata(&mut svm, &payer, dex_pool, hook_mint, token_2022_id());
    mint_to(&mut svm, &payer, token_2022_id(), hook_mint, payer_hk, 50_000_000);
    mint_to(&mut svm, &payer, token_2022_id(), hook_mint, dex_hk, 50_000_000);

    let hook_only_metas = vec![
        AudrenAccountMeta::readonly(extra_meta_pda, false),
        AudrenAccountMeta::writable(hook_state_pda, false),
        AudrenAccountMeta::readonly(hook_id, false),
    ];
    let (tw_hk, bl_hk, memo_hk) =
        encrypt_note_memo(&alice.view_pk, [0xEC; 32], 40_000_000, &hook_mint.to_bytes()).unwrap();
    expect_ok(
        send_v1(
            &mut svm,
            &payer,
            &[],
            &[to_svm_ix(&build_deposit(
                program_id,
                payer.pubkey(),
                POOL_ID,
                hook_mint,
                payer_hk,
                vault_hk,
                token_2022_id(),
                0,
                0,
                0,
                0,
                None,
                None,
                false,
                false,
                40_000_000,
                derive_stealth_owner(alice.spend_pk, tw_hk),
                bl_hk,
                &memo_hk,
                &hook_only_metas,
            ))],
            250_000,
        ),
        "Deposit TransferHook mint for strict ExecViaEscrow test",
    );
    assert_eq!(read_u64(&svm.get_account(&hook_state_pda).unwrap().data, 0), 1);

    // Swap 40M hook_mint -> 39M USDT via TAG_STRICT_HOOK_SWAP (2):
    //   router_accounts = 10 base + 3 in_hook = 13 EXACT accounts;
    //   hook_accounts   = 3 accounts passed SEPARATELY via EXEC_EXT_FLAG_SEPARATE_HOOK_ACCOUNTS!
    let (path_hk, rk_hk, ri_hk, sr_hk) = reconstruct_witness_with(
        |a| svm.get_account(a).map(|x| x.data),
        &program_id,
        POOL_ID,
        0,
        4,
        alice.full_viewing_key().nk,
    )
    .unwrap();
    let asset_hk = asset_id_for_mint(Some(&hook_mint));
    let mut strict_hk_data = Vec::with_capacity(21);
    strict_hk_data.push(2u8); // TAG_STRICT_HOOK_SWAP
    strict_hk_data.extend_from_slice(&40_000_000u64.to_le_bytes());
    strict_hk_data.extend_from_slice(&39_000_000u64.to_le_bytes());
    strict_hk_data.push(6u8);
    strict_hk_data.push(6u8);
    strict_hk_data.push(3u8); // in_hook_cnt
    strict_hk_data.push(0u8); // out_hook_cnt
    let mut router_hk_accs = vec![
        AudrenAccountMeta::writable(esc0, false),
        AudrenAccountMeta::writable(esc0_hk, false),
        AudrenAccountMeta::writable(dex_hk, false),
        AudrenAccountMeta::writable(dex_pool, false),
        AudrenAccountMeta::writable(dex_usdt, false),
        AudrenAccountMeta::writable(esc0_usdt, false),
        AudrenAccountMeta::readonly(hook_mint, false),
        AudrenAccountMeta::readonly(usdt, false),
        AudrenAccountMeta::readonly(token_2022_id(), false),
        AudrenAccountMeta::readonly(spl_token_id(), false),
    ];
    router_hk_accs.extend_from_slice(&hook_only_metas);
    let opt_sep_hk = ExecViaEscrowOptions {
        separate_hook_accounts: true,
        ..Default::default()
    };
    let (dtw_hk, dbl_hk, dhead_hk, dmask_hk) =
        prepare_dynamic_note_memo(&alice.view_pk, [0xED; 32]).unwrap();
    let ost_hk = fr_to_be_bytes(&derive_stealth_owner(alice.spend_pk, dtw_hk));
    let obl_hk = fr_to_be_bytes(&dbl_hk);
    let ctx_hk = try_compute_exec_ctx_hash_v2(
        &program_id,
        POOL_ID,
        VK_ID_DEFAULT,
        1,
        0,
        0,
        opt_sep_hk,
        &fr_to_be_bytes(&asset_hk),
        40_000_000,
        0,
        None,
        &fr_to_be_bytes(&asset_usdt),
        38_000_000,
        &router_id,
        &router_hk_accs,
        None,
        &[],
        &ost_hk,
        &obl_hk,
        &dhead_hk,
        &dmask_hk,
        &strict_hk_data,
        &[],
    )
    .unwrap();
    let b_hk = prover.build_and_prove(
        sr_hk,
        asset_hk,
        asset_hk,
        40_000_000,
        0,
        ctx_hk,
        true,
        [
            JoinSplitInputWitness {
                spend_sk: alice.spend_sk,
                tweak: tw_hk,
                asset_id: asset_hk,
                amount: 40_000_000,
                blinding: bl_hk,
                is_dummy: false,
                merkle_path: path_hk,
            },
            JoinSplitInputWitness {
                spend_sk: alice.spend_sk,
                tweak: Fr::from(0u64),
                asset_id: asset_hk,
                amount: 0,
                blinding: Fr::from(1u64),
                is_dummy: true,
                merkle_path: MerklePath4Ary::default(),
            },
        ],
        [
            JoinSplitOutputWitness::dummy(asset_hk, Fr::from(1u64)),
            JoinSplitOutputWitness::dummy(asset_hk, Fr::from(2u64)),
            JoinSplitOutputWitness::dummy(asset_hk, Fr::from(3u64)),
        ],
        [0xEE; 32],
    );
    let cu_sep_hk = expect_ok(
        send_v1(
            &mut svm,
            &relayer,
            &[],
            &[to_svm_ix(&try_build_exec_via_escrow_v2(
                program_id,
                relayer.pubkey(),
                POOL_ID,
                VK_ID_DEFAULT,
                rk_hk,
                ri_hk,
                1,
                0,
                0,
                0,
                0,
                0,
                0,
                opt_sep_hk,
                (hook_mint, vault_hk, esc0_hk, token_2022_id()),
                (usdt, vault_usdt, esc0_usdt, spl_token_id()),
                0,
                None,
                (None, None, None),
                &b_hk.proof_192,
                &b_hk.nf0,
                &b_hk.nf1,
                &b_hk.cm0,
                &b_hk.cm1,
                &b_hk.cm2,
                40_000_000,
                38_000_000,
                &ost_hk,
                &obl_hk,
                &dhead_hk,
                &dmask_hk,
                router_id,
                &strict_hk_data,
                router_hk_accs,
                &hook_only_metas,
                &[],
                &[],
            )
            .unwrap())],
            500_000,
        ),
        "EXEC_EXT_FLAG_SEPARATE_HOOK_ACCOUNTS against TAG_STRICT_HOOK_SWAP (Token-2022 TransferHook)",
    );
    assert_eq!(
        read_u64(&svm.get_account(&hook_state_pda).unwrap().data, 0),
        3,
        "hook fired on deposit (1), vault->escrow (2), and escrow->dex (3)"
    );
    assert_eq!(token_balance(&svm, &vault_hk), 0);
    assert_eq!(token_balance(&svm, &esc0_hk), 0);
    println!(
        "  [TEST 16 v1.5.0 NEUTRAL EXEC PASSED] refund={cu_rfd} CU | same_mint={cu_same} CU | zero_out={cu_zero} CU | sol_in={cu_sol_in} CU | sol_out={cu_sol_out} CU | sep_hook={cu_sep_hk} CU"
    );
}

// ============================================================================
// TEST 17: Exhaustive Adversarial Router (Modes 2,3,4,5,6,8,9,10,11,12) &
//          Adversarial TransferHook Signer-Escalation Firewall Verification
// ============================================================================
#[test]
fn test_v150_all_adversarial_firewall_and_hook_attacks() {
    let program_id = Address::new_from_array(AUDREN_PROGRAM_ID);
    let router_id = Keypair::new().pubkey();
    let hook_id = Keypair::new().pubkey();
    let mut svm = new_svm(program_id, Some(router_id), Some(hook_id));
    let prover = AudrenProver::from_canonical_pk();

    let payer = Keypair::new();
    let relayer = Keypair::new();
    let attacker = Keypair::new();
    svm.airdrop(&payer.pubkey(), 200_000_000_000).unwrap();
    svm.airdrop(&relayer.pubkey(), 100_000_000_000).unwrap();
    svm.airdrop(&attacker.pubkey(), 10_000_000_000).unwrap();
    svm.warp_to_slot(300);
    let _vault_wsol = bootstrap_pool(&mut svm, program_id, &payer, 4);

    let alice = AudrenKeys::from_seed(&[0xF9u8; 32]);
    let (va, _) = derive_vault_auth_pda(&program_id, POOL_ID);
    let (esc0, _) = derive_escrow_pda(&program_id, POOL_ID, 0);
    svm.airdrop(&esc0, 20_000_000).unwrap();

    let dex_pool = dex_pool_pda(&router_id);
    expect_ok(
        send_v1(
            &mut svm,
            &payer,
            &[],
            &[dex_init_ix(router_id, payer.pubkey(), 10_000, 10_000_000_000)],
            200_000,
        ),
        "init adversarial mock router",
    );

    // Use Token-2022 mint_in so Modes 4 & 9 (Reallocate MemoTransfer / CpiGuard) execute natively!
    let mint_in = create_t22_fee_mint(&mut svm, &payer, 6, 0, 0);
    let mint_out = create_spl_mint(&mut svm, &payer, 6);
    let other_mint = create_spl_mint(&mut svm, &payer, 6);
    let brand_new_mint = create_spl_mint(&mut svm, &payer, 6);

    let payer_in = create_canonical_ata(&mut svm, &payer, payer.pubkey(), mint_in, token_2022_id());
    let vault_in = create_canonical_ata(&mut svm, &payer, va, mint_in, token_2022_id());
    let esc0_in = create_canonical_ata(&mut svm, &payer, esc0, mint_in, token_2022_id());
    // Pre-fund esc0_in with extra rent lamports so Token-2022 Reallocate (Modes 4 & 9) succeeds inside
    // the adversarial router CPI and is strictly caught by Audren's post-CPI firewall (Custom 6032)!
    svm.airdrop(&esc0_in, 10_000_000).unwrap();
    let dex_in = create_canonical_ata(&mut svm, &payer, dex_pool, mint_in, token_2022_id());

    let vault_out = create_canonical_ata(&mut svm, &payer, va, mint_out, spl_token_id());
    let esc0_out = create_canonical_ata(&mut svm, &payer, esc0, mint_out, spl_token_id());
    let dex_out = create_canonical_ata(&mut svm, &payer, dex_pool, mint_out, spl_token_id());

    let other_esc_ata = create_canonical_ata(&mut svm, &payer, esc0, other_mint, spl_token_id());
    let new_esc_ata = derive_ata(&esc0, &spl_token_id(), &brand_new_mint);

    mint_to(&mut svm, &payer, token_2022_id(), mint_in, payer_in, 100_000_000);
    mint_to(&mut svm, &payer, spl_token_id(), mint_out, dex_out, 500_000_000);

    let (tw, bl, memo) =
        encrypt_note_memo(&alice.view_pk, [0x91; 32], 50_000_000, &mint_in.to_bytes()).unwrap();
    expect_ok(
        send_v1(
            &mut svm,
            &payer,
            &[],
            &[to_svm_ix(&build_deposit(
                program_id,
                payer.pubkey(),
                POOL_ID,
                mint_in,
                payer_in,
                vault_in,
                token_2022_id(),
                0,
                0,
                0,
                0,
                None,
                None,
                false,
                false,
                50_000_000,
                derive_stealth_owner(alice.spend_pk, tw),
                bl,
                &memo,
                &[],
            ))],
            200_000,
        ),
        "deposit mint_in for adversarial suite",
    );

    let (path, rk, ri, sr) = reconstruct_witness_with(
        |a| svm.get_account(a).map(|x| x.data),
        &program_id,
        POOL_ID,
        0,
        0,
        alice.full_viewing_key().nk,
    )
    .unwrap();
    let asset_in = asset_id_for_mint(Some(&mint_in));
    let asset_out = asset_id_for_mint(Some(&mint_out));
    let base_accs = vec![
        AudrenAccountMeta::writable(esc0, false),
        AudrenAccountMeta::writable(esc0_in, false),
        AudrenAccountMeta::writable(dex_in, false),
        AudrenAccountMeta::writable(dex_pool, false),
        AudrenAccountMeta::writable(dex_out, false),
        AudrenAccountMeta::writable(esc0_out, false),
        AudrenAccountMeta::readonly(mint_in, false),
        AudrenAccountMeta::readonly(mint_out, false),
        AudrenAccountMeta::readonly(token_2022_id(), false),
        AudrenAccountMeta::readonly(spl_token_id(), false),
    ];

    let attack_cases: Vec<(u8, &str, Vec<AudrenAccountMeta>, Option<u32>)> = vec![
        (
            2,
            "Mode 2: cross-mint SetAuthority(AccountOwner) on other_esc_ata",
            vec![
                AudrenAccountMeta::writable(other_esc_ata, false),
                AudrenAccountMeta::readonly(spl_token_id(), false),
                AudrenAccountMeta::readonly(attacker.pubkey(), false),
            ],
            Some(6032),
        ),
        (
            3,
            "Mode 3: drain SOL lamports from escrow_acc",
            vec![
                AudrenAccountMeta::writable(attacker.pubkey(), false),
                AudrenAccountMeta::readonly(sys_program_id(), false),
            ],
            Some(6031),
        ),
        (
            4,
            "Mode 4: Token-2022 MemoTransfer poisoning on escrow_in_ata",
            vec![AudrenAccountMeta::readonly(sys_program_id(), false)],
            Some(6032),
        ),
        (
            5,
            "Mode 5: Approve attacker delegate on escrow_in_ata",
            vec![AudrenAccountMeta::readonly(attacker.pubkey(), false)],
            Some(6032),
        ),
        (
            6,
            "Mode 6: CreateIdempotent + hijack brand-new canonical escrow ATA",
            vec![
                AudrenAccountMeta::readonly(attacker.pubkey(), false),
                AudrenAccountMeta::readonly(sys_program_id(), false),
                AudrenAccountMeta::writable(new_esc_ata, false),
                AudrenAccountMeta::readonly(brand_new_mint, false),
                AudrenAccountMeta::readonly(spl_token_id(), false),
                AudrenAccountMeta::readonly(ata_program_id(), false),
            ],
            Some(6032),
        ),
        (
            8,
            "Mode 8: SetAuthority(CloseAccount) on other_esc_ata",
            vec![
                AudrenAccountMeta::writable(other_esc_ata, false),
                AudrenAccountMeta::readonly(spl_token_id(), false),
                AudrenAccountMeta::readonly(attacker.pubkey(), false),
            ],
            Some(6032),
        ),
        (
            9,
            "Mode 9: Token-2022 Reallocate([CpiGuard]) TLV resize on escrow_in_ata",
            vec![AudrenAccountMeta::readonly(sys_program_id(), false)],
            Some(6032),
        ),
        (
            10,
            "Mode 10: SystemProgram::Allocate(escrow, 64) keeping System owner",
            vec![AudrenAccountMeta::readonly(sys_program_id(), false)],
            Some(6031),
        ),
        (
            11,
            "Mode 11: payer signer-escalation SystemProgram::Transfer(payer -> attacker)",
            vec![
                AudrenAccountMeta::writable(relayer.pubkey(), false),
                AudrenAccountMeta::writable(attacker.pubkey(), false),
                AudrenAccountMeta::readonly(sys_program_id(), false),
            ],
            None, // fails inside CPI with MissingRequiredSignature / PrivilegeEscalation
        ),
        (
            12,
            "Mode 12: CloseAccount on escrow_in_ata itself",
            vec![AudrenAccountMeta::writable(attacker.pubkey(), false)],
            Some(6032),
        ),
    ];

    for (mode, label, extra_accs, expected_custom) in attack_cases {
        let mut r_accs = base_accs.clone();
        r_accs.extend(extra_accs);
        let r_data = dex_swap_spl_to_spl_data(mode, 50_000_000, 49_000_000, 6, 6);
        let (dtw, dbl, dhead, dmask) =
            prepare_dynamic_note_memo(&alice.view_pk, [0xA0 + mode; 32]).unwrap();
        let ost = fr_to_be_bytes(&derive_stealth_owner(alice.spend_pk, dtw));
        let obl = fr_to_be_bytes(&dbl);
        let extra_wr: Vec<Address> = if mode == 11 { vec![relayer.pubkey()] } else { vec![] };
        let ctx = try_compute_exec_ctx_hash_v2(
            &program_id,
            POOL_ID,
            VK_ID_DEFAULT,
            1,
            0,
            0,
            ExecViaEscrowOptions::default(),
            &fr_to_be_bytes(&asset_in),
            50_000_000,
            0,
            None,
            &fr_to_be_bytes(&asset_out),
            48_000_000,
            &router_id,
            &r_accs,
            None,
            &extra_wr,
            &ost,
            &obl,
            &dhead,
            &dmask,
            &r_data,
            &[],
        )
        .unwrap();
        let b = prover.build_and_prove(
            sr,
            asset_in,
            asset_in,
            50_000_000,
            0,
            ctx,
            true,
            [
                JoinSplitInputWitness {
                    spend_sk: alice.spend_sk,
                    tweak: tw,
                    asset_id: asset_in,
                    amount: 50_000_000,
                    blinding: bl,
                    is_dummy: false,
                    merkle_path: path.clone(),
                },
                JoinSplitInputWitness {
                    spend_sk: alice.spend_sk,
                    tweak: Fr::from(0u64),
                    asset_id: asset_in,
                    amount: 0,
                    blinding: Fr::from(1u64),
                    is_dummy: true,
                    merkle_path: MerklePath4Ary::default(),
                },
            ],
            [
                JoinSplitOutputWitness::dummy(asset_in, Fr::from(1u64)),
                JoinSplitOutputWitness::dummy(asset_in, Fr::from(2u64)),
                JoinSplitOutputWitness::dummy(asset_in, Fr::from(3u64)),
            ],
            [0xB0 + mode; 32],
        );
        let res = send_v1(
            &mut svm,
            &relayer,
            &[],
            &[to_svm_ix(&try_build_exec_via_escrow_v2(
                program_id,
                relayer.pubkey(),
                POOL_ID,
                VK_ID_DEFAULT,
                rk,
                ri,
                1,
                0,
                0,
                0,
                0,
                0,
                0,
                ExecViaEscrowOptions::default(),
                (mint_in, vault_in, esc0_in, token_2022_id()),
                (mint_out, vault_out, esc0_out, spl_token_id()),
                0,
                None,
                (None, None, None),
                &b.proof_192,
                &b.nf0,
                &b.nf1,
                &b.cm0,
                &b.cm1,
                &b.cm2,
                50_000_000,
                48_000_000,
                &ost,
                &obl,
                &dhead,
                &dmask,
                router_id,
                &r_data,
                r_accs,
                &[],
                &extra_wr,
                &[],
            )
            .unwrap())],
            500_000,
        );
        if let Some(code) = expected_custom {
            expect_err_code(res, code, label);
        } else {
            assert!(res.is_err(), "{label}: MUST fail");
        }
    }

    // --- Adversarial TransferHook attack_mode == 1 (payer signer escalation on Deposit!) ---
    let evil_hook_mint = create_t22_hook_mint(&mut svm, &payer, 6, hook_id);
    let evil_extra = Address::find_program_address(
        &[b"extra-account-metas", evil_hook_mint.as_ref()],
        &hook_id,
    )
    .0;
    let evil_state =
        Address::find_program_address(&[b"hook_state", evil_hook_mint.as_ref()], &hook_id).0;
    expect_ok(
        send_v1(
            &mut svm,
            &payer,
            &[],
            &[
                Instruction {
                    program_id: hook_id,
                    accounts: vec![
                        AccountMeta::new(payer.pubkey(), true),
                        AccountMeta::new_readonly(evil_hook_mint, false),
                        AccountMeta::new(evil_extra, false),
                        AccountMeta::new(evil_state, false),
                        AccountMeta::new_readonly(sys_program_id(), false),
                        AccountMeta::new_readonly(payer.pubkey(), false),
                    ],
                    data: vec![0u8, 1u8],
                },
                Instruction {
                    program_id: hook_id,
                    accounts: vec![AccountMeta::new(evil_state, false)],
                    data: vec![1u8, 1u8], // attack_mode = 1 (steal 1_000_000 from accounts[6] = payer)
                },
            ],
            250_000,
        ),
        "init adversarial TransferHook (attack_mode=1)",
    );
    let payer_evil = create_canonical_ata(&mut svm, &payer, payer.pubkey(), evil_hook_mint, token_2022_id());
    let vault_evil = create_canonical_ata(&mut svm, &payer, va, evil_hook_mint, token_2022_id());
    mint_to(&mut svm, &payer, token_2022_id(), evil_hook_mint, payer_evil, 10_000_000);
    let (tw_ev, bl_ev, memo_ev) =
        encrypt_note_memo(&alice.view_pk, [0x9F; 32], 5_000_000, &evil_hook_mint.to_bytes()).unwrap();
    let ev_res = send_v1(
        &mut svm,
        &payer,
        &[],
        &[to_svm_ix(&build_deposit(
            program_id,
            payer.pubkey(),
            POOL_ID,
            evil_hook_mint,
            payer_evil,
            vault_evil,
            token_2022_id(),
            0,
            0,
            0,
            0,
            None,
            None,
            false,
            false,
            5_000_000,
            derive_stealth_owner(alice.spend_pk, tw_ev),
            bl_ev,
            &memo_ev,
            &[
                AudrenAccountMeta::readonly(evil_extra, false),
                AudrenAccountMeta::writable(evil_state, false),
                AudrenAccountMeta::writable(payer.pubkey(), false),
                AudrenAccountMeta::readonly(hook_id, false),
            ],
        ))],
        300_000,
    );
    assert!(
        ev_res.is_err(),
        "Adversarial TransferHook signer escalation MUST be rejected (Audren strips is_signer!)"
    );
    println!("  [TEST 17 ADVERSARIAL FIREWALL PASSED] All 10 remaining router attacks (Modes 2,3,4,5,6,8,9,10,11,12) + TransferHook signer escalation BLOCKED!");
}

#[test]
fn test_v150_mode3_threshold_balance_proof_live_unspent_and_unspendable() {
    use audren_circuits::note::{compute_note_commitment, compute_real_nullifier};
    use audren_client::store::OwnedNote;
    use rand::{rngs::StdRng, SeedableRng};

    let program_id = Address::new_from_array(AUDREN_PROGRAM_ID);
    let mut svm = new_svm(program_id, None, None);
    let prover = AudrenProver::from_canonical_pk();
    let payer = Keypair::new();
    svm.airdrop(&payer.pubkey(), 100_000_000_000).unwrap();
    svm.warp_to_slot(200);

    expect_ok(
        send_v1(
            &mut svm,
            &payer,
            &[],
            &[to_svm_ix(&build_init_pool(
                program_id,
                payer.pubkey(),
                POOL_ID,
                ROOT_EPOCH_INTERVAL,
                2_000_000,
                500_000,
            ))],
            300_000,
        ),
        "InitPool",
    );
    expect_ok(
        send_v1(
            &mut svm,
            &payer,
            &[],
            &[to_svm_ix(&build_init_lane(program_id, payer.pubkey(), POOL_ID, 0))],
            250_000,
        ),
        "InitLane 0",
    );

    let (va, _) = derive_vault_auth_pda(&program_id, POOL_ID);
    let vault_wsol = create_canonical_ata(&mut svm, &payer, va, wsol_mint_id(), spl_token_id());

    let alice = AudrenKeys::from_seed(&[0xB3u8; 32]);
    let deposit_amount = 25_000_000_000u64; // 25 SOL
    let (tw, bl, memo) =
        encrypt_note_memo(&alice.view_pk, [0x44; 32], deposit_amount, &WSOL_MINT).unwrap();
    let stealth = derive_stealth_owner(alice.spend_pk, tw);
    let asset_id = asset_id_for_mint(None);
    let cm = compute_note_commitment(stealth, asset_id, deposit_amount, bl);
    let nf = compute_real_nullifier(alice.nk, cm, 0);

    expect_ok(
        send_v1(
            &mut svm,
            &payer,
            &[],
            &[to_svm_ix(&build_deposit(
                program_id,
                payer.pubkey(),
                POOL_ID,
                wsol_mint_id(),
                payer.pubkey(),
                vault_wsol,
                spl_token_id(),
                0,
                0,
                0,
                0,
                None,
                None,
                true,
                false,
                deposit_amount,
                stealth,
                bl,
                &memo,
                &[],
            ))],
            200_000,
        ),
        "deposit 25 SOL",
    );

    let (path, ring_kind, ring_idx, super_root) = reconstruct_witness_with(
        |a| svm.get_account(a).map(|x| x.data),
        &program_id,
        POOL_ID,
        0,
        0,
        alice.full_viewing_key().nk,
    )
    .unwrap();

    let owned = OwnedNote {
        pool_id: POOL_ID,
        lane_id: 0,
        leaf_index: 0,
        global_leaf_index: 0,
        mint: WSOL_MINT,
        amount: deposit_amount,
        tweak: fr_to_be_bytes(&tw),
        blinding: fr_to_be_bytes(&bl),
        stealth_owner: fr_to_be_bytes(&stealth),
        commitment: fr_to_be_bytes(&cm),
        nullifier: fr_to_be_bytes(&nf),
        payment_id: [0u8; 14],
        is_dynamic: false,
        spent: false,
        frozen_intra_siblings: None,
        frozen_intra_positions: None,
    };

    // 1. Alice proves >= 20 SOL live unspent (hiding actual 25 SOL balance)
    let challenge = [0x77u8; 32];
    let mut rng = StdRng::seed_from_u64(0xCAFE_BABE);
    let super_root_be = fr_to_be_bytes(&super_root);
    let bp = prove_threshold_balance(
        &prover,
        &alice,
        &AUDREN_PROGRAM_ID,
        POOL_ID,
        &WSOL_MINT,
        20_000_000_000,
        "audren.xyz",
        challenge,
        2_000_000_000,
        false,
        &[ThresholdSubProofWitnessInput {
            notes: vec![owned],
            merkle_paths: vec![path.clone()],
            sub_threshold: 20_000_000_000,
            super_root: super_root_be,
            root_ring_kind: ring_kind,
            root_ring_idx: ring_idx as u16,
        }],
        &mut rng,
    )
    .expect("generate Mode 3 proof >= 20 SOL");

    let mut exp = BalanceProofVerifyExpectation::new(
        WSOL_MINT,
        20_000_000_000,
        "audren.xyz",
        challenge,
    );
    exp.now_unix = Some(1_900_000_000);
    exp.require_expiry = true;
    verify_threshold_balance_proof_crypto(&bp, &exp).expect("offline crypto verify");

    let rpc_accs = balance_proof_rpc_accounts(&bp).unwrap();
    let rh_data = svm.get_account(&rpc_accs.roots_pda).unwrap().data;
    let nf_exists: Vec<bool> = rpc_accs
        .nullifier_pdas
        .iter()
        .map(|(_, pda)| {
            svm.get_account(pda)
                .is_some_and(|acc| acc.owner == program_id)
        })
        .collect();
    assert!(
        verify_threshold_balance_proof_on_chain(&bp, &exp, &rh_data, &nf_exists, Some(10)).is_err(),
        "max_root_age_slots without explicit verified_at_slot MUST fail closed"
    );
    verify_threshold_balance_proof_on_chain_at_slot(
        &bp,
        &exp,
        &rh_data,
        &nf_exists,
        Some(200),
        Some(10),
    )
    .expect("live unspent verification MUST pass while note is unspent");

    // 2. Adversarial check: attacker steals Mode 3 proof and tries to broadcast it as a real
    //    on-chain Tag 5 Transact withdrawal for 20 SOL -> MUST FAIL (domain-separated ctx_hash)!
    let sub = &bp.proofs[0];
    let hex_decode = |s: &str| -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    };
    let proof_192: [u8; 192] = hex_decode(&sub.proof_hex).try_into().unwrap();
    let nf0: [u8; 32] = hex_decode(&sub.nullifiers_hex[0]).try_into().unwrap();
    let nf1: [u8; 32] = hex_decode(&sub.nullifiers_hex[1]).try_into().unwrap();
    let cm0: [u8; 32] = hex_decode(&sub.out_commitments_hex[0]).try_into().unwrap();
    let cm1: [u8; 32] = hex_decode(&sub.out_commitments_hex[1]).try_into().unwrap();
    let cm2: [u8; 32] = hex_decode(&sub.out_commitments_hex[2]).try_into().unwrap();
    let dummy_memo = [0u8; 106];

    let steal_res = send_v1(
        &mut svm,
        &payer,
        &[],
        &[to_svm_ix(&build_transact(
            program_id,
            payer.pubkey(),
            POOL_ID,
            VK_ID_DEFAULT,
            ring_kind,
            ring_idx,
            0,
            0,
            0,
            0,
            0,
            0b001,
            ASSET_MODE_PUBLIC,
            true,
            Some((wsol_mint_id(), vault_wsol, spl_token_id())),
            (None, None, None),
            &proof_192,
            &nf0,
            &nf1,
            &cm0,
            &cm1,
            &cm2,
            20_000_000_000,
            0,
            payer.pubkey(),
            payer.pubkey(),
            &dummy_memo,
            &[],
        ))],
        350_000,
    );
    assert!(
        steal_res.is_err(),
        "Mode 3 balance proof MUST NEVER be spendable as an on-chain Tag 5 Transact withdrawal"
    );

    // 3. Alice genuinely withdraws her 25 SOL full exit on-chain (creating NullifierPDA).
    //    Immediately afterwards, the same Mode 3 proof MUST FAIL live unspentness verification!
    let exit_ctx = compute_transact_ctx_hash(
        &program_id,
        POOL_ID,
        VK_ID_DEFAULT,
        0,
        0,
        ASSET_MODE_PUBLIC,
        true,
        Some(&payer.pubkey()),
        None,
        &asset_id_bytes_for_mint(None),
        deposit_amount,
        0,
        &[],
    );
    let exit_bundle = prover.build_and_prove(
        super_root,
        asset_id,
        asset_id,
        deposit_amount,
        0,
        exit_ctx,
        true,
        [
            JoinSplitInputWitness {
                spend_sk: alice.spend_sk,
                tweak: tw,
                asset_id,
                amount: deposit_amount,
                blinding: bl,
                is_dummy: false,
                merkle_path: path,
            },
            JoinSplitInputWitness {
                spend_sk: alice.spend_sk,
                tweak: Fr::from(0u64),
                asset_id,
                amount: 0,
                blinding: Fr::from(0x55u64),
                is_dummy: true,
                merkle_path: MerklePath4Ary::default(),
            },
        ],
        [
            JoinSplitOutputWitness::dummy(asset_id, Fr::from(1u64)),
            JoinSplitOutputWitness::dummy(asset_id, Fr::from(2u64)),
            JoinSplitOutputWitness::dummy(asset_id, Fr::from(3u64)),
        ],
        [0x88; 32],
    );
    expect_ok(
        send_v1(
            &mut svm,
            &payer,
            &[],
            &[to_svm_ix(&build_transact(
                program_id,
                payer.pubkey(),
                POOL_ID,
                VK_ID_DEFAULT,
                ring_kind,
                ring_idx,
                0,
                0,
                0,
                0,
                0,
                0,
                ASSET_MODE_PUBLIC,
                true,
                Some((wsol_mint_id(), vault_wsol, spl_token_id())),
                (None, None, None),
                &exit_bundle.proof_192,
                &exit_bundle.nf0,
                &exit_bundle.nf1,
                &exit_bundle.cm0,
                &exit_bundle.cm1,
                &exit_bundle.cm2,
                deposit_amount,
                0,
                payer.pubkey(),
                payer.pubkey(),
                &[],
                &[],
            ))],
            250_000,
        ),
        "Alice full exit 25 SOL",
    );

    let nf_exists_after: Vec<bool> = rpc_accs
        .nullifier_pdas
        .iter()
        .map(|(_, pda)| {
            svm.get_account(pda)
                .is_some_and(|acc| acc.owner == program_id)
        })
        .collect();
    assert!(
        nf_exists_after[0],
        "NullifierPDA must now exist on-chain after Alice spent her note"
    );
    assert!(
        verify_threshold_balance_proof_on_chain_at_slot(
            &bp,
            &exp,
            &rh_data,
            &nf_exists_after,
            Some(200),
            Some(10),
        )
        .is_err(),
        "Mode 3 balance proof MUST fail live unspentness immediately after note is spent"
    );
    println!("  [TEST 18 MODE 3 THRESHOLD PROOF PASSED] Live unspent verified, theft broadcast rejected on-chain, spent-note replay blocked!");
}

// =========================================================================
// TEST 19 (Track 1): Blast-Radius Protection — PAUSE_HARD_FREEZE (2),
//                    Escalation-Only PoolGuardian, Per-Mint VaultGuard
//                    Rolling Outflow Cap, and Permissionless TripSoundnessCanary!
// =========================================================================
#[test]
fn test_19_track1_blast_radius_hard_freeze_guardian_vault_guard_canary() {
    let program_id = Address::new_from_array(AUDREN_PROGRAM_ID);
    let router_id = Address::new_from_array([0xDD; 32]);
    let mut svm = new_svm(program_id, Some(router_id), None);
    let payer = Keypair::new();
    let guardian = Keypair::new();
    let intruder = Keypair::new();
    svm.airdrop(&payer.pubkey(), 200_000_000_000).unwrap();
    svm.airdrop(&guardian.pubkey(), 2_000_000_000).unwrap();
    svm.airdrop(&intruder.pubkey(), 2_000_000_000).unwrap();

    let (pool_pda, _) = derive_pool_pda(&program_id, POOL_ID);
    let (vault_auth, _) = derive_vault_auth_pda(&program_id, POOL_ID);
    let (guardian_pda, _) = derive_guardian_pda(&program_id, POOL_ID);
    let (vg_wsol_pda, _) = derive_vault_guard_pda(&program_id, POOL_ID, &wsol_mint_id());

    expect_ok(
        send_v1(
            &mut svm,
            &payer,
            &[],
            &[to_svm_ix(&build_init_pool(
                program_id,
                payer.pubkey(),
                POOL_ID,
                DEFAULT_ROOT_EPOCH_INTERVAL,
                0,
                0,
            ))],
            recommended_cu_limit_init_pool(),
        ),
        "InitPool",
    );
    expect_ok(
        send_v1(
            &mut svm,
            &payer,
            &[],
            &[to_svm_ix(&build_init_lane(program_id, payer.pubkey(), POOL_ID, 0))],
            recommended_cu_limit_init_lane(),
        ),
        "InitLane(0)",
    );

    // Initialize mock router pool + canonical WSOL vault + long-tail SPL mint vault (no VaultGuard initialized)
    let dex_pool = dex_pool_pda(&router_id);
    expect_ok(
        send_v1(
            &mut svm,
            &payer,
            &[],
            &[dex_init_ix(router_id, payer.pubkey(), 10_000, 1_000_000_000)],
            200_000,
        ),
        "dex_init_ix",
    );
    let vault_wsol = create_canonical_ata(&mut svm, &payer, vault_auth, wsol_mint_id(), spl_token_id());
    let longtail_mint = create_spl_mint(&mut svm, &payer, 6);
    let vault_lt = create_canonical_ata(&mut svm, &payer, vault_auth, longtail_mint, spl_token_id());
    let payer_lt = create_canonical_ata(&mut svm, &payer, payer.pubkey(), longtail_mint, spl_token_id());
    let dex_lt = create_canonical_ata(&mut svm, &payer, dex_pool, longtail_mint, spl_token_id());
    let dex_wsol = create_canonical_ata(&mut svm, &payer, dex_pool, wsol_mint_id(), spl_token_id());
    mint_to(&mut svm, &payer, spl_token_id(), longtail_mint, payer_lt, 10_000_000);
    mint_to(&mut svm, &payer, spl_token_id(), longtail_mint, dex_lt, 10_000_000);

    let (escrow_pda, _) = derive_escrow_pda(&program_id, POOL_ID, 0);
    let escrow_wsol = create_canonical_ata(&mut svm, &payer, escrow_pda, wsol_mint_id(), spl_token_id());
    let escrow_lt = create_canonical_ata(&mut svm, &payer, escrow_pda, longtail_mint, spl_token_id());

    let alice = AudrenKeys::from_seed(&[0xA1; 32]);
    let alice_nk = alice.full_viewing_key().nk;
    let prover = AudrenProver::from_canonical_pk();
    let wsol_asset = asset_id_for_mint(Some(&wsol_mint_id()));
    let wsol_asset_be = asset_id_bytes_for_mint(Some(&wsol_mint_id()));
    let lt_asset = asset_id_for_mint(Some(&longtail_mint));
    let lt_asset_be = asset_id_bytes_for_mint(Some(&longtail_mint));

    // Deposit 5 SOL (WSOL) and 5_000_000 long-tail SPL into lane 0
    let (tw_sol, bl_sol, memo_sol) =
        encrypt_self_note_memo_with_payment_id(&alice_nk, [0x11; 32], 5_000_000_000, &WSOL_MINT, [0; 14])
            .unwrap();
    let st_sol = derive_stealth_owner(alice.spend_pk, tw_sol);
    expect_ok(
        send_v1(
            &mut svm,
            &payer,
            &[],
            &[to_svm_ix(&build_deposit(
                program_id,
                payer.pubkey(),
                POOL_ID,
                wsol_mint_id(),
                payer.pubkey(),
                vault_wsol,
                spl_token_id(),
                0,
                0,
                0,
                0,
                None,
                None,
                true,
                false,
                5_000_000_000,
                st_sol,
                bl_sol,
                &memo_sol,
                &[],
            ))],
            recommended_cu_limit_deposit(false, 0),
        ),
        "Deposit 5 SOL",
    );

    let (tw_lt, bl_lt, memo_lt) =
        encrypt_self_note_memo_with_payment_id(&alice_nk, [0x12; 32], 5_000_000, &longtail_mint.to_bytes(), [0; 14])
            .unwrap();
    let st_lt = derive_stealth_owner(alice.spend_pk, tw_lt);
    expect_ok(
        send_v1(
            &mut svm,
            &payer,
            &[],
            &[to_svm_ix(&build_deposit(
                program_id,
                payer.pubkey(),
                POOL_ID,
                longtail_mint,
                payer_lt,
                vault_lt,
                spl_token_id(),
                0,
                0,
                0,
                0,
                None,
                None,
                false,
                false,
                5_000_000,
                st_lt,
                bl_lt,
                &memo_lt,
                &[],
            ))],
            recommended_cu_limit_deposit(false, 0),
        ),
        "Deposit 5M long-tail SPL",
    );

    // --- 1. Escalation-Only PoolGuardian ---
    // Non-authority rejected
    expect_err_code(
        send_v1(
            &mut svm,
            &intruder,
            &[],
            &[to_svm_ix(&build_update_pool(
                program_id,
                intruder.pubkey(),
                POOL_ID,
                UpdatePoolAction::SetGuardian {
                    guardian: guardian.pubkey(),
                },
            ))],
            100_000,
        ),
        6028,
        "intruder SetGuardian rejected",
    );
    // Authority sets guardian
    expect_ok(
        send_v1(
            &mut svm,
            &payer,
            &[],
            &[to_svm_ix(&build_update_pool(
                program_id,
                payer.pubkey(),
                POOL_ID,
                UpdatePoolAction::SetGuardian {
                    guardian: guardian.pubkey(),
                },
            ))],
            100_000,
        ),
        "SetGuardian",
    );
    let gd = PoolGuardian::decode(&svm.get_account(&guardian_pda).unwrap().data).unwrap();
    assert_eq!(gd.guardian, guardian.pubkey().to_bytes());

    // Wrong guardian rejected
    expect_err_code(
        send_v1(
            &mut svm,
            &intruder,
            &[],
            &[to_svm_ix(&build_set_paused(
                program_id,
                intruder.pubkey(),
                POOL_ID,
                PAUSE_SOFT,
                true,
            ))],
            100_000,
        ),
        6028,
        "intruder guardian SetPaused rejected",
    );
    // Guardian escalates 0 -> 1 (PAUSE_SOFT) -> 2 (PAUSE_HARD_FREEZE)
    expect_ok(
        send_v1(
            &mut svm,
            &guardian,
            &[],
            &[to_svm_ix(&build_set_paused(
                program_id,
                guardian.pubkey(),
                POOL_ID,
                PAUSE_SOFT,
                true,
            ))],
            100_000,
        ),
        "guardian escalate 0 -> 1",
    );
    assert_eq!(
        PoolState::decode(&svm.get_account(&pool_pda).unwrap().data).unwrap().paused,
        PAUSE_SOFT
    );
    expect_ok(
        send_v1(
            &mut svm,
            &guardian,
            &[],
            &[to_svm_ix(&build_set_paused(
                program_id,
                guardian.pubkey(),
                POOL_ID,
                PAUSE_HARD_FREEZE,
                true,
            ))],
            100_000,
        ),
        "guardian escalate 1 -> 2",
    );
    assert_eq!(
        PoolState::decode(&svm.get_account(&pool_pda).unwrap().data).unwrap().paused,
        PAUSE_HARD_FREEZE
    );
    // Guardian CANNOT downgrade (2 -> 1 or 2 -> 0) OR set equal (2 -> 2)
    for bad_lvl in [PAUSE_OPEN, PAUSE_SOFT, PAUSE_HARD_FREEZE] {
        expect_err_code(
            send_v1(
                &mut svm,
                &guardian,
                &[],
                &[to_svm_ix(&build_set_paused(
                    program_id,
                    guardian.pubkey(),
                    POOL_ID,
                    bad_lvl,
                    true,
                ))],
                100_000,
            ),
            6028,
            "guardian non-escalation rejected",
        );
    }

    // --- 2. PAUSE_HARD_FREEZE (2) blocks ALL Transact INCLUDING full exit (output_mask == 0)! ---
    let (path_lt, rk_lt, ri_lt, sr_lt) = reconstruct_witness_with(
        |a| svm.get_account(a).map(|x| x.data),
        &program_id,
        POOL_ID,
        0,
        1,
        alice_nk,
    )
    .unwrap();
    let ctx_lt_exit = compute_transact_ctx_hash(
        &program_id,
        POOL_ID,
        VK_ID_DEFAULT,
        0,
        0,
        ASSET_MODE_PUBLIC,
        false,
        Some(&payer_lt),
        None,
        &lt_asset_be,
        5_000_000,
        0,
        &[],
    );
    let b_lt_exit = prover.build_and_prove(
        sr_lt,
        lt_asset,
        lt_asset,
        5_000_000,
        0,
        ctx_lt_exit,
        true,
        [
            JoinSplitInputWitness {
                spend_sk: alice.spend_sk,
                tweak: tw_lt,
                asset_id: lt_asset,
                amount: 5_000_000,
                blinding: bl_lt,
                is_dummy: false,
                merkle_path: path_lt,
            },
            JoinSplitInputWitness {
                spend_sk: alice.spend_sk,
                tweak: Fr::from(0u64),
                asset_id: lt_asset,
                amount: 0,
                blinding: Fr::from(91u64),
                is_dummy: true,
                merkle_path: MerklePath4Ary::default(),
            },
        ],
        [
            JoinSplitOutputWitness::dummy(lt_asset, Fr::from(92u64)),
            JoinSplitOutputWitness::dummy(lt_asset, Fr::from(93u64)),
            JoinSplitOutputWitness::dummy(lt_asset, Fr::from(94u64)),
        ],
        [0x51; 32],
    );
    let lt_exit_ix = to_svm_ix(&build_transact(
        program_id,
        payer.pubkey(),
        POOL_ID,
        VK_ID_DEFAULT,
        rk_lt,
        ri_lt,
        0,
        0,
        0,
        0,
        0,
        0,
        ASSET_MODE_PUBLIC,
        false,
        Some((longtail_mint, vault_lt, spl_token_id())),
        (None, None, None),
        &b_lt_exit.proof_192,
        &b_lt_exit.nf0,
        &b_lt_exit.nf1,
        &b_lt_exit.cm0,
        &b_lt_exit.cm1,
        &b_lt_exit.cm2,
        5_000_000,
        0,
        payer_lt,
        payer.pubkey(),
        &[],
        &[],
    ));
    expect_err_code(
        send_v1(&mut svm, &payer, &[], std::slice::from_ref(&lt_exit_ix), 250_000),
        6027,
        "PAUSE_HARD_FREEZE blocks full exit (output_mask == 0)",
    );

    // Authority downgrades 2 -> 1 (PAUSE_SOFT): full exit on long-tail mint (NO VaultGuard!) succeeds!
    expect_ok(
        send_v1(
            &mut svm,
            &payer,
            &[],
            &[to_svm_ix(&build_set_paused(
                program_id,
                payer.pubkey(),
                POOL_ID,
                PAUSE_SOFT,
                false,
            ))],
            100_000,
        ),
        "authority downgrade 2 -> 1",
    );
    expect_ok(
        send_v1(&mut svm, &payer, &[], &[lt_exit_ix], 250_000),
        "PAUSE_SOFT allows full exit on permissionless unguarded long-tail mint",
    );

    // Authority re-opens pool (1 -> 0)
    expect_ok(
        send_v1(
            &mut svm,
            &payer,
            &[],
            &[to_svm_ix(&build_set_paused(
                program_id,
                payer.pubkey(),
                POOL_ID,
                PAUSE_OPEN,
                false,
            ))],
            100_000,
        ),
        "authority re-open 1 -> 0",
    );

    // --- 3. Per-Mint VaultGuard Rolling Outflow Cap on Transact & ExecViaEscrow ---
    // Invalid enabled guard with zero cap or zero window rejected client-side AND on-chain (6000)
    assert!(audren_client::instructions::try_build_update_pool(
        program_id,
        payer.pubkey(),
        POOL_ID,
        UpdatePoolAction::SetVaultGuard {
            mint: wsol_mint_id(),
            max_outflow: 0,
            window_slots: 100,
            max_single_tx: 0,
            enabled: true,
            reset_used: false,
        },
    )
    .is_err());
    let mut bad_vg_cfg = to_svm_ix(&build_update_pool(
        program_id,
        payer.pubkey(),
        POOL_ID,
        UpdatePoolAction::SetVaultGuard {
            mint: wsol_mint_id(),
            max_outflow: 1,
            window_slots: 100,
            max_single_tx: 0,
            enabled: true,
            reset_used: false,
        },
    ));
    bad_vg_cfg.data[2..10].fill(0); // zero out max_outflow on wire while enabled=1
    expect_err_code(
        send_v1(&mut svm, &payer, &[], &[bad_vg_cfg], 100_000),
        6000,
        "SetVaultGuard enabled with max_outflow=0 rejected on-chain",
    );
    // Configure WSOL VaultGuard: max 2 SOL per 100 slots, max_single_tx = 1.6 SOL
    expect_ok(
        send_v1(
            &mut svm,
            &payer,
            &[],
            &[to_svm_ix(&build_update_pool(
                program_id,
                payer.pubkey(),
                POOL_ID,
                UpdatePoolAction::SetVaultGuard {
                    mint: wsol_mint_id(),
                    max_outflow: 2_000_000_000,
                    window_slots: 100,
                    max_single_tx: 1_600_000_000,
                    enabled: true,
                    reset_used: false,
                },
            ))],
            100_000,
        ),
        "SetVaultGuard WSOL 2 SOL / 100 slots (max_single_tx=1.6 SOL)",
    );
    let vg = VaultGuard::decode(&svm.get_account(&vg_wsol_pda).unwrap().data).unwrap();
    assert!(vg.enabled);
    assert_eq!(vg.max_outflow, 2_000_000_000);
    assert_eq!(vg.window_slots, 100);
    assert_eq!(vg.max_single_tx, 1_600_000_000);
    assert_eq!(vg.used_outflow, 0);

    // First Transact withdraw: 1.5 SOL + 3.5 SOL shielded change (within 2 SOL cap and 1.6 SOL single-tx cap!)
    let (path_s1, rk_s1, ri_s1, sr_s1) = reconstruct_witness_with(
        |a| svm.get_account(a).map(|x| x.data),
        &program_id,
        POOL_ID,
        0,
        0,
        alice_nk,
    )
    .unwrap();
    let (tw_c1, bl_c1, memo_c1) = encrypt_self_note_memo_with_payment_id(
        &alice_nk,
        [0x13; 32],
        3_500_000_000,
        &WSOL_MINT,
        [0; 14],
    )
    .unwrap();
    let st_c1 = derive_stealth_owner(alice.spend_pk, tw_c1);
    let ctx_s1 = compute_transact_ctx_hash(
        &program_id,
        POOL_ID,
        VK_ID_DEFAULT,
        0,
        0b001,
        ASSET_MODE_PUBLIC,
        true,
        Some(&payer.pubkey()),
        None,
        &wsol_asset_be,
        1_500_000_000,
        0,
        &memo_c1,
    );
    let b_s1 = prover.build_and_prove(
        sr_s1,
        wsol_asset,
        wsol_asset,
        1_500_000_000,
        0,
        ctx_s1,
        true,
        [
            JoinSplitInputWitness {
                spend_sk: alice.spend_sk,
                tweak: tw_sol,
                asset_id: wsol_asset,
                amount: 5_000_000_000,
                blinding: bl_sol,
                is_dummy: false,
                merkle_path: path_s1,
            },
            JoinSplitInputWitness {
                spend_sk: alice.spend_sk,
                tweak: Fr::from(0u64),
                asset_id: wsol_asset,
                amount: 0,
                blinding: Fr::from(95u64),
                is_dummy: true,
                merkle_path: MerklePath4Ary::default(),
            },
        ],
        [
            JoinSplitOutputWitness {
                stealth_owner: st_c1,
                asset_id: wsol_asset,
                amount: 3_500_000_000,
                blinding: bl_c1,
            },
            JoinSplitOutputWitness::dummy(wsol_asset, Fr::from(96u64)),
            JoinSplitOutputWitness::dummy(wsol_asset, Fr::from(97u64)),
        ],
        [0x52; 32],
    );

    // Wrong vault_guard_pda substituted into Transact MUST reject with InvalidAccount (6003)!
    let mut bad_vg_ix = to_svm_ix(&build_transact(
        program_id,
        payer.pubkey(),
        POOL_ID,
        VK_ID_DEFAULT,
        rk_s1,
        ri_s1,
        0,
        0,
        0,
        0,
        0,
        0b001,
        ASSET_MODE_PUBLIC,
        true,
        Some((wsol_mint_id(), vault_wsol, spl_token_id())),
        (None, None, None),
        &b_s1.proof_192,
        &b_s1.nf0,
        &b_s1.nf1,
        &b_s1.cm0,
        &b_s1.cm1,
        &b_s1.cm2,
        1_500_000_000,
        0,
        payer.pubkey(),
        payer.pubkey(),
        &memo_c1,
        &[],
    ));
    let vg_idx = bad_vg_ix
        .accounts
        .iter()
        .position(|m| m.pubkey == vg_wsol_pda)
        .expect("vault_guard_pda in Transact accounts");
    let (wrong_vg_pda, _) = derive_vault_guard_pda(&program_id, POOL_ID, &longtail_mint);
    bad_vg_ix.accounts[vg_idx] = AccountMeta::new(wrong_vg_pda, false);
    expect_err_code(
        send_v1(&mut svm, &payer, &[], &[bad_vg_ix], 280_000),
        6001,
        "wrong vault_guard_pda rejected on Transact",
    );

    // Valid Transact 1.5 SOL succeeds and updates VaultGuard.used_outflow == 1.5 SOL
    expect_ok(
        send_v1(
            &mut svm,
            &payer,
            &[],
            &[to_svm_ix(&build_transact(
                program_id,
                payer.pubkey(),
                POOL_ID,
                VK_ID_DEFAULT,
                rk_s1,
                ri_s1,
                0,
                0,
                0,
                0,
                0,
                0b001,
                ASSET_MODE_PUBLIC,
                true,
                Some((wsol_mint_id(), vault_wsol, spl_token_id())),
                (None, None, None),
                &b_s1.proof_192,
                &b_s1.nf0,
                &b_s1.nf1,
                &b_s1.cm0,
                &b_s1.cm1,
                &b_s1.cm2,
                1_500_000_000,
                0,
                payer.pubkey(),
                payer.pubkey(),
                &memo_c1,
                &[],
            ))],
            280_000,
        ),
        "Transact 1.5 SOL within VaultGuard cap",
    );
    let vg_after1 = VaultGuard::decode(&svm.get_account(&vg_wsol_pda).unwrap().data).unwrap();
    assert_eq!(vg_after1.used_outflow, 1_500_000_000);

    // Same-slot ExecViaEscrow spending 1.0 SOL (1.5 + 1.0 = 2.5 > 2.0 SOL cap) MUST revert with OutflowCapExceeded (6033)!
    let (path_c1, rk_c1, ri_c1, sr_c1) = reconstruct_witness_with(
        |a| svm.get_account(a).map(|x| x.data),
        &program_id,
        POOL_ID,
        0,
        2,
        alice_nk,
    )
    .unwrap();
    let (tw_c2, bl_c2, memo_c2) = encrypt_self_note_memo_with_payment_id(
        &alice_nk,
        [0x14; 32],
        2_500_000_000,
        &WSOL_MINT,
        [0; 14],
    )
    .unwrap();
    let st_c2 = derive_stealth_owner(alice.spend_pk, tw_c2);
    let (dtw, dbl, dhead, dmask) = prepare_dynamic_self_note_memo(&alice_nk, [0x15; 32]).unwrap();
    let dst = derive_stealth_owner(alice.spend_pk, dtw);

    let swap_ix_data = dex_swap_spl_to_spl_data(0, 1_000_000_000, 1_000_000, 9, 6);
    let router_metas_raw = vec![
        AudrenAccountMeta::writable(escrow_pda, true),
        AudrenAccountMeta::writable(escrow_wsol, false),
        AudrenAccountMeta::writable(dex_wsol, false),
        AudrenAccountMeta::writable(dex_pool, false),
        AudrenAccountMeta::writable(dex_lt, false),
        AudrenAccountMeta::writable(escrow_lt, false),
        AudrenAccountMeta::readonly(wsol_mint_id(), false),
        AudrenAccountMeta::readonly(longtail_mint, false),
        AudrenAccountMeta::readonly(spl_token_id(), false),
        AudrenAccountMeta::readonly(spl_token_id(), false),
    ];
    let router_metas = prepare_escrow_accounts_for_audren(
        &router_metas_raw,
        &escrow_pda,
        &[payer.pubkey(), escrow_wsol, escrow_lt, vault_wsol, vault_lt],
    );
    let ctx_ex = compute_exec_ctx_hash(
        &program_id,
        POOL_ID,
        VK_ID_DEFAULT,
        0,
        0,
        0b01,
        false,
        &wsol_asset_be,
        1_000_000_000,
        0,
        None,
        &lt_asset_be,
        1_000_000,
        &router_id,
        &router_metas,
        &[],
        &fr_to_be_bytes(&dst),
        &fr_to_be_bytes(&dbl),
        &dhead,
        &dmask,
        &swap_ix_data,
        &memo_c2,
    );
    let b_ex = prover.build_and_prove(
        sr_c1,
        wsol_asset,
        wsol_asset,
        1_000_000_000,
        0,
        ctx_ex,
        true,
        [
            JoinSplitInputWitness {
                spend_sk: alice.spend_sk,
                tweak: tw_c1,
                asset_id: wsol_asset,
                amount: 3_500_000_000,
                blinding: bl_c1,
                is_dummy: false,
                merkle_path: path_c1,
            },
            JoinSplitInputWitness {
                spend_sk: alice.spend_sk,
                tweak: Fr::from(0u64),
                asset_id: wsol_asset,
                amount: 0,
                blinding: Fr::from(98u64),
                is_dummy: true,
                merkle_path: MerklePath4Ary::default(),
            },
        ],
        [
            JoinSplitOutputWitness {
                stealth_owner: st_c2,
                asset_id: wsol_asset,
                amount: 2_500_000_000,
                blinding: bl_c2,
            },
            JoinSplitOutputWitness::dummy(wsol_asset, Fr::from(99u64)),
            JoinSplitOutputWitness::dummy(wsol_asset, Fr::from(100u64)),
        ],
        [0x53; 32],
    );
    let ex_ix = to_svm_ix(&build_exec_via_escrow(
        program_id,
        payer.pubkey(),
        POOL_ID,
        VK_ID_DEFAULT,
        rk_c1,
        ri_c1,
        0,
        0,
        0,
        0,
        0,
        0,
        0b01,
        false,
        (wsol_mint_id(), vault_wsol, escrow_wsol, spl_token_id()),
        (longtail_mint, vault_lt, escrow_lt, spl_token_id()),
        0,
        None,
        (None, None, None),
        &b_ex.proof_192,
        &b_ex.nf0,
        &b_ex.nf1,
        &b_ex.cm0,
        &b_ex.cm1,
        &b_ex.cm2,
        1_000_000_000,
        1_000_000,
        &fr_to_be_bytes(&dst),
        &fr_to_be_bytes(&dbl),
        &dhead,
        &dmask,
        router_id,
        &swap_ix_data,
        router_metas,
        &[],
        &memo_c2,
    ));
    expect_err_code(
        send_v1(&mut svm, &payer, &[], std::slice::from_ref(&ex_ix), 400_000),
        6033,
        "ExecViaEscrow exceeding same-slot VaultGuard cap MUST revert with OutflowCapExceeded (6033)",
    );

    // Advance slot by +50 slots -> 50% of 2 SOL = 1.0 SOL recovered -> used drops 1.5 -> 0.5 SOL -> +1.0 SOL ExecViaEscrow succeeds!
    svm.warp_to_slot(vg_after1.last_slot + 50);
    expect_ok(
        send_v1(&mut svm, &payer, &[], &[ex_ix], 400_000),
        "ExecViaEscrow succeeds after rolling window recovery",
    );
    let vg_after2 = VaultGuard::decode(&svm.get_account(&vg_wsol_pda).unwrap().data).unwrap();
    assert_eq!(vg_after2.used_outflow, 1_500_000_000);

    // --- 4. Permissionless TripSoundnessCanary (Tag 9) ---
    let canary_pi = compute_soundness_canary_public_input(&program_id, POOL_ID, VK_ID_DEFAULT);
    assert_ne!(canary_pi, [0u8; 32]);
    // Bogus proof MUST reject with Groth16InvalidProof (6010) and leave pool open!
    expect_err_code(
        send_v1(
            &mut svm,
            &intruder,
            &[],
            &[to_svm_ix(&build_trip_soundness_canary(
                program_id,
                POOL_ID,
                VK_ID_DEFAULT,
                &[0u8; 192],
            ))],
            recommended_cu_limit_trip_soundness_canary(),
        ),
        6010,
        "TripSoundnessCanary rejects bogus zero proof",
    );
    assert_eq!(
        PoolState::decode(&svm.get_account(&pool_pda).unwrap().data).unwrap().paused,
        PAUSE_OPEN
    );
    // Unknown vk_id != 0 rejected with UnknownVkId (6011)
    expect_err_code(
        send_v1(
            &mut svm,
            &intruder,
            &[],
            &[to_svm_ix(&build_trip_soundness_canary(
                program_id,
                POOL_ID,
                1,
                &[0u8; 192],
            ))],
            recommended_cu_limit_trip_soundness_canary(),
        ),
        6011,
        "TripSoundnessCanary rejects unknown vk_id",
    );

    // --- 5. Post-Renounce Authority Lock: guardian & authority permanently disabled, canary still permissionless ---
    expect_ok(
        send_v1(
            &mut svm,
            &payer,
            &[],
            &[to_svm_ix(&build_update_pool(
                program_id,
                payer.pubkey(),
                POOL_ID,
                UpdatePoolAction::RenounceAuthority,
            ))],
            100_000,
        ),
        "RenounceAuthority",
    );
    expect_err_code(
        send_v1(
            &mut svm,
            &guardian,
            &[],
            &[to_svm_ix(&build_set_paused(
                program_id,
                guardian.pubkey(),
                POOL_ID,
                PAUSE_SOFT,
                true,
            ))],
            100_000,
        ),
        6028,
        "Guardian permanently disabled once authority is renounced",
    );
    // TripSoundnessCanary still reaches Groth16 verification (Groth16InvalidProof 6010, NOT Unauthorized 6028!)
    expect_err_code(
        send_v1(
            &mut svm,
            &intruder,
            &[],
            &[to_svm_ix(&build_trip_soundness_canary(
                program_id,
                POOL_ID,
                VK_ID_DEFAULT,
                &[0u8; 192],
            ))],
            recommended_cu_limit_trip_soundness_canary(),
        ),
        6010,
        "TripSoundnessCanary remains permissionless after RenounceAuthority",
    );
    assert_eq!(recommended_cu_limit_trip_soundness_canary(), CU_LIMIT_TRIP_SOUNDNESS_CANARY);
    println!("  [TEST 19 TRACK 1 BLAST-RADIUS PASSED] Hard Freeze (2), Escalation-Only PoolGuardian, VaultGuard rolling cap + recovery, and Permissionless TripSoundnessCanary verified!");
}

// =========================================================================
// TEST 20 (Track 2): Clean-Room PQ Symmetric Self-Memos + nk-Rooted HRW
//                    Scanner End-to-End (Static, Dynamic Swap, & Refund + Mixed X25519)
// =========================================================================
#[test]
fn test_20_track2_pq_symmetric_self_memos_and_nk_scanner_e2e() {
    let program_id = Address::new_from_array(AUDREN_PROGRAM_ID);
    let mut svm = new_svm(program_id, None, None);
    let payer = Keypair::new();
    svm.airdrop(&payer.pubkey(), 100_000_000_000).unwrap();
    let (vault_auth, _) = derive_vault_auth_pda(&program_id, POOL_ID);
    expect_ok(
        send_v1(
            &mut svm,
            &payer,
            &[],
            &[to_svm_ix(&build_init_pool(
                program_id,
                payer.pubkey(),
                POOL_ID,
                DEFAULT_ROOT_EPOCH_INTERVAL,
                0,
                0,
            ))],
            recommended_cu_limit_init_pool(),
        ),
        "InitPool",
    );
    expect_ok(
        send_v1(
            &mut svm,
            &payer,
            &[],
            &[to_svm_ix(&build_init_lane(program_id, payer.pubkey(), POOL_ID, 0))],
            recommended_cu_limit_init_lane(),
        ),
        "InitLane(0)",
    );
    let vault_wsol = create_canonical_ata(&mut svm, &payer, vault_auth, wsol_mint_id(), spl_token_id());

    let alice = AudrenKeys::from_seed(&[0xB1; 32]);
    let alice_fvk = alice.full_viewing_key();

    // 1. Alice deposits 3 SOL to herself using PQ symmetric self-memo with payment_id
    let pid = audren_client::keys::encode_payment_id_utf8("SELF-PQ-DEPO").unwrap();
    let (tw1, bl1, memo1) = encrypt_self_note_memo_with_payment_id(
        &alice_fvk.nk,
        [0x71; 32],
        3_000_000_000,
        &WSOL_MINT,
        pid,
    )
    .unwrap();
    let st1 = derive_stealth_owner(alice.spend_pk, tw1);
    expect_ok(
        send_v1(
            &mut svm,
            &payer,
            &[],
            &[to_svm_ix(&build_deposit(
                program_id,
                payer.pubkey(),
                POOL_ID,
                wsol_mint_id(),
                payer.pubkey(),
                vault_wsol,
                spl_token_id(),
                0,
                0,
                0,
                0,
                None,
                None,
                true,
                false,
                3_000_000_000,
                st1,
                bl1,
                &memo1,
                &[],
            ))],
            recommended_cu_limit_deposit(false, 0),
        ),
        "Alice PQ symmetric self-deposit",
    );

    // 2. Bob sends Alice 1.25 SOL via 3rd-party X25519 memo into the same lane
    let (tw2, bl2, memo2) = encrypt_note_memo_with_payment_id(
        &alice.view_pk,
        [0x72; 32],
        1_250_000_000,
        &WSOL_MINT,
        [0; 14],
    )
    .unwrap();
    let st2 = derive_stealth_owner(alice.spend_pk, tw2);
    expect_ok(
        send_v1(
            &mut svm,
            &payer,
            &[],
            &[to_svm_ix(&build_deposit(
                program_id,
                payer.pubkey(),
                POOL_ID,
                wsol_mint_id(),
                payer.pubkey(),
                vault_wsol,
                spl_token_id(),
                0,
                0,
                0,
                0,
                None,
                None,
                true,
                false,
                1_250_000_000,
                st2,
                bl2,
                &memo2,
                &[],
            ))],
            recommended_cu_limit_deposit(false, 0),
        ),
        "Bob X25519 deposit to Alice",
    );

    // 3. Full CompactWalletStore sync discovers BOTH notes (self-memo + X25519) identically!
    let mut store = CompactWalletStore::new(POOL_ID, 0);
    let (_, _, discovered) = audren_client::scanner::sync_compact_store_with_batch(
        &mut store,
        &alice_fvk,
        |addrs, _| addrs.iter().map(|a| svm.get_account(a).map(|x| x.data)).collect(),
        &program_id,
        audren_client::scanner::SyncOptions::default(),
    )
    .unwrap();
    assert_eq!(discovered, 2);
    assert_eq!(store.notes.len(), 2);
    assert_eq!(store.notes[0].amount, 3_000_000_000);
    assert_eq!(store.notes[0].payment_id, pid);
    assert_eq!(store.notes[1].amount, 1_250_000_000);

    // 4. Even with view_sk completely corrupted (zeroed), sync still recovers Alice's PQ self-memo!
    let mut pq_only_fvk = alice_fvk.clone();
    pq_only_fvk.view_sk = [0xAA; 32];
    let mut pq_store = CompactWalletStore::new(POOL_ID, 0);
    let (_, _, pq_discovered) = audren_client::scanner::sync_compact_store_with_batch(
        &mut pq_store,
        &pq_only_fvk,
        |addrs, _| addrs.iter().map(|a| svm.get_account(a).map(|x| x.data)).collect(),
        &program_id,
        audren_client::scanner::SyncOptions::default(),
    )
    .unwrap();
    assert_eq!(pq_discovered, 1, "PQ self-memo MUST decrypt without valid view_sk");
    assert_eq!(pq_store.notes[0].amount, 3_000_000_000);
    println!("  [TEST 20 TRACK 2 PQ SELF-MEMOS PASSED] Mixed symmetric self-memo + X25519 receive sync & view_sk-independent self-recovery verified!");
}

/// Round 1 security-audit regression suite:
/// 1. `MAX_VAULT_GUARD_WINDOW_SLOTS` cap enforced client-side & on-chain (prevents permanent lockup across `RenounceAuthority`).
/// 2. `SetVaultGuard` with `reset_used = false` materializes accrued decay under old params and advances `last_slot = now`
///    before writing new params (blocks cap-tightening immediate recovery bypass).
/// 3. `AcceptAuthority` increments `PoolState.authority_epoch` and auto-invalidates any superseded authority's `PoolGuardian`
///    until re-configured by the new authority.
/// 4. `ExecViaEscrow` with `EXEC_FLAG_REFUND_LEFTOVER` atomically credits back swept `leftover_in` to `VaultGuard.used_outflow`.
/// 5. `CompactWalletStore::ingest_lane_pages` fails CLOSED on all-zero `fvk.nk` without advancing `next_memo_leaf`.
#[test]
fn test_21_round1_audit_security_hardening() {
    use audren_core::layout::{PoolGuardian, PoolState, VaultGuard};
    use audren_core::MAX_VAULT_GUARD_WINDOW_SLOTS;

    let program_id = Address::new_from_array(AUDREN_PROGRAM_ID);
    let router_id = Address::new_from_array([0xDD; 32]);
    let mut svm = new_svm(program_id, Some(router_id), None);
    let payer = Keypair::new();
    let authority_b = Keypair::new();
    let guardian = Keypair::new();
    svm.airdrop(&payer.pubkey(), 200_000_000_000).unwrap();
    svm.airdrop(&authority_b.pubkey(), 20_000_000_000).unwrap();
    svm.airdrop(&guardian.pubkey(), 5_000_000_000).unwrap();

    let (pool_pda, _) = derive_pool_pda(&program_id, POOL_ID);
    let (vault_auth, _) = derive_vault_auth_pda(&program_id, POOL_ID);
    let (guardian_pda, _) = derive_guardian_pda(&program_id, POOL_ID);
    let (vg_wsol_pda, _) = derive_vault_guard_pda(&program_id, POOL_ID, &wsol_mint_id());
    let (escrow_pda, _) = derive_escrow_pda(&program_id, POOL_ID, 0);

    expect_ok(
        send_v1(
            &mut svm,
            &payer,
            &[],
            &[to_svm_ix(&build_init_pool(
                program_id,
                payer.pubkey(),
                POOL_ID,
                DEFAULT_ROOT_EPOCH_INTERVAL,
                0,
                0,
            ))],
            recommended_cu_limit_init_pool(),
        ),
        "InitPool",
    );
    expect_ok(
        send_v1(
            &mut svm,
            &payer,
            &[],
            &[to_svm_ix(&build_init_lane(program_id, payer.pubkey(), POOL_ID, 0))],
            recommended_cu_limit_init_lane(),
        ),
        "InitLane(0)",
    );

    let dex_pool = dex_pool_pda(&router_id);
    expect_ok(
        send_v1(
            &mut svm,
            &payer,
            &[],
            &[dex_init_ix(router_id, payer.pubkey(), 10_000, 1_000_000_000)],
            200_000,
        ),
        "dex_init_ix",
    );
    let vault_wsol = create_canonical_ata(&mut svm, &payer, vault_auth, wsol_mint_id(), spl_token_id());
    let escrow_wsol = create_canonical_ata(&mut svm, &payer, escrow_pda, wsol_mint_id(), spl_token_id());
    let out_mint = create_spl_mint(&mut svm, &payer, 6);
    let vault_out = create_canonical_ata(&mut svm, &payer, vault_auth, out_mint, spl_token_id());
    let escrow_out = create_canonical_ata(&mut svm, &payer, escrow_pda, out_mint, spl_token_id());
    let dex_wsol = create_canonical_ata(&mut svm, &payer, dex_pool, wsol_mint_id(), spl_token_id());
    let dex_out = create_canonical_ata(&mut svm, &payer, dex_pool, out_mint, spl_token_id());
    mint_to(&mut svm, &payer, spl_token_id(), out_mint, dex_out, 100_000_000_000);
    let prover = AudrenProver::from_canonical_pk();

    // 1. MAX_VAULT_GUARD_WINDOW_SLOTS rejected client-side AND on-chain (6000)
    assert!(audren_client::instructions::try_build_update_pool(
        program_id,
        payer.pubkey(),
        POOL_ID,
        UpdatePoolAction::SetVaultGuard {
            mint: wsol_mint_id(),
            enabled: true,
            max_outflow: 1_000_000_000,
            window_slots: MAX_VAULT_GUARD_WINDOW_SLOTS + 1,
            max_single_tx: 0,
            reset_used: false,
        },
    )
    .is_err());
    let mut over_win_ix = to_svm_ix(&build_update_pool(
        program_id,
        payer.pubkey(),
        POOL_ID,
        UpdatePoolAction::SetVaultGuard {
            mint: wsol_mint_id(),
            enabled: true,
            max_outflow: 1_000_000_000,
            window_slots: MAX_VAULT_GUARD_WINDOW_SLOTS,
            max_single_tx: 0,
            reset_used: false,
        },
    ));
    over_win_ix.data[15..23].copy_from_slice(&(MAX_VAULT_GUARD_WINDOW_SLOTS + 1).to_le_bytes());
    expect_err_code(
        send_v1(&mut svm, &payer, &[], &[over_win_ix], 100_000),
        6000,
        "window_slots > MAX_VAULT_GUARD_WINDOW_SLOTS must revert with InvalidInstruction (6000)",
    );

    // 2. AcceptAuthority invalidates old PoolGuardian via PoolState.authority_epoch!
    expect_ok(
        send_v1(
            &mut svm,
            &payer,
            &[],
            &[to_svm_ix(&build_update_pool(
                program_id,
                payer.pubkey(),
                POOL_ID,
                UpdatePoolAction::SetGuardian {
                    guardian: guardian.pubkey(),
                },
            ))],
            100_000,
        ),
        "Authority A configures Guardian (epoch 0)",
    );
    let gd0 = PoolGuardian::decode(&svm.get_account(&guardian_pda).unwrap().data).unwrap();
    assert_eq!(gd0.authority_epoch, 0);

    // Transfer authority A -> B
    expect_ok(
        send_v1(
            &mut svm,
            &payer,
            &[],
            &[to_svm_ix(&build_update_pool(
                program_id,
                payer.pubkey(),
                POOL_ID,
                UpdatePoolAction::ProposeAuthority {
                    pending_authority: authority_b.pubkey(),
                },
            ))],
            100_000,
        ),
        "Authority A proposes Authority B",
    );
    expect_ok(
        send_v1(
            &mut svm,
            &authority_b,
            &[],
            &[to_svm_ix(&build_update_pool(
                program_id,
                authority_b.pubkey(),
                POOL_ID,
                UpdatePoolAction::AcceptAuthority,
            ))],
            100_000,
        ),
        "Authority B accepts authority (bumps authority_epoch -> 1)",
    );
    let pool_after_xfer = PoolState::decode(&svm.get_account(&pool_pda).unwrap().data).unwrap();
    assert_eq!(pool_after_xfer.authority_epoch, 1);

    // Old epoch-0 Guardian MUST fail with Unauthorized (6028)!
    expect_err_code(
        send_v1(
            &mut svm,
            &guardian,
            &[],
            &[to_svm_ix(&build_set_paused(
                program_id,
                guardian.pubkey(),
                POOL_ID,
                PAUSE_SOFT,
                true,
            ))],
            100_000,
        ),
        6028,
        "Superseded epoch-0 guardian MUST fail after AcceptAuthority",
    );

    // Authority B re-confirms guardian (stamps authority_epoch = 1) -> now authorized!
    expect_ok(
        send_v1(
            &mut svm,
            &authority_b,
            &[],
            &[to_svm_ix(&build_update_pool(
                program_id,
                authority_b.pubkey(),
                POOL_ID,
                UpdatePoolAction::SetGuardian {
                    guardian: guardian.pubkey(),
                },
            ))],
            100_000,
        ),
        "Authority B re-authorizes Guardian at epoch 1",
    );
    assert_eq!(
        PoolGuardian::decode(&svm.get_account(&guardian_pda).unwrap().data)
            .unwrap()
            .authority_epoch,
        1
    );
    expect_ok(
        send_v1(
            &mut svm,
            &guardian,
            &[],
            &[to_svm_ix(&build_set_paused(
                program_id,
                guardian.pubkey(),
                POOL_ID,
                PAUSE_SOFT,
                true,
            ))],
            100_000,
        ),
        "Epoch-1 guardian can engage PAUSE_SOFT",
    );
    expect_ok(
        send_v1(
            &mut svm,
            &authority_b,
            &[],
            &[to_svm_ix(&build_set_paused(
                program_id,
                authority_b.pubkey(),
                POOL_ID,
                PAUSE_OPEN,
                false,
            ))],
            100_000,
        ),
        "Authority B re-opens pool",
    );

    // 3. Deposit 5 SOL for Alice, configure VaultGuard(max=1_000_000_000, window=100), withdraw 800_000_000
    let alice = AudrenKeys::from_seed(&[0x91; 32]);
    let alice_fvk = alice.full_viewing_key();
    let alice_nk = alice_fvk.nk;
    let wsol_asset = asset_id_for_mint(Some(&wsol_mint_id()));
    let wsol_asset_be = asset_id_bytes_for_mint(Some(&wsol_mint_id()));
    let out_asset_be = asset_id_bytes_for_mint(Some(&out_mint));

    let (tw0, bl0, memo0) =
        encrypt_self_note_memo_with_payment_id(&alice_nk, [0x11; 32], 5_000_000_000, &WSOL_MINT, [0; 14])
            .unwrap();
    let st0 = derive_stealth_owner(alice.spend_pk, tw0);
    expect_ok(
        send_v1(
            &mut svm,
            &payer,
            &[],
            &[to_svm_ix(&build_deposit(
                program_id,
                payer.pubkey(),
                POOL_ID,
                wsol_mint_id(),
                payer.pubkey(),
                vault_wsol,
                spl_token_id(),
                0,
                0,
                0,
                0,
                None,
                None,
                true,
                false,
                5_000_000_000,
                st0,
                bl0,
                &memo0,
                &[],
            ))],
            recommended_cu_limit_deposit(false, 0),
        ),
        "Deposit 5 SOL",
    );

    // 5. Verify CompactWalletStore::ingest_lane_pages fails CLOSED on zero nk without advancing next_memo_leaf!
    {
        let mut bad_store = CompactWalletStore::new(POOL_ID, 0);
        let mut zero_nk_fvk = alice_fvk.clone();
        zero_nk_fvk.nk = [0u8; 32];
        let sub_data = svm.get_account(&derive_subtree_pda(&program_id, POOL_ID, 0, 0).0).unwrap().data;
        let memo_data = svm.get_account(&derive_memo_pda(&program_id, POOL_ID, 0, 0).0).unwrap().data;
        let res = bad_store.ingest_lane_pages(
            &zero_nk_fvk,
            0,
            &[(0, sub_data.as_slice())],
            &[],
            &[(0, memo_data.as_slice())],
        );
        assert!(res.is_err(), "zero fvk.nk MUST fail CLOSED in ingest_lane_pages");
        assert_eq!(
            bad_store.lanes[0].next_memo_leaf, 0,
            "failed ingest_lane_pages MUST NOT advance next_memo_leaf"
        );
    }

    // Configure VaultGuard: max_outflow = 1.0 SOL, window = 100 slots
    let (roots_pda, _) = derive_roots_pda(&program_id, POOL_ID);
    let s_t0 = GlobalRootHistory::decode(&svm.get_account(&roots_pda).unwrap().data)
        .unwrap()
        .latest_slot
        + 1_000;
    svm.warp_to_slot(s_t0);
    expect_ok(
        send_v1(
            &mut svm,
            &authority_b,
            &[],
            &[to_svm_ix(&build_update_pool(
                program_id,
                authority_b.pubkey(),
                POOL_ID,
                UpdatePoolAction::SetVaultGuard {
                    mint: wsol_mint_id(),
                    enabled: true,
                    max_outflow: 1_000_000_000,
                    window_slots: 100,
                    max_single_tx: 0,
                    reset_used: true,
                },
            ))],
            100_000,
        ),
        "SetVaultGuard(max=1.0 SOL, window=100)",
    );

    let (path1, rk1, ri1, sr1) = reconstruct_witness_with(
        |a| svm.get_account(a).map(|x| x.data),
        &program_id,
        POOL_ID,
        0,
        0,
        alice_nk,
    )
    .unwrap();
    let (tw1, bl1, memo1) =
        encrypt_self_note_memo_with_payment_id(&alice_nk, [0x22; 32], 4_200_000_000, &WSOL_MINT, [0; 14])
            .unwrap();
    let st1 = derive_stealth_owner(alice.spend_pk, tw1);
    let ctx1 = compute_transact_ctx_hash(
        &program_id,
        POOL_ID,
        VK_ID_DEFAULT,
        0,
        0b001,
        ASSET_MODE_PUBLIC,
        true,
        Some(&payer.pubkey()),
        None,
        &wsol_asset_be,
        800_000_000,
        0,
        &memo1,
    );
    let b1 = prover.build_and_prove(
        sr1,
        wsol_asset,
        wsol_asset,
        800_000_000,
        0,
        ctx1,
        true,
        [
            JoinSplitInputWitness {
                spend_sk: alice.spend_sk,
                tweak: tw0,
                asset_id: wsol_asset,
                amount: 5_000_000_000,
                blinding: bl0,
                is_dummy: false,
                merkle_path: path1,
            },
            JoinSplitInputWitness {
                spend_sk: alice.spend_sk,
                tweak: Fr::from(0u64),
                asset_id: wsol_asset,
                amount: 0,
                blinding: Fr::from(1u64),
                is_dummy: true,
                merkle_path: MerklePath4Ary::default(),
            },
        ],
        [
            JoinSplitOutputWitness {
                stealth_owner: st1,
                asset_id: wsol_asset,
                amount: 4_200_000_000,
                blinding: bl1,
            },
            JoinSplitOutputWitness::dummy(wsol_asset, Fr::from(2u64)),
            JoinSplitOutputWitness::dummy(wsol_asset, Fr::from(3u64)),
        ],
        [0x61; 32],
    );
    expect_ok(
        send_v1(
            &mut svm,
            &payer,
            &[],
            &[to_svm_ix(&build_transact(
                program_id,
                payer.pubkey(),
                POOL_ID,
                VK_ID_DEFAULT,
                rk1,
                ri1,
                0,
                0,
                0,
                0,
                0,
                0b001,
                ASSET_MODE_PUBLIC,
                true,
                Some((wsol_mint_id(), vault_wsol, spl_token_id())),
                (None, None, None),
                &b1.proof_192,
                &b1.nf0,
                &b1.nf1,
                &b1.cm0,
                &b1.cm1,
                &b1.cm2,
                800_000_000,
                0,
                payer.pubkey(),
                payer.pubkey(),
                &memo1,
                &[],
            ))],
            recommended_cu_limit_transact(true, 0b001, false, 0, 0),
        ),
        "Withdraw 0.8 SOL at slot 1000",
    );
    let vg_s1 = VaultGuard::decode(&svm.get_account(&vg_wsol_pda).unwrap().data).unwrap();
    assert_eq!(vg_s1.used_outflow, 800_000_000);
    assert_eq!(vg_s1.last_slot, s_t0);

    // Advance 25 slots -> accrued recovery under old (1.0 SOL / 100 slots) is 0.25 SOL -> settled used = 0.55 SOL.
    // Tighten guard to (max = 0.60 SOL, window = 100) with reset_used = false:
    // MUST materialize settled used = 550_000_000 and advance last_slot = s_t0 + 25!
    let s_t1 = s_t0 + 25;
    svm.warp_to_slot(s_t1);
    expect_ok(
        send_v1(
            &mut svm,
            &authority_b,
            &[],
            &[to_svm_ix(&build_update_pool(
                program_id,
                authority_b.pubkey(),
                POOL_ID,
                UpdatePoolAction::SetVaultGuard {
                    mint: wsol_mint_id(),
                    enabled: true,
                    max_outflow: 600_000_000,
                    window_slots: 100,
                    max_single_tx: 0,
                    reset_used: false,
                },
            ))],
            100_000,
        ),
        "Tighten VaultGuard without reset_used at slot s_t1",
    );
    let vg_tight = VaultGuard::decode(&svm.get_account(&vg_wsol_pda).unwrap().data).unwrap();
    assert_eq!(vg_tight.used_outflow, 550_000_000);
    assert_eq!(vg_tight.last_slot, s_t1);

    // Immediately at slot 1025, withdrawing 100_000_000 MUST fail (550M + 100M = 650M > 600M)!
    let (path2, rk2, ri2, sr2) = reconstruct_witness_with(
        |a| svm.get_account(a).map(|x| x.data),
        &program_id,
        POOL_ID,
        0,
        1,
        alice_nk,
    )
    .unwrap();
    let (tw2, bl2, memo2) =
        encrypt_self_note_memo_with_payment_id(&alice_nk, [0x33; 32], 4_100_000_000, &WSOL_MINT, [0; 14])
            .unwrap();
    let st2 = derive_stealth_owner(alice.spend_pk, tw2);
    let ctx2 = compute_transact_ctx_hash(
        &program_id,
        POOL_ID,
        VK_ID_DEFAULT,
        0,
        0b001,
        ASSET_MODE_PUBLIC,
        true,
        Some(&payer.pubkey()),
        None,
        &wsol_asset_be,
        100_000_000,
        0,
        &memo2,
    );
    let b2 = prover.build_and_prove(
        sr2,
        wsol_asset,
        wsol_asset,
        100_000_000,
        0,
        ctx2,
        true,
        [
            JoinSplitInputWitness {
                spend_sk: alice.spend_sk,
                tweak: tw1,
                asset_id: wsol_asset,
                amount: 4_200_000_000,
                blinding: bl1,
                is_dummy: false,
                merkle_path: path2.clone(),
            },
            JoinSplitInputWitness {
                spend_sk: alice.spend_sk,
                tweak: Fr::from(0u64),
                asset_id: wsol_asset,
                amount: 0,
                blinding: Fr::from(4u64),
                is_dummy: true,
                merkle_path: MerklePath4Ary::default(),
            },
        ],
        [
            JoinSplitOutputWitness {
                stealth_owner: st2,
                asset_id: wsol_asset,
                amount: 4_100_000_000,
                blinding: bl2,
            },
            JoinSplitOutputWitness::dummy(wsol_asset, Fr::from(5u64)),
            JoinSplitOutputWitness::dummy(wsol_asset, Fr::from(6u64)),
        ],
        [0x62; 32],
    );
    expect_err_code(
        send_v1(
            &mut svm,
            &payer,
            &[],
            &[to_svm_ix(&build_transact(
                program_id,
                payer.pubkey(),
                POOL_ID,
                VK_ID_DEFAULT,
                rk2,
                ri2,
                0,
                0,
                0,
                0,
                0,
                0b001,
                ASSET_MODE_PUBLIC,
                true,
                Some((wsol_mint_id(), vault_wsol, spl_token_id())),
                (None, None, None),
                &b2.proof_192,
                &b2.nf0,
                &b2.nf1,
                &b2.cm0,
                &b2.cm1,
                &b2.cm2,
                100_000_000,
                0,
                payer.pubkey(),
                payer.pubkey(),
                &memo2,
                &[],
            ))],
            recommended_cu_limit_transact(true, 0b001, false, 0, 0),
        ),
        6033,
        "Tightened VaultGuard MUST NOT leak stale-last_slot recovery (550M + 100M > 600M)",
    );

    // 4. ExecViaEscrow with EXEC_FLAG_REFUND_LEFTOVER credits back swept leftover_in to VaultGuard!
    svm.warp_to_slot(s_t0 + 1_000);
    expect_ok(
        send_v1(
            &mut svm,
            &authority_b,
            &[],
            &[to_svm_ix(&build_update_pool(
                program_id,
                authority_b.pubkey(),
                POOL_ID,
                UpdatePoolAction::SetVaultGuard {
                    mint: wsol_mint_id(),
                    enabled: true,
                    max_outflow: 1_000_000_000,
                    window_slots: 10_000,
                    max_single_tx: 0,
                    reset_used: true,
                },
            ))],
            100_000,
        ),
        "Reset VaultGuard for ExecViaEscrow partial-fill credit test",
    );
    let (dtw, dbl, dhead, dmask) = prepare_dynamic_self_note_memo(&alice_nk, [0x44; 32]).unwrap();
    let dst = derive_stealth_owner(alice.spend_pk, dtw);
    let (tw_ch, bl_ch, memo_ch) =
        encrypt_self_note_memo_with_payment_id(&alice_nk, [0x45; 32], 3_400_000_000, &WSOL_MINT, [0; 14])
            .unwrap();
    let st_ch = derive_stealth_owner(alice.spend_pk, tw_ch);
    // Spend only 200M of 800M funded -> 600M swept atomically back into vault_wsol!
    let partial_ix_data = dex_swap_spl_to_spl_data(0, 200_000_000, 1_000_000, 9, 6);
    let router_metas_raw = vec![
        AudrenAccountMeta::writable(escrow_pda, true),
        AudrenAccountMeta::writable(escrow_wsol, false),
        AudrenAccountMeta::writable(dex_wsol, false),
        AudrenAccountMeta::writable(dex_pool, false),
        AudrenAccountMeta::writable(dex_out, false),
        AudrenAccountMeta::writable(escrow_out, false),
        AudrenAccountMeta::readonly(wsol_mint_id(), false),
        AudrenAccountMeta::readonly(out_mint, false),
        AudrenAccountMeta::readonly(spl_token_id(), false),
        AudrenAccountMeta::readonly(spl_token_id(), false),
    ];
    let router_metas = prepare_escrow_accounts_for_audren(
        &router_metas_raw,
        &escrow_pda,
        &[payer.pubkey(), escrow_wsol, escrow_out, vault_wsol, vault_out],
    );
    let opt_rfd = ExecViaEscrowOptions {
        refund_leftover: true,
        ..Default::default()
    };
    let ctx_ex = try_compute_exec_ctx_hash_v2(
        &program_id,
        POOL_ID,
        VK_ID_DEFAULT,
        0,
        0,
        0b01,
        opt_rfd,
        &wsol_asset_be,
        800_000_000,
        0,
        None,
        &out_asset_be,
        1_000_000,
        &router_id,
        &router_metas,
        None,
        &[],
        &fr_to_be_bytes(&dst),
        &fr_to_be_bytes(&dbl),
        &dhead,
        &dmask,
        &partial_ix_data,
        &memo_ch,
    )
    .unwrap();
    let b_ex = prover.build_and_prove(
        sr2,
        wsol_asset,
        wsol_asset,
        800_000_000,
        0,
        ctx_ex,
        true,
        [
            JoinSplitInputWitness {
                spend_sk: alice.spend_sk,
                tweak: tw1,
                asset_id: wsol_asset,
                amount: 4_200_000_000,
                blinding: bl1,
                is_dummy: false,
                merkle_path: path2,
            },
            JoinSplitInputWitness {
                spend_sk: alice.spend_sk,
                tweak: Fr::from(0u64),
                asset_id: wsol_asset,
                amount: 0,
                blinding: Fr::from(7u64),
                is_dummy: true,
                merkle_path: MerklePath4Ary::default(),
            },
        ],
        [
            JoinSplitOutputWitness {
                stealth_owner: st_ch,
                asset_id: wsol_asset,
                amount: 3_400_000_000,
                blinding: bl_ch,
            },
            JoinSplitOutputWitness::dummy(wsol_asset, Fr::from(8u64)),
            JoinSplitOutputWitness::dummy(wsol_asset, Fr::from(9u64)),
        ],
        [0x63; 32],
    );
    expect_ok(
        send_v1(
            &mut svm,
            &payer,
            &[],
            &[to_svm_ix(&try_build_exec_via_escrow_v2(
                program_id,
                payer.pubkey(),
                POOL_ID,
                VK_ID_DEFAULT,
                rk2,
                ri2,
                0,
                0,
                0,
                0,
                0,
                0,
                0b01,
                opt_rfd,
                (wsol_mint_id(), vault_wsol, escrow_wsol, spl_token_id()),
                (out_mint, vault_out, escrow_out, spl_token_id()),
                0,
                None,
                (None, None, None),
                &b_ex.proof_192,
                &b_ex.nf0,
                &b_ex.nf1,
                &b_ex.cm0,
                &b_ex.cm1,
                &b_ex.cm2,
                800_000_000,
                1_000_000,
                &fr_to_be_bytes(&dst),
                &fr_to_be_bytes(&dbl),
                &dhead,
                &dmask,
                router_id,
                &partial_ix_data,
                router_metas,
                &[],
                &[],
                &memo_ch,
            )
            .unwrap())],
            450_000,
        ),
        "ExecViaEscrow 25% partial fill with EXEC_FLAG_REFUND_LEFTOVER",
    );
    let vg_after_rfd = VaultGuard::decode(&svm.get_account(&vg_wsol_pda).unwrap().data).unwrap();
    assert_eq!(
        vg_after_rfd.used_outflow, 200_000_000,
        "Atomic 600M leftover sweep MUST credit back VaultGuard.used_outflow to net 200M"
    );
    println!("  [TEST 21 ROUND 1 AUDIT HARDENING PASSED] window cap + SetVaultGuard decay + authority_epoch guardian invalidation + ExecViaEscrow refund credit + zero-nk fail-closed verified!");
}

// ----------------------------------------------------------------------------
// TEST 22 (v1.7.0): Gap 1 (`DEPOSIT_FLAG_SEPARATE_RENT_PAYER` = 0x10) &
//                   Gap 2 (`DEPOSIT_FLAG_DYNAMIC_MEMO` = 0x20) + Token-2022
//                   TransferFeeConfig exact net-delta memo stamping & spend
// ----------------------------------------------------------------------------
#[test]
fn test_22_v170_separate_rent_payer_and_dynamic_memo_deposits() {
    let program_id = Address::new_from_array(AUDREN_PROGRAM_ID);
    let mut svm = new_svm(program_id, None, None);
    let payer = Keypair::new();
    let rent_payer = Keypair::new();
    let zero_lamport_depositor = Keypair::new();
    svm.airdrop(&payer.pubkey(), 20_000_000_000).unwrap();
    svm.airdrop(&rent_payer.pubkey(), 5_000_000_000).unwrap();
    // Deliberately DO NOT airdrop zero_lamport_depositor: it has 0 lamports!

    bootstrap_pool(&mut svm, program_id, &payer, 4);
    let (va, _) = derive_vault_auth_pda(&program_id, POOL_ID);
    let (lane_rent_pda, _) = derive_lane_rent_pda(&program_id, POOL_ID, 0);

    // 1. Token-2022 mint with 5% TransferFeeConfig (500 bps)
    let fee_mint = create_t22_fee_mint(&mut svm, &payer, 6, 500, 10_000_000);
    let dep_ata = create_canonical_ata(
        &mut svm,
        &payer,
        zero_lamport_depositor.pubkey(),
        fee_mint,
        token_2022_id(),
    );
    let vault_ata = create_canonical_ata(&mut svm, &payer, va, fee_mint, token_2022_id());
    mint_to(&mut svm, &payer, token_2022_id(), fee_mint, dep_ata, 5_000_000);

    let bob = AudrenKeys::from_seed(&[0xB2; 32]);
    let bob_addr = bob.address().encode().unwrap();
    let bob_fvk = bob.full_viewing_key();

    // Prepare 3rd-party dynamic memo deposit for Bob (does NOT need to predict post-fee net amount!)
    let dyn_prep = prepare_dynamic_deposit_for_recipient(&bob_addr, [0x71; 32]).unwrap();
    let rent_payer_lamports_before = svm.get_account(&rent_payer.pubkey()).unwrap().lamports;
    let lane_rent_before = svm.get_account(&lane_rent_pda).unwrap().lamports;

    // 2. Deposit 1_000_000 gross (5% fee = 50_000 -> 950_000 net vault receipt) with:
    //    - 0-lamport read-only signer `zero_lamport_depositor`
    //    - separate `rent_payer` (`DEPOSIT_FLAG_SEPARATE_RENT_PAYER` = 0x10)
    //    - `DEPOSIT_FLAG_DYNAMIC_MEMO` = 0x20
    let dep_ix = build_deposit_with_options(
        program_id,
        zero_lamport_depositor.pubkey(),
        POOL_ID,
        fee_mint,
        dep_ata,
        vault_ata,
        token_2022_id(),
        0,
        0,
        0,
        0,
        None,
        None,
        false,
        false,
        1_000_000,
        dyn_prep.stealth_owner,
        dyn_prep.blinding,
        &dyn_prep.dynamic_memo_input_106,
        Some(rent_payer.pubkey()),
        true,
        &[],
    );
    assert!(!dep_ix.accounts[0].is_writable && dep_ix.accounts[0].is_signer);
    assert_eq!(
        dep_ix.data[6],
        DEPOSIT_FLAG_SEPARATE_RENT_PAYER | DEPOSIT_FLAG_DYNAMIC_MEMO
    );
    let cu_dep = expect_ok(
        send_v1(
            &mut svm,
            &payer,
            &[&zero_lamport_depositor, &rent_payer],
            &[to_svm_ix(&dep_ix)],
            recommended_cu_limit_deposit(false, 0),
        ),
        "v1.7.0 Deposit (0-lamport depositor + separate rent_payer + dynamic_memo + T22 TransferFee)",
    );
    assert!(
        cu_dep <= CU_LIMIT_DEPOSIT as u64,
        "Deposit CU {cu_dep} exceeded CU_LIMIT_DEPOSIT {CU_LIMIT_DEPOSIT}"
    );
    assert_eq!(token_balance(&svm, &vault_ata), 950_000);
    assert!(
        svm.get_account(&zero_lamport_depositor.pubkey()).is_none(),
        "0-lamport depositor stayed untouched"
    );
    let rent_payer_lamports_after = svm.get_account(&rent_payer.pubkey()).unwrap().lamports;
    let lane_rent_after = svm.get_account(&lane_rent_pda).unwrap().lamports;
    assert_eq!(
        rent_payer_lamports_before - rent_payer_lamports_after,
        lane_rent_after - lane_rent_before,
        "separate rent_payer funded exact lane rent delta"
    );
    assert!(lane_rent_after > lane_rent_before);

    // 3. Recipient Bob decrypts the on-chain stamped dynamic memo & verifies SubtreePage commitment!
    let (memo_pda, _) = derive_memo_pda(&program_id, POOL_ID, 0, 0);
    let (sub_pda, _) = derive_subtree_pda(&program_id, POOL_ID, 0, 0);
    let memo_data = svm.get_account(&memo_pda).unwrap().data;
    let sub_data = svm.get_account(&sub_pda).unwrap().data;
    assert_eq!(read_u16(&memo_data, MM_OFF_COUNT), 1);
    let vt = [memo_data[MM_OFF_VIEW_TAGS], memo_data[MM_OFF_VIEW_TAGS + 1]];
    let epk = read_32(&memo_data, MM_OFF_EPHEMERAL_PKS);
    let mut ct72 = [0u8; MEMO_CT_LEN];
    ct72.copy_from_slice(&memo_data[MM_OFF_CIPHERTEXTS..MM_OFF_CIPHERTEXTS + MEMO_CT_LEN]);
    let onchain_cm = read_32(&sub_data, SB_OFF_LEAVES);

    let dec = try_decrypt_and_verify_memo_entry(&bob_fvk, vt, &epk, &ct72, &onchain_cm)
        .expect("Bob MUST decrypt v1.7.0 dynamic deposit memo and match on-chain commitment!");
    assert_eq!(dec.amount, 950_000, "dynamic memo MUST stamp exact post-fee net 950_000");
    assert_eq!(dec.mint, fee_mint.to_bytes());
    assert!(dec.is_dynamic);

    // 4. Bob immediately spends that dynamically-deposited note via Groth16 Transact full exit!
    let prover = AudrenProver::from_canonical_pk();
    let (path, rk, ri, sr_fr) = reconstruct_witness_with(
        |a| svm.get_account(a).map(|x| x.data),
        &program_id,
        POOL_ID,
        0,
        0,
        bob_fvk.nk,
    )
    .unwrap();
    let bob_out_ata = create_canonical_ata(&mut svm, &payer, payer.pubkey(), fee_mint, token_2022_id());
    let fee_asset = asset_id_for_mint(Some(&fee_mint));
    let fee_asset_be = asset_id_bytes_for_mint(Some(&fee_mint));
    let ctx_wd = compute_transact_ctx_hash(
        &program_id,
        POOL_ID,
        VK_ID_DEFAULT,
        0,
        0,
        ASSET_MODE_PUBLIC,
        false,
        Some(&bob_out_ata),
        None,
        &fee_asset_be,
        950_000,
        0,
        &[],
    );
    let bundle = prover.build_and_prove(
        sr_fr,
        fee_asset,
        fee_asset,
        950_000,
        0,
        ctx_wd,
        true,
        [
            JoinSplitInputWitness {
                spend_sk: bob.spend_sk,
                tweak: dec.tweak,
                asset_id: fee_asset,
                amount: 950_000,
                blinding: dec.blinding,
                is_dummy: false,
                merkle_path: path,
            },
            JoinSplitInputWitness {
                spend_sk: bob.spend_sk,
                tweak: Fr::from(0u64),
                asset_id: fee_asset,
                amount: 0,
                blinding: Fr::from(9u64),
                is_dummy: true,
                merkle_path: MerklePath4Ary::default(),
            },
        ],
        [
            JoinSplitOutputWitness::dummy(fee_asset, Fr::from(1u64)),
            JoinSplitOutputWitness::dummy(fee_asset, Fr::from(2u64)),
            JoinSplitOutputWitness::dummy(fee_asset, Fr::from(3u64)),
        ],
        [0x72; 32],
    );
    expect_ok(
        send_v1(
            &mut svm,
            &payer,
            &[],
            &[to_svm_ix(&build_transact(
                program_id,
                payer.pubkey(),
                POOL_ID,
                VK_ID_DEFAULT,
                rk,
                ri,
                0,
                0,
                0,
                0,
                0,
                0,
                ASSET_MODE_PUBLIC,
                false,
                Some((fee_mint, vault_ata, token_2022_id())),
                (None, None, None),
                &bundle.proof_192,
                &bundle.nf0,
                &bundle.nf1,
                &bundle.cm0,
                &bundle.cm1,
                &bundle.cm2,
                950_000,
                0,
                bob_out_ata,
                payer.pubkey(),
                &[],
                &[],
            ))],
            recommended_cu_limit_transact(true, 0, false, 0, 0),
        ),
        "Spend dynamically-deposited Token-2022 TransferFee note via Transact",
    );
    // 950_000 withdrawn subject to 5% outbound fee = 902_500 net received by bob_out_ata
    assert_eq!(token_balance(&svm, &bob_out_ata), 902_500);

    // 5. Self PQ dynamic deposit (`prepare_dynamic_self_deposit`) also decrypts & verifies
    let self_dyn = prepare_dynamic_self_deposit(&bob, [0x73; 32]).unwrap();
    expect_ok(
        send_v1(
            &mut svm,
            &payer,
            &[&zero_lamport_depositor, &rent_payer],
            &[to_svm_ix(&build_deposit_with_options(
                program_id,
                zero_lamport_depositor.pubkey(),
                POOL_ID,
                fee_mint,
                dep_ata,
                vault_ata,
                token_2022_id(),
                0,
                0,
                0,
                0,
                None,
                None,
                false,
                false,
                500_000,
                self_dyn.stealth_owner,
                self_dyn.blinding,
                &self_dyn.dynamic_memo_input_106,
                Some(rent_payer.pubkey()),
                true,
                &[],
            ))],
            recommended_cu_limit_deposit(false, 0),
        ),
        "v1.7.0 PQ self dynamic deposit",
    );
    let memo_data2 = svm.get_account(&memo_pda).unwrap().data;
    let sub_data2 = svm.get_account(&sub_pda).unwrap().data;
    let vt2 = [
        memo_data2[MM_OFF_VIEW_TAGS + 2],
        memo_data2[MM_OFF_VIEW_TAGS + 3],
    ];
    let epk2 = read_32(&memo_data2, MM_OFF_EPHEMERAL_PKS + 32);
    let mut ct2 = [0u8; MEMO_CT_LEN];
    ct2.copy_from_slice(
        &memo_data2[MM_OFF_CIPHERTEXTS + MEMO_CT_LEN..MM_OFF_CIPHERTEXTS + 2 * MEMO_CT_LEN],
    );
    let cm2 = read_32(&sub_data2, SB_OFF_LEAVES + 32);
    let dec2 = try_decrypt_and_verify_memo_entry(&bob_fvk, vt2, &epk2, &ct2, &cm2)
        .expect("PQ self dynamic deposit MUST decrypt");
    assert_eq!(dec2.amount, 475_000);

    // 6. Adversarial negative checks (unconditional rent_payer validation even when LaneRentVault is FULL!)
    // Top up lane_rent_pda far above target_reserve so rent_topup == 0!
    expect_ok(
        send_v1(
            &mut svm,
            &payer,
            &[],
            &[sys_ix::transfer(&payer.pubkey(), &lane_rent_pda, 500_000_000)],
            100_000,
        ),
        "Fill LaneRentVault above target_reserve",
    );
    let self_dyn3 = prepare_dynamic_self_deposit(&bob, [0x74; 32]).unwrap();
    // 6a. Non-signer rent_payer MUST be rejected even when LaneRentVault is full!
    let mut bad_nonsigner = to_svm_ix(&build_deposit_with_options(
        program_id,
        zero_lamport_depositor.pubkey(),
        POOL_ID,
        fee_mint,
        dep_ata,
        vault_ata,
        token_2022_id(),
        0,
        0,
        0,
        0,
        None,
        None,
        false,
        false,
        100_000,
        self_dyn3.stealth_owner,
        self_dyn3.blinding,
        &self_dyn3.dynamic_memo_input_106,
        Some(rent_payer.pubkey()),
        true,
        &[],
    ));
    bad_nonsigner.accounts[14].is_signer = false;
    assert!(
        send_v1(&mut svm, &payer, &[&zero_lamport_depositor], &[bad_nonsigner], 200_000).is_err(),
        "Non-signer rent_payer MUST fail even when LaneRentVault is full"
    );
    // 6b. Non-writable rent_payer MUST fail even when LaneRentVault is full!
    let mut bad_nonwritable = to_svm_ix(&build_deposit_with_options(
        program_id,
        zero_lamport_depositor.pubkey(),
        POOL_ID,
        fee_mint,
        dep_ata,
        vault_ata,
        token_2022_id(),
        0,
        0,
        0,
        0,
        None,
        None,
        false,
        false,
        100_000,
        self_dyn3.stealth_owner,
        self_dyn3.blinding,
        &self_dyn3.dynamic_memo_input_106,
        Some(rent_payer.pubkey()),
        true,
        &[],
    ));
    bad_nonwritable.accounts[14].is_writable = false;
    assert!(
        send_v1(
            &mut svm,
            &payer,
            &[&zero_lamport_depositor, &rent_payer],
            &[bad_nonwritable],
            200_000
        )
        .is_err(),
        "Non-writable rent_payer MUST fail even when LaneRentVault is full"
    );
    // 6c. fee_from_amount + separate_rent_payer MUST fail on-chain
    let mut bad_combo = to_svm_ix(&build_deposit(
        program_id,
        payer.pubkey(),
        POOL_ID,
        wsol_mint_id(),
        payer.pubkey(),
        derive_ata(&va, &spl_token_id(), &wsol_mint_id()),
        spl_token_id(),
        0,
        0,
        0,
        0,
        None,
        None,
        true,
        true,
        100_000_000,
        self_dyn3.stealth_owner,
        self_dyn3.blinding,
        &self_dyn3.dynamic_memo_input_106,
        &[],
    ));
    bad_combo.data[6] |= DEPOSIT_FLAG_SEPARATE_RENT_PAYER;
    bad_combo.accounts.push(AccountMeta::new(rent_payer.pubkey(), true));
    assert!(
        send_v1(&mut svm, &payer, &[&rent_payer], &[bad_combo], 200_000).is_err(),
        "fee_from_amount | SEPARATE_RENT_PAYER MUST fail on-chain"
    );
    // 6d. All-zero dyn_mask with DEPOSIT_FLAG_DYNAMIC_MEMO MUST fail on-chain
    let mut zero_mask_memo = self_dyn3.dynamic_memo_input_106;
    zero_mask_memo[34..106].fill(0);
    let mut bad_zero_mask = to_svm_ix(&build_deposit(
        program_id,
        zero_lamport_depositor.pubkey(),
        POOL_ID,
        fee_mint,
        dep_ata,
        vault_ata,
        token_2022_id(),
        0,
        0,
        0,
        0,
        None,
        None,
        false,
        false,
        100_000,
        self_dyn3.stealth_owner,
        self_dyn3.blinding,
        &zero_mask_memo,
        &[],
    ));
    bad_zero_mask.accounts[0].is_writable = false;
    bad_zero_mask.data[6] |= DEPOSIT_FLAG_SEPARATE_RENT_PAYER | DEPOSIT_FLAG_DYNAMIC_MEMO;
    bad_zero_mask.accounts.push(AccountMeta::new(rent_payer.pubkey(), true));
    assert!(
        send_v1(
            &mut svm,
            &payer,
            &[&zero_lamport_depositor, &rent_payer],
            &[bad_zero_mask],
            200_000
        )
        .is_err(),
        "All-zero dyn_mask MUST fail on-chain"
    );
    println!("  [TEST 22 v1.7.0 SEPARATE RENT PAYER + DYNAMIC MEMO PASSED] CU={cu_dep} (<= {CU_LIMIT_DEPOSIT})");
}

// ----------------------------------------------------------------------------
// TEST 23 (v1.7.0): Gap 3 (`ArchiveRoot` Tag 0x0A, 64 B `RootCheckpoint` `AUD1CP01`,
//                   User Note #2 fallback ring scan, idempotency, 1-lamport dust
//                   resilience, pause-exempt, and evicted-root Mode 3 verification)
// ----------------------------------------------------------------------------
#[test]
fn test_23_v170_archive_root_and_checkpoint_mode3_verification() {
    let program_id = Address::new_from_array(AUDREN_PROGRAM_ID);
    let mut svm = new_svm(program_id, None, None);
    let authority = Keypair::new();
    let permissionless_payer = Keypair::new();
    let dust_attacker = Keypair::new();
    svm.airdrop(&authority.pubkey(), 20_000_000_000).unwrap();
    svm.airdrop(&permissionless_payer.pubkey(), 5_000_000_000).unwrap();
    svm.airdrop(&dust_attacker.pubkey(), 1_000_000_000).unwrap();
    svm.warp_to_slot(100);

    // Use epoch_interval = 1 so every slot advances epoch_ring too for fast eviction testing!
    expect_ok(
        send_v1(
            &mut svm,
            &authority,
            &[],
            &[to_svm_ix(&build_init_pool(
                program_id,
                authority.pubkey(),
                POOL_ID,
                1,
                1_000_000,
                500_000,
            ))],
            300_000,
        ),
        "InitPool(epoch_interval=1)",
    );
    for l in 0..4u8 {
        expect_ok(
            send_v1(
                &mut svm,
                &authority,
                &[],
                &[to_svm_ix(&build_init_lane(program_id, authority.pubkey(), POOL_ID, l))],
                300_000,
            ),
            "InitLane",
        );
    }
    let (va, _) = derive_vault_auth_pda(&program_id, POOL_ID);
    let vault_wsol = create_canonical_ata(&mut svm, &authority, va, wsol_mint_id(), spl_token_id());
    let (roots_pda, _) = derive_roots_pda(&program_id, POOL_ID);

    // 1. Deposit 2 SOL for Alice at slot 100
    svm.warp_to_slot(100);
    let alice = AudrenKeys::from_seed(&[0xA3; 32]);
    let alice_nk = fr_to_be_bytes(&alice.nk);
    let (tw0, bl0, memo0) =
        encrypt_self_note_memo_with_payment_id(&alice_nk, [0x51; 32], 2_000_000_000, &WSOL_MINT, [0; 14])
            .unwrap();
    let stealth0 = derive_stealth_owner(alice.spend_pk, tw0);
    let wsol_asset = asset_id_for_mint(None);
    let cm0 = audren_client::audren_circuits::note::compute_note_commitment(
        stealth0,
        wsol_asset,
        2_000_000_000,
        bl0,
    );
    let nf0 = audren_client::audren_circuits::note::compute_real_nullifier(
        alice.nk,
        cm0,
        0,
    );
    expect_ok(
        send_v1(
            &mut svm,
            &authority,
            &[],
            &[to_svm_ix(&build_deposit(
                program_id,
                authority.pubkey(),
                POOL_ID,
                wsol_mint_id(),
                authority.pubkey(),
                vault_wsol,
                spl_token_id(),
                0,
                0,
                0,
                0,
                None,
                None,
                true,
                false,
                2_000_000_000,
                stealth0,
                bl0,
                &memo0,
                &[],
            ))],
            recommended_cu_limit_deposit(false, 0),
        ),
        "Initial 2 SOL deposit",
    );

    let rh0 = decode_global_root_history(&svm.get_account(&roots_pda).unwrap().data).unwrap();
    let root0 = rh0.latest_super_root;
    let (cp0_pda, cp0_bump) = derive_root_checkpoint_pda(&program_id, POOL_ID, &root0);

    // 2. Generate Mode 3 ThresholdBalanceProof (`>= 1 SOL`) pinned to `root0` BEFORE eviction!
    let prover = AudrenProver::from_canonical_pk();
    let (w0_path, w0_rk, w0_ri, w0_sr) = reconstruct_witness_with(
        |a| svm.get_account(a).map(|x| x.data),
        &program_id,
        POOL_ID,
        0,
        0,
        alice.full_viewing_key().nk,
    )
    .unwrap();
    assert_eq!(fr_to_be_bytes(&w0_sr), root0);
    let owned0 = audren_client::store::OwnedNote {
        pool_id: POOL_ID,
        lane_id: 0,
        leaf_index: 0,
        global_leaf_index: 0,
        mint: WSOL_MINT,
        amount: 2_000_000_000,
        tweak: fr_to_be_bytes(&tw0),
        blinding: fr_to_be_bytes(&bl0),
        stealth_owner: fr_to_be_bytes(&stealth0),
        commitment: fr_to_be_bytes(&cm0),
        nullifier: fr_to_be_bytes(&nf0),
        payment_id: [0u8; 14],
        is_dynamic: false,
        spent: false,
        frozen_intra_siblings: None,
        frozen_intra_positions: None,
    };
    let bp_challenge = [0x33u8; 32];
    use rand::SeedableRng as _;
    let mut bp_rng = rand::rngs::StdRng::seed_from_u64(0xBEEF_1700);
    let bp = prove_threshold_balance(
        &prover,
        &alice,
        &AUDREN_PROGRAM_ID,
        POOL_ID,
        &WSOL_MINT,
        1_000_000_000,
        "auditor.example",
        bp_challenge,
        1_900_000_000,
        false,
        &[ThresholdSubProofWitnessInput {
            notes: vec![owned0],
            merkle_paths: vec![w0_path],
            sub_threshold: 1_000_000_000,
            super_root: root0,
            root_ring_kind: w0_rk,
            root_ring_idx: w0_ri as u16,
        }],
        &mut bp_rng,
    )
    .unwrap();
    let mut exp = BalanceProofVerifyExpectation::new(
        WSOL_MINT,
        1_000_000_000,
        "auditor.example",
        bp_challenge,
    );
    exp.now_unix = Some(1_800_000_000);
    exp.require_expiry = true;

    // 3. Dust-grief the checkpoint PDA with rent-exempt-0-byte lamports (strictly < 64 B rent) BEFORE ArchiveRoot!
    let dust_lamports = svm.minimum_balance_for_rent_exemption(0);
    assert!(dust_lamports < svm.minimum_balance_for_rent_exemption(64));
    expect_ok(
        send_v1(
            &mut svm,
            &dust_attacker,
            &[],
            &[sys_ix::transfer(&dust_attacker.pubkey(), &cp0_pda, dust_lamports)],
            50_000,
        ),
        "dust grief on RootCheckpoint PDA",
    );

    // 4. Advance to slot 105 and call permissionless `ArchiveRoot` with a WRONG ring hint
    //    (hinting ring_kind=1, ring_idx=50 while root0 is at slot_ring[0] and epoch_ring[0])
    //    to prove User Note #2 fallback ring scan works on the first attempt!
    svm.warp_to_slot(105);
    let archive_ix = build_archive_root(
        program_id,
        permissionless_payer.pubkey(),
        POOL_ID,
        ROOT_RING_EPOCH,
        50,
        &root0,
    );
    assert!(
        !archive_ix.accounts[1].is_writable,
        "GlobalRootHistory MUST be read-only on ArchiveRoot"
    );
    let cu_arch = expect_ok(
        send_v1(
            &mut svm,
            &permissionless_payer,
            &[],
            &[to_svm_ix(&archive_ix)],
            recommended_cu_limit_archive_root(),
        ),
        "ArchiveRoot (permissionless + 1-lamport dust + fallback scan)",
    );
    assert!(
        cu_arch <= CU_LIMIT_ARCHIVE_ROOT as u64,
        "ArchiveRoot CU {cu_arch} exceeded CU_LIMIT_ARCHIVE_ROOT {CU_LIMIT_ARCHIVE_ROOT}"
    );
    let cp0_acc = svm.get_account(&cp0_pda).expect("RootCheckpoint created");
    assert_eq!(cp0_acc.owner, program_id);
    let cp0 = RootCheckpoint::decode(&cp0_acc.data).expect("decode AUD1CP01");
    assert_eq!(cp0.pool_id, POOL_ID);
    assert_eq!(cp0.bump, cp0_bump);
    assert_eq!(cp0.super_root, root0);
    assert_eq!(cp0.root_slot, 100);
    assert_eq!(cp0.archived_slot, 105);

    // 5. Evict `root0` from BOTH `slot_ring` (128) and `epoch_ring` (89) with 135 deposits across 135 slots!
    let mut lane_leaves = [1u64, 0, 0, 0];
    for step in 0..135u64 {
        let slot = 110 + step;
        svm.warp_to_slot(slot);
        let lane = (step % 4) as u8;
        let leaf = lane_leaves[lane as usize];
        let roll = compute_page_rollovers(leaf, 1, 0, 0);
        let (tw, bl, memo) = encrypt_self_note_memo_with_payment_id(
            &alice_nk,
            [(step as u8).wrapping_add(1); 32],
            10_000_000,
            &WSOL_MINT,
            [0; 14],
        )
        .unwrap();
        let mut existing = BTreeSet::new();
        for seq in 0..=4u64 {
            let sub_a = derive_subtree_pda(&program_id, POOL_ID, lane, seq).0;
            if svm.get_account(&sub_a).is_some() {
                existing.insert(sub_a);
            }
            let sr_a = audren_client::pda::derive_subroot_pda(&program_id, POOL_ID, lane, seq).0;
            if svm.get_account(&sr_a).is_some() {
                existing.insert(sr_a);
            }
            let mm_a = derive_memo_pda(&program_id, POOL_ID, lane, seq).0;
            if svm.get_account(&mm_a).is_some() {
                existing.insert(mm_a);
            }
        }
        let mut ixs: Vec<Instruction> = build_auto_open_page_ixs(
            program_id,
            authority.pubkey(),
            POOL_ID,
            lane,
            leaf,
            0,
            1,
            0,
            &existing,
        )
        .unwrap()
        .iter()
        .map(to_svm_ix)
        .collect();
        ixs.push(to_svm_ix(&build_deposit(
            program_id,
            authority.pubkey(),
            POOL_ID,
            wsol_mint_id(),
            authority.pubkey(),
            vault_wsol,
            spl_token_id(),
            lane,
            roll.out_sub_seq,
            roll.out_root_seq,
            roll.out_memo_seq,
            roll.next_sub_seq,
            roll.next_memo_seq,
            true,
            false,
            10_000_000,
            derive_stealth_owner(alice.spend_pk, tw),
            bl,
            &memo,
            &[],
        )));
        expect_ok(send_v1(&mut svm, &authority, &[], &ixs, 300_000), "eviction deposit");
        lane_leaves[lane as usize] += 1;
    }

    // Confirm `root0` is completely evicted from GlobalRootHistory!
    let rh_after_data = svm.get_account(&roots_pda).unwrap().data;
    let rh_after = decode_global_root_history(&rh_after_data).unwrap();
    assert!(!rh_after.slot_ring.iter().any(|e| e.super_root == root0));
    assert!(!rh_after.epoch_ring.iter().any(|e| e.super_root == root0));

    // 6. Idempotency AFTER eviction: calling ArchiveRoot again for `root0` still returns Ok with 0 rent spent!
    let payer_bal_before_idem = svm.get_account(&permissionless_payer.pubkey()).unwrap().lamports;
    expect_ok(
        send_v1(
            &mut svm,
            &permissionless_payer,
            &[],
            &[to_svm_ix(&build_archive_root(
                program_id,
                permissionless_payer.pubkey(),
                POOL_ID,
                ROOT_RING_SLOT,
                0,
                &root0,
            ))],
            recommended_cu_limit_archive_root(),
        ),
        "ArchiveRoot idempotent replay after eviction",
    );
    let payer_bal_after_idem = svm.get_account(&permissionless_payer.pubkey()).unwrap().lamports;
    // Only base tx fee (5000 lamports), NO rent deducted!
    assert!(payer_bal_before_idem - payer_bal_after_idem <= 10_000);

    // 7. Pause-exempt: engage PAUSE_HARD_FREEZE = 2, ArchiveRoot still succeeds on latest live root!
    expect_ok(
        send_v1(
            &mut svm,
            &authority,
            &[],
            &[to_svm_ix(&build_set_paused(
                program_id,
                authority.pubkey(),
                POOL_ID,
                PAUSE_HARD_FREEZE,
                false,
            ))],
            50_000,
        ),
        "SetPaused(PAUSE_HARD_FREEZE)",
    );
    let latest_root = rh_after.latest_super_root;
    // 6. Out-of-range ring_idx MUST fail closed BOTH client-side AND on-chain with RootIndexOutOfBounds (6008)
    let mut oob_ix = build_archive_root(
        program_id,
        permissionless_payer.pubkey(),
        POOL_ID,
        ROOT_RING_SLOT,
        0,
        &root0,
    );
    oob_ix.data[6] = 128; // tamper ring_idx >= SLOT_RING_LEN (128) to test on-chain guard
    let oob_err = format!(
        "{:?}",
        send_v1(
            &mut svm,
            &permissionless_payer,
            &[],
            &[to_svm_ix(&oob_ix)],
            recommended_cu_limit_archive_root(),
        )
        .expect_err("ArchiveRoot out-of-range ring_idx=128 on slot ring must reject on-chain")
    );
    assert!(
        oob_err.contains("Custom(6008)") || oob_err.contains("6008"),
        "Expected RootIndexOutOfBounds (6008), got: {oob_err}"
    );

  // 7. ArchiveRoot under PAUSE_HARD_FREEZE (pause-exempt)
  expect_ok(
      send_v1(
          &mut svm,
          &permissionless_payer,
          &[],
          &[to_svm_ix(&build_archive_root(
              program_id,
              permissionless_payer.pubkey(),
              POOL_ID,
              ROOT_RING_SLOT,
              0,
              &latest_root,
          ))],
          recommended_cu_limit_archive_root(),
      ),
      "ArchiveRoot under PAUSE_HARD_FREEZE (pause-exempt)",
  );

    // 8. Mode 3 verification against EVICTED `root0`:
    //    - History-only MUST reject!
    let rpc_accs = balance_proof_rpc_accounts(&bp).unwrap();
    assert_eq!(rpc_accs.checkpoint_pdas.len(), 1);
    assert_eq!(rpc_accs.checkpoint_pdas[0].1, cp0_pda);
    let nf_exists: Vec<bool> = rpc_accs
        .nullifier_pdas
        .iter()
        .map(|(_, pda)| svm.get_account(pda).is_some_and(|a| a.owner == program_id))
        .collect();
    assert!(
        verify_threshold_balance_proof_on_chain(&bp, &exp, &rh_after_data, &nf_exists, None)
            .is_err(),
        "History-only verifier MUST reject evicted root0"
    );
    //    - Checkpoint-aware verifier MUST accept with RootVerificationSource::Checkpoint!
    let cp_bytes = svm.get_account(&cp0_pda).unwrap().data;
    let verified = verify_threshold_balance_proof_on_chain_with_checkpoints(
        &bp,
        &exp,
        Some(&rh_after_data),
        &[Some(&cp_bytes)],
        &nf_exists,
        Some(250),
        Some(200),
    )
    .expect("Checkpoint-aware Mode 3 verifier MUST accept evicted archived root0!");
    assert_eq!(verified.verified_at_slot, Some(250));
    assert_eq!(verified.roots.len(), 1);
    assert_eq!(verified.roots[0].source, RootVerificationSource::Checkpoint);
    assert_eq!(verified.roots[0].root_slot, 100);
    assert_eq!(verified.roots[0].archived_slot, Some(105));
    //    - Enforcing max_root_age_slots = 100 at slot 250 (age = 150 > 100) MUST reject!
    assert!(
        verify_threshold_balance_proof_on_chain_with_checkpoints(
            &bp,
            &exp,
            Some(&rh_after_data),
            &[Some(&cp_bytes)],
            &nf_exists,
            Some(250),
            Some(100),
        )
        .is_err(),
        "max_root_age_slots MUST reject stale checkpoint root"
    );
    println!("  [TEST 23 v1.7.0 ARCHIVE_ROOT + CHECKPOINT MODE 3 PASSED] CU={cu_arch} (<= {CU_LIMIT_ARCHIVE_ROOT})");
}

// ----------------------------------------------------------------------------
// TEST 24 (v1.7.0): Gap 4 (`crates/audren-cpi` via `audren_mock_cpi_caller.so`)
//                   0-lamport read-only PDA CPI deposit (Classic SPL + Token-2022
//                   TransferFeeConfig + TransferHook), `ArchiveRoot` + on-chain
//                   `verify_root_checkpoint`, and `Transact` CPI
// ----------------------------------------------------------------------------
#[test]
fn test_24_v170_audren_cpi_0_lamport_pda_deposit_transact_and_archive_root() {
    let program_id = Address::new_from_array(AUDREN_PROGRAM_ID);
    let hook_id = Address::new_from_array([0x66; 32]);
    let cpi_caller_id = Address::new_from_array([0x77; 32]);
    let mut svm = new_svm(program_id, None, Some(hook_id));
    svm.add_program_from_file(cpi_caller_id, deploy_dir().join("audren_mock_cpi_caller.so"))
        .expect("load audren_mock_cpi_caller.so");

    let payer = Keypair::new();
    svm.airdrop(&payer.pubkey(), 20_000_000_000).unwrap();
    bootstrap_pool(&mut svm, program_id, &payer, 4);
    let (va, _) = derive_vault_auth_pda(&program_id, POOL_ID);

    // Derive the 0-lamport CPI authority PDA owned by `mock_cpi_caller` (ZERO lamports!)
    let vault_id = 7u8;
    let (cpi_auth_pda, _) =
        Address::find_program_address(&[b"mock_cpi_vault", &[vault_id]], &cpi_caller_id);
    assert!(svm.get_account(&cpi_auth_pda).is_none());

    // 1. Token-2022 mint with BOTH TransferFeeConfig (500 bps) AND TransferHook!
    let t22_mint = {
        let mint = Keypair::new();
        let space = ExtensionType::try_calculate_account_len::<Mint>(&[
            ExtensionType::TransferFeeConfig,
            ExtensionType::TransferHook,
        ])
        .unwrap();
        let rent = svm.minimum_balance_for_rent_exemption(space);
        expect_ok(
            send_v1(
                &mut svm,
                &payer,
                &[&mint],
                &[
                    sys_ix::create_account(
                        &payer.pubkey(),
                        &mint.pubkey(),
                        rent,
                        space as u64,
                        &token_2022_id(),
                    ),
                    transfer_fee_ix::initialize_transfer_fee_config(
                        &token_2022_id(),
                        &mint.pubkey(),
                        Some(&payer.pubkey()),
                        Some(&payer.pubkey()),
                        500,
                        10_000_000,
                    )
                    .unwrap(),
                    transfer_hook_ix::initialize(
                        &token_2022_id(),
                        &mint.pubkey(),
                        Some(payer.pubkey()),
                        Some(hook_id),
                    )
                    .unwrap(),
                    token_ix::initialize_mint(
                        &token_2022_id(),
                        &mint.pubkey(),
                        &payer.pubkey(),
                        None,
                        6,
                    )
                    .unwrap(),
                ],
                300_000,
            ),
            "create T22 TransferFee + TransferHook mint",
        );
        mint.pubkey()
    };
    let extra_meta_pda =
        Address::find_program_address(&[b"extra-account-metas", t22_mint.as_ref()], &hook_id).0;
    let hook_state_pda =
        Address::find_program_address(&[b"hook_state", t22_mint.as_ref()], &hook_id).0;
    expect_ok(
        send_v1(
            &mut svm,
            &payer,
            &[],
            &[Instruction {
                program_id: hook_id,
                accounts: vec![
                    AccountMeta::new(payer.pubkey(), true),
                    AccountMeta::new_readonly(t22_mint, false),
                    AccountMeta::new(extra_meta_pda, false),
                    AccountMeta::new(hook_state_pda, false),
                    AccountMeta::new_readonly(sys_program_id(), false),
                ],
                data: vec![0u8],
            }],
            200_000,
        ),
        "init mock hook metas for T22 fee+hook mint",
    );

    let pda_ata = create_canonical_ata(&mut svm, &payer, cpi_auth_pda, t22_mint, token_2022_id());
    let vault_ata = create_canonical_ata(&mut svm, &payer, va, t22_mint, token_2022_id());
    mint_to(&mut svm, &payer, token_2022_id(), t22_mint, pda_ata, 2_000_000);

    // 2. Call `mock_cpi_caller` Tag 0: 0-lamport read-only PDA CPI deposit into Audren with
    //    SEPARATE_RENT_PAYER | DYNAMIC_MEMO + Token-2022 TransferFee + TransferHook!
    let bob = AudrenKeys::from_seed(&[0xC4; 32]);
    let bob_addr = bob.address().encode().unwrap();
    let dyn_prep = prepare_dynamic_deposit_for_recipient(&bob_addr, [0x81; 32]).unwrap();
    let mut cpi_dep_data = Vec::with_capacity(186);
    cpi_dep_data.push(0u8); // mock_cpi_caller Tag 0
    cpi_dep_data.push(vault_id);
    cpi_dep_data.extend_from_slice(&POOL_ID.to_le_bytes());
    cpi_dep_data.push(0u8); // lane_id
    cpi_dep_data.push(DEPOSIT_FLAG_SEPARATE_RENT_PAYER | DEPOSIT_FLAG_DYNAMIC_MEMO);
    cpi_dep_data.extend_from_slice(&1_000_000u64.to_le_bytes());
    cpi_dep_data.extend_from_slice(&fr_to_be_bytes(&dyn_prep.stealth_owner));
    cpi_dep_data.extend_from_slice(&fr_to_be_bytes(&dyn_prep.blinding));
    cpi_dep_data.extend_from_slice(&dyn_prep.dynamic_memo_input_106);

    let (pool_pda, _) = derive_pool_pda(&program_id, POOL_ID);
    let (roots_pda, _) = derive_roots_pda(&program_id, POOL_ID);
    let (lane_pda, _) = derive_lane_pda(&program_id, POOL_ID, 0);
    let (lane_rent_pda, _) = derive_lane_rent_pda(&program_id, POOL_ID, 0);
    let (sub_pda, _) = derive_subtree_pda(&program_id, POOL_ID, 0, 0);
    let (sr_pda, _) = audren_client::pda::derive_subroot_pda(&program_id, POOL_ID, 0, 0);
    let (memo_pda, _) = derive_memo_pda(&program_id, POOL_ID, 0, 0);

    let cpi_dep_ix = Instruction {
        program_id: cpi_caller_id,
        accounts: vec![
            AccountMeta::new_readonly(program_id, false),
            AccountMeta::new_readonly(cpi_auth_pda, false), // 0 lamports, READ-ONLY!
            AccountMeta::new_readonly(pool_pda, false),
            AccountMeta::new(roots_pda, false),
            AccountMeta::new_readonly(va, false),
            AccountMeta::new_readonly(t22_mint, false),
            AccountMeta::new(pda_ata, false),
            AccountMeta::new(vault_ata, false),
            AccountMeta::new_readonly(token_2022_id(), false),
            AccountMeta::new(lane_pda, false),
            AccountMeta::new(lane_rent_pda, false),
            AccountMeta::new(sub_pda, false),
            AccountMeta::new(sr_pda, false),
            AccountMeta::new(memo_pda, false),
            AccountMeta::new_readonly(sys_program_id(), false),
            AccountMeta::new(payer.pubkey(), true), // separate rent_payer!
            // TransferHook trailing accounts:
            AccountMeta::new_readonly(extra_meta_pda, false),
            AccountMeta::new(hook_state_pda, false),
            AccountMeta::new_readonly(hook_id, false),
        ],
        data: cpi_dep_data,
    };
    let cu_cpi_dep = expect_ok(
        send_v1(&mut svm, &payer, &[], &[cpi_dep_ix], 200_000),
        "audren-cpi 0-lamport PDA Deposit (T22 TransferFee + TransferHook + dynamic_memo)",
    );
    assert!(svm.get_account(&cpi_auth_pda).is_none(), "PDA still 0 lamports");
    assert_eq!(token_balance(&svm, &vault_ata), 950_000);

    // Bob decrypts the CPI-deposited note from MemoPage!
    let memo_data = svm.get_account(&memo_pda).unwrap().data;
    let sub_data = svm.get_account(&sub_pda).unwrap().data;
    let vt = [memo_data[MM_OFF_VIEW_TAGS], memo_data[MM_OFF_VIEW_TAGS + 1]];
    let epk = read_32(&memo_data, MM_OFF_EPHEMERAL_PKS);
    let mut ct72 = [0u8; MEMO_CT_LEN];
    ct72.copy_from_slice(&memo_data[MM_OFF_CIPHERTEXTS..MM_OFF_CIPHERTEXTS + MEMO_CT_LEN]);
    let cm = read_32(&sub_data, SB_OFF_LEAVES);
    let dec = try_decrypt_and_verify_memo_entry(&bob.full_viewing_key(), vt, &epk, &ct72, &cm)
        .expect("Bob MUST decrypt 0-lamport PDA CPI dynamic deposit!");
    assert_eq!(dec.amount, 950_000);
    assert_eq!(dec.mint, t22_mint.to_bytes());

    // 3. Call `mock_cpi_caller` Tag 2: CPI `ArchiveRoot` + on-chain `verify_root_checkpoint`!
    let rh = decode_global_root_history(&svm.get_account(&roots_pda).unwrap().data).unwrap();
    let root0 = rh.latest_super_root;
    let (cp0_pda, _) = derive_root_checkpoint_pda(&program_id, POOL_ID, &root0);
    let mut cpi_arch_data = Vec::with_capacity(39);
    cpi_arch_data.push(2u8); // mock_cpi_caller Tag 2
    cpi_arch_data.extend_from_slice(&POOL_ID.to_le_bytes());
    cpi_arch_data.push(ROOT_RING_SLOT);
    cpi_arch_data.push((rh.slot_count - 1) as u8);
    cpi_arch_data.extend_from_slice(&root0);
    let cpi_arch_ix = Instruction {
        program_id: cpi_caller_id,
        accounts: vec![
            AccountMeta::new_readonly(program_id, false),
            AccountMeta::new(payer.pubkey(), true),
            AccountMeta::new_readonly(roots_pda, false),
            AccountMeta::new(cp0_pda, false),
            AccountMeta::new_readonly(sys_program_id(), false),
        ],
        data: cpi_arch_data,
    };
    let cu_cpi_arch = expect_ok(
        send_v1(&mut svm, &payer, &[], &[cpi_arch_ix], 60_000),
        "audren-cpi ArchiveRoot + on-chain verify_root_checkpoint",
    );
    let cp0 = RootCheckpoint::decode(&svm.get_account(&cp0_pda).unwrap().data).unwrap();
    assert_eq!(cp0.super_root, root0);

    // 4. Call `mock_cpi_caller` Tag 1: CPI `Transact` (spending Bob's 950_000 T22 fee+hook note via CPI!)
    let prover = AudrenProver::from_canonical_pk();
    let (w_path, w_rk, w_ri, sr_fr) = reconstruct_witness_with(
        |a| svm.get_account(a).map(|x| x.data),
        &program_id,
        POOL_ID,
        0,
        0,
        bob.full_viewing_key().nk,
    )
    .unwrap();
    let out_ata = create_canonical_ata(&mut svm, &payer, payer.pubkey(), t22_mint, token_2022_id());
    let t22_asset = asset_id_for_mint(Some(&t22_mint));
    let t22_asset_be = asset_id_bytes_for_mint(Some(&t22_mint));
    let ctx_wd = compute_transact_ctx_hash(
        &program_id,
        POOL_ID,
        VK_ID_DEFAULT,
        0,
        0,
        ASSET_MODE_PUBLIC,
        false,
        Some(&out_ata),
        None,
        &t22_asset_be,
        950_000,
        0,
        &[],
    );
    let bundle = prover.build_and_prove(
        sr_fr,
        t22_asset,
        t22_asset,
        950_000,
        0,
        ctx_wd,
        true,
        [
            JoinSplitInputWitness {
                spend_sk: bob.spend_sk,
                tweak: dec.tweak,
                asset_id: t22_asset,
                amount: 950_000,
                blinding: dec.blinding,
                is_dummy: false,
                merkle_path: w_path,
            },
            JoinSplitInputWitness {
                spend_sk: bob.spend_sk,
                tweak: Fr::from(0u64),
                asset_id: t22_asset,
                amount: 0,
                blinding: Fr::from(5u64),
                is_dummy: true,
                merkle_path: MerklePath4Ary::default(),
            },
        ],
        [
            JoinSplitOutputWitness::dummy(t22_asset, Fr::from(1u64)),
            JoinSplitOutputWitness::dummy(t22_asset, Fr::from(2u64)),
            JoinSplitOutputWitness::dummy(t22_asset, Fr::from(3u64)),
        ],
        [0x82; 32],
    );
    let direct_tx = build_transact(
        program_id,
        payer.pubkey(),
        POOL_ID,
        VK_ID_DEFAULT,
        w_rk,
        w_ri,
        0,
        0,
        0,
        0,
        0,
        0,
        ASSET_MODE_PUBLIC,
        false,
        Some((t22_mint, vault_ata, token_2022_id())),
        (None, None, None),
        &bundle.proof_192,
        &bundle.nf0,
        &bundle.nf1,
        &bundle.cm0,
        &bundle.cm1,
        &bundle.cm2,
        950_000,
        0,
        out_ata,
        payer.pubkey(),
        &[],
        &[
            AudrenAccountMeta::readonly(extra_meta_pda, false),
            AudrenAccountMeta::writable(hook_state_pda, false),
            AudrenAccountMeta::readonly(hook_id, false),
        ],
    );
    let mut cpi_tx_data = Vec::with_capacity(1 + direct_tx.data.len() - 1);
    cpi_tx_data.push(1u8); // mock_cpi_caller Tag 1
    cpi_tx_data.extend_from_slice(&direct_tx.data[1..]); // raw body without TAG_TRANSACT
    let mut cpi_tx_accounts = vec![AccountMeta::new_readonly(program_id, false)];
    for m in &direct_tx.accounts {
        let pk = Address::new_from_array(m.pubkey);
        cpi_tx_accounts.push(if m.is_writable {
            AccountMeta::new(pk, m.is_signer)
        } else {
            AccountMeta::new_readonly(pk, m.is_signer)
        });
    }
    let cu_cpi_tx = expect_ok(
        send_v1(
            &mut svm,
            &payer,
            &[],
            &[Instruction {
                program_id: cpi_caller_id,
                accounts: cpi_tx_accounts,
                data: cpi_tx_data,
            }],
            320_000,
        ),
        "audren-cpi Transact full exit (T22 TransferFee + TransferHook)",
    );
    assert_eq!(token_balance(&svm, &out_ata), 902_500);
    println!(
        "  [TEST 24 v1.7.0 AUDREN-CPI PASSED] 0-lamport PDA Deposit CU={cu_cpi_dep}, ArchiveRoot+Verify CU={cu_cpi_arch}, Transact CPI CU={cu_cpi_tx}"
    );
}

#[test]
fn test_25_audren_bearer_v1_end_to_end_litesvm() {
    use audren_client::bearer::{
        build_bearer_claim_uri, decode_bearer_note, derive_bearer_keys, derive_bearer_seed,
        encode_bearer_note, plan_bearer_inspect_nullifiers, plan_bearer_inspect_pages,
        prepare_bearer_note, scan_pages_for_bearer_secret, verify_bearer_note_from_accounts,
        BearerNetwork, BearerNoteStatus, EncodeBearerNoteParams,
    };

    let program_id = Address::new_from_array(AUDREN_PROGRAM_ID);
    let mut svm = new_svm(program_id, None, None);
    let payer = Keypair::new();
    svm.airdrop(&payer.pubkey(), 100_000_000_000).unwrap();
    let (vault_auth, _) = derive_vault_auth_pda(&program_id, POOL_ID);
    expect_ok(
        send_v1(
            &mut svm,
            &payer,
            &[],
            &[to_svm_ix(&build_init_pool(
                program_id,
                payer.pubkey(),
                POOL_ID,
                DEFAULT_ROOT_EPOCH_INTERVAL,
                0,
                0,
            ))],
            recommended_cu_limit_init_pool(),
        ),
        "InitPool",
    );
    expect_ok(
        send_v1(
            &mut svm,
            &payer,
            &[],
            &[to_svm_ix(&build_init_lane(program_id, payer.pubkey(), POOL_ID, 0))],
            recommended_cu_limit_init_lane(),
        ),
        "InitLane(0)",
    );
    let vault_wsol =
        create_canonical_ata(&mut svm, &payer, vault_auth, wsol_mint_id(), spl_token_id());
    let prover = AudrenProver::from_canonical_pk();
    let wsol_asset = audren_client::audren_circuits::note::derive_asset_id(&WSOL_MINT);

    // 1. Sender creates Bearer Note #1 (1.5 SOL) directly via Native SOL Deposit (leaf 0, lane 0)
    let sender_seed = [0xA5; 32];
    let b1_secret = derive_bearer_seed(&sender_seed, 0).unwrap();
    let b1_keys = derive_bearer_keys(&b1_secret).unwrap();
    let b1_pid = audren_client::keys::encode_payment_id_utf8("BEARER-E2E").unwrap();
    let b1_amount = 1_500_000_000u64;
    let b1_prep =
        prepare_bearer_note(&b1_secret, [0x41; 32], b1_amount, &WSOL_MINT, b1_pid).unwrap();
    expect_ok(
        send_v1(
            &mut svm,
            &payer,
            &[],
            &[to_svm_ix(&build_deposit(
                program_id,
                payer.pubkey(),
                POOL_ID,
                wsol_mint_id(),
                payer.pubkey(),
                vault_wsol,
                spl_token_id(),
                0,
                0,
                0,
                0,
                None,
                None,
                true,
                false,
                b1_amount,
                b1_prep.stealth_owner,
                b1_prep.blinding,
                &b1_prep.memo_106,
                &[],
            ))],
            recommended_cu_limit_deposit(false, 0),
        ),
        "Bearer #1 Native SOL Deposit",
    );

    let b1_token = encode_bearer_note(&EncodeBearerNoteParams {
        network: BearerNetwork::Mainnet,
        pool_id: POOL_ID,
        lane_id: 0,
        leaf_index: 0,
        secret: *b1_secret,
    })
    .unwrap();
    let b1_uri = build_bearer_claim_uri(&b1_token, Some("https://claim.example.org/v1")).unwrap();
    let b1_decoded = decode_bearer_note(&b1_uri).unwrap();

    // 2. Owner-aware inspection against REAL on-chain SubtreePage, MemoPage, and NullifierPDA
    let owner_aware_nf_exists = |svm: &LiteSVM, nf_pda: &Address| -> bool {
        svm.get_account(nf_pda)
            .is_some_and(|acc| acc.owner == program_id)
    };
    let page_plan =
        plan_bearer_inspect_pages(&b1_decoded, Some(&program_id), true, Some(4)).unwrap();
    let sub_data = svm
        .get_account(&page_plan.target_subtree_pda)
        .unwrap()
        .data
        .clone();
    let memo_data = svm
        .get_account(&page_plan.target_memo_pda)
        .unwrap()
        .data
        .clone();

    let b1_inspected = verify_bearer_note_from_accounts(
        &b1_decoded,
        &sub_data,
        &memo_data,
        false,
        Some(&program_id),
    )
    .unwrap();
    let nf_plan = plan_bearer_inspect_nullifiers(
        &b1_decoded,
        &b1_inspected.nullifier,
        Some(&program_id),
        true,
        None,
    )
    .unwrap();
    assert_eq!(nf_plan.addresses.len(), 16);
    assert!(!owner_aware_nf_exists(&svm, &nf_plan.target_nullifier_pda));
    assert_eq!(b1_inspected.status, BearerNoteStatus::Unclaimed);
    assert_eq!(b1_inspected.amount, b1_amount);
    assert_eq!(b1_inspected.payment_id_display.as_deref(), Some("BEARER-E2E"));

    // 3. Adversarial 1-lamport SystemProgram dust transfer to unspent NullifierPDA MUST stay Unclaimed!
    let dust_ix = solana_system_interface::instruction::transfer(
        &payer.pubkey(),
        &nf_plan.target_nullifier_pda,
        1_000_000,
    );
    expect_ok(
        send_v1(&mut svm, &payer, &[], &[dust_ix], 50_000),
        "Adversarial SystemProgram dust to unspent NullifierPDA",
    );
    let dust_acc = svm.get_account(&nf_plan.target_nullifier_pda).unwrap();
    assert!(dust_acc.data.is_empty());
    assert_ne!(dust_acc.owner, program_id);
    assert!(!owner_aware_nf_exists(&svm, &nf_plan.target_nullifier_pda));

    // 4. Bob claims Bearer #1 directly into his shielded aud1... vault (omit_nf1 = true)
    let bob = AudrenKeys::from_seed(&[0xB2; 32]);
    let b1_nk = fr_to_be_bytes(&b1_keys.nk);
    let (path1, rk1, ri1, sr1) = reconstruct_witness_with(
        |a| svm.get_account(a).map(|x| x.data),
        &program_id,
        POOL_ID,
        0,
        0,
        b1_nk,
    )
    .unwrap();
    let (bob_tw, bob_bl, bob_memo) = encrypt_note_memo_with_payment_id(
        &bob.view_pk,
        [0x42; 32],
        b1_amount,
        &WSOL_MINT,
        [0; 14],
    )
    .unwrap();
    let bob_stealth = derive_stealth_owner(bob.spend_pk, bob_tw);
    let ctx_claim_priv = compute_transact_ctx_hash(
        &program_id,
        POOL_ID,
        VK_ID_DEFAULT,
        0,
        0b001,
        ASSET_MODE_PRIVATE,
        false,
        None,
        None,
        &[0u8; 32],
        0,
        0,
        &bob_memo,
    );
    let bundle_priv = prover.build_and_prove(
        sr1,
        wsol_asset,
        Fr::from(0u64),
        0,
        0,
        ctx_claim_priv,
        true, // omit_nf1 = true economy spend!
        [
            JoinSplitInputWitness {
                spend_sk: b1_keys.spend_sk,
                tweak: b1_inspected.tweak,
                asset_id: wsol_asset,
                amount: b1_amount,
                blinding: b1_inspected.blinding,
                is_dummy: false,
                merkle_path: path1,
            },
            JoinSplitInputWitness {
                spend_sk: b1_keys.spend_sk,
                tweak: Fr::from(0u64),
                asset_id: wsol_asset,
                amount: 0,
                blinding: Fr::from(11u64),
                is_dummy: true,
                merkle_path: MerklePath4Ary::default(),
            },
        ],
        [
            JoinSplitOutputWitness {
                stealth_owner: bob_stealth,
                asset_id: wsol_asset,
                amount: b1_amount,
                blinding: bob_bl,
            },
            JoinSplitOutputWitness::dummy(wsol_asset, Fr::from(12u64)),
            JoinSplitOutputWitness::dummy(wsol_asset, Fr::from(13u64)),
        ],
        [0x43; 32],
    );
    assert_eq!(bundle_priv.nf0, b1_inspected.nullifier);
    assert_eq!(bundle_priv.nf1, [0u8; 32]);
    let claim_priv_ix = to_svm_ix(&build_transact(
        program_id,
        payer.pubkey(),
        POOL_ID,
        VK_ID_DEFAULT,
        rk1,
        ri1,
        0,
        0,
        0,
        0,
        0,
        0b001,
        ASSET_MODE_PRIVATE,
        false,
        None,
        (None, None, None),
        &bundle_priv.proof_192,
        &bundle_priv.nf0,
        &bundle_priv.nf1,
        &bundle_priv.cm0,
        &bundle_priv.cm1,
        &bundle_priv.cm2,
        0,
        0,
        payer.pubkey(),
        payer.pubkey(),
        &bob_memo,
        &[],
    ));
    let cu_priv_claim = expect_ok(
        send_v1(&mut svm, &payer, &[], std::slice::from_ref(&claim_priv_ix), 240_000),
        "Bearer #1 shielded claim (omit_nf1 = true)",
    );

    // 5. CRITICAL: On-chain spent NullifierPDA has `space = 0` & `owner == AUDREN_PROGRAM_ID`!
    let spent_acc = svm.get_account(&nf_plan.target_nullifier_pda).unwrap();
    assert_eq!(spent_acc.data.len(), 0);
    assert_eq!(spent_acc.owner, program_id);
    assert!(owner_aware_nf_exists(&svm, &nf_plan.target_nullifier_pda));
    let b1_after = verify_bearer_note_from_accounts(
        &b1_decoded,
        &sub_data,
        &memo_data,
        owner_aware_nf_exists(&svm, &nf_plan.target_nullifier_pda),
        Some(&program_id),
    )
    .unwrap();
    assert_eq!(b1_after.status, BearerNoteStatus::Spent);

    // Double-claim / replay attempt MUST revert on-chain!
    svm.expire_blockhash();
    assert!(
        send_v1(&mut svm, &payer, &[], &[claim_priv_ix], 240_000).is_err(),
        "Double-claim of spent bearer note MUST revert"
    );

    // 6. Shielded-to-Bearer #2 (0.75 SOL from Bob's shielded note) -> 0-SOL recipient public WSOL unwrap claim!
    let b2_secret = derive_bearer_seed(&sender_seed, 1).unwrap();
    let b2_keys = derive_bearer_keys(&b2_secret).unwrap();
    let b2_amount = 750_000_000u64;
    let b2_prep = prepare_bearer_note(&b2_secret, [0x44; 32], b2_amount, &WSOL_MINT, [0; 14]).unwrap();
    let bob_nk = fr_to_be_bytes(&bob.nk);
    let (bob_path, rk2, ri2, sr2) = reconstruct_witness_with(
        |a| svm.get_account(a).map(|x| x.data),
        &program_id,
        POOL_ID,
        0,
        1,
        bob_nk,
    )
    .unwrap();
    let (chg_tw, chg_bl, chg_memo) = encrypt_self_note_memo_with_payment_id(
        &bob_nk,
        [0x45; 32],
        b1_amount - b2_amount,
        &WSOL_MINT,
        [0; 14],
    )
    .unwrap();
    let chg_stealth = derive_stealth_owner(bob.spend_pk, chg_tw);
    let mut memos_b2 = Vec::with_capacity(212);
    memos_b2.extend_from_slice(&b2_prep.memo_106);
    memos_b2.extend_from_slice(&chg_memo);
    let ctx_fund_b2 = compute_transact_ctx_hash(
        &program_id,
        POOL_ID,
        VK_ID_DEFAULT,
        0,
        0b011,
        ASSET_MODE_PRIVATE,
        false,
        None,
        None,
        &[0u8; 32],
        0,
        0,
        &memos_b2,
    );
    let bundle_b2 = prover.build_and_prove(
        sr2,
        wsol_asset,
        Fr::from(0u64),
        0,
        0,
        ctx_fund_b2,
        true,
        [
            JoinSplitInputWitness {
                spend_sk: bob.spend_sk,
                tweak: bob_tw,
                asset_id: wsol_asset,
                amount: b1_amount,
                blinding: bob_bl,
                is_dummy: false,
                merkle_path: bob_path,
            },
            JoinSplitInputWitness {
                spend_sk: bob.spend_sk,
                tweak: Fr::from(0u64),
                asset_id: wsol_asset,
                amount: 0,
                blinding: Fr::from(21u64),
                is_dummy: true,
                merkle_path: MerklePath4Ary::default(),
            },
        ],
        [
            JoinSplitOutputWitness {
                stealth_owner: b2_prep.stealth_owner,
                asset_id: wsol_asset,
                amount: b2_amount,
                blinding: b2_prep.blinding,
            },
            JoinSplitOutputWitness {
                stealth_owner: chg_stealth,
                asset_id: wsol_asset,
                amount: b1_amount - b2_amount,
                blinding: chg_bl,
            },
            JoinSplitOutputWitness::dummy(wsol_asset, Fr::from(22u64)),
        ],
        [0x46; 32],
    );
    expect_ok(
        send_v1(
            &mut svm,
            &payer,
            &[],
            &[to_svm_ix(&build_transact(
                program_id,
                payer.pubkey(),
                POOL_ID,
                VK_ID_DEFAULT,
                rk2,
                ri2,
                0,
                0,
                0,
                0,
                0,
                0b011,
                ASSET_MODE_PRIVATE,
                false,
                None,
                (None, None, None),
                &bundle_b2.proof_192,
                &bundle_b2.nf0,
                &bundle_b2.nf1,
                &bundle_b2.cm0,
                &bundle_b2.cm1,
                &bundle_b2.cm2,
                0,
                0,
                payer.pubkey(),
                payer.pubkey(),
                &memos_b2,
                &[],
            ))],
            240_000,
        ),
        "Shielded-to-Bearer #2 funding Transact",
    );

    // Sender recovery finds exact (lane 0, leaf 2) from real on-chain pages without stored coordinates!
    let sub_data2 = svm.get_account(&page_plan.target_subtree_pda).unwrap().data.clone();
    let memo_data2 = svm.get_account(&page_plan.target_memo_pda).unwrap().data.clone();
    let recovered_b2 =
        scan_pages_for_bearer_secret(&b2_secret, POOL_ID, 0, &sub_data2, &memo_data2)
            .unwrap()
            .expect("sender recovery must locate Bearer #2 at leaf 2");
    assert_eq!(recovered_b2.leaf_index, 2);
    assert_eq!(recovered_b2.amount, b2_amount);

    // Brand-new 0-SOL public recipient claims Bearer #2 via atomic WSOL unwrap + relayer fee!
    let zero_sol_recipient = Keypair::new();
    let fee_recipient = Keypair::new();
    let relayer_fee = 5_000_000u64;
    let net_out = b2_amount - relayer_fee;
    let b2_nk = fr_to_be_bytes(&b2_keys.nk);
    let (path2, rk3, ri3, sr3) = reconstruct_witness_with(
        |a| svm.get_account(a).map(|x| x.data),
        &program_id,
        POOL_ID,
        0,
        2,
        b2_nk,
    )
    .unwrap();
    let ctx_pub = compute_transact_ctx_hash(
        &program_id,
        POOL_ID,
        VK_ID_DEFAULT,
        0,
        0,
        ASSET_MODE_PUBLIC,
        true,
        Some(&zero_sol_recipient.pubkey()),
        Some(&fee_recipient.pubkey()),
        &fr_to_be_bytes(&wsol_asset),
        net_out,
        relayer_fee,
        &[],
    );
    let bundle_pub = prover.build_and_prove(
        sr3,
        wsol_asset,
        wsol_asset,
        net_out,
        relayer_fee,
        ctx_pub,
        true,
        [
            JoinSplitInputWitness {
                spend_sk: b2_keys.spend_sk,
                tweak: b2_prep.tweak,
                asset_id: wsol_asset,
                amount: b2_amount,
                blinding: b2_prep.blinding,
                is_dummy: false,
                merkle_path: path2,
            },
            JoinSplitInputWitness {
                spend_sk: b2_keys.spend_sk,
                tweak: Fr::from(0u64),
                asset_id: wsol_asset,
                amount: 0,
                blinding: Fr::from(31u64),
                is_dummy: true,
                merkle_path: MerklePath4Ary::default(),
            },
        ],
        [
            JoinSplitOutputWitness::dummy(wsol_asset, Fr::from(32u64)),
            JoinSplitOutputWitness::dummy(wsol_asset, Fr::from(33u64)),
            JoinSplitOutputWitness::dummy(wsol_asset, Fr::from(34u64)),
        ],
        [0x47; 32],
    );
    let cu_pub_claim = expect_ok(
        send_v1(
            &mut svm,
            &payer,
            &[],
            &[to_svm_ix(&build_transact(
                program_id,
                payer.pubkey(),
                POOL_ID,
                VK_ID_DEFAULT,
                rk3,
                ri3,
                0,
                0,
                0,
                0,
                0,
                0,
                ASSET_MODE_PUBLIC,
                true, // WITHDRAW_FLAG_UNWRAP_WSOL -> native SOL to 0-SOL recipient + fee_recipient!
                Some((wsol_mint_id(), vault_wsol, spl_token_id())),
                (None, None, None),
                &bundle_pub.proof_192,
                &bundle_pub.nf0,
                &bundle_pub.nf1,
                &bundle_pub.cm0,
                &bundle_pub.cm1,
                &bundle_pub.cm2,
                net_out,
                relayer_fee,
                zero_sol_recipient.pubkey(),
                fee_recipient.pubkey(),
                &[],
                &[],
            ))],
            recommended_cu_limit_transact(true, 0, false, 0, 0),
        ),
        "Bearer #2 0-SOL public WSOL unwrap claim (omit_nf1 = true)",
    );
    assert_eq!(svm.get_balance(&zero_sol_recipient.pubkey()).unwrap(), net_out);
    assert_eq!(svm.get_balance(&fee_recipient.pubkey()).unwrap(), relayer_fee);
    println!(
        "  [TEST 25 AUDREN-BEARER/V1 E2E PASSED] Shielded Claim CU={cu_priv_claim}, 0-SOL Public Unwrap Claim CU={cu_pub_claim}"
    );
}
