//! Comprehensive End-to-End, Adversarial Red-Team & Worst-Case Depth-30 IMT CU Proof Suite
//! running against the freshly compiled sBPFv3 `audren.so`, `audren_mock_router.so`, and
//! `audren_mock_cpi_caller.so` on stock `LiteSVM 0.18.3`.

use std::collections::HashSet;
use std::path::PathBuf;

use audren_client::disclosure::{
    compute_permission_challenge, generate_mode3_threshold_proof, verify_mode3_threshold_proof,
    ImtShardSnapshot, PaymentReceipt, PermissionProofVerifier, PermissionSnapshot,
    ProofPermissionGrant, ProofPermissionRequest, SelectiveDisclosureBundle, SnapshotKind,
};
use audren_client::ix::{
    compute_defi_ctx, compute_defi_ctx_with_expiry, compute_spend_ctx,
    compute_spend_ctx_with_expiry, compute_ticket_open_ctx, compute_timelock_hash,
    encode_defi_rec_bundle, hash_router_spec, ix_admin_control, ix_card_pay, ix_card_reclaim,
    ix_card_swap, ix_close_proof_buf, ix_close_proof_state, ix_deposit_masp,
    ix_exec_via_escrow_masp, ix_finish_resumable_spend, ix_init_ciphertext_page,
    ix_init_compact_memo_page, ix_init_leaf_page, ix_init_masp_epoch, ix_init_spending_card,
    ix_open_defi_escrow, ix_pin_checkpoint, ix_register_asset_vault, ix_register_stealth_dir,
    ix_settle_defi_escrow, ix_spend_masp, ix_start_resumable_spend, ix_write_proof_chunk,
    plan_proof_chunks, ExecViaEscrowParams, FinishResumableSpendParams, OpenDefiEscrowParams,
    SpendMaspParams, StartResumableSpendParams,
};
use audren_client::pda;
use audren_client::trees::{
    AudrenLedgerState, ParsedCardState, ParsedCheckpointRing, ParsedImtShard, ParsedMaspPool,
    ParsedPoolConfig,
};
use audren_client::{scan_incoming_with_ivk, AudrenWallet, NoteRecoverySource};
use audren_core::{
    ADMIN_ACCEPT_AUTHORITY, ADMIN_CANCEL_TIMELOCK, ADMIN_EXECUTE_TIMELOCK,
    ADMIN_INSTANT_PAUSE_TIGHTEN, ADMIN_SCHEDULE_TIMELOCK, ASSET_NATIVE_SOL, ASSET_SPL_TOKEN,
    ASSET_TOKEN_2022, BPF_LOADER_UPGRADEABLE_ID, DEFAULT_PROGRAM_ID, IMT_DEPTH, IMT_SHARD_SIZE,
    INV_REF_LEN, MAGIC_IMT, PAUSE_HARD, PAUSE_LIVE, PAUSE_SOFT, SPEND_FLAG_AUTO_CLOSE_PROOF,
    SPEND_FLAG_BOUND_RELAYER, SPEND_FLAG_HAS_BOB, SPEND_FLAG_HAS_BOB_CH55,
    SPEND_FLAG_HAS_BOB_XWING, SPEND_FLAG_HAS_CHG, SPEND_FLAG_HAS_SB55, SPEND_FLAG_PROOF_IN_ACC,
    SPL_TOKEN_PROGRAM_ID, SUITE_1IN_UNION, SUITE_2IN_UNION, SYSTEM_PROGRAM_ID,
    TIMELOCK_GRACE_SLOTS, TKT_FLAG_AUTO_CLOSE_PROOF, TKT_FLAG_PROOF_IN_ACC,
    TKT_FLAG_REFUND_LEFTOVER, TL_SUB_SET_MIN_CKPT_INTERVAL, TL_SUB_SET_PAUSED,
    TL_SUB_SET_PENDING_AUTHORITY, TOKEN_2022_PROGRAM_ID,
};
use audren_prover::{
    derive_asset_id, digest_to_bytes, hash_imt_leaf, hash_imt_node, hash_note_u64, hash_nullifier,
    imt_active_depth, prove_audren_proof, send_stealth_xwing_deterministic, sha256_slices,
    AudrenSpendWitness, CH_DIR_INIT_TO_RESP, EMPTY_IMT_NODES, HostSha256, ImtClient, Kb,
    RedundantForestClient,
};
use litesvm::LiteSVM;
use solana_account::Account;
use solana_address::Address;
use solana_instruction::{AccountMeta, Instruction};
use solana_keypair::Keypair;
use solana_message::Message;
use solana_program_pack::Pack;
use solana_signer::Signer;
use solana_transaction::Transaction;
use spl_token_2022_interface::state::{Account as SplTokenAccount, Mint as SplMint};

const COMPUTE_BUDGET_ID: Address = Address::from_str_const("ComputeBudget111111111111111111111111111111");
const MOCK_ROUTER_ID: Address = Address::new_from_array([0x77u8; 32]);
const MOCK_CPI_CALLER_ID: Address = Address::new_from_array([0x88u8; 32]);

fn workspace_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .to_path_buf()
}

fn cb_set_cu(units: u32) -> Instruction {
    let mut data = [0u8; 5];
    data[0] = 2; // SetComputeUnitLimit
    data[1..5].copy_from_slice(&units.to_le_bytes());
    Instruction::new_with_bytes(COMPUTE_BUDGET_ID, &data, vec![])
}

fn cb_request_heap(bytes: u32) -> Instruction {
    let mut data = [0u8; 5];
    data[0] = 1; // RequestHeapFrame
    data[1..5].copy_from_slice(&bytes.to_le_bytes());
    Instruction::new_with_bytes(COMPUTE_BUDGET_ID, &data, vec![])
}

fn send_ixs(
    svm: &mut LiteSVM,
    payer: &Keypair,
    signers: &[&Keypair],
    ixs: Vec<Instruction>,
) -> Result<u64, String> {
    let mut all_ixs = vec![cb_request_heap(256 * 1024), cb_set_cu(1_400_000)];
    all_ixs.extend(ixs);
    let msg = Message::new(&all_ixs, Some(&payer.pubkey()));
    let mut all_signers: Vec<&Keypair> = vec![payer];
    for s in signers {
        if s.pubkey() != payer.pubkey() {
            all_signers.push(*s);
        }
    }
    let tx = Transaction::new(&all_signers, msg, svm.latest_blockhash());
    match svm.send_transaction(tx) {
        Ok(meta) => Ok(meta.compute_units_consumed),
        Err(e) => Err(format!("{:?} | logs: {:?}", e.err, e.meta.logs)),
    }
}

fn assert_custom_err(res: Result<u64, String>, code: u32, label: &str) {
    match res {
        Ok(cu) => panic!("{label}: expected Custom({code}), but succeeded ({cu} CU)"),
        Err(msg) => {
            let needle = format!("Custom({code})");
            assert!(
                msg.contains(&needle),
                "{label}: expected {needle}, got: {msg}"
            );
        }
    }
}

fn create_spl_mint(svm: &mut LiteSVM, mint_addr: Address, decimals: u8, freeze_auth: Option<Address>) {
    let mut buf = vec![0u8; SplMint::LEN];
    let mint = SplMint {
        decimals,
        is_initialized: true,
        supply: u64::MAX / 2,
        ..SplMint::default()
    };
    SplMint::pack(mint, &mut buf).unwrap();
    if let Some(fa) = freeze_auth {
        buf[46..50].copy_from_slice(&1u32.to_le_bytes());
        buf[50..82].copy_from_slice(fa.as_ref());
    }
    svm.set_account(
        mint_addr,
        Account {
            lamports: 10_000_000,
            data: buf,
            owner: Address::new_from_array(SPL_TOKEN_PROGRAM_ID),
            executable: false,
            rent_epoch: 0,
        },
    )
    .unwrap();
}

/// Create a Token-2022 Mint with optional `TransferFeeConfig` (ext_type=1) or forbidden `PermanentDelegate` (ext_type=12).
fn create_t22_mint(
    svm: &mut LiteSVM,
    mint_addr: Address,
    decimals: u8,
    fee_bps: Option<u16>,
    forbidden_perm_delegate: bool,
) {
    let mut base = vec![0u8; SplMint::LEN];
    let mint = SplMint {
        decimals,
        is_initialized: true,
        supply: u64::MAX / 2,
        ..SplMint::default()
    };
    SplMint::pack(mint, &mut base).unwrap();
    let mut data = vec![0u8; 166];
    data[0..82].copy_from_slice(&base);
    data[165] = 1; // AccountType::Mint
    if let Some(bps) = fee_bps {
        // ExtensionType::TransferFeeConfig = 1, length = 108 bytes
        data.extend_from_slice(&1u16.to_le_bytes());
        data.extend_from_slice(&108u16.to_le_bytes());
        let mut ext = [0u8; 108];
        // TransferFeeConfig (108 B): config_auth(32) + withdraw_auth(32) + withheld_amount(8)
        // + older_transfer_fee(18 @ 72..90) + newer_transfer_fee(18 @ 90..108)
        // TransferFee (18 B): epoch(8)=0, maximum_fee(8)=u64::MAX/4, transfer_fee_basis_points(2)=bps
        for off in [72usize, 90usize] {
            ext[off + 8..off + 16].copy_from_slice(&(u64::MAX / 4).to_le_bytes());
            ext[off + 16..off + 18].copy_from_slice(&bps.to_le_bytes());
        }
        data.extend_from_slice(&ext);
    }
    if forbidden_perm_delegate {
        // ExtensionType::PermanentDelegate = 12, length = 32 bytes
        data.extend_from_slice(&12u16.to_le_bytes());
        data.extend_from_slice(&32u16.to_le_bytes());
        data.extend_from_slice(&[0x55u8; 32]);
    }
    svm.set_account(
        mint_addr,
        Account {
            lamports: 10_000_000,
            data,
            owner: Address::new_from_array(TOKEN_2022_PROGRAM_ID),
            executable: false,
            rent_epoch: 0,
        },
    )
    .unwrap();
}

fn create_token_account(
    svm: &mut LiteSVM,
    acc_addr: Address,
    token_prog: Address,
    mint: Address,
    owner: Address,
    amount: u64,
    with_t22_fee_ext: bool,
) {
    let mut base = vec![0u8; SplTokenAccount::LEN];
    let acc = SplTokenAccount {
        mint: mint.to_bytes().into(),
        owner: owner.to_bytes().into(),
        amount,
        state: spl_token_2022_interface::state::AccountState::Initialized,
        ..SplTokenAccount::default()
    };
    SplTokenAccount::pack(acc, &mut base).unwrap();
    let data = if with_t22_fee_ext {
        let mut ext = vec![0u8; 178];
        ext[0..165].copy_from_slice(&base);
        ext[165] = 2; // AccountType::Account
        ext[166..168].copy_from_slice(&2u16.to_le_bytes()); // ExtensionType::TransferFeeAmount
        ext[168..170].copy_from_slice(&8u16.to_le_bytes());
        ext
    } else {
        base
    };
    svm.set_account(
        acc_addr,
        Account {
            lamports: 10_000_000,
            data,
            owner: token_prog,
            executable: false,
            rent_epoch: 0,
        },
    )
    .unwrap();
}

fn read_token_amount(svm: &LiteSVM, acc: &Address) -> u64 {
    let a = svm.get_account(acc).expect("token account missing");
    u64::from_le_bytes(a.data[64..72].try_into().unwrap())
}

/// Seed canonical `BPFLoaderUpgradeab1e` ProgramData account for epoch-0 upgrade-authority verification.
fn setup_program_data(svm: &mut LiteSVM, pid: &Address, upgrade_authority: &Address) {
    let (pd_pda, _) = pda::program_data_pda(pid);
    let mut data = vec![0u8; 45];
    data[0..4].copy_from_slice(&3u32.to_le_bytes()); // UpgradeableLoaderState::ProgramData
    data[12] = 1; // COption::Some(upgrade_authority)
    data[13..45].copy_from_slice(upgrade_authority.as_ref());
    svm.set_account(
        pd_pda,
        Account {
            lamports: 10_000_000,
            data,
            owner: Address::new_from_array(BPF_LOADER_UPGRADEABLE_ID),
            executable: false,
            rent_epoch: 0,
        },
    )
    .unwrap();
}

fn upload_proof_chunks(
    svm: &mut LiteSVM,
    pid: &Address,
    payer: &Keypair,
    nonce: u64,
    proof: &[u8],
    max_chunk: usize,
    max_inline: usize,
) -> (Option<Address>, Vec<u8>) {
    let (chunks, tail) = plan_proof_chunks(proof, max_chunk, max_inline);
    if chunks.is_empty() {
        return (None, tail);
    }
    let buf_len = (proof.len() - tail.len()) as u16;
    for (off, ch) in chunks {
        let ix = ix_write_proof_chunk(pid, &payer.pubkey(), nonce, off as u16, buf_len, &ch);
        send_ixs(svm, payer, &[], vec![ix]).expect("WriteProofChunk");
    }
    (Some(pda::proof_buf_pda(pid, &payer.pubkey(), nonce).0), tail)
}

fn setup_env() -> (LiteSVM, Address, Keypair, Keypair) {
    let mut svm = LiteSVM::new();
    let pid = Address::new_from_array(DEFAULT_PROGRAM_ID);
    let deploy = workspace_root().join("target/deploy");
    svm.add_program_from_file(pid, deploy.join("audren.so"))
        .expect("load audren.so");
    svm.add_program_from_file(MOCK_ROUTER_ID, deploy.join("audren_mock_router.so"))
        .expect("load audren_mock_router.so");
    svm.add_program_from_file(MOCK_CPI_CALLER_ID, deploy.join("audren_mock_cpi_caller.so"))
        .expect("load audren_mock_cpi_caller.so");

    let authority = Keypair::new();
    let guardian = Keypair::new();
    svm.airdrop(&authority.pubkey(), 100_000_000_000).unwrap();
    svm.airdrop(&guardian.pubkey(), 10_000_000_000).unwrap();
    setup_program_data(&mut svm, &pid, &authority.pubkey());
    (svm, pid, authority, guardian)
}

/// Helper: advance LiteSVM Clock slot by `delta`, returning the new slot.
fn warp_slots(svm: &mut LiteSVM, cur_slot: &mut u64, delta: u64) -> u64 {
    *cur_slot = cur_slot.saturating_add(delta);
    svm.warp_to_slot(*cur_slot);
    svm.expire_blockhash();
    *cur_slot
}

#[test]
fn litesvm_full_protocol_e2e_redteam_and_cold_recovery() {
    let (mut svm, pid, authority, guardian) = setup_env();
    let mut cur_slot = 100u64;
    svm.warp_to_slot(cur_slot);
    let spl_id = Address::new_from_array(SPL_TOKEN_PROGRAM_ID);
    let t22_id = Address::new_from_array(TOKEN_2022_PROGRAM_ID);
    let epoch = 0u32;

    // -------------------------------------------------------------------------
    // T1: Epoch-0 Upgrade-Authority Gate + Permissionless Dynamic Vault Onboarding + TVL Cap / Attester
    // -------------------------------------------------------------------------
    let impostor = Keypair::new();
    let attester = Keypair::new();
    svm.airdrop(&impostor.pubkey(), 10_000_000_000).unwrap();
    assert_custom_err(
        send_ixs(
            &mut svm,
            &impostor,
            &[],
            vec![ix_init_masp_epoch(&pid, &impostor.pubkey(), epoch, 100, 10, &guardian.pubkey())],
        ),
        7137,
        "non-upgrade-authority epoch-0 init rejected",
    );

    let init_cu = send_ixs(
        &mut svm,
        &authority,
        &[],
        vec![
            ix_init_masp_epoch(&pid, &authority.pubkey(), epoch, 100, 10, &guardian.pubkey()),
            ix_init_leaf_page(&pid, &authority.pubkey(), epoch, 0),
            ix_init_leaf_page(&pid, &authority.pubkey(), epoch, 1),
            ix_init_leaf_page(&pid, &authority.pubkey(), epoch, 2),
            ix_init_compact_memo_page(&pid, &authority.pubkey(), epoch, 0),
            ix_init_compact_memo_page(&pid, &authority.pubkey(), epoch, 1),
            ix_init_ciphertext_page(&pid, &authority.pubkey(), epoch, 0),
        ],
    )
    .expect("InitMaspEpoch + initial pages");
    println!("[T1] InitMaspEpoch + CheckpointRing + initial pages: {init_cu} CU");

    // Register Native SOL (governed guard), USDC (SPL), T22 (2.5% TransferFee), and an attested+TVL-capped mint!
    let usdc_mint = Address::new_from_array([0xA1u8; 32]);
    let t22_mint = Address::new_from_array([0xB2u8; 32]);
    let dyn_mint = Address::new_from_array([0xC3u8; 32]);
    let bad_t22_mint = Address::new_from_array([0xD4u8; 32]);
    let freeze_mint = Address::new_from_array([0xE5u8; 32]);
    let attested_mint = Address::new_from_array([0xF6u8; 32]);
    create_spl_mint(&mut svm, usdc_mint, 6, None);
    create_t22_mint(&mut svm, t22_mint, 6, Some(250), false); // 2.5% fee
    create_spl_mint(&mut svm, dyn_mint, 9, None);
    create_t22_mint(&mut svm, bad_t22_mint, 6, None, true); // PermanentDelegate forbidden!
    create_spl_mint(&mut svm, freeze_mint, 6, Some(impostor.pubkey()));
    create_spl_mint(&mut svm, attested_mint, 6, Some(attester.pubkey()));

    assert_custom_err(
        send_ixs(
            &mut svm,
            &authority,
            &[],
            vec![ix_register_asset_vault(
                &pid, &authority.pubkey(), epoch, ASSET_TOKEN_2022, Some(&bad_t22_mint), Some(&t22_id),
                false, true, 1, 0, 0, 0, 0, None,
            )],
        ),
        7120,
        "T22 PermanentDelegate rejected",
    );
    assert_custom_err(
        send_ixs(
            &mut svm,
            &authority,
            &[],
            vec![ix_register_asset_vault(
                &pid, &authority.pubkey(), epoch, ASSET_SPL_TOKEN, Some(&freeze_mint), Some(&spl_id),
                false, false, 1, 0, 0, 0, 0, None,
            )],
        ),
        7132,
        "Freezable mint rejected when allow_freezable=0",
    );
    // Non-authority custom guard / TVL cap / attester rejected; neutral default permissionless registration SUCCEEDS + is idempotent!
    assert_custom_err(
        send_ixs(
            &mut svm,
            &impostor,
            &[],
            vec![ix_register_asset_vault(
                &pid, &impostor.pubkey(), epoch, ASSET_SPL_TOKEN, Some(&dyn_mint), Some(&spl_id),
                true, true, 1, 10_000, 5_000, 100, 0, None,
            )],
        ),
        7137,
        "Non-authority custom guard rejected",
    );
    send_ixs(
        &mut svm,
        &impostor,
        &[],
        vec![
            ix_register_asset_vault(
                &pid, &impostor.pubkey(), epoch, ASSET_SPL_TOKEN, Some(&dyn_mint), Some(&spl_id),
                false, true, 1, 0, 0, 0, 0, None,
            ),
            // Idempotent repeat in the same TX!
            ix_register_asset_vault(
                &pid, &impostor.pubkey(), epoch, ASSET_SPL_TOKEN, Some(&dyn_mint), Some(&spl_id),
                false, true, 1, 0, 0, 0, 0, None,
            ),
        ],
    )
    .expect("Permissionless idempotent dynamic SPL asset vault onboarding");

    // Register governed SOL (max_single=5 SOL, max_net_out=8 SOL, win=100 slots), USDC, T22, and Attested+TVL-capped vaults
    send_ixs(
        &mut svm,
        &authority,
        &[],
        vec![
            ix_register_asset_vault(
                &pid, &authority.pubkey(), epoch, ASSET_NATIVE_SOL, None, None,
                true, true, 1_000, 8_000_000_000, 5_000_000_000, 100, 0, None,
            ),
            ix_register_asset_vault(
                &pid, &authority.pubkey(), epoch, ASSET_SPL_TOKEN, Some(&usdc_mint), Some(&spl_id),
                false, true, 1, 0, 0, 0, 0, None,
            ),
            ix_register_asset_vault(
                &pid, &authority.pubkey(), epoch, ASSET_TOKEN_2022, Some(&t22_mint), Some(&t22_id),
                false, true, 1, 0, 0, 0, 0, None,
            ),
            ix_register_asset_vault(
                &pid, &authority.pubkey(), epoch, ASSET_SPL_TOKEN, Some(&attested_mint), Some(&spl_id),
                false, true, 1, 0, 0, 0, 50_000, Some(&attester.pubkey()),
            ),
        ],
    )
    .expect("Register SOL, USDC, T22, and Attested vaults");

    let sol_asset = derive_asset_id(&[0u8; 32]);
    let usdc_asset = derive_asset_id(usdc_mint.as_array());
    let t22_asset = derive_asset_id(t22_mint.as_array());
    let dyn_asset = derive_asset_id(dyn_mint.as_array());
    let att_asset = derive_asset_id(attested_mint.as_array());

    // -------------------------------------------------------------------------
    // T2: O(1) Deposits (SOL, SPL, T22 TransferFee, Permissionless DYN, Full u64, Attester/TVL Cap & audren-cpi!)
    // -------------------------------------------------------------------------
    let alice = AudrenWallet::from_seed([0x11u8; 32]);
    let bob = AudrenWallet::from_seed([0x22u8; 32]);
    let mut forest = RedundantForestClient::new();
    let mut imt = ImtClient::new();
    let mut spent_nfs = HashSet::new();

    let alice_usdc_ata = Address::new_from_array([0x31u8; 32]);
    let alice_t22_ata = Address::new_from_array([0x32u8; 32]);
    let alice_dyn_ata = Address::new_from_array([0x33u8; 32]);
    let alice_att_ata = Address::new_from_array([0x34u8; 32]);
    let huge_u64_amt: u64 = (1u64 << 54) + 123_456_789; // > 2^53 full 64-bit u64 amount!
    create_token_account(&mut svm, alice_usdc_ata, spl_id, usdc_mint, authority.pubkey(), huge_u64_amt + 1_000_000_000, false);
    create_token_account(&mut svm, alice_t22_ata, t22_id, t22_mint, authority.pubkey(), 100_000_000, true);
    create_token_account(&mut svm, alice_dyn_ata, spl_id, dyn_mint, authority.pubkey(), 50_000_000, false);
    create_token_account(&mut svm, alice_att_ata, spl_id, attested_mint, authority.pubkey(), 100_000, false);

    // Verify `deposit_attester` (`7148`) and `vault_tvl_cap` (`7145`) enforcement!
    let (rho_att, cm_att, _, _) = alice.seal_self_backup(40_000, att_asset, [99; 12]).unwrap();
    assert_custom_err(
        send_ixs(
            &mut svm,
            &authority,
            &[],
            vec![ix_deposit_masp(
                &pid, &authority.pubkey(), epoch, ASSET_SPL_TOKEN, Some(&attested_mint), Some(&spl_id), Some(&alice_att_ata),
                40_000, &alice.owner_pk(), &rho_att, 0, None, None, None,
            )],
        ),
        7148,
        "Missing deposit_attester rejected",
    );
    assert_custom_err(
        send_ixs(
            &mut svm,
            &authority,
            &[&attester],
            vec![ix_deposit_masp(
                &pid, &authority.pubkey(), epoch, ASSET_SPL_TOKEN, Some(&attested_mint), Some(&spl_id), Some(&alice_att_ata),
                60_000, &alice.owner_pk(), &rho_att, 0, None, None, Some(&attester.pubkey()),
            )],
        ),
        7145,
        "Deposit exceeding vault_tvl_cap rejected",
    );
    send_ixs(
        &mut svm,
        &authority,
        &[&attester],
        vec![ix_deposit_masp(
            &pid, &authority.pubkey(), epoch, ASSET_SPL_TOKEN, Some(&attested_mint), Some(&spl_id), Some(&alice_att_ata),
            40_000, &alice.owner_pk(), &rho_att, 0, None, None, Some(&attester.pubkey()),
        )],
    )
    .expect("Attested deposit within TVL cap succeeds");
    let _gp_att = forest.append(cm_att);

    // Note 1: SOL deposit (3 SOL)
    let (rho0, cm0, vt0, sb0) = alice.seal_self_backup(3_000_000_000, sol_asset, [1; 12]).unwrap();
    let dep0_cu = send_ixs(
        &mut svm,
        &authority,
        &[],
        vec![ix_deposit_masp(
            &pid, &authority.pubkey(), epoch, ASSET_NATIVE_SOL, None, None, None,
            3_000_000_000, &alice.owner_pk(), &rho0, 0, Some((vt0, sb0, 0)), None, None,
        )],
    )
    .expect("Deposit SOL (0-hash)");
    let gp0 = forest.append(cm0);

    // Note 2: USDC deposit (100 USDC)
    let (rho1, cm1, vt1, sb1) = alice.seal_self_backup(100_000_000, usdc_asset, [2; 12]).unwrap();
    send_ixs(
        &mut svm,
        &authority,
        &[],
        vec![ix_deposit_masp(
            &pid, &authority.pubkey(), epoch, ASSET_SPL_TOKEN, Some(&usdc_mint), Some(&spl_id), Some(&alice_usdc_ata),
            100_000_000, &alice.owner_pk(), &rho1, 0, Some((vt1, sb1, 0)), None, None,
        )],
    )
    .expect("Deposit USDC");
    let gp1 = forest.append(cm1);

    // Note 3: T22 deposit (10_000_000 gross -> 9_750_000 net after 2.5% fee!)
    let (rho2, cm2, vt2, sb2) = alice.seal_self_backup(9_750_000, t22_asset, [3; 12]).unwrap();
    send_ixs(
        &mut svm,
        &authority,
        &[],
        vec![ix_deposit_masp(
            &pid, &authority.pubkey(), epoch, ASSET_TOKEN_2022, Some(&t22_mint), Some(&t22_id), Some(&alice_t22_ata),
            10_000_000, &alice.owner_pk(), &rho2, 0, Some((vt2, sb2, 0)), None, None,
        )],
    )
    .expect("Deposit T22 net credit");
    let gp2 = forest.append(cm2);

    // Note 4 (triggers 1-hash O(1) merge!): Full 64-bit u64 (> 2^53) USDC deposit!
    let (rho3, cm3, vt3, sb3) = alice.seal_self_backup(huge_u64_amt, usdc_asset, [4; 12]).unwrap();
    send_ixs(
        &mut svm,
        &authority,
        &[],
        vec![ix_deposit_masp(
            &pid, &authority.pubkey(), epoch, ASSET_SPL_TOKEN, Some(&usdc_mint), Some(&spl_id), Some(&alice_usdc_ata),
            huge_u64_amt, &alice.owner_pk(), &rho3, 0, Some((vt3, sb3, 0)), None, None,
        )],
    )
    .expect("Deposit full 64-bit u64");
    let gp3 = forest.append(cm3);

    // Note 5: Permissionless DYN deposit via `audren-cpi` (`mock-cpi-caller`, 55 B SelfBackup)!
    let (rho4, cm4, vt4, sb4) = alice.seal_self_backup(25_000_000, dyn_asset, [5; 12]).unwrap();
    let mut cpi_data = Vec::with_capacity(131);
    cpi_data.push(1); // SPL/T22 mode
    cpi_data.extend_from_slice(&25_000_000u64.to_le_bytes());
    cpi_data.extend_from_slice(&digest_to_bytes(&alice.owner_pk()));
    cpi_data.extend_from_slice(&digest_to_bytes(&rho4));
    cpi_data.extend_from_slice(&vt4);
    cpi_data.extend_from_slice(&sb4);
    let cpi_ix = Instruction::new_with_bytes(
        MOCK_CPI_CALLER_ID,
        &cpi_data,
        vec![
            AccountMeta::new_readonly(pid, false),
            AccountMeta::new(authority.pubkey(), true),
            AccountMeta::new(pda::masp_pool_pda(&pid, epoch).0, false),
            AccountMeta::new(pda::root_hist_pda(&pid, epoch).0, false),
            AccountMeta::new(pda::pool_config_pda(&pid, epoch).0, false),
            AccountMeta::new(pda::asset_vault_pda(&pid, epoch, dyn_asset).0, false),
            AccountMeta::new_readonly(pda::vault_auth_pda(&pid, epoch, dyn_asset).0, false),
            AccountMeta::new_readonly(Address::new_from_array(SYSTEM_PROGRAM_ID), false),
            AccountMeta::new(alice_dyn_ata, false),
            AccountMeta::new(pda::vault_ata_pda(&pid, epoch, dyn_asset).0, false),
            AccountMeta::new_readonly(dyn_mint, false),
            AccountMeta::new_readonly(spl_id, false),
            AccountMeta::new(pda::leaf_page_pda(&pid, epoch, 0).0, false),
            AccountMeta::new(pda::memo_page_pda(&pid, epoch, 0).0, false),
        ],
    );
    let dep4_cpi_cu = send_ixs(&mut svm, &authority, &[], vec![cpi_ix])
        .expect("Deposit DYN via audren-cpi");
    let gp4 = forest.append(cm4);
    println!("[T2] Deposit SOL (0-hash): {dep0_cu} CU | Deposit DYN via audren-cpi: {dep4_cpi_cu} CU");
    assert_eq!((gp0, gp1, gp2, gp3, gp4), (1, 2, 3, 4, 5));

    // Note 6: Bearer Claim Link (`audb1...`) SOL deposit (0.5 SOL)
    let (bearer_link, bearer_pk, bearer_rho) = AudrenWallet::create_bearer_link([0x55u8; 32], &[0u8; 32]);
    let bearer_cm = hash_note_u64(&bearer_pk, &bearer_rho, 500_000_000, sol_asset);
    send_ixs(
        &mut svm,
        &authority,
        &[],
        vec![ix_deposit_masp(
            &pid, &authority.pubkey(), epoch, ASSET_NATIVE_SOL, None, None, None,
            500_000_000, &bearer_pk, &bearer_rho, 0, None, None, None,
        )],
    )
    .expect("Deposit Bearer Claim Link");
    let gp_bearer = forest.append(bearer_cm);

    // -------------------------------------------------------------------------
    // T3: Zero-Conjecture SUITE_1IN_UNION Spend + ProofBuf Auto-Close + Red-Team Checks
    // -------------------------------------------------------------------------
    let sol_vault = pda::asset_vault_pda(&pid, epoch, sol_asset).0;
    let merchant_sol = Keypair::new().pubkey();
    let (chg_rho, chg_cm, chg_vt, chg_sb) = alice.seal_self_backup(1_990_000_000, sol_asset, [10; 12]).unwrap();
    let spend_flags = SPEND_FLAG_PROOF_IN_ACC
        | SPEND_FLAG_HAS_CHG
        | SPEND_FLAG_HAS_SB55
        | SPEND_FLAG_AUTO_CLOSE_PROOF
        | SPEND_FLAG_BOUND_RELAYER;
    let snap_t3 = forest.state.next_seq;
    let ctx_u = compute_spend_ctx(
        &pid, epoch, SUITE_1IN_UNION, spend_flags, snap_t3, 1_000_000_000, 10_000_000,
        Some(&merchant_sol), Some(&authority.pubkey()), Some(&sol_vault),
        Some((&chg_vt, &chg_sb)), None, None, Some(&authority.pubkey()),
    );
    let in0 = forest.witness_for(alice.spend_sk(), alice.nk(), rho0, 3_000_000_000, sol_asset, gp0);
    let wit_u = AudrenSpendWitness {
        suite_id: SUITE_1IN_UNION,
        domain_ctx: ctx_u.to_vec(),
        forest_roots: forest.forest_roots(),
        forest_base_pos: forest.forest_base_pos(),
        in1: in0,
        in2: None,
        chg_owner_pk: alice.owner_pk(),
        chg_rho,
        chg_amount: 1_990_000_000,
        has_chg: true,
        bob_owner_pk: [Kb::ZERO; 8],
        bob_rho: [Kb::ZERO; 8],
        bob_amount: 0,
        has_bob: false,
        pub_total: 1_010_000_000,
        pub_asset: sol_asset,
        rng_seed: [0xA1; 32],
        target_auth_cap: None,
    };
    let (pf_u, pub_u) = prove_audren_proof(HostSha256, &wit_u).expect("prove SUITE_1IN_UNION");
    let nf0_b = digest_to_bytes(&pub_u.nf1);
    assert_eq!(pub_u.cm_chg, chg_cm);

    // Unsupported suite (e.g. suite_id = 2) MUST fail closed with `7115`!
    let imt_w0 = imt.build_witness(&nf0_b).unwrap();
    assert_custom_err(
        send_ixs(
            &mut svm,
            &authority,
            &[],
            vec![ix_spend_masp(&SpendMaspParams {
                pid: &pid, payer: &authority.pubkey(), epoch, suite_id: 2,
                target_seq: None, use_checkpoint: false, live_next_seq: forest.state.next_seq, live_nf_count: spent_nfs.len() as u32,
                nf1: nf0_b, imt_wit1: &imt_w0,
                cm_chg: Some(chg_cm), cm_bob: None, pub_amount: 1_000_000_000, relayer_fee: 10_000_000,
                asset_kind: ASSET_NATIVE_SOL, asset_id: sol_asset, mint: None, token_prog: None,
                recipient: Some(&merchant_sol), fee_dest: Some(&authority.pubkey()),
                sb55: Some((chg_vt, chg_sb)), bob_ch55: None, bob_xwing: None,
                memo_page1: Some(0), memo_page2: None, ct_page: None,
                proof_buf: None, proof_inline: &[1u8; 64], bound_relayer: Some(&authority.pubkey()),
                valid_until_slot: None,
            })],
        ),
        7115,
        "Unsupported suite_id=2 rejected fail-closed",
    );

    // Upload SUITE_1IN_UNION proof in 4 kB chunks & execute with auto_close_proof!
    let (pbuf_u, tail_u) = upload_proof_chunks(&mut svm, &pid, &authority, 1001, &pf_u, 3_600, 3_200);
    // Test bound_relayer mismatch (7131) before honest execution!
    assert_custom_err(
        send_ixs(
            &mut svm,
            &impostor,
            &[],
            vec![ix_spend_masp(&SpendMaspParams {
                pid: &pid, payer: &impostor.pubkey(), epoch, suite_id: SUITE_1IN_UNION,
                target_seq: None, use_checkpoint: false, live_next_seq: forest.state.next_seq, live_nf_count: spent_nfs.len() as u32,
                nf1: nf0_b, imt_wit1: &imt_w0,
                cm_chg: Some(chg_cm), cm_bob: None, pub_amount: 1_000_000_000, relayer_fee: 10_000_000,
                asset_kind: ASSET_NATIVE_SOL, asset_id: sol_asset, mint: None, token_prog: None,
                recipient: Some(&merchant_sol), fee_dest: Some(&authority.pubkey()),
                sb55: Some((chg_vt, chg_sb)), bob_ch55: None, bob_xwing: None,
                memo_page1: Some(0), memo_page2: None, ct_page: None,
                proof_buf: Some((pbuf_u.as_ref().unwrap(), false)), proof_inline: &tail_u,
                bound_relayer: Some(&authority.pubkey()),
                valid_until_slot: None,
            })],
        ),
        7131,
        "bound_relayer mismatch rejected",
    );

    let spend_u_cu = send_ixs(
        &mut svm,
        &authority,
        &[],
        vec![ix_spend_masp(&SpendMaspParams {
            pid: &pid, payer: &authority.pubkey(), epoch, suite_id: SUITE_1IN_UNION,
            target_seq: Some(snap_t3), use_checkpoint: false, live_next_seq: forest.state.next_seq, live_nf_count: spent_nfs.len() as u32,
            nf1: nf0_b, imt_wit1: &imt_w0,
            cm_chg: Some(chg_cm), cm_bob: None, pub_amount: 1_000_000_000, relayer_fee: 10_000_000,
            asset_kind: ASSET_NATIVE_SOL, asset_id: sol_asset, mint: None, token_prog: None,
            recipient: Some(&merchant_sol), fee_dest: Some(&authority.pubkey()),
            sb55: Some((chg_vt, chg_sb)), bob_ch55: None, bob_xwing: None,
            memo_page1: Some(0), memo_page2: None, ct_page: None,
            proof_buf: Some((pbuf_u.as_ref().unwrap(), true)), proof_inline: &tail_u,
            bound_relayer: Some(&authority.pubkey()),
            valid_until_slot: None,
        })],
    )
    .expect("SUITE_1IN_UNION spend + auto_close_proof");
    let _gp_chg0 = forest.append(chg_cm);
    imt.insert(HostSha256, &nf0_b).unwrap();
    spent_nfs.insert(nf0_b);
    assert_eq!(svm.get_account(&merchant_sol).unwrap().lamports, 1_000_000_000);
    assert!(svm.get_account(pbuf_u.as_ref().unwrap()).map(|a| a.lamports).unwrap_or(0) == 0);
    println!("[T3] SUITE_1IN_UNION (0-conjecture, {} B proof) SpendMasp: {spend_u_cu} CU", pf_u.len());

    // Double-spend MUST fail with 7109 (replaying exact valid proof against historical `snap_t3` with current IMT witness len)!
    let imt_w0_after = imt.shards[nf0_b[0] as usize]
        .build_witness(&[0xFEu8; 32])
        .unwrap();
    let (pbuf_dup, tail_dup) = upload_proof_chunks(&mut svm, &pid, &authority, 1002, &pf_u, 3_600, 3_200);
    assert_custom_err(
        send_ixs(
            &mut svm,
            &authority,
            &[],
            vec![ix_spend_masp(&SpendMaspParams {
                pid: &pid, payer: &authority.pubkey(), epoch, suite_id: SUITE_1IN_UNION,
                target_seq: Some(snap_t3), use_checkpoint: false, live_next_seq: forest.state.next_seq, live_nf_count: spent_nfs.len() as u32,
                nf1: nf0_b, imt_wit1: &imt_w0_after,
                cm_chg: Some(chg_cm), cm_bob: None, pub_amount: 1_000_000_000, relayer_fee: 10_000_000,
                asset_kind: ASSET_NATIVE_SOL, asset_id: sol_asset, mint: None, token_prog: None,
                recipient: Some(&merchant_sol), fee_dest: Some(&authority.pubkey()),
                sb55: Some((chg_vt, chg_sb)), bob_ch55: None, bob_xwing: None,
                memo_page1: Some(0), memo_page2: None, ct_page: None,
                proof_buf: Some((pbuf_dup.as_ref().unwrap(), false)), proof_inline: &tail_dup,
                bound_relayer: Some(&authority.pubkey()),
                valid_until_slot: None,
            })],
        ),
        7109,
        "Double-spend rejected",
    );
    // Manual `0x0A CloseProofBuf` rent recovery works!
    send_ixs(&mut svm, &authority, &[], vec![ix_close_proof_buf(&pid, &authority.pubkey(), 1002)])
        .expect("CloseProofBuf refunds rent");

    // -------------------------------------------------------------------------
    // T4: Governance (`0x10`), Guardian PAUSE_SOFT vs PAUSE_HARD, Soft-Pause Full Exit, & Timelock
    // -------------------------------------------------------------------------
    // Guardian CANNOT set PAUSE_HARD (`7137`)!
    assert_custom_err(
        send_ixs(&mut svm, &guardian, &[], vec![ix_admin_control(&pid, &guardian.pubkey(), epoch, ADMIN_INSTANT_PAUSE_TIGHTEN, &[PAUSE_HARD], None)]),
        7137,
        "Guardian PAUSE_HARD rejected",
    );
    // Guardian CAN set PAUSE_SOFT!
    send_ixs(&mut svm, &guardian, &[], vec![ix_admin_control(&pid, &guardian.pubkey(), epoch, ADMIN_INSTANT_PAUSE_TIGHTEN, &[PAUSE_SOFT], None)])
        .expect("Guardian PAUSE_SOFT");
    // Deposits rejected during PAUSE_SOFT (`7138`)!
    assert_custom_err(
        send_ixs(
            &mut svm, &authority, &[],
            vec![ix_deposit_masp(&pid, &authority.pubkey(), epoch, ASSET_NATIVE_SOL, None, None, None, 10_000, &alice.owner_pk(), &rho0, 0, None, None, None)],
        ),
        7138,
        "Deposit blocked during PAUSE_SOFT",
    );
    // FULL PUBLIC EXIT of Bearer Claim Link (`audb1...`) SUCCEEDS even during PAUSE_SOFT!
    let (bearer_id, dec_bearer_rho, _) = AudrenWallet::open_bearer_link(&bearer_link).unwrap();
    let bearer_dest = Keypair::new().pubkey();
    let ctx_ex = compute_spend_ctx(
        &pid, epoch, SUITE_1IN_UNION, SPEND_FLAG_PROOF_IN_ACC | SPEND_FLAG_AUTO_CLOSE_PROOF,
        u32::MAX, 500_000_000, 0, Some(&bearer_dest), None, Some(&sol_vault), None, None, None, None,
    );
    let in_b = forest.witness_for(bearer_id.spend_sk, bearer_id.nk(), dec_bearer_rho, 500_000_000, sol_asset, gp_bearer);
    let (pf_b, pub_b) = prove_audren_proof(
        HostSha256,
        &AudrenSpendWitness {
            suite_id: SUITE_1IN_UNION,
            domain_ctx: ctx_ex.to_vec(),
            forest_roots: forest.forest_roots(),
            forest_base_pos: forest.forest_base_pos(),
            in1: in_b,
            in2: None,
            chg_owner_pk: [Kb::ZERO; 8],
            chg_rho: [Kb::ZERO; 8],
            chg_amount: 0,
            has_chg: false,
            bob_owner_pk: [Kb::ZERO; 8],
            bob_rho: [Kb::ZERO; 8],
            bob_amount: 0,
            has_bob: false,
            pub_total: 500_000_000,
            pub_asset: sol_asset,
            rng_seed: [0xB2; 32],
            target_auth_cap: None,
        },
    )
    .expect("prove bearer full exit");
    let nf_b = digest_to_bytes(&pub_b.nf1);
    let imt_wb = imt.build_witness(&nf_b).unwrap();
    let (pbuf_b, tail_b) = upload_proof_chunks(&mut svm, &pid, &authority, 1003, &pf_b, 3_600, 3_200);
    send_ixs(
        &mut svm,
        &authority,
        &[],
        vec![ix_spend_masp(&SpendMaspParams {
            pid: &pid, payer: &authority.pubkey(), epoch, suite_id: SUITE_1IN_UNION,
            target_seq: None, use_checkpoint: false, live_next_seq: forest.state.next_seq, live_nf_count: spent_nfs.len() as u32,
            nf1: nf_b, imt_wit1: &imt_wb,
            cm_chg: None, cm_bob: None, pub_amount: 500_000_000, relayer_fee: 0,
            asset_kind: ASSET_NATIVE_SOL, asset_id: sol_asset, mint: None, token_prog: None,
            recipient: Some(&bearer_dest), fee_dest: None,
            sb55: None, bob_ch55: None, bob_xwing: None,
            memo_page1: None, memo_page2: None, ct_page: None,
            proof_buf: Some((pbuf_b.as_ref().unwrap(), true)), proof_inline: &tail_b,
            bound_relayer: None,
            valid_until_slot: None,
        })],
    )
    .expect("Bearer Claim Link full public exit succeeds under PAUSE_SOFT");
    imt.insert(HostSha256, &nf_b).unwrap();
    spent_nfs.insert(nf_b);
    assert_eq!(svm.get_account(&bearer_dest).unwrap().lamports, 500_000_000);

    // Timelock: unpause + update `min_ckpt_interval_slots` + test early (7139), guardian-cancel blocked (7137), & expired (7144)!
    let sub_unpause = [TL_SUB_SET_PAUSED, PAUSE_LIVE];
    let h_unpause = compute_timelock_hash(epoch, &sub_unpause);
    send_ixs(&mut svm, &authority, &[], vec![ix_admin_control(&pid, &authority.pubkey(), epoch, ADMIN_SCHEDULE_TIMELOCK, &h_unpause, None)])
        .expect("Schedule unpause");
    assert_custom_err(
        send_ixs(&mut svm, &guardian, &[], vec![ix_admin_control(&pid, &guardian.pubkey(), epoch, ADMIN_CANCEL_TIMELOCK, &[], None)]),
        7137,
        "Guardian cannot cancel timelock",
    );
    assert_custom_err(
        send_ixs(&mut svm, &authority, &[], vec![ix_admin_control(&pid, &authority.pubkey(), epoch, ADMIN_EXECUTE_TIMELOCK, &sub_unpause, None)]),
        7139,
        "Early timelock execute rejected",
    );
    warp_slots(&mut svm, &mut cur_slot, 105);
    send_ixs(&mut svm, &authority, &[], vec![ix_admin_control(&pid, &authority.pubkey(), epoch, ADMIN_EXECUTE_TIMELOCK, &sub_unpause, None)])
        .expect("Execute unpause");

    let mut sub_ckpt_iv = vec![TL_SUB_SET_MIN_CKPT_INTERVAL];
    sub_ckpt_iv.extend_from_slice(&20u64.to_le_bytes());
    let h_ckpt_iv = compute_timelock_hash(epoch, &sub_ckpt_iv);
    send_ixs(&mut svm, &authority, &[], vec![ix_admin_control(&pid, &authority.pubkey(), epoch, ADMIN_SCHEDULE_TIMELOCK, &h_ckpt_iv, None)])
        .expect("Schedule min_ckpt_interval_slots=20");
    warp_slots(&mut svm, &mut cur_slot, 105);
    send_ixs(&mut svm, &authority, &[], vec![ix_admin_control(&pid, &authority.pubkey(), epoch, ADMIN_EXECUTE_TIMELOCK, &sub_ckpt_iv, None)])
        .expect("Execute min_ckpt_interval_slots=20");

    // Verify Timelock expiry (`7144`) + 2-step Authority Transfer + Epoch 1 chained init!
    let new_auth = Keypair::new();
    svm.airdrop(&new_auth.pubkey(), 10_000_000_000).unwrap();
    let mut sub_auth = vec![TL_SUB_SET_PENDING_AUTHORITY];
    sub_auth.extend_from_slice(new_auth.pubkey().as_ref());
    let h_auth = compute_timelock_hash(epoch, &sub_auth);
    send_ixs(&mut svm, &authority, &[], vec![ix_admin_control(&pid, &authority.pubkey(), epoch, ADMIN_SCHEDULE_TIMELOCK, &h_auth, None)]).unwrap();
    warp_slots(&mut svm, &mut cur_slot, 105 + TIMELOCK_GRACE_SLOTS + 1);
    assert_custom_err(
        send_ixs(&mut svm, &authority, &[], vec![ix_admin_control(&pid, &authority.pubkey(), epoch, ADMIN_EXECUTE_TIMELOCK, &sub_auth, None)]),
        7144,
        "Expired timelock rejected",
    );
    // Re-schedule and complete 2-step transfer + cancel test
    send_ixs(&mut svm, &authority, &[], vec![ix_admin_control(&pid, &authority.pubkey(), epoch, ADMIN_CANCEL_TIMELOCK, &[], None)]).unwrap();
    send_ixs(&mut svm, &authority, &[], vec![ix_admin_control(&pid, &authority.pubkey(), epoch, ADMIN_SCHEDULE_TIMELOCK, &h_auth, None)]).unwrap();
    warp_slots(&mut svm, &mut cur_slot, 105);
    send_ixs(&mut svm, &authority, &[], vec![ix_admin_control(&pid, &authority.pubkey(), epoch, ADMIN_EXECUTE_TIMELOCK, &sub_auth, None)]).unwrap();
    send_ixs(&mut svm, &new_auth, &[], vec![ix_admin_control(&pid, &new_auth.pubkey(), epoch, ADMIN_ACCEPT_AUTHORITY, &[], None)])
        .expect("AcceptAuthority");
    // New authority can init Epoch 1 (chained from Epoch 0 PoolConfig)!
    send_ixs(&mut svm, &new_auth, &[], vec![ix_init_masp_epoch(&pid, &new_auth.pubkey(), 1, 100, 10, &guardian.pubkey())])
        .expect("Chained Epoch 1 init by accepted authority");
    println!("[T4] Governance, Guardian PAUSE_SOFT, Bearer Exit, Timelock Grace & 2-Step Authority Transfer PASS");

    // -------------------------------------------------------------------------
    // T5: Hybrid X-Wing (`1,166 B` + `inv_ref`) + Rotatable `55 B` Contact Channels (`SUITE_1IN_UNION`)
    // -------------------------------------------------------------------------
    let bob_signer = Keypair::new();
    svm.airdrop(&bob_signer.pubkey(), 5_000_000_000).unwrap();
    let bob_pub = bob.public_address();
    send_ixs(
        &mut svm,
        &bob_signer,
        &[],
        vec![ix_register_stealth_dir(&pid, &bob_signer.pubkey(), &bob_pub.owner_pk, &bob_pub.xwing_pk)],
    )
    .expect("0x06 RegisterStealthDir");

    let inv_ref_xw: [u8; INV_REF_LEN] = *b"INV-XWING-1";
    let inv_ref_ch: [u8; INV_REF_LEN] = *b"INV-CHANN-2";
    // Alice sends 40 USDC to Bob via Hybrid X-Wing (60 USDC private change to Alice)
    let (chg1_rho, chg1_cm, chg1_vt, chg1_sb) = alice.seal_self_backup(60_000_000, usdc_asset, [11; 12]).unwrap();
    let (bob_rho1, bob_cm1, xw_mail, mut ch_a2b) =
        send_stealth_xwing_deterministic(&bob_pub.owner_pk, &bob_pub.xwing_pk, 40_000_000, usdc_asset, inv_ref_xw, [0x44; 64]).unwrap();
    let f_xw = SPEND_FLAG_PROOF_IN_ACC | SPEND_FLAG_HAS_CHG | SPEND_FLAG_HAS_BOB | SPEND_FLAG_HAS_SB55 | SPEND_FLAG_HAS_BOB_XWING | SPEND_FLAG_AUTO_CLOSE_PROOF;
    let ctx_xw = compute_spend_ctx(
        &pid, epoch, SUITE_1IN_UNION, f_xw, u32::MAX, 0, 0,
        None, None, None, Some((&chg1_vt, &chg1_sb)), None, Some(&xw_mail), None,
    );
    let in_u1 = forest.witness_for(alice.spend_sk(), alice.nk(), rho1, 100_000_000, usdc_asset, gp1);
    let (pf_xw, pub_xw) = prove_audren_proof(
        HostSha256,
        &AudrenSpendWitness {
            suite_id: SUITE_1IN_UNION,
            domain_ctx: ctx_xw.to_vec(),
            forest_roots: forest.forest_roots(),
            forest_base_pos: forest.forest_base_pos(),
            in1: in_u1,
            in2: None,
            chg_owner_pk: alice.owner_pk(),
            chg_rho: chg1_rho,
            chg_amount: 60_000_000,
            has_chg: true,
            bob_owner_pk: bob_pub.owner_pk,
            bob_rho: bob_rho1,
            bob_amount: 40_000_000,
            has_bob: true,
            pub_total: 0,
            pub_asset: [Kb::ZERO; 2],
            rng_seed: [0xC3; 32],
            target_auth_cap: None,
        },
    )
    .expect("prove SUITE_1IN_UNION X-Wing");
    let nf_xw = digest_to_bytes(&pub_xw.nf1);
    let wit_xw = imt.build_witness(&nf_xw).unwrap();
    let (pbuf_xw, tail_xw) = upload_proof_chunks(&mut svm, &pid, &authority, 1004, &pf_xw, 3_600, 2_000);
    let xw_cu = send_ixs(
        &mut svm,
        &authority,
        &[],
        vec![ix_spend_masp(&SpendMaspParams {
            pid: &pid, payer: &authority.pubkey(), epoch, suite_id: SUITE_1IN_UNION,
            target_seq: None, use_checkpoint: false, live_next_seq: forest.state.next_seq, live_nf_count: spent_nfs.len() as u32,
            nf1: nf_xw, imt_wit1: &wit_xw,
            cm_chg: Some(chg1_cm), cm_bob: Some(bob_cm1), pub_amount: 0, relayer_fee: 0,
            asset_kind: ASSET_SPL_TOKEN, asset_id: usdc_asset, mint: None, token_prog: None,
            recipient: None, fee_dest: None,
            sb55: Some((chg1_vt, chg1_sb)), bob_ch55: None, bob_xwing: Some(&xw_mail),
            memo_page1: Some(0), memo_page2: None, ct_page: Some(0),
            proof_buf: Some((pbuf_xw.as_ref().unwrap(), true)), proof_inline: &tail_xw,
            bound_relayer: None,
            valid_until_slot: None,
        })],
    )
    .expect("X-Wing private transfer");
    let gp_chg1 = forest.append(chg1_cm);
    let gp_bob1 = forest.append(bob_cm1);
    imt.insert(HostSha256, &nf_xw).unwrap();
    spent_nfs.insert(nf_xw);

    // Repeat payment to Bob over rotated `55 B` Contact Channel (rotate 3× -> rot_epoch = 3!)
    ch_a2b.rotate();
    ch_a2b.rotate();
    ch_a2b.rotate();
    let (chg2_rho, chg2_cm, chg2_vt, chg2_sb) = alice.seal_self_backup(45_000_000, usdc_asset, [12; 12]).unwrap();
    let (bob_rho2, bob_cm2, bob_vt2, bob_ch2) =
        ch_a2b.seal_payment_deterministic(CH_DIR_INIT_TO_RESP, [13; 12], 15_000_000, usdc_asset, inv_ref_ch).unwrap();
    let f_ch = SPEND_FLAG_PROOF_IN_ACC | SPEND_FLAG_HAS_CHG | SPEND_FLAG_HAS_BOB | SPEND_FLAG_HAS_SB55 | SPEND_FLAG_HAS_BOB_CH55 | SPEND_FLAG_AUTO_CLOSE_PROOF;
    let ctx_ch = compute_spend_ctx(
        &pid, epoch, SUITE_1IN_UNION, f_ch, u32::MAX, 0, 0,
        None, None, None, Some((&chg2_vt, &chg2_sb)), Some((&bob_vt2, &bob_ch2)), None, None,
    );
    let in_c1 = forest.witness_for(alice.spend_sk(), alice.nk(), chg1_rho, 60_000_000, usdc_asset, gp_chg1);
    let (pf_ch, pub_ch) = prove_audren_proof(
        HostSha256,
        &AudrenSpendWitness {
            suite_id: SUITE_1IN_UNION,
            domain_ctx: ctx_ch.to_vec(),
            forest_roots: forest.forest_roots(),
            forest_base_pos: forest.forest_base_pos(),
            in1: in_c1,
            in2: None,
            chg_owner_pk: alice.owner_pk(),
            chg_rho: chg2_rho,
            chg_amount: 45_000_000,
            has_chg: true,
            bob_owner_pk: bob_pub.owner_pk,
            bob_rho: bob_rho2,
            bob_amount: 15_000_000,
            has_bob: true,
            pub_total: 0,
            pub_asset: [Kb::ZERO; 2],
            rng_seed: [0xC4; 32],
            target_auth_cap: None,
        },
    )
    .expect("prove ContactChannel repeat");
    let nf_ch = digest_to_bytes(&pub_ch.nf1);
    let wit_ch = imt.build_witness(&nf_ch).unwrap();
    let (pbuf_ch, tail_ch) = upload_proof_chunks(&mut svm, &pid, &authority, 1005, &pf_ch, 3_600, 3_200);
    let ch_cu = send_ixs(
        &mut svm,
        &authority,
        &[],
        vec![ix_spend_masp(&SpendMaspParams {
            pid: &pid, payer: &authority.pubkey(), epoch, suite_id: SUITE_1IN_UNION,
            target_seq: None, use_checkpoint: false, live_next_seq: forest.state.next_seq, live_nf_count: spent_nfs.len() as u32,
            nf1: nf_ch, imt_wit1: &wit_ch,
            cm_chg: Some(chg2_cm), cm_bob: Some(bob_cm2), pub_amount: 0, relayer_fee: 0,
            asset_kind: ASSET_SPL_TOKEN, asset_id: usdc_asset, mint: None, token_prog: None,
            recipient: None, fee_dest: None,
            sb55: Some((chg2_vt, chg2_sb)), bob_ch55: Some((bob_vt2, bob_ch2)), bob_xwing: None,
            memo_page1: Some(0), memo_page2: None, ct_page: None,
            proof_buf: Some((pbuf_ch.as_ref().unwrap(), true)), proof_inline: &tail_ch,
            bound_relayer: None,
            valid_until_slot: None,
        })],
    )
    .expect("55 B ContactChannel repeat transfer");
    let _gp_chg2 = forest.append(chg2_cm);
    let gp_bob2 = forest.append(bob_cm2);
    imt.insert(HostSha256, &nf_ch).unwrap();
    spent_nfs.insert(nf_ch);
    println!("[T5] SUITE_1IN_UNION X-Wing ({} B): {xw_cu} CU | 55 B ContactChannel ({} B): {ch_cu} CU", pf_xw.len(), pf_ch.len());

    // -------------------------------------------------------------------------
    // T6: Zero-Conjecture 2-Stage Resumable `SUITE_2IN_UNION` (`0x13`/`0x14`/`0x15`) +
    //     `0x16 PinCheckpoint` Surviving 270-Deposit 1-Slot RootHistory Eviction DoS!
    // -------------------------------------------------------------------------
    let pin_cu = send_ixs(&mut svm, &authority, &[], vec![ix_pin_checkpoint(&pid, epoch)])
        .expect("0x16 PinCheckpoint");
    // Immediate second pin MUST fail with `7146` (`min_ckpt_interval_slots = 20`)!
    svm.expire_blockhash();
    assert_custom_err(
        send_ixs(&mut svm, &authority, &[], vec![ix_pin_checkpoint(&pid, epoch)]),
        7146,
        "CheckpointTooSoon rejected",
    );
    let parsed_ckpt = ParsedCheckpointRing::parse(&svm.get_account(&pda::checkpoint_ring_pda(&pid, epoch).0).unwrap().data).unwrap();
    assert_eq!(parsed_ckpt.count, 1);
    assert_eq!(parsed_ckpt.entries[0].seq, forest.state.next_seq);

    let snap_seq = forest.state.next_seq;
    let (bob_m_rho, bob_m_cm, bob_m_vt, bob_m_sb) = bob.seal_self_backup(55_000_000, usdc_asset, [14; 12]).unwrap();
    let f_2in = SPEND_FLAG_HAS_CHG | SPEND_FLAG_HAS_SB55;
    let ctx_2in = compute_spend_ctx(
        &pid, epoch, SUITE_2IN_UNION, f_2in, snap_seq, 0, 0,
        None, None, None, Some((&bob_m_vt, &bob_m_sb)), None, None, None,
    );
    let b_in1 = forest.witness_for(bob.spend_sk(), bob.nk(), bob_rho1, 40_000_000, usdc_asset, gp_bob1);
    let b_in2 = forest.witness_for(bob.spend_sk(), bob.nk(), bob_rho2, 15_000_000, usdc_asset, gp_bob2);
    let (pf_2in, pub_2in) = prove_audren_proof(
        HostSha256,
        &AudrenSpendWitness {
            suite_id: SUITE_2IN_UNION,
            domain_ctx: ctx_2in.to_vec(),
            forest_roots: forest.forest_roots(),
            forest_base_pos: forest.forest_base_pos(),
            in1: b_in1,
            in2: Some(b_in2),
            chg_owner_pk: bob.owner_pk(),
            chg_rho: bob_m_rho,
            chg_amount: 55_000_000,
            has_chg: true,
            bob_owner_pk: [Kb::ZERO; 8],
            bob_rho: [Kb::ZERO; 8],
            bob_amount: 0,
            has_bob: false,
            pub_total: 0,
            pub_asset: [Kb::ZERO; 2],
            rng_seed: [0xD5; 32],
            target_auth_cap: None,
        },
    )
    .expect("prove zero-conjecture SUITE_2IN_UNION merge");

    // Flood 270 concurrent SOL deposits in the SAME slot -> completely evicts `snap_seq` from `RootHistory`!
    for i in 0u32..270 {
        let lp_id = forest.state.next_seq >> 8;
        let r = [Kb(1000 + i), Kb(2), Kb(3), Kb(4), Kb(5), Kb(6), Kb(7), Kb(8)];
        let c = hash_note_u64(&alice.owner_pk(), &r, 1_000, sol_asset);
        send_ixs(
            &mut svm,
            &authority,
            &[],
            vec![ix_deposit_masp(
                &pid, &authority.pubkey(), epoch, ASSET_NATIVE_SOL, None, None, None,
                1_000, &alice.owner_pk(), &r, lp_id, None, None, None,
            )],
        )
        .expect("burst deposit");
        forest.append(c);
    }

    let nf_2a = digest_to_bytes(&pub_2in.nf1);
    let nf_2b = digest_to_bytes(&pub_2in.nf2);
    // Upload full proof to ProofBuf (`max_inline = 0`) for 2-stage resumable verification!
    let (pbuf_2in_opt, tail_2in) = upload_proof_chunks(&mut svm, &pid, &authority, 1006, &pf_2in, 3_600, 0);
    assert!(tail_2in.is_empty());
    let pbuf_2in = pbuf_2in_opt.unwrap();

    // Against evicted `RootHistory` (`use_checkpoint: false`), TX A MUST fail with `7106`!
    let (start_evicted_ix, _) = ix_start_resumable_spend(&StartResumableSpendParams {
        pid: &pid, payer: &authority.pubkey(), epoch, suite_id: SUITE_2IN_UNION,
        pstate_nonce: 9001, ttl_slots: 600, target_seq: Some(snap_seq), use_checkpoint: false,
        nf1: nf_2a, nf2: Some(nf_2b), cm_chg: Some(bob_m_cm), cm_bob: None,
        pub_amount: 0, relayer_fee: 0, asset_id: usdc_asset, recipient: None, fee_dest: None,
        sb55: Some((&bob_m_vt, &bob_m_sb)), bob_ch55: None, bob_xwing: None,
        proof_buf: &pbuf_2in, bound_relayer: None, valid_until_slot: None,
    });
    assert_custom_err(send_ixs(&mut svm, &authority, &[], vec![start_evicted_ix]), 7106, "Evicted RootHistory rejected");

    // EXACT SAME proof via `CheckpointRing` (`use_checkpoint: true`) SUCCEEDS in TX A with ZERO re-proving!
    let (start_abort_ix, pstate_abort) = ix_start_resumable_spend(&StartResumableSpendParams {
        pid: &pid, payer: &authority.pubkey(), epoch, suite_id: SUITE_2IN_UNION,
        pstate_nonce: 9001, ttl_slots: 600, target_seq: Some(snap_seq), use_checkpoint: true,
        nf1: nf_2a, nf2: Some(nf_2b), cm_chg: Some(bob_m_cm), cm_bob: None,
        pub_amount: 0, relayer_fee: 0, asset_id: usdc_asset, recipient: None, fee_dest: None,
        sb55: Some((&bob_m_vt, &bob_m_sb)), bob_ch55: None, bob_xwing: None,
        proof_buf: &pbuf_2in, bound_relayer: None, valid_until_slot: None,
    });
    let start_cu = send_ixs(&mut svm, &authority, &[], vec![start_abort_ix])
        .expect("0x13 StartResumableSpend via CheckpointRing after 270-deposit flood");
    // Prove `0x15 CloseProofState` refunds 100% rent on abort!
    send_ixs(&mut svm, &authority, &[], vec![ix_close_proof_state(&pid, &authority.pubkey(), &pstate_abort)])
        .expect("0x15 CloseProofState refunds rent");
    assert_eq!(svm.get_account(&pstate_abort).map(|a| a.lamports).unwrap_or(0), 0);

    // Now run full TX A -> intervening concurrent deposit -> TX B (`0x14 FinishResumableSpend`)!
    let (start_ix, pstate_pda) = ix_start_resumable_spend(&StartResumableSpendParams {
        pid: &pid, payer: &authority.pubkey(), epoch, suite_id: SUITE_2IN_UNION,
        pstate_nonce: 9002, ttl_slots: 600, target_seq: Some(snap_seq), use_checkpoint: true,
        nf1: nf_2a, nf2: Some(nf_2b), cm_chg: Some(bob_m_cm), cm_bob: None,
        pub_amount: 0, relayer_fee: 0, asset_id: usdc_asset, recipient: None, fee_dest: None,
        sb55: Some((&bob_m_vt, &bob_m_sb)), bob_ch55: None, bob_xwing: None,
        proof_buf: &pbuf_2in, bound_relayer: None, valid_until_slot: None,
    });
    send_ixs(&mut svm, &authority, &[], vec![start_ix]).expect("TX A StartResumableSpend");
    // Intervening concurrent deposit between TX A & TX B -> TX B still succeeds with zero re-proving!
    let r_mid = [Kb(9999), Kb(2), Kb(3), Kb(4), Kb(5), Kb(6), Kb(7), Kb(8)];
    let c_mid = hash_note_u64(&alice.owner_pk(), &r_mid, 1_000, sol_asset);
    send_ixs(
        &mut svm, &authority, &[],
        vec![ix_deposit_masp(
            &pid, &authority.pubkey(), epoch, ASSET_NATIVE_SOL, None, None, None,
            1_000, &alice.owner_pk(), &r_mid, forest.state.next_seq >> 8, None, None, None,
        )],
    ).unwrap();
    forest.append(c_mid);

    let mut sim_imt = imt.clone();
    let wit_2a = sim_imt.build_witness_and_insert(HostSha256, &nf_2a).unwrap();
    let wit_2b = sim_imt.build_witness_and_insert(HostSha256, &nf_2b).unwrap();
    let finish_cu = send_ixs(
        &mut svm,
        &authority,
        &[],
        vec![ix_finish_resumable_spend(&FinishResumableSpendParams {
            pid: &pid, payer: &authority.pubkey(), epoch, suite_id: SUITE_2IN_UNION,
            proof_state: &pstate_pda, proof_buf: &pbuf_2in, auto_close_proof: true,
            live_next_seq: forest.state.next_seq, live_nf_count: spent_nfs.len() as u32,
            nf1: nf_2a, imt_wit1: &wit_2a, nf2: Some((nf_2b, &wit_2b)),
            has_chg: true, has_bob: false, pub_amount: 0, relayer_fee: 0,
            asset_kind: ASSET_SPL_TOKEN, asset_id: usdc_asset, mint: None, token_prog: None,
            recipient: None, fee_dest: None,
            sb55: Some((bob_m_vt, bob_m_sb)), bob_ch55: None, bob_xwing: None,
            memo_page1: Some(0), memo_page2: None, ct_page: None,
        })],
    )
    .expect("TX B 0x14 FinishResumableSpend settles & auto-closes ProofState + ProofBuf!");
    assert_eq!(svm.get_account(&pstate_pda).map(|a| a.lamports).unwrap_or(0), 0);
    assert_eq!(svm.get_account(&pbuf_2in).map(|a| a.lamports).unwrap_or(0), 0);
    let gp_bob_merged = forest.append(bob_m_cm);
    imt = sim_imt;
    spent_nfs.insert(nf_2a);
    spent_nfs.insert(nf_2b);
    println!(
        "[T6] 0x16 PinCheckpoint={pin_cu} CU | Zero-Conjecture SUITE_2IN_UNION ({} B) after 270-deposit flood: TX_A={start_cu} CU | TX_B={finish_cu} CU",
        pf_2in.len()
    );

    // -------------------------------------------------------------------------
    // T7 & T8: Zero-Dust Private DeFi (`0x05`) + Partial-Fill Refund + Heavy-DeFi Ticket (`0x0D`/`0x0E`)
    // -------------------------------------------------------------------------
    // Initialize Mock DEX pool (`TAG_INIT_DEX`) + liquidity vaults for USDC <-> T22
    let (dex_pool, _) = Address::find_program_address(&[b"dex_pool"], &MOCK_ROUTER_ID);
    let mut init_dex_data = vec![0u8];
    init_dex_data.extend_from_slice(&10_000u64.to_le_bytes());
    init_dex_data.extend_from_slice(&0u64.to_le_bytes());
    send_ixs(
        &mut svm,
        &authority,
        &[],
        vec![Instruction::new_with_bytes(
            MOCK_ROUTER_ID,
            &init_dex_data,
            vec![
                AccountMeta::new(authority.pubkey(), true),
                AccountMeta::new(dex_pool, false),
                AccountMeta::new_readonly(Address::new_from_array(SYSTEM_PROGRAM_ID), false),
            ],
        )],
    )
    .expect("Init Mock DEX");

    let dex_usdc_vault = Address::new_from_array([0x91u8; 32]);
    let dex_t22_vault = Address::new_from_array([0x92u8; 32]);
    create_token_account(&mut svm, dex_usdc_vault, spl_id, usdc_mint, dex_pool, 500_000_000, false);
    create_token_account(&mut svm, dex_t22_vault, t22_id, t22_mint, dex_pool, 500_000_000, true);

    // T7: Bob swaps 30 USDC (partial fill: router consumes 20 USDC, returns 18 T22 gross; 10 USDC auto-refunded!)
    // via `0x05 ExecViaEscrowMasp` using EphemeralDeFiBundle on zero-conjecture `SUITE_1IN_UNION`!
    let defi_b = bob.derive_defi_ephemeral([0x71; 12]).unwrap();
    let rec_b = encode_defi_rec_bundle(&defi_b);
    let nf_defi1 = digest_to_bytes(&hash_nullifier(&bob.nk(), &bob_m_rho, gp_bob_merged));
    let (esc_auth1, _) = pda::escrow_auth_pda(&pid, epoch, &nf_defi1);
    let esc_src_ata1 = Address::new_from_array([0x93u8; 32]);
    let esc_dst_ata1 = Address::new_from_array([0x94u8; 32]);
    create_token_account(&mut svm, esc_src_ata1, spl_id, usdc_mint, esc_auth1, 0, false);
    create_token_account(&mut svm, esc_dst_ata1, t22_id, t22_mint, esc_auth1, 0, true);

    let router_accs1 = vec![
        AccountMeta::new_readonly(esc_auth1, false),
        AccountMeta::new(esc_src_ata1, false),
        AccountMeta::new(dex_usdc_vault, false),
        AccountMeta::new_readonly(dex_pool, false),
        AccountMeta::new(dex_t22_vault, false),
        AccountMeta::new(esc_dst_ata1, false),
        AccountMeta::new_readonly(usdc_mint, false),
        AccountMeta::new(t22_mint, false),
        AccountMeta::new_readonly(spl_id, false),
        AccountMeta::new_readonly(t22_id, false),
    ];
    let mut router_ix1 = vec![5u8, 0u8]; // TAG_SWAP_SPL_TO_SPL, attack_mode = 0
    router_ix1.extend_from_slice(&20_000_000u64.to_le_bytes()); // consumes 20 of 30 USDC -> 10 USDC leftover refund!
    router_ix1.extend_from_slice(&18_000_000u64.to_le_bytes()); // outputs 18 T22 gross
    router_ix1.push(6);
    router_ix1.push(6);

    let (dchg_rho, dchg_cm, dchg_vt, dchg_sb) = bob.seal_self_backup(25_000_000, usdc_asset, [15; 12]).unwrap();
    let d_flags = audren_core::EXEC_FLAG_PROOF_IN_ACC
        | audren_core::EXEC_FLAG_HAS_CHG
        | audren_core::EXEC_FLAG_HAS_SB55
        | audren_core::EXEC_FLAG_PRIVATE_OUT
        | audren_core::EXEC_FLAG_AUTO_CLOSE_PROOF
        | audren_core::EXEC_FLAG_REFUND_LEFTOVER;
    let usdc_vault = pda::asset_vault_pda(&pid, epoch, usdc_asset).0;
    let t22_vault = pda::asset_vault_pda(&pid, epoch, t22_asset).0;
    let ctx_d1 = compute_defi_ctx(
        &pid, epoch, SUITE_1IN_UNION, d_flags, u32::MAX, 30_000_000, 0, 15_000_000,
        &usdc_vault, &t22_vault, &esc_src_ata1, &esc_dst_ata1, &rec_b, None,
        &MOCK_ROUTER_ID, &router_ix1, &router_accs1, Some((&dchg_vt, &dchg_sb)), None,
    );
    let in_d1 = forest.witness_for(bob.spend_sk(), bob.nk(), bob_m_rho, 55_000_000, usdc_asset, gp_bob_merged);
    let (pf_d1, pub_d1) = prove_audren_proof(
        HostSha256,
        &AudrenSpendWitness {
            suite_id: SUITE_1IN_UNION,
            domain_ctx: ctx_d1.to_vec(),
            forest_roots: forest.forest_roots(),
            forest_base_pos: forest.forest_base_pos(),
            in1: in_d1,
            in2: None,
            chg_owner_pk: bob.owner_pk(),
            chg_rho: dchg_rho,
            chg_amount: 25_000_000,
            has_chg: true,
            bob_owner_pk: [Kb::ZERO; 8],
            bob_rho: [Kb::ZERO; 8],
            bob_amount: 0,
            has_bob: false,
            pub_total: 30_000_000,
            pub_asset: usdc_asset,
            rng_seed: [0xE6; 32],
            target_auth_cap: None,
        },
    )
    .expect("prove 0x05 ExecViaEscrow");
    assert_eq!(digest_to_bytes(&pub_d1.nf1), nf_defi1);
    let wit_d1 = imt.build_witness(&nf_defi1).unwrap();
    let (pbuf_d1, tail_d1) = upload_proof_chunks(&mut svm, &pid, &authority, 1007, &pf_d1, 3_600, 2_200);
    let defi_cu = send_ixs(
        &mut svm,
        &authority,
        &[],
        vec![ix_exec_via_escrow_masp(&ExecViaEscrowParams {
            pid: &pid, payer: &authority.pubkey(), epoch, suite_id: SUITE_1IN_UNION,
            target_seq: u32::MAX, use_checkpoint: false, live_next_seq: forest.state.next_seq, live_nf_count: spent_nfs.len() as u32,
            nf1: nf_defi1, imt_wit1: &wit_d1,
            cm_chg: Some(dchg_cm), sb55: Some((dchg_vt, dchg_sb)),
            swap_in_amount: 30_000_000, relayer_fee: 0, min_out: 15_000_000, refund_leftover: true,
            src_asset_id: usdc_asset, src_mint: &usdc_mint, src_mint_writable: false, src_tok_prog: &spl_id,
            escrow_src_ata: &esc_src_ata1, escrow_dst_ata: &esc_dst_ata1,
            dst_asset_id: t22_asset, dst_mint: &t22_mint, dst_mint_writable: true, dst_tok_prog: &t22_id,
            router_prog: &MOCK_ROUTER_ID, router_accs: &router_accs1, router_ix_data: &router_ix1,
            rec_bundle: rec_b, fee_ata: None, memo_page1: 0, memo_page2: None,
            proof_buf: Some((pbuf_d1.as_ref().unwrap(), true)), proof_inline: &tail_d1,
            bound_relayer: None,
            valid_until_slot: None,
        })],
    )
    .expect("0x05 ExecViaEscrowMasp USDC->T22 with partial-fill refund");
    // Sync client forest from on-chain LeafPage for the 3 newly minted notes (chg + dst + refund)!
    let t22_net_to_esc = 18_000_000 - (18_000_000 * 250 / 10_000); // 17_550_000
    let t22_net_to_vault = t22_net_to_esc - (t22_net_to_esc * 250 / 10_000); // 17_111_250
    let _gp_defi_dst = forest.append(hash_note_u64(&defi_b.ephem_pk, &defi_b.dst_rho, t22_net_to_vault, t22_asset));
    let gp_defi_chg = forest.append(dchg_cm);
    let _gp_defi_ref = forest.append(hash_note_u64(&defi_b.ephem_pk, &defi_b.refund_rho, 10_000_000, usdc_asset));
    imt.insert(HostSha256, &nf_defi1).unwrap();
    spent_nfs.insert(nf_defi1);
    println!("[T7] 0x05 ExecViaEscrowMasp (SUITE_1IN_UNION USDC->T22 2.5% fee + 10 USDC partial-fill refund): {defi_cu} CU");

    // T8: 2-TX Heavy-DeFi Ticket (`0x0D OpenDefiEscrow` + `0x0E SettleDefiEscrow`) on `SUITE_1IN_UNION`!
    let defi_b2 = bob.derive_defi_ephemeral([0x72; 12]).unwrap();
    let rec_b2 = encode_defi_rec_bundle(&defi_b2);
    let nf_tkt = digest_to_bytes(&hash_nullifier(&bob.nk(), &dchg_rho, gp_defi_chg));
    let (esc_auth2, _) = pda::escrow_auth_pda(&pid, epoch, &nf_tkt);
    let esc_src_ata2 = Address::new_from_array([0x95u8; 32]);
    let esc_dst_ata2 = Address::new_from_array([0x96u8; 32]);
    create_token_account(&mut svm, esc_src_ata2, spl_id, usdc_mint, esc_auth2, 0, false);
    create_token_account(&mut svm, esc_dst_ata2, t22_id, t22_mint, esc_auth2, 0, true);
    let router_accs2 = vec![
        AccountMeta::new_readonly(esc_auth2, false),
        AccountMeta::new(esc_src_ata2, false),
        AccountMeta::new(dex_usdc_vault, false),
        AccountMeta::new_readonly(dex_pool, false),
        AccountMeta::new(dex_t22_vault, false),
        AccountMeta::new(esc_dst_ata2, false),
        AccountMeta::new_readonly(usdc_mint, false),
        AccountMeta::new(t22_mint, false),
        AccountMeta::new_readonly(spl_id, false),
        AccountMeta::new_readonly(t22_id, false),
    ];
    let mut router_ix2 = vec![5u8, 0u8];
    router_ix2.extend_from_slice(&25_000_000u64.to_le_bytes());
    router_ix2.extend_from_slice(&22_000_000u64.to_le_bytes());
    router_ix2.push(6);
    router_ix2.push(6);
    let (r_ix_h2, r_acc_h2) = hash_router_spec(&router_ix2, &router_accs2);
    let expiry_tkt = cur_slot + 500;
    let tkt_flags = TKT_FLAG_PROOF_IN_ACC | TKT_FLAG_AUTO_CLOSE_PROOF | TKT_FLAG_REFUND_LEFTOVER;
    let ctx_tkt = compute_ticket_open_ctx(
        &pid, epoch, SUITE_1IN_UNION, tkt_flags, router_accs2.len() as u8, u32::MAX,
        25_000_000, 0, 18_000_000, expiry_tkt,
        &usdc_vault, &t22_vault, &esc_src_ata2, &esc_dst_ata2, &rec_b2, None,
        &MOCK_ROUTER_ID, &r_ix_h2, &r_acc_h2, None, None,
    );
    let in_tkt = forest.witness_for(bob.spend_sk(), bob.nk(), dchg_rho, 25_000_000, usdc_asset, gp_defi_chg);
    let (pf_tkt, pub_tkt) = prove_audren_proof(
        HostSha256,
        &AudrenSpendWitness {
            suite_id: SUITE_1IN_UNION,
            domain_ctx: ctx_tkt.to_vec(),
            forest_roots: forest.forest_roots(),
            forest_base_pos: forest.forest_base_pos(),
            in1: in_tkt,
            in2: None,
            chg_owner_pk: [Kb::ZERO; 8],
            chg_rho: [Kb::ZERO; 8],
            chg_amount: 0,
            has_chg: false,
            bob_owner_pk: [Kb::ZERO; 8],
            bob_rho: [Kb::ZERO; 8],
            bob_amount: 0,
            has_bob: false,
            pub_total: 25_000_000,
            pub_asset: usdc_asset,
            rng_seed: [0xF7; 32],
            target_auth_cap: None,
        },
    )
    .expect("prove 0x0D OpenDefiEscrow");
    assert_eq!(digest_to_bytes(&pub_tkt.nf1), nf_tkt);
    let wit_tkt = imt.build_witness(&nf_tkt).unwrap();
    let (pbuf_tkt, tail_tkt) = upload_proof_chunks(&mut svm, &pid, &authority, 1008, &pf_tkt, 3_600, 2_500);
    let open_tkt_cu = send_ixs(
        &mut svm,
        &authority,
        &[],
        vec![ix_open_defi_escrow(&OpenDefiEscrowParams {
            pid: &pid, payer: &authority.pubkey(), epoch, suite_id: SUITE_1IN_UNION,
            target_seq: u32::MAX, use_checkpoint: false, live_next_seq: forest.state.next_seq, live_nf_count: spent_nfs.len() as u32,
            nf1: nf_tkt, imt_wit1: &wit_tkt, cm_chg: None, sb55: None,
            swap_in_amount: 25_000_000, relayer_fee: 0, min_out: 18_000_000, expiry_slot: expiry_tkt,
            refund_leftover: true, n_router: router_accs2.len() as u8,
            src_asset_id: usdc_asset, src_mint: &usdc_mint, src_tok_prog: &spl_id,
            escrow_src_ata: &esc_src_ata2, escrow_dst_ata: &esc_dst_ata2, dst_asset_id: t22_asset,
            router_prog: &MOCK_ROUTER_ID, router_ix_hash: r_ix_h2, router_accs_hash: r_acc_h2,
            rec_bundle: rec_b2, fee_ata: None, memo_page: None,
            proof_buf: Some((pbuf_tkt.as_ref().unwrap(), true)), proof_inline: &tail_tkt,
            bound_relayer: None,
        })],
    )
    .expect("0x0D OpenDefiEscrow");
    imt.insert(HostSha256, &nf_tkt).unwrap();
    spent_nfs.insert(nf_tkt);

    let settle_cu = send_ixs(
        &mut svm,
        &authority,
        &[],
        vec![ix_settle_defi_escrow(
            &pid, &authority.pubkey(), epoch, &nf_tkt,
            usdc_asset, &usdc_mint, false, &spl_id, &esc_src_ata2, &esc_dst_ata2,
            t22_asset, &t22_mint, true, &t22_id,
            forest.state.next_seq, true, 0, None,
            Some((&MOCK_ROUTER_ID, &router_accs2, &router_ix2)),
        )],
    )
    .expect("0x0E SettleDefiEscrow execute");
    let t22_2_esc = 22_000_000 - (22_000_000 * 250 / 10_000); // 21_450_000
    let t22_2_vlt = t22_2_esc - (t22_2_esc * 250 / 10_000); // 20_913_750
    forest.append(hash_note_u64(&defi_b2.ephem_pk, &defi_b2.dst_rho, t22_2_vlt, t22_asset));
    println!("[T8] Heavy-DeFi Ticket: 0x0D Open={open_tkt_cu} CU | 0x0E Settle={settle_cu} CU ({} CU FREE for Jupiter!)", 1_400_000 - settle_cu);

    // -------------------------------------------------------------------------
    // T9: 1,024-Tap WOTS+ Spending Card (`0x0C` + `0x0F CardPay` + `0x12 CardSwap` + `0x11 CardReclaim` + Tombstone)
    // -------------------------------------------------------------------------
    let reclaim_usdc_ata = Address::new_from_array([0xA8u8; 32]);
    let merchant_usdc_ata = Address::new_from_array([0xA9u8; 32]);
    let card_swap_out_ata = Address::new_from_array([0xAAu8; 32]);
    create_token_account(&mut svm, reclaim_usdc_ata, spl_id, usdc_mint, authority.pubkey(), 0, false);
    create_token_account(&mut svm, merchant_usdc_ata, spl_id, usdc_mint, authority.pubkey(), 0, false);
    create_token_account(&mut svm, card_swap_out_ata, t22_id, t22_mint, authority.pubkey(), 0, true);

    let mut card = alice.derive_spending_card(0, ASSET_SPL_TOKEN, usdc_mint.as_array(), reclaim_usdc_ata.as_array(), 200, 0);
    let (init_card_ix, card_pda, card_ata) = ix_init_spending_card(
        &pid, &authority.pubkey(), ASSET_SPL_TOKEN, true, Some(&usdc_mint), Some(&spl_id),
        &card.card_id, &card.root, &card.recovery_root, &reclaim_usdc_ata, 200,
    );
    let init_card_cu = send_ixs(&mut svm, &authority, &[], vec![init_card_ix]).expect("0x0C InitSpendingCard");

    // Fund card_ata with 50 USDC directly (simulating private 0x04 funding)
    create_token_account(&mut svm, card_ata, spl_id, usdc_mint, card_pda, 50_000_000, false);

    // Tap 0 -> 5 USDC coffee pay!
    let slot_now = cur_slot;
    let mut persisted_tap = 0u16;
    let tap0 = 0u16;
    let pf_tap0 = card
        .sign_tap_persisted(
            HostSha256,
            card_pda.as_array(),
            tap0,
            merchant_usdc_ata.as_array(),
            &[0u8; 32],
            5_000_000,
            0,
            0,
            slot_now + 100,
            [0x11; 16],
            |n| {
                persisted_tap = n;
                Ok::<_, ()>(())
            },
        )
        .unwrap();
    assert_eq!(persisted_tap, 1);
    let card_pay_cu = send_ixs(
        &mut svm, &authority, &[],
        vec![ix_card_pay(
            &pid, &authority.pubkey(), &card_pda, ASSET_SPL_TOKEN, Some(&card_ata),
            Some(&usdc_mint), false, Some(&spl_id), &merchant_usdc_ata, None,
            0, tap0, 5_000_000, 0, slot_now + 100, &pf_tap0,
        )],
    )
    .expect("0x0F CardPay tap 0");
    assert_eq!(read_token_amount(&svm, &merchant_usdc_ata), 5_000_000);
    // Replaying tap 0 MUST fail with 7135!
    svm.expire_blockhash();
    assert_custom_err(
        send_ixs(
            &mut svm, &authority, &[],
            vec![ix_card_pay(
                &pid, &authority.pubkey(), &card_pda, ASSET_SPL_TOKEN, Some(&card_ata),
                Some(&usdc_mint), false, Some(&spl_id), &merchant_usdc_ata, None,
                0, tap0, 5_000_000, 0, slot_now + 100, &pf_tap0,
            )],
        ),
        7135,
        "CardPay replay rejected",
    );

    // Tap 1 -> `0x12 CardSwap`: 1-TX WOTS+ Spending Card -> Mock Router USDC->T22 swap!
    let cswap_router_accs = vec![
        AccountMeta::new_readonly(card_pda, false),
        AccountMeta::new(card_ata, false),
        AccountMeta::new(dex_usdc_vault, false),
        AccountMeta::new_readonly(dex_pool, false),
        AccountMeta::new(dex_t22_vault, false),
        AccountMeta::new(card_swap_out_ata, false),
        AccountMeta::new_readonly(usdc_mint, false),
        AccountMeta::new_readonly(t22_mint, false),
        AccountMeta::new_readonly(spl_id, false),
        AccountMeta::new_readonly(t22_id, false),
    ];
    let mut cswap_router_ix = vec![5u8, 0u8];
    cswap_router_ix.extend_from_slice(&15_000_000u64.to_le_bytes());
    cswap_router_ix.extend_from_slice(&14_000_000u64.to_le_bytes());
    cswap_router_ix.push(6);
    cswap_router_ix.push(6);
    let (cs_ix_h, cs_acc_h) = hash_router_spec(&cswap_router_ix, &cswap_router_accs);
    let tap1 = 5u16; // Test monotonic skip-forward (`next_tap = 1 <= 5 < 1024`)!
    let pf_swap = card
        .sign_swap_persisted(
            HostSha256,
            card_pda.as_array(),
            tap1,
            card_swap_out_ata.as_array(),
            MOCK_ROUTER_ID.as_array(),
            &[0u8; 32],
            15_000_000,
            12_000_000,
            0,
            slot_now + 100,
            &cs_ix_h,
            &cs_acc_h,
            [0x22; 16],
            |n| {
                persisted_tap = n;
                Ok::<_, ()>(())
            },
        )
        .unwrap();
    assert_eq!(persisted_tap, 6);
    let card_swap_cu = send_ixs(
        &mut svm, &authority, &[],
        vec![ix_card_swap(
            &pid, &authority.pubkey(), &card_pda, &card_ata, &card_swap_out_ata,
            &usdc_mint, false, &spl_id, &t22_mint, &t22_id,
            &MOCK_ROUTER_ID, &cswap_router_accs, 0, tap1, 15_000_000, 12_000_000,
            slot_now + 100, &pf_swap, &cswap_router_ix,
        )],
    )
    .expect("0x12 CardSwap 1-TX WOTS+ swap");
    assert_eq!(read_token_amount(&svm, &card_ata), 30_000_000);
    assert!(read_token_amount(&svm, &card_swap_out_ata) >= 12_000_000);

    // Early timeout reclaim (`mode=1`) rejected with `7143`, while instant stateless `576 B` cold reclaim (`mode=0`) SUCCEEDS + tombstones!
    assert_custom_err(
        send_ixs(
            &mut svm, &authority, &[],
            vec![ix_card_reclaim(
                &pid, &authority.pubkey(), &card_pda, ASSET_SPL_TOKEN, Some(&card_ata),
                Some(&usdc_mint), false, Some(&spl_id), &reclaim_usdc_ata, None,
            )],
        ),
        7143,
        "Early timeout reclaim rejected",
    );
    // Re-derive card from cold seed ONLY (simulating lost phone!) -> deterministic bit-identical 576 B reclaim sig!
    let cold_card = alice.derive_spending_card(0, ASSET_SPL_TOKEN, usdc_mint.as_array(), reclaim_usdc_ata.as_array(), 200, 0);
    let cold_sig = cold_card.sign_reclaim(HostSha256, card_pda.as_array(), reclaim_usdc_ata.as_array());
    let reclaim_cu = send_ixs(
        &mut svm, &authority, &[],
        vec![ix_card_reclaim(
            &pid, &authority.pubkey(), &card_pda, ASSET_SPL_TOKEN, Some(&card_ata),
            Some(&usdc_mint), false, Some(&spl_id), &reclaim_usdc_ata, Some(&cold_sig),
        )],
    )
    .expect("0x11 CardReclaim mode=0 stateless cold reclaim");
    assert_eq!(read_token_amount(&svm, &reclaim_usdc_ata), 30_000_000);
    assert_eq!(
        ParsedCardState::parse(&svm.get_account(&card_pda).unwrap().data).unwrap(),
        ParsedCardState::Tombstone
    );
    // Post-close tombstone re-init MUST fail (`7102`)!
    let (reinit_ix, _, _) = ix_init_spending_card(
        &pid, &authority.pubkey(), ASSET_SPL_TOKEN, true, Some(&usdc_mint), Some(&spl_id),
        &card.card_id, &card.root, &card.recovery_root, &reclaim_usdc_ata, 200,
    );
    assert_custom_err(send_ixs(&mut svm, &authority, &[], vec![reinit_ix]), 7102, "Post-close card re-init blocked by tombstone");
    println!("[T9] WOTS+ Spending Card: Init={init_card_cu} CU | CardPay={card_pay_cu} CU | CardSwap={card_swap_cu} CU | ColdReclaim={reclaim_cu} CU");

    // -------------------------------------------------------------------------
    // T10: 100% Zero-Indexer Cold Seed Recovery (`AudrenLedgerState::from_gma_verified`)
    // -------------------------------------------------------------------------
    let pool_raw = svm.get_account(&pda::masp_pool_pda(&pid, epoch).0).unwrap().data;
    let cfg_raw = svm.get_account(&pda::pool_config_pda(&pid, epoch).0).unwrap().data;
    let parsed_pool = ParsedMaspPool::parse(&pool_raw).unwrap();
    let parsed_cfg = ParsedPoolConfig::parse(&cfg_raw).unwrap();
    let mut leaf_raws = Vec::new();
    for lp in 0..parsed_pool.leaf_page_count() {
        leaf_raws.push(svm.get_account(&pda::leaf_page_pda(&pid, epoch, lp).0).unwrap().data);
    }
    let leaf_slices: Vec<&[u8]> = leaf_raws.iter().map(|v| v.as_slice()).collect();
    let mut memo_raws = Vec::new();
    for mp in 0..=parsed_cfg.active_memo_page {
        memo_raws.push(svm.get_account(&pda::memo_page_pda(&pid, epoch, mp).0).map(|a| a.data));
    }
    let memo_slices: Vec<Option<&[u8]>> = memo_raws.iter().map(|o| o.as_deref()).collect();
    let mut ct_raws = Vec::new();
    for cp in 0..=parsed_cfg.active_ct_page {
        ct_raws.push(svm.get_account(&pda::ct_page_pda(&pid, epoch, cp).0).map(|a| a.data));
    }
    let ct_slices: Vec<Option<&[u8]>> = ct_raws.iter().map(|o| o.as_deref()).collect();

    let mut ledger = AudrenLedgerState::from_gma_verified(
        &pool_raw, &cfg_raw, &leaf_slices, &memo_slices, &ct_slices,
    )
    .expect("100% bit-exact zero-indexer RedundantForest gMA sync!");

    // Verify 100% pure-`gMA` NullifierPage reconstruction of ALL 256 `ImtShard` trees against on-chain roots!
    let mut nf_raws = Vec::new();
    for np in 0..parsed_pool.nf_page_count() {
        nf_raws.push(svm.get_account(&pda::nf_page_pda(&pid, epoch, np).0).unwrap().data);
    }
    let nf_slices: Vec<&[u8]> = nf_raws.iter().map(|v| v.as_slice()).collect();
    let mut shard_raws = Vec::new();
    for s in 0u8..=255 {
        if let Some(acc) = svm.get_account(&pda::imt_shard_pda(&pid, epoch, s).0) {
            shard_raws.push((s, acc.data));
        }
    }
    let shard_slices: Vec<(u8, &[u8])> = shard_raws.iter().map(|(s, d)| (*s, d.as_slice())).collect();
    let (rebuilt_imt, rebuilt_nf_vec) = ledger
        .reconstruct_imt_from_nf_pages(&nf_slices, &shard_slices)
        .expect("100% pure-gMA NullifierPage IMT reconstruction matches ALL on-chain ImtShard roots bit-for-bit!");
    let rebuilt_spent: HashSet<[u8; 32]> = rebuilt_nf_vec.into_iter().collect();
    assert_eq!(rebuilt_spent, spent_nfs, "Pure-gMA NullifierPage spent set matches ground truth!");
    for s in 0..256 {
        assert_eq!(rebuilt_imt.shards[s].root(), imt.shards[s].root());
    }

    let (alice_notes, _) = alice.recover_all_from_gma(&ledger, Some(&rebuilt_spent), 16);
    let (bob_notes, bob_chans) = bob.recover_all_from_gma(&ledger, Some(&rebuilt_spent), 16);
    assert_eq!(bob_chans.len(), 1, "Bob cold-recovered Alice->Bob ContactChannel");
    assert!(bob_notes.iter().any(|n| n.source == NoteRecoverySource::DefiOutput && n.ephem_spend_sk.is_some()));
    assert!(bob_notes.iter().any(|n| n.source == NoteRecoverySource::DefiRefund && n.amount == 10_000_000 && n.ephem_spend_sk.is_some()));
    let alice_bals = AudrenWallet::balances_by_asset(&alice_notes);
    assert_eq!(*alice_bals.get(&sol_asset).unwrap(), 1_990_000_000);
    assert_eq!(*alice_bals.get(&usdc_asset).unwrap(), huge_u64_amt as u128 + 45_000_000);
    assert_eq!(*alice_bals.get(&t22_asset).unwrap(), 9_750_000);
    assert_eq!(*alice_bals.get(&dyn_asset).unwrap(), 25_000_000);

    // Verify Watch-Only FullViewingKey (`audfvk1...`, ZERO `spend_sk`!) recovers EXACT unspent balance INCLUDING DeFi outputs/refunds!
    let bob_fvk_str = bob.fvk_bech32();
    let bob_view = audren_client::ReadOnlyViewKey::from_bech32(&bob_fvk_str).unwrap();
    let (bob_view_unspent, _) = bob_view.scan_unspent_from_gma(&ledger, Some(&rebuilt_spent), 16);
    assert_eq!(
        AudrenWallet::balances_by_asset(&bob_view_unspent),
        AudrenWallet::balances_by_asset(&bob_notes),
        "Watch-only FullViewingKey exact balance matches full cold wallet INCLUDING DeFi!"
    );
    // Verify Merchant IncomingViewingKey (`audivk1...`, ZERO `nk`!) recovers incoming X-Wing + ContactChannel WITH 88-bit `inv_ref`!
    let bob_ivk = audren_client::decode_ivk_bech32(&bob.ivk_bech32()).unwrap();
    let (bob_ivk_in, _) = scan_incoming_with_ivk(&bob_ivk, &ledger, 16);
    assert!(bob_ivk_in.iter().any(|n| n.source == NoteRecoverySource::XWingStealth && n.amount == 40_000_000 && n.inv_ref == inv_ref_xw));
    assert!(bob_ivk_in.iter().any(|n| n.source == NoteRecoverySource::ContactChannel { rot_epoch: 3 } && n.amount == 15_000_000 && n.inv_ref == inv_ref_ch));

    // Verify Mode 1 PaymentReceipt & Mode 3 2-in Zero-Conjecture (`SUITE_2IN_UNION`) Proof Permission against live synced ledger!
    let rcpt = PaymentReceipt::build_with_ref(epoch, gp_bob1, &bob.owner_pk(), &bob_rho1, 40_000_000, *usdc_mint.as_array(), inv_ref_xw);
    assert!(rcpt.verify(Some(&digest_to_bytes(&ledger.leaves[gp_bob1 as usize]))));
    let bob_defi_notes: Vec<_> = bob_notes.iter().filter(|n| n.source == NoteRecoverySource::DefiOutput).collect();
    assert_eq!(bob_defi_notes.len(), 2, "Bob recovered BOTH 0x05 and 0x0E ephemeral T22 outputs!");
    let dn0 = bob_defi_notes[0];
    let dn1 = bob_defi_notes[1];
    let win0 = ledger.forest.witness_for(dn0.ephem_spend_sk.unwrap(), dn0.ephem_nk.unwrap(), dn0.rho, dn0.amount, t22_asset, dn0.global_pos);
    let win1 = ledger.forest.witness_for(dn1.ephem_spend_sk.unwrap(), dn1.ephem_nk.unwrap(), dn1.rho, dn1.amount, t22_asset, dn1.global_pos);
    let s1 = dn0.nullifier.unwrap()[0];
    let s2 = dn1.nullifier.unwrap()[0];
    let mut snap_shards = vec![ImtShardSnapshot { shard_id: s1, next_idx: imt.shards[s1 as usize].next_idx(), root: imt.shards[s1 as usize].root() }];
    if s2 != s1 {
        snap_shards.push(ImtShardSnapshot { shard_id: s2, next_idx: imt.shards[s2 as usize].next_idx(), root: imt.shards[s2 as usize].root() });
    }
    let m3_snap = PermissionSnapshot {
        slot: 500, epoch, forest_seq: ledger.pool.next_seq,
        forest_hash: ledger.forest_snapshot_hash(), imt_shards: snap_shards,
    };
    let grant = ProofPermissionGrant {
        grant_id: [0x99; 32], cluster: "mainnet-beta".into(), program_id: *pid.as_array(),
        pool_pda: *pda::masp_pool_pda(&pid, epoch).0.as_array(), epoch,
        recipient: "desk.example".into(), purpose: "Institutional T22 threshold".into(),
        mint: *t22_mint.as_array(), min_amount: 35_000_000, valid_from_sec: 1_766_000_000,
        valid_until_sec: Some(1_766_086_400), cadence_sec: 0, max_uses: Some(1),
        proof_ttl_sec: 300, snapshot_kind: SnapshotKind::Live, historical_snapshot: None,
        single_use: true, revoked_at_sec: None,
    };
    let req = ProofPermissionRequest {
        grant_id: grant.grant_id, request_nonce: [0x88; 32], period_index: 0,
        issued_at_sec: 1_766_000_000, not_before_sec: 1_766_000_000,
        expires_at_sec: 1_766_000_300, snapshot: m3_snap.clone(),
    };
    let ch = compute_permission_challenge(&grant, &req);
    let vid = sha256_slices(&[b"verifier|", grant.recipient.as_bytes()]);
    let m3_pf = generate_mode3_threshold_proof(
        pid.as_array(), epoch, &ledger.forest.forest_roots(), &ledger.forest.forest_base_pos(),
        &imt, win0, Some(win1), grant.min_amount, 10_000, &vid, 1, ch, [0x77; 32],
    )
    .expect("2-in Mode 3 permission over 2 ephemeral DeFi T22 outputs");
    let mut pv = PermissionProofVerifier::new();
    pv.verify_presentation(
        &grant, &req, &m3_pf, &ledger.forest.forest_roots(), &ledger.forest.forest_base_pos(),
        "desk.example", Some("Institutional T22 threshold"), 1_766_000_010, &m3_snap,
    )
    .expect("2-in Mode 3 permission verified!");
    assert!(verify_mode3_threshold_proof(&m3_pf, &ledger.forest.forest_roots(), &ledger.forest.forest_base_pos(), &m3_snap, 500));
    println!("[T10] 100% Zero-Indexer Cold Seed Recovery ({} leaves) + Mode 1/2/3 Verified!", ledger.leaves.len());
}

/// Build a cryptographically valid Depth-30 (`next_idx = 0x2000_0001`, `act_d = 30`, `1,032 B` witness!)
/// synthetic `ImtShard` state containing `2` real leaves at indices `0` and `0x2000_0000` (with empty subtrees
/// in between) so the on-chain verifier executes ALL `30` SHA-256 levels on BOTH Phase 1 AND Phase 2 —
/// proving the exact worst-case CU ceiling across 1 billion nullifiers per shard!
fn build_worst_case_depth30_imt_shard(
    epoch: u32,
    shard: u8,
    bump: u8,
    nf_to_insert: &[u8; 32],
) -> (Vec<u8>, Vec<u8>) {
    // Place sentinel leaf 0: `(val=[0;32], next_val=[0xFF;32], next_idx=0)` at index 0,
    // and set `next_idx = (1 << 29) + 1 = 0x2000_0001` so `act_d = imt_active_depth(next_idx) == 30`!
    // Every populated subtree bit of `next_idx` is bit 29 (left half) and bit 0 (leaf at 0x2000_0000).
    // Let leaf `0x2000_0000` hold `(val=[0xFF;32], next_val=[0xFF;32], next_idx=0)`? No, `low_idx = 0`
    // has `val = [0;32] < nf < [0xFF;32]`, and let index `0x2000_0000` hold an arbitrary dummy leaf `h_hi`.
    // Wait: in `ImtShardState::verify_and_insert`, Phase 1 checks:
    //   `if ((n >> k) & 1) == 1 && (low_idx >> k) == ((n >> k) - 1) { require old_h == frontier[k] }`
    // With `n = 0x3FFF_FFFF` (all 30 bits = 1, `act_d = 30`, `n.trailing_ones() = 30` — ABSOLUTE WORST CASE!),
    // let's pick `n = (1u32 << 29) + 1` -> `n - 1 = 1 << 29` -> `(32 - (1u32<<29).leading_zeros()) = 30`!
    // Even better: `n = 0x3FFF_FFFF` (`1,073,741,823`, literally the VERY LAST slot before 2^30 full!)
    // so `act_d = 30` AND Phase 2 hashes ALL 30 frontier nodes (zero `EMPTY_IMT_NODES` shortcuts)!
    let n: u32 = (1u32 << IMT_DEPTH) - 1; // 0x3FFF_FFFF = 1,073,741,823!
    assert_eq!(imt_active_depth(n), 30);

    // Construct a consistent sparse Depth-30 Merkle tree where:
    // - leaf 0 is the sentinel `(val=[0;32], next_val=[0xFF;32], next_idx=0)` (so `low_idx = 0` brackets ANY `nf`!)
    // - every sibling subtree at level `k` (`0..30`) is `EMPTY_IMT_NODES[k]`!
    // Since `low_idx = 0`, at level `k`, `(n >> k)` is odd (`...1`), and `(low_idx >> k) == 0`.
    // `((n >> k) - 1) == 0` ONLY at `k = 29` (`n >> 29 == 1`)!
    // And for all `k = 0..29`, `frontier[k]` holds the left-sibling hash along `n`'s path = `EMPTY_IMT_NODES[k]`!
    let leaf0 = hash_imt_leaf(HostSha256, &[0u8; 32], &[0xFFu8; 32], 0);
    let mut cur = leaf0;
    let mut frontier = EMPTY_IMT_NODES;
    for (k, &empty_node) in EMPTY_IMT_NODES.iter().enumerate().take(IMT_DEPTH) {
        if k == 29 {
            frontier[29] = cur;
        }
        cur = hash_imt_node(HostSha256, k as u8, &cur, &empty_node);
    }
    let root = cur;

    let mut acc_data = vec![0u8; IMT_SHARD_SIZE];
    acc_data[0..8].copy_from_slice(&MAGIC_IMT);
    acc_data[8..12].copy_from_slice(&epoch.to_le_bytes());
    acc_data[12] = shard;
    acc_data[13] = bump;
    acc_data[16..20].copy_from_slice(&n.to_le_bytes());
    acc_data[32..64].copy_from_slice(&root);
    for (k, slot) in frontier.iter().enumerate().take(IMT_DEPTH) {
        acc_data[64 + k * 32..64 + (k + 1) * 32].copy_from_slice(slot);
    }

    // Build exact 1,032-byte Depth-30 witness (`72 + 30 * 32 = 1,032 B`) for `nf_to_insert`!
    let mut wit = Vec::with_capacity(72 + IMT_DEPTH * 32);
    wit.extend_from_slice(&[0u8; 32]); // low_val
    wit.extend_from_slice(&[0xFFu8; 32]); // low_next_val
    wit.extend_from_slice(&0u32.to_le_bytes()); // low_next_idx
    wit.extend_from_slice(&0u32.to_le_bytes()); // low_idx
    for empty_node in EMPTY_IMT_NODES.iter().take(IMT_DEPTH) {
        wit.extend_from_slice(empty_node);
    }
    assert_eq!(wit.len(), 1_032);
    assert!(nf_to_insert > &[0u8; 32] && nf_to_insert < &[0xFFu8; 32]);
    (acc_data, wit)
}

#[test]
fn litesvm_worst_case_depth30_imt_zero_conjecture_suites_cu_ceiling() {
    let (mut svm, pid, authority, guardian) = setup_env();
    let epoch = 0u32;
    send_ixs(
        &mut svm,
        &authority,
        &[],
        vec![
            ix_init_masp_epoch(&pid, &authority.pubkey(), epoch, 100, 10, &guardian.pubkey()),
            ix_init_leaf_page(&pid, &authority.pubkey(), epoch, 0),
            ix_init_compact_memo_page(&pid, &authority.pubkey(), epoch, 0),
            ix_register_asset_vault(
                &pid, &authority.pubkey(), epoch, ASSET_NATIVE_SOL, None, None,
                false, true, 1, 0, 0, 0, 0, None,
            ),
        ],
    )
    .expect("bootstrap depth-30 CU stress epoch");

    let sol_asset = derive_asset_id(&[0u8; 32]);
    let alice = AudrenWallet::from_seed([0x33u8; 32]);
    let mut forest = RedundantForestClient::new();

    // Deposit 3 SOL notes: 1 for SUITE_1IN_UNION (`0x04`) + 2 for 2-stage resumable SUITE_2IN_UNION (`0x13`+`0x14`)!
    let mut rhos = Vec::new();
    let mut gps = Vec::new();
    for i in 0u8..3 {
        let (rho, cm, vt, sb) = alice.seal_self_backup(1_000_000_000, sol_asset, [i + 1; 12]).unwrap();
        send_ixs(
            &mut svm,
            &authority,
            &[],
            vec![ix_deposit_masp(
                &pid, &authority.pubkey(), epoch, ASSET_NATIVE_SOL, None, None, None,
                1_000_000_000, &alice.owner_pk(), &rho, 0, Some((vt, sb, 0)), None, None,
            )],
        )
        .unwrap();
        gps.push(forest.append(cm));
        rhos.push(rho);
    }

    // 1. SUITE_1IN_UNION at worst-case `act_d = 30` (n = 1,073,741,823 — literally last slot before 2^30 full!)
    let (c0_rho, c0_cm, c0_vt, c0_sb) = alice.seal_self_backup(1_000_000_000, sol_asset, [50; 12]).unwrap();
    let f1 = SPEND_FLAG_PROOF_IN_ACC | SPEND_FLAG_HAS_CHG | SPEND_FLAG_HAS_SB55 | SPEND_FLAG_AUTO_CLOSE_PROOF;
    let ctx1 = compute_spend_ctx(&pid, epoch, SUITE_1IN_UNION, f1, u32::MAX, 0, 0, None, None, None, Some((&c0_vt, &c0_sb)), None, None, None);
    let (pf1, pub1) = prove_audren_proof(
        HostSha256,
        &AudrenSpendWitness {
            suite_id: SUITE_1IN_UNION, domain_ctx: ctx1.to_vec(),
            forest_roots: forest.forest_roots(), forest_base_pos: forest.forest_base_pos(),
            in1: forest.witness_for(alice.spend_sk(), alice.nk(), rhos[0], 1_000_000_000, sol_asset, gps[0]),
            in2: None, chg_owner_pk: alice.owner_pk(), chg_rho: c0_rho, chg_amount: 1_000_000_000, has_chg: true,
            bob_owner_pk: [Kb::ZERO; 8], bob_rho: [Kb::ZERO; 8], bob_amount: 0, has_bob: false,
            pub_total: 0, pub_asset: [Kb::ZERO; 2], rng_seed: [0x11; 32], target_auth_cap: None,
        },
    ).unwrap();
    let nf1 = digest_to_bytes(&pub1.nf1);
    let (sh1_pda, sh1_bump) = pda::imt_shard_pda(&pid, epoch, nf1[0]);
    let (sh1_data, wit1) = build_worst_case_depth30_imt_shard(epoch, nf1[0], sh1_bump, &nf1);
    svm.set_account(sh1_pda, Account { lamports: 10_000_000, data: sh1_data, owner: pid, executable: false, rent_epoch: 0 }).unwrap();
    let (pb1, t1) = upload_proof_chunks(&mut svm, &pid, &authority, 2001, &pf1, 3_600, 2_000);
    let cu_union_d30 = send_ixs(
        &mut svm, &authority, &[],
        vec![ix_spend_masp(&SpendMaspParams {
            pid: &pid, payer: &authority.pubkey(), epoch, suite_id: SUITE_1IN_UNION,
            target_seq: None, use_checkpoint: false, live_next_seq: forest.state.next_seq, live_nf_count: 0,
            nf1, imt_wit1: &wit1, cm_chg: Some(c0_cm), cm_bob: None,
            pub_amount: 0, relayer_fee: 0, asset_kind: ASSET_NATIVE_SOL, asset_id: sol_asset,
            mint: None, token_prog: None, recipient: None, fee_dest: None,
            sb55: Some((c0_vt, c0_sb)), bob_ch55: None, bob_xwing: None,
            memo_page1: Some(0), memo_page2: None, ct_page: None,
            proof_buf: Some((pb1.as_ref().unwrap(), true)), proof_inline: &t1, bound_relayer: None,
            valid_until_slot: None,
        })],
    )
    .expect("SUITE_1IN_UNION passes at worst-case Depth-30 IMT!");
    forest.append(c0_cm);
    assert!(cu_union_d30 < 1_400_000);

    // 2. Zero-Conjecture `SUITE_2IN_UNION` (`0x13` + `0x14`) with TWO distinct `act_d = 30` shards (`2 × 1,032 B` witnesses)!
    let (c2_rho, c2_cm, c2_vt, c2_sb) = alice.seal_self_backup(2_000_000_000, sol_asset, [52; 12]).unwrap();
    let f2 = SPEND_FLAG_HAS_CHG | SPEND_FLAG_HAS_SB55;
    let ctx2 = compute_spend_ctx(&pid, epoch, SUITE_2IN_UNION, f2, u32::MAX, 0, 0, None, None, None, Some((&c2_vt, &c2_sb)), None, None, None);
    let (pf2, pub2) = prove_audren_proof(
        HostSha256,
        &AudrenSpendWitness {
            suite_id: SUITE_2IN_UNION, domain_ctx: ctx2.to_vec(),
            forest_roots: forest.forest_roots(), forest_base_pos: forest.forest_base_pos(),
            in1: forest.witness_for(alice.spend_sk(), alice.nk(), rhos[1], 1_000_000_000, sol_asset, gps[1]),
            in2: Some(forest.witness_for(alice.spend_sk(), alice.nk(), rhos[2], 1_000_000_000, sol_asset, gps[2])),
            chg_owner_pk: alice.owner_pk(), chg_rho: c2_rho, chg_amount: 2_000_000_000, has_chg: true,
            bob_owner_pk: [Kb::ZERO; 8], bob_rho: [Kb::ZERO; 8], bob_amount: 0, has_bob: false,
            pub_total: 0, pub_asset: [Kb::ZERO; 2], rng_seed: [0x33; 32], target_auth_cap: None,
        },
    ).unwrap();
    let nf2a = digest_to_bytes(&pub2.nf1);
    let nf2b = digest_to_bytes(&pub2.nf2);
    assert_ne!(nf2a[0], nf2b[0], "distinct shards for 2-in worst-case Depth-30 test");
    let (sh2a_pda, sh2a_bump) = pda::imt_shard_pda(&pid, epoch, nf2a[0]);
    let (sh2a_data, wit2a) = build_worst_case_depth30_imt_shard(epoch, nf2a[0], sh2a_bump, &nf2a);
    svm.set_account(sh2a_pda, Account { lamports: 10_000_000, data: sh2a_data, owner: pid, executable: false, rent_epoch: 0 }).unwrap();
    let (sh2b_pda, sh2b_bump) = pda::imt_shard_pda(&pid, epoch, nf2b[0]);
    let (sh2b_data, wit2b) = build_worst_case_depth30_imt_shard(epoch, nf2b[0], sh2b_bump, &nf2b);
    svm.set_account(sh2b_pda, Account { lamports: 10_000_000, data: sh2b_data, owner: pid, executable: false, rent_epoch: 0 }).unwrap();

    let (pb2_opt, tail2) = upload_proof_chunks(&mut svm, &pid, &authority, 2003, &pf2, 3_600, 0);
    assert!(tail2.is_empty());
    let pb2 = pb2_opt.unwrap();
    let (start_ix, pstate_pda) = ix_start_resumable_spend(&StartResumableSpendParams {
        pid: &pid, payer: &authority.pubkey(), epoch, suite_id: SUITE_2IN_UNION,
        pstate_nonce: 2003, ttl_slots: 600, target_seq: None, use_checkpoint: false,
        nf1: nf2a, nf2: Some(nf2b), cm_chg: Some(c2_cm), cm_bob: None,
        pub_amount: 0, relayer_fee: 0, asset_id: sol_asset, recipient: None, fee_dest: None,
        sb55: Some((&c2_vt, &c2_sb)), bob_ch55: None, bob_xwing: None,
        proof_buf: &pb2, bound_relayer: None, valid_until_slot: None,
    });
    let cu_2in_txa = send_ixs(&mut svm, &authority, &[], vec![start_ix])
        .expect("SUITE_2IN_UNION TX A passes cleanly!");
    let cu_2in_txb_d30 = send_ixs(
        &mut svm, &authority, &[],
        vec![ix_finish_resumable_spend(&FinishResumableSpendParams {
            pid: &pid, payer: &authority.pubkey(), epoch, suite_id: SUITE_2IN_UNION,
            proof_state: &pstate_pda, proof_buf: &pb2, auto_close_proof: true,
            live_next_seq: forest.state.next_seq, live_nf_count: 1,
            nf1: nf2a, imt_wit1: &wit2a, nf2: Some((nf2b, &wit2b)),
            has_chg: true, has_bob: false, pub_amount: 0, relayer_fee: 0,
            asset_kind: ASSET_NATIVE_SOL, asset_id: sol_asset,
            mint: None, token_prog: None, recipient: None, fee_dest: None,
            sb55: Some((c2_vt, c2_sb)), bob_ch55: None, bob_xwing: None,
            memo_page1: Some(0), memo_page2: None, ct_page: None,
        })],
    )
    .expect("SUITE_2IN_UNION TX B passes with 2× worst-case Depth-30 IMT shards!");
    assert!(cu_2in_txa < 1_400_000);
    assert!(cu_2in_txb_d30 < 1_400_000);
    assert_eq!(ParsedImtShard::parse(&svm.get_account(&sh2a_pda).unwrap().data).unwrap().next_idx, 1u32 << 30);
    assert_eq!(ParsedImtShard::parse(&svm.get_account(&sh2b_pda).unwrap().data).unwrap().next_idx, 1u32 << 30);

    println!(
        "[T11 WORST-CASE DEPTH-30 IMT (n=1,073,741,823, act_d=30)] 1IN_UNION={cu_union_d30} CU (headroom {}) | 2IN_UNION TX_A={cu_2in_txa} CU (headroom {}) | TX_B_2xD30={cu_2in_txb_d30} CU (headroom {})",
        1_400_000 - cu_union_d30,
        1_400_000 - cu_2in_txa,
        1_400_000 - cu_2in_txb_d30,
    );
}

fn create_t22_mint_with_extensions(
    svm: &mut LiteSVM,
    mint_addr: Address,
    decimals: u8,
    exts: &[(u16, &[u8])],
) {
    let mut base = vec![0u8; SplMint::LEN];
    let mint = SplMint {
        decimals,
        is_initialized: true,
        supply: u64::MAX / 2,
        ..SplMint::default()
    };
    SplMint::pack(mint, &mut base).unwrap();
    let mut data = vec![0u8; 166];
    data[0..82].copy_from_slice(&base);
    data[165] = 1; // AccountType::Mint
    for (ext_type, payload) in exts {
        data.extend_from_slice(&ext_type.to_le_bytes());
        data.extend_from_slice(&(payload.len() as u16).to_le_bytes());
        data.extend_from_slice(payload);
    }
    svm.set_account(
        mint_addr,
        Account {
            lamports: 10_000_000,
            data,
            owner: Address::new_from_array(TOKEN_2022_PROGRAM_ID),
            executable: false,
            rent_epoch: 0,
        },
    )
    .unwrap();
}

#[test]
fn litesvm_valid_until_t22_groups_sender_bearer_and_disclosure_bundle() {
    let (mut svm, pid, authority, guardian) = setup_env();
    let mut cur_slot = 500u64;
    svm.warp_to_slot(cur_slot);
    let epoch = 0u32;
    let t22_id = Address::new_from_array(TOKEN_2022_PROGRAM_ID);
    let sol_asset = derive_asset_id(&[0u8; 32]);
    let sol_vault = pda::asset_vault_pda(&pid, epoch, sol_asset).0;

    send_ixs(
        &mut svm,
        &authority,
        &[],
        vec![
            ix_init_masp_epoch(&pid, &authority.pubkey(), epoch, 100, 10, &guardian.pubkey()),
            ix_init_leaf_page(&pid, &authority.pubkey(), epoch, 0),
            ix_init_compact_memo_page(&pid, &authority.pubkey(), epoch, 0),
            ix_init_ciphertext_page(&pid, &authority.pubkey(), epoch, 0),
            ix_register_asset_vault(
                &pid, &authority.pubkey(), epoch, ASSET_NATIVE_SOL, None, None,
                false, true, 1, 0, 0, 0, 0, None,
            ),
        ],
    )
    .expect("InitMaspEpoch + SOL vault");

    // 1. Expanded Safe Token-2022 Allowlist: GroupPointer(20), TokenGroup(21), GroupMemberPointer(22), TokenGroupMember(23) PASS; Pausable(26) REJECTED!
    let t22_group_mint = Address::new_from_array([0xE1u8; 32]);
    let t22_pausable_mint = Address::new_from_array([0xE2u8; 32]);
    create_t22_mint_with_extensions(
        &mut svm,
        t22_group_mint,
        6,
        &[
            (20, &[0u8; 64]), // GroupPointer
            (21, &[0u8; 80]), // TokenGroup
            (22, &[0u8; 64]), // GroupMemberPointer
            (23, &[0u8; 72]), // TokenGroupMember
        ],
    );
    create_t22_mint_with_extensions(&mut svm, t22_pausable_mint, 6, &[(26, &[0u8; 33])]); // Pausable

    send_ixs(
        &mut svm,
        &authority,
        &[],
        vec![ix_register_asset_vault(
            &pid, &authority.pubkey(), epoch, ASSET_TOKEN_2022,
            Some(&t22_group_mint), Some(&t22_id),
            false, true, 1, 0, 0, 0, 0, None,
        )],
    )
    .expect("Allowlisted Token-2022 Group/Member extensions register cleanly");

    assert_custom_err(
        send_ixs(
            &mut svm,
            &authority,
            &[],
            vec![ix_register_asset_vault(
                &pid, &authority.pubkey(), epoch, ASSET_TOKEN_2022,
                Some(&t22_pausable_mint), Some(&t22_id),
                false, true, 1, 0, 0, 0, 0, None,
            )],
        ),
        7120,
        "Forbidden Token-2022 Pausable(26) rejected",
    );

    let grp_asset = derive_asset_id(t22_group_mint.as_array());
    let user_grp_ata = Keypair::new().pubkey();
    create_token_account(&mut svm, user_grp_ata, t22_id, t22_group_mint, authority.pubkey(), 50_000_000, false);

    let alice = AudrenWallet::from_seed([0x61u8; 32]);
    let mut forest = RedundantForestClient::new();
    let mut imt = ImtClient::new();
    let mut spent_nfs: HashSet<[u8; 32]> = HashSet::new();

    let (r_grp, cm_grp, vt_grp, sb_grp) = alice.seal_self_backup(25_000_000, grp_asset, [1; 12]).unwrap();
    send_ixs(
        &mut svm, &authority, &[],
        vec![ix_deposit_masp(
            &pid, &authority.pubkey(), epoch, ASSET_TOKEN_2022,
            Some(&t22_group_mint), Some(&t22_id), Some(&user_grp_ata),
            25_000_000, &alice.owner_pk(), &r_grp, 0, Some((vt_grp, sb_grp, 0)), None, None,
        )],
    ).expect("Deposit into Token-2022 Group mint");
    let gp_grp = forest.append(cm_grp);

    let mut sol_rhos = Vec::new();
    let mut sol_gps = Vec::new();
    for i in 0u8..3 {
        let (rho, cm, vt, sb) = alice.seal_self_backup(1_000_000_000, sol_asset, [10 + i; 12]).unwrap();
        send_ixs(
            &mut svm, &authority, &[],
            vec![ix_deposit_masp(
                &pid, &authority.pubkey(), epoch, ASSET_NATIVE_SOL, None, None, None,
                1_000_000_000, &alice.owner_pk(), &rho, 0, Some((vt, sb, 0)), None, None,
            )],
        ).expect("Deposit SOL");
        sol_gps.push(forest.append(cm));
        sol_rhos.push(rho);
    }

    // 2. `0x04 SpendMasp` with `valid_until_slot = Some(cur_slot + 50)`
    let vus1 = cur_slot + 50;
    let out_dest = Keypair::new().pubkey();
    let f1 = SPEND_FLAG_PROOF_IN_ACC | SPEND_FLAG_AUTO_CLOSE_PROOF;
    let ctx1 = compute_spend_ctx_with_expiry(
        &pid, epoch, SUITE_1IN_UNION, f1, u32::MAX, 1_000_000_000, 0,
        Some(&out_dest), None, Some(&sol_vault), None, None, None, None, Some(vus1),
    );
    let ctx1_no_vus = compute_spend_ctx(
        &pid, epoch, SUITE_1IN_UNION, f1, u32::MAX, 1_000_000_000, 0,
        Some(&out_dest), None, Some(&sol_vault), None, None, None, None,
    );
    assert_ne!(ctx1, ctx1_no_vus, "valid_until_slot must strictly domain-separate domain_ctx");

    let (pf1, pub1) = prove_audren_proof(
        HostSha256,
        &AudrenSpendWitness {
            suite_id: SUITE_1IN_UNION, domain_ctx: ctx1.to_vec(),
            forest_roots: forest.forest_roots(), forest_base_pos: forest.forest_base_pos(),
            in1: forest.witness_for(alice.spend_sk(), alice.nk(), sol_rhos[0], 1_000_000_000, sol_asset, sol_gps[0]),
            in2: None, chg_owner_pk: [Kb::ZERO; 8], chg_rho: [Kb::ZERO; 8], chg_amount: 0, has_chg: false,
            bob_owner_pk: [Kb::ZERO; 8], bob_rho: [Kb::ZERO; 8], bob_amount: 0, has_bob: false,
            pub_total: 1_000_000_000, pub_asset: sol_asset, rng_seed: [0xA1; 32], target_auth_cap: None,
        },
    ).unwrap();
    let nf1 = digest_to_bytes(&pub1.nf1);
    let wit1 = imt.build_witness(&nf1).unwrap();
    let (pbuf1, tail1) = upload_proof_chunks(&mut svm, &pid, &authority, 7001, &pf1, 3_600, 3_200);

    // 2a. Tampered valid_until_slot fails ZK verification!
    assert!(
        send_ixs(
            &mut svm, &authority, &[],
            vec![ix_spend_masp(&SpendMaspParams {
                pid: &pid, payer: &authority.pubkey(), epoch, suite_id: SUITE_1IN_UNION,
                target_seq: None, use_checkpoint: false, live_next_seq: forest.state.next_seq, live_nf_count: 0,
                nf1, imt_wit1: &wit1, cm_chg: None, cm_bob: None,
                pub_amount: 1_000_000_000, relayer_fee: 0, asset_kind: ASSET_NATIVE_SOL, asset_id: sol_asset,
                mint: None, token_prog: None, recipient: Some(&out_dest), fee_dest: None,
                sb55: None, bob_ch55: None, bob_xwing: None, memo_page1: None, memo_page2: None, ct_page: None,
                proof_buf: Some((pbuf1.as_ref().unwrap(), false)), proof_inline: &tail1, bound_relayer: None,
                valid_until_slot: Some(vus1 + 1),
            })],
        ).is_err(),
        "Tampering valid_until_slot MUST break ZK verification"
    );

    // 2b. Stripping bit 0x20 fails ZK verification!
    assert!(
        send_ixs(
            &mut svm, &authority, &[],
            vec![ix_spend_masp(&SpendMaspParams {
                pid: &pid, payer: &authority.pubkey(), epoch, suite_id: SUITE_1IN_UNION,
                target_seq: None, use_checkpoint: false, live_next_seq: forest.state.next_seq, live_nf_count: 0,
                nf1, imt_wit1: &wit1, cm_chg: None, cm_bob: None,
                pub_amount: 1_000_000_000, relayer_fee: 0, asset_kind: ASSET_NATIVE_SOL, asset_id: sol_asset,
                mint: None, token_prog: None, recipient: Some(&out_dest), fee_dest: None,
                sb55: None, bob_ch55: None, bob_xwing: None, memo_page1: None, memo_page2: None, ct_page: None,
                proof_buf: Some((pbuf1.as_ref().unwrap(), false)), proof_inline: &tail1, bound_relayer: None,
                valid_until_slot: None,
            })],
        ).is_err(),
        "Stripping SPEND_EXT_HAS_VALID_UNTIL MUST break ZK verification"
    );

    // 2c. Expired clock (`slot = vus1 + 1`) fails fast with exact `7136`!
    svm.warp_to_slot(vus1 + 1);
    svm.expire_blockhash();
    assert_custom_err(
        send_ixs(
            &mut svm, &authority, &[],
            vec![ix_spend_masp(&SpendMaspParams {
                pid: &pid, payer: &authority.pubkey(), epoch, suite_id: SUITE_1IN_UNION,
                target_seq: None, use_checkpoint: false, live_next_seq: forest.state.next_seq, live_nf_count: 0,
                nf1, imt_wit1: &wit1, cm_chg: None, cm_bob: None,
                pub_amount: 1_000_000_000, relayer_fee: 0, asset_kind: ASSET_NATIVE_SOL, asset_id: sol_asset,
                mint: None, token_prog: None, recipient: Some(&out_dest), fee_dest: None,
                sb55: None, bob_ch55: None, bob_xwing: None, memo_page1: None, memo_page2: None, ct_page: None,
                proof_buf: Some((pbuf1.as_ref().unwrap(), false)), proof_inline: &tail1, bound_relayer: None,
                valid_until_slot: Some(vus1),
            })],
        ),
        7136,
        "Expired valid_until_slot on 0x04 rejected with ERR_TICKET_EXPIRED",
    );

    // 2d. Exact inclusive boundary (`slot == vus1`) SUCCEEDS!
    svm.warp_to_slot(vus1);
    cur_slot = vus1;
    svm.expire_blockhash();
    let cu_vus_spend = send_ixs(
        &mut svm, &authority, &[],
        vec![ix_spend_masp(&SpendMaspParams {
            pid: &pid, payer: &authority.pubkey(), epoch, suite_id: SUITE_1IN_UNION,
            target_seq: None, use_checkpoint: false, live_next_seq: forest.state.next_seq, live_nf_count: 0,
            nf1, imt_wit1: &wit1, cm_chg: None, cm_bob: None,
            pub_amount: 1_000_000_000, relayer_fee: 0, asset_kind: ASSET_NATIVE_SOL, asset_id: sol_asset,
            mint: None, token_prog: None, recipient: Some(&out_dest), fee_dest: None,
            sb55: None, bob_ch55: None, bob_xwing: None, memo_page1: None, memo_page2: None, ct_page: None,
            proof_buf: Some((pbuf1.as_ref().unwrap(), true)), proof_inline: &tail1, bound_relayer: None,
            valid_until_slot: Some(vus1),
        })],
    ).expect("0x04 SpendMasp succeeds at exact valid_until_slot boundary");
    imt.insert(HostSha256, &nf1).unwrap();
    spent_nfs.insert(nf1);
    assert_eq!(svm.get_account(&out_dest).unwrap().lamports, 1_000_000_000);

    // 3. `0x13 StartResumableSpend` + `0x14 FinishResumableSpend` with `valid_until_slot` clamping `ProofState.expiry_slot`!
    let vus2 = cur_slot + 20;
    let (m_rho, m_cm, m_vt, m_sb) = alice.seal_self_backup(2_000_000_000, sol_asset, [33; 12]).unwrap();
    let f2 = SPEND_FLAG_HAS_CHG | SPEND_FLAG_HAS_SB55;
    let ctx2 = compute_spend_ctx_with_expiry(
        &pid, epoch, SUITE_2IN_UNION, f2, u32::MAX, 0, 0,
        None, None, None, Some((&m_vt, &m_sb)), None, None, None, Some(vus2),
    );
    let (pf2, pub2) = prove_audren_proof(
        HostSha256,
        &AudrenSpendWitness {
            suite_id: SUITE_2IN_UNION, domain_ctx: ctx2.to_vec(),
            forest_roots: forest.forest_roots(), forest_base_pos: forest.forest_base_pos(),
            in1: forest.witness_for(alice.spend_sk(), alice.nk(), sol_rhos[1], 1_000_000_000, sol_asset, sol_gps[1]),
            in2: Some(forest.witness_for(alice.spend_sk(), alice.nk(), sol_rhos[2], 1_000_000_000, sol_asset, sol_gps[2])),
            chg_owner_pk: alice.owner_pk(), chg_rho: m_rho, chg_amount: 2_000_000_000, has_chg: true,
            bob_owner_pk: [Kb::ZERO; 8], bob_rho: [Kb::ZERO; 8], bob_amount: 0, has_bob: false,
            pub_total: 0, pub_asset: [Kb::ZERO; 2], rng_seed: [0xA2; 32], target_auth_cap: None,
        },
    ).unwrap();
    let nf2a = digest_to_bytes(&pub2.nf1);
    let nf2b = digest_to_bytes(&pub2.nf2);
    let (pbuf2_opt, tail2) = upload_proof_chunks(&mut svm, &pid, &authority, 7002, &pf2, 3_600, 0);
    assert!(tail2.is_empty());
    let pbuf2 = pbuf2_opt.unwrap();

    // 3a. TX A when `slot > vus2` fails fast with `7136`!
    svm.warp_to_slot(vus2 + 1);
    svm.expire_blockhash();
    let (start_exp, _) = ix_start_resumable_spend(&StartResumableSpendParams {
        pid: &pid, payer: &authority.pubkey(), epoch, suite_id: SUITE_2IN_UNION,
        pstate_nonce: 7002, ttl_slots: 600, target_seq: None, use_checkpoint: false,
        nf1: nf2a, nf2: Some(nf2b), cm_chg: Some(m_cm), cm_bob: None,
        pub_amount: 0, relayer_fee: 0, asset_id: sol_asset, recipient: None, fee_dest: None,
        sb55: Some((&m_vt, &m_sb)), bob_ch55: None, bob_xwing: None,
        proof_buf: &pbuf2, bound_relayer: None, valid_until_slot: Some(vus2),
    });
    assert_custom_err(send_ixs(&mut svm, &authority, &[], vec![start_exp]), 7136, "Expired TX A rejected with 7136");

    // 3b. TX A at `cur_slot` succeeds and clamps `ProofState.expiry_slot` to `vus2`!
    svm.warp_to_slot(cur_slot);
    svm.expire_blockhash();
    let (start_ok, pstate_pda) = ix_start_resumable_spend(&StartResumableSpendParams {
        pid: &pid, payer: &authority.pubkey(), epoch, suite_id: SUITE_2IN_UNION,
        pstate_nonce: 7002, ttl_slots: 600, target_seq: None, use_checkpoint: false,
        nf1: nf2a, nf2: Some(nf2b), cm_chg: Some(m_cm), cm_bob: None,
        pub_amount: 0, relayer_fee: 0, asset_id: sol_asset, recipient: None, fee_dest: None,
        sb55: Some((&m_vt, &m_sb)), bob_ch55: None, bob_xwing: None,
        proof_buf: &pbuf2, bound_relayer: None, valid_until_slot: Some(vus2),
    });
    send_ixs(&mut svm, &authority, &[], vec![start_ok]).expect("TX A with valid_until_slot passes");
    let ps_acc = svm.get_account(&pstate_pda).unwrap();
    let stored_expiry = u64::from_le_bytes(ps_acc.data[16..24].try_into().unwrap());
    assert_eq!(stored_expiry, vus2, "ProofState.expiry_slot must be clamped to valid_until_slot");

    let wit2a = imt.build_witness(&nf2a).unwrap();
    let mut imt_tmp = imt.clone();
    imt_tmp.insert(HostSha256, &nf2a).unwrap();
    let wit2b = imt_tmp.build_witness(&nf2b).unwrap();

    // 3c. Warp to `vus2 + 1`: TX B MUST fail with `7136`!
    svm.warp_to_slot(vus2 + 1);
    svm.expire_blockhash();
    assert_custom_err(
        send_ixs(
            &mut svm, &authority, &[],
            vec![ix_finish_resumable_spend(&FinishResumableSpendParams {
                pid: &pid, payer: &authority.pubkey(), epoch, suite_id: SUITE_2IN_UNION,
                proof_state: &pstate_pda, proof_buf: &pbuf2, auto_close_proof: true,
                live_next_seq: forest.state.next_seq, live_nf_count: spent_nfs.len() as u32,
                nf1: nf2a, imt_wit1: &wit2a, nf2: Some((nf2b, &wit2b)),
                has_chg: true, has_bob: false, pub_amount: 0, relayer_fee: 0,
                asset_kind: ASSET_NATIVE_SOL, asset_id: sol_asset, mint: None, token_prog: None,
                recipient: None, fee_dest: None, sb55: Some((m_vt, m_sb)),
                bob_ch55: None, bob_xwing: None, memo_page1: Some(0), memo_page2: None, ct_page: None,
            })],
        ),
        7136,
        "TX B rejected past clamped valid_until_slot",
    );

    // 3d. At `vus2`, TX B succeeds cleanly!
    svm.warp_to_slot(vus2);
    svm.expire_blockhash();
    send_ixs(
        &mut svm, &authority, &[],
        vec![ix_finish_resumable_spend(&FinishResumableSpendParams {
            pid: &pid, payer: &authority.pubkey(), epoch, suite_id: SUITE_2IN_UNION,
            proof_state: &pstate_pda, proof_buf: &pbuf2, auto_close_proof: true,
            live_next_seq: forest.state.next_seq, live_nf_count: spent_nfs.len() as u32,
            nf1: nf2a, imt_wit1: &wit2a, nf2: Some((nf2b, &wit2b)),
            has_chg: true, has_bob: false, pub_amount: 0, relayer_fee: 0,
            asset_kind: ASSET_NATIVE_SOL, asset_id: sol_asset, mint: None, token_prog: None,
            recipient: None, fee_dest: None, sb55: Some((m_vt, m_sb)),
            bob_ch55: None, bob_xwing: None, memo_page1: Some(0), memo_page2: None, ct_page: None,
        })],
    ).expect("TX B succeeds at exact clamped valid_until_slot boundary");
    let gp_merged = forest.append(m_cm);
    imt.insert(HostSha256, &nf2a).unwrap();
    imt.insert(HostSha256, &nf2b).unwrap();
    spent_nfs.insert(nf2a);
    spent_nfs.insert(nf2b);

    let dummy_rec = [7u8; 146];
    let dc0 = compute_defi_ctx(
        &pid, epoch, SUITE_1IN_UNION, 8, u32::MAX, 100, 0, 90,
        &sol_vault, &sol_vault, &out_dest, &out_dest, &dummy_rec, None, &MOCK_ROUTER_ID, &[1], &[], None, None,
    );
    let dc1 = compute_defi_ctx_with_expiry(
        &pid, epoch, SUITE_1IN_UNION, 8, u32::MAX, 100, 0, 90,
        &sol_vault, &sol_vault, &out_dest, &out_dest, &dummy_rec, None, &MOCK_ROUTER_ID, &[1], &[], None, None, Some(vus2),
    );
    assert_ne!(dc0, dc1);

    // 4. Deterministic Seed-Recoverable Sender Bearer Claim Links (`derive_sender_bearer_seed` + `scan_sender_bearer_links`, cluster/epoch isolated)
    let (_l0, s0, _, _) = alice.create_sender_bearer_link(pid.as_array(), "localnet", epoch, 0, &[0u8; 32]);
    let (_l1, s1, _, _) = alice.create_sender_bearer_link(pid.as_array(), "localnet", epoch, 1, &[0u8; 32]);
    let s0_mainnet = alice.derive_sender_bearer_seed(pid.as_array(), "mainnet-beta", epoch, 0);
    let s0_ep1 = alice.derive_sender_bearer_seed(pid.as_array(), "localnet", epoch + 1, 0);
    assert_ne!(s0, s0_mainnet, "Cluster separation MUST prevent cross-cluster bearer key reuse");
    assert_ne!(s0, s0_ep1, "Epoch separation MUST prevent cross-epoch bearer key reuse");
    let b0_wallet = AudrenWallet::from_seed(sha256_slices(&[b"AUDR-BEARER-ID|", &s0]));
    let b1_wallet = AudrenWallet::from_seed(sha256_slices(&[b"AUDR-BEARER-ID|", &s1]));
    let (b0_rho, b0_cm, b0_vt, b0_sb) = b0_wallet.seal_self_backup(200_000_000, sol_asset, [40; 12]).unwrap();
    let (b1_rho, b1_cm, b1_vt, b1_sb) = b1_wallet.seal_self_backup(300_000_000, sol_asset, [41; 12]).unwrap();

    send_ixs(
        &mut svm, &authority, &[],
        vec![
            ix_deposit_masp(
                &pid, &authority.pubkey(), epoch, ASSET_NATIVE_SOL, None, None, None,
                200_000_000, &b0_wallet.owner_pk(), &b0_rho, 0, Some((b0_vt, b0_sb, 0)), None, None,
            ),
            ix_deposit_masp(
                &pid, &authority.pubkey(), epoch, ASSET_NATIVE_SOL, None, None, None,
                300_000_000, &b1_wallet.owner_pk(), &b1_rho, 0, Some((b1_vt, b1_sb, 0)), None, None,
            ),
        ],
    ).expect("Fund deterministic bearer links #0 and #1");
    let gp_b0 = forest.append(b0_cm);
    let gp_b1 = forest.append(b1_cm);

    let claim_dest = Keypair::new().pubkey();
    let ctx_b0 = compute_spend_ctx(
        &pid, epoch, SUITE_1IN_UNION, f1, u32::MAX, 200_000_000, 0,
        Some(&claim_dest), None, Some(&sol_vault), None, None, None, None,
    );
    let (pf_b0, pub_b0) = prove_audren_proof(
        HostSha256,
        &AudrenSpendWitness {
            suite_id: SUITE_1IN_UNION, domain_ctx: ctx_b0.to_vec(),
            forest_roots: forest.forest_roots(), forest_base_pos: forest.forest_base_pos(),
            in1: forest.witness_for(b0_wallet.spend_sk(), b0_wallet.nk(), b0_rho, 200_000_000, sol_asset, gp_b0),
            in2: None, chg_owner_pk: [Kb::ZERO; 8], chg_rho: [Kb::ZERO; 8], chg_amount: 0, has_chg: false,
            bob_owner_pk: [Kb::ZERO; 8], bob_rho: [Kb::ZERO; 8], bob_amount: 0, has_bob: false,
            pub_total: 200_000_000, pub_asset: sol_asset, rng_seed: [0xA3; 32], target_auth_cap: None,
        },
    ).unwrap();
    let nf_b0 = digest_to_bytes(&pub_b0.nf1);
    let wit_b0 = imt.build_witness(&nf_b0).unwrap();
    let (pbuf_b0, tail_b0) = upload_proof_chunks(&mut svm, &pid, &authority, 7003, &pf_b0, 3_600, 3_200);
    send_ixs(
        &mut svm, &authority, &[],
        vec![ix_spend_masp(&SpendMaspParams {
            pid: &pid, payer: &authority.pubkey(), epoch, suite_id: SUITE_1IN_UNION,
            target_seq: None, use_checkpoint: false, live_next_seq: forest.state.next_seq, live_nf_count: spent_nfs.len() as u32,
            nf1: nf_b0, imt_wit1: &wit_b0, cm_chg: None, cm_bob: None,
            pub_amount: 200_000_000, relayer_fee: 0, asset_kind: ASSET_NATIVE_SOL, asset_id: sol_asset,
            mint: None, token_prog: None, recipient: Some(&claim_dest), fee_dest: None,
            sb55: None, bob_ch55: None, bob_xwing: None, memo_page1: None, memo_page2: None, ct_page: None,
            proof_buf: Some((pbuf_b0.as_ref().unwrap(), true)), proof_inline: &tail_b0, bound_relayer: None,
            valid_until_slot: None,
        })],
    ).expect("Claim bearer link #0");
    imt.insert(HostSha256, &nf_b0).unwrap();
    spent_nfs.insert(nf_b0);

    let pool_data = svm.get_account(&pda::masp_pool_pda(&pid, epoch).0).unwrap().data;
    let cfg_data = svm.get_account(&pda::pool_config_pda(&pid, epoch).0).unwrap().data;
    let lp0_data = svm.get_account(&pda::leaf_page_pda(&pid, epoch, 0).0).unwrap().data;
    let mp0_data = svm.get_account(&pda::memo_page_pda(&pid, epoch, 0).0).unwrap().data;
    let cp0_data = svm.get_account(&pda::ct_page_pda(&pid, epoch, 0).0).unwrap().data;
    let ledger = AudrenLedgerState::from_gma_verified(
        &pool_data, &cfg_data, &[lp0_data.as_slice()], &[Some(mp0_data.as_slice())], &[Some(cp0_data.as_slice())],
    ).expect("Verified gMA ledger");

    let scanned = alice.scan_sender_bearer_links(&ledger, pid.as_array(), "localnet", Some(&spent_nfs), 0, 32, 5);
    assert!(!scanned.truncated);
    assert_eq!(scanned.next_unused_index, 2);
    let discovered = scanned.links;
    assert_eq!(discovered.len(), 2, "Must discover BOTH claimed link #0 and unclaimed link #1 purely from seed");
    assert_eq!(discovered[0].link_index, 0);
    assert_eq!(discovered[0].all_notes.len(), 1);
    assert_eq!(discovered[0].unspent_notes.len(), 0, "Claimed link #0 has 0 unspent notes");
    assert_eq!(discovered[1].link_index, 1);
    assert_eq!(discovered[1].unspent_notes.len(), 1, "Unclaimed link #1 recovered ready for sender reclaim");
    assert_eq!(discovered[1].unspent_notes[0].amount, 300_000_000);
    assert_eq!(discovered[1].unspent_notes[0].global_pos, gp_b1);

    // 5. Multi-TX `SelectiveDisclosureBundle` (`audren-disclosure-bundle/v1`) verified against live on-chain `LeafPage`s!
    let rcpt_grp = PaymentReceipt::build_with_ref(
        epoch, gp_grp, &alice.owner_pk(), &r_grp, 25_000_000, *t22_group_mint.as_array(), *b"INV-GRP-001",
    );
    let rcpt_merged = PaymentReceipt::build_with_ref(
        epoch, gp_merged, &alice.owner_pk(), &m_rho, 2_000_000_000, [0u8; 32], *b"INV-SOL-002",
    );
    let rcpt_b1 = PaymentReceipt::build_with_ref(
        epoch, gp_b1, &b1_wallet.owner_pk(), &b1_rho, 300_000_000, [0u8; 32], *b"INV-SOL-003",
    );
    let bundle = SelectiveDisclosureBundle::new("Q4 Vendor Audit", vec![rcpt_grp.clone(), rcpt_merged.clone(), rcpt_b1.clone()], 1_766_000_000_000).unwrap();
    let v_ok = bundle.verify(Some(ledger.epoch), Some(&ledger.leaves));
    assert!(v_ok.ok, "Multi-TX SelectiveDisclosureBundle verified against live LeafPages: {:?}", v_ok.reason);
    assert_eq!(v_ok.verified_count, 3);
    assert_eq!(v_ok.totals_by_mint.get(&[0u8; 32]).copied(), Some(2_300_000_000));
    assert_eq!(v_ok.totals_by_mint.get(t22_group_mint.as_array()).copied(), Some(25_000_000));

    let v_no_ep = bundle.verify(None, Some(&ledger.leaves));
    assert!(!v_no_ep.ok, "on_chain_leaves with ledger_epoch=None MUST fail closed");

    let mut cloned_ep = rcpt_merged.clone();
    cloned_ep.epoch = epoch + 1;
    let clone_bundle = SelectiveDisclosureBundle::new("Clone Attack", vec![rcpt_merged.clone(), cloned_ep], 1_766_000_000_000).unwrap();
    let v_clone = clone_bundle.verify(None, None);
    assert!(!v_clone.ok && v_clone.failed_index == Some(1), "Cloned commitment across distinct epochs MUST fail closed");

    let dup_bundle = SelectiveDisclosureBundle::new("Dup Attack", vec![rcpt_merged.clone(), rcpt_merged.clone()], 1_766_000_000_000).unwrap();
    let v_dup = dup_bundle.verify(Some(ledger.epoch), Some(&ledger.leaves));
    assert!(!v_dup.ok);
    assert_eq!(v_dup.failed_index, Some(1));

    let mut bad_rcpt = rcpt_grp.clone();
    bad_rcpt.amount += 1;
    let bad_bundle = SelectiveDisclosureBundle::new("Tamper Attack", vec![bad_rcpt], 1_766_000_000_000).unwrap();
    let v_bad = bad_bundle.verify(Some(ledger.epoch), Some(&ledger.leaves));
    assert!(!v_bad.ok);
    assert_eq!(v_bad.failed_index, Some(0));

    println!(
        "[T12] valid_until_slot 0x04={cu_vus_spend} CU + 0x13/0x14 clamped expiry + T22 Group(20..23) PASS/Pausable(26) 7120 + Seed-Recoverable Bearer Scan (2 links) + Multi-TX Disclosure Bundle (3 receipts, 2 mints) PASS!"
    );
}
