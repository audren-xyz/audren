//! Comprehensive End-to-End, Adversarial Red-Team & Worst-Case Depth-30 IMT CU Proof Suite
//! running against the freshly compiled sBPFv3 `audren.so`, `audren_mock_router.so`,
//! `audren_mock_hook.so` and `audren_mock_cpi_caller.so` on stock `LiteSVM 0.18.3`.

use std::collections::HashSet;
use std::path::PathBuf;

use audren_client::directory::{directory_text, key_id};
use audren_client::disclosure::{
    compute_permission_challenge, generate_mode3_threshold_proof, permission_verifier_id,
    verify_mode3_threshold_proof, GrantExpectations, Mode3Expectations,
    Mode3Reject, PaymentReceipt, PermissionProofVerifier, PermissionReject, PermissionSnapshot,
    ProofPermissionGrant, ProofPermissionRequest, SelectiveDisclosureBundle, SnapshotKind,
    DEFAULT_PERMISSION_SCOPE_ID,
};
use audren_client::ix::{
    compute_defi_ctx, compute_spend_ctx, compute_ticket_open_ctx, compute_timelock_hash,
    encode_defi_rec_bundle, hash_router_spec, ix_admin_control, ix_card_pay, ix_card_reclaim,
    ix_card_swap, ix_card_swap_reshield, ix_card_sweep_closed, ix_close_proof_buf, ix_close_proof_state,
    ix_deposit_masp, ix_deposit_masp_defi_dst, ix_exec_via_escrow_masp, ix_finish_resumable_spend, ix_fold_nullifiers,
    ix_init_ciphertext_page, ix_init_compact_memo_page, ix_init_leaf_page, ix_init_masp_epoch,
    ix_init_spending_card, ix_open_defi_escrow, ix_pin_checkpoint, ix_register_asset_vault,
    ix_register_stealth_dir, ix_revoke_stealth_dir, ix_settle_defi_escrow, ix_spend_masp, ix_start_resumable_spend,
    ix_write_proof_chunk, normalize_router_accounts_for_hash, plan_proof_chunks,
    with_dst_deposit_attester, with_src_deposit_attester, CardSwapReshieldParams, ExecViaEscrowParams,
    FinishResumableSpendParams, OpenDefiEscrowParams, SettleAction, SpendMaspParams, StartResumableSpendParams,
};
use audren_client::pda;
use audren_client::trees::{
    fold_witnesses, imt_snapshot_for, verify_leaf_pages, AudrenLedgerState, LedgerError, ParsedCardState,
    ParsedCheckpointRing, ParsedImtShard, ParsedMaspPool, ParsedPoolConfig, SnapshotFloors,
};
use audren_client::{
    compute_card_swap_reshield_dst, scan_incoming_with_ivk, AudrenWallet, CardSwap, CardTap, CardTerms, EphemeralDefi,
    KeyScope, NoteRecoverySource, SpendingCard,
};
use audren_core::{
    imt_shard_of, ADMIN_ACCEPT_AUTHORITY, ADMIN_CANCEL_TIMELOCK, ADMIN_EXECUTE_TIMELOCK,
    ADMIN_INSTANT_PAUSE_TIGHTEN, ADMIN_SCHEDULE_TIMELOCK, ASSET_NATIVE_SOL, ASSET_SPL_TOKEN,
    ASSET_TOKEN_2022, BPF_LOADER_UPGRADEABLE_ID, CARD_FLAG_CLOSE_CARD, CARD_FLAG_RE_SHIELD, CLUSTER_ID_DEVNET,
    CLUSTER_ID_MAINNET, COMPACT_MEMO_HDR, CT_PAGE_HDR, CARD_ACCOUNT_SIZE, CU_LIMIT_FINISH_RESUMABLE, CU_LIMIT_FOLD_NULLIFIERS,
    CU_LIMIT_SPEND_UNION, CU_LIMIT_START_RESUMABLE,
    DEFAULT_PROGRAM_ID, DEP_FLAG_HAS_DEFI_DST, DEP_FLAG_HAS_SB55, IMT_RING, IMT_SHARDS,
    INV_REF_LEN, MAGIC_CARD_CLOSED, PAUSE_HARD,
    PAUSE_LIVE, PAUSE_SOFT, SPEND_FLAG_AUTO_CLOSE_PROOF,
    SPEND_FLAG_BOUND_RELAYER, SPEND_FLAG_HAS_BOB, SPEND_FLAG_HAS_BOB_CH55,
    SPEND_FLAG_HAS_BOB_XWING, SPEND_FLAG_HAS_CHG, SPEND_FLAG_HAS_SB55, SPEND_FLAG_PROOF_IN_ACC,
    SPL_TOKEN_PROGRAM_ID, SUITE_1IN_UNION, SUITE_2IN_UNION, SYSTEM_PROGRAM_ID,
    TIMELOCK_GRACE_SLOTS, TKT_FLAG_AUTO_CLOSE_PROOF, TKT_FLAG_PROOF_IN_ACC,
    TKT_FLAG_REFUND_LEFTOVER, TL_SUB_SET_MIN_CKPT_INTERVAL, TL_SUB_SET_PAUSED,
    TL_SUB_SET_PENDING_AUTHORITY, TOKEN_2022_PROGRAM_ID,
};
use audren_prover::{
    digest_to_bytes, hash_note_u64, hash_nullifier, native_sol_asset_id,
    prove_audren_proof, send_stealth_xwing_deterministic, sha256_slices, AssetRef, AudrenPublicAddress,
    AudrenSpendWitness, HostSha256, ImtClient, Kb, RedundantForestClient, CH_DIR_INIT_TO_RESP,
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

#[path = "litesvm/assets.rs"]
mod assets;
#[path = "litesvm/cards.rs"]
mod cards;
#[path = "litesvm/directory.rs"]
mod directory;
#[path = "litesvm/refusals.rs"]
mod refusals;
#[path = "litesvm/shards.rs"]
mod shards;
#[path = "litesvm/swaps.rs"]
mod swaps;

/// The cluster every test pool says it is on.
const CLUSTER: [u8; 32] = CLUSTER_ID_DEVNET;
/// The key scope of a wallet on that cluster.
const SCOPE: KeyScope<'static> = KeyScope { program_id: &DEFAULT_PROGRAM_ID, cluster: "devnet", epoch: 0 };

fn token(mint: &Address, decimals: u8) -> AssetRef {
    AssetRef::new(mint.to_bytes(), decimals)
}

/// The Card of `wallet` with this number and these terms.
fn test_card(
    wallet: &AudrenWallet,
    card_number: u64,
    asset_kind: u8,
    mint: &[u8; 32],
    reclaim_dest: &[u8; 32],
    inactivity_slots: u64,
    next_tap: u16,
) -> SpendingCard {
    let terms = CardTerms {
        program_id: &DEFAULT_PROGRAM_ID, cluster_id: &CLUSTER, asset_kind, mint, reclaim_dest, inactivity_slots,
    };
    wallet.spending_card(card_number, &terms, next_tap).unwrap()
}

/// `0x06` register, signed by the Solana wallet `owner` as its owner would.
fn register_dir_ix(pid: &Address, owner: &Keypair, keys: &AudrenPublicAddress) -> Instruction {
    let text = directory_text(&owner.pubkey(), pid, &CLUSTER, &key_id(keys));
    let signature: [u8; 64] = owner.sign_message(text.as_bytes()).into();
    ix_register_stealth_dir(pid, &CLUSTER, &owner.pubkey(), keys, &signature).unwrap()
}

/// The vault of an asset as a verifier reads it from the chain.
fn on_chain_vault(svm: &LiteSVM, pid: &Address, epoch: u32, asset: &AssetRef) -> audren_client::trees::ParsedAssetVault {
    let address = pda::asset_vault_pda(pid, epoch, asset.id()).0;
    let account = svm.get_account(&address).expect("the token is registered");
    assert_eq!(account.owner, *pid);
    audren_client::trees::ParsedAssetVault::parse(&account.data).unwrap()
}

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
    let (chunks, tail) = plan_proof_chunks(proof, max_chunk, max_inline).unwrap();
    if chunks.is_empty() {
        return (None, tail);
    }
    let buf_len = (proof.len() - tail.len()) as u16;
    for (off, ch) in chunks {
        let ix = ix_write_proof_chunk(pid, &payer.pubkey(), nonce, off as u16, buf_len, &ch).unwrap();
        send_ixs(svm, payer, &[], vec![ix]).expect("WriteProofChunk");
    }
    (Some(pda::proof_buf_pda(pid, &payer.pubkey(), nonce).0), tail)
}

fn hex_encode(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// The `audren.so` under test. With `AUDREN_VERIFIABLE_ELF`, its size and hashes must match the build manifest.
fn resolve_verified_audren_elf() -> PathBuf {
    let root = workspace_root();
    let explicit_elf = std::env::var("AUDREN_VERIFIABLE_ELF").ok().filter(|s| !s.is_empty());
    let elf_path = match &explicit_elf {
        Some(p) => {
            let pb = PathBuf::from(p);
            if pb.is_absolute() { pb } else { root.join(pb) }
        }
        None => root.join("target/deploy/audren.so"),
    };
    let bytes = std::fs::read(&elf_path).expect("read selected audren.so");
    let raw_sha = hex_encode(&sha256_slices(&[&bytes]));
    let mut trim_end = bytes.len();
    while trim_end > 0 && bytes[trim_end - 1] == 0 {
        trim_end -= 1;
    }
    let exec_hash = hex_encode(&sha256_slices(&[&bytes[..trim_end]]));

    let manifest_env = std::env::var("AUDREN_VERIFIABLE_MANIFEST").ok().filter(|s| !s.is_empty());
    let manifest_path = match manifest_env {
        Some(p) => {
            let pb = PathBuf::from(p);
            Some(if pb.is_absolute() { pb } else { root.join(pb) })
        }
        None if explicit_elf.is_some() => Some(root.join("program/target/deploy/audren.verifiable.json")),
        None => None,
    };
    if let Some(mp) = manifest_path {
        let meta: serde_json::Value = serde_json::from_str(
            &std::fs::read_to_string(&mp).expect("read verifiable manifest"),
        )
        .expect("parse verifiable manifest");
        assert_eq!(
            meta["elf_bytes"].as_u64(),
            Some(bytes.len() as u64),
            "verifiable ELF byte length mismatch against manifest"
        );
        assert_eq!(
            meta["elf_sha256"].as_str(),
            Some(raw_sha.as_str()),
            "verifiable ELF raw SHA-256 mismatch against manifest"
        );
        assert_eq!(
            meta["executable_hash"].as_str(),
            Some(exec_hash.as_str()),
            "verifiable ELF executable_hash mismatch against manifest"
        );
        assert_eq!(
            meta["worktree_clean"].as_bool(),
            Some(true),
            "verifiable manifest worktree_clean must be true"
        );
    }
    elf_path
}

fn setup_env() -> (LiteSVM, Address, Keypair, Keypair) {
    let mut svm = LiteSVM::new();
    let pid = Address::new_from_array(DEFAULT_PROGRAM_ID);
    let deploy = workspace_root().join("target/deploy");
    let audren_elf = resolve_verified_audren_elf();
    svm.add_program_from_file(pid, audren_elf)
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
            vec![ix_init_masp_epoch(&pid, &impostor.pubkey(), epoch, 100, 10, &guardian.pubkey(), &CLUSTER).unwrap()],
        ),
        7137,
        "non-upgrade-authority epoch-0 init rejected",
    );

    let init_cu = send_ixs(
        &mut svm,
        &authority,
        &[],
        vec![
            ix_init_masp_epoch(&pid, &authority.pubkey(), epoch, 100, 10, &guardian.pubkey(), &CLUSTER).unwrap(),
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

    // Register Native SOL (governed guard), USDC (SPL), T22 (2.5% TransferFee), and an attested+TVL-capped mint
    let usdc_mint = Address::new_from_array([0xA1u8; 32]);
    let t22_mint = Address::new_from_array([0xB2u8; 32]);
    let dyn_mint = Address::new_from_array([0xC3u8; 32]);
    let bad_t22_mint = Address::new_from_array([0xD4u8; 32]);
    let freeze_mint = Address::new_from_array([0xE5u8; 32]);
    let attested_mint = Address::new_from_array([0xF6u8; 32]);
    create_spl_mint(&mut svm, usdc_mint, 6, None);
    create_t22_mint(&mut svm, t22_mint, 6, Some(250), false); // 2.5% fee
    create_spl_mint(&mut svm, dyn_mint, 9, None);
    create_t22_mint(&mut svm, bad_t22_mint, 6, None, true); // PermanentDelegate forbidden
    create_spl_mint(&mut svm, freeze_mint, 6, Some(impostor.pubkey()));
    create_spl_mint(&mut svm, attested_mint, 6, Some(attester.pubkey()));

    assert_custom_err(
        send_ixs(
            &mut svm,
            &authority,
            &[],
            vec![ix_register_asset_vault(
                &pid, &authority.pubkey(), epoch, ASSET_TOKEN_2022, token(&bad_t22_mint, 6), Some(&t22_id),
                false, true, 1, 0, 0, 0, 0, None,
            ).unwrap()],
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
                &pid, &authority.pubkey(), epoch, ASSET_SPL_TOKEN, token(&freeze_mint, 6), Some(&spl_id),
                false, false, 1, 0, 0, 0, 0, None,
            ).unwrap()],
        ),
        7132,
        "Freezable mint rejected when allow_freezable=0",
    );
    // Non-authority custom guard / TVL cap / attester rejected; neutral default permissionless registration SUCCEEDS + is idempotent
    assert_custom_err(
        send_ixs(
            &mut svm,
            &impostor,
            &[],
            vec![ix_register_asset_vault(
                &pid, &impostor.pubkey(), epoch, ASSET_SPL_TOKEN, token(&dyn_mint, 9), Some(&spl_id),
                true, true, 1, 10_000, 5_000, 100, 0, None,
            ).unwrap()],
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
                &pid, &impostor.pubkey(), epoch, ASSET_SPL_TOKEN, token(&dyn_mint, 9), Some(&spl_id),
                false, true, 1, 0, 0, 0, 0, None,
            ).unwrap(),
            // Idempotent repeat in the same TX
            ix_register_asset_vault(
                &pid, &impostor.pubkey(), epoch, ASSET_SPL_TOKEN, token(&dyn_mint, 9), Some(&spl_id),
                false, true, 1, 0, 0, 0, 0, None,
            ).unwrap(),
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
                &pid, &authority.pubkey(), epoch, ASSET_NATIVE_SOL, AssetRef::NATIVE_SOL, None,
                true, true, 1_000, 8_000_000_000, 5_000_000_000, 100, 0, None,
            ).unwrap(),
            ix_register_asset_vault(
                &pid, &authority.pubkey(), epoch, ASSET_SPL_TOKEN, token(&usdc_mint, 6), Some(&spl_id),
                false, true, 1, 0, 0, 0, 0, None,
            ).unwrap(),
            ix_register_asset_vault(
                &pid, &authority.pubkey(), epoch, ASSET_TOKEN_2022, token(&t22_mint, 6), Some(&t22_id),
                false, true, 1, 0, 0, 0, 0, None,
            ).unwrap(),
            ix_register_asset_vault(
                &pid, &authority.pubkey(), epoch, ASSET_SPL_TOKEN, token(&attested_mint, 6), Some(&spl_id),
                false, true, 1, 0, 0, 0, 50_000, Some(&attester.pubkey()),
            ).unwrap(),
        ],
    )
    .expect("Register SOL, USDC, T22, and Attested vaults");

    let sol_asset = native_sol_asset_id();
    let usdc_asset = token(&usdc_mint, 6).id();
    let t22_asset = token(&t22_mint, 6).id();
    let dyn_asset = token(&dyn_mint, 9).id();
    let att_asset = token(&attested_mint, 6).id();

    // -------------------------------------------------------------------------
    // T2: O(1) Deposits (SOL, SPL, T22 TransferFee, Permissionless DYN, Full u64, Attester/TVL Cap & audren-cpi)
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
    let huge_u64_amt: u64 = (1u64 << 54) + 123_456_789; // > 2^53 full 64-bit u64 amount
    create_token_account(&mut svm, alice_usdc_ata, spl_id, usdc_mint, authority.pubkey(), huge_u64_amt + 1_000_000_000, false);
    create_token_account(&mut svm, alice_t22_ata, t22_id, t22_mint, authority.pubkey(), 100_000_000, true);
    create_token_account(&mut svm, alice_dyn_ata, spl_id, dyn_mint, authority.pubkey(), 50_000_000, false);
    create_token_account(&mut svm, alice_att_ata, spl_id, attested_mint, authority.pubkey(), 100_000, false);

    // Verify `deposit_attester` (`7148`) and `vault_tvl_cap` (`7145`) enforcement
    let (rho_att, cm_att, _, _) = alice.seal_self_backup(40_000, att_asset, [99; 12]).unwrap();
    assert_custom_err(
        send_ixs(
            &mut svm,
            &authority,
            &[],
            vec![ix_deposit_masp(
                &pid, &authority.pubkey(), epoch, ASSET_SPL_TOKEN, token(&attested_mint, 6), Some(&spl_id), Some(&alice_att_ata),
                40_000, &alice.owner_pk(), &rho_att, 0, None, None, None,
            ).unwrap()],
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
                &pid, &authority.pubkey(), epoch, ASSET_SPL_TOKEN, token(&attested_mint, 6), Some(&spl_id), Some(&alice_att_ata),
                60_000, &alice.owner_pk(), &rho_att, 0, None, None, Some(&attester.pubkey()),
            ).unwrap()],
        ),
        7145,
        "Deposit exceeding vault_tvl_cap rejected",
    );
    send_ixs(
        &mut svm,
        &authority,
        &[&attester],
        vec![ix_deposit_masp(
            &pid, &authority.pubkey(), epoch, ASSET_SPL_TOKEN, token(&attested_mint, 6), Some(&spl_id), Some(&alice_att_ata),
            40_000, &alice.owner_pk(), &rho_att, 0, None, None, Some(&attester.pubkey()),
        ).unwrap()],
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
            &pid, &authority.pubkey(), epoch, ASSET_NATIVE_SOL, AssetRef::NATIVE_SOL, None, None,
            3_000_000_000, &alice.owner_pk(), &rho0, 0, Some((vt0, sb0, 0)), None, None,
        ).unwrap()],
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
            &pid, &authority.pubkey(), epoch, ASSET_SPL_TOKEN, token(&usdc_mint, 6), Some(&spl_id), Some(&alice_usdc_ata),
            100_000_000, &alice.owner_pk(), &rho1, 0, Some((vt1, sb1, 0)), None, None,
        ).unwrap()],
    )
    .expect("Deposit USDC");
    let gp1 = forest.append(cm1);

    // Note 3: T22 deposit (10_000_000 gross -> 9_750_000 net after 2.5% fee)
    let (rho2, cm2, vt2, sb2) = alice.seal_self_backup(9_750_000, t22_asset, [3; 12]).unwrap();
    send_ixs(
        &mut svm,
        &authority,
        &[],
        vec![ix_deposit_masp(
            &pid, &authority.pubkey(), epoch, ASSET_TOKEN_2022, token(&t22_mint, 6), Some(&t22_id), Some(&alice_t22_ata),
            10_000_000, &alice.owner_pk(), &rho2, 0, Some((vt2, sb2, 0)), None, None,
        ).unwrap()],
    )
    .expect("Deposit T22 net credit");
    let gp2 = forest.append(cm2);

    // Note 4 (triggers 1-hash O(1) merge): Full 64-bit u64 (> 2^53) USDC deposit
    let (rho3, cm3, vt3, sb3) = alice.seal_self_backup(huge_u64_amt, usdc_asset, [4; 12]).unwrap();
    send_ixs(
        &mut svm,
        &authority,
        &[],
        vec![ix_deposit_masp(
            &pid, &authority.pubkey(), epoch, ASSET_SPL_TOKEN, token(&usdc_mint, 6), Some(&spl_id), Some(&alice_usdc_ata),
            huge_u64_amt, &alice.owner_pk(), &rho3, 0, Some((vt3, sb3, 0)), None, None,
        ).unwrap()],
    )
    .expect("Deposit full 64-bit u64");
    let gp3 = forest.append(cm3);

    // Note 5: Permissionless DYN deposit via `audren-cpi` (`mock-cpi-caller`, 55 B SelfBackup)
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
    let (bearer_link, bearer_pk, bearer_rho) = AudrenWallet::create_bearer_link([0x55u8; 32], &AssetRef::NATIVE_SOL);
    let bearer_cm = hash_note_u64(&bearer_pk, &bearer_rho, 500_000_000, sol_asset);
    send_ixs(
        &mut svm,
        &authority,
        &[],
        vec![ix_deposit_masp(
            &pid, &authority.pubkey(), epoch, ASSET_NATIVE_SOL, AssetRef::NATIVE_SOL, None, None,
            500_000_000, &bearer_pk, &bearer_rho, 0, None, None, None,
        ).unwrap()],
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
        Some((&chg_vt, &chg_sb)), None, None, Some(&authority.pubkey()), None,
    ).unwrap();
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

    // Unsupported suite (e.g. suite_id = 2) MUST fail closed with `7115`
    let imt_w0 = imt.build_witness(&nf0_b).unwrap();
    let mut unknown_suite = ix_spend_masp(&SpendMaspParams {
        pid: &pid, payer: &authority.pubkey(), epoch, suite_id: SUITE_1IN_UNION,
        target_seq: None, use_checkpoint: false, live_next_seq: forest.state.next_seq, live_nf_count: spent_nfs.len() as u32,
        nf1: nf0_b, imt_wit1: &imt_w0,
        cm_chg: Some(chg_cm), cm_bob: None, pub_amount: 1_000_000_000, relayer_fee: 10_000_000,
        asset_kind: ASSET_NATIVE_SOL, asset_id: sol_asset, mint: None, token_prog: None,
        recipient: Some(&merchant_sol), fee_dest: Some(&authority.pubkey()),
        sb55: Some((chg_vt, chg_sb)), bob_ch55: None, bob_xwing: None,
        memo_page1: Some(0), memo_page2: None, ct_page: None,
        proof_buf: None, proof_inline: &[1u8; 64], bound_relayer: Some(&authority.pubkey()),
        valid_until_slot: None,
    }).unwrap();
    assert_eq!(unknown_suite.data[..2], [0x04, SUITE_1IN_UNION]);
    unknown_suite.data[1] = 2;
    assert_custom_err(send_ixs(&mut svm, &authority, &[], vec![unknown_suite]), 7115, "Unsupported suite_id=2 rejected fail-closed");

    // Upload SUITE_1IN_UNION proof in 4 kB chunks & execute with auto_close_proof
    let (pbuf_u, tail_u) = upload_proof_chunks(&mut svm, &pid, &authority, 1001, &pf_u, 3_600, 3_200);
    // Test bound_relayer mismatch (7131) before honest execution
    let mut other_payer = ix_spend_masp(&SpendMaspParams {
        pid: &pid, payer: &authority.pubkey(), epoch, suite_id: SUITE_1IN_UNION,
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
    }).unwrap();
    other_payer.accounts[0].pubkey = impostor.pubkey();
    assert_custom_err(send_ixs(&mut svm, &impostor, &[], vec![other_payer]), 7131, "bound_relayer mismatch rejected");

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
        }).unwrap()],
    )
    .expect("SUITE_1IN_UNION spend + auto_close_proof");
    let _gp_chg0 = forest.append(chg_cm);
    imt.claim(HostSha256, &nf0_b).unwrap();
    spent_nfs.insert(nf0_b);
    assert_eq!(svm.get_account(&merchant_sol).unwrap().lamports, 1_000_000_000);
    assert!(svm.get_account(pbuf_u.as_ref().unwrap()).map(|a| a.lamports).unwrap_or(0) == 0);
    println!("[T3] SUITE_1IN_UNION (0-conjecture, {} B proof) SpendMasp: {spend_u_cu} CU", pf_u.len());

    // Double-spend MUST fail with 7109 (replaying the exact valid proof against historical `snap_t3`), also with a witness
    // that is for the current tree.
    let imt_w0_after = imt.shard_of(&nf0_b).build_witness(&[0xFEu8; 32]).unwrap();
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
            }).unwrap()],
        ),
        7109,
        "Double-spend rejected",
    );
    // Manual `0x0A CloseProofBuf` rent recovery works
    send_ixs(&mut svm, &authority, &[], vec![ix_close_proof_buf(&pid, &authority.pubkey(), 1002)])
        .expect("CloseProofBuf refunds rent");

    // -------------------------------------------------------------------------
    // T4: Governance (`0x10`), Guardian PAUSE_SOFT vs PAUSE_HARD, Soft-Pause Full Exit, & Timelock
    // -------------------------------------------------------------------------
    // Guardian CANNOT set PAUSE_HARD (`7137`)
    assert_custom_err(
        send_ixs(&mut svm, &guardian, &[], vec![ix_admin_control(&pid, &guardian.pubkey(), epoch, ADMIN_INSTANT_PAUSE_TIGHTEN, &[PAUSE_HARD], None).unwrap()]),
        7137,
        "Guardian PAUSE_HARD rejected",
    );
    // Guardian CAN set PAUSE_SOFT
    send_ixs(&mut svm, &guardian, &[], vec![ix_admin_control(&pid, &guardian.pubkey(), epoch, ADMIN_INSTANT_PAUSE_TIGHTEN, &[PAUSE_SOFT], None).unwrap()])
        .expect("Guardian PAUSE_SOFT");
    // Deposits rejected during PAUSE_SOFT (`7138`)
    assert_custom_err(
        send_ixs(
            &mut svm, &authority, &[],
            vec![ix_deposit_masp(&pid, &authority.pubkey(), epoch, ASSET_NATIVE_SOL, AssetRef::NATIVE_SOL, None, None, 10_000, &alice.owner_pk(), &rho0, 0, None, None, None).unwrap()],
        ),
        7138,
        "Deposit blocked during PAUSE_SOFT",
    );
    // FULL PUBLIC EXIT of Bearer Claim Link (`audb1...`) SUCCEEDS even during PAUSE_SOFT
    let (bearer_id, dec_bearer_rho, _) = AudrenWallet::open_bearer_link(&bearer_link).unwrap();
    let bearer_dest = Keypair::new().pubkey();
    let ctx_ex = compute_spend_ctx(
        &pid, epoch, SUITE_1IN_UNION, SPEND_FLAG_PROOF_IN_ACC | SPEND_FLAG_AUTO_CLOSE_PROOF,
        u32::MAX, 500_000_000, 0, Some(&bearer_dest), None, Some(&sol_vault), None, None, None, None, None,
    ).unwrap();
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
        }).unwrap()],
    )
    .expect("Bearer Claim Link full public exit succeeds under PAUSE_SOFT");
    imt.claim(HostSha256, &nf_b).unwrap();
    spent_nfs.insert(nf_b);
    assert_eq!(svm.get_account(&bearer_dest).unwrap().lamports, 500_000_000);

    // Timelock: unpause + update `min_ckpt_interval_slots` + test early (7139), guardian-cancel blocked (7137), & expired (7144)
    let sub_unpause = [TL_SUB_SET_PAUSED, PAUSE_LIVE];
    let h_unpause = compute_timelock_hash(epoch, &sub_unpause);
    send_ixs(&mut svm, &authority, &[], vec![ix_admin_control(&pid, &authority.pubkey(), epoch, ADMIN_SCHEDULE_TIMELOCK, &h_unpause, None).unwrap()])
        .expect("Schedule unpause");
    assert_custom_err(
        send_ixs(&mut svm, &guardian, &[], vec![ix_admin_control(&pid, &guardian.pubkey(), epoch, ADMIN_CANCEL_TIMELOCK, &[], None).unwrap()]),
        7137,
        "Guardian cannot cancel timelock",
    );
    assert_custom_err(
        send_ixs(&mut svm, &authority, &[], vec![ix_admin_control(&pid, &authority.pubkey(), epoch, ADMIN_EXECUTE_TIMELOCK, &sub_unpause, None).unwrap()]),
        7139,
        "Early timelock execute rejected",
    );
    warp_slots(&mut svm, &mut cur_slot, 105);
    send_ixs(&mut svm, &authority, &[], vec![ix_admin_control(&pid, &authority.pubkey(), epoch, ADMIN_EXECUTE_TIMELOCK, &sub_unpause, None).unwrap()])
        .expect("Execute unpause");

    let mut sub_ckpt_iv = vec![TL_SUB_SET_MIN_CKPT_INTERVAL];
    sub_ckpt_iv.extend_from_slice(&20u64.to_le_bytes());
    let h_ckpt_iv = compute_timelock_hash(epoch, &sub_ckpt_iv);
    send_ixs(&mut svm, &authority, &[], vec![ix_admin_control(&pid, &authority.pubkey(), epoch, ADMIN_SCHEDULE_TIMELOCK, &h_ckpt_iv, None).unwrap()])
        .expect("Schedule min_ckpt_interval_slots=20");
    warp_slots(&mut svm, &mut cur_slot, 105);
    send_ixs(&mut svm, &authority, &[], vec![ix_admin_control(&pid, &authority.pubkey(), epoch, ADMIN_EXECUTE_TIMELOCK, &sub_ckpt_iv, None).unwrap()])
        .expect("Execute min_ckpt_interval_slots=20");

    // Verify Timelock expiry (`7144`) + 2-step Authority Transfer + Epoch 1 chained init
    let new_auth = Keypair::new();
    svm.airdrop(&new_auth.pubkey(), 10_000_000_000).unwrap();
    let mut sub_auth = vec![TL_SUB_SET_PENDING_AUTHORITY];
    sub_auth.extend_from_slice(new_auth.pubkey().as_ref());
    let h_auth = compute_timelock_hash(epoch, &sub_auth);
    send_ixs(&mut svm, &authority, &[], vec![ix_admin_control(&pid, &authority.pubkey(), epoch, ADMIN_SCHEDULE_TIMELOCK, &h_auth, None).unwrap()]).unwrap();
    warp_slots(&mut svm, &mut cur_slot, 105 + TIMELOCK_GRACE_SLOTS + 1);
    assert_custom_err(
        send_ixs(&mut svm, &authority, &[], vec![ix_admin_control(&pid, &authority.pubkey(), epoch, ADMIN_EXECUTE_TIMELOCK, &sub_auth, None).unwrap()]),
        7144,
        "Expired timelock rejected",
    );
    // Re-schedule and complete 2-step transfer + cancel test
    send_ixs(&mut svm, &authority, &[], vec![ix_admin_control(&pid, &authority.pubkey(), epoch, ADMIN_CANCEL_TIMELOCK, &[], None).unwrap()]).unwrap();
    send_ixs(&mut svm, &authority, &[], vec![ix_admin_control(&pid, &authority.pubkey(), epoch, ADMIN_SCHEDULE_TIMELOCK, &h_auth, None).unwrap()]).unwrap();
    warp_slots(&mut svm, &mut cur_slot, 105);
    send_ixs(&mut svm, &authority, &[], vec![ix_admin_control(&pid, &authority.pubkey(), epoch, ADMIN_EXECUTE_TIMELOCK, &sub_auth, None).unwrap()]).unwrap();
    send_ixs(&mut svm, &new_auth, &[], vec![ix_admin_control(&pid, &new_auth.pubkey(), epoch, ADMIN_ACCEPT_AUTHORITY, &[], None).unwrap()])
        .expect("AcceptAuthority");
    // New authority can init Epoch 1 (chained from Epoch 0 PoolConfig)
    send_ixs(&mut svm, &new_auth, &[], vec![ix_init_masp_epoch(&pid, &new_auth.pubkey(), 1, 100, 10, &guardian.pubkey(), &CLUSTER).unwrap()])
        .expect("Chained Epoch 1 init by accepted authority");
    println!("[T4] Governance, Guardian PAUSE_SOFT, Bearer Exit, Timelock Grace & 2-Step Authority Transfer PASS");

    // -------------------------------------------------------------------------
    // T5: Hybrid X-Wing (`1,166 B` + `inv_ref`) + `55 B` Contact Channels (`SUITE_1IN_UNION`)
    // -------------------------------------------------------------------------
    let bob_signer = Keypair::new();
    svm.airdrop(&bob_signer.pubkey(), 5_000_000_000).unwrap();
    let bob_pub = bob.public_address();
    send_ixs(
        &mut svm,
        &bob_signer,
        &[],
        vec![register_dir_ix(&pid, &bob_signer, &bob_pub)],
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
        None, None, None, Some((&chg1_vt, &chg1_sb)), None, Some(&xw_mail), None, None,
    ).unwrap();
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
        }).unwrap()],
    )
    .expect("X-Wing private transfer");
    let gp_chg1 = forest.append(chg1_cm);
    let gp_bob1 = forest.append(bob_cm1);
    imt.claim(HostSha256, &nf_xw).unwrap();
    spent_nfs.insert(nf_xw);

    // Repeat payment to Bob over rotated `55 B` Contact Channel (rotate 3× -> rot_epoch = 3)
    ch_a2b.rotate();
    ch_a2b.rotate();
    ch_a2b.rotate();
    let (chg2_rho, chg2_cm, chg2_vt, chg2_sb) = alice.seal_self_backup(45_000_000, usdc_asset, [12; 12]).unwrap();
    let (bob_rho2, bob_cm2, bob_vt2, bob_ch2) =
        ch_a2b.seal_payment_deterministic(CH_DIR_INIT_TO_RESP, [13; 12], 15_000_000, usdc_asset, inv_ref_ch).unwrap();
    let f_ch = SPEND_FLAG_PROOF_IN_ACC | SPEND_FLAG_HAS_CHG | SPEND_FLAG_HAS_BOB | SPEND_FLAG_HAS_SB55 | SPEND_FLAG_HAS_BOB_CH55 | SPEND_FLAG_AUTO_CLOSE_PROOF;
    let ctx_ch = compute_spend_ctx(
        &pid, epoch, SUITE_1IN_UNION, f_ch, u32::MAX, 0, 0,
        None, None, None, Some((&chg2_vt, &chg2_sb)), Some((&bob_vt2, &bob_ch2)), None, None, None,
    ).unwrap();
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
        }).unwrap()],
    )
    .expect("55 B ContactChannel repeat transfer");
    let _gp_chg2 = forest.append(chg2_cm);
    let gp_bob2 = forest.append(bob_cm2);
    imt.claim(HostSha256, &nf_ch).unwrap();
    spent_nfs.insert(nf_ch);
    println!("[T5] SUITE_1IN_UNION X-Wing ({} B): {xw_cu} CU | 55 B ContactChannel ({} B): {ch_cu} CU", pf_xw.len(), pf_ch.len());

    // -------------------------------------------------------------------------
    // T6: Zero-Conjecture 2-Stage Resumable `SUITE_2IN_UNION` (`0x13`/`0x14`/`0x15`) +
    //     `0x16 PinCheckpoint` Surviving 270-Deposit 1-Slot RootHistory Eviction DoS
    // -------------------------------------------------------------------------
    let pin_cu = send_ixs(&mut svm, &authority, &[], vec![ix_pin_checkpoint(&pid, epoch)])
        .expect("0x16 PinCheckpoint");
    // Immediate second pin MUST fail with `7146` (`min_ckpt_interval_slots = 20`)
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
        None, None, None, Some((&bob_m_vt, &bob_m_sb)), None, None, None, None,
    ).unwrap();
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

    // Flood 270 concurrent SOL deposits in the SAME slot -> completely evicts `snap_seq` from `RootHistory`
    for i in 0u32..270 {
        let lp_id = forest.state.next_seq >> 8;
        let r = [Kb(1000 + i), Kb(2), Kb(3), Kb(4), Kb(5), Kb(6), Kb(7), Kb(8)];
        let c = hash_note_u64(&alice.owner_pk(), &r, 1_000, sol_asset);
        send_ixs(
            &mut svm,
            &authority,
            &[],
            vec![ix_deposit_masp(
                &pid, &authority.pubkey(), epoch, ASSET_NATIVE_SOL, AssetRef::NATIVE_SOL, None, None,
                1_000, &alice.owner_pk(), &r, lp_id, None, None, None,
            ).unwrap()],
        )
        .expect("burst deposit");
        forest.append(c);
    }

    let nf_2a = digest_to_bytes(&pub_2in.nf1);
    let nf_2b = digest_to_bytes(&pub_2in.nf2);
    // Upload full proof to ProofBuf (`max_inline = 0`) for 2-stage resumable verification
    let (pbuf_2in_opt, tail_2in) = upload_proof_chunks(&mut svm, &pid, &authority, 1006, &pf_2in, 3_600, 0);
    assert!(tail_2in.is_empty());
    let pbuf_2in = pbuf_2in_opt.unwrap();

    // Against evicted `RootHistory` (`use_checkpoint: false`), TX A MUST fail with `7106`
    let (start_evicted_ix, _) = ix_start_resumable_spend(&StartResumableSpendParams {
        pid: &pid, payer: &authority.pubkey(), epoch, suite_id: SUITE_2IN_UNION,
        pstate_nonce: 9001, ttl_slots: 600, target_seq: Some(snap_seq), use_checkpoint: false,
        nf1: nf_2a, nf2: Some(nf_2b), cm_chg: Some(bob_m_cm), cm_bob: None,
        pub_amount: 0, relayer_fee: 0, asset_id: usdc_asset, recipient: None, fee_dest: None,
        sb55: Some((&bob_m_vt, &bob_m_sb)), bob_ch55: None, bob_xwing: None,
        proof_buf: &pbuf_2in, bound_relayer: None, valid_until_slot: None,
    }).unwrap();
    assert_custom_err(send_ixs(&mut svm, &authority, &[], vec![start_evicted_ix]), 7106, "Evicted RootHistory rejected");

    // EXACT SAME proof via `CheckpointRing` (`use_checkpoint: true`) SUCCEEDS in TX A with ZERO re-proving
    let (start_abort_ix, pstate_abort) = ix_start_resumable_spend(&StartResumableSpendParams {
        pid: &pid, payer: &authority.pubkey(), epoch, suite_id: SUITE_2IN_UNION,
        pstate_nonce: 9001, ttl_slots: 600, target_seq: Some(snap_seq), use_checkpoint: true,
        nf1: nf_2a, nf2: Some(nf_2b), cm_chg: Some(bob_m_cm), cm_bob: None,
        pub_amount: 0, relayer_fee: 0, asset_id: usdc_asset, recipient: None, fee_dest: None,
        sb55: Some((&bob_m_vt, &bob_m_sb)), bob_ch55: None, bob_xwing: None,
        proof_buf: &pbuf_2in, bound_relayer: None, valid_until_slot: None,
    }).unwrap();
    let start_cu = send_ixs(&mut svm, &authority, &[], vec![start_abort_ix])
        .expect("0x13 StartResumableSpend via CheckpointRing after 270-deposit flood");
    // Prove `0x15 CloseProofState` refunds 100% rent on abort
    send_ixs(&mut svm, &authority, &[], vec![ix_close_proof_state(&pid, &authority.pubkey(), &pstate_abort)])
        .expect("0x15 CloseProofState refunds rent");
    assert_eq!(svm.get_account(&pstate_abort).map(|a| a.lamports).unwrap_or(0), 0);

    // Now run full TX A -> intervening concurrent deposit -> TX B (`0x14 FinishResumableSpend`)
    let (start_ix, pstate_pda) = ix_start_resumable_spend(&StartResumableSpendParams {
        pid: &pid, payer: &authority.pubkey(), epoch, suite_id: SUITE_2IN_UNION,
        pstate_nonce: 9002, ttl_slots: 600, target_seq: Some(snap_seq), use_checkpoint: true,
        nf1: nf_2a, nf2: Some(nf_2b), cm_chg: Some(bob_m_cm), cm_bob: None,
        pub_amount: 0, relayer_fee: 0, asset_id: usdc_asset, recipient: None, fee_dest: None,
        sb55: Some((&bob_m_vt, &bob_m_sb)), bob_ch55: None, bob_xwing: None,
        proof_buf: &pbuf_2in, bound_relayer: None, valid_until_slot: None,
    }).unwrap();
    send_ixs(&mut svm, &authority, &[], vec![start_ix]).expect("TX A StartResumableSpend");
    // Intervening concurrent deposit between TX A & TX B -> TX B still succeeds with zero re-proving
    let r_mid = [Kb(9999), Kb(2), Kb(3), Kb(4), Kb(5), Kb(6), Kb(7), Kb(8)];
    let c_mid = hash_note_u64(&alice.owner_pk(), &r_mid, 1_000, sol_asset);
    send_ixs(
        &mut svm, &authority, &[],
        vec![ix_deposit_masp(
            &pid, &authority.pubkey(), epoch, ASSET_NATIVE_SOL, AssetRef::NATIVE_SOL, None, None,
            1_000, &alice.owner_pk(), &r_mid, forest.state.next_seq >> 8, None, None, None,
        ).unwrap()],
    ).unwrap();
    forest.append(c_mid);

    let [wit_2a, wit_2b] = [nf_2a, nf_2b].map(|nf| imt.build_witness(&nf).unwrap());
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
        }).unwrap()],
    )
    .expect("TX B 0x14 FinishResumableSpend settles & auto-closes ProofState + ProofBuf");
    assert_eq!(svm.get_account(&pstate_pda).map(|a| a.lamports).unwrap_or(0), 0);
    assert_eq!(svm.get_account(&pbuf_2in).map(|a| a.lamports).unwrap_or(0), 0);
    let gp_bob_merged = forest.append(bob_m_cm);
    imt.claim(HostSha256, &nf_2a).unwrap();
    imt.claim(HostSha256, &nf_2b).unwrap();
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
    send_ixs(
        &mut svm,
        &authority,
        &[],
        vec![Instruction::new_with_bytes(
            MOCK_ROUTER_ID,
            &[0u8], // TAG_INIT_DEX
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

    // T7: Bob swaps 30 USDC (partial fill: router consumes 20 USDC, returns 18 T22 gross; 10 USDC auto-refunded)
    // via `0x05 ExecViaEscrowMasp` using EphemeralDeFiBundle on zero-conjecture `SUITE_1IN_UNION`
    let defi_b = bob.derive_defi_ephemeral([0x71; 12]).unwrap();
    let rec_b = encode_defi_rec_bundle(&defi_b);
    let nf_defi1 = digest_to_bytes(&hash_nullifier(&bob.nk(), &bob_m_rho, gp_bob_merged));
    let (esc_auth1, _) = pda::escrow_auth_pda(&pid, epoch, &nf_defi1, &defi_b.escrow_salt);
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
    let mut router_ix1 = vec![1u8]; // TAG_SWAP
    router_ix1.extend_from_slice(&20_000_000u64.to_le_bytes()); // consumes 20 of 30 USDC -> 10 USDC leftover refund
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
        &MOCK_ROUTER_ID, &router_ix1, &router_accs1, Some((&dchg_vt, &dchg_sb)), None, None, &defi_b.escrow_salt,
    ).unwrap();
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
            nf1: nf_defi1, escrow_salt: defi_b.escrow_salt, imt_wit1: &wit_d1,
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
        }).unwrap()],
    )
    .expect("0x05 ExecViaEscrowMasp USDC->T22 with partial-fill refund");
    // Sync client forest from on-chain LeafPage for the 3 newly minted notes (chg + dst + refund)
    let t22_net_to_esc = 18_000_000 - (18_000_000 * 250 / 10_000); // 17_550_000
    let t22_net_to_vault = t22_net_to_esc - (t22_net_to_esc * 250 / 10_000); // 17_111_250
    let _gp_defi_dst = forest.append(hash_note_u64(&defi_b.ephem_pk, &defi_b.dst_rho, t22_net_to_vault, t22_asset));
    let gp_defi_chg = forest.append(dchg_cm);
    let _gp_defi_ref = forest.append(hash_note_u64(&defi_b.ephem_pk, &defi_b.refund_rho, 10_000_000, usdc_asset));
    imt.claim(HostSha256, &nf_defi1).unwrap();
    spent_nfs.insert(nf_defi1);
    println!("[T7] 0x05 ExecViaEscrowMasp (SUITE_1IN_UNION USDC->T22 2.5% fee + 10 USDC partial-fill refund): {defi_cu} CU");

    // T8: 2-TX Heavy-DeFi Ticket (`0x0D OpenDefiEscrow` + `0x0E SettleDefiEscrow`) on `SUITE_1IN_UNION`
    let defi_b2 = bob.derive_defi_ephemeral([0x72; 12]).unwrap();
    let rec_b2 = encode_defi_rec_bundle(&defi_b2);
    let nf_tkt = digest_to_bytes(&hash_nullifier(&bob.nk(), &dchg_rho, gp_defi_chg));
    let (esc_auth2, _) = pda::escrow_auth_pda(&pid, epoch, &nf_tkt, &defi_b2.escrow_salt);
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
    let mut router_ix2 = vec![1u8];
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
        &MOCK_ROUTER_ID, &r_ix_h2, &r_acc_h2, None, None, &defi_b2.escrow_salt, &defi_b2.cancel_hash(),
    ).unwrap();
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
            nf1: nf_tkt, escrow_salt: defi_b2.escrow_salt, cancel_hash: defi_b2.cancel_hash(), imt_wit1: &wit_tkt,
            cm_chg: None, sb55: None,
            swap_in_amount: 25_000_000, relayer_fee: 0, min_out: 18_000_000, expiry_slot: expiry_tkt,
            refund_leftover: true, n_router: router_accs2.len() as u8,
            src_asset_id: usdc_asset, src_mint: &usdc_mint, src_tok_prog: &spl_id,
            escrow_src_ata: &esc_src_ata2, escrow_dst_ata: &esc_dst_ata2, dst_asset_id: t22_asset,
            router_prog: &MOCK_ROUTER_ID, router_ix_hash: r_ix_h2, router_accs_hash: r_acc_h2,
            rec_bundle: rec_b2, fee_ata: None, memo_page: None,
            proof_buf: Some((pbuf_tkt.as_ref().unwrap(), true)), proof_inline: &tail_tkt,
            bound_relayer: None,
        }).unwrap()],
    )
    .expect("0x0D OpenDefiEscrow");
    imt.claim(HostSha256, &nf_tkt).unwrap();
    spent_nfs.insert(nf_tkt);

    let settle_cu = send_ixs(
        &mut svm,
        &authority,
        &[],
        vec![ix_settle_defi_escrow(
            &pid, &authority.pubkey(), epoch, &nf_tkt, &defi_b2.escrow_salt,
            usdc_asset, &usdc_mint, false, &spl_id, &esc_src_ata2, &esc_dst_ata2,
            t22_asset, &t22_mint, true, &t22_id,
            forest.state.next_seq, true, 0, None,
            SettleAction::Execute { router_prog: &MOCK_ROUTER_ID, router_accs: &router_accs2, router_ix_data: &router_ix2 },
        ).unwrap()],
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

    let mut card = test_card(&alice, 0, ASSET_SPL_TOKEN, usdc_mint.as_array(), reclaim_usdc_ata.as_array(), 200, 0);
    let (init_card_ix, card_pda, card_ata) = ix_init_spending_card(
        &authority.pubkey(), 0, &card.public(), true, Some(&spl_id),
    ).unwrap();
    let init_card_cu = send_ixs(&mut svm, &authority, &[], vec![init_card_ix]).expect("0x0C InitSpendingCard");

    // Fund card_ata with 50 USDC directly (simulating private 0x04 funding)
    create_token_account(&mut svm, card_ata, spl_id, usdc_mint, card_pda, 50_000_000, false);

    // Tap 0 -> 5 USDC coffee pay
    let slot_now = cur_slot;
    let mut persisted_tap = 0u16;
    let tap0 = 0u16;
    let pf_tap0 = card
        .sign_tap(
            &CardTap { leaf_idx: tap0, expiry_slot: slot_now + 100, recipient: merchant_usdc_ata.as_array(), relayer: &[0u8; 32], amount: 5_000_000, fee: 0, flags: 0 }, |n| {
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
        ).unwrap()],
    )
    .expect("0x0F CardPay tap 0");
    assert_eq!(read_token_amount(&svm, &merchant_usdc_ata), 5_000_000);
    // Replaying tap 0 MUST fail with 7135
    svm.expire_blockhash();
    assert_custom_err(
        send_ixs(
            &mut svm, &authority, &[],
            vec![ix_card_pay(
                &pid, &authority.pubkey(), &card_pda, ASSET_SPL_TOKEN, Some(&card_ata),
                Some(&usdc_mint), false, Some(&spl_id), &merchant_usdc_ata, None,
                0, tap0, 5_000_000, 0, slot_now + 100, &pf_tap0,
            ).unwrap()],
        ),
        7135,
        "CardPay replay rejected",
    );

    // Tap 1 -> `0x12 CardSwap`: 1-TX WOTS+ Spending Card -> Mock Router USDC->T22 swap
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
    let mut cswap_router_ix = vec![1u8];
    cswap_router_ix.extend_from_slice(&15_000_000u64.to_le_bytes());
    cswap_router_ix.extend_from_slice(&14_000_000u64.to_le_bytes());
    cswap_router_ix.push(6);
    cswap_router_ix.push(6);
    let (cs_ix_h, cs_acc_h) = hash_router_spec(&cswap_router_ix, &cswap_router_accs);
    let tap1 = 5u16; // Test monotonic skip-forward (`next_tap = 1 <= 5 < 1024`)
    let pf_swap = card
        .sign_swap(
            &CardSwap {
                leaf_idx: tap1, expiry_slot: slot_now + 100, dst_ata: card_swap_out_ata.as_array(), router_prog: MOCK_ROUTER_ID.as_array(), bound_payer: &[0u8; 32],
                max_in: 15_000_000, min_out: 12_000_000, flags: 0, router_ix_hash: &cs_ix_h, router_accs_hash: &cs_acc_h,
            }, |n| {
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
        ).unwrap()],
    )
    .expect("0x12 CardSwap 1-TX WOTS+ swap");
    assert_eq!(read_token_amount(&svm, &card_ata), 30_000_000);
    assert!(read_token_amount(&svm, &card_swap_out_ata) >= 12_000_000);

    // Early timeout reclaim (`mode=1`) rejected with `7143`, while instant stateless `576 B` cold reclaim (`mode=0`) SUCCEEDS + tombstones
    assert_custom_err(
        send_ixs(
            &mut svm, &authority, &[],
            vec![ix_card_reclaim(
                &pid, &authority.pubkey(), &card_pda, ASSET_SPL_TOKEN, Some(&card_ata),
                Some(&usdc_mint), false, Some(&spl_id), &reclaim_usdc_ata, None,
            ).unwrap()],
        ),
        7143,
        "Early timeout reclaim rejected",
    );
    // Re-derive card from cold seed ONLY (simulating lost phone) -> deterministic bit-identical 576 B reclaim sig
    let cold_card = test_card(&alice, 0, ASSET_SPL_TOKEN, usdc_mint.as_array(), reclaim_usdc_ata.as_array(), 200, 0);
    let cold_sig = cold_card.sign_reclaim();
    let reclaim_cu = send_ixs(
        &mut svm, &authority, &[],
        vec![ix_card_reclaim(
            &pid, &authority.pubkey(), &card_pda, ASSET_SPL_TOKEN, Some(&card_ata),
            Some(&usdc_mint), false, Some(&spl_id), &reclaim_usdc_ata, Some(&cold_sig),
        ).unwrap()],
    )
    .expect("0x11 CardReclaim mode=0 stateless cold reclaim");
    assert_eq!(read_token_amount(&svm, &reclaim_usdc_ata), 30_000_000);
    assert_eq!(
        ParsedCardState::parse(&svm.get_account(&card_pda).unwrap().data).unwrap(),
        ParsedCardState::Tombstone
    );
    // Post-close tombstone re-init MUST fail (`7102`)
    let (reinit_ix, _, _) = ix_init_spending_card(
        &authority.pubkey(), 0, &card.public(), true, Some(&spl_id),
    ).unwrap();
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
        epoch, &pool_raw, &cfg_raw, &leaf_slices, &memo_slices, &ct_slices, SnapshotFloors::default(),
    )
    .expect("100% bit-exact zero-indexer RedundantForest gMA sync");

    // Verify 100% pure-`gMA` NullifierPage reconstruction of all 64 `ImtShard` trees against on-chain roots
    let mut nf_raws = Vec::new();
    for np in 0..parsed_pool.nf_page_count() {
        nf_raws.push(svm.get_account(&pda::nf_page_pda(&pid, epoch, np).0).unwrap().data);
    }
    let nf_slices: Vec<&[u8]> = nf_raws.iter().map(|v| v.as_slice()).collect();
    let mut shard_raws = Vec::new();
    for s in 0..IMT_SHARDS as u8 {
        if let Some(acc) = svm.get_account(&pda::imt_shard_pda(&pid, epoch, s).0) {
            shard_raws.push((s, acc.data));
        }
    }
    let shard_slices: Vec<(u8, &[u8])> = shard_raws.iter().map(|(s, d)| (*s, d.as_slice())).collect();
    let (rebuilt_imt, rebuilt_nf_vec) = ledger
        .reconstruct_imt_from_nf_pages(&nf_slices, &shard_slices)
        .expect("100% pure-gMA NullifierPage IMT reconstruction matches ALL on-chain ImtShard roots bit-for-bit");
    let rebuilt_spent: HashSet<[u8; 32]> = rebuilt_nf_vec.into_iter().collect();
    assert_eq!(rebuilt_spent, spent_nfs, "Pure-gMA NullifierPage spent set matches ground truth");
    for (rebuilt, local) in rebuilt_imt.shards.iter().zip(&imt.shards) {
        assert_eq!((rebuilt.root(), &rebuilt.pending), (local.root(), &local.pending));
    }

    // T10b: the same real accounts, as a hostile or lagging RPC endpoint would present them, fail closed.
    {
        let sync = |cfg: &[u8], memos: &[Option<&[u8]>], cts: &[Option<&[u8]>], floors: SnapshotFloors| {
            AudrenLedgerState::from_gma_verified(epoch, &pool_raw, cfg, &leaf_slices, memos, cts, floors)
        };
        // The same accounts answered to a read of another epoch are not that epoch's ledger.
        assert!(matches!(
            AudrenLedgerState::from_gma_verified(epoch + 1, &pool_raw, &cfg_raw, &leaf_slices, &memo_slices, &ct_slices, SnapshotFloors::default()).err(),
            Some(LedgerError::Malformed(_))
        ));
        assert!(matches!(
            verify_leaf_pages(epoch + 1, &pool_raw, &leaf_slices, SnapshotFloors::default()).err(),
            Some(LedgerError::Malformed(_))
        ));
        // The floors a wallet persists after this read are the four counters of the snapshot.
        let at_tip = ledger.floors();
        assert_eq!(
            at_tip,
            SnapshotFloors {
                epoch,
                min_next_seq: parsed_pool.next_seq,
                min_nf_count: parsed_pool.nf_count,
                min_active_memo_page: parsed_cfg.active_memo_page,
                min_active_ct_page: parsed_cfg.active_ct_page,
            }
        );
        assert!(sync(&cfg_raw, &memo_slices, &ct_slices, at_tip).is_ok(), "snapshot exactly at the persisted floors");
        // Rollback: the wallet already accepted a newer pool or config than the one served now.
        for behind in [
            SnapshotFloors { min_next_seq: parsed_pool.next_seq + 1, ..at_tip },
            SnapshotFloors { min_nf_count: parsed_pool.nf_count + 1, ..at_tip },
            SnapshotFloors { min_active_memo_page: parsed_cfg.active_memo_page + 1, ..at_tip },
            SnapshotFloors { min_active_ct_page: parsed_cfg.active_ct_page + 1, ..at_tip },
        ] {
            assert!(
                matches!(sync(&cfg_raw, &memo_slices, &ct_slices, behind).err(), Some(LedgerError::StaleBelowFloor(_))),
                "{behind:?}"
            );
            // The same counters recorded for another epoch say nothing about this one.
            assert!(sync(&cfg_raw, &memo_slices, &ct_slices, SnapshotFloors { epoch: epoch + 1, ..behind }).is_ok());
        }
        // Withheld tail: fewer memo / mail pages than `active_*_page + 1`.
        assert!(matches!(
            sync(&cfg_raw, &memo_slices[..memo_slices.len() - 1], &ct_slices, SnapshotFloors::default()).err(),
            Some(LedgerError::Malformed(_))
        ));
        assert!(matches!(
            sync(&cfg_raw, &memo_slices, &ct_slices[..ct_slices.len() - 1], SnapshotFloors::default()).err(),
            Some(LedgerError::Malformed(_))
        ));
        // A doctored PoolConfig that claims one more active page contradicts its own count of records.
        let mut cfg_ahead = cfg_raw.clone();
        cfg_ahead[160..164].copy_from_slice(&(parsed_cfg.active_memo_page + 1).to_le_bytes());
        let mut memos_ahead = memo_slices.clone();
        memos_ahead.push(None);
        assert!(matches!(
            sync(&cfg_ahead, &memos_ahead, &ct_slices, SnapshotFloors::default()).err(),
            Some(LedgerError::Malformed(_))
        ));
        // One changed bit in a memo, or in a first-contact mail, no longer matches the hash chain in the PoolConfig.
        for (pages, header, is_memo) in [(&memo_raws, COMPACT_MEMO_HDR, true), (&ct_raws, CT_PAGE_HDR, false)] {
            let mut tampered = pages[0].clone().expect("the page holds records");
            tampered[header + 20] ^= 1;
            let (memos, mails) = (&mut memo_slices.clone(), &mut ct_slices.clone());
            if is_memo { memos[0] = Some(&tampered) } else { mails[0] = Some(&tampered) }
            assert!(matches!(
                sync(&cfg_raw, memos, mails, SnapshotFloors::default()).err(),
                Some(LedgerError::InconsistentSnapshot(_))
            ));
        }
        // A memo entry pointing past the pool snapshot (pages newer than the pool, or rewritten).
        let (hit_idx, hit_page) = memo_raws
            .iter()
            .enumerate()
            .find_map(|(i, p)| p.as_ref().filter(|d| u16::from_le_bytes([d[16], d[17]]) > 0).map(|d| (i, d.clone())))
            .expect("at least one populated CompactMemoPage");
        let mut beyond = hit_page;
        beyond[64 + 1..64 + 5].copy_from_slice(&parsed_pool.next_seq.to_le_bytes());
        let mut memos_beyond = memo_slices.clone();
        memos_beyond[hit_idx] = Some(beyond.as_slice());
        assert!(matches!(
            sync(&cfg_raw, &memos_beyond, &ct_slices, SnapshotFloors::default()).err(),
            Some(LedgerError::InconsistentSnapshot(_))
        ));

        // Nullifiers: hiding the ImtShard account of a shard that holds a spend is an error, with or
        // without a substituted nullifier in the page.
        let victim = *spent_nfs.iter().next().expect("at least one spend");
        let without_victim_shard: Vec<(u8, &[u8])> = shard_slices.iter().copied().filter(|(s, _)| *s != imt_shard_of(&victim)).collect();
        assert!(without_victim_shard.len() < shard_slices.len(), "the victim's shard account exists on-chain");
        assert_eq!(
            ledger.clone().reconstruct_imt_from_nf_pages(&nf_slices, &without_victim_shard).err(),
            Some(LedgerError::InconsistentSnapshot("missing ImtShard account for a shard that holds nullifiers"))
        );
        assert!(ledger.clone().reconstruct_imt_from_nf_pages(&nf_slices, &[]).is_err());
        let mut forged_nf_pages = nf_raws.clone();
        let (page_i, slot_i) = (0..nf_raws.len())
            .flat_map(|p| (0..256usize).map(move |s| (p, s)))
            .find(|&(p, s)| nf_raws[p][64 + s * 32..64 + (s + 1) * 32] == victim)
            .expect("victim nullifier is in a NullifierPage");
        let forged = sha256_slices(&[b"forged-nullifier"]);
        forged_nf_pages[page_i][64 + slot_i * 32..64 + (slot_i + 1) * 32].copy_from_slice(&forged);
        let forged_slices: Vec<&[u8]> = forged_nf_pages.iter().map(|v| v.as_slice()).collect();
        assert!(ledger.clone().reconstruct_imt_from_nf_pages(&forged_slices, &shard_slices).is_err());
        let hidden: Vec<(u8, &[u8])> =
            shard_slices.iter().copied().filter(|(s, _)| ![imt_shard_of(&victim), imt_shard_of(&forged)].contains(s)).collect();
        assert!(ledger.clone().reconstruct_imt_from_nf_pages(&forged_slices, &hidden).is_err());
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

    // Verify Watch-Only FullViewingKey (`audfvk1...`, ZERO `spend_sk`) recovers EXACT unspent balance INCLUDING DeFi outputs/refunds
    let bob_fvk_str = bob.fvk_bech32().unwrap();
    let bob_view = audren_client::ReadOnlyViewKey::from_bech32(&bob_fvk_str).unwrap();
    let bob_view_scan = bob_view.scan_unspent_from_gma(&ledger, &rebuilt_spent, 16);
    // The watch-only balance is exactly the cold wallet's commitment-authenticated non-DeFi notes.
    let bob_cold_non_defi: Vec<_> = bob_notes
        .iter()
        .filter(|n| !matches!(n.source, NoteRecoverySource::DefiOutput | NoteRecoverySource::DefiRefund))
        .cloned()
        .collect();
    assert!(bob_view_scan.notes.iter().all(|n| n.commitment_authenticated));
    assert_eq!(
        AudrenWallet::balances_by_asset(&bob_view_scan.notes),
        AudrenWallet::balances_by_asset(&bob_cold_non_defi),
        "Watch-only balance equals the cold wallet's authenticated non-DeFi notes"
    );
    // Ephemeral DeFi notes reach a viewing key only as unauthenticated hints, never as balance;
    // here they coincide position-for-position and amount-for-amount with what the cold key authenticates.
    let mut view_defi: Vec<(u32, u64)> =
        bob_view_scan.unauthenticated_defi_notes.iter().map(|n| (n.global_pos, n.amount)).collect();
    let mut cold_defi: Vec<(u32, u64)> = bob_notes
        .iter()
        .filter(|n| matches!(n.source, NoteRecoverySource::DefiOutput | NoteRecoverySource::DefiRefund))
        .map(|n| (n.global_pos, n.amount))
        .collect();
    view_defi.sort_unstable();
    cold_defi.sort_unstable();
    assert_eq!(view_defi, cold_defi);
    assert!(bob_view_scan.unauthenticated_defi_notes.iter().all(|n| !n.commitment_authenticated));
    assert!(AudrenWallet::balances_by_asset(&bob_view_scan.unauthenticated_defi_notes).is_empty());
    // Verify Merchant IncomingViewingKey (`audivk1...`, ZERO `nk`) recovers incoming X-Wing + ContactChannel WITH 88-bit `inv_ref`
    let bob_ivk = audren_client::decode_ivk_bech32(&bob.ivk_bech32()).unwrap();
    let (bob_ivk_in, _) = scan_incoming_with_ivk(&bob_ivk, &ledger, 16);
    assert!(bob_ivk_in.iter().any(|n| n.source == NoteRecoverySource::XWingStealth && n.amount == 40_000_000 && n.inv_ref == inv_ref_xw));
    assert!(bob_ivk_in.iter().any(|n| n.source == NoteRecoverySource::ContactChannel { rot_epoch: 3 } && n.amount == 15_000_000 && n.inv_ref == inv_ref_ch));

    // Verify Mode 1 PaymentReceipt & Mode 3 2-in Zero-Conjecture (`SUITE_2IN_UNION`) Proof Permission against live synced ledger
    let rcpt = PaymentReceipt::build_with_ref(epoch, gp_bob1, &bob.owner_pk(), &bob_rho1, 40_000_000, token(&usdc_mint, 6), inv_ref_xw);
    assert!(rcpt.verify_on_chain(&digest_to_bytes(&ledger.leaves[gp_bob1 as usize]), &[on_chain_vault(&svm, &pid, epoch, &token(&usdc_mint, 6))]));
    let t22_ref = token(&t22_mint, 6);
    let t22_on_chain = [on_chain_vault(&svm, &pid, epoch, &t22_ref)];
    assert!(!rcpt.verify_on_chain(&digest_to_bytes(&ledger.leaves[gp_bob1 as usize]), &t22_on_chain), "the vault of another token");
    let bob_defi_notes: Vec<_> = bob_notes.iter().filter(|n| n.source == NoteRecoverySource::DefiOutput).collect();
    assert_eq!(bob_defi_notes.len(), 2, "Bob recovered BOTH 0x05 and 0x0E ephemeral T22 outputs");
    let dn0 = bob_defi_notes[0];
    let dn1 = bob_defi_notes[1];
    let win0 = ledger.forest.witness_for(dn0.ephem_spend_sk.unwrap(), dn0.ephem_nk.unwrap(), dn0.rho, dn0.amount, t22_asset, dn0.global_pos);
    let win1 = ledger.forest.witness_for(dn1.ephem_spend_sk.unwrap(), dn1.ephem_nk.unwrap(), dn1.rho, dn1.amount, t22_asset, dn1.global_pos);
    let snap_shards = imt_snapshot_for(&imt, &[dn0, dn1].map(|n| n.nullifier.unwrap()));
    let m3_snap = PermissionSnapshot {
        slot: 500, epoch, forest_seq: ledger.pool.next_seq,
        forest_hash: ledger.forest_snapshot_hash(), imt_shards: snap_shards,
    };
    let grant = ProofPermissionGrant {
        grant_id: [0x99; 32], cluster: "mainnet-beta".into(), program_id: *pid.as_array(),
        pool_pda: *pda::masp_pool_pda(&pid, epoch).0.as_array(), epoch,
        recipient: "desk.example".into(), purpose: "Institutional T22 threshold".into(),
        asset: t22_ref, min_amount: 35_000_000, valid_from_sec: 1_766_000_000,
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
        &imt, win0, Some(win1), grant.min_amount, 1_200, &vid, DEFAULT_PERMISSION_SCOPE_ID, ch, [0x77; 32],
    )
    .expect("2-in Mode 3 permission over 2 ephemeral DeFi T22 outputs");
    assert_eq!(vid, permission_verifier_id(&grant.recipient));
    // The relying party states its own terms, accepts the grant against them, and issues the request.
    let desk_terms = GrantExpectations {
        program_id: *pid.as_array(),
        purpose: Some("Institutional T22 threshold".into()),
        ..GrantExpectations::new(t22_ref, 35_000_000, "desk.example")
    };
    let mut pv = PermissionProofVerifier::new();
    assert_eq!(
        pv.register_grant(grant.clone(), &GrantExpectations { min_amount: 35_000_001, ..desk_terms.clone() }),
        Err(PermissionReject::MinAmountMismatch)
    );
    pv.register_grant(grant.clone(), &desk_terms).expect("grant meets the relying party's terms");
    let present = |pv: &mut PermissionProofVerifier| {
        pv.verify_presentation(
            &req, &m3_pf, &ledger.forest.forest_roots(), &ledger.forest.forest_base_pos(),
            DEFAULT_PERMISSION_SCOPE_ID, 1_766_000_010, 510, &m3_snap, &t22_on_chain,
        )
    };
    assert_eq!(present(&mut pv), Err(PermissionReject::UnissuedRequest));
    pv.register_issued_request(&req).unwrap();
    present(&mut pv).expect("2-in Mode 3 permission verified");
    assert_eq!(present(&mut pv), Err(PermissionReject::AlreadyUsed));
    let m3_expected = Mode3Expectations {
        program_id: *pid.as_array(), epoch, asset: t22_ref, min_threshold: grant.min_amount,
        verifier_id: vid, scope_id: DEFAULT_PERMISSION_SCOPE_ID, challenge: ch,
        current_slot: 510, max_expires_at_slot: 510 + 1_500,
    };
    // The pool's on-chain account alone yields the verifier's forest inputs.
    assert_eq!(parsed_pool.roots, ledger.forest.forest_roots());
    assert_eq!(parsed_pool.forest_base_pos(), ledger.forest.forest_base_pos());
    assert_eq!(
        verify_mode3_threshold_proof(&m3_pf, &m3_expected, &parsed_pool.roots, &parsed_pool.forest_base_pos(), &m3_snap, &t22_on_chain),
        Ok(())
    );
    assert_eq!(
        verify_mode3_threshold_proof(
            &m3_pf, &Mode3Expectations { verifier_id: permission_verifier_id("rival.example"), ..m3_expected.clone() },
            &parsed_pool.roots, &parsed_pool.forest_base_pos(), &m3_snap, &t22_on_chain,
        ),
        Err(Mode3Reject::VerifierMismatch)
    );
    println!("[T10] 100% Zero-Indexer Cold Seed Recovery ({} leaves) + Mode 1/2/3 verified", ledger.leaves.len());
}

/// T11: compute units of the most expensive claims: spends whose shards are 30 levels deep and take their last leaf.
#[test]
fn litesvm_worst_case_depth30_imt_zero_conjecture_suites_cu_ceiling() {
    let (mut svm, pid, authority, guardian) = setup_env();
    let epoch = 0u32;
    send_ixs(
        &mut svm,
        &authority,
        &[],
        vec![
            ix_init_masp_epoch(&pid, &authority.pubkey(), epoch, 100, 10, &guardian.pubkey(), &CLUSTER).unwrap(),
            ix_init_leaf_page(&pid, &authority.pubkey(), epoch, 0),
            ix_init_compact_memo_page(&pid, &authority.pubkey(), epoch, 0),
            ix_register_asset_vault(
                &pid, &authority.pubkey(), epoch, ASSET_NATIVE_SOL, AssetRef::NATIVE_SOL, None,
                false, true, 1, 0, 0, 0, 0, None,
            ).unwrap(),
        ],
    )
    .expect("bootstrap depth-30 CU stress epoch");

    let sol_asset = native_sol_asset_id();
    let alice = AudrenWallet::from_seed([0x33u8; 32]);
    let mut forest = RedundantForestClient::new();

    // Deposit 3 SOL notes: 1 for SUITE_1IN_UNION (`0x04`) + 2 for 2-stage resumable SUITE_2IN_UNION (`0x13`+`0x14`)
    let mut rhos = Vec::new();
    let mut gps = Vec::new();
    for i in 0u8..3 {
        let (rho, cm, vt, sb) = alice.seal_self_backup(1_000_000_000, sol_asset, [i + 1; 12]).unwrap();
        send_ixs(
            &mut svm,
            &authority,
            &[],
            vec![ix_deposit_masp(
                &pid, &authority.pubkey(), epoch, ASSET_NATIVE_SOL, AssetRef::NATIVE_SOL, None, None,
                1_000_000_000, &alice.owner_pk(), &rho, 0, Some((vt, sb, 0)), None, None,
            ).unwrap()],
        )
        .unwrap();
        gps.push(forest.append(cm));
        rhos.push(rho);
    }

    // Puts a shard with 2^30 - 1 leaves where the one of `nf` belongs, and returns its address and the witness for `nf`.
    let deep_shard = |svm: &mut LiteSVM, nf: &[u8; 32]| {
        let shard = imt_shard_of(nf);
        let (address, bump) = pda::imt_shard_pda(&pid, epoch, shard);
        let deep = shards::DeepShard::new((1 << 30) - 1);
        let data = deep.account(epoch, shard, bump, &[]);
        svm.set_account(address, Account { lamports: 30_000_000, data, owner: pid, executable: false, rent_epoch: 0 }).unwrap();
        (address, deep.witness(nf))
    };

    // 1. SUITE_1IN_UNION
    let (c0_rho, c0_cm, c0_vt, c0_sb) = alice.seal_self_backup(1_000_000_000, sol_asset, [50; 12]).unwrap();
    let f1 = SPEND_FLAG_PROOF_IN_ACC | SPEND_FLAG_HAS_CHG | SPEND_FLAG_HAS_SB55 | SPEND_FLAG_AUTO_CLOSE_PROOF;
    let ctx1 = compute_spend_ctx(&pid, epoch, SUITE_1IN_UNION, f1, u32::MAX, 0, 0, None, None, None, Some((&c0_vt, &c0_sb)), None, None, None, None).unwrap();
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
    let (sh1_pda, wit1) = deep_shard(&mut svm, &nf1);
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
        }).unwrap()],
    )
    .expect("SUITE_1IN_UNION passes at worst-case Depth-30 IMT");
    forest.append(c0_cm);
    assert!(cu_union_d30 <= CU_LIMIT_SPEND_UNION.into());
    assert_eq!(ParsedImtShard::parse(&svm.get_account(&sh1_pda).unwrap().data).unwrap().next_idx, 1u32 << 30);

    // 2. `SUITE_2IN_UNION` (`0x13` + `0x14`) with two different shards of depth 30.
    let (c2_rho, c2_cm, c2_vt, c2_sb) = alice.seal_self_backup(2_000_000_000, sol_asset, [52; 12]).unwrap();
    let f2 = SPEND_FLAG_HAS_CHG | SPEND_FLAG_HAS_SB55;
    let ctx2 = compute_spend_ctx(&pid, epoch, SUITE_2IN_UNION, f2, u32::MAX, 0, 0, None, None, None, Some((&c2_vt, &c2_sb)), None, None, None, None).unwrap();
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
    assert_ne!(imt_shard_of(&nf2a), imt_shard_of(&nf2b), "distinct shards for 2-in worst-case Depth-30 test");
    let (sh2a_pda, wit2a) = deep_shard(&mut svm, &nf2a);
    let (sh2b_pda, wit2b) = deep_shard(&mut svm, &nf2b);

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
    }).unwrap();
    let cu_2in_txa = send_ixs(&mut svm, &authority, &[], vec![start_ix])
        .expect("SUITE_2IN_UNION TX A passes cleanly");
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
        }).unwrap()],
    )
    .expect("SUITE_2IN_UNION TX B passes with 2× worst-case Depth-30 IMT shards");
    assert!(cu_2in_txa <= CU_LIMIT_START_RESUMABLE.into());
    assert!(cu_2in_txb_d30 <= CU_LIMIT_FINISH_RESUMABLE.into());
    assert_eq!(ParsedImtShard::parse(&svm.get_account(&sh2a_pda).unwrap().data).unwrap().next_idx, 1u32 << 30);
    assert_eq!(ParsedImtShard::parse(&svm.get_account(&sh2b_pda).unwrap().data).unwrap().next_idx, 1u32 << 30);

    println!(
        "[T11] nullifier trees 30 levels deep: 0x04 SUITE_1IN_UNION={cu_union_d30} CU | SUITE_2IN_UNION 0x13={cu_2in_txa} CU, 0x14 with two such shards={cu_2in_txb_d30} CU"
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
    let sol_asset = native_sol_asset_id();
    let sol_vault = pda::asset_vault_pda(&pid, epoch, sol_asset).0;

    send_ixs(
        &mut svm,
        &authority,
        &[],
        vec![
            ix_init_masp_epoch(&pid, &authority.pubkey(), epoch, 100, 10, &guardian.pubkey(), &CLUSTER).unwrap(),
            ix_init_leaf_page(&pid, &authority.pubkey(), epoch, 0),
            ix_init_compact_memo_page(&pid, &authority.pubkey(), epoch, 0),
            ix_init_ciphertext_page(&pid, &authority.pubkey(), epoch, 0),
            ix_register_asset_vault(
                &pid, &authority.pubkey(), epoch, ASSET_NATIVE_SOL, AssetRef::NATIVE_SOL, None,
                false, true, 1, 0, 0, 0, 0, None,
            ).unwrap(),
        ],
    )
    .expect("InitMaspEpoch + SOL vault");

    // 1. Expanded Safe Token-2022 Allowlist: GroupPointer(20), TokenGroup(21), GroupMemberPointer(22), TokenGroupMember(23) PASS; Pausable(26) REJECTED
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
            token(&t22_group_mint, 6), Some(&t22_id),
            false, true, 1, 0, 0, 0, 0, None,
        ).unwrap()],
    )
    .expect("Allowlisted Token-2022 Group/Member extensions register cleanly");

    assert_custom_err(
        send_ixs(
            &mut svm,
            &authority,
            &[],
            vec![ix_register_asset_vault(
                &pid, &authority.pubkey(), epoch, ASSET_TOKEN_2022,
                token(&t22_pausable_mint, 6), Some(&t22_id),
                false, true, 1, 0, 0, 0, 0, None,
            ).unwrap()],
        ),
        7120,
        "Forbidden Token-2022 Pausable(26) rejected",
    );

    let grp_asset = token(&t22_group_mint, 6).id();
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
            token(&t22_group_mint, 6), Some(&t22_id), Some(&user_grp_ata),
            25_000_000, &alice.owner_pk(), &r_grp, 0, Some((vt_grp, sb_grp, 0)), None, None,
        ).unwrap()],
    ).expect("Deposit into Token-2022 Group mint");
    let gp_grp = forest.append(cm_grp);

    let mut sol_rhos = Vec::new();
    let mut sol_gps = Vec::new();
    for i in 0u8..3 {
        let (rho, cm, vt, sb) = alice.seal_self_backup(1_000_000_000, sol_asset, [10 + i; 12]).unwrap();
        send_ixs(
            &mut svm, &authority, &[],
            vec![ix_deposit_masp(
                &pid, &authority.pubkey(), epoch, ASSET_NATIVE_SOL, AssetRef::NATIVE_SOL, None, None,
                1_000_000_000, &alice.owner_pk(), &rho, 0, Some((vt, sb, 0)), None, None,
            ).unwrap()],
        ).expect("Deposit SOL");
        sol_gps.push(forest.append(cm));
        sol_rhos.push(rho);
    }

    // 2. `0x04 SpendMasp` with `valid_until_slot = Some(cur_slot + 50)`
    let vus1 = cur_slot + 50;
    let out_dest = Keypair::new().pubkey();
    let f1 = SPEND_FLAG_PROOF_IN_ACC | SPEND_FLAG_AUTO_CLOSE_PROOF;
    let ctx1 = compute_spend_ctx(
        &pid, epoch, SUITE_1IN_UNION, f1, u32::MAX, 1_000_000_000, 0,
        Some(&out_dest), None, Some(&sol_vault), None, None, None, None, Some(vus1),
    ).unwrap();
    let ctx1_no_vus = compute_spend_ctx(
        &pid, epoch, SUITE_1IN_UNION, f1, u32::MAX, 1_000_000_000, 0,
        Some(&out_dest), None, Some(&sol_vault), None, None, None, None, None,
    ).unwrap();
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

    // 2a. Tampered valid_until_slot fails ZK verification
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
            }).unwrap()],
        ).is_err(),
        "Tampering valid_until_slot MUST break ZK verification"
    );

    // 2b. Stripping bit 0x20 fails ZK verification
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
            }).unwrap()],
        ).is_err(),
        "Stripping SPEND_EXT_HAS_VALID_UNTIL MUST break ZK verification"
    );

    // 2c. Expired clock (`slot = vus1 + 1`) fails fast with exact `7136`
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
            }).unwrap()],
        ),
        7136,
        "Expired valid_until_slot on 0x04 rejected with ERR_TICKET_EXPIRED",
    );

    // 2d. Exact inclusive boundary (`slot == vus1`) SUCCEEDS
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
        }).unwrap()],
    ).expect("0x04 SpendMasp succeeds at exact valid_until_slot boundary");
    imt.claim(HostSha256, &nf1).unwrap();
    spent_nfs.insert(nf1);
    assert_eq!(svm.get_account(&out_dest).unwrap().lamports, 1_000_000_000);

    // 3. `0x13 StartResumableSpend` + `0x14 FinishResumableSpend` with `valid_until_slot` clamping `ProofState.expiry_slot`
    let vus2 = cur_slot + 20;
    let (m_rho, m_cm, m_vt, m_sb) = alice.seal_self_backup(2_000_000_000, sol_asset, [33; 12]).unwrap();
    let f2 = SPEND_FLAG_HAS_CHG | SPEND_FLAG_HAS_SB55;
    let ctx2 = compute_spend_ctx(
        &pid, epoch, SUITE_2IN_UNION, f2, u32::MAX, 0, 0,
        None, None, None, Some((&m_vt, &m_sb)), None, None, None, Some(vus2),
    ).unwrap();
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

    // 3a. TX A when `slot > vus2` fails fast with `7136`
    svm.warp_to_slot(vus2 + 1);
    svm.expire_blockhash();
    let (start_exp, _) = ix_start_resumable_spend(&StartResumableSpendParams {
        pid: &pid, payer: &authority.pubkey(), epoch, suite_id: SUITE_2IN_UNION,
        pstate_nonce: 7002, ttl_slots: 600, target_seq: None, use_checkpoint: false,
        nf1: nf2a, nf2: Some(nf2b), cm_chg: Some(m_cm), cm_bob: None,
        pub_amount: 0, relayer_fee: 0, asset_id: sol_asset, recipient: None, fee_dest: None,
        sb55: Some((&m_vt, &m_sb)), bob_ch55: None, bob_xwing: None,
        proof_buf: &pbuf2, bound_relayer: None, valid_until_slot: Some(vus2),
    }).unwrap();
    assert_custom_err(send_ixs(&mut svm, &authority, &[], vec![start_exp]), 7136, "Expired TX A rejected with 7136");

    // 3b. TX A at `cur_slot` succeeds and clamps `ProofState.expiry_slot` to `vus2`
    svm.warp_to_slot(cur_slot);
    svm.expire_blockhash();
    let (start_ok, pstate_pda) = ix_start_resumable_spend(&StartResumableSpendParams {
        pid: &pid, payer: &authority.pubkey(), epoch, suite_id: SUITE_2IN_UNION,
        pstate_nonce: 7002, ttl_slots: 600, target_seq: None, use_checkpoint: false,
        nf1: nf2a, nf2: Some(nf2b), cm_chg: Some(m_cm), cm_bob: None,
        pub_amount: 0, relayer_fee: 0, asset_id: sol_asset, recipient: None, fee_dest: None,
        sb55: Some((&m_vt, &m_sb)), bob_ch55: None, bob_xwing: None,
        proof_buf: &pbuf2, bound_relayer: None, valid_until_slot: Some(vus2),
    }).unwrap();
    send_ixs(&mut svm, &authority, &[], vec![start_ok]).expect("TX A with valid_until_slot passes");
    let ps_acc = svm.get_account(&pstate_pda).unwrap();
    let stored_expiry = u64::from_le_bytes(ps_acc.data[16..24].try_into().unwrap());
    assert_eq!(stored_expiry, vus2, "ProofState.expiry_slot must be clamped to valid_until_slot");

    let [wit2a, wit2b] = [nf2a, nf2b].map(|nf| imt.build_witness(&nf).unwrap());

    // 3c. Warp to `vus2 + 1`: TX B MUST fail with `7136`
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
            }).unwrap()],
        ),
        7136,
        "TX B rejected past clamped valid_until_slot",
    );

    // 3d. At `vus2`, TX B succeeds cleanly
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
        }).unwrap()],
    ).expect("TX B succeeds at exact clamped valid_until_slot boundary");
    let gp_merged = forest.append(m_cm);
    imt.claim(HostSha256, &nf2a).unwrap();
    imt.claim(HostSha256, &nf2b).unwrap();
    spent_nfs.insert(nf2a);
    spent_nfs.insert(nf2b);

    let dummy_rec = [7u8; 146];
    let route = [AccountMeta::new(out_dest, false)];
    let dc0 = compute_defi_ctx(
        &pid, epoch, SUITE_1IN_UNION, 8, u32::MAX, 100, 0, 90,
        &sol_vault, &sol_vault, &out_dest, &out_dest, &dummy_rec, None, &MOCK_ROUTER_ID, &[1], &route, None, None, None, &[8; 32],
    ).unwrap();
    let dc1 = compute_defi_ctx(
        &pid, epoch, SUITE_1IN_UNION, 8, u32::MAX, 100, 0, 90,
        &sol_vault, &sol_vault, &out_dest, &out_dest, &dummy_rec, None, &MOCK_ROUTER_ID, &[1], &route, None, None, Some(vus2), &[8; 32],
    ).unwrap();
    assert_ne!(dc0, dc1);

    // 4. Deterministic Seed-Recoverable Sender Bearer Claim Links (`derive_sender_bearer_seed` + `scan_sender_bearer_links`, cluster/epoch isolated)
    let (_l0, s0, _, _) = alice.create_sender_bearer_link(&SCOPE, 0, &AssetRef::NATIVE_SOL).unwrap();
    let (_l1, s1, _, _) = alice.create_sender_bearer_link(&SCOPE, 1, &AssetRef::NATIVE_SOL).unwrap();
    let s0_mainnet = alice.derive_sender_bearer_seed(&KeyScope { cluster: "mainnet-beta", ..SCOPE }, 0).unwrap();
    let s0_ep1 = alice.derive_sender_bearer_seed(&KeyScope { epoch: 1, ..SCOPE }, 0).unwrap();
    assert_ne!(s0, s0_mainnet, "Cluster separation MUST prevent cross-cluster bearer key reuse");
    assert_ne!(s0, s0_ep1, "Epoch separation MUST prevent cross-epoch bearer key reuse");
    let b0_wallet = AudrenWallet::from_seed(sha256_slices(&[b"AUDR-BEARER-ID|", &*s0]));
    let b1_wallet = AudrenWallet::from_seed(sha256_slices(&[b"AUDR-BEARER-ID|", &*s1]));
    let (b0_rho, b0_cm, b0_vt, b0_sb) = b0_wallet.seal_self_backup(200_000_000, sol_asset, [40; 12]).unwrap();
    let (b1_rho, b1_cm, b1_vt, b1_sb) = b1_wallet.seal_self_backup(300_000_000, sol_asset, [41; 12]).unwrap();

    send_ixs(
        &mut svm, &authority, &[],
        vec![
            ix_deposit_masp(
                &pid, &authority.pubkey(), epoch, ASSET_NATIVE_SOL, AssetRef::NATIVE_SOL, None, None,
                200_000_000, &b0_wallet.owner_pk(), &b0_rho, 0, Some((b0_vt, b0_sb, 0)), None, None,
            ).unwrap(),
            ix_deposit_masp(
                &pid, &authority.pubkey(), epoch, ASSET_NATIVE_SOL, AssetRef::NATIVE_SOL, None, None,
                300_000_000, &b1_wallet.owner_pk(), &b1_rho, 0, Some((b1_vt, b1_sb, 0)), None, None,
            ).unwrap(),
        ],
    ).expect("Fund deterministic bearer links #0 and #1");
    let gp_b0 = forest.append(b0_cm);
    let gp_b1 = forest.append(b1_cm);

    let claim_dest = Keypair::new().pubkey();
    let ctx_b0 = compute_spend_ctx(
        &pid, epoch, SUITE_1IN_UNION, f1, u32::MAX, 200_000_000, 0,
        Some(&claim_dest), None, Some(&sol_vault), None, None, None, None, None,
    ).unwrap();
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
        }).unwrap()],
    ).expect("Claim bearer link #0");
    imt.claim(HostSha256, &nf_b0).unwrap();
    spent_nfs.insert(nf_b0);

    let pool_data = svm.get_account(&pda::masp_pool_pda(&pid, epoch).0).unwrap().data;
    let cfg_data = svm.get_account(&pda::pool_config_pda(&pid, epoch).0).unwrap().data;
    let lp0_data = svm.get_account(&pda::leaf_page_pda(&pid, epoch, 0).0).unwrap().data;
    let mp0_data = svm.get_account(&pda::memo_page_pda(&pid, epoch, 0).0).unwrap().data;
    let cp0_data = svm.get_account(&pda::ct_page_pda(&pid, epoch, 0).0).unwrap().data;
    let ledger = AudrenLedgerState::from_gma_verified(
        epoch, &pool_data, &cfg_data, &[lp0_data.as_slice()], &[Some(mp0_data.as_slice())], &[Some(cp0_data.as_slice())],
        SnapshotFloors::default(),
    ).expect("Verified gMA ledger");

    let scanned = alice.scan_sender_bearer_links(&ledger, &SCOPE, &spent_nfs, 0, 5).unwrap();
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

    // 5. Multi-TX `SelectiveDisclosureBundle` (`audren-disclosure-bundle/v1`) verified against live on-chain `LeafPage`s
    let rcpt_grp = PaymentReceipt::build_with_ref(
        epoch, gp_grp, &alice.owner_pk(), &r_grp, 25_000_000, token(&t22_group_mint, 6), *b"INV-GRP-001",
    );
    let rcpt_merged = PaymentReceipt::build_with_ref(
        epoch, gp_merged, &alice.owner_pk(), &m_rho, 2_000_000_000, AssetRef::NATIVE_SOL, *b"INV-SOL-002",
    );
    let rcpt_b1 = PaymentReceipt::build_with_ref(
        epoch, gp_b1, &b1_wallet.owner_pk(), &b1_rho, 300_000_000, AssetRef::NATIVE_SOL, *b"INV-SOL-003",
    );
    let bundle = SelectiveDisclosureBundle::new("Q4 Vendor Audit", vec![rcpt_grp.clone(), rcpt_merged.clone(), rcpt_b1.clone()], 1_766_000_000_000).unwrap();
    let vaults = [AssetRef::NATIVE_SOL, token(&t22_group_mint, 6)].map(|a| on_chain_vault(&svm, &pid, epoch, &a));
    assert_eq!(bundle.verify_on_chain(ledger.epoch, &ledger.leaves, &vaults[..1]).failed_index, Some(0), "no vault for the T22 mint");
    let v_ok = bundle.verify_on_chain(ledger.epoch, &ledger.leaves, &vaults);
    assert!(v_ok.ok, "Multi-TX SelectiveDisclosureBundle verified against live LeafPages: {:?}", v_ok.reason);
    assert_eq!(v_ok.verified_count, 3);
    assert_eq!(v_ok.totals_by_asset.get(&AssetRef::NATIVE_SOL).copied(), Some(2_300_000_000));
    assert_eq!(v_ok.totals_by_asset.get(&token(&t22_group_mint, 6)).copied(), Some(25_000_000));

    assert!(!bundle.verify_on_chain(ledger.epoch + 1, &ledger.leaves, &vaults).ok, "ledger of another epoch MUST fail closed");
    assert!(bundle.check_preimage_consistency().is_ok());

    let mut cloned_ep = rcpt_merged.clone();
    cloned_ep.epoch = epoch + 1;
    let clone_bundle = SelectiveDisclosureBundle::new("Clone Attack", vec![rcpt_merged.clone(), cloned_ep], 1_766_000_000_000).unwrap();
    let v_clone = clone_bundle.check_preimage_consistency().unwrap_err();
    assert_eq!(v_clone.failed_index, Some(1), "Cloned commitment across distinct epochs MUST fail closed");
    assert!(!clone_bundle.verify_on_chain(ledger.epoch, &ledger.leaves, &vaults).ok);

    let dup_bundle = SelectiveDisclosureBundle::new("Dup Attack", vec![rcpt_merged.clone(), rcpt_merged.clone()], 1_766_000_000_000).unwrap();
    let v_dup = dup_bundle.verify_on_chain(ledger.epoch, &ledger.leaves, &vaults);
    assert!(!v_dup.ok);
    assert_eq!(v_dup.failed_index, Some(1));

    let mut bad_rcpt = rcpt_grp.clone();
    bad_rcpt.amount += 1;
    let bad_bundle = SelectiveDisclosureBundle::new("Tamper Attack", vec![bad_rcpt], 1_766_000_000_000).unwrap();
    let v_bad = bad_bundle.verify_on_chain(ledger.epoch, &ledger.leaves, &vaults);
    assert!(!v_bad.ok);
    assert_eq!(v_bad.failed_index, Some(0));

    println!(
        "[T12] valid_until_slot 0x04={cu_vus_spend} CU + 0x13/0x14 clamped expiry + T22 Group(20..23) PASS/Pausable(26) 7120 + Seed-Recoverable Bearer Scan (2 links) + Multi-TX Disclosure Bundle (3 receipts, 2 mints) PASS!"
    );
}

const MOCK_HOOK_ID: Address = Address::new_from_array([0x99u8; 32]);

/// Token-2022 token account for a mint that carries the `TransferHook` extension
/// (`TransferHookAccount`, ext_type = 15, 1-byte `transferring` flag).
fn create_hooked_token_account(svm: &mut LiteSVM, acc_addr: Address, mint: Address, owner: Address, amount: u64) {
    let mut base = vec![0u8; SplTokenAccount::LEN];
    let acc = SplTokenAccount {
        mint: mint.to_bytes().into(),
        owner: owner.to_bytes().into(),
        amount,
        state: spl_token_2022_interface::state::AccountState::Initialized,
        ..SplTokenAccount::default()
    };
    SplTokenAccount::pack(acc, &mut base).unwrap();
    let mut data = vec![0u8; 171];
    data[0..165].copy_from_slice(&base);
    data[165] = 2; // AccountType::Account
    data[166..168].copy_from_slice(&15u16.to_le_bytes());
    data[168..170].copy_from_slice(&1u16.to_le_bytes());
    svm.set_account(
        acc_addr,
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

/// T13: the adversarial Token-2022 `TransferHook` fixture (`tests/mock-hook`) is live on real
/// Token-2022 (its hook runs on `TransferChecked`, and its signer-escalation attack mode aborts
/// the transfer), and Audren refuses a mint that carries a `TransferHook` on every instruction
/// that admits a Token-2022 mint (`0x02 RegisterAssetVault`, `0x0C InitSpendingCard`), so no hook
/// program can ever run inside an Audren vault or card transfer.
#[test]
fn litesvm_token2022_transfer_hook_mint_is_rejected_by_vault_and_card_registration() {
    let (mut svm, pid, authority, guardian) = setup_env();
    svm.add_program_from_file(MOCK_HOOK_ID, workspace_root().join("target/deploy/audren_mock_hook.so"))
        .expect("load audren_mock_hook.so");
    let epoch = 0u32;
    let t22_id = Address::new_from_array(TOKEN_2022_PROGRAM_ID);
    let sys_id = Address::new_from_array(SYSTEM_PROGRAM_ID);
    send_ixs(
        &mut svm,
        &authority,
        &[],
        vec![ix_init_masp_epoch(&pid, &authority.pubkey(), epoch, 100, 10, &guardian.pubkey(), &CLUSTER).unwrap()],
    )
    .expect("InitMaspEpoch");

    // --- A Token-2022 mint whose TransferHook (ext_type = 14) points at the mock-hook program. ---
    let hooked_mint = Address::new_from_array([0xA7u8; 32]);
    let mut hook_ext = [0u8; 64]; // authority (32, none) || hook program id (32)
    hook_ext[32..64].copy_from_slice(MOCK_HOOK_ID.as_ref());
    create_t22_mint_with_extensions(&mut svm, hooked_mint, 6, &[(14, &hook_ext)]);

    // --- The fixture is live: real Token-2022 invokes the hook on TransferChecked. ---
    let (extra_meta_pda, _) = Address::find_program_address(&[b"extra-account-metas", hooked_mint.as_ref()], &MOCK_HOOK_ID);
    let (hook_state_pda, _) = Address::find_program_address(&[b"hook_state", hooked_mint.as_ref()], &MOCK_HOOK_ID);
    let victim = Keypair::new().pubkey();
    svm.airdrop(&victim, 5_000_000_000).unwrap();
    send_ixs(
        &mut svm,
        &authority,
        &[],
        vec![Instruction::new_with_bytes(
            MOCK_HOOK_ID,
            &[0, 1], // TAG_INIT_META, register a second writable extra account (the escalation target)
            vec![
                AccountMeta::new(authority.pubkey(), true),
                AccountMeta::new_readonly(hooked_mint, false),
                AccountMeta::new(extra_meta_pda, false),
                AccountMeta::new(hook_state_pda, false),
                AccountMeta::new_readonly(sys_id, false),
                AccountMeta::new_readonly(victim, false),
            ],
        )],
    )
    .expect("mock-hook extra-account-metas initialised");

    let src = Keypair::new().pubkey();
    let dst = Keypair::new().pubkey();
    create_hooked_token_account(&mut svm, src, hooked_mint, authority.pubkey(), 1_000_000);
    create_hooked_token_account(&mut svm, dst, hooked_mint, authority.pubkey(), 0);
    let hooked_transfer = |amount: u64| {
        let mut data = vec![12u8]; // TransferChecked
        data.extend_from_slice(&amount.to_le_bytes());
        data.push(6);
        Instruction::new_with_bytes(
            t22_id,
            &data,
            vec![
                AccountMeta::new(src, false),
                AccountMeta::new_readonly(hooked_mint, false),
                AccountMeta::new(dst, false),
                AccountMeta::new_readonly(authority.pubkey(), true),
                AccountMeta::new(hook_state_pda, false),
                AccountMeta::new(victim, false),
                AccountMeta::new_readonly(MOCK_HOOK_ID, false),
                AccountMeta::new_readonly(extra_meta_pda, false),
            ],
        )
    };
    let hook_calls = |svm: &LiteSVM| u64::from_le_bytes(svm.get_account(&hook_state_pda).unwrap().data[0..8].try_into().unwrap());
    assert_eq!(hook_calls(&svm), 0);
    send_ixs(&mut svm, &authority, &[], vec![hooked_transfer(400_000)]).expect("honest-mode hooked transfer");
    assert_eq!(hook_calls(&svm), 1, "Token-2022 executed the mock-hook program");
    assert_eq!(read_token_amount(&svm, &dst), 400_000);

    // Attack mode: the hook tries `SystemProgram::Transfer` out of the extra account. Token-2022
    // hands extra accounts to the hook without signer privilege, so the whole transfer aborts.
    send_ixs(
        &mut svm,
        &authority,
        &[],
        vec![Instruction::new_with_bytes(MOCK_HOOK_ID, &[1, 1], vec![AccountMeta::new(hook_state_pda, false)])],
    )
    .expect("mock-hook attack mode armed");
    let victim_before = svm.get_account(&victim).unwrap().lamports;
    svm.expire_blockhash();
    assert!(
        send_ixs(&mut svm, &authority, &[], vec![hooked_transfer(100_000)]).is_err(),
        "signer-escalating hook must abort the transfer"
    );
    assert_eq!(svm.get_account(&victim).unwrap().lamports, victim_before);
    assert_eq!(read_token_amount(&svm, &dst), 400_000);
    assert_eq!(hook_calls(&svm), 1, "aborted transfer left no hook side effects");

    // --- Audren never admits the hooked mint. ---
    for allow_freezable in [true, false] {
        assert_custom_err(
            send_ixs(
                &mut svm,
                &authority,
                &[],
                vec![ix_register_asset_vault(
                    &pid, &authority.pubkey(), epoch, ASSET_TOKEN_2022, token(&hooked_mint, 6), Some(&t22_id),
                    false, allow_freezable, 1, 0, 0, 0, 0, None,
                ).unwrap()],
            ),
            7120,
            "0x02 RegisterAssetVault: TransferHook(14) mint rejected",
        );
        svm.expire_blockhash();
    }
    // Governance-configured vault (custom guard + TVL cap) is no way around the allowlist either.
    assert_custom_err(
        send_ixs(
            &mut svm,
            &authority,
            &[],
            vec![ix_register_asset_vault(
                &pid, &authority.pubkey(), epoch, ASSET_TOKEN_2022, token(&hooked_mint, 6), Some(&t22_id),
                true, true, 1, 1_000_000, 1_000_000, 100, 1_000_000_000, None,
            ).unwrap()],
        ),
        7120,
        "0x02 RegisterAssetVault (authority custom guard): TransferHook(14) mint rejected",
    );
    let hooked_asset = token(&hooked_mint, 6).id();
    assert!(svm.get_account(&pda::asset_vault_pda(&pid, epoch, hooked_asset).0).is_none_or(|a| a.data.is_empty()));
    assert!(svm.get_account(&pda::vault_ata_pda(&pid, epoch, hooked_asset).0).is_none_or(|a| a.data.is_empty()));

    // A TransferHook extension with no program configured is still the forbidden extension type.
    let dormant_hook_mint = Address::new_from_array([0xA8u8; 32]);
    create_t22_mint_with_extensions(&mut svm, dormant_hook_mint, 6, &[(14, &[0u8; 64])]);
    assert_custom_err(
        send_ixs(
            &mut svm,
            &authority,
            &[],
            vec![ix_register_asset_vault(
                &pid, &authority.pubkey(), epoch, ASSET_TOKEN_2022, token(&dormant_hook_mint, 6), Some(&t22_id),
                false, true, 1, 0, 0, 0, 0, None,
            ).unwrap()],
        ),
        7120,
        "0x02 RegisterAssetVault: dormant TransferHook(14) rejected",
    );
    // Hiding the hook behind an allowlisted extension does not help.
    let layered_mint = Address::new_from_array([0xA9u8; 32]);
    create_t22_mint_with_extensions(&mut svm, layered_mint, 6, &[(18, &[0u8; 64]), (14, &hook_ext)]);
    assert_custom_err(
        send_ixs(
            &mut svm,
            &authority,
            &[],
            vec![ix_register_asset_vault(
                &pid, &authority.pubkey(), epoch, ASSET_TOKEN_2022, token(&layered_mint, 6), Some(&t22_id),
                false, true, 1, 0, 0, 0, 0, None,
            ).unwrap()],
        ),
        7120,
        "0x02 RegisterAssetVault: MetadataPointer(18) + TransferHook(14) rejected",
    );
    // Control: the same mint shape with only the allowlisted extension registers, so 7120 above
    // is caused by the TransferHook and nothing else.
    let plain_mint = Address::new_from_array([0xAAu8; 32]);
    create_t22_mint_with_extensions(&mut svm, plain_mint, 6, &[(18, &[0u8; 64])]);
    send_ixs(
        &mut svm,
        &authority,
        &[],
        vec![ix_register_asset_vault(
            &pid, &authority.pubkey(), epoch, ASSET_TOKEN_2022, token(&plain_mint, 6), Some(&t22_id),
            false, true, 1, 0, 0, 0, 0, None,
        ).unwrap()],
    )
    .expect("allowlisted MetadataPointer(18) mint registers");

    // --- The only other instruction that admits a Token-2022 mint: 0x0C InitSpendingCard. ---
    // Each card gets a valid, initialised reclaim token account of its own mint, so the mint's
    // extension list is the only difference between the rejected and the accepted card.
    let alice = AudrenWallet::from_seed([0x61u8; 32]);
    let hooked_reclaim = Keypair::new().pubkey();
    let plain_reclaim = Keypair::new().pubkey();
    create_hooked_token_account(&mut svm, hooked_reclaim, hooked_mint, authority.pubkey(), 0);
    create_token_account(&mut svm, plain_reclaim, t22_id, plain_mint, authority.pubkey(), 0, false);
    let init_card = |mint: &Address, reclaim_dest: &Address| {
        let card = test_card(&alice, 0, ASSET_TOKEN_2022, mint.as_array(), reclaim_dest.as_array(), 200, 0);
        ix_init_spending_card(
            &authority.pubkey(), 0, &card.public(), true, Some(&t22_id),
        ).unwrap()
    };
    let (hooked_card_ix, hooked_card_pda, hooked_card_ata) = init_card(&hooked_mint, &hooked_reclaim);
    assert_custom_err(
        send_ixs(&mut svm, &authority, &[], vec![hooked_card_ix]),
        7120,
        "0x0C InitSpendingCard: TransferHook(14) mint rejected",
    );
    assert!(svm.get_account(&hooked_card_pda).is_none_or(|a| a.data.is_empty()));
    assert!(svm.get_account(&hooked_card_ata).is_none_or(|a| a.data.is_empty()));
    let (plain_card_ix, plain_card_pda, _) = init_card(&plain_mint, &plain_reclaim);
    send_ixs(&mut svm, &authority, &[], vec![plain_card_ix]).expect("allowlisted mint card initialises");
    assert!(matches!(
        ParsedCardState::parse(&svm.get_account(&plain_card_pda).unwrap().data),
        Ok(ParsedCardState::Active(_))
    ));

    println!("[T13] mock-hook live on Token-2022 (honest + attack mode) | TransferHook(14) mints rejected 7120 by 0x02 RegisterAssetVault and 0x0C InitSpendingCard");
}

// =============================================================================
// T14 / T15 / T16: VaultGuard net-outflow window and escrow-sweep accounting
// =============================================================================

const SOL: u64 = 1_000_000_000;

/// Rolling-window and TVL counters of an `AssetVault`, read straight from the on-chain account.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct VaultCounters {
    win_start: u64,
    win_out: u64,
    win_in: u64,
    tracked_tvl: u64,
}

fn vault_counters(svm: &LiteSVM, vault: &Address) -> VaultCounters {
    let d = svm.get_account(vault).expect("AssetVault exists").data;
    let u = |off: usize| u64::from_le_bytes(d[off..off + 8].try_into().unwrap());
    VaultCounters { win_start: u(160), win_out: u(168), win_in: u(176), tracked_tvl: u(200) }
}

fn pool_next_seq(svm: &LiteSVM, pid: &Address, epoch: u32) -> u32 {
    ParsedMaspPool::parse(&svm.get_account(&pda::masp_pool_pda(pid, epoch).0).unwrap().data).unwrap().next_seq
}

/// Client forest rebuilt from the on-chain `LeafPage`s and authenticated against `MaspPool`.
fn sync_forest(svm: &LiteSVM, pid: &Address, epoch: u32) -> (RedundantForestClient, Vec<audren_prover::Digest>) {
    let pool_raw = svm.get_account(&pda::masp_pool_pda(pid, epoch).0).unwrap().data;
    let pages: Vec<Vec<u8>> = (0..ParsedMaspPool::parse(&pool_raw).unwrap().leaf_page_count())
        .map(|p| svm.get_account(&pda::leaf_page_pda(pid, epoch, p).0).unwrap().data)
        .collect();
    let slices: Vec<&[u8]> = pages.iter().map(|v| v.as_slice()).collect();
    let (_, forest, leaves) = verify_leaf_pages(epoch, &pool_raw, &slices, SnapshotFloors::default()).expect("on-chain leaves match MaspPool");
    (forest, leaves)
}

/// A shielded note of the guard test: who owns it and where it sits in the forest.
struct GuardNote {
    rho: audren_prover::Digest,
    amount: u64,
    pos: u32,
}

/// A proven payout of one whole SOL note.
struct SolExit {
    proof: Vec<u8>,
    nf: [u8; 32],
    amount: u64,
    recipient: Address,
}

/// A payout of two whole SOL notes after its `0x13`.
struct StartedExit {
    nfs: [[u8; 32]; 2],
    amount: u64,
    recipient: Address,
    proof_buf: Address,
    proof_state: Address,
}

/// Everything a full SOL exit needs besides the note itself.
struct GuardEnv {
    svm: LiteSVM,
    pid: Address,
    relayer: Keypair,
    epoch: u32,
    sol_vault: Address,
    forest: RedundantForestClient,
    imt: ImtClient,
    nf_count: u32,
    proof_nonce: u64,
}

impl GuardEnv {
    fn deposit_sol(&mut self, depositor: &Keypair, owner: &AudrenWallet, amount: u64, tag: u8) -> GuardNote {
        self.deposit_sol_with(depositor, owner, amount, [tag; 12])
    }

    fn deposit_sol_with(&mut self, depositor: &Keypair, owner: &AudrenWallet, amount: u64, nonce: [u8; 12]) -> GuardNote {
        let (rho, cm, _, _) = owner.seal_self_backup(amount, native_sol_asset_id(), nonce).unwrap();
        send_ixs(
            &mut self.svm,
            depositor,
            &[],
            vec![ix_deposit_masp(
                &self.pid, &depositor.pubkey(), self.epoch, ASSET_NATIVE_SOL, AssetRef::NATIVE_SOL, None, None,
                amount, &owner.owner_pk(), &rho, 0, None, None, None,
            ).unwrap()],
        )
        .expect("SOL deposit");
        GuardNote { rho, amount, pos: self.forest.append(cm) }
    }

    /// Full exit of `note` to `recipient` (no change note), relayed by `self.relayer`.
    /// Local nullifier state only advances when the transaction lands.
    fn exit_sol(&mut self, owner: &AudrenWallet, note: &GuardNote, recipient: &Address) -> Result<u64, String> {
        let exit = self.prove_exit(owner, note, recipient);
        let wit = self.imt.build_witness(&exit.nf).unwrap();
        self.send_exit(&exit, &wit)
    }

    fn prove_exit(&mut self, owner: &AudrenWallet, note: &GuardNote, recipient: &Address) -> SolExit {
        let sol_asset = native_sol_asset_id();
        let flags = SPEND_FLAG_PROOF_IN_ACC | SPEND_FLAG_AUTO_CLOSE_PROOF;
        let ctx = compute_spend_ctx(
            &self.pid, self.epoch, SUITE_1IN_UNION, flags, u32::MAX, note.amount, 0,
            Some(recipient), None, Some(&self.sol_vault), None, None, None, None, None,
        ).unwrap();
        let (proof, public) = prove_audren_proof(
            HostSha256,
            &AudrenSpendWitness {
                suite_id: SUITE_1IN_UNION,
                domain_ctx: ctx.to_vec(),
                forest_roots: self.forest.forest_roots(),
                forest_base_pos: self.forest.forest_base_pos(),
                in1: self.forest.witness_for(owner.spend_sk(), owner.nk(), note.rho, note.amount, sol_asset, note.pos),
                in2: None,
                chg_owner_pk: [Kb::ZERO; 8], chg_rho: [Kb::ZERO; 8], chg_amount: 0, has_chg: false,
                bob_owner_pk: [Kb::ZERO; 8], bob_rho: [Kb::ZERO; 8], bob_amount: 0, has_bob: false,
                pub_total: note.amount,
                pub_asset: sol_asset,
                rng_seed: [note.pos as u8; 32],
                target_auth_cap: None,
            },
        )
        .expect("prove full exit");
        SolExit { proof, nf: digest_to_bytes(&public.nf1), amount: note.amount, recipient: *recipient }
    }

    /// Sends the exit with this nullifier witness, which the proof does not depend on.
    fn send_exit(&mut self, exit: &SolExit, imt_wit: &[u8]) -> Result<u64, String> {
        self.send_changed_exit(exit, imt_wit, &[], |_| ())
    }

    /// [`Self::send_exit`] after `change` to the finished instruction, signed by these keys as well.
    fn send_changed_exit(
        &mut self,
        exit: &SolExit,
        imt_wit: &[u8],
        signers: &[&Keypair],
        change: impl FnOnce(&mut Instruction),
    ) -> Result<u64, String> {
        self.proof_nonce += 1;
        let (pbuf, tail) =
            upload_proof_chunks(&mut self.svm, &self.pid, &self.relayer, 9_000 + self.proof_nonce, &exit.proof, 3_600, 3_200);
        let mut ix = ix_spend_masp(&SpendMaspParams {
            pid: &self.pid, payer: &self.relayer.pubkey(), epoch: self.epoch, suite_id: SUITE_1IN_UNION,
            target_seq: None, use_checkpoint: false,
            live_next_seq: self.forest.state.next_seq, live_nf_count: self.nf_count,
            nf1: exit.nf, imt_wit1: imt_wit, cm_chg: None, cm_bob: None,
            pub_amount: exit.amount, relayer_fee: 0, asset_kind: ASSET_NATIVE_SOL, asset_id: native_sol_asset_id(),
            mint: None, token_prog: None, recipient: Some(&exit.recipient), fee_dest: None,
            sb55: None, bob_ch55: None, bob_xwing: None, memo_page1: None, memo_page2: None, ct_page: None,
            proof_buf: Some((pbuf.as_ref().unwrap(), true)), proof_inline: &tail, bound_relayer: None,
            valid_until_slot: None,
        }).unwrap();
        change(&mut ix);
        let res = send_ixs(&mut self.svm, &self.relayer, signers, vec![ix]);
        if res.is_ok() {
            self.note_spent(&exit.nf);
        }
        res
    }

    fn note_spent(&mut self, nf: &[u8; 32]) {
        self.imt.claim(HostSha256, nf).unwrap();
        self.nf_count += 1;
    }

    /// Proves a payout of two whole notes together and sends `0x13 StartResumableSpend`.
    fn start_two_note_exit(&mut self, owner: &AudrenWallet, notes: [&GuardNote; 2], recipient: &Address, nonce: u64) -> StartedExit {
        let sol_asset = native_sol_asset_id();
        let (pid, me, amount) = (self.pid, self.relayer.pubkey(), notes[0].amount + notes[1].amount);
        let ctx = compute_spend_ctx(
            &pid, self.epoch, SUITE_2IN_UNION, 0, u32::MAX, amount, 0, Some(recipient), None, Some(&self.sol_vault), None, None, None, None, None,
        ).unwrap();
        let [in1, in2] = notes.map(|n| self.forest.witness_for(owner.spend_sk(), owner.nk(), n.rho, n.amount, sol_asset, n.pos));
        let (proof, public) = prove_audren_proof(HostSha256, &AudrenSpendWitness {
            suite_id: SUITE_2IN_UNION, domain_ctx: ctx.to_vec(),
            forest_roots: self.forest.forest_roots(), forest_base_pos: self.forest.forest_base_pos(),
            in1, in2: Some(in2),
            chg_owner_pk: [Kb::ZERO; 8], chg_rho: [Kb::ZERO; 8], chg_amount: 0, has_chg: false,
            bob_owner_pk: [Kb::ZERO; 8], bob_rho: [Kb::ZERO; 8], bob_amount: 0, has_bob: false,
            pub_total: amount, pub_asset: sol_asset, rng_seed: [nonce as u8; 32], target_auth_cap: None,
        }).expect("prove a two-note payout");
        let nfs = [public.nf1, public.nf2].map(|nf| digest_to_bytes(&nf));
        let proof_buf = upload_proof_chunks(&mut self.svm, &pid, &self.relayer, nonce, &proof, 3_600, 0).0.unwrap();
        let (start, proof_state) = ix_start_resumable_spend(&StartResumableSpendParams {
            pid: &pid, payer: &me, epoch: self.epoch, suite_id: SUITE_2IN_UNION, pstate_nonce: nonce, ttl_slots: 600,
            target_seq: None, use_checkpoint: false, nf1: nfs[0], nf2: Some(nfs[1]), cm_chg: None, cm_bob: None,
            pub_amount: amount, relayer_fee: 0, asset_id: sol_asset, recipient: Some(recipient), fee_dest: None,
            sb55: None, bob_ch55: None, bob_xwing: None, proof_buf: &proof_buf, bound_relayer: None, valid_until_slot: None,
        }).unwrap();
        send_ixs(&mut self.svm, &self.relayer, &[], vec![start]).expect("0x13");
        StartedExit { nfs, amount, recipient: *recipient, proof_buf, proof_state }
    }

    /// `0x14 FinishResumableSpend` with one nullifier witness for each note. The second witness is the end of the data.
    fn finish_two_note_ix(&self, exit: &StartedExit, wits: [&[u8]; 2]) -> Instruction {
        ix_finish_resumable_spend(&FinishResumableSpendParams {
            pid: &self.pid, payer: &self.relayer.pubkey(), epoch: self.epoch, suite_id: SUITE_2IN_UNION,
            proof_state: &exit.proof_state, proof_buf: &exit.proof_buf, auto_close_proof: true,
            live_next_seq: self.forest.state.next_seq, live_nf_count: self.nf_count,
            nf1: exit.nfs[0], imt_wit1: wits[0], nf2: Some((exit.nfs[1], wits[1])), has_chg: false, has_bob: false,
            pub_amount: exit.amount, relayer_fee: 0, asset_kind: ASSET_NATIVE_SOL, asset_id: native_sol_asset_id(),
            mint: None, token_prog: None, recipient: Some(&exit.recipient), fee_dest: None,
            sb55: None, bob_ch55: None, bob_xwing: None, memo_page1: None, memo_page2: None, ct_page: None,
        }).unwrap()
    }

    fn finish_two_note_exit(&mut self, exit: &StartedExit, wits: [&[u8]; 2]) -> Result<u64, String> {
        let ix = self.finish_two_note_ix(exit, wits);
        let res = send_ixs(&mut self.svm, &self.relayer, &[], vec![ix]);
        if res.is_ok() {
            exit.nfs.iter().for_each(|nf| self.note_spent(nf));
        }
        res
    }

    fn counters(&self) -> VaultCounters {
        vault_counters(&self.svm, &self.sol_vault)
    }

    fn lamports(&self, addr: &Address) -> u64 {
        self.svm.get_account(addr).map(|a| a.lamports).unwrap_or(0)
    }
}

/// T14: the VaultGuard budget is the vault's NET loss per window, stored as a net position
/// (`win_out`, `win_in`) of which at most one is non-zero.
///
/// Governed SOL vault: `max_single = 5 SOL`, `max_out = 8 SOL` net per `100`-slot window.
/// (a) one holder recycling a single 5 SOL balance (deposit -> full exit, 7 times = 35 SOL gross,
///     above `4 x max_out`) leaves the window budget untouched, so another holder still exits;
/// (b) with no offsetting deposits the net cap and the single-transaction cap still reject (`7122`);
/// (c) the window resets after `win_slots`;
/// (d) a deposit made while the window holds a net outflow pays that outflow down;
/// (e) the cap still binds when both stored counters sit one below `u64::MAX`.
#[test]
fn litesvm_vault_guard_bounds_net_outflow_and_cannot_be_exhausted_by_cycling() {
    let (svm, pid, authority, guardian) = setup_env();
    let epoch = 0u32;
    let sol_asset = native_sol_asset_id();
    let (max_out, max_single, win_slots) = (8 * SOL, 5 * SOL, 100u64);
    let mut env = GuardEnv {
        svm,
        pid,
        relayer: authority,
        epoch,
        sol_vault: pda::asset_vault_pda(&pid, epoch, sol_asset).0,
        forest: RedundantForestClient::new(),
        imt: ImtClient::new(),
        nf_count: 0,
        proof_nonce: 0,
    };
    let mut cur_slot = 100u64;
    env.svm.warp_to_slot(cur_slot);
    let relayer_pk = env.relayer.pubkey();
    let setup = vec![
        ix_init_masp_epoch(&pid, &relayer_pk, epoch, 100, 10, &guardian.pubkey(), &CLUSTER).unwrap(),
        ix_init_leaf_page(&pid, &relayer_pk, epoch, 0),
        ix_register_asset_vault(
            &pid, &relayer_pk, epoch, ASSET_NATIVE_SOL, AssetRef::NATIVE_SOL, None,
            true, true, 1_000, max_out, max_single, win_slots, 0, None,
        ).unwrap(),
    ];
    let relayer = env.relayer.insecure_clone();
    send_ixs(&mut env.svm, &relayer, &[], setup).expect("epoch + governed SOL vault");
    let vault_auth = pda::vault_auth_pda(&pid, epoch, sol_asset).0;
    let custody_base = env.lamports(&vault_auth);
    // Custody truth: the SOL held by the vault authority above its rent equals `tracked_tvl`.
    let assert_custody = |env: &GuardEnv, label: &str| {
        assert_eq!(env.lamports(&vault_auth) - custody_base, env.counters().tracked_tvl, "{label}: custody == tracked_tvl");
    };

    // Window W0 (slot 100): another holder ("bystander") funds nine notes. These deposits belong
    // to an earlier window than everything below, so they never offset later outflows.
    let bystander = AudrenWallet::from_seed([0xB0u8; 32]);
    let by_4 = env.deposit_sol(&relayer, &bystander, 4 * SOL, 1);
    let by_6 = env.deposit_sol(&relayer, &bystander, 6 * SOL, 2);
    let by_5 = env.deposit_sol(&relayer, &bystander, 5 * SOL, 3);
    let by_3 = env.deposit_sol(&relayer, &bystander, 3 * SOL, 4);
    let by_1 = env.deposit_sol(&relayer, &bystander, SOL, 5);
    let paid_down_5 = env.deposit_sol(&relayer, &bystander, 5 * SOL, 6);
    let sat_5 = env.deposit_sol(&relayer, &bystander, 5 * SOL, 7);
    let sat_3 = env.deposit_sol(&relayer, &bystander, 3 * SOL, 8);
    let sat_1 = env.deposit_sol(&relayer, &bystander, SOL, 9);
    assert_eq!(env.counters(), VaultCounters { win_start: 100, win_out: 0, win_in: 33 * SOL, tracked_tvl: 33 * SOL });
    assert_custody(&env, "after bystander deposits");

    // ---- (a) Window W1 (slot 300): one holder recycles the same 5 SOL seven times. ----
    warp_slots(&mut env.svm, &mut cur_slot, 200);
    let cycler_wallet = AudrenWallet::from_seed([0xC1u8; 32]);
    let cycler = Keypair::new();
    env.svm.airdrop(&cycler.pubkey(), 5 * SOL + 100_000_000).unwrap();
    let cycles = 7u64;
    let mut exit_cu = Vec::new();
    for i in 0..cycles {
        let note = env.deposit_sol(&cycler, &cycler_wallet, 5 * SOL, 0x40 + i as u8);
        assert_eq!(
            env.counters(),
            VaultCounters { win_start: 300, win_out: 0, win_in: 5 * SOL, tracked_tvl: 38 * SOL },
            "round {}: the deposit is the window's net inflow",
            i + 1
        );
        let cu = env
            .exit_sol(&cycler_wallet, &note, &cycler.pubkey())
            .unwrap_or_else(|e| panic!("cycle {} exit of the recycled 5 SOL must not be blocked: {e}", i + 1));
        exit_cu.push(cu);
        assert_eq!(
            env.counters(),
            VaultCounters { win_start: 300, win_out: 0, win_in: 0, tracked_tvl: 33 * SOL },
            "round {}: the exit cancels the deposit, the window is flat",
            i + 1
        );
        // The cycler is whole again after every round: the attack costs transaction fees only.
        assert!(env.lamports(&cycler.pubkey()) >= 5 * SOL, "cycler got its 5 SOL back in round {}", i + 1);
    }
    assert!(cycles * 5 * SOL > 4 * max_out, "gross outflow (35 SOL) exceeds 4 x max_out (32 SOL)");
    assert_custody(&env, "after cycling");

    // A different holder exits 4 SOL in the same window: net loss 4 SOL <= 8 SOL, so it lands.
    let by_dest = Keypair::new().pubkey();
    let by_exit_cu = env.exit_sol(&bystander, &by_4, &by_dest).expect("bystander exit within the net budget after the cycling");
    assert_eq!(env.lamports(&by_dest), 4 * SOL);
    let after_bystander = VaultCounters { win_start: 300, win_out: 4 * SOL, win_in: 0, tracked_tvl: 29 * SOL };
    assert_eq!(env.counters(), after_bystander);
    assert_custody(&env, "after bystander exit");

    // ---- (b) Window W2 (slot 500): no deposits, so the net cap binds. ----
    warp_slots(&mut env.svm, &mut cur_slot, 200);
    let dest_b = Keypair::new().pubkey();
    // Single-transaction cap: a 6 SOL exit is above `max_single` whatever the window holds.
    assert_custom_err(env.exit_sol(&bystander, &by_6, &dest_b), 7122, "6 SOL exit above max_single (5 SOL)");
    assert_eq!(env.counters(), after_bystander, "a rejected exit records nothing");
    env.exit_sol(&bystander, &by_5, &dest_b).expect("5 SOL exit (net 5 <= 8)");
    env.exit_sol(&bystander, &by_3, &dest_b).expect("3 SOL exit (net 8 <= 8, the cap is inclusive)");
    let at_cap = VaultCounters { win_start: 500, win_out: 8 * SOL, win_in: 0, tracked_tvl: 21 * SOL };
    assert_eq!(env.counters(), at_cap);
    assert_custom_err(env.exit_sol(&bystander, &by_1, &dest_b), 7122, "1 SOL exit would make net outflow 9 SOL > max_out (8 SOL)");
    assert_eq!(env.counters(), at_cap, "a rejected exit records nothing");
    assert_eq!(env.lamports(&dest_b), 8 * SOL);
    assert_custody(&env, "at the net cap");

    // ---- (c) The window resets after `win_slots`: one slot early still rejects, then it lands. ----
    warp_slots(&mut env.svm, &mut cur_slot, win_slots - 1);
    assert_custom_err(env.exit_sol(&bystander, &by_1, &dest_b), 7122, "slot 599 is still inside the window that started at 500");
    warp_slots(&mut env.svm, &mut cur_slot, 1);
    let reset_cu = env.exit_sol(&bystander, &by_1, &dest_b).expect("the exit rejected at the cap lands once the window has reset");
    assert_eq!(env.counters(), VaultCounters { win_start: 600, win_out: SOL, win_in: 0, tracked_tvl: 20 * SOL });
    assert_eq!(env.lamports(&dest_b), 9 * SOL);
    assert_custody(&env, "after window reset");
    // The single-transaction cap is independent of the window: still rejected after the reset.
    assert_custom_err(env.exit_sol(&bystander, &by_6, &dest_b), 7122, "6 SOL exit above max_single after reset");

    // ---- (d) Window W3 (slot 800): a deposit pays the window's net outflow down. ----
    warp_slots(&mut env.svm, &mut cur_slot, 200);
    let dest_d = Keypair::new().pubkey();
    env.exit_sol(&bystander, &paid_down_5, &dest_d).expect("5 SOL exit in a fresh window");
    assert_eq!(env.counters(), VaultCounters { win_start: 800, win_out: 5 * SOL, win_in: 0, tracked_tvl: 15 * SOL });
    env.deposit_sol(&relayer, &bystander, 2 * SOL, 10);
    assert_eq!(
        env.counters(),
        VaultCounters { win_start: 800, win_out: 3 * SOL, win_in: 0, tracked_tvl: 17 * SOL },
        "a 2 SOL deposit after a 5 SOL exit leaves a 3 SOL net outflow and no net inflow"
    );
    assert_custody(&env, "after the paid-down outflow");

    // ---- (e) Window W4 (slot 1000): both stored counters one below u64::MAX. ----
    // Equal counters are a flat window, so the full 8 SOL budget is available and not one lamport more.
    warp_slots(&mut env.svm, &mut cur_slot, 200);
    let mut vault_account = env.svm.get_account(&env.sol_vault).expect("AssetVault exists");
    vault_account.data[160..168].copy_from_slice(&cur_slot.to_le_bytes());
    vault_account.data[168..176].copy_from_slice(&(u64::MAX - 1).to_le_bytes());
    vault_account.data[176..184].copy_from_slice(&(u64::MAX - 1).to_le_bytes());
    env.svm.set_account(env.sol_vault, vault_account).unwrap();
    assert_eq!(
        env.counters(),
        VaultCounters { win_start: 1000, win_out: u64::MAX - 1, win_in: u64::MAX - 1, tracked_tvl: 17 * SOL }
    );
    let dest_e = Keypair::new().pubkey();
    let near_max_cu = env.exit_sol(&bystander, &sat_5, &dest_e).expect("5 SOL exit from a flat window (net 5 <= 8)");
    assert_eq!(env.counters(), VaultCounters { win_start: 1000, win_out: 5 * SOL, win_in: 0, tracked_tvl: 12 * SOL });
    env.exit_sol(&bystander, &sat_3, &dest_e).expect("3 SOL exit (net 8 <= 8)");
    let at_cap_near_max = VaultCounters { win_start: 1000, win_out: 8 * SOL, win_in: 0, tracked_tvl: 9 * SOL };
    assert_eq!(env.counters(), at_cap_near_max);
    assert_custom_err(env.exit_sol(&bystander, &sat_1, &dest_e), 7122, "1 SOL exit would make net outflow 9 SOL > max_out (8 SOL)");
    assert_eq!(env.counters(), at_cap_near_max, "a rejected exit records nothing");
    assert_eq!(env.lamports(&dest_e), 8 * SOL);
    assert_custody(&env, "at the net cap from near-maximal counters");

    println!(
        "[T14] VaultGuard net window: 7x cycled 5 SOL exits (35 SOL gross > 4x max_out) = {:?} CU | bystander 4 SOL exit = {by_exit_cu} CU | net cap + max_single reject 7122 | post-reset exit = {reset_cu} CU | exit from near-u64::MAX counters = {near_max_cu} CU",
        exit_cu
    );
}

/// SPL / Token-2022 `TransferChecked` signed by `authority` (a plain third-party token transfer).
fn token_transfer_checked(token_prog: Address, src: Address, mint: Address, dst: Address, authority: Address, amount: u64, decimals: u8) -> Instruction {
    let mut data = vec![12u8];
    data.extend_from_slice(&amount.to_le_bytes());
    data.push(decimals);
    Instruction::new_with_bytes(
        token_prog,
        &data,
        vec![
            AccountMeta::new(src, false),
            AccountMeta::new_readonly(mint, false),
            AccountMeta::new(dst, false),
            AccountMeta::new_readonly(authority, true),
        ],
    )
}

fn token_amount_or_zero(svm: &LiteSVM, acc: &Address) -> u64 {
    svm.get_account(acc)
        .filter(|a| a.data.len() >= 72)
        .map(|a| u64::from_le_bytes(a.data[64..72].try_into().unwrap()))
        .unwrap_or(0)
}

/// Guard and cap parameters of the USDC vault in the sweep tests (all zero / `enabled = false`
/// registers an ungoverned vault).
#[derive(Clone, Copy, Default)]
struct UsdcVaultPolicy {
    guard_enabled: bool,
    max_out: u64,
    max_single: u64,
    win_slots: u64,
    tvl_cap: u64,
}

/// One opened Heavy-DeFi ticket (USDC -> Token-2022 through the mock DEX).
struct SweepTicket {
    bundle: EphemeralDefi,
    nf: [u8; 32],
    esc_src: Address,
    esc_dst: Address,
    router_accs: Vec<AccountMeta>,
}

/// A pool with a USDC vault and a Token-2022 vault (2.5% transfer fee), a mock DEX with liquidity
/// on both sides, a note holder and an unrelated third party ("donor") with plain token accounts.
struct SweepEnv {
    svm: LiteSVM,
    pid: Address,
    authority: Keypair,
    epoch: u32,
    cur_slot: u64,
    spl_id: Address,
    t22_id: Address,
    usdc_mint: Address,
    t22_mint: Address,
    usdc_asset: [Kb; 2],
    t22_asset: [Kb; 2],
    usdc_vault: Address,
    t22_vault: Address,
    usdc_vault_ata: Address,
    t22_vault_ata: Address,
    dex_pool: Address,
    dex_usdc_vault: Address,
    dex_t22_vault: Address,
    holder: AudrenWallet,
    holder_usdc: Address,
    donor_usdc: Address,
    donor_t22: Address,
    /// `(rho, amount, global_pos)` of every USDC note the holder deposited.
    notes: Vec<(audren_prover::Digest, u64, u32)>,
    imt: ImtClient,
    nf_count: u32,
    /// USDC the signed route leaves unspent (0 = it uses the whole input).
    unspent: u64,
}

impl SweepEnv {
    /// Gross Token-2022 amount the mock DEX pays for a ticket's whole USDC input.
    const OUT_GROSS: u64 = 20_000_000;
    const MIN_OUT: u64 = 18_000_000;

    fn new(usdc_policy: UsdcVaultPolicy) -> Self {
        let (mut svm, pid, authority, guardian) = setup_env();
        let epoch = 0u32;
        let cur_slot = 100u64;
        svm.warp_to_slot(cur_slot);
        let spl_id = Address::new_from_array(SPL_TOKEN_PROGRAM_ID);
        let t22_id = Address::new_from_array(TOKEN_2022_PROGRAM_ID);
        let usdc_mint = Address::new_from_array([0xA1u8; 32]);
        let t22_mint = Address::new_from_array([0xB2u8; 32]);
        create_spl_mint(&mut svm, usdc_mint, 6, None);
        create_t22_mint(&mut svm, t22_mint, 6, Some(250), false); // 2.5% transfer fee
        let me = authority.pubkey();
        send_ixs(
            &mut svm,
            &authority,
            &[],
            vec![
                ix_init_masp_epoch(&pid, &me, epoch, 100, 10, &guardian.pubkey(), &CLUSTER).unwrap(),
                ix_init_leaf_page(&pid, &me, epoch, 0),
                ix_init_compact_memo_page(&pid, &me, epoch, 0),
                ix_register_asset_vault(
                    &pid, &me, epoch, ASSET_SPL_TOKEN, token(&usdc_mint, 6), Some(&spl_id),
                    usdc_policy.guard_enabled, true, 1,
                    usdc_policy.max_out, usdc_policy.max_single, usdc_policy.win_slots, usdc_policy.tvl_cap, None,
                ).unwrap(),
                ix_register_asset_vault(&pid, &me, epoch, ASSET_TOKEN_2022, token(&t22_mint, 6), Some(&t22_id), false, true, 1, 0, 0, 0, 0, None).unwrap(),
            ],
        )
        .expect("epoch + USDC and T22 vaults");
        let usdc_asset = token(&usdc_mint, 6).id();
        let t22_asset = token(&t22_mint, 6).id();

        // Mock DEX with liquidity on both sides.
        let (dex_pool, _) = Address::find_program_address(&[b"dex_pool"], &MOCK_ROUTER_ID);
        send_ixs(
            &mut svm,
            &authority,
            &[],
            vec![Instruction::new_with_bytes(
                MOCK_ROUTER_ID,
                &[0u8], // TAG_INIT_DEX
                vec![
                    AccountMeta::new(me, true),
                    AccountMeta::new(dex_pool, false),
                    AccountMeta::new_readonly(Address::new_from_array(SYSTEM_PROGRAM_ID), false),
                ],
            )],
        )
        .expect("init mock DEX");
        let dex_usdc_vault = Address::new_from_array([0x91u8; 32]);
        let dex_t22_vault = Address::new_from_array([0x92u8; 32]);
        create_token_account(&mut svm, dex_usdc_vault, spl_id, usdc_mint, dex_pool, 500_000_000, false);
        create_token_account(&mut svm, dex_t22_vault, t22_id, t22_mint, dex_pool, 500_000_000, true);

        let holder_usdc = Address::new_from_array([0xD1u8; 32]);
        let donor_usdc = Address::new_from_array([0xD2u8; 32]);
        let donor_t22 = Address::new_from_array([0xD3u8; 32]);
        create_token_account(&mut svm, holder_usdc, spl_id, usdc_mint, me, 200_000_000, false);
        create_token_account(&mut svm, donor_usdc, spl_id, usdc_mint, me, 200_000_000, false);
        create_token_account(&mut svm, donor_t22, t22_id, t22_mint, me, 50_000_000, true);

        Self {
            usdc_vault: pda::asset_vault_pda(&pid, epoch, usdc_asset).0,
            t22_vault: pda::asset_vault_pda(&pid, epoch, t22_asset).0,
            usdc_vault_ata: pda::vault_ata_pda(&pid, epoch, usdc_asset).0,
            t22_vault_ata: pda::vault_ata_pda(&pid, epoch, t22_asset).0,
            svm, pid, authority, epoch, cur_slot, spl_id, t22_id, usdc_mint, t22_mint, usdc_asset, t22_asset,
            dex_pool, dex_usdc_vault, dex_t22_vault,
            holder: AudrenWallet::from_seed([0xD0u8; 32]),
            holder_usdc, donor_usdc, donor_t22,
            notes: Vec::new(),
            imt: ImtClient::new(),
            nf_count: 0,
            unspent: 0,
        }
    }

    fn me(&self) -> Address {
        self.authority.pubkey()
    }

    fn send(&mut self, ixs: Vec<Instruction>) -> Result<u64, String> {
        let payer = self.authority.insecure_clone();
        send_ixs(&mut self.svm, &payer, &[], ixs)
    }

    fn warp(&mut self, delta: u64) {
        warp_slots(&mut self.svm, &mut self.cur_slot, delta);
    }

    fn next_seq(&self) -> u32 {
        pool_next_seq(&self.svm, &self.pid, self.epoch)
    }

    fn usdc(&self) -> VaultCounters {
        vault_counters(&self.svm, &self.usdc_vault)
    }

    fn t22(&self) -> VaultCounters {
        vault_counters(&self.svm, &self.t22_vault)
    }

    /// Token-2022 amount that arrives after one transfer of `x` (2.5% fee withheld).
    fn t22_fee(x: u64) -> u64 {
        x - x.div_ceil(40) // The issuer rounds its 2.5% fee up on each transfer.
    }

    /// The invariant every step keeps: what a vault accounts for is what its token account holds.
    fn assert_tvl_matches_custody(&self, label: &str) {
        assert_eq!(self.usdc().tracked_tvl, read_token_amount(&self.svm, &self.usdc_vault_ata), "{label}: USDC tracked_tvl == vault balance");
        assert_eq!(self.t22().tracked_tvl, read_token_amount(&self.svm, &self.t22_vault_ata), "{label}: T22 tracked_tvl == vault balance");
    }

    /// Holder deposit of `amount` USDC; on success returns the index of the new note.
    fn deposit_usdc(&mut self, amount: u64, tag: u8) -> Result<usize, String> {
        let (rho, _, _, _) = self.holder.seal_self_backup(amount, self.usdc_asset, [tag; 12]).unwrap();
        let pos = self.next_seq();
        let ix = ix_deposit_masp(
            &self.pid, &self.me(), self.epoch, ASSET_SPL_TOKEN, token(&self.usdc_mint, 6), Some(&self.spl_id), Some(&self.holder_usdc),
            amount, &self.holder.owner_pk(), &rho, 0, None, None, None,
        ).unwrap();
        self.send(vec![ix])?;
        self.notes.push((rho, amount, pos));
        Ok(self.notes.len() - 1)
    }

    /// A third party sends `amount` USDC straight to `token_account`.
    fn donate_usdc(&mut self, token_account: Address, amount: u64) {
        let ix = token_transfer_checked(self.spl_id, self.donor_usdc, self.usdc_mint, token_account, self.me(), amount, 6);
        self.send(vec![ix]).expect("third-party USDC transfer");
    }

    /// Router leg: consume exactly `amount_in` USDC, pay `OUT_GROSS` Token-2022.
    fn router_ix(amount_in: u64) -> Vec<u8> {
        let mut ix = vec![1u8]; // TAG_SWAP
        ix.extend_from_slice(&amount_in.to_le_bytes());
        ix.extend_from_slice(&Self::OUT_GROSS.to_le_bytes());
        ix.push(6);
        ix.push(6);
        ix
    }

    /// The keys of the holder's swap with this nonce.
    fn defi_keys(&self, defi_nonce: u8) -> EphemeralDefi {
        self.holder.derive_defi_ephemeral([defi_nonce; 12]).unwrap()
    }

    /// The escrow authority of the swap that spends `nf` with this nonce.
    fn escrow_auth(&self, nf: &[u8; 32], defi_nonce: u8) -> Address {
        pda::escrow_auth_pda(&self.pid, self.epoch, nf, &self.defi_keys(defi_nonce).escrow_salt).0
    }

    fn escrow_for(&mut self, nf: &[u8; 32], defi_nonce: u8, tag: u8) -> (Address, Address, Vec<AccountMeta>) {
        let esc_auth = self.escrow_auth(nf, defi_nonce);
        let esc_src = Address::new_from_array([tag; 32]);
        let esc_dst = Address::new_from_array([tag + 1; 32]);
        create_token_account(&mut self.svm, esc_src, self.spl_id, self.usdc_mint, esc_auth, 0, false);
        create_token_account(&mut self.svm, esc_dst, self.t22_id, self.t22_mint, esc_auth, 0, true);
        let router_accs = vec![
            AccountMeta::new_readonly(esc_auth, false),
            AccountMeta::new(esc_src, false),
            AccountMeta::new(self.dex_usdc_vault, false),
            AccountMeta::new_readonly(self.dex_pool, false),
            AccountMeta::new(self.dex_t22_vault, false),
            AccountMeta::new(esc_dst, false),
            AccountMeta::new_readonly(self.usdc_mint, false),
            AccountMeta::new(self.t22_mint, false),
            AccountMeta::new_readonly(self.spl_id, false),
            AccountMeta::new_readonly(self.t22_id, false),
        ];
        (esc_src, esc_dst, router_accs)
    }

    fn nullifier(&self, note_idx: usize) -> [u8; 32] {
        let (rho, _, pos) = self.notes[note_idx];
        digest_to_bytes(&hash_nullifier(&self.holder.nk(), &rho, pos))
    }

    /// Forest roots, base positions and the spend witness of a holder note, from on-chain leaves.
    fn witness_for(&self, note_idx: usize) -> ([audren_prover::Digest; audren_prover::FOREST_SUBTREES], [u32; audren_prover::FOREST_SUBTREES], audren_prover::AudrenInputWitness) {
        let (rho, amount, pos) = self.notes[note_idx];
        let (forest, _) = sync_forest(&self.svm, &self.pid, self.epoch);
        let in1 = forest.witness_for(self.holder.spend_sk(), self.holder.nk(), rho, amount, self.usdc_asset, pos);
        (forest.forest_roots(), forest.forest_base_pos(), in1)
    }

    /// Spend proof of the whole note `note_idx` as public amount under `domain_ctx`.
    fn prove_full_spend(&self, note_idx: usize, domain_ctx: [u8; 32], rng: u8) -> Vec<u8> {
        let amount = self.notes[note_idx].1;
        let (roots, base_pos, in1) = self.witness_for(note_idx);
        let (proof, public) = prove_audren_proof(
            HostSha256,
            &AudrenSpendWitness {
                suite_id: SUITE_1IN_UNION, domain_ctx: domain_ctx.to_vec(), forest_roots: roots, forest_base_pos: base_pos,
                in1, in2: None,
                chg_owner_pk: [Kb::ZERO; 8], chg_rho: [Kb::ZERO; 8], chg_amount: 0, has_chg: false,
                bob_owner_pk: [Kb::ZERO; 8], bob_rho: [Kb::ZERO; 8], bob_amount: 0, has_bob: false,
                pub_total: amount, pub_asset: self.usdc_asset, rng_seed: [rng; 32], target_auth_cap: None,
            },
        )
        .expect("prove full spend of a holder note");
        assert_eq!(digest_to_bytes(&public.nf1), self.nullifier(note_idx));
        proof
    }

    /// `0x0D OpenDefiEscrow` over the whole note `note_idx` (refund-leftover ticket).
    fn open_ticket(&mut self, note_idx: usize, defi_nonce: u8, esc_tag: u8, expiry: u64, proof_nonce: u64) -> SweepTicket {
        let nf = self.nullifier(note_idx);
        let (esc_src, esc_dst, router_accs) = self.escrow_for(&nf, defi_nonce, esc_tag);
        let accs_hash = hash_router_spec(&Self::router_ix(self.notes[note_idx].1 - self.unspent), &router_accs).1;
        self.open_ticket_on(note_idx, defi_nonce, expiry, proof_nonce, esc_src, esc_dst, router_accs, accs_hash)
    }

    /// `0x0D OpenDefiEscrow` for a given router account list and the `router_accs_hash` to store
    /// in the ticket.
    #[allow(clippy::too_many_arguments)]
    fn open_ticket_on(
        &mut self,
        note_idx: usize,
        defi_nonce: u8,
        expiry: u64,
        proof_nonce: u64,
        esc_src: Address,
        esc_dst: Address,
        router_accs: Vec<AccountMeta>,
        accs_hash: [u8; 32],
    ) -> SweepTicket {
        let (ix, ticket) = self.open_ticket_ix(note_idx, defi_nonce, expiry, proof_nonce, esc_src, esc_dst, router_accs, accs_hash);
        self.send(vec![ix]).expect("0x0D OpenDefiEscrow");
        self.note_spent(&ticket.nf);
        ticket
    }

    /// Records a nullifier the program has just inserted.
    fn note_spent(&mut self, nf: &[u8; 32]) {
        self.imt.claim(HostSha256, nf).unwrap();
        self.nf_count += 1;
    }

    /// Uploads the proof and builds `0x0D OpenDefiEscrow` without sending it.
    #[allow(clippy::too_many_arguments)]
    fn open_ticket_ix(
        &mut self,
        note_idx: usize,
        defi_nonce: u8,
        expiry: u64,
        proof_nonce: u64,
        esc_src: Address,
        esc_dst: Address,
        router_accs: Vec<AccountMeta>,
        accs_hash: [u8; 32],
    ) -> (Instruction, SweepTicket) {
        let amount = self.notes[note_idx].1;
        let bundle = self.defi_keys(defi_nonce);
        let rec = encode_defi_rec_bundle(&bundle);
        let nf = self.nullifier(note_idx);
        let ix_hash = hash_router_spec(&Self::router_ix(amount - self.unspent), &router_accs).0;
        let flags = TKT_FLAG_PROOF_IN_ACC | TKT_FLAG_AUTO_CLOSE_PROOF | TKT_FLAG_REFUND_LEFTOVER;
        let ctx = compute_ticket_open_ctx(
            &self.pid, self.epoch, SUITE_1IN_UNION, flags, router_accs.len() as u8, u32::MAX,
            amount, 0, Self::MIN_OUT, expiry,
            &self.usdc_vault, &self.t22_vault, &esc_src, &esc_dst, &rec, None,
            &MOCK_ROUTER_ID, &ix_hash, &accs_hash, None, None, &bundle.escrow_salt, &bundle.cancel_hash(),
        ).unwrap();
        let proof = self.prove_full_spend(note_idx, ctx, defi_nonce);
        let wit = self.imt.build_witness(&nf).unwrap();
        let (pbuf, tail) = upload_proof_chunks(&mut self.svm, &self.pid, &self.authority, proof_nonce, &proof, 3_600, 2_500);
        let ix = ix_open_defi_escrow(&OpenDefiEscrowParams {
            pid: &self.pid, payer: &self.me(), epoch: self.epoch, suite_id: SUITE_1IN_UNION,
            target_seq: u32::MAX, use_checkpoint: false,
            live_next_seq: self.next_seq(), live_nf_count: self.nf_count,
            nf1: nf, escrow_salt: bundle.escrow_salt, cancel_hash: bundle.cancel_hash(), imt_wit1: &wit, cm_chg: None, sb55: None,
            swap_in_amount: amount, relayer_fee: 0, min_out: Self::MIN_OUT, expiry_slot: expiry,
            refund_leftover: true, n_router: router_accs.len() as u8,
            src_asset_id: self.usdc_asset, src_mint: &self.usdc_mint, src_tok_prog: &self.spl_id,
            escrow_src_ata: &esc_src, escrow_dst_ata: &esc_dst, dst_asset_id: self.t22_asset,
            router_prog: &MOCK_ROUTER_ID, router_ix_hash: ix_hash, router_accs_hash: accs_hash,
            rec_bundle: rec, fee_ata: None, memo_page: None,
            proof_buf: Some((pbuf.as_ref().unwrap(), true)), proof_inline: &tail,
            bound_relayer: None,
        }).unwrap();
        (ix, SweepTicket { bundle, nf, esc_src, esc_dst, router_accs })
    }

    /// `0x05 ExecViaEscrowMasp` over the whole note `note_idx`, with the proof uploaded and nothing sent.
    fn exec_ix(&mut self, note_idx: usize, defi_nonce: u8, esc_tag: u8, proof_nonce: u64, refund_leftover: bool) -> (Instruction, SweepTicket) {
        let amount = self.notes[note_idx].1;
        let bundle = self.defi_keys(defi_nonce);
        let rec = encode_defi_rec_bundle(&bundle);
        let nf = self.nullifier(note_idx);
        let (esc_src, esc_dst, router_accs) = self.escrow_for(&nf, defi_nonce, esc_tag);
        let router_ix = Self::router_ix(amount - self.unspent);
        let mut flags = audren_core::EXEC_FLAG_PROOF_IN_ACC | audren_core::EXEC_FLAG_PRIVATE_OUT | audren_core::EXEC_FLAG_AUTO_CLOSE_PROOF;
        if refund_leftover {
            flags |= audren_core::EXEC_FLAG_REFUND_LEFTOVER;
        }
        let ctx = compute_defi_ctx(
            &self.pid, self.epoch, SUITE_1IN_UNION, flags, u32::MAX, amount, 0, Self::MIN_OUT,
            &self.usdc_vault, &self.t22_vault, &esc_src, &esc_dst, &rec, None,
            &MOCK_ROUTER_ID, &router_ix, &router_accs, None, None, None, &bundle.escrow_salt,
        ).unwrap();
        let proof = self.prove_full_spend(note_idx, ctx, defi_nonce);
        let wit = self.imt.build_witness(&nf).unwrap();
        let (pbuf, tail) = upload_proof_chunks(&mut self.svm, &self.pid, &self.authority, proof_nonce, &proof, 3_600, 2_200);
        let ix = ix_exec_via_escrow_masp(&ExecViaEscrowParams {
            pid: &self.pid, payer: &self.me(), epoch: self.epoch, suite_id: SUITE_1IN_UNION,
            target_seq: u32::MAX, use_checkpoint: false, live_next_seq: self.next_seq(), live_nf_count: self.nf_count,
            nf1: nf, escrow_salt: bundle.escrow_salt, imt_wit1: &wit, cm_chg: None, sb55: None,
            swap_in_amount: amount, relayer_fee: 0, min_out: Self::MIN_OUT, refund_leftover,
            src_asset_id: self.usdc_asset, src_mint: &self.usdc_mint, src_mint_writable: false, src_tok_prog: &self.spl_id,
            escrow_src_ata: &esc_src, escrow_dst_ata: &esc_dst,
            dst_asset_id: self.t22_asset, dst_mint: &self.t22_mint, dst_mint_writable: true, dst_tok_prog: &self.t22_id,
            router_prog: &MOCK_ROUTER_ID, router_accs: &router_accs, router_ix_data: &router_ix,
            rec_bundle: rec, fee_ata: None, memo_page1: 0, memo_page2: None,
            proof_buf: Some((pbuf.as_ref().unwrap(), true)), proof_inline: &tail,
            bound_relayer: None, valid_until_slot: None,
        }).unwrap();
        (ix, SweepTicket { bundle, nf, esc_src, esc_dst, router_accs })
    }

    /// Puts a vault under the control of `attester`, as the pool authority can (`TL_SUB_SET_VAULT_GUARD`).
    fn set_attester(&mut self, vault: Address, attester: Address) {
        let mut acc = self.svm.get_account(&vault).unwrap();
        acc.data[208..240].copy_from_slice(attester.as_ref());
        self.svm.set_account(vault, acc).unwrap();
    }

    fn send_signed(&mut self, signers: &[&Keypair], ix: Instruction) -> Result<u64, String> {
        let payer = self.authority.insecure_clone();
        self.svm.expire_blockhash();
        send_ixs(&mut self.svm, &payer, signers, vec![ix])
    }

    /// The last `n` notes the pool appended, oldest first.
    fn last_leaves(&self, n: usize) -> Vec<audren_prover::Digest> {
        let (_, leaves) = sync_forest(&self.svm, &self.pid, self.epoch);
        leaves[leaves.len() - n..].to_vec()
    }

    fn refund_note(&self, ticket: &SweepTicket, amount: u64) -> audren_prover::Digest {
        hash_note_u64(&ticket.bundle.ephem_pk, &ticket.bundle.refund_rho, amount, self.usdc_asset)
    }

    fn output_note(&self, ticket: &SweepTicket) -> audren_prover::Digest {
        let net = Self::t22_fee(Self::t22_fee(Self::OUT_GROSS));
        hash_note_u64(&ticket.bundle.ephem_pk, &ticket.bundle.dst_rho, net, self.t22_asset)
    }

    /// `0x0E SettleDefiEscrow`: mode 0 (run the router leg) when `execute`, else mode 1 (timeout refund).
    fn settle_ix(&self, ticket: &SweepTicket, note_idx: usize, execute: bool) -> Instruction {
        let router_ix = Self::router_ix(self.notes[note_idx].1 - self.unspent);
        self.settle_with(ticket, if execute {
            SettleAction::Execute { router_prog: &MOCK_ROUTER_ID, router_accs: &ticket.router_accs, router_ix_data: &router_ix }
        } else {
            SettleAction::RefundExpired
        })
    }

    fn settle_with(&self, ticket: &SweepTicket, action: SettleAction<'_>) -> Instruction {
        ix_settle_defi_escrow(
            &self.pid, &self.me(), self.epoch, &ticket.nf, &ticket.bundle.escrow_salt,
            self.usdc_asset, &self.usdc_mint, false, &self.spl_id, &ticket.esc_src, &ticket.esc_dst,
            self.t22_asset, &self.t22_mint, true, &self.t22_id,
            self.next_seq(), true, 0, None, action,
        ).unwrap()
    }

    /// Full public exit of the USDC note `note_idx` to the token account `recipient`.
    fn exit_usdc(&mut self, note_idx: usize, recipient: &Address, proof_nonce: u64) -> Result<u64, String> {
        let amount = self.notes[note_idx].1;
        let flags = SPEND_FLAG_PROOF_IN_ACC | SPEND_FLAG_AUTO_CLOSE_PROOF;
        let ctx = compute_spend_ctx(
            &self.pid, self.epoch, SUITE_1IN_UNION, flags, u32::MAX, amount, 0,
            Some(recipient), None, Some(&self.usdc_vault), None, None, None, None, None,
        ).unwrap();
        let proof = self.prove_full_spend(note_idx, ctx, proof_nonce as u8);
        let nf = self.nullifier(note_idx);
        let wit = self.imt.build_witness(&nf).unwrap();
        let (pbuf, tail) = upload_proof_chunks(&mut self.svm, &self.pid, &self.authority, proof_nonce, &proof, 3_600, 3_200);
        let ix = ix_spend_masp(&SpendMaspParams {
            pid: &self.pid, payer: &self.me(), epoch: self.epoch, suite_id: SUITE_1IN_UNION,
            target_seq: None, use_checkpoint: false,
            live_next_seq: self.next_seq(), live_nf_count: self.nf_count,
            nf1: nf, imt_wit1: &wit, cm_chg: None, cm_bob: None,
            pub_amount: amount, relayer_fee: 0, asset_kind: ASSET_SPL_TOKEN, asset_id: self.usdc_asset,
            mint: Some(&self.usdc_mint), token_prog: Some(&self.spl_id), recipient: Some(recipient), fee_dest: None,
            sb55: None, bob_ch55: None, bob_xwing: None, memo_page1: None, memo_page2: None, ct_page: None,
            proof_buf: Some((pbuf.as_ref().unwrap(), true)), proof_inline: &tail, bound_relayer: None,
            valid_until_slot: None,
        }).unwrap();
        let res = self.send(vec![ix]);
        if res.is_ok() {
            self.imt.claim(HostSha256, &nf).unwrap();
            self.nf_count += 1;
        }
        res
    }
}

/// Card balance, recipient credit and gateway credit are three different
/// quantities. The gateway fee is added to the debit. Each token transfer
/// has its own issuer fee, rounded up independently.
#[test]
fn litesvm_token2022_card_credits_match_the_wallet_estimates() {
    let mut env = SweepEnv::new(UsdcVaultPolicy::default());
    let (pid, payer, mint, program) = (env.pid, env.me(), env.t22_mint, env.t22_id);
    let recipient = Keypair::new().pubkey();
    let gateway = Keypair::new().pubkey();
    let reclaim = Keypair::new().pubkey();
    for account in [recipient, gateway, reclaim] {
        create_token_account(&mut env.svm, account, program, mint, payer, 0, true);
    }
    let mut card = test_card(&env.holder, 0, ASSET_TOKEN_2022, mint.as_array(), reclaim.as_array(), 200, 0);
    let (init, pda, ata) = ix_init_spending_card(
        &payer, 0, &card.public(), true, Some(&program),
    ).unwrap();
    env.send(vec![init]).expect("open token Card");
    let load = token_transfer_checked(program, env.donor_t22, mint, ata, payer, 4_000_000, 6);
    env.send(vec![load]).expect("transfer funds to Card");
    assert_eq!(read_token_amount(&env.svm, &ata), 3_900_000);

    let amount = 350_001;
    let fee = 1_001;
    let expiry = env.cur_slot + 50;
    let tap = card.sign_tap(
        &CardTap { leaf_idx: 0, expiry_slot: expiry, recipient: recipient.as_array(), relayer: gateway.as_array(), amount, fee, flags: 0 }, |_| Ok::<_, ()>(()),
    ).unwrap();
    let pay = ix_card_pay(
        &pid, &payer, &pda, ASSET_TOKEN_2022, Some(&ata), Some(&mint), false,
        Some(&program), &recipient, Some(&gateway), 0, 0, amount, fee, expiry, &tap,
    ).unwrap();
    env.send(vec![pay]).expect("pay recipient and gateway");
    let remaining = 3_900_000 - amount - fee;
    assert_eq!(read_token_amount(&env.svm, &ata), remaining);
    assert_eq!(read_token_amount(&env.svm, &recipient), 341_250);
    assert_eq!(read_token_amount(&env.svm, &gateway), 975);

    let signature = card.sign_reclaim();
    let close = ix_card_reclaim(
        &pid, &payer, &pda, ASSET_TOKEN_2022, Some(&ata), Some(&mint), true,
        Some(&program), &reclaim, Some(&signature),
    ).unwrap();
    env.send(vec![close]).expect("reclaim Card after fee-bearing transfers");
    assert_eq!(read_token_amount(&env.svm, &reclaim), SweepEnv::t22_fee(remaining));
    assert_eq!(&env.svm.get_account(&pda).unwrap().data[..8], &MAGIC_CARD_CLOSED);
}

/// T15: tokens that reach a vault from an escrow account without a note are counted in
/// `tracked_tvl`, so `tracked_tvl` keeps matching the vault's real token balance.
///
/// Three paths, each fed by a third party sending tokens straight to an escrow token account:
/// 1. `0x0E` mode 1 (timeout refund): Token-2022 tokens left on the destination escrow account;
/// 2. `0x0E` mode 0 (execute) with an exact-input fill: tokens left on the source escrow account;
/// 3. `0x05` with an exact-input fill: tokens left on the source escrow account.
#[test]
fn litesvm_escrow_sweeps_without_a_note_are_counted_in_tracked_tvl() {
    let mut env = SweepEnv::new(UsdcVaultPolicy::default());
    let t22_fee = SweepEnv::t22_fee;

    // Three 30 USDC notes, one per path.
    const NOTE: u64 = 30_000_000;
    for tag in 1u8..=3 {
        env.deposit_usdc(NOTE, tag).expect("USDC deposit");
    }
    assert_eq!(env.usdc().tracked_tvl, 3 * NOTE);
    env.assert_tvl_matches_custody("after deposits");

    // ---------------------------------------------------------------------
    // Path 1: `0x0E` mode 1 (timeout refund) with Token-2022 tokens left on the destination escrow.
    // ---------------------------------------------------------------------
    let expiry1 = env.cur_slot + 50;
    let ticket1 = env.open_ticket(0, 0x81, 0x30, expiry1, 5_001);
    assert_eq!(env.usdc().tracked_tvl, 2 * NOTE, "the opened ticket moved 30 USDC out of the vault");
    env.assert_tvl_matches_custody("ticket 1 open");
    // A third party sends 4 T22 to the destination escrow token account (3.9 arrive after the 2.5% fee).
    let donated_t22 = 4_000_000u64;
    let donate_t22 = token_transfer_checked(env.t22_id, env.donor_t22, env.t22_mint, ticket1.esc_dst, env.me(), donated_t22, 6);
    env.send(vec![donate_t22]).expect("third-party T22 transfer to the destination escrow account");
    let on_escrow = read_token_amount(&env.svm, &ticket1.esc_dst);
    assert_eq!(on_escrow, t22_fee(donated_t22));
    let t22_before = (env.t22().tracked_tvl, read_token_amount(&env.svm, &env.t22_vault_ata));
    assert_eq!(t22_before, (0, 0));
    let seq_before = env.next_seq();

    // Before expiry the refund is not available.
    let early_refund = env.settle_ix(&ticket1, 0, false);
    assert!(env.send(vec![early_refund]).is_err(), "timeout refund before expiry is rejected");
    env.warp(60);
    let timeout_refund = env.settle_ix(&ticket1, 0, false);
    let refund_cu = env.send(vec![timeout_refund]).expect("0x0E mode 1 timeout refund with tokens on the destination escrow");

    let swept_t22 = read_token_amount(&env.svm, &env.t22_vault_ata) - t22_before.1;
    assert_eq!(swept_t22, t22_fee(on_escrow), "the vault token account received the escrow balance net of the transfer fee");
    assert!(swept_t22 > 0);
    assert_eq!(
        env.t22().tracked_tvl - t22_before.0,
        swept_t22,
        "destination tracked_tvl rises by exactly what reached the vault token account"
    );
    assert_eq!(token_amount_or_zero(&env.svm, &ticket1.esc_dst), 0);
    assert_eq!(token_amount_or_zero(&env.svm, &ticket1.esc_src), 0);
    // The holder's 30 USDC came back as a refund note at the next position.
    assert_eq!(env.usdc().tracked_tvl, 3 * NOTE);
    assert_eq!(env.next_seq(), seq_before + 1);
    let (_, leaves) = sync_forest(&env.svm, &env.pid, env.epoch);
    assert_eq!(
        leaves[seq_before as usize],
        hash_note_u64(&ticket1.bundle.ephem_pk, &ticket1.bundle.refund_rho, NOTE, env.usdc_asset),
        "refund note opens to (ephemeral owner, refund_rho, 30 USDC)"
    );
    env.assert_tvl_matches_custody("after timeout refund");

    // ---------------------------------------------------------------------
    // Path 2: `0x0E` mode 0 (execute) — exact-input fill with tokens left on the source escrow.
    // ---------------------------------------------------------------------
    let expiry2 = env.cur_slot + 50;
    let ticket2 = env.open_ticket(1, 0x82, 0x40, expiry2, 5_002);
    assert_eq!(read_token_amount(&env.svm, &ticket2.esc_src), NOTE);
    let donated_usdc2 = 7_000_000u64;
    env.donate_usdc(ticket2.esc_src, donated_usdc2);
    let usdc_before = (env.usdc().tracked_tvl, read_token_amount(&env.svm, &env.usdc_vault_ata));
    assert_eq!(usdc_before, (2 * NOTE, 2 * NOTE));
    let t22_before = (env.t22().tracked_tvl, read_token_amount(&env.svm, &env.t22_vault_ata));
    let seq_before = env.next_seq();
    let execute = env.settle_ix(&ticket2, 1, true);
    let settle_cu = env.send(vec![execute]).expect("0x0E mode 0 execute with extra tokens on the source escrow");
    assert_eq!(read_token_amount(&env.svm, &env.usdc_vault_ata) - usdc_before.1, donated_usdc2, "the 7 USDC left on the escrow reached the vault");
    assert_eq!(env.usdc().tracked_tvl - usdc_before.0, donated_usdc2, "source tracked_tvl counts the swept tokens");
    // The fill was exact, so no refund note exists: only the swap output note was appended.
    assert_eq!(env.next_seq(), seq_before + 1);
    let out_net = t22_fee(t22_fee(SweepEnv::OUT_GROSS));
    let (_, leaves) = sync_forest(&env.svm, &env.pid, env.epoch);
    assert_eq!(leaves[seq_before as usize], hash_note_u64(&ticket2.bundle.ephem_pk, &ticket2.bundle.dst_rho, out_net, env.t22_asset));
    assert_eq!(env.t22().tracked_tvl - t22_before.0, out_net);
    env.assert_tvl_matches_custody("after 0x0E execute");

    // ---------------------------------------------------------------------
    // Path 3: `0x05` — exact-input fill, no refund flag, tokens already on the source escrow.
    // ---------------------------------------------------------------------
    let bundle3 = env.defi_keys(0x83);
    let rec3 = encode_defi_rec_bundle(&bundle3);
    let nf3 = env.nullifier(2);
    let (esc_src3, esc_dst3, router_accs3) = env.escrow_for(&nf3, 0x83, 0x50);
    let donated_usdc3 = 5_000_000u64;
    env.donate_usdc(esc_src3, donated_usdc3);
    let router_ix = SweepEnv::router_ix(NOTE);
    let exec_flags = audren_core::EXEC_FLAG_PROOF_IN_ACC | audren_core::EXEC_FLAG_PRIVATE_OUT | audren_core::EXEC_FLAG_AUTO_CLOSE_PROOF;
    let ctx3 = compute_defi_ctx(
        &env.pid, env.epoch, SUITE_1IN_UNION, exec_flags, u32::MAX, NOTE, 0, SweepEnv::MIN_OUT,
        &env.usdc_vault, &env.t22_vault, &esc_src3, &esc_dst3, &rec3, None,
        &MOCK_ROUTER_ID, &router_ix, &router_accs3, None, None, None, &bundle3.escrow_salt,
    ).unwrap();
    let proof3 = env.prove_full_spend(2, ctx3, 0x83);
    let wit3 = env.imt.build_witness(&nf3).unwrap();
    let (pbuf3, tail3) = upload_proof_chunks(&mut env.svm, &env.pid, &env.authority, 5_003, &proof3, 3_600, 2_200);
    let usdc_before = (env.usdc().tracked_tvl, read_token_amount(&env.svm, &env.usdc_vault_ata));
    let t22_before = (env.t22().tracked_tvl, read_token_amount(&env.svm, &env.t22_vault_ata));
    let seq_before = env.next_seq();
    let exec_ix = ix_exec_via_escrow_masp(&ExecViaEscrowParams {
        pid: &env.pid, payer: &env.me(), epoch: env.epoch, suite_id: SUITE_1IN_UNION,
        target_seq: u32::MAX, use_checkpoint: false, live_next_seq: seq_before, live_nf_count: env.nf_count,
        nf1: nf3, escrow_salt: bundle3.escrow_salt, imt_wit1: &wit3, cm_chg: None, sb55: None,
        swap_in_amount: NOTE, relayer_fee: 0, min_out: SweepEnv::MIN_OUT, refund_leftover: false,
        src_asset_id: env.usdc_asset, src_mint: &env.usdc_mint, src_mint_writable: false, src_tok_prog: &env.spl_id,
        escrow_src_ata: &esc_src3, escrow_dst_ata: &esc_dst3,
        dst_asset_id: env.t22_asset, dst_mint: &env.t22_mint, dst_mint_writable: true, dst_tok_prog: &env.t22_id,
        router_prog: &MOCK_ROUTER_ID, router_accs: &router_accs3, router_ix_data: &router_ix,
        rec_bundle: rec3, fee_ata: None, memo_page1: 0, memo_page2: None,
        proof_buf: Some((pbuf3.as_ref().unwrap(), true)), proof_inline: &tail3,
        bound_relayer: None,
        valid_until_slot: None,
    }).unwrap();
    let exec_cu = env.send(vec![exec_ix]).expect("0x05 exact-input fill with extra tokens on the source escrow");
    // The vault paid out 30 USDC to the escrow and got back the 5 USDC that were left on it.
    assert_eq!(read_token_amount(&env.svm, &env.usdc_vault_ata), usdc_before.1 - NOTE + donated_usdc3);
    assert_eq!(env.usdc().tracked_tvl, usdc_before.0 - NOTE + donated_usdc3, "source tracked_tvl counts the swept tokens");
    assert_eq!(env.next_seq(), seq_before + 1, "exact fill: only the swap output note");
    let (_, leaves) = sync_forest(&env.svm, &env.pid, env.epoch);
    assert_eq!(leaves[seq_before as usize], hash_note_u64(&bundle3.ephem_pk, &bundle3.dst_rho, out_net, env.t22_asset));
    assert_eq!(env.t22().tracked_tvl - t22_before.0, out_net);
    env.assert_tvl_matches_custody("after 0x05");

    // End state: every token in custody is accounted for, including all three third-party transfers.
    assert_eq!(env.usdc().tracked_tvl, NOTE + donated_usdc2 + donated_usdc3);
    assert_eq!(env.t22().tracked_tvl, swept_t22 + 2 * out_net);

    println!(
        "[T15] escrow sweeps counted in tracked_tvl: 0x0E timeout refund (+{swept_t22} T22 swept) = {refund_cu} CU | 0x0E execute (+{donated_usdc2} USDC swept) = {settle_cu} CU | 0x05 (+{donated_usdc3} USDC swept) = {exec_cu} CU"
    );
}

/// T15b: an expired swap can be refunded by anyone, and pays only its owner.
///
/// A stranger with their own token accounts, and with a second expired swap in the pool to borrow
/// accounts from, tries to redirect the funds through every account and through the instruction's data.
/// Each attempt is refused and moves nothing.
/// The one refund that is accepted puts the whole amount in a note only the owner can open; the
/// stranger gets the closed accounts' rent and no tokens.
#[test]
fn litesvm_expired_swap_refund_sent_by_a_stranger_pays_only_the_owner() {
    const NOTE: u64 = 30_000_000;
    let mut env = SweepEnv::new(UsdcVaultPolicy::default());
    for tag in 1u8..=2 {
        env.deposit_usdc(NOTE, tag).expect("USDC deposit");
    }
    let expiry = env.cur_slot + 50;
    let ticket = env.open_ticket(0, 0x91, 0x30, expiry, 5_101);
    let other = env.open_ticket(1, 0x92, 0x40, expiry, 5_102);

    let stranger = Keypair::new();
    env.svm.airdrop(&stranger.pubkey(), 1_000_000_000).unwrap();
    let stranger_usdc = Address::new_from_array([0xF1u8; 32]);
    let stranger_t22 = Address::new_from_array([0xF2u8; 32]);
    create_token_account(&mut env.svm, stranger_usdc, env.spl_id, env.usdc_mint, stranger.pubkey(), 0, false);
    create_token_account(&mut env.svm, stranger_t22, env.t22_id, env.t22_mint, stranger.pubkey(), 0, true);

    let by_stranger = |env: &SweepEnv, t: &SweepTicket, execute: bool| {
        let mut ix = env.settle_ix(t, 0, execute);
        ix.accounts[0].pubkey = stranger.pubkey();
        ix
    };
    let state = |env: &SweepEnv| {
        (
            token_amount_or_zero(&env.svm, &ticket.esc_src),
            token_amount_or_zero(&env.svm, &other.esc_src),
            read_token_amount(&env.svm, &env.usdc_vault_ata),
            read_token_amount(&env.svm, &stranger_usdc),
            read_token_amount(&env.svm, &stranger_t22),
            env.next_seq(),
        )
    };
    let untouched = state(&env);
    assert_eq!(untouched, (NOTE, NOTE, 0, 0, 0, 2));

    // Up to and including the expiry slot only the swap itself can use the ticket.
    let early = by_stranger(&env, &ticket, false);
    assert_custom_err(send_ixs(&mut env.svm, &stranger, &[], vec![early.clone()]), 7136, "refund of a live ticket");
    env.warp(50);
    assert_eq!(env.cur_slot, expiry);
    assert_custom_err(send_ixs(&mut env.svm, &stranger, &[], vec![early]), 7136, "refund at the expiry slot itself");
    env.warp(1);
    // One slot later the swap is over for good, so a refund and a swap can never both happen.
    let late_swap = by_stranger(&env, &ticket, true);
    assert_custom_err(send_ixs(&mut env.svm, &stranger, &[], vec![late_swap]), 7136, "swap after expiry");

    let refund = by_stranger(&env, &ticket, false);
    let other_refund = by_stranger(&env, &other, false);
    let mut attempts: Vec<(String, Instruction)> = Vec::new();
    let mut with = |label: &str, idx: usize, key: Address| {
        let mut ix = refund.clone();
        ix.accounts[idx].pubkey = key;
        attempts.push((format!("{label} (account {idx})"), ix));
    };
    // Every account of the instruction, replaced by each account the stranger controls or could point at.
    for idx in 1..refund.accounts.len() {
        for (label, key) in [
            ("stranger's USDC account", stranger_usdc),
            ("stranger's T22 account", stranger_t22),
            ("stranger's wallet", stranger.pubkey()),
            ("the other mint's vault", env.t22_vault_ata),
        ] {
            if refund.accounts[idx].pubkey != key {
                with(label, idx, key);
            }
        }
        // The same account of another expired swap.
        if refund.accounts[idx].pubkey != other_refund.accounts[idx].pubkey {
            with("another swap's account", idx, other_refund.accounts[idx].pubkey);
        }
    }
    for (label, data) in [
        ("extra data byte", vec![0x0E, 1, 0]),
        ("unknown mode", vec![0x0E, 2]),
        ("no mode", vec![0x0E]),
        ("the stranger's key as data", [vec![0x0E, 1], stranger.pubkey().to_bytes().to_vec()].concat()),
    ] {
        attempts.push((label.to_string(), Instruction { data, ..refund.clone() }));
    }
    let tried = attempts.len();
    assert!(tried > 70, "the whole account list was covered, not a part of it");
    for (label, ix) in attempts {
        assert!(send_ixs(&mut env.svm, &stranger, &[], vec![ix]).is_err(), "{label} must be refused");
        assert_eq!(state(&env), untouched, "{label} moved something");
    }

    // The honest refund, sent by the stranger.
    let lamports_before = env.svm.get_account(&stranger.pubkey()).unwrap().lamports;
    send_ixs(&mut env.svm, &stranger, &[], vec![refund.clone()]).expect("anyone can send the refund");
    assert_eq!(state(&env).2, NOTE, "the whole amount went back to the vault");
    assert_eq!((state(&env).3, state(&env).4), (0, 0), "the sender received no tokens");
    assert!(env.svm.get_account(&stranger.pubkey()).unwrap().lamports > lamports_before, "the sender keeps the closed accounts' rent");
    let (_, leaves) = sync_forest(&env.svm, &env.pid, env.epoch);
    assert_eq!(
        leaves[2],
        hash_note_u64(&ticket.bundle.ephem_pk, &ticket.bundle.refund_rho, NOTE, env.usdc_asset),
        "the note belongs to the key the owner's proof committed to when the swap was opened"
    );
    assert_eq!(read_token_amount(&env.svm, &other.esc_src), NOTE, "the other swap is untouched");
    env.assert_tvl_matches_custody("after the refund");

    // It pays once.
    env.svm.expire_blockhash();
    assert!(send_ixs(&mut env.svm, &stranger, &[], vec![refund]).is_err(), "a second refund is refused");
    assert_eq!(env.next_seq(), 3);
    println!("[T15b] {tried} attempts to redirect an expired swap refused; its refund paid only the owner");
}

/// T15c: a router that turns hostile after the ticket was signed gains nothing.
///
/// The route is hashed into the ticket, but the router's own state is not, so the same signed route
/// can start to misbehave. Each hostile mode is refused with an exact error and changes no balance;
/// the ticket stays usable and the owner gets the whole input back after expiry.
#[test]
fn litesvm_hostile_router_is_refused_and_the_input_is_refunded() {
    const NOTE: u64 = 30_000_000;
    let mut env = SweepEnv::new(UsdcVaultPolicy::default());
    env.deposit_usdc(NOTE, 1).expect("USDC deposit");
    let attacker = Address::new_from_array([0xE7u8; 32]);
    env.svm.airdrop(&attacker, 1_000_000_000).unwrap();

    let nf = env.nullifier(0);
    let (esc_src, esc_dst, mut router_accs) = env.escrow_for(&nf, 0x93, 0x30);
    router_accs.push(AccountMeta::new(attacker, false));
    let accs_hash = hash_router_spec(&SweepEnv::router_ix(NOTE), &router_accs).1;
    let expiry = env.cur_slot + 50;
    let ticket = env.open_ticket_on(0, 0x93, expiry, 5_151, esc_src, esc_dst, router_accs, accs_hash);

    let set_mode = |env: &mut SweepEnv, mode: u8| {
        let mut pool = env.svm.get_account(&env.dex_pool).unwrap();
        pool.data[1] = mode;
        env.svm.set_account(env.dex_pool, pool).unwrap();
    };
    let state = |env: &SweepEnv| {
        [esc_src, esc_dst, env.dex_usdc_vault, env.dex_t22_vault, env.usdc_vault_ata, env.t22_vault_ata, attacker]
            .map(|a| env.svm.get_account(&a).map(|acc| (acc.lamports, acc.owner, acc.data)))
    };
    let before = state(&env);
    for (mode, code, label) in [
        (1u8, 7124, "takes the input and pays nothing"),
        (2, 7119, "takes ownership of the output account"),
        (3, 7119, "leaves itself as a delegate of the input account"),
        (4, 7119, "leaves itself as close authority of the input account"),
        (5, 7119, "closes the input account for its rent"),
    ] {
        set_mode(&mut env, mode);
        let settle = env.settle_ix(&ticket, 0, true);
        assert_custom_err(env.send(vec![settle]), code, label);
        assert!(state(&env) == before, "router that {label}: no account changed");
        env.svm.expire_blockhash();
    }

    // Control: the same ticket and route settle when the router is honest, so every refusal above is
    // about what the router did.
    set_mode(&mut env, 0);
    let mut honest = env.svm.clone();
    let settle = env.settle_ix(&ticket, 0, true);
    let payer = env.authority.insecure_clone();
    send_ixs(&mut honest, &payer, &[], vec![settle]).expect("honest router settles the same ticket");

    // The router stays hostile until expiry: the owner's refund does not call it.
    set_mode(&mut env, 1);
    env.warp(51);
    let seq = env.next_seq();
    let refund = env.settle_ix(&ticket, 0, false);
    env.send(vec![refund]).expect("timeout refund");
    let (_, leaves) = sync_forest(&env.svm, &env.pid, env.epoch);
    assert_eq!(
        leaves[seq as usize],
        hash_note_u64(&ticket.bundle.ephem_pk, &ticket.bundle.refund_rho, NOTE, env.usdc_asset),
        "the whole input came back in the owner's refund note"
    );
    env.assert_tvl_matches_custody("after the refund");
}

/// T16: a sweep without a note into a GOVERNED vault is an inflow like any other for the
/// VaultGuard window, and is counted in `tracked_tvl` even past `vault_tvl_cap`.
///
/// USDC vault: `max_single = 30`, `max_out = 40` net per `100`-slot window, `vault_tvl_cap = 78`.
/// (a) a deposit that would take `tracked_tvl` above the cap is rejected (`7145`);
/// (b) with a 30 USDC net outflow in the window, 7 USDC swept from a source escrow account lower
///     the net outflow to 23 and raise `tracked_tvl` by 7; the next exits are allowed exactly up
///     to the cap from there (17 passes, one more is `7122`);
/// (c) a 71 USDC sweep takes `tracked_tvl` to 79, above the cap, and the settlement still lands
///     (tokens already in custody are always accounted for), while a deposit is still rejected.
#[test]
fn litesvm_sweep_into_a_guarded_vault_pays_down_the_window_and_is_counted_past_the_tvl_cap() {
    const USDC: u64 = 1_000_000;
    let policy = UsdcVaultPolicy { guard_enabled: true, max_out: 40 * USDC, max_single: 30 * USDC, win_slots: 100, tvl_cap: 78 * USDC };
    let mut env = SweepEnv::new(policy);
    let exit_dest = Address::new_from_array([0xE1u8; 32]);
    let exit_owner = env.me();
    create_token_account(&mut env.svm, exit_dest, env.spl_id, env.usdc_mint, exit_owner, 0, false);

    // Window W0 (slot 100): the holder's notes fill the vault exactly to its TVL cap.
    let ticket_a = env.deposit_usdc(30 * USDC, 1).unwrap();
    let exit_17 = env.deposit_usdc(17 * USDC, 2).unwrap();
    let exit_1 = env.deposit_usdc(USDC, 3).unwrap();
    let ticket_b = env.deposit_usdc(30 * USDC, 4).unwrap();
    let filled = VaultCounters { win_start: 100, win_out: 0, win_in: 78 * USDC, tracked_tvl: 78 * USDC };
    assert_eq!(env.usdc(), filled);
    // (a) One more atomic unit would exceed the cap.
    assert_custom_err(env.deposit_usdc(1, 5).map(|_| 0), 7145, "deposit above vault_tvl_cap");
    assert_eq!(env.usdc(), filled, "a rejected deposit records nothing");
    env.assert_tvl_matches_custody("vault filled to its cap");

    // ---- (b) Window W1 (slot 300): outflow, then a sweep without a note. ----
    env.warp(200);
    let expiry = env.cur_slot + 50;
    let ticket = env.open_ticket(ticket_a, 0x91, 0x30, expiry, 6_001);
    assert_eq!(env.usdc(), VaultCounters { win_start: 300, win_out: 30 * USDC, win_in: 0, tracked_tvl: 48 * USDC });
    env.donate_usdc(ticket.esc_src, 7 * USDC);
    let custody_before = read_token_amount(&env.svm, &env.usdc_vault_ata);
    let seq_before = env.next_seq();
    let execute = env.settle_ix(&ticket, ticket_a, true);
    let sweep_cu = env.send(vec![execute]).expect("0x0E execute sweeping 7 USDC into the governed vault");
    assert_eq!(read_token_amount(&env.svm, &env.usdc_vault_ata) - custody_before, 7 * USDC);
    assert_eq!(env.next_seq(), seq_before + 1, "the sweep created no note: only the swap output was appended");
    assert_eq!(
        env.usdc(),
        VaultCounters { win_start: 300, win_out: 23 * USDC, win_in: 0, tracked_tvl: 55 * USDC },
        "the swept 7 USDC lower the window's net outflow and raise tracked_tvl"
    );
    env.assert_tvl_matches_custody("after the sweep");
    // 17 USDC is more than the 10 USDC the window had left before the sweep, and exactly what it has now.
    let exit_cu = env.exit_usdc(exit_17, &exit_dest, 6_002).expect("17 USDC exit: net outflow 40 <= max_out 40");
    let at_cap = VaultCounters { win_start: 300, win_out: 40 * USDC, win_in: 0, tracked_tvl: 38 * USDC };
    assert_eq!(env.usdc(), at_cap);
    assert_custom_err(env.exit_usdc(exit_1, &exit_dest, 6_003), 7122, "1 USDC exit would make net outflow 41 > max_out 40");
    assert_eq!(env.usdc(), at_cap, "a rejected exit records nothing");
    assert_eq!(read_token_amount(&env.svm, &exit_dest), 17 * USDC);
    env.assert_tvl_matches_custody("at the net cap");

    // ---- (c) Window W2 (slot 500): a sweep that takes tracked_tvl above vault_tvl_cap. ----
    env.warp(200);
    let expiry = env.cur_slot + 50;
    let ticket = env.open_ticket(ticket_b, 0x92, 0x40, expiry, 6_004);
    assert_eq!(env.usdc(), VaultCounters { win_start: 500, win_out: 30 * USDC, win_in: 0, tracked_tvl: 8 * USDC });
    env.donate_usdc(ticket.esc_src, 71 * USDC);
    let execute = env.settle_ix(&ticket, ticket_b, true);
    env.send(vec![execute]).expect("the settlement lands although the sweep takes tracked_tvl above the cap");
    let above_cap = VaultCounters { win_start: 500, win_out: 0, win_in: 41 * USDC, tracked_tvl: 79 * USDC };
    assert_eq!(env.usdc(), above_cap, "79 USDC tracked against a 78 USDC cap; the window now holds a 41 USDC net inflow");
    env.assert_tvl_matches_custody("above the cap");
    // The cap still binds deposits.
    assert_custom_err(env.deposit_usdc(1, 6).map(|_| 0), 7145, "deposit while tracked_tvl is above vault_tvl_cap");
    assert_eq!(env.usdc(), above_cap);
    // Exits keep working and bring the vault back under the cap.
    env.exit_usdc(exit_1, &exit_dest, 6_005).expect("1 USDC exit");
    assert_eq!(env.usdc(), VaultCounters { win_start: 500, win_out: 0, win_in: 40 * USDC, tracked_tvl: 78 * USDC });
    env.assert_tvl_matches_custody("end");

    println!("[T16] sweep into a governed vault: 0x0E execute (+7 USDC swept, win_out 30 -> 23) = {sweep_cu} CU | 17 USDC exit to the cap = {exit_cu} CU | 71 USDC sweep past vault_tvl_cap accepted, deposits still 7145");
}

/// T17: a route that lists one account several times with different writable flags.
///
/// Solana gives an account one writability for the whole transaction, so the program sees every
/// occurrence of the repeated account as writable and hashes it that way.
/// (1) A ticket whose `router_accs_hash` was taken over the flags as the route lists them opens
///     and can then never be executed: `0x0E` is refused with `7125`.
/// (2) A ticket whose hash was taken over the normalised accounts settles, with the settle
///     instruction built from the very same list the route gave.
#[test]
fn litesvm_route_repeating_an_account_with_mixed_flags_settles_only_when_hashed_as_the_program_sees_it() {
    let mut env = SweepEnv::new(UsdcVaultPolicy::default());
    const NOTE: u64 = 30_000_000;
    env.deposit_usdc(NOTE, 1).unwrap();
    env.deposit_usdc(NOTE, 2).unwrap();
    let router_ix = SweepEnv::router_ix(NOTE);
    // The mock DEX's ten accounts, then its input vault three more times as read-only: that vault
    // is listed writable once (position 2) and read-only three times.
    let route = |env: &mut SweepEnv, note_idx: usize, defi_nonce: u8, esc_tag: u8| {
        let nf = env.nullifier(note_idx);
        let (esc_src, esc_dst, mut accs) = env.escrow_for(&nf, defi_nonce, esc_tag);
        accs.extend(std::iter::repeat_n(AccountMeta::new_readonly(env.dex_usdc_vault, false), 3));
        (esc_src, esc_dst, accs)
    };
    let hash_as_listed = |accs: &[AccountMeta]| {
        let keys: Vec<u8> = accs.iter().flat_map(|a| a.pubkey.as_ref().to_vec()).collect();
        let flags: Vec<u8> = accs.iter().map(|a| u8::from(a.is_writable)).collect();
        sha256_slices(&[&keys, &flags])
    };
    let expiry = env.cur_slot + 50;

    // ---- (1) Hash over the flags as listed. ----
    let (esc_src, esc_dst, listed) = route(&mut env, 0, 0x71, 0x30);
    assert_eq!(listed.iter().filter(|a| a.pubkey == env.dex_usdc_vault).map(|a| a.is_writable).collect::<Vec<_>>(), [true, false, false, false]);
    let stuck = env.open_ticket_on(0, 0x71, expiry, 7_001, esc_src, esc_dst, listed.clone(), hash_as_listed(&listed));
    assert_eq!(read_token_amount(&env.svm, &stuck.esc_src), NOTE, "the ticket is open and funded");
    let seq_before = env.next_seq();
    let settle = env.settle_ix(&stuck, 0, true);
    assert_custom_err(env.send(vec![settle]), 7125, "router_accs_hash over the flags as listed never matches on chain");
    assert_eq!(read_token_amount(&env.svm, &stuck.esc_src), NOTE, "nothing moved");
    assert_eq!(env.next_seq(), seq_before);

    // ---- (2) Hash over the normalised accounts. ----
    let (esc_src, esc_dst, listed) = route(&mut env, 1, 0x72, 0x40);
    let esc_auth = env.escrow_auth(&env.nullifier(1), 0x72);
    let normalized = normalize_router_accounts_for_hash(&listed, &[], Some(&esc_auth));
    assert!(normalized.iter().filter(|a| a.pubkey == env.dex_usdc_vault).all(|a| a.is_writable));
    assert!(normalized.iter().filter(|a| a.pubkey == esc_auth).all(|a| !a.is_writable));
    let accs_hash = hash_router_spec(&router_ix, &normalized).1;
    assert_eq!(accs_hash, hash_as_listed(&normalized));
    assert_ne!(accs_hash, hash_as_listed(&listed));
    // The hasher itself treats a repeated account the way the program does.
    assert_eq!(hash_router_spec(&router_ix, &listed).1, accs_hash);
    let ticket = env.open_ticket_on(1, 0x72, expiry, 7_002, esc_src, esc_dst, listed, accs_hash);
    let t22_before = env.t22().tracked_tvl;
    let seq_before = env.next_seq();
    // `ticket.router_accs` is the list exactly as the route gave it; the builder emits it normalised.
    let settle = env.settle_ix(&ticket, 1, true);
    let settle_cu = env.send(vec![settle]).expect("0x0E execute over a route that repeats an account with mixed flags");
    let out_net = SweepEnv::t22_fee(SweepEnv::t22_fee(SweepEnv::OUT_GROSS));
    assert_eq!(env.next_seq(), seq_before + 1, "the swap output note was appended");
    assert_eq!(env.t22().tracked_tvl - t22_before, out_net);
    assert_eq!(token_amount_or_zero(&env.svm, &ticket.esc_src), 0);
    assert_eq!(env.t22().tracked_tvl, read_token_amount(&env.svm, &env.t22_vault_ata));

    println!("[T17] route repeating one account (w, r, r, r): hash over listed flags -> 7125 at 0x0E | hash over normalised accounts -> settled in {settle_cu} CU");
}

/// T18: a route that marks a reserved account (here the rent sysvar) writable.
///
/// The runtime never lets a transaction write to a reserved account, so the program sees it as
/// read-only whatever the route says, and only a hash that treats it as read-only can settle.
#[test]
fn litesvm_route_marking_a_reserved_account_writable_settles_only_when_hashed_as_read_only() {
    let mut env = SweepEnv::new(UsdcVaultPolicy::default());
    const NOTE: u64 = 30_000_000;
    env.deposit_usdc(NOTE, 1).unwrap();
    env.deposit_usdc(NOTE, 2).unwrap();
    let router_ix = SweepEnv::router_ix(NOTE);
    let rent = Address::from_str_const("SysvarRent111111111111111111111111111111111");
    let route = |env: &mut SweepEnv, note_idx: usize, defi_nonce: u8, esc_tag: u8| {
        let nf = env.nullifier(note_idx);
        let (esc_src, esc_dst, mut accs) = env.escrow_for(&nf, defi_nonce, esc_tag);
        accs.push(AccountMeta::new(rent, false));
        (esc_src, esc_dst, accs)
    };
    let hash_with_rent_flag = |accs: &[AccountMeta], writable: bool| {
        let keys: Vec<u8> = accs.iter().flat_map(|a| a.pubkey.as_ref().to_vec()).collect();
        let flags: Vec<u8> = accs.iter().map(|a| u8::from(if a.pubkey == rent { writable } else { a.is_writable })).collect();
        sha256_slices(&[&keys, &flags])
    };
    let expiry = env.cur_slot + 50;

    // ---- (1) Hash with the sysvar writable, as the route lists it. ----
    let (esc_src, esc_dst, listed) = route(&mut env, 0, 0x81, 0x50);
    let esc_auth = env.escrow_auth(&env.nullifier(0), 0x81);
    let as_listed = hash_with_rent_flag(&normalize_router_accounts_for_hash(&listed, &[], Some(&esc_auth)), true);
    let stuck = env.open_ticket_on(0, 0x81, expiry, 8_001, esc_src, esc_dst, listed, as_listed);
    let settle = env.settle_ix(&stuck, 0, true);
    assert_custom_err(env.send(vec![settle]), 7125, "the program never sees a sysvar as writable");
    assert_eq!(read_token_amount(&env.svm, &stuck.esc_src), NOTE, "nothing moved");

    // ---- (2) The hash the client computes. ----
    let (esc_src, esc_dst, listed) = route(&mut env, 1, 0x82, 0x60);
    let esc_auth = env.escrow_auth(&env.nullifier(1), 0x82);
    let normalized = normalize_router_accounts_for_hash(&listed, &[], Some(&esc_auth));
    assert!(normalized.iter().any(|a| a.pubkey == rent && !a.is_writable));
    let accs_hash = hash_router_spec(&router_ix, &normalized).1;
    assert_eq!(accs_hash, hash_with_rent_flag(&normalized, false));
    let ticket = env.open_ticket_on(1, 0x82, expiry, 8_002, esc_src, esc_dst, listed, accs_hash);
    let settle = env.settle_ix(&ticket, 1, true);
    let settle_cu = env.send(vec![settle]).expect("0x0E execute over a route that marks a sysvar writable");
    assert_eq!(token_amount_or_zero(&env.svm, &ticket.esc_src), 0);
    assert_eq!(env.t22().tracked_tvl, read_token_amount(&env.svm, &env.t22_vault_ata));

    println!("[T18] route marking the rent sysvar writable: hashed as listed -> 7125 at 0x0E | hashed as read-only -> settled in {settle_cu} CU");
}

/// T20: `0x03 DepositMasp` (`DEP_FLAG_HAS_DEFI_DST = 0x04`) & `0x12 CardSwap`
/// (`CARD_FLAG_RE_SHIELD = 0x04`): SOL + Token-2022 2.5% Transfer-Fee exact post-fee `MEMO_FLAG_DEFI_DST = 2`,
/// watch-only FVK + cold-seed gMA recovery + real `0x04 SpendMasp` of re-shielded notes, atomic close+tombstone,
/// and adversarial tamper / wrong-vault / firewall / pause / attester rejection.
#[test]
fn litesvm_deposit_defi_dst_and_card_swap_reshield() {
    let candidate_elf = resolve_verified_audren_elf();
    let mut svm = LiteSVM::new();
    let pid = Address::new_from_array(DEFAULT_PROGRAM_ID);
    let deploy = workspace_root().join("target/deploy");
    svm.add_program_from_file(pid, &candidate_elf).expect("load the program");
    svm.add_program_from_file(MOCK_ROUTER_ID, deploy.join("audren_mock_router.so")).expect("load mock router");

    let cur_slot = 800u64;
    svm.warp_to_slot(cur_slot);
    let authority = Keypair::new();
    let guardian = Keypair::new();
    let attester = Keypair::new();
    svm.airdrop(&authority.pubkey(), 200_000_000_000).unwrap();
    svm.airdrop(&guardian.pubkey(), 10_000_000_000).unwrap();
    svm.airdrop(&attester.pubkey(), 10_000_000_000).unwrap();
    setup_program_data(&mut svm, &pid, &authority.pubkey());

    let spl_id = Address::new_from_array(SPL_TOKEN_PROGRAM_ID);
    let t22_id = Address::new_from_array(TOKEN_2022_PROGRAM_ID);
    let epoch = 0u32;

    send_ixs(
        &mut svm,
        &authority,
        &[],
        vec![
            ix_init_masp_epoch(&pid, &authority.pubkey(), epoch, 100, 20, &guardian.pubkey(), &CLUSTER).unwrap(),
            ix_init_leaf_page(&pid, &authority.pubkey(), epoch, 0),
            ix_init_compact_memo_page(&pid, &authority.pubkey(), epoch, 0),
            ix_init_ciphertext_page(&pid, &authority.pubkey(), epoch, 0),
        ],
    )
    .expect("Init epoch 0 + pages");

    let sol_asset = native_sol_asset_id();
    let usdc_mint = Keypair::new().pubkey();
    let t22_mint = Keypair::new().pubkey();
    let attested_mint = Keypair::new().pubkey();
    let t22_asset = token(&t22_mint, 6).id();
    let attested_asset = token(&attested_mint, 6).id();
    create_spl_mint(&mut svm, usdc_mint, 6, Some(authority.pubkey()));
    create_t22_mint(&mut svm, t22_mint, 6, Some(250), false); // 2.5% TransferFee
    create_spl_mint(&mut svm, attested_mint, 6, Some(authority.pubkey()));

    let auth_usdc = Keypair::new().pubkey();
    let auth_t22 = Keypair::new().pubkey();
    let auth_attested = Keypair::new().pubkey();
    create_token_account(&mut svm, auth_usdc, spl_id, usdc_mint, authority.pubkey(), 500_000_000, false);
    create_token_account(&mut svm, auth_t22, t22_id, t22_mint, authority.pubkey(), 500_000_000, true);
    create_token_account(&mut svm, auth_attested, spl_id, attested_mint, authority.pubkey(), 100_000_000, false);

    send_ixs(
        &mut svm,
        &authority,
        &[],
        vec![
            ix_register_asset_vault(&pid, &authority.pubkey(), epoch, ASSET_NATIVE_SOL, AssetRef::NATIVE_SOL, None, false, true, 1, 0, 0, 0, 0, None).unwrap(),
            ix_register_asset_vault(&pid, &authority.pubkey(), epoch, ASSET_SPL_TOKEN, token(&usdc_mint, 6), Some(&spl_id), false, true, 1, 0, 0, 0, 0, None).unwrap(),
            ix_register_asset_vault(&pid, &authority.pubkey(), epoch, ASSET_TOKEN_2022, token(&t22_mint, 6), Some(&t22_id), false, true, 1, 0, 0, 0, 0, None).unwrap(),
            ix_register_asset_vault(&pid, &authority.pubkey(), epoch, ASSET_SPL_TOKEN, token(&attested_mint, 6), Some(&spl_id), false, true, 1, 0, 0, 0, 0, Some(&attester.pubkey())).unwrap(),
        ],
    )
    .expect("Register SOL, USDC, T22, and Attested vaults");

    let alice = AudrenWallet::from_seed([0x91u8; 32]);
    let fvk = alice.read_only_view_key();

    // 1. `0x03 DepositMasp` with `DEP_FLAG_HAS_DEFI_DST = 0x04` (Native SOL + Token-2022 2.5% fee)
    let b_sol = alice.derive_defi_ephemeral([0xA1u8; 12]).unwrap();
    let cu_dep_sol = send_ixs(
        &mut svm,
        &authority,
        &[],
        vec![ix_deposit_masp_defi_dst(
            &pid, &authority.pubkey(), epoch, ASSET_NATIVE_SOL, AssetRef::NATIVE_SOL, None, None,
            1_234_567_890, &b_sol.ephem_pk, &b_sol.dst_rho, 0,
            b_sol.defi_nonce, b_sol.view_tag_dst, b_sol.mask_dst, 0, None, None,
        ).unwrap()],
    )
    .expect("0x03 DepositMasp SOL + DEP_FLAG_HAS_DEFI_DST");

    let b_t22 = alice.derive_defi_ephemeral([0xA2u8; 12]).unwrap();
    let cu_dep_t22 = send_ixs(
        &mut svm,
        &authority,
        &[],
        vec![ix_deposit_masp_defi_dst(
            &pid, &authority.pubkey(), epoch, ASSET_TOKEN_2022, token(&t22_mint, 6), Some(&t22_id),
            Some(&auth_t22), 20_000_000, &b_t22.ephem_pk, &b_t22.dst_rho, 0,
            b_t22.defi_nonce, b_t22.view_tag_dst, b_t22.mask_dst, 0, None, None,
        ).unwrap()],
    )
    .expect("0x03 DepositMasp T22 (2.5% fee) + DEP_FLAG_HAS_DEFI_DST");

    // 1b. Negative checks on `0x03 DEP_FLAG_HAS_DEFI_DST`:
    //   - combining bit 0 (SB55) + bit 2 (DEFI_DST) -> 7101
    let mut bad_combo = ix_deposit_masp_defi_dst(
        &pid, &authority.pubkey(), epoch, ASSET_NATIVE_SOL, AssetRef::NATIVE_SOL, None, None,
        10_000, &b_sol.ephem_pk, &b_sol.dst_rho, 0,
        b_sol.defi_nonce, b_sol.view_tag_dst, b_sol.mask_dst, 0, None, None,
    ).unwrap();
    bad_combo.data[1] = DEP_FLAG_HAS_SB55 | DEP_FLAG_HAS_DEFI_DST;
    assert_custom_err(send_ixs(&mut svm, &authority, &[], vec![bad_combo]), 7101, "0x03 SB55|DEFI_DST rejected");

    //   - read-only PoolConfig -> 7101
    let mut bad_ro_cfg = ix_deposit_masp_defi_dst(
        &pid, &authority.pubkey(), epoch, ASSET_NATIVE_SOL, AssetRef::NATIVE_SOL, None, None,
        10_000, &b_sol.ephem_pk, &b_sol.dst_rho, 0,
        b_sol.defi_nonce, b_sol.view_tag_dst, b_sol.mask_dst, 0, None, None,
    ).unwrap();
    bad_ro_cfg.accounts[3].is_writable = false;
    assert_custom_err(send_ixs(&mut svm, &authority, &[], vec![bad_ro_cfg]), 7101, "0x03 DEFI_DST readonly PoolConfig rejected");

    //   - attested vault missing attester signer -> 7148, with valid attester -> succeeds
    let b_att = alice.derive_defi_ephemeral([0xA3u8; 12]).unwrap();
    assert_custom_err(
        send_ixs(
            &mut svm, &authority, &[],
            vec![ix_deposit_masp_defi_dst(
                &pid, &authority.pubkey(), epoch, ASSET_SPL_TOKEN, token(&attested_mint, 6), Some(&spl_id),
                Some(&auth_attested), 5_000_000, &b_att.ephem_pk, &b_att.dst_rho, 0,
                b_att.defi_nonce, b_att.view_tag_dst, b_att.mask_dst, 0, None, None,
            ).unwrap()],
        ),
        7148,
        "0x03 DEFI_DST missing deposit_attester rejected",
    );
    send_ixs(
        &mut svm, &authority, &[&attester],
        vec![ix_deposit_masp_defi_dst(
            &pid, &authority.pubkey(), epoch, ASSET_SPL_TOKEN, token(&attested_mint, 6), Some(&spl_id),
            Some(&auth_attested), 5_000_000, &b_att.ephem_pk, &b_att.dst_rho, 0,
            b_att.defi_nonce, b_att.view_tag_dst, b_att.mask_dst, 0, None, Some(&attester.pubkey()),
        ).unwrap()],
    )
    .expect("0x03 DEFI_DST with deposit_attester succeeds");

    // 2. `0x12 CardSwap` with `CARD_FLAG_RE_SHIELD = 0x04` (USDC Card -> Mock Router -> Shielded T22 MASP Vault in 1 TX)
    let (dex_pool, _) = Address::find_program_address(&[b"dex_pool"], &MOCK_ROUTER_ID);
    send_ixs(
        &mut svm,
        &authority,
        &[],
        vec![Instruction::new_with_bytes(
            MOCK_ROUTER_ID,
            &[0u8],
            vec![
                AccountMeta::new(authority.pubkey(), true),
                AccountMeta::new(dex_pool, false),
                AccountMeta::new_readonly(Address::new_from_array(SYSTEM_PROGRAM_ID), false),
            ],
        )],
    )
    .expect("Init mock DEX pool");
    let dex_usdc_vault = Keypair::new().pubkey();
    let dex_t22_vault = Keypair::new().pubkey();
    let dex_att_vault = Keypair::new().pubkey();
    create_token_account(&mut svm, dex_usdc_vault, spl_id, usdc_mint, dex_pool, 500_000_000, false);
    create_token_account(&mut svm, dex_t22_vault, t22_id, t22_mint, dex_pool, 500_000_000, true);
    create_token_account(&mut svm, dex_att_vault, spl_id, attested_mint, dex_pool, 500_000_000, false);

    let reclaim_usdc = Keypair::new().pubkey();
    let other_t22 = Keypair::new().pubkey();
    create_token_account(&mut svm, reclaim_usdc, spl_id, usdc_mint, authority.pubkey(), 0, false);
    create_token_account(&mut svm, other_t22, t22_id, t22_mint, authority.pubkey(), 0, true);

    let mut card = test_card(&alice, 0, ASSET_SPL_TOKEN, usdc_mint.as_array(), reclaim_usdc.as_array(), 200, 0);
    let (ix_card_init, card_pda, card_ata) = ix_init_spending_card(
        &authority.pubkey(), 0, &card.public(), true, Some(&spl_id),
    ).unwrap();
    send_ixs(&mut svm, &authority, &[], vec![ix_card_init]).expect("Init USDC card");
    let mut ca = svm.get_account(&card_ata).unwrap();
    ca.data[64..72].copy_from_slice(&40_000_000u64.to_le_bytes());
    svm.set_account(card_ata, ca).unwrap();

    let (t22_vault_pda, _) = pda::asset_vault_pda(&pid, epoch, t22_asset);
    let (t22_vault_ata, _) = pda::vault_ata_pda(&pid, epoch, t22_asset);
    let (masp_pool_pda, _) = pda::masp_pool_pda(&pid, epoch);
    let (att_vault_ata, _) = pda::vault_ata_pda(&pid, epoch, attested_asset);

    let b_cswap = alice.derive_defi_ephemeral([0xA4u8; 12]).unwrap();
    let cswap_router_accs = vec![
        AccountMeta::new_readonly(card_pda, false),
        AccountMeta::new(card_ata, false),
        AccountMeta::new(dex_usdc_vault, false),
        AccountMeta::new_readonly(dex_pool, false),
        AccountMeta::new(dex_t22_vault, false),
        AccountMeta::new(t22_vault_ata, false),
        AccountMeta::new_readonly(usdc_mint, false),
        AccountMeta::new_readonly(t22_mint, false),
        AccountMeta::new_readonly(spl_id, false),
        AccountMeta::new_readonly(t22_id, false),
    ];
    let mut cswap_router_ix = vec![1u8];
    cswap_router_ix.extend_from_slice(&15_000_000u64.to_le_bytes());
    cswap_router_ix.extend_from_slice(&14_000_000u64.to_le_bytes()); // gross -> 13,650,000 net after 2.5% T22 fee
    cswap_router_ix.push(6);
    cswap_router_ix.push(6);
    let (cs_ix_h, cs_acc_h) = hash_router_spec(&cswap_router_ix, &cswap_router_accs);
    let ephem_pk_bytes = digest_to_bytes(&b_cswap.ephem_pk);
    let dst_rho_bytes = digest_to_bytes(&b_cswap.dst_rho);
    let sig_dst = compute_card_swap_reshield_dst(
        HostSha256,
        t22_vault_ata.as_array(),
        epoch,
        &ephem_pk_bytes,
        &dst_rho_bytes,
        &b_cswap.defi_nonce,
        &b_cswap.view_tag_dst,
        &b_cswap.mask_dst,
    );
    let pf_reshield = card
        .sign_swap(
            &CardSwap {
                leaf_idx: 0, expiry_slot: cur_slot + 100, dst_ata: &sig_dst, router_prog: MOCK_ROUTER_ID.as_array(), bound_payer: &[0u8; 32],
                max_in: 15_000_000, min_out: 13_650_000, flags: CARD_FLAG_RE_SHIELD, router_ix_hash: &cs_ix_h, router_accs_hash: &cs_acc_h,
            }, |_| Ok::<_, ()>(()),
        )
        .unwrap();

    // 2a. Negative adversarial checks BEFORE valid execution:
    //   - Tampered `owner_pk` (relayer note theft attempt) -> rejected `8601`
    let mut tampered_owner = ix_card_swap_reshield(&CardSwapReshieldParams {
        pid: &pid, payer: &authority.pubkey(), card_pda: &card_pda, card_ata: &card_ata,
        src_mint: &usdc_mint, src_mint_writable: false, src_tok_prog: &spl_id,
        dst_asset: token(&t22_mint, 6), dst_tok_prog: &t22_id, router_prog: &MOCK_ROUTER_ID,
        router_accs: &cswap_router_accs, flags: CARD_FLAG_RE_SHIELD, leaf_idx: 0,
        max_in: 15_000_000, min_out: 13_650_000, expiry_slot: cur_slot + 100,
        proof: &pf_reshield, router_ix_data: &cswap_router_ix, epoch,
        owner_pk: &b_cswap.ephem_pk, rho: &b_cswap.dst_rho, defi_nonce: b_cswap.defi_nonce,
        view_tag: b_cswap.view_tag_dst, mask_16: b_cswap.mask_dst, leaf_page_id: 0,
        memo_page_id: 0, deposit_attester: None,
    }).unwrap();
    let owner_off = 926 + cswap_router_ix.len() + 5;
    tampered_owner.data[owner_off] ^= 0x01;
    assert_custom_err(send_ixs(&mut svm, &authority, &[], vec![tampered_owner]), 8601, "CardSwap re-shield tampered owner_pk rejected");

    //   - Tampered `defi_nonce` -> rejected `8601`
    let mut tampered_nonce = ix_card_swap_reshield(&CardSwapReshieldParams {
        pid: &pid, payer: &authority.pubkey(), card_pda: &card_pda, card_ata: &card_ata,
        src_mint: &usdc_mint, src_mint_writable: false, src_tok_prog: &spl_id,
        dst_asset: token(&t22_mint, 6), dst_tok_prog: &t22_id, router_prog: &MOCK_ROUTER_ID,
        router_accs: &cswap_router_accs, flags: CARD_FLAG_RE_SHIELD, leaf_idx: 0,
        max_in: 15_000_000, min_out: 13_650_000, expiry_slot: cur_slot + 100,
        proof: &pf_reshield, router_ix_data: &cswap_router_ix, epoch,
        owner_pk: &b_cswap.ephem_pk, rho: &b_cswap.dst_rho, defi_nonce: b_cswap.defi_nonce,
        view_tag: b_cswap.view_tag_dst, mask_16: b_cswap.mask_dst, leaf_page_id: 0,
        memo_page_id: 0, deposit_attester: None,
    }).unwrap();
    let nonce_off = 926 + cswap_router_ix.len() + 69;
    tampered_nonce.data[nonce_off] ^= 0x01;
    assert_custom_err(send_ixs(&mut svm, &authority, &[], vec![tampered_nonce]), 8601, "CardSwap re-shield tampered defi_nonce rejected");

    //   - Wrong `dst_ata` (not canonical `dst_vault_ata`) -> rejected `7119`
    let mut bad_dst_ata = ix_card_swap_reshield(&CardSwapReshieldParams {
        pid: &pid, payer: &authority.pubkey(), card_pda: &card_pda, card_ata: &card_ata,
        src_mint: &usdc_mint, src_mint_writable: false, src_tok_prog: &spl_id,
        dst_asset: token(&t22_mint, 6), dst_tok_prog: &t22_id, router_prog: &MOCK_ROUTER_ID,
        router_accs: &cswap_router_accs, flags: CARD_FLAG_RE_SHIELD, leaf_idx: 0,
        max_in: 15_000_000, min_out: 13_650_000, expiry_slot: cur_slot + 100,
        proof: &pf_reshield, router_ix_data: &cswap_router_ix, epoch,
        owner_pk: &b_cswap.ephem_pk, rho: &b_cswap.dst_rho, defi_nonce: b_cswap.defi_nonce,
        view_tag: b_cswap.view_tag_dst, mask_16: b_cswap.mask_dst, leaf_page_id: 0,
        memo_page_id: 0, deposit_attester: None,
    }).unwrap();
    bad_dst_ata.accounts[3] = AccountMeta::new(other_t22, false);
    assert_custom_err(send_ixs(&mut svm, &authority, &[], vec![bad_dst_ata]), 7119, "CardSwap re-shield wrong dst_ata rejected");

    //   - Extra trailing account when deposit_attester == 0 -> rejected `7101`
    let mut extra_tail = ix_card_swap_reshield(&CardSwapReshieldParams {
        pid: &pid, payer: &authority.pubkey(), card_pda: &card_pda, card_ata: &card_ata,
        src_mint: &usdc_mint, src_mint_writable: false, src_tok_prog: &spl_id,
        dst_asset: token(&t22_mint, 6), dst_tok_prog: &t22_id, router_prog: &MOCK_ROUTER_ID,
        router_accs: &cswap_router_accs, flags: CARD_FLAG_RE_SHIELD, leaf_idx: 0,
        max_in: 15_000_000, min_out: 13_650_000, expiry_slot: cur_slot + 100,
        proof: &pf_reshield, router_ix_data: &cswap_router_ix, epoch,
        owner_pk: &b_cswap.ephem_pk, rho: &b_cswap.dst_rho, defi_nonce: b_cswap.defi_nonce,
        view_tag: b_cswap.view_tag_dst, mask_16: b_cswap.mask_dst, leaf_page_id: 0,
        memo_page_id: 0, deposit_attester: None,
    }).unwrap();
    extra_tail.accounts.push(AccountMeta::new_readonly(other_t22, false));
    assert_custom_err(send_ixs(&mut svm, &authority, &[], vec![extra_tail]), 7101, "CardSwap re-shield extra tail account rejected");

    //   - Firewall: smuggling `masp_pool` into `router_accs` -> rejected `7125`
    let mut fw_accs = cswap_router_accs.clone();
    fw_accs.push(AccountMeta::new_readonly(masp_pool_pda, false));
    let fw_ix = ix_card_swap_reshield(&CardSwapReshieldParams {
        pid: &pid, payer: &authority.pubkey(), card_pda: &card_pda, card_ata: &card_ata,
        src_mint: &usdc_mint, src_mint_writable: false, src_tok_prog: &spl_id,
        dst_asset: token(&t22_mint, 6), dst_tok_prog: &t22_id, router_prog: &MOCK_ROUTER_ID,
        router_accs: &fw_accs, flags: CARD_FLAG_RE_SHIELD, leaf_idx: 0,
        max_in: 15_000_000, min_out: 13_650_000, expiry_slot: cur_slot + 100,
        proof: &pf_reshield, router_ix_data: &cswap_router_ix, epoch,
        owner_pk: &b_cswap.ephem_pk, rho: &b_cswap.dst_rho, defi_nonce: b_cswap.defi_nonce,
        view_tag: b_cswap.view_tag_dst, mask_16: b_cswap.mask_dst, leaf_page_id: 0,
        memo_page_id: 0, deposit_attester: None,
    }).unwrap();
    assert_custom_err(send_ixs(&mut svm, &authority, &[], vec![fw_ix]), 7125, "CardSwap re-shield masp_pool in router_accs rejected");

    //   - Attested dst vault missing attester signer -> rejected `7148`
    let att_router_accs = vec![
        AccountMeta::new_readonly(card_pda, false),
        AccountMeta::new(card_ata, false),
        AccountMeta::new(dex_usdc_vault, false),
        AccountMeta::new_readonly(dex_pool, false),
        AccountMeta::new(dex_att_vault, false),
        AccountMeta::new(att_vault_ata, false),
        AccountMeta::new_readonly(usdc_mint, false),
        AccountMeta::new_readonly(attested_mint, false),
        AccountMeta::new_readonly(spl_id, false),
        AccountMeta::new_readonly(spl_id, false),
    ];
    let missing_att = ix_card_swap_reshield(&CardSwapReshieldParams {
        pid: &pid, payer: &authority.pubkey(), card_pda: &card_pda, card_ata: &card_ata,
        src_mint: &usdc_mint, src_mint_writable: false, src_tok_prog: &spl_id,
        dst_asset: token(&attested_mint, 6), dst_tok_prog: &spl_id, router_prog: &MOCK_ROUTER_ID,
        router_accs: &att_router_accs, flags: CARD_FLAG_RE_SHIELD, leaf_idx: 0,
        max_in: 15_000_000, min_out: 13_000_000, expiry_slot: cur_slot + 100,
        proof: &pf_reshield, router_ix_data: &cswap_router_ix, epoch,
        owner_pk: &b_cswap.ephem_pk, rho: &b_cswap.dst_rho, defi_nonce: b_cswap.defi_nonce,
        view_tag: b_cswap.view_tag_dst, mask_16: b_cswap.mask_dst, leaf_page_id: 0,
        memo_page_id: 0, deposit_attester: None,
    }).unwrap();
    assert_custom_err(send_ixs(&mut svm, &authority, &[], vec![missing_att]), 7148, "CardSwap re-shield missing attester rejected");

    // 2b. Execute valid 1-TX `0x12 CardSwap + CARD_FLAG_RE_SHIELD`
    let tvl_before = u64::from_le_bytes(svm.get_account(&t22_vault_pda).unwrap().data[200..208].try_into().unwrap());
    let cu_cswap_reshield = send_ixs(
        &mut svm, &authority, &[],
        vec![ix_card_swap_reshield(&CardSwapReshieldParams {
            pid: &pid, payer: &authority.pubkey(), card_pda: &card_pda, card_ata: &card_ata,
            src_mint: &usdc_mint, src_mint_writable: false, src_tok_prog: &spl_id,
            dst_asset: token(&t22_mint, 6), dst_tok_prog: &t22_id, router_prog: &MOCK_ROUTER_ID,
            router_accs: &cswap_router_accs, flags: CARD_FLAG_RE_SHIELD, leaf_idx: 0,
            max_in: 15_000_000, min_out: 13_650_000, expiry_slot: cur_slot + 100,
            proof: &pf_reshield, router_ix_data: &cswap_router_ix, epoch,
            owner_pk: &b_cswap.ephem_pk, rho: &b_cswap.dst_rho, defi_nonce: b_cswap.defi_nonce,
            view_tag: b_cswap.view_tag_dst, mask_16: b_cswap.mask_dst, leaf_page_id: 0,
            memo_page_id: 0, deposit_attester: None,
        }).unwrap()],
    )
    .expect("1-TX 0x12 CardSwap + CARD_FLAG_RE_SHIELD succeeds");
    assert_eq!(read_token_amount(&svm, &card_ata), 25_000_000);
    let tvl_after = u64::from_le_bytes(svm.get_account(&t22_vault_pda).unwrap().data[200..208].try_into().unwrap());
    assert_eq!(tvl_after - tvl_before, 13_650_000, "exact post-2.5%-fee net_credit recorded in AssetVault");

    // 2c. Execute valid 1-TX `0x12 CardSwap` with `CARD_FLAG_CLOSE_CARD | CARD_FLAG_RE_SHIELD` (0x05) -> drains card & tombstones
    let b_cswap_close = alice.derive_defi_ephemeral([0xA5u8; 12]).unwrap();
    let mut close_router_ix = vec![1u8];
    close_router_ix.extend_from_slice(&25_000_000u64.to_le_bytes());
    close_router_ix.extend_from_slice(&20_000_000u64.to_le_bytes()); // -> 19,500,000 net
    close_router_ix.push(6);
    close_router_ix.push(6);
    let (cl_ix_h, cl_acc_h) = hash_router_spec(&close_router_ix, &cswap_router_accs);
    let cl_sig_dst = compute_card_swap_reshield_dst(
        HostSha256,
        t22_vault_ata.as_array(),
        epoch,
        &digest_to_bytes(&b_cswap_close.ephem_pk),
        &digest_to_bytes(&b_cswap_close.dst_rho),
        &b_cswap_close.defi_nonce,
        &b_cswap_close.view_tag_dst,
        &b_cswap_close.mask_dst,
    );
    let pf_close_rs = card
        .sign_swap(
            &CardSwap {
                leaf_idx: 1, expiry_slot: cur_slot + 100, dst_ata: &cl_sig_dst, router_prog: MOCK_ROUTER_ID.as_array(), bound_payer: &[0u8; 32],
                max_in: 25_000_000, min_out: 19_500_000, flags: CARD_FLAG_CLOSE_CARD | CARD_FLAG_RE_SHIELD, router_ix_hash: &cl_ix_h, router_accs_hash: &cl_acc_h,
            }, |_| Ok::<_, ()>(()),
        )
        .unwrap();
    let cu_cswap_close = send_ixs(
        &mut svm, &authority, &[],
        vec![ix_card_swap_reshield(&CardSwapReshieldParams {
            pid: &pid, payer: &authority.pubkey(), card_pda: &card_pda, card_ata: &card_ata,
            src_mint: &usdc_mint, src_mint_writable: false, src_tok_prog: &spl_id,
            dst_asset: token(&t22_mint, 6), dst_tok_prog: &t22_id, router_prog: &MOCK_ROUTER_ID,
            router_accs: &cswap_router_accs, flags: CARD_FLAG_CLOSE_CARD | CARD_FLAG_RE_SHIELD,
            leaf_idx: 1, max_in: 25_000_000, min_out: 19_500_000, expiry_slot: cur_slot + 100,
            proof: &pf_close_rs, router_ix_data: &close_router_ix, epoch,
            owner_pk: &b_cswap_close.ephem_pk, rho: &b_cswap_close.dst_rho,
            defi_nonce: b_cswap_close.defi_nonce, view_tag: b_cswap_close.view_tag_dst,
            mask_16: b_cswap_close.mask_dst, leaf_page_id: 0, memo_page_id: 0,
            deposit_attester: None,
        }).unwrap()],
    )
    .expect("1-TX 0x12 CardSwap CLOSE_CARD | RE_SHIELD succeeds");
    assert_eq!(&svm.get_account(&card_pda).unwrap().data[0..8], &MAGIC_CARD_CLOSED);

    // 3. Pure-gMA Ledger Sync + Watch-Only FVK + Cold-Seed Recovery across ALL 5 shielded notes
    let pool_raw = svm.get_account(&pda::masp_pool_pda(&pid, epoch).0).unwrap().data;
    let cfg_raw = svm.get_account(&pda::pool_config_pda(&pid, epoch).0).unwrap().data;
    let lp0 = svm.get_account(&pda::leaf_page_pda(&pid, epoch, 0).0).unwrap().data;
    let mp0 = svm.get_account(&pda::memo_page_pda(&pid, epoch, 0).0).unwrap().data;
    let ledger = AudrenLedgerState::from_gma_verified_for_program(
        pid.as_array(),
        epoch,
        &pool_raw,
        &cfg_raw,
        &[lp0.as_slice()],
        &[Some(mp0.as_slice())],
        &[None],
        SnapshotFloors::default(),
    )
    .expect("Verified pure-gMA ledger recovery");
    assert_eq!(ledger.pool.next_seq, 5);

    let (fvk_hints, _) = fvk.scan_credits(&ledger, 16);
    assert_eq!(fvk_hints.len(), 5, "Watch-only FVK sees all 5 MEMO_FLAG_DEFI_DST notes");
    let (cold_notes, _) = alice.recover_all_from_gma(&ledger, None, 16);
    assert_eq!(cold_notes.len(), 5, "Cold seed recovers all 5 spendable notes");
    let recovered_t22_amounts: Vec<u64> = cold_notes
        .iter()
        .filter(|n| n.asset_id == t22_asset)
        .map(|n| n.amount)
        .collect();
    assert_eq!(recovered_t22_amounts, vec![19_500_000, 13_650_000, 19_500_000]);
    assert!(cold_notes.iter().any(|n| n.asset_id == sol_asset && n.amount == 1_234_567_890));
    assert!(cold_notes.iter().any(|n| n.asset_id == attested_asset && n.amount == 5_000_000));

    // 4. Prove the CardSwap re-shielded T22 note (`13,650,000`) is 100% genuinely spendable via `0x04 SpendMasp`
    let cswap_note = cold_notes
        .iter()
        .find(|n| n.asset_id == t22_asset && n.amount == 13_650_000)
        .expect("find CardSwap re-shielded T22 note");
    let in1 = ledger.forest.witness_for(
        cswap_note.ephem_spend_sk.unwrap(),
        cswap_note.ephem_nk.unwrap(),
        cswap_note.rho,
        cswap_note.amount,
        t22_asset,
        cswap_note.global_pos,
    );
    let nf1 = cswap_note.nullifier.unwrap();
    let imt = ImtClient::new();
    let imt_wit = imt.build_witness(&nf1).unwrap();
    let dest_t22 = Keypair::new().pubkey();
    create_token_account(&mut svm, dest_t22, t22_id, t22_mint, authority.pubkey(), 0, true);
    let spend_flags = SPEND_FLAG_PROOF_IN_ACC | SPEND_FLAG_AUTO_CLOSE_PROOF;
    let ctx = compute_spend_ctx(
        &pid, epoch, SUITE_1IN_UNION, spend_flags, u32::MAX, 13_650_000, 0,
        Some(&dest_t22), None, Some(&t22_vault_pda), None, None, None, None, None,
    ).unwrap();
    let (proof_bytes, pub_sp) = prove_audren_proof(
        HostSha256,
        &AudrenSpendWitness {
            suite_id: SUITE_1IN_UNION,
            domain_ctx: ctx.to_vec(),
            forest_roots: ledger.forest.forest_roots(),
            forest_base_pos: ledger.forest.forest_base_pos(),
            in1,
            in2: None,
            chg_owner_pk: [Kb::ZERO; 8],
            chg_rho: [Kb::ZERO; 8],
            chg_amount: 0,
            has_chg: false,
            bob_owner_pk: [Kb::ZERO; 8],
            bob_rho: [Kb::ZERO; 8],
            bob_amount: 0,
            has_bob: false,
            pub_total: 13_650_000,
            pub_asset: t22_asset,
            rng_seed: [0xD9; 32],
            target_auth_cap: None,
        },
    )
    .expect("prove 0x04 SpendMasp of CardSwap re-shielded T22 note");
    assert_eq!(digest_to_bytes(&pub_sp.nf1), nf1);
    let nonce = 1200u64;
    let (pbuf, tail) = upload_proof_chunks(&mut svm, &pid, &authority, nonce, &proof_bytes, 3_600, 3_200);
    let spend_ix = ix_spend_masp(&SpendMaspParams {
        pid: &pid, payer: &authority.pubkey(), epoch, suite_id: SUITE_1IN_UNION,
        target_seq: None, use_checkpoint: false, live_next_seq: ledger.pool.next_seq,
        live_nf_count: ledger.pool.nf_count, nf1, imt_wit1: &imt_wit,
        cm_chg: None, cm_bob: None, pub_amount: 13_650_000, relayer_fee: 0,
        asset_kind: ASSET_TOKEN_2022, asset_id: t22_asset, mint: Some(&t22_mint),
        token_prog: Some(&t22_id), recipient: Some(&dest_t22), fee_dest: None,
        sb55: None, bob_ch55: None, bob_xwing: None, memo_page1: None, memo_page2: None,
        ct_page: None, proof_buf: Some((pbuf.as_ref().unwrap(), true)), proof_inline: &tail,
        bound_relayer: None, valid_until_slot: None,
    }).unwrap();
    let cu_spend_reshield = send_ixs(&mut svm, &authority, &[], vec![spend_ix])
        .expect("0x04 SpendMasp spends CardSwap re-shielded T22 note");
    assert_eq!(read_token_amount(&svm, &dest_t22), 13_308_750, "13,650,000 minus 2.5% T22 exit fee");

    // 5. Verify paused pool (`PAUSE_SOFT`) rejects `0x12 CardSwap + CARD_FLAG_RE_SHIELD` with `7138`
    send_ixs(
        &mut svm, &guardian, &[],
        vec![ix_admin_control(&pid, &guardian.pubkey(), epoch, ADMIN_INSTANT_PAUSE_TIGHTEN, &[PAUSE_SOFT], None).unwrap()],
    )
    .expect("Soft pause");
    let mut card2 = test_card(&alice, 1, ASSET_SPL_TOKEN, usdc_mint.as_array(), reclaim_usdc.as_array(), 200, 0);
    let (ix_c2, card2_pda, card2_ata) = ix_init_spending_card(
        &authority.pubkey(), 0, &card2.public(), true, Some(&spl_id),
    ).unwrap();
    send_ixs(&mut svm, &authority, &[], vec![ix_c2]).unwrap();
    let mut ca2 = svm.get_account(&card2_ata).unwrap();
    ca2.data[64..72].copy_from_slice(&20_000_000u64.to_le_bytes());
    svm.set_account(card2_ata, ca2).unwrap();
    let paused_router_accs = vec![
        AccountMeta::new_readonly(card2_pda, false),
        AccountMeta::new(card2_ata, false),
        AccountMeta::new(dex_usdc_vault, false),
        AccountMeta::new_readonly(dex_pool, false),
        AccountMeta::new(dex_t22_vault, false),
        AccountMeta::new(t22_vault_ata, false),
        AccountMeta::new_readonly(usdc_mint, false),
        AccountMeta::new_readonly(t22_mint, false),
        AccountMeta::new_readonly(spl_id, false),
        AccountMeta::new_readonly(t22_id, false),
    ];
    let (p_ix_h, p_acc_h) = hash_router_spec(&cswap_router_ix, &paused_router_accs);
    let pf_paused = card2
        .sign_swap(
            &CardSwap {
                leaf_idx: 0, expiry_slot: cur_slot + 100, dst_ata: &sig_dst, router_prog: MOCK_ROUTER_ID.as_array(), bound_payer: &[0u8; 32],
                max_in: 15_000_000, min_out: 13_650_000, flags: CARD_FLAG_RE_SHIELD, router_ix_hash: &p_ix_h, router_accs_hash: &p_acc_h,
            }, |_| Ok::<_, ()>(()),
        )
        .unwrap();
    assert_custom_err(
        send_ixs(
            &mut svm, &authority, &[],
            vec![ix_card_swap_reshield(&CardSwapReshieldParams {
                pid: &pid, payer: &authority.pubkey(), card_pda: &card2_pda, card_ata: &card2_ata,
                src_mint: &usdc_mint, src_mint_writable: false, src_tok_prog: &spl_id,
                dst_asset: token(&t22_mint, 6), dst_tok_prog: &t22_id, router_prog: &MOCK_ROUTER_ID,
                router_accs: &paused_router_accs, flags: CARD_FLAG_RE_SHIELD, leaf_idx: 0,
                max_in: 15_000_000, min_out: 13_650_000, expiry_slot: cur_slot + 100,
                proof: &pf_paused, router_ix_data: &cswap_router_ix, epoch,
                owner_pk: &b_cswap.ephem_pk, rho: &b_cswap.dst_rho, defi_nonce: b_cswap.defi_nonce,
                view_tag: b_cswap.view_tag_dst, mask_16: b_cswap.mask_dst, leaf_page_id: 0,
                memo_page_id: 0, deposit_attester: None,
            }).unwrap()],
        ),
        7138,
        "CardSwap re-shield rejected when pool paused",
    );

    println!(
        "[T20] 0x03 DEFI_DST (SOL={cu_dep_sol} CU, T22={cu_dep_t22} CU) + 0x12 CardSwap RE_SHIELD ({cu_cswap_reshield} CU, close={cu_cswap_close} CU) + 0x04 SpendMasp ({cu_spend_reshield} CU) PASS!"
    );
}

// =============================================================================
// T21 - T28: deposit controls, refunds and closed Cards under attack
// =============================================================================

/// T21: a swap output enters the shared vault from outside, so an attested vault wants its attester on `0x05`, on `0x0D`
/// and on `0x0E` execute, exactly as it does on a deposit. The timeout refund never needs it.
fn attested_vault_swap_output(path: u8) {
    const NOTE: u64 = 30_000_000;
    let mut env = SweepEnv::new(UsdcVaultPolicy::default());
    for tag in 1u8..=3 {
        env.deposit_usdc(NOTE, tag).expect("USDC deposit");
    }
    let attester = Keypair::new();
    let impostor = Keypair::new();
    env.set_attester(env.t22_vault, attester.pubkey());
    let unsigned = |ix: &Instruction| {
        let mut ix = with_dst_deposit_attester(ix.clone(), &attester.pubkey());
        ix.accounts.last_mut().unwrap().is_signer = false;
        ix
    };

    if path == 1 {
        // 0x05
        let (exec, swap) = env.exec_ix(0, 0xA1, 0x30, 7_001, false);
        assert_custom_err(env.send_signed(&[], exec.clone()), 7148, "0x05 without the attester");
        assert_custom_err(env.send_signed(&[], unsigned(&exec)), 7148, "0x05 naming the attester without its signature");
        assert_custom_err(
            env.send_signed(&[&impostor], with_dst_deposit_attester(exec.clone(), &impostor.pubkey())), 7148, "0x05 signed by someone else",
        );
        assert_eq!(env.t22().tracked_tvl, 0);
        env.send_signed(&[&attester], with_dst_deposit_attester(exec, &attester.pubkey())).expect("0x05 co-signed by the attester");
        env.note_spent(&swap.nf);
        assert_eq!(env.last_leaves(1), vec![env.output_note(&swap)]);
    }
    if path == 2 {
        // 0x0D asks too, so nobody locks an input into a ticket that could only be refunded.
        let expiry = env.cur_slot + 50;
        let nf = env.nullifier(1);
        let (esc_src, esc_dst, accs) = env.escrow_for(&nf, 0xA2, 0x40);
        let accs_hash = hash_router_spec(&SweepEnv::router_ix(NOTE), &accs).1;
        let (open, ticket) = env.open_ticket_ix(1, 0xA2, expiry, 7_002, esc_src, esc_dst, accs, accs_hash);
        assert_custom_err(env.send_signed(&[], open.clone()), 7148, "0x0D without the attester");
        assert_custom_err(env.send_signed(&[], unsigned(&open)), 7148, "0x0D naming the attester without its signature");
        env.send_signed(&[&attester], with_dst_deposit_attester(open, &attester.pubkey())).expect("0x0D co-signed by the attester");
        env.note_spent(&ticket.nf);

        // 0x0E execute is where the deposit happens.
        let settle = env.settle_ix(&ticket, 1, true);
        assert_custom_err(env.send_signed(&[], settle.clone()), 7148, "0x0E without the attester");
        assert_custom_err(env.send_signed(&[], unsigned(&settle)), 7148, "0x0E naming the attester without its signature");
        env.send_signed(&[&attester], with_dst_deposit_attester(settle, &attester.pubkey())).expect("0x0E co-signed by the attester");
        assert_eq!(env.last_leaves(1), vec![env.output_note(&ticket)]);
    }
    if path == 3 {
        // An attester set after the ticket was opened can stop the swap, never the refund.
        env.set_attester(env.t22_vault, Address::default());
        let expiry = env.cur_slot + 50;
        let ticket = env.open_ticket(2, 0xA3, 0x50, expiry, 7_003);
        env.set_attester(env.t22_vault, attester.pubkey());
        let settle = env.settle_ix(&ticket, 2, true);
        assert_custom_err(env.send_signed(&[], settle), 7148, "attester set after opening");
        env.warp(51);
        let refund = env.settle_ix(&ticket, 2, false);
        env.send_signed(&[], refund).expect("the timeout refund needs no attester");
        assert_eq!(env.last_leaves(1), vec![env.refund_note(&ticket, NOTE)]);
    }
    env.assert_tvl_matches_custody("end");
}

#[test]
fn litesvm_attested_vault_needs_its_attester_on_exec() {
    attested_vault_swap_output(1);
}

#[test]
fn litesvm_attested_vault_needs_its_attester_on_open_and_settle() {
    attested_vault_swap_output(2);
}

#[test]
fn litesvm_attester_set_after_opening_stops_the_swap_but_not_the_refund() {
    attested_vault_swap_output(3);
}

/// T22: tokens that reach the source escrow from outside never come back as a note. On all three refund paths the note is
/// worth what the vault itself released and the swap did not use; the rest is counted in custody without a note. A note for
/// a swap's leftover needs the source vault's attester; a swap without a leftover and the timeout refund do not.
fn refund_note_ignores_extra_tokens(path: u8) {
    const NOTE: u64 = 30_000_000;
    const EXTRA: u64 = 60_000_000;
    // The vault is full after the three deposits and accepts no unattested deposit.
    let mut env = SweepEnv::new(UsdcVaultPolicy { tvl_cap: 3 * NOTE, ..UsdcVaultPolicy::default() });
    for tag in 1u8..=3 {
        env.deposit_usdc(NOTE, tag).expect("USDC deposit");
    }
    let attester = Keypair::new();
    env.set_attester(env.usdc_vault, attester.pubkey());
    assert_custom_err(env.deposit_usdc(1, 9).map(|_| 0), 7148, "a direct deposit needs the attester");

    if path == 1 {
        // 0x05 with one unit left unspent and the escrow loaded beforehand.
        env.unspent = 1;
        let (exec, swap) = env.exec_ix(0, 0xB1, 0x30, 7_101, true);
        env.donate_usdc(swap.esc_src, EXTRA);
        assert_custom_err(env.send_signed(&[], exec.clone()), 7148, "a leftover note without the attester");
        env.send_signed(&[&attester], with_src_deposit_attester(exec, &attester.pubkey())).expect("0x05 partial fill");
        env.note_spent(&swap.nf);
        assert_eq!(env.last_leaves(2), vec![env.output_note(&swap), env.refund_note(&swap, 1)], "the leftover note is worth 1 unit");
        env.assert_tvl_matches_custody("after 0x05");
        assert_eq!(env.usdc().tracked_tvl, 2 * NOTE + 1 + EXTRA, "the extra tokens are in custody, with no note");
    }
    if path == 2 {
        // 0x0E execute, the same way. The cap leaves no room for a leftover, so lift it for this step.
        let mut vault = env.svm.get_account(&env.usdc_vault).unwrap();
        vault.data[192..200].copy_from_slice(&0u64.to_le_bytes());
        env.svm.set_account(env.usdc_vault, vault).unwrap();
        env.unspent = 5_000_000;
        let expiry = env.cur_slot + 50;
        let ticket = env.open_ticket(1, 0xB2, 0x40, expiry, 7_102);
        env.donate_usdc(ticket.esc_src, EXTRA);
        let settle = env.settle_ix(&ticket, 1, true);
        assert_custom_err(env.send_signed(&[], settle.clone()), 7148, "a leftover note without the attester");
        let mut unsigned = with_src_deposit_attester(settle.clone(), &attester.pubkey());
        unsigned.accounts.last_mut().unwrap().is_signer = false;
        assert_custom_err(env.send_signed(&[], unsigned), 7148, "the attester is named, but did not sign");
        // Both vaults attested, by different keys and then by the same one.
        let dst_attester = Keypair::new();
        env.set_attester(env.t22_vault, dst_attester.pubkey());
        let dst_only = with_dst_deposit_attester(settle.clone(), &dst_attester.pubkey());
        assert_custom_err(env.send_signed(&[&dst_attester], dst_only.clone()), 7148, "the destination's attester cannot sign for the source");
        assert_custom_err(
            env.send_signed(&[&attester], with_src_deposit_attester(settle.clone(), &attester.pubkey())), 7148, "nor the other way round",
        );
        let slot = env.svm.get_account(&env.usdc_vault).unwrap();
        env.set_attester(env.usdc_vault, dst_attester.pubkey());
        let before = env.svm.clone();
        env.send_signed(&[&dst_attester], dst_only.clone()).expect("one key for both vaults signs once");
        env.svm = before;
        env.svm.set_account(env.usdc_vault, slot).unwrap();
        env.send_signed(&[&dst_attester, &attester], with_src_deposit_attester(dst_only, &attester.pubkey())).expect("0x0E partial fill");
        assert_eq!(env.last_leaves(2), vec![env.output_note(&ticket), env.refund_note(&ticket, 5_000_000)]);
        env.assert_tvl_matches_custody("after 0x0E execute");
    }
    if path == 4 {
        // A swap that uses its whole input makes no leftover note, so it needs no signature.
        let expiry = env.cur_slot + 50;
        let whole = env.open_ticket(0, 0xB4, 0x30, expiry, 7_104);
        let settle = env.settle_ix(&whole, 0, true);
        env.send_signed(&[], settle).expect("a swap without a leftover");
        assert_eq!(env.last_leaves(1), vec![env.output_note(&whole)]);

        // The attack: the user's own route takes the clean input out and puts other USDC into the source escrow, which
        // would come back as a leftover note that no attester has seen.
        let nf = env.nullifier(1);
        let (esc_src, esc_dst, mut accs) = env.escrow_for(&nf, 0xB5, 0x40);
        (accs[2], accs[4], accs[5]) = (AccountMeta::new(env.donor_usdc, false), AccountMeta::new(env.dex_usdc_vault, false), AccountMeta::new(esc_src, false));
        (accs[7], accs[9]) = (AccountMeta::new_readonly(env.usdc_mint, false), AccountMeta::new_readonly(env.spl_id, false));
        let accs_hash = hash_router_spec(&SweepEnv::router_ix(NOTE), &accs).1;
        let swapped = env.open_ticket_on(1, 0xB5, expiry, 7_105, esc_src, esc_dst, accs, accs_hash);
        let own = token_transfer_checked(env.t22_id, env.donor_t22, env.t22_mint, esc_dst, env.me(), SweepEnv::OUT_GROSS, 6);
        env.send(vec![own]).expect("the user pays the output");
        let settle = env.settle_ix(&swapped, 1, true);
        assert_custom_err(env.send_signed(&[], settle.clone()), 7148, "other USDC in place of the clean input");
        env.send_signed(&[&attester], with_src_deposit_attester(settle, &attester.pubkey())).expect("the attester may allow it");
        assert_eq!(env.last_leaves(1), vec![env.refund_note(&swapped, SweepEnv::OUT_GROSS)]);
        env.assert_tvl_matches_custody("after the replaced input");
    }
    if path == 3 {
        // 0x0E timeout refund, with deposits paused.
        env.unspent = 0;
        let expiry = env.cur_slot + 50;
        let ticket = env.open_ticket(2, 0xB3, 0x50, expiry, 7_103);
        env.donate_usdc(ticket.esc_src, 20_000_000);
        let pause = ix_admin_control(&env.pid, &env.me(), env.epoch, ADMIN_INSTANT_PAUSE_TIGHTEN, &[PAUSE_HARD], None).unwrap();
        env.send_signed(&[], pause).expect("pause");
        env.warp(51);
        let refund = env.settle_ix(&ticket, 2, false);
        env.send_signed(&[], refund).expect("timeout refund during a pause");
        assert_eq!(env.last_leaves(1), vec![env.refund_note(&ticket, NOTE)], "the refund is worth the input, not the input plus the extra");
        assert_eq!(token_amount_or_zero(&env.svm, &ticket.esc_src), 0);
        env.assert_tvl_matches_custody("after the timeout refund");
    }
}

#[test]
fn litesvm_exec_leftover_note_ignores_tokens_sent_to_the_escrow() {
    refund_note_ignores_extra_tokens(1);
}

#[test]
fn litesvm_settle_leftover_note_ignores_tokens_sent_to_the_escrow() {
    refund_note_ignores_extra_tokens(2);
}

#[test]
fn litesvm_timeout_refund_note_ignores_tokens_sent_to_the_escrow() {
    refund_note_ignores_extra_tokens(3);
}

#[test]
fn litesvm_a_leftover_note_needs_the_source_vaults_attester() {
    refund_note_ignores_extra_tokens(4);
}

/// T22b: a ticket whose source is the Token-2022 vault. Returns what the open answered, and the settle instruction.
#[allow(clippy::too_many_arguments)]
fn open_t22_ticket(
    env: &mut SweepEnv, amount: u64, fee: Option<(u64, u8)>, tag: u8, expiry: u64,
) -> (Result<u64, String>, SweepTicket, Instruction) {
    let (pid, me, t22, mint, asset) = (env.pid, env.me(), env.t22_id, env.t22_mint, env.t22_asset);
    let gross = (amount..).find(|g| SweepEnv::t22_fee(*g) == amount).unwrap();
    let (rho, _, _, _) = env.holder.seal_self_backup(amount, asset, [tag; 12]).unwrap();
    let pos = env.next_seq();
    let deposit = ix_deposit_masp(
        &pid, &me, env.epoch, ASSET_TOKEN_2022, token(&mint, 6), Some(&t22), Some(&env.donor_t22), gross, &env.holder.owner_pk(), &rho, 0, None, None, None,
    ).unwrap();
    env.send(vec![deposit]).expect("Token-2022 deposit");

    let nf = digest_to_bytes(&hash_nullifier(&env.holder.nk(), &rho, pos));
    let bundle = env.defi_keys(tag);
    let esc_auth = env.escrow_auth(&nf, tag);
    let [esc_src, esc_dst, fee_account] = [0u8, 1, 2].map(|i| Address::new_from_array([tag + i; 32]));
    create_token_account(&mut env.svm, esc_src, t22, mint, esc_auth, 0, true);
    create_token_account(&mut env.svm, esc_dst, env.spl_id, env.usdc_mint, esc_auth, 0, false);
    create_token_account(&mut env.svm, fee_account, t22, mint, me, 0, true);
    // 0 = the ticket's source escrow, 1 = the vault's own token account, 2 = an ordinary account.
    let fee = fee.map(|(f, to)| (f, [esc_src, env.t22_vault_ata, fee_account][to as usize]));
    let (relayer_fee, fee_ata) = (fee.map_or(0, |f| f.0), fee.map(|f| f.1));
    let router_accs = vec![AccountMeta::new_readonly(esc_auth, false), AccountMeta::new(esc_src, false)];
    let rec = encode_defi_rec_bundle(&bundle);
    let (ix_hash, accs_hash) = hash_router_spec(&[1], &router_accs);
    let flags = TKT_FLAG_PROOF_IN_ACC | TKT_FLAG_AUTO_CLOSE_PROOF | TKT_FLAG_REFUND_LEFTOVER;
    let swap_in = amount - relayer_fee;
    let ctx = compute_ticket_open_ctx(
        &pid, env.epoch, SUITE_1IN_UNION, flags, 2, u32::MAX, swap_in, relayer_fee, 1, expiry, &env.t22_vault, &env.usdc_vault, &esc_src, &esc_dst,
        &rec, fee_ata.as_ref(), &MOCK_ROUTER_ID, &ix_hash, &accs_hash, None, None, &bundle.escrow_salt, &bundle.cancel_hash(),
    ).unwrap();
    let (forest, _) = sync_forest(&env.svm, &pid, env.epoch);
    let (proof, _) = prove_audren_proof(
        HostSha256,
        &AudrenSpendWitness {
            suite_id: SUITE_1IN_UNION, domain_ctx: ctx.to_vec(), forest_roots: forest.forest_roots(), forest_base_pos: forest.forest_base_pos(),
            in1: forest.witness_for(env.holder.spend_sk(), env.holder.nk(), rho, amount, asset, pos), in2: None,
            chg_owner_pk: [Kb::ZERO; 8], chg_rho: [Kb::ZERO; 8], chg_amount: 0, has_chg: false,
            bob_owner_pk: [Kb::ZERO; 8], bob_rho: [Kb::ZERO; 8], bob_amount: 0, has_bob: false,
            pub_total: amount, pub_asset: asset, rng_seed: [tag; 32], target_auth_cap: None,
        },
    )
    .expect("prove the spend of a Token-2022 note");
    let wit = env.imt.build_witness(&nf).unwrap();
    let (pbuf, tail) = upload_proof_chunks(&mut env.svm, &pid, &env.authority, 7_400 + tag as u64, &proof, 3_600, 2_500);
    let open = ix_open_defi_escrow(&OpenDefiEscrowParams {
        pid: &pid, payer: &me, epoch: env.epoch, suite_id: SUITE_1IN_UNION, target_seq: u32::MAX, use_checkpoint: false,
        live_next_seq: env.next_seq(), live_nf_count: env.nf_count, nf1: nf, escrow_salt: bundle.escrow_salt,
        cancel_hash: bundle.cancel_hash(), imt_wit1: &wit, cm_chg: None, sb55: None,
        swap_in_amount: swap_in, relayer_fee, min_out: 1, expiry_slot: expiry, refund_leftover: true, n_router: 2,
        src_asset_id: asset, src_mint: &mint, src_tok_prog: &t22, escrow_src_ata: &esc_src, escrow_dst_ata: &esc_dst, dst_asset_id: env.usdc_asset,
        router_prog: &MOCK_ROUTER_ID, router_ix_hash: ix_hash, router_accs_hash: accs_hash, rec_bundle: rec, fee_ata: fee_ata.as_ref(), memo_page: None,
        proof_buf: Some((pbuf.as_ref().unwrap(), true)), proof_inline: &tail, bound_relayer: None,
    }).unwrap();
    let opened = env.send(vec![open]);
    if opened.is_ok() {
        env.note_spent(&nf);
    }
    let refund = ix_settle_defi_escrow(
        &pid, &me, env.epoch, &nf, &bundle.escrow_salt, asset, &mint, true, &t22, &esc_src, &esc_dst, env.usdc_asset, &env.usdc_mint, false, &env.spl_id,
        env.next_seq(), true, 0, None, SettleAction::RefundExpired,
    ).unwrap();
    (opened, SweepTicket { bundle, nf, esc_src, esc_dst, router_accs }, refund)
}

/// One unit of a token with a transfer fee is eaten whole on its way back into the vault. The ticket closes without a note
/// instead of keeping three accounts' rent locked for good. An amount that only a raised fee eats waits for a better fee.
#[test]
fn litesvm_a_refund_the_transfer_fee_eats_whole_closes_only_for_one_unit() {
    let mut env = SweepEnv::new(UsdcVaultPolicy::default());
    let expiry = env.cur_slot + 50;
    let set_fee = |env: &mut SweepEnv, bps: u16| {
        let mut mint = env.svm.get_account(&env.t22_mint).unwrap();
        for off in [170 + 72 + 16, 170 + 90 + 16] {
            mint.data[off..off + 2].copy_from_slice(&bps.to_le_bytes());
        }
        env.svm.set_account(env.t22_mint, mint).unwrap();
        env.svm.expire_blockhash();
    };
    // 2 units leave the vault and 1 arrives in escrow; 1,000,000 leave and 975,000 arrive.
    let (opened, dust, dust_refund) = open_t22_ticket(&mut env, 2, None, 0x30, expiry);
    opened.expect("dust ticket");
    let (opened, large, _) = open_t22_ticket(&mut env, 1_000_000, None, 0x40, expiry);
    opened.expect("large ticket");
    assert_eq!((read_token_amount(&env.svm, &dust.esc_src), read_token_amount(&env.svm, &large.esc_src)), (1, 975_000));
    env.warp(51);

    let closed = |env: &SweepEnv, t: &SweepTicket| {
        [pda::defi_ticket_pda(&env.pid, env.epoch, &t.nf).0, t.esc_src, t.esc_dst].iter().all(|a| env.svm.get_account(a).is_none_or(|x| x.lamports == 0))
    };
    let leaves = env.next_seq();
    env.send_signed(&[], dust_refund).expect("a one-unit refund");
    assert!(closed(&env, &dust));
    assert_eq!(env.next_seq(), leaves, "no note for nothing");
    env.assert_tvl_matches_custody("after the one-unit refund");

    let refund = |env: &SweepEnv| {
        ix_settle_defi_escrow(
            &env.pid, &env.me(), env.epoch, &large.nf, &large.bundle.escrow_salt, env.t22_asset, &env.t22_mint, true, &env.t22_id, &large.esc_src, &large.esc_dst,
            env.usdc_asset, &env.usdc_mint, false, &env.spl_id, env.next_seq(), true, 0, None, SettleAction::RefundExpired,
        ).unwrap()
    };
    set_fee(&mut env, 10_000);
    let ix = refund(&env);
    assert_custom_err(env.send_signed(&[], ix), 7121, "a 100% fee must not burn the refund");
    set_fee(&mut env, 250);
    let ix = refund(&env);
    env.send_signed(&[], ix).expect("the refund lands once the fee is back");
    let net = SweepEnv::t22_fee(975_000);
    assert_eq!(env.last_leaves(1), vec![hash_note_u64(&large.bundle.ephem_pk, &large.bundle.refund_rho, net, env.t22_asset)]);
    assert!(closed(&env, &large));
    env.assert_tvl_matches_custody("after both refunds");
}

/// `0x0D` refuses a relayer fee that would be paid into the ticket's own escrow or back into the vault, as `0x05` does.
#[test]
fn litesvm_open_ticket_refuses_a_relayer_fee_to_its_own_escrow_or_vault() {
    let mut env = SweepEnv::new(UsdcVaultPolicy::default());
    let expiry = env.cur_slot + 50;
    for (to, tag) in [(0u8, 0x30u8), (1, 0x40)] {
        let (opened, _, _) = open_t22_ticket(&mut env, 1_000_000, Some((10_000, to)), tag, expiry);
        assert_custom_err(opened, 7125, "a relayer fee nobody could collect");
    }
    let (opened, ticket, _) = open_t22_ticket(&mut env, 1_000_000, Some((10_000, 2)), 0x50, expiry);
    opened.expect("a relayer fee to an ordinary account");
    assert_eq!(read_token_amount(&env.svm, &Address::new_from_array([0x52; 32])), SweepEnv::t22_fee(10_000));
    assert_eq!(read_token_amount(&env.svm, &ticket.esc_src), SweepEnv::t22_fee(990_000));
}

/// T23: the issuer of the destination token cannot hold the source funds. The refund lands when the destination escrow
/// account is frozen, and when the pool's own vault account for that token is frozen with tokens waiting on the escrow.
fn refund_with_frozen_destination(path: u8) {
    const NOTE: u64 = 30_000_000;
    let mut env = SweepEnv::new(UsdcVaultPolicy::default());
    for tag in 1u8..=3 {
        env.deposit_usdc(NOTE, tag).expect("USDC deposit");
    }
    let set_state = |env: &mut SweepEnv, acc: Address, state: u8| {
        let mut a = env.svm.get_account(&acc).unwrap();
        a.data[108] = state; // AccountState: 1 = Initialized, 2 = Frozen
        env.svm.set_account(acc, a).unwrap();
    };
    let expiry = env.cur_slot + 50;
    let frozen_escrow = env.open_ticket(0, 0xC1, 0x30, expiry, 7_201);
    let frozen_vault = env.open_ticket(1, 0xC2, 0x40, expiry, 7_202);
    let untouched = env.open_ticket(2, 0xC3, 0x50, expiry, 7_203);
    let donate = token_transfer_checked(env.t22_id, env.donor_t22, env.t22_mint, frozen_vault.esc_dst, env.me(), 1_000_000, 6);
    env.send(vec![donate]).expect("tokens on the destination escrow");
    set_state(&mut env, frozen_escrow.esc_dst, 2);
    env.warp(51);

    let check = |env: &mut SweepEnv, ticket: &SweepTicket, note: usize, label: &str| {
        let refund = env.settle_ix(ticket, note, false);
        env.send_signed(&[], refund).unwrap_or_else(|e| panic!("{label}: {e}"));
        assert_eq!(env.last_leaves(1), vec![env.refund_note(ticket, NOTE)], "{label}: the owner's note");
        assert_eq!(token_amount_or_zero(&env.svm, &ticket.esc_src), 0, "{label}");
        let ticket_pda = pda::defi_ticket_pda(&env.pid, env.epoch, &ticket.nf).0;
        assert!(env.svm.get_account(&ticket_pda).is_none_or(|a| a.lamports == 0), "{label}: the ticket is closed, so it pays once");
        env.assert_tvl_matches_custody(label);
    };
    if path == 1 {
        check(&mut env, &frozen_escrow, 0, "frozen destination escrow");
    }
    if path == 2 {
        let vault_ata = env.t22_vault_ata;
        set_state(&mut env, vault_ata, 2);
        check(&mut env, &frozen_vault, 1, "frozen destination vault account");
        // With nothing to sweep, a frozen vault account does not matter and the escrow account still closes.
        check(&mut env, &untouched, 2, "frozen vault account, empty escrow");
        assert_eq!(env.svm.get_account(&untouched.esc_dst).map_or(0, |a| a.lamports), 0);
    }
}

#[test]
fn litesvm_frozen_destination_escrow_does_not_block_the_refund() {
    refund_with_frozen_destination(1);
}

#[test]
fn litesvm_frozen_destination_vault_account_does_not_block_the_refund() {
    refund_with_frozen_destination(2);
}

/// A native SOL pool with one holder, for payouts to Cards.
fn sol_pool_env() -> GuardEnv {
    let (svm, pid, authority, guardian) = setup_env();
    let sol_asset = native_sol_asset_id();
    let mut env = GuardEnv {
        svm, pid, relayer: authority, epoch: 0,
        sol_vault: pda::asset_vault_pda(&pid, 0, sol_asset).0,
        forest: RedundantForestClient::new(), imt: ImtClient::new(), nf_count: 0, proof_nonce: 0,
    };
    env.svm.warp_to_slot(100);
    let me = env.relayer.pubkey();
    let relayer = env.relayer.insecure_clone();
    send_ixs(&mut env.svm, &relayer, &[], vec![
        ix_init_masp_epoch(&pid, &me, 0, 100, 10, &guardian.pubkey(), &CLUSTER).unwrap(),
        ix_init_leaf_page(&pid, &me, 0, 0),
        ix_register_asset_vault(&pid, &me, 0, ASSET_NATIVE_SOL, AssetRef::NATIVE_SOL, None, false, true, 1, 0, 0, 0, 0, None).unwrap(),
    ]).expect("epoch + SOL vault");
    env
}

fn sol_transfer(from: &Address, to: &Address, lamports: u64) -> Instruction {
    let mut data = vec![2u8, 0, 0, 0];
    data.extend_from_slice(&lamports.to_le_bytes());
    Instruction::new_with_bytes(
        Address::new_from_array(SYSTEM_PROGRAM_ID), &data, vec![AccountMeta::new(*from, true), AccountMeta::new(*to, false)],
    )
}

/// T24: anyone can close an idle SOL Card after its timeout. A private load that arrives after that reverts and leaves the
/// note unspent (`0x04` and `0x14`), a tap cannot pay a closed Card either, and SOL sent there by a plain transfer can be
/// swept by anyone, only to the Card's own `reclaim_dest`.
fn sol_sent_to_a_closed_card(path: u8) {
    let mut env = sol_pool_env();
    let (pid, relayer) = (env.pid, env.relayer.insecure_clone());
    let me = relayer.pubkey();
    let alice = AudrenWallet::from_seed([0xE0u8; 32]);
    let reclaim_dest = Address::new_from_array([0xE1u8; 32]);
    env.svm.airdrop(&reclaim_dest, SOL).unwrap();
    let load = env.deposit_sol(&relayer, &alice, 20 * SOL, 1);
    let two_a = env.deposit_sol(&relayer, &alice, 2 * SOL, 2);
    let two_b = env.deposit_sol(&relayer, &alice, 3 * SOL, 3);

    let open_card = |env: &mut GuardEnv, nonce: u64, inactivity: u64| {
        let card = test_card(&alice, nonce, ASSET_NATIVE_SOL, &[0u8; 32], reclaim_dest.as_array(), inactivity, 0);
        let (ix, card_pda, _) = ix_init_spending_card(
            &me, 0, &card.public(), true, None,
        ).unwrap();
        send_ixs(&mut env.svm, &relayer, &[], vec![ix, sol_transfer(&me, &card_pda, SOL)]).expect("open and fund a SOL Card");
        (card, card_pda)
    };
    let (idle, idle_pda) = open_card(&mut env, 0, 50);
    let (mut live, live_pda) = open_card(&mut env, 1, 0);

    // A stranger closes the idle Card just before the load lands.
    let stranger = Keypair::new();
    env.svm.airdrop(&stranger.pubkey(), SOL).unwrap();
    env.svm.warp_to_slot(200);
    env.svm.expire_blockhash();
    send_ixs(&mut env.svm, &stranger, &[], vec![
        ix_card_reclaim(&pid, &stranger.pubkey(), &idle_pda, ASSET_NATIVE_SOL, None, None, false, None, &reclaim_dest, None).unwrap(),
    ]).expect("permissionless timeout reclaim");
    let tomb = env.svm.get_account(&idle_pda).unwrap();
    assert_eq!((&tomb.data[..8], tomb.data.len()), (&MAGIC_CARD_CLOSED[..], 16));
    assert_eq!(env.lamports(&reclaim_dest), 2 * SOL + env.svm.minimum_balance_for_rent_exemption(CARD_ACCOUNT_SIZE) - tomb.lamports);

    if path == 1 {
        // 0x04
        let vault_before = env.counters();
        assert_custom_err(env.exit_sol(&alice, &load, &idle_pda), 7112, "0x04 payout to a closed Card");
        assert_eq!(env.counters(), vault_before, "nothing left the vault");
        env.svm.expire_blockhash();
        env.exit_sol(&alice, &load, &live_pda).expect("the same note, still unspent, loads a live Card");
    }
    if path == 2 {
        // 0x13 + 0x14
        let resumable = |env: &mut GuardEnv, recipient: &Address, nonce: u64| {
            let exit = env.start_two_note_exit(&alice, [&two_a, &two_b], recipient, nonce);
            let wits = exit.nfs.map(|nf| env.imt.build_witness(&nf).unwrap());
            env.finish_two_note_exit(&exit, [&wits[0], &wits[1]])
        };
        assert_custom_err(resumable(&mut env, &idle_pda, 9_101), 7112, "0x14 payout to a closed Card");
        let live_before = env.lamports(&live_pda);
        resumable(&mut env, &live_pda, 9_102).expect("0x14 pays a live Card with the same two notes");
        assert_eq!(env.lamports(&live_pda) - live_before, 5 * SOL);
    }
    if path == 3 {
        // 0x0F to a closed Card, and to another account of the program.
        let expiry = 250;
        for (leaf, recipient) in [(0u16, idle_pda), (1, env.sol_vault)] {
            let tap = live.sign_tap(
                &CardTap { leaf_idx: leaf, expiry_slot: expiry, recipient: recipient.as_array(), relayer: &[0; 32], amount: SOL, fee: 0, flags: 0 }, |_| Ok::<_, ()>(()),
            ).unwrap();
            let pay = ix_card_pay(&pid, &me, &live_pda, ASSET_NATIVE_SOL, None, None, false, None, &recipient, None, 0, leaf, SOL, 0, expiry, &tap).unwrap();
            assert_custom_err(send_ixs(&mut env.svm, &relayer, &[], vec![pay]), 7112, "tap to an account that cannot use the SOL");
        }
    }
    if path == 4 {
        // A plain transfer cannot be refused, so it can be swept.
        let sweep = |card: &SpendingCard| ix_card_sweep_closed(&stranger.pubkey(), &card.public());
        assert_custom_err(send_ixs(&mut env.svm, &stranger, &[], vec![sweep(&idle)]), 7111, "nothing to sweep");
        send_ixs(&mut env.svm, &relayer, &[], vec![sol_transfer(&me, &idle_pda, 7 * SOL)]).expect("late plain transfer");
        let mut redirected = sweep(&idle);
        redirected.accounts[2].pubkey = stranger.pubkey();
        assert_custom_err(send_ixs(&mut env.svm, &stranger, &[], vec![redirected]), 7103, "sweep to someone else");
        let mut other_terms = idle.public();
        other_terms.terms.inactivity_slots = 51;
        let mut wrong_timeout = ix_card_sweep_closed(&stranger.pubkey(), &other_terms);
        wrong_timeout.accounts[1].pubkey = idle_pda;
        assert_custom_err(send_ixs(&mut env.svm, &stranger, &[], vec![wrong_timeout]), 7103, "parameters of another Card");
        assert_custom_err(send_ixs(&mut env.svm, &stranger, &[], vec![sweep(&live)]), 7104, "sweep of a live Card");
        let before = env.lamports(&reclaim_dest);
        env.svm.expire_blockhash();
        send_ixs(&mut env.svm, &stranger, &[], vec![sweep(&idle)]).expect("anyone can sweep a closed Card");
        assert_eq!(env.lamports(&reclaim_dest) - before, 7 * SOL);
        assert_eq!(env.svm.get_account(&idle_pda).unwrap().data, tomb.data, "still closed");
        assert_eq!(env.lamports(&idle_pda), tomb.lamports, "and still rent-exempt");
    }
}

#[test]
fn litesvm_private_load_to_a_closed_card_reverts() {
    sol_sent_to_a_closed_card(1);
}

#[test]
fn litesvm_resumable_load_to_a_closed_card_reverts() {
    sol_sent_to_a_closed_card(2);
}

#[test]
fn litesvm_tap_to_a_closed_card_reverts() {
    sol_sent_to_a_closed_card(3);
}

#[test]
fn litesvm_sol_transferred_to_a_closed_card_is_swept_to_its_reclaim_dest() {
    sol_sent_to_a_closed_card(4);
}

const WSOL_MINT: Address = Address::from_str_const("So11111111111111111111111111111111111111112");
/// Token-2022 has a wrapped-SOL mint of its own.
const WSOL_2022_MINT: Address = Address::from_str_const("9pan9bMn5HatX4EJdBwg9VgCa7Uz5HL8N1m5D3NdXejP");

/// Creates a wrapped-SOL token account whose lamports exceed its rent and synced amount by `unsynced`.
fn create_wsol_account(svm: &mut LiteSVM, acc: Address, owner: Address, amount: u64, unsynced: u64) {
    create_wrapped_account(svm, (WSOL_MINT, Address::new_from_array(SPL_TOKEN_PROGRAM_ID)), acc, owner, amount, unsynced);
}

fn create_wrapped_account(svm: &mut LiteSVM, (mint, token_prog): (Address, Address), acc: Address, owner: Address, amount: u64, unsynced: u64) {
    create_token_account(svm, acc, token_prog, mint, owner, amount, false);
    let rent = svm.minimum_balance_for_rent_exemption(165);
    let mut a = svm.get_account(&acc).unwrap();
    a.data[109..113].copy_from_slice(&1u32.to_le_bytes());
    a.data[113..121].copy_from_slice(&rent.to_le_bytes());
    a.lamports = rent + amount + unsynced;
    svm.set_account(acc, a).unwrap();
}

/// T25: one lamport or one token unit from a stranger cannot stop a closing payment or a closing swap. It lands, the Card
/// stays open, and the remainder still goes to `reclaim_dest`. Without the remainder the Card closes as before.
fn dust_on_a_closing_card(native: bool, swap: bool) {
    let mut env = SweepEnv::new(UsdcVaultPolicy::default());
    let (pid, me) = (env.pid, env.me());
    let (usdc, spl) = (env.usdc_mint, env.spl_id);
    let rent = env.svm.minimum_balance_for_rent_exemption(CARD_ACCOUNT_SIZE);
    let expiry = env.cur_slot + 50;
    let [merchant, sol_reclaim, merchant_usdc, usdc_reclaim, swap_out] = [0x61u8, 0x62, 0x63, 0x64, 0x65].map(|b| Address::new_from_array([b; 32]));
    for acc in [merchant, sol_reclaim] {
        env.svm.airdrop(&acc, SOL).unwrap();
    }
    for acc in [merchant_usdc, usdc_reclaim] {
        create_token_account(&mut env.svm, acc, spl, usdc, me, 0, false);
    }
    create_token_account(&mut env.svm, swap_out, env.t22_id, env.t22_mint, me, 0, true);
    let is_closed = |env: &SweepEnv, card: &Address| env.svm.get_account(card).unwrap().data[..8] == MAGIC_CARD_CLOSED;
    let lamports = |env: &SweepEnv, a: &Address| env.svm.get_account(a).map_or(0, |x| x.lamports);

    for dust in [1u64, 0] {
        if native {
            // Native SOL tap.
            let mut card = test_card(&env.holder, dust, ASSET_NATIVE_SOL, &[0; 32], sol_reclaim.as_array(), 0, 0);
            let (init, card_pda, _) = ix_init_spending_card(
                &me, 0, &card.public(), true, None,
            ).unwrap();
            env.send(vec![init, sol_transfer(&me, &card_pda, SOL)]).expect("SOL Card");
            let tap = card.sign_tap(
                &CardTap { leaf_idx: 0, expiry_slot: expiry, recipient: merchant.as_array(), relayer: &[0; 32], amount: SOL, fee: 0, flags: CARD_FLAG_CLOSE_CARD }, |_| Ok::<_, ()>(()),
            ).unwrap();
            if dust > 0 {
                env.send(vec![sol_transfer(&me, &card_pda, dust)]).expect("dust");
            }
            let paid = lamports(&env, &merchant);
            env.send(vec![ix_card_pay(
                &pid, &me, &card_pda, ASSET_NATIVE_SOL, None, None, false, None, &merchant, None, CARD_FLAG_CLOSE_CARD, 0, SOL, 0, expiry, &tap,
            ).unwrap()]).unwrap_or_else(|e| panic!("closing SOL tap with {dust} lamports of dust: {e}"));
            assert_eq!(lamports(&env, &merchant) - paid, SOL);
            assert_eq!(is_closed(&env, &card_pda), dust == 0);
            if dust > 0 {
                assert_eq!(lamports(&env, &card_pda), rent + dust);
                let sig = card.sign_reclaim();
                env.send(vec![ix_card_reclaim(&pid, &me, &card_pda, ASSET_NATIVE_SOL, None, None, false, None, &sol_reclaim, Some(&sig)).unwrap()]).expect("reclaim");
                assert!(is_closed(&env, &card_pda));
            }
        } else {
            let nonce = 10 + 2 * dust + u64::from(swap);
            let mut card = test_card(&env.holder, nonce, ASSET_SPL_TOKEN, usdc.as_array(), usdc_reclaim.as_array(), 0, 0);
            let (init, card_pda, card_ata) = ix_init_spending_card(
                &me, 0, &card.public(), true, Some(&spl),
            ).unwrap();
            env.send(vec![init]).expect("USDC Card");
            env.donate_usdc(card_ata, 5_000_000);
            let ix = if swap {
                let accs = vec![
                    AccountMeta::new_readonly(card_pda, false), AccountMeta::new(card_ata, false),
                    AccountMeta::new(env.dex_usdc_vault, false), AccountMeta::new_readonly(env.dex_pool, false),
                    AccountMeta::new(env.dex_t22_vault, false), AccountMeta::new(swap_out, false),
                    AccountMeta::new_readonly(usdc, false), AccountMeta::new_readonly(env.t22_mint, false),
                    AccountMeta::new_readonly(spl, false), AccountMeta::new_readonly(env.t22_id, false),
                ];
                let route = SweepEnv::router_ix(5_000_000);
                let (ix_h, accs_h) = hash_router_spec(&route, &accs);
                let sig = card.sign_swap(
                    &CardSwap {
                        leaf_idx: 0, expiry_slot: expiry, dst_ata: swap_out.as_array(), router_prog: MOCK_ROUTER_ID.as_array(), bound_payer: &[0; 32],
                        max_in: 5_000_000, min_out: SweepEnv::MIN_OUT, flags: CARD_FLAG_CLOSE_CARD, router_ix_hash: &ix_h, router_accs_hash: &accs_h,
                    }, |_| Ok::<_, ()>(()),
                ).unwrap();
                ix_card_swap(
                    &pid, &me, &card_pda, &card_ata, &swap_out, &usdc, false, &spl, &env.t22_mint, &env.t22_id, &MOCK_ROUTER_ID, &accs,
                    CARD_FLAG_CLOSE_CARD, 0, 5_000_000, SweepEnv::MIN_OUT, expiry, &sig, &route,
                ).unwrap()
            } else {
                let tap = card.sign_tap(
                    &CardTap { leaf_idx: 0, expiry_slot: expiry, recipient: merchant_usdc.as_array(), relayer: &[0; 32], amount: 5_000_000, fee: 0, flags: CARD_FLAG_CLOSE_CARD }, |_| Ok::<_, ()>(()),
                ).unwrap();
                ix_card_pay(
                    &pid, &me, &card_pda, ASSET_SPL_TOKEN, Some(&card_ata), Some(&usdc), false, Some(&spl), &merchant_usdc, None,
                    CARD_FLAG_CLOSE_CARD, 0, 5_000_000, 0, expiry, &tap,
                ).unwrap()
            };
            if dust > 0 {
                env.donate_usdc(card_ata, dust);
            }
            env.send(vec![ix]).unwrap_or_else(|e| panic!("closing token action (swap: {swap}) with {dust} units of dust: {e}"));
            assert_eq!(is_closed(&env, &card_pda), dust == 0);
            assert_eq!(token_amount_or_zero(&env.svm, &card_ata), dust);
            if dust == 0 {
                assert_eq!(lamports(&env, &card_ata), 0, "the token account is closed too");
            }
        }
    }
    let landed = |here: bool, amount: u64| if here { 2 * amount } else { 0 };
    assert_eq!(read_token_amount(&env.svm, &merchant_usdc), landed(!native && !swap, 5_000_000));
    assert_eq!(read_token_amount(&env.svm, &swap_out), landed(swap, SweepEnv::t22_fee(SweepEnv::OUT_GROSS)));
}

#[test]
fn litesvm_dust_cannot_block_a_closing_sol_tap() {
    dust_on_a_closing_card(true, false);
}

#[test]
fn litesvm_dust_cannot_block_a_closing_token_tap() {
    dust_on_a_closing_card(false, false);
}

#[test]
fn litesvm_dust_cannot_block_a_closing_swap() {
    dust_on_a_closing_card(false, true);
}

/// T26: whoever submits a token Card's reclaim or closing tap gets back rent and nothing else. Wrapped SOL that nobody
/// synced is paid out as tokens, and stray SOL on the Card or its token account goes to the Card's `reclaim_dest`.
fn closing_a_token_card(path: u8) {
    let mut env = SweepEnv::new(UsdcVaultPolicy::default());
    create_spl_mint(&mut env.svm, WSOL_MINT, 9, None);
    let (pid, me, spl) = (env.pid, env.me(), env.spl_id);
    let rent = |env: &SweepEnv, len: usize| env.svm.minimum_balance_for_rent_exemption(len);
    let rent_back = rent(&env, CARD_ACCOUNT_SIZE) + rent(&env, 165) - rent(&env, 16);
    let lamports = |env: &SweepEnv, a: &Address| env.svm.get_account(a).map_or(0, |x| x.lamports);
    let stranger = Keypair::new();
    env.svm.airdrop(&stranger.pubkey(), SOL).unwrap();
    let (card_stray, ata_stray) = (3_000_000u64, 700_000_000u64);
    const FEE: u64 = 5_000;

    if path == 1 {
        for (nonce, mint) in [(0u64, WSOL_MINT), (1, env.usdc_mint)] {
            let wrapped = mint == WSOL_MINT;
            let dest = Address::new_from_array([0x71 + nonce as u8; 32]);
            if wrapped {
                create_wsol_account(&mut env.svm, dest, me, 0, 0);
            } else {
                create_token_account(&mut env.svm, dest, spl, mint, me, 0, false);
            }
            let card = test_card(&env.holder, nonce, ASSET_SPL_TOKEN, mint.as_array(), dest.as_array(), 10, 0);
            let (init, card_pda, card_ata) = ix_init_spending_card(
                &me, 0, &card.public(), true, Some(&spl),
            ).unwrap();
            env.send(vec![init, sol_transfer(&me, &card_pda, card_stray), sol_transfer(&me, &card_ata, ata_stray)]).expect("Card with stray SOL");
            env.warp(11);
            let (dest_before, stranger_before) = (lamports(&env, &dest), lamports(&env, &stranger.pubkey()));
            let reclaim = ix_card_reclaim(
                &pid, &stranger.pubkey(), &card_pda, ASSET_SPL_TOKEN, Some(&card_ata), Some(&mint), false, Some(&spl), &dest, None,
            ).unwrap();
            send_ixs(&mut env.svm, &stranger, &[], vec![reclaim]).expect("timeout reclaim by a stranger");
            assert_eq!(lamports(&env, &stranger.pubkey()) + FEE - stranger_before, rent_back, "{mint}: the submitter gets rent only");
            assert_eq!(lamports(&env, &dest) - dest_before, card_stray + ata_stray, "{mint}: everything else goes to reclaim_dest");
            assert_eq!(read_token_amount(&env.svm, &dest), if wrapped { ata_stray } else { 0 });
            assert_eq!((lamports(&env, &card_ata), lamports(&env, &card_pda)), (0, rent(&env, 16)));
        }
    }
    if path == 2 {
        // A closing tap for the whole balance closes the Card, also when a stranger sent SOL to it or to its token account.
        // That SOL waits on the closed Card, from where only `reclaim_dest` can receive it.
        let dest = Address::new_from_array([0x71; 32]);
        let merchant = Address::new_from_array([0x7F; 32]);
        for acc in [dest, merchant] {
            create_wsol_account(&mut env.svm, acc, me, 0, 0);
        }
        let expiry = env.cur_slot + 50;
        let mut card = test_card(&env.holder, 7, ASSET_SPL_TOKEN, WSOL_MINT.as_array(), dest.as_array(), 0, 0);
        let (init, card_pda, card_ata) = ix_init_spending_card(
            &me, 0, &card.public(), true, Some(&spl),
        ).unwrap();
        let sync = Instruction::new_with_bytes(spl, &[17], vec![AccountMeta::new(card_ata, false)]);
        env.send(vec![init, sol_transfer(&me, &card_ata, SOL), sync]).expect("wrapped SOL Card");
        let mut tap = |env: &mut SweepEnv, leaf: u16, amount: u64| {
            let sig = card.sign_tap(
                &CardTap { leaf_idx: leaf, expiry_slot: expiry, recipient: merchant.as_array(), relayer: &[0; 32], amount, fee: 0, flags: CARD_FLAG_CLOSE_CARD }, |_| Ok::<_, ()>(()),
            ).unwrap();
            let mut ix = ix_card_pay(
                &pid, &me, &card_pda, ASSET_SPL_TOKEN, Some(&card_ata), Some(&WSOL_MINT), false, Some(&spl), &merchant, None,
                CARD_FLAG_CLOSE_CARD, leaf, amount, 0, expiry, &sig,
            ).unwrap();
            ix.accounts[0].pubkey = stranger.pubkey();
            let before = env.svm.get_account(&stranger.pubkey()).unwrap().lamports;
            send_ixs(&mut env.svm, &stranger, &[], vec![ix]).expect("closing tap");
            env.svm.get_account(&stranger.pubkey()).unwrap().lamports + FEE - before
        };
        env.send(vec![sol_transfer(&me, &card_ata, 1_000_000), sol_transfer(&me, &card_pda, card_stray)]).expect("stray SOL");
        assert_eq!(tap(&mut env, 0, SOL), rent_back, "rent only");
        assert_eq!((lamports(&env, &card_ata), lamports(&env, &card_pda)), (0, rent(&env, 16) + card_stray + 1_000_000));
        let before = lamports(&env, &dest);
        env.send(vec![ix_card_sweep_closed(&me, &card.public())]).expect("sweep the closed token Card");
        assert_eq!(lamports(&env, &dest) - before, card_stray + 1_000_000);
    }
}

#[test]
fn litesvm_reclaiming_a_token_card_pays_the_submitter_only_rent() {
    closing_a_token_card(1);
}

#[test]
fn litesvm_closing_tap_pays_the_submitter_only_rent() {
    closing_a_token_card(2);
}

/// Sets the cluster's rent, in lamports per byte. Solana lowers it in steps and may raise it again.
fn set_rent(svm: &mut LiteSVM, lamports_per_byte: u64) {
    let rent = Address::from_str_const("SysvarRent111111111111111111111111111111111");
    let mut a = svm.get_account(&rent).unwrap();
    a.data[0..8].copy_from_slice(&lamports_per_byte.to_le_bytes());
    svm.set_account(rent, a).unwrap();
    svm.expire_blockhash();
}

struct TestCard {
    card: audren_client::SpendingCard,
    pda: Address,
    ata: Address,
    kind: u8,
    mint: Address,
    prog: Address,
    dest: Address,
}

impl TestCard {
    fn open(env: &mut SweepEnv, nonce: u64, kind: u8, mint: Address, prog: Address, dest: Address, inactivity: u64) -> Self {
        let me = env.me();
        let sol = kind == ASSET_NATIVE_SOL;
        let mint_key = if sol { [0; 32] } else { *mint.as_array() };
        let card = test_card(&env.holder, nonce, kind, &mint_key, dest.as_array(), inactivity, 0);
        let (init, pda, ata) = ix_init_spending_card(
            &me, 0, &card.public(), true, (!sol).then_some(&prog),
        ).unwrap();
        env.send(vec![init]).expect("open the Card");
        Self { card, pda, ata, kind, mint, prog, dest }
    }

    fn closing_tap(&mut self, env: &SweepEnv, payer: &Address, to: Address, amount: u64) -> Instruction {
        let expiry = env.cur_slot + 1_000;
        let sig = self.card.sign_tap(
            &CardTap { leaf_idx: 0, expiry_slot: expiry, recipient: to.as_array(), relayer: &[0; 32], amount, fee: 0, flags: CARD_FLAG_CLOSE_CARD }, |_| Ok::<_, ()>(()),
        ).unwrap();
        let sol = self.kind == ASSET_NATIVE_SOL;
        ix_card_pay(
            &env.pid, payer, &self.pda, self.kind, (!sol).then_some(&self.ata), (!sol).then_some(&self.mint), false, (!sol).then_some(&self.prog),
            &to, None, CARD_FLAG_CLOSE_CARD, 0, amount, 0, expiry, &sig,
        ).unwrap()
    }

    fn reclaim(&self, env: &SweepEnv, payer: &Address, cold: bool) -> Instruction {
        let sig = cold.then(|| self.card.sign_reclaim());
        let sol = self.kind == ASSET_NATIVE_SOL;
        ix_card_reclaim(
            &env.pid, payer, &self.pda, self.kind, (!sol).then_some(&self.ata), (!sol).then_some(&self.mint), false, (!sol).then_some(&self.prog),
            &self.dest, sig.as_ref(),
        ).unwrap()
    }

    fn is_closed(&self, env: &SweepEnv) -> bool {
        env.svm.get_account(&self.pda).unwrap().data[..8] == MAGIC_CARD_CLOSED
    }
}

/// T26b: a change of Solana's rent between opening and closing a Card neither blocks it nor moves its SOL to the submitter.
#[test]
fn litesvm_a_rent_change_neither_blocks_nor_misdirects_a_closing_card() {
    let lamports = |env: &SweepEnv, a: &Address| env.svm.get_account(a).map_or(0, |x| x.lamports);
    const FEE: u64 = 5_000;
    for (from, to) in [(5_080u64, 6_960u64), (696, 6_960), (6_960, 5_080), (6_960, 696)] {
        for token_2022 in [false, true] {
            let mut env = SweepEnv::new(UsdcVaultPolicy::default());
            create_spl_mint(&mut env.svm, WSOL_MINT, 9, None);
            let mut mint_2022 = env.svm.get_account(&WSOL_MINT).unwrap();
            mint_2022.owner = env.t22_id;
            env.svm.set_account(WSOL_2022_MINT, mint_2022).unwrap();
            let (kind, mint, prog) =
                if token_2022 { (ASSET_TOKEN_2022, WSOL_2022_MINT, env.t22_id) } else { (ASSET_SPL_TOKEN, WSOL_MINT, env.spl_id) };
            set_rent(&mut env.svm, from);
            let me = env.me();
            let [dest, merchant, out, dex_wsol] = [0x71u8, 0x72, 0x73, 0x74].map(|b| Address::new_from_array([b; 32]));
            for acc in [dest, merchant] {
                create_wrapped_account(&mut env.svm, (mint, prog), acc, me, 0, 0);
            }
            let dex_pool = env.dex_pool;
            create_wsol_account(&mut env.svm, out, me, 0, 0);
            create_wsol_account(&mut env.svm, dex_wsol, dex_pool, 10 * SOL, 0);
            let sync = |acc: Address| Instruction::new_with_bytes(prog, &[17], vec![AccountMeta::new(acc, false)]);
            let mut tapped = TestCard::open(&mut env, 1, kind, mint, prog, dest, 0);
            let timed_out = TestCard::open(&mut env, 2, kind, mint, prog, dest, 10);
            for acc in [tapped.ata, timed_out.ata] {
                env.send(vec![sol_transfer(&me, &acc, SOL), sync(acc)]).expect("load");
            }
            let (usdc, spl, usdc_reclaim) = (env.usdc_mint, env.spl_id, env.holder_usdc);
            let mut swapper = TestCard::open(&mut env, 3, ASSET_SPL_TOKEN, usdc, spl, usdc_reclaim, 0);
            env.donate_usdc(swapper.ata, 5_000_000);
            set_rent(&mut env.svm, to);
            let label = format!("rent {from} -> {to}, Token-2022: {token_2022}");

            let ix = tapped.closing_tap(&env, &me, merchant, SOL);
            env.send(vec![ix]).unwrap_or_else(|e| panic!("{label}: closing tap: {e}"));
            assert_eq!(read_token_amount(&env.svm, &merchant), SOL, "{label}");
            assert!(tapped.is_closed(&env), "{label}: a tap for the whole balance closes the Card");

            env.warp(11);
            let stranger = Keypair::new();
            env.svm.airdrop(&stranger.pubkey(), SOL).unwrap();
            let (stranger_before, rent_paid) =
                (lamports(&env, &stranger.pubkey()), lamports(&env, &timed_out.pda) + lamports(&env, &timed_out.ata) - SOL);
            let ix = timed_out.reclaim(&env, &stranger.pubkey(), false);
            send_ixs(&mut env.svm, &stranger, &[], vec![ix]).unwrap_or_else(|e| panic!("{label}: timeout reclaim: {e}"));
            assert!(read_token_amount(&env.svm, &dest) >= SOL, "{label}: the holder gets the whole balance");
            assert!(lamports(&env, &stranger.pubkey()) + FEE - stranger_before <= rent_paid, "{label}: the submitter gets rent only");

            // A swap that pays into an empty wrapped-SOL account of the holder, opened before the change.
            let accs = vec![
                AccountMeta::new_readonly(swapper.pda, false), AccountMeta::new(swapper.ata, false), AccountMeta::new(env.dex_usdc_vault, false),
                AccountMeta::new_readonly(env.dex_pool, false), AccountMeta::new(dex_wsol, false), AccountMeta::new(out, false),
                AccountMeta::new_readonly(usdc, false), AccountMeta::new_readonly(WSOL_MINT, false),
                AccountMeta::new_readonly(spl, false), AccountMeta::new_readonly(spl, false),
            ];
            let mut route = vec![1u8];
            route.extend_from_slice(&1_000_000u64.to_le_bytes());
            route.extend_from_slice(&SOL.to_le_bytes());
            route.extend_from_slice(&[6, 9]);
            let (ix_h, accs_h) = hash_router_spec(&route, &accs);
            let expiry = env.cur_slot + 50;
            let sig = swapper.card.sign_swap(
                &CardSwap {
                    leaf_idx: 0, expiry_slot: expiry, dst_ata: out.as_array(), router_prog: MOCK_ROUTER_ID.as_array(), bound_payer: &[0; 32],
                    max_in: 1_000_000, min_out: SOL, flags: 0, router_ix_hash: &ix_h, router_accs_hash: &accs_h,
                }, |_| Ok::<_, ()>(()),
            ).unwrap();
            let swap = ix_card_swap(
                &env.pid, &me, &swapper.pda, &swapper.ata, &out, &usdc, false, &spl, &WSOL_MINT, &spl, &MOCK_ROUTER_ID, &accs, 0, 0, 1_000_000, SOL,
                expiry, &sig, &route,
            ).unwrap();
            env.send(vec![swap]).unwrap_or_else(|e| panic!("{label}: swap into wrapped SOL: {e}"));
            assert!(read_token_amount(&env.svm, &out) >= SOL, "{label}");
        }
    }

    // A SOL Card whose lamports are below the new rent: a close-only tap must not hand its SOL to the submitter.
    let mut env = SweepEnv::new(UsdcVaultPolicy::default());
    let (me, spl) = (env.me(), env.spl_id);
    let dest = Address::new_from_array([0x71; 32]);
    env.svm.airdrop(&dest, SOL).unwrap();
    set_rent(&mut env.svm, 696);
    let mut card = TestCard::open(&mut env, 1, ASSET_NATIVE_SOL, Address::new_from_array([0; 32]), spl, dest, 0);
    env.send(vec![sol_transfer(&me, &card.pda, 2_500_000)]).unwrap();
    set_rent(&mut env.svm, 6_960);
    let before = lamports(&env, &me);
    let ix = card.closing_tap(&env, &me, me, 0);
    env.send(vec![ix]).expect("close-only tap");
    assert!(!card.is_closed(&env));
    assert_eq!(lamports(&env, &me) + FEE, before, "the submitter gets nothing");
    let ix = card.reclaim(&env, &me, true);
    env.send(vec![ix]).expect("reclaim");
    // All it held, less today's rent of the 16-byte account that marks a closed Card.
    assert!(card.is_closed(&env));
    assert_eq!(lamports(&env, &dest), SOL + (CARD_ACCOUNT_SIZE as u64 + 128) * 696 + 2_500_000 - (16 + 128) * 6_960, "the SOL goes to reclaim_dest");
}

/// T26c: neither one stray lamport nor a fee-only Token-2022 transfer from a stranger stops a Card from closing.
#[test]
fn litesvm_dust_cannot_block_the_reclaim_of_an_empty_card_or_a_fee_mint_close() {
    let lamports = |env: &SweepEnv, a: &Address| env.svm.get_account(a).map_or(0, |x| x.lamports);
    for stray in [1u64, 5_000_000] {
        let mut env = SweepEnv::new(UsdcVaultPolicy::default());
        let (me, spl, usdc) = (env.me(), env.spl_id, env.usdc_mint);
        let dest = Address::new_from_array([0x71; 32]);
        create_token_account(&mut env.svm, dest, spl, usdc, me, 0, false);
        let card = TestCard::open(&mut env, 1, ASSET_SPL_TOKEN, usdc, spl, dest, 0);
        let close_dest = vec![AccountMeta::new(dest, false), AccountMeta::new(me, false), AccountMeta::new_readonly(me, true)];
        env.send(vec![Instruction::new_with_bytes(spl, &[9], close_dest)]).expect("the holder closes the empty reclaim account");
        env.send(vec![sol_transfer(&me, &card.pda, stray)]).unwrap();
        let ix = card.reclaim(&env, &me, true);
        env.send(vec![ix]).unwrap_or_else(|e| panic!("reclaim with {stray} stray lamports: {e}"));
        assert!(card.is_closed(&env));
        let small = stray == 1;
        assert_eq!(lamports(&env, &card.pda), env.svm.minimum_balance_for_rent_exemption(16) + if small { stray } else { 0 });
        assert_eq!(lamports(&env, &dest), if small { 0 } else { stray });
    }

    let mut env = SweepEnv::new(UsdcVaultPolicy::default());
    let (me, t22, mint, donor) = (env.me(), env.t22_id, env.t22_mint, env.donor_t22);
    let [dest, merchant] = [0x71u8, 0x72].map(|b| Address::new_from_array([b; 32]));
    for acc in [dest, merchant] {
        create_token_account(&mut env.svm, acc, t22, mint, me, 0, true);
    }
    let mut card = TestCard::open(&mut env, 1, ASSET_TOKEN_2022, mint, t22, dest, 0);
    env.send(vec![token_transfer_checked(t22, donor, mint, card.ata, me, 5_000_000, 6)]).unwrap();
    let harvest = Instruction::new_with_bytes(t22, &[26, 4], vec![AccountMeta::new(mint, false), AccountMeta::new(card.ata, false)]);
    env.send(vec![harvest]).unwrap();
    let balance = read_token_amount(&env.svm, &card.ata);
    // One unit whose whole value is the fee: the balance does not change, but a fee is withheld again.
    env.send(vec![token_transfer_checked(t22, donor, mint, card.ata, me, 1, 6)]).unwrap();
    assert_eq!(read_token_amount(&env.svm, &card.ata), balance);
    let ix = card.closing_tap(&env, &me, merchant, balance);
    env.send(vec![ix]).expect("closing tap after fee-only dust");
    assert!(card.is_closed(&env));

    // The same for a swap of the whole balance. The withheld fee goes to the mint, which therefore has to be writable.
    let (spl, usdc) = (env.spl_id, env.usdc_mint);
    let out = Address::new_from_array([0x73; 32]);
    create_token_account(&mut env.svm, out, spl, usdc, me, 0, false);
    let mut card = TestCard::open(&mut env, 2, ASSET_TOKEN_2022, mint, t22, dest, 0);
    env.send(vec![token_transfer_checked(t22, donor, mint, card.ata, me, 5_000_000, 6)]).unwrap();
    let balance = read_token_amount(&env.svm, &card.ata);
    let listed = [
        AccountMeta::new_readonly(card.pda, false), AccountMeta::new(card.ata, false), AccountMeta::new(env.dex_t22_vault, false),
        AccountMeta::new_readonly(env.dex_pool, false), AccountMeta::new(env.dex_usdc_vault, false), AccountMeta::new(out, false),
        AccountMeta::new_readonly(mint, false), AccountMeta::new_readonly(usdc, false),
        AccountMeta::new_readonly(t22, false), AccountMeta::new_readonly(spl, false),
    ];
    let route = [&[1u8][..], &balance.to_le_bytes(), &1_000_000u64.to_le_bytes(), &[6, 6]].concat();
    let expiry = env.cur_slot + 50;
    let (pid, flags) = (env.pid, CARD_FLAG_CLOSE_CARD);
    let mut swap = |leaf_idx: u16, outer_writable: &[Address]| {
        let accs = normalize_router_accounts_for_hash(&listed, outer_writable, Some(&card.pda));
        let (ix_h, accs_h) = hash_router_spec(&route, &accs);
        let message = CardSwap {
            leaf_idx, expiry_slot: expiry, dst_ata: out.as_array(), router_prog: MOCK_ROUTER_ID.as_array(), bound_payer: &[0; 32],
            max_in: balance, min_out: 1_000_000, flags, router_ix_hash: &ix_h, router_accs_hash: &accs_h,
        };
        let sig = card.card.sign_swap(&message, |_| Ok::<_, ()>(())).unwrap();
        ix_card_swap(
            &pid, &me, &card.pda, &card.ata, &out, &mint, false, &t22, &usdc, &spl, &MOCK_ROUTER_ID, &accs, flags, leaf_idx, balance,
            1_000_000, expiry, &sig, &route,
        ).unwrap()
    };
    let without_mint = [me, card.pda, card.ata, out];
    let mut read_only = swap(0, &without_mint);
    read_only.accounts.iter_mut().filter(|a| a.pubkey == mint).for_each(|a| a.is_writable = false);
    let closing = swap(1, &[&without_mint[..], &[mint]].concat());
    assert_custom_err(env.send(vec![read_only]), 7119, "a withheld fee and a read-only mint");
    env.send(vec![closing]).expect("closing swap with a withheld fee");
    assert_eq!(read_token_amount(&env.svm, &out), 1_000_000);
    assert!(card.is_closed(&env));
}

/// T27: a hostile router gains nothing from the output account of a Card swap. An account that belongs to the Card itself
/// is refused before the router runs, and SOL that already sat on a wrapped-SOL account counts neither as swap output nor
/// as extra input.
fn hostile_card_swap_output(path: u8) {
    let mut env = SweepEnv::new(UsdcVaultPolicy::default());
    create_spl_mint(&mut env.svm, WSOL_MINT, 9, None);
    let (pid, me, spl, usdc) = (env.pid, env.me(), env.spl_id, env.usdc_mint);
    let [usdc_reclaim, own_out, wsol_out, dex_wsol, wsol_reclaim] = [0x81u8, 0x82, 0x83, 0x84, 0x85].map(|b| Address::new_from_array([b; 32]));
    let attacker = Address::new_from_array([0x8F; 32]);
    env.svm.airdrop(&attacker, SOL).unwrap();
    create_token_account(&mut env.svm, usdc_reclaim, spl, usdc, me, 0, false);
    create_wsol_account(&mut env.svm, wsol_out, me, 0, 0);
    create_wsol_account(&mut env.svm, wsol_reclaim, me, 0, 0);
    let dex_pool = env.dex_pool;
    create_wsol_account(&mut env.svm, dex_wsol, dex_pool, 10 * SOL, 0);
    let set_mode = |env: &mut SweepEnv, mode: u8| {
        let mut pool = env.svm.get_account(&env.dex_pool).unwrap();
        pool.data[1] = mode;
        env.svm.set_account(env.dex_pool, pool).unwrap();
        env.svm.expire_blockhash();
    };
    let expiry = env.cur_slot + 50;
    let mut card = test_card(&env.holder, 0, ASSET_SPL_TOKEN, usdc.as_array(), usdc_reclaim.as_array(), 0, 0);
    let (init, card_pda, card_ata) = ix_init_spending_card(
        &me, 0, &card.public(), true, Some(&spl),
    ).unwrap();
    env.send(vec![init]).expect("USDC Card");
    env.donate_usdc(card_ata, 5_000_000);
    create_token_account(&mut env.svm, own_out, env.t22_id, env.t22_mint, card_pda, 0, true);

    let mut swap = |leaf: u16, out: Address, out_mint: Address, out_prog: Address, dex_out: Address, amount: u64| {
        let accs = vec![
            AccountMeta::new_readonly(card_pda, false), AccountMeta::new(card_ata, false),
            AccountMeta::new(env.dex_usdc_vault, false), AccountMeta::new_readonly(env.dex_pool, false),
            AccountMeta::new(dex_out, false), AccountMeta::new(out, false),
            AccountMeta::new_readonly(usdc, false), AccountMeta::new_readonly(out_mint, false),
            AccountMeta::new_readonly(spl, false), AccountMeta::new_readonly(out_prog, false),
            AccountMeta::new(attacker, false),
        ];
        let mut route = vec![1u8];
        route.extend_from_slice(&1_000_000u64.to_le_bytes());
        route.extend_from_slice(&amount.to_le_bytes());
        route.extend_from_slice(&[6, if out_mint == WSOL_MINT { 9 } else { 6 }]);
        let (ix_h, accs_h) = hash_router_spec(&route, &accs);
        let min_out = amount * 9 / 10;
        let sig = card.sign_swap(
            &CardSwap {
                leaf_idx: leaf, expiry_slot: expiry, dst_ata: out.as_array(), router_prog: MOCK_ROUTER_ID.as_array(), bound_payer: &[0; 32],
                max_in: 1_000_000, min_out, flags: 0, router_ix_hash: &ix_h, router_accs_hash: &accs_h,
            }, |_| Ok::<_, ()>(()),
        ).unwrap();
        ix_card_swap(
            &pid, &me, &card_pda, &card_ata, &out, &usdc, false, &spl, &out_mint, &out_prog, &MOCK_ROUTER_ID, &accs,
            0, leaf, 1_000_000, min_out, expiry, &sig, &route,
        ).unwrap()
    };
    let to_own_account = swap(0, own_out, env.t22_mint, env.t22_id, env.dex_t22_vault, 2_000_000);
    let to_wsol = swap(1, wsol_out, WSOL_MINT, spl, dex_wsol, SOL);

    if path == 1 {
        set_mode(&mut env, 2);
        assert_custom_err(env.send(vec![to_own_account.clone()]), 7125, "router that would take the Card's own output account");
        set_mode(&mut env, 0);
        assert_custom_err(env.send(vec![to_own_account]), 7125, "no Card instruction can spend such an account, so an honest router is refused too");
    }
    if path == 2 {
        // The holder's output account already received 1 SOL by plain transfer.
        env.send(vec![sol_transfer(&me, &wsol_out, SOL)]).expect("unsynced SOL on the output account");
        set_mode(&mut env, 6);
        assert_custom_err(env.send(vec![to_wsol.clone()]), 7124, "router that pays with the holder's own SOL");
        assert_eq!(read_token_amount(&env.svm, &card_ata), 5_000_000, "the input was not taken");
        set_mode(&mut env, 0);
        env.send(vec![to_wsol]).expect("honest router");
        assert_eq!(read_token_amount(&env.svm, &wsol_out), 2 * SOL, "1 SOL from the swap and the 1 SOL that was there");
    }
    if path == 3 || path == 4 {
        // The same on the input side: unsynced SOL on a wrapped-SOL Card does not raise what the router may take.
        let (kind, mint, prog) = if path == 3 { (ASSET_SPL_TOKEN, WSOL_MINT, spl) } else { (ASSET_TOKEN_2022, WSOL_2022_MINT, env.t22_id) };
        if path == 4 {
            let mut account = env.svm.get_account(&WSOL_MINT).unwrap();
            account.owner = prog;
            env.svm.set_account(mint, account).unwrap();
        }
        let [dex_wsol, wsol_reclaim] = [0x87u8, 0x88].map(|b| Address::new_from_array([b; 32]));
        create_wrapped_account(&mut env.svm, (mint, prog), dex_wsol, dex_pool, 10 * SOL, 0);
        create_wrapped_account(&mut env.svm, (mint, prog), wsol_reclaim, me, 0, 0);
        let mut card = test_card(&env.holder, 1, kind, mint.as_array(), wsol_reclaim.as_array(), 0, 0);
        let (init, card_pda, card_ata) = ix_init_spending_card(
            &me, 0, &card.public(), true, Some(&prog),
        ).unwrap();
        env.send(vec![init, sol_transfer(&me, &card_ata, 3 * SOL)]).expect("wrapped SOL Card, not synced");
        let t22_out = Address::new_from_array([0x86; 32]);
        create_token_account(&mut env.svm, t22_out, env.t22_id, env.t22_mint, me, 0, true);
        let accs = vec![
            AccountMeta::new_readonly(card_pda, false), AccountMeta::new(card_ata, false),
            AccountMeta::new(dex_wsol, false), AccountMeta::new_readonly(env.dex_pool, false),
            AccountMeta::new(env.dex_t22_vault, false), AccountMeta::new(t22_out, false),
            AccountMeta::new_readonly(mint, false), AccountMeta::new_readonly(env.t22_mint, false),
            AccountMeta::new_readonly(prog, false), AccountMeta::new_readonly(env.t22_id, false),
        ];
        let mut route = vec![1u8];
        route.extend_from_slice(&(2 * SOL).to_le_bytes());
        route.extend_from_slice(&2_000_000u64.to_le_bytes());
        route.extend_from_slice(&[9, 6]);
        let (ix_h, accs_h) = hash_router_spec(&route, &accs);
        for (leaf, max_in, code) in [(0u16, SOL, Some(7124)), (1, 2 * SOL, None)] {
            let sig = card.sign_swap(
                &CardSwap {
                    leaf_idx: leaf, expiry_slot: expiry, dst_ata: t22_out.as_array(), router_prog: MOCK_ROUTER_ID.as_array(), bound_payer: &[0; 32],
                    max_in, min_out: 1_000_000, flags: 0, router_ix_hash: &ix_h, router_accs_hash: &accs_h,
                }, |_| Ok::<_, ()>(()),
            ).unwrap();
            let ix = ix_card_swap(
                &pid, &me, &card_pda, &card_ata, &t22_out, &mint, false, &prog, &env.t22_mint, &env.t22_id, &MOCK_ROUTER_ID, &accs,
                0, leaf, max_in, 1_000_000, expiry, &sig, &route,
            ).unwrap();
            match code {
                Some(code) => assert_custom_err(env.send(vec![ix]), code, "router takes more than max_in"),
                None => { env.send(vec![ix]).expect("the synced balance is spendable up to max_in"); }
            }
        }
        assert_eq!(read_token_amount(&env.svm, &card_ata), SOL);
    }
}

#[test]
fn litesvm_card_swap_refuses_an_output_account_of_the_card() {
    hostile_card_swap_output(1);
}

#[test]
fn litesvm_card_swap_does_not_count_unsynced_sol_as_output() {
    hostile_card_swap_output(2);
}

#[test]
fn litesvm_card_swap_spends_unsynced_sol_only_up_to_max_in() {
    hostile_card_swap_output(3);
}

#[test]
fn litesvm_card_swap_spends_the_wrapped_sol_of_token_2022() {
    hostile_card_swap_output(4);
}

/// T28: a stranger who registers a vault first, with the neutral defaults, cannot keep the authority's controls off it.
/// The controls on new deposits apply at once. The outflow guard applies at once only while the vault is empty; after that
/// it limits people who are already in, and goes through the timelock. A configured vault cannot be changed this way.
fn authority_configures_a_raced_vault(path: u8) {
    let mut env = SweepEnv::new(UsdcVaultPolicy::default());
    let (pid, me, spl) = (env.pid, env.me(), env.spl_id);
    let stranger = Keypair::new();
    env.svm.airdrop(&stranger.pubkey(), SOL).unwrap();
    let attester = Address::new_from_array([0xAB; 32]);
    let register = |who: &Address, mint: &Address, guard: bool, min: u64, cap: u64, att: Option<&Address>| {
        let (out, single, win) = if guard { (40_000_000, 30_000_000, 100) } else { (0, 0, 0) };
        ix_register_asset_vault(&pid, who, 0, ASSET_SPL_TOKEN, token(mint, 6), Some(&spl), guard, true, min, out, single, win, cap, att).unwrap()
    };
    let vault_data = |env: &SweepEnv, mint: &Address| {
        env.svm.get_account(&pda::asset_vault_pda(&pid, 0, token(mint, 6).id()).0).unwrap().data
    };

    if path == 1 {
        // An empty vault takes the whole configuration, and is then the same as one the authority registered itself.
        let (raced, clean) = (Address::new_from_array([0xF5; 32]), Address::new_from_array([0xF6; 32]));
        for mint in [raced, clean] {
            create_spl_mint(&mut env.svm, mint, 6, None);
        }
        send_ixs(&mut env.svm, &stranger, &[], vec![register(&stranger.pubkey(), &raced, false, 1, 0, None)]).expect("permissionless 0x02");
        assert_custom_err(
            send_ixs(&mut env.svm, &stranger, &[], vec![register(&stranger.pubkey(), &raced, false, 1, 5, Some(&attester))]), 7137, "a stranger cannot configure it",
        );
        env.send(vec![register(&me, &raced, true, 7, 500, Some(&attester))]).expect("the authority configures the empty vault");
        env.send(vec![register(&me, &clean, true, 7, 500, Some(&attester))]).expect("the authority registers a vault itself");
        let (a, b) = (vault_data(&env, &raced), vault_data(&env, &clean));
        assert_eq!((a[24], a[25], &a[128..240]), (b[24], b[25], &b[128..240]));
        // It is not neutral any more: neither the authority nor anyone else can change it through 0x02.
        env.svm.expire_blockhash();
        assert_custom_err(env.send(vec![register(&me, &raced, true, 7, 501, Some(&attester))]), 7102, "second configuration");
        send_ixs(&mut env.svm, &stranger, &[], vec![register(&stranger.pubkey(), &raced, false, 1, 0, None)]).expect("neutral 0x02 is a no-op");
        assert_eq!(vault_data(&env, &raced), a);
    }
    if path == 2 {
        // A vault that already holds deposits (`usdc_mint`, neutral).
        env.deposit_usdc(1, 1).expect("a stranger's one-unit deposit");
        let usdc = env.usdc_mint;
        assert_custom_err(env.send(vec![register(&me, &usdc, true, 1, 500, Some(&attester))]), 7139, "an outflow guard waits for the timelock");
        env.send(vec![register(&me, &usdc, false, 7, 500, Some(&attester))]).expect("deposit controls apply at once");
        let d = vault_data(&env, &usdc);
        assert_eq!((d[24], u64::from_le_bytes(d[128..136].try_into().unwrap()), &d[208..240]), (0, 7, attester.as_ref()));
        assert_eq!(env.usdc().tracked_tvl, 1, "accounting is untouched");
        assert_custom_err(env.deposit_usdc(10, 2).map(|_| 0), 7148, "the next deposit needs the attester");
    }
}

#[test]
fn litesvm_authority_can_configure_an_empty_vault_that_a_stranger_registered() {
    authority_configures_a_raced_vault(1);
}

#[test]
fn litesvm_authority_can_restrict_deposits_on_a_raced_vault_that_holds_funds() {
    authority_configures_a_raced_vault(2);
}

/// T29: a router runs under the Card's signature during `0x12`. On a Token-2022 Card it could use that signature for more
/// than the swap: take SOL that sits on the token account, or make the account refuse every later load.
fn hostile_router_on_a_token2022_card(mode: u8, stray_sol: u64) {
    let mut env = SweepEnv::new(UsdcVaultPolicy::default());
    let (pid, me, spl, t22, usdc, t22_mint) = (env.pid, env.me(), env.spl_id, env.t22_id, env.usdc_mint, env.t22_mint);
    let [reclaim, out, attacker] = [0xC1u8, 0xC2, 0x9F].map(|b| Address::new_from_array([b; 32]));
    env.svm.airdrop(&attacker, SOL).unwrap();
    create_token_account(&mut env.svm, reclaim, t22, t22_mint, me, 0, true);
    create_token_account(&mut env.svm, out, spl, usdc, me, 0, false);
    let mut card = test_card(&env.holder, 0, ASSET_TOKEN_2022, t22_mint.as_array(), reclaim.as_array(), 0, 0);
    let (init, card_pda, card_ata) = ix_init_spending_card(
        &me, 0, &card.public(), true, Some(&t22),
    ).unwrap();
    let load = token_transfer_checked(t22, env.donor_t22, t22_mint, card_ata, me, 5_000_000, 6);
    env.send(vec![init, load.clone(), sol_transfer(&me, &card_ata, stray_sol)]).expect("Token-2022 Card with SOL on its token account");

    let accs = vec![
        AccountMeta::new_readonly(card_pda, false), AccountMeta::new(card_ata, false),
        AccountMeta::new(env.dex_t22_vault, false), AccountMeta::new_readonly(env.dex_pool, false),
        AccountMeta::new(env.dex_usdc_vault, false), AccountMeta::new(out, false),
        AccountMeta::new_readonly(t22_mint, false), AccountMeta::new_readonly(usdc, false),
        AccountMeta::new_readonly(t22, false), AccountMeta::new_readonly(spl, false),
        AccountMeta::new(attacker, false),
    ];
    let mut route = vec![1u8];
    route.extend_from_slice(&1_000_000u64.to_le_bytes());
    route.extend_from_slice(&900_000u64.to_le_bytes());
    route.extend_from_slice(&[6, 6]);
    let (ix_h, accs_h) = hash_router_spec(&route, &accs);
    let expiry = env.cur_slot + 50;
    let sig = card.sign_swap(
        &CardSwap {
            leaf_idx: 0, expiry_slot: expiry, dst_ata: out.as_array(), router_prog: MOCK_ROUTER_ID.as_array(), bound_payer: &[0; 32],
            max_in: 1_000_000, min_out: 900_000, flags: 0, router_ix_hash: &ix_h, router_accs_hash: &accs_h,
        }, |_| Ok::<_, ()>(()),
    ).unwrap();
    let swap = ix_card_swap(
        &pid, &me, &card_pda, &card_ata, &out, &t22_mint, false, &t22, &usdc, &spl, &MOCK_ROUTER_ID, &accs,
        0, 0, 1_000_000, 900_000, expiry, &sig, &route,
    ).unwrap();

    let set_mode = |env: &mut SweepEnv, mode: u8| {
        let mut pool = env.svm.get_account(&env.dex_pool).unwrap();
        pool.data[1] = mode;
        env.svm.set_account(env.dex_pool, pool).unwrap();
        env.svm.expire_blockhash();
    };
    let before = env.svm.get_account(&card_ata).unwrap();
    set_mode(&mut env, mode);
    assert_custom_err(env.send(vec![swap.clone()]), 7125, "router that uses the Card's signature for something else");
    assert_eq!(env.svm.get_account(&card_ata).unwrap(), before, "the Card's token account is untouched");
    assert_eq!(env.svm.get_account(&attacker).unwrap().lamports, SOL);

    // The refused swap used up nothing: the same signature works with an honest router, and the Card can be loaded again.
    set_mode(&mut env, 0);
    env.send(vec![swap]).expect("honest router");
    assert_eq!(read_token_amount(&env.svm, &out), 900_000);
    env.svm.expire_blockhash();
    env.send(vec![load]).expect("a later load");
    assert_eq!(env.svm.get_account(&card_ata).unwrap().lamports, before.lamports);
}

#[test]
fn litesvm_card_swap_router_cannot_take_sol_from_a_token2022_card() {
    hostile_router_on_a_token2022_card(7, 700_000_000);
}

#[test]
fn litesvm_card_swap_router_cannot_make_a_token2022_card_refuse_loads() {
    hostile_router_on_a_token2022_card(8, 1_000_000);
}

/// T30: turning a vault's outflow guard off and on again starts a new window. A window left from before would add its old
/// inflow to the new limit.
#[test]
fn litesvm_guard_that_is_turned_on_again_starts_a_new_window() {
    let mut env = SweepEnv::new(UsdcVaultPolicy {
        guard_enabled: true, max_out: 1_000_000_000, max_single: 1_000_000_000, win_slots: 1_000_000, tvl_cap: 0,
    });
    let (pid, me, epoch, vault) = (env.pid, env.me(), env.epoch, env.usdc_vault);
    // (guard_enabled, guard_max_outflow, window_start_slot, window_net_outflow, window_net_inflow)
    let guard = |env: &SweepEnv| {
        let d = env.svm.get_account(&vault).unwrap().data;
        let r = |o: usize| u64::from_le_bytes(d[o..o + 8].try_into().unwrap());
        (d[24], r(136), r(160), r(168), r(176))
    };
    let set_guard = |env: &mut SweepEnv, on: u8, max: u64| {
        let mut sub = vec![4u8];
        sub.extend_from_slice(vault.as_array());
        sub.push(on);
        for x in [1u64, max, max, 1_000_000, 0] {
            sub.extend_from_slice(&x.to_le_bytes());
        }
        sub.extend_from_slice(&[0u8; 32]);
        let hash = compute_timelock_hash(epoch, &sub);
        env.send(vec![ix_admin_control(&pid, &me, epoch, ADMIN_SCHEDULE_TIMELOCK, &hash, None).unwrap()]).expect("schedule");
        env.warp(200);
        env.send(vec![ix_admin_control(&pid, &me, epoch, ADMIN_EXECUTE_TIMELOCK, &sub, Some(&vault)).unwrap()]).expect("execute");
    };
    env.deposit_usdc(20_000_000, 1).unwrap();
    assert_eq!(guard(&env).4, 20_000_000, "the deposit counts in the first window");

    // New limits on a guard that stays on keep the running window.
    set_guard(&mut env, 1, 900_000_000);
    assert_eq!((guard(&env).0, guard(&env).1, guard(&env).4), (1, 900_000_000, 20_000_000));

    set_guard(&mut env, 0, 0);
    env.deposit_usdc(5_000_000, 2).unwrap();
    set_guard(&mut env, 1, 1_000_000);
    assert_eq!(guard(&env), (1, 1_000_000, 0, 0, 0));
}

/// T31: `audren-cpi` calls only the official program. An integrator's PDA signs these CPIs as a writable account, so a
/// helper that forwarded any address would hand that signature to whatever program the caller named. The `_attested`
/// helpers reach a vault whose attester has to co-sign.
#[test]
fn litesvm_cpi_helpers_call_only_audren_and_support_attested_vaults() {
    let mut env = SweepEnv::new(UsdcVaultPolicy::default());
    let (pid, me, epoch, usdc_asset) = (env.pid, env.me(), env.epoch, env.usdc_asset);
    let attester = Keypair::new();
    let deposit = |env: &SweepEnv, program: Address, tag: u8, memo: bool, attested: bool| {
        let (rho, _, vt, sb) = env.holder.seal_self_backup(2_000_000, usdc_asset, [tag; 12]).unwrap();
        let mut data = vec![if attested { 3u8 } else { 1 }];
        data.extend_from_slice(&2_000_000u64.to_le_bytes());
        data.extend_from_slice(&digest_to_bytes(&env.holder.owner_pk()));
        data.extend_from_slice(&digest_to_bytes(&rho));
        let mut accounts = vec![
            AccountMeta::new_readonly(program, false),
            AccountMeta::new(me, true),
            AccountMeta::new(pda::masp_pool_pda(&pid, epoch).0, false),
            AccountMeta::new(pda::root_hist_pda(&pid, epoch).0, false),
            AccountMeta::new(pda::pool_config_pda(&pid, epoch).0, false),
            AccountMeta::new(env.usdc_vault, false),
            AccountMeta::new_readonly(pda::vault_auth_pda(&pid, epoch, usdc_asset).0, false),
            AccountMeta::new_readonly(Address::new_from_array(SYSTEM_PROGRAM_ID), false),
            AccountMeta::new(env.holder_usdc, false),
            AccountMeta::new(env.usdc_vault_ata, false),
            AccountMeta::new_readonly(env.usdc_mint, false),
            AccountMeta::new_readonly(env.spl_id, false),
            AccountMeta::new(pda::leaf_page_pda(&pid, epoch, 0).0, false),
        ];
        if memo {
            data.extend_from_slice(&vt);
            data.extend_from_slice(&sb);
            accounts.push(AccountMeta::new(pda::memo_page_pda(&pid, epoch, 0).0, false));
        }
        if attested {
            accounts.push(AccountMeta::new_readonly(attester.pubkey(), true));
        }
        Instruction::new_with_bytes(MOCK_CPI_CALLER_ID, &data, accounts)
    };

    // Any other program is refused before it is called.
    let err = env.send(vec![deposit(&env, MOCK_ROUTER_ID, 1, true, false)]).expect_err("another program's address");
    assert!(err.contains("IncorrectProgramId"), "{err}");
    env.svm.expire_blockhash();
    env.send(vec![deposit(&env, pid, 1, true, false)]).expect("the official program");
    env.send(vec![deposit(&env, pid, 2, false, false)]).expect("without a memo");
    assert_eq!(read_token_amount(&env.svm, &env.usdc_vault_ata), 4_000_000);

    let vault = env.usdc_vault;
    env.set_attester(vault, attester.pubkey());
    let payer = env.authority.insecure_clone();
    assert_custom_err(env.send(vec![deposit(&env, pid, 3, true, false)]), 7148, "the plain helper has no attester");
    for (tag, memo) in [(4, true), (5, false)] {
        let ix = deposit(&env, pid, tag, memo, true);
        send_ixs(&mut env.svm, &payer, &[&attester], vec![ix]).expect("attested helper");
    }
    assert_eq!(read_token_amount(&env.svm, &env.usdc_vault_ata), 8_000_000);
}

/// A payment of a whole note leaves nothing over. It can still carry a change note of amount 0, whose backup lands in
/// the same transaction as the money and is bound to the proof: whoever relays it cannot alter one byte or drop it.
#[test]
fn litesvm_whole_note_payment_can_carry_an_empty_change_note_with_a_bound_backup() {
    let mut env = sol_pool_env();
    let relayer = env.relayer.insecure_clone();
    let (pid, me) = (env.pid, relayer.pubkey());
    send_ixs(&mut env.svm, &relayer, &[], vec![ix_init_compact_memo_page(&pid, &me, 0, 0)]).expect("memo page");
    let sol = native_sol_asset_id();
    let owner = AudrenWallet::from_seed([0x5a; 32]);
    let note = env.deposit_sol(&relayer, &owner, 1_000_000_000, 0x21);
    let recipient = Address::new_unique();

    let nonce = *b"twelve bytes";
    let (rho, cm, view_tag, backup) = owner.seal_self_backup(0, sol, nonce).unwrap();
    assert_eq!(backup[..12], nonce);
    let flags = SPEND_FLAG_PROOF_IN_ACC | SPEND_FLAG_AUTO_CLOSE_PROOF | SPEND_FLAG_HAS_CHG | SPEND_FLAG_HAS_SB55;
    let domain_ctx = compute_spend_ctx(
        &pid, 0, SUITE_1IN_UNION, flags, u32::MAX, note.amount, 0,
        Some(&recipient), None, Some(&env.sol_vault), Some((&view_tag, &backup)), None, None, None, None,
    ).unwrap();
    let (proof, public) = prove_audren_proof(
        HostSha256,
        &AudrenSpendWitness {
            suite_id: SUITE_1IN_UNION,
            domain_ctx: domain_ctx.to_vec(),
            forest_roots: env.forest.forest_roots(),
            forest_base_pos: env.forest.forest_base_pos(),
            in1: env.forest.witness_for(owner.spend_sk(), owner.nk(), note.rho, note.amount, sol, note.pos),
            in2: None,
            chg_owner_pk: owner.owner_pk(), chg_rho: rho, chg_amount: 0, has_chg: true,
            bob_owner_pk: [Kb::ZERO; 8], bob_rho: [Kb::ZERO; 8], bob_amount: 0, has_bob: false,
            pub_total: note.amount,
            pub_asset: sol,
            rng_seed: [7; 32],
            target_auth_cap: None,
        },
    )
    .expect("prove");
    assert_eq!(public.cm_chg, cm);
    let nf1 = digest_to_bytes(&public.nf1);
    let wit = env.imt.build_witness(&nf1).unwrap();
    let (pbuf, tail) = upload_proof_chunks(&mut env.svm, &pid, &relayer, 1, &proof, 3_600, 3_200);
    let spend = |sb55| {
        ix_spend_masp(&SpendMaspParams {
            pid: &pid, payer: &me, epoch: 0, suite_id: SUITE_1IN_UNION,
            target_seq: None, use_checkpoint: false, live_next_seq: 1, live_nf_count: 0,
            nf1, imt_wit1: &wit, cm_chg: Some(cm), cm_bob: None,
            pub_amount: note.amount, relayer_fee: 0, asset_kind: ASSET_NATIVE_SOL, asset_id: sol,
            mint: None, token_prog: None, recipient: Some(&recipient), fee_dest: None,
            sb55, bob_ch55: None, bob_xwing: None, memo_page1: sb55.map(|_| 0), memo_page2: None, ct_page: None,
            proof_buf: Some((pbuf.as_ref().unwrap(), true)), proof_inline: &tail, bound_relayer: None,
            valid_until_slot: None,
        }).unwrap()
    };

    for byte in [0, 11, 12, 54] {
        let mut altered = backup;
        altered[byte] ^= 1;
        env.svm.expire_blockhash();
        send_ixs(&mut env.svm, &relayer, &[], vec![spend(Some((view_tag, altered)))]).expect_err("altered backup");
    }
    env.svm.expire_blockhash();
    send_ixs(&mut env.svm, &relayer, &[], vec![spend(None)]).expect_err("backup left out");
    assert_eq!(env.lamports(&recipient), 0, "a refused payment moves nothing");

    env.svm.expire_blockhash();
    send_ixs(&mut env.svm, &relayer, &[], vec![spend(Some((view_tag, backup)))]).expect("payment");
    assert_eq!(env.lamports(&recipient), note.amount);
    let page = env.svm.get_account(&pda::memo_page_pda(&pid, 0, 0).0).unwrap().data;
    assert_eq!(page[64 + 9..64 + 64], backup, "the backup is on chain with the payment");
    let (forest, leaves) = sync_forest(&env.svm, &pid, 0);
    assert_eq!((forest.state.next_seq, leaves[1]), (2, cm));
    let found = owner.identity().fvk.open_self_backup(&view_tag, page[64 + 9..64 + 64].try_into().unwrap(), Some(&leaves[1])).expect("recovered");
    assert_eq!(found.amount, 0);
}
