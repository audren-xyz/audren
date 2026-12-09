//! Empirical Cross-SDK On-Chain Verification Suite for Audren v2 (LiteSVM + Real sBPFv3 `audren.so`).
//!
//! Proves with ZERO mocks over real Solana Transaction v1 (`0x81`) and frozen BLS12-381 Groth16
//! ceremony keys that:
//!   1. TypeScript `@audren-xyz/sdk` builds a unified `Deposit(DEPOSIT_FLAG_NATIVE_SOL | DEPOSIT_FLAG_KEM_CAPSULE)`
//!      with a real X-Wing capsule, ingests on-chain `BundlePage`/`MemoPage`/`KemEnvelopePage` via TS
//!      `CompactWalletStore`, proves a real BLS12-381 Groth16 `Transact` (`0x14`) private transfer
//!      inside `@audren-xyz/sdk/prover` WASM (1 X-Wing recipient capsule to Bob + 1 PQ symmetric
//!      self-memo to Alice), and executes it on-chain against `target/deploy/audren.so`!
//!   2. Rust UniFFI (`audren-ffi`, exact library powering Swift `AudrenSDK` & Kotlin `xyz.audren.sdk`)
//!      ingests the resulting on-chain `BundlePage`/`SiblingPage`/`MemoPage`/`KemEnvelopePage`
//!      produced by TypeScript, authenticates via `TreeState` + `GlobalRootHistory`, decrypts Bob's
//!      X-Wing note, proves `Transact(WITHDRAW_FLAG_UNWRAP_WSOL)` with relayer fee via
//!      `compact_store_prove_joinsplit_ffi` + `build_transact_ix` with READ-ONLY `GlobalRootHistory`,
//!      and executes on-chain!
//!   3. TypeScript `@audren-xyz/sdk/prover` WASM then ingests the updated `BundlePage`/`SiblingPage`/
//!      `MemoPage`/`NullifierPage`, spends Alice's change note in a public
//!      `Transact(WITHDRAW_FLAG_UNWRAP_WSOL)` withdrawal with relayer fee, verifying full
//!      bidirectional cross-SDK interoperability across TypeScript WASM, UniFFI (Swift/Kotlin),
//!      and the frozen sBPFv3 on-chain program!

use agave_feature_set::FeatureSet;
use audren_core::{
    instruction::{ASSET_MODE_PUBLIC, VK_ID_DEFAULT},
    layout::TreeStateHeader,
    ASSOCIATED_TOKEN_PROGRAM_ID, AUDREN_PROGRAM_ID, CLASSIC_TOKEN_PROGRAM_ID,
    CU_LIMIT_DEPOSIT, CU_LIMIT_EXEC_VIA_ESCROW_BASE, CU_LIMIT_INIT_POOL,
    CU_LIMIT_TRANSACT_FULL_EXIT, CU_LIMIT_TRANSACT_PRIVATE,
    DEFAULT_ROOT_EPOCH_INTERVAL, SYSTEM_PROGRAM_ID, WSOL_MINT,
};
use audren_ffi::*;
use litesvm::{types::TransactionResult, LiteSVM};
use serde_json::{json, Value};
use solana_account::Account;
use solana_address::Address;
use solana_instruction::{AccountMeta, Instruction};
use solana_keypair::Keypair;
use solana_message::{
    v1::{self, TransactionConfig},
    VersionedMessage,
};
use solana_signer::Signer;
use solana_transaction::versioned::VersionedTransaction;
use std::{
    io::Write,
    path::PathBuf,
    process::{Command, Stdio},
};

const DEFAULT_LOADED_ACCOUNTS_DATA_SIZE: u32 = 64 * 1024 * 1024;
const TEST_POOL_ID: u32 = 1;

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .expect("resolve repo root")
}

fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn from_hex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn ffi_ix_to_solana(ix: FfiInstruction) -> Instruction {
    Instruction {
        program_id: ix.program_id.parse::<Address>().unwrap(),
        accounts: ix
            .accounts
            .into_iter()
            .map(|a| AccountMeta {
                pubkey: a.pubkey.parse::<Address>().unwrap(),
                is_signer: a.is_signer,
                is_writable: a.is_writable,
            })
            .collect(),
        data: ix.data,
    }
}

fn json_ix_to_solana(v: &Value) -> Instruction {
    Instruction {
        program_id: v["program_id"].as_str().unwrap().parse::<Address>().unwrap(),
        accounts: v["accounts"]
            .as_array()
            .unwrap()
            .iter()
            .map(|a| AccountMeta {
                pubkey: a["pubkey"].as_str().unwrap().parse::<Address>().unwrap(),
                is_signer: a["is_signer"].as_bool().unwrap(),
                is_writable: a["is_writable"].as_bool().unwrap(),
            })
            .collect(),
        data: from_hex(v["data_hex"].as_str().unwrap()),
    }
}

fn run_ts_driver(payload: &Value) -> Value {
    let driver = repo_root().join("packages/sdk/test/litesvm-driver.mjs");
    let mut child = Command::new("node")
        .arg(&driver)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn node litesvm-driver.mjs");
    child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(payload.to_string().as_bytes())
        .unwrap();
    let out = child.wait_with_output().expect("wait driver");
    if !out.status.success() {
        panic!(
            "TS litesvm-driver.mjs failed:\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    }
    serde_json::from_slice(&out.stdout).expect("parse driver stdout JSON")
}

#[allow(clippy::result_large_err)]
fn send_v1(
    svm: &mut LiteSVM,
    payer: &Keypair,
    signers: &[&Keypair],
    ixs: &[Instruction],
    cu_limit: u32,
) -> TransactionResult {
    svm.expire_blockhash();
    let bh = svm.latest_blockhash();
    let msg = v1::Message::try_compile_with_config(
        &payer.pubkey(),
        ixs,
        bh,
        TransactionConfig {
            compute_unit_limit: Some(cu_limit),
            loaded_accounts_data_size_limit: Some(DEFAULT_LOADED_ACCOUNTS_DATA_SIZE),
            priority_fee: None,
            heap_size: None,
        },
    )
    .expect("compile v1 msg");
    let tx = VersionedTransaction::try_new(VersionedMessage::V1(msg), signers).expect("sign v1 tx");
    svm.send_transaction(tx)
}

#[test]
fn cross_sdk_typescript_wasm_and_uniffi_execute_onchain() {
    let root = repo_root();
    let so_path = root.join("target/deploy/audren.so");
    assert!(
        so_path.exists(),
        "Build audren.so first via python3 scripts/build-sbf.py"
    );

    let mut svm = LiteSVM::new()
        .with_feature_set(FeatureSet::all_enabled())
        .with_builtins()
        .with_sysvars()
        .with_default_programs()
        .with_sigverify(true)
        .with_blockhash_check(false);
    let program_id = Address::new_from_array(AUDREN_PROGRAM_ID);
    let program_id_str = canonical_program_id();
    let spl_token_id = Address::new_from_array(CLASSIC_TOKEN_PROGRAM_ID);
    let ata_prog_id = Address::new_from_array(ASSOCIATED_TOKEN_PROGRAM_ID);
    let sys_prog_id = Address::new_from_array(SYSTEM_PROGRAM_ID);
    let wsol_mint = Address::new_from_array(WSOL_MINT);

    svm.add_program_from_file(program_id, &so_path)
        .expect("load audren.so");

    // Seed canonical Solana genesis WSOL Mint (82 B, decimals = 9, is_initialized = 1)
    let mut wsol_data = vec![0u8; 82];
    wsol_data[44] = 9;
    wsol_data[45] = 1;
    svm.set_account(
        wsol_mint,
        Account {
            lamports: svm.minimum_balance_for_rent_exemption(82),
            data: wsol_data,
            owner: spl_token_id,
            executable: false,
            rent_epoch: 0,
        },
    )
    .unwrap();

    let authority = Keypair::new();
    let depositor = Keypair::new();
    let relayer = Keypair::new();
    let recipient_bob = Keypair::new();
    let recipient_alice = Keypair::new();
    for kp in [&authority, &depositor, &relayer] {
        svm.airdrop(&kp.pubkey(), 20_000_000_000).unwrap();
    }

    // 1. Unified v2 InitPool (Pool #1, single-tx initializes PoolState + GlobalRootHistory +
    //    TreeState + RentVault + all 6 seq-0 pages!) + canonical WSOL vault ATA via audren-ffi
    let init_pool = ffi_ix_to_solana(
        build_init_pool_ix(
            program_id_str.clone(),
            authority.pubkey().to_string(),
            TEST_POOL_ID,
            authority.pubkey().to_string(),
            DEFAULT_ROOT_EPOCH_INTERVAL,
            1_500_000,
            500_000,
            6_000_000,
            0,
        )
        .unwrap(),
    );
    let init_meta = send_v1(
        &mut svm,
        &authority,
        &[&authority],
        &[init_pool],
        CU_LIMIT_INIT_POOL + 50_000,
    )
    .expect("v2 init_pool");
    println!(
        "[cross-sdk v2] InitPool executed on-chain ({} CU)",
        init_meta.compute_units_consumed
    );

    let vault_auth_str = derive_vault_auth_pda(program_id_str.clone(), TEST_POOL_ID)
        .unwrap()
        .address;
    let vault_auth_addr: Address = vault_auth_str.parse().unwrap();
    let vault_wsol_str = derive_ata(
        vault_auth_str.clone(),
        spl_token_id.to_string(),
        wsol_mint.to_string(),
    )
    .unwrap();
    let vault_wsol_addr: Address = vault_wsol_str.parse().unwrap();
    let create_vault_wsol_ix = Instruction {
        program_id: ata_prog_id,
        accounts: vec![
            AccountMeta::new(authority.pubkey(), true),
            AccountMeta::new(vault_wsol_addr, false),
            AccountMeta::new_readonly(vault_auth_addr, false),
            AccountMeta::new_readonly(wsol_mint, false),
            AccountMeta::new_readonly(sys_prog_id, false),
            AccountMeta::new_readonly(spl_token_id, false),
        ],
        data: vec![1u8], // CreateIdempotent
    };
    send_v1(&mut svm, &authority, &[&authority], &[create_vault_wsol_ix], 200_000)
        .expect("create canonical vault WSOL ATA");

    // 2. TypeScript @audren-xyz/sdk builds v2 Deposit(NATIVE_SOL | KEM_CAPSULE) (2.0 SOL to Alice)
    let alice_seed = [0x11u8; 32];
    let bob_seed = [0x22u8; 32];
    let dep_res = run_ts_driver(&json!({
        "action": "deposit_sol",
        "program_id": program_id_str,
        "depositor": depositor.pubkey().to_string(),
        "pool_id": TEST_POOL_ID,
        "bundle_seq": 0,
        "subroot_seq": 0,
        "memo_seq": 0,
        "kem_seq": 0,
        "fee_from_amount": false,
        "amount": 2_000_000_000u64,
        "recipient_seed_hex": to_hex(&alice_seed),
    }));
    let dep_ix = json_ix_to_solana(&dep_res);
    let dep_meta = send_v1(&mut svm, &depositor, &[&depositor], &[dep_ix], CU_LIMIT_DEPOSIT + 60_000)
        .expect("TS v2 Deposit(NATIVE_SOL + X-Wing) on-chain");
    println!(
        "[cross-sdk v2] TS Deposit(NATIVE_SOL + X-Wing) executed on-chain ({} CU)",
        dep_meta.compute_units_consumed
    );

    let tree_addr: Address = derive_tree_pda(program_id_str.clone(), TEST_POOL_ID)
        .unwrap()
        .address
        .parse()
        .unwrap();
    let roots_addr: Address = derive_roots_pda(program_id_str.clone(), TEST_POOL_ID)
        .unwrap()
        .address
        .parse()
        .unwrap();
    let bundle0_addr: Address = derive_bundle_pda(program_id_str.clone(), TEST_POOL_ID, 0)
        .unwrap()
        .address
        .parse()
        .unwrap();
    let sibling0_addr: Address = derive_sibling_pda(program_id_str.clone(), TEST_POOL_ID, 0)
        .unwrap()
        .address
        .parse()
        .unwrap();
    let memo0_addr: Address = derive_memo_pda(program_id_str.clone(), TEST_POOL_ID, 0)
        .unwrap()
        .address
        .parse()
        .unwrap();
    let kem0_addr: Address = derive_kem_pda(program_id_str.clone(), TEST_POOL_ID, 0)
        .unwrap()
        .address
        .parse()
        .unwrap();
    let nf0_page_addr: Address = derive_nf_page_pda(program_id_str.clone(), TEST_POOL_ID, 0)
        .unwrap()
        .address
        .parse()
        .unwrap();

    // 3. TypeScript @audren-xyz/sdk + @audren-xyz/sdk/prover WASM scans v2 pages and proves
    //    BLS12-381 Groth16 Transact (0x14): Alice sends 1.2 SOL to Bob (X-Wing) + 0.8 SOL change (PQ self-memo)
    let ts_xfer = run_ts_driver(&json!({
        "action": "transact_transfer",
        "program_id": program_id_str,
        "payer": relayer.pubkey().to_string(),
        "pool_id": TEST_POOL_ID,
        "out_bundle_seq": 0,
        "out_sibling_seq": 0,
        "out_subroot_seq": 0,
        "out_memo_seq": 0,
        "out_kem_seq": 0,
        "out_nf_seq": 0,
        "sender_seed_hex": to_hex(&alice_seed),
        "recipient_seed_hex": to_hex(&bob_seed),
        "send_amount": 1_200_000_000u64,
        "tree_raw_hex": to_hex(&svm.get_account(&tree_addr).unwrap().data),
        "roots_raw_hex": to_hex(&svm.get_account(&roots_addr).unwrap().data),
        "bundle_raw_hex": to_hex(&svm.get_account(&bundle0_addr).unwrap().data),
        "sibling_raw_hex": to_hex(&svm.get_account(&sibling0_addr).unwrap().data),
        "memo_raw_hex": to_hex(&svm.get_account(&memo0_addr).unwrap().data),
        "kem_raw_hex": to_hex(&svm.get_account(&kem0_addr).unwrap().data),
        "nf_raw_hex": to_hex(&svm.get_account(&nf0_page_addr).unwrap().data),
    }));
    let xfer_ix = json_ix_to_solana(&ts_xfer);
    assert!(
        xfer_ix.accounts[2].is_writable,
        "Transact with outputs must mark GlobalRootHistory writable"
    );
    let xfer_meta = send_v1(
        &mut svm,
        &relayer,
        &[&relayer],
        &[xfer_ix],
        CU_LIMIT_TRANSACT_PRIVATE + 80_000,
    )
    .expect("TS WASM v2 Transact private transfer on-chain");
    println!(
        "[cross-sdk v2] TS WASM Transact Private Transfer executed on-chain ({} CU)",
        xfer_meta.compute_units_consumed
    );

    // 4. Rust UniFFI (Swift/Kotlin backend) ingests v2 pages produced by TypeScript, decrypts Bob's
    //    1.2 SOL X-Wing note, proves Transact(WITHDRAW_FLAG_UNWRAP_WSOL) (1.15 SOL + 0.05 SOL fee)
    //    with READ-ONLY GlobalRootHistory, and executes on-chain!
    let tree_raw = svm.get_account(&tree_addr).unwrap().data.clone();
    let roots_raw = svm.get_account(&roots_addr).unwrap().data.clone();
    let bundle_raw = svm.get_account(&bundle0_addr).unwrap().data.clone();
    let sibling_raw = svm.get_account(&sibling0_addr).unwrap().data.clone();
    let memo_raw = svm.get_account(&memo0_addr).unwrap().data.clone();
    let kem_raw = svm.get_account(&kem0_addr).unwrap().data.clone();
    let nf_raw = svm.get_account(&nf0_page_addr).unwrap().data.clone();

    let bob_keys = derive_keys_from_seed(bob_seed.to_vec()).unwrap();
    let bob_fvk = FfiFullViewingKey {
        spend_pk: bob_keys.spend_pk.clone(),
        nk: bob_keys.nk.clone(),
        xwing_seed: bob_keys.xwing_seed.clone(),
    };
    let s0 = compact_store_new_json(TEST_POOL_ID, 0).unwrap();
    let s1 = compact_store_ingest_bundle_pages_ffi(
        s0,
        vec![FfiIndexedAccountPage {
            page_seq: 0,
            account_data: bundle_raw.clone(),
        }],
        None,
    )
    .unwrap()
    .store_json;
    let s2_res = compact_store_ingest_memo_pages_ffi(
        s1,
        bob_fvk.clone(),
        vec![FfiIndexedAccountPage {
            page_seq: 0,
            account_data: memo_raw.clone(),
        }],
        vec![FfiIndexedAccountPage {
            page_seq: 0,
            account_data: bundle_raw.clone(),
        }],
        vec![FfiIndexedAccountPage {
            page_seq: 0,
            account_data: sibling_raw.clone(),
        }],
        vec![FfiIndexedAccountPage {
            page_seq: 0,
            account_data: kem_raw.clone(),
        }],
        None,
    )
    .unwrap();
    assert_eq!(s2_res.count, 1, "UniFFI must decrypt Bob's X-Wing note sent by TS WASM");
    let s3 = compact_store_ingest_nullifier_pages_ffi(
        s2_res.store_json,
        vec![FfiIndexedAccountPage {
            page_seq: 0,
            account_data: nf_raw.clone(),
        }],
        None,
    )
    .unwrap()
    .store_json;
    let bob_store_json = compact_store_authenticate_notes_ffi(
        s3,
        bob_fvk,
        tree_raw.clone(),
        roots_raw.clone(),
    )
    .unwrap()
    .store_json;

    let bob_summary = compact_store_summary_ffi(bob_store_json.clone()).unwrap();
    let bob_unspent: Vec<_> = bob_summary.notes.iter().filter(|n| !n.spent).collect();
    assert_eq!(bob_unspent.len(), 1);
    let bob_note = bob_unspent[0];
    assert_eq!(bob_note.amount, 1_200_000_000);

    let bob_fee = 50_000_000u64;
    let bob_out = bob_note.amount - bob_fee;
    let wsol_asset_bytes = derive_asset_id_bytes(WSOL_MINT.to_vec()).unwrap();
    let ctx_bob = compute_transact_ctx_hash_ffi(FfiTransactCtxHashParams {
        program_id: program_id_str.clone(),
        pool_id: TEST_POOL_ID,
        vk_id: VK_ID_DEFAULT,
        output_mask: 0,
        kem_mask: 0,
        asset_mode: ASSET_MODE_PUBLIC,
        unwrap_wsol: true,
        recipient_key: recipient_bob.pubkey().to_bytes().to_vec(),
        relayer_fee_key: relayer.pubkey().to_bytes().to_vec(),
        public_asset_id: wsol_asset_bytes,
        public_amount_out: bob_out,
        relayer_fee_amount: bob_fee,
        memos_bytes: vec![],
    })
    .unwrap();

    let bob_proof = compact_store_prove_joinsplit_ffi(FfiProveJoinSplitFromStoreParams {
        spend_sk: bob_keys.spend_sk.clone(),
        store_json: bob_store_json,
        tree_account_data: tree_raw,
        roots_account_data: roots_raw,
        input_coords: vec![FfiNoteCoord {
            bundle_index: bob_note.bundle_index,
            slot_in_bundle: bob_note.slot_in_bundle,
        }],
        outputs: vec![],
        tx_asset_mint: wsol_mint.to_string(),
        public_asset_mint: Some(wsol_mint.to_string()),
        public_amount_out: bob_out,
        relayer_fee_amount: bob_fee,
        ctx_hash: ctx_bob,
        omit_nf1: true,
        exec_out_asset_mint: None,
        exec_out_stealth_owner: None,
        exec_out_blinding: None,
        exec_rfd_blinding: None,
    })
    .unwrap();

    let bob_wd_ix = ffi_ix_to_solana(
        build_transact_ix(FfiTransactParams {
            program_id: program_id_str.clone(),
            payer: relayer.pubkey().to_string(),
            pool_id: TEST_POOL_ID,
            vk_id: VK_ID_DEFAULT,
            output_mask: 0,
            kem_mask: 0,
            root_ring_kind: bob_proof.root_ring_kind,
            root_ring_idx: bob_proof.root_ring_idx,
            proof_192: bob_proof.proof_192,
            nf0: bob_proof.nf0,
            nf1: bob_proof.nf1,
            cm0: bob_proof.cm0,
            cm1: bob_proof.cm1,
            cm2: bob_proof.cm2,
            b_inner: bob_proof.b_inner,
            public_amount_out: bob_out,
            relayer_fee_amount: bob_fee,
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
            public_mint: Some(wsol_mint.to_string()),
            public_vault_ata: Some(vault_wsol_str),
            public_token_program: Some(spl_token_id.to_string()),
            public_recipient: Some(recipient_bob.pubkey().to_string()),
            public_relayer_fee_recipient: Some(relayer.pubkey().to_string()),
            public_unwrap_wsol: true,
            hook_accounts: vec![],
        })
        .unwrap(),
    );
    assert!(
        !bob_wd_ix.accounts[2].is_writable,
        "Full exit (output_mask == 0) must pass GlobalRootHistory as READ-ONLY"
    );
    let bob_meta = send_v1(
        &mut svm,
        &relayer,
        &[&relayer],
        &[bob_wd_ix],
        CU_LIMIT_TRANSACT_FULL_EXIT + 80_000,
    )
    .expect("UniFFI v2 Transact WSOL Unwrap Withdraw on-chain");
    assert_eq!(svm.get_balance(&recipient_bob.pubkey()).unwrap(), bob_out);
    println!(
        "[cross-sdk v2] UniFFI (Swift/Kotlin) Transact WSOL Unwrap executed on-chain ({} CU)",
        bob_meta.compute_units_consumed
    );

    // 5. TypeScript @audren-xyz/sdk/prover WASM spends Alice's 0.8 SOL change note (PQ self-memo)
    //    with READ-ONLY GlobalRootHistory!
    let ts_wd = run_ts_driver(&json!({
        "action": "transact_withdraw_sol",
        "program_id": program_id_str,
        "payer": relayer.pubkey().to_string(),
        "pool_id": TEST_POOL_ID,
        "out_bundle_seq": 0,
        "out_sibling_seq": 0,
        "out_subroot_seq": 0,
        "out_memo_seq": 0,
        "out_nf_seq": 0,
        "sender_seed_hex": to_hex(&alice_seed),
        "recipient": recipient_alice.pubkey().to_string(),
        "relayer_fee_recipient": relayer.pubkey().to_string(),
        "relayer_fee_amount": 25_000_000u64,
        "tree_raw_hex": to_hex(&svm.get_account(&tree_addr).unwrap().data),
        "roots_raw_hex": to_hex(&svm.get_account(&roots_addr).unwrap().data),
        "bundle_raw_hex": to_hex(&svm.get_account(&bundle0_addr).unwrap().data),
        "sibling_raw_hex": to_hex(&svm.get_account(&sibling0_addr).unwrap().data),
        "memo_raw_hex": to_hex(&svm.get_account(&memo0_addr).unwrap().data),
        "kem_raw_hex": to_hex(&svm.get_account(&kem0_addr).unwrap().data),
        "nf_raw_hex": to_hex(&svm.get_account(&nf0_page_addr).unwrap().data),
    }));
    let alice_wd_ix = json_ix_to_solana(&ts_wd);
    assert!(
        !alice_wd_ix.accounts[2].is_writable,
        "TS full exit (output_mask == 0) must pass GlobalRootHistory as READ-ONLY"
    );
    let alice_meta = send_v1(
        &mut svm,
        &relayer,
        &[&relayer],
        &[alice_wd_ix],
        CU_LIMIT_TRANSACT_FULL_EXIT + 80_000,
    )
    .expect("TS WASM v2 Transact WSOL Unwrap Withdraw on-chain");
    assert_eq!(
        svm.get_balance(&recipient_alice.pubkey()).unwrap(),
        775_000_000
    );
    println!(
        "[cross-sdk v2] TS WASM Transact WSOL Unwrap executed on-chain ({} CU)",
        alice_meta.compute_units_consumed
    );

    // 6. TypeScript WASM `ExecViaEscrow` (0x15) SPL(WSOL)->SPL(USDC) with `REFUND_LEFTOVER` +
    //    X-Wing dynamic recipient output, followed by UniFFI recovery & authentication of BOTH
    //    Bob's dynamic 50 USDC swap output (slot 2) AND Bob's 0.2 SOL lossless refund (slot 3)!
    let mock_router_so = root.join("target/deploy/audren_mock_router.so");
    assert!(
        mock_router_so.exists(),
        "Build audren_mock_router.so first via python3 scripts/build-sbf.py --manifest-path tests/mock-router/Cargo.toml --sbf-out-dir target/deploy"
    );
    let router_id = Keypair::new().pubkey();
    svm.add_program_from_file(router_id, &mock_router_so)
        .expect("load audren_mock_router.so");

    // Seed mock USDC Mint (82 B, mint_authority = authority, decimals = 6, is_initialized = 1)
    let usdc_mint = Keypair::new().pubkey();
    let mut usdc_mint_data = vec![0u8; 82];
    usdc_mint_data[0..4].copy_from_slice(&1u32.to_le_bytes()); // COption::Some
    usdc_mint_data[4..36].copy_from_slice(&authority.pubkey().to_bytes());
    usdc_mint_data[44] = 6;
    usdc_mint_data[45] = 1;
    svm.set_account(
        usdc_mint,
        Account {
            lamports: svm.minimum_balance_for_rent_exemption(82),
            data: usdc_mint_data,
            owner: spl_token_id,
            executable: false,
            rent_epoch: 0,
        },
    )
    .unwrap();

    let create_ata = |svm: &mut LiteSVM, owner: Address, mint: Address| -> Address {
        let ata: Address = derive_ata(
            owner.to_string(),
            spl_token_id.to_string(),
            mint.to_string(),
        )
        .unwrap()
        .parse()
        .unwrap();
        let ix = Instruction {
            program_id: ata_prog_id,
            accounts: vec![
                AccountMeta::new(authority.pubkey(), true),
                AccountMeta::new(ata, false),
                AccountMeta::new_readonly(owner, false),
                AccountMeta::new_readonly(mint, false),
                AccountMeta::new_readonly(sys_prog_id, false),
                AccountMeta::new_readonly(spl_token_id, false),
            ],
            data: vec![1u8],
        };
        send_v1(svm, &authority, &[&authority], &[ix], 200_000).expect("create ATA");
        ata
    };

    let _vault_usdc_addr = create_ata(&mut svm, vault_auth_addr, usdc_mint);
    let escrow_pda_addr: Address = derive_escrow_pda(program_id_str.clone(), TEST_POOL_ID, 0)
        .unwrap()
        .address
        .parse()
        .unwrap();
    let escrow_wsol_addr = create_ata(&mut svm, escrow_pda_addr, wsol_mint);
    let escrow_usdc_addr = create_ata(&mut svm, escrow_pda_addr, usdc_mint);
    let (dex_pool, _) = Address::find_program_address(&[b"dex_pool"], &router_id);
    let mut init_dex_data = vec![0u8];
    init_dex_data.extend_from_slice(&10_000u64.to_le_bytes());
    init_dex_data.extend_from_slice(&10_000_000_000u64.to_le_bytes());
    send_v1(
        &mut svm,
        &authority,
        &[&authority],
        &[Instruction {
            program_id: router_id,
            accounts: vec![
                AccountMeta::new(authority.pubkey(), true),
                AccountMeta::new(dex_pool, false),
                AccountMeta::new_readonly(sys_prog_id, false),
            ],
            data: init_dex_data,
        }],
        80_000,
    )
    .expect("init mock dex_pool");
    let dex_wsol_vault = create_ata(&mut svm, dex_pool, wsol_mint);
    let dex_usdc_vault = create_ata(&mut svm, dex_pool, usdc_mint);
    let mut mint_to_data = vec![7u8]; // SPL Token MintTo
    mint_to_data.extend_from_slice(&100_000_000u64.to_le_bytes());
    send_v1(
        &mut svm,
        &authority,
        &[&authority],
        &[Instruction {
            program_id: spl_token_id,
            accounts: vec![
                AccountMeta::new(usdc_mint, false),
                AccountMeta::new(dex_usdc_vault, false),
                AccountMeta::new_readonly(authority.pubkey(), true),
            ],
            data: mint_to_data,
        }],
        80_000,
    )
    .expect("mint mock USDC liquidity");

    // Deposit fresh 1.0 SOL note to Alice via TS SDK
    let dep2_res = run_ts_driver(&json!({
        "action": "deposit_sol",
        "program_id": program_id_str,
        "depositor": depositor.pubkey().to_string(),
        "pool_id": TEST_POOL_ID,
        "bundle_seq": 0,
        "subroot_seq": 0,
        "memo_seq": 0,
        "kem_seq": 0,
        "fee_from_amount": false,
        "amount": 1_000_000_000u64,
        "recipient_seed_hex": to_hex(&alice_seed),
    }));
    send_v1(
        &mut svm,
        &depositor,
        &[&depositor],
        &[json_ix_to_solana(&dep2_res)],
        CU_LIMIT_DEPOSIT + 60_000,
    )
    .expect("TS second Deposit for ExecViaEscrow");

    // TS WASM executes ExecViaEscrow (0x15): amount_in = 0.8 SOL, router consumes 0.6 SOL ->
    // 0.2 SOL lossless REFUND_LEFTOVER (slot 3) + 50 USDC X-Wing dynamic output (slot 2) to Bob
    // + 0.2 SOL change (slot 0) to Alice!
    let mut router_ix_data = vec![5u8, 0u8]; // TAG_SWAP_SPL_TO_SPL, honest mode 0
    router_ix_data.extend_from_slice(&600_000_000u64.to_le_bytes());
    router_ix_data.extend_from_slice(&50_000_000u64.to_le_bytes());
    router_ix_data.push(9);
    router_ix_data.push(6);
    let ts_exec = run_ts_driver(&json!({
        "action": "exec_via_escrow_swap",
        "program_id": program_id_str,
        "payer": relayer.pubkey().to_string(),
        "pool_id": TEST_POOL_ID,
        "escrow_shard": 0,
        "out_bundle_seq": 0,
        "out_sibling_seq": 0,
        "out_subroot_seq": 0,
        "out_memo_seq": 0,
        "out_kem_seq": 0,
        "out_nf_seq": 0,
        "sender_seed_hex": to_hex(&alice_seed),
        "recipient_seed_hex": to_hex(&bob_seed),
        "mint_out": usdc_mint.to_string(),
        "amount_in": 800_000_000u64,
        "min_amount_out": 45_000_000u64,
        "router_program": router_id.to_string(),
        "router_ix_data_hex": to_hex(&router_ix_data),
        "router_accounts": [
            { "pubkey": escrow_pda_addr.to_string(), "is_signer": true, "is_writable": false },
            { "pubkey": escrow_wsol_addr.to_string(), "is_signer": false, "is_writable": true },
            { "pubkey": dex_wsol_vault.to_string(), "is_signer": false, "is_writable": true },
            { "pubkey": dex_pool.to_string(), "is_signer": false, "is_writable": false },
            { "pubkey": dex_usdc_vault.to_string(), "is_signer": false, "is_writable": true },
            { "pubkey": escrow_usdc_addr.to_string(), "is_signer": false, "is_writable": true },
            { "pubkey": wsol_mint.to_string(), "is_signer": false, "is_writable": false },
            { "pubkey": usdc_mint.to_string(), "is_signer": false, "is_writable": false },
            { "pubkey": spl_token_id.to_string(), "is_signer": false, "is_writable": false },
            { "pubkey": spl_token_id.to_string(), "is_signer": false, "is_writable": false },
        ],
        "tree_raw_hex": to_hex(&svm.get_account(&tree_addr).unwrap().data),
        "roots_raw_hex": to_hex(&svm.get_account(&roots_addr).unwrap().data),
        "bundle_raw_hex": to_hex(&svm.get_account(&bundle0_addr).unwrap().data),
        "sibling_raw_hex": to_hex(&svm.get_account(&sibling0_addr).unwrap().data),
        "memo_raw_hex": to_hex(&svm.get_account(&memo0_addr).unwrap().data),
        "kem_raw_hex": to_hex(&svm.get_account(&kem0_addr).unwrap().data),
        "nf_raw_hex": to_hex(&svm.get_account(&nf0_page_addr).unwrap().data),
    }));
    let exec_ix = json_ix_to_solana(&ts_exec);
    let exec_meta = send_v1(
        &mut svm,
        &relayer,
        &[&relayer],
        &[exec_ix],
        CU_LIMIT_EXEC_VIA_ESCROW_BASE + 120_000,
    )
    .expect("TS WASM v2 ExecViaEscrow (0x15) on-chain");
    println!(
        "[cross-sdk v2] TS WASM ExecViaEscrow (0x15) executed on-chain ({} CU)",
        exec_meta.compute_units_consumed
    );

    // UniFFI recovers & authenticates Bob's dynamic 50 USDC output (slot 2) + 0.2 SOL refund (slot 3)
    let bob_fvk2 = FfiFullViewingKey {
        spend_pk: bob_keys.spend_pk.clone(),
        nk: bob_keys.nk.clone(),
        xwing_seed: bob_keys.xwing_seed.clone(),
    };
    let tree_after_exec = svm.get_account(&tree_addr).unwrap().data.clone();
    let roots_after_exec = svm.get_account(&roots_addr).unwrap().data.clone();
    let bundle_after_exec = svm.get_account(&bundle0_addr).unwrap().data.clone();
    let sibling_after_exec = svm.get_account(&sibling0_addr).unwrap().data.clone();
    let memo_after_exec = svm.get_account(&memo0_addr).unwrap().data.clone();
    let kem_after_exec = svm.get_account(&kem0_addr).unwrap().data.clone();
    let nf_after_exec = svm.get_account(&nf0_page_addr).unwrap().data.clone();

    let b0 = compact_store_new_json(TEST_POOL_ID, 0).unwrap();
    let b1 = compact_store_ingest_bundle_pages_ffi(
        b0,
        vec![FfiIndexedAccountPage { page_seq: 0, account_data: bundle_after_exec.clone() }],
        None,
    )
    .unwrap()
    .store_json;
    let b2 = compact_store_ingest_memo_pages_ffi(
        b1,
        bob_fvk2.clone(),
        vec![FfiIndexedAccountPage { page_seq: 0, account_data: memo_after_exec }],
        vec![FfiIndexedAccountPage { page_seq: 0, account_data: bundle_after_exec }],
        vec![FfiIndexedAccountPage { page_seq: 0, account_data: sibling_after_exec }],
        vec![FfiIndexedAccountPage { page_seq: 0, account_data: kem_after_exec }],
        None,
    )
    .unwrap()
    .store_json;
    let b3 = compact_store_ingest_nullifier_pages_ffi(
        b2,
        vec![FfiIndexedAccountPage { page_seq: 0, account_data: nf_after_exec }],
        None,
    )
    .unwrap()
    .store_json;
    let bob_exec_store = compact_store_authenticate_notes_ffi(
        b3,
        bob_fvk2,
        tree_after_exec,
        roots_after_exec,
    )
    .unwrap()
    .store_json;
    let bob_exec_summary = compact_store_summary_ffi(bob_exec_store).unwrap();
    let bob_exec_unspent: Vec<_> = bob_exec_summary.notes.iter().filter(|n| !n.spent).collect();
    assert_eq!(
        bob_exec_unspent.len(),
        2,
        "UniFFI must recover BOTH Bob's 50 USDC dynamic swap output (slot 2) and 0.2 SOL REFUND_LEFTOVER (slot 3)"
    );
    assert!(
        bob_exec_unspent
            .iter()
            .any(|n| n.slot_in_bundle == 2 && n.amount == 50_000_000 && n.mint == usdc_mint.to_string()),
        "missing Bob 50 USDC ExecViaEscrow dynamic swap output"
    );
    assert!(
        bob_exec_unspent
            .iter()
            .any(|n| n.slot_in_bundle == 3 && n.amount == 200_000_000 && n.mint == wsol_mint.to_string()),
        "missing Bob 0.2 SOL ExecViaEscrow lossless REFUND_LEFTOVER output"
    );
    println!(
        "[cross-sdk v2] UniFFI authenticated TS ExecViaEscrow dynamic USDC output (50 USDC, slot 2) + WSOL refund (0.2 SOL, slot 3)"
    );

    // Confirm on-chain unified TreeState integrity (4 bundles: Deposit + Transact + Deposit + ExecViaEscrow; 4 nullifiers spent)
    let tree_final = TreeStateHeader::decode(&svm.get_account(&tree_addr).unwrap().data).unwrap();
    assert_eq!(tree_final.next_bundle_index, 4);
    assert_eq!(tree_final.nf_count, 4);
}
