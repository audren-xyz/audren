//! Audren — Complete Clean-Slate LiteSVM E2E & Adversarial Verification Suite (`M2`).
//!
//! Runs 100% end-to-end against:
//!   - Clean production `target/deploy/audren.so` (`0x01..=0x16`, `TREE_DEPTH=31`, `IMT_DEPTH=30`, `0` test opcodes!)
//!   - LIVE compiled Node/V8 `target/wasm32-unknown-unknown/release/audren_prover.wasm` (`0 B` proving key!)
//!   - Real compiled `audren_mock_router.so`, `audren_mock_hook.so`, `audren_mock_cpi_caller.so`
//!   - Live Mainnet `2,575 lpb` rent & `blake3` syscall deactivated

use std::path::PathBuf;
use std::process::Command;
use std::time::Instant;

use agave_feature_set::FeatureSet;
use audren_client::disclosure::{generate_mode3_threshold_proof, verify_mode3_threshold_proof};
use audren_client::pda::{
    card_pda, escrow_pda, kem_key_registry_pda, kem_page_pda, ledger_page_pda, pool_pda,
    sol_sink_pda, ticket_pda, unwrap_pda, vault_auth_pda, vault_guard_pda,
};
use audren_client::trees::GmaLedgerState;
use audren_client::{
    compute_nullifier_kb, create_bearer_claim_link, inspect_bearer_claim_link, AudrenWallet,
};
use audren_core::{
    AudrenError, DEP_FLAG_DYNAMIC_MEMO, DEP_FLAG_HAS_KEM, DEP_FLAG_NATIVE_SOL,
    DEP_FLAG_NEXT_LEDGER, DEP_FLAG_SEPARATE_RENT_PAYER, DOM_CARD_PAY, DOM_CARD_SWAP,
    DOM_CTX_ESCROW, DOM_CTX_EXIT, DOM_CTX_EXIT_SOL, DOM_CTX_TX, ESCROW_FLAG_FEE_ON_OUTPUT,
    ESCROW_FLAG_HAS_FEE, ESCROW_FLAG_REFUND_LEFTOVER, ESCROW_FLAG_ZERO_OUTPUT, EXIT_FLAG_HAS_FEE,
    EXIT_FLAG_NEXT_LEDGER, EXIT_FLAG_UNWRAP_SOL, FLAG_KEEP_BUFFER_OPEN, OPEN_PAGE_LEDGER,
    PAUSE_HARD_FREEZE, PAUSE_OPEN, PAUSE_SOFT, POOL_LEN, POOL_OFF_KEM_SEQ, POOL_OFF_LEDGER_SEQ,
    PROTOCOL_VERSION, SPL_TOKEN_PROGRAM_ID, SYSTEM_PROGRAM_ID, TL_UNPAUSE, TOKEN_2022_PROGRAM_ID,
    TX_FLAG_NEXT_KEM, TX_FLAG_NEXT_LEDGER, UPDATE_ACCEPT_AUTHORITY, UPDATE_PROPOSE_AUTHORITY,
    UPDATE_QUEUE_TIMELOCK, UPDATE_RENOUNCE_AUTHORITY, UPDATE_SET_GUARDIAN,
    UPDATE_SET_TIMELOCK_DELAY, UPDATE_SET_VAULT_GUARD, VERIFY_FLAG_HAS_AUX, WSOL_MINT,
    XWING_CT_LEN,
};
use audren_prover::memos::{derive_channel_ss, encode_deposit_memo, encode_tx_memo};
use audren_prover::xwing::encapsulate;
use audren_prover::{derive_asset_id_kb, sha256_slices};
use audren_stark_core::field::Kb;
use audren_stark_core::poseidon2::{
    compute_note_cm_kb, digest_to_bytes, sponge_hash_2, DigestKb, DOM_STEALTH,
};
use audren_stark_core::witness::{
    compute_public_inputs, InputNoteWitness, OptionAWitness, OutputNoteWitness,
};
use litesvm::{
    types::{TransactionMetadata, TransactionResult},
    LiteSVM,
};
use rand::rngs::OsRng;
use rand::RngCore;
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
use spl_token_2022_interface::extension::{BaseStateWithExtensionsMut, ExtensionType};

const LIVE_LPB: u64 = 2575;

fn workspace_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).parent().unwrap().parent().unwrap().to_path_buf()
}
fn sys_id() -> Address { Address::new_from_array(SYSTEM_PROGRAM_ID) }
fn spl_id() -> Address { Address::new_from_array(SPL_TOKEN_PROGRAM_ID) }
fn t22_id() -> Address { Address::new_from_array(TOKEN_2022_PROGRAM_ID) }
fn wsol_id() -> Address { Address::new_from_array(WSOL_MINT) }
fn os_seed() -> [u8; 32] { let mut s = [0u8; 32]; OsRng.fill_bytes(&mut s); s }
fn rand_d() -> DigestKb { let s = os_seed(); core::array::from_fn(|i| Kb::new(u32::from_le_bytes(s[i * 4..i * 4 + 4].try_into().unwrap()))) }
fn bl4_b(b: &[Kb; 4]) -> [u8; 16] { let mut o = [0u8; 16]; for i in 0..4 { o[i * 4..i * 4 + 4].copy_from_slice(&b[i].to_le_bytes()); } o }

fn send_v1(svm: &mut LiteSVM, payer: &Keypair, extra: &[&Keypair], ixs: &[Instruction], cu: u32) -> (TransactionResult, usize) {
    let cfg = TransactionConfig { compute_unit_limit: Some(cu), priority_fee: None, loaded_accounts_data_size_limit: Some(4 * 1024 * 1024), heap_size: None };
    let msg = v1::Message::try_compile_with_config(&payer.pubkey(), ixs, svm.latest_blockhash(), cfg).unwrap();
    let mut signers: Vec<&Keypair> = vec![payer];
    signers.extend_from_slice(extra);
    let tx = VersionedTransaction::try_new(VersionedMessage::V1(msg), &signers).unwrap();
    let w = wincode::serialize(&tx).unwrap().len();
    assert!(w <= 4096, "Tx v1 {w} > 4,096 B");
    (svm.send_transaction(tx), w)
}

fn ok(r: TransactionResult, label: &str) -> TransactionMetadata {
    match r {
        Ok(m) => m,
        Err(e) => panic!("{label} FAILED: {:?}\nlogs: {:?}", e.err, e.meta.logs),
    }
}

fn err_code(r: TransactionResult, code: AudrenError, label: &str) {
    match r {
        Ok(_) => panic!("{label} unexpectedly SUCCEEDED (expected Custom({}))", code.code()),
        Err(e) => {
            let s = format!("{:?}", e.err);
            assert!(s.contains(&format!("Custom({})", code.code())), "{label}: got {s} (expected Custom({}))\nlogs: {:?}", code.code(), e.meta.logs);
        }
    }
}

fn sys_create(from: Address, to: Address, lam: u64, space: u64, owner: Address) -> Instruction {
    let mut d = Vec::with_capacity(52);
    d.extend_from_slice(&0u32.to_le_bytes());
    d.extend_from_slice(&lam.to_le_bytes());
    d.extend_from_slice(&space.to_le_bytes());
    d.extend_from_slice(owner.as_ref());
    Instruction { program_id: sys_id(), accounts: vec![AccountMeta::new(from, true), AccountMeta::new(to, true)], data: d }
}

fn make_mint(svm: &mut LiteSVM, mint: Address, dec: u8) {
    let mut d = vec![0u8; 82];
    spl_token_2022_interface::state::Mint { mint_authority: None.into(), supply: 1_000_000_000_000, decimals: dec, is_initialized: true, freeze_authority: None.into() }.pack_into_slice(&mut d);
    let r = svm.minimum_balance_for_rent_exemption(82);
    svm.set_account(mint, Account { lamports: r, data: d, owner: spl_id(), executable: false, rent_epoch: 0 }).unwrap();
}

fn make_tok(svm: &mut LiteSVM, acc: Address, mint: Address, owner: Address, amt: u64) {
    let mut d = vec![0u8; 165];
    let is_nat = mint == wsol_id();
    let r = svm.minimum_balance_for_rent_exemption(165);
    spl_token_2022_interface::state::Account {
        mint, owner, amount: amt, delegate: None.into(),
        state: spl_token_2022_interface::state::AccountState::Initialized,
        is_native: if is_nat { Some(r).into() } else { None.into() },
        delegated_amount: 0, close_authority: None.into(),
    }.pack_into_slice(&mut d);
    svm.set_account(acc, Account { lamports: if is_nat { r + amt } else { r }, data: d, owner: spl_id(), executable: false, rent_epoch: 0 }).unwrap();
}

fn make_t22_mint(svm: &mut LiteSVM, mint: Address, dec: u8, fee_bps: u16, hook_pid: Option<Address>, perm_del: Option<Address>) {
    let mut exts = Vec::new();
    if fee_bps > 0 { exts.push(ExtensionType::TransferFeeConfig); }
    if hook_pid.is_some() { exts.push(ExtensionType::TransferHook); }
    if perm_del.is_some() { exts.push(ExtensionType::PermanentDelegate); }
    let space = ExtensionType::try_calculate_account_len::<spl_token_2022_interface::state::Mint>(&exts).unwrap();
    let mut d = vec![0u8; space];
    let mut st = spl_token_2022_interface::extension::StateWithExtensionsMut::<spl_token_2022_interface::state::Mint>::unpack_uninitialized(&mut d).unwrap();
    if fee_bps > 0 {
        let tf = st.init_extension::<spl_token_2022_interface::extension::transfer_fee::TransferFeeConfig>(true).unwrap();
        tf.older_transfer_fee = spl_token_2022_interface::extension::transfer_fee::TransferFee { epoch: 0.into(), maximum_fee: u64::MAX.into(), transfer_fee_basis_points: fee_bps.into() };
        tf.newer_transfer_fee = tf.older_transfer_fee;
    }
    if let Some(hp) = hook_pid {
        let th = st.init_extension::<spl_token_2022_interface::extension::transfer_hook::TransferHook>(true).unwrap();
        th.program_id = Some(hp).try_into().unwrap();
    }
    if let Some(pd) = perm_del {
        let p = st.init_extension::<spl_token_2022_interface::extension::permanent_delegate::PermanentDelegate>(true).unwrap();
        p.delegate = Some(pd).try_into().unwrap();
    }
    st.base = spl_token_2022_interface::state::Mint { mint_authority: None.into(), supply: 1_000_000_000_000, decimals: dec, is_initialized: true, freeze_authority: None.into() };
    st.pack_base();
    st.init_account_type().unwrap();
    let r = svm.minimum_balance_for_rent_exemption(space);
    svm.set_account(mint, Account { lamports: r, data: d, owner: t22_id(), executable: false, rent_epoch: 0 }).unwrap();
}

#[allow(clippy::too_many_arguments)]
fn make_t22_acc(svm: &mut LiteSVM, acc: Address, mint: Address, owner: Address, amt: u64, with_fee: bool, with_hook: bool, cpi_guard: bool) {
    let mut exts = Vec::new();
    if with_fee { exts.push(ExtensionType::TransferFeeAmount); }
    if with_hook { exts.push(ExtensionType::TransferHookAccount); }
    if cpi_guard { exts.push(ExtensionType::CpiGuard); }
    let space = ExtensionType::try_calculate_account_len::<spl_token_2022_interface::state::Account>(&exts).unwrap();
    let mut d = vec![0u8; space];
    let mut st = spl_token_2022_interface::extension::StateWithExtensionsMut::<spl_token_2022_interface::state::Account>::unpack_uninitialized(&mut d).unwrap();
    if with_fee { st.init_extension::<spl_token_2022_interface::extension::transfer_fee::TransferFeeAmount>(true).unwrap(); }
    if with_hook { st.init_extension::<spl_token_2022_interface::extension::transfer_hook::TransferHookAccount>(true).unwrap(); }
    if cpi_guard {
        let g = st.init_extension::<spl_token_2022_interface::extension::cpi_guard::CpiGuard>(true).unwrap();
        g.lock_cpi = true.into();
    }
    st.base = spl_token_2022_interface::state::Account {
        mint, owner, amount: amt, delegate: None.into(),
        state: spl_token_2022_interface::state::AccountState::Initialized,
        is_native: None.into(), delegated_amount: 0, close_authority: None.into(),
    };
    st.pack_base();
    st.init_account_type().unwrap();
    let r = svm.minimum_balance_for_rent_exemption(space);
    svm.set_account(acc, Account { lamports: r, data: d, owner: t22_id(), executable: false, rent_epoch: 0 }).unwrap();
}

fn tok_bal(svm: &LiteSVM, acc: &Address) -> u64 {
    let d = &svm.get_account(acc).unwrap().data;
    u64::from_le_bytes(d[64..72].try_into().unwrap())
}

/// Invoke REAL compiled `audren_prover.wasm` inside Node/V8 (`0 B` proving key, `TREE_DEPTH = 31`!).
fn prove_via_real_wasm(w: &OptionAWitness, root: DigestKb) -> (Vec<u8>, Vec<u8>) {
    let mut buf = Vec::with_capacity(2530);
    buf.extend_from_slice(&digest_to_bytes(&w.spend_sk));
    buf.extend_from_slice(&digest_to_bytes(&w.tx_asset_id));
    for inp in &w.inputs {
        buf.extend_from_slice(&digest_to_bytes(&inp.eph));
        buf.extend_from_slice(&inp.amount.to_le_bytes());
        buf.extend_from_slice(&bl4_b(&inp.blind));
        buf.extend_from_slice(&inp.leaf_idx.to_le_bytes());
        buf.push(u8::from(inp.is_dummy));
        for s in &inp.merkle_siblings { buf.extend_from_slice(&digest_to_bytes(s)); }
    }
    for out in &w.outputs {
        buf.extend_from_slice(&digest_to_bytes(&out.recipient_pk));
        buf.extend_from_slice(&out.amount.to_le_bytes());
        buf.extend_from_slice(&digest_to_bytes(&out.blind));
    }
    buf.extend_from_slice(&w.pub_out.to_le_bytes());
    buf.extend_from_slice(&w.fee.to_le_bytes());
    buf.extend_from_slice(&w.ctx_hash);
    buf.extend_from_slice(&digest_to_bytes(&root));
    assert_eq!(buf.len(), 2530);

    static WASM_CALL_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let call_id = WASM_CALL_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let wasm_path = workspace_root().join("target/wasm32-unknown-unknown/release/audren_prover.wasm");
    let tmp = std::env::temp_dir().join(format!("audren_wasm_{}_{}", std::process::id(), call_id));
    std::fs::create_dir_all(&tmp).unwrap();
    let wp = tmp.join("w.bin");
    let pp = tmp.join("p.bin");
    let pubp = tmp.join("pub.bin");
    std::fs::write(&wp, &buf).unwrap();

    let script = r#"
const fs = require("fs"), crypto = require("crypto");
(async () => {
  const [wasmP, wP, pP, pubP] = process.argv.slice(1);
  const { instance } = await WebAssembly.instantiate(fs.readFileSync(wasmP), {});
  const { memory, seed_ptr, witness_ptr, proof_ptr, pub_out_ptr, prove_joinsplit_wasm, verify_joinsplit_wasm } = instance.exports;
  new Uint8Array(memory.buffer, seed_ptr(), 32).set(crypto.randomBytes(32));
  const w = fs.readFileSync(wP);
  new Uint8Array(memory.buffer, witness_ptr(), w.length).set(w);
  const plen = prove_joinsplit_wasm(2, w.length);
  if (!plen) process.exit(2);
  if (verify_joinsplit_wasm(2, plen) !== 1) process.exit(3);
  fs.writeFileSync(pP, Buffer.from(new Uint8Array(memory.buffer, proof_ptr(), plen)));
  fs.writeFileSync(pubP, Buffer.from(new Uint8Array(memory.buffer, pub_out_ptr(), 272)));
})();
"#;
    let out = Command::new("node").arg("-e").arg(script).arg(&wasm_path).arg(&wp).arg(&pp).arg(&pubp).output().expect("node");
    assert!(out.status.success(), "WASM prover failed: {}", String::from_utf8_lossy(&out.stderr));
    let res = (std::fs::read(&pp).unwrap(), std::fs::read(&pubp).unwrap());
    let _ = std::fs::remove_dir_all(&tmp);
    res
}

fn upload_pooled(svm: &mut LiteSVM, gw: &Keypair, pid: Address, buf: Address, payload: &[u8], sid: u32, max_tail: usize) -> (usize, Vec<u8>) {
    let tl = payload.len().min(max_tail);
    let pre = payload.len() - tl;
    let mut off = 0usize;
    let mut ci = 0u8;
    let c0 = pre.min(3820);
    let mut d0 = Vec::with_capacity(10 + c0);
    d0.push(0x04); d0.extend_from_slice(&(payload.len() as u32).to_le_bytes()); d0.extend_from_slice(&sid.to_le_bytes()); d0.push(ci); d0.extend_from_slice(&payload[0..c0]);
    ok(send_v1(svm, gw, &[], &[Instruction { program_id: pid, accounts: vec![AccountMeta::new(gw.pubkey(), true), AccountMeta::new(buf, false)], data: d0 }], 15_000).0, "0x04 InitOrResetBuf");
    off += c0; ci += 1;
    while off < pre {
        let l = (pre - off).min(3840);
        let mut d = Vec::with_capacity(10 + l);
        d.push(0x05); d.extend_from_slice(&sid.to_le_bytes()); d.push(ci); d.extend_from_slice(&(off as u32).to_le_bytes()); d.extend_from_slice(&payload[off..off + l]);
        ok(send_v1(svm, gw, &[], &[Instruction { program_id: pid, accounts: vec![AccountMeta::new(gw.pubkey(), true), AccountMeta::new(buf, false)], data: d }], 15_000).0, "0x05 WriteChunk");
        off += l; ci += 1;
    }
    (pre, payload[pre..].to_vec())
}

fn sync_gma_from_svm(svm: &LiteSVM, pid: Address, pool: Address, fetch_kems: bool) -> GmaLedgerState {
    let pd = svm.get_account(&pool).unwrap().data;
    let max_l = u32::from_le_bytes(pd[POOL_OFF_LEDGER_SEQ..POOL_OFF_LEDGER_SEQ + 4].try_into().unwrap());
    let max_k = u32::from_le_bytes(pd[POOL_OFF_KEM_SEQ..POOL_OFF_KEM_SEQ + 4].try_into().unwrap());
    let mut l_accs = Vec::new();
    for s in 0..=max_l {
        if let Some(a) = svm.get_account(&ledger_page_pda(&pid, s).0) { l_accs.push(a.data); }
    }
    let mut k_accs: Vec<Option<Vec<u8>>> = Vec::new();
    for s in 0..=max_k {
        if fetch_kems {
            k_accs.push(svm.get_account(&kem_page_pda(&pid, s).0).map(|a| a.data));
        } else {
            k_accs.push(None);
        }
    }
    let l_refs: Vec<&[u8]> = l_accs.iter().map(|v| v.as_slice()).collect();
    let k_refs: Vec<Option<&[u8]>> = k_accs.iter().map(|v| v.as_deref()).collect();
    GmaLedgerState::from_pages_verified_optional(&pd, &l_refs, &k_refs).expect("gMA pure cold sync MUST match PoolState bit-for-bit!")
}

#[test]
fn audren_full_clean_slate_e2e_and_adversarial_matrix() {
    let t0 = Instant::now();
    let mut fs = FeatureSet::all_enabled();
    fs.deactivate(&agave_feature_set::blake3_syscall_enabled::id());
    let mut svm = LiteSVM::new().with_feature_set(fs).with_sigverify(true).with_blockhash_check(true);
    let lr = Rent { lamports_per_byte: LIVE_LPB, ..Default::default() }; svm.set_sysvar(&lr);

    let root = workspace_root();
    let pid = Keypair::new().pubkey();
    let router_pid = Keypair::new().pubkey();
    let hook_pid = Keypair::new().pubkey();
    let cpi_pid = Keypair::new().pubkey();
    svm.add_program(pid, &std::fs::read(root.join("target/deploy/audren.so")).unwrap()).unwrap();
    svm.add_program(router_pid, &std::fs::read(root.join("target/deploy/audren_mock_router.so")).unwrap()).unwrap();
    svm.add_program(hook_pid, &std::fs::read(root.join("target/deploy/audren_mock_hook.so")).unwrap()).unwrap();
    svm.add_program(cpi_pid, &std::fs::read(root.join("target/deploy/audren_mock_cpi_caller.so")).unwrap()).unwrap();

    let authority = Keypair::new();
    let new_auth = Keypair::new();
    let guardian = Keypair::new();
    let gw = Keypair::new();
    let zero_lam_depositor = Keypair::new(); // 0-lamport signer proving SEPARATE_RENT_PAYER!
    for kp in [&authority, &new_auth, &guardian, &gw] { svm.airdrop(&kp.pubkey(), 200_000_000_000).unwrap(); }

    let (pool, _) = pool_pda(&pid);
    let (vault_auth, _) = vault_auth_pda(&pid);
    let (sol_sink, _) = sol_sink_pda(&pid);
    let (guard_wsol, guard_wsol_b) = vault_guard_pda(&pid, &wsol_id());
    let shard: u8 = 7;
    let (esc_pda, esc_b) = escrow_pda(&pid, shard);
    let (dex_pool, _) = Address::find_program_address(&[b"dex_pool"], &router_pid);

    // =========================================================================
    // [M2-1] 0x01 InitPool + Fail-Closed Opcode Verification
    // =========================================================================
    ok(send_v1(&mut svm, &authority, &[], &[Instruction {
        program_id: pid,
        accounts: vec![AccountMeta::new(authority.pubkey(), true), AccountMeta::new(pool, false), AccountMeta::new_readonly(sys_id(), false)],
        data: vec![0x01],
    }], 100_000).0, "0x01 InitPool");
    let pd0 = svm.get_account(&pool).unwrap().data;
    assert_eq!(pd0.len(), POOL_LEN);
    assert_eq!(pd0[8], PROTOCOL_VERSION);
    for bad_tag in [0x00u8, 0x17, 0x24, 0x25, 0xFF] {
        err_code(send_v1(&mut svm, &authority, &[], &[Instruction { program_id: pid, accounts: vec![AccountMeta::new(authority.pubkey(), true)], data: vec![bad_tag] }], 50_000).0, AudrenError::InvalidInstruction, "Fail-closed unknown opcode");
    }

    // Mints & Vaults: WSOL, USDC, Token-2022 (5% fee + TransferHook), Forbidden T22 (PermanentDelegate), CpiGuard vault
    let mint_usdc = Keypair::new().pubkey();
    let mint_t22 = Keypair::new().pubkey();
    let mint_bad_perm = Keypair::new().pubkey();
    make_mint(&mut svm, wsol_id(), 9);
    make_mint(&mut svm, mint_usdc, 6);
    make_t22_mint(&mut svm, mint_t22, 6, 500, Some(hook_pid), None); // 5% TransferFee + real TransferHook!
    make_t22_mint(&mut svm, mint_bad_perm, 6, 0, None, Some(authority.pubkey()));

    // Initialize real `audren_mock_hook.so` ExtraAccountMetaList + hook_state PDA
    let (extra_metas, _) = Address::find_program_address(&[b"extra-account-metas", mint_t22.as_ref()], &hook_pid);
    let (hook_counter, _) = Address::find_program_address(&[b"hook_state", mint_t22.as_ref()], &hook_pid);
    ok(send_v1(&mut svm, &authority, &[], &[Instruction {
        program_id: hook_pid,
        accounts: vec![AccountMeta::new(authority.pubkey(), true), AccountMeta::new_readonly(mint_t22, false), AccountMeta::new(extra_metas, false), AccountMeta::new(hook_counter, false), AccountMeta::new_readonly(sys_id(), false)],
        data: vec![0x00],
    }], 100_000).0, "InitMockHook");

    let ata_prog = Address::new_from_array(audren_core::ASSOCIATED_TOKEN_PROGRAM_ID);
    let canon_ata = |owner: &Address, tp: &Address, mint: &Address| -> Address {
        Address::find_program_address(&[owner.as_ref(), tp.as_ref(), mint.as_ref()], &ata_prog).0
    };
    let vault_wsol = canon_ata(&vault_auth, &spl_id(), &wsol_id());
    let vault_usdc = canon_ata(&vault_auth, &spl_id(), &mint_usdc);
    let vault_t22 = canon_ata(&vault_auth, &t22_id(), &mint_t22);
    let vault_bad_perm = canon_ata(&vault_auth, &t22_id(), &mint_bad_perm);
    let vault_bad_cpig = Keypair::new().pubkey();
    let non_canon_vault_wsol = Keypair::new().pubkey();
    let esc_wsol = canon_ata(&esc_pda, &spl_id(), &wsol_id());
    let esc_usdc = canon_ata(&esc_pda, &spl_id(), &mint_usdc);
    let dex_in = Keypair::new().pubkey();
    let dex_out = Keypair::new().pubkey();
    let fee_usdc = Keypair::new().pubkey();
    let zero_lam_usdc = Keypair::new().pubkey();
    let auth_t22 = Keypair::new().pubkey();
    let auth_bad_perm = Keypair::new().pubkey();
    make_tok(&mut svm, vault_wsol, wsol_id(), vault_auth, 0);
    make_tok(&mut svm, non_canon_vault_wsol, wsol_id(), vault_auth, 0);
    // Pre-dust vault_wsol with 1 unsynced lamport (M-2 regression test: must NOT break Deposit!)
    svm.airdrop(&vault_wsol, 1).unwrap();
    make_tok(&mut svm, vault_usdc, mint_usdc, vault_auth, 0);
    make_tok(&mut svm, esc_wsol, wsol_id(), esc_pda, 0);
    make_tok(&mut svm, esc_usdc, mint_usdc, esc_pda, 0);
    make_tok(&mut svm, dex_in, wsol_id(), dex_pool, 0);
    make_tok(&mut svm, dex_out, mint_usdc, dex_pool, 50_000_000_000);
    make_tok(&mut svm, fee_usdc, mint_usdc, gw.pubkey(), 0);
    make_tok(&mut svm, zero_lam_usdc, mint_usdc, zero_lam_depositor.pubkey(), 50_000_000);
    make_t22_acc(&mut svm, vault_t22, mint_t22, vault_auth, 0, true, true, false);
    make_t22_acc(&mut svm, auth_t22, mint_t22, authority.pubkey(), 2_000_000, true, true, false);
    make_t22_acc(&mut svm, vault_bad_perm, mint_bad_perm, vault_auth, 0, false, false, false);
    make_t22_acc(&mut svm, auth_bad_perm, mint_bad_perm, authority.pubkey(), 1_000_000, false, false, false);
    make_t22_acc(&mut svm, vault_bad_cpig, mint_t22, vault_auth, 0, true, true, true);

    // Init DexPool (1 SOL -> 250 USDC), VaultGuard (max_single=10 SOL, win=50 SOL), Pooled GW Buffer
    let mut dr = vec![0u8]; dr.extend_from_slice(&250_000_000u64.to_le_bytes()); dr.extend_from_slice(&1_000_000_000u64.to_le_bytes());
    ok(send_v1(&mut svm, &authority, &[], &[Instruction { program_id: router_pid, accounts: vec![AccountMeta::new(authority.pubkey(), true), AccountMeta::new(dex_pool, false), AccountMeta::new_readonly(sys_id(), false)], data: dr }], 100_000).0, "InitDex");

    let mut df = vec![0x0F]; df.extend_from_slice(wsol_id().as_ref()); df.extend_from_slice(&10_000_000_000u64.to_le_bytes()); df.extend_from_slice(&50_000_000_000u64.to_le_bytes()); df.push(guard_wsol_b);
    err_code(send_v1(&mut svm, &gw, &[], &[Instruction { program_id: pid, accounts: vec![AccountMeta::new(gw.pubkey(), true), AccountMeta::new(pool, false), AccountMeta::new(guard_wsol, false), AccountMeta::new_readonly(sys_id(), false)], data: df.clone() }], 50_000).0, AudrenError::Unauthorized, "Non-authority 0x0F rejected");
    ok(send_v1(&mut svm, &authority, &[], &[Instruction { program_id: pid, accounts: vec![AccountMeta::new(authority.pubkey(), true), AccountMeta::new(pool, false), AccountMeta::new(guard_wsol, false), AccountMeta::new_readonly(sys_id(), false)], data: df }], 50_000).0, "0x0F InitVaultGuard");

    let gw_buf = Keypair::new(); let gw_space = 48 + 36_000; let gw_rent = svm.minimum_balance_for_rent_exemption(gw_space);
    ok(send_v1(&mut svm, &gw, &[&gw_buf], &[sys_create(gw.pubkey(), gw_buf.pubkey(), gw_rent, gw_space as u64, pid)], 50_000).0, "Create Pooled GW Buffer");

    let alice_seed = sha256_slices(&[b"M2-ALICE"]);
    let bob_seed = sha256_slices(&[b"M2-BOB"]);
    let charlie_seed = sha256_slices(&[b"M2-CHARLIE"]);
    let alice = AudrenWallet::from_seed(alice_seed);
    let bob = AudrenWallet::from_seed(bob_seed);
    let charlie = AudrenWallet::from_seed(charlie_seed);
    let wsol_asset = derive_asset_id_kb(&WSOL_MINT);
    let usdc_asset = derive_asset_id_kb(mint_usdc.as_array());
    let t22_asset = derive_asset_id_kb(mint_t22.as_array());
    let known = [wsol_asset, usdc_asset, t22_asset];

    // Pre-fund `KemPage #0` with 500,000 lamports (attacker dusting grief test -> MUST still initialize cleanly!)
    let (kp0, _) = kem_page_pda(&pid, 0);
    svm.airdrop(&kp0, 500_000).unwrap();

    // =========================================================================
    // [M2-2] 0x02 Deposit (Native SOL + Inbound CPI `SEPARATE_RENT_PAYER` 0-lamport!) +
    //        0x03 OpenPage 75% Pre-Opener + Seamless LedgerPage #0 -> #1 Rollover!
    // =========================================================================
    let (st_a10, bl_a10, m_a10) = encode_deposit_memo(&alice.view.self_ss, 1u64.to_le_bytes(), &alice.view.spend_pk, &wsol_asset, 10_000_000_000, None);
    let mut d02 = vec![0x02, DEP_FLAG_NATIVE_SOL];
    d02.extend_from_slice(&digest_to_bytes(&st_a10)); d02.extend_from_slice(&bl4_b(&bl_a10));
    d02.extend_from_slice(&10_000_000_000u64.to_le_bytes()); d02.extend_from_slice(&m_a10);
    ok(send_v1(&mut svm, &authority, &[], &[Instruction {
        program_id: pid,
        accounts: vec![
            AccountMeta::new(authority.pubkey(), true), AccountMeta::new(pool, false), AccountMeta::new_readonly(sys_id(), false),
            AccountMeta::new_readonly(wsol_id(), false), AccountMeta::new(vault_wsol, false), AccountMeta::new_readonly(spl_id(), false),
            AccountMeta::new(ledger_page_pda(&pid, 0).0, false), AccountMeta::new_readonly(sys_id(), false),
        ], data: d02,
    }], 250_000).0, "0x02 Native SOL 10 SOL Deposit");

    // 0x03 OpenPage(Ledger, 1) MUST fail BEFORE 75% utilization (`Custom(7039)`)!
    let mut d03 = vec![0x03, OPEN_PAGE_LEDGER]; d03.extend_from_slice(&1u32.to_le_bytes());
    err_code(send_v1(&mut svm, &gw, &[], &[Instruction {
        program_id: pid,
        accounts: vec![AccountMeta::new(gw.pubkey(), true), AccountMeta::new_readonly(pool, false), AccountMeta::new_readonly(ledger_page_pda(&pid, 0).0, false), AccountMeta::new(ledger_page_pda(&pid, 1).0, false), AccountMeta::new_readonly(sys_id(), false)],
        data: d03.clone(),
    }], 50_000).0, AudrenError::PageNotReadyToPreopen, "0x03 OpenPage rejected < 75%");

    // Inbound CPI via `audren_mock_cpi_caller.so` with 0-lamport depositor signer (`SEPARATE_RENT_PAYER`!)
    assert_eq!(svm.get_balance(&zero_lam_depositor.pubkey()).unwrap_or(0), 0);
    let (st_cpi, bl_cpi, m_cpi) = encode_deposit_memo(&alice.view.self_ss, 2u64.to_le_bytes(), &alice.view.spend_pk, &usdc_asset, 50_000_000, None);
    let mut dcpi = vec![DEP_FLAG_SEPARATE_RENT_PAYER];
    dcpi.extend_from_slice(&digest_to_bytes(&st_cpi)); dcpi.extend_from_slice(&bl4_b(&bl_cpi));
    dcpi.extend_from_slice(&50_000_000u64.to_le_bytes()); dcpi.extend_from_slice(&m_cpi);
    ok(send_v1(&mut svm, &gw, &[&zero_lam_depositor], &[Instruction {
        program_id: cpi_pid,
        accounts: vec![
            AccountMeta::new_readonly(pid, false), AccountMeta::new(zero_lam_depositor.pubkey(), true), AccountMeta::new(pool, false),
            AccountMeta::new(zero_lam_usdc, false), AccountMeta::new_readonly(mint_usdc, false), AccountMeta::new(vault_usdc, false),
            AccountMeta::new_readonly(spl_id(), false), AccountMeta::new(ledger_page_pda(&pid, 0).0, false), AccountMeta::new_readonly(sys_id(), false),
            AccountMeta::new(gw.pubkey(), true),
        ], data: dcpi,
    }], 250_000).0, "Inbound CPI Deposit w/ 0-lamport SEPARATE_RENT_PAYER");

    // Fill 136 micro-deposits to cross 75% of LedgerPage #0 (`138 * 56 + 16 = 7,744 >= 7,684`), then pre-open Page #1 via `0x03`!
    for i in 0u64..136 {
        let (st_i, bl_i, m_i) = encode_deposit_memo(&alice.view.self_ss, (100 + i).to_le_bytes(), &alice.view.spend_pk, &wsol_asset, 1_000_000, None);
        let mut di = vec![0x02, DEP_FLAG_NATIVE_SOL];
        di.extend_from_slice(&digest_to_bytes(&st_i)); di.extend_from_slice(&bl4_b(&bl_i)); di.extend_from_slice(&1_000_000u64.to_le_bytes()); di.extend_from_slice(&m_i);
        ok(send_v1(&mut svm, &authority, &[], &[Instruction {
            program_id: pid,
            accounts: vec![
                AccountMeta::new(authority.pubkey(), true), AccountMeta::new(pool, false), AccountMeta::new_readonly(sys_id(), false),
                AccountMeta::new_readonly(wsol_id(), false), AccountMeta::new(vault_wsol, false), AccountMeta::new_readonly(spl_id(), false),
                AccountMeta::new(ledger_page_pda(&pid, 0).0, false), AccountMeta::new_readonly(sys_id(), false),
            ], data: di,
        }], 250_000).0, "Micro-deposit");
    }
    ok(send_v1(&mut svm, &gw, &[], &[Instruction {
        program_id: pid,
        accounts: vec![AccountMeta::new(gw.pubkey(), true), AccountMeta::new_readonly(pool, false), AccountMeta::new_readonly(ledger_page_pda(&pid, 0).0, false), AccountMeta::new(ledger_page_pda(&pid, 1).0, false), AccountMeta::new_readonly(sys_id(), false)],
        data: d03,
    }], 60_000).0, "0x03 OpenPage(Ledger, 1) >= 75% SUCCEEDS!");

    // Push 46 more micro-deposits (`184` total) so Page #0 seamlessly rolls over into pre-opened Page #1 with `0` creation rent spike!
    for i in 136u64..182 {
        let cur_seq = u32::from_le_bytes(svm.get_account(&pool).unwrap().data[POOL_OFF_LEDGER_SEQ..POOL_OFF_LEDGER_SEQ + 4].try_into().unwrap());
        let (st_i, bl_i, m_i) = encode_deposit_memo(&alice.view.self_ss, (100 + i).to_le_bytes(), &alice.view.spend_pk, &wsol_asset, 1_000_000, None);
        let mut di = vec![0x02, DEP_FLAG_NATIVE_SOL | DEP_FLAG_NEXT_LEDGER];
        di.extend_from_slice(&digest_to_bytes(&st_i)); di.extend_from_slice(&bl4_b(&bl_i)); di.extend_from_slice(&1_000_000u64.to_le_bytes()); di.extend_from_slice(&m_i);
        ok(send_v1(&mut svm, &authority, &[], &[Instruction {
            program_id: pid,
            accounts: vec![
                AccountMeta::new(authority.pubkey(), true), AccountMeta::new(pool, false), AccountMeta::new_readonly(sys_id(), false),
                AccountMeta::new_readonly(wsol_id(), false), AccountMeta::new(vault_wsol, false), AccountMeta::new_readonly(spl_id(), false),
                AccountMeta::new(ledger_page_pda(&pid, cur_seq).0, false), AccountMeta::new_readonly(sys_id(), false), AccountMeta::new(ledger_page_pda(&pid, cur_seq + 1).0, false),
            ], data: di,
        }], 250_000).0, "Rollover micro-deposit");
    }
    assert_eq!(u32::from_le_bytes(svm.get_account(&pool).unwrap().data[POOL_OFF_LEDGER_SEQ..POOL_OFF_LEDGER_SEQ + 4].try_into().unwrap()), 1);

    // =========================================================================
    // [M2-3] Token-2022 TLV Safety (`PermanentDelegate`/`CpiGuard` blocked 7036) +
    //        5% TransferFee `DYNAMIC_MEMO` + REAL `audren_mock_hook.so` Deposit!
    // =========================================================================
    let (st_t22, bl_t22, m_t22) = encode_deposit_memo(&alice.view.self_ss, 500u64.to_le_bytes(), &alice.view.spend_pk, &t22_asset, 0, None);
    let pad_t22 = sha256_slices(&[audren_core::DOM_DEP_PAD, &alice.view.self_ss, &500u64.to_le_bytes()]);
    let dyn_mask_t22 = u64::from_le_bytes(pad_t22[0..8].try_into().unwrap());
    // Forbidden PermanentDelegate mint MUST fail `7036`
    let mut d_bad1 = vec![0x02, 0]; d_bad1.extend_from_slice(&digest_to_bytes(&st_t22)); d_bad1.extend_from_slice(&bl4_b(&bl_t22)); d_bad1.extend_from_slice(&100_000u64.to_le_bytes()); d_bad1.extend_from_slice(&m_t22);
    err_code(send_v1(&mut svm, &authority, &[], &[Instruction {
        program_id: pid,
        accounts: vec![AccountMeta::new(authority.pubkey(), true), AccountMeta::new(pool, false), AccountMeta::new(auth_bad_perm, false), AccountMeta::new_readonly(mint_bad_perm, false), AccountMeta::new(vault_bad_perm, false), AccountMeta::new_readonly(t22_id(), false), AccountMeta::new(ledger_page_pda(&pid, 1).0, false), AccountMeta::new_readonly(sys_id(), false)],
        data: d_bad1.clone(),
    }], 250_000).0, AudrenError::UnsupportedMintOrAliasing, "PermanentDelegate mint blocked");
    // Forbidden CpiGuard vault MUST fail `7036`
    err_code(send_v1(&mut svm, &authority, &[], &[Instruction {
        program_id: pid,
        accounts: vec![AccountMeta::new(authority.pubkey(), true), AccountMeta::new(pool, false), AccountMeta::new(auth_t22, false), AccountMeta::new_readonly(mint_t22, false), AccountMeta::new(vault_bad_cpig, false), AccountMeta::new_readonly(t22_id(), false), AccountMeta::new(ledger_page_pda(&pid, 1).0, false), AccountMeta::new_readonly(sys_id(), false)],
        data: d_bad1,
    }], 250_000).0, AudrenError::UnsupportedMintOrAliasing, "CpiGuard vault blocked");

    // Legitimate Token-2022 `5% TransferFee` + real `TransferHook` deposit (`1,000,000 -> net 950,000`)!
    let mut d_t22 = vec![0x02, DEP_FLAG_DYNAMIC_MEMO];
    d_t22.extend_from_slice(&digest_to_bytes(&st_t22)); d_t22.extend_from_slice(&bl4_b(&bl_t22));
    d_t22.extend_from_slice(&1_000_000u64.to_le_bytes()); d_t22.extend_from_slice(&m_t22); d_t22.extend_from_slice(&dyn_mask_t22.to_le_bytes());
    ok(send_v1(&mut svm, &authority, &[], &[Instruction {
        program_id: pid,
        accounts: vec![
            AccountMeta::new(authority.pubkey(), true), AccountMeta::new(pool, false), AccountMeta::new(auth_t22, false),
            AccountMeta::new_readonly(mint_t22, false), AccountMeta::new(vault_t22, false), AccountMeta::new_readonly(t22_id(), false),
            AccountMeta::new(ledger_page_pda(&pid, 1).0, false), AccountMeta::new_readonly(sys_id(), false),
            AccountMeta::new_readonly(extra_metas, false), AccountMeta::new(hook_counter, false), AccountMeta::new_readonly(hook_pid, false),
        ], data: d_t22,
    }], 300_000).0, "Token-2022 5% Fee + TransferHook Deposit");
    assert_eq!(tok_bal(&svm, &vault_t22), 950_000);
    assert_eq!(u64::from_le_bytes(svm.get_account(&hook_counter).unwrap().data[0..8].try_into().unwrap()), 1, "Hook fired on Deposit!");

    // =========================================================================
    // [M2-4] 2-KEM SPLIT ROLLOVER ACROSS `KemPage #0 (pre-funded!) -> #1` +
    //        PQ CONTACT CHANNEL REPEAT SEND (`0 B` KEM, LIVE `.wasm`!)
    // =========================================================================
    // Put 8 X-Wing KEM entries on pre-funded `KemPage #0` (8/9 full -> ONLY 1 slot left!)
    for i in 0u64..8 {
        let (_, ct_dummy) = encapsulate(&charlie.view.xwing_pk).unwrap();
        let (st_i, bl_i, m_i) = encode_deposit_memo(&alice.view.self_ss, (600 + i).to_le_bytes(), &alice.view.spend_pk, &wsol_asset, 1_000_000, None);
        let mut dk = vec![0x02, DEP_FLAG_NATIVE_SOL | DEP_FLAG_HAS_KEM];
        dk.extend_from_slice(&digest_to_bytes(&st_i)); dk.extend_from_slice(&bl4_b(&bl_i));
        dk.extend_from_slice(&1_000_000u64.to_le_bytes()); dk.extend_from_slice(&m_i); dk.extend_from_slice(&ct_dummy);
        ok(send_v1(&mut svm, &authority, &[], &[Instruction {
            program_id: pid,
            accounts: vec![
                AccountMeta::new(authority.pubkey(), true), AccountMeta::new(pool, false), AccountMeta::new_readonly(sys_id(), false),
                AccountMeta::new_readonly(wsol_id(), false), AccountMeta::new(vault_wsol, false), AccountMeta::new_readonly(spl_id(), false),
                AccountMeta::new(ledger_page_pda(&pid, 1).0, false), AccountMeta::new_readonly(sys_id(), false), AccountMeta::new(kem_page_pda(&pid, 0).0, false),
            ], data: dk,
        }], 250_000).0, "Fill KemPage #0 (prefunded!)");
    }
    assert_eq!(u32::from_le_bytes(svm.get_account(&pool).unwrap().data[POOL_OFF_KEM_SEQ..POOL_OFF_KEM_SEQ + 4].try_into().unwrap()), 0);

    // Now Alice sends `3 SOL` to Stranger Bob + `1 SOL` to Stranger Charlie + `6 SOL` change (`n_out=3, n_kem=2`!)
    // Right on the 8/9 boundary -> capsule #1 lands on `KemPage #0` (9/9) AND capsule #2 rolls over to `KemPage #1` (1/9)!
    let gma1 = sync_gma_from_svm(&svm, pid, pool, true);
    let (alice_n1, _) = alice.view.recover_from_gma(&gma1, &known);
    let n_10sol = alice_n1.iter().find(|n| n.amount == 10_000_000_000).unwrap().clone();
    let in_cm1 = compute_note_cm_kb(&sponge_hash_2(DOM_STEALTH, &alice.view.spend_pk, &n_10sol.eph), &wsol_asset, n_10sol.amount, &n_10sol.blind4);
    let nf0_1 = compute_nullifier_kb(&alice.view.nk, &in_cm1, n_10sol.leaf_idx);

    let (xss_b, ct_b) = encapsulate(&bob.view.xwing_pk).unwrap();
    let (xss_c, ct_c) = encapsulate(&charlie.view.xwing_pk).unwrap();
    let chan_bob = derive_channel_ss(&xss_b);
    let chan_charlie = derive_channel_ss(&xss_c);
    let e_a6 = encode_tx_memo(&alice.view.self_ss, &nf0_1, 0, &alice.view.spend_pk, &wsol_asset, 6_000_000_000, None);
    let e_b3 = encode_tx_memo(&chan_bob, &nf0_1, 1, &bob.view.spend_pk, &wsol_asset, 3_000_000_000, Some(0));
    let e_c1 = encode_tx_memo(&chan_charlie, &nf0_1, 2, &charlie.view.spend_pk, &wsol_asset, 1_000_000_000, Some(0));
    let mut memos1 = Vec::with_capacity(39); memos1.extend_from_slice(&e_a6.memo); memos1.extend_from_slice(&e_b3.memo); memos1.extend_from_slice(&e_c1.memo);
    let mut kems1 = Vec::with_capacity(2 * XWING_CT_LEN); kems1.extend_from_slice(&ct_b); kems1.extend_from_slice(&ct_c);
    let ctx1 = sha256_slices(&[DOM_CTX_TX, &[3u8, 2u8], &memos1, &[0u8; 32], &kems1]);
    let w_s1 = OptionAWitness {
        spend_sk: alice.spend_sk, tx_asset_id: wsol_asset,
        inputs: [
            InputNoteWitness { eph: n_10sol.eph, amount: n_10sol.amount, blind: n_10sol.blind4, leaf_idx: n_10sol.leaf_idx, merkle_siblings: gma1.cm_tree.path(n_10sol.leaf_idx), is_dummy: false },
            InputNoteWitness { eph: rand_d(), amount: 0, blind: [Kb(1); 4], leaf_idx: 0, merkle_siblings: [[Kb::ZERO; 8]; 32], is_dummy: true },
        ],
        outputs: [
            OutputNoteWitness { recipient_pk: e_a6.stealth, amount: 6_000_000_000, blind: e_a6.raw_blind },
            OutputNoteWitness { recipient_pk: e_b3.stealth, amount: 3_000_000_000, blind: e_b3.raw_blind },
            OutputNoteWitness { recipient_pk: e_c1.stealth, amount: 1_000_000_000, blind: e_c1.raw_blind },
        ],
        pub_out: 0, fee: 0, ctx_hash: ctx1,
    };
    // LIVE Node/V8 `audren_prover.wasm` proof (`TREE_DEPTH = 31`!)
    let (prf1, pub1) = prove_via_real_wasm(&w_s1, gma1.cm_tree.root());
    let pi1 = compute_public_inputs(&w_s1, gma1.cm_tree.root());
    assert_eq!(pub1, pi1.to_bytes());
    assert_eq!(digest_to_bytes(&pi1.pub_asset_id), [0u8; 32], "MASP asset privacy!");

    let mut pl1 = Vec::with_capacity(prf1.len() + kems1.len()); pl1.extend_from_slice(&prf1); pl1.extend_from_slice(&kems1);
    let (to1, tb1) = upload_pooled(&mut svm, &gw, pid, gw_buf.pubkey(), &pl1, 1, 2000);
    let (tk1, tk1_b) = ticket_pda(&pid, &gw.pubkey(), 1);
    let mut d08_1 = vec![0x08, 2 | FLAG_KEEP_BUFFER_OPEN | VERIFY_FLAG_HAS_AUX];
    d08_1.extend_from_slice(&1u64.to_le_bytes()); d08_1.push(tk1_b); d08_1.extend_from_slice(&[0u8; 32]);
    d08_1.extend_from_slice(&pub1); d08_1.extend_from_slice(&((2 * XWING_CT_LEN) as u16).to_le_bytes());
    if !tb1.is_empty() { d08_1.extend_from_slice(&(to1 as u32).to_le_bytes()); d08_1.extend_from_slice(&tb1); }
    let m08_1 = ok(send_v1(&mut svm, &gw, &[], &[Instruction { program_id: pid, accounts: vec![AccountMeta::new(gw.pubkey(), true), AccountMeta::new(gw_buf.pubkey(), false), AccountMeta::new(tk1, false), AccountMeta::new_readonly(sys_id(), false)], data: d08_1 }], 1_400_000).0, "0x08 Verify LIVE WASM D31 proof");

    let (w0_1, w1_1) = gma1.imt.prepare_pair(digest_to_bytes(&pi1.nf0), digest_to_bytes(&pi1.nf1)).unwrap();
    let mut d09_1 = vec![0x09, 3, 2, TX_FLAG_NEXT_LEDGER | TX_FLAG_NEXT_KEM | FLAG_KEEP_BUFFER_OPEN];
    d09_1.extend_from_slice(&memos1); d09_1.extend_from_slice(&w0_1); d09_1.extend_from_slice(&w1_1);
    let m09_1 = ok(send_v1(&mut svm, &gw, &[], &[Instruction {
        program_id: pid,
        accounts: vec![
            AccountMeta::new(gw.pubkey(), true), AccountMeta::new(pool, false), AccountMeta::new(tk1, false), AccountMeta::new(gw.pubkey(), false),
            AccountMeta::new(ledger_page_pda(&pid, 1).0, false), AccountMeta::new_readonly(sys_id(), false), AccountMeta::new(ledger_page_pda(&pid, 2).0, false),
            AccountMeta::new(gw_buf.pubkey(), false), AccountMeta::new(kem_page_pda(&pid, 0).0, false), AccountMeta::new(kem_page_pda(&pid, 1).0, false),
        ], data: d09_1,
    }], 400_000).0, "0x09 Transact 2-KEM SPLIT ROLLOVER (#0->#1)!");
    assert_eq!(u32::from_le_bytes(svm.get_account(&pool).unwrap().data[POOL_OFF_KEM_SEQ..POOL_OFF_KEM_SEQ + 4].try_into().unwrap()), 1, "2-KEM split rollover MUST advance kem_page_seq 0 -> 1!");

    // Send #2 to Repeat Contact Bob (`2 SOL` -> `0 B` in KemPage, ONLY `156 B` in LedgerPage, LIVE `.wasm`!)
    let gma2 = sync_gma_from_svm(&svm, pid, pool, true);
    let (alice_n2, _) = alice.view.recover_from_gma(&gma2, &known);
    let n_6sol = alice_n2.iter().find(|n| n.amount == 6_000_000_000).unwrap().clone();
    let in_cm2 = compute_note_cm_kb(&sponge_hash_2(DOM_STEALTH, &alice.view.spend_pk, &n_6sol.eph), &wsol_asset, n_6sol.amount, &n_6sol.blind4);
    let nf0_2 = compute_nullifier_kb(&alice.view.nk, &in_cm2, n_6sol.leaf_idx);
    let e_a4 = encode_tx_memo(&alice.view.self_ss, &nf0_2, 0, &alice.view.spend_pk, &wsol_asset, 4_000_000_000, None);
    let e_b2 = encode_tx_memo(&chan_bob, &nf0_2, 1, &bob.view.spend_pk, &wsol_asset, 2_000_000_000, Some(1));
    let mut memos2 = Vec::with_capacity(26); memos2.extend_from_slice(&e_a4.memo); memos2.extend_from_slice(&e_b2.memo);
    let ctx2 = sha256_slices(&[DOM_CTX_TX, &[2u8, 0u8], &memos2, &[0u8; 32], &[]]);
    let w_s2 = OptionAWitness {
        spend_sk: alice.spend_sk, tx_asset_id: wsol_asset,
        inputs: [
            InputNoteWitness { eph: n_6sol.eph, amount: n_6sol.amount, blind: n_6sol.blind4, leaf_idx: n_6sol.leaf_idx, merkle_siblings: gma2.cm_tree.path(n_6sol.leaf_idx), is_dummy: false },
            InputNoteWitness { eph: rand_d(), amount: 0, blind: [Kb(1); 4], leaf_idx: 0, merkle_siblings: [[Kb::ZERO; 8]; 32], is_dummy: true },
        ],
        outputs: [
            OutputNoteWitness { recipient_pk: e_a4.stealth, amount: 4_000_000_000, blind: e_a4.raw_blind },
            OutputNoteWitness { recipient_pk: e_b2.stealth, amount: 2_000_000_000, blind: e_b2.raw_blind },
            OutputNoteWitness { recipient_pk: rand_d(), amount: 0, blind: rand_d() },
        ],
        pub_out: 0, fee: 0, ctx_hash: ctx2,
    };
    let (prf2, pub2) = prove_via_real_wasm(&w_s2, gma2.cm_tree.root());
    let pi2 = compute_public_inputs(&w_s2, gma2.cm_tree.root());
    let (to2, tb2) = upload_pooled(&mut svm, &gw, pid, gw_buf.pubkey(), &prf2, 2, 3400);
    let (tk2, tk2_b) = ticket_pda(&pid, &gw.pubkey(), 2);
    let mut d08_2 = vec![0x08, 2 | FLAG_KEEP_BUFFER_OPEN];
    d08_2.extend_from_slice(&2u64.to_le_bytes()); d08_2.push(tk2_b); d08_2.extend_from_slice(&[0u8; 32]); d08_2.extend_from_slice(&pub2);
    if !tb2.is_empty() { d08_2.extend_from_slice(&(to2 as u32).to_le_bytes()); d08_2.extend_from_slice(&tb2); }
    ok(send_v1(&mut svm, &gw, &[], &[Instruction { program_id: pid, accounts: vec![AccountMeta::new(gw.pubkey(), true), AccountMeta::new(gw_buf.pubkey(), false), AccountMeta::new(tk2, false), AccountMeta::new_readonly(sys_id(), false)], data: d08_2 }], 1_400_000).0, "0x08 Send #2");
    let (w0_2, w1_2) = gma2.imt.prepare_pair(digest_to_bytes(&pi2.nf0), digest_to_bytes(&pi2.nf1)).unwrap();
    let mut d09_2 = vec![0x09, 2, 0, 0]; d09_2.extend_from_slice(&memos2); d09_2.extend_from_slice(&w0_2); d09_2.extend_from_slice(&w1_2);
    ok(send_v1(&mut svm, &gw, &[], &[Instruction {
        program_id: pid,
        accounts: vec![AccountMeta::new(gw.pubkey(), true), AccountMeta::new(pool, false), AccountMeta::new(tk2, false), AccountMeta::new(gw.pubkey(), false), AccountMeta::new(ledger_page_pda(&pid, 1).0, false), AccountMeta::new_readonly(sys_id(), false)],
        data: d09_2,
    }], 300_000).0, "0x09 Repeat Contact Bob (0 B KEM!)");

    // =========================================================================
    // [M2-5] 0x0A ExecViaEscrow (Shard #7, `FEE_ON_OUTPUT` + `REFUND_LEFTOVER` -> `201 B` `LedgerPage`!)
    //        Alice swaps `1.0 SOL` of her `4.0 SOL` note -> `3.0 SOL` change + `240 USDC` + `10 USDC` relayer fee!
    // =========================================================================
    let gma3 = sync_gma_from_svm(&svm, pid, pool, true);
    let (alice_n3, _) = alice.view.recover_from_gma(&gma3, &known);
    let n_4sol = alice_n3.iter().find(|n| n.amount == 4_000_000_000).unwrap().clone();
    let in_cm3 = compute_note_cm_kb(&sponge_hash_2(DOM_STEALTH, &alice.view.spend_pk, &n_4sol.eph), &wsol_asset, n_4sol.amount, &n_4sol.blind4);
    let nf0_3 = compute_nullifier_kb(&alice.view.nk, &in_cm3, n_4sol.leaf_idx);

    let e_sw_chg = encode_tx_memo(&alice.view.self_ss, &nf0_3, 0, &alice.view.spend_pk, &wsol_asset, 3_000_000_000, None);
    let e_sw_out = encode_tx_memo(&alice.view.self_ss, &nf0_3, 1, &alice.view.spend_pk, &usdc_asset, 0, None);
    let e_sw_ref = encode_tx_memo(&alice.view.self_ss, &nf0_3, 2, &alice.view.spend_pk, &wsol_asset, 0, None);
    let sw_flags = ESCROW_FLAG_HAS_FEE | ESCROW_FLAG_FEE_ON_OUTPUT | ESCROW_FLAG_REFUND_LEFTOVER;
    let mut sw_hdr = Vec::with_capacity(183);
    sw_hdr.extend_from_slice(&10_000_000u64.to_le_bytes()); // out_fee = 10 USDC
    sw_hdr.extend_from_slice(&230_000_000u64.to_le_bytes()); // min_out = 230 USDC
    sw_hdr.extend_from_slice(&digest_to_bytes(&e_sw_out.stealth));
    sw_hdr.extend_from_slice(&digest_to_bytes(&usdc_asset));
    sw_hdr.extend_from_slice(&bl4_b(&e_sw_out.eff_blind4));
    sw_hdr.extend_from_slice(&e_sw_chg.memo);
    sw_hdr.extend_from_slice(&e_sw_out.memo[0..3]);
    sw_hdr.extend_from_slice(&e_sw_out.dyn_mask.to_le_bytes());
    sw_hdr.extend_from_slice(&e_sw_out.memo[11..13]);
    sw_hdr.extend_from_slice(&digest_to_bytes(&e_sw_ref.stealth));
    sw_hdr.extend_from_slice(&bl4_b(&e_sw_ref.eff_blind4));
    sw_hdr.extend_from_slice(&e_sw_ref.memo[0..3]);
    sw_hdr.extend_from_slice(&e_sw_ref.dyn_mask.to_le_bytes());
    sw_hdr.extend_from_slice(&e_sw_ref.memo[11..13]);
    assert_eq!(sw_hdr.len(), 183);
    let ctx_sw = sha256_slices(&[DOM_CTX_ESCROW, &[sw_flags], &sw_hdr, fee_usdc.as_ref(), &[], &[0u8; 32], &[0u8; 32]]);

    let w_sw = OptionAWitness {
        spend_sk: alice.spend_sk, tx_asset_id: wsol_asset,
        inputs: [
            InputNoteWitness { eph: n_4sol.eph, amount: n_4sol.amount, blind: n_4sol.blind4, leaf_idx: n_4sol.leaf_idx, merkle_siblings: gma3.cm_tree.path(n_4sol.leaf_idx), is_dummy: false },
            InputNoteWitness { eph: rand_d(), amount: 0, blind: [Kb(1); 4], leaf_idx: 0, merkle_siblings: [[Kb::ZERO; 8]; 32], is_dummy: true },
        ],
        outputs: [
            OutputNoteWitness { recipient_pk: e_sw_chg.stealth, amount: 3_000_000_000, blind: e_sw_chg.raw_blind },
            OutputNoteWitness { recipient_pk: rand_d(), amount: 0, blind: rand_d() },
            OutputNoteWitness { recipient_pk: rand_d(), amount: 0, blind: rand_d() },
        ],
        pub_out: 1_000_000_000, fee: 0, ctx_hash: ctx_sw,
    };
    let (prf_sw, pub_sw) = prove_via_real_wasm(&w_sw, gma3.cm_tree.root());
    let pi_sw = compute_public_inputs(&w_sw, gma3.cm_tree.root());
    let (to_sw, tb_sw) = upload_pooled(&mut svm, &gw, pid, gw_buf.pubkey(), &prf_sw, 3, 3400);
    let (tk_sw, tk_sw_b) = ticket_pda(&pid, &gw.pubkey(), 3);
    let mut d08_sw = vec![0x08, 2 | FLAG_KEEP_BUFFER_OPEN];
    d08_sw.extend_from_slice(&3u64.to_le_bytes()); d08_sw.push(tk_sw_b); d08_sw.extend_from_slice(&[0u8; 32]); d08_sw.extend_from_slice(&pub_sw);
    if !tb_sw.is_empty() { d08_sw.extend_from_slice(&(to_sw as u32).to_le_bytes()); d08_sw.extend_from_slice(&tb_sw); }
    ok(send_v1(&mut svm, &gw, &[], &[Instruction { program_id: pid, accounts: vec![AccountMeta::new(gw.pubkey(), true), AccountMeta::new(gw_buf.pubkey(), false), AccountMeta::new(tk_sw, false), AccountMeta::new_readonly(sys_id(), false)], data: d08_sw }], 1_400_000).0, "0x08 Swap");

    let (w0_sw, w1_sw) = gma3.imt.prepare_pair(digest_to_bytes(&pi_sw.nf0), digest_to_bytes(&pi_sw.nf1)).unwrap();
    // Mock router partial fill: consumes 0.8 SOL -> outputs 250 USDC (leaves 0.2 SOL refunded into private `cm2`!)
    let mut rix = vec![5u8, 0]; rix.extend_from_slice(&800_000_000u64.to_le_bytes()); rix.extend_from_slice(&250_000_000u64.to_le_bytes()); rix.push(9); rix.push(6);
    let mut d0a = vec![0x0A, shard, esc_b, sw_flags, 0, 0, 0];
    d0a.extend_from_slice(&sw_hdr); d0a.extend_from_slice(&w0_sw); d0a.extend_from_slice(&w1_sw);
    d0a.extend_from_slice(&(rix.len() as u16).to_le_bytes()); d0a.extend_from_slice(&rix);
    let (u_dummy, _) = unwrap_pda(&pid, &digest_to_bytes(&pi_sw.nf0));
    let m0a = ok(send_v1(&mut svm, &gw, &[], &[Instruction {
        program_id: pid,
        accounts: vec![
            AccountMeta::new(gw.pubkey(), true), AccountMeta::new(pool, false), AccountMeta::new(tk_sw, false), AccountMeta::new(gw.pubkey(), false),
            AccountMeta::new_readonly(vault_auth, false), AccountMeta::new(esc_pda, false), AccountMeta::new(vault_wsol, false), AccountMeta::new(esc_wsol, false),
            AccountMeta::new_readonly(wsol_id(), false), AccountMeta::new_readonly(spl_id(), false), AccountMeta::new(vault_usdc, false), AccountMeta::new(esc_usdc, false),
            AccountMeta::new_readonly(mint_usdc, false), AccountMeta::new_readonly(spl_id(), false), AccountMeta::new(fee_usdc, false), AccountMeta::new(guard_wsol, false),
            AccountMeta::new(u_dummy, false), AccountMeta::new(sol_sink, false), AccountMeta::new(ledger_page_pda(&pid, 1).0, false), AccountMeta::new_readonly(sys_id(), false),
            AccountMeta::new_readonly(router_pid, false),
            AccountMeta::new_readonly(esc_pda, false), AccountMeta::new(esc_wsol, false), AccountMeta::new(dex_in, false), AccountMeta::new_readonly(dex_pool, false),
            AccountMeta::new(dex_out, false), AccountMeta::new(esc_usdc, false), AccountMeta::new_readonly(wsol_id(), false), AccountMeta::new_readonly(mint_usdc, false),
            AccountMeta::new_readonly(spl_id(), false), AccountMeta::new_readonly(spl_id(), false),
        ], data: d0a,
    }], 500_000).0, "0x0A ExecViaEscrow (FEE_ON_OUTPUT + REFUND_LEFTOVER!)");
    assert_eq!(tok_bal(&svm, &fee_usdc), 10_000_000, "10 USDC FEE_ON_OUTPUT paid to relayer!");
    let _ = ESCROW_FLAG_ZERO_OUTPUT;

    // =========================================================================
    // [M2-6] 0x0E RegisterKemKey + Mode 3 PQ ZK Threshold Proof + Governance (`PAUSE_SOFT`/`HARD` +
    //        0x0B Prefunded Unwrap & Token-2022 Hook Exit + Aliasing Reject + Timelock + Renounce!)
    // =========================================================================
    let (kreg, _) = kem_key_registry_pda(&pid, &bob.view.xwing_pk);
    let mut d0e = vec![0x0E]; d0e.extend_from_slice(&bob.view.xwing_pk);
    ok(send_v1(&mut svm, &authority, &[], &[Instruction { program_id: pid, accounts: vec![AccountMeta::new(authority.pubkey(), true), AccountMeta::new(kreg, false), AccountMeta::new_readonly(sys_id(), false)], data: d0e.clone() }], 50_000).0, "0x0E RegisterKemKey");
    ok(send_v1(&mut svm, &gw, &[], &[Instruction { program_id: pid, accounts: vec![AccountMeta::new(gw.pubkey(), true), AccountMeta::new(kreg, false), AccountMeta::new_readonly(sys_id(), false)], data: d0e }], 50_000).0, "0x0E RegisterKemKey idempotent");

    // Verify Mode 3 PQ ZK Threshold Proof (Bob proves `>= 4.0 SOL` hiding his `5.0 SOL` live gMA balance!)
    let gma4 = sync_gma_from_svm(&svm, pid, pool, true);
    let (bob_n4, bob_chans) = bob.view.recover_from_gma(&gma4, &known);
    assert_eq!(bob_chans, 1);
    assert_eq!(bob_n4.len(), 2, "Bob cold-recovered BOTH Send #1 (3 SOL) + Send #2 (2 SOL, 0 B KEM!)");
    let (tbp_w0, tbp_w1) = (gma4.imt.non_membership_witness(&bob_n4[0].nullifier).unwrap(), gma4.imt.non_membership_witness(&bob_n4[1].nullifier).unwrap());
    let tbp = generate_mode3_threshold_proof(
        bob.spend_sk, wsol_asset,
        [
            InputNoteWitness { eph: bob_n4[0].eph, amount: bob_n4[0].amount, blind: bob_n4[0].blind4, leaf_idx: bob_n4[0].leaf_idx, merkle_siblings: gma4.cm_tree.path(bob_n4[0].leaf_idx), is_dummy: false },
            InputNoteWitness { eph: bob_n4[1].eph, amount: bob_n4[1].amount, blind: bob_n4[1].blind4, leaf_idx: bob_n4[1].leaf_idx, merkle_siblings: gma4.cm_tree.path(bob_n4[1].leaf_idx), is_dummy: false },
        ],
        gma4.cm_tree.root(), tbp_w0, tbp_w1, 4_000_000_000, [0x77; 32], os_seed(),
    ).unwrap();
    assert!(verify_mode3_threshold_proof(&tbp, &gma4.cm_tree.root_bytes(), &gma4.imt.root()));

    // Set Guardian -> Guardian escalates `PAUSE_SOFT = 1`!
    let mut d_sg = vec![0x11, UPDATE_SET_GUARDIAN]; d_sg.extend_from_slice(guardian.pubkey().as_ref());
    ok(send_v1(&mut svm, &authority, &[], &[Instruction { program_id: pid, accounts: vec![AccountMeta::new(authority.pubkey(), true), AccountMeta::new(pool, false)], data: d_sg }], 50_000).0, "SetGuardian");
    ok(send_v1(&mut svm, &guardian, &[], &[Instruction { program_id: pid, accounts: vec![AccountMeta::new(guardian.pubkey(), true), AccountMeta::new(pool, false)], data: vec![0x10, PAUSE_SOFT] }], 50_000).0, "Guardian PAUSE_SOFT");

    // Under `PAUSE_SOFT = 1`: Bob's 2-input `0x0B Exit` (5.0 SOL Native SOL Unwrap!) MUST STILL SUCCEED!
    // Also pre-fund `unwrap_pda` with `10,000` lamports (grief test!) AND verify aliasing dst==unwrap_pda rejected `7036`!
    let bob_cold = Keypair::new().pubkey();
    let ctx_ex = sha256_slices(&[DOM_CTX_EXIT_SOL, bob_cold.as_ref()]);
    let w_ex = OptionAWitness {
        spend_sk: bob.spend_sk, tx_asset_id: wsol_asset,
        inputs: [
            InputNoteWitness { eph: bob_n4[0].eph, amount: bob_n4[0].amount, blind: bob_n4[0].blind4, leaf_idx: bob_n4[0].leaf_idx, merkle_siblings: gma4.cm_tree.path(bob_n4[0].leaf_idx), is_dummy: false },
            InputNoteWitness { eph: bob_n4[1].eph, amount: bob_n4[1].amount, blind: bob_n4[1].blind4, leaf_idx: bob_n4[1].leaf_idx, merkle_siblings: gma4.cm_tree.path(bob_n4[1].leaf_idx), is_dummy: false },
        ],
        outputs: [OutputNoteWitness { recipient_pk: rand_d(), amount: 0, blind: rand_d() }, OutputNoteWitness { recipient_pk: rand_d(), amount: 0, blind: rand_d() }, OutputNoteWitness { recipient_pk: rand_d(), amount: 0, blind: rand_d() }],
        pub_out: 5_000_000_000, fee: 0, ctx_hash: ctx_ex,
    };
    let (prf_ex, pub_ex) = prove_via_real_wasm(&w_ex, gma4.cm_tree.root());
    let pi_ex = compute_public_inputs(&w_ex, gma4.cm_tree.root());
    let (u_bob, _) = unwrap_pda(&pid, &digest_to_bytes(&pi_ex.nf0));
    svm.airdrop(&u_bob, 500_000).unwrap(); // Pre-fund grief test on unwrap_pda!
    let (to_ex, tb_ex) = upload_pooled(&mut svm, &gw, pid, gw_buf.pubkey(), &prf_ex, 4, 1000);
    let (w0_ex, w1_ex) = gma4.imt.prepare_pair(digest_to_bytes(&pi_ex.nf0), digest_to_bytes(&pi_ex.nf1)).unwrap();
    let mut d0b = vec![0x0B, 2 | FLAG_KEEP_BUFFER_OPEN | EXIT_FLAG_UNWRAP_SOL | EXIT_FLAG_NEXT_LEDGER];
    d0b.extend_from_slice(&pub_ex); d0b.extend_from_slice(&w0_ex); d0b.extend_from_slice(&w1_ex);
    if !tb_ex.is_empty() { d0b.extend_from_slice(&(to_ex as u32).to_le_bytes()); d0b.extend_from_slice(&tb_ex); }
    // Relayer destination-substitution guard: swapping dst to unwrap_pda MUST fail (`Custom(7034)`)!
    err_code(send_v1(&mut svm, &gw, &[], &[Instruction {
        program_id: pid,
        accounts: vec![
            AccountMeta::new(gw.pubkey(), true), AccountMeta::new(pool, false), AccountMeta::new(gw_buf.pubkey(), false),
            AccountMeta::new_readonly(vault_auth, false), AccountMeta::new(vault_wsol, false), AccountMeta::new_readonly(wsol_id(), false),
            AccountMeta::new(u_bob, false), AccountMeta::new_readonly(spl_id(), false), AccountMeta::new(guard_wsol, false),
            AccountMeta::new(ledger_page_pda(&pid, 1).0, false), AccountMeta::new_readonly(sys_id(), false),
            AccountMeta::new(u_bob, false), AccountMeta::new(sol_sink, false), AccountMeta::new(ledger_page_pda(&pid, 2).0, false),
        ], data: d0b.clone(),
    }], 1_400_000).0, AudrenError::ContextHashMismatch, "0x0B relayer dst substitution rejected!");
    let m0b = ok(send_v1(&mut svm, &gw, &[], &[Instruction {
        program_id: pid,
        accounts: vec![
            AccountMeta::new(gw.pubkey(), true), AccountMeta::new(pool, false), AccountMeta::new(gw_buf.pubkey(), false),
            AccountMeta::new_readonly(vault_auth, false), AccountMeta::new(vault_wsol, false), AccountMeta::new_readonly(wsol_id(), false),
            AccountMeta::new(bob_cold, false), AccountMeta::new_readonly(spl_id(), false), AccountMeta::new(guard_wsol, false),
            AccountMeta::new(ledger_page_pda(&pid, 1).0, false), AccountMeta::new_readonly(sys_id(), false),
            AccountMeta::new(u_bob, false), AccountMeta::new(sol_sink, false), AccountMeta::new(ledger_page_pda(&pid, 2).0, false),
        ], data: d0b,
    }], 1_400_000).0, "0x0B Exit under PAUSE_SOFT w/ prefunded unwrap_pda!");
    assert_eq!(svm.get_balance(&bob_cold).unwrap(), 5_000_000_000);

    // Post-spend Mode 3 proof MUST NOW FAIL offline IMT check!
    let gma5 = sync_gma_from_svm(&svm, pid, pool, true);
    assert!(!verify_mode3_threshold_proof(&tbp, &gma4.cm_tree.root_bytes(), &gma5.imt.root()), "Spent Mode 3 proof rejected!");

    // Also exit Alice's Token-2022 (`950,000`) via `0x0B Exit` (`TransferChecked + TransferHook`!)
    let (alice_n5, _) = alice.view.recover_from_gma(&gma5, &known);
    let n_t22 = alice_n5.iter().find(|n| n.asset_id == t22_asset).unwrap().clone();
    assert_eq!(n_t22.amount, 950_000);
    let dst_t22 = Keypair::new().pubkey();
    make_t22_acc(&mut svm, dst_t22, mint_t22, authority.pubkey(), 0, true, true, false);
    let (guard_t22, _) = vault_guard_pda(&pid, &mint_t22);
    let ctx_t22 = sha256_slices(&[DOM_CTX_EXIT, dst_t22.as_ref()]);
    let w_t22 = OptionAWitness {
        spend_sk: alice.spend_sk, tx_asset_id: t22_asset,
        inputs: [
            InputNoteWitness { eph: n_t22.eph, amount: n_t22.amount, blind: n_t22.blind4, leaf_idx: n_t22.leaf_idx, merkle_siblings: gma5.cm_tree.path(n_t22.leaf_idx), is_dummy: false },
            InputNoteWitness { eph: rand_d(), amount: 0, blind: [Kb(1); 4], leaf_idx: 0, merkle_siblings: [[Kb::ZERO; 8]; 32], is_dummy: true },
        ],
        outputs: [OutputNoteWitness { recipient_pk: rand_d(), amount: 0, blind: rand_d() }, OutputNoteWitness { recipient_pk: rand_d(), amount: 0, blind: rand_d() }, OutputNoteWitness { recipient_pk: rand_d(), amount: 0, blind: rand_d() }],
        pub_out: 950_000, fee: 0, ctx_hash: ctx_t22,
    };
    let (prf_t22, pub_t22) = prove_via_real_wasm(&w_t22, gma5.cm_tree.root());
    let pi_t22 = compute_public_inputs(&w_t22, gma5.cm_tree.root());
    let (to_t, tb_t) = upload_pooled(&mut svm, &gw, pid, gw_buf.pubkey(), &prf_t22, 5, 1000);
    let (w0_t, w1_t) = gma5.imt.prepare_pair(digest_to_bytes(&pi_t22.nf0), digest_to_bytes(&pi_t22.nf1)).unwrap();
    let mut d0b_t = vec![0x0B, 2 | FLAG_KEEP_BUFFER_OPEN];
    d0b_t.extend_from_slice(&pub_t22); d0b_t.extend_from_slice(&w0_t); d0b_t.extend_from_slice(&w1_t);
    if !tb_t.is_empty() { d0b_t.extend_from_slice(&(to_t as u32).to_le_bytes()); d0b_t.extend_from_slice(&tb_t); }
    ok(send_v1(&mut svm, &gw, &[], &[Instruction {
        program_id: pid,
        accounts: vec![
            AccountMeta::new(gw.pubkey(), true), AccountMeta::new(pool, false), AccountMeta::new(gw_buf.pubkey(), false),
            AccountMeta::new_readonly(vault_auth, false), AccountMeta::new(vault_t22, false), AccountMeta::new_readonly(mint_t22, false),
            AccountMeta::new(dst_t22, false), AccountMeta::new_readonly(t22_id(), false), AccountMeta::new(guard_t22, false),
            AccountMeta::new(ledger_page_pda(&pid, 1).0, false), AccountMeta::new_readonly(sys_id(), false),
            AccountMeta::new_readonly(extra_metas, false), AccountMeta::new(hook_counter, false), AccountMeta::new_readonly(hook_pid, false),
        ], data: d0b_t,
    }], 1_400_000).0, "0x0B Token-2022 TransferHook Exit under PAUSE_SOFT!");
    assert_eq!(tok_bal(&svm, &vault_t22), 0);
    assert_eq!(u64::from_le_bytes(svm.get_account(&hook_counter).unwrap().data[0..8].try_into().unwrap()), 2, "Hook fired on T22 Exit!");

    // Guardian escalates `PAUSE_HARD_FREEZE = 2` -> unpause by guardian blocked (`7001`), authority timelock unpause -> 2-step authority auto-revokes guardian!
    ok(send_v1(&mut svm, &guardian, &[], &[Instruction { program_id: pid, accounts: vec![AccountMeta::new(guardian.pubkey(), true), AccountMeta::new(pool, false)], data: vec![0x10, PAUSE_HARD_FREEZE] }], 50_000).0, "PAUSE_HARD_FREEZE");
    err_code(send_v1(&mut svm, &guardian, &[], &[Instruction { program_id: pid, accounts: vec![AccountMeta::new(guardian.pubkey(), true), AccountMeta::new(pool, false)], data: vec![0x10, PAUSE_OPEN] }], 50_000).0, AudrenError::Unauthorized, "Guardian cannot unpause");
    let mut d_td = vec![0x11, UPDATE_SET_TIMELOCK_DELAY]; d_td.extend_from_slice(&5u64.to_le_bytes());
    ok(send_v1(&mut svm, &authority, &[], &[Instruction { program_id: pid, accounts: vec![AccountMeta::new(authority.pubkey(), true), AccountMeta::new(pool, false)], data: d_td }], 50_000).0, "SetTimelockDelay=5");
    let tl_h = sha256_slices(&[b"audren/pq/tl|", &[TL_UNPAUSE], &[PAUSE_OPEN]]);
    let mut d_qt = vec![0x11, UPDATE_QUEUE_TIMELOCK, TL_UNPAUSE]; d_qt.extend_from_slice(&tl_h);
    ok(send_v1(&mut svm, &authority, &[], &[Instruction { program_id: pid, accounts: vec![AccountMeta::new(authority.pubkey(), true), AccountMeta::new(pool, false)], data: d_qt }], 50_000).0, "QueueTimelock(UNPAUSE)");
    let eta1 = {
        let p = svm.get_account(&pool).unwrap().data;
        let delay = u64::from_le_bytes(p[audren_core::POOL_OFF_TL_DELAY..audren_core::POOL_OFF_TL_DELAY + 8].try_into().unwrap());
        let eta = u64::from_le_bytes(p[audren_core::POOL_OFF_TL_ETA..audren_core::POOL_OFF_TL_ETA + 8].try_into().unwrap());
        let kind = p[audren_core::POOL_OFF_TL_KIND];
        let hash = &p[audren_core::POOL_OFF_TL_HASH..audren_core::POOL_OFF_TL_HASH + 32];
        assert_eq!(delay, 5); assert_eq!(kind, TL_UNPAUSE); assert_eq!(hash, &tl_h);
        eta
    };
    err_code(send_v1(&mut svm, &authority, &[], &[Instruction { program_id: pid, accounts: vec![AccountMeta::new(authority.pubkey(), true), AccountMeta::new(pool, false)], data: vec![0x10, PAUSE_OPEN] }], 50_000).0, AudrenError::TimelockNotReady, "Early unpause rejected");
    svm.warp_to_slot(eta1 + 5);
    svm.expire_blockhash();
    ok(send_v1(&mut svm, &authority, &[], &[Instruction { program_id: pid, accounts: vec![AccountMeta::new(authority.pubkey(), true), AccountMeta::new(pool, false)], data: vec![0x10, PAUSE_OPEN] }], 50_000).0, "Timelocked unpause succeeded");

    // Disable delay for clean authority transfer + RenounceAuthority gate check
    let mut d_pr = vec![0x11, UPDATE_PROPOSE_AUTHORITY]; d_pr.extend_from_slice(new_auth.pubkey().as_ref());
    ok(send_v1(&mut svm, &authority, &[], &[Instruction { program_id: pid, accounts: vec![AccountMeta::new(authority.pubkey(), true), AccountMeta::new(pool, false)], data: d_pr }], 50_000).0, "ProposeAuthority");
    let tl_acc = sha256_slices(&[b"audren/pq/tl|", &[audren_core::TL_ACCEPT_AUTH], new_auth.pubkey().as_ref()]);
    let mut d_qa = vec![0x11, UPDATE_QUEUE_TIMELOCK, audren_core::TL_ACCEPT_AUTH]; d_qa.extend_from_slice(&tl_acc);
    ok(send_v1(&mut svm, &authority, &[], &[Instruction { program_id: pid, accounts: vec![AccountMeta::new(authority.pubkey(), true), AccountMeta::new(pool, false)], data: d_qa }], 50_000).0, "Queue AcceptAuth");
    let eta2 = u64::from_le_bytes(svm.get_account(&pool).unwrap().data[audren_core::POOL_OFF_TL_ETA..audren_core::POOL_OFF_TL_ETA + 8].try_into().unwrap());
    svm.warp_to_slot(eta2 + 5);
    svm.expire_blockhash();
    ok(send_v1(&mut svm, &new_auth, &[], &[Instruction { program_id: pid, accounts: vec![AccountMeta::new(new_auth.pubkey(), true), AccountMeta::new(pool, false)], data: vec![0x11, UPDATE_ACCEPT_AUTHORITY] }], 50_000).0, "AcceptAuthority");
    // Prior guardian MUST now be auto-revoked (`Custom(7001)`)!
    err_code(send_v1(&mut svm, &guardian, &[], &[Instruction { program_id: pid, accounts: vec![AccountMeta::new(guardian.pubkey(), true), AccountMeta::new(pool, false)], data: vec![0x10, PAUSE_SOFT] }], 50_000).0, AudrenError::Unauthorized, "Prior guardian auto-revoked");
    // RenounceAuthority MUST be blocked while finite VaultGuard is active (`Custom(7042)`)!
    err_code(send_v1(&mut svm, &new_auth, &[], &[Instruction { program_id: pid, accounts: vec![AccountMeta::new(new_auth.pubkey(), true), AccountMeta::new(pool, false)], data: vec![0x11, UPDATE_RENOUNCE_AUTHORITY] }], 50_000).0, AudrenError::ActiveGuardsBlockRenounce, "Renounce blocked while guarded");
    let _ = UPDATE_SET_VAULT_GUARD;

    // =========================================================================
    // Adversarial [H-1]: Non-canonical vault_wsol account owned by vault_auth MUST FAIL (`Custom(7036)`)!
    {
        let (st_nc, bl_nc, m_nc) = encode_deposit_memo(&alice.view.self_ss, 99u64.to_le_bytes(), &alice.view.spend_pk, &wsol_asset, 1_000_000, None);
        let mut d_nc = vec![0x02, DEP_FLAG_NATIVE_SOL];
        d_nc.extend_from_slice(&digest_to_bytes(&st_nc));
        d_nc.extend_from_slice(&bl4_b(&bl_nc));
        d_nc.extend_from_slice(&1_000_000u64.to_le_bytes());
        d_nc.extend_from_slice(&m_nc);
        err_code(
            send_v1(&mut svm, &authority, &[], &[Instruction {
                program_id: pid,
                accounts: vec![
                    AccountMeta::new(authority.pubkey(), true), AccountMeta::new(pool, false), AccountMeta::new_readonly(sys_id(), false),
                    AccountMeta::new_readonly(wsol_id(), false), AccountMeta::new(non_canon_vault_wsol, false), AccountMeta::new_readonly(spl_id(), false),
                    AccountMeta::new(ledger_page_pda(&pid, 0).0, false), AccountMeta::new_readonly(sys_id(), false),
                ],
                data: d_nc,
            }], 250_000).0,
            AudrenError::UnsupportedMintOrAliasing,
            "Non-canonical Vault ATA rejected [H-1]!",
        );
    }

    // [M2-7] 0x12..=0x16 Everyday 1-TX RFC 8554 `LMS_H10` Card +
    //        0x16 2-Step Lost-Phone Emergency Sweep into `CompactLedgerPage`!
    // =========================================================================
    let (card_kp, rec_close, rec_sweep, rec_hash) = alice.derive_spending_card(0);
    let (card, _) = card_pda(&pid, &card_kp.root(), &card_kp.lms_i, &rec_hash);
    let mut d12 = vec![0x12]; d12.extend_from_slice(&card_kp.root()); d12.extend_from_slice(&card_kp.lms_i); d12.extend_from_slice(&rec_hash);
    ok(send_v1(&mut svm, &authority, &[], &[Instruction { program_id: pid, accounts: vec![AccountMeta::new(authority.pubkey(), true), AccountMeta::new(card, false), AccountMeta::new_readonly(sys_id(), false)], data: d12 }], 60_000).0, "0x12 InitCard");

    let card_usdc = canon_ata(&card, &spl_id(), &mint_usdc);
    let coffee_usdc = Keypair::new().pubkey();
    make_tok(&mut svm, card_usdc, mint_usdc, card, 20_000_000); // 20 USDC on card
    make_tok(&mut svm, coffee_usdc, mint_usdc, gw.pubkey(), 0);
    // 1-TX `$5` coffee payment (`q = 0`) + replay reject (`7046`) + skip-ahead (`q = 3`)!
    let pay_msg0 = [DOM_CARD_PAY, card.as_ref(), card_usdc.as_ref(), coffee_usdc.as_ref(), &5_000_000u64.to_le_bytes()].concat();
    let sig0 = card_kp.sign(0, &pay_msg0, os_seed()).unwrap();
    let mut d13 = vec![0x13]; d13.extend_from_slice(&0u32.to_le_bytes()); d13.extend_from_slice(&5_000_000u64.to_le_bytes()); d13.extend_from_slice(&sig0);
    let m13 = ok(send_v1(&mut svm, &gw, &[], &[Instruction { program_id: pid, accounts: vec![AccountMeta::new(gw.pubkey(), true), AccountMeta::new(card, false), AccountMeta::new(card_usdc, false), AccountMeta::new(coffee_usdc, false), AccountMeta::new_readonly(spl_id(), false)], data: d13.clone() }], 150_000).0, "0x13 1-TX $5 Coffee (LMS_H10)");
    svm.expire_blockhash();
    err_code(send_v1(&mut svm, &gw, &[], &[Instruction { program_id: pid, accounts: vec![AccountMeta::new(gw.pubkey(), true), AccountMeta::new(card, false), AccountMeta::new(card_usdc, false), AccountMeta::new(coffee_usdc, false), AccountMeta::new_readonly(spl_id(), false)], data: d13 }], 150_000).0, AudrenError::LmsIndexReplayed, "Replay q=0 rejected");
    // Monotonic skip-ahead (`q = 3`, $2 coffee) + replay `q = 2` rejected!
    let pay_msg3 = [DOM_CARD_PAY, card.as_ref(), card_usdc.as_ref(), coffee_usdc.as_ref(), &2_000_000u64.to_le_bytes()].concat();
    let sig3 = card_kp.sign(3, &pay_msg3, os_seed()).unwrap();
    let mut d13_3 = vec![0x13]; d13_3.extend_from_slice(&3u32.to_le_bytes()); d13_3.extend_from_slice(&2_000_000u64.to_le_bytes()); d13_3.extend_from_slice(&sig3);
    ok(send_v1(&mut svm, &gw, &[], &[Instruction { program_id: pid, accounts: vec![AccountMeta::new(gw.pubkey(), true), AccountMeta::new(card, false), AccountMeta::new(card_usdc, false), AccountMeta::new(coffee_usdc, false), AccountMeta::new_readonly(spl_id(), false)], data: d13_3 }], 150_000).0, "0x13 Skip-ahead q=3 ($2 Coffee)");
    let sig2 = card_kp.sign(2, &pay_msg3, os_seed()).unwrap();
    let mut d13_2 = vec![0x13]; d13_2.extend_from_slice(&2u32.to_le_bytes()); d13_2.extend_from_slice(&2_000_000u64.to_le_bytes()); d13_2.extend_from_slice(&sig2);
    err_code(send_v1(&mut svm, &gw, &[], &[Instruction { program_id: pid, accounts: vec![AccountMeta::new(gw.pubkey(), true), AccountMeta::new(card, false), AccountMeta::new(card_usdc, false), AccountMeta::new(coffee_usdc, false), AccountMeta::new_readonly(spl_id(), false)], data: d13_2 }], 150_000).0, AudrenError::LmsIndexReplayed, "Skipped q=2 rejected");

    // Adversarial check: `0x04 InitOrResetBuf` targeting `PoolState` MUST FAIL (`Custom(7002)`)!
    let mut bad_buf_ix = vec![0x04];
    bad_buf_ix.extend_from_slice(&0u32.to_le_bytes());
    bad_buf_ix.extend_from_slice(&99u32.to_le_bytes());
    bad_buf_ix.push(0u8);
    err_code(
        send_v1(&mut svm, &gw, &[], &[Instruction { program_id: pid, accounts: vec![AccountMeta::new(gw.pubkey(), true), AccountMeta::new(pool, false)], data: bad_buf_ix }], 50_000).0,
        AudrenError::InvalidAccountOrData,
        "0x04 InitOrResetBuf overwrite of PoolState rejected!",
    );

    // 0x14 1-TX CardSwap (`q = 4`): swap 3 USDC -> 15_000_000 lamports WSOL via `audren_mock_router.so`!
    let card_wsol = Keypair::new().pubkey();
    let rogue_wsol = Keypair::new().pubkey();
    make_tok(&mut svm, card_wsol, wsol_id(), card, 0);
    make_tok(&mut svm, rogue_wsol, wsol_id(), gw.pubkey(), 0);
    let mut c_rix = vec![5u8, 0]; c_rix.extend_from_slice(&3_000_000u64.to_le_bytes()); c_rix.extend_from_slice(&15_000_000u64.to_le_bytes()); c_rix.push(6); c_rix.push(9);
    let c_rix_h = sha256_slices(&[&c_rix]);
    let swap_msg = [
        DOM_CARD_SWAP,
        card.as_ref(),
        card_usdc.as_ref(),
        card_wsol.as_ref(),
        router_pid.as_ref(),
        &3_000_000u64.to_le_bytes(),
        &15_000_000u64.to_le_bytes(),
        &c_rix_h,
    ].concat();
    let sig4 = card_kp.sign(4, &swap_msg, os_seed()).unwrap();
    let mut d14 = vec![0x14]; d14.extend_from_slice(&4u32.to_le_bytes()); d14.extend_from_slice(&3_000_000u64.to_le_bytes()); d14.extend_from_slice(&15_000_000u64.to_le_bytes()); d14.extend_from_slice(&(c_rix.len() as u16).to_le_bytes()); d14.extend_from_slice(&sig4); d14.extend_from_slice(&c_rix);
    // Adversarial check: rogue relayer substituting non-card `out_ata` MUST FAIL (`Custom(7036)`)!
    err_code(send_v1(&mut svm, &gw, &[], &[Instruction {
        program_id: pid,
        accounts: vec![
            AccountMeta::new(gw.pubkey(), true), AccountMeta::new(card, false), AccountMeta::new(card_usdc, false), AccountMeta::new(rogue_wsol, false),
            AccountMeta::new_readonly(spl_id(), false), AccountMeta::new_readonly(router_pid, false),
            AccountMeta::new_readonly(card, false), AccountMeta::new(card_usdc, false), AccountMeta::new(dex_out, false), AccountMeta::new_readonly(dex_pool, false),
            AccountMeta::new(dex_in, false), AccountMeta::new(rogue_wsol, false), AccountMeta::new_readonly(mint_usdc, false), AccountMeta::new_readonly(wsol_id(), false),
            AccountMeta::new_readonly(spl_id(), false), AccountMeta::new_readonly(spl_id(), false),
        ], data: d14.clone(),
    }], 250_000).0, AudrenError::UnsupportedMintOrAliasing, "0x14 rogue out_ata rejected!");
    // Adversarial check: router draining more than `amt_in` MUST FAIL (`Custom(7035)`)!
    let mut drain_rix = vec![5u8, 0]; drain_rix.extend_from_slice(&4_000_000u64.to_le_bytes()); drain_rix.extend_from_slice(&15_000_000u64.to_le_bytes()); drain_rix.push(6); drain_rix.push(9);
    let drain_rix_h = sha256_slices(&[&drain_rix]);
    let drain_msg = [
        DOM_CARD_SWAP, card.as_ref(), card_usdc.as_ref(), card_wsol.as_ref(), router_pid.as_ref(),
        &3_000_000u64.to_le_bytes(), &15_000_000u64.to_le_bytes(), &drain_rix_h,
    ].concat();
    let sig_drain = card_kp.sign(4, &drain_msg, os_seed()).unwrap();
    let mut d14_drain = vec![0x14]; d14_drain.extend_from_slice(&4u32.to_le_bytes()); d14_drain.extend_from_slice(&3_000_000u64.to_le_bytes()); d14_drain.extend_from_slice(&15_000_000u64.to_le_bytes()); d14_drain.extend_from_slice(&(drain_rix.len() as u16).to_le_bytes()); d14_drain.extend_from_slice(&sig_drain); d14_drain.extend_from_slice(&drain_rix);
    err_code(send_v1(&mut svm, &gw, &[], &[Instruction {
        program_id: pid,
        accounts: vec![
            AccountMeta::new(gw.pubkey(), true), AccountMeta::new(card, false), AccountMeta::new(card_usdc, false), AccountMeta::new(card_wsol, false),
            AccountMeta::new_readonly(spl_id(), false), AccountMeta::new_readonly(router_pid, false),
            AccountMeta::new_readonly(card, false), AccountMeta::new(card_usdc, false), AccountMeta::new(dex_out, false), AccountMeta::new_readonly(dex_pool, false),
            AccountMeta::new(dex_in, false), AccountMeta::new(card_wsol, false), AccountMeta::new_readonly(mint_usdc, false), AccountMeta::new_readonly(wsol_id(), false),
            AccountMeta::new_readonly(spl_id(), false), AccountMeta::new_readonly(spl_id(), false),
        ], data: d14_drain,
    }], 250_000).0, AudrenError::SlippageOrDustViolation, "0x14 excess input drain (> amt_in) rejected!");
    let m14 = ok(send_v1(&mut svm, &gw, &[], &[Instruction {
        program_id: pid,
        accounts: vec![
            AccountMeta::new(gw.pubkey(), true), AccountMeta::new(card, false), AccountMeta::new(card_usdc, false), AccountMeta::new(card_wsol, false),
            AccountMeta::new_readonly(spl_id(), false), AccountMeta::new_readonly(router_pid, false),
            AccountMeta::new_readonly(card, false), AccountMeta::new(card_usdc, false), AccountMeta::new(dex_out, false), AccountMeta::new_readonly(dex_pool, false),
            AccountMeta::new(dex_in, false), AccountMeta::new(card_wsol, false), AccountMeta::new_readonly(mint_usdc, false), AccountMeta::new_readonly(wsol_id(), false),
            AccountMeta::new_readonly(spl_id(), false), AccountMeta::new_readonly(spl_id(), false),
        ], data: d14,
    }], 250_000).0, "0x14 1-TX CardSwap (LMS_H10 + MockRouter!)");
    assert_eq!(tok_bal(&svm, &card_wsol), 15_000_000);
    assert_eq!(tok_bal(&svm, &card_usdc), 10_000_000);

    // 0x15 CardSweepClose on a 2nd card (`card_b`, 5 USDC -> Vault + ATA rent refund + permanent CardState tombstone!)
    let (card_b_kp, _, _, rec_b_h) = alice.derive_spending_card(1);
    let (card_b, _) = card_pda(&pid, &card_b_kp.root(), &card_b_kp.lms_i, &rec_b_h);
    let mut d12b = vec![0x12]; d12b.extend_from_slice(&card_b_kp.root()); d12b.extend_from_slice(&card_b_kp.lms_i); d12b.extend_from_slice(&rec_b_h);
    ok(send_v1(&mut svm, &authority, &[], &[Instruction { program_id: pid, accounts: vec![AccountMeta::new(authority.pubkey(), true), AccountMeta::new(card_b, false), AccountMeta::new_readonly(sys_id(), false)], data: d12b.clone() }], 60_000).0, "0x12 InitCard B");
    let card_b_usdc = canon_ata(&card_b, &spl_id(), &mint_usdc);
    make_tok(&mut svm, card_b_usdc, mint_usdc, card_b, 5_000_000);
    let (st_swb, bl_swb, m_swb) = encode_deposit_memo(&alice.view.self_ss, 902u64.to_le_bytes(), &alice.view.spend_pk, &usdc_asset, 5_000_000, None);
    let mut swb_body = vec![1u8, 0u8]; swb_body.extend_from_slice(&digest_to_bytes(&st_swb)); swb_body.extend_from_slice(&bl4_b(&bl_swb)); swb_body.extend_from_slice(&m_swb);
    let swb_msg = [audren_core::DOM_CARD_SWEEP, card_b.as_ref(), card_b_usdc.as_ref(), &swb_body, authority.pubkey().as_ref()].concat();
    let sig_swb = card_b_kp.sign(0, &swb_msg, os_seed()).unwrap();
    let mut d15 = vec![0x15]; d15.extend_from_slice(&0u32.to_le_bytes()); d15.extend_from_slice(&swb_body); d15.extend_from_slice(&sig_swb);
    ok(send_v1(&mut svm, &gw, &[], &[Instruction {
        program_id: pid,
        accounts: vec![
            AccountMeta::new(gw.pubkey(), true), AccountMeta::new(card_b, false), AccountMeta::new(card_b_usdc, false),
            AccountMeta::new(pool, false), AccountMeta::new(vault_usdc, false), AccountMeta::new_readonly(spl_id(), false),
            AccountMeta::new(authority.pubkey(), false), AccountMeta::new(ledger_page_pda(&pid, 1).0, false), AccountMeta::new_readonly(sys_id(), false),
        ], data: d15,
    }], 400_000).0, "0x15 CardSweepClose -> Vault + ATA rent refund + permanent tombstone!");
    // [C-1]/[H-3]: Card B MUST be permanently tombstoned (`next_q == LMS_LEAVES`, `rec_hash == [0;32]`), rejecting re-init & replay!
    let cb_data = svm.get_account(&card_b).unwrap().data;
    assert_eq!(u32::from_le_bytes(cb_data[56..60].try_into().unwrap()), audren_core::LMS_LEAVES, "Card B permanently tombstoned!");
    assert_eq!(&cb_data[72..104], &[0u8; 32], "Card B rec_hash wiped on tombstone!");
    svm.expire_blockhash();
    assert!(send_v1(&mut svm, &authority, &[], &[Instruction { program_id: pid, accounts: vec![AccountMeta::new(authority.pubkey(), true), AccountMeta::new(card_b, false), AccountMeta::new_readonly(sys_id(), false)], data: d12b }], 60_000).0.is_err(), "Re-initializing tombstoned card MUST fail [C-1]/[H-3]!");

    // 0x16 2-Step Lost-Phone Emergency Sweep (remaining 10 USDC + 100% card/ATA rent -> Vault & on-chain encrypted `CompactLedgerPage`!)
    let (_, _, cm_t) = alice.emergency_sweep_note_params(&rec_sweep, mint_usdc.as_array(), false, true, 10_000_000);
    let mut d16 = vec![0x16, 1, 0]; // close_card = 1
    d16.extend_from_slice(&5_000u64.to_le_bytes()); // relayer tip
    d16.extend_from_slice(&digest_to_bytes(&alice.view.spend_pk));
    d16.extend_from_slice(&rec_close);
    assert_eq!(d16.len(), 75);
    ok(send_v1(&mut svm, &gw, &[], &[Instruction {
        program_id: pid,
        accounts: vec![
            AccountMeta::new(gw.pubkey(), true), AccountMeta::new(card, false), AccountMeta::new(card_usdc, false),
            AccountMeta::new(pool, false), AccountMeta::new(vault_usdc, false), AccountMeta::new(vault_wsol, false),
            AccountMeta::new_readonly(spl_id(), false), AccountMeta::new(ledger_page_pda(&pid, 1).0, false), AccountMeta::new_readonly(sys_id(), false),
        ], data: d16,
    }], 600_000).0, "0x16 EmergencySweepCard -> CompactLedgerPage!");

    // =========================================================================
    // [M2-8] 100% ZERO-INDEXER UNIFIED COLD RECOVERY (`recover_all_from_gma`: ordinary + channels +
    //        emergency-swept tokens + emergency-swept rent!), SPENDING THE RECOVERED EMERGENCY NOTE
    //        VIA GATEWAY-SPONSORED `0x0B Exit (EXIT_FLAG_HAS_FEE)`, & EXACT TRIPLE-VAULT CONSERVATION!
    // =========================================================================
    let final_gma = sync_gma_from_svm(&svm, pid, pool, true);
    let known_mints = [WSOL_MINT, *mint_usdc.as_array(), *mint_t22.as_array()];
    let fresh_alice = AudrenWallet::from_seed(alice_seed);
    let (a_all, _) = fresh_alice.recover_all_from_gma(&final_gma, &known_mints, 8);
    let (b_final, _) = AudrenWallet::from_seed(bob_seed).recover_all_from_gma(&final_gma, &known_mints, 4);
    let (c_final, c_chans) = AudrenWallet::from_seed(charlie_seed).recover_all_from_gma(&final_gma, &known_mints, 4);
    assert_eq!(b_final.len(), 0, "Bob spent all 5.0 SOL!");
    assert_eq!(c_chans, 1, "Charlie auto-discovered PQ channel from rolled-over KemPage #1!");
    assert_eq!(c_final.len(), 1);
    assert_eq!(c_final[0].amount, 1_000_000_000, "Charlie recovered 1.0 SOL from 2-KEM split rollover!");
    assert!(final_gma.records.iter().any(|r| matches!(r, audren_client::trees::LedgerRecord::Deposit { cm0, .. } if cm0 == &digest_to_bytes(&cm_t))), "Emergency-swept cm_t anchored in CompactLedgerPage!");

    // EXACT ZERO-ADJUSTMENT BALANCE RECONCILIATION (including emergency-swept 10 USDC AND shielded rent!)
    let a_usdc_all: u64 = a_all.iter().filter(|n| n.asset_id == usdc_asset).map(|n| n.amount).sum();
    let a_wsol_all: u64 = a_all.iter().filter(|n| n.asset_id == wsol_asset).map(|n| n.amount).sum();
    assert_eq!(a_usdc_all, 50_000_000 + 240_000_000 + 5_000_000 + 10_000_000, "Fresh seed recovered ALL USDC including 10 USDC emergency sweep!");
    assert_eq!(tok_bal(&svm, &vault_usdc), a_usdc_all, "EXACT 0-discrepancy USDC vault reconciliation without manual adjustment!");
    // Note: +1 lamport comes from the M-2 pre-deposit unsynced WSOL dusting test (synced safely into vault without over-crediting depositor!).
    assert_eq!(tok_bal(&svm, &vault_wsol), a_wsol_all + c_final[0].amount + 1, "EXACT 0-discrepancy WSOL vault reconciliation including shielded emergency rent + 1 dusted lamport!");
    assert_eq!(tok_bal(&svm, &vault_t22), 0, "Token-2022 vault reconciled to 0!");

    // NOW PROVE SPENDABILITY OF THE RECOVERED EMERGENCY-SWEPT `10 USDC` NOTE via Gateway-Sponsored `0x0B Exit (EXIT_FLAG_HAS_FEE)`!
    let em_usdc_note = a_all.iter().find(|n| n.asset_id == usdc_asset && n.amount == 10_000_000).expect("emergency-swept 10 USDC note recovered!").clone();
    let alice_dst_usdc = Keypair::new().pubkey();
    make_tok(&mut svm, alice_dst_usdc, mint_usdc, authority.pubkey(), 0);
    let (guard_usdc, _) = vault_guard_pda(&pid, &mint_usdc);
    let fee_pre = tok_bal(&svm, &fee_usdc);
    let ctx_ex_fee = sha256_slices(&[DOM_CTX_EXIT, alice_dst_usdc.as_ref(), fee_usdc.as_ref()]);
    let w_ex_fee = OptionAWitness {
        spend_sk: fresh_alice.spend_sk, tx_asset_id: usdc_asset,
        inputs: [
            InputNoteWitness { eph: em_usdc_note.eph, amount: em_usdc_note.amount, blind: em_usdc_note.blind4, leaf_idx: em_usdc_note.leaf_idx, merkle_siblings: final_gma.cm_tree.path(em_usdc_note.leaf_idx), is_dummy: false },
            InputNoteWitness { eph: rand_d(), amount: 0, blind: [Kb(1); 4], leaf_idx: 0, merkle_siblings: [[Kb::ZERO; 8]; 32], is_dummy: true },
        ],
        outputs: [OutputNoteWitness { recipient_pk: rand_d(), amount: 0, blind: rand_d() }, OutputNoteWitness { recipient_pk: rand_d(), amount: 0, blind: rand_d() }, OutputNoteWitness { recipient_pk: rand_d(), amount: 0, blind: rand_d() }],
        pub_out: 9_750_000, fee: 250_000, ctx_hash: ctx_ex_fee,
    };
    let (prf_ef, pub_ef) = prove_via_real_wasm(&w_ex_fee, final_gma.cm_tree.root());
    let pi_ef = compute_public_inputs(&w_ex_fee, final_gma.cm_tree.root());
    let (to_ef, tb_ef) = upload_pooled(&mut svm, &gw, pid, gw_buf.pubkey(), &prf_ef, 6, 1000);
    let (w0_ef, w1_ef) = final_gma.imt.prepare_pair(digest_to_bytes(&pi_ef.nf0), digest_to_bytes(&pi_ef.nf1)).unwrap();
    let mut d0b_ef = vec![0x0B, 2 | FLAG_KEEP_BUFFER_OPEN | EXIT_FLAG_HAS_FEE];
    d0b_ef.extend_from_slice(&pub_ef); d0b_ef.extend_from_slice(&w0_ef); d0b_ef.extend_from_slice(&w1_ef);
    if !tb_ef.is_empty() { d0b_ef.extend_from_slice(&(to_ef as u32).to_le_bytes()); d0b_ef.extend_from_slice(&tb_ef); }
    ok(send_v1(&mut svm, &gw, &[], &[Instruction {
        program_id: pid,
        accounts: vec![
            AccountMeta::new(gw.pubkey(), true), AccountMeta::new(pool, false), AccountMeta::new(gw_buf.pubkey(), false),
            AccountMeta::new_readonly(vault_auth, false), AccountMeta::new(vault_usdc, false), AccountMeta::new_readonly(mint_usdc, false),
            AccountMeta::new(alice_dst_usdc, false), AccountMeta::new_readonly(spl_id(), false), AccountMeta::new(guard_usdc, false),
            AccountMeta::new(ledger_page_pda(&pid, 1).0, false), AccountMeta::new_readonly(sys_id(), false),
            AccountMeta::new(fee_usdc, false),
        ], data: d0b_ef,
    }], 1_400_000).0, "0x0B Sponsored Exit (EXIT_FLAG_HAS_FEE) spending recovered emergency-swept note!");
    assert_eq!(tok_bal(&svm, &alice_dst_usdc), 9_750_000, "User received exact net sponsored exit!");
    assert_eq!(tok_bal(&svm, &fee_usdc) - fee_pre, 250_000, "Gateway received exact atomic exit fee!");
    assert_eq!(tok_bal(&svm, &vault_usdc), a_usdc_all - 10_000_000, "USDC vault reconciled post-sponsored-exit!");

    println!(
        "\n[M2 COMPLETE] ALL 8 CLEAN-SLATE E2E & ADVERSARIAL SUITES PASSED IN {:.2}s!\n  0x08 WASM-D31={} CU | 0x09 2-KEM Split={} CU | 0x0A DeFi Swap={} CU | 0x0B Unwrap={} CU | 0x13 LMS Coffee={} CU | 0x14 CardSwap={} CU",
        t0.elapsed().as_secs_f64(),
        m08_1.compute_units_consumed,
        m09_1.compute_units_consumed,
        m0a.compute_units_consumed,
        m0b.compute_units_consumed,
        m13.compute_units_consumed,
        m14.compute_units_consumed,
    );
}

/// Empirically proves against the UNMODIFIED frozen `520,840 B` `audren.so`:
/// 1. Fresh self-deposit pool WITHOUT `KemPage #0` recovers via `from_pages_verified_optional(&[None])` while `&[]` fails closed.
/// 2. Classic SPL partial payout & Spending Card funding via `0x0A ExecViaEscrow` (`ZERO_OUTPUT` + SPL `TransferChecked`):
///    100 USDC -> 5 USDC Card + 95 USDC private change -> 2 USDC 1-TX `CardPay` -> 3 USDC `CardSweepClose` -> 98 USDC seed-recovered!
/// 3. Native SOL partial withdrawal with private change via `0x0A ExecViaEscrow` (`ZERO_OUTPUT | NATIVE_SOL_IN` + `SystemTransfer`):
///    0.10 SOL -> 0.02 SOL native SOL straight to a 0-SOL wallet + 0.08 SOL private change seed-recovered!
#[test]
fn fresh_pool_and_one_way_escrow_payouts_litesvm() {
    let mut fs = FeatureSet::all_enabled();
    fs.deactivate(&agave_feature_set::blake3_syscall_enabled::id());
    let mut svm = LiteSVM::new().with_feature_set(fs).with_sigverify(true).with_blockhash_check(true);
    let lr = Rent { lamports_per_byte: LIVE_LPB, ..Default::default() };
    svm.set_sysvar(&lr);

    let root = workspace_root();
    let pid = Keypair::new().pubkey();
    svm.add_program(pid, &std::fs::read(root.join("target/deploy/audren.so")).unwrap()).unwrap();

    let authority = Keypair::new();
    let gw = Keypair::new();
    for kp in [&authority, &gw] { svm.airdrop(&kp.pubkey(), 200_000_000_000).unwrap(); }

    let (pool, _) = pool_pda(&pid);
    let (vault_auth, _) = vault_auth_pda(&pid);
    let (sol_sink, _) = sol_sink_pda(&pid);
    let (esc0, esc0_bump) = escrow_pda(&pid, 0);
    let (lp0, _) = ledger_page_pda(&pid, 0);
    let (kp0, _) = kem_page_pda(&pid, 0);
    let ata_prog = Address::new_from_array(audren_core::ASSOCIATED_TOKEN_PROGRAM_ID);
    let canon_ata = |owner: &Address, tp: &Address, mint: &Address| -> Address {
        Address::find_program_address(&[owner.as_ref(), tp.as_ref(), mint.as_ref()], &ata_prog).0
    };
    let mint_usdc = Keypair::new().pubkey();
    make_mint(&mut svm, wsol_id(), 9);
    make_mint(&mut svm, mint_usdc, 6);
    let vault_usdc = canon_ata(&vault_auth, &spl_id(), &mint_usdc);
    let vault_wsol = canon_ata(&vault_auth, &spl_id(), &wsol_id());
    let esc0_usdc = canon_ata(&esc0, &spl_id(), &mint_usdc);
    let esc0_wsol = canon_ata(&esc0, &spl_id(), &wsol_id());
    let src_usdc = Keypair::new().pubkey();
    make_tok(&mut svm, vault_usdc, mint_usdc, vault_auth, 0);
    make_tok(&mut svm, vault_wsol, wsol_id(), vault_auth, 0);
    make_tok(&mut svm, esc0_usdc, mint_usdc, esc0, 0);
    make_tok(&mut svm, esc0_wsol, wsol_id(), esc0, 0);
    make_tok(&mut svm, src_usdc, mint_usdc, authority.pubkey(), 500_000_000);

    // 1. InitPool + Guards (DELIBERATELY NO OpenPage(KEM, 0)!)
    ok(send_v1(&mut svm, &authority, &[], &[Instruction {
        program_id: pid,
        accounts: vec![AccountMeta::new(authority.pubkey(), true), AccountMeta::new(pool, false), AccountMeta::new_readonly(sys_id(), false)],
        data: vec![0x01],
    }], 100_000).0, "InitPool");
    for (m, cap) in [(mint_usdc, 10_000_000_000u64), (wsol_id(), 100_000_000_000u64)] {
        let (vg, vg_bump) = vault_guard_pda(&pid, &m);
        let mut dg = vec![0x0F];
        dg.extend_from_slice(m.as_ref());
        dg.extend_from_slice(&cap.to_le_bytes());
        dg.extend_from_slice(&(cap * 5).to_le_bytes());
        dg.push(vg_bump);
        ok(send_v1(&mut svm, &authority, &[], &[Instruction {
            program_id: pid,
            accounts: vec![
                AccountMeta::new(authority.pubkey(), true), AccountMeta::new(pool, false),
                AccountMeta::new(vg, false), AccountMeta::new_readonly(sys_id(), false),
            ],
            data: dg,
        }], 80_000).0, "InitVaultGuard");
    }

    let alice_seed = [0x61u8; 32];
    let alice = AudrenWallet::from_seed(alice_seed);
    let usdc_asset = derive_asset_id_kb(mint_usdc.as_array());
    let wsol_asset = derive_asset_id_kb(&WSOL_MINT);

    // Self-deposit 100 USDC (no KEM) + Self-deposit 0.10 SOL (no KEM) -> KemPage #0 DOES NOT EXIST ON-CHAIN!
    {
        let (st, bl, m) = encode_deposit_memo(&alice.view.self_ss, 1u64.to_le_bytes(), &alice.view.spend_pk, &usdc_asset, 100_000_000, None);
        let mut d = vec![0x02, 0];
        d.extend_from_slice(&digest_to_bytes(&st));
        d.extend_from_slice(&bl4_b(&bl));
        d.extend_from_slice(&100_000_000u64.to_le_bytes());
        d.extend_from_slice(&m);
        ok(send_v1(&mut svm, &authority, &[], &[Instruction {
            program_id: pid,
            accounts: vec![
                AccountMeta::new(authority.pubkey(), true), AccountMeta::new(pool, false), AccountMeta::new(src_usdc, false),
                AccountMeta::new_readonly(mint_usdc, false), AccountMeta::new(vault_usdc, false), AccountMeta::new_readonly(spl_id(), false),
                AccountMeta::new(lp0, false), AccountMeta::new_readonly(sys_id(), false),
            ],
            data: d,
        }], 300_000).0, "0x02 Self-Deposit 100 USDC (no KemPage #0)");
    }
    {
        let (st, bl, m) = encode_deposit_memo(&alice.view.self_ss, 2u64.to_le_bytes(), &alice.view.spend_pk, &wsol_asset, 100_000_000, None);
        let mut d = vec![0x02, DEP_FLAG_NATIVE_SOL];
        d.extend_from_slice(&digest_to_bytes(&st));
        d.extend_from_slice(&bl4_b(&bl));
        d.extend_from_slice(&100_000_000u64.to_le_bytes());
        d.extend_from_slice(&m);
        ok(send_v1(&mut svm, &authority, &[], &[Instruction {
            program_id: pid,
            accounts: vec![
                AccountMeta::new(authority.pubkey(), true), AccountMeta::new(pool, false), AccountMeta::new_readonly(sys_id(), false),
                AccountMeta::new_readonly(wsol_id(), false), AccountMeta::new(vault_wsol, false), AccountMeta::new_readonly(spl_id(), false),
                AccountMeta::new(lp0, false), AccountMeta::new_readonly(sys_id(), false),
            ],
            data: d,
        }], 300_000).0, "0x02 Self-Deposit 0.10 SOL (no KemPage #0)");
    }

    // Verify KemPage #0 is genuinely absent on-chain; &[None] succeeds while &[] fails closed!
    assert!(svm.get_account(&kp0).is_none(), "KemPage #0 must not exist yet on fresh self-deposit pool");
    let pd = svm.get_account(&pool).unwrap().data;
    let lp0_data = svm.get_account(&lp0).unwrap().data;
    assert!(GmaLedgerState::from_pages_verified(&pd, &[lp0_data.as_slice()], &[]).is_err(), "Omitted &[] must still fail closed (C2)");
    let gma1 = GmaLedgerState::from_pages_verified_optional(&pd, &[lp0_data.as_slice()], &[None])
        .expect("Explicit &[None] MUST recover fresh self-deposit pool cleanly!");
    let (notes1, _) = alice.view.recover_from_gma(&gma1, &[usdc_asset, wsol_asset]);
    assert_eq!(notes1.len(), 2);

    // Create reusable 36 KB proof buffer for GW
    let gw_buf = Keypair::new();
    let gw_space = 48 + 36_000;
    let buf_rent = svm.minimum_balance_for_rent_exemption(gw_space);
    ok(send_v1(&mut svm, &gw, &[&gw_buf], &[sys_create(gw.pubkey(), gw_buf.pubkey(), buf_rent, gw_space as u64, pid)], 50_000).0, "Create ProofBuf");

    // 2. Classic SPL One-Way Escrow Card Funding: 100 USDC -> 5 USDC Card + 95 USDC private change -> 2 USDC CardPay -> 3 USDC CardSweepClose -> 98 USDC recovered!
    let (card_kp, _, _, rec_hash) = alice.derive_spending_card(0);
    let (card, _) = card_pda(&pid, &card_kp.root(), &card_kp.lms_i, &rec_hash);
    let mut d12 = vec![0x12];
    d12.extend_from_slice(&card_kp.root());
    d12.extend_from_slice(&card_kp.lms_i);
    d12.extend_from_slice(&rec_hash);
    ok(send_v1(&mut svm, &authority, &[], &[Instruction {
        program_id: pid,
        accounts: vec![AccountMeta::new(authority.pubkey(), true), AccountMeta::new(card, false), AccountMeta::new_readonly(sys_id(), false)],
        data: d12,
    }], 60_000).0, "InitCard");
    let card_usdc = canon_ata(&card, &spl_id(), &mint_usdc);
    let merchant_usdc = Keypair::new().pubkey();
    make_tok(&mut svm, card_usdc, mint_usdc, card, 0);
    make_tok(&mut svm, merchant_usdc, mint_usdc, gw.pubkey(), 0);

    let n_usdc = notes1.iter().find(|n| n.asset_id == usdc_asset).unwrap().clone();
    let nf0_u = compute_nullifier_kb(&alice.view.nk, &gma1.cm_tree.get(0, n_usdc.leaf_idx as u64), n_usdc.leaf_idx);
    let chg_u = encode_tx_memo(&alice.view.self_ss, &nf0_u, 0, &alice.view.spend_pk, &usdc_asset, 95_000_000, None);
    let mut hdr_u = vec![0u8; 183];
    hdr_u[48..80].copy_from_slice(&digest_to_bytes(&usdc_asset));
    hdr_u[96..109].copy_from_slice(&chg_u.memo);
    // SPL TransferChecked(amount = 5_000_000, decimals = 6)
    let mut rix_u = vec![12u8];
    rix_u.extend_from_slice(&5_000_000u64.to_le_bytes());
    rix_u.push(6u8);
    let r_accs_u = vec![
        AccountMeta::new(esc0_usdc, false),
        AccountMeta::new_readonly(mint_usdc, false),
        AccountMeta::new(card_usdc, false),
        // `esc0` is writable at fixed account #5 of 0x0A, so Solana runtime marks it writable in `zero_out_h`!
        AccountMeta::new(esc0, false),
    ];
    let mut acc_h_u = [0u8; 32];
    for a in &r_accs_u {
        acc_h_u = sha256_slices(&[&acc_h_u, a.pubkey.as_ref(), &[u8::from(a.is_writable)]]);
    }
    let zero_h_u = sha256_slices(&[spl_id().as_ref(), &acc_h_u, &rix_u]);
    let flags_u = ESCROW_FLAG_ZERO_OUTPUT;
    let ctx_u = sha256_slices(&[DOM_CTX_ESCROW, &[flags_u], &hdr_u, &[0u8; 32], &[], &[0u8; 32], &zero_h_u]);

    let w_u = OptionAWitness {
        spend_sk: alice.spend_sk, tx_asset_id: usdc_asset,
        inputs: [
            InputNoteWitness { eph: n_usdc.eph, amount: n_usdc.amount, blind: n_usdc.blind4, leaf_idx: n_usdc.leaf_idx, merkle_siblings: gma1.cm_tree.path(n_usdc.leaf_idx), is_dummy: false },
            InputNoteWitness { eph: rand_d(), amount: 0, blind: [Kb(1); 4], leaf_idx: 0, merkle_siblings: [[Kb::ZERO; 8]; 32], is_dummy: true },
        ],
        outputs: [
            OutputNoteWitness { recipient_pk: chg_u.stealth, amount: 95_000_000, blind: chg_u.raw_blind },
            OutputNoteWitness { recipient_pk: rand_d(), amount: 0, blind: rand_d() },
            OutputNoteWitness { recipient_pk: rand_d(), amount: 0, blind: rand_d() },
        ],
        pub_out: 5_000_000, fee: 0, ctx_hash: ctx_u,
    };
    let (prf_u, pub_u) = prove_via_real_wasm(&w_u, gma1.cm_tree.root());
    let pi_u = compute_public_inputs(&w_u, gma1.cm_tree.root());
    let (to_u, tb_u) = upload_pooled(&mut svm, &gw, pid, gw_buf.pubkey(), &prf_u, 1, 1000);
    let (tk_u, tk_u_b) = ticket_pda(&pid, &gw.pubkey(), 1);
    let mut d08_u = vec![0x08, 2 | FLAG_KEEP_BUFFER_OPEN];
    d08_u.extend_from_slice(&1u64.to_le_bytes());
    d08_u.push(tk_u_b);
    d08_u.extend_from_slice(&[0u8; 32]);
    d08_u.extend_from_slice(&pub_u);
    if !tb_u.is_empty() { d08_u.extend_from_slice(&(to_u as u32).to_le_bytes()); d08_u.extend_from_slice(&tb_u); }
    ok(send_v1(&mut svm, &gw, &[], &[Instruction {
        program_id: pid,
        accounts: vec![AccountMeta::new(gw.pubkey(), true), AccountMeta::new(gw_buf.pubkey(), false), AccountMeta::new(tk_u, false), AccountMeta::new_readonly(sys_id(), false)],
        data: d08_u,
    }], 1_400_000).0, "0x08 Verify SPL Card Fund");

    let (w0_u, w1_u) = gma1.imt.prepare_pair(digest_to_bytes(&pi_u.nf0), digest_to_bytes(&pi_u.nf1)).unwrap();
    let (vg_usdc, _) = vault_guard_pda(&pid, &mint_usdc);
    let (uw_u, _) = unwrap_pda(&pid, &digest_to_bytes(&pi_u.nf0));
    let mut d0a_u = vec![0x0A, 0, esc0_bump, flags_u, 0, 0, 0];
    d0a_u.extend_from_slice(&hdr_u);
    d0a_u.extend_from_slice(&w0_u);
    d0a_u.extend_from_slice(&w1_u);
    d0a_u.extend_from_slice(&(rix_u.len() as u16).to_le_bytes());
    d0a_u.extend_from_slice(&rix_u);
    let mut accs_u = vec![
        AccountMeta::new(gw.pubkey(), true), AccountMeta::new(pool, false), AccountMeta::new(tk_u, false), AccountMeta::new(gw.pubkey(), false),
        AccountMeta::new_readonly(vault_auth, false), AccountMeta::new(esc0, false), AccountMeta::new(vault_usdc, false), AccountMeta::new(esc0_usdc, false),
        AccountMeta::new_readonly(mint_usdc, false), AccountMeta::new_readonly(spl_id(), false), AccountMeta::new(vault_usdc, false), AccountMeta::new(esc0_usdc, false),
        AccountMeta::new_readonly(mint_usdc, false), AccountMeta::new_readonly(spl_id(), false), AccountMeta::new(vault_usdc, false), AccountMeta::new(vg_usdc, false),
        AccountMeta::new(uw_u, false), AccountMeta::new(sol_sink, false), AccountMeta::new(lp0, false), AccountMeta::new_readonly(sys_id(), false),
        AccountMeta::new_readonly(spl_id(), false),
    ];
    accs_u.extend(r_accs_u);
    let m_card_fund = ok(send_v1(&mut svm, &gw, &[], &[Instruction { program_id: pid, accounts: accs_u, data: d0a_u }], 400_000).0, "0x0A One-Way Escrow Card Fund (5 USDC -> Card, 95 USDC Private Change!)");
    assert_eq!(tok_bal(&svm, &card_usdc), 5_000_000);
    assert_eq!(tok_bal(&svm, &vault_usdc), 95_000_000);

    // 1-TX CardPay 2 USDC to merchant + CardSweepClose remaining 3 USDC back into Vault!
    let pay_msg = [DOM_CARD_PAY, card.as_ref(), card_usdc.as_ref(), merchant_usdc.as_ref(), &2_000_000u64.to_le_bytes()].concat();
    let sig_pay = card_kp.sign(0, &pay_msg, os_seed()).unwrap();
    let mut d13 = vec![0x13];
    d13.extend_from_slice(&0u32.to_le_bytes());
    d13.extend_from_slice(&2_000_000u64.to_le_bytes());
    d13.extend_from_slice(&sig_pay);
    ok(send_v1(&mut svm, &gw, &[], &[Instruction {
        program_id: pid,
        accounts: vec![AccountMeta::new(gw.pubkey(), true), AccountMeta::new(card, false), AccountMeta::new(card_usdc, false), AccountMeta::new(merchant_usdc, false), AccountMeta::new_readonly(spl_id(), false)],
        data: d13,
    }], 150_000).0, "0x13 1-TX CardPay 2 USDC");
    assert_eq!(tok_bal(&svm, &merchant_usdc), 2_000_000);

    let (st_sw, bl_sw, m_sw) = encode_deposit_memo(&alice.view.self_ss, 500u64.to_le_bytes(), &alice.view.spend_pk, &usdc_asset, 3_000_000, None);
    let mut sw_body = vec![1u8, 0u8];
    sw_body.extend_from_slice(&digest_to_bytes(&st_sw));
    sw_body.extend_from_slice(&bl4_b(&bl_sw));
    sw_body.extend_from_slice(&m_sw);
    let sw_msg = [audren_core::DOM_CARD_SWEEP, card.as_ref(), card_usdc.as_ref(), &sw_body, authority.pubkey().as_ref()].concat();
    let sig_sw = card_kp.sign(1, &sw_msg, os_seed()).unwrap();
    let mut d15 = vec![0x15];
    d15.extend_from_slice(&1u32.to_le_bytes());
    d15.extend_from_slice(&sw_body);
    d15.extend_from_slice(&sig_sw);
    ok(send_v1(&mut svm, &gw, &[], &[Instruction {
        program_id: pid,
        accounts: vec![
            AccountMeta::new(gw.pubkey(), true), AccountMeta::new(card, false), AccountMeta::new(card_usdc, false),
            AccountMeta::new(pool, false), AccountMeta::new(vault_usdc, false), AccountMeta::new_readonly(spl_id(), false),
            AccountMeta::new(authority.pubkey(), false), AccountMeta::new(lp0, false), AccountMeta::new_readonly(sys_id(), false),
        ],
        data: d15,
    }], 400_000).0, "0x15 CardSweepClose 3 USDC -> Vault");

    // 3. Native SOL One-Way Escrow Partial Withdrawal with Private Change:
    //    0.10 SOL -> 0.02 SOL native SOL straight to brand-new 0-SOL wallet + 0.08 SOL private change!
    let pd2 = svm.get_account(&pool).unwrap().data;
    let lp0_d2 = svm.get_account(&lp0).unwrap().data;
    let gma2 = GmaLedgerState::from_pages_verified_optional(&pd2, &[lp0_d2.as_slice()], &[None]).unwrap();
    let (notes2, _) = alice.view.recover_from_gma(&gma2, &[usdc_asset, wsol_asset]);
    let usdc_sum: u64 = notes2.iter().filter(|n| n.asset_id == usdc_asset).map(|n| n.amount).sum();
    assert_eq!(usdc_sum, 98_000_000, "EXACT 98 USDC recovered from seed (95 private change + 3 card sweep)!");

    let fresh_zero_sol_recipient = Keypair::new().pubkey();
    assert_eq!(svm.get_balance(&fresh_zero_sol_recipient).unwrap_or(0), 0);
    let n_sol = notes2.iter().find(|n| n.asset_id == wsol_asset).unwrap().clone();
    let nf0_s = compute_nullifier_kb(&alice.view.nk, &gma2.cm_tree.get(0, n_sol.leaf_idx as u64), n_sol.leaf_idx);
    let chg_s = encode_tx_memo(&alice.view.self_ss, &nf0_s, 0, &alice.view.spend_pk, &wsol_asset, 80_000_000, None);
    let mut hdr_s = vec![0u8; 183];
    hdr_s[48..80].copy_from_slice(&digest_to_bytes(&wsol_asset));
    hdr_s[96..109].copy_from_slice(&chg_s.memo);
    // SystemInstruction::Transfer(20_000_000 lamports)
    let mut rix_s = vec![2u8, 0, 0, 0];
    rix_s.extend_from_slice(&20_000_000u64.to_le_bytes());
    let r_accs_s = vec![
        AccountMeta::new(esc0, false),
        AccountMeta::new(fresh_zero_sol_recipient, false),
    ];
    let mut acc_h_s = [0u8; 32];
    for a in &r_accs_s {
        acc_h_s = sha256_slices(&[&acc_h_s, a.pubkey.as_ref(), &[u8::from(a.is_writable)]]);
    }
    let zero_h_s = sha256_slices(&[sys_id().as_ref(), &acc_h_s, &rix_s]);
    let flags_s = ESCROW_FLAG_ZERO_OUTPUT | audren_core::ESCROW_FLAG_NATIVE_SOL_IN;
    let ctx_s = sha256_slices(&[DOM_CTX_ESCROW, &[flags_s], &hdr_s, &[0u8; 32], &[], &[0u8; 32], &zero_h_s]);

    let w_s = OptionAWitness {
        spend_sk: alice.spend_sk, tx_asset_id: wsol_asset,
        inputs: [
            InputNoteWitness { eph: n_sol.eph, amount: n_sol.amount, blind: n_sol.blind4, leaf_idx: n_sol.leaf_idx, merkle_siblings: gma2.cm_tree.path(n_sol.leaf_idx), is_dummy: false },
            InputNoteWitness { eph: rand_d(), amount: 0, blind: [Kb(1); 4], leaf_idx: 0, merkle_siblings: [[Kb::ZERO; 8]; 32], is_dummy: true },
        ],
        outputs: [
            OutputNoteWitness { recipient_pk: chg_s.stealth, amount: 80_000_000, blind: chg_s.raw_blind },
            OutputNoteWitness { recipient_pk: rand_d(), amount: 0, blind: rand_d() },
            OutputNoteWitness { recipient_pk: rand_d(), amount: 0, blind: rand_d() },
        ],
        pub_out: 20_000_000, fee: 0, ctx_hash: ctx_s,
    };
    let (prf_s, pub_s) = prove_via_real_wasm(&w_s, gma2.cm_tree.root());
    let pi_s = compute_public_inputs(&w_s, gma2.cm_tree.root());
    let (to_s, tb_s) = upload_pooled(&mut svm, &gw, pid, gw_buf.pubkey(), &prf_s, 2, 1000);
    let (tk_s, tk_s_b) = ticket_pda(&pid, &gw.pubkey(), 2);
    let mut d08_s = vec![0x08, 2 | FLAG_KEEP_BUFFER_OPEN];
    d08_s.extend_from_slice(&2u64.to_le_bytes());
    d08_s.push(tk_s_b);
    d08_s.extend_from_slice(&[0u8; 32]);
    d08_s.extend_from_slice(&pub_s);
    if !tb_s.is_empty() { d08_s.extend_from_slice(&(to_s as u32).to_le_bytes()); d08_s.extend_from_slice(&tb_s); }
    ok(send_v1(&mut svm, &gw, &[], &[Instruction {
        program_id: pid,
        accounts: vec![AccountMeta::new(gw.pubkey(), true), AccountMeta::new(gw_buf.pubkey(), false), AccountMeta::new(tk_s, false), AccountMeta::new_readonly(sys_id(), false)],
        data: d08_s,
    }], 1_400_000).0, "0x08 Verify Native SOL Partial Withdrawal");

    let (w0_s, w1_s) = gma2.imt.prepare_pair(digest_to_bytes(&pi_s.nf0), digest_to_bytes(&pi_s.nf1)).unwrap();
    let (vg_wsol, _) = vault_guard_pda(&pid, &wsol_id());
    let (uw_s, _) = unwrap_pda(&pid, &digest_to_bytes(&pi_s.nf0));
    let mut d0a_s = vec![0x0A, 0, esc0_bump, flags_s, 0, 0, 0];
    d0a_s.extend_from_slice(&hdr_s);
    d0a_s.extend_from_slice(&w0_s);
    d0a_s.extend_from_slice(&w1_s);
    d0a_s.extend_from_slice(&(rix_s.len() as u16).to_le_bytes());
    d0a_s.extend_from_slice(&rix_s);
    let mut accs_s = vec![
        AccountMeta::new(gw.pubkey(), true), AccountMeta::new(pool, false), AccountMeta::new(tk_s, false), AccountMeta::new(gw.pubkey(), false),
        AccountMeta::new_readonly(vault_auth, false), AccountMeta::new(esc0, false), AccountMeta::new(vault_wsol, false), AccountMeta::new(esc0_wsol, false),
        AccountMeta::new_readonly(wsol_id(), false), AccountMeta::new_readonly(spl_id(), false), AccountMeta::new(vault_wsol, false), AccountMeta::new(esc0_wsol, false),
        AccountMeta::new_readonly(wsol_id(), false), AccountMeta::new_readonly(spl_id(), false), AccountMeta::new(vault_wsol, false), AccountMeta::new(vg_wsol, false),
        AccountMeta::new(uw_s, false), AccountMeta::new(sol_sink, false), AccountMeta::new(lp0, false), AccountMeta::new_readonly(sys_id(), false),
        AccountMeta::new_readonly(sys_id(), false),
    ];
    accs_s.extend(r_accs_s);
    let m_sol_part = ok(send_v1(&mut svm, &gw, &[], &[Instruction { program_id: pid, accounts: accs_s, data: d0a_s }], 400_000).0, "0x0A Native SOL Partial Withdrawal (0.02 SOL -> 0-SOL wallet, 0.08 SOL Private Change!)");

    // Verify 0-SOL native wallet received EXACT 0.02 SOL AND cold seed recovery finds EXACT 0.08 SOL + 98 USDC!
    assert_eq!(svm.get_balance(&fresh_zero_sol_recipient).unwrap(), 20_000_000, "0-SOL wallet received EXACT 0.02 native SOL!");
    let pd3 = svm.get_account(&pool).unwrap().data;
    let lp0_d3 = svm.get_account(&lp0).unwrap().data;
    let gma3 = GmaLedgerState::from_pages_verified_optional(&pd3, &[lp0_d3.as_slice()], &[None]).unwrap();
    let (notes3, _) = AudrenWallet::from_seed(alice_seed).view.recover_from_gma(&gma3, &[usdc_asset, wsol_asset]);
    let final_usdc: u64 = notes3.iter().filter(|n| n.asset_id == usdc_asset).map(|n| n.amount).sum();
    let final_sol: u64 = notes3.iter().filter(|n| n.asset_id == wsol_asset).map(|n| n.amount).sum();
    assert_eq!(final_usdc, 98_000_000);
    assert_eq!(final_sol, 80_000_000);
    assert_eq!(tok_bal(&svm, &vault_usdc), 98_000_000);
    assert_eq!(tok_bal(&svm, &vault_wsol), 80_000_000);
    println!(
        "\n[EMPIRICAL ONE-WAY ESCROW PROOF PASSED!] Fresh-pool KemPage#0=None OK | SPL Card Fund={} CU (98 USDC exact) | Native SOL Partial Exit={} CU (0.02 SOL -> 0-SOL wallet, 0.08 SOL private change!)",
        m_card_fund.compute_units_consumed,
        m_sol_part.compute_units_consumed,
    );
}

fn ata_program_id() -> Address {
    // ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL
    Address::new_from_array([
        0x8c, 0x97, 0x25, 0x8f, 0x4e, 0x24, 0x89, 0xf1, 0xbb, 0x3d, 0x10, 0x29, 0x14, 0x8e, 0x0d, 0x83,
        0x0b, 0x5a, 0x13, 0x99, 0xda, 0xff, 0x10, 0x84, 0x04, 0x8e, 0x7b, 0xd8, 0xdb, 0xe9, 0xf8, 0x59,
    ])
}

fn derive_ata(owner: &Address, mint: &Address, token_prog: &Address) -> Address {
    Address::find_program_address(&[owner.as_ref(), token_prog.as_ref(), mint.as_ref()], &ata_program_id()).0
}

fn create_ata_idempotent_ix(payer: Address, owner: Address, mint: Address, token_prog: Address) -> Instruction {
    let ata = derive_ata(&owner, &mint, &token_prog);
    Instruction {
        program_id: ata_program_id(),
        accounts: vec![
            AccountMeta::new(payer, true),
            AccountMeta::new(ata, false),
            AccountMeta::new_readonly(owner, false),
            AccountMeta::new_readonly(mint, false),
            AccountMeta::new_readonly(sys_id(), false),
            AccountMeta::new_readonly(token_prog, false),
        ],
        data: vec![1u8], // AssociatedTokenAccountInstruction::CreateIdempotent
    }
}

fn sys_create_with_seed(from_and_base: Address, to: Address, seed: &str, lam: u64, space: u64, owner: Address) -> Instruction {
    let mut d = Vec::with_capacity(96 + seed.len());
    d.extend_from_slice(&3u32.to_le_bytes()); // SystemInstruction::CreateAccountWithSeed
    d.extend_from_slice(from_and_base.as_ref());
    d.extend_from_slice(&(seed.len() as u64).to_le_bytes());
    d.extend_from_slice(seed.as_bytes());
    d.extend_from_slice(&lam.to_le_bytes());
    d.extend_from_slice(&space.to_le_bytes());
    d.extend_from_slice(owner.as_ref());
    Instruction {
        program_id: sys_id(),
        accounts: vec![AccountMeta::new(from_and_base, true), AccountMeta::new(to, false)],
        data: d,
    }
}

/// Empirically verifies the full dynamic multi-asset & zero-config Gateway architecture against the FROZEN `audren.so`:
///   1. Token-2022 `PermanentDelegate` is rejected cleanly on `0x02 Deposit` with `AudrenError::MintNotSupported (7036)`
///   2. Arbitrary Token-2022 mint with 5% `TransferFeeConfig` (ZERO `VaultGuard`!) shields via `CreateIdempotent + 0x02` (`DYNAMIC_MEMO`)
///   3. Zero-config `CreateAccountWithSeed` (`audren_buf_0`, `36,048 B`) allocates & runs `0x04 InitOrResetBuf` atomically in 1 Tx v1 (`<= 4,096 B`)
///   4. Atomic 3-ATA `CreateIdempotent` (`escrow_t22`, `recipient_t22`, `gw_fee_t22`) + `0x0A ExecViaEscrow` (`ZERO_OUTPUT | HAS_FEE`)
///      double-hop 5% fee partial exit (`400,000 -> 380,000 -> 361,000` net!) settles to a brand-new 0-SOL wallet, collects gateway fee (`9,500` net),
///      and preserves exact `540,000` private change recoverable from seed alone
///   5. `0x0C CloseProofBuf` reclaims 100% of the seeded buffer's rent back to the operator
#[test]
fn audren_token2022_transfer_fee_seeded_buffer_and_auto_ata_e2e() {
    let mut fs = FeatureSet::all_enabled();
    fs.deactivate(&agave_feature_set::blake3_syscall_enabled::id());
    let mut svm = LiteSVM::new().with_feature_set(fs).with_sigverify(true).with_blockhash_check(true);
    let lr = Rent { lamports_per_byte: LIVE_LPB, ..Default::default() };
    svm.set_sysvar(&lr);

    let root = workspace_root();
    let pid = Keypair::new().pubkey();
    svm.add_program(pid, &std::fs::read(root.join("target/deploy/audren.so")).unwrap()).unwrap();

    let authority = Keypair::new();
    let gw = Keypair::new();
    let alice_sol = Keypair::new();
    for kp in [&authority, &gw, &alice_sol] { svm.airdrop(&kp.pubkey(), 50_000_000_000).unwrap(); }

    let (pool, _) = pool_pda(&pid);
    let (vault_auth, _) = vault_auth_pda(&pid);
    let (lp0, _) = ledger_page_pda(&pid, 0);
    let (esc0, esc0_bump) = escrow_pda(&pid, 0);
    let (sol_sink, _) = sol_sink_pda(&pid);

    // InitPool (ZERO VaultGuards initialized — arbitrary mints work permissionlessly!)
    ok(send_v1(&mut svm, &authority, &[], &[Instruction {
        program_id: pid,
        accounts: vec![AccountMeta::new(authority.pubkey(), true), AccountMeta::new(pool, false), AccountMeta::new_readonly(sys_id(), false)],
        data: vec![0x01],
    }], 100_000).0, "0x01 InitPool");

    let alice_seed = [0x6Bu8; 32];
    let alice = AudrenWallet::from_seed(alice_seed);

    // 1. Token-2022 mint with PermanentDelegate MUST be rejected with 7036 (UnsupportedMintOrAliasing)!
    let mint_pd = Keypair::new().pubkey();
    let perm_delegate = Keypair::new().pubkey();
    make_t22_mint(&mut svm, mint_pd, 6, 0, None, Some(perm_delegate));
    let alice_pd_ata = derive_ata(&alice_sol.pubkey(), &mint_pd, &t22_id());
    make_t22_acc(&mut svm, alice_pd_ata, mint_pd, alice_sol.pubkey(), 500_000, false, false, false);
    let vault_pd_ata = derive_ata(&vault_auth, &mint_pd, &t22_id());
    let pd_asset = derive_asset_id_kb(mint_pd.as_array());
    let (st_pd, bl_pd, memo_pd) = encode_deposit_memo(&alice.view.self_ss, 1u64.to_le_bytes(), &alice.view.spend_pk, &pd_asset, 500_000, None);
    let mut d02_pd = vec![0x02, 0];
    d02_pd.extend_from_slice(&digest_to_bytes(&st_pd));
    d02_pd.extend_from_slice(&bl4_b(&bl_pd));
    d02_pd.extend_from_slice(&500_000u64.to_le_bytes());
    d02_pd.extend_from_slice(&memo_pd);
    let res_pd = send_v1(&mut svm, &alice_sol, &[], &[
        create_ata_idempotent_ix(alice_sol.pubkey(), vault_auth, mint_pd, t22_id()),
        Instruction {
            program_id: pid,
            accounts: vec![
                AccountMeta::new(alice_sol.pubkey(), true), AccountMeta::new(pool, false),
                AccountMeta::new(alice_pd_ata, false), AccountMeta::new_readonly(mint_pd, false),
                AccountMeta::new(vault_pd_ata, false), AccountMeta::new_readonly(t22_id(), false),
                AccountMeta::new(lp0, false), AccountMeta::new_readonly(sys_id(), false),
            ],
            data: d02_pd,
        },
    ], 300_000).0;
    err_code(res_pd, AudrenError::UnsupportedMintOrAliasing, "Token-2022 PermanentDelegate MUST reject with 7036");

    // 2. Arbitrary Token-2022 mint with 5% (500 bps) TransferFeeConfig — ZERO VaultGuard!
    let mint_t22 = Keypair::new().pubkey();
    make_t22_mint(&mut svm, mint_t22, 6, 500, None, None);
    let alice_t22 = derive_ata(&alice_sol.pubkey(), &mint_t22, &t22_id());
    make_t22_acc(&mut svm, alice_t22, mint_t22, alice_sol.pubkey(), 1_000_000, true, false, false);
    let vault_t22 = derive_ata(&vault_auth, &mint_t22, &t22_id());
    let t22_asset = derive_asset_id_kb(mint_t22.as_array());

    // DYNAMIC_MEMO: pass nominal 1_000_000; on-chain vault receives 950_000 and adjusts memo XOR delta automatically!
    let dep_nonce = 2u64.to_le_bytes();
    let (st_t22, bl_t22, memo_t22) = encode_deposit_memo(&alice.view.self_ss, dep_nonce, &alice.view.spend_pk, &t22_asset, 0, None);
    let pad_t22 = sha256_slices(&[audren_core::DOM_DEP_PAD, &alice.view.self_ss, &dep_nonce]);
    let dyn_mask_t22 = u64::from_le_bytes(pad_t22[0..8].try_into().unwrap());
    let mut d02_t22 = vec![0x02, DEP_FLAG_DYNAMIC_MEMO];
    d02_t22.extend_from_slice(&digest_to_bytes(&st_t22));
    d02_t22.extend_from_slice(&bl4_b(&bl_t22));
    d02_t22.extend_from_slice(&1_000_000u64.to_le_bytes());
    d02_t22.extend_from_slice(&memo_t22);
    d02_t22.extend_from_slice(&dyn_mask_t22.to_le_bytes());
    let m_dep = ok(send_v1(&mut svm, &alice_sol, &[], &[
        create_ata_idempotent_ix(alice_sol.pubkey(), vault_auth, mint_t22, t22_id()),
        Instruction {
            program_id: pid,
            accounts: vec![
                AccountMeta::new(alice_sol.pubkey(), true), AccountMeta::new(pool, false),
                AccountMeta::new(alice_t22, false), AccountMeta::new_readonly(mint_t22, false),
                AccountMeta::new(vault_t22, false), AccountMeta::new_readonly(t22_id(), false),
                AccountMeta::new(lp0, false), AccountMeta::new_readonly(sys_id(), false),
            ],
            data: d02_t22,
        },
    ], 300_000).0, "CreateIdempotent(vault_t22) + 0x02 Deposit Token-2022 5% Fee (DYNAMIC_MEMO)");
    assert_eq!(tok_bal(&svm, &vault_t22), 950_000, "Vault received exact 950,000 after 5% fee");

    let pd1 = svm.get_account(&pool).unwrap().data;
    let lp0_d1 = svm.get_account(&lp0).unwrap().data;
    let gma1 = GmaLedgerState::from_pages_verified_optional(&pd1, &[lp0_d1.as_slice()], &[None]).unwrap();
    let (notes1, _) = alice.view.recover_from_gma(&gma1, &[t22_asset]);
    assert_eq!(notes1.len(), 1);
    assert_eq!(notes1[0].amount, 950_000, "DYNAMIC_MEMO recovered exact net 950,000 from seed!");

    // 3. Double-hop Token-2022 5% fee partial exit (`400,000 -> 380,000 -> 361,000` net) + `10,000` fee (`9,500` net)
    //    + `540,000` private change, sending to a brand-new 0-SOL wallet with 3 NON-EXISTENT Token-2022 ATAs!
    let fresh_recipient = Keypair::new().pubkey();
    assert_eq!(svm.get_balance(&fresh_recipient).unwrap_or(0), 0);
    let esc0_t22 = derive_ata(&esc0, &mint_t22, &t22_id());
    let dst_t22 = derive_ata(&fresh_recipient, &mint_t22, &t22_id());
    let gw_fee_t22 = derive_ata(&gw.pubkey(), &mint_t22, &t22_id());
    assert!(svm.get_account(&esc0_t22).is_none());
    assert!(svm.get_account(&dst_t22).is_none());
    assert!(svm.get_account(&gw_fee_t22).is_none());

    let n0 = notes1[0].clone();
    let nf0 = compute_nullifier_kb(&alice.view.nk, &gma1.cm_tree.get(0, n0.leaf_idx as u64), n0.leaf_idx);
    let chg = encode_tx_memo(&alice.view.self_ss, &nf0, 0, &alice.view.spend_pk, &t22_asset, 540_000, None);
    let mut hdr = vec![0u8; 183];
    hdr[48..80].copy_from_slice(&digest_to_bytes(&t22_asset));
    hdr[96..109].copy_from_slice(&chg.memo);

    // Hop 1 (vault -> esc0): 400_000 gross -> 380_000 arrives at esc0_t22 (5% = 20_000 withheld)
    // Hop 2 (esc0 -> dst):   TransferChecked(380_000, decimals=6) -> 361_000 net arrives at dst_t22 (5% = 19_000 withheld)
    let mut rix = vec![12u8];
    rix.extend_from_slice(&380_000u64.to_le_bytes());
    rix.push(6u8);
    let r_accs = vec![
        AccountMeta::new(esc0_t22, false),
        AccountMeta::new_readonly(mint_t22, false),
        AccountMeta::new(dst_t22, false),
        AccountMeta::new(esc0, false),
    ];
    let mut acc_h = [0u8; 32];
    for a in &r_accs {
        acc_h = sha256_slices(&[&acc_h, a.pubkey.as_ref(), &[u8::from(a.is_writable)]]);
    }
    let zero_h = sha256_slices(&[t22_id().as_ref(), &acc_h, &rix]);
    let flags = ESCROW_FLAG_ZERO_OUTPUT | ESCROW_FLAG_HAS_FEE;
    let ctx = sha256_slices(&[DOM_CTX_ESCROW, &[flags], &hdr, gw_fee_t22.as_ref(), &[], &[0u8; 32], &zero_h]);

    let w = OptionAWitness {
        spend_sk: alice.spend_sk, tx_asset_id: t22_asset,
        inputs: [
            InputNoteWitness { eph: n0.eph, amount: n0.amount, blind: n0.blind4, leaf_idx: n0.leaf_idx, merkle_siblings: gma1.cm_tree.path(n0.leaf_idx), is_dummy: false },
            InputNoteWitness { eph: rand_d(), amount: 0, blind: [Kb(1); 4], leaf_idx: 0, merkle_siblings: [[Kb::ZERO; 8]; 32], is_dummy: true },
        ],
        outputs: [
            OutputNoteWitness { recipient_pk: chg.stealth, amount: 540_000, blind: chg.raw_blind },
            OutputNoteWitness { recipient_pk: rand_d(), amount: 0, blind: rand_d() },
            OutputNoteWitness { recipient_pk: rand_d(), amount: 0, blind: rand_d() },
        ],
        pub_out: 400_000, fee: 10_000, ctx_hash: ctx,
    };
    let (prf, pub_b) = prove_via_real_wasm(&w, gma1.cm_tree.root());
    let pi = compute_public_inputs(&w, gma1.cm_tree.root());

    // 4. Deterministic CreateAccountWithSeed (`audren_buf_0`, 36,048 B) bundled ATOMICALLY with `0x04 InitOrResetBuf`!
    let buf_seed = "audren_buf_0";
    let seeded_buf = Address::create_with_seed(&gw.pubkey(), buf_seed, &pid).unwrap();
    let buf_rent = svm.minimum_balance_for_rent_exemption(36_048);
    let sid = 77u32;
    let max_tail = 1_000usize;
    let tl = prf.len().min(max_tail);
    let pre = prf.len() - tl;
    let c0 = pre.min(3_500);
    let mut d04 = Vec::with_capacity(10 + c0);
    d04.push(0x04);
    d04.extend_from_slice(&(prf.len() as u32).to_le_bytes());
    d04.extend_from_slice(&sid.to_le_bytes());
    d04.push(0u8);
    d04.extend_from_slice(&prf[0..c0]);
    let (r_init, w_init) = send_v1(&mut svm, &gw, &[], &[
        sys_create_with_seed(gw.pubkey(), seeded_buf, buf_seed, buf_rent, 36_048, pid),
        Instruction {
            program_id: pid,
            accounts: vec![AccountMeta::new(gw.pubkey(), true), AccountMeta::new(seeded_buf, false)],
            data: d04,
        },
    ], 50_000);
    let m_init = ok(r_init, "Atomic CreateAccountWithSeed + 0x04 InitOrResetBuf");
    assert!(w_init <= 4_096, "Atomic seeded buffer create+init {w_init} B must fit <= 4,096 B");

    let mut off = c0;
    let mut ci = 1u8;
    while off < pre {
        let l = (pre - off).min(3_840);
        let mut d05 = Vec::with_capacity(10 + l);
        d05.push(0x05);
        d05.extend_from_slice(&sid.to_le_bytes());
        d05.push(ci);
        d05.extend_from_slice(&(off as u32).to_le_bytes());
        d05.extend_from_slice(&prf[off..off + l]);
        ok(send_v1(&mut svm, &gw, &[], &[Instruction {
            program_id: pid,
            accounts: vec![AccountMeta::new(gw.pubkey(), true), AccountMeta::new(seeded_buf, false)],
            data: d05,
        }], 15_000).0, "0x05 WriteChunk (seeded buffer)");
        off += l;
        ci += 1;
    }

    let (tk, tk_b) = ticket_pda(&pid, &gw.pubkey(), 77);
    let mut d08 = vec![0x08, 2 | FLAG_KEEP_BUFFER_OPEN];
    d08.extend_from_slice(&77u64.to_le_bytes());
    d08.push(tk_b);
    d08.extend_from_slice(&[0u8; 32]);
    d08.extend_from_slice(&pub_b);
    if tl > 0 {
        d08.extend_from_slice(&(pre as u32).to_le_bytes());
        d08.extend_from_slice(&prf[pre..]);
    }
    ok(send_v1(&mut svm, &gw, &[], &[Instruction {
        program_id: pid,
        accounts: vec![AccountMeta::new(gw.pubkey(), true), AccountMeta::new(seeded_buf, false), AccountMeta::new(tk, false), AccountMeta::new_readonly(sys_id(), false)],
        data: d08,
    }], 1_400_000).0, "0x08 VerifyAndMintTicket (seeded buffer)");

    // 5. ATOMIC 3x CreateIdempotent (escrow_t22, dst_t22, gw_fee_t22) + 0x0A ExecViaEscrow in ONE Tx v1!
    let (w0, w1) = gma1.imt.prepare_pair(digest_to_bytes(&pi.nf0), digest_to_bytes(&pi.nf1)).unwrap();
    let (vg_t22, _) = vault_guard_pda(&pid, &mint_t22); // Uninitialized — permissionless arbitrary mint!
    let (uw, _) = unwrap_pda(&pid, &digest_to_bytes(&pi.nf0));
    let mut d0a = vec![0x0A, 0, esc0_bump, flags, 0, 0, 0];
    d0a.extend_from_slice(&hdr);
    d0a.extend_from_slice(&w0);
    d0a.extend_from_slice(&w1);
    d0a.extend_from_slice(&(rix.len() as u16).to_le_bytes());
    d0a.extend_from_slice(&rix);
    let mut accs = vec![
        AccountMeta::new(gw.pubkey(), true), AccountMeta::new(pool, false), AccountMeta::new(tk, false), AccountMeta::new(gw.pubkey(), false),
        AccountMeta::new_readonly(vault_auth, false), AccountMeta::new(esc0, false), AccountMeta::new(vault_t22, false), AccountMeta::new(esc0_t22, false),
        AccountMeta::new_readonly(mint_t22, false), AccountMeta::new_readonly(t22_id(), false), AccountMeta::new(vault_t22, false), AccountMeta::new(esc0_t22, false),
        AccountMeta::new_readonly(mint_t22, false), AccountMeta::new_readonly(t22_id(), false), AccountMeta::new(gw_fee_t22, false), AccountMeta::new(vg_t22, false),
        AccountMeta::new(uw, false), AccountMeta::new(sol_sink, false), AccountMeta::new(lp0, false), AccountMeta::new_readonly(sys_id(), false),
        AccountMeta::new_readonly(t22_id(), false),
    ];
    accs.extend(r_accs);
    let (r_settle, w_settle) = send_v1(&mut svm, &gw, &[], &[
        create_ata_idempotent_ix(gw.pubkey(), esc0, mint_t22, t22_id()),
        create_ata_idempotent_ix(gw.pubkey(), fresh_recipient, mint_t22, t22_id()),
        create_ata_idempotent_ix(gw.pubkey(), gw.pubkey(), mint_t22, t22_id()),
        Instruction { program_id: pid, accounts: accs, data: d0a },
    ], 500_000);
    let m_settle = ok(r_settle, "Atomic 3x CreateIdempotent + 0x0A Token-2022 5%-Fee Partial Exit");

    // Verify exact Token-2022 double-hop balances + 0-SOL recipient + cold seed recovery!
    assert_eq!(svm.get_balance(&fresh_recipient).unwrap_or(0), 0, "0-SOL wallet needed ZERO SOL to receive Token-2022!");
    assert_eq!(tok_bal(&svm, &dst_t22), 361_000, "Recipient received exact 361,000 after 5% double-hop fee!");
    assert_eq!(tok_bal(&svm, &gw_fee_t22), 9_500, "Gateway fee ATA received exact 9,500 after 5% fee!");
    assert_eq!(tok_bal(&svm, &esc0_t22), 0, "Escrow drained cleanly to 0!");
    assert_eq!(tok_bal(&svm, &vault_t22), 540_000, "Vault holds exact 540,000 private change!");

    let pd2 = svm.get_account(&pool).unwrap().data;
    let lp0_d2 = svm.get_account(&lp0).unwrap().data;
    let gma2 = GmaLedgerState::from_pages_verified_optional(&pd2, &[lp0_d2.as_slice()], &[None]).unwrap();
    let (notes2, _) = AudrenWallet::from_seed(alice_seed).view.recover_from_gma(&gma2, &[t22_asset]);
    assert_eq!(notes2.len(), 1);
    assert_eq!(notes2[0].amount, 540_000, "Cold seed-only recovery found exact 540,000 private change!");

    // 6. Close seeded buffer via 0x0C CloseProofBuf & verify 100% rent reclaimed!
    let gw_bal_before_close = svm.get_balance(&gw.pubkey()).unwrap();
    ok(send_v1(&mut svm, &gw, &[], &[Instruction {
        program_id: pid,
        accounts: vec![AccountMeta::new(gw.pubkey(), true), AccountMeta::new(seeded_buf, false), AccountMeta::new(gw.pubkey(), false)],
        data: vec![0x0C],
    }], 30_000).0, "0x0C CloseProofBuf (seeded buffer rent reclaim)");
    let gw_bal_after_close = svm.get_balance(&gw.pubkey()).unwrap();
    assert!(gw_bal_after_close > gw_bal_before_close + buf_rent - 20_000, "100% of seeded buffer rent reclaimed!");

    println!(
        "\n[EMPIRICAL TOKEN-2022 + SEEDED BUFFER + 3x AUTO-ATA SHIP TEST PASSED!] PermDelegate=7036 OK | Deposit(5% fee)={} CU | CreateWithSeed+0x04={} B ({} CU) | 3x CreateIdempotent+0x0A={} B ({} CU) | 0-SOL dst=361,000 | gw_fee=9,500 | private_change=540,000 | rent reclaimed!",
        m_dep.compute_units_consumed,
        w_init,
        m_init.compute_units_consumed,
        w_settle,
        m_settle.compute_units_consumed,
    );
}

#[test]
fn bearer_claim_links_and_single_use_delegated_cards_litesvm() {
    let mut fs = FeatureSet::all_enabled();
    fs.deactivate(&agave_feature_set::blake3_syscall_enabled::id());
    let mut svm = LiteSVM::new().with_feature_set(fs).with_sigverify(true).with_blockhash_check(true);
    let lr = Rent { lamports_per_byte: LIVE_LPB, ..Default::default() };
    svm.set_sysvar(&lr);

    let root = workspace_root();
    let pid = Address::new_from_array(audren_core::DEFAULT_PROGRAM_ID);
    svm.add_program(pid, &std::fs::read(root.join("target/deploy/audren.so")).expect("build audren.so")).unwrap();

    let payer = Keypair::new();
    svm.airdrop(&payer.pubkey(), 20_000_000_000).unwrap();

    let (pool, _) = pool_pda(&pid);
    let (vault_auth, _) = vault_auth_pda(&pid);
    let (sol_sink, _) = sol_sink_pda(&pid);
    let (lp0, _) = ledger_page_pda(&pid, 0);
    let (kp0, _) = kem_page_pda(&pid, 0);
    let (vg_wsol, _) = vault_guard_pda(&pid, &wsol_id());
    let (esc0, _esc0_b) = escrow_pda(&pid, 0);
    let vault_wsol = derive_ata(&vault_auth, &wsol_id(), &spl_id());
    let esc0_wsol = derive_ata(&esc0, &wsol_id(), &spl_id());
    let wsol_asset = derive_asset_id_kb(&WSOL_MINT);

    // Bootstrap pool + vault WSOL ATA + escrow WSOL ATA + 36 KB reusable proof buffer
    ok(send_v1(&mut svm, &payer, &[], &[Instruction {
        program_id: pid,
        accounts: vec![AccountMeta::new(payer.pubkey(), true), AccountMeta::new(pool, false), AccountMeta::new_readonly(sys_id(), false)],
        data: vec![0x01],
    }], 80_000).0, "0x01 InitPool");
    make_mint(&mut svm, wsol_id(), 9);
    make_tok(&mut svm, vault_wsol, wsol_id(), vault_auth, 0);
    make_tok(&mut svm, esc0_wsol, wsol_id(), esc0, 0);
    let pbuf = Keypair::new();
    let buf_rent = svm.minimum_balance_for_rent_exemption(36_048);
    ok(send_v1(&mut svm, &payer, &[&pbuf], &[sys_create(payer.pubkey(), pbuf.pubkey(), buf_rent, 36_048, pid)], 30_000).0, "Create ProofBuffer");

    let alice = AudrenWallet::from_seed([0xA1; 32]);
    let bob = AudrenWallet::from_seed([0xB2; 32]);

    // 1. Alice shields 1.00 SOL (1_000_000_000 lamports) via 1-TX 0x02 Deposit
    let (dep0_st, dep0_bl4, dep0_memo) = encode_deposit_memo(&alice.view.self_ss, [1u8; 8], &alice.view.spend_pk, &wsol_asset, 1_000_000_000, None);
    let mut d02 = vec![0x02, DEP_FLAG_NATIVE_SOL];
    d02.extend_from_slice(&digest_to_bytes(&dep0_st));
    d02.extend_from_slice(&bl4_b(&dep0_bl4));
    d02.extend_from_slice(&1_000_000_000u64.to_le_bytes());
    d02.extend_from_slice(&dep0_memo);
    ok(send_v1(&mut svm, &payer, &[], &[Instruction {
        program_id: pid,
        accounts: vec![
            AccountMeta::new(payer.pubkey(), true), AccountMeta::new(pool, false),
            AccountMeta::new_readonly(sys_id(), false), AccountMeta::new_readonly(wsol_id(), false),
            AccountMeta::new(vault_wsol, false), AccountMeta::new_readonly(spl_id(), false),
            AccountMeta::new(lp0, false), AccountMeta::new_readonly(sys_id(), false),
        ],
        data: d02,
    }], 250_000).0, "0x02 Deposit 1.00 SOL");

    // =========================================================================
    // PART A: PORTABLE BEARER CLAIM LINKS (`audb1...`) — ZERO KEM RENT (`n_kem = 0`)!
    // =========================================================================
    let gma0 = sync_gma_from_svm(&svm, pid, pool, false);
    let (a_notes0, _) = alice.view.recover_from_gma(&gma0, &[wsol_asset]);
    assert_eq!(a_notes0.len(), 1);
    let an0 = &a_notes0[0];

    // Alice creates Claim Link #1 (`0.25 SOL`, `audb1...`) and funds it from her Vault with ZERO KEM!
    let (link1, bearer1) = create_bearer_claim_link([0xC1; 32], &WSOL_MINT);
    assert!(link1.starts_with("audb1"));

    let nf0_a1 = compute_nullifier_kb(&alice.view.nk, &compute_note_cm_kb(&sponge_hash_2(DOM_STEALTH, &alice.view.spend_pk, &an0.eph), &wsol_asset, an0.amount, &an0.blind4), an0.leaf_idx);
    let chg1 = encode_tx_memo(&alice.view.self_ss, &nf0_a1, 0, &alice.view.spend_pk, &wsol_asset, 750_000_000, None);
    let b1_out = encode_tx_memo(&bearer1.view.self_ss, &nf0_a1, 1, &bearer1.view.spend_pk, &wsol_asset, 250_000_000, None);
    let mut memos_a1 = Vec::new();
    memos_a1.extend_from_slice(&chg1.memo);
    memos_a1.extend_from_slice(&b1_out.memo);
    let ctx_a1 = sha256_slices(&[DOM_CTX_TX, &[2u8, 0u8], &memos_a1, &[0u8; 32], &[]]);
    let w_a1 = OptionAWitness {
        spend_sk: alice.spend_sk, tx_asset_id: wsol_asset,
        inputs: [
            InputNoteWitness { eph: an0.eph, amount: an0.amount, blind: an0.blind4, leaf_idx: an0.leaf_idx, merkle_siblings: gma0.cm_tree.path(an0.leaf_idx), is_dummy: false },
            InputNoteWitness { eph: rand_d(), amount: 0, blind: [Kb(1); 4], leaf_idx: 0, merkle_siblings: [[Kb::ZERO; 8]; 32], is_dummy: true },
        ],
        outputs: [
            OutputNoteWitness { recipient_pk: chg1.stealth, amount: 750_000_000, blind: chg1.raw_blind },
            OutputNoteWitness { recipient_pk: b1_out.stealth, amount: 250_000_000, blind: b1_out.raw_blind },
            OutputNoteWitness { recipient_pk: rand_d(), amount: 0, blind: rand_d() },
        ],
        pub_out: 0, fee: 0, ctx_hash: ctx_a1,
    };
    let (prf_a1, pub_a1) = prove_via_real_wasm(&w_a1, gma0.cm_tree.root());
    let pi_a1 = compute_public_inputs(&w_a1, gma0.cm_tree.root());
    let (pre_a1, tail_a1) = upload_pooled(&mut svm, &payer, pid, pbuf.pubkey(), &prf_a1, 101, 1000);
    let (tk1, tk1_b) = ticket_pda(&pid, &payer.pubkey(), 101);
    let mut d08_1 = vec![0x08, 2 | FLAG_KEEP_BUFFER_OPEN];
    d08_1.extend_from_slice(&101u64.to_le_bytes());
    d08_1.push(tk1_b);
    d08_1.extend_from_slice(&[0u8; 32]);
    d08_1.extend_from_slice(&pub_a1);
    d08_1.extend_from_slice(&(pre_a1 as u32).to_le_bytes());
    d08_1.extend_from_slice(&tail_a1);
    ok(send_v1(&mut svm, &payer, &[], &[Instruction {
        program_id: pid,
        accounts: vec![AccountMeta::new(payer.pubkey(), true), AccountMeta::new(pbuf.pubkey(), false), AccountMeta::new(tk1, false), AccountMeta::new_readonly(sys_id(), false)],
        data: d08_1,
    }], 1_400_000).0, "0x08 Verify (Fund Claim Link #1, 0 B KEM)");

    let (w0_a1, w1_a1) = gma0.imt.prepare_pair(digest_to_bytes(&pi_a1.nf0), digest_to_bytes(&pi_a1.nf1)).unwrap();
    let mut d09_1 = vec![0x09, 2, 0, 0]; // n_out=2, n_kem=0, flags=0
    d09_1.extend_from_slice(&memos_a1);
    d09_1.extend_from_slice(&w0_a1);
    d09_1.extend_from_slice(&w1_a1);
    let m_fund_link = ok(send_v1(&mut svm, &payer, &[], &[Instruction {
        program_id: pid,
        accounts: vec![
            AccountMeta::new(payer.pubkey(), true), AccountMeta::new(pool, false),
            AccountMeta::new(tk1, false), AccountMeta::new(payer.pubkey(), false),
            AccountMeta::new(lp0, false), AccountMeta::new_readonly(sys_id(), false),
        ],
        data: d09_1,
    }], 300_000).0, "0x09 Transact (Fund Claim Link #1, ZERO KEM!)");
    // Prove KemPage #0 was NOT even touched (0 B KEM rent)!
    assert!(svm.get_account(&kp0).is_none(), "Bearer claim link funding MUST require ZERO KemPage bytes!");

    // Bob (zero prior history, zero contact channel!) decodes `audb1...` and inspects it purely via gMA!
    let gma1 = sync_gma_from_svm(&svm, pid, pool, false);
    let (decoded_bearer1, hint1, b1_notes) = inspect_bearer_claim_link(&link1, &gma1, &[wsol_asset]).expect("decode bearer1");
    assert_eq!(hint1, [digest_to_bytes(&wsol_asset)[0], digest_to_bytes(&wsol_asset)[1]]);
    assert_eq!(b1_notes.len(), 1);
    assert_eq!(b1_notes[0].amount, 250_000_000);

    // Bob claims Claim Link #1 privately into Bob's own Vault via 1-output `0x09 Transact` (ZERO KEM!)
    let bn = &b1_notes[0];
    let nf0_claim = compute_nullifier_kb(&decoded_bearer1.view.nk, &compute_note_cm_kb(&sponge_hash_2(DOM_STEALTH, &decoded_bearer1.view.spend_pk, &bn.eph), &wsol_asset, bn.amount, &bn.blind4), bn.leaf_idx);
    let bob_recv = encode_tx_memo(&bob.view.self_ss, &nf0_claim, 0, &bob.view.spend_pk, &wsol_asset, 250_000_000, None);
    let ctx_claim = sha256_slices(&[DOM_CTX_TX, &[1u8, 0u8], &bob_recv.memo, &[0u8; 32], &[]]);
    let w_claim = OptionAWitness {
        spend_sk: decoded_bearer1.spend_sk, tx_asset_id: wsol_asset,
        inputs: [
            InputNoteWitness { eph: bn.eph, amount: bn.amount, blind: bn.blind4, leaf_idx: bn.leaf_idx, merkle_siblings: gma1.cm_tree.path(bn.leaf_idx), is_dummy: false },
            InputNoteWitness { eph: rand_d(), amount: 0, blind: [Kb(2); 4], leaf_idx: 0, merkle_siblings: [[Kb::ZERO; 8]; 32], is_dummy: true },
        ],
        outputs: [
            OutputNoteWitness { recipient_pk: bob_recv.stealth, amount: 250_000_000, blind: bob_recv.raw_blind },
            OutputNoteWitness { recipient_pk: rand_d(), amount: 0, blind: rand_d() },
            OutputNoteWitness { recipient_pk: rand_d(), amount: 0, blind: rand_d() },
        ],
        pub_out: 0, fee: 0, ctx_hash: ctx_claim,
    };
    let (prf_cl, pub_cl) = prove_via_real_wasm(&w_claim, gma1.cm_tree.root());
    let pi_cl = compute_public_inputs(&w_claim, gma1.cm_tree.root());
    let (pre_cl, tail_cl) = upload_pooled(&mut svm, &payer, pid, pbuf.pubkey(), &prf_cl, 102, 1000);
    let (tk2, tk2_b) = ticket_pda(&pid, &payer.pubkey(), 102);
    let mut d08_2 = vec![0x08, 2 | FLAG_KEEP_BUFFER_OPEN];
    d08_2.extend_from_slice(&102u64.to_le_bytes());
    d08_2.push(tk2_b);
    d08_2.extend_from_slice(&[0u8; 32]);
    d08_2.extend_from_slice(&pub_cl);
    d08_2.extend_from_slice(&(pre_cl as u32).to_le_bytes());
    d08_2.extend_from_slice(&tail_cl);
    ok(send_v1(&mut svm, &payer, &[], &[Instruction {
        program_id: pid,
        accounts: vec![AccountMeta::new(payer.pubkey(), true), AccountMeta::new(pbuf.pubkey(), false), AccountMeta::new(tk2, false), AccountMeta::new_readonly(sys_id(), false)],
        data: d08_2,
    }], 1_400_000).0, "0x08 Verify (Bob Claim Link #1 -> Bob Vault)");

    let (w0_cl, w1_cl) = gma1.imt.prepare_pair(digest_to_bytes(&pi_cl.nf0), digest_to_bytes(&pi_cl.nf1)).unwrap();
    let mut d09_2 = vec![0x09, 1, 0, 0]; // n_out=1, n_kem=0, flags=0
    d09_2.extend_from_slice(&bob_recv.memo);
    d09_2.extend_from_slice(&w0_cl);
    d09_2.extend_from_slice(&w1_cl);
    let m_claim_vault = ok(send_v1(&mut svm, &payer, &[], &[Instruction {
        program_id: pid,
        accounts: vec![
            AccountMeta::new(payer.pubkey(), true), AccountMeta::new(pool, false),
            AccountMeta::new(tk2, false), AccountMeta::new(payer.pubkey(), false),
            AccountMeta::new(lp0, false), AccountMeta::new_readonly(sys_id(), false),
        ],
        data: d09_2,
    }], 300_000).0, "0x09 Transact (Bob claims audb1... privately into Vault, 1-out, 0 B KEM!)");

    // Verify Bob holds 0.25 SOL privately AND the bearer link now shows 0 unspent notes!
    let gma2 = sync_gma_from_svm(&svm, pid, pool, false);
    let (bob_notes, _) = bob.view.recover_from_gma(&gma2, &[wsol_asset]);
    assert_eq!(bob_notes.len(), 1);
    assert_eq!(bob_notes[0].amount, 250_000_000, "Bob MUST hold 0.25 SOL privately after claiming audb1...");
    let (_, _, b1_after) = inspect_bearer_claim_link(&link1, &gma2, &[wsol_asset]).unwrap();
    assert_eq!(b1_after.len(), 0, "Claimed bearer link MUST have 0 remaining unspent notes!");

    // Also prove 0-SOL Public Exit Claim (`0x0B Exit` with atomic WSOL unwrap) from a 1-TX public deposit Claim Link!
    let (link2, bearer2) = create_bearer_claim_link([0xC2; 32], &WSOL_MINT);
    let (dep2_st, dep2_bl4, dep2_memo) = encode_deposit_memo(&bearer2.view.self_ss, [2u8; 8], &bearer2.view.spend_pk, &wsol_asset, 50_000_000, None);
    let mut d02_b2 = vec![0x02, DEP_FLAG_NATIVE_SOL];
    d02_b2.extend_from_slice(&digest_to_bytes(&dep2_st));
    d02_b2.extend_from_slice(&bl4_b(&dep2_bl4));
    d02_b2.extend_from_slice(&50_000_000u64.to_le_bytes());
    d02_b2.extend_from_slice(&dep2_memo);
    ok(send_v1(&mut svm, &payer, &[], &[Instruction {
        program_id: pid,
        accounts: vec![
            AccountMeta::new(payer.pubkey(), true), AccountMeta::new(pool, false),
            AccountMeta::new_readonly(sys_id(), false), AccountMeta::new_readonly(wsol_id(), false),
            AccountMeta::new(vault_wsol, false), AccountMeta::new_readonly(spl_id(), false),
            AccountMeta::new(lp0, false), AccountMeta::new_readonly(sys_id(), false),
        ],
        data: d02_b2,
    }], 250_000).0, "0x02 Deposit (Fund Claim Link #2 in 1 TX)");

    let gma3 = sync_gma_from_svm(&svm, pid, pool, false);
    let (dec_b2, _, b2_notes) = inspect_bearer_claim_link(&link2, &gma3, &[wsol_asset]).unwrap();
    assert_eq!(b2_notes.len(), 1);
    let zero_sol_recipient = Keypair::new().pubkey();
    assert_eq!(svm.get_balance(&zero_sol_recipient).unwrap_or(0), 0);
    let ctx_ex = sha256_slices(&[DOM_CTX_EXIT_SOL, zero_sol_recipient.as_ref()]);
    let w_ex = OptionAWitness {
        spend_sk: dec_b2.spend_sk, tx_asset_id: wsol_asset,
        inputs: [
            InputNoteWitness { eph: b2_notes[0].eph, amount: 50_000_000, blind: b2_notes[0].blind4, leaf_idx: b2_notes[0].leaf_idx, merkle_siblings: gma3.cm_tree.path(b2_notes[0].leaf_idx), is_dummy: false },
            InputNoteWitness { eph: rand_d(), amount: 0, blind: [Kb(3); 4], leaf_idx: 0, merkle_siblings: [[Kb::ZERO; 8]; 32], is_dummy: true },
        ],
        outputs: [
            OutputNoteWitness { recipient_pk: rand_d(), amount: 0, blind: rand_d() },
            OutputNoteWitness { recipient_pk: rand_d(), amount: 0, blind: rand_d() },
            OutputNoteWitness { recipient_pk: rand_d(), amount: 0, blind: rand_d() },
        ],
        pub_out: 50_000_000, fee: 0, ctx_hash: ctx_ex,
    };
    let (prf_ex, pub_ex) = prove_via_real_wasm(&w_ex, gma3.cm_tree.root());
    let pi_ex = compute_public_inputs(&w_ex, gma3.cm_tree.root());
    let (pre_ex, tail_ex) = upload_pooled(&mut svm, &payer, pid, pbuf.pubkey(), &prf_ex, 103, 900);
    let (w0_ex, w1_ex) = gma3.imt.prepare_pair(digest_to_bytes(&pi_ex.nf0), digest_to_bytes(&pi_ex.nf1)).unwrap();
    let (uw_ex, _) = unwrap_pda(&pid, &digest_to_bytes(&pi_ex.nf0));
    let mut d0b = vec![0x0B, 2 | FLAG_KEEP_BUFFER_OPEN | EXIT_FLAG_UNWRAP_SOL];
    d0b.extend_from_slice(&pub_ex);
    d0b.extend_from_slice(&w0_ex);
    d0b.extend_from_slice(&w1_ex);
    if !tail_ex.is_empty() {
        d0b.extend_from_slice(&(pre_ex as u32).to_le_bytes());
        d0b.extend_from_slice(&tail_ex);
    }
    ok(send_v1(&mut svm, &payer, &[], &[Instruction {
        program_id: pid,
        accounts: vec![
            AccountMeta::new(payer.pubkey(), true), AccountMeta::new(pool, false),
            AccountMeta::new(pbuf.pubkey(), false), AccountMeta::new_readonly(vault_auth, false),
            AccountMeta::new(vault_wsol, false), AccountMeta::new_readonly(wsol_id(), false),
            AccountMeta::new(zero_sol_recipient, false), AccountMeta::new_readonly(spl_id(), false),
            AccountMeta::new(vg_wsol, false), AccountMeta::new(lp0, false),
            AccountMeta::new_readonly(sys_id(), false), AccountMeta::new(uw_ex, false),
            AccountMeta::new(sol_sink, false),
        ],
        data: d0b,
    }], 1_400_000).0, "0x0B Exit (0-SOL Claim Link #2 -> Native SOL unwrap)");
    assert_eq!(svm.get_balance(&zero_sol_recipient).unwrap(), 50_000_000, "Brand-new 0-SOL wallet claimed exact 0.05 SOL from audb1...");

    // =========================================================================
    // PART B: CRYPTOGRAPHICALLY ENFORCED SINGLE-USE (`q=1023`) & 3-USE (`q=1021..1023`)
    //         DELEGATED SPENDING CARDS + INSTANT 1-TX PRIVATE RECLAIM (`0x16`)!
    // =========================================================================
    // 1. Single-Use Burner Card (`max_spends = 1`, `start_q = 1023`)
    let (card0_kp, card0_rec_close, _card0_rec_sweep, card0_rec_hash) = alice.derive_spending_card(0);
    let card0_root = card0_kp.root();
    let (card0_addr, _) = card_pda(&pid, &card0_root, &card0_kp.lms_i, &card0_rec_hash);
    let mut d12 = vec![0x12];
    d12.extend_from_slice(&card0_root);
    d12.extend_from_slice(&card0_kp.lms_i);
    d12.extend_from_slice(&card0_rec_hash);
    ok(send_v1(&mut svm, &payer, &[], &[Instruction {
        program_id: pid,
        accounts: vec![AccountMeta::new(payer.pubkey(), true), AccountMeta::new(card0_addr, false), AccountMeta::new_readonly(sys_id(), false)],
        data: d12,
    }], 80_000).0, "0x12 InitCard (Single-Use Burner Card #0)");

    let card0_ata = derive_ata(&card0_addr, &wsol_id(), &spl_id());
    let merchant_owner = Keypair::new().pubkey();
    let merchant_ata = derive_ata(&merchant_owner, &wsol_id(), &spl_id());
    make_tok(&mut svm, card0_ata, wsol_id(), card0_addr, 50_000_000); // 0.05 SOL loaded
    make_tok(&mut svm, merchant_ata, wsol_id(), merchant_owner, 0);

    // Export ONLY leaf q=1023 (`max_spends = 1`) — ZERO card_seed, ZERO rec_close, ZERO earlier leaves!
    let single_use = alice.export_delegated_card_leaves(0, 1).unwrap();
    assert_eq!(single_use.start_q, 1023);
    assert_eq!(single_use.leaves.len(), 1);
    assert!(single_use.sign(0, b"nope", [0x11; 32]).is_none(), "Single-use bundle MUST NOT contain leaf 0");

    let build_pay_msg = |card_a: Address, src_a: Address, dst_a: Address, amt: u64| {
        let mut m = Vec::with_capacity(DOM_CARD_PAY.len() + 32 * 3 + 8);
        m.extend_from_slice(DOM_CARD_PAY);
        m.extend_from_slice(card_a.as_ref());
        m.extend_from_slice(src_a.as_ref());
        m.extend_from_slice(dst_a.as_ref());
        m.extend_from_slice(&amt.to_le_bytes());
        m
    };

    // Delegate performs ONE 1-TX CardPay (`0.02 SOL` at `q = 1023`) -> SUCCEEDS & locks `next_q = 1024`!
    let msg_1 = build_pay_msg(card0_addr, card0_ata, merchant_ata, 20_000_000);
    let sig_1 = single_use.sign(1023, &msg_1, [0x55; 32]).unwrap();
    let mut d13_1 = vec![0x13];
    d13_1.extend_from_slice(&1023u32.to_le_bytes());
    d13_1.extend_from_slice(&20_000_000u64.to_le_bytes());
    d13_1.extend_from_slice(&sig_1);
    let m_single_tap = ok(send_v1(&mut svm, &payer, &[], &[Instruction {
        program_id: pid,
        accounts: vec![
            AccountMeta::new(payer.pubkey(), true), AccountMeta::new(card0_addr, false),
            AccountMeta::new(card0_ata, false), AccountMeta::new(merchant_ata, false),
            AccountMeta::new_readonly(spl_id(), false),
        ],
        data: d13_1,
    }], 150_000).0, "0x13 CardPay (Single-Use q=1023)");
    assert_eq!(tok_bal(&svm, &merchant_ata), 20_000_000);
    assert_eq!(tok_bal(&svm, &card0_ata), 30_000_000);
    let cd0_post = svm.get_account(&card0_addr).unwrap().data;
    assert_eq!(u32::from_le_bytes(cd0_post[56..60].try_into().unwrap()), 1024, "Single-use spend at q=1023 MUST advance on-chain next_q to 1024!");

    // ANY second spend (even signed by full keypair at q=0 or q=1023!) is REJECTED on-chain with 7046!
    let msg_2 = build_pay_msg(card0_addr, card0_ata, merchant_ata, 1_000_000);
    let sig_2 = card0_kp.sign(0, &msg_2, [0x56; 32]).unwrap();
    let mut d13_2 = vec![0x13];
    d13_2.extend_from_slice(&0u32.to_le_bytes());
    d13_2.extend_from_slice(&1_000_000u64.to_le_bytes());
    d13_2.extend_from_slice(&sig_2);
    err_code(send_v1(&mut svm, &payer, &[], &[Instruction {
        program_id: pid,
        accounts: vec![
            AccountMeta::new(payer.pubkey(), true), AccountMeta::new(card0_addr, false),
            AccountMeta::new(card0_ata, false), AccountMeta::new(merchant_ata, false),
            AccountMeta::new_readonly(spl_id(), false),
        ],
        data: d13_2,
    }], 150_000).0, AudrenError::LmsIndexReplayed, "Second spend on exhausted Single-Use card MUST fail with 7046");

    // EVEN AFTER `next_q == 1024`, Alice's 1-TX `0x16 EmergencySweepCard` reclaims leftover `0.03 SOL` + 100% ATA rent privately to Vault!
    let ata_rent = svm.minimum_balance_for_rent_exemption(165);
    let mut d16 = vec![0x16, 1, 0]; // close_card=1, flags=0
    d16.extend_from_slice(&0u64.to_le_bytes()); // tip=0
    d16.extend_from_slice(&digest_to_bytes(&alice.view.spend_pk));
    d16.extend_from_slice(&card0_rec_close);
    let m_reclaim = ok(send_v1(&mut svm, &payer, &[], &[Instruction {
        program_id: pid,
        accounts: vec![
            AccountMeta::new(payer.pubkey(), true), AccountMeta::new(card0_addr, false),
            AccountMeta::new(card0_ata, false), AccountMeta::new(pool, false),
            AccountMeta::new(vault_wsol, false), AccountMeta::new(vault_wsol, false),
            AccountMeta::new_readonly(spl_id(), false), AccountMeta::new(lp0, false),
            AccountMeta::new_readonly(sys_id(), false),
        ],
        data: d16,
    }], 500_000).0, "0x16 EmergencySweepCard (Reclaim leftover 0.03 SOL + ATA rent after q=1023!)");
    assert!(svm.get_account(&card0_ata).is_none(), "Card ATA MUST be closed & rent returned!");
    let cd0_closed = svm.get_account(&card0_addr).unwrap().data;
    assert_eq!(&cd0_closed[72..104], &[0u8; 32], "rec_hash MUST be zeroed after permanent close!");

    // Verify Alice's cold seed-only recovery automatically recovers BOTH the 0.03 SOL leftover AND the shielded ATA rent note!
    let gma4 = sync_gma_from_svm(&svm, pid, pool, false);
    let (a_rec, _) = alice.recover_all_from_gma(&gma4, &[WSOL_MINT], 4);
    assert!(a_rec.iter().any(|n| n.amount == 30_000_000), "Alice MUST recover exact 0.03 SOL swept from Single-Use card!");
    assert!(a_rec.iter().any(|n| n.amount == ata_rent), "Alice MUST recover exact {ata_rent} lamports shielded Card ATA rent!");

    // 2. 3-Use Delegated Card (`max_spends = 3`, `q = 1021, 1022, 1023`) -> 3 taps pass, 4th fails 7046, 0x16 reclaims!
    let (card1_kp, card1_rec_close, _card1_rec_sweep, card1_rec_hash) = alice.derive_spending_card(1);
    let card1_root = card1_kp.root();
    let (card1_addr, _) = card_pda(&pid, &card1_root, &card1_kp.lms_i, &card1_rec_hash);
    let mut d12_1 = vec![0x12];
    d12_1.extend_from_slice(&card1_root);
    d12_1.extend_from_slice(&card1_kp.lms_i);
    d12_1.extend_from_slice(&card1_rec_hash);
    ok(send_v1(&mut svm, &payer, &[], &[Instruction {
        program_id: pid,
        accounts: vec![AccountMeta::new(payer.pubkey(), true), AccountMeta::new(card1_addr, false), AccountMeta::new_readonly(sys_id(), false)],
        data: d12_1,
    }], 80_000).0, "0x12 InitCard (3-Use Card #1)");
    let card1_ata = derive_ata(&card1_addr, &wsol_id(), &spl_id());
    make_tok(&mut svm, card1_ata, wsol_id(), card1_addr, 40_000_000);
    let three_use = alice.export_delegated_card_leaves(1, 3).unwrap();
    assert_eq!(three_use.start_q, 1021);
    assert_eq!(three_use.leaves.len(), 3);
    for (idx, q) in [1021u32, 1022, 1023].into_iter().enumerate() {
        let msg = build_pay_msg(card1_addr, card1_ata, merchant_ata, 5_000_000);
        let sig = three_use.sign(q, &msg, [0x60 + idx as u8; 32]).unwrap();
        let mut d = vec![0x13];
        d.extend_from_slice(&q.to_le_bytes());
        d.extend_from_slice(&5_000_000u64.to_le_bytes());
        d.extend_from_slice(&sig);
        ok(send_v1(&mut svm, &payer, &[], &[Instruction {
            program_id: pid,
            accounts: vec![
                AccountMeta::new(payer.pubkey(), true), AccountMeta::new(card1_addr, false),
                AccountMeta::new(card1_ata, false), AccountMeta::new(merchant_ata, false),
                AccountMeta::new_readonly(spl_id(), false),
            ],
            data: d,
        }], 150_000).0, &format!("0x13 CardPay (3-Use q={q})"));
    }
    let cd1_post = svm.get_account(&card1_addr).unwrap().data;
    assert_eq!(u32::from_le_bytes(cd1_post[56..60].try_into().unwrap()), 1024);
    assert_eq!(tok_bal(&svm, &card1_ata), 25_000_000);
    assert!(three_use.sign(1020, b"nope", [0x63; 32]).is_none(), "3-use bundle MUST NOT contain leaf 1020");

    // 3. Trustless scheduled expiry-keeper reclaim (`0x16` with 5,000-lamport tip):
    //    (a) Malicious keeper trying to redirect sweep to their OWN `spend_pk` MUST reject with 7047!
    let keeper = Keypair::new();
    svm.airdrop(&keeper.pubkey(), 100_000_000).unwrap();
    let mut d16_evil = vec![0x16, 1, 0];
    d16_evil.extend_from_slice(&5_000u64.to_le_bytes());
    d16_evil.extend_from_slice(&digest_to_bytes(&bob.view.spend_pk)); // wrong spend_pk!
    d16_evil.extend_from_slice(&card1_rec_close);
    err_code(send_v1(&mut svm, &keeper, &[], &[Instruction {
        program_id: pid,
        accounts: vec![
            AccountMeta::new(keeper.pubkey(), true), AccountMeta::new(card1_addr, false),
            AccountMeta::new(card1_ata, false), AccountMeta::new(pool, false),
            AccountMeta::new(vault_wsol, false), AccountMeta::new(vault_wsol, false),
            AccountMeta::new_readonly(spl_id(), false), AccountMeta::new(lp0, false),
            AccountMeta::new_readonly(sys_id(), false),
        ],
        data: d16_evil,
    }], 260_000).0, AudrenError::InvalidRecoveryPreimage, "Malicious keeper redirecting 0x16 spend_pk MUST reject with 7047");

    //    (b) Honest keeper executes 1-TX `0x16` sweep-reclaim with 5,000-lamport tip:
    //        keeper gets exact +5,000 lamports net of 5,000 base fee, Alice recovers 0.025 SOL + (ata_rent - 5,000)!
    let keeper_bal_before = svm.get_balance(&keeper.pubkey()).unwrap();
    let mut d16_1 = vec![0x16, 1, 0];
    d16_1.extend_from_slice(&5_000u64.to_le_bytes());
    d16_1.extend_from_slice(&digest_to_bytes(&alice.view.spend_pk));
    d16_1.extend_from_slice(&card1_rec_close);
    ok(send_v1(&mut svm, &keeper, &[], &[Instruction {
        program_id: pid,
        accounts: vec![
            AccountMeta::new(keeper.pubkey(), true), AccountMeta::new(card1_addr, false),
            AccountMeta::new(card1_ata, false), AccountMeta::new(pool, false),
            AccountMeta::new(vault_wsol, false), AccountMeta::new(vault_wsol, false),
            AccountMeta::new_readonly(spl_id(), false), AccountMeta::new(lp0, false),
            AccountMeta::new_readonly(sys_id(), false),
        ],
        data: d16_1,
    }], 500_000).0, "0x16 EmergencySweepCard (Trustless Keeper Reclaim 3-Use Card #1 leftover 0.025 SOL + ATA rent)");
    // Base tx fee = 5,000 lamports, keeper tip = 5,000 lamports => keeper net balance unchanged!
    assert_eq!(svm.get_balance(&keeper.pubkey()).unwrap(), keeper_bal_before, "Keeper 5,000-lamport tip MUST offset exact 5,000-lamport base fee!");
    let gma5 = sync_gma_from_svm(&svm, pid, pool, false);
    let (a_rec2, _) = alice.recover_all_from_gma(&gma5, &[WSOL_MINT], 4);
    assert!(a_rec2.iter().any(|n| n.amount == 25_000_000), "Alice MUST recover exact 0.025 SOL swept from 3-Use card!");
    assert!(a_rec2.iter().any(|n| n.amount == ata_rent - 5_000), "Alice MUST recover exact (ata_rent - 5_000) shielded rent!");

    println!(
        "\n[EMPIRICAL BEARER CLAIM LINKS (0 B KEM) + SINGLE-USE & 3-USE DELEGATED CARDS + TRUSTLESS KEEPER RECLAIM PASSED!] FundLink={} CU | ClaimToVault(1-out)={} CU | 0-SOL Exit OK | SingleUseTap(q=1023)={} CU (next_q=1024, replay=7046) | ReclaimLeftover+Rent={} CU | 3-Use(q=1021..1023)+KeeperReclaim(evil=7047) OK!",
        m_fund_link.compute_units_consumed,
        m_claim_vault.compute_units_consumed,
        m_single_tap.compute_units_consumed,
        m_reclaim.compute_units_consumed,
    );
}
