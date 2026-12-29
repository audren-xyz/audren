//! Cross-SDK Live LiteSVM 0.18.3 Settlement Test:
//! Proves that wallets, SelfBackups, SmallWood+GKR proofs, WOTS+ Spending Card signatures,
//! and Zero-Indexer gMA Recovery executed strictly via `audren-ffi` (identical to Swift & Kotlin)
//! settle cleanly on the real `target/deploy/audren.so` sBPFv3 binary!

use std::path::PathBuf;

use audren_client::ix::{
    ix_card_pay, ix_card_reclaim, ix_catch_up_compact_memo_page, ix_deposit_masp,
    ix_init_compact_memo_page, ix_init_leaf_page, ix_init_masp_epoch, ix_init_spending_card,
    ix_register_asset_vault, ix_spend_masp, ix_write_proof_chunk, plan_proof_chunks, SpendMaspParams,
};
use audren_client::pda;
use audren_core::{
    ASSET_NATIVE_SOL, BPF_LOADER_UPGRADEABLE_ID, CARD_PROOF_LEN, CARD_RECLAIM_SIG_LEN,
    DEFAULT_PROGRAM_ID, SPEND_FLAG_AUTO_CLOSE_PROOF, SPEND_FLAG_HAS_CHG, SPEND_FLAG_HAS_SB55,
    SPEND_FLAG_PROOF_IN_ACC, SUITE_1IN_UNION,
};
use audren_ffi::*;
use audren_prover::{digest_from_bytes, digest_to_bytes, hash_nullifier, sha256_slices, ImtClient};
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

fn hex_encode(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// The `audren.so` under test. With `AUDREN_VERIFIABLE_ELF`, its size and hashes must match the build manifest.
fn resolve_verified_elf() -> PathBuf {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .to_path_buf();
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
        let meta: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&mp).expect("read verifiable manifest")).expect("parse manifest");
        assert_eq!(meta["elf_bytes"].as_u64(), Some(bytes.len() as u64), "verifiable ELF byte length mismatch");
        assert_eq!(meta["elf_sha256"].as_str(), Some(raw_sha.as_str()), "verifiable ELF raw SHA-256 mismatch");
        assert_eq!(meta["executable_hash"].as_str(), Some(exec_hash.as_str()), "verifiable ELF executable_hash mismatch");
        assert_eq!(meta["worktree_clean"].as_bool(), Some(true), "verifiable manifest worktree_clean must be true");
    }
    println!(
        "[cross_sdk_litesvm] Verified ELF {}: {} B, raw_sha256={}..., exec_hash={}...",
        elf_path.display(),
        bytes.len(),
        &raw_sha[..16],
        &exec_hash[..16]
    );
    elf_path
}

#[test]
fn ffi_artifacts_settle_live_on_sbpfv3_program() {
    let mut svm = LiteSVM::new();
    svm.warp_to_slot(100);
    let pid = Address::new_from_array(DEFAULT_PROGRAM_ID);
    let pid_str = pid.to_string();
    let elf = resolve_verified_elf();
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
        alice.fvk_bech32.clone(), 2_000_000_000, sol_asset_bytes.clone(), vec![0u8; 11], Some(vec![1u8; 12]),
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

    // 2. Recover via `audren_gma_recover_wallet` (exact Swift/Kotlin path!): the host passes raw
    //    account data of program-owned accounts and nothing else.
    let program_data = |svm: &LiteSVM, addr: &Address| -> Option<Vec<u8>> {
        svm.get_account(addr).filter(|a| a.owner == pid).map(|a| a.data)
    };
    let fetch_ledger = |svm: &LiteSVM| -> FfiLedgerAccounts {
        let pool_data = program_data(svm, &pda::masp_pool_pda(&pid, 0).0).unwrap();
        let cfg_data = program_data(svm, &pda::pool_config_pda(&pid, 0).0).unwrap();
        // The fetch plan tells the host exactly how many pages of each kind to read.
        let plan = audren_plan_ledger_fetch(pool_data.clone(), cfg_data.clone(), 0, None).unwrap();
        let ep = plan.epoch;
        FfiLedgerAccounts {
            leaf_pages: (0..plan.leaf_page_count)
                .map(|i| program_data(svm, &pda::leaf_page_pda(&pid, ep, i).0).unwrap())
                .collect(),
            memo_pages: (0..plan.memo_page_count as u32)
                .map(|i| program_data(svm, &pda::memo_page_pda(&pid, ep, i).0))
                .collect(),
            ct_pages: (0..plan.ct_page_count as u32)
                .map(|i| program_data(svm, &pda::ct_page_pda(&pid, ep, i).0))
                .collect(),
            nf_pages: (0..plan.nf_page_count)
                .map(|i| program_data(svm, &pda::nf_page_pda(&pid, ep, i).0).unwrap())
                .collect(),
            imt_shards: (0..plan.imt_shard_count)
                .filter_map(|s| {
                    program_data(svm, &pda::imt_shard_pda(&pid, ep, s as u8).0)
                        .map(|data| FfiImtShardAccount { shard: s as u8, data })
                })
                .collect(),
            pool_data,
            cfg_data,
            epoch: 0,
            floors: None,
        }
    };
    let pool0 = program_data(&svm, &pda::masp_pool_pda(&pid, 0).0).unwrap();
    let cfg0 = program_data(&svm, &pda::pool_config_pda(&pid, 0).0).unwrap();
    let plan0 = audren_plan_ledger_fetch(pool0.clone(), cfg0.clone(), 0, None).unwrap();
    assert_eq!((plan0.epoch, plan0.next_seq, plan0.nf_count), (0, 1, 0));
    assert_eq!(
        (plan0.leaf_page_count, plan0.memo_page_count, plan0.ct_page_count, plan0.nf_page_count, plan0.imt_shard_count),
        (1, 1, 1, 0, 256)
    );
    assert!(matches!(audren_plan_ledger_fetch(vec![], vec![], 0, None), Err(AudrenFfiError::MalformedAccount { .. })));
    // The accounts of epoch 0 are not an answer to a read of epoch 1, and each of the two
    // accounts is held to the requested epoch on its own.
    let relabel = |account: &[u8], epoch: u32| {
        let mut a = account.to_vec();
        a[8..12].copy_from_slice(&epoch.to_le_bytes());
        a
    };
    for (pool, cfg, requested, culprit) in [
        (pool0.clone(), cfg0.clone(), 1, "MaspPool"),
        (relabel(&pool0, 1), cfg0.clone(), 0, "MaspPool"),
        (pool0.clone(), relabel(&cfg0, 1), 0, "PoolConfig"),
        (relabel(&pool0, 1), cfg0.clone(), 1, "PoolConfig"),
    ] {
        assert!(
            matches!(
                audren_plan_ledger_fetch(pool, cfg, requested, None),
                Err(AudrenFfiError::MalformedAccount { reason }) if reason.starts_with(culprit) && reason.contains("different epoch")
            ),
            "requested epoch {requested}: {culprit}"
        );
    }
    // Counters come from the RPC endpoint and are bounded before the host derives one address:
    // an impossible pool is refused, and a ledger above the page budget is refused with the number
    // of pages it would take.
    let mut absurd_pool = pool0.clone();
    absurd_pool[16..20].copy_from_slice(&u32::MAX.to_le_bytes());
    assert!(matches!(audren_plan_ledger_fetch(absurd_pool, cfg0.clone(), 0, None), Err(AudrenFfiError::MalformedAccount { .. })));
    let mut absurd_cfg = cfg0.clone();
    absurd_cfg[160..164].copy_from_slice(&u32::MAX.to_le_bytes());
    for budget in [None, Some(u32::MAX)] {
        assert!(matches!(
            audren_plan_ledger_fetch(pool0.clone(), absurd_cfg.clone(), 0, budget),
            Err(AudrenFfiError::PageBudgetExceeded { needed_pages, .. }) if needed_pages == (1u64 << 32) + 2
        ));
    }
    let mut many_spends = pool0.clone();
    many_spends[32..36].copy_from_slice(&u32::MAX.to_le_bytes());
    assert!(matches!(
        audren_plan_ledger_fetch(many_spends, cfg0.clone(), 0, None),
        Err(AudrenFfiError::PageBudgetExceeded { needed_pages: 16_777_219, max_pages: 32_768 })
    ));
    // This pool spans 3 pages (1 leaf, 1 memo, 1 mail).
    assert!(matches!(
        audren_plan_ledger_fetch(pool0.clone(), cfg0.clone(), 0, Some(2)),
        Err(AudrenFfiError::PageBudgetExceeded { needed_pages: 3, max_pages: 2 })
    ));
    assert!(audren_plan_ledger_fetch(pool0, cfg0, 0, Some(3)).is_ok());
    let ledger0 = fetch_ledger(&svm);
    assert!(ledger0.ct_pages[0].is_none() && ledger0.nf_pages.is_empty());
    let scan = audren_gma_recover_wallet(alice_seed.clone(), ledger0.clone(), 8, None).unwrap();
    assert_eq!(scan.unspent_notes.len(), 1);
    assert_eq!(scan.unspent_notes[0].amount, 2_000_000_000);
    assert!(scan.spent_notes.is_empty());
    let floors0 = scan.floors.clone();
    assert_eq!(
        floors0,
        FfiSnapshotFloors { epoch: 0, min_next_seq: 1, min_nf_count: 0, min_active_memo_page: 0, min_active_ct_page: 0 }
    );
    assert!(format!("{}", scan.unspent_notes[0]).contains("<REDACTED>"));

    // A third party sends lamports to the not-yet-initialised CiphertextPage PDA. The address now
    // "exists" (system-owned, zero data); passing that empty data must behave exactly like absent.
    let ct0_pda = pda::ct_page_pda(&pid, 0, 0).0;
    svm.airdrop(&ct0_pda, 1_000_000).unwrap();
    let funded = svm.get_account(&ct0_pda).expect("lamport-funded address exists");
    assert!(funded.data.is_empty() && funded.owner != pid);
    assert!(fetch_ledger(&svm).ct_pages[0].is_none(), "owner check: a lamport-only address is not a page");
    let mut lamports_as_page = ledger0.clone();
    lamports_as_page.ct_pages = vec![Some(funded.data)];
    let scan_funded = audren_gma_recover_wallet(alice_seed.clone(), lamports_as_page, 8, None).unwrap();
    assert_eq!(scan_funded.unspent_notes.len(), 1);

    // Persisted floors: the host stores the record a recovery returns and passes it back. The
    // snapshot at the floors is accepted; one behind any of the four counters is a stale snapshot.
    let with_floors = |f: FfiSnapshotFloors| {
        let mut l = ledger0.clone();
        l.floors = Some(f);
        audren_gma_recover_wallet(alice_seed.clone(), l, 8, None)
    };
    assert_eq!(with_floors(floors0.clone()).unwrap().floors, floors0);
    for behind in [
        FfiSnapshotFloors { min_next_seq: 2, ..floors0.clone() },
        FfiSnapshotFloors { min_nf_count: 1, ..floors0.clone() },
        FfiSnapshotFloors { min_active_memo_page: 1, ..floors0.clone() },
        FfiSnapshotFloors { min_active_ct_page: 1, ..floors0.clone() },
    ] {
        assert!(matches!(with_floors(behind.clone()), Err(AudrenFfiError::StaleSnapshot { .. })), "{behind:?}");
        // The same counters recorded for another epoch do not bound this one.
        assert!(with_floors(FfiSnapshotFloors { epoch: 1, ..behind }).is_ok());
    }
    // The same accounts handed over as "epoch 1" are refused, with or without floors: the caller
    // names the epoch it derived the addresses from, and the accounts must report it.
    let mut as_epoch_1 = ledger0.clone();
    as_epoch_1.epoch = 1;
    for floors in [None, Some(floors0.clone()), Some(FfiSnapshotFloors { epoch: 1, ..floors0.clone() })] {
        let mut l = as_epoch_1.clone();
        l.floors = floors;
        assert!(matches!(
            audren_gma_recover_wallet(alice_seed.clone(), l, 8, None),
            Err(AudrenFfiError::MalformedAccount { reason }) if reason.contains("different epoch")
        ));
    }
    // Page lists must cover exactly `0..=active_page`: a host error, not a chain state.
    let mut no_memo_pages = ledger0.clone();
    no_memo_pages.memo_pages.clear();
    assert!(matches!(
        audren_gma_recover_wallet(alice_seed.clone(), no_memo_pages, 8, None),
        Err(AudrenFfiError::MalformedAccount { .. })
    ));
    let mut extra_ct_page = ledger0.clone();
    extra_ct_page.ct_pages.push(None);
    assert!(matches!(
        audren_gma_recover_wallet(alice_seed.clone(), extra_ct_page, 8, None),
        Err(AudrenFfiError::MalformedAccount { .. })
    ));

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

    // The change note is sealed so that its nullifier falls in the same `ImtShard` as the spend
    // that creates it: that shard's account then exists on-chain, which is what a relying party
    // needs to check the change note unspent in step 3c. (A real wallet does not choose; it proves
    // over a note whose shard already has an account.)
    let alice_nk = digest_from_bytes(&<[u8; 32]>::try_from(alice.nk.as_slice()).unwrap()).unwrap();
    let nullifier_shard = |rho: &[u8], global_pos: u32| {
        let rho = digest_from_bytes(&<[u8; 32]>::try_from(rho).unwrap()).unwrap();
        digest_to_bytes(&hash_nullifier(&alice_nk, &rho, global_pos))[0]
    };
    let spend_shard = nullifier_shard(&sb0.rho, 0);
    let sb_chg = (2u32..)
        .map(|n| {
            let mut nonce = vec![0u8; 12];
            nonce[..4].copy_from_slice(&n.to_le_bytes());
            audren_self_backup_seal(alice.fvk_bech32.clone(), 1_500_000_000, sol_asset_bytes.clone(), vec![0u8; 11], Some(nonce))
                .unwrap()
        })
        .find(|sb| nullifier_shard(&sb.rho, 1) == spend_shard)
        .unwrap();
    let sflags = SPEND_FLAG_PROOF_IN_ACC | SPEND_FLAG_HAS_CHG | SPEND_FLAG_HAS_SB55 | SPEND_FLAG_AUTO_CLOSE_PROOF;
    let vt_chg: [u8; 3] = sb_chg.view_tag.try_into().unwrap();
    let m_chg: [u8; 55] = sb_chg.memo_55.try_into().unwrap();
    let sol_vault = pda::asset_vault_pda(&pid, 0, sol_asset).0;
    let ctx = audren_client::ix::compute_spend_ctx(
        &pid, 0, SUITE_1IN_UNION, sflags, u32::MAX, 500_000_000, 0,
        Some(&card_pda), None, Some(&sol_vault), Some((&vt_chg, &m_chg)), None, None, None, None,
    );
    let pf_res = audren_prove_spend(
        SUITE_1IN_UNION, ctx.to_vec(), vec![sb0.commitment.clone()],
        audren_export_spend_key(alice_seed.clone()).unwrap(), alice.nk.clone(), sb0.rho.clone(), 2_000_000_000, sol_asset_bytes.clone(), 0,
        Some(alice.owner_pk.clone()), Some(sb_chg.rho.clone()), 1_500_000_000,
        None, None, 0, 500_000_000, sol_asset_bytes, Some(vec![0x55; 32]),
    )
    .unwrap();
    let (chunks, tail) = plan_proof_chunks(&pf_res.proof, 3_600, 3_200).unwrap();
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

    // 3b. Authenticated recovery after the spend: the spent set comes from the NullifierPage and is
    //     checked against the on-chain ImtShard root, so the original note is spent and the change is not.
    let ledger1 = fetch_ledger(&svm);
    assert_eq!(ledger1.nf_pages.len(), 1);
    assert!(ledger1.imt_shards.iter().any(|sh| sh.shard == nf1_arr[0]));
    assert_eq!(nf1_arr[0], spend_shard);
    let mut synced = ledger1.clone();
    synced.floors = Some(floors0.clone());
    let scan1 = audren_gma_recover_wallet(alice_seed.clone(), synced, 8, None).unwrap();
    assert_eq!((scan1.floors.min_next_seq, scan1.floors.min_nf_count), (2, 1));
    // The pre-spend snapshot is now behind what the wallet has accepted.
    let mut replayed = ledger0.clone();
    replayed.floors = Some(scan1.floors.clone());
    assert!(matches!(
        audren_gma_recover_wallet(alice_seed.clone(), replayed, 8, None),
        Err(AudrenFfiError::StaleSnapshot { .. })
    ));
    // A read that straddles the spend: pool and config from before it, pages from after. The
    // host tells this apart from the other failures by the variant, re-reads the pool, sees that
    // its bytes changed, and fetches everything again.
    let mut straddling = ledger1.clone();
    straddling.pool_data = ledger0.pool_data.clone();
    straddling.cfg_data = ledger0.cfg_data.clone();
    straddling.nf_pages.clear();
    assert!(matches!(
        audren_gma_recover_wallet(alice_seed.clone(), straddling.clone(), 8, None),
        Err(AudrenFfiError::InconsistentSnapshot { .. })
    ));
    assert_ne!(straddling.pool_data, ledger1.pool_data, "the pool moved: this failure is worth one more read");
    assert_eq!(scan1.unspent_notes.len(), 1);
    assert_eq!((scan1.unspent_notes[0].global_pos, scan1.unspent_notes[0].amount), (1, 1_500_000_000));
    assert_eq!(scan1.spent_notes.len(), 1);
    assert_eq!(scan1.spent_notes[0].nullifier.as_deref(), Some(nf1_arr.as_slice()));

    // An RPC that hides the spend: it withholds the ImtShard account of the nullifier's shard, with
    // or without also swapping the nullifier in the page. Neither can make the spent note unspent.
    let mut shard_hidden = ledger1.clone();
    shard_hidden.imt_shards.retain(|sh| sh.shard != nf1_arr[0]);
    assert!(matches!(
        audren_gma_recover_wallet(alice_seed.clone(), shard_hidden.clone(), 8, None),
        Err(AudrenFfiError::InconsistentSnapshot { .. })
    ));
    let mut shard_as_lamports = shard_hidden.clone();
    shard_as_lamports.imt_shards.push(FfiImtShardAccount { shard: nf1_arr[0], data: vec![] });
    assert!(matches!(
        audren_gma_recover_wallet(alice_seed.clone(), shard_as_lamports, 8, None),
        Err(AudrenFfiError::InconsistentSnapshot { .. })
    ));
    let forged_nf = [0x5Au8; 32];
    let mut swapped = ledger1.clone();
    swapped.nf_pages[0][64..96].copy_from_slice(&forged_nf);
    assert!(audren_gma_recover_wallet(alice_seed.clone(), swapped.clone(), 8, None).is_err());
    swapped.imt_shards.retain(|sh| sh.shard != nf1_arr[0] && sh.shard != forged_nf[0]);
    assert!(audren_gma_recover_wallet(alice_seed.clone(), swapped, 8, None).is_err());
    let mut nf_page_withheld = ledger1.clone();
    nf_page_withheld.nf_pages.clear();
    assert!(audren_gma_recover_wallet(alice_seed.clone(), nf_page_withheld, 8, None).is_err());
    // A memo entry pointing past the pool snapshot is an inconsistent snapshot, not a silent skip.
    let mut memo_beyond = ledger1.clone();
    memo_beyond.memo_pages[0].as_mut().unwrap()[64 + 1..64 + 5].copy_from_slice(&2u32.to_le_bytes());
    assert!(matches!(
        audren_gma_recover_wallet(alice_seed.clone(), memo_beyond, 8, None),
        Err(AudrenFfiError::InconsistentSnapshot { .. })
    ));

    // Own DeFi escrow tickets are matched locally from the program-wide ticket set (none exist here).
    let own_nullifiers: Vec<Vec<u8>> = scan1
        .spent_notes
        .iter()
        .chain(scan1.unspent_notes.iter())
        .filter_map(|n| n.nullifier.clone())
        .collect();
    assert_eq!(own_nullifiers.len(), 2);
    assert!(audren_match_defi_tickets(pid_str.clone(), 0, vec![], own_nullifiers).unwrap().is_empty());

    // 3c. Mode 3 Proof Permission end to end through the FFI: the relying party states its own
    //     terms, supplies the nonce and times, the wallet proves over its authenticated ledger, and
    //     the relying party verifies against its terms, its own chain read and its own clock.
    let t0 = 1_766_000_000u64;
    let chain_slot = 100u64;
    let grant = FfiPermissionGrant {
        grant_id: vec![0x99; 32],
        cluster: "localnet".into(),
        program_id: pid_str.clone(),
        epoch: 0,
        recipient: "desk.example".into(),
        purpose: "Eligibility".into(),
        mint_bytes: vec![0u8; 32],
        min_amount: 1_000_000_000,
        valid_from_sec: t0,
        valid_until_sec: Some(t0 + 86_400),
        cadence_sec: 0,
        max_uses: Some(1),
        proof_ttl_sec: 300,
        historical_snapshot: None,
        single_use: true,
        revoked_at_sec: None,
    };
    // What the desk requires: 1 SOL or more, addressed to it, on this (local) cluster. Program,
    // epoch, live snapshot, single use and the one-hour lifetime bound are the defaults.
    let desk = FfiGrantExpectations {
        mint_bytes: vec![0u8; 32],
        min_amount: 1_000_000_000,
        recipient: "desk.example".into(),
        purpose: None,
        cluster: Some("localnet".into()),
        program_id: None,
        epoch: None,
        historical_snapshot: None,
        single_use: None,
        max_proof_ttl_sec: None,
    };
    let terms = FfiPermissionRequestTerms {
        request_nonce: vec![0x88; 32],
        period_index: 0,
        issued_at_sec: t0,
        not_before_sec: t0,
        expires_at_sec: t0 + 300,
    };
    let change = &scan1.unspent_notes[0];
    let prove_scoped = |g: &FfiPermissionGrant, terms: FfiPermissionRequestTerms, expires_at_slot: u64, scope: Option<u32>| {
        audren_prove_mode3_threshold(
            g.clone(), terms, ledger1.clone(), chain_slot,
            audren_export_spend_key(alice_seed.clone()).unwrap(), alice.nk.clone(), change.rho.clone(),
            change.amount, change.global_pos, expires_at_slot, scope, Some(vec![0x66; 32]),
        )
    };
    let prove_with = |g: &FfiPermissionGrant, terms, expires_at_slot| prove_scoped(g, terms, expires_at_slot, None);
    let prove_m3 = |terms: FfiPermissionRequestTerms, expires_at_slot: u64| prove_with(&grant, terms, expires_at_slot);
    let presentation = prove_m3(terms.clone(), chain_slot + 600).unwrap();
    assert_eq!(presentation.request.request_nonce, terms.request_nonce, "the relying party's nonce, not a constant");
    assert_eq!(presentation.request.snapshot.slot, chain_slot);
    assert_eq!(presentation.request.snapshot.imt_shards.len(), 1);
    assert_eq!(presentation.request.snapshot.imt_shards[0].shard_id, spend_shard);
    assert_eq!(
        audren_compute_permission_challenge(grant.clone(), presentation.request.clone()).unwrap(),
        presentation.proof.challenge
    );
    assert!(prove_m3(terms.clone(), chain_slot - 1).is_err(), "a proof that is expired at creation is refused");
    // The spent original note cannot be proved.
    assert!(audren_prove_mode3_threshold(
        grant.clone(), terms.clone(), ledger1.clone(), chain_slot,
        audren_export_spend_key(alice_seed.clone()).unwrap(), alice.nk.clone(), scan1.spent_notes[0].rho.clone(),
        2_000_000_000, 0, chain_slot + 600, None, None,
    )
    .is_err());
    // Before the first spend no `ImtShard` account exists: there is nothing on-chain a relying
    // party could check the note against, so the wallet is told so instead of producing a proof
    // nobody can accept.
    match audren_prove_mode3_threshold(
        grant.clone(), terms.clone(), ledger0.clone(), chain_slot,
        audren_export_spend_key(alice_seed.clone()).unwrap(), alice.nk.clone(), scan.unspent_notes[0].rho.clone(),
        2_000_000_000, 0, chain_slot + 600, None, None,
    ) {
        Err(AudrenFfiError::StateError { reason }) => assert!(reason.contains("has no on-chain account"), "{reason}"),
        other => panic!("expected a StateError naming the missing ImtShard account, got {other:?}"),
    }

    let pool_now = ledger1.pool_data.clone();
    // The relying party's own read of every shard the snapshot names.
    let shards_now: Vec<FfiImtShardAccount> = presentation
        .request
        .snapshot
        .imt_shards
        .iter()
        .map(|named| FfiImtShardAccount {
            shard: named.shard_id,
            data: program_data(&svm, &pda::imt_shard_pda(&pid, 0, named.shard_id).0).expect("the shard account exists"),
        })
        .collect();
    let sol_vault_data = program_data(&svm, &sol_vault).expect("the vault exists");
    let verify_m3 = |e: &FfiGrantExpectations, g: FfiPermissionGrant, issued: FfiPermissionRequestTerms, p: FfiMode3Presentation, pool: Vec<u8>, scope: Option<u32>, now: u64, slot: u64| {
        audren_verify_mode3_presentation(e.clone(), g, issued, p, pool, shards_now.clone(), sol_vault_data.clone(), scope, now, slot, vec![], None).unwrap()
    };
    let ok = verify_m3(&desk, grant.clone(), terms.clone(), presentation.clone(), pool_now.clone(), None, t0 + 5, chain_slot + 3);
    assert!(ok.ok, "honest presentation: {:?}", ok.code);
    // What was accepted is recorded; with the stored keys the same proof is refused, on any server.
    assert_eq!(ok.scope_id, Some(1));
    // The wallet chooses the scope. A relying party that names none learns which one was proven.
    let scoped = prove_scoped(&grant, terms.clone(), chain_slot + 600, Some(7)).unwrap();
    for (required, proven) in [(None, Some(7)), (Some(7), Some(7)), (Some(1), None)] {
        let v = verify_m3(&desk, grant.clone(), terms.clone(), scoped.clone(), pool_now.clone(), required, t0 + 5, chain_slot + 3);
        assert_eq!((v.ok, v.scope_id), (proven.is_some(), proven), "{:?}", v.code);
    }
    assert_eq!(ok.use_keys, [format!("nonce:{}", "88".repeat(32)), format!("use:{}:1", "99".repeat(32))]);
    let verify_with = |vault: Vec<u8>, used: &[&str], max_age: Option<u64>, slot: u64| {
        audren_verify_mode3_presentation(
            desk.clone(), grant.clone(), terms.clone(), presentation.clone(), pool_now.clone(), shards_now.clone(), vault, None, t0 + 5,
            slot, used.iter().map(|k| k.to_string()).collect(), max_age,
        )
    };
    let refusal = |v: Result<FfiPermissionVerdict, AudrenFfiError>| {
        let v = v.unwrap();
        assert!(!v.ok && v.use_keys.is_empty() && v.scope_id.is_none(), "{v:?}");
        v.code.unwrap()
    };
    let at = chain_slot + 3;
    assert_eq!(refusal(verify_with(sol_vault_data.clone(), &[&ok.use_keys[0]], None, at)), "AlreadyUsed");
    assert_eq!(refusal(verify_with(sol_vault_data.clone(), &[&ok.use_keys[1]], None, at)), "LimitReached");
    assert!(matches!(verify_with(sol_vault_data.clone(), &["nonce:88"], None, at), Err(AudrenFfiError::InvalidInput { .. })));
    // A proof says nothing about the time since its snapshot.
    assert_eq!(refusal(verify_with(sol_vault_data.clone(), &[], Some(2), at)), "SnapshotTooOld");
    assert!(verify_with(sol_vault_data.clone(), &[], Some(3), at).unwrap().ok);
    // The proof names its token by a 62-bit id. The pool's vault under that id holds the full mint:
    // with another mint in it, or no vault at all, the token is not the one the desk requires.
    assert!(audren_asset_vault_holds_mint(sol_vault_data.clone(), 0, desk.mint_bytes.clone()).unwrap());
    let mut colliding = sol_vault_data.clone();
    colliding[20] = 1;
    colliding[32..64].copy_from_slice(&[7; 32]);
    for vault in [colliding, vec![]] {
        assert_eq!(refusal(verify_with(vault, &[], None, at)), "MintMismatch");
    }
    let reject = |e: &FfiGrantExpectations, g: FfiPermissionGrant, issued: FfiPermissionRequestTerms, p: FfiMode3Presentation, pool: Vec<u8>, scope: Option<u32>, now: u64, slot: u64, code: &str| {
        let v = verify_m3(e, g, issued, p, pool, scope, now, slot);
        assert!(!v.ok && v.code.as_deref() == Some(code), "expected {code}, got {:?}", v);
    };

    // The grant came from the wallet side. Each field that decides what the proof means is held
    // to the relying party's own terms before the proof is read: here the honest grant and proof
    // are presented to relying parties that require something else.
    let requires = |edit: &dyn Fn(&mut FfiGrantExpectations), code: &str| {
        let mut e = desk.clone();
        edit(&mut e);
        reject(&e, grant.clone(), terms.clone(), presentation.clone(), pool_now.clone(), None, t0 + 5, chain_slot + 3, code);
    };
    requires(&|e| e.cluster = None, "ClusterMismatch");
    requires(&|e| e.program_id = Some(Keypair::new().pubkey().to_string()), "ProgramMismatch");
    requires(&|e| e.epoch = Some(1), "PoolMismatch");
    requires(&|e| e.mint_bytes = vec![9u8; 32], "MintMismatch");
    requires(&|e| e.min_amount = 1_000_000_001, "MinAmountMismatch");
    requires(&|e| e.min_amount = 0, "MinAmountMismatch");
    requires(&|e| e.recipient = "rival.example".into(), "RecipientMismatch");
    requires(&|e| e.purpose = Some("Marketing".into()), "PurposeMismatch");
    requires(&|e| e.single_use = Some(false), "TermsMismatch");
    requires(&|e| e.max_proof_ttl_sec = Some(299), "TermsMismatch");
    requires(&|e| e.historical_snapshot = Some(presentation.request.snapshot.clone()), "HistoricalSnapshotUntrusted");
    // And the other way round: a wallet that hands over a grant pinned to a snapshot of its
    // choosing, or one that is not single-use, to a relying party with the default terms.
    let mut pinned = grant.clone();
    pinned.historical_snapshot = Some(presentation.request.snapshot.clone());
    reject(&desk, pinned.clone(), terms.clone(), presentation.clone(), pool_now.clone(), None, t0 + 5, chain_slot + 3, "HistoricalSnapshotUntrusted");
    let mut reusable = grant.clone();
    reusable.single_use = false;
    reject(&desk, reusable, terms.clone(), presentation.clone(), pool_now.clone(), None, t0 + 5, chain_slot + 3, "TermsMismatch");
    let mut day_long = grant.clone();
    day_long.proof_ttl_sec = 86_400;
    reject(&desk, day_long, terms.clone(), presentation.clone(), pool_now.clone(), None, t0 + 5, chain_slot + 3, "TermsMismatch");

    // A historical grant verifies when, and only when, the relying party holds the pinned
    // snapshot itself and supplies the accounts it archived with it.
    let archived = presentation.request.snapshot.clone();
    let mut desk_pinned = desk.clone();
    desk_pinned.historical_snapshot = Some(archived.clone());
    let historical = prove_with(&pinned, terms.clone(), chain_slot + 600).unwrap();
    let v = verify_m3(&desk_pinned, pinned.clone(), terms.clone(), historical.clone(), pool_now.clone(), None, t0 + 5, chain_slot + 3);
    assert!(v.ok, "historical grant against the relying party's own archive: {:?}", v.code);
    let mut desk_other_archive = desk.clone();
    let mut other = archived.clone();
    other.slot += 1;
    desk_other_archive.historical_snapshot = Some(other);
    reject(&desk_other_archive, pinned.clone(), terms.clone(), historical.clone(), pool_now.clone(), None, t0 + 5, chain_slot + 3, "HistoricalSnapshotUntrusted");
    // The accounts supplied with it must be the archived ones: a pool that is not the pinned
    // state does not reproduce the snapshot, whatever the grant and the presentation say.
    let mut not_the_archive = pool_now.clone();
    not_the_archive[audren_core::MASP_ROOTS_OFF] ^= 1;
    reject(&desk_pinned, pinned, terms.clone(), historical, not_the_archive, None, t0 + 5, chain_slot + 3, "SnapshotMismatch");

    // Replay: in a new session the relying party issued a fresh nonce; the captured presentation
    // (whatever nonce and times it carries) was made for another request.
    let mut next_session = terms.clone();
    next_session.request_nonce = vec![0x77; 32];
    reject(&desk, grant.clone(), next_session.clone(), presentation.clone(), pool_now.clone(), None, t0 + 5, chain_slot + 3, "ChallengeMismatch");
    let mut relabelled_request = presentation.clone();
    relabelled_request.request.request_nonce = next_session.request_nonce.clone();
    reject(&desk, grant.clone(), next_session, relabelled_request.clone(), pool_now.clone(), None, t0 + 5, chain_slot + 3, "ChallengeMismatch");
    // The presenter cannot widen the acceptance window either: the relying party's issued times decide.
    let mut later_window = terms.clone();
    later_window.issued_at_sec = t0 + 1_000;
    later_window.not_before_sec = t0 + 1_000;
    later_window.expires_at_sec = t0 + 1_300;
    let mut self_dated = presentation.clone();
    self_dated.request.not_before_sec = t0 + 1_000;
    self_dated.request.issued_at_sec = t0 + 1_000;
    self_dated.request.expires_at_sec = t0 + 1_300;
    reject(&desk, grant.clone(), later_window, self_dated, pool_now.clone(), None, t0 + 1_005, chain_slot + 3, "ChallengeMismatch");
    // Nonce and times inside the presentation are ignored; only the issued terms count.
    assert!(verify_m3(&desk, grant.clone(), terms.clone(), relabelled_request, pool_now.clone(), None, t0 + 5, chain_slot + 3).ok);
    // Terms on which grant and relying party agree, but the proof was made for other ones.
    let mut rival = desk.clone();
    rival.recipient = "rival.example".into();
    let mut rival_grant = grant.clone();
    rival_grant.recipient = "rival.example".into();
    reject(&rival, rival_grant, terms.clone(), presentation.clone(), pool_now.clone(), None, t0 + 5, chain_slot + 3, "VerifierMismatch");
    let mut higher_minimum = grant.clone();
    higher_minimum.min_amount = 1_400_000_000;
    reject(&desk, higher_minimum, terms.clone(), presentation.clone(), pool_now.clone(), None, t0 + 5, chain_slot + 3, "TermsMismatch");
    let mut other_mint = desk.clone();
    other_mint.mint_bytes = vec![9u8; 32];
    let mut other_mint_grant = grant.clone();
    other_mint_grant.mint_bytes = vec![9u8; 32];
    reject(&other_mint, other_mint_grant.clone(), terms.clone(), presentation.clone(), pool_now.clone(), None, t0 + 5, chain_slot + 3, "MintMismatch");
    let mut other_mint_vault = sol_vault_data.clone();
    other_mint_vault[12..20].copy_from_slice(&audren_derive_asset_id(other_mint.mint_bytes.clone()).unwrap());
    other_mint_vault[20] = 1;
    other_mint_vault[32..64].copy_from_slice(&other_mint.mint_bytes);
    let v = audren_verify_mode3_presentation(
        other_mint, other_mint_grant, terms.clone(), presentation.clone(), pool_now.clone(), shards_now.clone(), other_mint_vault, None, t0 + 5,
        at, vec![], None,
    );
    assert_eq!(refusal(v), "TermsMismatch", "the proof is about SOL, whatever vault is shown");
    reject(&desk, grant.clone(), terms.clone(), presentation.clone(), pool_now.clone(), Some(2), t0 + 5, chain_slot + 3, "ScopeMismatch");
    // The verifier's chain clock decides expiry: seconds and slots.
    reject(&desk, grant.clone(), terms.clone(), presentation.clone(), pool_now.clone(), None, t0 + 300, chain_slot + 3, "ProofExpired");
    reject(&desk, grant.clone(), terms.clone(), presentation.clone(), pool_now.clone(), None, t0 + 5, chain_slot + 601, "ProofExpired");
    reject(&desk, grant.clone(), terms.clone(), presentation.clone(), pool_now.clone(), None, t0 + 5, chain_slot - 1, "SnapshotMismatch");
    // The grant's 300 s proof lifetime is 1,500 slots at 5 slots per second, counted from the
    // verifier's slot (here chain_slot + 3): an expiry exactly that far ahead is accepted, one
    // slot further is not.
    let at_the_bound = prove_m3(terms.clone(), chain_slot + 3 + 1_500).unwrap();
    assert!(verify_m3(&desk, grant.clone(), terms.clone(), at_the_bound, pool_now.clone(), None, t0 + 5, chain_slot + 3).ok);
    let past_the_bound = prove_m3(terms.clone(), chain_slot + 3 + 1_501).unwrap();
    reject(&desk, grant.clone(), terms.clone(), past_the_bound, pool_now.clone(), None, t0 + 5, chain_slot + 3, "TermsMismatch");
    // The verifier's pool read does not match the snapshot the proof was made over.
    let mut other_pool = pool_now.clone();
    other_pool[audren_core::MASP_ROOTS_OFF] ^= 1;
    assert!(
        audren_verify_mode3_presentation(desk.clone(), grant.clone(), terms.clone(), presentation.clone(), other_pool, shards_now.clone(), sol_vault_data.clone(), None, t0 + 5, chain_slot + 3, vec![], None)
            .map(|v| !v.ok)
            .unwrap_or(true),
        "a pool that is not the proved snapshot never verifies"
    );
    // Relying party and grant agree on epoch 1, but the pool account supplied is epoch 0's.
    let mut desk_epoch_1 = desk.clone();
    desk_epoch_1.epoch = Some(1);
    let mut grant_epoch_1 = grant.clone();
    grant_epoch_1.epoch = 1;
    assert!(matches!(
        audren_verify_mode3_presentation(desk_epoch_1, grant_epoch_1, terms.clone(), presentation.clone(), pool_now.clone(), shards_now.clone(), sol_vault_data.clone(), None, t0 + 5, chain_slot + 3, vec![], None),
        Err(AudrenFfiError::MalformedAccount { reason }) if reason.contains("different epoch")
    ));
    // A shard that the chain shows as holding one more nullifier never matches the snapshot.
    let mut populated = audren_prover::ImtShardClient::new();
    populated.insert(audren_prover::HostSha256, &nf1_arr).unwrap();
    populated.insert(audren_prover::HostSha256, &change.nullifier.clone().unwrap().try_into().unwrap()).unwrap();
    let mut spent_shard = vec![0u8; audren_core::IMT_SHARD_SIZE];
    spent_shard[0..8].copy_from_slice(&audren_core::MAGIC_IMT);
    spent_shard[12] = spend_shard;
    spent_shard[16..20].copy_from_slice(&populated.next_idx().to_le_bytes());
    spent_shard[32..64].copy_from_slice(&populated.root());
    let v = audren_verify_mode3_presentation(
        desk.clone(), grant.clone(), terms.clone(), presentation.clone(), pool_now.clone(),
        vec![FfiImtShardAccount { shard: spend_shard, data: spent_shard.clone() }], sol_vault_data.clone(), None, t0 + 5, chain_slot + 3,
        vec![], None,
    )
    .unwrap();
    assert!(!v.ok && v.code.as_deref() == Some("SnapshotMismatch"), "{v:?}");
    let spent_shard_bytes = spent_shard;
    // A shard listed twice (say, two reads of it at different slots) is refused outright rather
    // than letting list order decide which state the proof is checked against.
    let twice = vec![shards_now[0].clone(), FfiImtShardAccount { shard: spend_shard, data: spent_shard_bytes }];
    assert!(matches!(
        audren_verify_mode3_presentation(desk.clone(), grant.clone(), terms.clone(), presentation.clone(), pool_now.clone(), twice, sol_vault_data.clone(), None, t0 + 5, chain_slot + 3, vec![], None),
        Err(AudrenFfiError::MalformedAccount { .. })
    ));
    // Relabelled proof fields fail the zero-knowledge check, not just a comparison.
    let mut relabelled = presentation.clone();
    relabelled.proof.threshold = 1_400_000_000;
    let mut relabelled_grant = grant.clone();
    relabelled_grant.min_amount = 1_400_000_000;
    let v = verify_m3(&desk, relabelled_grant, terms.clone(), relabelled, pool_now.clone(), None, t0 + 5, chain_slot + 3);
    assert!(!v.ok);

    // 3d. A shard account the relying party does not hold is a rejection, never "no nullifiers".
    //     The presenter proves the note that was SPENT in step 3 against a shard it describes as
    //     never used, and the relying party's endpoint reports that shard's account as absent
    //     (omitted, or a lamport-only address with no data). The proof itself is valid for the
    //     snapshot it names; only the on-chain shard account shows the note is spent.
    let alice_core = audren_client::AudrenWallet::from_seed([0x42u8; 32]);
    let leaves: Vec<audren_prover::Digest> = [&sb0.commitment, &sb_chg.commitment]
        .iter()
        .map(|c| digest_from_bytes(&<[u8; 32]>::try_from(c.as_slice()).unwrap()).unwrap())
        .collect();
    let forest = audren_prover::RedundantForestClient::from_leaf_commitments(&leaves).unwrap();
    let never_used = ImtClient::new();
    let hidden_spend_snapshot = FfiPermissionSnapshot {
        imt_shards: vec![FfiImtShardSnap {
            shard_id: spend_shard,
            next_idx: never_used.shards[spend_shard as usize].next_idx(),
            root: never_used.shards[spend_shard as usize].root().to_vec(),
        }],
        ..presentation.request.snapshot.clone()
    };
    let spent_note_request = FfiPermissionRequest { snapshot: hidden_spend_snapshot, ..presentation.request.clone() };
    let spent_note_proof = audren_client::disclosure::generate_mode3_threshold_proof(
        pid.as_array(), 0, &forest.forest_roots(), &forest.forest_base_pos(), &never_used,
        forest.witness_for(
            alice_core.spend_sk(), alice_core.nk(),
            digest_from_bytes(&<[u8; 32]>::try_from(sb0.rho.as_slice()).unwrap()).unwrap(),
            2_000_000_000, sol_asset, 0,
        ),
        None, grant.min_amount, chain_slot + 600,
        &audren_client::disclosure::permission_verifier_id(&grant.recipient),
        audren_client::disclosure::DEFAULT_PERMISSION_SCOPE_ID,
        audren_compute_permission_challenge(grant.clone(), spent_note_request.clone()).unwrap().try_into().unwrap(),
        [0x31; 32],
    )
    .expect("a valid proof over the snapshot the presenter describes");
    assert_eq!(spent_note_proof.nf1, nf1_arr, "the proved note is the one spent on-chain");
    let spent_note_presentation = FfiMode3Presentation {
        request: spent_note_request,
        proof: FfiMode3Proof {
            suite_id: spent_note_proof.suite_id,
            program_id: pid_str.clone(),
            epoch: spent_note_proof.epoch,
            expires_at_slot: spent_note_proof.expires_at_slot,
            verifier_id: spent_note_proof.verifier_id.to_vec(),
            scope_id: spent_note_proof.scope_id,
            proof: spent_note_proof.proof.clone(),
            nf1: spent_note_proof.nf1.to_vec(),
            nf2: None,
            cm_surplus: spent_note_proof.cm_surplus.to_vec(),
            imt_shard_1: spent_note_proof.imt_proof_1.shard_id,
            imt_next_idx_1: spent_note_proof.imt_proof_1.next_idx,
            imt_witness_1: spent_note_proof.imt_proof_1.witness_bytes.clone(),
            imt_shard_2: None,
            imt_next_idx_2: None,
            imt_witness_2: None,
            threshold: spent_note_proof.threshold,
            asset_id: presentation.proof.asset_id.clone(),
            challenge: spent_note_proof.challenge.to_vec(),
        },
    };
    for withheld in [vec![], vec![FfiImtShardAccount { shard: spend_shard, data: vec![] }]] {
        let v = audren_verify_mode3_presentation(
            desk.clone(), grant.clone(), terms.clone(), spent_note_presentation.clone(), pool_now.clone(),
            withheld, sol_vault_data.clone(), None, t0 + 5, chain_slot + 3,
            vec![], None,
        )
        .unwrap();
        assert!(!v.ok && v.code.as_deref() == Some("ShardAccountMissing"), "{v:?}");
    }
    // With the real shard account the same presentation is refused because the snapshot is wrong.
    reject(&desk, grant.clone(), terms.clone(), spent_note_presentation, pool_now, None, t0 + 5, chain_slot + 3, "SnapshotMismatch");

    // 4. Tap Spending Card (`0x0F CardPay`) + Stateless Cold Reclaim (`0x11 CardReclaim mode=0`) via `audren_ffi`!
    let sign_tap = |persisted_next_tap: u16, leaf_idx: u16, amount: u64| {
        audren_card_sign_tap(
            pid_str.clone(), alice_seed.clone(), 0, ASSET_NATIVE_SOL, vec![0u8; 32],
            reclaim_dest.to_string(), 200, persisted_next_tap, leaf_idx, merchant.to_string(), None, amount, 0, 0, 500,
        )
    };
    let tap_pf: [u8; CARD_PROOF_LEN] = sign_tap(0, 0, 100_000_000).unwrap().try_into().unwrap();
    // A retry of the same payment (e.g. after a dropped transaction) is byte-identical, and once
    // the host has persisted leaf 1 the consumed leaf cannot be signed again for anything.
    assert_eq!(sign_tap(0, 0, 100_000_000).unwrap(), tap_pf.to_vec());
    assert!(sign_tap(1, 0, 100_000_000).is_err());
    assert!(sign_tap(1, 0, 400_000_000).is_err());
    let tap_cu = send_ixs(
        &mut svm, &auth,
        vec![ix_card_pay(&pid, &auth.pubkey(), &card_pda, ASSET_NATIVE_SOL, None, None, false, None, &merchant, None, 0, 0, 100_000_000, 0, 500, &tap_pf)],
    );
    assert_eq!(svm.get_account(&merchant).unwrap().lamports, 100_000_000);

    let rec_sig: [u8; CARD_RECLAIM_SIG_LEN] = audren_card_sign_reclaim(
        pid_str, alice_seed.clone(), 0, ASSET_NATIVE_SOL, vec![0u8; 32], reclaim_dest.to_string(), 200,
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
    // 5. Verify idempotent 0x08 catch-up & FFI rolling-history authentication (`audren_gma_recover_wallet_for_program`)
    let catchup_cu = send_ixs(&mut svm, &auth, vec![ix_catch_up_compact_memo_page(&pid, &auth.pubkey(), 0, 0)]);
    let pool_after_cu = svm.get_account(&pda::masp_pool_pda(&pid, 0).0).unwrap().data;
    let cfg_after_cu = svm.get_account(&pda::pool_config_pda(&pid, 0).0).unwrap().data;
    assert_eq!(cfg_after_cu[248], 1, "PoolConfig auth_version must be 1");
    let leaf0 = svm.get_account(&pda::leaf_page_pda(&pid, 0, 0).0).unwrap().data;
    let memo0 = svm.get_account(&pda::memo_page_pda(&pid, 0, 0).0).unwrap().data;
    let nf0 = svm.get_account(&pda::nf_page_pda(&pid, 0, 0).0).unwrap().data;
    let imt_sh = svm.get_account(&pda::imt_shard_pda(&pid, 0, spend_shard).0).unwrap().data;
    let ledger_ffi = FfiLedgerAccounts {
        epoch: 0,
        pool_data: pool_after_cu,
        cfg_data: cfg_after_cu.clone(),
        leaf_pages: vec![leaf0],
        memo_pages: vec![Some(memo0.clone())],
        ct_pages: vec![None],
        nf_pages: vec![nf0],
        imt_shards: vec![FfiImtShardAccount { shard: spend_shard, data: imt_sh }],
        floors: None,
    };
    let rec_default = audren_gma_recover_wallet(alice_seed.clone(), ledger_ffi.clone(), 4, None).expect("FFI recover default pid");
    let rec_explicit = audren_gma_recover_wallet_for_program(alice_seed, pid.to_string(), ledger_ffi.clone(), 4, None)
        .expect("FFI recover explicit pid");
    assert_eq!(rec_default.unspent_notes.len(), rec_explicit.unspent_notes.len());
    assert!(!rec_default.unspent_notes.is_empty());
    // Tampering a memo byte inside the authenticated prefix MUST fail FFI rolling-chain verification!
    let mut bad_ledger = ledger_ffi;
    bad_ledger.memo_pages[0].as_mut().unwrap()[64 + 10] ^= 0x01;
    assert!(
        audren_gma_recover_wallet_for_program(vec![0x42u8; 32], pid.to_string(), bad_ledger, 4, None).is_err(),
        "FFI MUST reject tampered CompactMemoPage against PoolConfig rolling SHA-256 head"
    );

    println!("[cross_sdk_litesvm] FFI -> sBPFv3 settled live! Spend={spend_cu} CU | CardPay={tap_cu} CU | ColdReclaim={rec_cu} CU | CatchUp={catchup_cu} CU");
}
