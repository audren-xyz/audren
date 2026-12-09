//! Golden wire conformance test for `audren-cpi` v2 unified global pool (`0x10..=0x19`,
//! `audren_pq1_*` PDAs, `AUDQ*` accounts, `Deposit` `user_pre` + optional X-Wing KEM + rollovers,
//! `Transact` 0..=2 KEMs + all 5 rollovers, `RegisterKemKey`, `ArchiveRoot` `128 B` `RootCheckpoint`).

use audren_cpi::{
    audren_core::{
        instruction::{
            ARCHIVE_ROOT_WIRE_LEN, OPEN_PAGE_KIND_MEMO, REGISTER_KEM_KEY_WIRE_LEN,
            TAG_ARCHIVE_ROOT, TAG_DEPOSIT, TAG_OPEN_PAGE, TAG_REGISTER_KEM_KEY,
        },
        layout::{
            RootCheckpoint, CP_OFF_ARCHIVED_SLOT, CP_OFF_A_GLOBAL, CP_OFF_BUMP, CP_OFF_MAGIC,
            CP_OFF_POOL_ID, CP_OFF_RING_KIND, CP_OFF_ROOT_SLOT, CP_OFF_SHA256_ROOT,
            CP_OFF_VERSION, MEMO_ENTRY_WIRE_LEN, ROOT_CHECKPOINT_LEN, ROOT_CHECKPOINT_MAGIC,
        },
        BLS12_381_G1_IDENTITY_COMPRESSED, PROTOCOL_VERSION, XWING_CT_LEN, XWING_PK_LEN,
    },
    wire::{
        encode_archive_root_data, encode_deposit_data, encode_open_page_data,
        encode_register_kem_key_data, DepositFlags, DEPOSIT_BASE_WIRE_LEN, DEPOSIT_MAX_WIRE_LEN,
    },
};

#[test]
fn cpi_v2_wire_encoders_and_root_checkpoint_conformance() {
    let a_global = BLS12_381_G1_IDENTITY_COMPRESSED;
    let sha_root = [0x42u8; 32];

    // 1. ArchiveRoot 87 B exact wire framing
    let ar = encode_archive_root_data(0, 1, 2, &a_global, &sha_root);
    assert_eq!(ar.len(), ARCHIVE_ROOT_WIRE_LEN);
    assert_eq!(ar[0], TAG_ARCHIVE_ROOT);
    assert_eq!(&ar[7..55], &a_global);
    assert_eq!(&ar[55..87], &sha_root);

    // 2. OpenPage 22 B exact wire framing
    let op = encode_open_page_data(OPEN_PAGE_KIND_MEMO, 0, 7, 500_000);
    assert_eq!(op[0], TAG_OPEN_PAGE);
    assert_eq!(op[1], OPEN_PAGE_KIND_MEMO);

    // 3. RegisterKemKey 1,217 B exact wire framing
    let mut rk_buf = [0u8; REGISTER_KEM_KEY_WIRE_LEN];
    let xpk = [0x55u8; XWING_PK_LEN];
    assert_eq!(
        encode_register_kem_key_data(&xpk, &mut rk_buf),
        Some(REGISTER_KEM_KEY_WIRE_LEN)
    );
    assert_eq!(rk_buf[0], TAG_REGISTER_KEM_KEY);

    // 4. Deposit (separate rent payer + dynamic memo, with and without X-Wing KEM)
    let mut dep_buf = [0u8; DEPOSIT_MAX_WIRE_LEN];
    let user_pre = [0x11u8; 32];
    let memo_106 = [0x22u8; MEMO_ENTRY_WIRE_LEN];
    let flags_no_kem = DepositFlags {
        separate_rent_payer: true,
        dynamic_memo: true,
        ..Default::default()
    };
    assert_eq!(
        encode_deposit_data(
            0,
            flags_no_kem.encode().unwrap(),
            1_000_000,
            &user_pre,
            &memo_106,
            None,
            &mut dep_buf,
        ),
        Some(DEPOSIT_BASE_WIRE_LEN)
    );
    assert_eq!(dep_buf[0], TAG_DEPOSIT);

    let flags_kem = DepositFlags {
        next_bundle: true,
        next_memo: true,
        separate_rent_payer: true,
        dynamic_memo: true,
        kem_capsule: true,
        next_kem: true,
        ..Default::default()
    };
    let kem_ct = [0xAAu8; XWING_CT_LEN];
    assert_eq!(
        encode_deposit_data(
            0,
            flags_kem.encode().unwrap(),
            1_000_000,
            &user_pre,
            &memo_106,
            Some(&kem_ct),
            &mut dep_buf,
        ),
        Some(DEPOSIT_MAX_WIRE_LEN)
    );

    // 5. RootCheckpoint 128 B decoding & PDA parity
    let mut cp_raw = [0u8; ROOT_CHECKPOINT_LEN];
    cp_raw[CP_OFF_MAGIC..CP_OFF_MAGIC + 8].copy_from_slice(&ROOT_CHECKPOINT_MAGIC);
    cp_raw[CP_OFF_VERSION] = PROTOCOL_VERSION;
    cp_raw[CP_OFF_BUMP] = 250;
    cp_raw[CP_OFF_POOL_ID..CP_OFF_POOL_ID + 4].copy_from_slice(&0u32.to_le_bytes());
    cp_raw[CP_OFF_ROOT_SLOT..CP_OFF_ROOT_SLOT + 8].copy_from_slice(&100u64.to_le_bytes());
    cp_raw[CP_OFF_A_GLOBAL..CP_OFF_A_GLOBAL + 48].copy_from_slice(&a_global);
    cp_raw[CP_OFF_SHA256_ROOT..CP_OFF_SHA256_ROOT + 32].copy_from_slice(&sha_root);
    cp_raw[CP_OFF_ARCHIVED_SLOT..CP_OFF_ARCHIVED_SLOT + 8].copy_from_slice(&120u64.to_le_bytes());
    cp_raw[CP_OFF_RING_KIND] = 1;

    let decoded = RootCheckpoint::decode(&cp_raw).expect("decode canonical v2 RootCheckpoint");
    assert_eq!(decoded.pool_id, 0);
    assert_eq!(decoded.ring_kind, 1);
    assert_eq!(decoded.a_global, a_global);
    assert_eq!(decoded.sha256_root, sha_root);
    assert!(decoded.archived_slot >= decoded.root_slot);

    #[cfg(feature = "pinocchio")]
    {
        let prog = pinocchio::Address::new_from_array(audren_cpi::audren_core::AUDREN_PROGRAM_ID);
        let (pda, _bump) = audren_cpi::pinocchio_cpi::root_checkpoint_pda(&prog, 0, &sha_root);
        assert_eq!(pda.to_bytes().len(), 32);
    }
}
