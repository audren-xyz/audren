//! Offline Audren v2 (`audren_pq1_*`) Pool #0 PDA & key derivation smoke check for Devnet/Mainnet deployments.

use audren_client::{
    audren_core::AUDREN_PROGRAM_ID,
    keys::{AudrenAddress, AudrenFullAddress, AudrenKeys, ParsedAudrenAddress},
    pda::{
        derive_bundle_pda, derive_escrow_pda, derive_guardian_pda, derive_kem_key_registry_pda,
        derive_kem_pda, derive_memo_pda, derive_nf_page_pda, derive_pool_pda,
        derive_rent_vault_pda, derive_roots_pda, derive_sibling_pda, derive_subroot_pda,
        derive_tree_pda, derive_vault_auth_pda, derive_vault_guard_pda,
    },
};
use solana_address::Address;

#[test]
fn pool0_pda_and_keys_smoke() {
    let program_id = Address::new_from_array(AUDREN_PROGRAM_ID);
    let (pool, _) = derive_pool_pda(&program_id, 0);
    let (vault_auth, _) = derive_vault_auth_pda(&program_id, 0);
    let (tree, _) = derive_tree_pda(&program_id, 0);
    let (rent_vault, _) = derive_rent_vault_pda(&program_id, 0);
    let (roots, _) = derive_roots_pda(&program_id, 0);
    let (guardian, _) = derive_guardian_pda(&program_id, 0);
    let (bundle0, _) = derive_bundle_pda(&program_id, 0, 0);
    let (sibling0, _) = derive_sibling_pda(&program_id, 0, 0);
    let (subroot0, _) = derive_subroot_pda(&program_id, 0, 0);
    let (memo0, _) = derive_memo_pda(&program_id, 0, 0);
    let (kem0, _) = derive_kem_pda(&program_id, 0, 0);
    let (nf0, _) = derive_nf_page_pda(&program_id, 0, 0);
    let (escrow0, _) = derive_escrow_pda(&program_id, 0, 0);
    let (vg_wsol, _) = derive_vault_guard_pda(
        &program_id,
        0,
        &Address::new_from_array(audren_client::audren_core::WSOL_MINT),
    );
    assert_ne!(pool, vault_auth);
    assert_ne!(pool, tree);
    assert_ne!(tree, rent_vault);
    assert_ne!(roots, guardian);
    assert_ne!(bundle0, sibling0);
    assert_ne!(subroot0, memo0);
    assert_ne!(kem0, nf0);
    assert_ne!(escrow0, vg_wsol);

    let keys = AudrenKeys::from_seed(&[0xAB; 32]).expect("from_seed");
    let short_addr = keys.address().encode().unwrap();
    let full_addr = keys.full_address().encode().unwrap();
    assert!(short_addr.starts_with("aud1"));
    assert!(full_addr.starts_with("audpq1"));
    assert_eq!(AudrenAddress::decode(&short_addr).unwrap(), keys.address());
    assert_eq!(
        AudrenFullAddress::decode(&full_addr).unwrap(),
        keys.full_address()
    );
    assert!(matches!(
        ParsedAudrenAddress::decode(&short_addr).unwrap(),
        ParsedAudrenAddress::Compact(_)
    ));
    assert!(matches!(
        ParsedAudrenAddress::decode(&full_addr).unwrap(),
        ParsedAudrenAddress::Full(_)
    ));
    let (reg, _) = derive_kem_key_registry_pda(&program_id, &keys.kem_key_hash);
    assert_ne!(reg, pool);
}
