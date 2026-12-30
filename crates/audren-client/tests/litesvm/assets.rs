//! Asset ids (`0x02`): 62 bits, so another mint with the same id can be ground. The second token then takes the next attempt.

use audren_core::{MAX_ASSET_ID_ATTEMPT, VAULT_ATTEMPT_OFF};

use super::*;

const MINT: Address = Address::new_from_array([0xA7; 32]);
/// An ordinary token next to it.
const MODEL: Address = Address::new_from_array([0xA8; 32]);
const DECIMALS: u8 = 6;

fn attempt(attempt: u8) -> AssetRef {
    AssetRef { attempt, ..token(&MINT, DECIMALS) }
}

fn register(env: &GuardEnv, asset: AssetRef) -> Instruction {
    let spl = Address::new_from_array(SPL_TOKEN_PROGRAM_ID);
    ix_register_asset_vault(&env.pid, &env.relayer.pubkey(), 0, ASSET_SPL_TOKEN, asset, Some(&spl), false, true, 1, 0, 0, 0, 0, None).unwrap()
}

fn vault_address(env: &GuardEnv, asset: AssetRef) -> Address {
    pda::asset_vault_pda(&env.pid, 0, asset.id()).0
}

fn send(env: &mut GuardEnv, ix: Instruction) -> Result<u64, String> {
    env.svm.expire_blockhash();
    send_ixs(&mut env.svm, &env.relayer, &[], vec![ix])
}

/// Puts the vault of another mint where `asset` belongs: what a ground collision of asset ids looks like on chain.
fn squat(env: &mut GuardEnv, asset: AssetRef, mint: Address) {
    let mut vault = env.svm.get_account(&vault_address(env, token(&MODEL, DECIMALS))).expect("a registered vault");
    let (address, bump) = pda::asset_vault_pda(&env.pid, 0, asset.id());
    vault.data[12..16].copy_from_slice(&asset.id()[0].0.to_le_bytes());
    vault.data[16..20].copy_from_slice(&asset.id()[1].0.to_le_bytes());
    vault.data[22] = bump;
    vault.data[VAULT_ATTEMPT_OFF] = asset.attempt;
    vault.data[32..64].copy_from_slice(mint.as_ref());
    env.svm.set_account(address, vault).unwrap();
}

fn env_with_mints() -> GuardEnv {
    let mut env = sol_pool_env();
    create_spl_mint(&mut env.svm, MINT, DECIMALS, None);
    create_spl_mint(&mut env.svm, MODEL, DECIMALS, None);
    let ix = register(&env, token(&MODEL, DECIMALS));
    send(&mut env, ix).expect("an ordinary token");
    env
}

/// An instruction for attempt 1 without its earlier vault, and one that shows an unrelated vault instead.
fn without_a_collision(env: &GuardEnv) -> [Instruction; 2] {
    let mut missing = register(env, attempt(1));
    let mut unrelated = missing.clone();
    missing.accounts.pop();
    unrelated.accounts[9].pubkey = vault_address(env, token(&MODEL, DECIMALS));
    [missing, unrelated]
}

#[test]
fn litesvm_a_later_attempt_needs_a_collision_in_every_earlier_vault() {
    let mut env = env_with_mints();
    let squatter = Address::new_from_array([0xEE; 32]);
    let second = register(&env, attempt(1));
    assert_eq!(second.accounts.len(), 10, "the builder names the earlier vault");
    let [missing, unrelated] = without_a_collision(&env);
    assert_custom_err(send(&mut env, second.clone()), 7102, "attempt 1 although attempt 0 is free");
    assert_custom_err(send(&mut env, missing), 7101, "attempt 1 without the earlier vault");
    assert_custom_err(send(&mut env, unrelated), 7103, "a vault with another asset id");
    // The mint itself holds attempt 0: a second vault would split one token into two assets.
    let first = register(&env, attempt(0));
    send(&mut env, first).expect("the ordinary registration");
    assert_custom_err(send(&mut env, second), 7103, "the earlier vault is the token's own");

    let mut env = env_with_mints();
    squat(&mut env, attempt(0), squatter);
    let first = register(&env, attempt(0));
    let [missing, unrelated] = without_a_collision(&env);
    assert_custom_err(send(&mut env, first), 7104, "attempt 0 is taken by another mint");
    assert_custom_err(send(&mut env, missing), 7101, "a collision that is not shown");
    assert_custom_err(send(&mut env, unrelated), 7103, "another vault in place of the collision");
    let second = register(&env, attempt(1));
    send(&mut env, second.clone()).expect("attempt 1 after a real collision");
    let vault = on_chain_vault(&env.svm, &env.pid, 0, &attempt(1));
    assert_eq!((vault.asset(), vault.mint_key), (attempt(1), MINT.to_bytes()));
    let before = env.svm.get_account(&vault_address(&env, attempt(1))).unwrap().data;
    send(&mut env, second).expect("a repetition is harmless");
    assert_eq!(env.svm.get_account(&vault_address(&env, attempt(1))).unwrap().data, before);
    let third = register(&env, attempt(2));
    assert_custom_err(send(&mut env, third), 7103, "attempt 1 holds the same mint");

    let mut env = env_with_mints();
    squat(&mut env, attempt(0), squatter);
    let third = register(&env, attempt(2));
    assert_custom_err(send(&mut env, third.clone()), 7102, "attempt 1 is free");
    squat(&mut env, attempt(1), squatter);
    let mut swapped = third.clone();
    swapped.accounts.swap(9, 10);
    assert_custom_err(send(&mut env, swapped), 7103, "the earlier vaults in the wrong order");
    send(&mut env, third).expect("attempt 2 after two collisions");
}

#[test]
fn litesvm_the_attempt_and_the_decimals_are_part_of_the_asset_id() {
    let mut env = env_with_mints();
    let spl = Address::new_from_array(SPL_TOKEN_PROGRAM_ID);
    let ids: Vec<_> = (0..=MAX_ASSET_ID_ATTEMPT).map(|a| attempt(a).id()).chain([token(&MINT, DECIMALS + 1).id()]).collect();
    let mut distinct = ids.clone();
    distinct.sort_by_key(|id| (id[0].0, id[1].0));
    distinct.dedup();
    assert_eq!(distinct.len(), ids.len());

    // Three collisions exhaust the attempts. Neither the builder nor the program knows a fifth id.
    let last = register(&env, attempt(MAX_ASSET_ID_ATTEMPT));
    assert_eq!(*last.data.last().unwrap(), MAX_ASSET_ID_ATTEMPT);
    let mut beyond = last;
    *beyond.data.last_mut().unwrap() += 1;
    assert_custom_err(send(&mut env, beyond), 7101, "attempt 4");
    let refused = ix_register_asset_vault(
        &env.pid, &env.relayer.pubkey(), 0, ASSET_SPL_TOKEN, attempt(MAX_ASSET_ID_ATTEMPT + 1), Some(&spl), false, true, 1, 0, 0, 0, 0, None,
    );
    assert!(refused.is_err());

    // The program reads the decimals from the mint. A client with a wrong number names addresses of another asset.
    let wrong_decimals = register(&env, token(&MINT, DECIMALS + 1));
    assert_custom_err(send(&mut env, wrong_decimals), 7103, "the decimals of another mint");
    let right = register(&env, attempt(0));
    send(&mut env, right).expect("register");
    assert_eq!(on_chain_vault(&env.svm, &env.pid, 0, &attempt(0)).decimals, DECIMALS);

    // Native SOL has one id.
    let mut sol = ix_register_asset_vault(
        &env.pid, &env.relayer.pubkey(), 0, ASSET_NATIVE_SOL, AssetRef::NATIVE_SOL, None, false, true, 1, 0, 0, 0, 0, None,
    ).unwrap();
    *sol.data.last_mut().unwrap() = 1;
    assert_custom_err(send(&mut env, sol), 7101, "SOL with an attempt");
}
