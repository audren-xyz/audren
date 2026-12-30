//! Spending Cards (`0x0C`, `0x0F`, `0x11`): what a Card's address and signatures commit to, and how the wallet finds it again.

use audren_client::ix::CardPublic;
use audren_client::trees::{CardTapStatus, ParsedCardAccount};
use audren_client::CardSignError;
use audren_core::{CU_LIMIT_CARD_RECLAIM, CU_LIMIT_INIT_CARD, POOL_CFG_CLUSTER_ID_OFF};

use audren_prover::PqSpendingCard;

use super::*;

const OTHER_CLUSTER: [u8; 32] = CLUSTER_ID_MAINNET;

fn sol_terms<'a>(cluster_id: &'a [u8; 32], reclaim_dest: &'a [u8; 32]) -> CardTerms<'a> {
    CardTerms { program_id: &DEFAULT_PROGRAM_ID, cluster_id, asset_kind: ASSET_NATIVE_SOL, mint: &[0; 32], reclaim_dest, inactivity_slots: 100 }
}

fn init_ix(env: &GuardEnv, card: &CardPublic<'_>) -> Instruction {
    ix_init_spending_card(&env.relayer.pubkey(), 0, card, true, None).unwrap().0
}

fn send(env: &mut GuardEnv, ixs: Vec<Instruction>) -> Result<u64, String> {
    env.svm.expire_blockhash();
    send_ixs(&mut env.svm, &env.relayer, &[], ixs)
}

fn reclaim_ix(env: &GuardEnv, card: &SpendingCard, dest: &Address) -> Instruction {
    ix_card_reclaim(
        &env.pid, &env.relayer.pubkey(), &card.address(), ASSET_NATIVE_SOL, None, None, false, None, dest, Some(&card.sign_reclaim()),
    ).unwrap()
}

/// A tap of leaf 0 that pays `to`, and the instruction that carries this signature to `card`.
fn tap_signature(card: &mut SpendingCard, to: &Address) -> [u8; audren_core::CARD_PROOF_LEN] {
    let tap = CardTap { leaf_idx: 0, expiry_slot: 5_000, recipient: to.as_array(), relayer: &[0; 32], amount: SOL / 10, fee: 0, flags: 0 };
    card.sign_tap(&tap, |_| Ok::<_, ()>(())).unwrap()
}

fn tap_ix(env: &GuardEnv, card: &SpendingCard, to: &Address, proof: &[u8; audren_core::CARD_PROOF_LEN]) -> Instruction {
    ix_card_pay(
        &env.pid, &env.relayer.pubkey(), &card.address(), ASSET_NATIVE_SOL, None, None, false, None, to, None, 0, 0, SOL / 10, 0, 5_000, proof,
    ).unwrap()
}

fn account_of(env: &GuardEnv, address: &Address) -> ParsedCardAccount {
    match ParsedCardState::parse(&env.svm.get_account(address).unwrap().data).unwrap() {
        ParsedCardState::Active(account) => *account,
        ParsedCardState::Tombstone => panic!("the Card is closed"),
    }
}

fn is_closed(env: &GuardEnv, card: &SpendingCard) -> bool {
    env.svm.get_account(&card.address()).unwrap().data[..8] == MAGIC_CARD_CLOSED
}

/// The same seed, number and terms on another cluster are another Card. A signature made on one never works on the other.
#[test]
fn litesvm_cards_of_two_clusters_share_nothing() {
    let mut env = sol_pool_env();
    let alice = AudrenWallet::from_seed([0x71; 32]);
    let (dest, shop) = (Keypair::new().pubkey(), Keypair::new().pubkey());
    let mut here = alice.spending_card(7, &sol_terms(&CLUSTER, dest.as_array()), 0).unwrap();
    let mut there = alice.spending_card(7, &sol_terms(&OTHER_CLUSTER, dest.as_array()), 0).unwrap();
    assert_ne!(here.address(), there.address());
    assert_ne!(here.public().card_id, there.public().card_id);
    assert_ne!(here.public().wots_root, there.public().wots_root);
    assert_ne!(here.public().recovery_root, there.public().recovery_root);

    // The program derives the address with the cluster id of its own pool.
    let foreign = init_ix(&env, &there.public());
    assert_custom_err(send(&mut env, vec![foreign]), 7103, "a Card made for another cluster");
    let init = init_ix(&env, &here.public());
    let cu = send(&mut env, vec![init]).expect("0x0C");
    assert!(cu <= CU_LIMIT_INIT_CARD.into(), "{cu}");
    env.svm.airdrop(&here.address(), SOL).unwrap();

    let foreign = tap_signature(&mut there, &shop);
    let ix = tap_ix(&env, &here, &shop, &foreign);
    assert_custom_err(send(&mut env, vec![ix]), 8601, "a tap signed on the other cluster");
    let mut ix = reclaim_ix(&env, &there, &dest);
    ix.accounts[1].pubkey = here.address();
    assert_custom_err(send(&mut env, vec![ix]), 8603, "a reclaim signed on the other cluster");

    // A second Card of the same wallet, with the same terms on the same cluster.
    let mut second = alice.spending_card(8, &sol_terms(&CLUSTER, dest.as_array()), 0).unwrap();
    let init = init_ix(&env, &second.public());
    send(&mut env, vec![init]).unwrap();
    env.svm.airdrop(&second.address(), SOL).unwrap();
    let of_second = tap_signature(&mut second, &shop);
    let ix = tap_ix(&env, &here, &shop, &of_second);
    assert_custom_err(send(&mut env, vec![ix]), 8601, "the tap of another Card");
    let mut ix = reclaim_ix(&env, &second, &dest);
    ix.accounts[1].pubkey = here.address();
    assert_custom_err(send(&mut env, vec![ix]), 8603, "the reclaim of another Card");
    assert_eq!(env.lamports(&shop), 0);

    let own = tap_signature(&mut here, &shop);
    let ix = tap_ix(&env, &here, &shop, &own);
    send(&mut env, vec![ix]).expect("its own tap");
    let ix = tap_ix(&env, &second, &shop, &of_second);
    send(&mut env, vec![ix]).expect("and that of the second Card");
    assert_eq!(env.lamports(&shop), SOL / 5);
}

/// The program takes the same payments from a Card as the client signs. For every other one the client refuses before a leaf is
/// used up, and the program refuses the signature.
#[test]
fn litesvm_a_tap_names_the_account_of_the_fee_or_its_only_payer() {
    let mut env = sol_pool_env();
    let seed = [0x79; 32];
    let [dest, shop, gateway] = [(); 3].map(|()| Keypair::new().pubkey());
    let terms = sol_terms(&CLUSTER, dest.as_array());
    let mut card = AudrenWallet::from_seed(seed).spending_card(9, &terms, 0).unwrap();
    let init = init_ix(&env, &card.public());
    send(&mut env, vec![init]).unwrap();
    env.svm.airdrop(&card.address(), SOL).unwrap();

    // The System program lets nobody have less than the rent, so the fee goes to an account that exists.
    env.svm.airdrop(&gateway, SOL).unwrap();
    let (pid, me, card_pda) = (env.pid, env.relayer.pubkey(), card.address());
    let nobody = [0u8; 32];
    let tap = |leaf_idx, relayer, amount, fee, flags| CardTap {
        leaf_idx, expiry_slot: 5_000, recipient: shop.as_array(), relayer, amount, fee, flags,
    };
    // Built from a payment that is accepted, so that nothing but the fields of `tap` can be wrong.
    let pay = |payer: &Address, tap: &CardTap<'_>, proof: &[u8; audren_core::CARD_PROOF_LEN]| {
        let mut ix = ix_card_pay(
            &pid, payer, &card_pda, ASSET_NATIVE_SOL, None, None, false, None, &shop, (tap.fee > 0).then_some(&gateway), 0,
            tap.leaf_idx, 1, tap.fee, tap.expiry_slot, proof,
        )
        .unwrap();
        ix.data[1] = tap.flags;
        ix.data[4..12].copy_from_slice(&tap.amount.to_le_bytes());
        ix
    };

    // The bare key signs anything.
    let mut key = PqSpendingCard::new(HostSha256, &seed, 9, &terms, 0);
    for (what, tap, code) in [
        ("a payer that no flag binds", tap(0, me.as_array(), 1_000, 0, 0), 8601),
        ("a flag that binds no payer", tap(1, &nobody, 1_000, 0, 2), 8601),
        ("a fee for nobody", tap(2, &nobody, 1_000, 5_000, 0), 8601),
        ("a fee and a bound payer", tap(3, gateway.as_array(), 1_000, 5_000, 2), 7101),
        ("a flag of swaps", tap(4, &nobody, 1_000, 0, 4), 7101),
        ("nothing to pay", tap(5, &nobody, 0, 0, 0), 7101),
    ] {
        let by_client = card.sign_tap(&tap, |_| -> Result<(), ()> { panic!("{what}: a leaf was used up") });
        assert!(matches!(by_client, Err(CardSignError::Refused(_))), "{what}");
        let proof = key.sign_tap(HostSha256, &tap, |_| Ok::<_, ()>(())).unwrap();
        assert_custom_err(send(&mut env, vec![pay(&me, &tap, &proof)]), code, what);
    }

    let mut sign = |tap: &CardTap<'_>| card.sign_tap(tap, |_| Ok::<_, ()>(())).unwrap();
    let statuses = |env: &GuardEnv, leaves: [u16; 3]| {
        let state = ParsedCardState::parse(&env.svm.get_account(&card_pda).unwrap().data).unwrap();
        leaves.map(|leaf| state.tap_status(leaf))
    };
    use CardTapStatus::{Landed, NotLanded, Unknown};
    assert_eq!(statuses(&env, [0, 1, 2]), [NotLanded; 3]);

    let with_fee = tap(0, gateway.as_array(), SOL / 10, 5_000, 0);
    let proof = sign(&with_fee);
    send(&mut env, vec![pay(&me, &with_fee, &proof)]).expect("anybody may send a payment with a fee");
    assert_eq!((env.lamports(&shop), env.lamports(&gateway)), (SOL / 10, SOL + 5_000));
    assert_eq!(statuses(&env, [0, 1, 2]), [Landed, NotLanded, NotLanded]);

    let bound = tap(1, me.as_array(), SOL / 10, 0, 2);
    let proof = sign(&bound);
    let other = Keypair::new();
    env.svm.airdrop(&other.pubkey(), SOL).unwrap();
    let ix = pay(&other.pubkey(), &bound, &proof);
    assert_custom_err(send_ixs(&mut env.svm, &other, &[], vec![ix]), 8601, "another payer");
    send(&mut env, vec![pay(&me, &bound, &proof)]).expect("the bound payer");

    // Leaf 2 is signed and does not arrive. After leaf 5 it cannot any more, and the account no longer tells it from one that paid.
    let late = tap(2, &nobody, SOL / 10, 0, 0);
    let late_proof = sign(&late);
    let next = tap(5, &nobody, SOL / 10, 0, 0);
    let proof = sign(&next);
    send(&mut env, vec![pay(&me, &next, &proof)]).unwrap();
    assert_eq!(statuses(&env, [2, 5, 6]), [Unknown, Landed, NotLanded]);
    assert_eq!(statuses(&env, [0, 1, 2]), [Unknown; 3], "two of these paid and one did not");
    assert_custom_err(send(&mut env, vec![pay(&me, &late, &late_proof)]), 7135, "a leaf below the counter");

    // A payment of everything closes the Card. It paid, and the account does not say so.
    let left = env.lamports(&card_pda) - env.svm.minimum_balance_for_rent_exemption(CARD_ACCOUNT_SIZE);
    let last = tap(6, &nobody, left, 0, 1);
    let proof = sign(&last);
    send(&mut env, vec![pay(&me, &last, &proof)]).unwrap();
    assert_eq!(env.lamports(&shop), 3 * (SOL / 10) + left);
    assert!(is_closed(&env, &card));
    assert_eq!(statuses(&env, [5, 6, 7]), [Unknown; 3]);
}

/// `0x0C` takes the cluster id only from the real `PoolConfig` of this program.
#[test]
fn litesvm_card_init_refuses_a_fake_pool_config() {
    let mut env = sol_pool_env();
    let alice = AudrenWallet::from_seed([0x72; 32]);
    let dest = Keypair::new().pubkey();
    let there = alice.spending_card(0, &sol_terms(&OTHER_CLUSTER, dest.as_array()), 0).unwrap();
    let init = init_ix(&env, &there.public());
    let config = env.svm.get_account(&pda::pool_config_pda(&env.pid, 0).0).unwrap();
    assert_eq!(init.accounts[3].pubkey, pda::pool_config_pda(&env.pid, 0).0);

    // A PoolConfig that names the other cluster, at an address or with an owner that the program does not accept.
    let mut fake = config.clone();
    fake.data[POOL_CFG_CLUSTER_ID_OFF..].copy_from_slice(&OTHER_CLUSTER);
    let [elsewhere, foreign] = [[0xF0; 32], [0xF1; 32]].map(Address::new_from_array);
    env.svm.set_account(elsewhere, fake.clone()).unwrap();
    env.svm.set_account(foreign, Account { owner: Address::new_from_array(SYSTEM_PROGRAM_ID), ..fake }).unwrap();
    for (what, code, account) in [
        ("a copy at another address", 7103, elsewhere),
        ("an account of another program", 7102, foreign),
        ("another account of the pool", 7104, pda::masp_pool_pda(&env.pid, 0).0),
        ("an account that does not exist", 7102, Address::new_from_array([0xF2; 32])),
    ] {
        let mut ix = init.clone();
        ix.accounts[3].pubkey = account;
        assert_custom_err(send(&mut env, vec![ix]), code, what);
    }
    let mut ix = init;
    ix.accounts.pop();
    assert_custom_err(send(&mut env, vec![ix]), 7101, "no PoolConfig");
    assert!(env.svm.get_account(&there.address()).is_none());

    // Every changed value of the instruction names another address: nobody can open a Card under altered terms.
    let good = init_ix(&env, &alice.spending_card(0, &sol_terms(&CLUSTER, dest.as_array()), 0).unwrap().public());
    for (what, at) in [("card_id", 5), ("wots_root", 37), ("recovery_root", 69), ("reclaim_dest", 101), ("inactivity_slots", 133), ("hint", 141), ("the last hint byte", 156)] {
        let mut ix = good.clone();
        ix.data[at] ^= 1;
        assert_custom_err(send(&mut env, vec![ix]), 7103, what);
    }
    send(&mut env, vec![good]).expect("the untouched instruction");
}

/// The account keeps the sealed number, so the seed alone finds the Card again. Copies that anybody can make are ignored.
#[test]
fn litesvm_the_seed_finds_its_cards_by_their_hint() {
    let mut env = sol_pool_env();
    let [alice, bob] = [[0x73; 32], [0x74; 32]].map(AudrenWallet::from_seed);
    let dest = Keypair::new().pubkey();
    let terms = sol_terms(&CLUSTER, dest.as_array());
    let used = alice.new_spending_card(&terms).unwrap();
    let huge = alice.spending_card(u64::MAX, &terms, 0).unwrap();
    let foreign = bob.new_spending_card(&terms).unwrap();
    let mut used_later = alice.spending_card(used.card_number(), &terms, 0).unwrap();
    for card in [&used, &huge, &foreign] {
        let init = init_ix(&env, &card.public());
        send(&mut env, vec![init]).unwrap();
        env.svm.airdrop(&card.address(), SOL).unwrap();
        let account = account_of(&env, &card.address());
        assert_eq!(account.hint, *card.public().hint, "0x0C stores the hint");
        assert_eq!(account.config_hash, *card.config_hash());
    }
    // A tap moves the counter that the found Card starts at.
    let shop = Keypair::new().pubkey();
    let proof = tap_signature(&mut used_later, &shop);
    let ix = tap_ix(&env, &used, &shop, &proof);
    send(&mut env, vec![ix]).unwrap();

    // Mallory repeats Alice's public values under a root of their own. It is a valid account of the program.
    let mallory = AudrenWallet::from_seed([0x75; 32]).new_spending_card(&terms).unwrap();
    let copy = CardPublic { wots_root: mallory.public().wots_root, ..used.public() };
    assert_ne!(copy.pda().0, used.address());
    let init = init_ix(&env, &copy);
    send(&mut env, vec![init]).expect("anybody can open such an account");

    let accounts: Vec<ParsedCardAccount> = [copy.pda().0, used.address(), foreign.address(), huge.address()]
        .iter()
        .map(|a| account_of(&env, a))
        .collect();
    let find = |wallet: &AudrenWallet, cluster: &[u8; 32]| {
        let mut found: Vec<(u64, Address, u16)> = wallet
            .find_spending_cards(&DEFAULT_PROGRAM_ID, cluster, &accounts)
            .iter()
            .map(|c| (c.card_number(), c.address(), c.next_tap()))
            .collect();
        found.sort_unstable_by_key(|c| c.0);
        found
    };
    assert_eq!(find(&alice, &CLUSTER), [(used.card_number(), used.address(), 1), (u64::MAX, huge.address(), 0)]);
    assert_eq!(find(&bob, &CLUSTER), [(foreign.card_number(), foreign.address(), 0)]);
    assert_eq!(find(&alice, &OTHER_CLUSTER), []);
    let only_the_copy = alice.find_spending_cards(&DEFAULT_PROGRAM_ID, &CLUSTER, &accounts[..1]);
    assert!(only_the_copy.is_empty(), "a copy alone is no Card of Alice's");
}

/// SOL that reaches a closed Card goes to its `reclaim_dest`, for whoever names every value the address was made of.
#[test]
fn litesvm_the_sweep_of_a_closed_card_needs_its_exact_terms() {
    let mut env = sol_pool_env();
    let alice = AudrenWallet::from_seed([0x76; 32]);
    let dest = Keypair::new().pubkey();
    let card = alice.new_spending_card(&sol_terms(&CLUSTER, dest.as_array())).unwrap();
    let init = init_ix(&env, &card.public());
    let sweep = ix_card_sweep_closed(&env.relayer.pubkey(), &card.public());
    send(&mut env, vec![init]).unwrap();
    env.svm.airdrop(&card.address(), SOL).unwrap();
    assert_custom_err(send(&mut env, vec![sweep.clone()]), 7104, "the Card is still open");
    let reclaim = reclaim_ix(&env, &card, &dest);
    let cu = send(&mut env, vec![reclaim]).expect("reclaim");
    assert!(cu <= CU_LIMIT_CARD_RECLAIM.into(), "{cu}");
    assert!(is_closed(&env, &card));
    env.svm.airdrop(&card.address(), 2 * SOL).unwrap();
    let before = env.lamports(&dest);

    for (what, code, at) in [
        ("asset kind", 7103, 3), ("card_id", 7103, 4), ("mint", 7103, 36), ("wots_root", 7103, 68), ("recovery_root", 7103, 100),
        ("inactivity_slots", 7103, 132), ("the cluster id", 7103, 140), ("the last byte of the cluster id", 7103, 171),
        ("the hint", 7103, 172), ("the last byte of the hint", 7103, 187), ("the bump", 7103, 2),
    ] {
        let mut ix = sweep.clone();
        ix.data[at] ^= 1;
        assert_custom_err(send(&mut env, vec![ix]), code, what);
    }
    let there = CardTerms { cluster_id: &OTHER_CLUSTER, ..card.terms() };
    let mut ix = ix_card_sweep_closed(&env.relayer.pubkey(), &CardPublic { terms: there, ..card.public() });
    ix.accounts[1].pubkey = card.address();
    assert_custom_err(send(&mut env, vec![ix]), 7103, "the other cluster");
    let mut ix = sweep.clone();
    ix.accounts[2].pubkey = env.relayer.pubkey();
    assert_custom_err(send(&mut env, vec![ix]), 7103, "another destination");
    for len in [sweep.data.len() - 1, sweep.data.len() + 1, sweep.data.len() - 48] {
        let mut ix = sweep.clone();
        ix.data.resize(len, 0);
        assert_custom_err(send(&mut env, vec![ix]), 7101, "a wrong length");
    }
    assert_eq!(env.lamports(&dest), before);
    send(&mut env, vec![sweep.clone()]).expect("the right terms");
    assert_eq!(env.lamports(&dest) - before, 2 * SOL);
    assert_custom_err(send(&mut env, vec![sweep]), 7111, "nothing is left to sweep");
}

/// A wallet replaces a used-up Card in one transaction. When the second half fails, the first one did not happen.
#[test]
fn litesvm_a_card_is_replaced_in_one_transaction_or_not_at_all() {
    let mut env = sol_pool_env();
    let alice = AudrenWallet::from_seed([0x77; 32]);
    let dest = Keypair::new().pubkey();
    let terms = sol_terms(&CLUSTER, dest.as_array());
    let [first, second, third] = [1, 2, 3].map(|n| alice.spending_card(n, &terms, 0).unwrap());
    let init = init_ix(&env, &first.public());
    send(&mut env, vec![init]).unwrap();
    env.svm.airdrop(&first.address(), SOL).unwrap();
    let ixs = vec![reclaim_ix(&env, &first, &dest), init_ix(&env, &second.public())];
    let cu = send(&mut env, ixs).expect("0x11 and 0x0C together");
    assert!(cu <= u64::from(CU_LIMIT_CARD_RECLAIM + CU_LIMIT_INIT_CARD), "{cu}");
    assert!(is_closed(&env, &first) && !is_closed(&env, &second));

    env.svm.airdrop(&second.address(), SOL).unwrap();
    let before = (env.svm.get_account(&second.address()).unwrap(), env.lamports(&dest));
    let mut no_id = init_ix(&env, &third.public());
    no_id.data[5..37].fill(0);
    let ixs = vec![reclaim_ix(&env, &second, &dest), no_id];
    assert_custom_err(send(&mut env, ixs), 7110, "the second instruction fails");
    assert_eq!((env.svm.get_account(&second.address()).unwrap(), env.lamports(&dest)), before);

    // A closed Card never opens again.
    let init = init_ix(&env, &first.public());
    assert_custom_err(send(&mut env, vec![init]), 7102, "the Card was closed");
    println!("[cards] 0x11 cold reclaim + 0x0C in one transaction: {cu} CU");
}
