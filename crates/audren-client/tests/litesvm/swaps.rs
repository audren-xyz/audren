//! Swaps through an escrow (`0x05`, `0x0D`, `0x0E`): the salt of the escrow address, and the owner's right to cancel.

use audren_client::trees::ParsedDefiTicket;

use super::*;

const NOTE: u64 = 30_000_000;
/// What the verifier answers to a proof that was made for other public values.
const PROOF_REFUSED: u32 = 8390;

fn env_with_notes(count: u8) -> SweepEnv {
    let mut env = SweepEnv::new(UsdcVaultPolicy::default());
    for tag in 1..=count {
        env.deposit_usdc(NOTE, tag).expect("USDC deposit");
        env.svm.expire_blockhash();
    }
    env
}

fn send(env: &mut SweepEnv, ix: Instruction) -> Result<u64, String> {
    env.send_signed(&[], ix)
}

/// Moves an instruction to another escrow: its data at `at`, and the escrow authority in every account that names it.
fn with_salt(env: &SweepEnv, ix: &Instruction, at: usize, bump_at: usize, nf: &[u8; 32], old: &[u8; 32], salt: &[u8; 32]) -> Instruction {
    let [(from, _), (to, bump)] = [old, salt].map(|s| pda::escrow_auth_pda(&env.pid, env.epoch, nf, s));
    let mut ix = ix.clone();
    assert_eq!(ix.data[at..at + 32], *old);
    ix.data[at..at + 32].copy_from_slice(salt);
    ix.data[bump_at] = bump;
    ix.accounts.iter_mut().filter(|a| a.pubkey == from).for_each(|a| a.pubkey = to);
    ix
}

/// The nullifier of a spend is public before it lands, so without the salt anybody could place accounts at its escrow.
#[test]
fn litesvm_the_escrow_salt_and_the_cancel_hash_are_bound_by_the_proof() {
    let mut env = env_with_notes(2);
    let other = [0x5A; 32];

    // 0x05
    let (exec, swap) = env.exec_ix(0, 0xC1, 0x30, 8_001, false);
    const EXEC_SALT: usize = 72;
    let mut wrong = exec.clone();
    wrong.data[EXEC_SALT] ^= 1;
    assert_custom_err(send(&mut env, wrong), 7103, "0x05: another salt for the same escrow");
    let moved = with_salt(&env, &exec, EXEC_SALT, 4, &swap.nf, &swap.bundle.escrow_salt, &other);
    assert_custom_err(send(&mut env, moved), 7119, "0x05 with token accounts of another escrow");
    // The escrow token accounts belong to the old authority. Give the attacker theirs, so that only the proof is left.
    let taken = [swap.esc_src, swap.esc_dst].map(|a| env.svm.get_account(&a).unwrap());
    let attacker_auth = pda::escrow_auth_pda(&env.pid, env.epoch, &swap.nf, &other).0;
    create_token_account(&mut env.svm, swap.esc_src, env.spl_id, env.usdc_mint, attacker_auth, 0, false);
    create_token_account(&mut env.svm, swap.esc_dst, env.t22_id, env.t22_mint, attacker_auth, 0, true);
    let moved = with_salt(&env, &exec, EXEC_SALT, 4, &swap.nf, &swap.bundle.escrow_salt, &other);
    assert_custom_err(send(&mut env, moved), PROOF_REFUSED, "0x05 with another salt");
    for (address, account) in [swap.esc_src, swap.esc_dst].into_iter().zip(taken) {
        env.svm.set_account(address, account).unwrap();
    }
    send(&mut env, exec).expect("0x05 as proven");
    env.note_spent(&swap.nf);

    // 0x0D
    let nf = env.nullifier(1);
    let (esc_src, esc_dst, accs) = env.escrow_for(&nf, 0xC2, 0x40);
    let accs_hash = hash_router_spec(&SweepEnv::router_ix(NOTE), &accs).1;
    let expiry = env.cur_slot + 50;
    let (open, ticket) = env.open_ticket_ix(1, 0xC2, expiry, 8_002, esc_src, esc_dst, accs, accs_hash);
    const OPEN_SALT: usize = 320;
    const OPEN_CANCEL: usize = 352;
    let mut wrong = open.clone();
    wrong.data[OPEN_SALT] ^= 1;
    assert_custom_err(send(&mut env, wrong), 7103, "0x0D: another salt for the same escrow");
    let mut wrong = open.clone();
    assert_eq!(wrong.data[OPEN_CANCEL..OPEN_CANCEL + 32], ticket.bundle.cancel_hash());
    wrong.data[OPEN_CANCEL..OPEN_CANCEL + 32].copy_from_slice(&other);
    assert_custom_err(send(&mut env, wrong), PROOF_REFUSED, "0x0D with the cancel hash of somebody else");
    let mut wrong = open.clone();
    wrong.data[OPEN_CANCEL..OPEN_CANCEL + 32].fill(0);
    assert_custom_err(send(&mut env, wrong), 7101, "0x0D without a cancel hash");
    let taken = [esc_src, esc_dst].map(|a| env.svm.get_account(&a).unwrap());
    let attacker_auth = pda::escrow_auth_pda(&env.pid, env.epoch, &nf, &other).0;
    create_token_account(&mut env.svm, esc_src, env.spl_id, env.usdc_mint, attacker_auth, 0, false);
    create_token_account(&mut env.svm, esc_dst, env.t22_id, env.t22_mint, attacker_auth, 0, true);
    let moved = with_salt(&env, &open, OPEN_SALT, 4, &nf, &ticket.bundle.escrow_salt, &other);
    assert_custom_err(send(&mut env, moved), PROOF_REFUSED, "0x0D with another salt");
    for (address, account) in [esc_src, esc_dst].into_iter().zip(taken) {
        env.svm.set_account(address, account).unwrap();
    }
    send(&mut env, open).expect("0x0D as proven");
    env.note_spent(&nf);

    // The ticket stores both, and 0x0E takes the escrow from the ticket.
    let stored = ParsedDefiTicket::parse(&env.svm.get_account(&pda::defi_ticket_pda(&env.pid, 0, &nf).0).unwrap().data).unwrap();
    assert_eq!((stored.escrow_salt, stored.cancel_hash), (ticket.bundle.escrow_salt, ticket.bundle.cancel_hash()));
    let mut settle = env.settle_ix(&ticket, 1, true);
    let escrow = env.escrow_auth(&nf, 0xC2);
    settle.accounts.iter_mut().filter(|a| a.pubkey == escrow).for_each(|a| a.pubkey = attacker_auth);
    assert_custom_err(send(&mut env, settle), 7103, "0x0E with another escrow authority");
    let settle = env.settle_ix(&ticket, 1, true);
    send(&mut env, settle).expect("0x0E");
    assert_eq!(env.last_leaves(1), vec![env.output_note(&ticket)]);
}

/// The owner of an open swap takes the input back at any time, also while the pool is paused. Nobody else can.
#[test]
fn litesvm_the_owner_cancels_a_swap_before_its_expiry_and_during_a_pause() {
    for pause in [None, Some(PAUSE_SOFT), Some(PAUSE_HARD)] {
        let mut env = env_with_notes(1);
        let expiry = env.cur_slot + 1_000;
        let ticket = env.open_ticket(0, 0xC3, 0x30, expiry, 8_003);
        let tkt = pda::defi_ticket_pda(&env.pid, env.epoch, &ticket.nf).0;
        // The keys come back from the seed and the ticket alone.
        let stored = ParsedDefiTicket::parse(&env.svm.get_account(&tkt).unwrap().data).unwrap();
        let keys = env.holder.defi_ephemeral_of_ticket(&stored).expect("the holder's own ticket");
        assert!(AudrenWallet::from_seed([0x99; 32]).defi_ephemeral_of_ticket(&stored).is_none());
        if let Some(level) = pause {
            let ix = ix_admin_control(&env.pid, &env.me(), env.epoch, ADMIN_INSTANT_PAUSE_TIGHTEN, &[level], None).unwrap();
            send(&mut env, ix).expect("pause");
            let settle = env.settle_ix(&ticket, 0, true);
            assert_custom_err(send(&mut env, settle), 7138, "a paused pool runs no swap");
        }
        let early = env.settle_ix(&ticket, 0, false);
        assert_custom_err(send(&mut env, early), 7136, "the refund for everybody has to wait for the expiry");

        let cancel = env.settle_with(&ticket, SettleAction::Cancel { cancel_key: &keys.cancel_key });
        let before = env.svm.get_account(&tkt).unwrap();
        let mut last_bit = *keys.cancel_key;
        last_bit[31] ^= 1;
        for wrong in [last_bit, keys.cancel_hash(), keys.escrow_salt, [0; 32]] {
            let ix = env.settle_with(&ticket, SettleAction::Cancel { cancel_key: &wrong });
            assert_custom_err(send(&mut env, ix), 7137, "a wrong key");
        }
        for len in [33, 35, 2] {
            let mut ix = cancel.clone();
            ix.data.resize(len, 0);
            assert_custom_err(send(&mut env, ix), 7101, "a wrong length");
        }
        assert_eq!(env.svm.get_account(&tkt).unwrap(), before);

        // Anybody may carry the message. The note goes to the owner all the same.
        send(&mut env, cancel.clone()).expect("cancel");
        assert_eq!(env.last_leaves(1), vec![env.refund_note(&ticket, NOTE)]);
        assert_eq!(token_amount_or_zero(&env.svm, &ticket.esc_src), 0);
        assert_eq!(env.usdc().tracked_tvl, NOTE);
        env.assert_tvl_matches_custody("after the cancelled swap");
        let leaves = env.next_seq();
        assert_custom_err(send(&mut env, cancel), 7102, "the ticket is gone");
        assert_eq!(env.next_seq(), leaves);
    }
}
