//! The nullifier ledger under load: many spends in one shard, folding (`0x17`), and trees 30 levels deep.

use std::collections::{BTreeMap, HashMap};

use audren_core::{CU_LIMIT_SPEND_UNION, IMT_FRONTIER_OFF, IMT_LOG_OFF, IMT_ROOTS_OFF, IMT_SHARD_SIZE};
use audren_prover::{hash_imt_leaf, hash_imt_node, imt_active_depth, EMPTY_IMT_NODES, IMT_DEPTH};

use super::*;

/// A shard whose tree counts `n` leaves, of which only the sentinel (leaf 0) and those inserted here are not empty. No such
/// tree exists in practice, but the program cannot tell, and it costs the same as a real one of that depth.
pub struct DeepShard {
    n: u32,
    nodes: HashMap<(usize, u32), [u8; 32]>,
    /// Value -> (next value, index of the next leaf, own index).
    leaves: BTreeMap<[u8; 32], ([u8; 32], u32, u32)>,
}

impl DeepShard {
    pub fn new(n: u32) -> Self {
        let mut shard = Self { n, nodes: HashMap::new(), leaves: BTreeMap::new() };
        shard.set_leaf([0; 32], [0xff; 32], 0, 0);
        shard
    }

    fn node(&self, level: usize, i: u32) -> [u8; 32] {
        self.nodes.get(&(level, i)).copied().unwrap_or_else(|| {
            if level < IMT_DEPTH { EMPTY_IMT_NODES[level] } else { unreachable!("the root is always set") }
        })
    }

    fn set_leaf(&mut self, val: [u8; 32], next_val: [u8; 32], next_idx: u32, idx: u32) {
        self.leaves.insert(val, (next_val, next_idx, idx));
        let mut node = hash_imt_leaf(HostSha256, &val, &next_val, next_idx);
        self.nodes.insert((0, idx), node);
        for level in 0..IMT_DEPTH {
            let i = idx >> level;
            let sibling = self.node(level, i ^ 1);
            let (left, right) = if i & 1 == 0 { (node, sibling) } else { (sibling, node) };
            node = hash_imt_node(HostSha256, level as u8, &left, &right);
            self.nodes.insert((level + 1, i >> 1), node);
        }
    }

    pub fn root(&self) -> [u8; 32] {
        self.node(IMT_DEPTH, 0)
    }

    pub fn witness(&self, nf: &[u8; 32]) -> Vec<u8> {
        let (low_val, (next_val, next_idx, idx)) = self.leaves.range(..*nf).next_back().unwrap();
        let mut wit = [&low_val[..], next_val, &next_idx.to_le_bytes(), &idx.to_le_bytes(), &(self.n - 1).to_le_bytes()].concat();
        for level in 0..imt_active_depth(self.n) {
            wit.extend_from_slice(&self.node(level, (idx >> level) ^ 1));
        }
        wit
    }

    pub fn insert(&mut self, nf: &[u8; 32]) {
        let (&low_val, &(next_val, next_idx, idx)) = self.leaves.range(..*nf).next_back().unwrap();
        self.set_leaf(low_val, *nf, self.n, idx);
        self.set_leaf(*nf, next_val, next_idx, self.n);
        self.n += 1;
    }

    /// The bytes of its account, with these nullifiers claimed but not folded in.
    pub fn account(&self, epoch: u32, shard: u8, bump: u8, pending: &[[u8; 32]]) -> Vec<u8> {
        let folded = self.n - 1;
        let mut data = vec![0u8; IMT_SHARD_SIZE];
        let mut put = |off: usize, bytes: &[u8]| data[off..off + bytes.len()].copy_from_slice(bytes);
        put(0, &audren_core::MAGIC_IMT);
        put(8, &epoch.to_le_bytes());
        put(12, &[shard, bump]);
        put(16, &self.n.to_le_bytes());
        put(20, &(folded + pending.len() as u32).to_le_bytes());
        put(32, &self.root());
        for level in (0..IMT_DEPTH).filter(|level| self.n >> level & 1 == 1) {
            put(IMT_FRONTIER_OFF + level * 32, &self.node(level, (self.n >> level) - 1));
        }
        put(IMT_ROOTS_OFF + folded as usize % IMT_RING * 32, &self.root());
        for (i, nf) in pending.iter().enumerate() {
            put(IMT_LOG_OFF + (folded as usize + i) % IMT_RING * 32, nf);
        }
        data
    }
}

/// The shard as it is on chain.
fn on_chain(env: &GuardEnv, shard: u8) -> ParsedImtShard {
    ParsedImtShard::parse(&env.svm.get_account(&pda::imt_shard_pda(&env.pid, 0, shard).0).unwrap().data).unwrap()
}

/// The mirror a wallet builds from the accounts of the chain, and the spent nullifiers.
fn synced_mirror(env: &GuardEnv) -> (ImtClient, HashSet<[u8; 32]>) {
    let data = |a: Address| env.svm.get_account(&a).map(|a| a.data);
    let pid = &env.pid;
    let [pool, config] = [pda::masp_pool_pda(pid, 0).0, pda::pool_config_pda(pid, 0).0].map(|a| data(a).unwrap());
    let leaves = data(pda::leaf_page_pda(pid, 0, 0).0).unwrap();
    let mut ledger =
        AudrenLedgerState::from_gma_verified(0, &pool, &config, &[&leaves], &[None], &[None], SnapshotFloors::default()).unwrap();
    let nf_page = data(pda::nf_page_pda(pid, 0, 0).0).unwrap();
    let shards: Vec<(u8, Vec<u8>)> =
        (0..IMT_SHARDS as u8).filter_map(|s| data(pda::imt_shard_pda(pid, 0, s).0).map(|d| (s, d))).collect();
    let shards: Vec<(u8, &[u8])> = shards.iter().map(|(s, d)| (*s, d.as_slice())).collect();
    let (mirror, spent) = ledger.reconstruct_imt_from_nf_pages(&[&nf_page], &shards).unwrap();
    (mirror, spent.into_iter().collect())
}

/// `count` notes of `owner` whose nullifiers all belong to `shard`.
fn notes_in_shard(env: &mut GuardEnv, owner: &AudrenWallet, shard: u8, count: usize) -> Vec<GuardNote> {
    let depositor = env.relayer.insecure_clone();
    let mut seed = 0u64;
    (0..count)
        .map(|_| {
            let pos = env.forest.state.next_seq;
            let nonce = loop {
                seed += 1;
                let mut nonce = [0u8; 12];
                nonce[..8].copy_from_slice(&seed.to_le_bytes());
                let (rho, _, _, _) = owner.seal_self_backup(SOL, native_sol_asset_id(), nonce).unwrap();
                if imt_shard_of(&digest_to_bytes(&hash_nullifier(&owner.nk(), &rho, pos))) == shard {
                    break nonce;
                }
            };
            env.deposit_sol_with(&depositor, owner, SOL, nonce)
        })
        .collect()
}

fn fold_ix(env: &GuardEnv, shard: u8, witnesses: &[Vec<u8>]) -> Instruction {
    ix_fold_nullifiers(&env.pid, 0, shard, witnesses).unwrap()
}

/// Sends instructions with exactly this compute budget and the default heap, as a wallet does.
fn send_with_limit(env: &mut GuardEnv, payer: &Keypair, ix: Instruction, cu_limit: u32) -> Result<u64, String> {
    env.svm.expire_blockhash();
    let msg = Message::new(&[cb_set_cu(cu_limit), ix], Some(&payer.pubkey()));
    match env.svm.send_transaction(Transaction::new(&[payer], msg, env.svm.latest_blockhash())) {
        Ok(meta) => Ok(meta.compute_units_consumed),
        Err(e) => Err(format!("{:?}", e.err)),
    }
}

/// 34 people read the chain at the same moment and spend in the same shard. 33 land without reading again; then the queue is
/// full until somebody, who may be anyone, folds. No nullifier is ever accepted twice on the way.
#[test]
fn litesvm_spends_from_one_snapshot_all_land_in_one_shard() {
    let mut env = sol_pool_env();
    let alice = AudrenWallet::from_seed([0x51; 32]);
    let (relayer, dest) = (env.relayer.insecure_clone(), Keypair::new().pubkey());
    const SHARD: u8 = 37;
    let notes = notes_in_shard(&mut env, &alice, SHARD, 34);
    let exits: Vec<SolExit> = notes.iter().map(|n| env.prove_exit(&alice, n, &dest)).collect();
    assert!(exits.iter().all(|e| imt_shard_of(&e.nf) == SHARD));
    let snapshot = env.imt.clone();
    let old_witness = |nf: &[u8; 32]| snapshot.build_witness(nf).unwrap();

    // The first goes straight into the tree, the others wait.
    for (i, exit) in exits[..33].iter().enumerate() {
        env.send_exit(exit, &old_witness(&exit.nf)).unwrap_or_else(|e| panic!("spend {i} from the common snapshot: {e}"));
        let shard = on_chain(&env, SHARD);
        assert_eq!((shard.next_idx, shard.pending().len()), (2, i));
        if i == 5 {
            env.imt = synced_mirror(&env).0;
            for again in [0, 3, 5] {
                // In the tree, in the middle of the queue, and its newest entry. A witness for the current tree does not help.
                for wit in [old_witness(&exits[again].nf), env.imt.build_witness(&exits[33].nf).unwrap()] {
                    assert_custom_err(env.send_exit(&exits[again], &wit), 7109, "a nullifier that waits in the queue is spent");
                }
            }
        }
    }
    assert_eq!(env.lamports(&dest), 33 * SOL);
    // The mirror from the chain counts the waiting ones as spent.
    let (mirror, spent) = synced_mirror(&env);
    assert_eq!(mirror.shards[usize::from(SHARD)].pending.len(), 32);
    assert!(exits[..33].iter().all(|e| mirror.contains(&e.nf) && spent.contains(&e.nf)));
    assert!(mirror.build_witness(&exits[20].nf).is_err(), "no witness for a spent nullifier");
    env.imt = mirror;

    let last = &exits[33];
    let newest = env.imt.build_witness(&last.nf).unwrap();
    for wit in [old_witness(&last.nf), newest] {
        assert_custom_err(env.send_exit(last, &wit), 7151, "32 nullifiers wait");
    }

    let folds = fold_witnesses(&env.imt, SHARD, 3).unwrap();
    assert_eq!(folds.len(), 3);
    let stranger = Keypair::new();
    env.svm.airdrop(&stranger.pubkey(), SOL).unwrap();
    let ix = fold_ix(&env, SHARD, &folds);
    send_with_limit(&mut env, &stranger, ix, 3 * CU_LIMIT_FOLD_NULLIFIERS).expect("anybody can fold");
    assert_eq!((on_chain(&env, SHARD).next_idx, on_chain(&env, SHARD).pending().len()), (5, 29));
    env.imt.shards[usize::from(SHARD)].fold(HostSha256, 3).unwrap();

    // There is room again, but not for a witness that is 33 claims old.
    assert_custom_err(env.send_exit(last, &old_witness(&last.nf)), 7141, "a witness older than the shard remembers");
    let fresh = env.imt.build_witness(&last.nf).unwrap();
    env.send_exit(last, &fresh).expect("the same spend with a new witness");
    assert_eq!(env.lamports(&dest), 34 * SOL);

    // Another two people fold the same entries at the same time: the second changes nothing and does not fail.
    let folds = fold_witnesses(&env.imt, SHARD, 5).unwrap();
    for expected in [10, 10] {
        let ix = fold_ix(&env, SHARD, &folds);
        send_with_limit(&mut env, &stranger, ix, 5 * CU_LIMIT_FOLD_NULLIFIERS).unwrap();
        assert_eq!(on_chain(&env, SHARD).next_idx, expected);
    }
    env.imt.shards[usize::from(SHARD)].fold(HostSha256, 5).unwrap();
    // One list with old entries first still folds the new ones.
    let mut rest = folds;
    rest.extend(fold_witnesses(&env.imt, SHARD, usize::MAX).unwrap());
    let ix = fold_ix(&env, SHARD, &rest);
    env.svm.expire_blockhash();
    send_ixs(&mut env.svm, &stranger, &[], vec![ix]).unwrap();
    env.imt.shards[usize::from(SHARD)].fold(HostSha256, usize::MAX).unwrap();
    let shard = on_chain(&env, SHARD);
    assert_eq!((shard.next_idx, shard.claimed, shard.pending()), (35, 34, vec![]));
    assert_eq!(shard.root, env.imt.shards[usize::from(SHARD)].root());
    let (mirror, _) = synced_mirror(&env);
    assert_eq!(mirror.shards[usize::from(SHARD)].root(), shard.root);

    // Everything is in the tree. The oldest two have also left the claim log, so only the tree still knows them.
    let honest = env.imt.build_witness(&[0x25; 32]).unwrap();
    for spent in [&exits[0], &exits[1], &exits[20], last] {
        let mut below = spent.nf;
        below[31] ^= 1;
        for wit in [honest.clone(), env.imt.shards[usize::from(SHARD)].build_witness(&below).unwrap()] {
            assert_custom_err(env.send_exit(spent, &wit), 7109, "spent, and folded into the tree");
        }
    }
    // Nothing is left to fold: a repetition is no error.
    let ix = fold_ix(&env, SHARD, &rest);
    send_with_limit(&mut env, &relayer, ix, 200_000).unwrap();
    assert_eq!(on_chain(&env, SHARD), shard);
}

/// Everything `0x17` refuses, with the reason, and that a refused one changes nothing.
#[test]
fn litesvm_fold_refuses_foreign_accounts_and_malformed_data() {
    let mut env = sol_pool_env();
    let alice = AudrenWallet::from_seed([0x52; 32]);
    let dest = Keypair::new().pubkey();
    const SHARD: u8 = 5;
    let snapshot = env.imt.clone();
    for note in notes_in_shard(&mut env, &alice, SHARD, 3) {
        let exit = env.prove_exit(&alice, &note, &dest);
        env.send_exit(&exit, &snapshot.build_witness(&exit.nf).unwrap()).unwrap();
    }
    env.imt = synced_mirror(&env).0;
    let elsewhere = notes_in_shard(&mut env, &alice, SHARD + 1, 1);
    env.exit_sol(&alice, &elsewhere[0], &dest).unwrap();
    let before = on_chain(&env, SHARD);
    assert_eq!(before.pending().len(), 2);
    let folds = fold_witnesses(&env.imt, SHARD, 2).unwrap();
    let good = fold_ix(&env, SHARD, &folds);
    let other_shard = pda::imt_shard_pda(&env.pid, 0, SHARD + 1).0;

    // A copy of the shard's bytes in another account of the program, and in one of somebody else.
    let copy = env.svm.get_account(&good.accounts[0].pubkey).unwrap();
    let (copied, foreign) = (Address::new_from_array([0xC0; 32]), Address::new_from_array([0xC1; 32]));
    env.svm.set_account(copied, copy.clone()).unwrap();
    env.svm.set_account(foreign, Account { owner: Address::new_from_array(SYSTEM_PROGRAM_ID), ..copy }).unwrap();

    type Change = Box<dyn Fn(&mut Instruction)>;
    let second_at = 7 + folds[0].len();
    let cases: Vec<(&str, u32, Change)> = vec![
        ("the shard byte of another shard", 7104, Box::new(|ix| ix.data[5] = SHARD + 1)),
        ("the account of another shard", 7104, Box::new(move |ix| ix.accounts[0].pubkey = other_shard)),
        ("a shard number that does not exist", 7104, Box::new(|ix| ix.data[5] = 64 + SHARD)),
        ("another epoch", 7104, Box::new(|ix| ix.data[1] = 1)),
        ("a copy at another address", 7103, Box::new(move |ix| ix.accounts[0].pubkey = copied)),
        ("an account of another program", 7102, Box::new(move |ix| ix.accounts[0].pubkey = foreign)),
        ("a pool account that is no shard", 7104, Box::new(|ix| ix.accounts[0].pubkey = pda::masp_pool_pda(&ix.program_id, 0).0)),
        ("a read-only shard", 7101, Box::new(|ix| ix.accounts[0].is_writable = false)),
        ("no account", 7101, Box::new(|ix| ix.accounts.clear())),
        ("two accounts", 7101, Box::new(move |ix| ix.accounts.push(AccountMeta::new(other_shard, false)))),
        ("no witness", 7101, Box::new(|ix| ix.data[6] = 0)),
        ("no witness and no data for one", 7101, Box::new(|ix| ix.data.truncate(7))),
        ("less than the fixed part", 7101, Box::new(|ix| ix.data.truncate(6))),
        ("one trailing byte", 7101, Box::new(|ix| ix.data.push(0))),
        ("more bytes than witnesses", 7101, Box::new(|ix| ix.data[6] = 1)),
        ("fewer witnesses than announced", 7101, Box::new(|ix| ix.data[6] = 3)),
        ("a witness that is cut off", 7101, Box::new(|ix| {
            ix.data.pop();
        })),
        ("a changed sibling in the first witness", 7141, Box::new(|ix| ix.data[7 + 76] ^= 1)),
        // The first witness is right. Without an all-or-nothing transaction it would count.
        ("a changed low leaf in the second witness", 7141, Box::new(move |ix| ix.data[second_at] ^= 1)),
    ];
    for (what, code, change) in cases {
        let mut ix = good.clone();
        change(&mut ix);
        env.svm.expire_blockhash();
        assert_custom_err(send_ixs(&mut env.svm, &env.relayer, &[], vec![ix]), code, what);
        assert_eq!(on_chain(&env, SHARD), before, "{what}");
    }
    // The witness of another nullifier cannot put the waiting one in the wrong place.
    let pending = before.pending();
    let mut far = pending[0];
    far[1] ^= 0x80;
    let wrong = env.imt.build_witness(&far).unwrap();
    assert!(env.imt.shards[usize::from(SHARD)].contains(&pending[0]));
    if wrong != folds[0] {
        let ix = fold_ix(&env, SHARD, &[wrong]);
        assert_custom_err(send_ixs(&mut env.svm, &env.relayer, &[], vec![ix]), 7141, "a witness for another place in the tree");
    }

    env.svm.expire_blockhash();
    send_ixs(&mut env.svm, &env.relayer, &[], vec![good]).expect("the untouched instruction");
    assert_eq!(on_chain(&env, SHARD).pending(), Vec::<[u8; 32]>::new());
}

/// A spend of two notes whose nullifiers share a shard. Both witnesses are for the same tree, so somebody else's spend may
/// land between reading and sending. A second witness that already counts on the first note fails in exactly that case.
#[test]
fn litesvm_two_inputs_in_one_shard_survive_a_foreign_spend_in_between() {
    let mut env = sol_pool_env();
    let alice = AudrenWallet::from_seed([0x53; 32]);
    let stranger = AudrenWallet::from_seed([0x54; 32]);
    let dest = Keypair::new().pubkey();
    const SHARD: u8 = 63;
    let own = notes_in_shard(&mut env, &alice, SHARD, 4);
    let foreign = notes_in_shard(&mut env, &stranger, SHARD, 2);

    for (round, foreign_lands) in [(0, true), (1, false)] {
        let started = env.start_two_note_exit(&alice, [&own[2 * round], &own[2 * round + 1]], &dest, 9_300 + round as u64);
        assert!(started.nfs.iter().all(|nf| imt_shard_of(nf) == SHARD));
        let wits = started.nfs.map(|nf| env.imt.build_witness(&nf).unwrap());
        if foreign_lands {
            let mut chained = env.imt.shards[usize::from(SHARD)].clone();
            let first = chained.build_witness_and_claim(HostSha256, &started.nfs[0]).unwrap();
            let second = chained.build_witness(&started.nfs[1]).unwrap();
            env.exit_sol(&stranger, &foreign[round], &dest).expect("a foreign spend in the same shard");
            assert_custom_err(env.finish_two_note_exit(&started, [&first, &second]), 7141, "a chained second witness");
        }
        let mut cut_off = env.finish_two_note_ix(&started, [&wits[0], &wits[1]]);
        cut_off.data.pop();
        cut_off.data[4..6].copy_from_slice(&(wits[1].len() as u16 - 1).to_le_bytes());
        assert_custom_err(send_ixs(&mut env.svm, &env.relayer, &[], vec![cut_off]), 7141, "a witness that is cut off");
        let before = env.lamports(&dest);
        env.finish_two_note_exit(&started, [&wits[0], &wits[1]]).expect("both witnesses are for the tree before either claim");
        assert_eq!(env.lamports(&dest) - before, 2 * SOL);
        env.imt = synced_mirror(&env).0;
        assert!(started.nfs.iter().all(|nf| env.imt.contains(nf)));
        let folds = fold_witnesses(&env.imt, SHARD, usize::MAX).unwrap();
        assert_eq!(folds.len(), if foreign_lands { 2 } else { 1 });
        let ix = fold_ix(&env, SHARD, &folds);
        send_ixs(&mut env.svm, &env.relayer, &[], vec![ix]).unwrap();
        env.imt.shards[usize::from(SHARD)].fold(HostSha256, usize::MAX).unwrap();
        assert_eq!(imt_snapshot_for(&synced_mirror(&env).0, &started.nfs), [on_chain(&env, SHARD).snapshot()]);
    }
    // One of the two notes is spent already: the spend fails whole.
    let started = env.start_two_note_exit(&alice, [&own[0], &own[1]], &dest, 9_310);
    let wit = env.imt.build_witness(&[63; 32]).unwrap();
    assert_custom_err(env.finish_two_note_exit(&started, [&wit, &wit]), 7109, "two notes that are spent");
}

/// The first spend in a shard creates its account. An instruction that names another address there creates nothing and spends
/// nothing, also when the owner of that address signs, so that the System program would let the pool have it.
#[test]
fn litesvm_the_first_spend_in_a_shard_creates_no_other_account() {
    let mut env = sol_pool_env();
    let alice = AudrenWallet::from_seed([0x56; 32]);
    let dest = Keypair::new().pubkey();
    let [used, unused, own, first, second] = [3u8, 4, 5, 6, 7];
    let pid = env.pid;
    let address_of = |shard: u8| pda::imt_shard_pda(&pid, 0, shard).0;
    let notes: Vec<GuardNote> =
        [used, own, first, second].into_iter().flat_map(|shard| notes_in_shard(&mut env, &alice, shard, 1)).collect();
    env.exit_sol(&alice, &notes[0], &dest).unwrap();
    assert!(env.svm.get_account(&address_of(used)).is_some());

    let signer = Keypair::new();
    let elsewhere = [
        ("an address nobody signs for", Keypair::new().pubkey(), 7103),
        ("a new key that signs", signer.pubkey(), 7103),
        ("another shard without an account", address_of(unused), 7103),
        ("another shard in use", address_of(used), 7104),
    ];
    let put = |ix: &mut Instruction, shard: u8, address: Address| {
        let account = ix.accounts.iter_mut().find(|a| a.pubkey == address_of(shard)).expect("the shard of the note");
        *account = AccountMeta::new(address, address == signer.pubkey());
    };
    let signers = |address: Address| if address == signer.pubkey() { vec![&signer] } else { vec![] };
    let all_named = [own, first, second].map(address_of).into_iter().chain(elsewhere.map(|(_, address, _)| address));
    let accounts = |env: &GuardEnv| all_named.clone().map(|address| env.svm.get_account(&address)).collect::<Vec<_>>();
    let before = accounts(&env);
    assert_eq!(before.iter().flatten().count(), 1, "only the shard in use has an account");

    let exit = env.prove_exit(&alice, &notes[1], &dest);
    let wit = env.imt.build_witness(&exit.nf).unwrap();
    for (what, address, code) in elsewhere {
        let sent = env.send_changed_exit(&exit, &wit, &signers(address), |ix| put(ix, own, address));
        assert_custom_err(sent, code, what);
        assert_eq!(accounts(&env), before, "{what}");
    }

    // Two notes of two such shards, each in turn with the wrong account.
    let started = env.start_two_note_exit(&alice, [&notes[2], &notes[3]], &dest, 9_400);
    let wits = started.nfs.map(|nf| env.imt.build_witness(&nf).unwrap());
    let finish = env.finish_two_note_ix(&started, [&wits[0], &wits[1]]);
    for shard in [first, second] {
        for (what, address, code) in elsewhere {
            let mut ix = finish.clone();
            put(&mut ix, shard, address);
            env.svm.expire_blockhash();
            assert_custom_err(send_ixs(&mut env.svm, &env.relayer, &signers(address), vec![ix]), code, what);
            assert_eq!(accounts(&env), before, "shard {shard}: {what}");
        }
    }

    // Nothing was spent.
    let paid = env.lamports(&dest);
    env.send_exit(&exit, &wit).expect("the unchanged spend");
    env.finish_two_note_exit(&started, [&wits[0], &wits[1]]).expect("the unchanged spend of two notes");
    assert_eq!(env.lamports(&dest) - paid, 3 * SOL);
    for shard in [own, first, second] {
        assert_eq!(on_chain(&env, shard).shard, shard);
    }
}

/// Compute units of `0x17` and of the claims in a tree 30 levels deep, against the limits that clients set.
#[test]
fn litesvm_depth_30_folds_and_claims_fit_the_compute_limits() {
    let mut env = sol_pool_env();
    let relayer = env.relayer.insecure_clone();
    let alice = AudrenWallet::from_seed([0x55; 32]);
    let dest = Keypair::new().pubkey();
    const SHARD: u8 = 9;
    let (address, bump) = pda::imt_shard_pda(&env.pid, 0, SHARD);
    let install = |env: &mut GuardEnv, deep: &DeepShard, pending: &[[u8; 32]]| {
        let data = deep.account(0, SHARD, bump, pending);
        env.svm.set_account(address, Account { lamports: 30_000_000, data, owner: env.pid, executable: false, rent_epoch: 0 }).unwrap();
    };
    let nf_at = |i: u8| {
        let mut nf = sha256_slices(&[b"deep", &[i]]);
        nf[0] = nf[0] & 0xC0 | SHARD;
        nf
    };
    // Witnesses are 1,036 bytes at this depth, so a 4,096-byte transaction carries at most three. The rest shows the slope.
    let mut fold_cu = Vec::new();
    for (start, count) in [((1u32 << 29) + 1, 1usize), ((1 << 30) - 1, 1), ((1 << 30) - 2, 2), ((1 << 30) - 3, 3), ((1 << 30) - 8, 8)] {
        let pending: Vec<[u8; 32]> = (0..count as u8).map(nf_at).collect();
        let mut deep = DeepShard::new(start);
        install(&mut env, &deep, &pending);
        let witnesses: Vec<Vec<u8>> = pending
            .iter()
            .map(|nf| {
                let wit = deep.witness(nf);
                deep.insert(nf);
                wit
            })
            .collect();
        assert!(witnesses.iter().all(|w| w.len() == 1_036));
        let ix = fold_ix(&env, SHARD, &witnesses);
        let limit = CU_LIMIT_FOLD_NULLIFIERS * count as u32;
        let cu = send_with_limit(&mut env, &relayer, ix, limit).unwrap_or_else(|e| panic!("{count} folds in {limit} CU: {e}"));
        let shard = on_chain(&env, SHARD);
        assert_eq!((shard.next_idx, shard.root, shard.pending().len()), (start + count as u32, deep.root(), 0));
        fold_cu.push((start, count, cu));
    }

    // A claim that goes into the tree, and one that has to pass 31 waiting ones.
    let notes = notes_in_shard(&mut env, &alice, SHARD, 2);
    let mut claim_cu = Vec::new();
    for (note, waiting) in notes.iter().zip([0u8, 31]) {
        let exit = env.prove_exit(&alice, note, &dest);
        let deep = DeepShard::new((1 << 30) - 40);
        let pending: Vec<[u8; 32]> = (0..waiting).map(nf_at).collect();
        install(&mut env, &deep, &pending);
        let cu = env.send_exit(&exit, &deep.witness(&exit.nf)).unwrap();
        assert!(cu <= CU_LIMIT_SPEND_UNION.into());
        let shard = on_chain(&env, SHARD);
        assert_eq!(shard.pending().len(), if waiting == 0 { 0 } else { 32 });
        claim_cu.push((waiting, cu));
    }
    println!("[shards] 0x17 at depth 30 as (leaves before, witnesses, CU): {fold_cu:?}");
    println!("[shards] 0x04 in a shard of depth 30 as (waiting nullifiers, CU): {claim_cu:?}");
}
