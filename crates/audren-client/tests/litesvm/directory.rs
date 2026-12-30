//! The public address book (`0x06`): one entry per Solana address, whose keys never change.

use audren_client::trees::ParsedStealthDir;
use audren_core::{CU_LIMIT_REGISTER_STEALTH_DIR, KB_P, STEALTH_DIR_HDR, STEALTH_DIR_SIG_OFF, XWING_PK_LEN};

use super::*;

struct Entry {
    env: GuardEnv,
    owner: Keypair,
    address: Address,
}

impl Entry {
    fn new() -> Self {
        let mut env = sol_pool_env();
        let owner = Keypair::new();
        env.svm.airdrop(&owner.pubkey(), 5 * SOL).unwrap();
        let address = pda::stealth_dir_pda(&env.pid, &owner.pubkey()).0;
        Self { env, owner, address }
    }

    fn send(&mut self, ix: Instruction) -> Result<u64, String> {
        self.env.svm.expire_blockhash();
        send_ixs(&mut self.env.svm, &self.owner, &[], vec![ix])
    }

    fn bytes(&self) -> Vec<u8> {
        self.env.svm.get_account(&self.address).map_or_else(Vec::new, |a| a.data)
    }

    fn parsed(&self) -> ParsedStealthDir {
        ParsedStealthDir::parse(&self.bytes()).unwrap()
    }
}

#[test]
fn litesvm_directory_keys_are_final_and_only_their_signature_can_be_corrected() {
    let mut e = Entry::new();
    let (pid, me) = (e.env.pid, e.owner.pubkey());
    let [keys, others] = [[0x61; 32], [0x62; 32]].map(|s| AudrenWallet::from_seed(s).public_address());
    let right = register_dir_ix(&pid, &e.owner, &keys);
    let signature: [u8; 64] = right.data[right.data.len() - 64..].try_into().unwrap();

    // No builder hands this out. The program cannot check the signature, so a wrong one is stored.
    let mut wrong = right.clone();
    *wrong.data.last_mut().unwrap() ^= 1;
    let create_cu = e.send(wrong.clone()).expect("register");
    let stored = e.parsed();
    assert_eq!(stored.owner, me.to_bytes());
    let entry = stored.keys.expect("registered");
    assert_eq!((entry.owner_pk, entry.xwing_pk), (keys.owner_pk, keys.xwing_pk));
    assert_eq!(entry.signature[..], wrong.data[wrong.data.len() - 64..]);
    let check = |sig: &[u8; 64]| audren_client::directory::verify_directory_signature(&me, &pid, &CLUSTER, &key_id(&keys), sig);
    assert!(!check(&entry.signature), "no reader accepts it");

    // The entry must be writable, even though its keys stay.
    let mut read_only = right.clone();
    read_only.accounts[1].is_writable = false;
    assert_custom_err(e.send(read_only), 7101, "a read-only entry");
    let before = e.bytes();
    assert_eq!(before[STEALTH_DIR_SIG_OFF..STEALTH_DIR_HDR], wrong.data[wrong.data.len() - 64..]);

    let again_cu = e.send(right.clone()).expect("the same keys with the right signature");
    let after = e.bytes();
    assert_eq!(after[STEALTH_DIR_SIG_OFF..STEALTH_DIR_HDR], signature);
    assert!(check(&e.parsed().keys.unwrap().signature));
    assert_eq!(
        (&after[..STEALTH_DIR_SIG_OFF], &after[STEALTH_DIR_HDR..]), (&before[..STEALTH_DIR_SIG_OFF], &before[STEALTH_DIR_HDR..]),
        "nothing but the signature changed"
    );
    e.send(right.clone()).expect("a repetition changes nothing");
    assert_eq!(e.bytes(), after);

    // Other keys: both, and each half alone.
    let half = |owner_pk, xwing_pk| AudrenPublicAddress { owner_pk, xwing_pk };
    for keys in [others.clone(), half(others.owner_pk, keys.xwing_pk), half(keys.owner_pk, others.xwing_pk)] {
        let ix = register_dir_ix(&pid, &e.owner, &keys);
        assert_custom_err(e.send(ix), 7150, "other keys");
        assert_eq!(e.bytes(), after);
    }

    let revoke_cu = e.send(ix_revoke_stealth_dir(&pid, &me)).expect("revoke");
    let revoked = e.parsed();
    assert_eq!((revoked.owner, revoked.keys.is_none()), (me.to_bytes(), true));
    assert!(e.bytes()[STEALTH_DIR_SIG_OFF..].iter().all(|b| *b == 0), "nothing of the old keys stays");
    for ix in [right, register_dir_ix(&pid, &e.owner, &others)] {
        assert_custom_err(e.send(ix), 7150, "a revoked entry never takes keys again");
    }
    e.send(ix_revoke_stealth_dir(&pid, &me)).expect("revoking twice is harmless");

    for cu in [create_cu, again_cu, revoke_cu] {
        assert!(cu <= CU_LIMIT_REGISTER_STEALTH_DIR.into(), "{cu}");
    }
    println!("[directory] 0x06 CU: create={create_cu}, same keys={again_cu}, revoke={revoke_cu}");
}

#[test]
fn litesvm_directory_entries_belong_to_their_signer() {
    let mut e = Entry::new();
    let (pid, victim, mallory) = (e.env.pid, e.owner.insecure_clone(), Keypair::new());
    let keys = AudrenWallet::from_seed([0x63; 32]).public_address();
    let register = register_dir_ix(&pid, &victim, &keys);
    assert_custom_err(e.send(ix_revoke_stealth_dir(&pid, &victim.pubkey())), 7102, "there is nothing to revoke");
    e.env.svm.airdrop(&mallory.pubkey(), SOL).unwrap();

    // Before and after the victim has registered: somebody else can neither take the place nor clear it.
    for registered in [false, true] {
        let before = e.bytes();
        assert_eq!(before.is_empty(), !registered);
        for ix in [&register, &ix_revoke_stealth_dir(&pid, &victim.pubkey())] {
            let mut stolen = ix.clone();
            stolen.accounts[0].pubkey = mallory.pubkey();
            assert_custom_err(send_ixs(&mut e.env.svm, &mallory, &[], vec![stolen]), 7103, "somebody else's entry");
            let mut unsigned = ix.clone();
            unsigned.accounts[0].is_signer = false;
            let err = send_ixs(&mut e.env.svm, &mallory, &[], vec![unsigned]).unwrap_err();
            assert!(err.contains("MissingRequiredSignature"), "{err}");
            e.env.svm.expire_blockhash();
        }
        assert_eq!(e.bytes(), before);
        if !registered {
            // Someone paid SOL to the address first, which must not keep its owner from registering.
            e.env.svm.airdrop(&e.address, 1_000_000).unwrap();
            let cu = e.send(register.clone()).expect("register at an address that already holds SOL");
            assert!(cu <= CU_LIMIT_REGISTER_STEALTH_DIR.into(), "{cu}");
        }
    }
    assert!(e.parsed().keys.is_some());
}

/// The program stores only keys that a sender can encrypt to (the checks of FIPS 203), whatever builds the instruction.
#[test]
fn litesvm_directory_refuses_keys_nobody_can_pay_to() {
    let mut e = Entry::new();
    let keys = AudrenWallet::from_seed([0x64; 32]).public_address();
    let good = register_dir_ix(&e.env.pid, &e.owner, &keys);
    const OWNER_PK: usize = 3;
    const XWING: usize = OWNER_PK + 32;
    let with_coefficient = |idx: usize, val: u16| {
        let mut ix = good.clone();
        let b = XWING + idx / 2 * 3;
        let pair = &mut ix.data[b..b + 3];
        if idx.is_multiple_of(2) {
            pair[0] = val as u8;
            pair[1] = pair[1] & 0xF0 | (val >> 8) as u8;
        } else {
            pair[1] = pair[1] & 0x0F | (val << 4) as u8;
            pair[2] = (val >> 4) as u8;
        }
        ix
    };
    let with = |at: usize, bytes: &[u8]| {
        let mut ix = good.clone();
        ix.data[at..at + bytes.len()].copy_from_slice(bytes);
        ix
    };
    for (what, code, ix) in [
        ("an all-zero X-Wing key", 7110, with(XWING, &[0; XWING_PK_LEN])),
        ("coefficient 0 = q", 7110, with_coefficient(0, 3329)),
        ("coefficient 1 = q", 7110, with_coefficient(1, 3329)),
        ("coefficient 384 = 4095", 7110, with_coefficient(384, 4095)),
        ("coefficient 767 = q", 7110, with_coefficient(767, 3329)),
        ("an all-zero owner key", 7110, with(OWNER_PK, &[0; 32])),
        ("an owner key limb that is not reduced", 8102, with(OWNER_PK, &KB_P.to_le_bytes())),
        ("an unknown kind of key", 7101, with(1, &[2])),
    ] {
        assert_custom_err(e.send(ix), code, what);
        assert!(e.bytes().is_empty(), "{what}");
    }
    for len in [good.data.len() - 1, good.data.len() + 1, 3] {
        let mut ix = good.clone();
        ix.data.resize(len, 0);
        assert_custom_err(e.send(ix), 7101, "a wrong length");
    }
    let mut long_revoke = ix_revoke_stealth_dir(&e.env.pid, &e.owner.pubkey());
    long_revoke.data.push(0);
    assert_custom_err(e.send(long_revoke), 7101, "a revoke with trailing data");
    // The largest allowed coefficient.
    e.send(with_coefficient(767, 3328)).expect("q - 1 is a valid coefficient");
}
