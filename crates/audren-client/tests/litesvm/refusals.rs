//! What a deposit (`0x03`), a directory entry (`0x06`) and the page instructions (`0x07`, `0x08`, `0x0B`) refuse, whatever built the instruction. Every row
//! changes one thing in an instruction, or in an account, that is otherwise accepted.

use audren_core::{COMPACT_MEMO_CAP, CT_PAGE_CAP, CT_REC_TOTAL, DEP_FLAG_HAS_XWING};

use super::*;

const PLAIN: Address = Address::new_from_array([0xB1; 32]);
const MIN_1000: Address = Address::new_from_array([0xB2; 32]);
const SPL: Address = Address::new_from_array(SPL_TOKEN_PROGRAM_ID);
const FOREIGN: Address = Address::new_from_array([0xB9; 32]);

// Accounts of `0x03`. A token deposit has four more before the pages.
const POOL: usize = 1;
const HIST: usize = 2;
const CFG: usize = 3;
const VAULT: usize = 4;
const VAULT_AUTH: usize = 5;
const SYSTEM: usize = 6;
const SOL_LEAF: usize = 7;
const TOKEN_LEAF: usize = 11;

struct Deposits {
    env: GuardEnv,
    depositor: Keypair,
    owner: AudrenWallet,
}

impl Deposits {
    fn new() -> Self {
        let mut env = sol_pool_env();
        let (pid, me) = (env.pid, env.relayer.pubkey());
        let depositor = Keypair::new();
        env.svm.airdrop(&depositor.pubkey(), 50 * SOL).unwrap();
        let mut setup = vec![ix_init_leaf_page(&pid, &me, 0, 1)];
        for page in [0, 1] {
            setup.push(ix_init_compact_memo_page(&pid, &me, 0, page));
            setup.push(ix_init_ciphertext_page(&pid, &me, 0, page));
        }
        for (mint, min) in [(PLAIN, 1), (MIN_1000, 1_000)] {
            create_spl_mint(&mut env.svm, mint, 6, None);
            create_token_account(&mut env.svm, Self::ata(&mint), SPL, mint, depositor.pubkey(), 1_000_000, false);
            setup.push(ix_register_asset_vault(&pid, &me, 0, ASSET_SPL_TOKEN, token(&mint, 6), Some(&SPL), false, true, min, 0, 0, 0, 0, None).unwrap());
        }
        for ix in setup {
            send_ixs(&mut env.svm, &env.relayer, &[], vec![ix]).expect("setup");
        }
        Self { env, depositor, owner: AudrenWallet::from_seed([0xB5; 32]) }
    }

    fn ata(mint: &Address) -> Address {
        Address::new_from_array(sha256_slices(&[b"token account of", mint.as_ref()]))
    }

    /// A deposit of 5,000 units with a self-backup or a mail, of SOL or of the token `mint`.
    fn build(&self, mint: Option<Address>, backup: bool, mail: bool) -> Instruction {
        let (kind, asset) = mint.map_or((ASSET_NATIVE_SOL, AssetRef::NATIVE_SOL), |m| (ASSET_SPL_TOKEN, token(&m, 6)));
        let (rho, _, tag, sb55) = self.owner.seal_self_backup(5_000, asset.id(), [7; 12]).unwrap();
        ix_deposit_masp(
            &self.env.pid, &self.depositor.pubkey(), 0, kind, asset, mint.map(|_| &SPL), mint.map(|m| Self::ata(&m)).as_ref(),
            5_000, &self.owner.owner_pk(), &rho, 0,
            backup.then_some((tag, sb55, 0)), mail.then_some(([0x5A; 1_166], 0)), None,
        )
        .unwrap()
    }

    fn defi(&self) -> Instruction {
        let one_time = self.owner.derive_defi_ephemeral([0xB6; 12]).unwrap();
        ix_deposit_masp_defi_dst(
            &self.env.pid, &self.depositor.pubkey(), 0, ASSET_NATIVE_SOL, AssetRef::NATIVE_SOL, None, None, 5_000,
            &one_time.ephem_pk, &one_time.dst_rho, 0, one_time.defi_nonce, one_time.view_tag_dst, one_time.mask_dst, 0, None, None,
        )
        .unwrap()
    }

    fn send(&mut self, ix: Instruction) -> Result<u64, String> {
        self.env.svm.expire_blockhash();
        let signs = ix.accounts.iter().any(|a| a.pubkey == self.depositor.pubkey() && a.is_signer);
        let signers: &[&Keypair] = if signs { &[&self.depositor] } else { &[] };
        send_ixs(&mut self.env.svm, &self.env.relayer, signers, vec![ix])
    }

    /// Sends `ix` while `address` is as `change` makes it, and puts the account back.
    fn send_with(&mut self, ix: &Instruction, address: Address, change: &dyn Fn(&mut Account)) -> Result<u64, String> {
        let before = self.env.svm.get_account(&address).expect("an account to change");
        let mut changed = before.clone();
        change(&mut changed);
        self.env.svm.set_account(address, changed).unwrap();
        let result = self.send(ix.clone());
        self.env.svm.set_account(address, before).unwrap();
        result
    }
}

type Change = Box<dyn Fn(&mut Instruction)>;
type AccountChange = Box<dyn Fn(&mut Account)>;

fn at(index: usize, change: fn(&mut AccountMeta)) -> Change {
    Box::new(move |ix| change(&mut ix.accounts[index]))
}

fn u16_at(offset: usize, value: usize) -> AccountChange {
    Box::new(move |a| a.data[offset..offset + 2].copy_from_slice(&(value as u16).to_le_bytes()))
}

#[test]
fn litesvm_deposit_refuses_malformed_data_and_wrong_accounts() {
    let mut d = Deposits::new();
    let sol = d.build(None, false, false);
    let backup = d.build(None, true, false);
    let mail = d.build(None, false, true);
    let both = d.build(None, true, true);
    let defi = d.defi();
    let tokens = d.build(Some(PLAIN), true, true);
    let few = d.build(Some(MIN_1000), false, false);
    let other_vault = tokens.accounts[VAULT].pubkey;
    let read_only: fn(&mut AccountMeta) = |a| a.is_writable = false;

    let cases: Vec<(&str, &Instruction, u32, Change)> = vec![
        ("no data behind the tag", &sol, 7101, Box::new(|ix| ix.data.truncate(1))),
        ("a header one byte short", &sol, 7101, Box::new(|ix| ix.data.truncate(73))),
        ("no leaf page", &sol, 7101, Box::new(|ix| ix.accounts.truncate(SOL_LEAF))),
        ("another program for the System program", &sol, 7102, at(SYSTEM, |a| a.pubkey = SPL)),
        ("an unknown flag", &sol, 7101, Box::new(|ix| ix.data[1] = 8)),
        ("a backup and a swap memo at once", &backup, 7101, Box::new(|ix| {
            // Long enough for both, so that nothing but the flags is wrong.
            ix.data[1] |= DEP_FLAG_HAS_DEFI_DST;
            ix.data.extend([1; 31]);
        })),
        ("no amount", &tokens, 7111, Box::new(|ix| ix.data[2..10].fill(0))),
        ("less than the minimum of the vault", &few, 7111, Box::new(|ix| ix.data[2..10].copy_from_slice(&999u64.to_le_bytes()))),
        ("no owner key", &sol, 7110, Box::new(|ix| ix.data[10..42].fill(0))),
        ("no rho", &sol, 7110, Box::new(|ix| ix.data[42..74].fill(0))),
        ("a backup that is cut off", &backup, 7101, Box::new(|ix| ix.data.truncate(74 + 57))),
        ("a swap memo that is cut off", &defi, 7101, Box::new(|ix| ix.data.truncate(74 + 30))),
        ("a mail that is cut off", &mail, 7101, Box::new(|ix| ix.data.truncate(74 + 1_165))),
        ("a trailing byte", &sol, 7101, Box::new(|ix| ix.data.push(0))),
        ("a backup nobody announced", &backup, 7101, Box::new(|ix| ix.data[1] = 0)),
        ("a mail nobody announced", &both, 7101, Box::new(|ix| ix.data[1] ^= DEP_FLAG_HAS_XWING)),
        ("a pool of another program", &sol, 7102, at(POOL, |a| a.pubkey = SPL)),
        ("a root history of another program", &sol, 7102, at(HIST, |a| a.pubkey = SPL)),
        ("the history in place of the pool", &sol, 7104, Box::new(|ix| ix.accounts[POOL].pubkey = ix.accounts[HIST].pubkey)),
        ("the pool in place of the history", &sol, 7103, Box::new(|ix| ix.accounts[HIST].pubkey = ix.accounts[POOL].pubkey)),
        ("the pool in place of the config", &sol, 7104, Box::new(|ix| ix.accounts[CFG].pubkey = ix.accounts[POOL].pubkey)),
        ("a read-only config that has to count a backup", &backup, 7101, at(CFG, read_only)),
        ("a read-only config that has to count a mail", &mail, 7101, at(CFG, read_only)),
        ("a read-only vault", &sol, 7101, at(VAULT, read_only)),
        ("the vault of another asset", &sol, 7103, Box::new(move |ix| ix.accounts[VAULT].pubkey = other_vault)),
        ("another vault authority", &sol, 7103, at(VAULT_AUTH, |a| a.pubkey = FOREIGN)),
        ("a read-only leaf page", &sol, 7134, at(SOL_LEAF, read_only)),
        ("the leaf page after the active one", &sol, 7134, Box::new(|ix| ix.accounts[SOL_LEAF].pubkey = pda::leaf_page_pda(&ix.program_id, 0, 1).0)),
        ("no memo page for the backup", &backup, 7101, Box::new(|ix| ix.accounts.truncate(SOL_LEAF + 1))),
        ("a read-only memo page for the backup", &backup, 7101, at(SOL_LEAF + 1, read_only)),
        ("no memo page for the swap memo", &defi, 7101, Box::new(|ix| ix.accounts.truncate(SOL_LEAF + 1))),
        ("a read-only memo page for the swap memo", &defi, 7101, at(SOL_LEAF + 1, read_only)),
        ("no page for the mail", &mail, 7101, Box::new(|ix| ix.accounts.truncate(SOL_LEAF + 1))),
        ("a read-only page for the mail", &mail, 7101, at(SOL_LEAF + 1, read_only)),
        ("a memo page of another program", &backup, 7101, at(SOL_LEAF + 1, |a| a.pubkey = FOREIGN)),
        ("a mail page of another program", &mail, 7101, at(SOL_LEAF + 1, |a| a.pubkey = FOREIGN)),
        ("the memo page after the active one", &backup, 7142, Box::new(|ix| ix.accounts[SOL_LEAF + 1].pubkey = pda::memo_page_pda(&ix.program_id, 0, 1).0)),
        ("the mail page after the active one", &mail, 7142, Box::new(|ix| ix.accounts[SOL_LEAF + 1].pubkey = pda::ct_page_pda(&ix.program_id, 0, 1).0)),
        ("the mail page in place of the memo page", &both, 7104, Box::new(|ix| ix.accounts.swap(SOL_LEAF + 1, SOL_LEAF + 2))),
        ("a token deposit without its token accounts", &tokens, 7101, Box::new(|ix| ix.accounts.truncate(TOKEN_LEAF))),
        ("another token account for the vault's", &tokens, 7119, Box::new(|ix| ix.accounts[8].pubkey = ix.accounts[7].pubkey)),
        ("another mint", &tokens, 7119, at(9, |a| a.pubkey = MIN_1000)),
        ("another token program", &tokens, 7119, at(10, |a| a.pubkey = Address::new_from_array(TOKEN_2022_PROGRAM_ID))),
    ];
    for (what, good, code, change) in &cases {
        let mut ix = (*good).clone();
        change(&mut ix);
        assert_custom_err(d.send(ix), *code, what);
    }

    let mut unsigned = sol.clone();
    unsigned.accounts[0].is_signer = false;
    let refused = d.send(unsigned).unwrap_err();
    assert!(refused.contains("MissingRequiredSignature"), "{refused}");

    for good in [sol, backup, mail, both, defi, tokens, few] {
        d.send(good).expect("the untouched instruction");
    }
}

#[test]
fn litesvm_deposit_refuses_pool_accounts_and_pages_in_a_state_they_never_have() {
    let mut d = Deposits::new();
    let pid = d.env.pid;
    let (pool, hist, cfg) = (pda::masp_pool_pda(&pid, 0).0, pda::root_hist_pda(&pid, 0).0, pda::pool_config_pda(&pid, 0).0);
    let (memo, ct) = (pda::memo_page_pda(&pid, 0, 0).0, pda::ct_page_pda(&pid, 0, 0).0);
    let both = d.build(None, true, true);
    let magic = || -> AccountChange { Box::new(|a| a.data[0] ^= 1) };
    let one_byte_more = || -> AccountChange { Box::new(|a| a.data.push(0)) };
    let foreign = || -> AccountChange { Box::new(|a| a.owner = FOREIGN) };
    let other_epoch = || -> AccountChange { Box::new(|a| a.data[8] = 1) };

    let cases: Vec<(&str, Address, u32, AccountChange)> = vec![
        ("a pool that another program owns", pool, 7102, foreign()),
        ("a history that another program owns", hist, 7102, foreign()),
        ("a pool with another magic", pool, 7104, magic()),
        ("a pool of another size", pool, 7104, one_byte_more()),
        ("a config that another program owns", cfg, 7102, foreign()),
        ("a config with another magic", cfg, 7104, magic()),
        ("a config of another epoch", cfg, 7133, other_epoch()),
        ("a memo page with another magic", memo, 7104, magic()),
        ("a memo page of another size", memo, 7104, one_byte_more()),
        ("a memo page of another epoch", memo, 7104, other_epoch()),
        ("a memo page that is full", memo, 7126, u16_at(16, COMPACT_MEMO_CAP)),
        ("a memo page with entries the config does not know", memo, 7142, u16_at(16, 5)),
        ("a mail page with another magic", ct, 7104, magic()),
        ("a mail page of another size", ct, 7104, one_byte_more()),
        ("a mail page of another epoch", ct, 7104, other_epoch()),
        ("a mail page whose end is before its first mail", ct, 7126, u16_at(16, CT_PAGE_HDR - 1)),
        ("a mail page whose end leaves no room", ct, 7126, u16_at(16, CT_PAGE_HDR + CT_PAGE_CAP * CT_REC_TOTAL)),
        ("a mail page whose count and end differ", ct, 7142, u16_at(16, CT_PAGE_HDR + 1)),
        ("a mail page with mails the config does not know", ct, 7142, Box::new(|a| {
            a.data[16..18].copy_from_slice(&((CT_PAGE_HDR + CT_REC_TOTAL) as u16).to_le_bytes());
            a.data[18] = 1;
        })),
    ];
    for (what, address, code, change) in &cases {
        assert_custom_err(d.send_with(&both, *address, change), *code, what);
    }
    d.send(both).expect("the untouched accounts");
}

#[test]
fn litesvm_page_instructions_refuse_what_is_not_the_next_page() {
    let mut d = Deposits::new();
    let (pid, me) = (d.env.pid, d.depositor.pubkey());
    type Build = fn(&Address, &Address, u32, u32) -> Instruction;
    // Builder, index of the page account, error of a page in a wrong state, and whether the pages are bounded by the config.
    let kinds: [(&str, Build, usize, u32, bool); 3] = [
        ("mail page", ix_init_ciphertext_page, 2, 7104, true),
        ("memo page", ix_init_compact_memo_page, 2, 7104, true),
        ("leaf page", ix_init_leaf_page, 1, 7134, false),
    ];
    for (what, build, page_at, bad_state, bounded) in kinds {
        let good = build(&pid, &me, 0, 2);
        let system_at = page_at + 1;
        let cases: Vec<(&str, u32, Change)> = vec![
            ("cut off", 7101, Box::new(|ix| {
                ix.data.pop();
            })),
            ("one trailing byte", 7101, Box::new(|ix| ix.data.push(0))),
            ("an account missing", 7101, Box::new(|ix| {
                ix.accounts.pop();
            })),
            ("another program for the System program", 7102, at(system_at, |a| a.pubkey = SPL)),
            ("another address", 7103, at(page_at, |a| a.pubkey = FOREIGN)),
            ("another bump", 7103, Box::new(|ix| ix.data[9] ^= 1)),
        ];
        for (how, code, change) in &cases {
            let mut ix = good.clone();
            change(&mut ix);
            assert_custom_err(d.send(ix), *code, &format!("{what}: {how}"));
        }
        let mut unsigned = good.clone();
        unsigned.accounts[0].is_signer = false;
        let refused = d.send(unsigned).unwrap_err();
        assert!(refused.contains("MissingRequiredSignature"), "{what}: {refused}");
        if bounded {
            assert_custom_err(d.send(build(&pid, &me, 0, 3)), 7142, &format!("{what}: three after the active one"));
            let mut other_config = good.clone();
            other_config.accounts[1].pubkey = pda::masp_pool_pda(&pid, 0).0;
            assert_custom_err(d.send(other_config), 7104, &format!("{what}: no config"));
        }

        d.send(good.clone()).expect("the page two after the active one");
        let page = good.accounts[page_at].pubkey;
        let created = d.env.svm.get_account(&page).unwrap();
        d.send(good.clone()).expect("a repetition");
        assert_eq!(d.env.svm.get_account(&page).unwrap(), created, "{what}: a repetition changes nothing");
        for (how, change) in [
            ("another magic", Box::new(|a: &mut Account| a.data[0] ^= 1) as AccountChange),
            ("another epoch", Box::new(|a: &mut Account| a.data[8] = 1)),
            ("another number", Box::new(|a: &mut Account| a.data[12] = 9)),
            ("another size", Box::new(|a: &mut Account| a.data.push(0))),
        ] {
            assert_custom_err(d.send_with(&good, page, &change), bad_state, &format!("{what}: {how}"));
        }
    }
}

#[test]
fn litesvm_directory_refuses_malformed_data_and_an_entry_in_a_state_it_never_has() {
    let mut d = Deposits::new();
    let register = register_dir_ix(&d.env.pid, &d.depositor, &d.owner.public_address());
    let revoke = ix_revoke_stealth_dir(&d.env.pid, &d.depositor.pubkey());
    d.send(register.clone()).expect("register");

    let cases: Vec<(&str, &Instruction, u32, Change)> = vec![
        ("no bump", &revoke, 7101, Box::new(|ix| ix.data.truncate(2))),
        ("no System program", &revoke, 7101, Box::new(|ix| ix.accounts.truncate(2))),
        ("another program for the System program", &revoke, 7102, at(2, |a| a.pubkey = SPL)),
        ("another bump", &revoke, 7103, Box::new(|ix| ix.data[2] ^= 1)),
        ("a trailing byte when revoking", &revoke, 7101, Box::new(|ix| ix.data.push(0))),
        ("a trailing byte when registering", &register, 7101, Box::new(|ix| ix.data.push(0))),
        ("a key type that does not exist", &register, 7101, Box::new(|ix| ix.data[1] = 2)),
        ("a read-only entry", &revoke, 7101, at(1, |a| a.is_writable = false)),
    ];
    for (what, good, code, change) in &cases {
        let mut ix = (*good).clone();
        change(&mut ix);
        assert_custom_err(d.send(ix), *code, what);
    }
    let entry = revoke.accounts[1].pubkey;
    for (how, change) in [
        ("another magic", Box::new(|a: &mut Account| a.data[0] ^= 1) as AccountChange),
        ("another size", Box::new(|a: &mut Account| a.data.push(0))),
    ] {
        for (what, ix) in [("register", &register), ("revoke", &revoke)] {
            assert_custom_err(d.send_with(ix, entry, &change), 7104, &format!("{what}: {how}"));
        }
    }
    d.send(register).expect("the same keys again");
    d.send(revoke).expect("revoke");
}
