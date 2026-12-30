//! Receiving directory: from a Solana address or an Audren address to the two keys a payment is made to.
//!
//! The directory is on chain, but an RPC may answer anything. So keys are used only after a check the RPC cannot fake: the
//! signature of the Solana wallet for a Solana address, the key id inside an `aud1…` address, or no lookup at all for
//! `audpq1…`, which holds both keys.

use audren_core::{HRP_FVK, HRP_IVK, SYSTEM_PROGRAM_ID};
use audren_prover::{
    address::{decode_compact_address, decode_full_address},
    derive_key_id, digest_from_bytes, digest_to_bytes, AudrenPublicAddress,
};
use ed25519_dalek::{Signature, VerifyingKey};
use solana_address::Address;

use crate::pda::stealth_dir_pda;
use crate::trees::ParsedStealthDir;

/// `key_id` of a wallet's two receiving keys.
pub fn key_id(keys: &AudrenPublicAddress) -> [u8; 32] {
    derive_key_id(&digest_to_bytes(&keys.owner_pk), &keys.xwing_pk)
}

/// The text a Solana wallet signs to register its receiving keys. Sign its UTF-8 bytes with the wallet's "sign message", and
/// pass the 64-byte signature to [`crate::ix::ix_register_stealth_dir`], which refuses a wrong one.
///
/// `cluster_id` comes from [`crate::pda::cluster_id`].
pub fn directory_text(owner: &Address, program_id: &Address, cluster_id: &[u8; 32], key_id: &[u8; 32]) -> String {
    let network = Address::new_from_array(*cluster_id);
    let key_id: String = key_id.iter().map(|b| format!("{b:02x}")).collect();
    format!("Audren receiving keys\nSolana address: {owner}\nProgram: {program_id}\nNetwork: {network}\nKey ID: {key_id}")
}

/// Whether `signature` is the one of the Solana wallet `owner` over exactly these keys, this program and this cluster.
/// Strict Ed25519: a weak or malformed key or signature never verifies.
pub fn verify_directory_signature(
    owner: &Address,
    program_id: &Address,
    cluster_id: &[u8; 32],
    key_id: &[u8; 32],
    signature: &[u8; 64],
) -> bool {
    let text = directory_text(owner, program_id, cluster_id, key_id);
    VerifyingKey::from_bytes(owner.as_array())
        .is_ok_and(|key| key.verify_strict(text.as_bytes(), &Signature::from_bytes(signature)).is_ok())
}

/// Why somebody cannot be paid privately. Never pay to keys from an entry that was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DirectoryError {
    /// The text is neither a Solana address nor an Audren address.
    NotAnAddress,
    /// The text is a viewing key (`audfvk1…`, `audivk1…`).
    ViewingKey,
    /// The Solana address has no receiving keys.
    NotRegistered,
    /// The owner switched the entry off for good.
    Revoked,
    /// The RPC answered with keys that are not the recipient's.
    KeysNotGenuine,
}

impl std::fmt::Display for DirectoryError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::NotAnAddress => {
                "This is not a Solana address or an Audren address (aud1… or audpq1…). Check that no character is missing or wrong."
            }
            Self::ViewingKey => {
                "This is a viewing key, not an address. Ask the recipient for their address (aud1… or audpq1…)."
            }
            Self::NotRegistered => {
                "The recipient has not switched on private payments. Ask them to register in Audren, or for their long address (audpq1…)."
            }
            Self::Revoked => {
                "The recipient switched private payments off for good. Ask them for an address of another wallet."
            }
            Self::KeysNotGenuine => {
                "The RPC returned receiving keys that are not the recipient's. Do not pay. Try another RPC, or ask the recipient for their long address (audpq1…)."
            }
        })
    }
}

impl std::error::Error for DirectoryError {}

/// Whom to pay, as typed or scanned.
///
/// ```ignore
/// let to = Recipient::parse(text)?;
/// let entry = match to.directory_entry(&program_id) {
///     Some(address) => rpc.get_account(&address)?,
///     None => None,
/// };
/// let keys = to.keys(entry.as_ref().map(|a| (&a.owner, &a.data[..])), &program_id, &cluster_id)?;
/// ```
#[derive(Clone, Debug)]
pub enum Recipient {
    /// A Solana address: its directory entry must carry the signature of that wallet.
    Solana(Address),
    /// `aud1…`: the directory entry of `solana_owner` must hold the keys that `key_id` names.
    Compact { key_id: [u8; 32], solana_owner: Address },
    /// `audpq1…`: holds both keys.
    Full(Box<AudrenPublicAddress>),
}

impl Recipient {
    pub fn parse(text: &str) -> Result<Self, DirectoryError> {
        let text = text.trim();
        if let Some((owner_pk, xwing_pk)) = decode_full_address(text) {
            let owner_pk = digest_from_bytes(&owner_pk).map_err(|_| DirectoryError::NotAnAddress)?;
            return Ok(Self::Full(Box::new(AudrenPublicAddress { owner_pk, xwing_pk })));
        }
        if let Some((key_id, solana_owner)) = decode_compact_address(text) {
            return Ok(Self::Compact { key_id, solana_owner: Address::new_from_array(solana_owner) });
        }
        let is_key = |hrp: &str| text.to_ascii_lowercase().strip_prefix(hrp).is_some_and(|rest| rest.starts_with('1'));
        if is_key(HRP_FVK) || is_key(HRP_IVK) {
            return Err(DirectoryError::ViewingKey);
        }
        text.parse().map(Self::Solana).map_err(|_| DirectoryError::NotAnAddress)
    }

    fn solana_owner(&self) -> Option<&Address> {
        match self {
            Self::Solana(owner) | Self::Compact { solana_owner: owner, .. } => Some(owner),
            Self::Full(_) => None,
        }
    }

    /// The account to read before [`Self::keys`]. `None`: nothing to read.
    pub fn directory_entry(&self, program_id: &Address) -> Option<Address> {
        self.solana_owner().map(|owner| stealth_dir_pda(program_id, owner).0)
    }

    /// The recipient's verified receiving keys. `entry` is the owner and the data of the account at
    /// [`Self::directory_entry`], and `None` when there is no such account.
    pub fn keys(
        &self,
        entry: Option<(&Address, &[u8])>,
        program_id: &Address,
        cluster_id: &[u8; 32],
    ) -> Result<AudrenPublicAddress, DirectoryError> {
        let owner = match self {
            Self::Full(keys) => return Ok((**keys).clone()),
            Self::Solana(owner) | Self::Compact { solana_owner: owner, .. } => owner,
        };
        // Anybody can send lamports to the address of an entry that does not exist yet. That makes no entry.
        let holds_only_lamports = |(owner, data): &(&Address, &[u8])| data.is_empty() && owner.as_array() == &SYSTEM_PROGRAM_ID;
        let (account_owner, data) = entry.filter(|e| !holds_only_lamports(e)).ok_or(DirectoryError::NotRegistered)?;
        if account_owner != program_id {
            return Err(DirectoryError::KeysNotGenuine);
        }
        let entry = ParsedStealthDir::parse(data).map_err(|_| DirectoryError::KeysNotGenuine)?;
        if entry.owner != owner.to_bytes() {
            return Err(DirectoryError::KeysNotGenuine);
        }
        let listed = entry.keys.ok_or(DirectoryError::Revoked)?;
        let keys = AudrenPublicAddress { owner_pk: listed.owner_pk, xwing_pk: listed.xwing_pk };
        let listed_id = key_id(&keys);
        let genuine = match self {
            Self::Compact { key_id, .. } => *key_id == listed_id,
            _ => verify_directory_signature(owner, program_id, cluster_id, &listed_id, &listed.signature),
        };
        genuine.then_some(keys).ok_or(DirectoryError::KeysNotGenuine)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use audren_core::{
        CLUSTER_ID_DEVNET, CLUSTER_ID_MAINNET, DEFAULT_PROGRAM_ID, DIR_REVOKED, KEM_MODE_XWING, MAGIC_DIR,
        STEALTH_DIR_HDR, STEALTH_DIR_SIG_OFF, STEALTH_DIR_SIZE,
    };
    use ed25519_dalek::{Signer, SigningKey};

    use crate::AudrenWallet;

    const PID: Address = Address::new_from_array(DEFAULT_PROGRAM_ID);

    fn entry(owner: &Address, keys: &AudrenPublicAddress, signature: &[u8; 64]) -> Vec<u8> {
        let mut d = vec![0u8; STEALTH_DIR_SIZE];
        d[0..8].copy_from_slice(&MAGIC_DIR);
        d[8..40].copy_from_slice(owner.as_array());
        d[40..72].copy_from_slice(&digest_to_bytes(&keys.owner_pk));
        d[72] = KEM_MODE_XWING;
        d[73] = 255;
        d[STEALTH_DIR_SIG_OFF..STEALTH_DIR_SIG_OFF + 64].copy_from_slice(signature);
        d[STEALTH_DIR_HDR..].copy_from_slice(&keys.xwing_pk);
        d
    }

    #[test]
    fn the_signed_text_is_exactly_the_documented_one() {
        let text = directory_text(&PID, &PID, &CLUSTER_ID_MAINNET, &[0xAB; 32]);
        assert_eq!(
            text,
            "Audren receiving keys\n\
             Solana address: AUDReapbi3T33idXqbFxdYTPrZ2sgoVq2RvZ9R5Gk4Nt\n\
             Program: AUDReapbi3T33idXqbFxdYTPrZ2sgoVq2RvZ9R5Gk4Nt\n\
             Network: 5eykt4UsFv8P8NJdTREpY1vzqKqZKvdpKuc147dw2N9d\n\
             Key ID: abababababababababababababababababababababababababababababababab"
        );
    }

    #[test]
    fn a_solana_address_is_paid_only_to_keys_its_wallet_signed() {
        let signer = SigningKey::from_bytes(&[7; 32]);
        let owner = Address::new_from_array(signer.verifying_key().to_bytes());
        let bob = AudrenWallet::from_seed([0x92; 32]).public_address();
        let mallory = AudrenWallet::from_seed([0x66; 32]).public_address();
        let sign = |keys, program: &Address, cluster| {
            signer.sign(directory_text(&owner, program, cluster, &key_id(keys)).as_bytes()).to_bytes()
        };
        let genuine = sign(&bob, &PID, &CLUSTER_ID_DEVNET);
        let to = Recipient::parse(&format!(" {owner}\n")).unwrap();
        assert_eq!(to.directory_entry(&PID), Some(stealth_dir_pda(&PID, &owner).0));
        let keys = |data: &[u8]| to.keys(Some((&PID, data)), &PID, &CLUSTER_ID_DEVNET).map(|k| key_id(&k));

        assert_eq!(keys(&entry(&owner, &bob, &genuine)), Ok(key_id(&bob)));
        // Other keys, or a signature for another program, another cluster or by nobody.
        let elsewhere = Address::new_from_array([3; 32]);
        for forged in [
            entry(&owner, &mallory, &genuine),
            entry(&owner, &bob, &sign(&bob, &elsewhere, &CLUSTER_ID_DEVNET)),
            entry(&owner, &bob, &sign(&bob, &PID, &CLUSTER_ID_MAINNET)),
            entry(&owner, &bob, &[0; 64]),
            entry(&elsewhere, &bob, &genuine),
            entry(&owner, &bob, &genuine)[..STEALTH_DIR_SIZE - 1].to_vec(),
            Vec::new(),
        ] {
            assert_eq!(keys(&forged), Err(DirectoryError::KeysNotGenuine));
        }
        let good = entry(&owner, &bob, &genuine);
        assert_eq!(
            to.keys(Some((&elsewhere, &good)), &PID, &CLUSTER_ID_DEVNET).err(),
            Some(DirectoryError::KeysNotGenuine),
            "an account of another program"
        );
        let system = Address::new_from_array(SYSTEM_PROGRAM_ID);
        for no_entry in [None, Some((&system, &[][..]))] {
            assert_eq!(to.keys(no_entry, &PID, &CLUSTER_ID_DEVNET).err(), Some(DirectoryError::NotRegistered));
        }
        let mut revoked = vec![0u8; STEALTH_DIR_SIZE];
        revoked[..40].copy_from_slice(&good[..40]);
        revoked[72] = DIR_REVOKED;
        assert_eq!(keys(&revoked), Err(DirectoryError::Revoked));
    }

    /// The point of small order for which a non-strict verifier accepts one signature under many messages.
    #[test]
    fn a_weak_key_signs_nothing() {
        let mut identity = [0u8; 32];
        identity[0] = 1;
        let mut signature = [0u8; 64];
        signature[0] = 1;
        assert!(!verify_directory_signature(
            &Address::new_from_array(identity),
            &PID,
            &CLUSTER_ID_DEVNET,
            &[1; 32],
            &signature
        ));
    }

    #[test]
    fn an_audren_address_names_its_keys_itself() {
        let bob = AudrenWallet::from_seed([0x92; 32]);
        let mallory = AudrenWallet::from_seed([0x66; 32]).public_address();
        let owner = Address::new_from_array([5; 32]);

        // `aud1…` needs no signature: it commits to both keys.
        let to = Recipient::parse(&bob.compact_address(owner.as_array())).unwrap();
        assert_eq!(to.directory_entry(&PID), Some(stealth_dir_pda(&PID, &owner).0));
        let keys = |k: &AudrenPublicAddress| to.keys(Some((&PID, &entry(&owner, k, &[0; 64]))), &PID, &CLUSTER_ID_DEVNET).map(|k| key_id(&k));
        assert_eq!(keys(&bob.public_address()), Ok(key_id(&bob.public_address())));
        assert_eq!(keys(&mallory), Err(DirectoryError::KeysNotGenuine));
        let mixed = AudrenPublicAddress { owner_pk: bob.owner_pk(), xwing_pk: mallory.xwing_pk };
        assert_eq!(keys(&mixed), Err(DirectoryError::KeysNotGenuine));

        // `audpq1…` needs no lookup.
        let to = Recipient::parse(&bob.full_address()).unwrap();
        assert_eq!(to.directory_entry(&PID), None);
        let found = to.keys(None, &PID, &CLUSTER_ID_DEVNET).unwrap();
        assert_eq!(key_id(&found), key_id(&bob.public_address()));
    }

    #[test]
    fn text_that_is_no_address_is_refused_with_the_reason() {
        let ivk = AudrenWallet::from_seed([0x92; 32]).ivk_bech32();
        assert_eq!(Recipient::parse(&ivk).err(), Some(DirectoryError::ViewingKey));
        assert_eq!(Recipient::parse("audfvk1qq").err(), Some(DirectoryError::ViewingKey));
        for text in ["", "aud1qqqq", "AUDReapbi3T33idXqbFxdYTPrZ2sgoVq2RvZ9R5Gk4N0", "bob.sol"] {
            assert_eq!(Recipient::parse(text).err(), Some(DirectoryError::NotAnAddress), "{text}");
        }
    }

    #[test]
    fn a_cluster_goes_by_name_or_genesis_hash() {
        use crate::pda::cluster_id;
        assert_eq!(cluster_id(" Mainnet-Beta "), Ok(CLUSTER_ID_MAINNET));
        assert_eq!(cluster_id("devnet"), Ok(CLUSTER_ID_DEVNET));
        assert_eq!(cluster_id("EtWTRABZaYq6iMfeYKouRu166VU2xqa1wcaWoxPkrZBG"), Ok(CLUSTER_ID_DEVNET));
        for unknown in ["", "localnet", "testnet", "11111111111111111111111111111111"] {
            assert!(cluster_id(unknown).is_err(), "{unknown}");
        }
    }
}
