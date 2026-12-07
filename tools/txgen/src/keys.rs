//! The wallets the generator acts as: the accounts of the devnet's genesis (their seeds are in the
//! generator's wallets file) and the test wallets it derives from its own seed.

use heartwood_crypto::transactions::public_key_of;
use heartwood_primitives::hash::sha256;
use heartwood_primitives::mldsa::MlDsaSeed;
use heartwood_primitives::{Address, AnyPublicKey, AnySecretKey};
use zeroize::Zeroizing;

/// The 32-byte seed of wallet `index` of `label` under the generator's seed text `seed`.
pub fn derived_seed(seed: &str, label: &str, index: u32) -> Zeroizing<[u8; 32]> {
    let mut preimage = b"heartwood txgen wallet\n".to_vec();
    preimage.extend_from_slice(seed.as_bytes());
    preimage.push(0);
    preimage.extend_from_slice(label.as_bytes());
    preimage.push(0);
    preimage.extend_from_slice(&index.to_be_bytes());
    Zeroizing::new(sha256(&preimage))
}

/// A key and the account it makes: the address is the hash of the public key.
pub struct Wallet {
    /// What the wallet is for, in output and in messages.
    pub label: String,
    /// The secret key, held as its seed.
    pub secret: AnySecretKey,
    /// The public key.
    pub public: AnyPublicKey,
    /// The address of the account the key makes.
    pub address: Address,
}

impl Wallet {
    /// The wallet of the 32-byte `seed`.
    pub fn from_seed(label: impl Into<String>, seed: [u8; 32]) -> Wallet {
        let secret = AnySecretKey::MlDsa65(MlDsaSeed::from_bytes(Zeroizing::new(seed)));
        let public = public_key_of(&secret);
        Wallet {
            label: label.into(),
            address: Address::from_public_key(&public),
            secret,
            public,
        }
    }

    /// The wallet `index` of `label` under the generator's seed text `seed`: the same text gives
    /// the same wallet on every machine.
    pub fn derived(seed: &str, label: &str, index: u32) -> Wallet {
        Wallet::from_seed(format!("{label}{index}"), *derived_seed(seed, label, index))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_derived_wallet_follows_its_seed_label_and_index() {
        let a = Wallet::derived("seed", "payer", 0);
        let again = Wallet::derived("seed", "payer", 0);
        assert_eq!(a.address, again.address);
        assert_eq!(a.label, "payer0");
        assert_ne!(a.address, Wallet::derived("seed", "payer", 1).address);
        assert_ne!(a.address, Wallet::derived("seed", "other", 0).address);
        assert_ne!(a.address, Wallet::derived("another", "payer", 0).address);
    }

    #[test]
    fn the_address_is_the_hash_of_the_public_key() {
        let wallet = Wallet::derived("seed", "payer", 3);
        assert_eq!(wallet.address, Address::from_public_key(&wallet.public));
    }
}
