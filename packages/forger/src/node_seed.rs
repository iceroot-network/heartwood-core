//! The seed of a relay's node key in locked memory.
//!
//! The relay opens its node key from an encrypted key file and keeps the seed for as long as it
//! runs, because the TLS handshake of every connection signs with it. [`LockedSeed`] keeps the
//! 32 bytes in pages of their own, locked out of swap where the platform allows and overwritten
//! when dropped (the buffer of `heartwood-memlock`, which the consensus seeds of the forger use
//! too), and lends a copy in ordinary memory for the length of one signature, wiped after it.

use std::path::Path;

use heartwood_keystore::{KeystoreError, Passphrase, Unlocked};
use heartwood_memlock::SecretBuf;
use heartwood_p2p::seed::{SeedKeeper, SeedRef};
use heartwood_p2p::tls::SeedSource;
use heartwood_primitives::keyid::KeyId;
use heartwood_primitives::mldsa::{AnyPublicKey, MlDsaSeed};
use zeroize::Zeroizing;

/// A node key's seed, held in locked pages.
pub struct LockedSeed(SecretBuf, AnyPublicKey);

impl LockedSeed {
    /// Open a relay's seed and indicate whether its authenticated key file has a weak cost.
    pub fn open(path: &Path, id: KeyId, pass: &Passphrase) -> Result<(Self, bool), String> {
        let unlocked = heartwood_keystore::file::open_named(path, id, pass)?;
        let seed = Self::from_unlocked(&unlocked).map_err(|why| why.to_string())?;
        Ok((seed, unlocked.info().below_new_file_cost))
    }

    /// A locked holder for `seed`. The caller wipes its own copy.
    pub fn new(seed: &[u8; 32]) -> LockedSeed {
        let public = MlDsaSeed::from_bytes(Zeroizing::new(*seed)).public_key();
        LockedSeed(SecretBuf::from_slice(seed), public)
    }

    /// Keep a copy of the opened seed along with its checked public key.
    pub fn from_unlocked(unlocked: &Unlocked) -> Result<LockedSeed, KeystoreError> {
        Ok(LockedSeed(unlocked.secret_buf(), unlocked.public_key()?))
    }
}

impl std::fmt::Debug for LockedSeed {
    /// Nothing of the seed.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LockedSeed").finish_non_exhaustive()
    }
}

impl SeedKeeper for LockedSeed {
    fn copy(&self) -> MlDsaSeed {
        let mut copy = Zeroizing::new([0u8; 32]);
        let length = copy.len().min(self.0.len());
        if let (Some(into), Some(from)) = (copy.get_mut(..length), self.0.get(..length)) {
            into.copy_from_slice(from);
        }
        MlDsaSeed::from_bytes(copy).with_known_public_key(self.1.clone())
    }

    fn is_locked(&self) -> bool {
        self.0.is_locked()
    }
}

/// A locked seed is a TLS key's seed: each handshake signature borrows a copy that is wiped when
/// the signature is made, as a relay's node key does.
impl SeedSource for LockedSeed {
    fn seed(&self) -> SeedRef<'_> {
        SeedRef::Owned(self.copy())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_locked_seed_lends_a_seed_that_already_knows_its_public_key() {
        use heartwood_primitives::mldsa::{call_counts, reset_call_counts};
        use heartwood_primitives::{AnySecretKey, ChainIdentity, Hrp, SigningContext, signing};

        let held = LockedSeed::new(&[21; 32]);
        let chain = ChainIdentity {
            chain_id: 1,
            genesis_hash: [1; 32],
            hrp: Hrp::Tice,
        };
        let message = signing::offchain_message(&chain, SigningContext::Chain, "test message");
        reset_call_counts();
        for _ in 0..2 {
            signing::sign(&AnySecretKey::MlDsa65(held.copy()), &message).unwrap();
        }
        assert_eq!(call_counts().derivations, 0);
        assert_eq!(call_counts().signatures, 2);
    }

    #[test]
    fn a_locked_seed_lends_the_seed_it_was_given() {
        let held = LockedSeed::new(&[7; 32]);
        let plain = MlDsaSeed::from_bytes(Zeroizing::new([7; 32]));
        assert_eq!(held.copy().public_key(), plain.public_key());
        assert!(!format!("{held:?}").contains('7'));
    }

    #[test]
    fn the_seed_is_in_locked_pages_unless_the_system_refused_and_said_so() {
        let held = LockedSeed::new(&[9; 32]);
        assert!(held.is_locked() || heartwood_memlock::failure_count() > 0);
    }
}
