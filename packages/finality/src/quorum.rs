//! The quorum helper (docs/finality.md section 15): whether a list of signatures of one message
//! holds the threshold of a seated set.
//!
//! [`verify`] counts the distinct seated validators with a valid signature of the message under
//! the consensus key their seat names. The entries are read in order: an entry whose account holds
//! no seat, or whose account is already counted, is skipped without a verification; every other
//! entry is verified, so a not valid entry of an account does not stop a later valid entry of the
//! same account from counting. The threshold is [`threshold_of`] the set's seats, 36 of 53.
//!
//! - The set holds key ids only: `keys` gives the public key of a seat's key id. A key it does not
//!   know, or a key whose id is not the seat's, makes the entry not valid.
//! - The message is the caller's, with its own signing tag; this module defines no domain.
//! - The verifier answers that it cannot judge until the process has passed the start-up
//!   self-test of `heartwood_primitives::mldsa::selftest`; the helper then answers
//!   [`QuorumError::VerifierUnavailable`] and never a count, whatever the list holds (an empty
//!   list or one with no entry to verify included). It answers the same at once when the
//!   verifier fails on an entry, and reads no later entry.
//! - The helper does no I/O and verifies at most one signature per entry. It takes the list it is
//!   given: a caller that takes lists from untrusted parties bounds their length.

use heartwood_primitives::mldsa::{
    CrossCheckPolicy, InputKind, VerifyOutcome, self_test_has_passed,
};
use heartwood_primitives::signing::verify_outcome;
use heartwood_primitives::{Address, AnyPublicKey, AnySignature, KeyId, SigningMessage};

use crate::SeatedSet;

/// The public keys of consensus key ids.
pub trait ConsensusKeys {
    /// The public key whose id is `id`, when the caller knows it.
    fn public_key(&self, id: &KeyId) -> Option<AnyPublicKey>;
}

impl<F> ConsensusKeys for F
where
    F: Fn(&KeyId) -> Option<AnyPublicKey>,
{
    fn public_key(&self, id: &KeyId) -> Option<AnyPublicKey> {
        self(id)
    }
}

/// Why the signatures do not make a quorum.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum QuorumError {
    /// Fewer distinct seated validators signed validly than the threshold of the set.
    #[error("{counted} valid signatures of seated validators, below the threshold {threshold}")]
    BelowThreshold {
        /// The distinct seated validators with a valid signature.
        counted: usize,
        /// The threshold of the set.
        threshold: usize,
    },
    /// The signature verifier cannot judge: the start-up self-test has not passed, or the
    /// verifier failed on an entry.
    #[error("the signature verifier cannot judge until its self-test has passed")]
    VerifierUnavailable,
}

/// `floor(2 * seats / 3) + 1`: [`crate::threshold`] for a set of any size.
pub fn threshold_of(seats: usize) -> usize {
    seats
        .saturating_mul(2)
        .checked_div(3)
        .unwrap_or(0)
        .saturating_add(1)
}

/// The count of distinct seated validators of `set` with a valid signature of `message` among
/// `signatures`, when it is at least [`threshold_of`] the set's seats. Each signature is verified
/// under the public key that `keys` gives for the seat's consensus key id, as a consensus object
/// under `policy`.
pub fn verify<K: ConsensusKeys + ?Sized>(
    set: &SeatedSet,
    keys: &K,
    policy: &CrossCheckPolicy,
    message: &SigningMessage,
    signatures: &[(Address, AnySignature)],
) -> Result<usize, QuorumError> {
    if !self_test_has_passed() {
        return Err(QuorumError::VerifierUnavailable);
    }
    let seats = set.members();
    let mut counted = vec![false; seats.len()];
    let mut count: usize = 0;
    for (account, signature) in signatures {
        let Ok(position) = seats.binary_search_by(|s| s.validator.cmp(account)) else {
            continue;
        };
        let (Some(seat), Some(done)) = (seats.get(position), counted.get_mut(position)) else {
            continue;
        };
        if *done {
            continue;
        }
        let Some(key) = keys
            .public_key(&seat.consensus_key)
            .filter(|key| key.key_id() == seat.consensus_key)
        else {
            continue;
        };
        match verify_outcome(policy, InputKind::ConsensusObject, &key, message, signature) {
            VerifyOutcome::Accepted => {
                *done = true;
                count = count.saturating_add(1);
            }
            VerifyOutcome::Rejected => {}
            VerifyOutcome::Unavailable => return Err(QuorumError::VerifierUnavailable),
        }
    }
    let threshold = threshold_of(seats.len());
    if count >= threshold {
        Ok(count)
    } else {
        Err(QuorumError::BelowThreshold {
            counted: count,
            threshold,
        })
    }
}

#[cfg(test)]
mod tests {
    use std::sync::OnceLock;

    use heartwood_primitives::mldsa::{AfterAccept, MlDsaSeed, Sampling, selftest};
    use heartwood_primitives::{
        AnySecretKey, ChainIdentity, Hrp, SigningContext, SigningTag, sign,
    };
    use zeroize::Zeroizing;

    use super::*;
    use crate::{Seat, threshold};

    const CHAIN: ChainIdentity = ChainIdentity {
        chain_id: 27_668,
        genesis_hash: [7; 32],
        hrp: Hrp::Tice,
    };

    const POLICY: CrossCheckPolicy = CrossCheckPolicy {
        transactions: Sampling { every: 0 },
        consensus_objects: AfterAccept,
    };

    /// The signers: the set's 53 validators are the seeds made of the bytes 1 to 53; another
    /// set's are the seeds 101 to 153.
    struct Signer {
        account: Address,
        key: AnyPublicKey,
        signature: AnySignature,
    }

    fn seed(n: u8) -> MlDsaSeed {
        MlDsaSeed::from_bytes(Zeroizing::new([n; 32]))
    }

    /// The message every signer signs: the block-signing message of one block id.
    fn message() -> SigningMessage {
        SigningMessage::new(
            SigningTag::Block,
            &CHAIN,
            SigningContext::Chain,
            &[0x5a; 32],
        )
    }

    fn signer(n: u8) -> Signer {
        let key = seed(n).public_key();
        let signature = sign(&AnySecretKey::MlDsa65(seed(n)), &message()).expect("a signature");
        Signer {
            account: Address::from_public_key(&key),
            key,
            signature,
        }
    }

    fn signers() -> &'static [Signer] {
        static ALL: OnceLock<Vec<Signer>> = OnceLock::new();
        ALL.get_or_init(|| {
            selftest::run().expect("the self-test passes");
            (1..=53).chain(101..=153).map(signer).collect()
        })
    }

    /// The validator `i` (0 to 52) of the set.
    fn ours(i: usize) -> &'static Signer {
        &signers()[i]
    }

    /// The validator `i` (0 to 52) of another set.
    fn theirs(i: usize) -> &'static Signer {
        &signers()[53..][i]
    }

    fn set_of(signers: impl Iterator<Item = &'static Signer>) -> SeatedSet {
        let seats = signers
            .map(|s| Seat {
                validator: s.account,
                consensus_key: s.key.key_id(),
            })
            .collect();
        SeatedSet::new(4, 1, seats).expect("distinct accounts")
    }

    fn our_set() -> SeatedSet {
        set_of((0..53).map(ours))
    }

    /// Every key of both sets by its id.
    fn keys(id: &KeyId) -> Option<AnyPublicKey> {
        signers()
            .iter()
            .find(|s| s.key.key_id() == *id)
            .map(|s| s.key.clone())
    }

    fn own_entry(s: &Signer) -> (Address, AnySignature) {
        (s.account, s.signature.clone())
    }

    fn first(n: usize) -> Vec<(Address, AnySignature)> {
        (0..n).map(|i| own_entry(ours(i))).collect()
    }

    fn check(entries: &[(Address, AnySignature)]) -> Result<usize, QuorumError> {
        verify(&our_set(), &keys, &POLICY, &message(), entries)
    }

    #[test]
    fn thirty_five_signatures_are_below_the_threshold() {
        assert_eq!(
            check(&first(35)),
            Err(QuorumError::BelowThreshold {
                counted: 35,
                threshold: 36
            })
        );
    }

    #[test]
    fn thirty_six_meet_it() {
        assert_eq!(check(&first(36)), Ok(36));
    }

    #[test]
    fn fifty_three_count_fifty_three() {
        assert_eq!(check(&first(53)), Ok(53));
    }

    #[test]
    fn a_second_entry_of_one_account_is_not_counted() {
        let mut entries = first(35);
        entries.push(own_entry(ours(0)));
        entries.push(own_entry(ours(34)));
        assert_eq!(
            check(&entries),
            Err(QuorumError::BelowThreshold {
                counted: 35,
                threshold: 36
            })
        );
    }

    #[test]
    fn an_entry_of_an_unseated_account_is_not_counted() {
        let mut entries = first(35);
        entries.push(own_entry(theirs(0)));
        assert_eq!(
            check(&entries),
            Err(QuorumError::BelowThreshold {
                counted: 35,
                threshold: 36
            })
        );
    }

    #[test]
    fn a_valid_signature_of_another_seat_under_this_account_is_not_counted() {
        // Validator 35's entry carries validator 36's valid signature: not valid under 35's key.
        let mut entries = first(35);
        entries.push((ours(35).account, ours(36).signature.clone()));
        assert_eq!(
            check(&entries),
            Err(QuorumError::BelowThreshold {
                counted: 35,
                threshold: 36
            })
        );
    }

    #[test]
    fn the_signatures_of_another_set_count_nothing() {
        let under_their_accounts: Vec<_> = (0..53).map(|i| own_entry(theirs(i))).collect();
        let under_our_accounts: Vec<_> = (0..53)
            .map(|i| (ours(i).account, theirs(i).signature.clone()))
            .collect();
        for entries in [under_their_accounts, under_our_accounts] {
            assert_eq!(
                check(&entries),
                Err(QuorumError::BelowThreshold {
                    counted: 0,
                    threshold: 36
                })
            );
        }
        // The same signatures make a quorum of their own set.
        let entries: Vec<_> = (0..53).map(|i| own_entry(theirs(i))).collect();
        let their_set = set_of((0..53).map(theirs));
        assert_eq!(
            verify(&their_set, &keys, &POLICY, &message(), &entries),
            Ok(53)
        );
    }

    #[test]
    fn a_missing_key_counts_as_not_valid() {
        let entries = first(36);
        let missing = ours(0).key.key_id();
        let without = |id: &KeyId| if *id == missing { None } else { keys(id) };
        assert_eq!(
            verify(&our_set(), &without, &POLICY, &message(), &entries),
            Err(QuorumError::BelowThreshold {
                counted: 35,
                threshold: 36
            })
        );
        // A key whose id is not the seat's: validator 0's id answered with validator 1's key,
        // and validator 0's entry carrying validator 1's valid signature, which verifies under
        // that key. The seat names another key, so the entry is not valid.
        let other = ours(1).key.clone();
        let wrong = |id: &KeyId| {
            if *id == missing {
                Some(other.clone())
            } else {
                keys(id)
            }
        };
        let mut entries = entries;
        entries[0] = (ours(0).account, ours(1).signature.clone());
        assert_eq!(
            verify(&our_set(), &wrong, &POLICY, &message(), &entries),
            Err(QuorumError::BelowThreshold {
                counted: 35,
                threshold: 36
            })
        );
    }

    #[test]
    fn a_not_valid_entry_then_a_valid_entry_of_one_account_counts_once() {
        let mut entries = vec![(ours(0).account, ours(1).signature.clone())];
        entries.extend(first(36));
        assert_eq!(check(&entries), Ok(36));
        let lone = [
            (ours(0).account, ours(1).signature.clone()),
            own_entry(ours(0)),
        ];
        assert_eq!(
            check(&lone),
            Err(QuorumError::BelowThreshold {
                counted: 1,
                threshold: 36
            })
        );
    }

    #[test]
    fn the_threshold_is_thirty_six_of_fifty_three_and_five_of_seven() {
        assert_eq!(threshold_of(53), 36);
        assert_eq!(threshold_of(7), 5);
        assert_eq!(threshold_of(0), 1);
        for n in 0..=u8::MAX {
            assert_eq!(threshold_of(usize::from(n)), usize::from(threshold(n)));
        }
        // Computed from the set: four of seven seats are below, five meet it.
        let seven = set_of((0..7).map(ours));
        assert_eq!(
            verify(&seven, &keys, &POLICY, &message(), &first(4)),
            Err(QuorumError::BelowThreshold {
                counted: 4,
                threshold: 5
            })
        );
        assert_eq!(verify(&seven, &keys, &POLICY, &message(), &first(5)), Ok(5));
        // An empty list and an empty set count nothing.
        assert_eq!(
            check(&[]),
            Err(QuorumError::BelowThreshold {
                counted: 0,
                threshold: 36
            })
        );
        let empty = SeatedSet::new(0, 1, Vec::new()).expect("an empty set");
        assert_eq!(
            verify(&empty, &keys, &POLICY, &message(), &first(53)),
            Err(QuorumError::BelowThreshold {
                counted: 0,
                threshold: 1
            })
        );
    }
}
