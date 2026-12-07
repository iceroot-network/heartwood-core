//! The validator-set hash of header version 1 (`docs/finality.md` section 5, the field at offset
//! 217):
//!
//! `TH("heartwood/validator-set/v1", u64 chain_id || [32] genesis_hash || u32 sequence ||
//! N x ([32] validator || [32] consensus_key_id))`, the seats sorted bytewise by validator.
//!
//! It commits to the round's seated accounts and the consensus key each of them holds for the
//! round; it does not authorize a change of set or key. The sequence is 0 until finality is
//! enforced (the same section); the caller supplies it.

use heartwood_primitives::domain::{DomainTag, tagged_hash};
use heartwood_primitives::{Address, KeyId};

/// One seat of a round: the validator's account and the id of its consensus key for the round.
pub type Seat = (Address, KeyId);

/// The validator-set hash of `seats` on the chain `chain_id` with the genesis hash
/// `genesis_hash`, under `sequence`. The seats may come in any order: they are hashed sorted
/// bytewise by validator. A validator named twice is hashed twice (a round's key table never
/// names one twice).
pub fn validator_set_hash(
    chain_id: u64,
    genesis_hash: &[u8; 32],
    sequence: u32,
    seats: &[Seat],
) -> [u8; 32] {
    let mut sorted = seats.to_vec();
    sorted.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
    let mut body = Vec::with_capacity(sorted.len().saturating_mul(64));
    for (validator, key) in &sorted {
        body.extend_from_slice(validator.as_bytes());
        body.extend_from_slice(&key.0);
    }
    tagged_hash(
        DomainTag::ValidatorSet,
        &[
            &chain_id.to_le_bytes(),
            genesis_hash,
            &sequence.to_le_bytes(),
            &body,
        ],
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use heartwood_primitives::hash::sha256;

    fn seat(validator: u8, key: u8) -> Seat {
        (Address::from_bytes([validator; 32]), KeyId([key; 32]))
    }

    #[test]
    fn the_hash_is_the_tagged_preimage_with_the_seats_sorted() {
        let seats = [seat(9, 1), seat(2, 7), seat(5, 3)];
        let mut preimage = vec![26];
        preimage.extend_from_slice(b"heartwood/validator-set/v1");
        preimage.extend_from_slice(&27_668u64.to_le_bytes());
        preimage.extend_from_slice(&[4; 32]);
        preimage.extend_from_slice(&0u32.to_le_bytes());
        for (validator, key) in [(2, 7), (5, 3), (9, 1)] {
            preimage.extend_from_slice(&[validator; 32]);
            preimage.extend_from_slice(&[key; 32]);
        }
        assert_eq!(
            validator_set_hash(27_668, &[4; 32], 0, &seats),
            sha256(&preimage)
        );
        // The order of the input does not matter; a key, the sequence and the chain do.
        let mut reversed = seats;
        reversed.reverse();
        let hash = validator_set_hash(27_668, &[4; 32], 0, &seats);
        assert_eq!(validator_set_hash(27_668, &[4; 32], 0, &reversed), hash);
        assert_ne!(
            validator_set_hash(27_668, &[4; 32], 0, &[seat(9, 1), seat(2, 8), seat(5, 3)]),
            hash
        );
        assert_ne!(validator_set_hash(27_668, &[4; 32], 1, &seats), hash);
        assert_ne!(validator_set_hash(17_668, &[4; 32], 0, &seats), hash);
        assert_ne!(validator_set_hash(27_668, &[5; 32], 0, &seats), hash);
    }
}
