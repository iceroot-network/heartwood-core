//! The header part of the codec properties of finality and the set hash, on generated legal
//! values: a header with any finality values reads back as written once the fields are lifted and
//! keeps its id; two headers that differ only in their finality values
//! have different ids, so the block id and the signature over it cover the fields; the set hash
//! does not depend on the order the seats are given in, and any other seat, key, sequence or chain
//! gives another hash.
//!
//! The number of cases is proptest's default, which `PROPTEST_CASES` raises (the plan's gate runs
//! 10^6). No byte of an encoded header is changed here: every header is encoded from its values.

use heartwood_crypto::blocks::{
    BlockHeader, BlockId, decode_header, encode_header, header_id, validator_set_hash,
};
use heartwood_primitives::{Address, KeyId};
use proptest::prelude::*;

prop_compose! {
    fn headers()(
        timestamp in any::<u32>(),
        height in any::<u32>(),
        previous in any::<[u8; 32]>(),
        count in any::<u32>(),
        fees in any::<(u128, u128)>(),
        payload_length in any::<u32>(),
        roots in any::<([u8; 32], [u8; 32], [u8; 32], [u8; 32])>(),
        finality in any::<(u32, u32, [u8; 32])>(),
    ) -> BlockHeader {
        BlockHeader {
            version: 1,
            timestamp,
            height,
            previous_block: previous,
            number_of_transactions: count,
            total_fee: fees.0,
            reward: fees.1,
            payload_length,
            payload_root: roots.0,
            witness_root: roots.1,
            economics_hash: roots.2,
            producer: roots.3,
            max_height_previously_forged: finality.0,
            max_height_prevoted: finality.1,
            validator_set_hash: finality.2,
        }
    }
}

fn only_v1(version: u8, _: u32) -> bool {
    version == 1
}

prop_compose! {
    /// One to 53 seats with distinct validators.
    fn seat_sets()(
        seats in proptest::collection::btree_map(any::<[u8; 32]>(), any::<[u8; 32]>(), 1..54),
    ) -> Vec<(Address, KeyId)> {
        seats
            .into_iter()
            .map(|(validator, key)| (Address::from_bytes(validator), KeyId(key)))
            .collect()
    }
}

proptest! {
    #[test]
    fn a_lifted_header_reads_back_as_written_with_its_id(header in headers()) {
        let wire = encode_header(&header).expect("a header");
        prop_assert_eq!(decode_header(&wire, only_v1, true), Ok(header));
        prop_assert_eq!(header_id(&header).expect("an id"), BlockId::of_header_bytes(&wire));
    }

    #[test]
    fn the_id_covers_the_finality_values(
        header in headers(),
        other in any::<(u32, u32, [u8; 32])>(),
    ) {
        let changed = BlockHeader {
            max_height_previously_forged: other.0,
            max_height_prevoted: other.1,
            validator_set_hash: other.2,
            ..header
        };
        let same = (header.max_height_previously_forged, header.max_height_prevoted,
            header.validator_set_hash) == other;
        prop_assert_eq!(
            header_id(&header).expect("an id") == header_id(&changed).expect("an id"),
            same
        );
    }

    #[test]
    fn the_set_hash_is_of_the_seats_not_of_their_order(
        seats in seat_sets(),
        rotate in any::<usize>(),
        chain_id in any::<u64>(),
        genesis in any::<[u8; 32]>(),
        sequence in any::<u32>(),
        replacement in any::<[u8; 32]>(),
    ) {
        let hash = validator_set_hash(chain_id, &genesis, sequence, &seats);
        let mut shuffled = seats.clone();
        let len = shuffled.len();
        shuffled.rotate_left(rotate % len);
        shuffled.reverse();
        prop_assert_eq!(validator_set_hash(chain_id, &genesis, sequence, &shuffled), hash);
        // Another key for the first seat, unless it is the same key.
        let mut rekeyed = seats.clone();
        let first = rekeyed.first_mut().expect("a seat");
        let same_key = first.1 == KeyId(replacement);
        first.1 = KeyId(replacement);
        prop_assert_eq!(validator_set_hash(chain_id, &genesis, sequence, &rekeyed) == hash, same_key);
        // One seat fewer, another sequence, another chain.
        if len > 1 {
            prop_assert_ne!(validator_set_hash(chain_id, &genesis, sequence, &seats[1..]), hash);
        }
        prop_assert_ne!(
            validator_set_hash(chain_id, &genesis, sequence.wrapping_add(1), &seats),
            hash
        );
        prop_assert_ne!(
            validator_set_hash(chain_id.wrapping_add(1), &genesis, sequence, &seats),
            hash
        );
    }
}
