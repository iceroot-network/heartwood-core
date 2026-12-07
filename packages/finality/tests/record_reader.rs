//! The reader of the stored tally record refuses a record that `Tally::apply` could not have written
//! at its tip: a value of a field that lies outside what the tip allows is `Malformed`, as the
//! checks of `docs/spec/state.md` ("The finality section", the reader's checks) say.
//!
//! Each case writes the record of a valid tally of four seats with the crate's own writer, changes
//! one plain field in the bytes and reads it back at the same tip.

#![allow(
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::expect_used
)]

use heartwood_crypto::blocks::BlockId;
use heartwood_finality::{HeaderVotes, Params, Tally};
use heartwood_primitives::Address;

fn account(id: u8) -> Address {
    let mut bytes = [0_u8; 32];
    bytes[31] = id;
    Address::from_bytes(bytes)
}

/// Four seats and eight headers in turn (seats 1 to 4, twice), so that every seat holds two own
/// blocks and some heights hold counts.
fn tally() -> Tally {
    let params = Params::scaled(4);
    let members: Vec<Address> = (1..=4).map(account).collect();
    let mut t = Tally::anchored(&params, 1, &members).expect("an anchored tally");
    let mut last = [0_u32; 5];
    for _ in 0..2 {
        for id in 1..=4_u8 {
            let header = HeaderVotes {
                height: t.tip() + 1,
                producer: account(id),
                max_height_previously_forged: last[usize::from(id)],
                max_height_prevoted: 0,
                block_id: BlockId::from_bytes([0; 32]),
            };
            last[usize::from(id)] = header.height;
            t.apply(&header).expect("a header");
        }
    }
    t
}

/// Where each field of a part (form byte first) lies.
struct Layout {
    expected: usize,
    /// The offset of each validator's `max_prevoted`; the next three `u32` are `max_precommitted`,
    /// `seat_start` and `last_own`, then the count and the own blocks.
    validators: Vec<usize>,
}

fn layout(part: &[u8]) -> Layout {
    let u32_at = |at: usize| u32::from_le_bytes(part[at..at + 4].try_into().expect("four bytes"));
    let mut at = 1 + 16;
    let c = u32_at(at) as usize;
    at += 4 + 12 * c;
    let n = u32_at(at) as usize;
    at += 4;
    let mut validators = Vec::new();
    for _ in 0..n {
        validators.push(at + 32);
        let k = u32_at(at + 32 + 16) as usize;
        at += 32 + 16 + 4 + 8 * k;
    }
    assert_eq!(at, part.len(), "the layout covers the part");
    Layout {
        expected: 1 + 8,
        validators,
    }
}

fn put(part: &mut [u8], at: usize, value: u32) {
    part[at..at + 4].copy_from_slice(&value.to_le_bytes());
}

fn read(part: &[u8], tip: u32) -> Result<Tally, heartwood_finality::record::Malformed> {
    Tally::from_chain_part(&Params::scaled(4), part, tip)
}

#[test]
fn the_valid_record_reads_back_and_each_changed_field_is_malformed() {
    let t = tally();
    let tip = t.tip();
    let part = t.chain_part();
    assert_eq!(read(&part, tip).expect("the record reads"), t);
    let lay = layout(&part);
    let (own_first, own_second) = (lay.validators[0] + 20, lay.validators[1] + 20);
    let first_own_of_first = u32::from_le_bytes(
        part[own_first..own_first + 4]
            .try_into()
            .expect("four bytes"),
    );
    let cases: Vec<(&str, usize, u32)> = vec![
        ("expected above the tip", lay.expected, tip + 1),
        ("expected below the anchor", lay.expected, 0),
        ("max_prevoted above the tip", lay.validators[0], tip + 1),
        (
            "max_precommitted above the tip",
            lay.validators[0] + 4,
            tip + 1,
        ),
        ("seat_start above tip + 1", lay.validators[0] + 8, tip + 2),
        ("seat_start not above the anchor", lay.validators[0] + 8, 1),
        ("last_own above the tip", lay.validators[0] + 12, tip + 1),
        (
            "an own block above last_own",
            lay.validators[0] + 12,
            first_own_of_first - 1,
        ),
        (
            "an own-block height named by two validators",
            own_second,
            first_own_of_first,
        ),
    ];
    for (name, at, value) in cases {
        let mut bad = part.clone();
        put(&mut bad, at, value);
        assert!(read(&bad, tip).is_err(), "{name}: the record read back");
    }
}
