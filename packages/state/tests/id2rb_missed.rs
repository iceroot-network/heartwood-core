//! The missed-slots list after a long
//! silence of the chain, as the specification builds it (one entry per slot, `state.md`, Missed
//! slots). The list is the state's, the digest's and the store's; its size follows the silence.

use std::collections::BTreeMap;

use heartwood_primitives::Address;
use heartwood_state::round_state::{MissedSlot, RoundState, missed_slots};

fn round_of_seats(seats: u8) -> RoundState {
    let accounts: Vec<Address> = (0..seats)
        .map(|i| Address::from_bytes([i + 1; 32]))
        .collect();
    RoundState::from_parts(1, accounts.clone(), accounts, BTreeMap::new())
}

/// A silence of three months (1 million slots of 8 seconds) is listed in full, in slot order, each
/// slot charged to the validator at `slot mod seats` of the forging order. The list is about 36 MB
/// for the state, and a copy of it is kept in the undo record of the block that follows.
#[test]
fn three_months_of_silence_is_listed_slot_by_slot() {
    let seats = 53u8;
    let round = round_of_seats(seats);
    let slots = 1_000_000u32;
    let missed = missed_slots(&round, 0, (slots + 1) * 8, 8).expect("the list");
    assert_eq!(missed.len(), usize::try_from(slots).unwrap());
    assert_eq!(missed.first().map(|m| m.start_time), Some(8));
    assert_eq!(missed.last().map(|m| m.start_time), Some(slots * 8));
    for slot in [1u32, 2, 52, 53, 54, 500_003, slots] {
        let entry = missed[usize::try_from(slot - 1).unwrap()];
        assert_eq!(entry.start_time, slot * 8);
        assert_eq!(
            Some(&entry.account),
            round.scheduled(u64::from(slot)),
            "slot {slot}"
        );
    }
    let bytes = missed.len() * std::mem::size_of::<MissedSlot>();
    println!(
        "{} entries of {} bytes: {} MB",
        missed.len(),
        std::mem::size_of::<MissedSlot>(),
        bytes / 1_000_000
    );
}
