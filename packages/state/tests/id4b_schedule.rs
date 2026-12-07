//! The producer of a slot is index `slot mod seats` of the round's forging order, and the state's
//! producer check, the forger and the peer verifier all read it through one function,
//! `heartwood_kernel::scheduled_index` (`docs/spec/blocks.md`, The forging order). The worked
//! order of round 1 on 53 seats is the specification's own list.

use std::collections::BTreeMap;

use heartwood_kernel::scheduled_index;
use heartwood_primitives::Address;
use heartwood_state::dpos::{forging_order, shuffle_indices};
use heartwood_state::round_state::RoundState;

/// `round_1_of_53` of the specification: indices into the rank order, in forging order.
const ROUND_1_OF_53: [usize; 53] = [
    8, 15, 41, 21, 36, 47, 40, 50, 38, 10, 35, 16, 20, 31, 4, 48, 1, 18, 34, 0, 25, 46, 42, 9, 3,
    22, 17, 13, 39, 28, 45, 33, 30, 6, 44, 7, 26, 51, 24, 43, 19, 37, 12, 29, 32, 49, 14, 2, 23, 5,
    11, 52, 27,
];

fn seat(rank: usize) -> Address {
    let mut bytes = [0u8; 32];
    bytes[0] = u8::try_from(rank).expect("a rank below 256");
    Address::from_bytes(bytes)
}

#[test]
fn the_specification_order_of_round_one_on_53_seats_is_the_order_the_state_schedules() {
    let shuffled = shuffle_indices(1, 53).expect("a shuffle");
    assert_eq!(shuffled.order, ROUND_1_OF_53);

    let seated: Vec<Address> = (0..53).map(seat).collect();
    let order = forging_order(1, &seated).expect("an order");
    let round = RoundState::from_parts(1, seated.clone(), order.clone(), BTreeMap::new());
    // Two full cycles and a part: the slot's producer is the entry at `slot mod 53`.
    for slot in 0..130_u64 {
        let index = scheduled_index(slot, 53).expect("a seat");
        assert_eq!(index, usize::try_from(slot % 53).expect("an index"));
        let expected = seat(ROUND_1_OF_53[index]);
        assert_eq!(order.get(index), Some(&expected), "slot {slot}");
        assert_eq!(round.scheduled(slot), Some(&expected), "slot {slot}");
    }
    // The specification's last entry of the order, and the wrap to the first.
    assert_eq!(round.scheduled(52), Some(&seat(27)));
    assert_eq!(round.scheduled(53), Some(&seat(8)));
}

#[test]
fn a_round_without_seats_schedules_nobody() {
    let empty = RoundState::new();
    assert_eq!(empty.scheduled(0), None);
    assert_eq!(empty.scheduled(u64::from(u32::MAX)), None);
}
