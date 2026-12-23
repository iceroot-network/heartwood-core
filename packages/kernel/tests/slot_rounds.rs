//! The round arithmetic of the slot scheme (`docs/finality.md` sections 3.2 and 3.3): the round of
//! a slot, the producer index, the first slot of a round, the block that opens a round, the block
//! at which an activation takes effect and the forging slot of a time, at the edges of the `u32`
//! range, for one seat, six and 53, and across slots that stayed empty.
//!
//! The reference model (`tools/finality-ref`, `rounds.py`) is run against the same functions by
//! `tools/difftest/tests/fin_vectors.rs`, which reads the stored vectors; the rows here are plain
//! values.

use heartwood_crypto::{Hrp, Milestones};
use heartwood_kernel::{
    ForgingInfo, RoundError, RoundScheme, RoundShape, SlotOrigin, calculate_forging_info,
    calculate_forging_info_in,
};

/// The round length and the block time given directly.
struct Shape {
    seats: u64,
    block_time: u64,
}

impl RoundShape for Shape {
    fn active_validators(&self) -> u64 {
        self.seats
    }

    fn block_time(&self) -> u64 {
        self.block_time
    }
}

fn scheme(slot: u32, round: u32) -> RoundScheme {
    RoundScheme::by_slot(SlotOrigin { slot, round })
}

/// A small generator so that the sampled slots are the same on every run.
fn next(state: &mut u64) -> u64 {
    *state ^= *state << 13;
    *state ^= *state >> 7;
    *state ^= *state << 17;
    *state
}

#[test]
fn every_seat_has_one_slot_in_every_round() {
    for n in [1u32, 2, 6, 53] {
        for origin in [scheme(0, 1), scheme(804_779, 735)] {
            let start = origin.origin().expect("by slot");
            for round in [start.round, start.round + 1, start.round + 40] {
                let first = origin.first_slot_of_round(round, n).expect("fits");
                let mut seen = vec![false; n as usize];
                for slot in first..first + n {
                    assert_eq!(
                        origin.round_of_slot(slot, n),
                        Some(round),
                        "n {n} slot {slot}"
                    );
                    let index = origin.producer_index(slot, n).expect("an index") as usize;
                    assert!(!seen[index], "n {n}: a second slot for index {index}");
                    seen[index] = true;
                }
                assert!(seen.iter().all(|taken| *taken));
                assert_eq!(origin.round_of_slot(first + n, n), Some(round + 1));
                assert_eq!(origin.producer_index(first + n, n), Some(0));
            }
        }
    }
}

#[test]
fn the_round_of_a_slot_never_goes_down_as_the_slot_goes_up() {
    let mut state = 0x2545_f491_4f6c_dd1d_u64;
    for n in [1u32, 2, 6, 53] {
        for origin in [scheme(0, 1), scheme(1000, 7), scheme(u32::MAX - 5000, 3)] {
            let start = origin.origin().expect("by slot").slot;
            // Every slot of the first stretch, then random pairs further out.
            let mut last = None;
            for slot in start..start.saturating_add(400) {
                let round = origin.round_of_slot(slot, n);
                assert!(round >= last, "n {n} slot {slot}");
                last = round;
            }
            for _ in 0..2000 {
                let a = start.saturating_add((next(&mut state) % 5000) as u32);
                let b = a.saturating_add((next(&mut state) % 5000) as u32);
                let (low, high) = (origin.round_of_slot(a, n), origin.round_of_slot(b, n));
                assert!(low <= high, "n {n} slots {a} {b}");
                // A round that fits for the later slot fits for the earlier one.
                if high.is_some() {
                    assert!(low.is_some());
                }
            }
        }
    }
}

#[test]
fn the_producer_of_a_slot_is_its_position_in_its_round() {
    let origin = scheme(804_779, 735);
    for n in [1u32, 2, 6, 53] {
        for slot in [804_779u32, 804_780, 804_779 + n - 1, 804_779 + n, 900_000] {
            let round = origin.round_of_slot(slot, n).expect("a round");
            let first = origin.first_slot_of_round(round, n).expect("a slot");
            assert_eq!(
                first + origin.producer_index(slot, n).expect("an index"),
                slot
            );
        }
    }
}

#[test]
fn the_edges_of_the_origin_and_of_the_u32_range_give_none_not_a_panic() {
    let origin = scheme(100, 9);
    // Before the origin.
    assert_eq!(origin.round_of_slot(99, 53), None);
    assert_eq!(origin.producer_index(99, 53), None);
    assert_eq!(origin.first_slot_of_round(8, 53), None);
    assert_eq!(origin.opens_round(53, Some(98), 99), None);
    // Round length 0.
    assert_eq!(origin.round_of_slot(100, 0), None);
    assert_eq!(origin.producer_index(100, 0), None);
    assert_eq!(origin.first_slot_of_round(9, 0), None);
    assert_eq!(origin.opens_round(0, None, 100), None);
    // The last round and the last slot.
    let last = scheme(0, u32::MAX);
    assert_eq!(last.round_of_slot(52, 53), Some(u32::MAX));
    assert_eq!(last.round_of_slot(53, 53), None);
    assert_eq!(last.opens_round(53, Some(0), 52), Some(false));
    assert_eq!(last.opens_round(53, Some(52), 53), None);
    let fresh = RoundScheme::fresh_genesis();
    assert_eq!(fresh.round_of_slot(u32::MAX - 1, 1), Some(u32::MAX));
    assert_eq!(fresh.round_of_slot(u32::MAX, 1), None);
    assert_eq!(fresh.round_of_slot(u32::MAX, 53), Some(81_037_119));
    assert_eq!(fresh.producer_index(u32::MAX, 53), Some(u32::MAX % 53));
    assert_eq!(
        fresh.first_slot_of_round(81_037_119, 53),
        Some(u32::MAX - u32::MAX % 53)
    );
    assert_eq!(fresh.first_slot_of_round(81_037_120, 53), None);
    // An origin near the end of the slot range.
    let late = scheme(u32::MAX - 105, 7);
    assert_eq!(late.round_of_slot(u32::MAX, 53), Some(8));
    assert_eq!(late.first_slot_of_round(8, 53), Some(u32::MAX - 105 + 53));
    assert_eq!(late.first_slot_of_round(9, 53), None);
    // The by-height scheme has no slot arithmetic at all.
    assert_eq!(RoundScheme::ByHeight.opens_round(53, None, 0), None);
}

#[test]
fn a_block_opens_a_round_when_its_round_is_above_its_parents() {
    for n in [1u32, 6, 53] {
        let fresh = RoundScheme::fresh_genesis();
        assert_eq!(fresh.opens_round(n, None, 0), Some(true), "genesis, n {n}");
        // The first slot of the next round opens it; the last slot of a round does not.
        assert_eq!(fresh.opens_round(n, Some(n - 1), n), Some(true));
        if n > 1 {
            assert_eq!(fresh.opens_round(n, Some(0), n - 1), Some(false));
        }
    }
}

#[test]
fn the_first_block_after_a_long_gap_opens_exactly_one_round() {
    for n in [3u32, 6, 53] {
        let fresh = RoundScheme::fresh_genesis();
        // Genesis in slot 0, a block in slot 1, then nothing for four whole rounds.
        let chain = [(1u32, 0u32), (2, 1), (3, 4 * n + 1), (4, 4 * n + 2)];
        let mut parent = None;
        let mut opened = Vec::new();
        let mut rounds = Vec::new();
        for (_, slot) in chain {
            opened.push(fresh.opens_round(n, parent, slot).expect("a round"));
            rounds.push(fresh.round_of_slot(slot, n).expect("a round"));
            parent = Some(slot);
        }
        assert_eq!(opened, [true, false, true, false], "n {n}");
        // The round number jumps by four, the opening is one: rounds 2 to 4 have no block at all.
        assert_eq!(rounds, [1, 1, 5, 5], "n {n}");
        assert_eq!(opened.iter().filter(|opens| **opens).count(), 2);
    }
}

#[test]
fn an_activation_takes_effect_at_the_first_block_that_opens_a_round_at_or_after_it() {
    let fresh = RoundScheme::fresh_genesis();
    let n = 6;
    // Rounds of the blocks: 1, 1, 3, 3, 6, 6 (slots 6 to 11 are round 2 and 12 to 17 round 3,
    // both without a block at their first slot; slots 30 and 31 are round 6).
    let chain = [(1u32, 0u32), (2, 1), (3, 13), (4, 14), (5, 30), (6, 31)];
    let at = |activation| fresh.activation_effective_height(n, activation, None, chain);
    assert_eq!(at(0), Ok(Some(1)));
    assert_eq!(at(1), Ok(Some(1)));
    // Height 2 does not open a round: the activation waits for the block that does.
    assert_eq!(at(2), Ok(Some(3)));
    assert_eq!(at(3), Ok(Some(3)));
    assert_eq!(at(4), Ok(Some(5)));
    assert_eq!(at(5), Ok(Some(5)));
    // Nothing listed at or past the height opens a round.
    assert_eq!(at(6), Ok(None));
    assert_eq!(at(100), Ok(None));
    // A window of the chain that starts after genesis names its parent's slot.
    let window = fresh.activation_effective_height(n, 3, Some(1), [(3u32, 13u32), (4, 14)]);
    assert_eq!(window, Ok(Some(3)));
    let inside = fresh.activation_effective_height(n, 3, Some(13), [(3u32, 14u32), (4, 15)]);
    assert_eq!(inside, Ok(None));
}

#[test]
fn an_activation_asked_of_a_chain_with_no_round_for_a_slot_is_a_named_error() {
    let origin = scheme(100, 9);
    // The first slot is before the origin.
    assert_eq!(
        origin.activation_effective_height(53, 1, None, [(1u32, 99u32)]),
        Err(RoundError::NoRound)
    );
    // The scheme by height has no slots.
    assert_eq!(
        RoundScheme::ByHeight.activation_effective_height(53, 1, None, [(1u32, 0u32)]),
        Err(RoundError::ByHeight)
    );
    // A round length of 0.
    assert_eq!(
        RoundScheme::fresh_genesis().activation_effective_height(0, 1, None, [(1u32, 0u32)]),
        Err(RoundError::NoRound)
    );
    // An empty chain has no effective block yet.
    assert_eq!(
        RoundScheme::fresh_genesis().activation_effective_height(6, 1, None, []),
        Ok(None)
    );
}

#[test]
fn the_forging_info_by_slot_with_origin_zero_equals_the_one_by_height() {
    for seats in [1u64, 6, 53] {
        let shape = Shape {
            seats,
            block_time: 8,
        };
        let fresh = RoundScheme::fresh_genesis();
        for timestamp in [0i64, 1, 3, 4, 7, 8, 9, 400, 424, 425, 100_000] {
            let by_height = calculate_forging_info(timestamp, 1, &shape);
            assert_eq!(
                calculate_forging_info_in(&fresh, timestamp, 1, &shape),
                Some(by_height),
                "seats {seats} time {timestamp}"
            );
            assert_eq!(
                calculate_forging_info_in(&RoundScheme::ByHeight, timestamp, 1, &shape),
                Some(by_height)
            );
        }
    }
}

#[test]
fn the_forging_info_by_slot_counts_from_the_origin_slot() {
    let shape = Shape {
        seats: 6,
        block_time: 8,
    };
    // Origin slot 10 (second 80): the slot of second 80 is index 0, second 119 is slot 14, index 4.
    let origin = scheme(10, 3);
    assert_eq!(
        calculate_forging_info_in(&origin, 80, 1, &shape),
        Some(ForgingInfo {
            current_forger: 0,
            next_forger: 1,
            block_timestamp: 80,
            can_forge: true
        })
    );
    assert_eq!(
        calculate_forging_info_in(&origin, 119, 1, &shape),
        Some(ForgingInfo {
            current_forger: 4,
            next_forger: 5,
            block_timestamp: 112,
            can_forge: false
        })
    );
    // The last slot of a round hands over to index 0 of the next round, not to a second slot.
    let last_of_round = calculate_forging_info_in(&origin, 80 + 5 * 8, 1, &shape).expect("a slot");
    assert_eq!(
        (last_of_round.current_forger, last_of_round.next_forger),
        (5, 0)
    );
    // A slot before the origin and a time before the network epoch have no forger.
    assert_eq!(calculate_forging_info_in(&origin, 79, 1, &shape), None);
    assert_eq!(calculate_forging_info_in(&origin, -1, 1, &shape), None);
    // No seats.
    let none = Shape {
        seats: 0,
        block_time: 8,
    };
    assert_eq!(calculate_forging_info_in(&origin, 80, 1, &none), None);
    // The next slot would not fit a u32.
    let edge = scheme(0, 1);
    let max_time = i64::from(u32::MAX) * 8;
    assert_eq!(calculate_forging_info_in(&edge, max_time, 1, &shape), None);
    assert!(calculate_forging_info_in(&edge, max_time - 8, 1, &shape).is_some());
    // A slot beyond the u32 range.
    assert_eq!(calculate_forging_info_in(&edge, i64::MAX, 1, &shape), None);
}

fn milestones(text: &str) -> Milestones {
    Milestones::load(text, Hrp::Tice).expect("loads")
}

#[test]
fn the_scheme_in_force_follows_the_milestone_key_and_nothing_else() {
    let fresh = SlotOrigin::FRESH_GENESIS;
    // Without the key, and with it off: by height at every height.
    for text in [
        r#"{"milestones":[{"height":1,"activeValidators":6,"blockTime":8}]}"#,
        r#"{"milestones":[{"height":1,"activeValidators":6,"blockTime":8,"finality.roundsBySlot":false}]}"#,
    ] {
        let loaded = milestones(text);
        for height in [0u32, 1, 2, 6, 7, 1000] {
            assert_eq!(
                RoundScheme::in_force(&loaded, height, fresh),
                RoundScheme::ByHeight
            );
        }
    }
    // On from the fresh genesis: by slot from height 1.
    let on = milestones(
        r#"{"milestones":[{"height":1,"activeValidators":6,"blockTime":8,"finality.roundsBySlot":true}]}"#,
    );
    for height in [0u32, 1, 2, 6, 7, 1000] {
        assert_eq!(
            RoundScheme::in_force(&on, height, fresh),
            RoundScheme::fresh_genesis()
        );
    }
    // On at a later entry: by height until that entry takes effect (the first round start by
    // height at or after 8, which is height 13 for rounds of 6), by slot from there.
    let later = milestones(
        r#"{"milestones":[{"height":1,"activeValidators":6,"blockTime":8},{"height":8,"finality.roundsBySlot":true}]}"#,
    );
    let origin = SlotOrigin { slot: 77, round: 3 };
    for height in [1u32, 7, 8, 12] {
        assert_eq!(
            RoundScheme::in_force(&later, height, origin),
            RoundScheme::ByHeight
        );
    }
    for height in [13u32, 14, 100] {
        assert_eq!(
            RoundScheme::in_force(&later, height, origin),
            RoundScheme::by_slot(origin)
        );
    }
}

#[test]
fn a_chain_that_starts_by_slot_takes_the_fresh_origin_whatever_origin_is_passed() {
    let on = milestones(
        r#"{"milestones":[{"height":1,"activeValidators":6,"blockTime":8,"finality.roundsBySlot":true}]}"#,
    );
    let wrong = SlotOrigin { slot: 77, round: 3 };
    for height in [0u32, 1, 2, 13, 1000] {
        assert_eq!(
            RoundScheme::in_force(&on, height, wrong),
            RoundScheme::fresh_genesis(),
            "height {height}"
        );
    }
}

/// The switch is one way: the loader refuses a later entry that sets the key off after an earlier one
/// set it on (`rounds_by_slot_reverted`), also after a switch in place, so a scheme never goes back
/// to height from a file. `RoundScheme::in_force` keeps the one-way reading all the same.
#[test]
fn a_later_entry_that_sets_the_key_off_is_refused_at_load_so_the_scheme_never_goes_back() {
    for text in [
        r#"{"milestones":[
            {"height":1,"activeValidators":6,"blockTime":8,"finality.roundsBySlot":true},
            {"height":8,"finality.roundsBySlot":false}]}"#,
        r#"{"milestones":[
            {"height":1,"activeValidators":6,"blockTime":8},
            {"height":8,"finality.roundsBySlot":true},
            {"height":20,"finality.roundsBySlot":false}]}"#,
    ] {
        let error = Milestones::load(text, Hrp::Tice).expect_err("refused");
        assert_eq!(error.code(), "rounds_by_slot_reverted", "{text}");
    }
}

#[test]
fn the_round_length_is_the_seats_of_the_first_entry_for_every_rule() {
    let loaded = milestones(
        r#"{"milestones":[{"height":1,"activeValidators":6,"blockTime":8},{"height":20,"activeValidators":6}]}"#,
    );
    // A later entry may repeat the value only: another one is refused at load in every file.
    let changed = r#"{"milestones":[{"height":1,"activeValidators":6,"blockTime":8},{"height":20,"activeValidators":9}]}"#;
    let error = Milestones::load(changed, Hrp::Tice).expect_err("refused");
    assert_eq!(error.code(), "active_validators_changed");
    assert_eq!(loaded.seats(), 6);
    assert_eq!(RoundShape::active_validators(&loaded), 6);
    assert_eq!(RoundShape::block_time(&loaded), 8);
    // The by-height rule reads the same value at every height.
    assert_eq!(
        heartwood_kernel::calculate_round(40, &loaded).max_validators,
        6
    );
    assert!(heartwood_kernel::is_new_round(37, &loaded));
    assert!(!heartwood_kernel::is_new_round(40, &loaded));
    // And so does the slot rule, which is given the one accessor.
    let fresh = RoundScheme::fresh_genesis();
    assert_eq!(fresh.round_of_slot(40, loaded.seats()), Some(7));
}
