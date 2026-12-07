//! The tally's unit tests: the worked examples of docs/finality.md section 6.7, the refusals, the
//! undo records and the seat change.

use heartwood_crypto::blocks::BlockId;

use super::*;

fn acct(i: u32) -> Address {
    let mut b = [0u8; 32];
    b[28..].copy_from_slice(&i.to_be_bytes());
    Address::from_bytes(b)
}

fn id_of(a: &Address) -> Option<u32> {
    let b = a.as_bytes();
    Some(u32::from_be_bytes(b[28..].try_into().ok()?))
}

fn members(n: u32) -> Vec<Address> {
    (0..n).map(acct).collect()
}

fn hv(t: &Tally, v: u32, mhpf: u32) -> HeaderVotes {
    HeaderVotes {
        height: t.tip().wrapping_add(1),
        producer: acct(v),
        max_height_previously_forged: mhpf,
        max_height_prevoted: t.expected_max_height_prevoted(),
        block_id: BlockId::from_bytes([0; 32]),
    }
}

/// An honest forger: `MHPF` is its previous height on this chain.
struct Honest {
    last: BTreeMap<u32, u32>,
}

impl Honest {
    fn new() -> Honest {
        Honest {
            last: BTreeMap::new(),
        }
    }

    fn forge(&mut self, t: &mut Tally, v: u32) -> Applied {
        let m = self.last.get(&v).copied().unwrap_or(0);
        let undo = t.apply(&hv(t, v, m)).unwrap();
        self.last.insert(v, t.tip());
        undo
    }
}

/// Example 1: 53 validators in a fixed order; height 1 has 36 prevotes after block 36 and is
/// final at block 72.
#[test]
fn example_one_first_finality_at_block_72() {
    let p = Params::iceroot();
    let mut t = Tally::anchored(&p, 0, &members(53)).unwrap();
    let mut f = Honest::new();
    for h in 1..=72u32 {
        f.forge(&mut t, (h - 1) % 53);
        if h == 35 {
            assert_eq!(t.expected_max_height_prevoted(), 0);
        }
        if h == 36 {
            assert_eq!(t.expected_max_height_prevoted(), 1);
        }
        if h < 72 {
            assert_eq!(t.finalized_height(), 0, "height {h}");
        }
    }
    assert_eq!(t.finalized_height(), 1);
}

/// Example 1 on a fresh network: the genesis block at height 1 is the anchor, and the first
/// finalized height is 2, at height 73.
#[test]
fn on_a_fresh_network_height_two_is_final_at_73() {
    let p = Params::iceroot();
    let mut t = Tally::anchored(&p, 1, &members(53)).unwrap();
    let mut f = Honest::new();
    for h in 2..=73u32 {
        f.forge(&mut t, (h - 2) % 53);
        assert_eq!(t.finalized_height() >= 2, h >= 73, "height {h}");
    }
    assert_eq!(t.finalized_height(), 2);
}

/// Example 2: the own-prevote floor walk.
#[test]
fn example_two_the_floor_walk() {
    let ob = |v: &[(u32, u32)]| -> Vec<OwnBlock> {
        v.iter()
            .map(|&(height, previously_forged)| OwnBlock {
                height,
                previously_forged,
            })
            .collect()
    };
    assert_eq!(precommit_floor(&ob(&[(90, 80)]), 100, 50, 0), 101);
    assert_eq!(precommit_floor(&ob(&[(90, 80), (100, 90)]), 100, 50, 0), 81);
    assert_eq!(precommit_floor(&ob(&[(90, 80), (100, 90)]), 100, 90, 0), 91);
    assert_eq!(
        precommit_floor(&ob(&[(90, 80), (100, 90)]), 100, 50, 95),
        91
    );
    // a block whose previous forged height is not below its own stops the walk
    assert_eq!(precommit_floor(&ob(&[(100, 100)]), 100, 0, 0), 101);
    assert_eq!(precommit_floor(&ob(&[(100, 120)]), 100, 0, 0), 101);
    // a height named twice: the later entry counts
    assert_eq!(precommit_floor(&ob(&[(100, 90), (100, 60)]), 100, 0, 0), 61);
}

/// Example 3: the sticky expected height over a stall longer than the reach.
#[test]
fn example_three_the_expected_height_is_sticky() {
    let p = Params::scaled(4);
    assert_eq!((p.threshold, p.reach), (3, 11));
    let mut t = Tally::anchored(&p, 0, &members(4)).unwrap();
    let mut f = Honest::new();
    for h in 1..=8u32 {
        f.forge(&mut t, (h - 1) % 4);
    }
    assert_eq!(
        (t.expected_max_height_prevoted(), t.finalized_height()),
        (6, 3)
    );
    let mut survivors_02 = t.clone();
    let mut f2 = Honest {
        last: f.last.clone(),
    };
    for k in 0..30u32 {
        f.forge(&mut t, k % 2);
        match t.tip() {
            9 => assert_eq!(t.expected_max_height_prevoted(), 7),
            10.. => assert_eq!(t.expected_max_height_prevoted(), 8),
            _ => {}
        }
    }
    assert_eq!(t.expected_max_height_prevoted(), 8);
    assert_eq!(t.finalized_height(), 5);
    // with validators 2 and 3 as the survivors nothing moves
    for k in 0..30u32 {
        f2.forge(&mut survivors_02, 2 + k % 2);
    }
    assert_eq!(survivors_02.expected_max_height_prevoted(), 6);
}

/// Example 4: a validator that forged on another branch is credited nothing below the floor on
/// this chain. Validator 0 claims a previous block at 6 (on another branch); it has no block of
/// its own here, so its precommits start at 7.
#[test]
fn example_four_a_branch_switch_is_credited_nothing_below_the_floor() {
    let p = Params::scaled(4);
    let mut t = Tally::anchored(&p, 0, &members(4)).unwrap();
    // validators 1, 2, 3 forge heights 1 to 6 twice round; heights 1 to 4 reach 3 prevotes
    let mut f = Honest::new();
    for h in 1..=6u32 {
        f.forge(&mut t, 1 + (h - 1) % 3);
    }
    let before = t.validator(&acct(0)).unwrap().clone();
    assert_eq!(before.max_precommitted, 0);
    t.apply(&hv(&t, 0, 6)).unwrap();
    let after = t.validator(&acct(0)).unwrap();
    // the floor is 7 and the precommit range ends at 6: nothing precommitted
    assert_eq!(after.max_precommitted, 0);
    // its prevote starts at MHPF + 1 = 7
    assert_eq!(t.window().find(|w| w.0 == 7).map(|w| w.1), Some(1));
    // the same header with MHPF 0 would have precommitted every height with 3 prevotes
    let mut u = Tally::anchored(&p, 0, &members(4)).unwrap();
    let mut g = Honest::new();
    for h in 1..=6u32 {
        g.forge(&mut u, 1 + (h - 1) % 3);
    }
    u.apply(&hv(&u, 0, 0)).unwrap();
    assert!(u.validator(&acct(0)).unwrap().max_precommitted >= 1);
}

#[test]
fn refused_headers_leave_the_tally_unchanged() {
    let p = Params::scaled(4);
    let mut t = Tally::anchored(&p, 0, &members(4)).unwrap();
    t.apply(&hv(&t, 0, 0)).unwrap();
    let before = t.clone();
    let mut wrong_height = hv(&t, 1, 0);
    wrong_height.height = 5;
    assert_eq!(
        t.apply(&wrong_height),
        Err(TallyError::NotContiguous {
            expected: 2,
            got: 5
        })
    );
    assert_eq!(
        t.apply(&hv(&t, 1, 2)),
        Err(TallyError::PreviousForgedNotBelowHeight)
    );
    assert_eq!(t.apply(&hv(&t, 9, 0)), Err(TallyError::NotSeated));
    assert_eq!(t, before);
    // one below the height is valid
    assert!(t.apply(&hv(&t, 1, 1)).is_ok());
}

#[test]
fn the_u32_bounds() {
    let p = Params::scaled(4);
    assert_eq!(
        Tally::anchored(&p, u32::MAX, &members(4)),
        Err(TallyError::Overflow)
    );
    let mut t = Tally::anchored(&p, u32::MAX - 1, &members(4)).unwrap();
    t.apply(&hv(&t, 0, 0)).unwrap();
    assert_eq!(t.tip(), u32::MAX);
    let mut next = hv(&t, 1, 0);
    next.height = 0; // the height above the maximum does not exist
    assert_eq!(t.apply(&next), Err(TallyError::Overflow));
    assert_eq!(
        Tally::anchored(&p, 0, &[acct(1), acct(1)]),
        Err(TallyError::DuplicateMember)
    );
    let bad = Params { threshold: 2, ..p };
    assert_eq!(
        Tally::anchored(&bad, 0, &members(4)),
        Err(TallyError::Params)
    );
}

/// Apply, revert and apply again give the states of the forward run, the pruned own blocks of
/// the other validators included.
#[test]
fn every_revert_restores_the_state_before_its_header() {
    let p = Params::scaled(4);
    let mut t = Tally::anchored(&p, 0, &members(4)).unwrap();
    let mut f = Honest::new();
    let mut states = vec![t.clone()];
    let mut undos = Vec::new();
    for h in 1..=40u32 {
        // validator 3 stops after height 12: its own blocks are pruned by the others' headers
        let v = if h > 12 { (h - 1) % 3 } else { (h - 1) % 4 };
        undos.push(f.forge(&mut t, v));
        states.push(t.clone());
    }
    assert!(t.validator(&acct(3)).unwrap().own_blocks.is_empty());
    let forward = t.clone();
    while let Some(u) = undos.pop() {
        t.revert(u).unwrap();
        assert_eq!(
            &t,
            &states[undos.len()],
            "after reverting to {}",
            undos.len()
        );
    }
    // apply again
    let mut f = Honest::new();
    for h in 1..=40u32 {
        let v = if h > 12 { (h - 1) % 3 } else { (h - 1) % 4 };
        f.forge(&mut t, v);
    }
    assert_eq!(t, forward);
    assert_eq!(t.vector_digest(id_of), forward.vector_digest(id_of));
}

#[test]
fn a_revert_out_of_order_is_refused() {
    let p = Params::scaled(4);
    let mut t = Tally::anchored(&p, 0, &members(4)).unwrap();
    let first = t.apply(&hv(&t, 0, 0)).unwrap();
    let _second = t.apply(&hv(&t, 1, 0)).unwrap();
    let before = t.clone();
    assert_eq!(t.revert(first), Err(TallyError::RevertOutOfOrder));
    assert_eq!(t, before);
}

#[test]
fn a_seat_change_seats_the_entering_validator_from_its_first_height() {
    let p = Params::scaled(4);
    let mut t = Tally::anchored(&p, 0, &members(4)).unwrap();
    let mut f = Honest::new();
    for h in 1..=4u32 {
        f.forge(&mut t, h - 1);
    }
    let before = t.clone();
    assert_eq!(
        t.seat_change(acct(9), acct(10), 5),
        Err(TallyError::BadSeatChange)
    );
    assert_eq!(
        t.seat_change(acct(3), acct(2), 5),
        Err(TallyError::BadSeatChange)
    );
    assert_eq!(
        t.seat_change(acct(3), acct(10), 0),
        Err(TallyError::BadSeatChange)
    );
    assert_eq!(t, before);
    let undo = t.seat_change(acct(3), acct(10), 5).unwrap();
    assert!(t.validator(&acct(3)).is_none());
    assert_eq!(t.validator(&acct(10)).unwrap().seat_start, 5);
    assert_eq!(t.apply(&hv(&t, 3, 4)), Err(TallyError::NotSeated));
    // the window before the entrant's first header (the reference's values)
    let window_before: Vec<(u32, u32, u32)> = t.window().collect();
    assert_eq!(
        window_before,
        vec![(1, 4, 1), (2, 3, 0), (3, 2, 0), (4, 1, 0)]
    );
    assert_eq!(t.expected_max_height_prevoted(), 2);
    // the entering validator votes from 5: it precommits nothing below it and prevotes nothing
    // below it either, although its previous forged height (0) and its empty record would allow
    // heights 1 to 4 (step 3's first-voting-height floor)
    let applied = t.apply(&hv(&t, 10, 0)).unwrap();
    assert_eq!(t.validator(&acct(10)).unwrap().max_precommitted, 0);
    let window_after: Vec<(u32, u32, u32)> = t.window().collect();
    assert_eq!(&window_after[..4], &window_before[..]);
    assert_eq!(window_after.get(4), Some(&(5, 1, 0)));
    // with heights 1 to 4 prevoted, height 3 would have reached 3 prevotes
    assert_eq!(t.expected_max_height_prevoted(), 2);
    // the seat change cannot be taken back before the header after it
    let undo_copy = undo.clone();
    assert_eq!(t.revert(undo_copy), Err(TallyError::RevertOutOfOrder));
    t.revert(applied).unwrap();
    t.revert(undo).unwrap();
    assert_eq!(t, before);
}

/// Step 2's reach floor: a header at `h` precommits nothing below `h - W`, even a height that is
/// still in the window with `T` prevotes and `T - 1` precommits. On 4 seats (`T` 3, `W` 11) an
/// honest chain leaves height 1 at 3 prevotes and 2 precommits before height 13; validator 3's
/// first header (no precommit yet, previous forged height 0) would precommit it and finalize it
/// without the floor. With the floor nothing is finalized and height 1 leaves the window. The
/// values are the finality reference's.
#[test]
fn the_precommit_range_starts_at_the_reach() {
    let p = Params::scaled(4);
    assert_eq!((p.threshold, p.reach), (3, 11));
    let mut t = Tally::anchored(&p, 0, &members(4)).unwrap();
    let mut f = Honest::new();
    for v in [0, 1, 1, 2, 2, 2, 2, 1, 2, 1, 2, 2] {
        f.forge(&mut t, v);
    }
    let w = t.tip() + 1 - p.reach - 1;
    assert_eq!(w, 1, "the height just below the reach of the next header");
    assert_eq!(t.window().next(), Some((1, 3, 2)));
    assert_eq!(
        (t.finalized_height(), t.expected_max_height_prevoted()),
        (0, 1)
    );
    let v3 = t.validator(&acct(3)).unwrap();
    assert_eq!((v3.max_precommitted, v3.seat_start), (0, 1));

    f.forge(&mut t, 3);
    assert_eq!(t.finalized_height(), 0, "height 1 was precommitted");
    assert_eq!(t.expected_max_height_prevoted(), 10);
    assert_eq!(t.validator(&acct(3)).unwrap().max_precommitted, 0);
    let window: Vec<(u32, u32, u32)> = t.window().collect();
    let mut want: Vec<(u32, u32, u32)> = (2..=10).map(|j| (j, 3, 0)).collect();
    want.extend([(11, 2, 0), (12, 2, 0), (13, 1, 0)]);
    assert_eq!(window, want);
}

/// Step 3's reach floor: a header at `h` prevotes nothing below `h - W`, so a height still in the
/// window at `T - 1` prevotes does not reach `T` through a validator that comes back after more
/// than the reach. On 4 seats (`T` 3, `W` 11) validator 2 forges height 1 and validator 3 heights
/// 2 to 12; height 1 holds 2 prevotes and the expected prevoted height is 0. Validator 1's first
/// header at 13 (previous forged height 0) would prevote heights 1 to 13 without the floor and lift
/// the expected height to 1 before height 1 is pruned; with the floor it prevotes 2 to 13 and the
/// expected height stays 0. The values are the finality reference's.
#[test]
fn the_prevote_range_starts_at_the_reach() {
    let p = Params::scaled(4);
    let mut t = Tally::anchored(&p, 0, &members(4)).unwrap();
    let mut f = Honest::new();
    f.forge(&mut t, 2);
    for _ in 2..=12u32 {
        f.forge(&mut t, 3);
    }
    let mut want: Vec<(u32, u32, u32)> = vec![(1, 2, 0)];
    want.extend((2..=12).map(|j| (j, 1, 0)));
    assert_eq!(t.window().collect::<Vec<_>>(), want);
    assert_eq!(
        (t.finalized_height(), t.expected_max_height_prevoted()),
        (0, 0)
    );
    assert_eq!(t.tip() + 1 - p.reach - 1, 1);

    f.forge(&mut t, 1);
    assert_eq!(t.expected_max_height_prevoted(), 0, "height 1 was prevoted");
    assert_eq!(t.finalized_height(), 0);
    let mut want: Vec<(u32, u32, u32)> = (2..=12).map(|j| (j, 2, 0)).collect();
    want.push((13, 1, 0));
    assert_eq!(t.window().collect::<Vec<_>>(), want);
}

/// The finalized height never exceeds the expected prevoted height, and neither decreases.
#[test]
fn finalized_stays_at_or_below_expected_and_both_only_rise() {
    let p = Params::iceroot();
    let mut t = Tally::anchored(&p, 0, &members(53)).unwrap();
    let mut f = Honest::new();
    let (mut fin, mut exp) = (0, 0);
    for h in 1..=400u32 {
        // 17 validators offline
        let v = (h * 7) % 36;
        f.forge(&mut t, v);
        assert!(t.finalized_height() <= t.expected_max_height_prevoted());
        assert!(t.finalized_height() >= fin && t.expected_max_height_prevoted() >= exp);
        fin = t.finalized_height();
        exp = t.expected_max_height_prevoted();
        // the window holds nothing at or below the finalized height or below the reach
        let lo = t.tip().saturating_sub(p.reach);
        assert!(t.window().all(|(j, _, _)| j > fin && j >= lo));
        for (_, v) in t.validators() {
            assert!(
                v.own_blocks
                    .iter()
                    .all(|b| b.height > fin && b.height >= lo)
            );
            assert!(v.own_blocks.len() <= p.reach as usize + 1);
        }
    }
    assert!(fin > 0);
}

#[test]
fn the_vector_digest_needs_one_integer_per_account() {
    let p = Params::scaled(4);
    let t = Tally::anchored(&p, 0, &members(4)).unwrap();
    assert!(t.vector_digest(id_of).is_some());
    assert_eq!(t.vector_digest(|_| None), None);
    assert_eq!(t.vector_digest(|_| Some(1)), None);
}
