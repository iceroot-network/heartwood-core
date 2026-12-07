//! Property tests of the finality crate (FIN plan section 6.3, level L1).
//!
//! - P-F1, replay equality: on random legal chains, seat changes at round starts included,
//!   applying, reverting the last `k` steps and applying them again gives the forward run's state
//!   at every step, and a fresh apply of the same steps gives the same state. (Equality with the Python reference on random chains is
//!   `difftest finality compare abstract`, which hands every chain to `tools/finality-ref`.)
//! - P-F2, the sticky expected prevoted height: along every chain, stalls longer than the reach
//!   included, the expected prevoted height and the finalized height never decrease, the finalized
//!   height stays at or below the expected one, and an honest header (which carries the expected
//!   height) never carries a lower `MHP` than its producer's previous header.
//! - The tally part of a block's undo record (state.md): on the same chains, grouped into blocks
//!   (the seat changes of a round start, then the header), each block's part reads back to its
//!   bytes, has the length it counts and stays within the bound, and taking the blocks back
//!   through their decoded parts, down to the anchor, gives the forward states; the chain record's
//!   tally part reads back to the tally after every block.
//! - P-F3, the predicate and the comparison: the contradiction predicate is symmetric, names the
//!   first of the section 8 conditions that holds on the pair in its order, breaks a tie of the
//!   three heights by the block id bytewise, finds every two distinct headers at one height by one
//!   producer contradicting and never an honest forger's pair; the fork-choice comparison is
//!   antisymmetric and total on valid views and refuses every branch without the finalized block.
//!
//! The cases per property default to the numbers below and follow `PROPTEST_CASES` when it is set
//! (the plan's 10^6 per property are cumulative over the stage; the defaults keep a debug run of
//! the workspace tests short).

use std::cmp::Ordering;
use std::collections::BTreeMap;

use heartwood_crypto::blocks::BlockId;
use heartwood_finality::block_undo::size_bound;
use heartwood_finality::evidence_predicate::{evidence_order, ordered};
use heartwood_finality::fork_choice::{Mode, Preference, TipView, prefer, prefer_in};
use heartwood_finality::{
    Applied, BlockTallyUndo, Contradiction, HeaderVotes, Params, Tally, contradicting,
};
use heartwood_primitives::Address;
use proptest::prelude::*;

fn cases(default: u32) -> u32 {
    std::env::var("PROPTEST_CASES")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(default)
}

fn account(i: u32) -> Address {
    let mut b = [0u8; 32];
    b[28..].copy_from_slice(&i.to_be_bytes());
    Address::from_bytes(b)
}

/// A small deterministic generator (SplitMix64) for the chains a case draws from its seed.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }
    fn below(&mut self, n: u32) -> u32 {
        if n == 0 {
            0
        } else {
            (self.next() % u64::from(n)) as u32
        }
    }
    fn chance(&mut self, permille: u32) -> bool {
        self.below(1000) < permille
    }
    fn shuffled(&mut self, n: u32) -> Vec<u32> {
        let mut v: Vec<u32> = (0..n).collect();
        for i in (1..v.len()).rev() {
            let j = self.below(i as u32 + 1) as usize;
            v.swap(i, j);
        }
        v
    }
}

/// The shape of a random chain, after the profiles of the reference's abstract chains: offline
/// validators, missed slots, honest validators whose previous forged height comes from another
/// branch, Byzantine producers, previous forged heights below the latest own block, stalls in
/// which extra validators stop, a stall longer than the reach and the return of the validators
/// that stopped, and seat changes at round starts.
#[derive(Debug, Clone)]
struct Profile {
    seats: u8,
    rounds: u32,
    offline: u32,
    miss: u32,
    switch: u32,
    byz: u32,
    lowball: u32,
    stall: Option<(u32, u32, u32)>,
    seat_changes: bool,
    seed: u64,
}

fn profile() -> impl Strategy<Value = Profile> {
    (
        prop_oneof![Just(4u8), Just(7), Just(10), Just(53)],
        any::<u64>(),
        0u32..5,
    )
        .prop_map(|(seats, seed, shape)| {
            let mut r = Rng(seed);
            let n = u32::from(seats);
            let t = u32::from(heartwood_finality::threshold(seats));
            let rounds = if seats == 53 {
                2 + r.below(5)
            } else {
                3 + r.below(9)
            };
            let mut p = Profile {
                seats,
                rounds,
                offline: r.below(n - t + 1),
                miss: r.below(150),
                switch: 0,
                byz: 0,
                lowball: 0,
                stall: None,
                seat_changes: false,
                seed: r.next(),
            };
            match shape {
                // validators that built on another branch, and a few Byzantine producers
                1 => {
                    p.switch = 100 + r.below(300);
                    p.byz = r.below(n / 5 + 1);
                }
                // a stall longer than the reach: enough validators stop that no height reaches T
                2 => {
                    let extra = (n - t + 1).saturating_sub(p.offline) + r.below(2);
                    p.stall = Some((1, 1 + 3 + r.below(3), extra));
                    p.rounds = p.rounds.max(8);
                }
                // shadow headers: previous forged heights below the latest own block
                3 => {
                    p.lowball = 50 + r.below(150);
                    p.byz = r.below(3);
                }
                // a stall and the return: exactly N - T + 1 validators stop while the others forge
                // more than the reach of blocks, then come back with their latest block older than
                // the reach
                4 => {
                    let reach = params_of(seats).reach;
                    let stall_rounds = (reach + 1).div_ceil(t - 1) + 1 + r.below(2);
                    p.offline = 0;
                    p.miss = r.below(50);
                    p.stall = Some((1, 1 + stall_rounds, n - t + 1));
                    p.rounds = 1 + stall_rounds + 2 + r.below(2);
                }
                // seat changes at round starts: new accounts and accounts that left earlier
                _ => p.seat_changes = true,
            }
            p
        })
}

fn params_of(seats: u8) -> Params {
    if seats == 53 {
        Params::iceroot()
    } else {
        Params::scaled(seats)
    }
}

/// One step of a chain: a header (producer, MHPF, MHP), or a seat change (leaving, entering, first
/// voting height).
#[derive(Debug, Clone, Copy)]
enum Step {
    Header(u32, u32, u32),
    Seat(u32, u32, u32),
}

fn take(t: &mut Tally, s: Step) -> Applied {
    match s {
        Step::Header(v, m, mhp) => t.apply(&votes(t, v, m, mhp)).unwrap(),
        Step::Seat(l, e, first) => t.seat_change(account(l), account(e), first).unwrap(),
    }
}

/// The steps of a chain: the headers, with the MHP the tally's expected height except where a
/// Byzantine producer claims more, and the seat changes of a profile that has them.
fn chain(p: &Profile) -> Vec<Step> {
    let params = params_of(p.seats);
    let n = u32::from(p.seats);
    let members: Vec<Address> = (0..n).map(account).collect();
    let mut t = Tally::anchored(&params, 0, &members).unwrap();
    let mut r = Rng(p.seed);
    let order = r.shuffled(n);
    let offline: Vec<u32> = order[..p.offline as usize].to_vec();
    let byz: Vec<u32> = r.shuffled(n)[..p.byz as usize].to_vec();
    let mut last: BTreeMap<u32, u32> = BTreeMap::new();
    let mut out = Vec::new();
    // the validators a stall stops: one set for the whole stall, so that no height above the
    // stall's start reaches T while it lasts
    let live: Vec<u32> = (0..n).filter(|v| !offline.contains(v)).collect();
    let stall_set: Vec<u32> = match p.stall {
        Some((_, _, extra)) => r
            .shuffled(live.len() as u32)
            .into_iter()
            .take(extra as usize)
            .map(|i| live[i as usize])
            .collect(),
        None => Vec::new(),
    };
    let mut seated: Vec<u32> = (0..n).collect();
    let mut left: Vec<u32> = Vec::new();
    let mut fresh = 1000u32;
    for round in 0..p.rounds {
        if p.seat_changes && round > 0 && r.chance(500) {
            let leaving = seated.remove(r.below(seated.len() as u32) as usize);
            let entering = if !left.is_empty() && r.chance(500) {
                left.remove(r.below(left.len() as u32) as usize)
            } else {
                fresh += 1;
                fresh
            };
            left.push(leaving);
            seated.push(entering);
            let s = Step::Seat(leaving, entering, t.tip() + 1);
            take(&mut t, s);
            out.push(s);
        }
        let stopped: &[u32] = match p.stall {
            Some((from, to, _)) if from <= round && round < to => &stall_set,
            _ => &[],
        };
        let order: Vec<u32> = r
            .shuffled(n)
            .into_iter()
            .map(|i| seated[i as usize])
            .collect();
        for v in order {
            if offline.contains(&v) || stopped.contains(&v) || r.chance(p.miss) {
                continue;
            }
            let h = t.tip() + 1;
            let own = last.get(&v).copied().unwrap_or(0);
            let mut mhpf = own;
            if byz.contains(&v) && !r.chance(150) {
                mhpf = own + r.below(h - own);
            } else if h - 1 > own && r.chance(p.switch) {
                mhpf = own + 1 + r.below(h - 1 - own);
            }
            if own > 0 && r.chance(p.lowball) {
                mhpf = r.below(own);
            }
            let mhp = if byz.contains(&v) && r.chance(300) {
                t.expected_max_height_prevoted() + 1
            } else {
                t.expected_max_height_prevoted()
            };
            let s = Step::Header(v, mhpf, mhp);
            take(&mut t, s);
            last.insert(v, h);
            out.push(s);
        }
    }
    out
}

fn votes(t: &Tally, v: u32, mhpf: u32, mhp: u32) -> HeaderVotes {
    HeaderVotes {
        height: t.tip() + 1,
        producer: account(v),
        max_height_previously_forged: mhpf,
        max_height_prevoted: mhp,
        block_id: BlockId::from_bytes([0; 32]),
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(cases(64)))]

    /// P-F1: apply, revert the last k, apply again: the forward run's states at every step.
    #[test]
    fn p_f1_revert_and_reapply_give_the_forward_states(p in profile(), plan_seed in any::<u64>()) {
        let headers = chain(&p);
        let params = params_of(p.seats);
        let members: Vec<Address> = (0..u32::from(p.seats)).map(account).collect();
        let fresh = || Tally::anchored(&params, 0, &members).unwrap();
        let mut t = fresh();
        let mut states = vec![t.clone()];
        for &s in &headers {
            take(&mut t, s);
            states.push(t.clone());
        }
        let mut r = Rng(plan_seed);
        let mut t = fresh();
        let mut undos = Vec::new();
        for (i, &s) in headers.iter().enumerate() {
            undos.push(take(&mut t, s));
            if r.chance(60) {
                let k = 1 + r.below((i as u32 + 1).min(60)) as usize;
                for _ in 0..k {
                    t.revert(undos.pop().unwrap()).unwrap();
                }
                prop_assert_eq!(&t, &states[i + 1 - k]);
                for &s2 in &headers[i + 1 - k..=i] {
                    undos.push(take(&mut t, s2));
                }
                prop_assert_eq!(&t, &states[i + 1]);
            }
        }
        // everything back to the anchor, then everything again
        while let Some(u) = undos.pop() {
            t.revert(u).unwrap();
        }
        prop_assert_eq!(&t, &states[0]);
        for &s in &headers {
            take(&mut t, s);
        }
        prop_assert_eq!(&t, states.last().unwrap());
    }

    /// The tally part of a block's undo record: apply, encode, decode, and take every block back
    /// through its decoded part down to the anchor.
    #[test]
    fn the_tally_part_of_each_block_takes_it_back(p in profile()) {
        let steps = chain(&p);
        let params = params_of(p.seats);
        let members: Vec<Address> = (0..u32::from(p.seats)).map(account).collect();
        let mut t = Tally::anchored(&params, 0, &members).unwrap();
        let mut states = vec![t.clone()];
        let mut parts: Vec<(BlockTallyUndo, Vec<u8>)> = Vec::new();
        let mut ops: Vec<Applied> = Vec::new();
        for &s in &steps {
            ops.push(take(&mut t, s));
            if matches!(s, Step::Seat(..)) {
                continue;
            }
            // Two round starts with no block between may move one account in and out again: the
            // part merges the changes of one block and has no form for that, so the case ends.
            let Ok(part) = BlockTallyUndo::from_ops(&std::mem::take(&mut ops)) else {
                return Ok(());
            };
            let mut bytes = Vec::new();
            part.encode(&mut bytes);
            prop_assert_eq!(part.encoded_len(), bytes.len());
            prop_assert!(bytes.len() as u64 <= size_bound(params.seats, params.reach));
            let height = t.tip();
            if height >= 2 {
                let read = BlockTallyUndo::decode(&bytes, height, &params).unwrap();
                prop_assert_eq!(&read, &part);
            }
            let chain_part = t.chain_part();
            prop_assert_eq!(&Tally::from_chain_part(&params, &chain_part, height).unwrap(), &t);
            parts.push((part, bytes));
            states.push(t.clone());
        }
        // Trailing seat changes with no header after them belong to no block: take them back.
        while let Some(u) = ops.pop() {
            t.revert(u).unwrap();
        }
        prop_assert_eq!(&t, states.last().unwrap());
        while let Some((part, bytes)) = parts.pop() {
            let height = t.tip();
            let part = if height >= 2 {
                BlockTallyUndo::decode(&bytes, height, &params).unwrap()
            } else {
                part
            };
            part.revert(&mut t, height).unwrap();
            states.pop();
            prop_assert_eq!(&t, states.last().unwrap());
        }
        prop_assert_eq!(t.tip(), 0);
    }

    /// P-F2: the expected prevoted height is sticky, finality only rises and stays at or below
    /// it, and an honest header never lowers its producer's MHP.
    #[test]
    fn p_f2_the_expected_prevoted_height_never_decreases(p in profile()) {
        let headers = chain(&p);
        let params = params_of(p.seats);
        let members: Vec<Address> = (0..u32::from(p.seats)).map(account).collect();
        let mut t = Tally::anchored(&params, 0, &members).unwrap();
        let (mut fin, mut exp) = (0u32, 0u32);
        let mut last_mhp: BTreeMap<u32, u32> = BTreeMap::new();
        for &s in &headers {
            let Step::Header(v, _, mhp) = s else {
                take(&mut t, s);
                continue;
            };
            let honest = mhp == t.expected_max_height_prevoted();
            if honest {
                if let Some(prev) = last_mhp.get(&v) {
                    prop_assert!(mhp >= *prev, "an honest header lowered its MHP");
                }
                last_mhp.insert(v, mhp);
            }
            take(&mut t, s);
            prop_assert!(t.expected_max_height_prevoted() >= exp);
            prop_assert!(t.finalized_height() >= fin);
            prop_assert!(t.finalized_height() <= t.expected_max_height_prevoted());
            prop_assert!(t.expected_max_height_prevoted() <= t.tip());
            fin = t.finalized_height();
            exp = t.expected_max_height_prevoted();
            let lo = t.tip().saturating_sub(params.reach);
            prop_assert!(t.window().all(|(j, _, _)| j > fin && j >= lo));
            for (_, vv) in t.validators() {
                prop_assert!(vv.own_blocks.len() <= params.reach as usize + 1);
            }
        }
    }
}

fn header(producer: u8, height: u32, mhpf: u32, mhp: u32, id: u8) -> HeaderVotes {
    let mut b = [0u8; 32];
    b[0] = producer;
    let mut idb = [0u8; 32];
    idb[31] = id;
    HeaderVotes {
        height,
        producer: Address::from_bytes(b),
        max_height_previously_forged: mhpf,
        max_height_prevoted: mhp,
        block_id: BlockId::from_bytes(idb),
    }
}

fn small_header() -> impl Strategy<Value = HeaderVotes> {
    (0u8..2, 1u32..12, 0u32..12, 0u32..12, 0u8..3)
        .prop_map(|(p, h, m, mhp, id)| header(p, h, m.min(h - 1), mhp, id))
}

fn tip_view() -> impl Strategy<Value = TipView> {
    (0u32..4, 0u32..4, any::<bool>(), any::<bool>()).prop_map(|(mhp, h, s, f)| TipView {
        max_height_prevoted: mhp,
        height: h,
        received_in_slot: s,
        contains_finalized: f,
    })
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(cases(20_000)))]

    /// P-F3: the predicate's verdict is the first section 8 condition that holds on the ordered
    /// pair, it is symmetric, and equal ids or different producers never contradict.
    #[test]
    fn p_f3_the_predicate_names_the_first_condition_that_holds(x in small_header(), y in small_header()) {
        let got = contradicting(&x, &y);
        prop_assert_eq!(got, contradicting(&y, &x));
        if x.block_id == y.block_id || x.producer != y.producer {
            prop_assert_eq!(got, None);
            return Ok(());
        }
        let (a, b) = ordered(&x, &y);
        prop_assert_ne!(evidence_order(a, b), Ordering::Greater);
        let c1 = a.max_height_prevoted == b.max_height_prevoted && b.height <= a.height;
        let c2 = b.max_height_previously_forged < a.height;
        let c3 = b.max_height_prevoted < a.max_height_prevoted;
        let want = if c1 {
            Some(Contradiction::DoubleForge)
        } else if c2 {
            Some(Contradiction::OverlappingVotes)
        } else if c3 {
            Some(Contradiction::PrevotedDecreased)
        } else {
            None
        };
        prop_assert_eq!(got, want);
        // two distinct headers at one height by one producer always contradict
        if x.height == y.height {
            prop_assert!(got.is_some());
        }
    }

    /// P-F3: equal (MHPF, MHP, height) with other block ids: the lower id (bytewise) is the first,
    /// and the pair is double forging in either order.
    #[test]
    fn p_f3_the_block_id_breaks_the_tie(h in 1u32..1000, m in 0u32..1000, mhp in 0u32..1000,
                                        i in any::<[u8; 32]>(), j in any::<[u8; 32]>()) {
        prop_assume!(i != j);
        let m = m.min(h - 1);
        let x = HeaderVotes { block_id: BlockId::from_bytes(i), ..header(0, h, m, mhp, 0) };
        let y = HeaderVotes { block_id: BlockId::from_bytes(j), ..header(0, h, m, mhp, 0) };
        let first = ordered(&x, &y).0;
        prop_assert_eq!(first.block_id.as_bytes(), if i < j { &i } else { &j });
        prop_assert_eq!(contradicting(&x, &y), Some(Contradiction::DoubleForge));
        prop_assert_eq!(contradicting(&y, &x), Some(Contradiction::DoubleForge));
    }

    /// P-F3: an honest forger's next header (MHPF its previous height or above, MHP not lower, a
    /// greater height) never contradicts its previous one.
    #[test]
    fn p_f3_an_honest_pair_never_contradicts(h in 1u32..100_000, m in 0u32..100_000,
                                            mhp in 0u32..100_000, gap in 1u32..500,
                                            above in 0u32..10, rise in 0u32..100, id in any::<u8>(), step in 1u8..=255) {
        // two different block ids by construction
        let first = header(3, h, m.min(h - 1), mhp, id);
        let next_h = h + gap;
        let next = header(3, next_h, (h + above).min(next_h - 1), mhp + rise, id.wrapping_add(step));
        prop_assert_eq!(contradicting(&first, &next), None);
    }

    /// P-F3 (the comparison): antisymmetric and total on valid views, and a candidate whose branch
    /// lacks the finalized block is refused and never taken.
    #[test]
    fn p_f3_the_comparison_is_antisymmetric_and_total(c in tip_view(), x in tip_view()) {
        let v = prefer(&c, &x);
        prop_assert_eq!(v == Preference::RefuseConflictsWithFinality, !x.contains_finalized);
        if x.contains_finalized && c.contains_finalized {
            let back = prefer(&x, &c);
            prop_assert!(!(v == Preference::TakeCandidate && back == Preference::TakeCandidate));
            // total: on views that differ in MHP or height exactly one side wins
            if (c.max_height_prevoted, c.height) != (x.max_height_prevoted, x.height) {
                prop_assert!(v == Preference::TakeCandidate || back == Preference::TakeCandidate);
            }
        }
    }

    /// P-F3 (both forms of the comparison): each is antisymmetric, total on views that differ in
    /// what it reads, never takes a branch without the finalized block, and the form of a network
    /// that does not enforce finality reads no `MHP`.
    #[test]
    fn p_f3_both_forms_are_antisymmetric_total_and_never_take_a_branch_without_the_finalized_block(
        c in tip_view(), x in tip_view(), m in 0u32..4, n in 0u32..4,
    ) {
        for mode in [Mode::Enforced, Mode::NotEnforced] {
            let v = prefer_in(mode, &c, &x);
            prop_assert_eq!(v == Preference::RefuseConflictsWithFinality, !x.contains_finalized);
            if x.contains_finalized && c.contains_finalized {
                let back = prefer_in(mode, &x, &c);
                prop_assert!(!(v == Preference::TakeCandidate && back == Preference::TakeCandidate));
                let read = |t: &TipView| match mode {
                    Mode::Enforced => (t.max_height_prevoted, t.height),
                    Mode::NotEnforced => (0, t.height),
                };
                if read(&c) != read(&x) {
                    prop_assert!(v == Preference::TakeCandidate || back == Preference::TakeCandidate);
                }
            }
        }
        let other = |t: &TipView, mhp: u32| TipView { max_height_prevoted: mhp, ..*t };
        prop_assert_eq!(
            prefer_in(Mode::NotEnforced, &c, &x),
            prefer_in(Mode::NotEnforced, &other(&c, m), &other(&x, n))
        );
    }
}

/// The stall chains of P-F2 do stall past the reach: on 53 seats, 18 validators stop for six
/// rounds after one round with all online (210 blocks, more than the reach of 158 above the last
/// height of the first round), every height that had `T` prevotes leaves the window, and the
/// expected prevoted height keeps its value.
#[test]
fn a_stall_longer_than_the_reach_keeps_the_expected_height() {
    let p = Profile {
        seats: 53,
        rounds: 8,
        offline: 0,
        miss: 0,
        switch: 0,
        byz: 0,
        lowball: 0,
        stall: Some((1, 7, 18)),
        seat_changes: false,
        seed: 7,
    };
    let headers = chain(&p);
    let params = Params::iceroot();
    let members: Vec<Address> = (0..53).map(account).collect();
    let mut t = Tally::anchored(&params, 0, &members).unwrap();
    let t36 = u32::from(params.threshold);
    let mut emptied_at = None;
    for &s in &headers {
        take(&mut t, s);
        let quorum_in_window = t.window().any(|(_, pv, _)| pv >= t36);
        if t.tip() > 53 + params.reach && !quorum_in_window && emptied_at.is_none() {
            emptied_at = Some((t.tip(), t.expected_max_height_prevoted()));
        }
        if let Some((_, held)) = emptied_at {
            assert!(t.expected_max_height_prevoted() >= held);
        }
    }
    let (_, held) = emptied_at.expect("the window lost every height with T prevotes");
    assert!(
        held > 0,
        "the expected height held its value through the stall"
    );
}

/// One block whose round start changes two seats: the part merged from the changes in descending
/// account order is the part of the same changes in ascending order, byte for byte, it reads back
/// at its height, and it takes the block back to the anchor.
#[test]
fn the_seat_changes_of_a_block_merge_into_one_part_in_any_order() {
    let params = Params::scaled(4);
    let members: Vec<Address> = (0..4).map(account).collect();
    let anchored = Tally::anchored(&params, 1, &members).unwrap();
    let block = |changes: &[(u32, u32)]| {
        let mut t = anchored.clone();
        let mut ops: Vec<Applied> = changes
            .iter()
            .map(|&(out, inn)| t.seat_change(account(out), account(inn), 2).unwrap())
            .collect();
        let mhp = t.expected_max_height_prevoted();
        ops.push(t.apply(&votes(&t, 0, 0, mhp)).unwrap());
        (t, BlockTallyUndo::from_ops(&ops).unwrap())
    };
    let (descending, part) = block(&[(3, 7), (1, 5)]);
    let (ascending, sorted) = block(&[(1, 5), (3, 7)]);
    assert_eq!(descending, ascending);
    assert_eq!(part, sorted);
    let (mut bytes, mut sorted_bytes) = (Vec::new(), Vec::new());
    part.encode(&mut bytes);
    sorted.encode(&mut sorted_bytes);
    assert_eq!(bytes, sorted_bytes);
    assert_eq!(part.encoded_len(), bytes.len());
    let read = BlockTallyUndo::decode(&bytes, 2, &params).unwrap();
    assert_eq!(read, part);
    let mut t = descending;
    read.revert(&mut t, 2).unwrap();
    assert_eq!(t, anchored);
}
