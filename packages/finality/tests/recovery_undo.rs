//! The undo of a re-anchor (`docs/spec/state.md`, the tally part of a block's undo record, form 2,
//! as ruled for the recovery record of `docs/finality.md` section 14.2): the block whose round
//! start applied a record keeps the tally after its parent, and its revert gives that tally back
//! exactly. Every part here is made by the production code from plain headers and re-anchors, and
//! every byte read is a byte the production encoder wrote: no key, no signature, no byte changed.

use heartwood_crypto::blocks::BlockId;
use heartwood_finality::block_undo::{reanchor_size_bound, size_bound};
use heartwood_finality::record::chain_record_bound;
use heartwood_finality::{Applied, threshold};
use heartwood_finality::{BlockTallyUndo, HeaderVotes, Malformed, Params, Tally, TallyError};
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

fn params(seats: u8) -> Params {
    Params {
        seats,
        threshold: threshold(seats),
        reach: 3 * u32::from(seats) - 1,
        round_slots: u32::from(seats),
        election_check_rounds: 24,
        seats_per_change: 1,
        stall_alert_rounds: 4,
        stall_pause_rounds: 24,
        jail_election_checks: 8,
        withheld_rounds: 128,
    }
}

/// The honest header at the next height of `tally` by `producer`, whose last block was `last`.
fn header(tally: &Tally, producer: Address, last: u32) -> HeaderVotes {
    let height = tally.tip() + 1;
    HeaderVotes {
        height,
        producer,
        max_height_previously_forged: last,
        max_height_prevoted: tally.expected_max_height_prevoted(),
        block_id: BlockId::from_bytes([height as u8; 32]),
    }
}

/// A tally of `seats` seats (accounts 0 to `seats - 1`) from the genesis anchor after `headers`
/// honest headers in turn: counts in its window and members with own blocks and prevoted heights.
fn live_tally(seats: u8, headers: u32) -> Tally {
    let members: Vec<Address> = (0..u32::from(seats)).map(account).collect();
    let mut tally = Tally::anchored(&params(seats), 1, &members).expect("anchored");
    let mut last = vec![0u32; usize::from(seats)];
    for i in 0..headers {
        let producer = (i % u32::from(seats)) as usize;
        let next = header(&tally, members[producer], last[producer]);
        tally.apply(&next).expect("an honest header");
        last[producer] = next.height;
    }
    tally
}

/// The crossing block on `parent`: the re-anchors of `records` (anchor, members) in order, then the
/// header of `producer` with `MHPF` `mhpf`. Answers the tally after the block and its part of form 1.
fn crossing(
    parent: &Tally,
    records: &[(u32, Vec<Address>)],
    producer: Address,
    mhpf: u32,
) -> (Tally, BlockTallyUndo) {
    let mut tally = parent.clone();
    for (anchor, members) in records {
        tally = tally
            .reanchored(*anchor, members)
            .expect("a record that applies");
    }
    let applied: Applied = tally
        .apply(&header(&tally, producer, mhpf))
        .expect("the crossing header");
    let part = BlockTallyUndo::from_ops(&[applied]).expect("one header");
    (tally, part)
}

fn bytes(part: &BlockTallyUndo) -> Vec<u8> {
    let mut out = Vec::new();
    part.encode(&mut out);
    out
}

/// The record re-anchors the tally after block 9 at 5 with two old members and two new ones; the
/// crossing block 10 is made by an old member.
fn worked() -> (Tally, Tally, BlockTallyUndo, BlockTallyUndo) {
    let parent = live_tally(4, 8);
    assert_eq!(parent.tip(), 9);
    let members = vec![account(0), account(1), account(5), account(6)];
    let (after, form_one) = crossing(&parent, &[(5, members)], account(1), 7);
    let form_two = form_one
        .clone()
        .with_reanchor(parent.clone(), 10)
        .expect("the parent of the crossing block");
    (parent, after, form_one, form_two)
}

#[test]
fn the_part_of_a_re_anchor_holds_the_parent_tally_and_takes_the_crossing_block_back_to_it() {
    let (parent, after, form_one, form_two) = worked();
    let (one, two) = (bytes(&form_one), bytes(&form_two));
    let record = parent.record();
    // The bytes: the form byte 2, the parent's tally record, then form 1 after its form byte.
    assert_eq!((one[0], two[0]), (1, 2));
    assert_eq!(&two[1..1 + record.len()], record.as_slice());
    assert_eq!(&two[1 + record.len()..], &one[1..]);
    assert_eq!(two.len(), 1 + record.len() + one.len() - 1);
    assert_eq!(form_two.encoded_len(), two.len());
    assert_eq!(form_one.encoded_len(), one.len());
    assert!(two.len() as u64 <= reanchor_size_bound(4, 11));
    assert!(form_two.is_reanchor() && !form_one.is_reanchor());
    assert_eq!(form_two.reanchored_from(), Some(&parent));
    // The finalized height before the block is the parent's, not the re-anchored one.
    assert_eq!(form_one.finalized(), 5);
    assert_eq!(form_two.finalized(), parent.finalized_height());
    // The reader gives the part back, and its revert gives the parent's tally exactly, so the
    // finality section of the digest is the parent's again.
    let params = params(4);
    let (read, rest) =
        BlockTallyUndo::decode_prefix_in(&two, 10, &params, true, true).expect("read");
    assert!(rest.is_empty());
    assert_eq!(read, form_two);
    for part in [&form_two, &read] {
        let mut tally = after.clone();
        part.revert(&mut tally, 10).expect("revert");
        assert_eq!(tally, parent);
        assert_eq!(tally.section_payload(), parent.section_payload());
    }
    // The part of form 1 alone takes the block back to the re-anchored tally, not to the parent.
    let mut tally = after.clone();
    form_one.revert(&mut tally, 10).expect("revert");
    assert_eq!(tally, parent.reanchored(5, &after_members(&after)).unwrap());
    assert_ne!(tally, parent);
}

fn after_members(tally: &Tally) -> Vec<Address> {
    tally.validators().map(|(account, _)| *account).collect()
}

#[test]
fn a_part_of_form_2_is_read_only_where_the_chain_allows_it_and_at_its_own_height() {
    let (_, _, form_one, form_two) = worked();
    let (one, two) = (bytes(&form_one), bytes(&form_two));
    let params = params(4);
    let unknown = Malformed("an unknown form of the part");
    // A chain that does not enforce finality: the form is unknown to its reader.
    assert_eq!(
        BlockTallyUndo::decode_prefix(&two, 10, &params).map(|(part, _)| part),
        Err(unknown)
    );
    assert_eq!(
        BlockTallyUndo::decode_prefix_in(&two, 10, &params, false, true).map(|(part, _)| part),
        Err(unknown)
    );
    assert_eq!(
        BlockTallyUndo::decode(&two, 10, &params).map(|_| ()),
        Err(unknown)
    );
    // Read at another height, the parent's tally record is not the record of the tip below it.
    assert_eq!(
        BlockTallyUndo::decode_prefix_in(&two, 11, &params, true, true).map(|(part, _)| part),
        Err(Malformed("the anchor, the finalized height and the tip"))
    );
    // At a block that opened no round the form is refused where the chain allows it, by the
    // reader, and read at a block that opened one.
    assert_eq!(
        BlockTallyUndo::decode_prefix_in(&two, 10, &params, true, false).map(|(part, _)| part),
        Err(Malformed(
            "a part of form 2 at a block that opened no round"
        ))
    );
    assert_eq!(
        BlockTallyUndo::decode_prefix_in(&two, 10, &params, false, false).map(|(part, _)| part),
        Err(unknown)
    );
    assert_eq!(
        BlockTallyUndo::decode_prefix_in(&two, 10, &params, true, true).map(|(part, _)| part),
        Ok(form_two.clone())
    );
    // Form 1 reads the same under both readers, whatever they are told of the round.
    for (reanchor, opened) in [(false, false), (false, true), (true, false), (true, true)] {
        let read = BlockTallyUndo::decode_prefix_in(&one, 10, &params, reanchor, opened);
        assert_eq!(read.map(|(part, _)| part), Ok(form_one.clone()));
    }
    let plain = BlockTallyUndo::decode_prefix(&one, 10, &params).expect("form 1");
    let allowed = BlockTallyUndo::decode_prefix_in(&one, 10, &params, true, true).expect("form 1");
    assert_eq!(plain, allowed);
    assert_eq!(plain.0, form_one);
}

#[test]
fn only_a_part_without_seat_changes_on_the_parent_of_its_block_takes_a_re_anchor() {
    let (parent, _, form_one, form_two) = worked();
    // The parent tally of another block.
    assert_eq!(
        form_one.clone().with_reanchor(parent.clone(), 11),
        Err(TallyError::AnchorOutOfRange)
    );
    let mut older = parent.clone();
    let _ = older
        .apply(&header(&parent, account(2), 8))
        .expect("header");
    assert_eq!(
        form_one.clone().with_reanchor(older, 10),
        Err(TallyError::AnchorOutOfRange)
    );
    // A part that holds the parent already.
    assert_eq!(
        form_two.with_reanchor(parent.clone(), 10),
        Err(TallyError::BadSeatChange)
    );
    // A block that seats a validator one for one derives a seat change: not a re-anchor.
    let mut seated = parent.clone();
    let change = seated
        .seat_change(account(3), account(7), 10)
        .expect("a seat change");
    let head = seated
        .apply(&header(&seated, account(1), 7))
        .expect("header");
    let part = BlockTallyUndo::from_ops(&[change, head]).expect("one block");
    assert_eq!(
        part.with_reanchor(parent.clone(), 10),
        Err(TallyError::BadSeatChange)
    );
    // An ordinary block on the parent: its heights before the header are the parent's own, and
    // the parent's expected height is above its finalized height, which no re-anchor leaves.
    assert!(parent.finalized_height() < parent.expected_max_height_prevoted());
    let mut plain = parent.clone();
    let head = plain
        .apply(&header(&parent, account(1), 7))
        .expect("header");
    let part = BlockTallyUndo::from_ops(&[head]).expect("one block");
    assert_eq!(
        part.with_reanchor(parent, 10),
        Err(TallyError::AnchorOutOfRange)
    );
}

#[test]
fn two_records_at_one_block_keep_one_parent_tally_and_revert_to_it() {
    let parent = live_tally(4, 8);
    let first = vec![account(0), account(1), account(2), account(5)];
    let second = vec![account(1), account(5), account(6), account(7)];
    let (after, part) = crossing(&parent, &[(4, first), (6, second)], account(5), 0);
    assert_eq!(part.finalized(), 6);
    let part = part.with_reanchor(parent.clone(), 10).expect("form 2");
    let encoded = bytes(&part);
    let (read, _) =
        BlockTallyUndo::decode_prefix_in(&encoded, 10, &params(4), true, true).expect("read");
    let mut tally = after;
    read.revert(&mut tally, 10).expect("revert");
    assert_eq!(tally, parent);
}

#[test]
fn the_size_bound_of_form_2_adds_the_largest_tally_record() {
    assert_eq!(chain_record_bound(4, 11), 484);
    assert_eq!(reanchor_size_bound(4, 11), size_bound(4, 11) + 484);
    assert_eq!(reanchor_size_bound(53, 158), 13_849);
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(cases(256)))]

    /// For any parent tally, any record that applies to it (an anchor from its finalized height to
    /// its tip, any set of `N` accounts) and any producer of the record's set, the part of form 2
    /// reads back to itself, is form 1 after the parent's record, and its revert gives the parent.
    #[test]
    fn every_crossing_block_reverts_to_its_parent_tally(
        seats in prop::sample::select(vec![4u8, 7]),
        headers in 0u32..40,
        anchor_pick in any::<u32>(),
        members_pick in prop::collection::btree_set(0u32..20, 7),
        producer_pick in any::<usize>(),
        mhpf_pick in any::<u32>(),
    ) {
        let parent = live_tally(seats, headers);
        let (finalized, tip) = (parent.finalized_height(), parent.tip());
        let anchor = finalized + anchor_pick % (tip - finalized + 1);
        let members: Vec<Address> =
            members_pick.iter().take(usize::from(seats)).map(|i| account(*i)).collect();
        prop_assume!(members.len() == usize::from(seats));
        let producer = members[producer_pick % members.len()];
        let height = tip + 1;
        let (after, form_one) =
            crossing(&parent, &[(anchor, members)], producer, mhpf_pick % height);
        let form_two = form_one.clone().with_reanchor(parent.clone(), height).unwrap();
        let (one, two) = (bytes(&form_one), bytes(&form_two));
        let record = parent.record();
        prop_assert_eq!(&two[1 + record.len()..], &one[1..]);
        prop_assert_eq!(two.len(), form_two.encoded_len());
        prop_assert!(two.len() as u64 <= reanchor_size_bound(seats, parent.params().reach));
        let (read, rest) =
            BlockTallyUndo::decode_prefix_in(&two, height, parent.params(), true, true).unwrap();
        prop_assert!(rest.is_empty());
        prop_assert_eq!(&read, &form_two);
        prop_assert_eq!(read.finalized(), finalized);
        let mut tally = after;
        read.revert(&mut tally, height).unwrap();
        prop_assert_eq!(tally, parent);
    }
}
