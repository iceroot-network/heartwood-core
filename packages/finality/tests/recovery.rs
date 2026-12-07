//! The recovery record's rules on plain values (`docs/finality.md` section 14.2;
//! `heartwood_finality::recovery` and `Tally::reanchored`): the worked cases of the group's design
//! and the readings ruled for it, and the properties of I-10 on plain values (the record never
//! lowers the finalized height, and after it no count from before survives).
//!
//! The stored vectors of V-F7 run against the same functions in the difftest's `fin_vectors`
//! (every `due_records`, `application_decision`, `install_refusals`, `anchor_bound` and
//! `reanchor` row). Every input here is a plain value: no key, no signature, no encoded object.

use heartwood_crypto::blocks::BlockId;
use heartwood_crypto::managers::Recovery;
use heartwood_finality::recovery::{
    Configured, Decided, Decision, DueRecord, InstallFacts, InstallRefusal, NotApplicable,
    RecordId, RestartRefusal, anchor_bound_ok, decide, decide_in_order, due_at, due_records,
    install_refusals, install_refusals_with_change, restart_refusal,
};
use heartwood_finality::{HeaderVotes, Params, Tally, TallyError, threshold};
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

fn id(round: u32, set_id: u32) -> RecordId {
    RecordId { round, set_id }
}

fn due(set_id: u32, anchor_height: u32) -> DueRecord {
    DueRecord {
        set_id,
        anchor_height,
        anchor_is_ancestor: true,
        listed_registered: true,
    }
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

/// A tally of four seats from the genesis anchor after `headers` honest headers in turn: counts in
/// its window and members with their own blocks and prevoted heights.
fn live_tally(headers: u32) -> Tally {
    let members: Vec<Address> = (0..4).map(account).collect();
    let mut tally = Tally::anchored(&params(4), 1, &members).expect("anchored");
    let mut last = [0u32; 4];
    for i in 0..headers {
        let producer = (i % 4) as usize;
        let height = tally.tip() + 1;
        let header = HeaderVotes {
            height,
            producer: members[producer],
            max_height_previously_forged: last[producer],
            max_height_prevoted: tally.expected_max_height_prevoted(),
            block_id: BlockId::from_bytes([0; 32]),
        };
        tally.apply(&header).expect("an honest header");
        last[producer] = height;
    }
    tally
}

#[test]
fn a_record_is_void_exactly_when_finality_passed_its_anchor_whatever_else_holds() {
    // The parent's finalized height 1000, its sequence 2.
    for (anchor, set_id, ancestor, registered, want) in [
        (999, 3, true, true, Decision::Void),
        (999, 1, false, false, Decision::Void),
        (1000, 3, true, true, Decision::Apply),
        (1001, 3, true, true, Decision::Apply),
        (
            1000,
            2,
            true,
            true,
            Decision::Reject(NotApplicable::SequenceNotAbove),
        ),
        (
            1000,
            1,
            false,
            false,
            Decision::Reject(NotApplicable::SequenceNotAbove),
        ),
        (
            1000,
            3,
            false,
            false,
            Decision::Reject(NotApplicable::AnchorNotAncestor),
        ),
        (
            1000,
            3,
            true,
            false,
            Decision::Reject(NotApplicable::ListedNotRegistered),
        ),
    ] {
        let record = DueRecord {
            set_id,
            anchor_height: anchor,
            anchor_is_ancestor: ancestor,
            listed_registered: registered,
        };
        assert_eq!(decide(&record, 1000, 2), want, "{record:?}");
    }
    assert_eq!(
        NotApplicable::ListedNotRegistered.reason(),
        "a listed account is not a registered validator"
    );
}

#[test]
fn records_due_at_one_block_are_decided_each_on_the_state_the_earlier_ones_left() {
    // The first record moves the finalized height to 50 and the sequence to 3. A second record
    // anchored between the parent's finalized height (40) and 50 is then void, not applied (applied
    // on the parent's state it would lower the finalized height to 45).
    assert_eq!(
        decide_in_order(&[due(3, 50), due(4, 45)], 40, 1),
        Ok(vec![Decision::Apply, Decision::Void])
    );
    assert_eq!(decide(&due(4, 45), 40, 1), Decision::Apply);
    // Its set id is judged against the first record's.
    assert_eq!(
        decide_in_order(&[due(3, 50), due(3, 60)], 40, 1),
        Err((1, NotApplicable::SequenceNotAbove))
    );
    assert_eq!(
        decide_in_order(&[due(3, 50), due(4, 60)], 40, 1),
        Ok(vec![Decision::Apply, Decision::Apply])
    );
    // A void record changes nothing: the next is decided on the parent's values.
    assert_eq!(
        decide_in_order(&[due(2, 90), due(6, 100)], 100, 5),
        Ok(vec![Decision::Void, Decision::Apply])
    );
    // The first record that is not applicable makes the block invalid; no later one is decided.
    let mut foreign = due(6, 100);
    foreign.anchor_is_ancestor = false;
    assert_eq!(
        decide_in_order(&[foreign, due(7, 110)], 100, 5),
        Err((0, NotApplicable::AnchorNotAncestor))
    );
    assert_eq!(decide_in_order(&[], 100, 5), Ok(vec![]));
}

#[test]
fn a_record_is_due_once_at_the_first_block_at_or_past_its_round() {
    let records = [id(3, 2), id(4, 3)];
    // The first slot of round 3 missed: the first block of round 4 applies both, in order.
    assert_eq!(due_at(&records, 2, 4), vec![id(3, 2), id(4, 3)]);
    // Round 3 left empty, round 4's opener: the same.
    assert_eq!(due_at(&records, 2, 5), vec![id(3, 2), id(4, 3)]);
    // Each in its own round.
    assert_eq!(due_at(&records, 2, 3), vec![id(3, 2)]);
    assert_eq!(due_at(&records, 3, 4), vec![id(4, 3)]);
    // A record of the parent's round or earlier is not due again; a block of the parent's round
    // has none due.
    assert_eq!(due_at(&records, 4, 9), vec![]);
    assert_eq!(due_at(&records, 2, 2), vec![]);
    assert_eq!(due_at(&records, 3, 3), vec![]);
    // The reference's form: what is decided is never due again.
    assert_eq!(due_records(&records, 9, &[id(3, 2)]), vec![id(4, 3)]);
    assert_eq!(
        due_records(&[id(4, 3), id(3, 2)], 9, &[]),
        vec![id(3, 2), id(4, 3)]
    );
}

#[test]
fn the_re_anchor_clears_every_count_and_field_and_leaves_the_tip_where_it_was() {
    let before = live_tally(30);
    let finalized = before.finalized_height();
    assert!(finalized > 1 && before.window().count() > 0);
    assert!(
        before
            .validators()
            .any(|(_, v)| v.max_prevoted > 0 && !v.own_blocks.is_empty())
    );
    let members: Vec<Address> = [1, 2, 3, 4].into_iter().map(account).collect();
    for anchor in [finalized, finalized + 1, before.tip()] {
        let after = before.reanchored(anchor, &members).expect("in range");
        assert_eq!(after.anchor(), anchor);
        assert_eq!(after.finalized_height(), anchor);
        assert_eq!(after.expected_max_height_prevoted(), anchor);
        assert_eq!(after.tip(), before.tip());
        assert_eq!(after.window().count(), 0);
        let seated: Vec<Address> = after.validators().map(|(a, _)| *a).collect();
        assert_eq!(seated, members);
        for (_, v) in after.validators() {
            assert_eq!(
                (v.seat_start, v.max_prevoted, v.max_precommitted, v.last_own),
                (anchor + 1, 0, 0, 0)
            );
            assert!(v.own_blocks.is_empty());
        }
    }
    assert_eq!(
        before.reanchored(finalized - 1, &members),
        Err(TallyError::AnchorOutOfRange)
    );
    assert_eq!(
        before.reanchored(before.tip() + 1, &members),
        Err(TallyError::AnchorOutOfRange)
    );
    assert_eq!(
        before.reanchored(finalized, &[account(1), account(1)]),
        Err(TallyError::DuplicateMember)
    );
    // The next header after the re-anchor is at the old tip plus one, and later headers imply votes
    // for the heights above the anchor as usual.
    let mut after = before.reanchored(finalized, &members).expect("in range");
    let header = HeaderVotes {
        height: before.tip() + 1,
        producer: account(4),
        max_height_previously_forged: 0,
        max_height_prevoted: finalized,
        block_id: BlockId::from_bytes([0; 32]),
    };
    after.apply(&header).expect("the next height");
    assert_eq!(
        Tally::anchored_below_tip(&params(4), 10, &members, 9),
        Err(TallyError::AnchorOutOfRange)
    );
}

fn record(round: u32, set_id: u32, anchor_height: u32, anchor_id: u8) -> Recovery {
    Recovery::new(
        round,
        set_id,
        anchor_height,
        BlockId::from_bytes([anchor_id; 32]),
        vec![account(1), account(2), account(3)],
        3,
    )
    .expect("a record of three seats")
}

fn synced() -> InstallFacts {
    InstallFacts {
        synced: true,
        current_sequence: 4,
        finalized_round: 90,
        release_finalized_height: 900,
        local_finalized_height: 950,
        anchor_id_at_height: Some(BlockId::from_bytes([7; 32])),
        conflicting_finalized: false,
        release_round: 88,
        listed_registered: true,
    }
}

#[test]
fn a_listed_account_that_is_not_registered_refuses_the_installation_last_and_on_a_synced_node_only()
{
    let ok = record(100, 5, 950, 7);
    let mut unlisted = synced();
    unlisted.listed_registered = false;
    assert_eq!(
        install_refusals(&ok, 3, &unlisted),
        vec![InstallRefusal::ListedNotRegistered]
    );
    assert_eq!(
        InstallRefusal::ListedNotRegistered.code(),
        "listed_not_registered"
    );
    // Last in the order: after every other check that fails, the synced-only ones included.
    let late = record(89, 4, 949, 8);
    let mut every = unlisted;
    every.conflicting_finalized = true;
    assert_eq!(
        install_refusals(&late, 4, &every),
        vec![
            InstallRefusal::Shape,
            InstallRefusal::ConflictingFinalizedBlock,
            InstallRefusal::SetIdNotAboveCurrentSequence,
            InstallRefusal::RoundNotFuture,
            InstallRefusal::AnchorBelowFinality,
            InstallRefusal::AnchorMismatch,
            InstallRefusal::ListedNotRegistered,
        ]
    );
    let mut missing = unlisted;
    missing.anchor_id_at_height = None;
    assert_eq!(
        install_refusals(&ok, 3, &missing),
        vec![
            InstallRefusal::AnchorMissing,
            InstallRefusal::ListedNotRegistered
        ]
    );
    // Not synced: the accounts are not judged (the decision at the crossing judges them on the
    // parent's state), as the sequence and the anchor block are not.
    let mut behind = unlisted;
    behind.synced = false;
    assert_eq!(install_refusals(&ok, 3, &behind), vec![]);
    let mut behind_late = every;
    behind_late.synced = false;
    assert_eq!(
        install_refusals(&late, 4, &behind_late),
        vec![
            InstallRefusal::Shape,
            InstallRefusal::ConflictingFinalizedBlock,
            InstallRefusal::RoundNotFuture,
            InstallRefusal::AnchorBelowFinality,
        ]
    );
}

#[test]
fn the_installation_checks_name_every_failure_in_their_order() {
    let ok = record(100, 5, 950, 7);
    assert_eq!(install_refusals(&ok, 3, &synced()), vec![]);
    assert_eq!(
        install_refusals(&ok, 4, &synced()),
        vec![InstallRefusal::Shape]
    );
    // The round may equal the later of the two finalized rounds, the anchor the higher of the two
    // finalized heights; the set id must be above the current sequence.
    assert_eq!(
        install_refusals(&record(90, 5, 950, 7), 3, &synced()),
        vec![]
    );
    let late = record(89, 4, 949, 8);
    assert_eq!(
        install_refusals(&late, 3, &synced())
            .iter()
            .map(|r| r.code())
            .collect::<Vec<_>>(),
        vec![
            "set_id_not_above_current_sequence",
            "round_not_future",
            "anchor_below_finality",
            "anchor_mismatch"
        ]
    );
    let mut missing = synced();
    missing.anchor_id_at_height = None;
    missing.conflicting_finalized = true;
    assert_eq!(
        install_refusals(&ok, 3, &missing),
        vec![
            InstallRefusal::ConflictingFinalizedBlock,
            InstallRefusal::AnchorMissing
        ]
    );
    // Not synced: the sequence and the anchor block are not judged.
    let mut behind = missing;
    behind.synced = false;
    behind.conflicting_finalized = false;
    assert_eq!(install_refusals(&late, 3, &behind).len(), 2);
    assert_eq!(install_refusals(&ok, 3, &behind), vec![]);
}

/// While a set change is pending at the installation (recorded, not yet in effect), the change can
/// take effect before the record's round without finality passing the anchor and raise the
/// sequence by one: a record one above the current sequence would then be not applicable at its
/// round, so the installation asks for at least the current sequence plus 2.
#[test]
fn install_refuses_a_set_id_that_the_pending_change_reaches() {
    let pending = synced();
    // The current sequence is 4: set id 5 is the sequence the pending change reaches.
    assert_eq!(
        install_refusals_with_change(&record(100, 5, 950, 7), 3, &pending, true),
        vec![InstallRefusal::SetIdReachedByPendingChange]
    );
    assert_eq!(
        InstallRefusal::SetIdReachedByPendingChange.code(),
        "set_id_reached_by_pending_change"
    );
    // Sequence plus 2 and above install.
    assert_eq!(
        install_refusals_with_change(&record(100, 6, 950, 7), 3, &pending, true),
        vec![]
    );
    assert_eq!(
        install_refusals_with_change(&record(100, 9, 950, 7), 3, &pending, true),
        vec![]
    );
    // A set id not above the sequence keeps its own refusal only, in its place in the order.
    let late = record(89, 4, 949, 8);
    assert_eq!(
        install_refusals_with_change(&late, 3, &pending, true),
        vec![
            InstallRefusal::SetIdNotAboveCurrentSequence,
            InstallRefusal::RoundNotFuture,
            InstallRefusal::AnchorBelowFinality,
            InstallRefusal::AnchorMismatch,
        ]
    );
    // In the order: after the sequence's place, before the round.
    let early = record(89, 5, 950, 7);
    assert_eq!(
        install_refusals_with_change(&early, 3, &pending, true),
        vec![
            InstallRefusal::SetIdReachedByPendingChange,
            InstallRefusal::RoundNotFuture,
        ]
    );
    // Not synced: judged with the sequence, so deferred with it.
    let mut behind = pending;
    behind.synced = false;
    behind.anchor_id_at_height = None;
    assert_eq!(
        install_refusals_with_change(&record(100, 5, 950, 7), 3, &behind, true),
        vec![]
    );
}

/// With no set change pending at the installation, the current sequence plus 1 still installs, and
/// the checks are those of `install_refusals`.
#[test]
fn install_accepts_a_set_id_one_above_the_sequence_when_no_change_is_pending() {
    let ok = record(100, 5, 950, 7);
    assert_eq!(
        install_refusals_with_change(&ok, 3, &synced(), false),
        vec![]
    );
    let mut missing = synced();
    missing.anchor_id_at_height = None;
    missing.conflicting_finalized = true;
    for (rec, seats, facts) in [
        (ok.clone(), 3, synced()),
        (ok.clone(), 4, synced()),
        (record(89, 4, 949, 8), 3, synced()),
        (record(89, 5, 950, 7), 3, synced()),
        (ok, 3, missing),
    ] {
        assert_eq!(
            install_refusals_with_change(&rec, seats, &facts, false),
            install_refusals(&rec, seats, &facts)
        );
    }
}

fn decided(round: u32, set_id: u32, hash: u8, height: u32) -> Decided {
    Decided {
        id: id(round, set_id),
        hash: [hash; 32],
        height,
    }
}

fn configured(round: u32, set_id: u32, hash: u8) -> Configured {
    Configured {
        id: id(round, set_id),
        hash: [hash; 32],
    }
}

#[test]
fn a_start_refuses_a_decided_record_the_release_changed_or_dropped_and_a_record_it_crossed_undecided()
 {
    let first_at = |round: u32| Some(round * 53 - 40);
    let release = [configured(3, 2, 0xaa), configured(9, 3, 0xbb)];
    // Agreed rows and a future record: nothing else is checked.
    assert_eq!(
        restart_refusal(&[decided(3, 2, 0xaa, 110)], &release, 5, first_at),
        None
    );
    assert_eq!(restart_refusal(&[], &release, 2, first_at), None);
    // A row of a record the release holds with another hash, or no longer holds.
    assert_eq!(
        restart_refusal(&[decided(3, 2, 0xab, 110)], &release, 5, first_at),
        Some(RestartRefusal::Changed {
            id: id(3, 2),
            height: 110
        })
    );
    assert_eq!(
        restart_refusal(&[decided(3, 7, 0xaa, 110)], &release, 5, first_at),
        Some(RestartRefusal::Changed {
            id: id(3, 7),
            height: 110
        })
    );
    // A record at or below the tip's round that no row decided: the chain crossed it without it.
    assert_eq!(
        restart_refusal(&[], &release, 3, first_at),
        Some(RestartRefusal::NotDecided {
            id: id(3, 2),
            height: Some(119)
        })
    );
    assert_eq!(
        restart_refusal(&[decided(3, 2, 0xaa, 110)], &release, 9, first_at),
        Some(RestartRefusal::NotDecided {
            id: id(9, 3),
            height: Some(437)
        })
    );
    // The decided rows are judged first.
    assert_eq!(
        restart_refusal(&[decided(3, 2, 0x01, 110)], &release, 9, first_at),
        Some(RestartRefusal::Changed {
            id: id(3, 2),
            height: 110
        })
    );
}

#[test]
fn the_anchor_may_equal_the_highest_counted_record() {
    assert!(anchor_bound_ok(100, &[99, 100]));
    assert!(!anchor_bound_ok(100, &[100, 101]));
    assert!(anchor_bound_ok(0, &[]));
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(cases(512)))]

    /// I-10 on plain values: a record is void exactly when its anchor lies below the parent's
    /// finalized height; an applied record re-anchors at its anchor, never below the parent's
    /// finalized height, with an empty window, fresh members and the tip unmoved.
    #[test]
    fn an_applied_record_never_lowers_the_finalized_height(
        headers in 0u32..60,
        offset in 0u32..80,
        set_id in 0u32..6,
        sequence in 0u32..6,
    ) {
        let parent = live_tally(headers);
        let anchor = offset;
        let decision = decide(&due(set_id, anchor), parent.finalized_height(), sequence);
        prop_assert_eq!(decision == Decision::Void, anchor < parent.finalized_height());
        let members: Vec<Address> = (2..6).map(account).collect();
        match parent.reanchored(anchor, &members) {
            Ok(after) => {
                prop_assert!(anchor >= parent.finalized_height() && anchor <= parent.tip());
                prop_assert_eq!(after.finalized_height(), anchor);
                prop_assert!(after.finalized_height() >= parent.finalized_height());
                prop_assert_eq!(after.tip(), parent.tip());
                prop_assert_eq!(after.window().count(), 0);
                for (_, v) in after.validators() {
                    prop_assert_eq!(v.seat_start, anchor + 1);
                    prop_assert!(v.own_blocks.is_empty() && v.max_prevoted == 0 && v.last_own == 0);
                }
            }
            Err(error) => {
                prop_assert_eq!(error, TallyError::AnchorOutOfRange);
                prop_assert!(anchor < parent.finalized_height() || anchor > parent.tip());
            }
        }
        if decision == Decision::Apply {
            prop_assert!(set_id > sequence);
        }
    }

    /// Several records at one block: the finalized height and the sequence the decisions walk
    /// through never decrease, and the decisions are those of `decide` on the state each earlier
    /// record left.
    #[test]
    fn the_decisions_of_one_block_never_lower_finality_or_the_sequence(
        records in proptest::collection::vec((0u32..8, 0u32..120, any::<bool>()), 0..5),
        finalized in 0u32..100,
        sequence in 0u32..4,
    ) {
        let due: Vec<DueRecord> = (records.iter())
            .map(|(set_id, anchor, ancestor)| DueRecord {
                set_id: *set_id,
                anchor_height: *anchor,
                anchor_is_ancestor: *ancestor,
                listed_registered: true,
            })
            .collect();
        let (mut fin, mut seq) = (finalized, sequence);
        match decide_in_order(&due, finalized, sequence) {
            Ok(decisions) => {
                prop_assert_eq!(decisions.len(), due.len());
                for (record, decision) in due.iter().zip(&decisions) {
                    prop_assert_eq!(*decision, decide(record, fin, seq));
                    if *decision == Decision::Apply {
                        prop_assert!(record.anchor_height >= fin && record.set_id > seq);
                        fin = record.anchor_height;
                        seq = record.set_id;
                    }
                }
            }
            Err((index, reason)) => {
                for record in &due[..index] {
                    if decide(record, fin, seq) == Decision::Apply {
                        fin = record.anchor_height;
                        seq = record.set_id;
                    }
                }
                prop_assert_eq!(decide(&due[index], fin, seq), Decision::Reject(reason));
            }
        }
    }

    /// The due rule by the chain is the reference's rule with the records at or below the parent's
    /// round decided, and along a chain of increasing rounds every record is due at exactly one
    /// block.
    #[test]
    fn every_record_is_due_at_exactly_one_block_of_a_chain(
        rounds in proptest::collection::btree_set(2u32..40, 1..6),
        steps in proptest::collection::vec(1u32..5, 1..30),
    ) {
        let records: Vec<RecordId> = (rounds.iter().enumerate())
            .map(|(i, round)| id(*round, i as u32 + 1))
            .collect();
        let mut seen: Vec<RecordId> = Vec::new();
        let mut parent = 1u32;
        for step in steps {
            let block = parent + step;
            let decided: Vec<RecordId> =
                records.iter().copied().filter(|r| r.round <= parent).collect();
            let due = due_at(&records, parent, block);
            prop_assert_eq!(&due, &due_records(&records, block, &decided));
            for record in &due {
                prop_assert!(!seen.contains(record));
                prop_assert!(record.round > parent && record.round <= block);
            }
            seen.extend(due);
            parent = block;
        }
        // The chain starts at a block of round 1; a record's round is 2 or more.
        let crossed: Vec<RecordId> =
            records.iter().copied().filter(|r| r.round <= parent).collect();
        prop_assert_eq!(seen, crossed);
    }
}
