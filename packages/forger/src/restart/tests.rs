//! The restart rules on plain values: the previous forged height, the skip, the check of the
//! view, the restart rule and the values of a confirmation.

use heartwood_crypto::blocks::BlockId;
use heartwood_finality::{Contradiction, HeaderVotes};
use heartwood_primitives::{Address, KeyId};

use super::*;
use crate::seams::Signed;

fn record(height: u32, forged: u32, prevoted: u32) -> SigningRecordByValidator {
    SigningRecordByValidator {
        chain_id: 7,
        genesis_hash: [1; 32],
        validator: Address::from_bytes([2; 32]),
        key_id: KeyId([3; 32]),
        last: Signed {
            height,
            slot: 50,
            id: BlockId::from_bytes([4; 32]),
            bytes: vec![5],
        },
        max_height_previously_forged: forged,
        max_height_prevoted: prevoted,
        confirmed_at: None,
    }
}

#[test]
fn the_decision_table_of_the_specification() {
    // A record of height 100, MHPF 50 and MHP 40, and ownLatest 90.
    let rec = record(100, 50, 40);
    let decide = |height, view| forge_decision(Some(&rec), 90, height, view);
    // prev is 100: the forger skips at height 100.
    assert_eq!(
        decide(100, 40),
        Err(Skip::PreviousForgedNotBelowHeight {
            prev: 100,
            height: 100
        })
    );
    // It signs at height 101 with (100, 40) when the view says 40 and with (100, 41) at 41.
    assert_eq!(
        decide(101, 40),
        Ok(Decided {
            prev: 100,
            prevoted: 40
        })
    );
    assert_eq!(
        decide(101, 41),
        Ok(Decided {
            prev: 100,
            prevoted: 41
        })
    );
    // It skips when the view says 39.
    assert_eq!(
        decide(101, 39),
        Err(Skip::PrevotedDecreased {
            view: 39,
            recorded: 40
        })
    );
}

#[test]
fn prev_is_the_higher_of_the_record_and_the_chain() {
    assert_eq!(live_prev(None, 0), 0);
    assert_eq!(live_prev(None, 7), 7);
    let rec = record(10, 9, 0);
    assert_eq!(live_prev(Some(&rec), 3), 10);
    assert_eq!(live_prev(Some(&rec), 12), 12);
}

#[test]
fn a_confirmed_record_holds_its_bound_above_its_block_and_prev_reads_it() {
    let mut rec = record(10, 40, 5);
    rec.confirmed_at = Some(40);
    assert_eq!(rec.height_bound(), 40);
    assert_eq!(live_prev(Some(&rec), 12), 40);
    assert_eq!(
        forge_decision(Some(&rec), 12, 40, 5),
        Err(Skip::PreviousForgedNotBelowHeight {
            prev: 40,
            height: 40
        })
    );
    assert_eq!(
        forge_decision(Some(&rec), 12, 41, 5),
        Ok(Decided {
            prev: 40,
            prevoted: 5
        })
    );
}

#[test]
fn a_forger_with_no_record_takes_the_chain_alone() {
    assert_eq!(
        forge_decision(None, 0, 1, 0),
        Ok(Decided {
            prev: 0,
            prevoted: 0
        })
    );
    assert_eq!(
        forge_decision(None, 5, 5, 0),
        Err(Skip::PreviousForgedNotBelowHeight { prev: 5, height: 5 })
    );
}

#[test]
fn the_reference_details_name_the_skips() {
    assert_eq!(
        Skip::PreviousForgedNotBelowHeight { prev: 1, height: 1 }.detail(),
        "previous_forged_height_not_below_height"
    );
    assert_eq!(
        Skip::PrevotedDecreased {
            view: 0,
            recorded: 1
        }
        .detail(),
        "would_contradict_PrevotedDecreased"
    );
}

#[test]
fn a_view_at_or_above_the_height_of_the_block_is_not_consistent() {
    assert!(view_is_consistent(10, 0));
    assert!(view_is_consistent(10, 9));
    assert!(!view_is_consistent(10, 10));
    assert!(!view_is_consistent(10, 11));
    assert!(!view_is_consistent(0, 0));
}

#[test]
fn a_missing_record_and_a_record_older_than_the_chain_refuse_until_confirmed() {
    assert_eq!(
        restart_check(None, 0, false),
        Err(RestartRefusal::Missing {
            earlier_layout: false
        })
    );
    assert_eq!(
        restart_check(None, 0, true),
        Err(RestartRefusal::Missing {
            earlier_layout: true
        })
    );
    let rec = record(10, 9, 0);
    assert_eq!(restart_check(Some(&rec), 10, false), Ok(()));
    assert_eq!(restart_check(Some(&rec), 0, false), Ok(()));
    assert_eq!(
        restart_check(Some(&rec), 11, false),
        Err(RestartRefusal::BelowChain {
            bound: 10,
            own_latest: 11
        })
    );
    // Once confirmed at the chain's values, the record allows forging again.
    let facts = ChainFacts {
        own_latest: 11,
        tip: 14,
        expected_mhp: 3,
    };
    let confirmed = confirm_record(Some(&rec), facts, None, None).unwrap();
    assert_eq!(restart_check(Some(&confirmed), 11, false), Ok(()));
}

#[test]
fn the_messages_say_what_to_do() {
    let missing = RestartRefusal::Missing {
        earlier_layout: true,
    }
    .to_string();
    assert!(missing.contains("no signing record"), "{missing}");
    assert!(missing.contains("earlier per-key layout"), "{missing}");
    let below = RestartRefusal::BelowChain {
        bound: 3,
        own_latest: 5,
    }
    .to_string();
    assert!(below.contains("below"), "{below}");
    assert!(below.contains("heartwood forger confirm-record"), "{below}");
    assert!(!below.contains("--never-signed"), "{below}");
    assert!(missing.contains("recovery procedure"), "{missing}");
}

#[test]
fn a_confirmation_writes_the_larger_of_the_chain_and_the_operator() {
    assert_eq!(
        confirm_values(676, 1617, 72, Some(580), Some(186)),
        ConfirmValues {
            height: 1617,
            prevoted: 186
        }
    );
    assert_eq!(
        confirm_values(1570, 1391, 1415, None, None),
        ConfirmValues {
            height: 1570,
            prevoted: 1415
        }
    );
    assert_eq!(
        confirm_values(1287, 1992, 1001, None, Some(2235)),
        ConfirmValues {
            height: 1992,
            prevoted: 2235
        }
    );
    assert_eq!(
        confirm_values(554, 656, 1931, Some(2434), Some(249)),
        ConfirmValues {
            height: 2434,
            prevoted: 1931
        }
    );
}

#[test]
fn a_confirmation_keeps_the_block_sets_the_bounds_and_confirmed_at_the_tip() {
    let rec = record(10, 9, 2);
    let facts = ChainFacts {
        own_latest: 12,
        tip: 20,
        expected_mhp: 15,
    };
    let confirmed = confirm_record(Some(&rec), facts, None, None).unwrap();
    assert_eq!(confirmed.last, rec.last);
    assert_eq!(
        (
            confirmed.max_height_previously_forged,
            confirmed.max_height_prevoted,
            confirmed.confirmed_at
        ),
        (20, 15, Some(20))
    );
    // The operator's higher values win; lower ones do not.
    let higher = confirm_record(Some(&rec), facts, Some(30), Some(18)).unwrap();
    assert_eq!(
        (
            higher.max_height_previously_forged,
            higher.max_height_prevoted
        ),
        (30, 18)
    );
    let lower = confirm_record(Some(&rec), facts, Some(5), Some(1)).unwrap();
    assert_eq!(
        (
            lower.max_height_previously_forged,
            lower.max_height_prevoted
        ),
        (20, 15)
    );
}

/// After two forgers ran one validator's key: the surviving forger's record is not below the
/// chain (its own block is the validator's latest there), and it never held the block the other
/// forger signed on a branch the chain left. A confirmation is accepted for such a record. With
/// the chain's values alone the next block names a previous forged height at or above the other
/// forger's block, but can still carry a prevoted height below that block's; with the other
/// forger's prevoted height supplied the forger waits until the view reaches it.
#[test]
fn a_record_that_is_not_below_the_chain_is_confirmed_to_cover_another_forgers_block() {
    let rec = record(10, 9, 4);
    assert_eq!(restart_check(Some(&rec), 10, false), Ok(()));
    let other = HeaderVotes {
        height: 11,
        producer: rec.validator,
        max_height_previously_forged: 9,
        max_height_prevoted: 6,
        block_id: BlockId::from_bytes([8; 32]),
    };
    let next = |record: &SigningRecordByValidator, view| {
        forge_decision(Some(record), 10, 61, view).map(|decided| HeaderVotes {
            height: 61,
            producer: rec.validator,
            max_height_previously_forged: decided.prev,
            max_height_prevoted: decided.prevoted,
            block_id: BlockId::from_bytes([9; 32]),
        })
    };
    // Unconfirmed, the next block names the height 10 and contradicts the other forger's.
    let unconfirmed = next(&rec, 5).unwrap();
    assert_eq!(
        contradicting(&other, &unconfirmed),
        Some(Contradiction::OverlappingVotes)
    );
    // Confirmed with the chain's values: the bound is the tip, the prevoted height the view's.
    let facts = ChainFacts {
        own_latest: 10,
        tip: 60,
        expected_mhp: 5,
    };
    let by_chain = confirm_record(Some(&rec), facts, None, None).unwrap();
    assert_eq!(by_chain.last, rec.last);
    assert_eq!(
        (
            by_chain.height_bound(),
            by_chain.max_height_prevoted,
            by_chain.confirmed_at
        ),
        (60, 5, Some(60))
    );
    assert_eq!(restart_check(Some(&by_chain), 10, false), Ok(()));
    let after = next(&by_chain, 5).unwrap();
    assert_eq!(after.max_height_previously_forged, 60);
    assert_eq!(
        contradicting(&other, &after),
        Some(Contradiction::PrevotedDecreased)
    );
    // Confirmed with the other forger's height and prevoted height: no block while the view is
    // below that prevoted height, and none that contradicts once it is there.
    let by_operator = confirm_record(Some(&rec), facts, Some(11), Some(6)).unwrap();
    assert_eq!(
        (by_operator.height_bound(), by_operator.max_height_prevoted),
        (60, 6)
    );
    assert_eq!(
        next(&by_operator, 5),
        Err(Skip::PrevotedDecreased {
            view: 5,
            recorded: 6
        })
    );
    assert_eq!(contradicting(&other, &next(&by_operator, 6).unwrap()), None);
}

#[test]
fn a_view_above_the_tip_is_not_confirmed_and_a_missing_record_is_not_written() {
    let rec = record(10, 9, 0);
    let above = ChainFacts {
        own_latest: 1,
        tip: 20,
        expected_mhp: 21,
    };
    assert_eq!(
        confirm_record(Some(&rec), above, None, None),
        Err(ConfirmError::ViewAboveTip {
            expected_mhp: 21,
            tip: 20
        })
    );
    let facts = ChainFacts {
        own_latest: 1,
        tip: 20,
        expected_mhp: 20,
    };
    assert_eq!(
        confirm_record(None, facts, None, None),
        Err(ConfirmError::NothingToConfirm)
    );
}

#[test]
fn the_risk_text_says_what_a_confirmation_does_not_cover() {
    for phrase in [
        "bounds, not heights of blocks",
        "a branch the node later left",
        "evidence against the validator",
        "supply higher values",
        "reorganisation",
        "resync",
        "failover",
    ] {
        assert!(RISK.contains(phrase), "{phrase}");
    }
}

#[test]
fn the_specification_says_the_rule_of_the_view_that_the_forger_applies() {
    let specification = include_str!("../../../../docs/finality.md");
    let flat: String = specification
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    for sentence in [
        "The forger reads the view as consistent: a view whose `MHP` is at or above the height of the block it is about to sign",
        "and the forger refuses it (no forging in that attempt)",
        "a confirmation reads an expected `MHP` that is not above the tip",
        "Here `record.height` is the height bound of the record",
        "`getOwnLatest`",
    ] {
        assert!(
            flat.contains(sentence),
            "docs/finality.md lacks: {sentence}"
        );
    }
}

/// The candidate header of the validator of [`record`] at `height` with the two values.
fn candidate(height: u32, forged: u32, prevoted: u32, id: u8) -> HeaderVotes {
    HeaderVotes {
        height,
        producer: Address::from_bytes([2; 32]),
        max_height_previously_forged: forged,
        max_height_prevoted: prevoted,
        block_id: BlockId::from_bytes([id; 32]),
    }
}

/// The examples of `docs/finality.md` section 8 with `a = (height 100, MHPF 40, MHP 20)` as the
/// record and the second header as the candidate: the check refuses what the predicate calls a
/// contradiction and nothing else.
#[test]
fn the_check_before_signing_is_the_predicate_against_the_record() {
    let rec = record(100, 40, 20);
    let cases = [
        (candidate(100, 40, 20, 6), Some(Contradiction::DoubleForge)),
        (candidate(90, 80, 20, 6), Some(Contradiction::DoubleForge)),
        (candidate(110, 100, 20, 6), None),
        (candidate(110, 100, 25, 6), None),
        (
            candidate(110, 60, 20, 6),
            Some(Contradiction::OverlappingVotes),
        ),
        (
            candidate(110, 100, 19, 6),
            Some(Contradiction::PrevotedDecreased),
        ),
        (
            candidate(100, 70, 30, 6),
            Some(Contradiction::OverlappingVotes),
        ),
    ];
    for (header, want) in cases {
        assert_eq!(would_contradict(Some(&rec), &header), want, "{header:?}");
    }
    // The recorded block itself (its id) never contradicts, and no record has nothing to
    // contradict.
    assert_eq!(
        would_contradict(Some(&rec), &candidate(100, 40, 20, 4)),
        None
    );
    assert_eq!(would_contradict(None, &candidate(100, 40, 20, 6)), None);
}

/// What the decision lets through is never refused by the check: for every record of a small
/// range, every latest block and every view, a header with the decision's values does not
/// contradict the record. A confirmed record (its `MHPF` above its height) included.
#[test]
fn a_header_the_decision_lets_through_never_contradicts_its_record() {
    let mut signed = 0;
    for (height, forged) in [(1, 0), (5, 4), (5, 2), (5, 9), (9, 9)] {
        for prevoted in [0, 2, 4] {
            let rec = record(height, forged, prevoted);
            for own_latest in [0, 3, 9] {
                for next in 1..14 {
                    for view in 0..next {
                        if let Ok(decided) = forge_decision(Some(&rec), own_latest, next, view) {
                            let header = candidate(next, decided.prev, decided.prevoted, 6);
                            assert_eq!(would_contradict(Some(&rec), &header), None, "{header:?}");
                            signed += 1;
                        }
                    }
                }
            }
        }
    }
    assert!(signed > 100, "{signed}");
}

#[test]
fn the_rise_above_the_record_is_the_slots_since_it_and_the_fork_margin() {
    // The record's block is at height 100 in slot 50.
    let rec = record(100, 50, 40);
    assert_eq!(FORK_MARGIN_BLOCKS, 106, "two rounds of 53");
    // At its own slot: the margin alone.
    assert_eq!(height_allowed(&rec, 50), 206);
    // Each slot of the wall clock since adds one block.
    assert_eq!(height_allowed(&rec, 60), 216);
    // A clock behind the record's slot counts no slots.
    assert_eq!(height_allowed(&rec, 10), 206);
    assert_eq!(height_allowed(&rec, i64::MIN), 206);
    assert_eq!(check_rise(&rec, 216, 60), Ok(()));
    assert_eq!(
        check_rise(&rec, 217, 60),
        Err(RestartRefusal::FarAboveRecord {
            height: 217,
            allowed: 216
        })
    );
    // Nothing overflows.
    assert_eq!(height_allowed(&rec, i64::MAX), u32::MAX);
}
