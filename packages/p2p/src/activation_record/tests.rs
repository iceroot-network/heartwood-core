//! The record of announced activations: what counts, how often, and what replaces a statement.

use super::*;

const A: (u32, u16) = (36_000, 3);
const OWN: Own = Own {
    protocol: 2,
    next: None,
};

fn id(n: u16) -> NodeId {
    let mut bytes = [0u8; 32];
    bytes[..2].copy_from_slice(&n.to_be_bytes());
    NodeId(bytes)
}

fn validator(n: u16) -> Address {
    let mut bytes = [0u8; 32];
    bytes[..2].copy_from_slice(&n.to_be_bytes());
    Address::from_bytes(bytes)
}

fn hello(node: NodeId, protocol: u16, next: Option<(u32, u16)>) -> Hello {
    Hello {
        chain_id: 27_668,
        genesis_hash: [0xbf; 32],
        protocol_version: protocol,
        next,
        node_id: node.0,
        validator: None,
        p2p_port: 27_668,
        api_port: 0,
        indexer_port: 0,
        version: "0.2.0".to_owned(),
    }
}

/// `seats` validators, each running its own relay (node id `n` for validator `n`).
fn own_relays(seats: u16) -> Vec<SeatKeys> {
    (0..seats).map(|n| (validator(n), vec![id(n)])).collect()
}

fn nothing_known(_: u32, _: u16) -> bool {
    false
}

fn count(record: &ActivationRecord, seated: &[SeatKeys]) -> Vec<Announced> {
    record.tally(OWN, seated, 53, &nothing_known)
}

#[test]
fn each_seated_validator_whose_relay_announces_counts_once() {
    let seated = own_relays(53);
    let record = ActivationRecord::new();
    for n in 0..20 {
        record.note(id(n), &hello(id(n), 2, Some(A)), &seated, OWN);
    }
    // The same relay twice is the same seat.
    record.note(id(3), &hello(id(3), 2, Some(A)), &seated, OWN);
    assert_eq!(
        count(&record, &seated),
        [Announced {
            height: 36_000,
            protocol_version: 3,
            seats: 20,
            of: 53
        }]
    );
}

#[test]
fn a_relay_that_hosts_several_validators_counts_each_of_them() {
    // Validators 0 to 9 registered the one node key of a relay that hosts them all.
    let mut seated: Vec<SeatKeys> = (0..10).map(|n| (validator(n), vec![id(100)])).collect();
    seated.extend((10..53).map(|n| (validator(n), vec![id(n)])));
    let record = ActivationRecord::new();
    record.note(id(100), &hello(id(100), 2, Some(A)), &seated, OWN);
    assert_eq!(count(&record, &seated)[0].seats, 10);
}

#[test]
fn a_key_no_seated_validator_registered_counts_for_nothing_and_is_not_kept() {
    let seated = own_relays(53);
    let record = ActivationRecord::new();
    for n in 1_000..1_100 {
        record.note(id(n), &hello(id(n), 2, Some(A)), &seated, OWN);
    }
    assert!(count(&record, &seated).is_empty());
    assert_eq!(record.stated(id(1_000)), None);
    // A validator that is no longer seated no longer counts, though its statement is kept.
    record.note(id(7), &hello(id(7), 2, Some(A)), &seated, OWN);
    assert_eq!(count(&record, &own_relays(5)), []);
    assert_eq!(count(&record, &seated)[0].seats, 1);
}

#[test]
fn a_hello_that_names_another_node_than_the_authenticated_key_is_ignored() {
    let seated = own_relays(53);
    let record = ActivationRecord::new();
    // The hello names node 1, the transport authenticated node 2.
    record.note(id(2), &hello(id(1), 2, Some(A)), &seated, OWN);
    assert!(count(&record, &seated).is_empty());
    assert_eq!(record.stated(id(1)), None);
    assert_eq!(record.stated(id(2)), None);
}

#[test]
fn a_known_activation_or_one_at_or_below_the_own_protocol_is_not_counted() {
    let seated = own_relays(53);
    let record = ActivationRecord::new();
    record.note(id(0), &hello(id(0), 2, Some(A)), &seated, OWN);
    record.note(id(1), &hello(id(1), 2, Some((40_000, 2))), &seated, OWN);
    // The node's milestones schedule A.
    let known = |height: u32, version: u16| (height, version) == A;
    assert!(record.tally(OWN, &seated, 53, &known).is_empty());
    // The node announces A itself.
    let announcing = Own {
        protocol: 2,
        next: Some(A),
    };
    assert!(
        record
            .tally(announcing, &seated, 53, &nothing_known)
            .is_empty()
    );
    // The node already runs version 3.
    let crossed = Own {
        protocol: 3,
        next: None,
    };
    assert!(
        record
            .tally(crossed, &seated, 53, &nothing_known)
            .is_empty()
    );
    assert_eq!(count(&record, &seated)[0].seats, 1);
}

#[test]
fn a_peer_that_announced_the_activation_and_crossed_it_still_counts_toward_it() {
    let seated = own_relays(53);
    let record = ActivationRecord::new();
    for n in 0..5 {
        record.note(id(n), &hello(id(n), 2, Some(A)), &seated, OWN);
    }
    // Peers that then run version 3 (refused as incompatible_protocol) still count toward A.
    for n in 0..5 {
        record.note(id(n), &hello(id(n), 3, None), &seated, OWN);
    }
    assert_eq!(count(&record, &seated)[0].seats, 5);
    assert_eq!(record.stated(id(0)).unwrap().crossed, [A]);
}

#[test]
fn a_peer_that_runs_the_version_without_having_named_the_height_counts_for_nothing() {
    let seated = own_relays(53);
    // Crossed peers alone name no height: nothing to count toward.
    let alone = ActivationRecord::new();
    alone.note(id(1), &hello(id(1), 3, None), &seated, OWN);
    assert!(count(&alone, &seated).is_empty());
    // Nor do they count toward the activation another seat names.
    let record = ActivationRecord::new();
    record.note(id(0), &hello(id(0), 2, Some(A)), &seated, OWN);
    for n in 1..50 {
        record.note(id(n), &hello(id(n), 3, None), &seated, OWN);
    }
    assert_eq!(count(&record, &seated)[0].seats, 1);
}

#[test]
fn a_later_hello_of_the_same_key_replaces_what_it_stated() {
    let seated = own_relays(53);
    let record = ActivationRecord::new();
    for n in 0..3 {
        record.note(id(n), &hello(id(n), 2, Some(A)), &seated, OWN);
    }
    assert_eq!(count(&record, &seated)[0].seats, 3);
    // A corrected release moves the activation: node 0 now announces another height.
    record.note(id(0), &hello(id(0), 2, Some((37_000, 3))), &seated, OWN);
    // Node 1 announces nothing any more.
    record.note(id(1), &hello(id(1), 2, None), &seated, OWN);
    let found = count(&record, &seated);
    assert_eq!(
        found
            .iter()
            .map(|a| (a.height, a.seats))
            .collect::<Vec<_>>(),
        [(36_000, 1), (37_000, 1)]
    );
}

#[test]
fn the_activation_most_seats_announce_comes_first() {
    let seated = own_relays(53);
    let record = ActivationRecord::new();
    record.note(id(0), &hello(id(0), 2, Some((30_000, 3))), &seated, OWN);
    for n in 1..4 {
        record.note(id(n), &hello(id(n), 2, Some(A)), &seated, OWN);
    }
    let found = count(&record, &seated);
    assert_eq!((found[0].height, found[0].seats), (36_000, 3));
    assert_eq!((found[1].height, found[1].seats), (30_000, 1));
}

/// The finality supermajority of `seats`, as the node gives the record.
fn supermajority(seats: u32) -> u32 {
    seats * 2 / 3 + 1
}

#[test]
fn the_hold_needs_the_supermajority_of_the_seats_and_no_fewer() {
    let seated = own_relays(53);
    let record = ActivationRecord::holding(supermajority);
    for n in 0..35 {
        record.note(id(n), &hello(id(n), 2, Some(A)), &seated, OWN);
    }
    // 35 of 53 seats: a count, no hold.
    assert_eq!(holding(&count(&record, &seated), supermajority), None);
    record.note(id(35), &hello(id(35), 2, Some(A)), &seated, OWN);
    let hold = holding(&count(&record, &seated), supermajority).expect("36 of 53 hold");
    assert_eq!(
        (hold.height(), hold.quorum, hold.announced.seats),
        (36_000, 36, 36)
    );
    // Peers that announced it and have crossed it count toward it too.
    let crossed = ActivationRecord::holding(supermajority);
    for n in 0..36 {
        crossed.note(id(n), &hello(id(n), 2, Some(A)), &seated, OWN);
    }
    for n in 0..36 {
        crossed.note(id(n), &hello(id(n), 3, None), &seated, OWN);
    }
    assert!(holding(&count(&crossed, &seated), supermajority).is_some());
}

#[test]
fn many_peers_of_a_few_seats_never_make_a_hold() {
    // 35 seated validators share the node key of one relay; thousands of unregistered keys and
    // every unseated validator announce the same activation as well.
    let mut seated: Vec<SeatKeys> = (0..35).map(|n| (validator(n), vec![id(500)])).collect();
    seated.extend((35..53).map(|n| (validator(n), vec![id(n)])));
    let record = ActivationRecord::holding(supermajority);
    record.note(id(500), &hello(id(500), 2, Some(A)), &seated, OWN);
    for n in 1_000..3_000 {
        record.note(id(n), &hello(id(n), 2, Some(A)), &seated, OWN);
    }
    let found = count(&record, &seated);
    assert_eq!(found[0].seats, 35);
    assert_eq!(holding(&found, supermajority), None);
    assert!(
        record.entries().len() <= 1,
        "unregistered keys are not kept"
    );
}

#[test]
fn a_statement_that_announces_nothing_unknown_is_not_kept_and_the_hold_falls_with_the_count() {
    let seated = own_relays(53);
    let record = ActivationRecord::holding(supermajority);
    for n in 0..36 {
        assert!(record.note(id(n), &hello(id(n), 2, Some(A)), &seated, OWN));
    }
    // The same statement again changes nothing.
    assert!(!record.note(id(0), &hello(id(0), 2, Some(A)), &seated, OWN));
    assert!(holding(&count(&record, &seated), supermajority).is_some());
    // One seat stops announcing it (a corrected release): its statement goes, and 35 do not hold.
    assert!(record.note(id(0), &hello(id(0), 2, None), &seated, OWN));
    assert_eq!(record.stated(id(0)), None);
    assert_eq!(holding(&count(&record, &seated), supermajority), None);
}

#[test]
fn the_lowest_activation_that_reaches_the_quorum_holds() {
    let found = [
        Announced {
            height: 40_000,
            protocol_version: 3,
            seats: 53,
            of: 53,
        },
        Announced {
            height: 36_000,
            protocol_version: 3,
            seats: 40,
            of: 53,
        },
        Announced {
            height: 30_000,
            protocol_version: 3,
            seats: 20,
            of: 53,
        },
    ];
    assert_eq!(
        holding(&found, supermajority).map(|hold| hold.height()),
        Some(36_000)
    );
    // A one-seat network holds on its one seat.
    let one = [Announced {
        height: 9,
        protocol_version: 2,
        seats: 1,
        of: 1,
    }];
    assert!(holding(&one, supermajority).is_some());
}

#[test]
fn the_statements_come_back_as_they_were_kept() {
    let seated = own_relays(53);
    let record = ActivationRecord::holding(supermajority);
    for n in 0..40 {
        record.note(id(n), &hello(id(n), 2, Some(A)), &seated, OWN);
    }
    let kept = record.contents();
    let again = ActivationRecord::holding(supermajority);
    again.restore(kept.clone());
    assert_eq!(again.contents(), kept);
    assert_eq!(count(&again, &seated), count(&record, &seated));
}

#[test]
fn a_hold_stops_the_block_at_its_height_and_none_below() {
    let record = ActivationRecord::holding(supermajority);
    assert!(!record.holds_after(35_999));
    *record.hold.lock().unwrap() = Some(Hold {
        announced: Announced {
            height: 36_000,
            protocol_version: 3,
            seats: 36,
            of: 53,
        },
        quorum: 36,
    });
    assert!(
        !record.holds_after(35_998),
        "the block at 35,999 is applied"
    );
    assert!(record.holds_after(35_999), "the block at 36,000 is not");
    assert!(record.holds_after(36_002), "nor any above it");
    assert_eq!(record.hold_height(), Some(36_000));
    // A record without a quorum counts and never holds.
    assert_eq!(ActivationRecord::new().hold(), None);
}

#[test]
fn a_seat_that_crossed_the_activation_it_announced_still_names_it() {
    let seated = own_relays(53);
    let record = ActivationRecord::holding(supermajority);
    for n in 0..36 {
        record.note(id(n), &hello(id(n), 2, Some(A)), &seated, OWN);
    }
    // Every one of them crosses: their hellos name no next activation any more.
    for n in 0..36 {
        record.note(id(n), &hello(id(n), 3, None), &seated, OWN);
    }
    let hold = holding(&count(&record, &seated), supermajority).expect("the hold stays");
    assert_eq!(hold.height(), A.0);
    // A peer that goes back to an older version does not keep it.
    record.note(id(0), &hello(id(0), 2, None), &seated, OWN);
    assert_eq!(record.stated(id(0)), None);
}

/// Note that validator `n`'s verified attestation of `round` announces `activation`.
fn attest(record: &ActivationRecord, n: u16, round: u32, activation: Option<(u32, u16)>) -> bool {
    let seated = unmatched(53);
    record.note_attested(
        (validator(n), round),
        activation,
        &seated,
        OWN,
        &nothing_known,
    )
}

/// `seats` validators whose registered node keys no relay presents, as on a network whose relays
/// host validators that registered other keys.
fn unmatched(seats: u16) -> Vec<SeatKeys> {
    (0..seats)
        .map(|n| (validator(n), vec![id(5_000 + n)]))
        .collect()
}

const ROUND: u32 = 700;

#[test]
fn thirty_five_seats_that_attest_the_activation_do_not_hold_and_thirty_six_do() {
    let seated = unmatched(53);
    let record = ActivationRecord::holding(supermajority);
    for n in 0..35 {
        assert!(attest(&record, n, ROUND, Some(A)));
    }
    let found = count(&record, &seated);
    assert_eq!(found[0].seats, 35);
    assert_eq!(holding(&found, supermajority), None);
    assert!(attest(&record, 35, ROUND - 1, Some(A)));
    let hold = holding(&count(&record, &seated), supermajority).expect("36 of 53 hold");
    assert_eq!(
        (hold.height(), hold.quorum, hold.announced.seats),
        (36_000, 36, 36)
    );
}

#[test]
fn attestations_of_validators_that_hold_no_seat_count_for_nothing() {
    let seated = unmatched(53);
    let record = ActivationRecord::holding(supermajority);
    // Two thousand validators that are not seated, and two thousand unregistered relay keys.
    for n in 1_000..3_000 {
        attest(&record, n, ROUND, Some(A));
        record.note(id(n), &hello(id(n), 2, Some(A)), &seated, OWN);
    }
    assert!(count(&record, &seated).is_empty());
    assert!(
        record.entries().is_empty(),
        "unregistered keys are not kept"
    );
    assert!(
        record.contents().attested.is_empty(),
        "nor unseated validators"
    );
    // Each seat's own attestation counts, whoever carried all of them.
    for n in 0..53 {
        attest(&record, n, ROUND, Some(A));
    }
    assert_eq!(count(&record, &seated)[0].seats, 53);
}

#[test]
fn a_seat_its_relay_and_its_own_attestation_both_vouch_for_counts_once() {
    let seated = own_relays(53);
    let record = ActivationRecord::holding(supermajority);
    // Seats 0 to 19 by their relays' hellos, seats 10 to 35 by their own attestations.
    for n in 0..20 {
        record.note(id(n), &hello(id(n), 2, Some(A)), &seated, OWN);
    }
    for n in 10..36 {
        attest(&record, n, ROUND, Some(A));
    }
    let found = count(&record, &seated);
    assert_eq!(found[0].seats, 36);
    assert!(holding(&found, supermajority).is_some());
    // Seat 0 withdraws by hello; its attestation never named A: 35 do not hold.
    record.note(id(0), &hello(id(0), 2, None), &seated, OWN);
    assert_eq!(holding(&count(&record, &seated), supermajority), None);
}

#[test]
fn an_older_attestation_never_replaces_a_newer_one_and_a_newer_one_without_the_tag_withdraws() {
    let seated = unmatched(53);
    let record = ActivationRecord::new();
    assert!(attest(&record, 0, ROUND - 1, Some(A)));
    assert!(attest(&record, 1, ROUND, Some(A)));
    assert_eq!(count(&record, &seated)[0].seats, 2);
    // Seat 0's newer attestation names nothing: it withdraws, and only it.
    assert!(attest(&record, 0, ROUND, None));
    assert_eq!(count(&record, &seated)[0].seats, 1);
    // Its older, tagged attestation presented again changes nothing.
    assert!(!attest(&record, 0, ROUND - 1, Some(A)));
    assert_eq!(count(&record, &seated)[0].seats, 1);
    assert_eq!(
        record.attested(&validator(0)),
        Some(Attested {
            round: ROUND,
            activation: None
        })
    );
    // Seat 1 names another activation: it counts toward that one only.
    assert!(attest(&record, 1, ROUND, Some((37_000, 3))));
    let found = count(&record, &seated);
    assert_eq!(
        found
            .iter()
            .map(|a| (a.height, a.seats))
            .collect::<Vec<_>>(),
        [(37_000, 1)]
    );
    // The same word again is no change.
    assert!(!attest(&record, 1, ROUND, Some((37_000, 3))));
}

#[test]
fn a_validator_that_leaves_its_seat_is_let_go() {
    let seated = unmatched(53);
    let record = ActivationRecord::new();
    attest(&record, 0, ROUND, Some(A));
    attest(&record, 1, ROUND, Some(A));
    // Validator 0 is no longer seated: the next note lets it go, and that is a change to keep.
    let fewer: Vec<SeatKeys> = seated[1..].to_vec();
    assert!(record.note_attested((validator(2), ROUND), None, &fewer, OWN, &nothing_known));
    assert_eq!(record.attested(&validator(0)), None);
    // Validator 1's word and validator 2's round (it names nothing).
    assert_eq!(record.contents().attested.len(), 2);
    assert_eq!(count(&record, &seated)[0].seats, 1);
}

#[test]
fn an_attested_activation_the_node_knows_or_at_or_below_its_own_protocol_is_not_kept() {
    let record = ActivationRecord::new();
    let known = |height: u32, version: u16| (height, version) == A;
    let at = (validator(0), ROUND);
    let seated = unmatched(53);
    assert!(!record.note_attested(at, Some(A), &seated, OWN, &known));
    assert!(!attest(&record, 1, ROUND, Some((40_000, 2))));
    let announcing = Own {
        protocol: 2,
        next: Some(A),
    };
    assert!(!record.note_attested(at, Some(A), &seated, announcing, &nothing_known));
    // Each is kept as an attestation that names nothing.
    let kept = record.contents().attested;
    assert!(
        kept.iter().all(|(_, word)| word.activation.is_none()),
        "{kept:?}"
    );
    assert!(count(&record, &unmatched(53)).is_empty());
}

#[test]
fn the_attested_words_come_back_as_they_were_kept() {
    let seated = unmatched(53);
    let record = ActivationRecord::holding(supermajority);
    for n in 0..40 {
        attest(&record, n, ROUND, Some(A));
    }
    attest(&record, 0, ROUND, None);
    let kept = record.contents();
    let words = |kept: &Kept| {
        (kept.attested.iter())
            .filter(|(_, word)| word.activation.is_some())
            .count()
    };
    assert_eq!(words(&kept), 39);
    // The word that names nothing is kept as such: it withdrew seat 0's.
    assert_eq!(kept.attested.len(), 40);
    let again = ActivationRecord::holding(supermajority);
    again.restore(kept.clone());
    assert_eq!(again.contents(), kept);
    assert_eq!(count(&again, &seated), count(&record, &seated));
    assert_eq!(count(&again, &seated)[0].seats, 39);
}

/// The hold of `record` as the node judges it: the height of the lowest activation of `own` at
/// the quorum, over `known` activations.
fn hold_of(
    record: &ActivationRecord,
    seated: &[SeatKeys],
    own: Own,
    known: &dyn Fn(u32, u16) -> bool,
) -> Option<u32> {
    let found = record.tally(own, seated, 53, known);
    holding(&found, supermajority).map(|hold| hold.height())
}

/// The seats 0 to 39 announce `A` and then cross it, as after an activation.
fn crossed_seats(seated: &[SeatKeys]) -> ActivationRecord {
    let record = ActivationRecord::holding(supermajority);
    for n in 0..40 {
        record.note(id(n), &hello(id(n), 2, Some(A)), seated, OWN);
    }
    for n in 0..40 {
        record.note(id(n), &hello(id(n), 3, None), seated, OWN);
    }
    record
}

#[test]
fn one_seat_announcing_another_height_does_not_move_the_hold_of_an_old_node() {
    let seated = own_relays(53);
    let record = crossed_seats(&seated);
    assert_eq!(hold_of(&record, &seated, OWN, &nothing_known), Some(A.0));
    // Seat 52 alone announces (1, 3), a height no other seat names.
    record.note(id(52), &hello(id(52), 2, Some((1, 3))), &seated, OWN);
    let found = count(&record, &seated);
    assert_eq!(
        found
            .iter()
            .map(|a| (a.height, a.seats))
            .collect::<Vec<_>>(),
        [(36_000, 40), (1, 1)]
    );
    assert_eq!(hold_of(&record, &seated, OWN, &nothing_known), Some(A.0));
    // The same by the seat's own attestation.
    attest(&record, 51, ROUND, Some((2, 3)));
    assert_eq!(hold_of(&record, &seated, OWN, &nothing_known), Some(A.0));
}

#[test]
fn a_syncing_node_is_not_held_below_a_height_one_seat_announces() {
    // The node's milestones schedule A and its tip is below it: own protocol 2, own next A.
    let seated = own_relays(53);
    let own = Own {
        protocol: 2,
        next: Some(A),
    };
    let known = |height: u32, version: u16| (height, version) == A;
    let record = ActivationRecord::holding(supermajority);
    // Forty relays that announced A before the node met them have crossed it since.
    for n in 0..40 {
        record.note(id(n), &hello(id(n), 2, Some(A)), &seated, OWN);
        record.note(id(n), &hello(id(n), 3, None), &seated, own);
    }
    assert_eq!(hold_of(&record, &seated, own, &known), None);
    // One seat announces (5, 3): it has one seat, whatever the others have crossed.
    record.note(id(52), &hello(id(52), 2, Some((5, 3))), &seated, own);
    attest(&record, 51, ROUND, Some((6, 3)));
    let found = record.tally(own, &seated, 53, &known);
    assert_eq!(
        found
            .iter()
            .map(|a| (a.height, a.seats))
            .collect::<Vec<_>>(),
        [(5, 1), (6, 1)]
    );
    assert_eq!(hold_of(&record, &seated, own, &known), None);
    // Crossed seats that never named a height do not help it either.
    let bare = ActivationRecord::holding(supermajority);
    for n in 0..40 {
        bare.note(id(n), &hello(id(n), 3, None), &seated, own);
    }
    bare.note(id(52), &hello(id(52), 2, Some((5, 3))), &seated, own);
    assert_eq!(hold_of(&bare, &seated, own, &known), None);
}

#[test]
fn a_supermajority_that_announces_the_same_height_still_holds_a_node_below_it() {
    let seated = own_relays(53);
    let record = ActivationRecord::holding(supermajority);
    for n in 0..36 {
        record.note(id(n), &hello(id(n), 2, Some((5, 3))), &seated, OWN);
    }
    assert_eq!(hold_of(&record, &seated, OWN, &nothing_known), Some(5));
    // One seat announcing another height changes nothing: the lowest one that has the seats holds.
    record.note(id(52), &hello(id(52), 2, Some((1, 3))), &seated, OWN);
    assert_eq!(hold_of(&record, &seated, OWN, &nothing_known), Some(5));
}

#[test]
fn thirty_five_seats_that_announce_a_height_do_not_hold_and_thirty_six_do() {
    let seated = own_relays(53);
    // By the hello of their relays.
    let record = ActivationRecord::holding(supermajority);
    for n in 0..35 {
        record.note(id(n), &hello(id(n), 2, Some(A)), &seated, OWN);
    }
    assert_eq!(hold_of(&record, &seated, OWN, &nothing_known), None);
    record.note(id(35), &hello(id(35), 2, Some(A)), &seated, OWN);
    assert_eq!(hold_of(&record, &seated, OWN, &nothing_known), Some(A.0));
    // Crossed seats among the 35 do not make a 36th out of a seat that named another height.
    let record = ActivationRecord::holding(supermajority);
    for n in 0..35 {
        record.note(id(n), &hello(id(n), 2, Some(A)), &seated, OWN);
        record.note(id(n), &hello(id(n), 3, None), &seated, OWN);
    }
    record.note(id(35), &hello(id(35), 2, Some((1, 3))), &seated, OWN);
    assert_eq!(hold_of(&record, &seated, OWN, &nothing_known), None);
    record.note(id(35), &hello(id(35), 2, Some(A)), &seated, OWN);
    assert_eq!(hold_of(&record, &seated, OWN, &nothing_known), Some(A.0));
    // By a mix of hello and attestation, a seat once.
    let record = ActivationRecord::holding(supermajority);
    for n in 0..20 {
        record.note(id(n), &hello(id(n), 2, Some(A)), &seated, OWN);
    }
    for n in 15..35 {
        attest(&record, n, ROUND, Some(A));
    }
    assert_eq!(hold_of(&record, &seated, OWN, &nothing_known), None);
    attest(&record, 35, ROUND, Some((1, 3)));
    assert_eq!(hold_of(&record, &seated, OWN, &nothing_known), None);
}

#[test]
fn the_hold_stays_when_the_seats_that_crossed_announce_the_next_activation() {
    let seated = own_relays(53);
    let record = crossed_seats(&seated);
    let next = (50_000, 4);
    for n in 0..40 {
        record.note(id(n), &hello(id(n), 3, Some(next)), &seated, OWN);
    }
    let found = count(&record, &seated);
    assert_eq!(
        found
            .iter()
            .map(|a| (a.height, a.seats))
            .collect::<Vec<_>>(),
        [(36_000, 40), (50_000, 40)]
    );
    // The lowest height holds: the old node does not run past A on rules it does not know.
    assert_eq!(hold_of(&record, &seated, OWN, &nothing_known), Some(A.0));
    // The seats cross that one too: both are still remembered.
    for n in 0..40 {
        record.note(id(n), &hello(id(n), 4, None), &seated, OWN);
    }
    assert_eq!(record.stated(id(0)).unwrap().crossed, [A, next]);
    assert_eq!(hold_of(&record, &seated, OWN, &nothing_known), Some(A.0));
    // A node that learned A knows it no more as unknown and holds at the next.
    let knows = |height: u32, version: u16| (height, version) == A;
    let upgraded = Own {
        protocol: 3,
        next: None,
    };
    assert_eq!(hold_of(&record, &seated, upgraded, &knows), Some(next.0));
}

#[test]
fn what_a_peer_remembers_of_its_crossings_is_bounded_and_dropped_once_known() {
    let seated = own_relays(53);
    let record = ActivationRecord::new();
    for version in 3..9_u16 {
        let next = (u32::from(version) * 1_000, version);
        record.note(id(0), &hello(id(0), version - 1, Some(next)), &seated, OWN);
        record.note(id(0), &hello(id(0), version, None), &seated, OWN);
    }
    let crossed = record.stated(id(0)).unwrap().crossed;
    assert_eq!(crossed.len(), MOST_CROSSED);
    assert_eq!(crossed.last(), Some(&(8_000, 8)));
    // A node at protocol 7 has no use for what is at or below version 7.
    let own = Own {
        protocol: 7,
        next: None,
    };
    record.note(id(0), &hello(id(0), 8, None), &seated, own);
    assert_eq!(record.stated(id(0)).unwrap().crossed, [(8_000, 8)]);
}

#[test]
fn the_statements_of_keys_no_seat_registers_any_more_are_let_go() {
    let seated = own_relays(53);
    let record = ActivationRecord::new();
    for n in 0..30 {
        record.note(id(n), &hello(id(n), 2, Some(A)), &seated, OWN);
    }
    assert_eq!(record.entries().len(), 30);
    // Seats 0 to 9 leave, or rotate their node keys: the next hello of any seat lets them go, and
    // that is a change to keep.
    let fewer: Vec<SeatKeys> = seated[10..].to_vec();
    assert!(record.note(id(40), &hello(id(40), 2, Some(A)), &fewer, OWN));
    let kept: Vec<NodeId> = record.entries().into_iter().map(|(id, _)| id).collect();
    assert!(kept.iter().all(|key| *key >= id(10)));
    assert_eq!(kept.len(), 21);
    assert_eq!(count(&record, &fewer)[0].seats, 21);
    // Nothing more to let go: a hello that changes nothing is no change.
    assert!(!record.note(id(40), &hello(id(40), 2, Some(A)), &fewer, OWN));
}

#[test]
fn the_rollback_hint_of_a_hold_below_the_tip_names_the_network() {
    let seated = own_relays(53);
    let record = ActivationRecord::holding(supermajority);
    for n in 0..40 {
        record.note(id(n), &hello(id(n), 2, Some(A)), &seated, OWN);
    }
    let hold = holding(&count(&record, &seated), supermajority).expect("the hold");
    assert!(!held_line(&hold, A.0 - 1).contains("rollback"));
    let line = held_line(&hold, A.0);
    assert!(
        line.contains("`heartwood snapshot rollback --network <network> --height 36000`"),
        "{line}"
    );
}

#[test]
fn a_withdrawal_is_kept_across_a_restart_and_an_older_tagged_attestation_does_not_count_again() {
    let seated = unmatched(53);
    let record = ActivationRecord::holding(supermajority);
    // 36 seats attest A in round ROUND - 1: the node holds.
    for n in 0..36 {
        assert!(attest(&record, n, ROUND - 1, Some(A)));
    }
    assert!(holding(&count(&record, &seated), supermajority).is_some());
    // All 36 withdraw in round ROUND (their newer attestation names nothing): the hold lifts.
    for n in 0..36 {
        assert!(attest(&record, n, ROUND, None));
    }
    assert_eq!(holding(&count(&record, &seated), supermajority), None);
    // The node restarts: the record reads back what its keeper wrote.
    let again = ActivationRecord::holding(supermajority);
    again.restore(record.contents());
    // A peer serves the older tagged attestations again; after the restart the attestation store
    // is empty, so each reaches the record, and none may count.
    for n in 0..36 {
        assert!(!attest(&again, n, ROUND - 1, Some(A)));
    }
    assert_eq!(
        again.attested(&validator(0)),
        Some(Attested {
            round: ROUND,
            activation: None
        })
    );
    assert_eq!(holding(&count(&again, &seated), supermajority), None);
}

#[test]
fn an_older_tagged_attestation_after_a_newer_untagged_one_does_not_count_on_a_fresh_record() {
    let seated = unmatched(53);
    let record = ActivationRecord::new();
    attest(&record, 0, ROUND, None);
    attest(&record, 0, ROUND - 1, Some(A));
    assert!(
        count(&record, &seated).is_empty(),
        "{:?}",
        record.attested(&validator(0))
    );
}

#[test]
fn a_word_that_names_nothing_has_the_bound_of_one_that_names_an_activation() {
    let many = u16::try_from(MOST + 10).unwrap();
    let seated = unmatched(many);
    let word = |n: u16, activation| {
        (
            validator(n),
            Attested {
                round: ROUND,
                activation,
            },
        )
    };
    // A record read back from more than MOST words keeps MOST, whatever they name.
    for activation in [None, Some(A)] {
        let record = ActivationRecord::new();
        let kept: Vec<_> = (0..many).map(|n| word(n, activation)).collect();
        record.restore(Kept {
            stated: Vec::new(),
            attested: kept,
        });
        assert_eq!(record.contents().attested.len(), MOST, "{activation:?}");
        // A full record takes no word of another validator, of either kind.
        for named in [None, Some(A)] {
            let other = (validator(many - 1), ROUND + 1);
            record.note_attested(other, named, &seated, OWN, &nothing_known);
            assert_eq!(
                record.attested(&validator(many - 1)),
                None,
                "{activation:?} {named:?}"
            );
            assert_eq!(record.contents().attested.len(), MOST);
        }
    }
}
