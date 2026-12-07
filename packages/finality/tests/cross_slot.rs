//! The book of signed headers by producer (`cross_slot`) on legal signed headers: which header of
//! another slot a new header contradicts, in both orders of arrival, what it leaves to the pair
//! book, and its bounds.
//!
//! Every header is made from plain field values with the production header type and signed by the
//! production signer; a second forger's header is what a second forger with its own signing record
//! signs. No byte of a signed header is changed.

#![allow(clippy::unwrap_used, clippy::expect_used)]

#[path = "support/signed.rs"]
mod signed;

use heartwood_finality::Contradiction;
use heartwood_finality::cross_slot::{CROSS_KEPT, CrossSlotBook, PER_PRODUCER_KEPT};
use heartwood_finality::evidence::{Evidence, SignedHeader};
use signed::{Fields, signed};

/// The slot of the support's headers: their timestamp is the height times 8, one block time.
fn slot(fields: &Fields) -> u32 {
    fields.height
}

fn fields(producer: u8, height: u32, mhpf: u32, mhp: u32) -> Fields {
    Fields {
        producer,
        height,
        mhpf,
        mhp,
        content: 1,
    }
}

fn note(book: &mut CrossSlotBook, fields: &Fields) -> (SignedHeader, Option<SignedHeader>) {
    let header = signed(fields, fields.producer);
    let found = book.note(slot(fields), header.clone());
    let other = found.map(|id| book.signed(&id).expect("the header found is held").clone());
    (header, other)
}

/// One forger with one record: each header names the height of the one before it, and the
/// prevoted height does not go down. Nothing contradicts.
#[test]
fn the_headers_of_one_signing_record_report_nothing() {
    let mut book = CrossSlotBook::default();
    let mut previous = 0;
    for (height, mhp) in [(10, 0), (63, 20), (116, 70), (169, 120), (170, 120)] {
        let (_, found) = note(&mut book, &fields(9, height, previous, mhp));
        assert_eq!(found, None, "height {height}");
        previous = height;
    }
    assert_eq!(book.len(), 5);
}

/// The second forger's record never held the first forger's block at height 60: its next block
/// names the height 10 before it. The two are evidence of overlapping votes, whichever the node
/// validates first.
#[test]
fn a_header_of_a_second_record_reports_the_first_in_both_orders_of_arrival() {
    let common = fields(9, 10, 0, 0);
    let first = fields(9, 60, 10, 5);
    let second = fields(9, 113, 10, 5);
    for order in [[first, second], [second, first]] {
        let mut book = CrossSlotBook::default();
        assert_eq!(note(&mut book, &common).1, None);
        let (early, none) = note(&mut book, &order[0]);
        assert_eq!(none, None);
        let (late, found) = note(&mut book, &order[1]);
        assert_eq!(found.as_ref(), Some(&early));
        let evidence = Evidence::new(early, late).unwrap();
        assert_eq!(
            evidence.check_structure(2),
            Ok(Contradiction::OverlappingVotes)
        );
    }
}

/// The second forger's record holds the height of the first forger's block and a lower prevoted
/// height (its relay stood on a branch that had prevoted less): its next block names the first
/// block's height and a prevoted height below the first's. The two are evidence of a prevoted
/// height that went down, whichever the node validates first.
#[test]
fn a_header_of_another_slot_with_a_lower_prevoted_height_is_reported_in_both_orders() {
    let first = fields(9, 60, 10, 5);
    let second = fields(9, 113, 60, 4);
    for order in [[first, second], [second, first]] {
        let mut book = CrossSlotBook::default();
        let (early, none) = note(&mut book, &order[0]);
        assert_eq!(none, None);
        let (late, found) = note(&mut book, &order[1]);
        assert_eq!(found.as_ref(), Some(&early));
        let evidence = Evidence::new(early, late).unwrap();
        assert_eq!(
            evidence.check_structure(2),
            Ok(Contradiction::PrevotedDecreased)
        );
    }
    // With the first block's prevoted height the same later header is no evidence.
    let mut book = CrossSlotBook::default();
    assert_eq!(note(&mut book, &first).1, None);
    assert_eq!(note(&mut book, &fields(9, 113, 60, 5)).1, None);
}

/// A later block of the same producer that names the earlier one's height does not contradict
/// it, and a header noted twice is reported neither time.
#[test]
fn a_later_block_that_does_not_contradict_and_a_header_noted_twice_report_nothing() {
    let mut book = CrossSlotBook::default();
    let first = fields(9, 60, 10, 5);
    let second = fields(9, 113, 10, 5);
    assert_eq!(note(&mut book, &first).1, None);
    assert!(note(&mut book, &second).1.is_some());
    // the same two again: known, no second report
    assert_eq!(note(&mut book, &second).1, None);
    assert_eq!(note(&mut book, &first).1, None);
    assert_eq!(book.len(), 2);
    // the first forger goes on from its own record: no contradiction with its own block
    let mut alone = CrossSlotBook::default();
    assert_eq!(note(&mut alone, &first).1, None);
    assert_eq!(note(&mut alone, &fields(9, 113, 60, 5)).1, None);
}

/// Two blocks of one slot are the pair book's: this book reports neither. Headers of another
/// producer are not compared.
#[test]
fn two_headers_of_one_slot_and_headers_of_two_producers_report_nothing() {
    let mut book = CrossSlotBook::default();
    let first = fields(9, 60, 10, 5);
    let twin = Fields {
        content: 2,
        ..first
    };
    assert_eq!(note(&mut book, &first).1, None);
    assert_eq!(note(&mut book, &twin).1, None);
    assert_eq!(note(&mut book, &fields(8, 113, 10, 5)).1, None);
    assert_eq!(book.len(), 3);
    // a later header of the second record contradicts both blocks of the slot: one is reported
    let (_, found) = note(&mut book, &fields(9, 113, 10, 5));
    assert!(found.is_some());
}

/// One report per new header: the highest remembered header it contradicts.
#[test]
fn a_header_that_contradicts_several_reports_the_highest() {
    let mut book = CrossSlotBook::default();
    note(&mut book, &fields(9, 10, 0, 0));
    note(&mut book, &fields(9, 60, 10, 5));
    let (high, _) = note(&mut book, &fields(9, 113, 60, 5));
    let (_, found) = note(&mut book, &fields(9, 166, 10, 5));
    assert_eq!(found, Some(high));
}

/// Of one producer the highest headers are kept: the lowest goes when one more is noted, and a
/// header below all of them is compared and not kept.
#[test]
fn the_headers_of_one_producer_are_bounded_and_the_lowest_height_goes_first() {
    let mut book = CrossSlotBook::default();
    let kept = u32::try_from(PER_PRODUCER_KEPT).unwrap();
    let mut previous = 0;
    let mut headers = Vec::new();
    for n in 0..=kept {
        let height = 100 + n * 10;
        headers.push(note(&mut book, &fields(9, height, previous, 0)).0);
        previous = height;
    }
    assert_eq!(book.len(), PER_PRODUCER_KEPT);
    assert!(book.signed(&headers[0].id()).is_none());
    assert!(book.signed(&headers[1].id()).is_some());
    assert!(book.signed(&headers[PER_PRODUCER_KEPT].id()).is_some());
    // a header of a second record below every kept one: reported against a kept header, not kept
    let (low, found) = note(&mut book, &fields(9, 105, 0, 0));
    assert!(found.is_some());
    assert_eq!(book.len(), PER_PRODUCER_KEPT);
    assert!(book.signed(&low.id()).is_none());
    // a header that contradicts the dropped header alone reports nothing; while that header
    // was held it was reported
    let alone = fields(9, 95, 50, 0);
    assert_eq!(note(&mut book, &alone).1, None);
    let mut fresh = CrossSlotBook::default();
    note(&mut fresh, &fields(9, 100, 0, 0));
    note(&mut fresh, &fields(9, 110, 100, 0));
    let found = note(&mut fresh, &alone).1.map(|header| header.id());
    assert_eq!(found, Some(headers[0].id()));
}

/// All producers together are bounded too: the lowest heights go first, whoever signed them.
#[test]
fn the_headers_of_all_producers_are_bounded_and_the_lowest_height_goes_first() {
    let mut book = CrossSlotBook::default();
    let producers = u8::try_from(CROSS_KEPT / PER_PRODUCER_KEPT + 1).unwrap();
    let rounds = u32::try_from(PER_PRODUCER_KEPT).unwrap();
    let mut ids = Vec::new();
    for round in 0..rounds {
        for producer in 0..producers {
            let height = 10 + round * 200 + u32::from(producer);
            let previous = height.saturating_sub(200);
            let one = signed(&fields(producer, height, previous, 0), producer);
            ids.push(one.id());
            assert_eq!(book.note(height, one), None);
        }
    }
    let over = ids.len() - CROSS_KEPT;
    assert_eq!(over, PER_PRODUCER_KEPT);
    assert_eq!(book.len(), CROSS_KEPT);
    assert!(ids[..over].iter().all(|id| book.signed(id).is_none()));
    assert!(ids[over..].iter().all(|id| book.signed(id).is_some()));
}
