//! The finality view bodies: their bytes, their round trips, their size limits and the rules of
//! their constructors, all on well-formed values written by the codec itself.

use super::*;
use crate::RouteId;
use crate::internal::encode;
use crate::limits::{SMALL_REPLY, response_room};

fn account(byte: u8) -> Address {
    Address::from_bytes([byte; 32])
}

fn latest(byte: u8, height: u32) -> OwnLatest {
    OwnLatest {
        validator: account(byte),
        height,
    }
}

fn id(byte: u8) -> BlockId {
    BlockId::from_bytes([byte; 32])
}

/// 53 distinct accounts.
fn seats() -> Vec<Address> {
    (1..=53u8).map(account).collect()
}

fn entry(byte: u8, height: u32, withheld_until_round: u32) -> ViewEntry {
    ViewEntry {
        validator: account(byte),
        height,
        withheld_until_round,
    }
}

/// A view of 53 entries whose every number is `value`, the set sequence and the withheld rounds
/// included.
fn full_view(value: u32) -> FinalityView {
    let entries = seats()
        .into_iter()
        .map(|validator| ViewEntry {
            validator,
            height: value,
            withheld_until_round: value,
        })
        .collect();
    FinalityView::with_entries(value, id(0xee), value, value, value, entries).unwrap()
}

#[test]
fn a_view_is_written_in_the_order_of_its_table_with_compact_text() {
    let view = FinalityView::new(
        1_000,
        id(0xab),
        940,
        900,
        vec![latest(1, 990), latest(2, 0)],
    )
    .unwrap();
    let text = String::from_utf8(encode_view(&view)).unwrap();
    assert_eq!(
        text,
        format!(
            r#"{{"tipHeight":1000,"tipId":"{}","expectedMaxHeightPrevoted":940,"finalizedHeight":900,"ownLatest":[{{"validator":"{}","height":990}},{{"validator":"{}","height":0}}]}}"#,
            "ab".repeat(32),
            "01".repeat(32),
            "02".repeat(32),
        )
    );
}

#[test]
fn a_view_is_read_back_as_it_was_written() {
    for view in [
        FinalityView::new(1, id(0), 1, 1, vec![]).unwrap(),
        FinalityView::new(7, id(9), 0, 0, vec![latest(3, 0), latest(4, 7)]).unwrap(),
        FinalityView::new(
            u32::MAX,
            id(0xff),
            u32::MAX,
            u32::MAX,
            vec![latest(5, u32::MAX)],
        )
        .unwrap(),
        full_view(4_000_000_000),
        full_view(1),
        FinalityView::with_entries(9, id(3), 8, 7, 2, vec![entry(1, 5, 0), entry(2, 0, 140)])
            .unwrap(),
        FinalityView::with_entries(9, id(3), 8, 7, 0, vec![entry(1, 5, 1)]).unwrap(),
        FinalityView::with_entries(9, id(3), 8, 7, u32::MAX, vec![]).unwrap(),
    ] {
        assert_eq!(decode_view(&encode_view(&view)).unwrap(), view);
    }
}

#[test]
fn a_request_is_written_with_the_accounts_in_lowercase_hex_and_read_back() {
    let request = FinalityViewRequest::new(vec![account(0xab), account(0x01)]).unwrap();
    assert_eq!(
        String::from_utf8(encode_request(&request)).unwrap(),
        format!(
            r#"{{"validators":["{}","{}"]}}"#,
            "ab".repeat(32),
            "01".repeat(32)
        )
    );
    for request in [
        FinalityViewRequest::new(vec![]).unwrap(),
        request,
        FinalityViewRequest::new(seats()).unwrap(),
    ] {
        assert_eq!(decode_request(&encode_request(&request)).unwrap(), request);
    }
}

#[test]
fn the_entries_are_the_get_own_latest_answer() {
    let view = FinalityView::new(10, id(1), 5, 3, vec![latest(8, 9)]).unwrap();
    let single = encode(&latest(8, 9));
    let text = String::from_utf8(encode_view(&view)).unwrap();
    assert!(text.contains(&String::from_utf8(single).unwrap()));
}

#[test]
fn the_set_sequence_and_a_withheld_round_are_written_last_and_only_when_they_are_not_zero() {
    let view = FinalityView::with_entries(
        1_000,
        id(0xab),
        940,
        900,
        3,
        vec![entry(1, 990, 0), entry(2, 0, 1_200)],
    )
    .unwrap();
    let text = String::from_utf8(encode_view(&view)).unwrap();
    assert_eq!(
        text,
        format!(
            r#"{{"tipHeight":1000,"tipId":"{}","expectedMaxHeightPrevoted":940,"finalizedHeight":900,"ownLatest":[{{"validator":"{}","height":990}},{{"validator":"{}","height":0,"withheldUntilRound":1200}}],"setSequence":3}}"#,
            "ab".repeat(32),
            "01".repeat(32),
            "02".repeat(32),
        )
    );
    assert_eq!(view.set_sequence(), 3);
    assert_eq!(view.withheld_until_round_of(&account(1)), Some(0));
    assert_eq!(view.withheld_until_round_of(&account(2)), Some(1_200));
    assert_eq!(view.withheld_until_round_of(&account(3)), None);
    assert_eq!(view.own_latest_of(&account(2)), Some(0));
}

#[test]
fn a_view_with_nothing_withheld_and_sequence_zero_is_the_text_of_a_view_without_the_two() {
    let entries = vec![latest(1, 990), latest(2, 0)];
    let plain = FinalityView::new(1_000, id(0xab), 940, 900, entries.clone()).unwrap();
    let full = FinalityView::with_entries(
        1_000,
        id(0xab),
        940,
        900,
        0,
        entries.into_iter().map(ViewEntry::from).collect(),
    )
    .unwrap();
    assert_eq!(full, plain);
    assert_eq!(encode_view(&full), encode_view(&plain));
    assert_eq!(plain.set_sequence(), 0);
    assert_eq!(plain.withheld_until_round_of(&account(1)), Some(0));
    let text = String::from_utf8(encode_view(&plain)).unwrap();
    assert!(!text.contains("setSequence") && !text.contains("withheldUntilRound"));
}

#[test]
fn the_writer_gives_each_view_one_text_and_each_text_one_view() {
    let views = [
        FinalityView::new(
            1_000,
            id(0xab),
            940,
            900,
            vec![latest(1, 990), latest(2, 0)],
        )
        .unwrap(),
        FinalityView::with_entries(1_000, id(0xab), 940, 900, 1, vec![entry(1, 990, 0)]).unwrap(),
        FinalityView::with_entries(1_000, id(0xab), 940, 900, 0, vec![entry(1, 990, 1)]).unwrap(),
        FinalityView::with_entries(1_000, id(0xab), 940, 900, 1, vec![entry(1, 990, 1)]).unwrap(),
        FinalityView::with_entries(1_000, id(0xab), 940, 900, 0, vec![entry(1, 990, 0)]).unwrap(),
        FinalityView::with_entries(9, id(3), 8, 7, 2, vec![entry(1, 5, 0), entry(2, 0, 140)])
            .unwrap(),
        full_view(0),
        full_view(1),
        full_view(u32::MAX),
    ];
    for first in &views {
        let text = encode_view(first);
        assert_eq!(encode_view(&decode_view(&text).unwrap()), text);
        for second in &views {
            assert_eq!(first == second, text == encode_view(second));
        }
    }
}

#[test]
fn the_longest_view_and_request_are_exactly_the_limits_and_far_below_the_small_reply() {
    let view = encode_view(&full_view(u32::MAX));
    assert_eq!(view.len(), finality_view_reply_limit(MAX_VIEW_VALIDATORS));
    assert_eq!(view.len(), 7_255);
    assert_eq!(decode_view(&view).unwrap(), full_view(u32::MAX));
    let request = encode_request(&FinalityViewRequest::new(seats()).unwrap());
    assert_eq!(
        request.len(),
        finality_view_request_limit(MAX_VIEW_VALIDATORS)
    );
    assert_eq!(request.len(), 3_567);
    assert!(view.len() < SMALL_REPLY / 100);
    assert!(view.len() < response_room());
}

#[test]
fn the_limits_grow_by_one_entry_and_stop_at_the_seats() {
    assert_eq!(finality_view_reply_limit(0), 207);
    assert_eq!(finality_view_reply_limit(1), 207 + 132);
    assert_eq!(finality_view_reply_limit(2), 207 + 2 * 132 + 1);
    // The longest text with no entry is the view with a set sequence of ten digits.
    let empty = FinalityView::with_entries(u32::MAX, id(1), u32::MAX, u32::MAX, u32::MAX, vec![]);
    assert_eq!(encode_view(&empty.unwrap()).len(), 207);
    assert_eq!(
        finality_view_reply_limit(MAX_VIEW_VALIDATORS + 1),
        finality_view_reply_limit(MAX_VIEW_VALIDATORS)
    );
    assert_eq!(finality_view_request_limit(0), 17);
    assert_eq!(finality_view_request_limit(1), 17 + 66);
    assert_eq!(finality_view_request_limit(2), 17 + 2 * 66 + 1);
    assert_eq!(
        finality_view_request_limit(MAX_VIEW_VALIDATORS + 1),
        finality_view_request_limit(MAX_VIEW_VALIDATORS)
    );
}

#[test]
fn a_view_or_request_holds_at_most_one_entry_for_each_seat_and_no_account_twice() {
    assert_eq!(MAX_VIEW_VALIDATORS, 53);
    let mut many = seats();
    many.push(account(200));
    assert_eq!(
        FinalityViewRequest::new(many).unwrap_err(),
        FinalityViewError::TooMany { count: 54 }
    );
    let entries: Vec<OwnLatest> = seats()
        .into_iter()
        .map(|v| OwnLatest {
            validator: v,
            height: 1,
        })
        .collect();
    let mut over = entries.clone();
    over.push(latest(200, 1));
    assert_eq!(
        FinalityView::new(1, id(1), 1, 1, over).unwrap_err(),
        FinalityViewError::TooMany { count: 54 }
    );
    assert!(FinalityView::new(1, id(1), 1, 1, entries).is_ok());
    assert_eq!(
        FinalityViewRequest::new(vec![account(1), account(2), account(1)]).unwrap_err(),
        FinalityViewError::Duplicate
    );
    assert_eq!(
        FinalityView::new(1, id(1), 1, 1, vec![latest(1, 1), latest(1, 2)]).unwrap_err(),
        FinalityViewError::Duplicate
    );
    assert_eq!(
        FinalityView::with_entries(1, id(1), 1, 1, 1, vec![entry(1, 1, 0), entry(1, 2, 5)])
            .unwrap_err(),
        FinalityViewError::Duplicate
    );
    let mut many: Vec<ViewEntry> = seats()
        .into_iter()
        .map(|v| {
            ViewEntry::from(OwnLatest {
                validator: v,
                height: 1,
            })
        })
        .collect();
    many.push(entry(200, 1, 1));
    assert_eq!(
        FinalityView::with_entries(1, id(1), 1, 1, 1, many).unwrap_err(),
        FinalityViewError::TooMany { count: 54 }
    );
}

#[test]
fn a_view_answers_a_request_with_the_same_accounts_in_the_same_order() {
    let view = FinalityView::new(10, id(1), 5, 3, vec![latest(1, 9), latest(2, 0)]).unwrap();
    let same = FinalityViewRequest::new(vec![account(1), account(2)]).unwrap();
    let swapped = FinalityViewRequest::new(vec![account(2), account(1)]).unwrap();
    let shorter = FinalityViewRequest::new(vec![account(1)]).unwrap();
    let other = FinalityViewRequest::new(vec![account(1), account(3)]).unwrap();
    assert!(view.answers(&same));
    assert!(!view.answers(&swapped));
    assert!(!view.answers(&shorter));
    assert!(!view.answers(&other));
    assert_eq!(view.own_latest_of(&account(1)), Some(9));
    assert_eq!(view.own_latest_of(&account(2)), Some(0));
    assert_eq!(view.own_latest_of(&account(3)), None);
    assert_eq!(view.tip_height(), 10);
    assert_eq!(view.tip_id(), id(1));
    assert_eq!(view.expected_max_height_prevoted(), 5);
    assert_eq!(view.finalized_height(), 3);
}

#[test]
fn the_view_route_follows_the_latest_block_route_and_is_an_internal_heartwood_route() {
    let route = RouteId::from_id("p2p.internal.getFinalityView").unwrap();
    assert_eq!(route, RouteId::GetFinalityView);
    assert_eq!(RouteId::ALL.last(), Some(&route));
    assert_eq!(RouteId::ALL.len(), 16);
    assert_eq!(route.name(), "getFinalityView");
    assert_eq!(route.path(), "/p2p/internal/getFinalityView");
    assert!(route.is_internal() && !route.is_reference());
    assert_eq!(route.max_bytes(), None);
    assert_eq!(route.kind(), crate::routes::CodecKind::Json);
    assert_eq!(RouteId::ALL[RouteId::ALL.len() - 2], RouteId::GetOwnLatest);
}
