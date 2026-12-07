use super::*;
use crate::routes::RouteId;

const MIB: usize = 1024 * 1024;

/// The block under the default milestone.
fn default_block() -> u64 {
    max_block_bytes(DEFAULT_MAX_PAYLOAD, DEFAULT_MAX_TRANSACTIONS)
}

#[test]
fn the_fixed_limits_are_the_specifications() {
    assert_eq!(HANDSHAKE, Duration::from_secs(10));
    assert_eq!(MAX_MESSAGE_BYTES, 20_971_520);
    assert_eq!(MAX_UNWRITTEN_BYTES, 40 * MIB);
    assert_eq!(REQUEST_HEAD, Duration::from_secs(60));
    assert_eq!(HEARTBEAT_INTERVAL, Duration::from_secs(15));
    assert_eq!(HEARTBEAT_TIMEOUT, Duration::from_secs(5));
    assert_eq!(BAN_LIST_SWEEP, 10_000);
    assert_eq!(MAX_PEERS, 2_000);
    assert_eq!(MAX_COMMON_BLOCK_IDS, 10);
    assert_eq!(MAX_BLOCKS, 400);
    assert_eq!(MAX_TRANSACTIONS, 1_000);
    assert_eq!(MAX_EXCLUSIONS, 15_000);
    assert_eq!(MAX_ACTIVE_VALIDATORS, 53);
    assert_eq!(DOWNLOAD_SPACING, Duration::from_secs(2));
    assert_eq!(DOWNLOAD_PARALLEL, 10);
}

#[test]
fn the_seat_maximum_is_the_most_the_configuration_reader_accepts() {
    let network = heartwood_crypto::Network::load(
        &serde_json::json!({
            "name": "devnet", "chainId": 27_668, "hrp": "tice",
            "genesisHash": "ab".repeat(32), "epoch": "2026-01-01T00:00:00Z",
        })
        .to_string(),
    )
    .unwrap();
    let load = |seats: usize| {
        let milestone = serde_json::json!({"height": 1, "activeValidators": seats, "blockTime": 8});
        let text = serde_json::json!({ "milestones": [milestone] }).to_string();
        Milestones::load(&text, network.hrp)
    };
    assert!(load(MAX_ACTIVE_VALIDATORS).is_ok());
    assert!(load(MAX_ACTIVE_VALIDATORS + 1).is_err());
}

#[test]
fn the_route_table_carries_the_per_route_limits() {
    let expected = [
        (RouteId::GetPeers, 1_024),
        (RouteId::GetCommonBlocks, 10_240),
        (RouteId::GetStatus, 1_024),
        (RouteId::GetBlocks, 1_024),
        (RouteId::GetUnconfirmedTransactions, 524_288),
        (RouteId::PostBlock, POST_REQUEST),
        (RouteId::PostTransactions, POST_REQUEST),
    ];
    for (route, limit) in expected {
        assert_eq!(route.max_bytes(), Some(limit), "{}", route.id());
    }
    assert_eq!(POST_REQUEST as usize, MAX_MESSAGE_BYTES);
}

#[test]
fn a_post_at_the_message_limit_leaves_room_for_its_frame_only() {
    assert_eq!(request_room(RouteId::PostBlock.id().len()), 20_971_486);
    assert_eq!(
        request_room(RouteId::PostTransactions.id().len()),
        20_971_473
    );
    assert_eq!(response_room(), 20_971_506);
    // Every other route's limit is far below the message.
    for route in RouteId::ALL.into_iter().filter(|r| r.max_bytes().is_some()) {
        let limit = usize::try_from(route.max_bytes().unwrap_or(0)).unwrap_or(0);
        if route != RouteId::PostBlock && route != RouteId::PostTransactions {
            assert!(limit <= request_room(route.id().len()), "{}", route.id());
        }
    }
}

#[test]
fn the_default_block_is_4_198_465_bytes_and_four_of_them_fill_a_reply() {
    assert_eq!(default_block(), 249 + 3_312 + 4 * 150 + 4_194_304);
    assert_eq!(default_block(), 4_198_465);
    assert_eq!(block_reply_limit(default_block()), 20_869_120);
}

#[test]
fn a_block_larger_than_the_shared_limit_goes_alone_if_a_message_holds_it() {
    // 20 MiB less 50 KiB: over the shared limit (20 MiB less 100 KiB), under the message.
    let large = u64::try_from(MAX_MESSAGE_BYTES - 50 * 1024).unwrap_or(0);
    assert_eq!(
        block_reply_limit(large),
        usize::try_from(large).unwrap_or(0) + 4
    );
    let edge = u64::try_from(response_room() - 4).unwrap_or(0);
    assert_eq!(block_reply_limit(edge), response_room());
}

#[test]
fn a_status_with_every_seat_attested_is_far_below_the_small_reply_limit() {
    let limit = status_reply_limit(MAX_ACTIVE_VALIDATORS);
    assert_eq!(limit, 249 + 53 * (3_385 + 4) + 1_024);
    assert!(limit < SMALL_REPLY / 5, "{limit}");
    assert_eq!(status_reply_limit(0), 249 + 1_024);
}

#[test]
fn a_transaction_post_is_the_pool_s_count_times_the_transaction_limit() {
    assert_eq!(
        transactions_limit(40, DEFAULT_MAX_TRANSACTION_BYTES),
        40 * 32_772 + 1_024
    );
    assert!(transactions_limit(40, DEFAULT_MAX_TRANSACTION_BYTES) < MAX_MESSAGE_BYTES);
    assert_eq!(
        transactions_limit(usize::MAX, u32::MAX),
        usize::MAX,
        "saturating"
    );
}

#[test]
fn a_getunconfirmed_reply_holds_a_block_s_transactions() {
    assert_eq!(
        unconfirmed_reply_limit(DEFAULT_MAX_PAYLOAD, DEFAULT_MAX_TRANSACTIONS),
        4_194_304 + 600 + 1_024
    );
    assert_eq!(unconfirmed_reply_limit(u32::MAX, u32::MAX), response_room());
}

#[test]
fn a_post_block_limit_is_one_block_in_a_message() {
    assert_eq!(post_block_limit(default_block()), 4_198_465 + 1_024);
    assert_eq!(post_block_limit(u64::MAX), MAX_MESSAGE_BYTES);
}

#[test]
fn a_finality_view_is_bounded_by_the_seats_and_is_far_below_the_small_reply() {
    assert_eq!(MAX_VIEW_VALIDATORS, MAX_ACTIVE_VALIDATORS);
    assert_eq!(finality_view_reply_limit(MAX_VIEW_VALIDATORS), 7_255);
    assert_eq!(finality_view_request_limit(MAX_VIEW_VALIDATORS), 3_567);
    assert!(finality_view_reply_limit(usize::MAX) * 100 < SMALL_REPLY);
    assert!(finality_view_reply_limit(usize::MAX) < response_room());
}
