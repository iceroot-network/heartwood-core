use heartwood_crypto::blocks::BlockId;
use heartwood_crypto::transactions::codec::TransactionId;

use super::*;
use crate::limits::{self, BlockParams, MAX_EXCLUSIONS};
use crate::routes::RouteId;

fn headers() -> Headers {
    // The longest software version of the hello.
    Headers::new("v".repeat(32), 65_535).unwrap()
}

fn within(request: &ClientRequest, limit: usize) -> usize {
    let size = request.encode(&headers()).len();
    assert!(size <= limit, "{:?}: {size} above {limit}", request.route());
    size
}

#[test]
fn the_largest_request_of_each_route_is_within_its_route_limit() {
    let at = |route: RouteId| usize::try_from(route.max_bytes().unwrap()).unwrap();
    within(&ClientRequest::GetStatus, at(RouteId::GetStatus));
    within(&ClientRequest::GetPeers, at(RouteId::GetPeers));
    let ids = (0..10).map(|n| BlockId::from_bytes([n; 32])).collect();
    let common = ClientRequest::GetCommonBlocks {
        ids: CommonBlockIds::new(ids).unwrap(),
    };
    within(&common, at(RouteId::GetCommonBlocks));
    let blocks = ClientRequest::GetBlocks {
        last_block_height: NonZeroU32::new(u32::MAX).unwrap(),
        block_limit: BlockLimit::new(400).unwrap(),
        headers_only: true,
    };
    within(&blocks, at(RouteId::GetBlocks));
}

#[test]
fn an_exclusion_list_is_written_up_to_the_cap_and_fits_its_route() {
    let ids = |n: usize| -> Vec<TransactionId> {
        (0..n)
            .map(|i| TransactionId([u8::try_from(i % 251).unwrap(); 32]))
            .collect()
    };
    let full = ClientRequest::GetUnconfirmedTransactions {
        exclude: ids(MAX_EXCLUSIONS),
    };
    let size = within(
        &full,
        usize::try_from(RouteId::GetUnconfirmedTransactions.max_bytes().unwrap()).unwrap(),
    );
    assert!(size >= 32 * MAX_EXCLUSIONS);
    // A longer list is cut to the cap: the payload does not grow, so the receiver does not ban.
    let more = ClientRequest::GetUnconfirmedTransactions {
        exclude: ids(MAX_EXCLUSIONS + 5_000),
    };
    assert_eq!(more.encode(&headers()), full.encode(&headers()));
}

#[test]
fn a_block_post_and_a_transaction_post_at_their_largest_fit_the_derived_limits() {
    let params = BlockParams::DEFAULT;
    let block = vec![7; usize::try_from(params.max_block_bytes()).unwrap()];
    let post = ClientRequest::PostBlock { block };
    within(&post, limits::post_block_limit(params.max_block_bytes()));
    let transactions = vec![vec![9; 32_768]; 40];
    let post = ClientRequest::PostTransactions { transactions };
    within(
        &post,
        limits::transactions_limit(40, params.max_transaction_bytes),
    );
}
