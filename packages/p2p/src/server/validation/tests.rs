use heartwood_p2p_wire::limits::{BlockParams, DEFAULT_MAX_TRANSACTION_BYTES};

use super::*;

fn largest() -> BlockParams {
    BlockParams::DEFAULT
}

#[test]
fn a_block_post_may_carry_one_block_and_its_framing() {
    let most = limits::post_block_limit(largest().max_block_bytes());
    assert_eq!(most, 4_198_465 + 1_024);
    assert!(check_derived_size(RouteId::PostBlock, most, &largest(), 40).is_ok());
    let refusal = check_derived_size(RouteId::PostBlock, most + 1, &largest(), 40).unwrap_err();
    assert_eq!(refusal.status, 413);
    assert!(refusal.message.ends_with(&most.to_string()));
}

#[test]
fn a_transaction_post_may_carry_the_pool_s_count_of_transactions() {
    let most = limits::transactions_limit(40, DEFAULT_MAX_TRANSACTION_BYTES);
    let post = |length: usize, per_request: usize| {
        check_derived_size(RouteId::PostTransactions, length, &largest(), per_request)
    };
    assert!(post(most, 40).is_ok());
    assert_eq!(post(most + 1, 40).unwrap_err().status, 413);
    // A larger pool count raises the limit with it.
    assert!(post(most + 1, 41).is_ok());
}

#[test]
fn the_other_routes_have_no_derived_limit() {
    for route in RouteId::ALL {
        if !matches!(route, RouteId::PostBlock | RouteId::PostTransactions) {
            assert!(check_derived_size(route, usize::MAX, &largest(), 40).is_ok());
        }
    }
}
