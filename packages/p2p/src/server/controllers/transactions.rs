//! The transactions controller: getUnconfirmedTransactions (the collator's candidates, validated
//! only for the forger, without the excluded ids; none for `countOnly`; the pool's size) and
//! postTransactions (the P2P channel's pool processor; the accepted ids). The failures of a posted
//! transaction that count against the peer (the pool's attribution rule) are scored, and a peer
//! whose score crosses the ban line is refused and banned. A frozen devnet relay
//! (`devnet.frozen`, devnet builds only) hands no posted transaction to its pool and answers every
//! post that reads with no accepted id.
//!
//! The pool's size is the one the collation reads on the node thread, after the collator's
//! removals; with `countOnly`, the pool's published size.
//!
//! The limits are those of `docs/spec/wire.md`: an exclusion list of up to 15,000 ids and a post of
//! up to 1,000 transactions (a longer one is a body the route refuses, 400), and a reply of no more
//! transactions than a block of the milestone at the tip holds, no more bytes than a block's
//! payload and none larger than `block.maxTransactionBytes`, the receive limit the client reads
//! a reply by. The collator gives a block's worth already; the controller keeps the reply inside
//! the limit whatever the pool hands it.

use heartwood_crypto::transactions::TransactionId;
use heartwood_p2p_wire::codecs::transactions::{
    UnconfirmedListing, get_unconfirmed_transactions_decode_request,
    get_unconfirmed_transactions_encode_listing, post_transactions_decode_request,
    post_transactions_encode_response,
};
use heartwood_p2p_wire::limits::{self, BlockParams};

use super::{ControllerParts, internal, invalid};
use crate::scoring::Source;
use crate::server::seams::{ServerRefusal, ServerRequest};

/// The transactions of `candidates` a reply may hold under `params`: at most the wire's 1,000 and
/// a block's count, at most a block's payload in all, none above one transaction's limit.
fn within_a_block(candidates: Vec<Vec<u8>>, params: &BlockParams) -> Vec<Vec<u8>> {
    let most = usize::try_from(params.max_transactions).unwrap_or(usize::MAX);
    let most = most.min(limits::MAX_TRANSACTIONS);
    let each = usize::try_from(params.max_transaction_bytes).unwrap_or(usize::MAX);
    let room = usize::try_from(params.max_payload).unwrap_or(usize::MAX);
    let mut used = 0_usize;
    let mut kept = Vec::new();
    for transaction in candidates {
        if transaction.len() > each {
            continue;
        }
        let total = used.saturating_add(transaction.len());
        if kept.len() == most || total > room {
            break;
        }
        used = total;
        kept.push(transaction);
    }
    kept
}

/// getUnconfirmedTransactions.
pub async fn get_unconfirmed(
    parts: &ControllerParts,
    request: &ServerRequest,
) -> Result<Vec<u8>, ServerRefusal> {
    let asked = get_unconfirmed_transactions_decode_request(&request.payload).map_err(invalid)?;
    if asked.exclude.len() > limits::MAX_EXCLUSIONS {
        return Err(invalid(()));
    }
    let listing = if asked.request.count_only == Some(true) {
        UnconfirmedListing {
            pool_size: u32::try_from(parts.node.pool_size()).unwrap_or(u32::MAX),
            transactions: Vec::new(),
        }
    } else {
        let exclude = asked.exclude.into_iter().map(TransactionId);
        let collation = (parts
            .node
            .collate(request.from_forger, exclude.collect())
            .await)
            .map_err(internal)?;
        let chain = parts.node.chain();
        let params = BlockParams::of(chain.milestone_at_tip());
        UnconfirmedListing {
            pool_size: u32::try_from(collation.pool_size).unwrap_or(u32::MAX),
            transactions: within_a_block(collation.transactions, &params),
        }
    };
    Ok(get_unconfirmed_transactions_encode_listing(&listing))
}

/// postTransactions.
pub async fn post_transactions(
    parts: &ControllerParts,
    request: &ServerRequest,
) -> Result<Vec<u8>, ServerRefusal> {
    let posted = post_transactions_decode_request(&request.payload).map_err(invalid)?;
    if posted.transactions.len() > limits::MAX_TRANSACTIONS {
        return Err(invalid(()));
    }
    // A frozen devnet relay takes no posted transaction: none goes to the pool and none is
    // accepted, the answer of a post whose transactions the pool takes none of.
    #[cfg(feature = "devnet")]
    if parts.options.frozen {
        heartwood_kernel::info!("Devnet freeze: refused transactions from {}", request.ip);
        return Ok(post_transactions_encode_response(&[]));
    }
    let posted = (parts
        .node
        .post_transactions_from(request.ip, posted.transactions)
        .await)
        .map_err(internal)?;
    // The node's forger is never scored, as it is never banned.
    if !posted.failures.is_empty() && !request.from_forger {
        let now = parts.clock.monotonic_ms();
        let source = Source {
            ip: request.ip,
            node_id: request.node_id,
        };
        let crossed = (parts.scoring).transactions_failed_from(&source, &posted.failures, now);
        if crossed.any() {
            let refusal = ServerRefusal::new(403, "Too many invalid signatures");
            return Err(refusal.crossing(crossed));
        }
    }
    let ids: Vec<String> = posted.accepted.iter().map(TransactionId::to_hex).collect();
    Ok(post_transactions_encode_response(&ids))
}
