//! The idle follower's poll of the peers' unconfirmed transactions: the ids the node's pool holds
//! go out as the exclusion list, what comes back is handed to the node thread's pool request in
//! requests of the pool's per-request count. The follower never judges a transaction: the pool
//! applies its own admission rules, and a refusal (a transaction already held among them) is only
//! counted for a debug line. The one thing read of a refusal is whether the pool says it counts
//! against whoever sent the transaction (a witness or a proof that did not verify): then the peer
//! that served it is reported to the network side, once in a tick; a transaction already held, a
//! fee below the floor and the like blame no one. What a reply can do wrong on the wire is scored
//! where the client reads it.
//!
//! The network side remembers every transaction it serves for 30 s, so that a peer's pool is not
//! read twice. A transaction the pool did not get to see in this tick (cut off by the limit of
//! [`TX_POLL_MOST`], or left when the tick ended, was cut by its time limit or stopped) is
//! released at once, and one the pool refused for a reason that can pass (a gap in the sender's
//! nonces, a pool that is full, a sender at its limit) is released after [`TX_RETRY_AFTER`], two
//! polls; a transaction the pool already holds, or refused for good (too large, a fee under the
//! floor, malformed) or for the sender's fault, keeps the whole memory.

use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use heartwood_kernel::debug;
use heartwood_pool::{BatchResult, Entry, PoolCode, Source};
use tokio::time::timeout;

use super::{
    Follower, FollowerError, Handoff, Network, TX_EXCLUDE_MOST, TX_POLL_MOST, TX_RETRY_AFTER,
};
use crate::errors::NodeError;
use crate::node::POOL_PAGE_MAX;

impl<N: Network, H: Handoff> Follower<N, H> {
    /// The ids of the newest [`TX_EXCLUDE_MOST`] transactions of the node's pool, oldest first.
    async fn held_ids(&self) -> Result<Vec<[u8; 32]>, NodeError> {
        let size = self.p.node.pool_size();
        let mut offset = size.saturating_sub(TX_EXCLUDE_MOST);
        let mut ids = Vec::with_capacity(size.min(TX_EXCLUDE_MOST));
        while offset < size && ids.len() < TX_EXCLUDE_MOST {
            let page = self.p.node.pool_by_arrival(offset, POOL_PAGE_MAX).await?;
            if page.is_empty() {
                break;
            }
            offset = offset.saturating_add(page.len());
            ids.extend(page);
        }
        ids.truncate(TX_EXCLUDE_MOST);
        Ok(ids)
    }

    /// One tick of the poll.
    pub(super) async fn poll_transactions(&mut self) -> Result<(), FollowerError> {
        if self.pool_off || self.stopped() {
            return Ok(());
        }
        // The tick reads the peers when it asks for their transactions: it waits for a re-seed
        // in flight (the table is empty then) and holds the gate until the answer is in.
        let gate = self.gate.clone();
        let held = gate.hold().await;
        let exclude = match self.held_ids().await {
            Ok(ids) => ids,
            Err(NodeError::PoolDisabled) => {
                self.pool_off = true;
                return Ok(());
            }
            Err(NodeError::Stopped(_)) => return Err(FollowerError::NodeStopped),
            Err(error) => {
                debug!("The pool's transactions could not be listed: {error}");
                return Ok(());
            }
        };
        let (wait, control) = (
            self.p.options.timing.tx_poll_timeout,
            Arc::clone(&self.control),
        );
        let fetched = tokio::select! {
            () = control.stop.notified() => return Ok(()),
            fetched = timeout(wait, self.p.network.unconfirmed_from(&exclude)) => fetched,
        };
        drop(held);
        let Ok(mut transactions) = fetched else {
            debug!("The peers' unconfirmed transactions took longer than {wait:?}");
            return Ok(());
        };
        let cut: Vec<Vec<u8>> = cut_off(&mut transactions, TX_POLL_MOST)
            .into_iter()
            .map(|(_, bytes)| bytes)
            .collect();
        self.p.network.release_transactions(&cut, Duration::ZERO);
        let groups = by_source(transactions);
        // What this tick has not offered to the pool is released when it ends, however it ends
        // (the budget of the tick drops this future).
        let mut unposted = Unposted {
            network: &*self.p.network,
            bytes: groups
                .iter()
                .flat_map(|(_, group)| group.iter().cloned())
                .collect(),
        };
        let (mut accepted, mut refused) = (0_usize, 0_usize);
        for (from, bytes) in groups {
            let mut blamed = false;
            for chunk in requests(&bytes, self.p.options.tx_batch) {
                if self.stopped() {
                    return Ok(());
                }
                let entries = chunk.iter().map(|bytes| Entry {
                    bytes: bytes.clone(),
                });
                // What a peer served is offered as that peer's: the pool bounds its checks for each.
                let source = from.map_or(Source::Local, Source::Peer);
                match (self.p.node)
                    .post_transactions_from(source, entries.collect())
                    .await
                {
                    Ok(result) => {
                        unposted
                            .bytes
                            .drain(..chunk.len().min(unposted.bytes.len()));
                        accepted = accepted.saturating_add(result.accepted.len());
                        refused = refused.saturating_add(result.refused.len());
                        blamed |= sender_at_fault(&result);
                        let again = retryable(chunk, &result);
                        self.p.network.release_transactions(&again, TX_RETRY_AFTER);
                    }
                    Err(NodeError::PoolDisabled) => {
                        self.pool_off = true;
                        return Ok(());
                    }
                    Err(NodeError::Stopped(_)) => return Err(FollowerError::NodeStopped),
                    Err(error) => {
                        debug!(
                            "Transactions from the peers could not be offered to the pool: {error}"
                        );
                        return Ok(());
                    }
                }
            }
            if let (true, Some(ip)) = (blamed, from) {
                self.p.network.refused_transaction(ip);
            }
        }
        if accepted > 0 || refused > 0 {
            debug!("Polled the peers' transactions: {accepted} taken by the pool, {refused} not");
        }
        Ok(())
    }
}

/// The bytes of the transactions a tick has not offered to the pool yet; released to the network
/// side, to be served again at once, when the tick ends or is dropped.
struct Unposted<'a, N: Network> {
    network: &'a N,
    bytes: Vec<Vec<u8>>,
}

impl<N: Network> Drop for Unposted<'_, N> {
    fn drop(&mut self) {
        if !self.bytes.is_empty() {
            self.network
                .release_transactions(&self.bytes, Duration::ZERO);
        }
    }
}

/// What is left of `transactions` after the first `most`: the rest, taken out.
fn cut_off<T>(transactions: &mut Vec<T>, most: usize) -> Vec<T> {
    transactions.split_off(most.min(transactions.len()))
}

/// The requests `bytes` go to the pool in: `per_request` transactions each (one at least), the
/// last holding the rest.
fn requests(bytes: &[Vec<u8>], per_request: usize) -> impl Iterator<Item = &[Vec<u8>]> {
    bytes.chunks(per_request.max(1))
}

/// The transactions of `sent` that the pool refused for a reason that can pass: not the sender's
/// fault, and a gap in the sender's nonces, a full pool or a sender at its limit.
fn retryable(sent: &[Vec<u8>], result: &BatchResult) -> Vec<Vec<u8>> {
    let may_pass = |code: PoolCode| {
        matches!(
            code,
            PoolCode::Apply | PoolCode::PoolFull | PoolCode::ExceedsMaxCount | PoolCode::Retry
        )
    };
    (result.refused.iter())
        .filter(|refused| !refused.refusal.attributable && may_pass(refused.refusal.code))
        .filter_map(|refused| sent.get(refused.index).cloned())
        .collect()
}

/// `transactions` grouped by the peer that served them, the groups in the order their peers first
/// appear and each group in the order served.
fn by_source(transactions: Vec<(Option<IpAddr>, Vec<u8>)>) -> Vec<(Option<IpAddr>, Vec<Vec<u8>>)> {
    let mut groups: Vec<(Option<IpAddr>, Vec<Vec<u8>>)> = Vec::new();
    for (from, bytes) in transactions {
        match groups.iter_mut().find(|(held, _)| *held == from) {
            Some((_, group)) => group.push(bytes),
            None => groups.push((from, vec![bytes])),
        }
    }
    groups
}

/// Whether the pool refused any of the batch for a failure that counts against its sender.
fn sender_at_fault(result: &BatchResult) -> bool {
    result
        .refused
        .iter()
        .any(|refused| refused.refusal.attributable)
}

#[cfg(test)]
mod tests {
    use heartwood_pool::{PoolCode, Refusal, Refused};

    use super::*;

    fn ip(last: u8) -> Option<IpAddr> {
        Some(IpAddr::from([10, 0, 0, last]))
    }

    fn refusal(code: PoolCode, reason: &'static str, attributable: bool) -> Refused {
        Refused {
            index: 0,
            id: None,
            refusal: Refusal {
                code,
                reason,
                message: format!("{reason}: a plain value"),
                attributable,
            },
        }
    }

    #[test]
    fn transactions_are_grouped_by_the_peer_in_the_order_served() {
        let served = vec![
            (ip(1), vec![1]),
            (ip(2), vec![2]),
            (ip(1), vec![3]),
            (None, vec![4]),
        ];
        assert_eq!(
            by_source(served),
            vec![
                (ip(1), vec![vec![1], vec![3]]),
                (ip(2), vec![vec![2]]),
                (None, vec![vec![4]]),
            ]
        );
    }

    #[test]
    fn the_transactions_over_the_limit_are_cut_off_and_the_rest_goes_in_requests_of_the_count() {
        let mut served: Vec<u32> = (0..10).collect();
        assert_eq!(cut_off(&mut served, 7), [7, 8, 9]);
        assert_eq!(served.len(), 7);
        assert!(cut_off(&mut served, 7).is_empty());
        assert!(cut_off(&mut served, 100).is_empty());
        let bytes: Vec<Vec<u8>> = (0..95).map(|n| vec![n]).collect();
        let sizes: Vec<usize> = requests(&bytes, 40).map(<[_]>::len).collect();
        assert_eq!(sizes, [40, 40, 15]);
        // A count of 0 is read as 1; an exact multiple has no short request at the end.
        assert_eq!(requests(&bytes, 0).count(), 95);
        assert_eq!(requests(&bytes[..80], 40).count(), 2);
        assert_eq!(requests(&[], 40).count(), 0);
    }

    #[test]
    fn only_the_refusals_that_can_pass_are_served_again_soon() {
        let sent: Vec<Vec<u8>> = (0..6).map(|n| vec![n]).collect();
        let at = |index: usize, code: PoolCode, attributable: bool| Refused {
            index,
            ..refusal(code, "a plain reason", attributable)
        };
        let result = BatchResult {
            refused: vec![
                at(0, PoolCode::Duplicate, false),
                at(1, PoolCode::Apply, false),
                at(2, PoolCode::LowFee, false),
                at(3, PoolCode::PoolFull, false),
                at(4, PoolCode::Apply, true),
                at(5, PoolCode::TooLarge, false),
                at(9, PoolCode::Retry, false),
            ],
            ..BatchResult::default()
        };
        assert_eq!(retryable(&sent, &result), [vec![1], vec![3]]);
        assert!(retryable(&sent, &BatchResult::default()).is_empty());
    }

    #[test]
    fn only_a_refusal_the_pool_holds_against_the_sender_blames_the_peer() {
        let none = BatchResult::default();
        assert!(!sender_at_fault(&none));
        let ordinary = BatchResult {
            refused: vec![
                refusal(PoolCode::Duplicate, "already_in_pool", false),
                refusal(PoolCode::LowFee, "fee_too_low", false),
            ],
            ..BatchResult::default()
        };
        assert!(!sender_at_fault(&ordinary));
        let at_fault = BatchResult {
            refused: vec![
                refusal(PoolCode::Duplicate, "already_in_pool", false),
                refusal(PoolCode::LowFee, "bad_proof", true),
            ],
            ..BatchResult::default()
        };
        assert!(sender_at_fault(&at_fault));
    }
}
