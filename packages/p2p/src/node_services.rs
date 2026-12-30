//! What the server reads of the node and asks of it, and what it reads of the peer side: the
//! traits the node implements for the server, and the types they share.
//!
//! The P2P crate has no edge to the state, the pool, the store or the blockchain service. The
//! server's controllers and plugins reach the node through [`NodeServices`], the peer repository
//! and the network monitor through [`PeerSide`], and the node's own validators through
//! [`AttestedKeys`]. The node implements the first two; the attestation session implements the
//! third. The tests fake all three.
//!
//! Every trait here is object-safe: its asynchronous methods return boxed futures, so the server
//! holds them as `Arc<dyn ...>` whatever the node's types are.

use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use futures_util::future::BoxFuture;
use heartwood_crypto::blocks::{BlockHeader, BlockId};
use heartwood_kernel::ChainLink;
use heartwood_p2p_wire::RouteId;
use heartwood_p2p_wire::codecs::blocks::ListedBlock;
use heartwood_p2p_wire::internal::finality_view::FinalityView;
use heartwood_p2p_wire::internal::{CurrentRound, EmitEvent};
use heartwood_primitives::{Address, AnyPublicKey};
use serde_json::Value;
use thiserror::Error;
use tokio::sync::watch;

use crate::chain::{ChainBlock, TransactionId};
use crate::errors::LookupError;
use crate::monitor::CleanseOptions;
use crate::peer::Peer;
use crate::scoring::{Source, Violation};
use crate::server::seams::SessionId;
use crate::view::{BlockRef, ChainView};

/// What AwaitBlock waits on: whether the machine is in `newBlock`, and whether the job queue runs.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct QueueState {
    /// The machine is in `newBlock`.
    pub new_block: bool,
    /// A job runs.
    pub running: bool,
}

/// How a public request's AwaitBlock step ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AwaitEnd {
    /// Nothing to wait for: the machine was not in `newBlock` with the queue running.
    NoWait,
    /// The queue drained.
    Drained,
    /// The bound ended the wait.
    Bound,
    /// The request's socket closed before the drain or the bound; the wait still ran to one of
    /// them, as the reference runs a request's steps after its socket has closed.
    SocketClosed,
}

/// One public request's AwaitBlock step, as the server saw it: the record of
/// [`NodeServices::await_block_step`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AwaitRecord {
    /// The route.
    pub route: RouteId,
    /// The caller's address, normalised.
    pub caller: IpAddr,
    /// When the request reached the step, in milliseconds since the Unix epoch (UTC).
    pub at_ms: i64,
    /// The whole wait; zero when there was nothing to wait for.
    pub waited: Duration,
    /// How the wait ended.
    pub end: AwaitEnd,
    /// The chain's tip when the step began.
    pub tip_before: u32,
    /// The chain's tip when it ended; the answer is built after it.
    pub tip_after: u32,
}

/// A collation of the pool for getUnconfirmedTransactions: the pool's size and the candidate
/// transactions, serialised, in the collator's order.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Collation {
    /// The number of transactions in the pool.
    pub pool_size: usize,
    /// The collated transactions.
    pub transactions: Vec<Vec<u8>>,
}

/// What the pool did with the transactions a peer posted: the ids it accepted, and a line for each
/// failure that counts against the peer (a witness or a proof of possession that did not verify,
/// attributable to the sender of the request: see the pool's attribution rule).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PostedTransactions {
    /// The ids of the accepted transactions.
    pub accepted: Vec<TransactionId>,
    /// The log line of each attributable failure, in order.
    pub failures: Vec<String>,
}

/// One of the four events a forger may emit (`emitEvent`); the relay dispatches no other name.
#[derive(Debug, Clone, PartialEq)]
pub enum ForgerEvent {
    /// `forger.started`.
    Started(Value),
    /// `forger.failed`.
    Failed(Value),
    /// `block.forged`.
    BlockForged(Value),
    /// `transaction.forged`.
    TransactionForged(Value),
}

impl ForgerEvent {
    /// The event of `emitted`, when its name is one of the four.
    pub fn from_emit(emitted: EmitEvent) -> Option<ForgerEvent> {
        let body = emitted.body;
        match emitted.event.as_str() {
            "forger.started" => Some(ForgerEvent::Started(body)),
            "forger.failed" => Some(ForgerEvent::Failed(body)),
            "block.forged" => Some(ForgerEvent::BlockForged(body)),
            "transaction.forged" => Some(ForgerEvent::TransactionForged(body)),
            _ => None,
        }
    }
}

/// The node stopped, so it answers no more work.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[error("the node has stopped")]
pub struct NodeUnavailable;

/// The node, as the server's controllers and plugins read it and ask it for work.
pub trait NodeServices: Send + Sync {
    /// Whether the blockchain has started; every route answers 499 "App is not ready" before.
    fn is_booted(&self) -> bool;

    /// When the node first reported itself synced (`blockchain.synced`), on the node's monotonic
    /// clock (`Clock::monotonic_ms`); `None` before. The socket-close bans apply from 60 s after it.
    fn first_synced_ms(&self) -> Option<i64>;

    /// The machine's `newBlock` state and the job queue's running state, for AwaitBlock.
    fn queue_state(&self) -> watch::Receiver<QueueState>;

    /// The node's chain, as the client reads it.
    fn chain(&self) -> Arc<dyn ChainView>;

    /// The last downloaded block, or the tip when there is none (the reference's
    /// `getLastDownloadedBlock`).
    fn last_downloaded_block(&self) -> ChainLink;

    /// Another receipt of the pinged block, when `header` is that block (the reference's
    /// `pingBlock`); whether it was.
    fn ping_block(&self, header: &BlockHeader) -> bool;

    /// A block posted to this node, from its forger or from `from` (the peer's address and, where
    /// its handshake verified a key, its node id): the reference's
    /// `handleIncomingBlock(block, fromForger, ip)`. The node remembers the source of the posted
    /// copy and the socket (`session`) it came on, so that a block the node refuses for a fault
    /// that needs no local state (a decoding failure, a count or a size over the protocol's
    /// maximum) is held against the sender at once and the socket ends, as the refusal of its body
    /// would have ended it. A block refused for a fault that depends on the node's own view (an
    /// unknown or different parent, a slot or producer that differs from its schedule, a
    /// milestone it has not reached) is not.
    fn handle_incoming_block(
        &self,
        block: ChainBlock,
        from_forger: bool,
        from: Source,
        session: SessionId,
    );

    /// Another receipt of the pinged block, when it is the block `id` at `height` and the copy
    /// whose digest is `copy`; whether it was (the reference's `pingBlock`, for a block whose header
    /// the version 0 reader does not read). The id of such a block names every witness, so a copy
    /// with another witness or body is another block to ping.
    fn ping_block_id(&self, id: &BlockId, height: u32, copy: [u8; 32]) -> bool;

    /// The rank of the validator named `username`, when it is a validator with a rank: its seat in
    /// the round of the tip, or else in the roster of the slot the clock is in (the forger's), which
    /// seats the producer of a block that opens the next round.
    fn validator_rank(&self, name: &str) -> Option<u32>;

    /// The key that signs a block with `header` when its producer has a seat in the round the block
    /// is in (the round of its slot, or of its height where rounds are by height), as this node's
    /// chain gives that round: one before the tip's round, the tip's or a later one. `None` when
    /// the producer has no seat there or the node cannot tell. The default asks
    /// [`NodeServices::validator_rank`] for the seat.
    fn producer_key(&self, header: &BlockHeader) -> Option<AnyPublicKey> {
        let (chain, producer) = (self.chain(), Address::from_bytes(header.producer));
        let validator = chain.validator_by_address(&producer)?;
        self.validator_rank(&validator.name)?;
        chain.block_key(&producer, header.height)
    }

    /// Whether the validator named `username` already forged in the round of `height` (the
    /// reference's `getRewardForBlockInRound(height, wallet).alreadyForged`, for the reduced
    /// reward line of postBlock).
    fn already_forged(&self, height: u32, name: &str) -> Result<bool, LookupError>;

    /// The active validators' keys of the round of the tip plus one, in the active-validator list
    /// order.
    fn active_validators_next_round(&self) -> Result<Vec<Address>, LookupError>;

    /// The last height currently requiring a negotiated history read.
    fn seal_cursor(&self) -> Result<u32, LookupError> {
        Ok(0)
    }

    /// One provisional chain segment, with the signed headers in their original order.
    fn history_page(&self, _from: u32, _limit: u32) -> Result<Vec<u8>, LookupError> {
        Err(LookupError("history unavailable".into()))
    }

    /// At most `limit` stored blocks from height `from`, with their transactions unless
    /// `headers_only`, as the reference's `getBlocksForDownload` gives them.
    fn blocks_for_download(
        &self,
        from: u32,
        limit: u32,
        headers_only: bool,
    ) -> Result<Vec<ListedBlock>, LookupError>;

    /// The blocks among `ids`, the ids a peer asked for that can name a block (of the `asked` it
    /// sent; an id in capitals names none): from memory when it holds as many as were asked, else
    /// from the store, as the reference's `getCommonBlocks` reads them.
    fn common_blocks(&self, ids: &[BlockId], asked: usize) -> Result<Vec<BlockRef>, LookupError>;

    /// The number of transactions in the pool.
    fn pool_size(&self) -> usize;

    /// The collator's candidates at the tip plus one, on the node thread: validated for a
    /// forger, without the transactions of `exclude`.
    fn collate(
        &self,
        validate: bool,
        exclude: Vec<TransactionId>,
    ) -> BoxFuture<'_, Result<Collation, NodeUnavailable>>;

    /// The P2P channel's pool processor over `transactions`; the ids it accepted.
    fn post_transactions(
        &self,
        transactions: Vec<Vec<u8>>,
    ) -> BoxFuture<'_, Result<Vec<TransactionId>, NodeUnavailable>>;

    /// [`NodeServices::post_transactions`], with the failures that count against the peer. A node
    /// whose pool attributes no failure to the sender has none: the default.
    fn post_transactions_charged(
        &self,
        transactions: Vec<Vec<u8>>,
    ) -> BoxFuture<'_, Result<PostedTransactions, NodeUnavailable>> {
        Box::pin(async move {
            let accepted = self.post_transactions(transactions).await?;
            Ok(PostedTransactions {
                accepted,
                failures: Vec::new(),
            })
        })
    }

    /// [`NodeServices::post_transactions_charged`] for a post that came from the peer at `from`,
    /// so that a node can pass the transactions its pool accepted on to its other peers and not
    /// back to this one. A node that does not use the source has the default.
    fn post_transactions_from(
        &self,
        from: IpAddr,
        transactions: Vec<Vec<u8>>,
    ) -> BoxFuture<'_, Result<PostedTransactions, NodeUnavailable>> {
        let _ = from;
        self.post_transactions_charged(transactions)
    }

    /// The reference's getCurrentRound answer at `now_ms`.
    fn current_round(&self, now_ms: i64) -> Result<CurrentRound, LookupError>;

    /// The height of the latest block of `validator` on the node's current chain, 0 when it has
    /// none (the answer of `getOwnLatest`). The default is a node that cannot tell.
    fn own_latest(&self, validator: &Address) -> Result<u32, LookupError> {
        let _ = validator;
        Err(LookupError(
            "the node does not track the latest block of a validator".to_owned(),
        ))
    }

    /// The finality view of the node's current chain for the forger (the answer of
    /// `getFinalityView`): the tip, the expected `maxHeightPrevoted`, the finalized height and the
    /// latest block of each of `validators`, one entry for each, in the order asked. The default is
    /// a node whose tally is not kept yet: it answers "finality view unavailable".
    fn finality_view(&self, validators: &[Address]) -> Result<FinalityView, LookupError> {
        let _ = validators;
        Err(LookupError("finality view unavailable".to_owned()))
    }

    /// The slot of `timestamp` (of now when `None`) with the block time at the tip plus one.
    fn slot_number(&self, timestamp: Option<i64>, now_ms: i64) -> i64;

    /// The blockchain's `forceWakeup`.
    fn force_wakeup(&self);

    /// Dispatch a forger's event.
    fn forger_event(&self, event: ForgerEvent);

    /// Whether the node holds its forgers back: a relay whose stored chain is below its persisted
    /// finality anchor does not forge until it applies the anchored block again. The default holds
    /// nothing.
    fn forging_held(&self) -> bool {
        false
    }

    /// Whether the node holds the block after `tip` for an activation its software does not know
    /// and enough seats announce ([`crate::activation_record`]): its forgers are refused that
    /// block's round. The default holds nothing.
    fn holds_after(&self, tip: u32) -> bool {
        let _ = tip;
        false
    }

    /// A public request's AwaitBlock step ended, as `record` says: nothing, except in a harness
    /// build, which appends the record to its start's file as one JSON line. Internal routes pass
    /// the step without a record.
    fn await_block_step(&self, record: &AwaitRecord) {
        let _ = record;
    }
}

/// The peer side as the server reads and changes it: the repository and the network monitor.
pub trait PeerSide: Send + Sync {
    /// Try to accept the caller at `ip` as a peer at `port`, in the background (the pre-handler's
    /// peer acceptance).
    fn accept(&self, ip: IpAddr, port: u16);

    /// Whether `ip` is a known peer.
    fn is_peer(&self, ip: IpAddr) -> bool;

    /// Whether `ip` is a peer the node trusts to hold the room kept for known peers and a
    /// handshake budget of its own: a seed, or a peer this node chose to dial (found by its own
    /// discovery), never one that only named itself in a request. A side that keeps no such
    /// difference trusts every known peer.
    fn is_trusted(&self, ip: IpAddr) -> bool {
        self.is_peer(ip)
    }

    /// Record `version`, from a request's headers, for the known peer at `ip`.
    fn record_version(&self, ip: IpAddr, version: &str);

    /// Mark the known peer at `ip` stale: its socket closed.
    fn mark_stale(&self, ip: IpAddr);

    /// Record a transport violation of the caller at `ip`.
    fn record_violation(&self, ip: IpAddr, violation: Violation);

    /// Note that the hello of the caller at `ip` was refused with `code` (the code the node scored
    /// the hello with: a code of the hello table of `docs/spec/wire.md`, or `hello_too_slow`), for
    /// the operator's view of the peer. It scores nothing. A side that
    /// keeps no such view ignores it.
    fn record_hello_refusal(&self, _ip: IpAddr, _code: &'static str) {}

    /// The peer at `ip` posted the block `id` with `header`, which does not chain to the node's
    /// tip and whose parent is the node's block at `common`, at `received_ms` by the wall clock:
    /// a tip the peer names, which the fork choice may fetch. A side with no fork choice ignores
    /// it.
    fn posted_claim(
        &self,
        _ip: IpAddr,
        _block: (&BlockHeader, BlockId),
        _common: u32,
        _received_ms: i64,
    ) {
    }

    /// The peers, in the repository's order.
    fn peers(&self) -> Vec<Peer>;

    /// The node id the handshake with the peer at `ip` proved ([`crate::repository::PeerRepository::node_id_of`]),
    /// if it has proved one: getPeers lists it beside the address. A node that has identified no
    /// peer lists none.
    fn node_id_of(&self, _ip: IpAddr) -> Option<[u8; 32]> {
        None
    }

    /// Remove `keys` from every peer's attested keys, until each peer's next attestation: the
    /// validators on this node, which the reference takes from the other peers when it analyses
    /// the network state.
    fn remove_validators(&self, validators: &[Address]);

    /// Whether the node starts a new network and has not left the cold start.
    fn is_cold_start(&self) -> bool;

    /// End the cold start.
    fn complete_cold_start(&self);

    /// A cleanse of the peers with `options` (getNetworkState's forced fast cleanse).
    fn cleanse(&self, options: CleanseOptions) -> BoxFuture<'_, ()>;
}

/// The validators on this node: the keys whose status signatures verified in the forger's current
/// attestation session, in declared order, duplicates kept.
pub trait AttestedKeys: Send + Sync {
    /// The attested keys; empty without a session.
    fn attested(&self) -> Vec<Address>;
}

/// No validator on this node: a relay without a forger, and the tests.
#[derive(Debug, Clone, Copy, Default)]
pub struct NoAttestedKeys;

impl AttestedKeys for NoAttestedKeys {
    fn attested(&self) -> Vec<Address> {
        Vec::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn only_the_four_forger_events_are_dispatched() {
        let emit = |event: &str| EmitEvent {
            event: event.to_owned(),
            body: json!({"height": 2}),
        };
        let body = json!({"height": 2});
        assert_eq!(
            ForgerEvent::from_emit(emit("block.forged")),
            Some(ForgerEvent::BlockForged(body.clone()))
        );
        assert_eq!(
            ForgerEvent::from_emit(emit("forger.started")),
            Some(ForgerEvent::Started(body.clone()))
        );
        assert!(ForgerEvent::from_emit(emit("forger.failed")).is_some());
        assert!(ForgerEvent::from_emit(emit("transaction.forged")).is_some());
        assert_eq!(ForgerEvent::from_emit(emit("block.applied")), None);
        assert!(NoAttestedKeys.attested().is_empty());
    }
}
