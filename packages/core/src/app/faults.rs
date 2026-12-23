//! Who is held to a block the node refused, and when.
//!
//! The node thread reports each refused block to the [`BlockSink`] with its verdict. This module is
//! the policy of the sink (a policy of the node, not a rule of the chain; `blocks.md`, "a body that
//! does not match its header"):
//!
//! - **An invalid block** is held against the peer that served that copy of it, except where an
//!   honest peer would have served it too: a block whose parent is not the tip, a block at or
//!   above the tip's height, and a copy of a block the node holds already. A block that a peer
//!   posted (postBlock) and that the node refuses as invalid is also the offence of a body the
//!   route refuses and ends the socket it came on, as that 400 did
//!   (`P2pServer::refuse_posted_block`: scored at the server, banned at once where the rules do
//!   not enforce), once, whether or not the sender is a peer the node holds, but only for the
//!   refusal codes of [`super::posted_codes`]: faults that need no local state (a decoding
//!   failure, a count or a size over a maximum or an amount under a minimum the release fixes,
//!   a claim whose own nonce or expiry the bytes and the header judge, a proof that fails
//!   against the key the transaction carries), which no honest peer makes whatever its fork.
//!   A refusal that depends on the node's own view (an unknown or different parent, a slot or
//!   producer that differs from its schedule, a version or milestone it has not reached, a key
//!   or a record in its state) is refused without the offence, because an honest peer on
//!   another fork posts such a block. The network monitor's violation (which makes a peer no
//!   source of blocks and not accepted again for a while) follows the same table for a posted
//!   block, so that peer stays a usable source. A block that a download served is scored and
//!   given the monitor's violation for any fault of the peer, as before, and never the
//!   offence.
//! - **A body that does not match its header** (the node drops it and asks for the block again)
//!   is held against nobody when it is refused: the header may be inconsistent with every body,
//!   and an honest peer forwards the only body there is. The peer is set aside as a source of
//!   blocks for a while, which is not a score, the follower fetches the block from another peer,
//!   and the fault is remembered ([`PendingFaults`]). Only when the node has applied a block with
//!   the same header, so that a body that matches it exists, are the peers that served a
//!   disagreeing body scored ([`BlockFaults::matched`]), by the rule of every other path: the
//!   monitor's violation for a body a download served, and for a body a peer posted only where
//!   the refusal code of that body needs no local state ([`super::posted_codes`]). There is
//!   no separate path and no offence for a match.
//! - **A bad object** (a header refused on rule 2 or rule 3 whose block witness does not verify,
//!   held as a bad body: dropped and fetched again, its id not refused) is held against the peer
//!   that served it at once, by the same rule of origin (a download's peer always, a posted
//!   copy only for a code that needs no local state, which these are not: it is set aside). No
//!   body that matches such a header is ever applied, so a match would never come.
//! - **A copy of a block the node holds, with a body that differs** (a refusal for the block's
//!   height, the id covering the header only), at whatever height, is the same fault with the
//!   matching body already held: a download's peer is scored at once; a posted copy follows the
//!   table of [`super::posted_codes`].
//! - A refusal that says nothing of the sender (a slot not yet started, a verifier that could not
//!   judge, a node that stops) blames nobody.
//!
//! A forger's own blocks have no source in the table, so nothing is held against anyone for them.

use std::net::IpAddr;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex, OnceLock, PoisonError};

use heartwood_blockchain::processor::finality_rules::is_enforced_rule;
use heartwood_blockchain::{BlockSink, NodeHandle, PendingFaults, Refused, Verdict};
use heartwood_crypto::blocks::BlockId;
use heartwood_kernel::Clock;
use heartwood_p2p::chain::ChainBlock;
use heartwood_p2p::scoring::Source;
use heartwood_p2p::seams::{PeerAcceptor, PeerClient, PeerRules};
use heartwood_p2p::server::seams::SessionId;
use heartwood_p2p::{NetworkMonitor, P2pServer};

use super::chain::block_bytes;
use super::posted_codes::needs_no_local_state;
use super::services::{BlockSources, Links, Origin, copy_of};

/// The refusal code of a block whose height is not the one after the tip.
const BAD_HEIGHT: &str = "bad_height";

/// The refusal code of a block at the next height whose parent is not the tip.
const BAD_PREVIOUS: &str = "bad_previous";

/// What the policy asks of the chain the node holds, to tell a block an honest peer sends from one
/// it does not. The three reads are separate looks at the committed view; the policy runs on the
/// node thread, the only thread that commits, so a commit cannot fall between them.
pub trait HeldBlocks: Send + Sync {
    /// The height of the tip.
    fn tip_height(&self) -> u32;

    /// The digest ([`copy_of`]) of the copy the node holds of the block `id` among its newest
    /// blocks, when it holds the block.
    fn held_copy(&self, id: &[u8; 32]) -> Option<[u8; 32]>;

    /// The height of the oldest block among the newest blocks the node holds: a block below it
    /// is one the node has no body to compare with.
    fn oldest_held(&self) -> u32;
}

impl HeldBlocks for NodeHandle {
    fn tip_height(&self) -> u32 {
        self.committed().tip.height
    }

    fn held_copy(&self, id: &[u8; 32]) -> Option<[u8; 32]> {
        let committed = self.committed();
        let stored = committed
            .last_blocks
            .iter()
            .find(|stored| &stored.block.id == id)?;
        block_bytes(stored).ok().map(|bytes| copy_of(&bytes))
    }

    fn oldest_held(&self) -> u32 {
        let committed = self.committed();
        (committed.last_blocks.first()).map_or(committed.tip.height, |stored| stored.block.height)
    }
}

/// Who is told what a peer served: the network monitor, once it is made.
pub trait BlockBlame: Send + Sync {
    /// The peer at `ip` served a block the node refused for a fault no honest peer makes.
    fn refused_block(&self, ip: IpAddr);

    /// The peer at `ip` served a body the node dropped, and whose fault that was is not known:
    /// it is no source of blocks for a while, and has no score.
    fn set_aside(&self, ip: IpAddr);

    /// The peer at `ip` served a block the node refused as a conflict with its local finality:
    /// it is handed to the finality conflict sanction, with no score and no offence.
    fn conflicting(&self, _ip: IpAddr) {}
}

impl<C, A, R> BlockBlame for NetworkMonitor<C, A, R>
where
    C: PeerClient + 'static,
    A: PeerAcceptor + 'static,
    R: PeerRules + 'static,
{
    fn refused_block(&self, ip: IpAddr) {
        NetworkMonitor::refused_block(self, ip);
    }

    fn set_aside(&self, ip: IpAddr) {
        NetworkMonitor::set_aside(self, ip);
    }

    fn conflicting(&self, ip: IpAddr) {
        NetworkMonitor::conflicting(self, ip);
    }
}

/// Who is told that a block a peer posted was refused for a fault no honest peer makes: the
/// server, which gives the sender the offence of a body the route refuses.
pub trait PostedBlame: Send + Sync {
    /// The sender `source` posted, on the socket `session`, a block that the node refused with a
    /// code that needs no local state (`posted_codes`): a fault no honest peer makes.
    fn refused_posted(&self, source: Source, session: SessionId);
}

impl PostedBlame for P2pServer {
    fn refused_posted(&self, source: Source, session: SessionId) {
        let _ = self.refuse_posted_block(&source, session);
    }
}

/// What asks the follower to fetch a dropped block from another peer.
pub trait Refetch: Send + Sync {
    /// Download again from the tip, now.
    fn refetch(&self);
}

/// A sender of a body the node dropped, and whether the monitor's violation is given to it when a
/// body that matches the header is applied: the table of [`super::posted_codes`] decided that
/// when the body was refused ([`gives_violation`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Served {
    ip: IpAddr,
    violation: bool,
}

/// Whether the monitor's violation (the peer is no source of blocks and is not accepted again
/// for a while) is given for a block refused with `code`, which came from `origin`: for a block
/// a download served, for any fault of the peer; for a block a peer posted, only for a fault
/// that needs no local state (`posted_codes`). The one rule of every path, the refusal of an
/// invalid block and the match of a dropped body alike.
fn gives_violation(code: Option<&str>, origin: Origin) -> bool {
    needs_no_local_state(code) || matches!(origin, Origin::Download)
}

/// The policy of the sink: see the module.
pub struct BlockFaults {
    sources: Arc<BlockSources>,
    blame: Arc<dyn BlockBlame>,
    held: Arc<dyn HeldBlocks>,
    clock: Arc<dyn Clock>,
    refetch: OnceLock<Arc<dyn Refetch>>,
    posted: Option<Arc<dyn PostedBlame>>,
    pending: Mutex<PendingFaults<Served>>,
    links: Option<Arc<Links>>,
}

impl BlockFaults {
    /// The policy over the sources of the blocks the node was handed, `blame` and the chain
    /// `held`.
    pub fn new(
        sources: Arc<BlockSources>,
        blame: Arc<dyn BlockBlame>,
        held: Arc<dyn HeldBlocks>,
        clock: Arc<dyn Clock>,
    ) -> BlockFaults {
        BlockFaults {
            sources,
            blame,
            held,
            clock,
            refetch: OnceLock::new(),
            posted: None,
            pending: Mutex::new(PendingFaults::default()),
            links: None,
        }
    }

    /// A block a peer posted that the node refuses with a code that needs no local state
    /// (`posted_codes`) also gives the sender the offence `posted` applies.
    #[must_use]
    pub fn with_posted(mut self, posted: Arc<dyn PostedBlame>) -> BlockFaults {
        self.posted = Some(posted);
        self
    }

    /// The policy also notes in `links` that the node applied a block a peer served.
    #[must_use]
    pub fn with_links(mut self, links: Arc<Links>) -> BlockFaults {
        self.links = Some(links);
        self
    }

    /// Where a dropped body asks for the block again, once the follower exists.
    pub fn on_refetch(&self, refetch: Arc<dyn Refetch>) {
        let _ = self.refetch.set(refetch);
    }

    /// The number of blocks with a fault waiting for a matching body.
    pub fn waiting(&self) -> usize {
        self.pending().len()
    }

    fn pending(&self) -> std::sync::MutexGuard<'_, PendingFaults<Served>> {
        self.pending.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The node refused `refused`.
    pub fn refused(&self, refused: &Refused<'_>) {
        let bytes = &refused.block.bytes;
        // The source is read once, whatever the verdict: a refusal that says nothing of the
        // sender leaves no entry in the table.
        let Some((ip, origin)) = self.sources.take_copy_origin(&copy_of(bytes)) else {
            return;
        };
        match refused.verdict {
            Verdict::InvalidBlock => {
                if self.is_peers_fault(refused.code, bytes) {
                    // The offence follows the refusal code alone: only a fault that needs no
                    // local state (`posted_codes`) is one an honest peer cannot make.
                    // The violation of the monitor makes the peer no source and not accepted
                    // again, so a block a peer posted gives it only for such a fault: an honest
                    // peer on another fork posts a block refused as a wrong producer, a slot or
                    // a state rule, and stays a peer. A block a download served gives it for
                    // every fault of the peer, as before.
                    if gives_violation(refused.code, origin) {
                        self.blame.refused_block(ip);
                    }
                    if needs_no_local_state(refused.code) {
                        self.offend_posted(ip, origin);
                    }
                }
            }
            Verdict::BadBody if refused.code.is_some_and(is_enforced_rule) => {
                self.bad_object(ip, gives_violation(refused.code, origin));
            }
            // The same rule decides the violation that follows a match, so it is read here,
            // where the code and the origin of the body are known.
            Verdict::BadBody => self.dropped(ip, bytes, gives_violation(refused.code, origin)),
            // A block refused at the height of the persisted finality anchor conflicts with local
            // finality: no fault of its sender, whose chain the sanction leaves.
            Verdict::ConflictsWithFinality => self.blame.conflicting(ip),
            // A block above the height the node holds below for an activation it does not know
            // is no fault of anybody's.
            Verdict::Later | Verdict::NotJudged | Verdict::HeldForActivation | Verdict::Stop => {}
        }
    }

    /// The block came by postBlock and was refused with a code that needs no local state: the
    /// sender has the offence of a body the route refuses, once (its source was read and is
    /// gone).
    fn offend_posted(&self, ip: IpAddr, origin: Origin) {
        if let (Origin::Posted { node_id, session }, Some(posted)) = (origin, &self.posted) {
            posted.refused_posted(Source { ip, node_id }, session);
        }
    }

    /// The node dropped the body `bytes` that `ip` served: nobody is scored yet. The block is
    /// read as far as its head: a body whose framing is the fault does not decode whole.
    /// `violation` is what the table decided for the body's refusal code and origin
    /// ([`gives_violation`]), kept for the match.
    fn dropped(&self, ip: IpAddr, bytes: &[u8], violation: bool) {
        let Ok(block) = ChainBlock::read(bytes) else {
            return;
        };
        let now = self.clock.now_ms();
        self.pending()
            .record(block.id, Served { ip, violation }, now);
        self.blame.set_aside(ip);
        if let Some(refetch) = self.refetch.get() {
            refetch.refetch();
        }
    }

    /// `ip` served a bad object: it is scored now when the table gives the violation (set aside
    /// otherwise), and the block is asked for again, its id not refused.
    fn bad_object(&self, ip: IpAddr, violation: bool) {
        match violation {
            true => self.blame.refused_block(ip),
            false => self.blame.set_aside(ip),
        }
        if let Some(refetch) = self.refetch.get() {
            refetch.refetch();
        }
    }

    /// The node applied the block `id`: a body that matches its header exists, so the peers that
    /// served a body the node dropped for it are scored now, once, with the violation the table
    /// gave the body's refusal: a body a download served always, a body a peer posted only when
    /// its code needs no local state. No offence follows a match.
    pub fn matched(&self, id: &BlockId) {
        // A block the node was handed by a peer (and did not refuse) is a block from outside;
        // the node's own forger's blocks have no source.
        if let Some(links) = &self.links
            && self.sources.holds(id.as_bytes())
        {
            links.outside_applied.store(true, Ordering::Release);
        }
        let now = self.clock.now_ms();
        let served = {
            let mut pending = self.pending();
            pending.expire(now);
            pending.matched(id)
        };
        let mut scored: Vec<IpAddr> = Vec::new();
        for sender in served.into_iter().filter(|sender| sender.violation) {
            if !scored.contains(&sender.ip) {
                scored.push(sender.ip);
                self.blame.refused_block(sender.ip);
            }
        }
    }

    /// Whether an invalid block with `code` says something of the peer that served it.
    ///
    /// A block refused for its height or its parent is not always a peer's fault: an honest peer
    /// sends the block the node holds already, a block above the tip (the node is behind), a
    /// rival of the tip's, and a block at the next height whose parent is another branch's.
    ///
    /// - A copy of a block the node holds, whatever its height, is the peer's fault when it
    ///   differs from the held copy: the node holds a body that matches the header, and this one
    ///   does not (the id covers the header only).
    /// - Otherwise a block at or above the tip says nothing of the peer, nor does a block older
    ///   than the newest ones the node holds: the node has no body of it to compare, so no body
    ///   is known to be wrong.
    /// - A block of another branch among the newest ones is the peer's fault (for a block a
    ///   download served; a posted one follows the table of `posted_codes`).
    ///
    /// PROVISIONAL: a policy of the node, not a rule of the chain.
    fn is_peers_fault(&self, code: Option<&str>, bytes: &[u8]) -> bool {
        match code {
            Some(BAD_PREVIOUS) => false,
            Some(BAD_HEIGHT) => match ChainBlock::decode(bytes) {
                Ok(block) => {
                    if let Some(held) = self.held.held_copy(block.id.as_bytes()) {
                        return held != copy_of(bytes);
                    }
                    block.height() < self.held.tip_height()
                        && block.height() >= self.held.oldest_held()
                }
                Err(_) => true,
            },
            _ => true,
        }
    }
}

/// The sink the node thread is given at its start, before the monitor and the follower exist:
/// refusals before [`LateSink::set`] blame nobody.
#[derive(Default)]
pub struct LateSink {
    faults: OnceLock<Arc<BlockFaults>>,
}

impl LateSink {
    /// Where refusals and applied blocks go from now on.
    pub fn set(&self, faults: Arc<BlockFaults>) {
        let _ = self.faults.set(faults);
    }
}

impl BlockSink for LateSink {
    fn refused(&self, refused: Refused<'_>) {
        if let Some(faults) = self.faults.get() {
            faults.refused(&refused);
        }
    }

    fn matched(&self, id: &BlockId) {
        if let Some(faults) = self.faults.get() {
            faults.matched(id);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::testing::genesis;
    use heartwood_blockchain::IncomingBlock;
    use heartwood_kernel::SystemClock;

    #[derive(Default)]
    struct Blamed {
        scored: Mutex<Vec<IpAddr>>,
        aside: Mutex<Vec<IpAddr>>,
        conflicting: Mutex<Vec<IpAddr>>,
    }

    impl BlockBlame for Blamed {
        fn refused_block(&self, ip: IpAddr) {
            self.scored.lock().unwrap().push(ip);
        }

        fn set_aside(&self, ip: IpAddr) {
            self.aside.lock().unwrap().push(ip);
        }

        fn conflicting(&self, ip: IpAddr) {
            self.conflicting.lock().unwrap().push(ip);
        }
    }

    impl Blamed {
        fn scored(&self) -> Vec<IpAddr> {
            self.scored.lock().unwrap().clone()
        }

        fn aside(&self) -> Vec<IpAddr> {
            self.aside.lock().unwrap().clone()
        }

        fn conflicting(&self) -> Vec<IpAddr> {
            self.conflicting.lock().unwrap().clone()
        }
    }

    /// The chain the node holds, as the policy asks of it: a tip height and the copies held.
    struct Chain {
        tip: u32,
        /// The height of the oldest block among the newest ones held.
        oldest: u32,
        held: Vec<([u8; 32], [u8; 32])>,
    }

    impl HeldBlocks for Chain {
        fn tip_height(&self) -> u32 {
            self.tip
        }

        fn held_copy(&self, id: &[u8; 32]) -> Option<[u8; 32]> {
            (self.held.iter())
                .find(|(held, _)| held == id)
                .map(|(_, copy)| *copy)
        }

        fn oldest_held(&self) -> u32 {
            self.oldest
        }
    }

    /// The sources, and the sockets, the server was told to give the offence of a body the route
    /// refuses and to end.
    #[derive(Default)]
    struct Offended(Mutex<Vec<(Source, SessionId)>>);

    impl PostedBlame for Offended {
        fn refused_posted(&self, source: Source, session: SessionId) {
            self.0.lock().unwrap().push((source, session));
        }
    }

    impl Offended {
        fn sources(&self) -> Vec<Source> {
            self.0
                .lock()
                .unwrap()
                .iter()
                .map(|(source, _)| *source)
                .collect()
        }

        fn sessions(&self) -> Vec<SessionId> {
            self.0
                .lock()
                .unwrap()
                .iter()
                .map(|(_, session)| *session)
                .collect()
        }
    }

    /// A monitor that holds no peer: it records nothing of what it is told.
    struct NoPeers;

    impl BlockBlame for NoPeers {
        fn refused_block(&self, _ip: IpAddr) {}

        fn set_aside(&self, _ip: IpAddr) {}
    }

    #[derive(Default)]
    struct Fetches(Mutex<u32>);

    impl Refetch for Fetches {
        fn refetch(&self) {
            *self.0.lock().unwrap() += 1;
        }
    }

    fn ip(n: u8) -> IpAddr {
        format!("203.0.113.{n}").parse().unwrap()
    }

    struct Setup {
        faults: BlockFaults,
        sources: Arc<BlockSources>,
        blamed: Arc<Blamed>,
        offended: Arc<Offended>,
        fetches: Arc<Fetches>,
    }

    fn setup(chain: Chain) -> Setup {
        setup_blaming(chain, Arc::new(Blamed::default()))
    }

    fn setup_blaming(chain: Chain, blamed: Arc<Blamed>) -> Setup {
        let offended = Arc::new(Offended::default());
        let sources = Arc::new(BlockSources::default());
        let faults = BlockFaults::new(
            Arc::clone(&sources),
            blamed.clone(),
            Arc::new(chain),
            Arc::new(SystemClock),
        )
        .with_posted(offended.clone());
        let fetches = Arc::new(Fetches::default());
        faults.on_refetch(fetches.clone());
        Setup {
            faults,
            sources,
            blamed,
            offended,
            fetches,
        }
    }

    fn at_tip(tip: u32) -> Chain {
        Chain {
            tip,
            oldest: 1,
            held: Vec::new(),
        }
    }

    /// The block `bytes` served by `from`, refused with `verdict` and `code`.
    fn refuse(setup: &Setup, bytes: &[u8], from: u8, verdict: Verdict, code: Option<&'static str>) {
        let id = *ChainBlock::decode(bytes).unwrap().id.as_bytes();
        setup.sources.note(id, copy_of(bytes), ip(from));
        let block = IncomingBlock {
            bytes: bytes.to_vec(),
        };
        setup.faults.refused(&Refused {
            block: &block,
            from_forger: false,
            verdict,
            code,
        });
    }

    /// The block `bytes` posted by `from` (whose verified node id is `node_id`), refused with
    /// `verdict` and `code`.
    fn refuse_posted(
        setup: &Setup,
        bytes: &[u8],
        from: u8,
        node_id: Option<[u8; 32]>,
        verdict: Verdict,
        code: Option<&'static str>,
    ) {
        let id = *ChainBlock::decode(bytes).unwrap().id.as_bytes();
        setup.sources.note_posted(
            id,
            copy_of(bytes),
            ip(from),
            node_id,
            SessionId(from.into()),
        );
        let block = IncomingBlock {
            bytes: bytes.to_vec(),
        };
        setup.faults.refused(&Refused {
            block: &block,
            from_forger: false,
            verdict,
            code,
        });
    }

    #[test]
    fn a_posted_block_refused_for_a_fault_that_needs_no_local_state_gives_the_offence_once() {
        let bytes = genesis(5).block.bytes.clone();
        for code in [
            Some("trailing_bytes"),
            Some("truncated"),
            Some("too_many_transactions"),
            // The maxima of the release's milestone table and a proof judged against the key
            // the transaction carries.
            Some("tx_too_large"),
            Some("vote_share_range"),
            Some("bad_proof"),
            // A minimum of the milestone table, a nonce that is not 1 and a deadline judged
            // against the header's height: each is decided by the claim's or burn's own bytes.
            Some("burn_below_minimum"),
            Some("claim_not_first"),
            Some("authorization_expired"),
        ] {
            let setup = setup(at_tip(40));
            let node_id = Some([7; 32]);
            refuse_posted(&setup, &bytes, 9, node_id, Verdict::InvalidBlock, code);
            let source = Source { ip: ip(9), node_id };
            assert_eq!(setup.offended.sources(), [source], "{code:?}");
            // The socket the block came on is the one the server is told to end, once.
            assert_eq!(setup.offended.sessions(), [SessionId(9)], "{code:?}");
            // The violation the monitor takes is still given, once.
            assert_eq!(setup.blamed.scored(), [ip(9)], "{code:?}");
            // The source was read: a second refusal of the same copy finds none.
            let block = IncomingBlock {
                bytes: bytes.clone(),
            };
            setup.faults.refused(&Refused {
                block: &block,
                from_forger: false,
                verdict: Verdict::InvalidBlock,
                code,
            });
            assert_eq!(setup.offended.sources().len(), 1, "{code:?}");
            assert_eq!(setup.blamed.scored().len(), 1, "{code:?}");
        }
    }

    #[test]
    fn a_posted_block_refused_for_a_fault_that_needs_state_is_given_no_violation_either() {
        let bytes = genesis(5).block.bytes.clone();
        // A producer or a slot the node's schedule does not name, a key or a record in the
        // node's state, a refusal with no code: an honest peer on another fork posts such a
        // block, and stays a peer and a source of blocks.
        for code in [
            Some("wrong_producer"),
            Some("bad_slot"),
            // The node's tip: a block of another branch below it is the peer's fault for a
            // download, and an honest peer on another fork posts it all the same.
            Some("bad_height"),
            Some("bad_previous"),
            Some("bad_block_signature"),
            Some("bad_nonce"),
            Some("insufficient_balance"),
            Some("bad_reward"),
            None,
        ] {
            let setup = setup(at_tip(40));
            if code == Some("bad_height") {
                // The height is below the tip and among the newest blocks held: the peer's
                // fault where a download served the block, so only the table spares the peer.
                assert!(setup.faults.is_peers_fault(code, &bytes));
            }
            refuse_posted(
                &setup,
                &bytes,
                9,
                Some([7; 32]),
                Verdict::InvalidBlock,
                code,
            );
            assert!(setup.blamed.scored().is_empty(), "{code:?}");
            assert!(setup.offended.sources().is_empty(), "{code:?}");
        }
    }

    #[test]
    fn a_posted_differing_copy_of_a_held_block_follows_the_table_and_is_given_nothing() {
        let bytes = genesis(5).block.bytes.clone();
        let id = *ChainBlock::decode(&bytes).unwrap().id.as_bytes();
        // The same chain as the download case of the test below: the node holds the block at its
        // tip with another body, so the copy is the peer's fault where a download served it.
        let tip = Chain {
            tip: 1,
            oldest: 1,
            held: vec![(id, [9; 32])],
        };
        let setup = setup(tip);
        assert!(setup.faults.is_peers_fault(Some("bad_height"), &bytes));
        refuse_posted(
            &setup,
            &bytes,
            9,
            Some([7; 32]),
            Verdict::InvalidBlock,
            Some("bad_height"),
        );
        // `bad_height` is not a code of the table: no violation and no offence.
        assert!(setup.blamed.scored().is_empty());
        assert!(setup.offended.sources().is_empty());
    }

    #[test]
    fn the_same_fault_a_download_served_is_given_the_violation_and_never_the_offence() {
        let bytes = genesis(5).block.bytes.clone();
        for code in [Some("wrong_producer"), Some("bad_nonce"), None] {
            let setup = setup(at_tip(40));
            refuse(&setup, &bytes, 9, Verdict::InvalidBlock, code);
            assert_eq!(setup.blamed.scored(), [ip(9)], "{code:?}");
            assert!(setup.offended.sources().is_empty(), "{code:?}");
        }
    }

    #[test]
    fn the_offence_is_given_with_a_monitor_that_holds_no_such_peer_and_no_verified_node_id() {
        let bytes = genesis(5).block.bytes.clone();
        let setup = setup_blaming(at_tip(40), Arc::new(Blamed::default()));
        // A monitor that holds no such peer scores nobody; the server still hears of the sender.
        // The sink's seam knows nothing of the peer repository: that the server's hammer never
        // reads it is covered by the bans tests on addresses that never connected.
        let silent = BlockFaults::new(
            Arc::clone(&setup.sources),
            Arc::new(NoPeers),
            Arc::new(at_tip(40)),
            Arc::new(SystemClock),
        )
        .with_posted(setup.offended.clone());
        let id = *ChainBlock::decode(&bytes).unwrap().id.as_bytes();
        setup
            .sources
            .note_posted(id, copy_of(&bytes), ip(4), None, SessionId(4));
        let block = IncomingBlock {
            bytes: bytes.clone(),
        };
        silent.refused(&Refused {
            block: &block,
            from_forger: false,
            verdict: Verdict::InvalidBlock,
            code: Some("trailing_bytes"),
        });
        assert_eq!(setup.offended.sources(), [Source::address(ip(4))]);
        assert_eq!(setup.offended.sessions(), [SessionId(4)]);
        assert!(setup.blamed.scored().is_empty());
    }

    #[test]
    fn a_block_a_download_served_is_scored_and_never_given_the_offence() {
        let bytes = genesis(5).block.bytes.clone();
        let setup = setup(at_tip(40));
        refuse(
            &setup,
            &bytes,
            9,
            Verdict::InvalidBlock,
            Some("trailing_bytes"),
        );
        assert_eq!(setup.blamed.scored(), [ip(9)]);
        assert!(setup.offended.sources().is_empty());
    }

    #[test]
    fn a_posted_block_refused_for_a_fault_an_honest_peer_makes_is_not_given_the_offence() {
        let bytes = genesis(5).block.bytes.clone();
        // A rival of the tip's or a block the node is behind of, posted by an honest peer.
        for (tip, code) in [(40, Some("bad_previous")), (1, Some("bad_height"))] {
            let setup = setup(at_tip(tip));
            refuse_posted(&setup, &bytes, 9, None, Verdict::InvalidBlock, code);
            assert!(setup.offended.sources().is_empty(), "{code:?}");
            assert!(setup.blamed.scored().is_empty(), "{code:?}");
        }
    }

    #[test]
    fn a_posted_block_that_is_not_an_invalid_block_is_not_given_the_offence() {
        let bytes = genesis(5).block.bytes.clone();
        for (verdict, code) in [
            // A head that passes and a body that does not fit it: nobody is scored.
            (Verdict::BadBody, Some("bad_body")),
            (Verdict::BadBody, Some("payload_root_mismatch")),
            // The same codes a ban gives when the head fails: under a head that passes they are
            // a bad body, which is never the offence.
            (Verdict::BadBody, Some("trailing_bytes")),
            (Verdict::BadBody, Some("truncated")),
            (Verdict::Later, None),
            (Verdict::NotJudged, None),
            (Verdict::HeldForActivation, None),
            (Verdict::Stop, None),
        ] {
            let setup = setup(at_tip(40));
            refuse_posted(&setup, &bytes, 9, Some([7; 32]), verdict, code);
            assert!(setup.offended.sources().is_empty(), "{verdict:?}");
            assert!(setup.blamed.scored().is_empty(), "{verdict:?}");
        }
    }

    #[test]
    fn a_posted_bad_body_that_is_later_matched_follows_the_table_and_is_never_given_the_offence() {
        let bytes = genesis(5).block.bytes.clone();
        let id = ChainBlock::decode(&bytes).unwrap().id;
        // A code the table spares and a code it bans, for the same body: the violation after the
        // match follows the code alone. The sender is set aside at once either way, and no
        // offence follows a match.
        for (code, violation) in [
            (Some("payload_length_mismatch"), false),
            (Some("payload_root_mismatch"), false),
            (Some("witness_root_mismatch"), false),
            (Some("bad_body"), false),
            (None, false),
            (Some("trailing_bytes"), true),
            (Some("truncated"), true),
        ] {
            let setup = setup(at_tip(40));
            refuse_posted(&setup, &bytes, 1, None, Verdict::BadBody, code);
            assert_eq!(setup.blamed.aside(), [ip(1)], "{code:?}");
            assert!(setup.blamed.scored().is_empty(), "{code:?}");
            setup.faults.matched(&id);
            let scored = if violation { vec![ip(1)] } else { Vec::new() };
            assert_eq!(setup.blamed.scored(), scored, "{code:?}");
            // Once: a second match finds nothing.
            setup.faults.matched(&id);
            assert_eq!(setup.blamed.scored(), scored, "{code:?}");
            assert!(setup.offended.sources().is_empty(), "{code:?}");
            assert_eq!(setup.faults.waiting(), 0, "{code:?}");
        }
    }

    #[test]
    fn a_match_gives_each_sender_the_violation_its_own_body_earned() {
        let bytes = genesis(5).block.bytes.clone();
        let id = ChainBlock::decode(&bytes).unwrap().id;
        let setup = setup(at_tip(40));
        // Peer 1 posted a body refused with a code the table spares; peer 2 a download served
        // the same; peer 3 posted a body refused with a code the table bans; peer 1 then served
        // the block again as a download (its spared post does not shield the download's record).
        refuse_posted(
            &setup,
            &bytes,
            1,
            None,
            Verdict::BadBody,
            Some("payload_root_mismatch"),
        );
        refuse(
            &setup,
            &bytes,
            2,
            Verdict::BadBody,
            Some("payload_root_mismatch"),
        );
        refuse_posted(
            &setup,
            &bytes,
            3,
            None,
            Verdict::BadBody,
            Some("trailing_bytes"),
        );
        refuse(
            &setup,
            &bytes,
            1,
            Verdict::BadBody,
            Some("payload_root_mismatch"),
        );
        setup.faults.matched(&id);
        assert_eq!(setup.blamed.scored(), [ip(2), ip(3), ip(1)]);
        assert!(setup.offended.sources().is_empty());
    }

    #[test]
    fn only_an_invalid_block_is_held_against_the_peer_that_served_it_when_it_is_refused() {
        let bytes = genesis(5).block.bytes.clone();
        for (verdict, code, scored) in [
            (Verdict::InvalidBlock, Some("wrong_producer"), true),
            (Verdict::InvalidBlock, None, true),
            (Verdict::InvalidBlock, Some("bad_previous"), false),
            (Verdict::Later, None, false),
            (Verdict::NotJudged, None, false),
            (Verdict::HeldForActivation, None, false),
            (Verdict::Stop, None, false),
            // A body that disagrees with its header is nobody's fault yet.
            (Verdict::BadBody, Some("bad_body"), false),
        ] {
            let setup = setup(at_tip(40));
            refuse(&setup, &bytes, 9, verdict, code);
            assert_eq!(
                setup.blamed.scored() == [ip(9)],
                scored,
                "{verdict:?} {code:?}"
            );
        }
    }

    #[test]
    fn a_block_refused_for_the_finality_anchor_scores_no_one() {
        let bytes = genesis(5).block.bytes.clone();
        let served = setup(at_tip(40));
        refuse(&served, &bytes, 9, Verdict::ConflictsWithFinality, None);
        assert!(served.blamed.scored().is_empty());
        assert!(served.offended.sources().is_empty());
        let posted = setup(at_tip(40));
        refuse_posted(
            &posted,
            &bytes,
            9,
            Some([7; 32]),
            Verdict::ConflictsWithFinality,
            None,
        );
        assert!(posted.blamed.scored().is_empty());
        assert!(posted.offended.sources().is_empty());
    }

    #[test]
    fn a_block_refused_as_a_conflict_with_finality_hands_its_supplier_to_the_sanction() {
        let bytes = genesis(5).block.bytes.clone();
        let served = setup(at_tip(40));
        refuse(&served, &bytes, 9, Verdict::ConflictsWithFinality, None);
        assert_eq!(served.blamed.conflicting(), vec![ip(9)]);
        assert!(served.blamed.scored().is_empty());
        assert!(served.blamed.aside().is_empty());
        assert!(served.offended.sources().is_empty());
        let posted = setup(at_tip(40));
        refuse_posted(
            &posted,
            &bytes,
            9,
            Some([7; 32]),
            Verdict::ConflictsWithFinality,
            None,
        );
        assert_eq!(posted.blamed.conflicting(), vec![ip(9)]);
        assert!(posted.blamed.scored().is_empty());
        assert!(posted.blamed.aside().is_empty());
        assert!(posted.offended.sources().is_empty());
        // A refusal that says nothing of the sender hands no one over.
        let other = setup(at_tip(40));
        refuse(&other, &bytes, 9, Verdict::NotJudged, None);
        assert!(other.blamed.conflicting().is_empty());
    }

    #[test]
    fn a_block_held_for_an_activation_blames_no_one() {
        let bytes = genesis(5).block.bytes.clone();
        let served = setup(at_tip(40));
        refuse(&served, &bytes, 9, Verdict::HeldForActivation, None);
        let posted = setup(at_tip(40));
        refuse_posted(
            &posted,
            &bytes,
            9,
            Some([7; 32]),
            Verdict::HeldForActivation,
            None,
        );
        for setup in [&served, &posted] {
            assert!(setup.blamed.conflicting().is_empty());
            assert!(setup.blamed.scored().is_empty());
            assert!(setup.blamed.aside().is_empty());
            assert!(setup.offended.sources().is_empty());
        }
    }

    #[test]
    fn a_source_is_read_once_and_a_refusal_that_blames_nobody_takes_its_entry_too() {
        let bytes = genesis(5).block.bytes.clone();
        let setup = setup(at_tip(40));
        refuse(
            &setup,
            &bytes,
            9,
            Verdict::InvalidBlock,
            Some("bad_previous"),
        );
        // The entry went with the innocent refusal: a later refusal of the copy has no source.
        let block = IncomingBlock {
            bytes: bytes.clone(),
        };
        setup.faults.refused(&Refused {
            block: &block,
            from_forger: false,
            verdict: Verdict::InvalidBlock,
            code: Some("wrong_producer"),
        });
        assert!(setup.blamed.scored().is_empty());
        // A block whose source is not known (its own forger's) blames nobody.
        setup.faults.refused(&Refused {
            block: &block,
            from_forger: true,
            verdict: Verdict::BadBody,
            code: None,
        });
        assert!(setup.blamed.aside().is_empty());
        assert_eq!(setup.faults.waiting(), 0);
    }

    #[test]
    fn a_dropped_body_scores_nobody_until_a_body_that_matches_the_header_is_applied() {
        let bytes = genesis(5).block.bytes.clone();
        let id = ChainBlock::decode(&bytes).unwrap().id;
        let setup = setup(at_tip(40));
        // Peer 1 served a body the node dropped: set aside, the block asked for again, no score.
        refuse(&setup, &bytes, 1, Verdict::BadBody, Some("bad_body"));
        assert!(setup.blamed.scored().is_empty());
        assert_eq!(setup.blamed.aside(), [ip(1)]);
        assert_eq!(*setup.fetches.0.lock().unwrap(), 1);
        assert_eq!(setup.faults.waiting(), 1);
        // Another block applied says nothing of this one.
        setup.faults.matched(&BlockId::from_bytes([77; 32]));
        assert!(setup.blamed.scored().is_empty());
        // The block with this header is applied from a second peer: now the first is scored,
        // once, and the second never.
        setup.faults.matched(&id);
        assert_eq!(setup.blamed.scored(), [ip(1)]);
        setup.faults.matched(&id);
        assert_eq!(setup.blamed.scored(), [ip(1)]);
        assert_eq!(setup.faults.waiting(), 0);
    }

    #[test]
    fn a_bad_object_s_supplier_is_scored_at_once_and_the_block_is_fetched_again() {
        use heartwood_blockchain::processor::finality_rules::{
            MAX_HEIGHT_PREVOTED_UNEXPECTED, PREVIOUS_FORGED_HEIGHT_BELOW_LATEST,
        };
        let bytes = genesis(5).block.bytes.clone();
        for (n, code) in [
            MAX_HEIGHT_PREVOTED_UNEXPECTED,
            PREVIOUS_FORGED_HEIGHT_BELOW_LATEST,
        ]
        .into_iter()
        .enumerate()
        {
            let setup = setup(at_tip(40));
            let from = u8::try_from(n).unwrap() + 1;
            refuse(&setup, &bytes, from, Verdict::BadBody, Some(code));
            assert_eq!(setup.blamed.scored(), [ip(from)], "{code}");
            assert_eq!(*setup.fetches.0.lock().unwrap(), 1, "{code}");
            // Nothing waits for a match that never comes, and no offence is given.
            assert_eq!(setup.faults.waiting(), 0, "{code}");
            assert!(setup.offended.sources().is_empty(), "{code}");
            // A copy the same peer posts is set aside, not scored: such a code needs the
            // node's own view of the round's keys.
            refuse_posted(&setup, &bytes, 9, None, Verdict::BadBody, Some(code));
            assert_eq!(setup.blamed.scored(), [ip(from)], "{code}");
            assert_eq!(setup.blamed.aside(), [ip(9)], "{code}");
            assert!(setup.offended.sources().is_empty(), "{code}");
            assert_eq!(*setup.fetches.0.lock().unwrap(), 2, "{code}");
        }
    }

    #[test]
    fn a_dropped_body_nobody_replaces_scores_nobody() {
        let bytes = genesis(5).block.bytes.clone();
        let setup = setup(at_tip(40));
        refuse(&setup, &bytes, 1, Verdict::BadBody, None);
        refuse(&setup, &bytes, 2, Verdict::BadBody, None);
        // Another header is applied, the block never is: nothing is scored.
        setup.faults.matched(&BlockId::from_bytes([5; 32]));
        assert!(setup.blamed.scored().is_empty());
        assert_eq!(setup.blamed.aside(), [ip(1), ip(2)]);
        // A fault is remembered a limited time.
        let pending = &mut *setup.faults.pending();
        pending.expire(i64::MAX / 2);
        assert!(pending.is_empty());
    }

    #[test]
    fn a_copy_refused_for_its_height_is_held_against_the_peer_unless_it_is_the_held_one() {
        let bytes = genesis(5).block.bytes.clone();
        let id = *ChainBlock::decode(&bytes).unwrap().id.as_bytes();
        // The genesis block is at height 1: against a tip at height 40 it is below the tip and
        // not held, so a peer that serves it for a wrong height is blamed ...
        let setup_a = setup(at_tip(40));
        refuse(
            &setup_a,
            &bytes,
            9,
            Verdict::InvalidBlock,
            Some("bad_height"),
        );
        assert_eq!(setup_a.blamed.scored(), [ip(9)]);
        // ... not when the node holds that very copy (an honest duplicate) ...
        let held = Chain {
            tip: 40,
            oldest: 34,
            held: vec![(id, copy_of(&bytes))],
        };
        let setup_b = setup(held);
        refuse(
            &setup_b,
            &bytes,
            9,
            Verdict::InvalidBlock,
            Some("bad_height"),
        );
        assert!(setup_b.blamed.scored().is_empty());
        // ... but when the node holds the block with another body (the id covers the header only),
        // the copy is a body that disagrees with a header the node holds a matching body for.
        let other = Chain {
            tip: 40,
            oldest: 34,
            held: vec![(id, [9; 32])],
        };
        let setup_c = setup(other);
        refuse(
            &setup_c,
            &bytes,
            9,
            Verdict::InvalidBlock,
            Some("bad_height"),
        );
        assert_eq!(setup_c.blamed.scored(), [ip(9)]);
        // A block at or above the tip says nothing of the peer.
        let setup_d = setup(at_tip(1));
        refuse(
            &setup_d,
            &bytes,
            9,
            Verdict::InvalidBlock,
            Some("bad_height"),
        );
        assert!(setup_d.blamed.scored().is_empty());
    }

    #[test]
    fn a_differing_copy_of_the_tip_is_held_against_the_peer_and_an_old_block_is_not() {
        let bytes = genesis(5).block.bytes.clone();
        let id = *ChainBlock::decode(&bytes).unwrap().id.as_bytes();
        // The node holds the block at its tip (height 1 here) with another body: the copy
        // disagrees with a header the node holds a matching body for, at the tip too.
        let tip = Chain {
            tip: 1,
            oldest: 1,
            held: vec![(id, [9; 32])],
        };
        let at_tip = setup(tip);
        refuse(
            &at_tip,
            &bytes,
            9,
            Verdict::InvalidBlock,
            Some("bad_height"),
        );
        assert_eq!(at_tip.blamed.scored(), [ip(9)]);
        // The same copy of a tip that is held is an honest duplicate.
        let same = Chain {
            tip: 1,
            oldest: 1,
            held: vec![(id, copy_of(&bytes))],
        };
        let duplicate = setup(same);
        refuse(
            &duplicate,
            &bytes,
            9,
            Verdict::InvalidBlock,
            Some("bad_height"),
        );
        assert!(duplicate.blamed.scored().is_empty());
        // A block older than the newest ones the node holds has no body to compare with: the
        // node cannot tell whose fault the height is, so nobody is scored.
        let far = Chain {
            tip: 40,
            oldest: 34,
            held: Vec::new(),
        };
        let old = setup(far);
        refuse(&old, &bytes, 9, Verdict::InvalidBlock, Some("bad_height"));
        assert!(old.blamed.scored().is_empty());
    }

    #[test]
    fn a_refusal_blames_the_peer_that_served_the_refused_copy_and_keeps_the_other_copys_source() {
        let bytes = genesis(5).block.bytes.clone();
        let id = *ChainBlock::decode(&bytes).unwrap().id.as_bytes();
        let setup = setup(at_tip(40));
        // Another copy of the same id, served by peer 2 (known by its digest only).
        setup.sources.note(id, [7; 32], ip(2));
        refuse(
            &setup,
            &bytes,
            9,
            Verdict::InvalidBlock,
            Some("wrong_producer"),
        );
        assert_eq!(setup.blamed.scored(), [ip(9)]);
        assert_eq!(setup.sources.take(&id, &[7; 32]), Some(ip(2)));
    }

    #[test]
    fn a_block_applied_that_a_peer_served_is_a_block_from_outside_and_the_nodes_own_is_not() {
        let bytes = genesis(5).block.bytes.clone();
        let id = ChainBlock::decode(&bytes).unwrap().id;
        let links = Arc::new(Links::default());
        let own = setup(at_tip(40));
        let faults = BlockFaults::new(
            Arc::clone(&own.sources),
            own.blamed.clone(),
            Arc::new(at_tip(40)),
            Arc::new(SystemClock),
        )
        .with_links(Arc::clone(&links));
        // The node's own forger's block has no source: not a block from outside.
        faults.matched(&id);
        assert!(!links.outside_applied.load(Ordering::Acquire));
        // A block a peer served, then applied, is.
        own.sources.note(*id.as_bytes(), copy_of(&bytes), ip(4));
        faults.matched(&id);
        assert!(links.outside_applied.load(Ordering::Acquire));
    }

    #[test]
    fn a_refusal_before_the_sink_is_set_blames_nobody_and_does_not_fail() {
        let bytes = genesis(5).block.bytes.clone();
        let block = IncomingBlock { bytes };
        let late = LateSink::default();
        late.refused(Refused {
            block: &block,
            from_forger: false,
            verdict: Verdict::InvalidBlock,
            code: None,
        });
        late.matched(&BlockId::from_bytes([1; 32]));
    }
}
