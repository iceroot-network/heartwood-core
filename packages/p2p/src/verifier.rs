//! The peer verifier (`checkState`, `checkStateFast`).
//!
//! The status a peer serves carries its tip header and no witness, so the claimed tip cannot be
//! judged by a signature: a header that is our own block at its height is known to be the chain's,
//! and any other claim is judged by the blocks the peer then serves.
//!
//! - A peer whose header is our block at that height is verified at once, with the common height
//!   its height.
//! - Otherwise the highest common block: an 8-ary search ([`crate::nsect::NSect`]) over
//!   `[1, min(theirs, ours)]`, each probe sending our ids at 9 heights; a reply naming an id we did
//!   not ask for, or at another height, ends the search and is a violation. A common block at the
//!   height of a tip that is not our block there contradicts the claim and refuses the peer.
//! - Then the peer's blocks after the common block, the fork segment, at most [`SEGMENT_BLOCKS`]
//!   and not past the end of the round of the first, fetched whole (a block has no headers-only
//!   form) and judged one by one: the height asked, the parent's id, the body's payload length,
//!   the slot (above the parent's, and started by our clock), the producer scheduled for that
//!   slot (index `slot mod seats` of the round's forging order), and the block witness, a
//!   signature of the block id by the consensus key the node's state holds for that producer at
//!   that height ([`ChainView::block_key`]). A valid signature by another key is as wrong as a
//!   missing one, and so is a valid key out of its slot. The reply starts at the common block
//!   itself (except at height 1, whose slot is 0): its id is the one the peer named in the
//!   search, so its header, which gives the parent's slot, is the chain's. The first block of a
//!   fork is not our own. Under rounds by slot the blocks are judged in the round of the first of
//!   them. When that is the round of the common block, the seated list and keys are our chain's.
//!   When it opens a later round (slots stayed empty), they are those the round start gives on the
//!   state after the common block, which our chain may have gone past: the node works them out
//!   from a copy of its state taken back to the common block ([`BlockLookup::round_after`]),
//!   bounded on the node's side, and a node that cannot now ends the verification
//!   [`VerificationStopped::Later`]. A peer that is ahead on our chain is the same case with
//!   the common block at our tip.
//! - A reply shorter than asked is judged as far as it goes when it was cut by the byte limit; a
//!   peer that stopped early with room to spare is refused.
//! - The deadline is checked before every request and bounds the segment fetch. At most
//!   [`SEGMENT_FETCHES`] segment fetches run at once, whatever the number of pings, no more than
//!   [`SEGMENT_PER_SUBNET`] for one subnet, and none holds its place longer than
//!   [`SEGMENT_HOLD`]. A verification that finds no place in time is left for a later round
//!   ([`VerificationStopped::Later`]); the cleanse keeps the peer.
//! - A block whose slot has not started by our clock is not evidence yet: the verification is
//!   left for a later round ([`VerificationStopped::Later`]), with no violation and the peer kept.
//! - A fork whose highest common block lies below the node's finalized height
//!   ([`ChainView::finalized_height`]) conflicts with local finality
//!   ([`Refusal::ConflictsWithFinality`]): it is refused before any segment fetch, and so is one
//!   whose fork the node will not judge for that reason. The peer is handed to the sanction
//!   ([`crate::conflict`]) and not kept, with no violation. If the peer matched our entire
//!   search range, local progress past that range can only call for a fresh check.
//!
//! The fast verification looks at the claimed header only, and whether it is our block at its
//! height.
//!
//! Whether the blocks are valid beyond this is the processor's to decide on the blocks it takes.
//! [`StateCheck::check_state`] ends in one of three ways: the chain verifies, it does not, or the
//! verification stops ([`VerificationStopped`]) when the deadline has passed before a request, the
//! node cannot read its own chain, or its signature verifier cannot judge.

use std::net::IpAddr;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use tokio::sync::Semaphore;

use heartwood_crypto::blocks::{BlockId, BlockWitness};
use heartwood_kernel::{
    Clock, RoundInfo, RoundScheme, RoundShape, SlotOrigin, calculate_round, scheduled_index,
};
use heartwood_primitives::mldsa::{AnyPublicKey, AnySignature, InputKind, VerifyOutcome};
use heartwood_primitives::signing::verify_outcome;
use heartwood_primitives::{Address, ChainIdentity, SigningContext, SigningScope, SigningTag, hex};

use crate::chain::ChainBlock;
use crate::conflict::ConflictSanctions;
use crate::download::{DownloadedBlock, stopped_early};
use crate::errors::VerificationStopped;
use crate::nsect::NSect;
use crate::peer::{FastVerification, PeerState, SharedPeer, Verification};
use crate::scoring::{self, Violation};
use crate::seams::{Deadline, StateCheck, VerifierLink};
use crate::tls::CROSS_CHECK;
use crate::view::{BlockLookup, BlockRef, ChainView, RoundAfter, RoundAfterError, SubnetKey};

/// The branching of the common-block search.
pub const N_ARY: u32 = 8;
/// The most blocks of a peer's fork segment that one verification fetches and judges.
pub const SEGMENT_BLOCKS: u32 = 8;
/// The most fork-segment fetches that run at once. A reply may hold up to the message limit and is
/// held twice (its list and the blocks read from it), so the bound caps what the pings of unknown
/// peers can hold in memory together.
pub const SEGMENT_FETCHES: usize = 4;

/// The most places of the segment fetches that peers of one /24 subnet (or one IPv6 address) hold
/// at a time, so that a few addresses cannot hold them all.
pub const SEGMENT_PER_SUBNET: usize = 2;
/// The longest a segment fetch holds a place: the request's time is the time left of the
/// verification or this, whichever is shorter.
pub const SEGMENT_HOLD: Duration = Duration::from_secs(5);
/// The time this side's own queues (the outgoing limiter) may add to a held place.
pub const SEGMENT_QUEUE_GRACE: Duration = Duration::from_secs(1);
/// The least time a segment request is given once it has its place; with less left the
/// verification ends [`VerificationStopped::Later`], so that a peer is only refused for not
/// answering when it had a fair time to answer.
pub const SEGMENT_MIN: Duration = Duration::from_secs(1);

/// How long a subnet that asked the node about a round waits before it asks about another.
pub const ROUND_ASK_GAP: Duration = Duration::from_secs(5);
/// The most questions about a round the verifier remembers; past that a new subnet waits until
/// the gap of one has passed.
pub const ROUND_ASKS_KEPT: usize = 64;

/// How a full verification ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    /// The chain verifies.
    Verified(Verification),
    /// The chain does not verify.
    Refused(Refusal),
    /// The verification stopped.
    Stopped(VerificationStopped),
}

/// Why a chain does not verify.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    /// The first probe found no common block, or a probe had a bogus reply before any match.
    NoCommonBlock,
    /// The peer's block at the height of its claimed tip is our block, and its claimed tip is not.
    TipDisagrees,
    /// The deadline passed before the fetch of the fork segment, or the peer sent no block.
    NoBlocks,
    /// The peer sent fewer blocks than it claims and than the reply could hold.
    ShortSegment,
    /// A block of the fork segment is not at the height asked, does not follow the block before
    /// it, has a producer the round does not seat, or has a witness that does not verify under
    /// the key the state holds for its producer, or whose body does not frame under its header.
    /// The block is scored (`ForkBlock`) when its head verifies against the scheduled producer,
    /// whatever the cause (a valid signed head with bytes that do not fit it is the serving
    /// peer's fault); when the head does not verify the segment is refused and nothing is scored
    /// for the framing.
    Segment,
    /// The fork segment's first block is our own block at its height, so the common block found
    /// is not the peer's highest one.
    OwnSegment,
    /// A block of the fork segment is in a slot that has not started by our clock: no evidence
    /// yet, and no violation.
    NotYet,
    /// The common block lies below the node's finalized height on a network that enforces
    /// finality: the peer's chain conflicts with local finality. No violation is recorded;
    /// [`StateCheck::check_state`] hands the peer to the sanction and the chain does not verify.
    ConflictsWithFinality,
}

/// When the peer matched our tip at the start of the search, we never probed the next
/// height. Replay can finalize it or import the peer's first segment block while we
/// await a probe, segment or round lookup. Only a fresh search can establish a fork there.
fn fork_refusal(ours: u32, common: u32, reason: Refusal) -> Outcome {
    match reason {
        Refusal::ConflictsWithFinality | Refusal::OwnSegment if common == ours => {
            Outcome::Stopped(VerificationStopped::Later)
        }
        _ => Outcome::Refused(reason),
    }
}

/// The peer verifier, over the node's chain and stored blocks.
pub struct PeerVerifier {
    chain: Arc<dyn ChainView>,
    lookup: Arc<dyn BlockLookup>,
    clock: Arc<dyn Clock>,
    fetches: Semaphore,
    /// The addresses of the fetches that hold or wait for a place.
    held: Mutex<Vec<IpAddr>>,
    /// The questions about a round the subnets asked of the node lately.
    asked: Mutex<Vec<Asked>>,
    /// The sanction of a peer whose chain conflicts with local finality, when the node has one.
    conflicts: Option<Arc<ConflictSanctions>>,
}

/// A question about a round that a subnet asked of the node: its subnet, the common block and the
/// round, and when.
struct Asked {
    subnet: [u8; 7],
    about: (BlockId, u32),
    at_ms: i64,
}

/// An address's claim on the places of its subnet; released when dropped.
struct SubnetClaim<'a> {
    held: &'a Mutex<Vec<IpAddr>>,
    ip: IpAddr,
}

impl Drop for SubnetClaim<'_> {
    fn drop(&mut self) {
        let mut held = self.held.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(at) = held.iter().position(|other| *other == self.ip) {
            held.swap_remove(at);
        }
    }
}

/// What the judge of a fork segment's blocks reads of the first block's round.
struct SegmentRound<'a> {
    /// The seated validators in the round's forging order.
    validators: &'a [Address],
    /// For a round the node's chain has not reached, the consensus key of each seated validator
    /// as the state after the common block gives it; `None` where the keys are the node's own.
    keys: Option<&'a [(Address, AnyPublicKey)]>,
    /// The seconds of a slot.
    block_time: u64,
    /// The last slot that has started by our clock, `None` before the first slot.
    latest_slot: Option<u64>,
    /// Under rounds by slot, the number of the round the segment is judged in (the keys are asked
    /// of this round); `None` by height, where they are asked of the block's height.
    round: Option<u32>,
    /// Under rounds by slot, the first slot past the round: a block at or past it ends the
    /// judgement.
    end_slot: Option<u64>,
}

/// The slot of the common block and the blocks of the fork in a segment `blocks` that starts at
/// the common block itself above height 1 (`has_parent`); the genesis block is in slot 0.
fn split_segment(
    blocks: &[DownloadedBlock],
    (common, common_id): (u32, BlockId),
    has_parent: bool,
    block_time: u64,
) -> Result<(u64, &[DownloadedBlock]), Outcome> {
    let (parent_slot, fork) = match blocks.split_first() {
        None => return Err(Outcome::Refused(Refusal::NoBlocks)),
        Some(_) if !has_parent => (0, blocks),
        Some((parent, rest)) => {
            // The peer's reply contradicts its own answer to the search: no evidence.
            if parent.height() != common || parent.block.id != common_id {
                return Err(Outcome::Refused(Refusal::Segment));
            }
            (slot_of(parent.block.header.timestamp, block_time), rest)
        }
    };
    if fork.is_empty() {
        return Err(Outcome::Refused(Refusal::NoBlocks));
    }
    Ok((parent_slot, fork))
}

/// The subnet a segment-fetch place is counted against: the /24 of an IPv4 address (an IPv4-mapped
/// IPv6 address as its IPv4 one) and the /48 of an IPv6 one, as the peer samples group them.
fn subnet_key(ip: IpAddr) -> SubnetKey {
    match ip.to_canonical() {
        IpAddr::V4(ip) => {
            let [a, b, c, _] = ip.octets();
            [4, a, b, c, 0, 0, 0]
        }
        IpAddr::V6(ip) => {
            let [a, b, c, ..] = ip.segments().map(u16::to_be_bytes);
            [6, a[0], a[1], b[0], b[1], c[0], c[1]]
        }
    }
}

/// The slot of `timestamp`: seconds since the network epoch over the seconds of a slot.
fn slot_of(timestamp: u32, block_time: u64) -> u64 {
    u64::from(timestamp).checked_div(block_time).unwrap_or(0)
}

/// How one block of a fork segment was judged.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Judged {
    /// The block is as the rules ask; its slot.
    Valid(u64),
    /// The peer's fault.
    Invalid,
    /// The block's slot has not started by our clock.
    NotYet,
    /// The body does not frame with its header and the head does not verify against the
    /// scheduled producer: the segment is refused and nothing is scored.
    Unscored,
}

/// How a block is judged given whether its body frames with its header and how its head (the
/// checks that need no body, and the block witness against the scheduled producer) was judged.
/// A body that does not frame under a head that verifies is the serving peer's fault, whatever
/// the clock says of the slot; under a head that does not verify nothing is scored, because
/// the fault of the head and the fault of the body cannot be told apart.
fn with_framing(framed: bool, head: Judged) -> Judged {
    match (framed, head) {
        (true, head) => head,
        (false, Judged::Invalid) => Judged::Unscored,
        (false, _) => Judged::Invalid,
    }
}

impl PeerVerifier {
    /// A verifier over `chain` and `lookup`; `clock` gives the time of the violations it records.
    pub fn new(
        chain: Arc<dyn ChainView>,
        lookup: Arc<dyn BlockLookup>,
        clock: Arc<dyn Clock>,
    ) -> PeerVerifier {
        PeerVerifier {
            chain,
            lookup,
            clock,
            fetches: Semaphore::new(SEGMENT_FETCHES),
            held: Mutex::new(Vec::new()),
            asked: Mutex::new(Vec::new()),
            conflicts: None,
        }
    }

    /// This verifier, handing a peer whose chain conflicts with local finality to `conflicts`.
    #[must_use]
    pub fn with_conflicts(mut self, conflicts: Arc<ConflictSanctions>) -> PeerVerifier {
        self.conflicts = Some(conflicts);
        self
    }

    /// Whether the subnet of `ip` may ask the node about `about` (a common block and a round): it
    /// may repeat a question it asked lately, which the node has kept, and ask another once
    /// [`ROUND_ASK_GAP`] has passed. The record is bounded: with [`ROUND_ASKS_KEPT`] subnets in
    /// it a subnet that is not in it waits until one has expired, so that no subnet can push
    /// another's gap out of the record.
    fn may_ask(&self, ip: IpAddr, about: (BlockId, u32)) -> bool {
        let now = self.clock.now_ms();
        let subnet = subnet_key(ip);
        let mut asked = self.asked.lock().unwrap_or_else(PoisonError::into_inner);
        let gap = i64::try_from(ROUND_ASK_GAP.as_millis()).unwrap_or(i64::MAX);
        asked.retain(|other| (0..gap).contains(&now.saturating_sub(other.at_ms)));
        if asked.iter().any(|a| a.subnet == subnet && a.about == about) {
            return true;
        }
        if asked.iter().any(|other| other.subnet == subnet) {
            return false;
        }
        if asked.len() >= ROUND_ASKS_KEPT {
            return false;
        }
        asked.push(Asked {
            subnet,
            about,
            at_ms: now,
        });
        true
    }

    /// The full verification of `claimed`, the state `peer` reported, with the requests made
    /// through `link` before `deadline`.
    pub async fn verify<L: VerifierLink>(
        &self,
        link: &L,
        peer: &SharedPeer,
        claimed: &PeerState,
        deadline: Deadline,
    ) -> Outcome {
        let theirs = claimed.height();
        let ours = self.our_height();
        let verified = |common| {
            Outcome::Verified(Verification {
                my_height: ours,
                their_height: theirs,
                highest_common_height: common,
            })
        };
        match self.have_their_block(claimed, ours) {
            Err(stop) => return Outcome::Stopped(stop),
            Ok(true) => return verified(theirs),
            Ok(false) => {}
        }
        let (common, common_id) = match self
            .highest_common(link, peer, theirs.min(ours), deadline)
            .await
        {
            Err(stop) => return Outcome::Stopped(stop),
            Ok(None) => return Outcome::Refused(Refusal::NoCommonBlock),
            Ok(Some(found)) => found,
        };
        // The peer says its block at `theirs` is ours and its status says it is another.
        if common == theirs {
            return Outcome::Refused(Refusal::TipDisagrees);
        }
        // Never fetch a segment below the current finalized height.
        if common < self.chain.finalized_height() {
            return fork_refusal(ours, common, Refusal::ConflictsWithFinality);
        }
        match self
            .verify_segment(link, peer, (common, common_id), theirs, deadline)
            .await
        {
            Ok(()) => verified(common),
            Err(Outcome::Refused(reason)) => fork_refusal(ours, common, reason),
            Err(end) => end,
        }
    }

    /// The fast verification of `claimed`: the header only, and whether it is our block at its
    /// height; [`VerificationStopped::Lookup`] when our block cannot be read.
    pub fn verify_fast(
        &self,
        claimed: &PeerState,
    ) -> Result<Option<FastVerification>, VerificationStopped> {
        let ours = self.our_height();
        let have = self.have_their_block(claimed, ours)?;
        Ok(Some(FastVerification {
            my_height: ours,
            their_height: claimed.height(),
            highest_common_height: have.then_some(claimed.height()),
        }))
    }

    fn our_height(&self) -> u32 {
        self.chain.last_block().height()
    }

    /// Record a protocol violation of `peer` now.
    fn violation(&self, peer: &SharedPeer, violation: Violation) {
        scoring::record(peer, violation, self.clock.monotonic_ms());
    }

    /// `weHavePeersHighestBlock`: whether the claimed header is our block at its height.
    fn have_their_block(
        &self,
        claimed: &PeerState,
        ours: u32,
    ) -> Result<bool, VerificationStopped> {
        if claimed.height() > ours {
            return Ok(false);
        }
        let blocks = self
            .lookup
            .blocks_by_height(&[claimed.height()])
            .map_err(|_| VerificationStopped::Lookup)?;
        let [block] = blocks.as_slice() else {
            return Err(VerificationStopped::Lookup);
        };
        Ok(claimed.id == block.id)
    }

    /// The highest common block, and our id at its height, by the n-ary search over `[1, high]`.
    async fn highest_common<L: VerifierLink>(
        &self,
        link: &L,
        peer: &SharedPeer,
        high: u32,
        deadline: Deadline,
    ) -> Result<Option<(u32, BlockId)>, VerificationStopped> {
        let last_match = Mutex::new(None);
        let height = NSect::new(N_ARY)
            .find(1, high, |heights| {
                self.probe(link, peer, heights, deadline, &last_match)
            })
            .await?;
        let id = last_match
            .into_inner()
            .unwrap_or_else(PoisonError::into_inner);
        Ok(height.zip(id))
    }

    /// One probe: our ids at `heights`, and the peer's highest common block among them, when its
    /// reply names one of them at its height. The id of a match goes to `last_match`.
    async fn probe<L: VerifierLink>(
        &self,
        link: &L,
        peer: &SharedPeer,
        heights: Vec<u32>,
        deadline: Deadline,
        last_match: &Mutex<Option<BlockId>>,
    ) -> Result<Option<u32>, VerificationStopped> {
        let headers = self
            .lookup
            .blocks_by_height(&heights)
            .map_err(|_| VerificationStopped::Lookup)?;
        let ours: Vec<(u32, BlockId)> = headers
            .iter()
            .map(|block| (block.height, block.id))
            .collect();
        let complete = ours.len() == heights.len()
            && heights
                .iter()
                .all(|height| ours.iter().any(|(ours, _)| ours == height));
        if !complete {
            return Err(VerificationStopped::Lookup);
        }
        let remaining = deadline
            .remaining()
            .map_err(|_| VerificationStopped::Deadline)?;
        let ids: Vec<BlockId> = ours.iter().map(|(_, id)| *id).collect();
        let Some(common) = link.common_blocks(peer, &ids, remaining).await else {
            return Ok(None);
        };
        // The reply's id is looked up as text among our ids, which are lowercase.
        match ours
            .iter()
            .find(|(_, id)| hex::encode(id.as_bytes()) == common.id)
        {
            Some((height, id)) if *height == common.height => {
                *last_match.lock().unwrap_or_else(PoisonError::into_inner) = Some(*id);
                Ok(Some(common.height))
            }
            _ => {
                self.violation(peer, Violation::BogusCommonBlock);
                Ok(None)
            }
        }
    }

    /// The peer's blocks after `common`, up to [`SEGMENT_BLOCKS`] of them and the end of the round
    /// of the first, fetched and judged in order. Nothing is judged when the first block's round
    /// has not started on our chain. Above height 1 the reply starts at the common block itself,
    /// whose id is the one the search matched, so that its header gives the parent's slot.
    async fn verify_segment<L: VerifierLink>(
        &self,
        link: &L,
        peer: &SharedPeer,
        (common, common_id): (u32, BlockId),
        claimed: u32,
        deadline: Deadline,
    ) -> Result<(), Outcome> {
        let milestones = self.chain.milestones();
        let Some(start) = common.checked_add(1) else {
            return Ok(());
        };
        let scheme = RoundScheme::in_force(milestones, start, SlotOrigin::FRESH_GENESIS);
        if matches!(scheme, RoundScheme::BySlot { .. }) {
            return self
                .verify_segment_by_slot(link, peer, (common, common_id), claimed, deadline)
                .await;
        }
        let round = calculate_round(start, milestones);
        if round.round > calculate_round(self.our_height(), milestones).round {
            return Ok(());
        }
        let last_in_round = round
            .round_height
            .saturating_add(round.max_validators)
            .saturating_sub(1);
        let end = last_in_round
            .min(u64::from(claimed))
            .min(u64::from(common).saturating_add(u64::from(SEGMENT_BLOCKS)));
        let end = u32::try_from(end).unwrap_or(claimed);
        let Some(count) = end.checked_sub(common).filter(|count| *count > 0) else {
            return Ok(());
        };
        let validators = self
            .lookup
            .round_validators(round)
            .map_err(|_| Outcome::Stopped(VerificationStopped::Lookup))?;
        // A round without a seated validator is a fault of this node's state, not the peer's.
        if validators.is_empty() {
            return Err(Outcome::Stopped(VerificationStopped::Lookup));
        }
        let (blocks, asked, has_parent) = self
            .fetch_segment(link, peer, (common, count), deadline)
            .await?;
        let block_time = RoundShape::block_time(milestones).max(1);
        let (parent_slot, fork) =
            split_segment(&blocks, (common, common_id), has_parent, block_time)?;
        let round_of_blocks = SegmentRound {
            validators: &validators,
            keys: None,
            block_time,
            latest_slot: self.latest_slot(block_time),
            round: None,
            end_slot: None,
        };
        self.judge_fork(
            peer,
            &round_of_blocks,
            (common_id, parent_slot, start),
            (fork, &blocks, asked),
        )
    }

    /// [`PeerVerifier::verify_segment`] under rounds by slot. The round of the segment is the round
    /// of its first block. When that is the round of the common block, the seated list and keys are
    /// this node's chain's, which the peer's shares (they were fixed by the state at or before the
    /// common block). When the first block opens a later round, its seated list and keys are those
    /// the round start gives on the state after the common block, which the node's chain may have
    /// gone past: they are asked of the node ([`BlockLookup::round_after`]), which takes a copy of
    /// its state back to the common block through its undo records, at most once in a while. A
    /// node whose records do not reach the common block could not take the fork back either, and
    /// leaves the blocks to the processor. The judgement ends at the first block past the round.
    async fn verify_segment_by_slot<L: VerifierLink>(
        &self,
        link: &L,
        peer: &SharedPeer,
        (common, common_id): (u32, BlockId),
        claimed: u32,
        deadline: Deadline,
    ) -> Result<(), Outcome> {
        let milestones = self.chain.milestones();
        let seats = milestones.seats();
        let scheme = RoundScheme::in_force(milestones, common, SlotOrigin::FRESH_GENESIS);
        let Some(count) = claimed
            .min(common.saturating_add(SEGMENT_BLOCKS))
            .checked_sub(common)
            .filter(|count| *count > 0)
        else {
            return Ok(());
        };
        let (blocks, asked, has_parent) = self
            .fetch_segment(link, peer, (common, count), deadline)
            .await?;
        let block_time = RoundShape::block_time(milestones).max(1);
        let (parent_slot, fork) =
            split_segment(&blocks, (common, common_id), has_parent, block_time)?;
        let round_of = |slot: u64| {
            u32::try_from(slot)
                .ok()
                .and_then(|slot| scheme.round_of_slot(slot, seats))
        };
        let Some(common_round) = round_of(parent_slot) else {
            return Err(Outcome::Stopped(VerificationStopped::Lookup));
        };
        let first = fork
            .first()
            .map(|first| slot_of(first.block.header.timestamp, block_time));
        // A first block before the common block's round, or in none, is the processor's to refuse.
        let Some(first_round) = first.and_then(round_of).filter(|r| *r >= common_round) else {
            return Ok(());
        };
        let latest_slot = self.latest_slot(block_time);
        let links = fork.first().is_some_and(|first| {
            first.height() == common.saturating_add(1)
                && first.block.header.previous_block == *common_id.as_bytes()
        });
        // A first block that opens a later round is judged with that round, which the node works
        // out. One that does not follow the common block is refused by the link check without a
        // list, so the common block's round stands in for the round it names.
        let opens = first_round > common_round;
        let later = if opens && links {
            // A slot that has not started is no evidence yet: no copy of the state is made for it.
            if first.is_none_or(|slot| latest_slot.is_none_or(|latest| slot > latest)) {
                return Err(Outcome::Refused(Refusal::NotYet));
            }
            // A subnet asks one new question at a time, as it holds a fetch's place.
            if !self.may_ask(peer.ip(), (common_id, first_round)) {
                return Err(Outcome::Stopped(VerificationStopped::Later));
            }
            match self
                .round_after(
                    (common, common_id),
                    first_round,
                    (subnet_key(peer.ip()), deadline),
                )
                .await?
            {
                Some(after) => Some(after),
                None => return Ok(()),
            }
        } else {
            None
        };
        let round = if opens && !links {
            common_round
        } else {
            first_round
        };
        let seated;
        let validators = match &later {
            Some(after) => &after.order,
            None => {
                seated = self
                    .lookup
                    .round_validators(RoundInfo {
                        round: u64::from(round),
                        round_height: 0,
                        next_round: u64::from(round),
                        max_validators: u64::from(seats),
                    })
                    .map_err(|_| Outcome::Stopped(VerificationStopped::Lookup))?;
                &seated
            }
        };
        if validators.is_empty() {
            return Err(Outcome::Stopped(VerificationStopped::Lookup));
        }
        let end_slot = scheme
            .first_slot_of_round(round.saturating_add(1), seats)
            .map(u64::from)
            .filter(|_| links || !opens);
        let round_of_blocks = SegmentRound {
            validators,
            keys: later.as_ref().map(|after| after.keys.as_slice()),
            block_time,
            latest_slot,
            round: Some(round),
            end_slot,
        };
        self.judge_fork(
            peer,
            &round_of_blocks,
            (common_id, parent_slot, common.saturating_add(1)),
            (fork, &blocks, asked),
        )
    }

    /// The round `round` as the state after the common block opens it, asked of the node within
    /// the verification's time. `None` when the node's records do not reach the block. A node that
    /// is asked too often, or whose chain moved from the block, ends the verification
    /// [`VerificationStopped::Later`]; a common block below the node's finalized height refuses
    /// the chain as one that conflicts with local finality.
    async fn round_after(
        &self,
        (common, common_id): (u32, BlockId),
        round: u32,
        (asker, deadline): (SubnetKey, Deadline),
    ) -> Result<Option<Arc<RoundAfter>>, Outcome> {
        let later = || Outcome::Stopped(VerificationStopped::Later);
        let wait = deadline.remaining().map_err(|_| later())?;
        let asked = self.lookup.round_after(
            BlockRef {
                height: common,
                id: common_id,
            },
            round,
            asker,
        );
        match tokio::time::timeout(wait, asked).await {
            Err(_) | Ok(Err(RoundAfterError::Later)) => Err(later()),
            Ok(Err(RoundAfterError::Beyond)) => Ok(None),
            Ok(Err(RoundAfterError::ConflictsWithFinality)) => {
                Err(Outcome::Refused(Refusal::ConflictsWithFinality))
            }
            Ok(Err(RoundAfterError::Failed)) => Err(Outcome::Stopped(VerificationStopped::Lookup)),
            Ok(Ok(after)) => Ok(Some(after)),
        }
    }

    /// The blocks of a fork segment judged in order, `previous` being the id, the slot and the
    /// height expected of the first (the common block's id and slot, and the height after it).
    /// Under rounds by slot a block past the end of the round (`end_slot`) ends the judgement: its
    /// round has a seated list this node cannot know from its own chain.
    fn judge_fork(
        &self,
        peer: &SharedPeer,
        round_of_blocks: &SegmentRound<'_>,
        (common_id, parent_slot, start): (BlockId, u64, u32),
        (fork, blocks, asked): (&[DownloadedBlock], &[DownloadedBlock], u32),
    ) -> Result<(), Outcome> {
        let (mut previous, mut previous_slot, mut expected) = (common_id, parent_slot, start);
        for (index, downloaded) in fork.iter().enumerate() {
            let block = &downloaded.block;
            if round_of_blocks.end_slot.is_some_and(|end| {
                slot_of(block.header.timestamp, round_of_blocks.block_time) >= end
            }) {
                return Ok(());
            }
            let at_height = block.height() == expected;
            let judged = self.judge(
                round_of_blocks,
                at_height,
                (&previous, previous_slot),
                downloaded,
            );
            match judged {
                Err(stop) => return Err(Outcome::Stopped(stop)),
                Ok(Judged::Invalid) => {
                    self.violation(peer, Violation::ForkBlock);
                    return Err(Outcome::Refused(Refusal::Segment));
                }
                Ok(Judged::Unscored) => return Err(Outcome::Refused(Refusal::Segment)),
                Ok(Judged::NotYet) => return Err(Outcome::Refused(Refusal::NotYet)),
                Ok(Judged::Valid(slot)) => previous_slot = slot,
            }
            if index == 0 && self.is_ours(block.height(), block.id)? {
                return Err(Outcome::Refused(Refusal::OwnSegment));
            }
            previous = block.id;
            expected = expected.saturating_add(1);
        }
        if stopped_early(blocks, asked, self.chain.milestones()) {
            return Err(Outcome::Refused(Refusal::ShortSegment));
        }
        Ok(())
    }

    /// The segment request after `common` for `count` blocks (and the common block itself above
    /// height 1, as the parent) to `peer`, within the deadline: one of
    /// [`SEGMENT_FETCHES`] places is waited for, no more than [`SEGMENT_PER_SUBNET`] of them for
    /// one subnet, and the request has the time that is left, at most [`SEGMENT_HOLD`]. A
    /// verification that finds no place, or whose fetch was held up on this side (a wait for the
    /// outgoing limiter), ends [`VerificationStopped::Later`], which keeps the peer; a peer that
    /// does not answer within the time it was given has no blocks and is refused.
    async fn fetch_segment<L: VerifierLink>(
        &self,
        link: &L,
        peer: &SharedPeer,
        (common, count): (u32, u32),
        deadline: Deadline,
    ) -> Result<(Vec<DownloadedBlock>, u32, bool), Outcome> {
        let has_parent = common >= 2;
        let limit = count.saturating_add(u32::from(has_parent));
        let wait = deadline
            .remaining()
            .map_err(|_| Outcome::Refused(Refusal::NoBlocks))?;
        let later = || Outcome::Stopped(VerificationStopped::Later);
        let _claim = self.claim_subnet(peer.ip()).ok_or_else(later)?;
        let permit = tokio::time::timeout(wait, self.fetches.acquire())
            .await
            .map_err(|_| later())?
            .map_err(|_| Outcome::Stopped(VerificationStopped::Verifier))?;
        // A place that comes with too little time left says nothing of the peer.
        let remaining = deadline
            .remaining()
            .ok()
            .filter(|left| *left >= SEGMENT_MIN)
            .ok_or_else(later)?;
        let hold = remaining.min(SEGMENT_HOLD);
        // The request's own time runs out first for a peer that stalls; the extra second is for
        // this side's limiter, whose wait comes before the request's time starts.
        let fetch = link.blocks_after(peer, common.saturating_sub(1).max(1), limit, hold);
        let blocks = tokio::time::timeout(hold.saturating_add(SEGMENT_QUEUE_GRACE), fetch)
            .await
            .map_err(|_| later())?;
        drop(permit);
        Ok((blocks, limit, has_parent))
    }

    /// A claim on one of the places of the subnet of `ip` (see [`subnet_key`]), or `None` when
    /// the subnet holds [`SEGMENT_PER_SUBNET`] of them already.
    fn claim_subnet(&self, ip: IpAddr) -> Option<SubnetClaim<'_>> {
        let mut held = self.held.lock().unwrap_or_else(PoisonError::into_inner);
        let same = held
            .iter()
            .filter(|other| subnet_key(**other) == subnet_key(ip))
            .count();
        if same >= SEGMENT_PER_SUBNET {
            return None;
        }
        held.push(ip);
        Some(SubnetClaim {
            held: &self.held,
            ip,
        })
    }

    /// The last slot that has started by our clock, `None` before the network's first slot.
    fn latest_slot(&self, block_time: u64) -> Option<u64> {
        let epoch = i64::from(self.chain.network().epoch_seconds);
        let now = self.clock.now_ms().div_euclid(1_000).saturating_sub(epoch);
        u64::try_from(now).ok()?.checked_div(block_time)
    }

    /// Whether `id` is the id of our block at `height`, which is none above our tip. A peer on our
    /// chain that answered a probe with a block below its highest common one shows us our own
    /// block as the first of its fork segment: it is refused without a violation.
    fn is_ours(&self, height: u32, id: BlockId) -> Result<bool, Outcome> {
        if height > self.our_height() {
            return Ok(false);
        }
        let ours = (self.lookup.blocks_by_height(&[height]))
            .map_err(|_| Outcome::Stopped(VerificationStopped::Lookup))?;
        Ok(ours.first().is_some_and(|ours| ours.id == id))
    }

    /// One block of a fork segment: at the height asked (`at_height`), after `previous` (its id and
    /// slot), with the body's payload length, in a slot above its parent's, by the validator the
    /// round schedules for that slot, with a witness that verifies under the key our state holds
    /// for that producer at that height, and in a slot that has started by our clock.
    /// [`Judged::Invalid`] is the peer's fault; an error is this node's.
    ///
    /// A body that does not frame with its header is the peer's fault only under a head that
    /// verifies (see [`with_framing`]); the checks that need the body (the payload length) are
    /// left out then, and every other check runs in its order, the block witness last and once.
    fn judge(
        &self,
        round: &SegmentRound<'_>,
        at_height: bool,
        (previous, previous_slot): (&BlockId, u64),
        downloaded: &DownloadedBlock,
    ) -> Result<Judged, VerificationStopped> {
        let block = &downloaded.block;
        let producer = Address::from_bytes(block.header.producer);
        // A segment is judged before the node holds any block of it, so no body that fits a header
        // can exist yet and the node's blame, which waits for one, cannot apply.
        let framed = ChainBlock::decode(&block.bytes).is_ok();
        let BlockWitness::Signature(signature) = &block.witness else {
            return Ok(with_framing(framed, Judged::Invalid));
        };
        let slot = slot_of(block.header.timestamp, round.block_time);
        // The producer of a slot is the entry at `scheduled_index(slot, seats)` of the round's
        // forging order: the one function the state's producer check and the forger read too.
        let scheduled = scheduled_index(slot, round.validators.len())
            .and_then(|index| round.validators.get(index));
        // The body's transactions fill the payload length the header names (the roots over the
        // body are the processor's).
        let payload = (block.transactions().iter())
            .map(|transaction| u64::try_from(transaction.len()).unwrap_or(u64::MAX))
            .fold(0_u64, u64::saturating_add);
        if !at_height
            || block.header.previous_block != *previous.as_bytes()
            || (framed && payload != u64::from(block.header.payload_length))
            || slot <= previous_slot
            || scheduled != Some(&producer)
        {
            return Ok(with_framing(framed, Judged::Invalid));
        }
        // The producer is seated in the round, so a state without its key is this node's fault.
        let key = match (round.keys, round.round) {
            (Some(keys), _) => keys
                .iter()
                .find_map(|(seated, key)| (*seated == producer).then(|| key.clone())),
            (None, Some(number)) => self.chain.consensus_key_for_round(&producer, number),
            (None, None) => self.chain.block_key(&producer, block.height()),
        }
        .ok_or(VerificationStopped::Verifier)?;
        let identity = self
            .chain
            .chain_identity()
            .ok_or(VerificationStopped::Verifier)?;
        match verify_witness(&identity, block.id, &key, signature) {
            VerifyOutcome::Accepted if round.latest_slot.is_none_or(|latest| slot > latest) => {
                Ok(with_framing(framed, Judged::NotYet))
            }
            VerifyOutcome::Accepted => Ok(with_framing(framed, Judged::Valid(slot))),
            VerifyOutcome::Unavailable => Err(VerificationStopped::Verifier),
            _ => Ok(with_framing(framed, Judged::Invalid)),
        }
    }
}

/// Whether `signature` is the one of `key` under the block `id` on the chain `identity`.
pub(crate) fn verify_witness(
    identity: &ChainIdentity,
    id: BlockId,
    key: &AnyPublicKey,
    signature: &AnySignature,
) -> VerifyOutcome {
    let scope = SigningScope {
        chain: *identity,
        context: SigningContext::Chain,
    };
    let message = scope.message(SigningTag::Block, id.as_bytes());
    let kind = InputKind::ConsensusObject;
    verify_outcome(&CROSS_CHECK, kind, key, &message, signature)
}

impl StateCheck for PeerVerifier {
    async fn check_state<L: VerifierLink>(
        &self,
        link: &L,
        peer: &SharedPeer,
        claimed: &PeerState,
        deadline: Deadline,
    ) -> Result<Option<Verification>, VerificationStopped> {
        match self.verify(link, peer, claimed, deadline).await {
            Outcome::Verified(verification) => Ok(Some(verification)),
            Outcome::Refused(Refusal::NotYet) => Err(VerificationStopped::Later),
            Outcome::Refused(Refusal::ConflictsWithFinality) => {
                if let Some(conflicts) = &self.conflicts {
                    conflicts.found(peer.ip());
                }
                Ok(None)
            }
            Outcome::Refused(_) => Ok(None),
            Outcome::Stopped(stop) => Err(stop),
        }
    }

    async fn check_state_fast(
        &self,
        _peer: &SharedPeer,
        claimed: &PeerState,
    ) -> Result<Option<FastVerification>, VerificationStopped> {
        self.verify_fast(claimed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_match_at_the_old_tip_can_be_overtaken_by_replay() {
        for reason in [Refusal::ConflictsWithFinality, Refusal::OwnSegment] {
            assert_eq!(
                fork_refusal(6, 6, reason),
                Outcome::Stopped(VerificationStopped::Later)
            );
            assert_eq!(fork_refusal(6, 5, reason), Outcome::Refused(reason));
        }
        assert_eq!(
            fork_refusal(6, 6, Refusal::Segment),
            Outcome::Refused(Refusal::Segment)
        );
    }

    #[test]
    fn a_block_that_frames_is_judged_by_its_head_alone() {
        for head in [
            Judged::Valid(7),
            Judged::Invalid,
            Judged::NotYet,
            Judged::Unscored,
        ] {
            assert_eq!(with_framing(true, head), head);
        }
    }

    #[test]
    fn a_body_that_does_not_frame_is_scored_only_under_a_head_that_verifies() {
        // A head that verifies, in a slot that has started or not: the serving peer's fault.
        assert_eq!(with_framing(false, Judged::Valid(7)), Judged::Invalid);
        assert_eq!(with_framing(false, Judged::NotYet), Judged::Invalid);
        // A head that does not verify: nothing is scored.
        assert_eq!(with_framing(false, Judged::Invalid), Judged::Unscored);
    }
}
