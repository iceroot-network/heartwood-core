//! What each state of the follower does on entry. Each action ends with the event the machine
//! moves on ([`super::machine::next`]).

use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use heartwood_kernel::{debug, error, info, warning};
use tokio::time::{Instant, timeout};

use heartwood_crypto::blocks::BlockId;

use super::machine::{Event, State};
use super::upkeep::{Upkeep, ticker};
use super::{
    ANNOUNCE_NEWEST, FAR_AHEAD_BLOCK_TIMES, FAR_AHEAD_STEPS, Follower, FollowerError, Handoff,
    Link, Network, Page, PeerBlock, Refresh, Request, TX_POLL_BUDGETS,
};
use crate::errors::NodeError;
use crate::fork_choice::{
    ABANDON_FOR, ABANDONED_KEPT, ASIDE_KEPT, ASIDE_MOST, ASIDE_TIMES, BranchOffer, RETRY_FIRST,
    RETRY_STEPS, SwitchOutcome, TipClaim,
};
use crate::node::ChainStatus;
use crate::processor::{BAD_BLOCK_SIGNATURE, IncomingBlock, Verdict};
use crate::queue::QueueStatus;
use crate::runtime::now_secs;

/// Whether `blocks` are one chain that follows `from`.
fn follows(from: Link, blocks: &[PeerBlock]) -> bool {
    let mut last = from;
    blocks.iter().all(|block| {
        let ok = block.height == last.height.saturating_add(1) && block.previous == last.id;
        last = block.link();
        ok
    })
}

/// The instant `wait` from now.
fn after(wait: Duration) -> Instant {
    let now = Instant::now();
    now.checked_add(wait).unwrap_or(now)
}

/// Whether the queue holds no block and no job runs.
pub(super) fn is_idle(queue: &QueueStatus) -> bool {
    queue.queued == 0 && !queue.running
}

impl<N: Network, H: Handoff> Follower<N, H> {
    fn tip(&self) -> Result<ChainStatus, FollowerError> {
        self.p.node.status().map_err(|_| FollowerError::NodeStopped)
    }

    fn queue(&self) -> QueueStatus {
        *self.p.node.queue_status().borrow()
    }

    /// Wait `duration`, or until the follower is asked to stop or to download again.
    pub(super) async fn pause(&self, duration: Duration) {
        if self.stopped() {
            return;
        }
        tokio::select! {
            () = tokio::time::sleep(duration) => {}
            () = self.control.stop.notified() => {}
            () = self.control.wake.notified() => {}
        }
    }

    /// Wait `duration`, or until the follower is asked to stop or the node's tip is no longer at
    /// `tip_height`. A wake-up (a nudge to download again) does not end this wait: it is the
    /// pause after a block too far ahead of the clock, and the block it would ask for is the same.
    async fn pause_far(&self, duration: Duration, tip_height: u32) {
        if self.stopped() {
            return;
        }
        let mut committed = self.p.node.subscribe();
        committed.borrow_and_update();
        let end = after(duration);
        loop {
            tokio::select! {
                () = tokio::time::sleep_until(end) => return,
                () = self.control.stop.notified() => return,
                changed = committed.changed() => {
                    if changed.is_err() || committed.borrow().tip.height != tip_height {
                        return;
                    }
                }
            }
        }
    }

    /// The wait after a far-ahead drop belongs to the block above the tip it was set at: drop it
    /// when the tip has moved on (a block arrived another way) or the time has passed.
    fn expire_far_wait(&mut self, tip_height: u32) {
        if self.far_until.is_some_and(|until| Instant::now() >= until)
            || (self.far_until.is_some() && self.far_tip != tip_height)
        {
            self.far_until = None;
        }
    }

    /// Wait for a change of the queue's status, at most `duration`.
    async fn queue_changes(&self, duration: Duration) {
        let mut queue = self.p.node.queue_status();
        queue.borrow_and_update();
        let _ = timeout(duration, queue.changed()).await;
    }

    /// The start of the slot of `block`, in seconds since the epoch.
    fn slot_start(&self, block: &PeerBlock) -> u32 {
        let block_time = self.p.options.block_time(block.height).max(1);
        block
            .timestamp
            .checked_div(block_time)
            .map_or(0, |slot| slot.saturating_mul(block_time))
    }

    /// Whether the tip is at least three block times old (the relay publishes a tip as current while
    /// it is younger than that).
    fn tip_is_old(&self, tip: &ChainStatus) -> bool {
        let now = now_secs(self.p.clock.as_ref(), self.p.options.epoch_seconds);
        let allowed = self.p.options.block_time(tip.height).saturating_mul(3);
        now.saturating_sub(tip.timestamp) >= allowed
    }

    pub(super) async fn boot(&mut self) -> Result<Event, FollowerError> {
        // The blocks the node holds at the start are not announced; a block it commits from now
        // on is, also one committed before the follower is first idle (a validator's own block
        // while the first download runs).
        self.announced = Some(self.tip()?.height);
        self.p.network.boot().await?;
        self.booted = true;
        Ok(Event::BootDone)
    }

    /// Where the next download starts: the last block handed while the node works through the
    /// blocks, else the tip. A node that applied past it or dropped what was handed (nothing
    /// queued or running, and no block held for its slot) starts again from its tip.
    fn from(&mut self) -> Result<Link, FollowerError> {
        let queue = self.queue();
        // The tip is read after the queue: a job that ended between the two has published it.
        let tip = self.tip()?;
        if tip.height > self.seen_tip {
            self.seen_tip = tip.height;
            self.progress_at = Instant::now();
        }
        if let Some(last) = self.last_downloaded {
            let stalled = self.progress_at.elapsed() >= self.p.options.timing.stall;
            let lost = is_idle(&queue) && (queue.held == 0 || stalled);
            if last.height <= tip.height || lost {
                self.last_downloaded = None;
                if lost {
                    self.note_lost(tip.height);
                }
            }
        }
        Ok(self.last_downloaded.unwrap_or(Link {
            height: tip.height,
            id: tip.id,
        }))
    }

    /// The blocks handed and not applied are gone (the node dropped them): forget them, and when
    /// the last one was dropped because its slot starts further ahead of the node's clock than the
    /// node holds a block, do not ask for it again at once. The wait is
    /// `far_ahead_wait * 2^(n - 1)` for the n-th such drop in a row at this tip (at most
    /// [`FAR_AHEAD_STEPS`] doublings) and never more than [`FAR_AHEAD_BLOCK_TIMES`] block times.
    /// A drop for any other reason waits for nothing: another peer is to serve the block.
    fn note_lost(&mut self, tip_height: u32) {
        self.p.handoff.forget();
        let now = now_secs(self.p.clock.as_ref(), self.p.options.epoch_seconds);
        let held_ahead = self.p.options.limits.held_ahead;
        if self.last_slot <= now.saturating_add(held_ahead) {
            return;
        }
        if self.far_tip != tip_height {
            self.far_tip = tip_height;
            self.far_drops = 0;
        }
        self.far_drops = self.far_drops.saturating_add(1);
        let doublings = self.far_drops.saturating_sub(1).min(FAR_AHEAD_STEPS);
        let cap = Duration::from_secs(
            u64::from(self.p.options.block_time(tip_height.saturating_add(1)))
                .saturating_mul(FAR_AHEAD_BLOCK_TIMES),
        );
        let wait = self
            .p
            .options
            .timing
            .far_ahead_wait
            .saturating_mul(1_u32 << doublings)
            .min(cap);
        debug!(
            "A block at {} s was dropped for being more than {held_ahead} s ahead of the clock at {now} s, asking again in {wait:?}",
            self.last_slot
        );
        self.far_until = Some(after(wait));
    }

    /// The chunks to download at once; 0 when the follower is asked to stop.
    async fn pace(&mut self) -> usize {
        loop {
            if self.stopped() {
                return 0;
            }
            let status = self.queue();
            let pace = self.p.options.pace();
            let parallel = self.pacing.parallel(&status, &self.p.options.limits, &pace);
            if parallel > 0 {
                return parallel;
            }
            self.queue_changes(self.p.options.timing.paced_poll).await;
        }
    }

    pub(super) async fn syncing(&mut self) -> Result<Event, FollowerError> {
        let mut from = self.from()?;
        let tip_height = self.tip()?.height;
        self.expire_far_wait(tip_height);
        if let Some(until) = self.far_until.take() {
            self.pause_far(until.saturating_duration_since(Instant::now()), tip_height)
                .await;
            if self.stopped() {
                return Ok(Event::Quiet);
            }
            from = self.from()?;
        }
        if self.p.node.held_after(from.height.max(tip_height)) {
            // Held for an activation this node's software does not know: nothing above is
            // downloaded, and the check that follows pauses before it looks again.
            self.empties = 0;
            return Ok(Event::AtHeight);
        }
        let parallel = self.pace().await;
        if parallel == 0 {
            return Ok(Event::Quiet);
        }
        let request = Request {
            parallel,
            quiet: false,
            timeout: None,
            skip_throttled: false,
        };
        let blocks = self.p.network.download(from.height, request).await;
        if self.stopped() {
            return Ok(Event::Quiet);
        }
        if blocks.is_empty() {
            if self.p.network.network_height() <= from.height {
                self.empties = 0;
                return Ok(Event::AtHeight);
            }
            debug!(
                "Could not download any block from any peer from height {}",
                from.height.saturating_add(1)
            );
            return Ok(Event::NoBlock);
        }
        if !follows(from, &blocks) {
            self.probe_checkpoint(from, &blocks).await?;
            debug!(
                "The blocks downloaded do not follow the block at height {}",
                from.height
            );
            return Ok(Event::NoBlock);
        }
        // Blocks the node applied while the download ran (a block posted to it) are not handed again.
        let tip = self.tip()?;
        let fresh: Vec<PeerBlock> = blocks
            .into_iter()
            .filter(|block| block.height > tip.height)
            .collect();
        let base = if from.height >= tip.height {
            from
        } else {
            Link {
                height: tip.height,
                id: tip.id,
            }
        };
        let Some(first) = fresh.first() else {
            self.empties = 0;
            return Ok(Event::AtHeight);
        };
        if first.height != base.height.saturating_add(1) || first.previous != base.id {
            return Ok(Event::NoBlock);
        }
        info!(
            "Downloaded {} block(s) from height {}",
            fresh.len(),
            first.height
        );
        self.empties = 0;
        self.pending = fresh;
        Ok(Event::Downloaded)
    }

    /// Give one block to the node's queue, waiting while the queue is full; false when the
    /// follower is asked to stop meanwhile.
    async fn hand(&mut self, block: &PeerBlock) -> Result<bool, FollowerError> {
        loop {
            match self.p.handoff.push(block) {
                Ok(()) => {
                    self.last_slot = self.slot_start(block);
                    self.remember_handed(block.id);
                    self.downloaded = self.downloaded.saturating_add(1);
                    self.last_downloaded = Some(block.link());
                    self.progress_at = Instant::now();
                    return Ok(true);
                }
                Err(super::HandoffError::Busy) => {
                    if self.stopped() {
                        return Ok(false);
                    }
                    self.pause(self.p.options.timing.retry_busy).await;
                }
                Err(super::HandoffError::Stopped) => return Err(FollowerError::NodeStopped),
            }
        }
    }

    /// Wait until the node has applied up to `last`. False when it will not: nothing is queued,
    /// running or held and the tip is below, the wait ran out, or the follower is asked to stop.
    async fn applied_up_to(&mut self, last: Link) -> Result<bool, FollowerError> {
        let deadline = after(self.p.options.timing.drain_wait);
        loop {
            // The queue before the tip, as in `from`.
            let queue = self.queue();
            if self.tip()?.height >= last.height {
                return Ok(true);
            }
            if (is_idle(&queue) && queue.held == 0) || self.stopped() || Instant::now() >= deadline
            {
                return Ok(false);
            }
            self.queue_changes(Duration::from_millis(100)).await;
        }
    }

    /// Whether the node stands on the parent of the last block of the piece before `start`, which
    /// it did not apply, and the piece at `start` begins with that block's child. A pair member the
    /// node keeps whole is applied only with its child (docs/finality.md section 7, Demotion), so
    /// that piece is handed all the same; the piece after it waits as any other.
    fn kept_before(&self, blocks: &[PeerBlock], start: usize) -> Result<bool, FollowerError> {
        let (Some(last), Some(child)) = (
            start.checked_sub(1).and_then(|at| blocks.get(at)),
            blocks.get(start),
        ) else {
            return Ok(false);
        };
        let tip = self.tip()?;
        Ok(!self.stopped()
            && child.previous == last.id
            && tip.id == last.previous
            && tip.height.saturating_add(1) == last.height)
    }

    pub(super) async fn handing(&mut self) -> Result<Event, FollowerError> {
        let blocks = std::mem::take(&mut self.pending);
        let run: Vec<(u32, u32)> = (blocks.iter())
            .map(|block| (block.height, block.timestamp))
            .collect();
        let mut previous: Option<Link> = None;
        for piece in self.p.options.pieces(&run) {
            if let Some(last) = previous
                && !self.applied_up_to(last).await?
                && !self.kept_before(&blocks, piece.start)?
            {
                // What came before was not applied: the rest does not follow the node's tip.
                self.last_downloaded = None;
                self.p.handoff.forget();
                return Ok(Event::Dropped);
            }
            for block in blocks.get(piece.clone()).unwrap_or_default() {
                if !self.hand(block).await? {
                    return Ok(Event::Quiet);
                }
            }
            previous = blocks.get(piece.end.saturating_sub(1)).map(PeerBlock::link);
        }
        let Some(last) = previous else {
            return Ok(Event::Dropped);
        };
        Ok(if last.height < self.p.network.network_height() {
            Event::More
        } else {
            Event::Reached
        })
    }

    pub(super) async fn no_block(&mut self) -> Result<Event, FollowerError> {
        self.empties = self.empties.saturating_add(1);
        if is_idle(&self.queue()) {
            if self.empties >= 3 {
                // The claims rest on the peers' last full verifications: make them again.
                self.empties = 0;
                self.p.network.refresh(Refresh::Reverify).await;
            }
            if self.look_for_candidate(true).await? {
                return Ok(Event::Candidate);
            }
        }
        self.pause(self.p.options.timing.no_block_wait).await;
        Ok(Event::Quiet)
    }

    /// Ask the node to choose among the tips the peers name, without the candidates that failed
    /// lately and the peers left alone; true when it chose one ([`Follower::candidate`]). Unless
    /// `always`, only when the claims or the tip changed since the last look. The peers whose
    /// branch conflicts with local finality are told to the network side. A parked branch goes on
    /// when its wait is over, and no other is chosen before: the node keeps one copy at a time.
    async fn look_for_candidate(&mut self, always: bool) -> Result<bool, FollowerError> {
        let now = Instant::now();
        if let Some((claim, spent, until)) = self.parked {
            if now < until {
                return Ok(false);
            }
            self.parked = None;
            self.candidate = Some((claim, spent));
            return Ok(true);
        }
        (self.aside).retain(|(_, until)| now < *until);
        // A candidate that waited is remembered a while longer, to count its waits in a row.
        self.abandoned.retain(|(_, _, until, waits)| {
            now < *until || (*waits > 0 && now.saturating_duration_since(*until) < ABANDON_FOR)
        });
        let tip = self.tip()?.id;
        let claims: Vec<TipClaim> = (self.p.network.claims().into_iter())
            .filter(|claim| {
                (self.aside.iter()).all(|(peer, until)| *peer != claim.peer || now >= *until)
            })
            .filter(|claim| {
                (self.abandoned.iter()).all(|(id, peer, until, _)| {
                    *id != claim.id || peer.is_some_and(|peer| peer != claim.peer) || now >= *until
                })
            })
            .collect();
        let look = (tip, claims);
        if !always && self.last_look.as_ref() == Some(&look) {
            return Ok(false);
        }
        let claims = look.1.clone();
        self.last_look = Some(look);
        if claims.is_empty() {
            return Ok(false);
        }
        let choice = match self.p.node.choose(claims).await {
            Ok(choice) => choice,
            Err(NodeError::Stopped(_)) => return Err(FollowerError::NodeStopped),
            Err(_) => return Ok(false),
        };
        for (peer, claimed) in &choice.conflicting {
            self.p.network.conflicting(*peer, *claimed);
        }
        self.candidate = choice.chosen.map(|claim| (claim, Duration::ZERO));
        Ok(self.candidate.is_some())
    }

    /// A candidate that failed is not chosen again for [`ABANDON_FOR`].
    fn abandon(&mut self, id: BlockId) {
        self.shun((id, None), ABANDON_FOR, 0);
    }

    /// A candidate whose branch the node could not judge yet is not chosen again until the slot
    /// that starts at `slot_start` has started (at most [`ABANDON_FOR`]), or without a slot for
    /// [`RETRY_FIRST`] doubled with each such wait in a row (at most [`RETRY_STEPS`] times); the
    /// follower looks for a candidate at its next poll after that.
    fn postpone(&mut self, id: BlockId, slot_start: Option<u32>) {
        let waits = (self.abandoned.iter())
            .find(|(of, peer, ..)| *of == id && peer.is_none())
            .map_or(0, |(.., waits)| *waits);
        let wait = slot_start.map_or(
            RETRY_FIRST.saturating_mul(1 << waits.min(RETRY_STEPS)),
            |start| {
                let now = now_secs(self.p.clock.as_ref(), self.p.options.epoch_seconds);
                Duration::from_secs(u64::from(start.saturating_sub(now))).min(ABANDON_FOR)
            },
        );
        self.shun((id, None), wait.max(RETRY_FIRST), waits.saturating_add(1));
    }

    /// Choose the tip `id` again only `wait` from now, from any peer or only from `peer` when one
    /// is named; `waits` in a row. The next look is made even if the claims have not changed.
    fn shun(&mut self, (id, peer): (BlockId, Option<IpAddr>), wait: Duration, waits: u32) {
        self.last_look = None;
        self.abandoned
            .retain(|(of, from, ..)| (*of, *from) != (id, peer));
        self.abandoned.push_back((id, peer, after(wait), waits));
        while self.abandoned.len() > ABANDONED_KEPT {
            self.abandoned.pop_front();
        }
    }

    /// Choose no claim of `peer` before `wait` has passed.
    fn leave_alone(&mut self, peer: IpAddr, wait: Duration) {
        self.last_look = None;
        self.aside.retain(|(of, ..)| *of != peer);
        self.aside.push((peer, after(wait)));
        if self.aside.len() > ASIDE_KEPT {
            self.aside.sort_unstable_by_key(|(_, until)| *until);
            self.aside.remove(0);
        }
    }

    /// The page of the branch of `peer` after `common`. The blocks the node commits while the page
    /// is awaited are announced as when the follower is idle, unless the node is catching up. A
    /// stop ends the wait; a nudge is kept for after it.
    async fn page(&mut self, peer: IpAddr, common: u32, limit: u32) -> Result<Page, FollowerError> {
        let (network, control) = (Arc::clone(&self.p.network), Arc::clone(&self.control));
        let asked = network.fetch_page(peer, common, limit);
        tokio::pin!(asked);
        let mut committed = self.p.node.subscribe();
        let mut nudged = false;
        let page = loop {
            if !self.tip_is_old(&self.tip()?) {
                let view = Arc::clone(&committed.borrow_and_update());
                self.broadcast_new(&view).await;
            }
            if self.stopped() {
                break Page::Unavailable;
            }
            tokio::select! {
                page = &mut asked => break page,
                () = control.stop.notified() => {}
                () = control.wake.notified() => nudged = true,
                changed = committed.changed() => {
                    if changed.is_err() {
                        return Err(FollowerError::NodeStopped);
                    }
                }
            }
        };
        if nudged {
            control.wake.notify_one();
        }
        Ok(page)
    }

    /// Fetch the chosen candidate's branch from its peer, page by page after the common block, and
    /// offer each page to the node, which replays it on an isolated copy of its state and switches
    /// only to a validated prefix that wins; until the branch reaches the claimed height, wins or
    /// is not taken. A candidate that could not be fetched, did not link, was refused or did not
    /// win by its claimed height is abandoned; one with a block the node could not judge yet, or
    /// whose switch the live state refused after the copy took it, is postponed and fetched again
    /// later. A refused page is reported to the network side as a bad object of its peer (a body
    /// or a signature that does not match its block) or as a bad branch (a rule the branch
    /// breaks); a block the node could not judge yet blames no one. A
    /// candidate whose peer served no page, or refused for a bad object, is not abandoned: its
    /// supplier is no source of it any more,
    /// and another peer's copy of the same tip is fetched at the next look.
    ///
    /// A peer whose branch did not hold the tip it named is left alone for a while
    /// ([`Follower::leave_alone`]). A peer that has no page left is not waited for: a branch with
    /// no page yet is given up until then, and one with pages is parked and goes on then.
    pub(super) async fn branch(&mut self) -> Result<Event, FollowerError> {
        let Some((claim, spent_before)) = self.candidate.take() else {
            return Ok(Event::Quiet);
        };
        let began = Instant::now();
        info!(
            "Fetching the branch to height {} that {} names, after height {}",
            claim.height, claim.peer, claim.common
        );
        let mut common = claim.common;
        let (mut changed, mut object, mut not_yet, mut unserved) = (false, false, None, false);
        // Whether the peer served the tip it named and the node judged it valid, or the node's own
        // trouble ended the branch.
        let (mut served, mut own_trouble, mut wait_for) = (false, false, None);
        let reached = loop {
            if self.stopped() {
                break true;
            }
            let limit = self.p.options.chunk_blocks;
            let (blocks, more) = match self.page(claim.peer, common, limit).await? {
                Page::Blocks(blocks) => (blocks, true),
                Page::Last(blocks) => (blocks, false),
                Page::Wait(wait) => {
                    wait_for = Some(wait);
                    break true;
                }
                Page::Unavailable => {
                    unserved = true;
                    break false;
                }
            };
            let (Some(first), Some(last)) = (blocks.first(), blocks.last()) else {
                unserved = true;
                break false;
            };
            let base = Link {
                height: common,
                id: first.previous,
            };
            if !follows(base, &blocks) {
                break false;
            }
            let last = last.link();
            let holds_tip = blocks.iter().any(|block| block.id == claim.id);
            // Below the claimed height the branch goes on, unless the peer serves no more.
            let goes_on = last.height < claim.height && more;
            let offer = BranchOffer {
                common,
                parent: first.previous,
                ids: blocks.iter().map(|block| block.id).collect(),
                blocks: (blocks.iter())
                    .map(|block| IncomingBlock {
                        bytes: block.bytes.clone(),
                    })
                    .collect(),
                received: claim.received_at.map(|at| (claim.id, at)),
            };
            match self.p.node.offer_branch(offer).await {
                Ok(SwitchOutcome::Applied {
                    removed,
                    holds_last,
                }) => {
                    changed = true;
                    served = holds_last && holds_tip;
                    if removed > 0 {
                        info!(
                            "Took the branch of {} after height {}: {removed} block(s) removed",
                            claim.peer, claim.common
                        );
                    }
                    if !holds_last || !goes_on {
                        break served;
                    }
                    common = last.height;
                }
                Ok(SwitchOutcome::Validated { .. }) if goes_on => {
                    common = last.height;
                }
                Ok(SwitchOutcome::Refused { verdict, code }) => {
                    object = verdict == Verdict::BadBody || code == Some(BAD_BLOCK_SIGNATURE);
                    let code = code.unwrap_or("none");
                    if verdict == Verdict::Stop {
                        error!(
                            "The branch of {} to height {} was not taken: one of its blocks would stop the node ({verdict:?}, code {code}); nothing was applied",
                            claim.peer, claim.height
                        );
                    } else {
                        warning!(
                            "The branch of {} to height {} was not taken: one of its blocks was refused ({verdict:?}, code {code})",
                            claim.peer,
                            claim.height
                        );
                    }
                    if object {
                        self.p.network.bad_object(claim.peer);
                    } else if verdict == Verdict::InvalidBlock {
                        self.p.network.bad_branch(claim.peer);
                    }
                    break false;
                }
                Ok(SwitchOutcome::NotYet {
                    verdict,
                    slot_start,
                }) => {
                    info!(
                        "The branch of {} to height {} is fetched again later: one of its blocks could not be judged yet ({verdict:?})",
                        claim.peer, claim.height
                    );
                    not_yet = Some(slot_start);
                    break false;
                }
                // The copy judged the same blocks valid a moment before: what refused them on the
                // live state is the node's own trouble, not the branch's.
                Ok(SwitchOutcome::Restored { .. }) => {
                    own_trouble = true;
                    not_yet = Some(None);
                    break false;
                }
                Ok(outcome) => {
                    served = holds_tip && matches!(outcome, SwitchOutcome::Validated { .. });
                    break false;
                }
                Err(NodeError::Stopped(_)) => return Err(FollowerError::NodeStopped),
                Err(error) => {
                    own_trouble = true;
                    warning!("The branch of {} was not taken: {error}", claim.peer);
                    break false;
                }
            }
        };
        let spent = spent_before.saturating_add(began.elapsed());
        if let Some(wait) = wait_for {
            if common > claim.common || !spent_before.is_zero() {
                // No other branch is fetched meanwhile, so the wait is time the branch takes.
                let spent = spent.saturating_add(wait);
                self.parked = Some((TipClaim { common, ..claim }, spent, after(wait)));
            } else {
                self.leave_alone(claim.peer, wait);
            }
        } else if !served && !own_trouble && !self.stopped() {
            let wait = spent.saturating_mul(ASIDE_TIMES).min(ASIDE_MOST);
            self.leave_alone(claim.peer, wait);
        }
        if let Some(slot_start) = not_yet {
            self.postpone(claim.id, slot_start);
        } else if unserved {
            // The peer is no source of this tip for a while; another peer's copy is fetched at the
            // next look.
            self.shun((claim.id, Some(claim.peer)), ABANDON_FOR, 0);
        } else if !reached && !object {
            self.abandon(claim.id);
        }
        if changed {
            self.last_downloaded = None;
            self.p.handoff.forget();
            self.pending.clear();
            self.p.network.refresh(Refresh::AfterFork).await;
        }
        Ok(Event::Quiet)
    }

    pub(super) async fn check(&mut self) -> Result<Event, FollowerError> {
        let queue = self.queue();
        let tip = self.tip()?;
        if self.booted && is_idle(&queue) && !self.tip_is_old(&tip) {
            if !self.synced {
                info!("Blockchain 100% in sync :100:");
                self.synced = true;
                self.p.network.synced();
            }
            return Ok(Event::Synced);
        }
        self.synced = false;
        if !self.p.network.has_minimum_peers() {
            self.p.network.refresh(Refresh::Reseed).await;
        }
        self.pause(self.p.options.timing.not_synced_wait).await;
        Ok(Event::NotSynced)
    }

    pub(super) async fn idle(&mut self) -> Result<Event, FollowerError> {
        self.synced = true;
        self.publish(State::Idle);
        let control = Arc::clone(&self.control);
        let timing = self.p.options.timing;
        let (mut poll, mut pool) = (ticker(timing.poll), ticker(timing.tx_poll));
        // The seeds and the discovery run on a task of their own while the follower is idle: a
        // seed that is down holds that task, never the announcement of a committed block. The
        // task ends with this state (dropped on every return).
        let _upkeep = Upkeep::start(Arc::clone(&self.p.network), timing, self.gate.clone());
        let mut committed = self.p.node.subscribe();
        let view = Arc::clone(&committed.borrow_and_update());
        // The blocks the node committed since the follower was last idle are announced now.
        self.broadcast_new(&view).await;
        loop {
            if self.stopped() {
                return Ok(Event::Quiet);
            }
            tokio::select! {
                () = control.stop.notified() => return Ok(Event::Quiet),
                () = control.wake.notified() => return Ok(Event::Stale),
                changed = committed.changed() => {
                    if changed.is_err() {
                        return Err(FollowerError::NodeStopped);
                    }
                    self.announce_committed(&mut committed).await;
                }
                _ = poll.tick() => {
                    self.publish(State::Idle);
                    // The tick reads the peers, so it waits for a re-seed in flight (the table is
                    // empty then); a committed block is announced meanwhile, and a stop or a
                    // wake-up is acted on, and the tick is dropped.
                    let gate = self.gate.clone();
                    let _gate = tokio::select! {
                        () = control.stop.notified() => return Ok(Event::Quiet),
                        () = control.wake.notified() => return Ok(Event::Stale),
                        changed = committed.changed() => {
                            if changed.is_err() {
                                return Err(FollowerError::NodeStopped);
                            }
                            self.announce_committed(&mut committed).await;
                            continue;
                        }
                        held = gate.hold() => held,
                    };
                    if let Some(event) = self.poll_blocks().await? {
                        return Ok(event);
                    }
                    if is_idle(&self.queue()) && self.look_for_candidate(false).await? {
                        return Ok(Event::Candidate);
                    }
                    if self.tip_is_old(&self.tip()?) && is_idle(&self.queue()) {
                        return Ok(Event::Stale);
                    }
                }
                _ = pool.tick() => {
                    let budget = timing.tx_poll_timeout.saturating_mul(TX_POLL_BUDGETS);
                    // The tick gives way to a stop, a wake-up and a committed block, and ends at
                    // its budget; the next tick begins from the pool as it is.
                    let step = tokio::select! {
                        () = control.stop.notified() => Some(Event::Quiet),
                        () = control.wake.notified() => Some(Event::Stale),
                        changed = committed.changed() => {
                            if changed.is_err() {
                                return Err(FollowerError::NodeStopped);
                            }
                            None
                        }
                        polled = timeout(budget, self.poll_transactions()) => {
                            if polled.is_err() {
                                debug!("A poll of the peers' transactions took longer than {budget:?}");
                            }
                            polled.unwrap_or(Ok(()))?;
                            continue;
                        }
                    };
                    match step {
                        Some(event) => return Ok(event),
                        None => self.announce_committed(&mut committed).await,
                    }
                }
            }
        }
    }

    /// Announce the blocks the node committed since the last look, and publish the state.
    async fn announce_committed(
        &mut self,
        committed: &mut tokio::sync::watch::Receiver<Arc<crate::committed::Committed>>,
    ) {
        let view = Arc::clone(&committed.borrow_and_update());
        self.broadcast_new(&view).await;
        self.publish(State::Idle);
    }

    /// Announce the newest [`ANNOUNCE_NEWEST`] blocks of `view` above the height announced last,
    /// except the ones this follower handed to the node: the peers have those. The height
    /// announced starts at the tip of the follower's start. A block committed while the follower
    /// was not idle (also before it was first idle) is announced when it is
    /// idle again, if the node still holds it among its newest blocks. Older blocks than the
    /// newest few are not announced: the peers download them, and the client's own limit (two
    /// postBlock requests per peer in four seconds) would cancel them anyway. A slow peer cannot
    /// hold the follower: each announcement ends after the time limit, so one call takes
    /// `ANNOUNCE_NEWEST` times that at the longest, and it ends at once when the follower is asked
    /// to stop. A nudge during a send does not cancel it: the send is given
    /// [`Timing::nudge_grace`](super::Timing::nudge_grace) to end, then the call ends and the
    /// nudge is acted on, so peers that nudge often cannot cancel the sends that end in time. The
    /// height announced moves over the blocks sent or given up on after the time limit and over
    /// the ones left to the peers, never over a block the stop or a nudge cut short.
    async fn broadcast_new(&mut self, view: &crate::committed::Committed) {
        self.broadcast_pairs(view).await;
        let tip = view.tip.height;
        let from = self.announced.unwrap_or(tip);
        if tip <= from {
            self.announced = Some(tip);
            return;
        }
        let news: Vec<Arc<heartwood_database::StoredBlock>> = view
            .last_blocks
            .iter()
            .filter(|block| block.block.height > from)
            .filter(|block| !self.handed.contains(&BlockId::from_bytes(block.block.id)))
            .cloned()
            .collect();
        let skipped = news.len().saturating_sub(ANNOUNCE_NEWEST);
        let mut announced = from;
        for (at, block) in news.into_iter().enumerate() {
            if at < skipped {
                announced = announced.max(block.block.height);
                continue;
            }
            if self.stopped() {
                self.announced = Some(announced);
                return;
            }
            let (height, id) = (block.block.height, BlockId::from_bytes(block.block.id));
            let wait = self.p.options.timing.broadcast_wait;
            let control = Arc::clone(&self.control);
            let send = timeout(wait, self.p.network.broadcast(block));
            tokio::pin!(send);
            let sent = tokio::select! {
                () = control.stop.notified() => {
                    self.announced = Some(announced);
                    return;
                }
                sent = &mut send => Some(sent),
                () = control.wake.notified() => None,
            };
            let Some(sent) = sent else {
                // A nudge during the send: the nudge is kept for the idle loop, which acts on it.
                // The send in flight is given the grace to end (so that nudges cannot cancel the
                // sends that end in time), then the call ends; the blocks not sent are announced
                // when the follower is idle again.
                control.wake.notify_one();
                let grace = self.p.options.timing.nudge_grace;
                tokio::select! {
                    () = control.stop.notified() => {}
                    _ = &mut send => announced = announced.max(height),
                    () = tokio::time::sleep(grace) => {}
                }
                self.announced = Some(announced);
                return;
            };
            if sent.is_err() {
                debug!("A broadcast took longer than {wait:?} and was given up");
            }
            // The peers have it now (the send in flight still holds the network).
            self.handed.push_back(id);
            while self.handed.len() > super::HANDED_KEPT {
                self.handed.pop_front();
            }
            announced = announced.max(height);
        }
        self.announced = Some(tip);
    }

    /// Send each pair member the node offers (`pair_news`: a second block of a slot it took in, a
    /// block a demotion reverted) once to the peers, as an applied block is sent (docs/finality.md
    /// section 7, Demotion), unless they have it (the follower handed or announced it): a member is
    /// counted as sent when its send ends or is given up after the time limit, and when the
    /// follower is asked to stop.
    async fn broadcast_pairs(&mut self, view: &crate::committed::Committed) {
        for (number, block) in &view.pair_news {
            let id = BlockId::from_bytes(block.block.id);
            if *number <= self.pairs_sent || self.stopped() {
                continue;
            }
            self.pairs_sent = *number;
            if self.handed.contains(&id) {
                continue;
            }
            self.remember_handed(id);
            let wait = self.p.options.timing.broadcast_wait;
            let control = Arc::clone(&self.control);
            let send = timeout(wait, self.p.network.broadcast(Arc::clone(block)));
            tokio::select! {
                () = control.stop.notified() => return,
                _ = send => {}
            }
        }
    }

    /// The 500 ms poll of the idle follower: one block above the tip is handed at once, several
    /// are the sync's.
    async fn poll_blocks(&mut self) -> Result<Option<Event>, FollowerError> {
        let queue = self.queue();
        if !is_idle(&queue) || queue.held > 0 {
            return Ok(None);
        }
        let tip = self.tip()?;
        if let Some(last) = self.last_downloaded
            && last.height > tip.height
        {
            // The block handed last is neither applied nor held, and the queue is idle: the node
            // dropped it.
            self.last_downloaded = None;
            self.note_lost(tip.height);
        }
        self.expire_far_wait(tip.height);
        if self.far_until.is_some() || self.p.node.held_after(tip.height) {
            return Ok(None);
        }
        let request = Request {
            parallel: 1,
            quiet: true,
            timeout: Some(self.p.options.timing.poll_timeout),
            skip_throttled: true,
        };
        let blocks = self.p.network.download(tip.height, request).await;
        if self.stopped() {
            return Ok(Some(Event::Quiet));
        }
        let tip = self.tip()?;
        let fresh: Vec<PeerBlock> = blocks
            .into_iter()
            .filter(|block| block.height > tip.height)
            .collect();
        let base = Link {
            height: tip.height,
            id: tip.id,
        };
        if fresh.is_empty() || !follows(base, &fresh) {
            return Ok(None);
        }
        if let [only] = fresh.as_slice() {
            debug!("Downloaded the new block at height {}", only.height);
            self.hand(only).await?;
            Ok(None)
        } else {
            self.pending = fresh;
            Ok(Some(Event::Behind))
        }
    }
}
