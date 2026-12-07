//! The follower's states and the table that moves between them: a pure function of the state and
//! the event its action ended with, tested alone.
//!
//! | State | Entered to | Leaves on |
//! |---|---|---|
//! | `Boot` | start the network side (seeds, discovery, the probe of each peer's highest common block) | `BootDone` to `Syncing` |
//! | `Syncing` | download the blocks after the last one handed (or the tip) | `Downloaded` to `Handing`, `AtHeight` to `Check`, `NoBlock` to `NoBlock` |
//! | `Handing` | give the blocks to the node, in pieces that end before a milestone | `More` to `Syncing`, `Reached` to `Check`, `Dropped` to `Syncing` |
//! | `NoBlock` | ask the node to choose among the tips the peers name, then wait | `Candidate` to `Branch`, `Quiet` to `Syncing` |
//! | `Check` | decide whether the node is synced | `Synced` to `Idle`, `NotSynced` to `Syncing` |
//! | `Idle` | poll for the next block and for a better tip the peers name, refresh the peers, broadcast the node's own blocks | `Behind` to `Handing`, `Stale` to `Syncing`, `Candidate` to `Branch` |
//! | `Branch` | fetch a better branch from its peer and offer it to the node | `Quiet` to `Syncing` |
//!
//! There is no rollback state: no peer count takes blocks back, and a removal below the local
//! finalized height is refused by the node.

use std::ops::Range;

use heartwood_kernel::RoundScheme;

/// A state of the follower.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum State {
    /// Starting the network side.
    Boot,
    /// Downloading.
    Syncing,
    /// Giving downloaded blocks to the node.
    Handing,
    /// A download gave no blocks to follow.
    NoBlock,
    /// Deciding whether the node is synced.
    Check,
    /// Synced: polling for the next block.
    Idle,
    /// Fetching a better branch from its peer and offering it to the node.
    Branch,
}

impl State {
    /// The state's name, as the log writes it.
    pub const fn name(self) -> &'static str {
        match self {
            State::Boot => "boot",
            State::Syncing => "syncing",
            State::Handing => "handing",
            State::NoBlock => "noBlock",
            State::Check => "check",
            State::Idle => "idle",
            State::Branch => "branch",
        }
    }
}

/// How a state's action ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Event {
    /// The network side started.
    BootDone,
    /// Blocks that follow the last one handed were downloaded.
    Downloaded,
    /// No block was due: the peers are not above the last one handed.
    AtHeight,
    /// The peers have blocks, but none follows the last one handed.
    NoBlock,
    /// Blocks were handed, and the peers are above them.
    More,
    /// Blocks were handed, and they reach the peers' height.
    Reached,
    /// The blocks left to hand do not follow the node's tip any more.
    Dropped,
    /// The node chose a tip a peer names: its branch is to be fetched.
    Candidate,
    /// Nothing more to do in this state.
    Quiet,
    /// The node is synced.
    Synced,
    /// The node is not synced.
    NotSynced,
    /// Several blocks are above the tip.
    Behind,
    /// The tip is old.
    Stale,
}

/// The state after `state` ended with `event`; an event the state does not list leaves it as it
/// is.
pub const fn next(state: State, event: Event) -> State {
    match (state, event) {
        (State::Boot, Event::BootDone)
        | (State::Handing, Event::More | Event::Dropped)
        | (State::NoBlock, Event::Quiet)
        | (State::Check, Event::NotSynced)
        | (State::Idle, Event::Stale)
        | (State::Branch, Event::Quiet) => State::Syncing,
        (State::Syncing, Event::Downloaded) | (State::Idle, Event::Behind) => State::Handing,
        (State::Syncing, Event::AtHeight) | (State::Handing, Event::Reached) => State::Check,
        (State::Syncing, Event::NoBlock) => State::NoBlock,
        (State::NoBlock | State::Idle, Event::Candidate) => State::Branch,
        (State::Check, Event::Synced) => State::Idle,
        (state, _) => state,
    }
}

/// The pieces a run of blocks is handed in: a block whose height is the first of a milestone
/// starts a piece, so the node applies the blocks before it, and with them the rules they were
/// judged under, before the block that starts the new rules is given to it. `heights` are the
/// heights of the run in order, `entries` the first heights of the milestones.
pub fn pieces(heights: &[u32], entries: &[u32]) -> Vec<Range<usize>> {
    let mut pieces = Vec::new();
    let mut start = 0_usize;
    for (index, height) in heights.iter().enumerate() {
        if index > start && *height > 1 && entries.contains(height) {
            pieces.push(start..index);
            start = index;
        }
    }
    if start < heights.len() {
        pieces.push(start..heights.len());
    }
    pieces
}

/// The slots of a chain by slot, as the follower cuts a run: the seconds of a slot and the slots of
/// a round.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SlotRounds {
    /// `blockTime`.
    pub block_time: u32,
    /// `activeValidators`, the slots of a round.
    pub seats: u32,
}

/// [`pieces`] for a chain by slot. A milestone entry takes effect at the first block at or after
/// its height that opens a round, which the blocks' own timestamps tell: a block opens a round when
/// its slot lies in a later round than its parent's. `blocks` are the heights and timestamps of the
/// run in order, `entries` the heights of the milestones. A run is cut before a block that opens a
/// round when an entry lies at or below its height and above the height of the last block that
/// opened one in the run; an entry more than a round behind the run's first block took effect
/// before the run (a round holds at most `seats` blocks), so it cuts nothing. The first block of a
/// run does not know its parent's round, so a run is not cut at its start.
pub fn pieces_by_slot(
    blocks: &[(u32, u32)],
    entries: &[u32],
    slots: SlotRounds,
) -> Vec<Range<usize>> {
    let first = blocks.first().map_or(0, |(height, _)| *height);
    let round = |timestamp: u32| {
        let slot = timestamp.checked_div(slots.block_time)?;
        RoundScheme::fresh_genesis().round_of_slot(slot, slots.seats)
    };
    let takes_effect = |height: u32, last_opener: u32| {
        entries.iter().any(|entry| {
            *entry > 1
                && *entry > last_opener
                && *entry <= height
                && entry.saturating_add(slots.seats) > first
        })
    };
    let mut pieces = Vec::new();
    let mut start = 0_usize;
    let mut last_opener = 0_u32;
    let mut parent: Option<u32> = None;
    for (index, (height, timestamp)) in blocks.iter().enumerate() {
        let here = round(*timestamp);
        if parent.zip(here).is_some_and(|(before, now)| now > before) {
            if index > start && takes_effect(*height, last_opener) {
                pieces.push(start..index);
                start = index;
            }
            last_opener = *height;
        }
        parent = here;
    }
    if start < blocks.len() {
        pieces.push(start..blocks.len());
    }
    pieces
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_table_follows_the_documented_transitions() {
        let rows = [
            (State::Boot, Event::BootDone, State::Syncing),
            (State::Syncing, Event::Downloaded, State::Handing),
            (State::Syncing, Event::AtHeight, State::Check),
            (State::Syncing, Event::NoBlock, State::NoBlock),
            (State::Handing, Event::More, State::Syncing),
            (State::Handing, Event::Reached, State::Check),
            (State::Handing, Event::Dropped, State::Syncing),
            (State::NoBlock, Event::Candidate, State::Branch),
            (State::NoBlock, Event::Quiet, State::Syncing),
            (State::Check, Event::Synced, State::Idle),
            (State::Check, Event::NotSynced, State::Syncing),
            (State::Idle, Event::Behind, State::Handing),
            (State::Idle, Event::Stale, State::Syncing),
            (State::Idle, Event::Candidate, State::Branch),
            (State::Branch, Event::Quiet, State::Syncing),
        ];
        for (from, event, to) in rows {
            assert_eq!(next(from, event), to, "{from:?} on {event:?}");
        }
    }

    #[test]
    fn an_event_a_state_does_not_list_leaves_it_alone() {
        assert_eq!(next(State::Boot, Event::Synced), State::Boot);
        assert_eq!(next(State::Idle, Event::Downloaded), State::Idle);
        assert_eq!(next(State::Branch, Event::Candidate), State::Branch);
        assert_eq!(next(State::Syncing, Event::Candidate), State::Syncing);
    }

    #[test]
    fn there_is_no_state_that_rolls_back() {
        let names: Vec<&str> = [
            State::Boot,
            State::Syncing,
            State::Handing,
            State::NoBlock,
            State::Check,
            State::Idle,
            State::Branch,
        ]
        .iter()
        .map(|state| state.name())
        .collect();
        assert!(!names.iter().any(|name| name.contains("ollback")));
    }

    #[test]
    fn a_run_is_cut_before_the_block_that_starts_a_milestone() {
        let heights = [10, 11, 12, 13, 14, 15, 16];
        assert_eq!(pieces(&heights, &[]), vec![0..7]);
        assert_eq!(pieces(&heights, &[13]), vec![0..3, 3..7]);
        assert_eq!(pieces(&heights, &[12, 15]), vec![0..2, 2..5, 5..7]);
        // The run's first block starts the first piece whatever it is, and the height 1 entry
        // cuts nothing.
        assert_eq!(pieces(&heights, &[10]), vec![0..7]);
        assert_eq!(pieces(&[1, 2, 3], &[1]), vec![0..3]);
        // An entry outside the run cuts nothing; an empty run has no pieces.
        assert_eq!(pieces(&heights, &[99]), vec![0..7]);
        assert!(pieces(&[], &[5]).is_empty());
    }
}
