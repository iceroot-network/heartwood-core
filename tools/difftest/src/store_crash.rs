//! The kill test of the store (`difftest store crash`, `make crash-test`): a stored chain replayed
//! through the production store in a child process that is killed at seeded points, and the store
//! checked after each kill.
//!
//! The chain is a corpus directory `CORPUS/NAME` with `genesis/NAME.json` and `chains/NAME.json`
//! (the stored chains of `vectors/id`, and the chains `difftest lockstep batch --mix ac-N` writes).
//!
//! - The reference is an uninterrupted replay in memory of the whole chain through the block
//!   processor: the id of every block and the height digest ([`heartwood_state::digest::csd2`]) of
//!   the state after it.
//! - The child (`difftest store crash-child`) starts the store as a node does (`restore`: the
//!   store's own checks, the state read back from its records or replayed), then applies each next
//!   block through the block processor and commits it in a chunk of its own, saying `begin <h>`
//!   before and `done <h> <microseconds>` after the commit. With `--runtime` the child is the node
//!   thread of the relay (`Node::spawn`, the blocks handed in as a peer's would be) and the commit is
//!   the node's.
//! - The parent kills the child with SIGKILL at the seeded points ([`kill_points`](crate::store_crash::kill_points)). Most kills
//!   ([`write_aimed`](crate::store_crash::write_aimed): [`WRITE_AIMED_PERCENT`](crate::store_crash::WRITE_AIMED_PERCENT) percent, more than the [`MID_WRITE_PERCENT`](crate::store_crash::MID_WRITE_PERCENT) percent the run
//!   requires to land mid-write, [`mid_write_needed`](crate::store_crash::mid_write_needed)) are aimed at a write of a block ([`Aim::Write`](crate::store_crash::Aim::Write)): the
//!   child runs under `strace`, which kills it as it enters the `n`th write the child makes to the store's
//!   write-ahead log. `n` comes from a calibration run that counts, under `strace`, the log's writes of each
//!   block ([`writes_per_block`](crate::store_crash::writes_per_block), [`write_kill_count`](crate::store_crash::write_kill_count)), so that the kill falls on a seeded write of the
//!   block's commit after the first: the frames before it are in the log and the commit is not. The others
//!   ([`Aim::Time`](crate::store_crash::Aim::Time)) fall at a seeded share of the previous block's time after `begin <h>`.
//!   Where a kill landed is read from what the store holds, not from the aim: before anything starts
//!   the store again the parent reads the log file ([`wal_tail`](crate::store_crash::wal_tail): the frames up to its last commit
//!   frame, and the frames with the log's own salts after it) and the height the store restarts
//!   at ([`classify`](crate::store_crash::classify)): the block is in the store (after the commit), or frames of it are in the log
//!   and not committed (mid-write: the write was cut), or nothing of it is (before the write). A kill aimed
//!   at the write that lands elsewhere is made again and not counted (it is held to the reference
//!   all the same). The store has no hook to stop a commit at a point, and nothing under `packages/`
//!   is changed: the log file is the evidence.
//!   After each kill the parent starts the store itself and holds it to the reference ([`compare`](crate::store_crash::compare)):
//!   the store passes its own checks, its tip is a block the child had begun, no block the child had
//!   committed is missing, every stored block id and the tip's state digest are the reference's. Then
//!   the next child goes on from the store's tip.
//! - After the last kill a child runs to the end of the chain, and the store must equal the
//!   reference at the tip.
//!
//! Lines: `crash-test: kill #<n> ...` for each kill, with where it landed, and, only when every kill
//! landed and held and at least [`MID_WRITE_PERCENT`](crate::store_crash::MID_WRITE_PERCENT) percent of them were mid-write, `crash-test:
//! <k> of <k> kills recovered ...; <m> landed mid-write, <c> after the commit, <b> before the write`.
//! The exit status is 0 then, 1 when a kill failed the comparison, fewer kills landed than asked or
//! too few were mid-write, 2 for a wrong command line. The stores are left in the work directory
//! (`--work`, by default a directory of its own in the chain's directory): nothing is deleted.

use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

use heartwood_blockchain::processor::finality_rules::ChainBlock;
use heartwood_blockchain::{
    BlockProcess, BlockProcessor, ChainRules, ChainStore, IncomingBlock, Node, NodeConfig,
    NodeError, NodeParts, PinnedGenesis, ProcessContext, QueueLimits, RestorePath, restore,
    state_from_genesis,
};
use heartwood_crypto::Milestones;
use heartwood_database::{ChainRead, Settings};
use heartwood_kernel::Clock;
use heartwood_primitives::{ChainIdentity, Hrp, SigningContext, SigningScope, hex as phex};
use heartwood_state::digest::csd2;
use heartwood_state::{ApplyContext, State};
use serde_json::Value;

use crate::ac_n1_replay::POLICY;
use crate::lockstep::mix_assets::batch::MILESTONES;

use crate::n1::Res;
use crate::strategies::assets::Rng;

/// The clock reading of every block: far past any slot, so that no block is early.
const LATE: u32 = u32::MAX;

/// The most a child waits for a block the node thread took, in seconds.
const NODE_WAIT_SECONDS: u64 = 300;

/// The most kills that miss (the child ended first) for each kill asked.
const MISSES_PER_KILL: u32 = 20;

/// One kill: the height of the block the child is working on when it is killed, and how far into
/// the time the previous block took the kill falls, in thousandths.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KillPoint {
    /// The height of the block the kill is aimed at (2 to the tip).
    pub height: u32,
    /// The share of the previous block's time to wait after the child says it begins the block
    /// (0 to 999).
    pub permille: u32,
}

/// The `kills` kill points of a chain of `tip` blocks (the heights 2 to `tip`) for the seed `seed`:
/// one in each of `kills` consecutive stretches of the heights, at a seeded height of the stretch, with
/// a seeded share of the block's time. The heights never decrease and every point is in range; the
/// same seed gives the same points. With more kills than heights, points share heights.
pub fn kill_points(seed: u64, kills: u32, tip: u32) -> Vec<KillPoint> {
    if kills == 0 || tip < 2 {
        return Vec::new();
    }
    let span = u64::from(tip - 1);
    let mut rng = Rng::new(seed, 0x6b69_6c6c);
    (0..u64::from(kills))
        .map(|i| {
            let lo = i * span / u64::from(kills);
            let hi = ((i + 1) * span / u64::from(kills)).max(lo + 1);
            let height = 2 + lo + rng.below(hi - lo);
            KillPoint {
                height: u32::try_from(height.min(u64::from(tip))).unwrap_or(tip),
                permille: u32::try_from(rng.below(1000)).unwrap_or(0),
            }
        })
        .collect()
}

/// The height a kill is aimed at when the store stands at `stored`: the point's height, but not
/// below the first block the child will work on, and not above the tip of the chain.
pub fn aimed_height(point_height: u32, stored: u32, tip: u32) -> u32 {
    point_height.max(stored.saturating_add(1)).min(tip)
}

/// The wait after the child begins the aimed block: `permille` thousandths of `block` (the time
/// the child last reported for a block, a default before it has reported one).
pub fn wait_of(permille: u32, block: Option<Duration>) -> Duration {
    let block = block.unwrap_or(Duration::from_millis(2));
    block * permille / 1000
}

/// The share of the kills, in percent, that must land in the write of a block (rounded up): the kills
/// of a run that has fewer are not a pass.
pub const MID_WRITE_PERCENT: u32 = 80;

/// The share of the kills, in percent, that are aimed at the write (rounded up): more than the share that must
/// land there, so that the others, which fall by time, do not decide the run.
pub const WRITE_AIMED_PERCENT: u32 = 90;

/// How many of `kills` kills are aimed at the write.
pub fn write_aimed(kills: u32) -> u32 {
    (kills * WRITE_AIMED_PERCENT).div_ceil(100)
}

/// The fewest of `kills` kills that must land mid-write.
pub fn mid_write_needed(kills: u32) -> u32 {
    (kills * MID_WRITE_PERCENT).div_ceil(100)
}

/// What a kill is aimed at.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Aim {
    /// A write of the block's commit to the store's write-ahead log: `strace` kills the child as it enters
    /// that write (`Kill::Write`). A kill aimed so that lands elsewhere is made again.
    Write,
    /// The block's time: a share of the time the previous block took after the child begins the block
    /// (it lands before the write, mid-write or after the commit as the time falls).
    Time,
}

/// The aims of `kills` kills: [`write_aimed`] of them [`Aim::Write`], the others [`Aim::Time`], in an
/// order the seed gives.
pub fn plan_aims(seed: u64, kills: u32) -> Vec<Aim> {
    let write = usize::try_from(write_aimed(kills)).unwrap_or(0);
    let mut aims: Vec<Aim> = (0..kills)
        .map(|i| {
            if (i as usize) < write {
                Aim::Write
            } else {
                Aim::Time
            }
        })
        .collect();
    let mut rng = Rng::new(seed, 0x6169_6d73);
    for i in (1..aims.len()).rev() {
        aims.swap(i, rng.index(i + 1));
    }
    aims
}

/// Where a kill landed, by what the store holds after it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Window {
    /// Nothing of the block the child worked on is in the log of the store.
    BeforeWrite,
    /// The log holds frames of the block that are not committed: the write was cut.
    MidWrite,
    /// The block's commit is in the store.
    AfterCommit,
}

impl Window {
    /// The name in the lines.
    pub const fn name(self) -> &'static str {
        match self {
            Window::BeforeWrite => "before the write",
            Window::MidWrite => "mid-write",
            Window::AfterCommit => "after the commit",
        }
    }
}

/// Where a kill landed: the store restarted at height `restarted` after a kill while the child worked
/// on height `begun`, and the log of the store held `tail_frames` frames after its last commit frame.
/// A store that holds the block is after the commit; one that does not but holds frames of it that are
/// not committed was killed mid-write; else nothing of the block was written.
pub fn classify(restarted: u32, begun: u32, tail_frames: u32) -> Window {
    if restarted >= begun {
        Window::AfterCommit
    } else if tail_frames > 0 {
        Window::MidWrite
    } else {
        Window::BeforeWrite
    }
}

/// What the write-ahead log of the store holds, read from its file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WalTail {
    /// The frames up to the last commit frame.
    pub committed_frames: u32,
    /// The frames after it that carry the log's own salts: a transaction that was not committed (a frame
    /// whose last bytes are missing is one).
    pub tail_frames: u32,
}

/// The checksum of SQLite's log over `bytes` (a whole number of eight-byte words) from `seed`.
fn wal_sum(big: bool, bytes: &[u8], mut s: (u32, u32)) -> (u32, u32) {
    for word in bytes.as_chunks::<8>().0 {
        let read = |at: usize| {
            let four = [word[at], word[at + 1], word[at + 2], word[at + 3]];
            if big {
                u32::from_be_bytes(four)
            } else {
                u32::from_le_bytes(four)
            }
        };
        s.0 = s.0.wrapping_add(read(0)).wrapping_add(s.1);
        s.1 = s.1.wrapping_add(read(4)).wrapping_add(s.0);
    }
    s
}

/// Read the frames of a write-ahead log file's bytes: those whose salts and checksums belong to the
/// log's header and chain up to the last commit frame (the frame that names the database's size), and
/// the frames after it with the log's salts. `None` when the file holds no log header.
pub fn wal_tail(file: &[u8]) -> Option<WalTail> {
    let head = file.get(..32)?;
    let word = |at: usize| u32::from_be_bytes([head[at], head[at + 1], head[at + 2], head[at + 3]]);
    let magic = word(0);
    if magic != 0x377f_0682 && magic != 0x377f_0683 {
        return None;
    }
    let big = magic & 1 == 1;
    let page = usize::try_from(word(8)).ok()?;
    let (salt1, salt2) = (word(16), word(20));
    if page == 0 || wal_sum(big, &head[..24], (0, 0)) != (word(24), word(28)) {
        return None;
    }
    let size = 24 + page;
    let mut sum = (word(24), word(28));
    let (mut valid, mut committed) = (0_u32, 0_u32);
    let mut at = 32;
    while let Some(frame) = file.get(at..at + size) {
        let w = |i: usize| u32::from_be_bytes([frame[i], frame[i + 1], frame[i + 2], frame[i + 3]]);
        if (w(8), w(12)) != (salt1, salt2) {
            break;
        }
        let next = wal_sum(big, &frame[24..], wal_sum(big, &frame[..8], sum));
        if next != (w(16), w(20)) {
            break;
        }
        sum = next;
        valid += 1;
        if w(4) != 0 {
            committed = valid;
        }
        at += size;
    }
    // After the valid frames: whole frames with the log's salts (a checksum that fails is a cut write),
    // and a frame whose header is there and whose page is cut.
    let mut tail = valid - committed;
    let mut at = 32 + size * valid as usize;
    while let Some(header) = file.get(at..at + 24) {
        let w =
            |i: usize| u32::from_be_bytes([header[i], header[i + 1], header[i + 2], header[i + 3]]);
        if (w(8), w(12)) != (salt1, salt2) {
            break;
        }
        tail += 1;
        at += size;
    }
    Some(WalTail {
        committed_frames: committed,
        tail_frames: tail,
    })
}

/// The file of the store's write-ahead log in the data directory `data`.
fn wal_file(data: &Path) -> PathBuf {
    data.join("database").join("blockchain.db-wal")
}

/// What the store's log holds after a kill, read before anything starts the store again.
fn wal_after_kill(data: &Path) -> Option<WalTail> {
    wal_tail(&std::fs::read(wal_file(data)).ok()?)
}

/// What the uninterrupted replay of the chain shows: the id of each block and the height digest of
/// the state after it, from the genesis block (index 0 is height 1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reference {
    /// The block ids.
    pub ids: Vec<[u8; 32]>,
    /// The height digests.
    pub digests: Vec<[u8; 32]>,
}

/// What a started store shows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Observed {
    /// The tip's height.
    pub height: u32,
    /// The ids of the stored blocks from height 1.
    pub ids: Vec<[u8; 32]>,
    /// The height digest of the state the start gave.
    pub digest: [u8; 32],
}

fn hex(bytes: &[u8]) -> String {
    heartwood_primitives::hex::encode(bytes)
}

/// Hold a started store to the reference. `committed` is the highest block the child said it had
/// committed (or the height of the previous start, when higher: a start never goes back) and `begun`
/// the block the child was working on when it was killed (`None` after a child that ended by itself,
/// whose store must hold the whole chain). The store's tip must be in `committed..=begun`, every
/// stored block must be the reference's and the digest of the state must be the reference's at the
/// tip.
pub fn compare(
    reference: &Reference,
    observed: &Observed,
    committed: u32,
    begun: Option<u32>,
) -> Result<(), String> {
    let height = observed.height;
    let tip = u32::try_from(reference.ids.len()).unwrap_or(u32::MAX);
    if height == 0 || height > tip {
        return Err(format!(
            "the store's tip is height {height}, the chain has {tip} blocks"
        ));
    }
    if height < committed {
        return Err(format!(
            "the store's tip is height {height}, below height {committed}, which was committed"
        ));
    }
    match begun {
        Some(begun) if height > begun => {
            return Err(format!(
                "the store's tip is height {height}, above height {begun}, the last block begun"
            ));
        }
        None if height != tip => {
            return Err(format!(
                "the store ends at height {height}, the chain at {tip}, and no kill is left to explain it"
            ));
        }
        _ => {}
    }
    let index = usize::try_from(height - 1).map_err(|_| "a height".to_owned())?;
    if observed.ids.len() != index + 1 {
        return Err(format!(
            "the store holds {} blocks and its tip is height {height}",
            observed.ids.len()
        ));
    }
    if let Some(at) = observed
        .ids
        .iter()
        .zip(&reference.ids)
        .position(|(a, b)| a != b)
    {
        return Err(format!(
            "the stored block at height {} is {}, the chain's is {}",
            at + 1,
            hex(&observed.ids[at]),
            hex(&reference.ids[at])
        ));
    }
    if observed.digest != reference.digests[index] {
        return Err(format!(
            "the state at height {height} has the digest {}, the uninterrupted replay's is {}",
            hex(&observed.digest),
            hex(&reference.digests[index])
        ));
    }
    Ok(())
}

/// The chain's blocks as the child applies them: the bytes of the block at height `h` (from 2).
fn block_bytes(chain: &StoredChain, height: u32) -> Res<Vec<u8>> {
    let index = usize::try_from(height.saturating_sub(2)).map_err(|_| "a height".to_owned())?;
    chain
        .blocks
        .get(index)
        .cloned()
        .ok_or_else(|| format!("the chain has no block at height {height}"))
}

/// The height of the last block of the chain.
fn tip_of(chain: &StoredChain) -> u32 {
    u32::try_from(chain.blocks.len() + 1).unwrap_or(u32::MAX)
}

fn digest_of(state: &State) -> Res<[u8; 32]> {
    Ok(csd2(state)
        .map_err(|e| format!("the digest of the state: {e}"))?
        .height_digest)
}

/// The uninterrupted replay of the chain in memory.
pub fn reference_of(chain: &StoredChain) -> Res<Reference> {
    let genesis = state_from_genesis(&chain.rules, &chain.pinned, &chain.genesis_bytes)
        .map_err(|e| format!("the genesis block: {e}"))?;
    let mut state = genesis.state;
    let mut below = vec![ChainBlock {
        id: *genesis.id.as_bytes(),
        producer: genesis.block.block.producer,
    }];
    let mut reference = Reference {
        ids: vec![*genesis.id.as_bytes()],
        digests: vec![digest_of(&state)?],
    };
    for height in 2..=tip_of(chain) {
        let bytes = block_bytes(chain, height)?;
        let processed = {
            let reader = |at: u32| -> Result<Option<ChainBlock>, String> {
                Ok(usize::try_from(at)
                    .ok()
                    .and_then(|h| h.checked_sub(1))
                    .and_then(|i| below.get(i))
                    .copied())
            };
            let ctx = ProcessContext::new(&chain.rules, height, LATE).with_chain(&reader);
            BlockProcessor
                .process(&mut state, &ctx, &IncomingBlock { bytes })
                .map_err(|e| format!("height {height}: the block is refused: {e}"))?
        };
        below.push(ChainBlock {
            id: *processed.id.as_bytes(),
            producer: processed.block.block.producer,
        });
        reference.ids.push(*processed.id.as_bytes());
        reference.digests.push(digest_of(&state)?);
    }
    Ok(reference)
}

/// Start the store in `data` as a node does and read what it shows.
pub fn observe(chain: &StoredChain, data: &Path) -> Res<(Observed, RestorePath)> {
    let mut store = ChainStore::open(&Settings::in_data_dir(data))
        .map_err(|e| format!("{}: the store does not open: {e}", data.display()))?;
    let restored = restore(
        &mut store,
        &chain.rules,
        &chain.pinned,
        &chain.genesis_bytes,
    )
    .map_err(|e| format!("{}: the store does not start: {e}", data.display()))?;
    restored
        .state
        .check()
        .map_err(|e| format!("the state read back is inconsistent: {e}"))?;
    let height = restored.state.height();
    let mut ids = Vec::new();
    for at in 1..=height {
        let id = store
            .database()
            .block_id_at(at)
            .map_err(|e| format!("height {at}: {e}"))?
            .ok_or_else(|| format!("the store has no block at height {at}"))?;
        ids.push(id);
    }
    let digest = digest_of(&restored.state)?;
    Ok((
        Observed {
            height,
            ids,
            digest,
        },
        restored.path,
    ))
}

/// What a child says, one line each.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Line {
    /// The store started at this height.
    Restored(u32),
    /// Work on the block of this height begins.
    Begin(u32),
    /// The block of this height was committed, in this time.
    Done(u32, Duration),
    /// The chain is complete.
    Finished(u32),
}

impl Line {
    /// The line as it is written.
    pub fn text(&self) -> String {
        match self {
            Line::Restored(h) => format!("restored {h}"),
            Line::Begin(h) => format!("begin {h}"),
            Line::Done(h, took) => format!("done {h} {}", took.as_micros()),
            Line::Finished(h) => format!("finished {h}"),
        }
    }

    /// The line a child wrote, `None` for any other text.
    pub fn parse(text: &str) -> Option<Line> {
        let mut words = text.split_whitespace();
        let word = words.next()?;
        let height: u32 = words.next()?.parse().ok()?;
        match word {
            "restored" => Some(Line::Restored(height)),
            "begin" => Some(Line::Begin(height)),
            "done" => Some(Line::Done(
                height,
                Duration::from_micros(words.next()?.parse().ok()?),
            )),
            "finished" => Some(Line::Finished(height)),
            _ => None,
        }
    }
}

fn say(line: Line) {
    let mut out = std::io::stdout().lock();
    let _ = writeln!(out, "{}", line.text());
    let _ = out.flush();
}

/// The child that applies the chain block by block through the store, until `stop_at` (the tip of
/// the chain for the child of a kill test): each block is processed and committed in a chunk of its
/// own, as a node commits it.
pub fn replay_into_store(
    chain: &StoredChain,
    data: &Path,
    stop_at: u32,
    say: &mut dyn FnMut(Line),
) -> Res<()> {
    let mut store = ChainStore::open(&Settings::in_data_dir(data))
        .map_err(|e| format!("the store does not open: {e}"))?;
    let restored = restore(
        &mut store,
        &chain.rules,
        &chain.pinned,
        &chain.genesis_bytes,
    )
    .map_err(|e| format!("the store does not start: {e}"))?;
    let mut state = restored.state;
    say(Line::Restored(state.height()));
    while state.height() < stop_at {
        let height = state.height() + 1;
        say(Line::Begin(height));
        let started = Instant::now();
        let bytes = block_bytes(chain, height)?;
        let mut chunk = store.begin().map_err(|e| format!("a chunk: {e}"))?;
        let processed = {
            let below = |at: u32| -> Result<Option<ChainBlock>, String> {
                chunk
                    .producer_at(at)
                    .map(|row| row.map(ChainBlock::from))
                    .map_err(|e| e.to_string())
            };
            let ctx = ProcessContext::new(&chain.rules, height, LATE).with_chain(&below);
            BlockProcessor
                .process(&mut state, &ctx, &IncomingBlock { bytes })
                .map_err(|e| format!("height {height}: the block is refused: {e}"))?
        };
        chunk
            .write_applied(&processed.block, &state, &processed.applied)
            .map_err(|e| format!("height {height}: the rows of the block: {e}"))?;
        chunk
            .commit()
            .map_err(|e| format!("height {height}: the commit: {e}"))?;
        say(Line::Done(height, started.elapsed()));
    }
    say(Line::Finished(state.height()));
    Ok(())
}

/// The clock of the node thread: far past every slot.
struct FarClock {
    epoch: u32,
}

impl Clock for FarClock {
    fn now_ms(&self) -> i64 {
        (i64::from(self.epoch) + 3_000_000_000) * 1_000
    }
}

/// The same as [`replay_into_store`] through the node thread of the relay: the node starts on the
/// store and takes each block as a peer's, and the node's own commit writes it.
pub fn replay_into_node(
    chain: StoredChain,
    data: &Path,
    stop_at: u32,
    say: &mut dyn FnMut(Line),
) -> Res<()> {
    let epoch = chain.epoch;
    let blocks = chain.blocks.clone();
    let node = Node::spawn(
        NodeConfig {
            rules: chain.rules,
            pinned: chain.pinned,
            genesis_bytes: chain.genesis_bytes,
            settings: Settings::in_data_dir(data),
            epoch_seconds: i64::from(epoch),
            limits: QueueLimits::default(),
            journal_budget: heartwood_state::journal::JOURNAL_BYTES,
        },
        NodeParts::new(Arc::new(FarClock { epoch })),
        BlockProcessor,
    )
    .map_err(|e| format!("the node does not start: {e}"))?;
    let handle = node.handle();
    let mut height = handle.committed().tip.height;
    say(Line::Restored(height));
    while height < stop_at {
        height += 1;
        say(Line::Begin(height));
        let started = Instant::now();
        let index = usize::try_from(height - 2).map_err(|_| "a height".to_owned())?;
        let bytes = blocks
            .get(index)
            .cloned()
            .ok_or_else(|| format!("the chain has no block at height {height}"))?;
        let give_up = Instant::now() + Duration::from_secs(NODE_WAIT_SECONDS);
        loop {
            match handle.handle_incoming_block(
                IncomingBlock {
                    bytes: bytes.clone(),
                },
                false,
            ) {
                Ok(()) => break,
                Err(NodeError::Busy(_)) if Instant::now() < give_up => {
                    std::thread::sleep(Duration::from_millis(5));
                }
                Err(error) => {
                    return Err(format!(
                        "height {height}: the node refuses the block: {error}"
                    ));
                }
            }
        }
        while handle.committed().tip.height < height {
            if Instant::now() >= give_up {
                return Err(format!(
                    "height {height}: the node did not commit the block"
                ));
            }
            std::thread::sleep(Duration::from_micros(200));
        }
        say(Line::Done(height, started.elapsed()));
    }
    node.stop()
        .map_err(|e| format!("the node stops with an error: {e}"))?;
    say(Line::Finished(height));
    Ok(())
}

/// What a run was asked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Options {
    /// The chain's directory, `CORPUS/NAME`.
    pub chain: PathBuf,
    /// The number of kills.
    pub kills: u32,
    /// The seed of the kill points.
    pub seed: u64,
    /// Kill the node thread of the relay instead of the plain replay.
    pub runtime: bool,
    /// Where the stores are made (default: a directory of its own in the chain's directory).
    pub work: Option<PathBuf>,
}

/// The rules a stored chain is judged under.
pub struct Rules {
    milestones: Milestones,
    genesis_scope: SigningScope,
    chain_scope: SigningScope,
}

impl ChainRules for Rules {
    fn milestones(&self) -> &Milestones {
        &self.milestones
    }

    fn genesis_context(&self) -> ApplyContext<'_> {
        ApplyContext {
            height: 1,
            params: self.milestones.at(1),
            scope: &self.genesis_scope,
            policy: &POLICY,
            slot: 0,
            finalized_height: None,
        }
    }

    fn block_context(&self, height: u32) -> ApplyContext<'_> {
        ApplyContext {
            height,
            params: self.milestones.at(height),
            scope: &self.chain_scope,
            policy: &POLICY,
            slot: 0,
            finalized_height: None,
        }
    }
}

/// A stored chain: the rules, the pinned genesis block and the blocks after it.
pub struct StoredChain {
    /// The epoch, seconds since 1970.
    pub epoch: u32,
    /// The rules.
    pub rules: Rules,
    /// The genesis block the network pins.
    pub pinned: PinnedGenesis,
    /// The genesis block's bytes.
    pub genesis_bytes: Vec<u8>,
    /// The blocks after the genesis block.
    pub blocks: Vec<Vec<u8>>,
}

fn json_of(path: &Path) -> Res<Value> {
    let text = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
    serde_json::from_str(&text).map_err(|e| format!("{}: {e}", path.display()))
}

fn text_of<'a>(value: &'a Value, key: &str) -> Res<&'a str> {
    value[key].as_str().ok_or_else(|| format!("no {key}"))
}

fn word_of(value: &Value, key: &str) -> Res<[u8; 32]> {
    phex::decode_array::<32>(text_of(value, key)?)
        .map_err(|_| format!("{key} is not 32 bytes in hex"))
}

/// The chain `CORPUS/NAME` read from its directory: `genesis/NAME.json`, `chains/NAME.json` and,
/// when it has one, `milestones.json` (the milestone file the chain runs under; a chain without
/// one runs under the milestone file the configuration of its genesis file states, as the stored
/// chains of `vectors/id` do).
pub fn read_chain(dir: &Path) -> Res<StoredChain> {
    let name = dir
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| format!("{}: not a chain directory", dir.display()))?;
    read_chain_named(dir, name)
}

/// The chain `name` of the directory `dir` (`dir/genesis/<name>.json`, `dir/chains/<name>.json`).
pub fn read_chain_named(dir: &Path, name: &str) -> Res<StoredChain> {
    // The signature checks of the production code run once the verifier has passed its self-test.
    heartwood_primitives::mldsa::selftest::run()
        .map_err(|e| format!("the verifier's self-test failed: {e:?}"))?;
    let genesis = json_of(&dir.join("genesis").join(format!("{name}.json")))?;
    let chain = json_of(&dir.join("chains").join(format!("{name}.json")))?;
    let text = match std::fs::read_to_string(dir.join(MILESTONES)) {
        Ok(text) => text,
        Err(_) => crate::id_model_world::milestone_text(&genesis["config"])?,
    };
    let milestones =
        Milestones::load(&text, Hrp::Tice).map_err(|e| format!("the milestone file: {e:?}"))?;
    let chain_id = genesis["chain_id"].as_u64().ok_or("no chain_id")?;
    let ceremony_id = word_of(&genesis, "ceremony_id")?;
    let genesis_hash = word_of(&genesis, "genesis_hash")?;
    let scope = |hash, context| SigningScope {
        chain: ChainIdentity {
            chain_id,
            genesis_hash: hash,
            hrp: Hrp::Tice,
        },
        context,
    };
    let blocks = chain["blocks"]
        .as_array()
        .ok_or("no blocks in the chain file")?
        .iter()
        .map(|block| {
            phex::decode(block.as_str().ok_or("a block is not text")?)
                .map_err(|_| "a block is not hex".to_owned())
        })
        .collect::<Res<Vec<_>>>()?;
    Ok(StoredChain {
        epoch: u32::try_from(genesis["epoch"].as_u64().ok_or("no epoch")?)
            .map_err(|_| "the epoch")?,
        rules: Rules {
            milestones,
            genesis_scope: scope([0; 32], SigningContext::Ceremony(ceremony_id)),
            chain_scope: scope(genesis_hash, SigningContext::Chain),
        },
        pinned: PinnedGenesis {
            genesis_hash,
            ceremony_id,
        },
        genesis_bytes: phex::decode(text_of(&genesis, "block")?)
            .map_err(|_| "the genesis block is not hex".to_owned())?,
        blocks,
    })
}

/// How the child is killed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kill {
    /// When the child begins `height`, after `wait`.
    At { height: u32, wait: Duration },
    /// At the `n`th write the child makes to the store's write-ahead log (counted from the child's start): the
    /// child runs under `strace`, which kills it as it enters that write, so that the writes before it are done
    /// and it and the ones after are not.
    Write { n: u64 },
}

/// One child, run until it ends or is killed: what it said, and how it ended.
struct Ended {
    /// The highest height it said it had committed (0: none).
    committed: u32,
    /// The height it was working on at the kill.
    begun: u32,
    /// Whether the kill landed (the child ended by the signal).
    killed: bool,
    /// Whether it ended by itself with status 0.
    clean: bool,
    /// How it ended, for a message.
    status: String,
    /// The log of the store after the kill, read before anything starts the store again.
    wal: Option<WalTail>,
}

/// The command of a child: the harness binary's `store crash-child`, under `strace` when it is to be killed
/// at a write of the log.
fn child_command(options: &Options, data: &Path, kill: Option<Kill>) -> Res<Command> {
    let exe = std::env::current_exe().map_err(|e| format!("the harness binary: {e}"))?;
    let mut command = match kill {
        Some(Kill::Write { n }) => {
            let mut strace = Command::new("strace");
            strace
                // (Not --seccomp-bpf: with it strace does not stop the calls it is to inject into.)
                .args(["-f", "-qq", "-e", "trace=pwrite64", "-P"])
                .arg(wal_file(data))
                .arg("-e")
                .arg(format!("inject=pwrite64:signal=KILL:when={n}"))
                .args(["-o", "/dev/null"])
                .arg(&exe);
            strace
        }
        _ => Command::new(&exe),
    };
    command
        .args(["store", "crash-child"])
        .arg(&options.chain)
        .arg("--data")
        .arg(data);
    if options.runtime {
        command.arg("--runtime");
    }
    Ok(command)
}

/// Start a child on `data` and kill it as `kill` says, or run it to the end (`kill` of `None`).
fn run_child(
    options: &Options,
    data: &Path,
    kill: Option<Kill>,
    block_time: &mut Option<Duration>,
) -> Res<Ended> {
    let mut child = child_command(options, data, kill)?
        .stdout(Stdio::piped())
        .spawn()
        .map_err(|e| format!("the child does not start (a kill at a write needs strace): {e}"))?;
    let out = child.stdout.take().ok_or("the child has no output")?;
    let (mut committed, mut begun, mut killed) = (0, 0, false);
    for line in BufReader::new(out).lines() {
        let Ok(line) = line else { break };
        match Line::parse(&line) {
            Some(Line::Begin(h)) => {
                begun = h;
                if let Some(Kill::At { height, wait }) = kill
                    && h == height
                    && !killed
                {
                    std::thread::sleep(wait);
                    killed = child.kill().is_ok();
                }
            }
            Some(Line::Done(h, took)) => {
                committed = h;
                *block_time = Some(took);
            }
            Some(Line::Restored(h)) => committed = committed.max(h),
            _ => {}
        }
    }
    let status = child.wait().map_err(|e| format!("the child: {e}"))?;
    #[cfg(unix)]
    let by_signal = {
        use std::os::unix::process::ExitStatusExt;
        status.signal() == Some(9)
    };
    #[cfg(not(unix))]
    let by_signal = false;
    // Under strace the kill is the tracee's: strace ends by the same signal.
    let killed = by_signal && (killed || matches!(kill, Some(Kill::Write { .. })));
    Ok(Ended {
        committed,
        begun,
        killed,
        clean: status.success(),
        status: status.to_string(),
        wal: if killed { wal_after_kill(data) } else { None },
    })
}

/// How many writes to the log each block's commit makes (the header of the log aside), from the log of
/// `strace` over an uninterrupted run (`write` of the child's `begin <h>` and `done <h>` lines and the
/// `pwrite64` of the log, as `strace -f -e trace=pwrite64,write` prints them): the writes between the two lines of a
/// block. The header of the log is the write of 32 bytes at offset 0.
pub fn writes_per_block(log: &str) -> BTreeMap<u32, u32> {
    let mut counts = BTreeMap::new();
    let mut current: Option<u32> = None;
    let mut begun = false;
    for line in log.lines() {
        if let Some(at) = line.find("write(1, \"") {
            let text = &line[at + "write(1, \"".len()..];
            let mut words = text.split([' ', '\\']);
            match (
                words.next(),
                words.next().and_then(|w| w.parse::<u32>().ok()),
            ) {
                (Some("begin"), Some(h)) => {
                    begun = true;
                    current = Some(h);
                    counts.insert(h, 0);
                }
                (Some("done"), _) => current = None,
                _ => {}
            }
        } else if line.contains("pwrite64(") && !line.contains(", 32, 0) =") {
            // The writes before the first block are the genesis block's commit, kept under height 1.
            match current {
                Some(h) => *counts.entry(h).or_insert(0) += 1,
                None if !begun => *counts.entry(1).or_insert(0) += 1,
                None => {}
            }
        }
    }
    counts
}

/// The `n` of the write a kill is aimed at: in the commit of block `target`, at its write number `1 + permille
/// of the others` (the first write of a commit is the first frame's header, so the kill leaves at least a
/// frame's header of the block in the log), counted from the start of a child that starts at the block after
/// `stored`: the header of the log (a store that was started again rewrites it with its first commit) and the
/// writes of the blocks before `target`.
pub fn write_kill_count(
    writes: &BTreeMap<u32, u32>,
    stored: u32,
    target: u32,
    permille: u32,
) -> u64 {
    let before: u64 = (stored + 1..target)
        .map(|h| u64::from(writes.get(&h).copied().unwrap_or(60)))
        .sum();
    let own = u64::from(writes.get(&target).copied().unwrap_or(60)).max(2);
    // A child that starts a store commits the genesis block first, which writes the log's header; a store that
    // was started again writes the header with the commit of its first block.
    let genesis = if stored <= 1 {
        u64::from(writes.get(&1).copied().unwrap_or(0))
    } else {
        0
    };
    1 + genesis + before + 1 + 1 + u64::from(permille) * (own - 2) / 1000
}

/// Run a child over an uninterrupted replay under `strace`, to count the writes of each block.
fn calibrate(options: &Options, work: &Path) -> Res<BTreeMap<u32, u32>> {
    let data = work.join("calibration");
    let out = work.join("calibration.out");
    let log = work.join("calibration.log");
    std::fs::create_dir_all(work).map_err(|e| format!("{}: {e}", work.display()))?;
    let exe = std::env::current_exe().map_err(|e| format!("the harness binary: {e}"))?;
    let mut command = Command::new("strace");
    command
        .args([
            "-f",
            "-qq",
            "--seccomp-bpf",
            "-e",
            "trace=pwrite64,write",
            "-P",
        ])
        .arg(wal_file(&data))
        .arg("-P")
        .arg(&out)
        .arg("-o")
        .arg(&log)
        .arg(&exe)
        .args(["store", "crash-child"])
        .arg(&options.chain)
        .arg("--data")
        .arg(&data);
    if options.runtime {
        command.arg("--runtime");
    }
    let file = std::fs::File::create(&out).map_err(|e| format!("{}: {e}", out.display()))?;
    let status = command
        .stdout(Stdio::from(file))
        .status()
        .map_err(|e| format!("a kill at a write of the log needs strace: {e}"))?;
    if !status.success() {
        return Err(format!(
            "the run that counts the writes ended with {status}"
        ));
    }
    let text = std::fs::read_to_string(&log).map_err(|e| format!("{}: {e}", log.display()))?;
    let counts = writes_per_block(&text);
    if counts.is_empty() || counts.values().all(|n| *n == 0) {
        return Err("the run that counts the writes saw none of the log".to_owned());
    }
    Ok(counts)
}

/// What a run of the kill test made.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Summary {
    /// The kills that landed, were held to the reference and count.
    pub kills: u32,
    /// Of them: killed mid-write.
    pub mid_write: u32,
    /// Of them: killed after the commit.
    pub after_commit: u32,
    /// Of them: killed before the write.
    pub before_write: u32,
    /// Further kills, aimed at the write, that landed elsewhere (made again; held to the reference too).
    pub again: u32,
}

impl Summary {
    /// The line that says what the run made. Only a run with at least [`mid_write_needed`] kills
    /// mid-write says `K of K`, the line the gate reads.
    pub fn line(&self) -> String {
        format!(
            "crash-test: {} of {} kills recovered to a committed tip with the replay digest; {} landed mid-write, {} after the commit, {} before the write ({} further kills aimed at the write landed elsewhere and are not counted; at least {MID_WRITE_PERCENT}% of the kills must land mid-write)",
            self.kills,
            self.kills,
            self.mid_write,
            self.after_commit,
            self.before_write,
            self.again
        )
    }
}

/// The run of the kill test: what it made, or the failure.
pub fn run(options: &Options) -> Res<Summary> {
    let chain = read_chain(&options.chain)?;
    let tip = tip_of(&chain);
    let reference = reference_of(&chain)?;
    let points = kill_points(options.seed, options.kills, tip);
    let aims = plan_aims(options.seed, options.kills);
    let work = options.work.clone().unwrap_or_else(|| {
        options.chain.join(format!(
            "crash-store-{}-{}-{}",
            options.seed,
            options.kills,
            std::process::id()
        ))
    });
    println!(
        "crash-test: {} blocks, {} kills ({} aimed at the write of a block; at least {MID_WRITE_PERCENT}% must land mid-write), seed {}, {}, stores under {}",
        tip - 1,
        options.kills,
        write_aimed(options.kills),
        options.seed,
        if options.runtime {
            "the node thread of the relay"
        } else {
            "the store's own commit"
        },
        work.display()
    );
    let writes = if aims.contains(&Aim::Write) {
        calibrate(options, &work)?
    } else {
        BTreeMap::new()
    };
    let (mut generation, mut stored, mut block_time) = (0_u32, 1_u32, None);
    let mut data = work.join(format!("store-{generation}"));
    let mut summary = Summary::default();
    let (mut missed, mut made) = (0_u32, 0_u32);
    for (point, aim) in points.iter().zip(&aims) {
        let mut attempts = 0_u32;
        loop {
            if stored >= tip {
                // The replay is complete before the kills are: go on with a store of its own.
                generation += 1;
                stored = 1;
                data = work.join(format!("store-{generation}"));
                println!(
                    "crash-test: the replay is complete, a new store starts: {}",
                    data.display()
                );
            }
            let target = aimed_height(point.height, stored, tip);
            let kill = match aim {
                Aim::Write => Kill::Write {
                    n: write_kill_count(&writes, stored, target, point.permille),
                },
                Aim::Time => Kill::At {
                    height: target,
                    wait: wait_of(point.permille, block_time),
                },
            };
            let ended = run_child(options, &data, Some(kill), &mut block_time)?;
            if !ended.killed {
                if !ended.clean {
                    return Err(format!(
                        "the child ended without the kill ({}) while it worked on height {}",
                        ended.status, ended.begun
                    ));
                }
                missed += 1;
                stored = tip;
                if missed > MISSES_PER_KILL * (options.kills + 1) {
                    return Err(format!(
                        "{missed} kills missed: the child ends before it is killed"
                    ));
                }
                continue;
            }
            let (observed, path) = observe(&chain, &data)?;
            let floor = ended.committed.max(stored);
            made += 1;
            compare(&reference, &observed, floor, Some(ended.begun))
                .map_err(|e| format!("kill #{made} (at height {}): {e}", ended.begun))?;
            stored = observed.height;
            let tail = ended.wal.map_or(0, |w| w.tail_frames);
            let window = classify(observed.height, ended.begun, tail);
            let frames = ended.wal.map_or_else(
                || "no log".to_owned(),
                |w| {
                    format!(
                        "{} frames committed, {} after the last commit frame",
                        w.committed_frames, w.tail_frames
                    )
                },
            );
            if *aim == Aim::Write && window != Window::MidWrite {
                summary.again += 1;
                attempts += 1;
                println!(
                    "crash-test: kill #{made} (made again, not counted): aimed at the write of height {target}, landed {} while the child worked on height {} ({frames}); the store restarts at height {} from {path:?}, digest and blocks equal the uninterrupted replay",
                    window.name(),
                    ended.begun,
                    observed.height
                );
                if attempts > MISSES_PER_KILL * 2 {
                    return Err(format!(
                        "{attempts} kills aimed at the write of height {target} landed elsewhere"
                    ));
                }
                continue;
            }
            summary.kills += 1;
            match window {
                Window::MidWrite => summary.mid_write += 1,
                Window::AfterCommit => summary.after_commit += 1,
                Window::BeforeWrite => summary.before_write += 1,
            }
            println!(
                "crash-test: kill #{made} (counted {}): {}: during height {} ({frames}), the store restarts at height {} from {path:?}, digest and blocks equal the uninterrupted replay",
                summary.kills,
                window.name(),
                ended.begun,
                observed.height
            );
            break;
        }
    }
    // The last child runs to the end.
    let ended = run_child(options, &data, None, &mut block_time)?;
    if !ended.clean {
        return Err(format!(
            "the last child ended without finishing ({})",
            ended.status
        ));
    }
    let (observed, _) = observe(&chain, &data)?;
    compare(&reference, &observed, tip, None)
        .map_err(|e| format!("the store after the last run: {e}"))?;
    println!(
        "crash-test: the last run ends at height {tip}: {} blocks and the digest equal the uninterrupted replay ({missed} kills missed and made again)",
        observed.ids.len()
    );
    if summary.mid_write < mid_write_needed(summary.kills) {
        return Err(format!(
            "only {} of {} kills landed mid-write, {MID_WRITE_PERCENT}% ({}) are needed",
            summary.mid_write,
            summary.kills,
            mid_write_needed(summary.kills)
        ));
    }
    Ok(summary)
}

const USAGE: &str = "usage: difftest store crash CORPUS/NAME --kills K [--seed S] [--runtime] [--work DIR] [--strict]\n  at least 80% of the K kills land mid-write (after a block's first write to the store's log, before its commit); otherwise the run fails";

/// `difftest store crash|crash-child ...`.
pub fn main(args: Vec<String>) -> ExitCode {
    let Some((verb, rest)) = args.split_first() else {
        eprintln!("{USAGE}");
        return ExitCode::from(2);
    };
    match verb.as_str() {
        "crash" => crash(rest),
        "crash-child" => child(rest),
        _ => {
            eprintln!("{USAGE}");
            ExitCode::from(2)
        }
    }
}

fn crash(args: &[String]) -> ExitCode {
    let mut kills = None;
    let mut options = Options {
        chain: PathBuf::new(),
        kills: 0,
        seed: 1,
        runtime: false,
        work: None,
    };
    let mut args = args.iter();
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--runtime" => options.runtime = true,
            // Every run is strict: a kill that did not land or hold fails the run.
            "--strict" => {}
            "--kills" => kills = args.next().and_then(|v| v.parse::<u32>().ok()),
            "--seed" => match args.next().and_then(|v| v.parse().ok()) {
                Some(seed) => options.seed = seed,
                None => {
                    eprintln!("{USAGE}");
                    return ExitCode::from(2);
                }
            },
            "--work" => options.work = args.next().map(PathBuf::from),
            path if !path.starts_with("--") && options.chain.as_os_str().is_empty() => {
                options.chain = PathBuf::from(path);
            }
            _ => {
                eprintln!("{USAGE}");
                return ExitCode::from(2);
            }
        }
    }
    // No kills at all is a replay through the store held to the reference: `0 of 0`.
    let Some(kills) = kills.filter(|_| !options.chain.as_os_str().is_empty()) else {
        eprintln!("{USAGE}");
        return ExitCode::from(2);
    };
    options.kills = kills;
    match run(&options) {
        Ok(summary) => {
            println!("{}", summary.line());
            ExitCode::SUCCESS
        }
        Err(error) => {
            println!("FAILED: crash-test: {error}");
            ExitCode::FAILURE
        }
    }
}

fn child(args: &[String]) -> ExitCode {
    let mut chain_dir = None;
    let (mut data, mut runtime) = (None, false);
    let mut args = args.iter();
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--runtime" => runtime = true,
            "--data" => data = args.next().map(PathBuf::from),
            path if chain_dir.is_none() => chain_dir = Some(PathBuf::from(path)),
            _ => {
                eprintln!("usage: difftest store crash-child CORPUS/NAME --data DIR [--runtime]");
                return ExitCode::from(2);
            }
        }
    }
    let (Some(chain_dir), Some(data)) = (chain_dir, data) else {
        eprintln!("usage: difftest store crash-child CORPUS/NAME --data DIR [--runtime]");
        return ExitCode::from(2);
    };
    let result = read_chain(&chain_dir).and_then(|chain| {
        let tip = tip_of(&chain);
        if runtime {
            replay_into_node(chain, &data, tip, &mut say)
        } else {
            replay_into_store(&chain, &data, tip, &mut say)
        }
    });
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("crash-child: {error}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kill_points_are_seeded_in_range_one_to_a_stretch_and_never_go_back() {
        let points = kill_points(1, 25, 264);
        assert_eq!(points.len(), 25);
        assert_eq!(points, kill_points(1, 25, 264));
        assert_ne!(points, kill_points(2, 25, 264));
        for (i, point) in points.iter().enumerate() {
            assert!((2..=264).contains(&point.height), "{point:?}");
            assert!(point.permille < 1000);
            // Point i lies in the stretch i of 25 over the 263 heights from 2.
            let lo = 2 + u32::try_from(i * 263 / 25).unwrap();
            let hi = 2 + u32::try_from((i + 1) * 263 / 25).unwrap();
            assert!(
                point.height >= lo && point.height < hi.max(lo + 1),
                "{i}: {point:?}"
            );
        }
        assert!(points.windows(2).all(|w| w[0].height <= w[1].height));
        // More kills than heights share heights; nothing out of range; none, none.
        let crowded = kill_points(7, 40, 11);
        assert_eq!(crowded.len(), 40);
        assert!(crowded.iter().all(|p| (2..=11).contains(&p.height)));
        assert!(kill_points(1, 0, 100).is_empty());
        assert!(kill_points(1, 5, 1).is_empty());
        // The points move with the seed: the shares of the block's time are not all the same.
        assert!(points.iter().any(|p| p.permille != points[0].permille));
    }

    #[test]
    fn a_kill_is_aimed_past_what_is_stored_and_within_the_chain() {
        assert_eq!(aimed_height(50, 10, 264), 50);
        assert_eq!(aimed_height(5, 10, 264), 11);
        assert_eq!(aimed_height(300, 10, 264), 264);
        assert_eq!(aimed_height(2, 1, 264), 2);
        assert_eq!(
            wait_of(500, Some(Duration::from_micros(4000))),
            Duration::from_micros(2000)
        );
        assert_eq!(wait_of(0, None), Duration::ZERO);
        assert!(wait_of(999, None) < Duration::from_millis(2));
    }

    #[test]
    fn at_least_four_fifths_of_the_kills_are_aimed_at_the_write_and_the_order_is_seeded() {
        for (kills, needed, aimed) in [
            (0, 0, 0),
            (1, 1, 1),
            (3, 3, 3),
            (5, 4, 5),
            (10, 8, 9),
            (25, 20, 23),
            (100, 80, 90),
        ] {
            assert_eq!(mid_write_needed(kills), needed, "{kills}");
            let aims = plan_aims(7, kills);
            assert_eq!(aims.len(), kills as usize);
            let write = aims.iter().filter(|a| **a == Aim::Write).count();
            assert_eq!(write, aimed as usize, "{kills}");
            assert!(write >= needed as usize);
        }
        assert_eq!(plan_aims(7, 25), plan_aims(7, 25));
        assert_ne!(plan_aims(7, 25), plan_aims(8, 25));
        // The kills that are not aimed at the write are not all at the end.
        let aims = plan_aims(3, 25);
        assert!(aims[..20].contains(&Aim::Time) || aims[20..].contains(&Aim::Write));
    }

    #[test]
    fn a_kill_is_where_the_store_shows_it_landed() {
        // The store holds the block begun: after the commit, whatever the log holds.
        assert_eq!(classify(41, 41, 0), Window::AfterCommit);
        assert_eq!(classify(41, 41, 7), Window::AfterCommit);
        // It does not, and frames of the block are in the log after its last commit frame: mid-write.
        assert_eq!(classify(40, 41, 1), Window::MidWrite);
        assert_eq!(classify(40, 41, 30), Window::MidWrite);
        // It does not and nothing of it is in the log: before the write.
        assert_eq!(classify(40, 41, 0), Window::BeforeWrite);
        assert_eq!(Window::MidWrite.name(), "mid-write");
    }

    /// A write-ahead log as SQLite lays it out: the header and `frames` of 8-byte pages, each
    /// `(page number, size after the commit or 0)`, with the log's salts and the chain of checksums;
    /// `cut` bytes are taken off the end.
    fn wal(frames: &[(u32, u32)], cut: usize) -> Vec<u8> {
        wal_salted(frames, cut, (0x1111_2222, 0x3333_4444))
    }

    fn wal_salted(frames: &[(u32, u32)], cut: usize, (salt1, salt2): (u32, u32)) -> Vec<u8> {
        let big = true;
        let mut out = Vec::new();
        for word in [0x377f_0683_u32, 3_007_000, 8, 0, salt1, salt2] {
            out.extend_from_slice(&word.to_be_bytes());
        }
        let mut sum = wal_sum(big, &out, (0, 0));
        out.extend_from_slice(&sum.0.to_be_bytes());
        out.extend_from_slice(&sum.1.to_be_bytes());
        for (n, (page, commit)) in frames.iter().enumerate() {
            let mut header = Vec::new();
            header.extend_from_slice(&page.to_be_bytes());
            header.extend_from_slice(&commit.to_be_bytes());
            let data = [u8::try_from(n).unwrap_or(0); 8];
            sum = wal_sum(big, &data, wal_sum(big, &header, sum));
            for word in [salt1, salt2, sum.0, sum.1] {
                header.extend_from_slice(&word.to_be_bytes());
            }
            out.extend_from_slice(&header);
            out.extend_from_slice(&data);
        }
        out.truncate(out.len() - cut);
        out
    }

    #[test]
    fn a_log_is_read_as_committed_frames_and_what_follows_the_last_commit_frame() {
        // Two blocks of two and three frames, committed; a third of two frames that is not.
        let frames = [(1, 0), (2, 5), (3, 0), (4, 0), (5, 6), (6, 0), (7, 0)];
        assert_eq!(
            wal_tail(&wal(&frames, 0)),
            Some(WalTail {
                committed_frames: 5,
                tail_frames: 2
            })
        );
        // The last frame cut in its page: its header carries the log's salts and its checksum fails.
        assert_eq!(
            wal_tail(&wal(&frames, 3)),
            Some(WalTail {
                committed_frames: 5,
                tail_frames: 2
            })
        );
        // The last frame cut to a part of its header.
        assert_eq!(
            wal_tail(&wal(&frames, 8 + 24 - 10)),
            Some(WalTail {
                committed_frames: 5,
                tail_frames: 1
            })
        );
        // Nothing after a commit frame; no frames; a file that is no log.
        assert_eq!(
            wal_tail(&wal(&frames[..5], 0)),
            Some(WalTail {
                committed_frames: 5,
                tail_frames: 0
            })
        );
        assert_eq!(
            wal_tail(&wal(&[], 0)),
            Some(WalTail {
                committed_frames: 0,
                tail_frames: 0
            })
        );
        assert_eq!(wal_tail(b"not a log, and not even long enough"), None);
        // Frames of an earlier generation of the log (other salts) after the valid ones are not a tail.
        let mut stale = wal(&frames[..5], 0);
        stale.extend_from_slice(&wal_salted(&frames[..2], 0, (9, 9))[32..]);
        assert_eq!(
            wal_tail(&stale),
            Some(WalTail {
                committed_frames: 5,
                tail_frames: 0
            })
        );
    }

    #[test]
    fn the_writes_of_each_block_are_counted_between_its_lines_and_the_kill_is_counted_to_one_of_them()
     {
        let log = "\
100 pwrite64(4, \"7\\177\", 32, 0) = 32
100 pwrite64(4, \"x\", 24, 32) = 24
100 pwrite64(4, \"x\", 4096, 56) = 4096
100 write(1, \"begin 2\\n\", 8) = 8
100 pwrite64(4, \"x\", 24, 32) = 24
100 pwrite64(4, \"y\", 4096, 56) = 4096
100 pwrite64(4, \"z\", 24, 4152) = 24
100 write(1, \"done 2 1234\\n\", 13) = 13
100 write(1, \"begin 3\\n\", 8) = 8
100 pwrite64(4, \"7\", 32, 0) = 32
100 pwrite64(4, \"x\", 24, 32) = 24
100 pwrite64(4, \"y\", 4096, 56) = 4096
100 write(1, \"done 3 99\\n\", 11) = 11
";
        let writes = writes_per_block(log);
        assert_eq!(writes.get(&1), Some(&2));
        assert_eq!(writes.get(&2), Some(&3));
        assert_eq!(writes.get(&3), Some(&2));
        // A child that starts after block 1 and is killed in block 3 at the share 0 of its writes: the header of the
        // log, the 3 writes of block 2 and the second write of block 3 (the first frame's header is done).
        assert_eq!(write_kill_count(&writes, 2, 3, 0), 1 + 2);
        // The same on a store that is new: the genesis block's commit (a write) comes first.
        assert_eq!(write_kill_count(&writes, 1, 3, 0), 1 + 2 + 3 + 2);
        // In block 2 itself, at the least share, the second write; at the most, the last one.
        assert_eq!(write_kill_count(&writes, 1, 2, 0), 1 + 2 + 2);
        assert_eq!(write_kill_count(&writes, 1, 2, 999), 1 + 2 + 2);
        // A block of 100 writes: the share moves the kill from the 2nd to the 99th write, never the first or past the last.
        let long: BTreeMap<u32, u32> = [(5, 100)].into_iter().collect();
        for share in 0..1000 {
            let n = write_kill_count(&long, 4, 5, share);
            assert!((1 + 2..=1 + 100).contains(&n), "{share}: {n}");
        }
        assert_eq!(write_kill_count(&long, 4, 5, 0), 3);
    }

    fn reference() -> Reference {
        Reference {
            ids: (1..=5_u8).map(|n| [n; 32]).collect(),
            digests: (1..=5_u8).map(|n| [n + 100; 32]).collect(),
        }
    }

    fn observed(height: u32) -> Observed {
        let reference = reference();
        let at = usize::try_from(height).unwrap();
        Observed {
            height,
            ids: reference.ids[..at].to_vec(),
            digest: reference.digests[at - 1],
        }
    }

    #[test]
    fn a_store_equal_to_the_replay_between_what_was_committed_and_what_was_begun_holds() {
        let reference = reference();
        // Killed while it worked on 4, 3 committed: the tip is 3 or (committed late) 4.
        assert_eq!(compare(&reference, &observed(3), 3, Some(4)), Ok(()));
        assert_eq!(compare(&reference, &observed(4), 3, Some(4)), Ok(()));
        // A child that ended by itself leaves the whole chain.
        assert_eq!(compare(&reference, &observed(5), 5, None), Ok(()));
    }

    #[test]
    fn a_store_that_lost_a_commit_ran_ahead_or_differs_does_not_hold() {
        let reference = reference();
        let text = |result: Result<(), String>| result.unwrap_err();
        assert!(text(compare(&reference, &observed(2), 3, Some(4))).contains("below height 3"));
        assert!(text(compare(&reference, &observed(4), 2, Some(3))).contains("above height 3"));
        assert!(text(compare(&reference, &observed(4), 4, None)).contains("ends at height 4"));
        let mut block = observed(4);
        block.ids[1] = [9; 32];
        assert!(text(compare(&reference, &block, 3, Some(4))).contains("height 2"));
        let mut digest = observed(4);
        digest.digest = [0; 32];
        assert!(text(compare(&reference, &digest, 3, Some(4))).contains("digest"));
        let mut short = observed(4);
        short.ids.pop();
        assert!(text(compare(&reference, &short, 3, Some(4))).contains("holds 3 blocks"));
        let beyond = Observed {
            height: 6,
            ids: Vec::new(),
            digest: [0; 32],
        };
        assert!(text(compare(&reference, &beyond, 1, Some(9))).contains("5 blocks"));
    }

    #[test]
    fn a_childs_lines_are_read_back() {
        for line in [
            Line::Restored(7),
            Line::Begin(8),
            Line::Done(8, Duration::from_micros(1234)),
            Line::Finished(9),
        ] {
            assert_eq!(Line::parse(&line.text()), Some(line));
        }
        assert_eq!(Line::parse("warning: something"), None);
        assert_eq!(Line::parse("begin x"), None);
    }

    /// The chains of `vectors/id` through the store block by block, the store closed and started
    /// again at heights in between, held to the uninterrupted replay at each start: the child and the
    /// comparison, without a kill.
    #[test]
    fn a_stored_chain_is_equal_to_its_replay_at_each_start_of_the_store() {
        let chain =
            read_chain_named(&crate::id_vectors::default_dir(), "tour").expect("the stored chain");
        let reference = reference_of(&chain).expect("the replay");
        let tip = tip_of(&chain);
        let scratch = crate::scratch::ScratchDir::new("store-crash-tour").expect("a directory");
        let data = scratch.path().to_path_buf();
        let mut stored = 1;
        for stop in [3, 3, tip / 2, tip - 1, tip] {
            let mut lines = Vec::new();
            replay_into_store(&chain, &data, stop, &mut |line| lines.push(line)).expect("a run");
            assert_eq!(lines.first(), Some(&Line::Restored(stored)));
            assert_eq!(lines.last(), Some(&Line::Finished(stop)));
            let (seen, _) = observe(&chain, &data).expect("a start");
            assert_eq!(seen.height, stop);
            assert_eq!(compare(&reference, &seen, stop, Some(stop)), Ok(()));
            stored = seen.height;
        }
        assert_eq!(stored, tip);
    }
}
