//! The generator and the world of the property P-F4 (honest non-contradiction): a seed gives a run
//! of plain events, and the run is played against three relays at different tips by honest
//! forgers whose every decision goes through the forger crate's own record store and rule
//! functions (`ValidatorRecords`, `restart::restart_check`, `view_is_consistent`,
//! `forge_decision`, `would_contradict`, `confirm_record`), in the order of the slot loop's
//! signing step.
//!
//! Everything here is plain values: a relay's answer is a tip height, a latest-own-block height
//! and an expected prevoted height, which may be false in any way the generator draws (low, high,
//! zero, above the tip), and a block is an id and a byte string the generator mints. No signature,
//! key or header byte is made, read or changed; the crash is the process dropping its store and
//! opening the directory again.
//!
//! The rules the property is about can each be taken out ([`Rules`]); the non-vacuity half runs
//! the same events with one rule out and counts the contradictions the predicate finds.

#![allow(
    dead_code,
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing,
    clippy::too_many_lines,
    clippy::missing_panics_doc,
    clippy::unwrap_used,
    clippy::expect_used
)]

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use heartwood_crypto::blocks::BlockId;
use heartwood_finality::{Contradiction, HeaderVotes, contradicting};
use heartwood_forger::first_start;
use heartwood_forger::restart::{self, ChainFacts, RestartRefusal, Skip};
use heartwood_forger::seams::Signed;
use heartwood_forger::signing_record::Decision;
use heartwood_forger::signing_record_by_validator::{
    SigningRecordByValidator, ValidatorRecords, record_path,
};
use heartwood_primitives::{Address, ChainIdentity, Hrp, KeyId};

/// The relays a forger follows (the most it dials).
pub const RELAYS: usize = 3;

/// A small deterministic generator (SplitMix64): every run of a property is drawn from one seed.
#[derive(Debug, Clone)]
pub struct Rng(pub u64);

impl Rng {
    pub fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    pub fn below(&mut self, n: u32) -> u32 {
        match n {
            0 => 0,
            n => u32::try_from(self.next() % u64::from(n)).unwrap_or(0),
        }
    }

    /// True with probability `permille` in a thousand.
    pub fn chance(&mut self, permille: u32) -> bool {
        self.below(1000) < permille
    }
}

/// The seed of case number `case` of the run whose base seed is `base`: the cases of a run are
/// numbered and each has its own seed, so that runs over other ranges of numbers add up.
pub fn case_seed(base: u64, case: u64) -> u64 {
    let mut r = Rng(base ^ case.wrapping_mul(0xD6E8_FEB8_6659_FD93));
    r.next()
}

/// What a relay says about the validator's latest block on its chain.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Own {
    /// What its chain holds.
    True,
    /// Zero: it hides the validator's blocks.
    Zero,
    /// The truth and this many more: it shows a block the validator never had on that chain.
    Above(u32),
}

/// What a relay says the expected prevoted height is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum View {
    /// The relay's own value (never decreasing along its chain, falling when it moves to another
    /// branch).
    Honest,
    /// This many below the recorded one (a lagging or resynced relay), down to zero.
    BelowRecord(u32),
    /// A plain number.
    Fixed(u32),
    /// The height of the block about to be signed and this many more: not a view of its parent.
    AtHeight(u32),
    /// The relay gives no view.
    None,
}

/// What happens to the block of an attempt that signs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Post {
    /// The relay takes it onto its chain.
    Taken,
    /// It is sent and never reaches a chain.
    Lost,
    /// The process stops after the signature and before the record is written: the block never
    /// leaves and the record is as it was.
    CrashBeforeRecord,
    /// The process stops after the record is written and before the block is sent.
    CrashAfterRecord,
    /// The block is sent, and then the process stops: the record is on disk as written.
    CrashAfterSend,
}

/// One step of a run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Event {
    /// Other validators add blocks to a relay's chain.
    Grow { relay: usize, by: u32 },
    /// A relay leaves its branch: it drops `back` heights and builds `grow` new ones.
    Reorg { relay: usize, back: u32, grow: u32 },
    /// A relay takes the branch of another relay.
    Adopt { relay: usize, from: usize },
    /// The forger tries the slot of the validator `validator`, through the relay `relay`
    /// (`advance` slots after the last attempt, none for a retry of the same slot).
    Attempt {
        relay: usize,
        validator: usize,
        advance: u32,
        view: View,
        own: Own,
        post: Post,
    },
    /// The forger is stopped and started again (the relay reports synced).
    Restart,
    /// The operator confirms the record of `validator` after a refusal, with values that cover
    /// every block it signed, and starts the forger again.
    Confirm { relay: usize, validator: usize },
    /// The record file of `validator` is lost (the disk, the operator's mistake), and the forger
    /// is started again. The operator starts it without the first-start flag for a validator that
    /// has signed before (the runbook's rule), so the restart rule must stop that validator.
    LoseRecord { validator: usize },
}

/// A run: the validators this forger holds, and the events.
#[derive(Debug, Clone)]
pub struct Run {
    pub validators: usize,
    pub events: Vec<Event>,
}

/// How adversarial the generator is: per mille chances of the kinds of events.
#[derive(Debug, Clone, Copy)]
struct Profile {
    grow: u32,
    reorg: u32,
    adopt: u32,
    restart: u32,
    confirm: u32,
    lose: u32,
    bad_view: u32,
    bad_own: u32,
    crash: u32,
    lost: u32,
    retry: u32,
}

const PROFILES: [Profile; 4] = [
    // calm: honest relays, few faults
    Profile {
        grow: 300,
        reorg: 20,
        adopt: 30,
        restart: 30,
        confirm: 20,
        lose: 15,
        bad_view: 60,
        bad_own: 20,
        crash: 40,
        lost: 40,
        retry: 60,
    },
    // reorganisations and failovers between relays at different tips
    Profile {
        grow: 250,
        reorg: 150,
        adopt: 100,
        restart: 40,
        confirm: 40,
        lose: 15,
        bad_view: 100,
        bad_own: 40,
        crash: 60,
        lost: 80,
        retry: 60,
    },
    // adversarial views and latest-block answers
    Profile {
        grow: 250,
        reorg: 60,
        adopt: 60,
        restart: 40,
        confirm: 80,
        lose: 25,
        bad_view: 450,
        bad_own: 250,
        crash: 60,
        lost: 60,
        retry: 60,
    },
    // crashes and restarts at every point, lost posts
    Profile {
        grow: 250,
        reorg: 60,
        adopt: 60,
        restart: 200,
        confirm: 60,
        lose: 30,
        bad_view: 120,
        bad_own: 60,
        crash: 400,
        lost: 200,
        retry: 200,
    },
];

/// The run the seed gives.
pub fn generate(seed: u64) -> Run {
    let mut r = Rng(seed);
    let profile = PROFILES[r.below(4) as usize];
    let validators = 1 + r.below(3) as usize;
    let steps = 6 + r.below(60);
    let mut events = Vec::new();
    for _ in 0..steps {
        let relay = r.below(RELAYS as u32) as usize;
        let roll = r.below(1000);
        let mut edge = 0u32;
        let mut hit = |share: u32| {
            edge += share;
            roll < edge
        };
        let event = if hit(profile.grow) {
            Event::Grow {
                relay,
                by: 1 + r.below(4),
            }
        } else if hit(profile.reorg) {
            Event::Reorg {
                relay,
                back: r.below(12),
                grow: r.below(8),
            }
        } else if hit(profile.adopt) {
            Event::Adopt {
                relay,
                from: r.below(RELAYS as u32) as usize,
            }
        } else if hit(profile.restart) {
            Event::Restart
        } else if hit(profile.confirm) {
            Event::Confirm {
                relay,
                validator: r.below(validators as u32) as usize,
            }
        } else if hit(profile.lose) {
            Event::LoseRecord {
                validator: r.below(validators as u32) as usize,
            }
        } else {
            let view = if r.chance(profile.bad_view) {
                match r.below(5) {
                    0 => View::BelowRecord(1 + r.below(6)),
                    1 => View::Fixed(r.below(80)),
                    2 => View::AtHeight(r.below(3)),
                    3 => View::None,
                    _ => View::BelowRecord(0),
                }
            } else {
                View::Honest
            };
            let own = if r.chance(profile.bad_own) {
                match r.below(3) {
                    0 => Own::Zero,
                    _ => Own::Above(1 + r.below(5)),
                }
            } else {
                Own::True
            };
            let post = if r.chance(profile.crash) {
                match r.below(3) {
                    0 => Post::CrashBeforeRecord,
                    1 => Post::CrashAfterRecord,
                    _ => Post::CrashAfterSend,
                }
            } else if r.chance(profile.lost) {
                Post::Lost
            } else {
                Post::Taken
            };
            let advance = if r.chance(profile.retry) {
                0
            } else {
                1 + r.below(3)
            };
            Event::Attempt {
                relay,
                validator: r.below(validators as u32) as usize,
                advance,
                view,
                own,
                post,
            }
        };
        events.push(event);
    }
    Run { validators, events }
}

/// A relay's chain as it shows it to the forger.
#[derive(Debug, Clone)]
struct Branch {
    tip: u32,
    /// For each validator, the heights of its blocks on this chain, increasing.
    mine: Vec<Vec<u32>>,
    /// The expected prevoted height the relay computes: at most the tip.
    mhp: u32,
    /// How far behind the tip the relay's finality runs.
    lag: u32,
}

impl Branch {
    fn latest(&self, validator: usize) -> u32 {
        self.mine[validator].last().copied().unwrap_or(0)
    }

    fn grow(&mut self, by: u32) {
        self.tip += by;
        self.mhp = self
            .mhp
            .max(self.tip.saturating_sub(self.lag))
            .min(self.tip);
    }
}

/// The rules of the property: all on is the honest forger. Each can be taken out for the
/// non-vacuity half.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rules {
    /// The record is written and synced before the block leaves (the block of a crash after the
    /// send is lost to the record when this is off: the file is as it was before the write).
    pub record_before_send: bool,
    /// The refusal of a view below the recorded prevoted height (the skip of `forge_decision`).
    pub view_guard: bool,
    /// The previous forged height is the larger of the record's bound and the relay's latest
    /// block; off, it is the relay's word alone.
    pub live_prev: bool,
    /// The contradiction predicate run on the candidate and the record before signing.
    pub final_check: bool,
    /// The restart rule: a validator with no record, or one older than the chain, does not forge
    /// until the operator confirms it (`restart::restart_check`); off, such a validator forges
    /// from what the relay says alone.
    pub restart_rule: bool,
}

impl Rules {
    pub const HONEST: Rules = Rules {
        record_before_send: true,
        view_guard: true,
        live_prev: true,
        final_check: true,
        restart_rule: true,
    };
}

/// A header a forger signed, with its validator's index and the run's order.
#[derive(Debug, Clone, Copy)]
pub struct Header {
    pub validator: usize,
    pub votes: HeaderVotes,
}

/// What one run did.
#[derive(Debug, Default, Clone)]
pub struct Outcome {
    /// Every block signed, in order, by validator.
    pub signed: Vec<Header>,
    pub forged: u32,
    pub resent: u32,
    pub skipped_prev: u32,
    pub skipped_view: u32,
    pub refused_view_height: u32,
    pub no_view: u32,
    pub refused_restart: u32,
    pub refused_slot: u32,
    pub crashes: u32,
    pub restarts: u32,
    pub confirms: u32,
    pub reorgs: u32,
    pub failovers: u32,
    pub lost_posts: u32,
    /// Record files lost (a file that existed).
    pub lost_records: u32,
    /// Attempts refused because the validator has no record.
    pub refused_missing: u32,
    /// A block the check of the pre-signing step refused as a contradiction (never with the
    /// rules all on: the earlier steps leave nothing for it).
    pub contradiction_refused: u32,
}

/// The directory a case writes its records under: `PF4_DIR` when set, else `/dev/shm`, else the
/// temporary directory (a write syncs, and the property writes a record for most steps).
pub fn scratch_base() -> PathBuf {
    if let Some(dir) = std::env::var_os("PF4_DIR") {
        return PathBuf::from(dir);
    }
    let shm = PathBuf::from("/dev/shm");
    if shm.is_dir() {
        return shm;
    }
    std::env::temp_dir()
}

fn chain() -> ChainIdentity {
    ChainIdentity {
        chain_id: 7,
        genesis_hash: [3; 32],
        hrp: Hrp::Tice,
    }
}

fn address(index: usize) -> Address {
    Address::from_bytes([u8::try_from(index + 1).unwrap(); 32])
}

/// The forger of a run: the store, the world of the three relays and the ledger of what was
/// signed.
struct World<'a> {
    dir: PathBuf,
    rules: Rules,
    run: &'a Run,
    seed: u64,
    records: Option<ValidatorRecords>,
    relays: Vec<Branch>,
    slot: i64,
    last: Option<(usize, i64)>,
    last_relay: Option<usize>,
    /// The block a crash after the record left to the retry of the slot.
    mint: u64,
    /// The record's file before the last write, per validator, for the crash of a record that is
    /// written after the send.
    before_write: BTreeMap<usize, Option<Vec<u8>>>,
    /// The highest height and prevoted height each validator ever signed.
    covered: Vec<(u32, u32)>,
    /// A validator whose attempt was refused by the restart rule and waits for a confirmation.
    waiting: Vec<bool>,
    /// Whether a record of the validator was ever written: the operator gives the first-start
    /// flag to a validator that never signed, and never to one that did.
    ever_signed: Vec<bool>,
    out: Outcome,
}

/// Play `run` with `rules`. The records are kept under a directory of their own below `base`,
/// removed when the run ends.
pub fn play(run: &Run, rules: Rules, seed: u64, base: &Path, tag: &str) -> Outcome {
    let dir = base.join(format!("pf4-{}-{tag}-{seed:016x}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("a scratch directory");
    let mut world = World {
        dir: dir.clone(),
        rules,
        run,
        seed,
        records: None,
        relays: vec![
            Branch {
                tip: 0,
                mine: vec![Vec::new(); run.validators],
                mhp: 0,
                lag: 3,
            };
            RELAYS
        ],
        slot: 0,
        last: None,
        last_relay: None,
        mint: 0,
        before_write: BTreeMap::new(),
        covered: vec![(0, 0); run.validators],
        waiting: vec![false; run.validators],
        ever_signed: vec![false; run.validators],
        out: Outcome::default(),
    };
    for (index, relay) in world.relays.iter_mut().enumerate() {
        relay.lag = 2 + u32::try_from(index).unwrap() * 3;
    }
    world.start();
    for event in &run.events {
        world.step(*event);
    }
    drop(world.records.take());
    let _ = std::fs::remove_dir_all(&dir);
    world.out
}

impl World<'_> {
    fn start(&mut self) {
        self.records = Some(ValidatorRecords::open(&self.dir, &chain()).expect("the records open"));
        self.out.restarts += 1;
    }

    fn crash(&mut self) {
        self.records = None;
        self.out.crashes += 1;
        self.start();
    }

    fn step(&mut self, event: Event) {
        match event {
            Event::Grow { relay, by } => self.relays[relay].grow(by),
            Event::Reorg { relay, back, grow } => {
                let branch = &mut self.relays[relay];
                let fork = branch.tip.saturating_sub(back);
                for mine in &mut branch.mine {
                    mine.retain(|height| *height <= fork);
                }
                branch.tip = fork;
                branch.mhp = branch.mhp.min(fork);
                branch.grow(grow);
                self.out.reorgs += 1;
            }
            Event::Adopt { relay, from } => {
                if relay != from {
                    self.relays[relay] = self.relays[from].clone();
                    self.out.reorgs += 1;
                }
            }
            Event::Restart => {
                self.records = None;
                self.start();
            }
            Event::Confirm { relay, validator } => self.confirm(relay, validator),
            Event::LoseRecord { validator } => {
                self.records = None;
                let path = record_path(&self.dir, &address(validator));
                if std::fs::remove_file(&path).is_ok() {
                    self.out.lost_records += 1;
                }
                self.before_write.remove(&validator);
                self.start();
            }
            Event::Attempt {
                relay,
                validator,
                advance,
                view,
                own,
                post,
            } => self.attempt(relay, validator, advance, (view, own), post),
        }
    }

    /// The operator's confirmation: the facts are the relay's, the values the operator supplies
    /// cover every block the validator signed (the runbook's rule). The forger is stopped while
    /// the record is rewritten.
    fn confirm(&mut self, relay: usize, validator: usize) {
        if !self.waiting[validator] {
            return;
        }
        self.records = None;
        let mut records = ValidatorRecords::open(&self.dir, &chain()).expect("the records open");
        let branch = &self.relays[relay];
        let facts = ChainFacts {
            own_latest: branch.latest(validator),
            tip: branch.tip,
            expected_mhp: branch.mhp,
        };
        let (height, prevoted) = self.covered[validator];
        let held = records.get(&address(validator)).cloned();
        if let Ok(confirmed) =
            restart::confirm_record(held.as_ref(), facts, Some(height), Some(prevoted))
        {
            records
                .record(confirmed)
                .expect("the confirmed record is written");
            self.waiting[validator] = false;
            self.out.confirms += 1;
        }
        self.records = Some(records);
        self.out.restarts += 1;
    }

    fn view_of(&self, relay: usize, validator: usize, height: u32, view: View) -> Option<u32> {
        let branch = &self.relays[relay];
        let recorded = self
            .records
            .as_ref()
            .and_then(|records| records.get(&address(validator)))
            .map_or(0, |record| record.max_height_prevoted);
        match view {
            View::Honest => Some(branch.mhp),
            View::BelowRecord(by) => Some(recorded.saturating_sub(by)),
            View::Fixed(value) => Some(value),
            View::AtHeight(more) => Some(height + more),
            View::None => None,
        }
    }

    fn attempt(
        &mut self,
        relay: usize,
        validator: usize,
        advance: u32,
        (view, own): (View, Own),
        post: Post,
    ) {
        // A retry is the same slot of the same validator, if there was one.
        let validator = match (advance, self.last) {
            (0, Some((last, _))) => last,
            _ => validator,
        };
        match (advance, self.last) {
            (0, Some((_, slot))) => self.slot = slot,
            _ => self.slot += i64::from(advance.max(1)),
        }
        self.last = Some((validator, self.slot));
        if self.last_relay.is_some_and(|last| last != relay) {
            self.out.failovers += 1;
        }
        self.last_relay = Some(relay);
        let branch = &self.relays[relay];
        let height = branch.tip + 1;
        let own_latest = match own {
            Own::True => branch.latest(validator),
            Own::Zero => 0,
            Own::Above(more) => branch.latest(validator) + more,
        };
        let view_mhp = self.view_of(relay, validator, height, view);
        let who = address(validator);
        let rules = self.rules;
        let slot = self.slot;
        let mut records = self.records.take().expect("the forger runs");
        let snapshot = file_of(&self.dir, &who);
        let step = sign(
            &mut records,
            &chain(),
            who,
            rules,
            Inputs {
                slot,
                own_latest,
                height,
                view_mhp,
                first_start: !self.ever_signed[validator],
            },
            || {
                self.mint += 1;
                mint_block(self.seed, self.mint)
            },
        );
        self.records = Some(records);
        match step {
            Step::Signed(_, votes) => {
                self.before_write.insert(validator, snapshot);
                self.out.forged += 1;
                if post != Post::CrashBeforeRecord {
                    self.ever_signed[validator] = true;
                    let covered = &mut self.covered[validator];
                    covered.0 = covered.0.max(votes.height);
                    covered.1 = covered.1.max(votes.max_height_prevoted);
                }
                match post {
                    Post::CrashBeforeRecord => {
                        // Nothing left the forger: undo the write and the block with it.
                        self.out.forged -= 1;
                        self.restore(validator);
                        self.crash();
                    }
                    Post::CrashAfterRecord => {
                        self.out.signed.push(Header { validator, votes });
                        self.crash();
                    }
                    Post::CrashAfterSend => {
                        self.out.signed.push(Header { validator, votes });
                        // The block reaches the relay's chain in half the cases.
                        if self.mint.is_multiple_of(2) {
                            self.deliver(relay, validator, votes.height);
                        }
                        if !self.rules.record_before_send {
                            self.restore(validator);
                        }
                        self.crash();
                    }
                    Post::Lost => {
                        self.out.lost_posts += 1;
                        self.out.signed.push(Header { validator, votes });
                    }
                    Post::Taken => {
                        self.out.signed.push(Header { validator, votes });
                        self.deliver(relay, validator, votes.height);
                    }
                }
            }
            Step::Resent(_) => self.out.resent += 1,
            Step::Skipped(Skip::PreviousForgedNotBelowHeight { .. }) => self.out.skipped_prev += 1,
            Step::Skipped(Skip::PrevotedDecreased { .. }) => self.out.skipped_view += 1,
            Step::ViewNotBelowHeight => self.out.refused_view_height += 1,
            Step::NoView => self.out.no_view += 1,
            Step::Restart(refusal) => {
                self.out.refused_restart += 1;
                match refusal {
                    RestartRefusal::BelowChain { .. } => self.waiting[validator] = true,
                    RestartRefusal::Missing { .. } => self.out.refused_missing += 1,
                    // The model's relays never show more blocks than its clock allows.
                    RestartRefusal::FarAboveRecord { .. } => {}
                }
            }
            Step::Slot => self.out.refused_slot += 1,
            Step::Contradiction(_) => self.out.contradiction_refused += 1,
        }
    }

    /// The relay takes the block onto its chain.
    fn deliver(&mut self, relay: usize, validator: usize, height: u32) {
        let branch = &mut self.relays[relay];
        if height == branch.tip + 1 {
            branch.tip = height;
            branch.mine[validator].push(height);
            branch.mhp = branch
                .mhp
                .max(branch.tip.saturating_sub(branch.lag))
                .min(branch.tip);
        }
    }

    /// Put the record file of `validator` back as it was before the last write.
    fn restore(&mut self, validator: usize) {
        let path = record_path(&self.dir, &address(validator));
        match self.before_write.get(&validator).cloned().flatten() {
            Some(bytes) => std::fs::write(&path, bytes).expect("the earlier record is put back"),
            None => {
                let _ = std::fs::remove_file(&path);
            }
        }
    }
}

fn file_of(dir: &Path, validator: &Address) -> Option<Vec<u8>> {
    std::fs::read(record_path(dir, validator)).ok()
}

/// The block id and bytes of the `n`th block of a run: plain values that differ for every block.
pub fn mint_block(seed: u64, n: u64) -> (BlockId, Vec<u8>) {
    let mut id = [0u8; 32];
    id[..8].copy_from_slice(&seed.to_be_bytes());
    id[8..16].copy_from_slice(&n.to_be_bytes());
    id[16..].fill(0x5A);
    (BlockId::from_bytes(id), id.to_vec())
}

/// What the signing step is given.
#[derive(Debug, Clone, Copy)]
pub struct Inputs {
    pub slot: i64,
    pub own_latest: u32,
    pub height: u32,
    pub view_mhp: Option<u32>,
    /// The forger was started with the first-start flag for this validator.
    pub first_start: bool,
}

/// How a signing step ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Step {
    Signed(Signed, HeaderVotes),
    Resent(Signed),
    Skipped(Skip),
    ViewNotBelowHeight,
    /// The relay gives no finality view: from the lift the forger does not forge.
    NoView,
    Restart(RestartRefusal),
    Slot,
    Contradiction(Contradiction),
}

/// The signing step of the forger's slot loop for `validator`, in the order it takes them: the
/// restart rule, the slot's decision, the check of the relay's view, the live previous forged
/// height and the skip, the pre-signing check, and the record before the block leaves. Each step
/// is the forger crate's own function or store; `rules` takes one out (with the record kept and
/// every other rule on, a rule out is caught by the one after it: the property's non-vacuity half
/// takes out the rule and the ones that would catch it).
pub fn sign(
    records: &mut ValidatorRecords,
    chain: &ChainIdentity,
    validator: Address,
    rules: Rules,
    inputs: Inputs,
    mint: impl FnOnce() -> (BlockId, Vec<u8>),
) -> Step {
    // From the lift a forger with no view signs nothing (the service ends the attempt before the
    // record's rules).
    let Some(view) = inputs.view_mhp else {
        return Step::NoView;
    };
    let own_latest = inputs.own_latest.max(records.seen_above(&validator));
    let fresh = inputs.first_start
        && records.get(&validator).is_none()
        && first_start::fresh_start(own_latest, records.earlier_layout_present());
    let verdict = match fresh || !rules.restart_rule {
        true => Ok(()),
        false => restart::restart_check(
            records.get(&validator),
            own_latest,
            records.earlier_layout_present(),
        ),
    };
    if let Err(refusal) = verdict {
        if let RestartRefusal::BelowChain { own_latest, .. } = refusal {
            records.note_above(&validator, own_latest);
        }
        return Step::Restart(refusal);
    }
    match records.decide(&validator, inputs.slot, inputs.slot) {
        Decision::OutOfWindow { .. } | Decision::Refuse { .. } => return Step::Slot,
        Decision::Resend(signed) => return Step::Resent(signed),
        Decision::SignNew => {}
    }
    let held = records.get(&validator).cloned();
    if !restart::view_is_consistent(inputs.height, view) {
        return Step::ViewNotBelowHeight;
    }
    let (prev, prevoted) = if rules.live_prev && rules.view_guard {
        match restart::forge_decision(held.as_ref(), own_latest, inputs.height, view) {
            Ok(decided) => (decided.prev, decided.prevoted),
            Err(skip) => return Step::Skipped(skip),
        }
    } else {
        // A rule is out: the same two skips by hand, without the one that is out. The skip of a
        // previous forged height that is not below the height stays (rule 1 refuses the block
        // otherwise, so no block that carries such a height is a block a chain takes).
        let prev = match rules.live_prev {
            true => restart::live_prev(held.as_ref(), own_latest),
            false => own_latest,
        };
        if prev >= inputs.height {
            return Step::Skipped(Skip::PreviousForgedNotBelowHeight {
                prev,
                height: inputs.height,
            });
        }
        let low = held
            .as_ref()
            .filter(|record| rules.view_guard && view < record.max_height_prevoted);
        if let Some(record) = low {
            return Step::Skipped(Skip::PrevotedDecreased {
                view,
                recorded: record.max_height_prevoted,
            });
        }
        (prev, view)
    };
    let (id, bytes) = mint();
    let candidate = HeaderVotes {
        height: inputs.height,
        producer: validator,
        max_height_previously_forged: prev,
        max_height_prevoted: prevoted,
        block_id: id,
    };
    if rules.final_check
        && let Some(found) = restart::would_contradict(held.as_ref(), &candidate)
    {
        return Step::Contradiction(found);
    }
    let signed = Signed {
        height: inputs.height,
        slot: inputs.slot,
        id,
        bytes,
    };
    let record = SigningRecordByValidator {
        chain_id: chain.chain_id,
        genesis_hash: chain.genesis_hash,
        validator,
        key_id: KeyId([0x10; 32]),
        last: signed.clone(),
        max_height_previously_forged: prev,
        max_height_prevoted: prevoted,
        confirmed_at: None,
    };
    records
        .record(record)
        .expect("the record is written before the block leaves");
    Step::Signed(signed, candidate)
}

/// The independent statement of section 8: whether the two headers contradict. Written from the
/// text of `docs/finality.md`, not from the crate's predicate.
pub fn contradict_by_the_text(x: &HeaderVotes, y: &HeaderVotes) -> bool {
    if x.block_id == y.block_id || x.producer != y.producer {
        return false;
    }
    let key = |v: &HeaderVotes| {
        (
            v.max_height_previously_forged,
            v.max_height_prevoted,
            v.height,
            *v.block_id.as_bytes(),
        )
    };
    let (a, b) = if key(x) <= key(y) { (x, y) } else { (y, x) };
    (a.max_height_prevoted == b.max_height_prevoted && b.height <= a.height)
        || b.max_height_previously_forged < a.height
        || b.max_height_prevoted < a.max_height_prevoted
}

/// Every pair of the headers one validator signed, the crate's predicate and the text's
/// statement side by side: the pairs that contradict, as (earlier index, later index) pairs.
pub fn contradicting_pairs(signed: &[Header]) -> Vec<(usize, usize, Option<Contradiction>)> {
    let mut found = Vec::new();
    for (i, a) in signed.iter().enumerate() {
        for (j, b) in signed.iter().enumerate().skip(i + 1) {
            if a.validator != b.validator {
                continue;
            }
            let by_crate = contradicting(&a.votes, &b.votes);
            let by_text = contradict_by_the_text(&a.votes, &b.votes);
            assert_eq!(
                by_crate.is_some(),
                by_text,
                "the predicate and the text of section 8 differ on {:?} and {:?}",
                a.votes,
                b.votes
            );
            if by_crate.is_some() {
                found.push((i, j, by_crate));
            }
        }
    }
    found
}
