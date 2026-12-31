//! Slots: whether our validators are active, and the slots they missed with their likely causes.
//!
//! This file also holds what the forger and quorum checks share: our validators, the chain's slot
//! arithmetic, the store window and the finding builder. The store counts time in seconds since
//! the network epoch (the milestones' `epoch`), never the Unix epoch, and the window is bounded by
//! height, the store's indexed column: a store second is converted to Unix milliseconds before
//! any log time is compared with it.

use std::collections::BTreeSet;

use heartwood_crypto::crypto::slots;
use heartwood_kernel::log::Level;

use crate::doctor::DoctorOptions;
use crate::doctor::registry::{CheckId, CheckInput};
use crate::doctor::report::Basis::{Chain, Log};
use crate::doctor::report::Status::{Fail, Pass, Warn};
use crate::doctor::report::{Advice, Basis, Fact, Finding, Id, IdKind, Status, keys};
use crate::doctor::seams::{
    ChainFacts, MissedSlot, RoleState, StoreWindow, StoredBlock, Subject, WindowStart,
};
use crate::doctor::sources::api::ApiValidatorStatus;
use crate::doctor::sources::logs::{LineKind as K, LogWindow};
use crate::doctor::view::{Reason, Source, Unknown, View};
use crate::seams::Role;

/// A check body's answer: its findings, or the source that gave none.
pub(super) type Found = Result<Vec<Finding>, Unknown>;
/// The store window, or the source that gave none.
pub(super) type Stored = Result<StoreWindow, Unknown>;
/// A finding's typed values, by name: its facts and its advice's values.
pub(super) type Values = Vec<(&'static str, Fact)>;

/// The missed slots named one by one, the latest.
const MAX_LISTED: usize = 10;
/// Our slots a window must hold before the missed share counts: 1% of fewer is one slot.
const RATE_SLOTS: usize = 100;
/// The most blocks a window asks the store for: below the store's cap of 5,000 rows, which
/// keeps the oldest rows, with room for the blocks forged while the doctor runs. A longer window
/// is judged on its latest blocks.
pub const MAX_WINDOW_BLOCKS: u32 = 4_900;

/// The findings of one check about one subject.
#[derive(Debug, Clone, Copy)]
pub(super) struct Out {
    id: CheckId,
    subject: Subject,
}

impl Out {
    /// The same check about `subject`.
    pub fn about(self, subject: Subject) -> Out {
        Out { subject, ..self }
    }

    /// A finding whose facts are its advice's values.
    pub fn to(self, status: Status, basis: Basis, key: &'static str, values: Values) -> Finding {
        let mut out = Finding::new(self.id, self.subject, status, basis, Advice::key(key));
        (out.facts, out.advice.values) = (values.clone(), values);
        out
    }

    /// That finding alone.
    pub fn one(self, status: Status, basis: Basis, key: &'static str, values: Values) -> Found {
        Ok(vec![self.to(status, basis, key, values)])
    }
}

/// The findings of a check about the forger: skipped when no forger is on this host, `unknown`
/// when a source the body needs gave nothing.
pub(super) fn about(input: &CheckInput<'_>, body: impl FnOnce(Out) -> Found) -> Vec<Finding> {
    let (id, subject) = (input.id(), Subject::Forger);
    let out = Out { id, subject };
    let answer = match input.view.roles_present() {
        Ok(present) if !present.has(Role::Forger) => {
            return vec![Finding::skipped(out.id, out.subject, keys::SKIPPED_ABSENT)];
        }
        Ok(_) => body(out),
        Err(unknown) => Err(unknown),
    };
    answer.unwrap_or_else(|unknown| match unknown.reason {
        Reason::NoValidators => vec![out.to(Status::Unknown, Log, "no-validators", Vec::new())],
        _ => vec![Finding::unknown(out.id, out.subject, &unknown)],
    })
}

pub(super) use super::process::int;

/// A count and the time of the latest.
pub(super) fn counted(count: usize, at_ms: i64) -> Values {
    vec![("count", int(count)), ("time", Fact::Time(at_ms))]
}

/// A validator's name as the fact `validator`.
pub(super) fn named_as(text: &str) -> (&'static str, Fact) {
    ("validator", name(text))
}

/// A validator as it is written in the log or given with `--validator`: its address, or its
/// registered name.
pub(super) fn validator_id(text: &str) -> Option<Id> {
    Id::new(IdKind::Address, text).or_else(|| Id::new(IdKind::ValidatorName, text))
}

/// A validator as a fact; text that is neither an address nor a name is the word `unnamed`.
pub(super) fn name(text: &str) -> Fact {
    validator_id(text).map_or(Fact::Word("unnamed"), Fact::Id)
}

/// Our validators: their names, and the key ids the forger's signing record holds.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(super) struct Ours {
    /// The names, sorted.
    pub names: Vec<String>,
    /// The signing record's consensus key ids.
    pub keys: Vec<String>,
}

impl Ours {
    /// Whether `block` was signed with one of our keys.
    pub fn holds(&self, block: &StoredBlock) -> bool {
        self.keys.contains(&block.generator_key_id) || self.named(block.name.as_deref())
    }

    /// Whether `username` is one of ours.
    pub fn named(&self, registered_name: Option<&str>) -> bool {
        registered_name.is_some_and(|name| self.names.iter().any(|ours| ours == name))
    }
}

/// Our validators, in this order: the `--validator` names or addresses; the validators of the
/// forger's "Loaded" line since its last start, before the window included, and of its "forged a
/// new block" lines in the window, which hold when the "Loaded" line is no longer read; the signing
/// record's key ids, which hold no name.
pub(super) fn ours(view: &dyn View, options: &DoctorOptions) -> Ours {
    let valid = |name: &String| validator_id(name).is_some();
    let mut names = BTreeSet::new();
    names.extend(options.validators.iter().filter(|n| valid(n)).cloned());
    if let Some(log) = view.log(Role::Forger).ok().filter(|_| names.is_empty()) {
        for event in log.roster.iter().chain(&log.events) {
            match &event.kind {
                K::ValidatorsLoaded { names: ids, .. } => {
                    names.extend(ids.iter().map(|id| id.as_str().to_owned()));
                }
                K::Forged { name, .. } => {
                    names.insert(name.as_str().to_owned());
                }
                _ => {}
            }
        }
    }
    let mut keys = Vec::new();
    if let Ok(Some(record)) = view.signing_record() {
        keys.extend(record.entries.iter().map(|entry| entry.key_id.clone()));
    }
    let names = names.into_iter().collect();
    Ours { names, keys }
}

/// The validator and height of a "forged a new block" line.
pub(super) fn forged(kind: &K) -> Option<(&str, u32)> {
    match kind {
        K::Forged { name, height, .. } => Some((name.as_str(), *height)),
        _ => None,
    }
}

/// The chain definition: the relay's, else the forger's.
pub(super) fn chain(view: &dyn View) -> Result<&ChainFacts, Unknown> {
    view.relay_config()
        .map(|r| &r.chain)
        .or_else(|_| view.forger_config().map(|f| &f.chain))
}

/// A slot's length in milliseconds.
pub(super) fn slot_ms(chain: &ChainFacts) -> i64 {
    i64::from(chain.block_time_s.max(1)).saturating_mul(1_000)
}

/// The slot the Unix time `unix_ms` falls in.
pub(super) fn slot_at(chain: &ChainFacts, unix_ms: i64) -> i64 {
    let since = slots::epoch_time(unix_ms, chain.epoch_ms);
    slots::slot_number(since, u64::from(chain.block_time_s))
}

/// A store timestamp, in seconds since the network epoch, as Unix milliseconds.
pub(super) fn unix_ms(chain: &ChainFacts, epoch_s: u32) -> i64 {
    let since = i64::from(epoch_s).saturating_mul(1_000);
    chain.epoch_ms.saturating_add(since)
}

/// The store from its own tip back by the window's blocks (at most [`MAX_WINDOW_BLOCKS`]), with our
/// validators' missed rows: the store alone, which the relay keeps with its API off, gives the tip
/// in the same read. Every check asks with the same bounds, so the store is read once.
pub(super) fn store(view: &dyn View, ours: &Ours, chain: &ChainFacts) -> Stored {
    let window = view.window();
    let back = window.to_ms.saturating_sub(window.from_ms) / slot_ms(chain);
    let back = u32::try_from(back.saturating_add(1)).unwrap_or(u32::MAX);
    let start = WindowStart::BelowTip(back.min(MAX_WINDOW_BLOCKS));
    view.store_window(&ours.names, start)
}

/// The store's tip, read as [`store`] reads the window, so that the slot checks' read serves it.
pub(crate) fn store_tip(view: &dyn View, options: &DoctorOptions) -> Result<u32, Unknown> {
    let stored = store(view, &ours(view, options), chain(view)?)?;
    stored
        .tip
        .ok_or(Unknown::new(Source::Store, Reason::Missing))
}

/// `slots.active`.
pub fn active(input: &CheckInput<'_>) -> Vec<Finding> {
    about(input, |out| {
        let log = input.view.log(Role::Forger)?;
        log.shows(Level::Info)?;
        let ours = ours(input.view, input.options);
        if ours.names.is_empty() {
            return out.one(Status::Skipped, Log, "no-validators", Vec::new());
        }
        // Only a logged block proves activity. Resolve explicit names against the local
        // relay when the log names addresses, and count a name and its address only once.
        let blocks = log.events.iter().filter_map(|e| forged(&e.kind));
        let signed: BTreeSet<_> = blocks.map(|(name, _)| name).collect();
        let mut unresolved = false;
        let mut active = BTreeSet::new();
        let explicit = !input.options.validators.is_empty();
        for mut name in ours.names {
            let lookup = explicit && Id::new(IdKind::ValidatorName, &name).is_some();
            if lookup && !signed.contains(name.as_str()) {
                let Some(address) = input.view.validator_address(&name) else {
                    unresolved = true;
                    continue;
                };
                name = address;
            }
            if signed.contains(name.as_str()) {
                active.insert(name);
            }
        }
        match active.len() {
            0 if unresolved => out.one(Status::Unknown, Log, "name-unresolved", Vec::new()),
            0 => out.one(Status::Unknown, Log, "no-evidence", Vec::new()),
            n => out.one(Pass, Log, "active", vec![("count", int(n))]),
        }
    })
}

/// `slots.status`: our validators' status on the chain, from the local relay's `/validator`. A
/// validator that is resigned gets no new seat while its forger runs on. It keeps the seat it
/// holds, and forges in it, until the chain replaces it; `/validator` does not say whether it
/// still holds one, so the texts say both.
pub fn status(input: &CheckInput<'_>) -> Vec<Finding> {
    about(input, |out| {
        let ours = ours(input.view, input.options);
        if ours.names.is_empty() {
            return out.one(Status::Skipped, Log, "no-validators", Vec::new());
        }
        let (mut resigned, mut unread) = (Vec::new(), None);
        for name in &ours.names {
            let validator = match input.view.validator_status(name) {
                Ok(validator) => validator,
                Err(unknown) => {
                    unread.get_or_insert(unknown);
                    continue;
                }
            };
            let key = match validator.status {
                ApiValidatorStatus::Active => continue,
                ApiValidatorStatus::ResignedPermanent => "resigned-permanent",
                ApiValidatorStatus::ResignedTemporary if validator.inactivity => {
                    "resigned-inactivity"
                }
                ApiValidatorStatus::ResignedTemporary => "resigned-temporary",
            };
            let mut values = vec![named_as(name)];
            if validator.inactivity {
                values.extend(validator.resigned_at.map(|height| ("height", int(height))));
                let earliest = validator.earliest_revoke.map(int);
                values.push((
                    "earliest_revoke_height",
                    earliest.unwrap_or(Fact::Word("unknown-height")),
                ));
            }
            resigned.push(out.to(Fail, Chain, key, values));
        }
        match (resigned.is_empty(), unread) {
            (false, _) => Ok(resigned),
            (true, Some(unknown)) => Err(unknown),
            (true, None) => out.one(
                Pass,
                Chain,
                "active",
                vec![("count", int(ours.names.len()))],
            ),
        }
    })
}

/// `slots.missed`.
pub fn missed(input: &CheckInput<'_>) -> Vec<Finding> {
    about(input, |out| {
        let view = input.view;
        let ours = ours(view, input.options);
        if ours.names.is_empty() {
            return Err(Unknown::new(Source::ForgerLog, Reason::NoValidators));
        }
        let chain = chain(view)?;
        let store = store(view, &ours, chain)?;
        // The cap keeps the oldest rows: the latest slots, which the rules judge, are cut.
        if store.capped {
            return Err(Unknown::new(Source::Store, Reason::TooLarge));
        }
        let log = view.log(Role::Forger).ok();
        let ours_only = |slot: &&MissedSlot| ours.named(Some(&slot.name));
        let missed: Vec<&MissedSlot> = store.missed.iter().filter(ours_only).collect();
        // Our slots in time order: the missed ones and the blocks our keys signed.
        let mut taken = Vec::new();
        taken.extend(missed.iter().map(|slot| (slot.timestamp, true)));
        let forged = store.blocks.iter().filter(|block| ours.holds(block));
        taken.extend(forged.map(|block| (block.timestamp, false)));
        taken.sort_unstable();
        let round_s =
            i64::from(chain.active_validators).saturating_mul(i64::from(chain.block_time_s));
        let rounds_s = round_s.saturating_mul(5);
        let since = slots::epoch_time(view.now_ms(), chain.epoch_ms).saturating_sub(rounds_s);
        let recent = missed.iter().filter(|m| i64::from(m.timestamp) >= since);
        let recent = recent.count();
        let last_two = taken.len() >= 2 && taken.iter().rev().take(2).all(|(_, gone)| *gone);
        let share = taken.len() >= RATE_SLOTS && missed.len() * 100 >= taken.len();
        let status = match (last_two || recent >= 3, recent > 0 || share) {
            (true, _) => Fail,
            (false, true) => Warn,
            _ => Pass,
        };
        let listed = missed.iter().skip(missed.len().saturating_sub(MAX_LISTED));
        let caused = listed.map(|slot| cause(view, chain, log, slot).to(out, status, chain, slot));
        let mut findings: Vec<Finding> = caused.collect();
        if findings.is_empty() {
            findings.push(out.to(status, Chain, "none", vec![("slots", int(taken.len()))]));
        }
        for finding in &mut findings {
            let percentage = if taken.len() < RATE_SLOTS {
                let values = vec![
                    ("percentage", Fact::Word("not-evaluated")),
                    ("slots", int(taken.len())),
                    ("minimum_slots", int(RATE_SLOTS)),
                ];
                for value in &values {
                    if !finding.facts.iter().any(|(name, _)| *name == value.0) {
                        finding.facts.push(value.clone());
                    }
                }
                values
            } else {
                vec![("percentage", Fact::Word("evaluated"))]
            };
            finding.advice.values.extend(percentage);
        }
        findings.extend(log.and_then(|log| lost(out, &ours, &store, log)));
        Ok(findings)
    })
}

/// A missed slot's cause: its advice key, and the height of the block the forger signed in it.
struct Cause(&'static str, Option<u32>);

impl Cause {
    /// The finding of `slot` missed for this cause.
    fn to(self, out: Out, status: Status, chain: &ChainFacts, slot: &MissedSlot) -> Finding {
        let at = Fact::Time(unix_ms(chain, slot.timestamp));
        let mut values = vec![("time", at), named_as(&slot.name)];
        values.extend(self.1.map(|height| ("height", int(height))));
        out.to(status, Chain, self.0, values)
    }
}

/// The likely cause of a missed slot: the forger's own line inside the slot's seconds, else
/// whether it ran then.
fn cause(view: &dyn View, chain: &ChainFacts, log: Option<&LogWindow>, slot: &MissedSlot) -> Cause {
    let Some(log) = log else {
        return Cause("cause-unread", None);
    };
    let from = unix_ms(chain, slot.timestamp);
    let to = from.saturating_add(slot_ms(chain));
    let inside = log.events.iter().filter(|e| (from..to).contains(&e.at_ms));
    let ranked = inside.filter_map(|event| match &event.kind {
        K::Forged { .. } => Some((0, "cause-not-on-chain", forged(&event.kind).map(|f| f.1))),
        K::QuorumRefused => Some((1, "cause-quorum", None)),
        K::WillNotSign { .. } => Some((2, "cause-late", None)),
        K::ForgerStarted | K::ForgerManagerStarted => Some((3, "cause-not-running", None)),
        _ => None,
    });
    if let Some((_, key, height)) = ranked.min_by_key(|(rank, ..)| *rank) {
        return Cause(key, height);
    }
    // No line: not running when it has stopped since before the slot, or started inside it.
    let process = view.process(Role::Forger).ok();
    let started = process.and_then(|facts| facts.supervisor.as_ref()?.started_at_ms);
    let stopped = process.is_some_and(|facts| {
        matches!(facts.state, RoleState::Stopped | RoleState::Errored)
            && log.covered.last_ms.is_none_or(|last| last < from)
    });
    match stopped || started.is_some_and(|at| (from..=to).contains(&at)) {
        true => Cause("cause-not-running", None),
        false => Cause("cause-none", None),
    }
}

/// The blocks the forger logged as forged whose height the chain holds with another generator,
/// or not at all: a forger signing outside its slot, or blocks the network refused. One is a
/// warn, two or more a fail. The chain only fails to hold them, which is true of every height
/// this forger did not sign, so the finding rests on the log lines alone.
fn lost(out: Out, ours: &Ours, store: &StoreWindow, log: &LogWindow) -> Option<Finding> {
    let heights = store.blocks.iter().map(|block| block.height);
    let (low, high) = (heights.clone().min()?, heights.max()?);
    let blocks = &store.blocks;
    let held = |height: &u32| blocks.iter().any(|b| b.height == *height && ours.holds(b));
    let mut lost = Vec::new();
    for (name, height) in log.events.iter().filter_map(|event| forged(&event.kind)) {
        if ours.named(Some(name)) && (low..=high).contains(&height) && !held(&height) {
            lost.push(height);
        }
    }
    let status = if lost.len() > 1 { Fail } else { Warn };
    let values = vec![("count", int(lost.len())), ("height", int(*lost.last()?))];
    Some(out.to(status, Log, "not-on-chain", values))
}
