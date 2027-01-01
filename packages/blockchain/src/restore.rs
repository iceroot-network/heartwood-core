//! A node's start: the first start from the genesis block, the boot checks, the state read back
//! from the store's records, or replayed from the genesis block.
//!
//! The checks, in order: every name list version a milestone entry names loads from this build
//! (a damaged build is refused before the store is opened); the genesis bytes are the pinned block; the store passes its own checks
//! (a chain without gaps, rows that belong together); the store's identity is this chain's; on every
//! chain, a store that holds blocks holds an applied milestone entry at height 1 and it is the
//! configured one (a changed first entry and a store without one are refused before the
//! enforcement key is read from the configuration, and before any replay); block 1 is the pinned
//! genesis. Then:
//!
//! - an empty store: the state is the genesis block's, written in one chunk with the identity;
//! - state records that import (indexes, conservation, the digest of the tip, and from the lift of
//!   a chain with the finality fields key the tally the tip's record holds) and name the stored
//!   tip: the state is read back, the applied milestone entries are checked against the
//!   configuration, a store whose tip is the genesis block is refused when a validator record's
//!   tail holds a penalty (with its pairs), and the undo records of the last blocks are put back in
//!   the journal; an undo
//!   record that names a stored block and does not read is a reason to replay, never a journal
//!   that ends there without a word;
//! - no state records (after `state clear` or `snapshot rollback`), or records that do not import:
//!   the state is replayed from the genesis block over the stored blocks, in chunks, and the
//!   tables the blocks determine are written again, the applied milestone entries with them (on a
//!   chain that enforces finality the stored entries, compared first, stay);
//! - a chain that enforces finality (`finality.rulesFrom`) starts from its records like any other:
//!   the chain record's rules part and the tails of the validator and key-index records give the
//!   rules state back, and the digest check is the equality check (the stored digest covers the
//!   finality-rules section); its applied milestone entries are checked against the configuration
//!   before the records are read, so that a changed entry is refused and never adopted by a replay.
//!   The recovery commands keep the entries at or below the tip they leave, so the check is made
//!   after them too. A store below the persisted finality anchor is judged after the restore
//!   ([`crate::finality_anchor`]).
//!
//! A replay re-applies every stored block through the state machine (the transactions' signatures
//! and the rewards included) and checks again that each row decodes to its id and that the body
//! matches the header. It does not verify the block witnesses again: they were verified before the
//! blocks were stored.

use std::sync::mpsc::{RecvTimeoutError, Sender, channel};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread::JoinHandle;
use std::time::Duration;

use heartwood_crypto::Params;
use heartwood_crypto::blocks::{BlockHeader, BlockId, header_id};
use heartwood_crypto::transactions::Transaction;
use heartwood_crypto::transactions::types::Operation;
use heartwood_database::{
    ChainMeta, ChainRead, Database, Reader, Settings, StoredBlock, StoredState,
};
use heartwood_kernel::clock::{Clock, SystemClock};
use heartwood_state::State;
use heartwood_state::finality::PenaltyBook;
use heartwood_state::persist::{
    LayerRecords, PersistError, RECORD_FORMAT, StateRecords, StoreForms, decode_block_undo_at,
    import_records_with,
};
use heartwood_transactions::Handlers;
use heartwood_transactions::pool_query::tx_rules;

use crate::apply::{ApplyStop, check_conservation};
use crate::branch::stored_header;
use crate::chain_state::{crossing_after_tip, params_for_next, round_rules};
use crate::commit::ChainStore;
use crate::errors::{StartError, StoreError};
use crate::genesis::{PinnedGenesis, check_pin, state_from_genesis};
use crate::milestones::{FirstEntry, entry_rows, first_changed, first_entry};
use crate::processor::body::{BodyLimits, check_body, decode_transactions};
use crate::processor::from_apply;
use crate::recovery_start::{self, db};
use crate::rules::ChainRules;

/// The blocks a replay writes in one chunk.
const REPLAY_CHUNK: u32 = 1_000;

/// How often a replay says how far it has got, in milliseconds.
const PROGRESS_EVERY_MS: i64 = 30_000;

/// How a start got its state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RestorePath {
    /// The store was empty: the state is the genesis block's.
    FirstStart,
    /// The records of the store were read back and their digest matched.
    FromRecords,
    /// The state was replayed from the genesis block.
    Replayed,
}

/// Why a start replayed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReplayReason {
    /// The store holds no state records (they were cleared, or a rollback removed them).
    NoState,
    /// The records are there but cannot be used; the text says why.
    RecordsRejected(String),
}

/// A start's result.
#[derive(Debug)]
pub struct Restored {
    /// The state at the store's tip.
    pub state: State,
    /// How it was obtained.
    pub path: RestorePath,
    /// Why the start replayed, when it did.
    pub reason: Option<ReplayReason>,
}

pub(crate) fn check_history_rules(rules: &impl ChainRules, height: u32) -> Result<(), StartError> {
    if !rules.milestones().enforces_finality_rules_at(2)
        || !rules
            .milestones()
            .entries()
            .iter()
            .any(|e| e.height == height)
    {
        return Err(StartError::Identity(
            "history requires an explicit milestone and finality".into(),
        ));
    }
    Ok(())
}

/// Check the identity before a writer can upgrade a version 3 store. The normal restore
/// repeats these checks on the opened writer, including the store's integrity checks. Before the
/// store is touched, every name list the milestones name must load from this build.
pub fn open_for_restore(
    settings: &Settings,
    rules: &impl ChainRules,
    pinned: &PinnedGenesis,
    genesis_bytes: &[u8],
) -> Result<ChainStore, StartError> {
    crate::milestones::check_name_lists(rules.milestones())?;
    if let Some(height) = rules.sealing_height() {
        check_history_rules(rules, height)?;
        return Ok(ChainStore::open_sealing(settings, height)?);
    }
    if settings.path.is_file() && db(Reader::store_version(settings))? == 3 {
        check_pin(rules, pinned, genesis_bytes)?;
        let mut reader = db(Reader::for_recovery(settings))?;
        let snapshot = db(reader.snapshot())?;
        let (_, tip) = check_identity(&snapshot, rules, pinned, 3)?;
        if tip.is_some() {
            if db(snapshot.block_id_at(1))? != Some(pinned.genesis_hash) {
                return Err(StartError::Identity(
                    "block 1 of the store is not the pinned genesis block".to_owned(),
                ));
            }
            check_first(
                &db(snapshot.milestone_entries())?,
                &entry_rows(rules.milestones()),
            )?;
        }
    }
    Ok(ChainStore::open(settings)?)
}

fn check_identity(
    database: &impl ChainRead,
    rules: &impl ChainRules,
    pinned: &PinnedGenesis,
    schema_version: u32,
) -> Result<(ChainMeta, Option<u32>), StartError> {
    let meta = ChainMeta {
        schema_version,
        chain_id: rules.genesis_context().scope.chain.chain_id,
        genesis_id: pinned.genesis_hash,
        state_format: u32::from(RECORD_FORMAT),
    };
    let tip = db(database.tip_height())?;
    match (db(database.meta())?, tip) {
        (Some(stored), _) if stored != meta => {
            return Err(StartError::Identity(identity_text(&stored, &meta)));
        }
        (None, Some(_)) => {
            return Err(StartError::Identity(
                "the store holds blocks but no chain identity".to_owned(),
            ));
        }
        _ => {}
    }
    Ok((meta, tip))
}

/// Both sides of a store that is not this node's chain, every member the comparison reads, and for
/// a store of another chain or genesis what to do (`docs/operating.md`, section 21).
fn identity_text(stored: &ChainMeta, meta: &ChainMeta) -> String {
    let side = |m: &ChainMeta| {
        format!(
            "chain {} (genesis {}, state format {}, schema {})",
            m.chain_id,
            crate::finality_anchor::hex(&m.genesis_id),
            m.state_format,
            m.schema_version
        )
    };
    let mut text = format!(
        "the store holds {}, this node runs {}",
        side(stored),
        side(meta)
    );
    if (stored.chain_id, stored.genesis_id) != (meta.chain_id, meta.genesis_id) {
        text.push_str(": to follow the configured chain, stop the relay and move <data>/database aside with the finality anchor files of the old chain (operating guide, section 21), then start it to sync from genesis");
    }
    text
}

fn check_first(
    stored: &[heartwood_database::MilestoneEntryRow],
    configured: &[heartwood_database::MilestoneEntryRow],
) -> Result<(), StartError> {
    first_entry(stored, configured).map_err(|refused| match refused {
        FirstEntry::Changed => StartError::Milestones { height: 1 },
        FirstEntry::Missing => StartError::NoFirstEntry,
    })
}

/// Start from `store`: check the genesis bytes, the store and the chain's identity against
/// `pinned` and `rules`, then restore the state. The recovery records of the release are compared
/// with the decided ones before the state is read back or replayed, and the ones still to come are
/// checked for installation on the restored state ([`crate::recovery_start`]).
pub fn restore(
    store: &mut ChainStore,
    rules: &impl ChainRules,
    pinned: &PinnedGenesis,
    genesis_bytes: &[u8],
) -> Result<Restored, StartError> {
    restore_as(store, rules, pinned, genesis_bytes, Read::Start)
}

/// [`restore`] for the node's own read of a store that the start has checked through [`restore`]
/// a moment before: its lines say that it is that second read.
pub fn restore_for_node(
    store: &mut ChainStore,
    rules: &impl ChainRules,
    pinned: &PinnedGenesis,
    genesis_bytes: &[u8],
) -> Result<Restored, StartError> {
    restore_as(store, rules, pinned, genesis_bytes, Read::Node)
}

/// Which read of the store a restore is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Read {
    /// The start's check.
    Start,
    /// The node's own read after the start's check.
    Node,
}

/// The line that begins a restore.
fn begun(read: Read) -> &'static str {
    match read {
        Read::Start => {
            "Restoring the stored chain: the store is checked, then its saved state is read back or replayed from its blocks; a large store takes minutes"
        }
        Read::Node => {
            "The node's own read of the stored chain the start has just checked: the store is checked and its saved state read back again"
        }
    }
}

/// The line that ends a restore that took `seconds` and reached `height` by `path`.
fn ended(read: Read, path: RestorePath, height: u32, seconds: i64) -> String {
    match (read, path) {
        (Read::Start, RestorePath::FirstStart) => {
            "The store was empty: the stored chain starts from the genesis block".to_owned()
        }
        (Read::Start, RestorePath::FromRecords) => format!(
            "Restored the stored chain (height {height}) from its saved state in {seconds} s"
        ),
        (Read::Start, RestorePath::Replayed) => format!(
            "Restored the stored chain (height {height}) by a replay from the genesis block in {seconds} s"
        ),
        (Read::Node, path) => {
            let how = match path {
                RestorePath::FirstStart => "from the genesis block",
                RestorePath::FromRecords => "from its saved state",
                RestorePath::Replayed => "by a replay from the genesis block",
            };
            format!(
                "The node's own read of the stored chain is done (height {height}, {how}) in {seconds} s"
            )
        }
    }
}

/// The step a restore is in, said every [`PROGRESS_EVERY_MS`] by a thread of its own until the
/// restore ends: checking and reading back a large store takes minutes with no other line. A
/// replay says how far it has got itself ([`Progress`]): no step is named meanwhile.
struct Steps {
    step: Arc<Mutex<Option<&'static str>>>,
    stop: Option<Sender<()>>,
    thread: Option<JoinHandle<()>>,
}

impl Steps {
    /// Start saying the step every `every` through `say` (the step, the seconds since the start).
    fn start(every: Duration, say: impl Fn(&str, u64) + Send + 'static) -> Steps {
        let step: Arc<Mutex<Option<&'static str>>> = Arc::default();
        let (stop, stopped) = channel::<()>();
        let now = Arc::clone(&step);
        let started = SystemClock.now_ms();
        let thread = std::thread::spawn(move || {
            let timeout = Err(RecvTimeoutError::Timeout);
            while stopped.recv_timeout(every) == timeout {
                let at = *now.lock().unwrap_or_else(PoisonError::into_inner);
                if let Some(at) = at {
                    let ms = SystemClock.now_ms().saturating_sub(started);
                    say(at, ms.unsigned_abs() / 1_000);
                }
            }
        });
        Steps {
            step,
            stop: Some(stop),
            thread: Some(thread),
        }
    }

    /// The restore is now at `step` (`None`: a step that says how far it has got itself).
    fn at(&self, step: Option<&'static str>) {
        *self.step.lock().unwrap_or_else(PoisonError::into_inner) = step;
    }
}

impl Drop for Steps {
    fn drop(&mut self) {
        drop(self.stop.take());
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

fn restore_as(
    store: &mut ChainStore,
    rules: &impl ChainRules,
    pinned: &PinnedGenesis,
    genesis_bytes: &[u8],
    read: Read,
) -> Result<Restored, StartError> {
    // Nothing else is logged while a large store is checked and read back or replayed, which
    // takes minutes: the start says what it does, and at the end how it got its state.
    heartwood_kernel::info!("{}", begun(read));
    let started = SystemClock.now_ms();
    let every = Duration::from_millis(PROGRESS_EVERY_MS.unsigned_abs());
    let steps = Steps::start(every, |step, seconds| {
        heartwood_kernel::info!("Restoring the stored chain: {step}, {seconds} s so far");
    });
    let restored = restore_state(store, rules, pinned, genesis_bytes, read, &steps)?;
    steps.at(Some("checking the recovery records"));
    recovery_start::check_install(store.database(), rules, &restored.state)?;
    drop(steps);
    if store.database().activation().is_some() {
        let mut tx = db(store.database_mut().begin())?;
        db(tx.record_finality(restored.state.finalized_height().unwrap_or(0)))?;
        db(tx.commit())?;
    }
    let seconds = SystemClock.now_ms().saturating_sub(started) / 1_000;
    let height = restored.state.height();
    heartwood_kernel::info!("{}", ended(read, restored.path, height, seconds));
    Ok(restored)
}

/// The progress lines of a replay up to `tip`: one when [`PROGRESS_EVERY_MS`] has passed since
/// the replay began or since the last line. The times are the clock's, in milliseconds.
struct Progress {
    tip: u32,
    started: i64,
    said: i64,
}

impl Progress {
    fn new(tip: u32, now: i64) -> Progress {
        Progress {
            tip,
            started: now,
            said: now,
        }
    }

    /// The replay is at block `height` at the time `now`.
    fn at(&mut self, height: u32, now: i64) {
        if now.saturating_sub(self.said) < PROGRESS_EVERY_MS {
            return;
        }
        self.said = now;
        let (tip, seconds) = (self.tip, now.saturating_sub(self.started) / 1_000);
        heartwood_kernel::info!("Replaying the state: block {height} of {tip}, {seconds} s so far");
    }
}

type Entries = Vec<heartwood_database::MilestoneEntryRow>;

/// Both restart and the pre-clear rehearsal must check the same first entry
/// before interpreting any later changes or replaying the store.
fn checked_entries(
    database: &Database,
    configured: Entries,
) -> Result<(Entries, Entries), StartError> {
    // The first entry carries the enforcement key and the chain's base values: once blocks are
    // stored it never changes. It is compared on every chain before anything below reads the
    // enforcement key from the configuration, so that a file that drops the key cannot turn off the
    // comparison that would refuse it. The genesis block writes it, so a store that holds blocks
    // and no entry at height 1 cannot show what they were applied under: it is refused on every
    // chain, before any replay could adopt the configured entry.
    let stored = db(database.milestone_entries())?;
    check_first(&stored, &configured)?;
    Ok((stored, configured))
}

fn check_empty_history(rules: &impl ChainRules) -> Result<(), StartError> {
    if !rules.history_refresh().is_empty() {
        return Err(StartError::Identity(
            "empty history cannot reach an installed refresh".into(),
        ));
    }
    Ok(())
}

/// Before consuming a state-clear marker, verify the history we would have to
/// rebuild from. Do not rely on the very saved records that need repair.
pub fn check_before_clear(
    database: &Database,
    rules: &impl ChainRules,
    pinned: &PinnedGenesis,
    genesis: &[u8],
) -> Result<(), StartError> {
    let Some(height) = database.activation() else {
        return Ok(());
    };
    check_pin(rules, pinned, genesis)?;
    let (_, tip) = check_identity(
        database,
        rules,
        pinned,
        crate::sealing::version(Some(height)),
    )?;
    let Some(tip) = tip else {
        return check_empty_history(rules);
    };
    let (stored, configured) = checked_entries(database, entry_rows(rules.milestones()))?;
    if let Some(height) = first_changed(&stored, &configured, tip) {
        return Err(StartError::Milestones { height });
    }
    recovery_start::check_restart(database, rules, tip)?;
    verified_digest(database, rules, pinned, genesis, tip)?;
    Ok(())
}

fn verified_digest(
    database: &Database,
    rules: &impl ChainRules,
    pinned: &PinnedGenesis,
    genesis: &[u8],
    tip: u32,
) -> Result<[u8; 32], StartError> {
    let mut expected = None;
    crate::sealing::replay_history(database, rules, pinned, genesis, |state, _, _, _| {
        if state.height() == tip {
            expected = Some(
                heartwood_state::digest::csd2(state)
                    .map_err(|e| e.to_string())?
                    .height_digest,
            );
        }
        Ok(())
    })
    .map_err(|detail| StartError::Replay {
        height: tip,
        detail,
    })?;
    expected.ok_or_else(|| StartError::Replay {
        height: tip,
        detail: "missing verified tip".into(),
    })
}

fn restore_state(
    store: &mut ChainStore,
    rules: &impl ChainRules,
    pinned: &PinnedGenesis,
    genesis_bytes: &[u8],
    read: Read,
    steps: &Steps,
) -> Result<Restored, StartError> {
    check_pin(rules, pinned, genesis_bytes)?;
    let configured = entry_rows(rules.milestones());
    store.set_milestone_entries(configured.clone());
    // A switch to rounds by slot above height 1 (the in-place transition) is not built: it is
    // refused here, at the start, and not when the chain reaches it.
    round_rules(rules.milestones(), u32::MAX)
        .map_err(|error| StartError::Genesis(error.to_string()))?;
    let first = round_rules(rules.milestones(), 1)
        .map_err(|error| StartError::Genesis(error.to_string()))?;
    store.set_rounds_by_slot(first.is_by_slot());

    steps.at(Some("checking the store"));
    let report = db(store.database().integrity())?;
    if !report.is_ok() {
        return Err(StartError::Integrity(report.problems));
    }
    let (meta, tip) = check_identity(
        store.database(),
        rules,
        pinned,
        crate::sealing::version(store.database().activation()),
    )?;
    let Some(tip) = tip else {
        if store.database().activation().is_some() {
            check_empty_history(rules)?;
        }
        return first_start(store, rules, pinned, genesis_bytes, &meta);
    };
    let (stored, configured) = checked_entries(store.database(), configured)?;
    if store.database().activation().is_some() {
        let first = db(store.database().block_at(1))?
            .ok_or_else(|| StartError::Identity("missing stored genesis".into()))?;
        if crate::branch::stored_bytes(&first).map_err(StartError::Identity)? != genesis_bytes {
            return Err(StartError::Identity("stored genesis bytes differ".into()));
        }
    }
    if db(store.database().block_id_at(1))? != Some(pinned.genesis_hash) {
        return Err(StartError::Identity(
            "block 1 of the store is not the pinned genesis block".to_owned(),
        ));
    }
    if rules.milestones().enforces_finality_rules_at(2) {
        // A replay writes the configured entries again: the stored ones are compared first. The
        // recovery commands (`state clear`, `snapshot rollback`) keep the entries at or below the
        // tip they leave, so a store they cleared is compared too.
        if let Some(height) = first_changed(&stored, &configured, tip) {
            return Err(StartError::Milestones { height });
        }
    }
    // A replay writes the decided records again from the configured release: the stored ones,
    // which the recovery commands keep at or below the tip they leave, are compared first, as the
    // entries are.
    recovery_start::check_restart(store.database(), rules, tip)?;
    steps.at(Some("verifying the sealed history"));
    let checked = if db(store.database().seal_cursor())?
        .is_some_and(|c| c > 0 || !rules.history_refresh().is_empty())
    {
        Some(verified_digest(
            store.database(),
            rules,
            pinned,
            genesis_bytes,
            tip,
        )?)
    } else {
        None
    };
    steps.at(Some("reading back the saved state"));
    let forms = crate::milestones::store_forms(rules.milestones(), store.database())?;
    let loaded = load_state(store.database(), tip, &forms);
    match loaded {
        Ok(mut state) => {
            if let Some(digest) = checked
                && heartwood_state::digest::csd2(&state)
                    .map(|d| d.height_digest)
                    .ok()
                    != Some(digest)
            {
                return Err(StartError::Replay {
                    height: tip,
                    detail: "saved state differs from verified history".into(),
                });
            }
            let stored = db(store.database().milestone_entries())?;
            if let Some(height) = first_changed(&stored, &configured, tip) {
                return Err(StartError::Milestones { height });
            }
            genesis_tip_book(tip, state.rules().map(|part| part.penalties()))
                .map_err(|error| StartError::Store(StoreError::Records(error)))?;
            steps.at(Some("putting back the undo records"));
            match put_back_undo(store.database(), &mut state, tip, &forms, read) {
                Ok(()) => Ok(Restored {
                    state,
                    path: RestorePath::FromRecords,
                    reason: None,
                }),
                Err(reason) => {
                    steps.at(None);
                    replay(store, rules, pinned, genesis_bytes, tip, reason)
                }
            }
        }
        Err(reason) => {
            steps.at(None);
            replay(store, rules, pinned, genesis_bytes, tip, reason)
        }
    }
}

/// The first start: the genesis block, judged and written with the identity.
fn first_start(
    store: &mut ChainStore,
    rules: &impl ChainRules,
    pinned: &PinnedGenesis,
    genesis_bytes: &[u8],
    meta: &ChainMeta,
) -> Result<Restored, StartError> {
    let genesis = state_from_genesis(rules, pinned, genesis_bytes)?;
    let mut writer = store.begin()?;
    writer.put_meta(meta)?;
    writer.write_genesis(&genesis.block, &genesis.state)?;
    writer.commit()?;
    Ok(Restored {
        state: genesis.state,
        path: RestorePath::FirstStart,
        reason: None,
    })
}

/// `forms` with the asset layers the store's marker record names (from which block each exists,
/// which decides how a stored undo record reads), or the reason the marker cannot be used.
fn layered(database: &Database, forms: &StoreForms) -> Result<StoreForms, ReplayReason> {
    let marker = database
        .layers_marker()
        .map_err(|error| ReplayReason::RecordsRejected(error.to_string()))?;
    forms
        .with_layers(&marker)
        .map_err(|error| ReplayReason::RecordsRejected(error.to_string()))
}

/// The state the store's records make on a chain with the forms `forms`, or the reason they cannot
/// be used.
fn load_state(database: &Database, tip: u32, forms: &StoreForms) -> Result<State, ReplayReason> {
    let forms = &layered(database, forms)?;
    let stored: StoredState = database
        .state_records()
        .map_err(|error| ReplayReason::RecordsRejected(error.to_string()))?;
    if stored.chain.is_empty() {
        return Err(ReplayReason::NoState);
    }
    let layers = LayerRecords::from_raw(
        stored.asset_layer.unwrap_or_default(),
        stored.assets,
        stored.escrow,
    );
    let records = StateRecords::from_raw(
        stored.accounts,
        stored.validators,
        stored.key_index,
        stored.names,
        stored.supply,
        stored.round,
        stored.chain,
    );
    let state = import_records_with(&records, &layers, forms)
        .map_err(|error| ReplayReason::RecordsRejected(error.to_string()))?;
    let stored_tip = database
        .block_id_at(tip)
        .map_err(|error| ReplayReason::RecordsRejected(error.to_string()))?;
    if state.height() != tip || stored_tip != Some(*state.tip().id.as_bytes()) {
        return Err(ReplayReason::RecordsRejected(format!(
            "the records are of height {}, the store's tip is {tip}",
            state.height()
        )));
    }
    Ok(state)
}

/// The check of the book of the penalties that the tails of the validator records give, for the
/// records of the tip `tip` (`book` is `None` on a chain that does not enforce finality, which has
/// no book). At the genesis tip the book holds no penalty, as the genesis block records none. The
/// digest of height 1 does not cover the tails, so this is checked here and a tail that holds one
/// is refused as a malformed record; the start does not replay over it. Above the genesis tip the
/// digest covers the book and nothing is checked here.
///
/// A pair needs no check of its own: a tail holds its pairs inside its penalty, and the reader
/// refuses a penalty with no pair, so the book that the records give holds a pair only under an
/// accused that has a penalty.
fn genesis_tip_book(tip: u32, book: Option<&PenaltyBook>) -> Result<(), PersistError> {
    let Some(book) = book.filter(|_| tip == 1) else {
        return Ok(());
    };
    if book.records().next().is_some() {
        return Err(PersistError::Malformed(
            "a validator record at the genesis tip holds a penalty",
        ));
    }
    Ok(())
}

/// Put the undo records of the last blocks back in the state's journal, newest run that is
/// contiguous and names the stored blocks, each read with the lift of its own height. A record
/// that is missing or names another block ends the run: a revert that needs an older one is then
/// refused until the state is replayed. A record of a stored block that does not read is the
/// reason to replay: the replay writes every undo record again. Only the newest records that take
/// no more than the journal's bytes together stay in memory, the newest whatever its size, as
/// [`heartwood_state::journal::Journal::push`] keeps it. The older ones are read one at a time for
/// that check alone (the node's own read, a moment later, leaves them out) and stay in the store.
fn put_back_undo(
    database: &Database,
    state: &mut State,
    tip: u32,
    forms: &StoreForms,
    read: Read,
) -> Result<(), ReplayReason> {
    let forms = &layered(database, forms)?;
    let Ok(Some((low, high))) = database.undo_window() else {
        return Ok(());
    };
    if high != tip {
        return Ok(());
    }
    let limit = u32::try_from(state.journal().limit()).unwrap_or(u32::MAX);
    let from = low.max(tip.saturating_sub(limit.saturating_sub(1))).max(2);
    let mut loaded = Vec::new();
    let (mut held, mut left) = (0_usize, 0_u32);
    // The round of the block whose record is read: the state's at the tip, then the round each
    // record holds, the one before its block.
    let mut block_round = state.round().number();
    for height in (from..=tip).rev() {
        let Ok(Some(row)) = database.undo(height) else {
            break;
        };
        let undo =
            decode_block_undo_at(&row.record, height, forms, block_round).map_err(|error| {
                ReplayReason::RecordsRejected(format!(
                    "the undo record of height {height} does not read: {error}"
                ))
            })?;
        block_round = undo.round.number();
        if database.block_id_at(height).ok().flatten() != Some(*undo.block.as_bytes()) {
            break;
        }
        // The bytes a record read back takes: twice its stored length, for its keys and votes, and
        // one and a half times the weight the journal gives it, for the maps they lie in. That
        // weight alone leaves out the keys, which a running node's records share with the state.
        let weight = undo.approx_bytes();
        held = held
            .saturating_add(row.record.len().saturating_mul(2))
            .saturating_add(weight.saturating_add(weight / 2));
        if held <= state.journal().budget() || loaded.is_empty() {
            loaded.push((height, undo));
        } else if read == Read::Start {
            left = left.saturating_add(1);
        } else {
            break;
        }
    }
    if left > 0 {
        heartwood_kernel::info!(
            "Restoring the stored chain: the undo records of the newest {} blocks are in memory; the {left} older ones stay in the store and are read when they are needed",
            loaded.len()
        );
    }
    for (height, undo) in loaded.into_iter().rev() {
        if state.push_undo(height, undo).is_err() {
            break;
        }
    }
    Ok(())
}

/// The header, the id and the transactions of a stored block, checked against each other.
fn decode_stored<'a>(
    row: &StoredBlock,
    params_of: impl FnOnce(&BlockHeader) -> Result<&'a Params, String>,
) -> Result<(BlockHeader, BlockId, Vec<Transaction<Operation>>), String> {
    let b = &row.block;
    let header = stored_header(b);
    let id = header_id(&header).map_err(|error| error.to_string())?;
    if *id.as_bytes() != b.id {
        return Err("the stored id is not the id of the stored header".to_owned());
    }
    let params = params_of(&header)?;
    let bytes: Vec<&[u8]> = row
        .transactions
        .iter()
        .map(|t| t.bytes.as_slice())
        .collect();
    let transactions = decode_transactions(&bytes, &tx_rules(params))
        .map_err(|(index, code)| format!("transaction {index} does not decode: {code}"))?;
    for (transaction, stored) in transactions.iter().zip(&row.transactions) {
        if transaction.id().0 != stored.id {
            return Err("a stored transaction id is not the id of its bytes".to_owned());
        }
    }
    check_body(&header, &transactions, BodyLimits::of(params))
        .map_err(|error| error.code().to_owned())?;
    Ok((header, id, transactions))
}

/// Replay the state from the genesis block over the stored blocks up to `tip`, writing the tables
/// the blocks determine again in chunks.
fn replay(
    store: &mut ChainStore,
    rules: &impl ChainRules,
    pinned: &PinnedGenesis,
    genesis_bytes: &[u8],
    tip: u32,
    reason: ReplayReason,
) -> Result<Restored, StartError> {
    let why = match &reason {
        ReplayReason::NoState => "the store holds no saved state".to_owned(),
        ReplayReason::RecordsRejected(text) => format!("its saved state cannot be used: {text}"),
    };
    heartwood_kernel::info!(
        "Replaying the state from the genesis block over the {tip} stored blocks: {why}"
    );
    let mut progress = Progress::new(tip, SystemClock.now_ms());
    let genesis = state_from_genesis(rules, pinned, genesis_bytes)?;
    let mut state = genesis.state;
    let fail = |height: u32, detail: String| StartError::Replay { height, detail };
    let cursor = db(store.database().seal_cursor())?.unwrap_or(0);
    let floor = db(store.database().history_floor())?;
    let mut mixed = if cursor > 1
        || (store.database().activation().is_some() && !rules.history_refresh().is_empty())
    {
        Some(crate::sealing::Stage::new(rules, pinned, genesis_bytes).map_err(|e| fail(1, e))?)
    } else {
        None
    };
    let mut writer = store.begin()?;
    writer.delete_state()?;
    if !rules.milestones().enforces_finality_rules_at(2) {
        // The chain adopts the configured entries, which the blocks write again as they reach
        // them. On a chain that enforces finality the stored entries at or below the tip were
        // found equal to the configured ones before the replay, and stay: a replay that stops
        // part way leaves them for the next start's comparison.
        writer.delete_milestone_entries()?;
    }
    writer.write_genesis_state(&state)?;
    let mut in_chunk = 0_u32;
    for height in 2..=tip {
        progress.at(height, SystemClock.now_ms());
        if let Some(stage) = mixed.as_mut() {
            let row = writer
                .history_at(height)?
                .ok_or_else(|| fail(height, "missing history".into()))?;
            let bytes = crate::branch::stored_bytes(&row.stored).map_err(|e| fail(height, e))?;
            let (applied, txs) = stage
                .push(rules, &bytes, row.sealed, &|at| {
                    crate::branch::chain_block(writer.producer_at(at))
                })
                .map_err(|e| fail(height, e))?;
            writer.write_applied_state_unrecorded(stage.state(), &applied, &txs)?;
            if height == tip || height.is_multiple_of(REPLAY_CHUNK) {
                writer.record_tip(stage.state())?;
                if height != tip {
                    writer.commit()?;
                    writer = store.begin()?;
                }
            }
            continue;
        }
        let row = writer
            .block_at(height)?
            .ok_or_else(|| fail(height, "the block is missing from the store".to_owned()))?;
        let round_rules = round_rules(rules.milestones(), height)
            .map_err(|error| fail(height, error.to_string()))?;
        let mut chosen = None;
        let (header, id, transactions) = decode_stored(&row, |header| {
            let params =
                params_for_next(rules.milestones(), &round_rules, &state, header.timestamp)
                    .map_err(|error| error.to_string())?;
            chosen = Some(params);
            Ok(params)
        })
        .map_err(|detail| fail(height, detail))?;
        let params = chosen.ok_or_else(|| fail(height, "no milestone values".to_owned()))?;
        let block_time =
            (params.block_time).ok_or_else(|| fail(height, "blockTime is unset".to_owned()))?;
        // The stored chain is the chain the block extends: the recovery records due at its round
        // start are judged against its ids.
        let crossing = crossing_after_tip(
            &round_rules,
            &state,
            (height, header.timestamp, block_time),
            |at| {
                (writer.producer_at(at))
                    .map(|row| row.map(|row| row.id))
                    .map_err(|error| error.to_string())
            },
        )
        .map_err(|detail| fail(height, detail))?;
        let ctx = rules.block_context(height);
        let input = heartwood_state::machine::BlockInput {
            header: &header,
            id,
            transactions: &transactions,
        };
        let applied = state
            .apply_block_at(
                &round_rules,
                &crossing,
                &Handlers,
                params,
                ctx.scope,
                ctx.policy,
                &input,
            )
            .map_err(|error| fail(height, from_apply(error).to_string()))?;
        if let Err(ApplyStop::Conservation(stop)) = check_conservation(&state, height) {
            return Err(StartError::Conservation(stop));
        }
        writer.write_applied_state_unrecorded(&state, &applied, &transactions)?;
        in_chunk = in_chunk.saturating_add(1);
        if in_chunk == REPLAY_CHUNK {
            writer.record_tip(&state)?;
            writer.commit()?;
            writer = store.begin()?;
            in_chunk = 0;
        }
    }
    if let Some(stage) = mixed {
        stage
            .verify_local(cursor, floor)
            .map_err(|e| fail(tip, e))?;
        state = stage.into_state();
    }
    if in_chunk > 0 {
        writer.record_tip(&state)?;
    }
    writer.commit()?;
    state
        .check()
        .map_err(|error| fail(tip, format!("the replayed state: {error}")))?;
    Ok(Restored {
        state,
        path: RestorePath::Replayed,
        reason: Some(reason),
    })
}

#[cfg(test)]
mod tests {
    use heartwood_kernel::log::__private::tracing;
    use heartwood_primitives::Address;
    use heartwood_state::finality::PenaltyRecord;
    use heartwood_state::finality::penalties::{KeyHistory, PenaltyDelta};

    use super::*;

    fn book(accused: Option<u8>, histories: &[u8]) -> PenaltyBook {
        let mut delta = PenaltyDelta::default();
        for byte in histories {
            let history = KeyHistory {
                since_round: 1,
                entries: Vec::new(),
            };
            delta.set_history(Address::from_bytes([*byte; 32]), history);
        }
        if let Some(byte) = accused {
            let record = PenaltyRecord {
                jail_end: 9,
                withheld_until: 5,
                evidence_height: 3,
                last_round: 1,
            };
            delta.record(Address::from_bytes([byte; 32]), ([1; 32], [2; 32]), record);
        }
        let mut book = PenaltyBook::default();
        book.apply(delta);
        book
    }

    /// The messages logged on this thread.
    struct Capture(std::sync::Arc<std::sync::Mutex<Vec<String>>>);

    struct Message(String);

    impl tracing::field::Visit for Message {
        fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
            if field.name() == "message" {
                self.0 = format!("{value:?}");
            }
        }
    }

    impl tracing::Subscriber for Capture {
        fn enabled(&self, _: &tracing::Metadata<'_>) -> bool {
            true
        }
        fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
            tracing::span::Id::from_u64(1)
        }
        fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}
        fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}
        fn event(&self, event: &tracing::Event<'_>) {
            let mut message = Message(String::new());
            event.record(&mut message);
            self.0.lock().expect("the lines").push(message.0);
        }
        fn enter(&self, _: &tracing::span::Id) {}
        fn exit(&self, _: &tracing::span::Id) {}
    }

    /// A replay says how far it has got once the time between two lines has passed, and not again
    /// before that time has passed once more.
    #[test]
    fn a_long_replay_says_how_far_it_has_got_at_most_once_in_the_interval() {
        let lines = std::sync::Arc::default();
        tracing::subscriber::with_default(Capture(std::sync::Arc::clone(&lines)), || {
            let mut progress = Progress::new(5_000, 1_000_000);
            progress.at(2, 1_029_999);
            progress.at(1_200, 1_031_000);
            progress.at(1_201, 1_060_999);
            progress.at(2_500, 1_061_000);
        });
        let lines = lines.lock().expect("the lines").clone();
        assert_eq!(
            lines,
            [
                "Replaying the state: block 1200 of 5000, 31 s so far",
                "Replaying the state: block 2500 of 5000, 61 s so far",
            ]
        );
    }

    /// The node's own read after the start's check says so at its beginning and its end, and
    /// repeats no line of the start's.
    #[test]
    fn the_nodes_own_read_of_the_store_says_so_and_repeats_no_line_of_the_start() {
        assert_ne!(begun(Read::Start), begun(Read::Node));
        assert!(begun(Read::Node).contains("The node's own read"));
        let paths = [
            RestorePath::FirstStart,
            RestorePath::FromRecords,
            RestorePath::Replayed,
        ];
        for path in paths {
            let node = ended(Read::Node, path, 7, 3);
            assert_ne!(ended(Read::Start, path, 7, 3), node);
            assert!(node.contains("The node's own read"), "{node}");
        }
    }

    /// While a restore checks or reads back the store, the step it is in is said at each interval
    /// from a thread of its own; a replay, which says how far it has got itself, is not named, and
    /// nothing is said once the restore has ended.
    #[test]
    fn a_long_restore_says_the_step_it_is_in_at_each_interval() {
        let lines: Arc<Mutex<Vec<String>>> = Arc::default();
        let said = Arc::clone(&lines);
        let steps = Steps::start(Duration::from_millis(20), move |step, _| {
            said.lock().expect("the lines").push(step.to_owned());
        });
        steps.at(Some("checking the store"));
        std::thread::sleep(Duration::from_millis(150));
        steps.at(None);
        std::thread::sleep(Duration::from_millis(40));
        let named = lines.lock().expect("the lines").clone();
        assert!(named.len() >= 2, "{named:?}");
        assert!(named.iter().all(|line| line == "checking the store"));
        std::thread::sleep(Duration::from_millis(80));
        assert_eq!(lines.lock().expect("the lines").len(), named.len());
        drop(steps);
    }

    /// A store of a chain with the same id and another genesis names both geneses and the remedy;
    /// a store that differs in its format alone names both formats and no remedy.
    #[test]
    fn a_store_of_another_genesis_names_both_geneses_and_the_remedy() {
        let ours = ChainMeta {
            schema_version: 3,
            chain_id: 27668,
            genesis_id: [0xbb; 32],
            state_format: 2,
        };
        let theirs = ChainMeta {
            genesis_id: [0xaa; 32],
            ..ours
        };
        let text = identity_text(&theirs, &ours);
        assert!(text.contains(&"aa".repeat(32)), "{text}");
        assert!(text.contains(&"bb".repeat(32)), "{text}");
        assert!(text.contains("move <data>/database aside"), "{text}");
        let older = ChainMeta {
            state_format: 1,
            ..ours
        };
        let text = identity_text(&older, &ours);
        assert!(text.contains("state format 1") && text.contains("state format 2"));
        assert!(!text.contains("aside"), "{text}");
    }

    /// The decision on plain values. At the genesis tip a book with the validators' key histories
    /// and nothing else passes, and a penalty is refused as a malformed record, named. The refused
    /// book holds the penalty's pair too: a pair is recorded only with a penalty
    /// (`PenaltyDelta::record`), so no book holds a pair alone. Above the genesis tip the same book
    /// passes, and so does a chain without a book at either tip.
    #[test]
    fn a_penalty_at_the_genesis_tip_is_refused_and_nothing_above_it() {
        let (clean, penalized) = (book(None, &[7, 8, 9]), book(Some(8), &[7, 8, 9]));
        assert_eq!((clean.records().count(), clean.pairs().count()), (0, 0));
        assert_eq!(
            (penalized.records().count(), penalized.pairs().count()),
            (1, 1)
        );
        assert_eq!(genesis_tip_book(1, Some(&PenaltyBook::default())), Ok(()));
        assert_eq!(genesis_tip_book(1, Some(&clean)), Ok(()));
        assert_eq!(genesis_tip_book(1, None), Ok(()));
        let refused = genesis_tip_book(1, Some(&penalized)).expect_err("refused");
        assert_eq!(
            refused,
            PersistError::Malformed("a validator record at the genesis tip holds a penalty")
        );
        let start = StartError::Store(StoreError::Records(refused));
        assert_eq!(
            start.to_string(),
            "malformed record: a validator record at the genesis tip holds a penalty"
        );
        for tip in [2, 3, u32::MAX] {
            assert_eq!(genesis_tip_book(tip, Some(&penalized)), Ok(()));
            assert_eq!(genesis_tip_book(tip, Some(&clean)), Ok(()));
            assert_eq!(genesis_tip_book(tip, None), Ok(()));
        }
    }
}
