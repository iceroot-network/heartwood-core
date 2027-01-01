//! The chain through the store: commit, restart, the undo records after a restart, a revert
//! written to the store, the replay after `state clear` and after `snapshot rollback`, and the
//! start's checks of the chain's identity and of the applied milestone entries.
//!
//! The chain is built with the production builders and processed by the real processor; the store
//! is a real file, closed and opened again between the steps. A node that is killed in the middle
//! of a chunk is the database crate's crash test; here a chunk that is dropped stands for it.

mod common;

use common::{Knobs, LATE, Limits, Net, Scratch, put_undo, swell_undo};
use heartwood_blockchain::{
    ChainRules, ChainStore, PinnedGenesis, Processed, ReplayReason, RestorePath, Restored,
    RollbackRefusal, StartError, StoreError, restore, rollback,
};
use heartwood_database::{ChainRead, ChainWrite};
use heartwood_kernel::log::__private::tracing;
use heartwood_state::State;
use heartwood_state::journal::JOURNAL_BYTES;
use heartwood_state::persist::{encode_block_undo, export_records};

fn start(net: &Net, scratch: &Scratch) -> (ChainStore, Restored) {
    let mut store = scratch.open();
    let restored = restore(&mut store, net, &net.pinned, &net.genesis.bytes).expect("a start");
    (store, restored)
}

/// Process the next block of `state` (a transfer, in the slot `skip` slots after the next one) and
/// commit it in a chunk of its own.
fn step(net: &Net, store: &mut ChainStore, state: &mut State, n: usize, skip: u64) -> Processed {
    let to = net.others[(n + 1) % net.others.len()].address;
    let transaction = net.transfer(state, n % net.others.len(), to, 1_000 + n as u128);
    let bytes = net.forge(
        state,
        &[transaction],
        &Knobs {
            skip,
            ..Knobs::default()
        },
    );
    let processed = net.process(state, bytes, LATE).expect("a valid block");
    let mut writer = store.begin().expect("a chunk");
    writer
        .write_applied(&processed.block, state, &processed.applied)
        .expect("the block's rows");
    writer.commit().expect("the chunk");
    processed
}

#[test]
fn the_first_start_writes_the_genesis_block_and_a_second_start_reads_it_back() {
    let net = Net::new(3, 4, Limits::default());
    let scratch = Scratch::new("first-start");
    let (store, first) = start(&net, &scratch);
    assert_eq!(first.path, RestorePath::FirstStart);
    assert_eq!(first.state.height(), 1);
    drop(store);
    let (store, again) = start(&net, &scratch);
    assert_eq!(again.path, RestorePath::FromRecords);
    assert_eq!(again.state, first.state);
    let db = store.database();
    assert_eq!(db.tip_height().unwrap(), Some(1));
    assert_eq!(db.block_id_at(1).unwrap(), Some(net.pinned.genesis_hash));
    assert_eq!(db.round(1).unwrap().expect("round 1").validators.len(), 3);
    assert_eq!(db.milestone_entries().unwrap().len(), 1);
    assert!(db.integrity().unwrap().is_ok());
}

#[test]
fn the_state_read_back_equals_the_state_in_memory_at_every_height_and_reverts_to_the_earlier_ones()
{
    let net = Net::new(3, 4, Limits::default());
    let scratch = Scratch::new("every-height");
    let (mut store, first) = start(&net, &scratch);
    let mut state = first.state;
    let mut states = vec![state.clone()];
    // Ten blocks over four rounds, with skipped slots now and then (missed slots).
    for n in 0..10 {
        step(
            &net,
            &mut store,
            &mut state,
            n,
            u64::try_from(n % 3).unwrap(),
        );
        states.push(state.clone());
        drop(store);
        let (reopened, restored) = start(&net, &scratch);
        store = reopened;
        assert_eq!(
            restored.path,
            RestorePath::FromRecords,
            "height {}",
            state.height()
        );
        assert_eq!(restored.state, state, "height {}", state.height());
        assert_eq!(
            export_records(&restored.state).unwrap(),
            export_records(&state).unwrap(),
            "height {}",
            state.height()
        );
        assert_eq!(
            restored.state.newest_undo().map(|(height, _)| height),
            Some(state.height())
        );
    }
    // The restored state reverts through the undo records the store kept, block by block.
    let (_store, restored) = start(&net, &scratch);
    let mut state = restored.state;
    for height in (2..=10).rev() {
        state
            .revert_last_block()
            .expect("a revert from the stored undo record");
        assert_eq!(
            &state,
            &states[height as usize - 1],
            "reverted to {}",
            height - 1
        );
    }
}

#[test]
fn a_revert_written_to_the_store_is_what_a_restart_reads_back() {
    let net = Net::new(3, 4, Limits::default());
    let scratch = Scratch::new("revert");
    let (mut store, first) = start(&net, &scratch);
    let mut state = first.state;
    let mut states = vec![state.clone()];
    for n in 0..7 {
        step(&net, &mut store, &mut state, n, 0);
        states.push(state.clone());
    }
    for height in (5..=8).rev() {
        let undo = state.newest_undo().expect("an undo record").1.clone();
        state.revert_last_block().expect("a revert");
        let mut writer = store.begin().expect("a chunk");
        writer.write_reverted(&state, &undo).expect("the revert");
        writer.commit().expect("the chunk");
        assert_eq!(state, states[height as usize - 2]);
        drop(store);
        let (reopened, restored) = start(&net, &scratch);
        store = reopened;
        assert_eq!(restored.path, RestorePath::FromRecords);
        assert_eq!(restored.state, state, "reverted to {}", height - 1);
        assert_eq!(store.database().tip_height().unwrap(), Some(height - 1));
        assert!(store.database().integrity().unwrap().is_ok());
    }
    // The chain grows again from the reverted tip.
    for n in 10..13 {
        step(&net, &mut store, &mut state, n, 0);
    }
    drop(store);
    let (_store, restored) = start(&net, &scratch);
    assert_eq!(restored.state, state);
}

#[test]
fn a_chunk_that_is_dropped_leaves_the_store_at_its_last_commit() {
    let net = Net::new(3, 4, Limits::default());
    let scratch = Scratch::new("dropped");
    let (mut store, first) = start(&net, &scratch);
    let mut state = first.state;
    step(&net, &mut store, &mut state, 0, 0);
    let committed = state.clone();
    // Three blocks written in one chunk that is never committed.
    {
        let mut writer = store.begin().expect("a chunk");
        for n in 1..4 {
            let to = net.others[(n + 1) % 4].address;
            let transaction = net.transfer(&state, n % 4, to, 77);
            let bytes = net.forge(&state, &[transaction], &Knobs::default());
            let processed = net.process(&mut state, bytes, LATE).expect("a valid block");
            writer
                .write_applied(&processed.block, &state, &processed.applied)
                .expect("the rows");
        }
    }
    assert_ne!(state, committed);
    drop(store);
    let (store, restored) = start(&net, &scratch);
    assert_eq!(restored.path, RestorePath::FromRecords);
    assert_eq!(restored.state, committed);
    assert_eq!(store.database().tip_height().unwrap(), Some(2));
}

#[test]
fn state_clear_makes_the_next_start_replay_the_same_state_from_the_blocks() {
    let net = Net::new(3, 4, Limits::default());
    let scratch = Scratch::new("clear");
    let (mut store, first) = start(&net, &scratch);
    let mut state = first.state;
    for n in 0..8 {
        step(
            &net,
            &mut store,
            &mut state,
            n,
            u64::try_from(n % 2).unwrap(),
        );
    }
    let records = export_records(&state).unwrap();
    rollback::clear_state(store.database_mut()).expect("the clear");
    assert!(store.database().state_records().unwrap().chain.is_empty());
    assert_eq!(store.database().tip_height().unwrap(), Some(9));
    drop(store);

    let (store, replayed) = start(&net, &scratch);
    assert_eq!(replayed.path, RestorePath::Replayed);
    assert_eq!(replayed.reason, Some(ReplayReason::NoState));
    assert_eq!(replayed.state, state);
    assert_eq!(export_records(&replayed.state).unwrap(), records);
    // The undo window and the rounds were written again.
    assert_eq!(store.database().undo_window().unwrap(), Some((2, 9)));
    assert!(store.database().round(3).unwrap().is_some());
    assert!(store.database().integrity().unwrap().is_ok());
    drop(store);

    let (_store, again) = start(&net, &scratch);
    assert_eq!(again.path, RestorePath::FromRecords);
    assert_eq!(again.state, state);
}

/// The messages the process logged, each with its thread: one subscriber for the whole test
/// process, so that the interest of a call site another test reaches first stays on.
static LINES: std::sync::Mutex<Vec<(std::thread::ThreadId, String)>> =
    std::sync::Mutex::new(Vec::new());

struct Capture;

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
        let thread = std::thread::current().id();
        LINES.lock().expect("the lines").push((thread, message.0));
    }
    fn enter(&self, _: &tracing::span::Id) {}
    fn exit(&self, _: &tracing::span::Id) {}
}

/// The lines a start of the store of `scratch` logs about the stored chain on this thread.
fn start_lines(net: &Net, scratch: &Scratch) -> Vec<String> {
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| {
        tracing::subscriber::set_global_default(Capture).expect("the process's only subscriber");
        tracing::callsite::rebuild_interest_cache();
    });
    let thread = std::thread::current().id();
    // Other starts can be capturing their own messages at the same time.
    LINES
        .lock()
        .expect("the lines")
        .retain(|(by, _)| *by != thread);
    drop(start(net, scratch));
    let lines = LINES.lock().expect("the lines").clone();
    (lines.into_iter())
        .filter(|(by, _)| *by == thread)
        .map(|(_, line)| line)
        .filter(|line| line.contains("stored chain") || line.starts_with("Replaying"))
        .collect()
}

/// A start says before its checks that it restores the stored chain (a large store takes
/// minutes, and nothing else is logged meanwhile), says when it replays and why, and says at the
/// end how it got its state, at which height and in how long.
#[test]
fn a_start_says_that_it_restores_the_stored_chain_and_how_it_got_the_state() {
    let net = Net::new(3, 4, Limits::default());
    let scratch = Scratch::new("restore-lines");
    let (mut store, first) = start(&net, &scratch);
    let mut state = first.state;
    for n in 0..8 {
        let skip = u64::try_from(n % 2).unwrap();
        step(&net, &mut store, &mut state, n, skip);
    }
    rollback::clear_state(store.database_mut()).expect("the clear");
    drop(store);
    let lines = start_lines(&net, &scratch);
    assert_eq!(lines.len(), 3, "{lines:?}");
    assert!(
        lines[0].starts_with("Restoring the stored chain: "),
        "{lines:?}"
    );
    assert_eq!(
        lines[1],
        "Replaying the state from the genesis block over the 9 stored blocks: the store holds no \
         saved state"
    );
    assert!(
        lines[2].starts_with(
            "Restored the stored chain (height 9) by a replay from the genesis block in "
        ),
        "{lines:?}"
    );
    let lines = start_lines(&net, &scratch);
    assert_eq!(lines.len(), 2, "{lines:?}");
    assert!(
        lines[1].starts_with("Restored the stored chain (height 9) from its saved state in "),
        "{lines:?}"
    );
}

/// A store of ordinary records: the start puts every record back in memory, each the one stored.
#[test]
fn a_start_puts_back_every_undo_record_of_ordinary_blocks_and_says_nothing_of_it() {
    let net = Net::new(3, 4, Limits::default());
    let scratch = Scratch::new("undo-ordinary");
    let (mut store, first) = start(&net, &scratch);
    let mut state = first.state;
    for n in 0..9 {
        step(&net, &mut store, &mut state, n, 0);
    }
    drop(store);
    assert_eq!(start_lines(&net, &scratch).len(), 2);
    let (store, restored) = start(&net, &scratch);
    assert_eq!(restored.state.journal().len(), 9);
    for height in 2..=10 {
        let held = restored.state.undo_at(height).expect("a record in memory");
        let stored = store.database().undo(height).unwrap().expect("a record");
        assert_eq!(encode_block_undo(held).unwrap(), stored.record, "{height}");
    }
}

/// The start keeps undo records in memory, the newest first, only as far as the journal's bytes go,
/// and says so in one line. A record below that is read all the same: one that does not read is a
/// reason to replay, as ever.
#[test]
fn a_start_keeps_undo_records_only_as_far_as_the_journals_bytes_go_and_checks_the_older_ones() {
    let net = Net::new(3, 4, Limits::default());
    let scratch = Scratch::new("undo-cut");
    let (mut store, first) = start(&net, &scratch);
    let mut state = first.state;
    for n in 0..9 {
        step(&net, &mut store, &mut state, n, 0);
    }
    for height in [5, 7] {
        swell_undo(&mut store, &net, height, JOURNAL_BYTES / 2);
    }
    drop(store);

    let lines = start_lines(&net, &scratch);
    let (mut store, restored) = start(&net, &scratch);
    assert_eq!(restored.path, RestorePath::FromRecords);
    assert_eq!(restored.reason, None);
    assert_eq!(restored.state, state);
    let held: Vec<u32> = (2..=10)
        .filter(|height| restored.state.undo_at(*height).is_some())
        .collect();
    assert_eq!(held, [6, 7, 8, 9, 10]);
    assert_eq!(lines.len(), 3, "{lines:?}");
    assert_eq!(
        lines[1],
        "Restoring the stored chain: the undo records of the newest 5 blocks are in memory; the 4 \
         older ones stay in the store and are read when they are needed"
    );

    put_undo(&mut store, 3, vec![0xFF; 40]);
    drop(store);
    let (_store, replayed) = start(&net, &scratch);
    assert_eq!(replayed.path, RestorePath::Replayed);
    assert!(
        matches!(&replayed.reason, Some(ReplayReason::RecordsRejected(text)) if text.contains("the undo record of height 3 does not read")),
        "{:?}",
        replayed.reason
    );
    assert_eq!(replayed.state, state);
    assert_eq!(replayed.state.journal().len(), 9);
}

/// The newest record is put back whatever its size, as a running node keeps it.
#[test]
fn a_start_puts_the_newest_undo_record_back_when_it_alone_is_above_the_journals_bytes() {
    let net = Net::new(3, 4, Limits::default());
    let scratch = Scratch::new("undo-newest");
    let (mut store, first) = start(&net, &scratch);
    let mut state = first.state;
    for n in 0..3 {
        step(&net, &mut store, &mut state, n, 0);
    }
    state.revert_last_block().expect("a revert");
    swell_undo(&mut store, &net, 4, JOURNAL_BYTES * 11 / 10);
    drop(store);
    let (_store, restored) = start(&net, &scratch);
    let mut restored = restored.state;
    assert_eq!(restored.newest_undo().map(|(height, _)| height), Some(4));
    assert_eq!(restored.journal().len(), 1);
    restored.revert_last_block().expect("a revert");
    assert_eq!(restored, state);
}

#[test]
fn blocks_stored_ahead_of_the_state_records_are_replayed_over() {
    let net = Net::new(3, 4, Limits::default());
    let scratch = Scratch::new("ahead");
    let (mut store, first) = start(&net, &scratch);
    let mut state = first.state;
    for n in 0..4 {
        step(&net, &mut store, &mut state, n, 0);
    }
    // One more block whose rows are stored but whose state records are not (a store that was
    // written by a tool that keeps blocks only).
    let to = net.others[0].address;
    let transaction = net.transfer(&state, 1, to, 4_242);
    let bytes = net.forge(&state, &[transaction], &Knobs::default());
    let processed = net.process(&mut state, bytes, LATE).expect("a valid block");
    {
        let mut chunk = store.database_mut().begin().expect("a chunk");
        chunk.put_block(&processed.block).expect("the block's rows");
        chunk.commit().expect("the chunk");
    }
    drop(store);
    let (store, restored) = start(&net, &scratch);
    assert_eq!(restored.path, RestorePath::Replayed);
    assert!(
        matches!(&restored.reason, Some(ReplayReason::RecordsRejected(text)) if text.contains("height")),
        "{:?}",
        restored.reason
    );
    assert_eq!(restored.state, state);
    assert_eq!(restored.state.height(), 6);
    assert!(store.database().integrity().unwrap().is_ok());
}

/// The slot reader of a rollback on a chain by height, which reads no slot.
fn no_slot(at: u32) -> Result<u32, StoreError> {
    panic!("a rollback by height read the slot of height {at}")
}

#[test]
fn snapshot_rollback_lands_on_the_last_block_of_a_finished_round_and_the_next_start_replays() {
    let net = Net::new(3, 4, Limits::default());
    let scratch = Scratch::new("rollback");
    let (mut store, first) = start(&net, &scratch);
    let mut state = first.state;
    let mut states = vec![state.clone()];
    for n in 0..9 {
        step(&net, &mut store, &mut state, n, 0);
        states.push(state.clone());
    }
    assert_eq!(state.height(), 10);

    // Height 8 is in round 3 (heights 7 to 9): the rollback lands on block 6, the last of round 2.
    let plan = rollback::plan(Some(8), None, 10, &net.milestones, no_slot).expect("a plan");
    assert_eq!((plan.target, plan.round, plan.current), (6, 3, 10));
    assert_eq!(
        plan.opening(),
        vec![
            "Rolling back the blockchain".to_owned(),
            "Last block height is: 10".to_owned()
        ]
    );
    // `--number 3` from the tip names height 7, the first block of round 3: the same landing.
    assert_eq!(
        rollback::plan(None, Some(3), 10, &net.milestones, no_slot)
            .unwrap()
            .target,
        6
    );

    let rolled = rollback::roll_back(&mut store, &plan).expect("the rollback");
    assert_eq!((rolled.from, rolled.target, rolled.blocks), (10, 6, 4));
    assert_eq!(
        rolled.landing(&plan),
        "Rolling back blockchain to last finished round 3 with last block height 6"
    );
    assert_eq!(store.database().tip_height().unwrap(), Some(6));
    assert!(store.database().block_at(7).unwrap().is_none());
    assert!(store.database().undo(7).unwrap().is_none());
    assert!(store.database().state_records().unwrap().chain.is_empty());
    drop(store);

    let (store, restored) = start(&net, &scratch);
    assert_eq!(restored.path, RestorePath::Replayed);
    assert_eq!(restored.state, states[5]);
    assert_eq!(restored.state.height(), 6);
    assert!(store.database().integrity().unwrap().is_ok());
}

/// The height of the stored tip is a height of the stored chain: the rollback goes to the last block
/// before its round, as for any other height of that round, and the next start replays.
#[test]
fn snapshot_rollback_at_the_height_of_the_tip_takes_the_round_of_the_tip_back() {
    let net = Net::new(3, 4, Limits::default());
    let scratch = Scratch::new("rollback-at-tip");
    let (mut store, first) = start(&net, &scratch);
    let mut state = first.state;
    let mut states = vec![state.clone()];
    for n in 0..10 {
        step(&net, &mut store, &mut state, n, 0);
        states.push(state.clone());
    }
    // The tip is block 11, in round 4 (heights 10 to 12): the last block of round 3 is 9.
    let at = |height| rollback::plan(Some(height), None, 11, &net.milestones, no_slot);
    let plan = at(11).expect("a plan");
    assert_eq!((plan.target, plan.round, plan.current), (9, 4, 11));
    assert_eq!(at(10).expect("a plan").target, plan.target);
    let rolled = rollback::roll_back(&mut store, &plan).expect("the rollback");
    assert_eq!((rolled.from, rolled.target, rolled.blocks), (11, 9, 2));
    drop(store);
    let (_store, restored) = start(&net, &scratch);
    assert_eq!(restored.path, RestorePath::Replayed);
    assert_eq!(restored.state, states[8]);
}

#[test]
fn a_rollback_that_cannot_land_or_is_not_asked_for_is_refused_with_the_references_lines() {
    let net = Net::new(3, 4, Limits::default());
    let refusal =
        |height, number| rollback::plan(height, number, 10, &net.milestones, no_slot).unwrap_err();
    assert_eq!(refusal(None, None), RollbackRefusal::NoRequest);
    assert_eq!(refusal(Some(0), Some(0)), RollbackRefusal::NoRequest);
    assert_eq!(
        refusal(Some(-4), None),
        RollbackRefusal::Invalid { height: -4 }
    );
    assert_eq!(
        refusal(Some(11), None),
        RollbackRefusal::AboveCurrent {
            height: 11,
            current: 10
        }
    );
    // Height 2 is in round 1: there is no block before the round.
    assert_eq!(
        refusal(Some(2), None),
        RollbackRefusal::NoBlock {
            round_height: 1,
            current: 10
        }
    );
    let lines: Vec<String> = refusal(Some(11), None)
        .lines()
        .into_iter()
        .map(|(_, text)| text)
        .collect();
    assert_eq!(
        lines,
        vec![
            "Rolling back the blockchain".to_owned(),
            "Rollback height 11 is above the current height 10".to_owned()
        ]
    );
}

/// Every page of a store overwritten in turn, as a disk fault does: a start that stops on it says
/// what an operator does, whether SQLite or the store's own checks found the damage.
#[test]
fn a_start_that_stops_on_a_damaged_store_says_what_to_do() {
    let net = Net::new(3, 4, Limits::default());
    let scratch = Scratch::new("damaged-start");
    let (mut store, first) = start(&net, &scratch);
    let mut state = first.state;
    for n in 0..9 {
        step(&net, &mut store, &mut state, n, 0);
    }
    drop(store);
    let path = scratch.settings().path;
    let whole = std::fs::read(&path).expect("the store");
    let (mut by_sqlite, mut by_checks) = (0, 0);
    // The first page holds SQLite's own header: without it the file is no database at all.
    for page in 1..whole.len() / 4096 {
        let mut damaged = whole.clone();
        damaged[page * 4096..(page + 1) * 4096].fill(0x5a);
        std::fs::write(&path, damaged).expect("written");
        let started = heartwood_blockchain::restore::open_for_restore(
            &scratch.settings(),
            &net,
            &net.pinned,
            &net.genesis.bytes,
        )
        .and_then(|mut store| restore(&mut store, &net, &net.pinned, &net.genesis.bytes));
        for beside in ["blockchain.db-wal", "blockchain.db-shm"] {
            let _ = std::fs::remove_file(path.with_file_name(beside));
        }
        let Err(error) = started else { continue };
        let text = error.to_string();
        if matches!(error, StartError::Integrity(_)) {
            by_checks += 1;
        } else if text.contains("malformed") {
            by_sqlite += 1;
        } else {
            continue;
        }
        for part in [
            "check the disk first",
            "stop the node",
            "delete the `database` directory of the node's data directory",
            "nothing else there (the forger's signing record is kept",
        ] {
            assert!(text.contains(part), "page {page}: {part}: {text}");
        }
    }
    assert!(by_sqlite > 0 && by_checks > 0, "{by_sqlite} {by_checks}");
}

/// A store that this user may read and not write is refused before the node serves: the message
/// names the file and the two beside it. SQLite makes those two with the mode of the store, so the
/// mode of the store given back alone is not enough, and with that of all three the start goes on.
#[test]
fn a_start_on_a_store_it_may_not_write_is_refused_and_names_the_files() {
    use std::os::unix::fs::PermissionsExt;
    let net = Net::new(3, 4, Limits::default());
    let scratch = Scratch::new("read-only-start");
    drop(start(&net, &scratch));
    let settings = scratch.settings();
    let files = ["blockchain.db", "blockchain.db-wal", "blockchain.db-shm"]
        .map(|name| settings.path.with_file_name(name));
    let set = |file: &std::path::Path, mode| {
        let mode = std::fs::Permissions::from_mode(mode);
        std::fs::set_permissions(file, mode).expect("the mode");
    };
    let refused = || {
        let opened = heartwood_blockchain::restore::open_for_restore(
            &settings,
            &net,
            &net.pinned,
            &net.genesis.bytes,
        );
        let text = opened.expect_err("the start stops").to_string();
        for file in &files {
            assert!(text.contains(&file.display().to_string()), "{text}");
        }
        assert!(text.contains("the owner and the permissions"), "{text}");
    };
    set(&files[0], 0o444);
    refused();
    set(&files[0], 0o600);
    assert!(files[2].exists());
    refused();
    for file in &files {
        set(file, 0o600);
    }
    drop(start(&net, &scratch));
}

/// The same network under another milestone file or another chain id.
struct Otherwise<'a> {
    net: &'a Net,
    milestones: heartwood_crypto::Milestones,
    genesis_scope: heartwood_primitives::SigningScope,
}

impl ChainRules for Otherwise<'_> {
    fn milestones(&self) -> &heartwood_crypto::Milestones {
        &self.milestones
    }
    fn genesis_context(&self) -> heartwood_state::ApplyContext<'_> {
        heartwood_state::ApplyContext {
            scope: &self.genesis_scope,
            params: self.milestones.at(1),
            ..self.net.genesis_context()
        }
    }
    fn block_context(&self, height: u32) -> heartwood_state::ApplyContext<'_> {
        heartwood_state::ApplyContext {
            params: self.milestones.at(height),
            ..self.net.block_context(height)
        }
    }
}

#[test]
fn a_start_refuses_a_store_of_another_chain_and_a_changed_applied_milestone_entry() {
    let net = Net::new(3, 4, Limits::default());
    let scratch = Scratch::new("identity");
    let (mut store, first) = start(&net, &scratch);
    let mut state = first.state;
    step(&net, &mut store, &mut state, 0, 0);
    drop(store);

    // The same genesis under another chain id.
    let other_chain = Otherwise {
        net: &net,
        milestones: common::milestones(3, Limits::default(), 5),
        genesis_scope: common::scope(
            heartwood_primitives::SigningContext::Ceremony(common::CEREMONY),
            [0; 32],
        ),
    };
    let mut store = scratch.open();
    let mut chain = other_chain.genesis_scope;
    chain.chain.chain_id += 1;
    let moved = Otherwise {
        net: &net,
        milestones: other_chain.milestones,
        genesis_scope: chain,
    };
    let error = restore(&mut store, &moved, &net.pinned, &net.genesis.bytes).unwrap_err();
    assert!(matches!(error, StartError::Identity(_)), "{error:?}");

    // Another pinned genesis hash.
    let wrong_pin = PinnedGenesis {
        genesis_hash: [1; 32],
        ceremony_id: common::CEREMONY,
    };
    let error = restore(&mut store, &net, &wrong_pin, &net.genesis.bytes).unwrap_err();
    assert!(matches!(error, StartError::Genesis(_)), "{error:?}");

    // The milestone entry at height 1 applied by this chain, configured differently now.
    let changed = Otherwise {
        net: &net,
        milestones: common::milestones(
            3,
            Limits {
                max_transactions: 149,
                ..Limits::default()
            },
            5,
        ),
        genesis_scope: common::scope(
            heartwood_primitives::SigningContext::Ceremony(common::CEREMONY),
            [0; 32],
        ),
    };
    let error = restore(&mut store, &changed, &net.pinned, &net.genesis.bytes).unwrap_err();
    assert_eq!(error, StartError::Milestones { height: 1 });
    assert!(!error.to_string().contains("snapshot rollback"));
    // The unchanged configuration still starts.
    let restored = restore(&mut store, &net, &net.pinned, &net.genesis.bytes).expect("a start");
    assert_eq!(restored.state, state);
}

#[test]
fn startup_names_the_first_missed_activation_in_the_recovery_command() {
    let error = StartError::Milestones { height: 36_000 }.to_string();
    assert!(
        error.contains("milestone entry at height 36000 differs"),
        "{error}"
    );
    assert!(
        error.contains("`heartwood snapshot rollback --network <network> --height 36000`"),
        "{error}"
    );
}
