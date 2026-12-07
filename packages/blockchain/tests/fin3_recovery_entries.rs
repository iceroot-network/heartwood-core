//! The two recovery commands, `snapshot rollback` and `state clear`, keep the applied milestone
//! entries at or below the tip they leave, so that the next start of a chain that enforces
//! finality compares them with the configured entries and refuses a changed one, as it does on a
//! store whose records it reads; an entry above the kept tip may change freely. On a chain that
//! does not enforce finality the start replays and writes the configured entries, as before. On
//! every chain a store that holds blocks and no entry at height 1 is refused.
//!
//! The chains are legal: forged by the production builders and signed with the producers' valid
//! keys, stored by the node, rolled back and cleared by the commands' own store steps, and started
//! through the node's start path. A "changed entry" is a plain configuration value: a milestones
//! file whose later entry sets another `validator.revokeDelay`. No stored byte is edited.

mod common;

use std::sync::Arc;

use common::lifted::{
    changed_milestones, honest_chain, milestones_text, spawn_node, thirteen_slots, wait_height,
};
use common::{Net, Scratch};
use heartwood_blockchain::{
    ChainRules, IncomingBlock, ReplayReason, RestorePath, Restored, StartError, restore, rollback,
};
use heartwood_crypto::Milestones;
use heartwood_database::{ChainRead, ChainWrite, MilestoneEntryRow};
use heartwood_kernel::ManualClock;
use heartwood_primitives::Hrp;
use heartwood_state::{ApplyContext, State};

/// The revoke delays of the later entries at heights 3 and 12 that the chain is forged under.
const FORGED: (u32, u32) = (6, 7);

/// The milestones of the lifted chain by slot (`finality.rulesFrom` when `enforced`) with two later
/// entries, at heights 3 and 12, setting the revoke delays `delays`.
fn milestones(enforced: bool, delays: (u32, u32)) -> Milestones {
    milestones_at(enforced, &[(3, delays.0), (12, delays.1)])
}

/// The milestones of the lifted chain by slot (`finality.rulesFrom` when `enforced`) with a later
/// entry at each height of `later` setting its revoke delay.
fn milestones_at(enforced: bool, later: &[(u32, u32)]) -> Milestones {
    let later: String = later
        .iter()
        .map(|(height, delay)| {
            format!(r#", {{"height": {height}, "validator.revokeDelay": {delay}}}"#)
        })
        .collect();
    Milestones::load(&milestones_text(enforced, &later), Hrp::Tice).expect("the milestones")
}

/// The network `net` started with the milestones `milestones` in its configuration.
struct Configured<'a> {
    net: &'a Net,
    milestones: Milestones,
}

impl ChainRules for Configured<'_> {
    fn milestones(&self) -> &Milestones {
        &self.milestones
    }

    fn genesis_context(&self) -> ApplyContext<'_> {
        ApplyContext {
            params: self.milestones.at(1),
            ..self.net.genesis_context()
        }
    }

    fn block_context(&self, height: u32) -> ApplyContext<'_> {
        ApplyContext {
            params: self.milestones.at(height),
            ..self.net.block_context(height)
        }
    }
}

/// The honest chain of thirteen blocks (tip 14) on `net`, stored by a node on `scratch`'s store.
fn stored_chain(net: &Arc<Net>, scratch: &Scratch) -> State {
    let (blocks, state) = honest_chain(net, thirteen_slots());
    let node = spawn_node(net, scratch, Arc::new(ManualClock::new(10_000_000)));
    for bytes in blocks {
        node.handle()
            .handle_incoming_block(IncomingBlock { bytes }, false)
            .expect("queued");
    }
    wait_height(&node.handle(), state.height());
    node.stop().expect("a clean stop");
    state
}

/// A start of the store on `scratch` with the milestones `delays` in the configuration.
fn start(
    net: &Net,
    scratch: &Scratch,
    enforced: bool,
    delays: (u32, u32),
) -> Result<Restored, StartError> {
    start_with(net, scratch, milestones(enforced, delays))
}

/// A start of the store on `scratch` with `milestones` in the configuration.
fn start_with(
    net: &Net,
    scratch: &Scratch,
    milestones: Milestones,
) -> Result<Restored, StartError> {
    let mut store = scratch.open();
    let rules = Configured { net, milestones };
    restore(&mut store, &rules, &net.pinned, &net.genesis.bytes)
}

/// `snapshot rollback` of the store on `scratch` (tip `tip`) to height 9: it lands on block 7.
fn roll_back_to_9(net: &Net, scratch: &Scratch, tip: u32) {
    let mut store = scratch.open();
    let plan =
        rollback::plan_on(store.database(), (Some(9), None), tip, &net.milestones).expect("a plan");
    assert_eq!(plan.target, 7);
    rollback::roll_back(&mut store, &plan).expect("the rollback");
}

/// `state clear` of the store on `scratch`.
fn clear(scratch: &Scratch) {
    let mut store = scratch.open();
    rollback::clear_state(store.database_mut()).expect("the clear");
}

/// The stored entries' heights.
fn stored_heights(scratch: &Scratch) -> Vec<u32> {
    let store = scratch.open();
    let entries = store.database().milestone_entries().expect("the entries");
    entries.iter().map(|entry| entry.height).collect()
}

fn refused_at(result: Result<Restored, StartError>) -> u32 {
    match result {
        Err(StartError::Milestones { height }) => height,
        Err(other) => panic!("refused for another reason: {other}"),
        Ok(restored) => panic!("started ({:?})", restored.path),
    }
}

/// `snapshot rollback` (to height 9, landing on block 7) keeps the entries at 1 and 3: a start
/// with a changed entry at 3 is refused with its height; a change of the entry at 12, above the
/// kept tip, is free; the unchanged file replays the chain cut at the landing block.
#[test]
fn after_a_rollback_a_changed_entry_at_or_below_the_kept_tip_is_refused_at_the_next_start() {
    let scratch = Scratch::new("fin3-entries-rollback");
    let net = Arc::new(Net::with_milestones(4, 2, milestones(true, FORGED)));
    let state = stored_chain(&net, &scratch);
    assert_eq!(stored_heights(&scratch), [1, 3, 12]);

    let mut store = scratch.open();
    let tip = state.height();
    let plan =
        rollback::plan_on(store.database(), (Some(9), None), tip, &net.milestones).expect("a plan");
    assert_eq!(plan.target, 7);
    rollback::roll_back(&mut store, &plan).expect("the rollback");
    drop(store);
    assert_eq!(stored_heights(&scratch), [1, 3]);

    // The entry at 3 changed: refused, and nothing is written.
    assert_eq!(refused_at(start(&net, &scratch, true, (8, FORGED.1))), 3);
    assert_eq!(stored_heights(&scratch), [1, 3]);
    // The entry at 12 changed: above the kept tip, the start replays.
    let (_, cut) = honest_chain(&net, thirteen_slots().take(6));
    let replayed = start(&net, &scratch, true, (FORGED.0, 9)).expect("the start");
    assert_eq!(replayed.path, RestorePath::Replayed);
    assert_eq!(replayed.reason, Some(ReplayReason::NoState));
    assert_eq!(replayed.state, cut);
    assert_eq!(stored_heights(&scratch), [1, 3]);
    // The file the chain was forged under: the records are read back.
    let again = start(&net, &scratch, true, FORGED).expect("the start");
    assert_eq!(again.path, RestorePath::FromRecords);
    assert_eq!(again.state, cut);
}

/// `state clear` keeps every applied entry: a start with a changed entry at 3 or at 12 (both at or
/// below the tip) is refused with its height; the unchanged file replays to the same state and
/// writes the same entries.
#[test]
fn after_state_clear_a_changed_entry_at_or_below_the_tip_is_refused_at_the_next_start() {
    let scratch = Scratch::new("fin3-entries-clear");
    let net = Arc::new(Net::with_milestones(4, 2, milestones(true, FORGED)));
    let state = stored_chain(&net, &scratch);
    let entries = scratch.open().database().milestone_entries().expect("read");

    let mut store = scratch.open();
    rollback::clear_state(store.database_mut()).expect("the clear");
    assert!((store.database().state_records().expect("read").chain).is_empty());
    assert_eq!(store.database().milestone_entries().expect("read"), entries);
    drop(store);

    assert_eq!(refused_at(start(&net, &scratch, true, (8, FORGED.1))), 3);
    assert_eq!(refused_at(start(&net, &scratch, true, (FORGED.0, 9))), 12);
    let replayed = start(&net, &scratch, true, FORGED).expect("the start");
    assert_eq!(replayed.path, RestorePath::Replayed);
    assert_eq!(replayed.reason, Some(ReplayReason::NoState));
    assert_eq!(replayed.state, state);
    let stored = scratch.open().database().milestone_entries().expect("read");
    assert_eq!(stored, entries);
    let again = start(&net, &scratch, true, FORGED).expect("the start");
    assert_eq!(again.path, RestorePath::FromRecords);
}

/// A store whose state and applied entries an earlier build's `state clear` deleted together (the
/// rows of one chunk that deletes the state and the entries, as that build's store step did): it
/// holds blocks and no applied entry at height 1, so it cannot show what its blocks were applied
/// under. On every chain, whether or not it enforces finality, the start refuses it before any
/// replay, whatever the file says: with the file the chain was forged under, with changed later
/// entries, and with a first entry that adds or drops `finality.rulesFrom`. The refusal names
/// height 1 and the remedy, nothing is written, and a second start is refused alike.
#[test]
fn a_store_with_blocks_and_no_applied_entry_at_height_1_is_refused_on_every_chain() {
    for enforced in [false, true] {
        let scratch = Scratch::new(if enforced {
            "fin3-entries-none"
        } else {
            "fin3-entries-none-lifted"
        });
        let net = Arc::new(Net::with_milestones(4, 2, milestones(enforced, FORGED)));
        let state = stored_chain(&net, &scratch);
        let mut store = scratch.open();
        let mut writer = store.begin().expect("a chunk");
        writer.delete_state().expect("the state tables");
        writer.delete_milestone_entries().expect("the entries");
        writer.commit().expect("the chunk");
        drop(store);
        assert!(stored_heights(&scratch).is_empty());

        for (key, delays) in [
            (enforced, FORGED),
            (enforced, (8, 9)),
            (!enforced, FORGED),
            (enforced, FORGED),
        ] {
            let refused = match start(&net, &scratch, key, delays) {
                Err(refused) => refused,
                Ok(restored) => panic!("enforced {enforced}: started ({:?})", restored.path),
            };
            assert_eq!(refused, StartError::NoFirstEntry, "enforced {enforced}");
            assert_eq!(
                refused.to_string(),
                "the store holds blocks and no applied milestone entry at height 1: delete the database and let the node sync again"
            );
            let store = scratch.open();
            assert!(stored_heights(&scratch).is_empty(), "enforced {enforced}");
            assert!((store.database().state_records().expect("read").chain).is_empty());
            assert_eq!(
                store.database().tip_height().expect("a tip"),
                Some(state.height())
            );
        }
    }
}

/// A store that keeps its state records and loses its applied entries (the rows of one chunk that
/// deletes the entries and nothing else): the records could be read, but the entry at height 1 is
/// gone, so the start refuses it on every chain before the records are loaded, whatever the file
/// says. Nothing is written: the entries stay empty and the records stay in the store.
#[test]
fn a_store_with_its_records_and_no_applied_entries_is_refused_before_the_records_are_read() {
    for enforced in [false, true] {
        let scratch = Scratch::new(if enforced {
            "fin3-entries-records-none"
        } else {
            "fin3-entries-records-none-lifted"
        });
        let net = Arc::new(Net::with_milestones(4, 2, milestones(enforced, FORGED)));
        let state = stored_chain(&net, &scratch);
        let records = scratch.open().database().state_records().expect("read");
        assert!(!records.chain.is_empty());
        let mut store = scratch.open();
        let mut writer = store.begin().expect("a chunk");
        writer.delete_milestone_entries().expect("the entries");
        writer.commit().expect("the chunk");
        drop(store);
        assert!(stored_heights(&scratch).is_empty());

        for (key, delays) in [(enforced, FORGED), (enforced, (8, 9)), (!enforced, FORGED)] {
            let refused = match start(&net, &scratch, key, delays) {
                Err(refused) => refused,
                Ok(restored) => panic!("enforced {enforced}: started ({:?})", restored.path),
            };
            assert_eq!(refused, StartError::NoFirstEntry, "enforced {enforced}");
            assert!(stored_heights(&scratch).is_empty(), "enforced {enforced}");
            let store = scratch.open();
            assert_eq!(
                store.database().state_records().expect("read").chain,
                records.chain,
                "enforced {enforced}"
            );
            assert_eq!(
                store.database().tip_height().expect("a tip"),
                Some(state.height())
            );
        }
    }
}

/// A store whose applied entries are all at later heights (the entry at height 1 is gone, the
/// entries at 3 and 12 stay): a later entry cannot stand for the first one, so the start refuses
/// it on every chain, with the file the chain was forged under and with changed later entries,
/// and the entries it holds are left as they are.
#[test]
fn a_store_whose_applied_entries_are_all_at_later_heights_is_refused_on_every_chain() {
    for enforced in [false, true] {
        let scratch = Scratch::new(if enforced {
            "fin3-entries-later-only"
        } else {
            "fin3-entries-later-only-lifted"
        });
        let net = Arc::new(Net::with_milestones(4, 2, milestones(enforced, FORGED)));
        stored_chain(&net, &scratch);
        let mut store = scratch.open();
        let later: Vec<MilestoneEntryRow> = (store.database().milestone_entries())
            .expect("the entries")
            .into_iter()
            .filter(|entry| entry.height > 1)
            .collect();
        assert_eq!(
            later.iter().map(|entry| entry.height).collect::<Vec<_>>(),
            vec![3, 12]
        );
        let mut chunk = store.database_mut().begin().expect("a chunk");
        chunk.delete_milestone_entries().expect("the entries");
        for row in &later {
            chunk.put_milestone_entry(row).expect("a later entry");
        }
        chunk.commit().expect("the chunk");
        drop(store);
        assert_eq!(stored_heights(&scratch), vec![3, 12]);

        for (key, delays) in [(enforced, FORGED), (enforced, (8, 9)), (!enforced, FORGED)] {
            let refused = match start(&net, &scratch, key, delays) {
                Err(refused) => refused,
                Ok(restored) => panic!("enforced {enforced}: started ({:?})", restored.path),
            };
            assert_eq!(refused, StartError::NoFirstEntry, "enforced {enforced}");
            assert_eq!(stored_heights(&scratch), vec![3, 12], "enforced {enforced}");
        }
    }
}

/// The stores a node makes in normal operation hold the entry at height 1 from the first start
/// on, on every chain: the first start writes it with the genesis block, so a store whose only
/// block is the genesis block starts again (from its records, and by a replay after `state
/// clear`), and so does a store with blocks after `state clear`, after `snapshot rollback` and
/// after a replay that adopted the configured entries.
#[test]
fn a_first_start_writes_the_entry_at_height_1_and_every_later_start_finds_it() {
    for enforced in [true, false] {
        let name = format!("fin3-first-start-{enforced}");
        let scratch = Scratch::new(&name);
        let net = Arc::new(Net::with_milestones(4, 2, milestones(enforced, FORGED)));
        assert!(
            scratch
                .open()
                .database()
                .tip_height()
                .expect("a tip")
                .is_none()
        );
        let first = start(&net, &scratch, enforced, FORGED).expect("the first start");
        assert_eq!(first.path, RestorePath::FirstStart, "{name}");
        assert_eq!(stored_heights(&scratch), [1], "{name}");
        let again = start(&net, &scratch, enforced, FORGED).expect("the second start");
        assert_eq!(again.path, RestorePath::FromRecords, "{name}");
        clear(&scratch);
        assert_eq!(stored_heights(&scratch), [1], "{name}");
        let replayed = start(&net, &scratch, enforced, FORGED).expect("the start after a clear");
        assert_eq!(replayed.path, RestorePath::Replayed, "{name}");
        assert_eq!(replayed.state, first.state, "{name}");
        assert_eq!(stored_heights(&scratch), [1], "{name}");

        // The same store with blocks: cleared, replayed, rolled back, replayed, read back.
        let state = stored_chain(&net, &scratch);
        assert_eq!(stored_heights(&scratch), [1, 3, 12], "{name}");
        clear(&scratch);
        let replayed = start(&net, &scratch, enforced, FORGED).expect("the start after a clear");
        assert_eq!(replayed.path, RestorePath::Replayed, "{name}");
        assert_eq!(replayed.state, state, "{name}");
        assert_eq!(stored_heights(&scratch), [1, 3, 12], "{name}");
        roll_back_to_9(&net, &scratch, state.height());
        assert_eq!(stored_heights(&scratch), [1, 3], "{name}");
        let replayed = start(&net, &scratch, enforced, FORGED).expect("the start after a rollback");
        assert_eq!(replayed.path, RestorePath::Replayed, "{name}");
        assert_eq!(stored_heights(&scratch), [1, 3], "{name}");
        let again = start(&net, &scratch, enforced, FORGED).expect("the next start");
        assert_eq!(again.path, RestorePath::FromRecords, "{name}");
    }
}

/// On a chain that does not enforce finality the commands keep the entries too, and the start
/// replays as before: with a changed entry at or below the tip it adopts the configured entries
/// (the stored rows after the start are the configured ones, as they were when the commands
/// deleted them), and the start after it reads the records back.
#[test]
fn on_a_chain_that_does_not_enforce_finality_the_start_after_a_recovery_command_replays_as_before()
{
    let changed = (8, 9);
    let configured = |delays| {
        let rows = heartwood_blockchain::milestones::entry_rows(&milestones(false, delays));
        rows.into_iter()
            .filter(|row| row.height <= 14)
            .collect::<Vec<MilestoneEntryRow>>()
    };
    // `state clear`.
    let scratch = Scratch::new("fin3-entries-lifted-clear");
    let net = Arc::new(Net::with_milestones(4, 2, milestones(false, FORGED)));
    let state = stored_chain(&net, &scratch);
    let mut store = scratch.open();
    rollback::clear_state(store.database_mut()).expect("the clear");
    drop(store);
    assert_eq!(stored_heights(&scratch), [1, 3, 12]);
    let replayed = start(&net, &scratch, false, changed).expect("the start");
    assert_eq!(replayed.path, RestorePath::Replayed);
    assert_eq!(replayed.state, state);
    let stored = scratch.open().database().milestone_entries().expect("read");
    assert_eq!(stored, configured(changed));
    let again = start(&net, &scratch, false, changed).expect("the start");
    assert_eq!(again.path, RestorePath::FromRecords);

    // `snapshot rollback` to height 9 (block 7).
    let scratch = Scratch::new("fin3-entries-lifted-rollback");
    let net = Arc::new(Net::with_milestones(4, 2, milestones(false, FORGED)));
    let state = stored_chain(&net, &scratch);
    let mut store = scratch.open();
    let plan = rollback::plan_on(
        store.database(),
        (Some(9), None),
        state.height(),
        &net.milestones,
    )
    .expect("a plan");
    rollback::roll_back(&mut store, &plan).expect("the rollback");
    drop(store);
    assert_eq!(stored_heights(&scratch), [1, 3]);
    let replayed = start(&net, &scratch, false, changed).expect("the start");
    assert_eq!(replayed.path, RestorePath::Replayed);
    let stored = scratch.open().database().milestone_entries().expect("read");
    let below: Vec<MilestoneEntryRow> = configured(changed)
        .into_iter()
        .filter(|row| row.height <= plan.target)
        .collect();
    assert_eq!(stored, below);
}

/// An applied entry exactly at the tip a command leaves is kept and compared: at the landing block
/// of `snapshot rollback` (block 7) and at the tip of `state clear` (block 14). Changed, the start
/// is refused with its height; unchanged, it replays.
#[test]
fn an_entry_exactly_at_the_tip_a_recovery_command_leaves_is_kept_and_compared() {
    // `snapshot rollback` to height 9, landing on block 7, which carries an entry.
    let forged = [(3, 6), (7, 8), (12, 7)];
    let scratch = Scratch::new("fin3-entries-at-landing");
    let net = Arc::new(Net::with_milestones(4, 2, milestones_at(true, &forged)));
    let state = stored_chain(&net, &scratch);
    assert_eq!(stored_heights(&scratch), [1, 3, 7, 12]);
    roll_back_to_9(&net, &scratch, state.height());
    assert_eq!(
        stored_heights(&scratch),
        [1, 3, 7],
        "the entry at the landing block stays"
    );
    let changed = milestones_at(true, &[(3, 6), (7, 9), (12, 7)]);
    assert_eq!(refused_at(start_with(&net, &scratch, changed)), 7);
    assert_eq!(stored_heights(&scratch), [1, 3, 7]);
    let replayed = start_with(&net, &scratch, milestones_at(true, &forged)).expect("the start");
    assert_eq!(replayed.path, RestorePath::Replayed);
    assert_eq!(stored_heights(&scratch), [1, 3, 7]);

    // `state clear` of a chain whose tip, block 14, carries an entry.
    let forged = [(3, 6), (14, 8)];
    let scratch = Scratch::new("fin3-entries-at-tip");
    let net = Arc::new(Net::with_milestones(4, 2, milestones_at(true, &forged)));
    let state = stored_chain(&net, &scratch);
    assert_eq!(state.height(), 14);
    assert_eq!(stored_heights(&scratch), [1, 3, 14]);
    clear(&scratch);
    assert_eq!(
        stored_heights(&scratch),
        [1, 3, 14],
        "the entry at the tip stays"
    );
    let changed = milestones_at(true, &[(3, 6), (14, 9)]);
    assert_eq!(refused_at(start_with(&net, &scratch, changed)), 14);
    let replayed = start_with(&net, &scratch, milestones_at(true, &forged)).expect("the start");
    assert_eq!(replayed.path, RestorePath::Replayed);
    assert_eq!(replayed.state, state);
    assert_eq!(stored_heights(&scratch), [1, 3, 14]);
}

/// On a chain that does not enforce finality a file that moves an applied entry (from height 3 to
/// height 4) is adopted after either command, as before: the start replays, the stored entries are
/// the moved ones, and the start after it reads the records back.
#[test]
fn on_a_chain_that_does_not_enforce_finality_a_moved_entry_is_adopted_after_a_recovery_command() {
    let forged = [(3, 6), (12, 7)];
    let moved = [(4, 6), (12, 7)];
    for (name, rolled_back) in [
        ("fin3-entries-moved-clear", false),
        ("fin3-entries-moved-rollback", true),
    ] {
        let scratch = Scratch::new(name);
        let net = Arc::new(Net::with_milestones(4, 2, milestones_at(false, &forged)));
        let state = stored_chain(&net, &scratch);
        if rolled_back {
            roll_back_to_9(&net, &scratch, state.height());
        } else {
            clear(&scratch);
        }
        let replayed = start_with(&net, &scratch, milestones_at(false, &moved)).expect("the start");
        assert_eq!(replayed.path, RestorePath::Replayed, "{name}");
        let expected: &[u32] = if rolled_back { &[1, 4] } else { &[1, 4, 12] };
        assert_eq!(stored_heights(&scratch), expected, "{name}");
        let again =
            start_with(&net, &scratch, milestones_at(false, &moved)).expect("the next start");
        assert_eq!(again.path, RestorePath::FromRecords, "{name}");
        assert_eq!(again.state, replayed.state, "{name}");
    }
}

/// A store of a chain that enforces finality, started with a file whose first entry no longer
/// sets `finality.rulesFrom` (everything else as forged) after `state clear`: the first entry is
/// compared before the start decides from that file whether the chain enforces finality, so the
/// start is refused at height 1, nothing is written, and the file the chain was forged under
/// replays it.
#[test]
fn after_state_clear_a_first_entry_without_the_enforcement_key_is_refused_at_height_1() {
    let scratch = Scratch::new("fin3-first-entry-clear");
    let net = Arc::new(Net::with_milestones(4, 2, milestones(true, FORGED)));
    let state = stored_chain(&net, &scratch);
    clear(&scratch);
    let entries = scratch.open().database().milestone_entries().expect("read");

    assert_eq!(refused_at(start(&net, &scratch, false, FORGED)), 1);
    let store = scratch.open();
    assert_eq!(store.database().milestone_entries().expect("read"), entries);
    assert!((store.database().state_records().expect("read").chain).is_empty());
    drop(store);

    let replayed = start(&net, &scratch, true, FORGED).expect("the start");
    assert_eq!(replayed.path, RestorePath::Replayed);
    assert_eq!(replayed.reason, Some(ReplayReason::NoState));
    assert_eq!(replayed.state, state);
}

/// The same after `snapshot rollback` to height 9 (landing on block 7): refused at height 1 with
/// the kept entries in place.
#[test]
fn after_a_rollback_a_first_entry_without_the_enforcement_key_is_refused_at_height_1() {
    let scratch = Scratch::new("fin3-first-entry-rollback");
    let net = Arc::new(Net::with_milestones(4, 2, milestones(true, FORGED)));
    let state = stored_chain(&net, &scratch);
    roll_back_to_9(&net, &scratch, state.height());
    assert_eq!(stored_heights(&scratch), [1, 3]);

    assert_eq!(refused_at(start(&net, &scratch, false, FORGED)), 1);
    assert_eq!(stored_heights(&scratch), [1, 3]);
    let replayed = start(&net, &scratch, true, FORGED).expect("the start");
    assert_eq!(replayed.path, RestorePath::Replayed);
    assert_eq!(replayed.reason, Some(ReplayReason::NoState));
}

/// The same with no recovery command at all: the records of a chain that enforces finality do
/// not read under the other forms, and the start, which would replay, is refused at height 1 first;
/// the file the chain was forged under reads the records back.
#[test]
fn a_first_entry_without_the_enforcement_key_is_refused_at_height_1_on_a_store_with_its_records() {
    let scratch = Scratch::new("fin3-first-entry-records");
    let net = Arc::new(Net::with_milestones(4, 2, milestones(true, FORGED)));
    let state = stored_chain(&net, &scratch);
    let entries = scratch.open().database().milestone_entries().expect("read");

    assert_eq!(refused_at(start(&net, &scratch, false, FORGED)), 1);
    assert_eq!(
        scratch.open().database().milestone_entries().expect("read"),
        entries
    );
    let again = start(&net, &scratch, true, FORGED).expect("the start");
    assert_eq!(again.path, RestorePath::FromRecords);
    assert_eq!(again.state, state);
}

/// On a chain that does not enforce finality a changed first entry (another revoke delay) is
/// refused at height 1 after either command too, where the start replayed and adopted it; the
/// unchanged file replays as before.
#[test]
fn on_a_chain_that_does_not_enforce_finality_a_changed_first_entry_is_refused_after_a_recovery_command()
 {
    for (name, rolled_back) in [
        ("fin3-first-entry-lifted-clear", false),
        ("fin3-first-entry-lifted-rollback", true),
    ] {
        let scratch = Scratch::new(name);
        let net = Arc::new(Net::with_milestones(4, 2, milestones(false, FORGED)));
        let state = stored_chain(&net, &scratch);
        if rolled_back {
            roll_back_to_9(&net, &scratch, state.height());
        } else {
            clear(&scratch);
        }
        let kept = stored_heights(&scratch);
        assert_eq!(
            refused_at(start_with(&net, &scratch, changed_milestones(false, false))),
            1,
            "{name}"
        );
        assert_eq!(stored_heights(&scratch), kept, "{name}");
        let replayed = start(&net, &scratch, false, FORGED).expect("the start");
        assert_eq!(replayed.path, RestorePath::Replayed, "{name}");
        assert_eq!(stored_heights(&scratch), kept, "{name}");
    }
}
