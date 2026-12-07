//! The indexer's follower over a chain that crosses a recovery record (`docs/finality.md` section
//! 14.2, `indexer.md` 2.18 and section 4). A network of four seats that enforces finality is built
//! to the end of round 4 by the production builders; a release then appends an entry with a record
//! of round 5 whose anchor lies above the tally's finalized height, as a plain configuration value
//! of the milestone file. The block that opens round 5 applies the record: the tally is anchored
//! at the record's height, so the finalized height jumps there in one block.
//!
//! The follower takes the block as every block (the processor gives the round start the ids of the
//! chain, the observer reads the state it left): it saves the finalized height after the crossing
//! block, the round the block opened with the record's set sequence and seats, and sends
//! `block.finalized` once for each height from the parent's finalized height plus one to the
//! anchor, in height order, after the applied events of the crossing block. A removal of the
//! crossing block and a second application of it send nothing twice. Every block is signed
//! normally by the production builders; nothing is altered.

#![allow(
    dead_code,
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing,
    clippy::too_many_lines,
    clippy::missing_panics_doc,
    clippy::unwrap_used,
    clippy::expect_used
)]

#[path = "../../blockchain/tests/common/mod.rs"]
mod common;
#[path = "../../blockchain/tests/lifted/mod.rs"]
mod lifted;

use std::path::PathBuf;
use std::sync::Arc;

use common::{LATE, Net};
use heartwood_blockchain::CommitObserver;
use heartwood_indexer::sse::{EventReader, Kind};
use heartwood_indexer::{ChainPin, Health, IndexerObserver, Ingest};
use heartwood_primitives::Address;
use heartwood_state::State;
use lifted::{Lifted, SetHash, milestones_enforced_released, net_enforced, producer_in};

/// The election check every 24 rounds: none in the rounds these chains run.
const CADENCE: u32 = 24;
/// The last slot of round 4 (four seats; round `1 + slot / 4`).
const LAST_OF_ROUND_FOUR: u32 = 15;

/// A scratch directory removed at the end of the test.
struct Scratch(PathBuf);

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// An index of its own following `net`.
struct Indexer {
    _scratch: Scratch,
    file: PathBuf,
    observer: IndexerObserver,
    health: Health,
}

impl Indexer {
    fn new(net: &Net, name: &str) -> Indexer {
        let dir =
            std::env::temp_dir().join(format!("heartwood-fin41-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("a directory");
        let file = dir.join("index.sqlite");
        let chain = &net.chain_scope.chain;
        let pin = ChainPin {
            chain_id: chain.chain_id,
            genesis_hash: net.pinned.genesis_hash,
            ceremony_id: net.pinned.ceremony_id,
        };
        let index = heartwood_indexer::follower::open(&file, &pin).expect("an index");
        let health = Health::new();
        let mut observer = IndexerObserver::new(
            index,
            Ingest::new(Arc::new(net.milestones.clone())),
            net.genesis.bytes.clone(),
            health.clone(),
        );
        observer.restarted(&net.genesis_state());
        let indexer = Indexer {
            _scratch: Scratch(dir),
            file,
            observer,
            health,
        };
        indexer.healthy();
        indexer
    }

    fn healthy(&self) {
        assert_eq!(self.health.failure(), None, "the indexer stopped");
    }

    /// Give the indexer the block `bytes` the node `state` has just applied.
    fn hear(&mut self, state: &State, bytes: &[u8], applied: &heartwood_state::machine::Applied) {
        self.observer.applied(state, bytes, applied);
        self.healthy();
    }

    /// Every event the index sent, in order: its kind and height.
    fn events(&self) -> Vec<(Kind, u32)> {
        EventReader::open(&self.file)
            .expect("a reader")
            .after(0, 10_000)
            .expect("the events")
            .into_iter()
            .map(|event| (event.kind, event.height))
            .collect()
    }

    fn finalized_events(&self) -> Vec<(u32, [u8; 32])> {
        EventReader::open(&self.file)
            .expect("a reader")
            .after(0, 10_000)
            .expect("the events")
            .into_iter()
            .filter(|event| event.kind == Kind::BlockFinalized)
            .map(|event| (event.height, event.block_id))
            .collect()
    }

    fn rows<T>(
        &self,
        sql: &str,
        map: impl Fn(&rusqlite::Row<'_>) -> rusqlite::Result<T>,
    ) -> Vec<T> {
        let connection = rusqlite::Connection::open(&self.file).expect("the file");
        let mut statement = connection.prepare(sql).expect("a statement");
        statement
            .query_map([], map)
            .expect("rows")
            .collect::<Result<_, _>>()
            .expect("rows")
    }
}

/// The entry of a release at `height` with the record of `round`, `set_id`, the anchor at `anchor`
/// with id `id` and the accounts `validators`, as a later entry of the milestone file.
fn entry(
    height: u32,
    (round, set_id): (u32, u32),
    (anchor, id): (u32, [u8; 32]),
    validators: &[Address],
) -> String {
    let mut sorted = validators.to_vec();
    sorted.sort();
    let list: Vec<String> = sorted
        .iter()
        .map(|a| format!("\"{}\"", hex(a.as_bytes())))
        .collect();
    format!(
        r#", {{"height": {height}, "finality.recovery": {{"round": {round}, "setId": {set_id},
        "anchor": {{"height": {anchor}, "blockId": "{}"}}, "validators": [{}]}}}}"#,
        hex(&id),
        list.join(", ")
    )
}

/// The chain of a network without the record to the end of round 4: its blocks and the state
/// after them.
fn without_record(net: &Net) -> (Vec<Vec<u8>>, State) {
    let mut chain = Lifted::new(net);
    for slot in 1..=LAST_OF_ROUND_FOUR {
        chain.accept(slot, &[]);
    }
    (chain.blocks.clone(), chain.state.clone())
}

/// What the test needs of a chain built to the crossing: the network of the release, the blocks
/// before the crossing, the state after them, the anchor and the parent's finalized height.
struct Setup {
    net: Net,
    blocks: Vec<Vec<u8>>,
    before: State,
    anchor: u32,
    parent_finalized: u32,
    set: Vec<Address>,
}

/// A network whose release carries a record of round 5 anchored `lift` heights above the
/// tally's finalized height at the end of round 4.
fn setup(lift: u32) -> Setup {
    let net = net_enforced(CADENCE);
    let (blocks, before) = without_record(&net);
    let parent_finalized = before.finalized_height().expect("a tally");
    let anchor = parent_finalized + lift;
    assert!(anchor <= before.height(), "the anchor is an ancestor");
    let id = producer_in(&net, &blocks, anchor)
        .expect("a block there")
        .id;
    let set: Vec<Address> = net.validators.iter().map(|v| v.account.address).collect();
    let height = before.height() + 1;
    let net = net.released(milestones_enforced_released(
        CADENCE,
        &entry(height, (5, 2), (anchor, id), &set),
    ));
    Setup {
        net,
        blocks,
        before,
        anchor,
        parent_finalized,
        set,
    }
}

/// A node of the release and an index following it, taken through the blocks before the
/// crossing; the builder's chain holds the same blocks.
fn follow_to_crossing<'a>(
    setup: &'a Setup,
    indexer: &mut Indexer,
) -> (Lifted<'a>, State, Vec<[u8; 32]>) {
    let net = &setup.net;
    let mut node = net.genesis_state();
    let mut chain = Lifted::new(net);
    let mut ids = vec![*node.tip().id.as_bytes()];
    for bytes in &setup.blocks {
        let processed = net
            .process(&mut node, bytes.clone(), LATE)
            .unwrap_or_else(|error| panic!("a block before the record: {error}"));
        indexer.hear(&node, bytes, &processed.applied);
        chain.apply(bytes.clone()).expect("the same block");
        ids.push(*node.tip().id.as_bytes());
    }
    assert_eq!(node, setup.before);
    (chain, node, ids)
}

#[test]
fn the_follower_takes_the_crossing_block_and_names_each_height_the_record_makes_final() {
    let setup = setup(2);
    let net = &setup.net;
    let mut indexer = Indexer::new(net, "crossing");
    let (mut chain, mut node, mut ids) = follow_to_crossing(&setup, &mut indexer);
    let height = node.height() + 1;
    // Before the record's round the index named the heights up to the parent's finalized height.
    let before_events = indexer.finalized_events();
    let expected_before: Vec<u32> = (1..=setup.parent_finalized).collect();
    assert_eq!(
        before_events.iter().map(|e| e.0).collect::<Vec<_>>(),
        expected_before
    );

    // The opener of round 5 of a node of the release applies the record.
    let crossing = chain.forge(LAST_OF_ROUND_FOUR + 1, &[], SetHash::Round);
    let processed = net
        .process(&mut node, crossing.clone(), LATE)
        .unwrap_or_else(|error| panic!("the crossing block: {error}"));
    assert_eq!(processed.applied.recovery.len(), 1);
    assert!(processed.applied.recovery[0].applied);
    chain.apply(crossing.clone()).expect("the same block");
    indexer.hear(&node, &crossing, &processed.applied);
    ids.push(*node.tip().id.as_bytes());
    assert_eq!(node.height(), height);
    assert_eq!(node.finalized_height(), Some(setup.anchor));
    assert!(setup.anchor > setup.parent_finalized);

    // The index holds the tally's finalized height after the crossing block: the anchor.
    let held: Vec<(u32, u32)> = indexer.rows(
        "SELECT height, finalized FROM finality_heights WHERE height >= ?1 ORDER BY height"
            .replace("?1", &(height - 1).to_string())
            .as_str(),
        |row| Ok((row.get(0)?, row.get(1)?)),
    );
    assert_eq!(
        held,
        [(height - 1, setup.parent_finalized), (height, setup.anchor)]
    );

    // The round the crossing block opened: its number, the record's set sequence (the record skips
    // from 0 to 2) and the record's accounts in the seats.
    let opened: Vec<(u32, u32, u32, bool)> = indexer.rows(
        "SELECT height, round, sequence, checked FROM finality_rounds WHERE round = 5",
        |row| {
            Ok((
                row.get(0)?,
                row.get(1)?,
                row.get(2)?,
                row.get::<_, i64>(3)? == 1,
            ))
        },
    );
    assert_eq!(opened, [(height, 5, 2, false)]);
    assert_eq!(node.set_sequence(), 2);
    let seats: Vec<Vec<u8>> = indexer.rows(
        "SELECT validator FROM finality_seats WHERE round = 5 ORDER BY seat",
        |row| row.get(0),
    );
    let mut seated: Vec<Vec<u8>> = node
        .round()
        .seated()
        .iter()
        .map(|a| a.as_bytes().to_vec())
        .collect();
    assert_eq!(seats, seated);
    seated.sort();
    let mut set: Vec<Vec<u8>> = setup.set.iter().map(|a| a.as_bytes().to_vec()).collect();
    set.sort();
    assert_eq!(seated, set, "the record's set is seated");

    // One event per height from the parent's finalized height plus one to the anchor, in height
    // order, naming its own block, after the applied events of the crossing block and before the
    // next block's.
    let finalized = indexer.finalized_events();
    let expected: Vec<(u32, [u8; 32])> = (1..=setup.anchor)
        .map(|h| (h, ids[usize::try_from(h - 1).expect("an index")]))
        .collect();
    assert_eq!(finalized, expected);
    let order = indexer.events();
    let at = |kind: Kind, h: u32| {
        order
            .iter()
            .position(|seen| *seen == (kind, h))
            .unwrap_or_else(|| panic!("{kind:?} {h}"))
    };
    assert!(at(Kind::BlockApplied, height) < at(Kind::BlockFinalized, setup.parent_finalized + 1));
    for h in setup.parent_finalized + 1..setup.anchor {
        assert!(at(Kind::BlockFinalized, h) < at(Kind::BlockFinalized, h + 1));
    }
    assert_eq!(order.last(), Some(&(Kind::BlockFinalized, setup.anchor)));

    // The record's set forges on; each later block is heard, and the heights final in it are named
    // once, after the anchor.
    for slot in LAST_OF_ROUND_FOUR + 2..=LAST_OF_ROUND_FOUR + 8 {
        let bytes = chain.forge(slot, &[], SetHash::Round);
        let processed = net
            .process(&mut node, bytes.clone(), LATE)
            .unwrap_or_else(|error| panic!("slot {slot}: {error}"));
        chain.apply(bytes.clone()).expect("the same block");
        indexer.hear(&node, &bytes, &processed.applied);
        ids.push(*node.tip().id.as_bytes());
    }
    let last = node.finalized_height().expect("a tally");
    assert!(last > setup.anchor, "finality moves on after the record");
    let heights: Vec<u32> = indexer.finalized_events().iter().map(|e| e.0).collect();
    assert_eq!(heights, (1..=last).collect::<Vec<_>>());
    // The index and the node agree at every height from the crossing on.
    let held: Vec<(u32, u32)> = indexer.rows(
        "SELECT height, finalized FROM finality_heights ORDER BY height",
        |row| Ok((row.get(0)?, row.get(1)?)),
    );
    assert_eq!(held.last().map(|row| row.1), Some(last));
}

#[test]
fn a_removal_of_the_crossing_block_and_its_second_application_send_nothing_twice() {
    let setup = setup(2);
    let net = &setup.net;
    let mut indexer = Indexer::new(net, "removal");
    let (chain, mut node, _) = follow_to_crossing(&setup, &mut indexer);
    let height = node.height() + 1;
    let crossing = chain.forge(LAST_OF_ROUND_FOUR + 1, &[], SetHash::Round);
    let processed = net
        .process(&mut node, crossing.clone(), LATE)
        .expect("the crossing block");
    indexer.hear(&node, &crossing, &processed.applied);
    let sent = indexer.finalized_events();
    assert_eq!(sent.last().map(|e| e.0), Some(setup.anchor));

    // The node takes the block back (a demotion or a rollback): the index takes its rows back, the
    // events already sent stay, as indexer.md says.
    node.revert_last_block().expect("the revert");
    assert_eq!(node, setup.before);
    indexer.observer.reverted(&node);
    indexer.healthy();
    let held: Vec<u32> = indexer.rows("SELECT height FROM finality_heights ORDER BY height", |r| {
        r.get(0)
    });
    assert_eq!(held.last(), Some(&(height - 1)));
    let rounds: Vec<u32> = indexer.rows("SELECT round FROM finality_rounds ORDER BY round", |r| {
        r.get(0)
    });
    assert_eq!(rounds.last(), Some(&4));
    assert_eq!(indexer.finalized_events(), sent);

    // The same block applied again (the chain's own builder holds it): the index takes it as before
    // and names no height a second time.
    let processed = net
        .process(&mut node, crossing.clone(), LATE)
        .expect("the crossing block again");
    indexer.hear(&node, &crossing, &processed.applied);
    assert_eq!(indexer.finalized_events(), sent);
    let held: Vec<(u32, u32)> = indexer.rows(
        "SELECT height, finalized FROM finality_heights WHERE height = ?1"
            .replace("?1", &height.to_string())
            .as_str(),
        |row| Ok((row.get(0)?, row.get(1)?)),
    );
    assert_eq!(held, [(height, setup.anchor)]);

    // A start on the state the node holds after the crossing block finds the index at the same
    // tip.
    indexer.observer.restarted(&node);
    indexer.healthy();
}

#[test]
fn a_record_anchored_at_the_finalized_height_changes_the_finalized_height_by_nothing() {
    let setup = setup(0);
    let net = &setup.net;
    let mut indexer = Indexer::new(net, "level");
    let (chain, mut node, _) = follow_to_crossing(&setup, &mut indexer);
    let before = indexer.finalized_events();
    let crossing = chain.forge(LAST_OF_ROUND_FOUR + 1, &[], SetHash::Round);
    let processed = net
        .process(&mut node, crossing.clone(), LATE)
        .expect("the crossing block");
    assert!(processed.applied.recovery[0].applied);
    indexer.hear(&node, &crossing, &processed.applied);
    assert_eq!(node.finalized_height(), Some(setup.anchor));
    assert_eq!(setup.anchor, setup.parent_finalized);
    // The anchor is the height already final: no height is named again, the round is recorded.
    assert_eq!(indexer.finalized_events(), before);
    let opened: Vec<(u32, u32)> = indexer.rows(
        "SELECT round, sequence FROM finality_rounds WHERE round = 5",
        |row| Ok((row.get(0)?, row.get(1)?)),
    );
    assert_eq!(opened, [(5, 2)]);
}
