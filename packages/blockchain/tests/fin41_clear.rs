//! The decided recovery records under the recovery commands (`docs/finality.md` section 14.2,
//! "Restart after application"; `docs/operating.md`, the recovery commands): `state clear` and
//! `snapshot rollback` keep the decisions of the blocks at or below the tip they leave, and a
//! decision of a removed block goes with its block. The next start compares the kept decisions with
//! the release's records before it replays, so a release that changed or dropped a decided record
//! is refused after a clear or a rollback exactly as it is without one, and the replay of the
//! unchanged release ends with the rows of a node that never cleared.
//!
//! Every block comes from the production builders with valid signatures and is written by the
//! production writer; the commands are the production `rollback::clear_state`, `plan_on` and
//! `roll_back`; every record is a plain value of a release's milestone file.

mod common;
mod lifted;

use common::{LATE, Net, Scratch};
use heartwood_blockchain::rollback::{clear_state, plan_on, roll_back};
use heartwood_blockchain::{ChainStore, Processed, RestorePath, Restored, StartError, restore};
use heartwood_database::{ChainRead, RecoveryRow};
use heartwood_primitives::Address;
use heartwood_state::State;
use lifted::{
    Lifted, SetHash, milestones_enforced, milestones_enforced_released, net_enforced, producer_in,
};

/// The election check every 24 rounds: none in the rounds these chains run.
const CADENCE: u32 = 24;
/// The last slot of round 4 (four seats; round `1 + slot / 4`).
const LAST_OF_ROUND_FOUR: u32 = 15;
/// The height of a release's entry that the chains here never reach.
const FAR: u32 = 100_000;

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// The entry of a release at `height` with the record of `round`, `set_id`, the anchor at
/// `anchor` with id `id` and the accounts `validators`.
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

fn id_at(net: &Net, blocks: &[Vec<u8>], at: u32) -> [u8; 32] {
    producer_in(net, blocks, at).expect("a block there").id
}

fn genesis_set(net: &Net) -> Vec<Address> {
    net.validators.iter().map(|v| v.account.address).collect()
}

/// `net` under the milestones of the release with the later entries `later`.
fn swap(net: &mut Net, later: &str) {
    net.milestones = match later {
        "" => milestones_enforced(CADENCE),
        _ => milestones_enforced_released(CADENCE, later),
    };
}

fn start(net: &Net, scratch: &Scratch) -> Result<(ChainStore, Restored), StartError> {
    let mut store = scratch.open();
    let restored = restore(&mut store, net, &net.pinned, &net.genesis.bytes)?;
    Ok((store, restored))
}

fn write(store: &mut ChainStore, processed: &Processed, state: &State) {
    let mut writer = store.begin().expect("a chunk");
    writer
        .write_applied(&processed.block, state, &processed.applied)
        .expect("the block's rows");
    writer.commit().expect("the chunk");
}

fn rows(scratch: &Scratch) -> Vec<RecoveryRow> {
    let store = scratch.open();
    store.database().recovery_decisions().expect("read")
}

/// The chain of the network without a record to the end of round 4: its blocks, the finalized
/// height after them and the height of the block that opens round 5.
fn to_round_four(base: &Net) -> (Vec<Vec<u8>>, u32, u32) {
    let mut chain = Lifted::new(base);
    for slot in 1..=LAST_OF_ROUND_FOUR {
        chain.accept(slot, &[]);
    }
    let finalized = chain.state.finalized_height().expect("a tally");
    assert!(finalized > 2 && finalized < chain.state.height());
    (chain.blocks.clone(), finalized, chain.state.height() + 1)
}

/// A store of the release `net` at `scratch`: the blocks of rounds 1 to 4, then the release's own
/// blocks of the slots `from` to `last` (the slots before `from` left empty), each judged by the
/// processor and written by the writer. The state after the last block.
fn run_from(net: &Net, scratch: &Scratch, blocks: &[Vec<u8>], (from, last): (u32, u32)) -> State {
    let (mut store, first) = start(net, scratch).expect("a first start");
    assert_eq!(first.path, RestorePath::FirstStart);
    let mut state = first.state;
    let mut chain = Lifted::new(net);
    for bytes in blocks {
        let processed = (net.process(&mut state, bytes.clone(), LATE))
            .unwrap_or_else(|error| panic!("a block of the chain: {error}"));
        write(&mut store, &processed, &state);
        chain.apply(bytes.clone()).expect("the same block");
    }
    for slot in from..=last {
        let bytes = chain.forge(slot, &[], SetHash::Round);
        let processed = (net.process(&mut state, bytes.clone(), LATE))
            .unwrap_or_else(|error| panic!("slot {slot}: {error}"));
        write(&mut store, &processed, &state);
        chain.apply(bytes).expect("the same block");
    }
    state
}

/// [`run_from`] with a block in every slot after round 4 up to `last`.
fn run(net: &Net, scratch: &Scratch, blocks: &[Vec<u8>], last: u32) -> State {
    run_from(net, scratch, blocks, (LAST_OF_ROUND_FOUR + 1, last))
}

/// The releases of the tests, by name: the later entries of each, on the chain `blocks` whose
/// finalized height after round 4 is `finalized`.
fn releases(base: &Net, blocks: &[Vec<u8>], finalized: u32) -> Vec<(&'static str, String)> {
    let set = genesis_set(base);
    let at = |height: u32| (height, id_at(base, blocks, height));
    let applied = entry(FAR, (5, 2), at(finalized), &set);
    let void = entry(FAR, (5, 2), at(finalized - 1), &set);
    // Two records of rounds 5 and 6, crossed by one block where round 5 stays empty.
    let both = format!("{void}{}", entry(FAR + 1, (6, 3), at(finalized), &set));
    vec![("applied", applied), ("void", void), ("both", both)]
}

/// What the crossing block decides under each release of [`releases`], as `(round, set_id,
/// applied)`, and the slot of that block: the first of round 5, or of round 6 for the two records.
fn decided(name: &str) -> (Vec<(u32, u32, bool)>, u32) {
    match name {
        "applied" => (vec![(5, 2, true)], LAST_OF_ROUND_FOUR + 1),
        "void" => (vec![(5, 2, false)], LAST_OF_ROUND_FOUR + 1),
        _ => (vec![(5, 2, false), (6, 3, true)], LAST_OF_ROUND_FOUR + 5),
    }
}

#[test]
fn a_replay_after_state_clear_ends_with_the_rows_of_a_node_that_never_cleared() {
    let mut net = net_enforced(CADENCE);
    let (blocks, finalized, crossing) = to_round_four(&net);
    for (name, later) in releases(&net, &blocks, finalized) {
        swap(&mut net, &later);
        let never = Scratch::new(&format!("fin41-clear-never-{name}"));
        let cleared = Scratch::new(&format!("fin41-clear-cleared-{name}"));
        let (decisions, first) = decided(name);
        let slots = (first, first + 5);
        let state = run_from(&net, &never, &blocks, slots);
        assert_eq!(run_from(&net, &cleared, &blocks, slots), state);
        let kept = rows(&never);
        let want: Vec<(u32, u32, bool, u32)> = (decisions.into_iter())
            .map(|(round, set_id, applied)| (round, set_id, applied, crossing))
            .collect();
        let got: Vec<(u32, u32, bool, u32)> = (kept.iter())
            .map(|row| (row.round, row.set_id, row.applied, row.height))
            .collect();
        assert_eq!(got, want, "{name}");
        assert_eq!(rows(&cleared), kept, "{name}");

        // The clear keeps the decisions of the blocks it keeps.
        {
            let mut store = cleared.open();
            clear_state(store.database_mut()).expect("the clear");
            assert_eq!(
                store.database().recovery_decisions().expect("read"),
                kept,
                "{name}"
            );
            assert!(store.database().integrity().expect("checked").is_ok());
        }
        // The start replays the stored blocks and ends with the rows of the node that never
        // cleared, row for row, and with its state.
        let (store, replayed) = start(&net, &cleared).expect("the start after the clear");
        assert_eq!(replayed.path, RestorePath::Replayed, "{name}");
        assert_eq!(replayed.state, state, "{name}");
        assert_eq!(
            store.database().recovery_decisions().expect("read"),
            rows(&never),
            "{name}"
        );
        drop(store);
        // The node that never cleared starts from its records with the same rows.
        let (store, read) = start(&net, &never).expect("the start of the other");
        assert_eq!(read.path, RestorePath::FromRecords, "{name}");
        assert_eq!(read.state, state, "{name}");
        assert_eq!(
            store.database().recovery_decisions().expect("read"),
            kept,
            "{name}"
        );
    }
}

#[test]
fn a_rollback_keeps_the_decision_of_a_block_it_keeps_and_takes_the_one_of_a_block_it_removes() {
    let mut net = net_enforced(CADENCE);
    let (blocks, finalized, crossing) = to_round_four(&net);
    let (_, later) = releases(&net, &blocks, finalized).remove(0);
    swap(&mut net, &later);
    let scratch = Scratch::new("fin41-clear-rollback");
    let state = run(&net, &scratch, &blocks, LAST_OF_ROUND_FOUR + 6);
    assert_eq!(state.round().number(), 6);
    let kept = rows(&scratch);
    assert_eq!(kept.len(), 1);

    // To the last block of round 5: the crossing block stays, and its decision with it.
    let target = {
        let mut store = scratch.open();
        let plan = plan_on(
            store.database(),
            (Some(i64::from(state.height() - 1)), None),
            state.height(),
            &net.milestones,
        )
        .expect("a plan");
        assert!(plan.target >= crossing && plan.target < state.height());
        roll_back(&mut store, &plan).expect("the rollback");
        assert_eq!(store.database().recovery_decisions().expect("read"), kept);
        plan.target
    };
    // A node that only ever held the blocks to that height has the same rows and state.
    let other = Scratch::new("fin41-clear-rollback-other");
    let slots_kept = LAST_OF_ROUND_FOUR + (target - (crossing - 1));
    let at_target = run(&net, &other, &blocks, slots_kept);
    assert_eq!(at_target.height(), target);
    let (store, replayed) = start(&net, &scratch).expect("the start after the rollback");
    assert_eq!(replayed.path, RestorePath::Replayed);
    assert_eq!(replayed.state, at_target);
    assert_eq!(
        store.database().recovery_decisions().expect("read"),
        rows(&other)
    );
    drop(store);

    // To the last block of round 4: the crossing block goes, and its decision with it.
    {
        let mut store = scratch.open();
        let plan = plan_on(
            store.database(),
            (Some(i64::from(crossing)), None),
            target,
            &net.milestones,
        )
        .expect("a plan");
        assert_eq!(plan.target, crossing - 1);
        roll_back(&mut store, &plan).expect("the rollback");
        assert!((store.database().recovery_decisions().expect("read")).is_empty());
    }
    let before = Scratch::new("fin41-clear-rollback-before");
    let at_four = run(&net, &before, &blocks, LAST_OF_ROUND_FOUR);
    assert!(rows(&before).is_empty());
    let (store, replayed) = start(&net, &scratch).expect("the start below the crossing block");
    assert_eq!(replayed.path, RestorePath::Replayed);
    assert_eq!(replayed.state, at_four);
    assert!((store.database().recovery_decisions().expect("read")).is_empty());
}

/// A store of the release `later` run two slots into round 6, then handed to `command`; the start
/// under `changed` must then be refused naming the record `(5, 2)` and the crossing block, as it is
/// before the command, and the unchanged release must still start by a replay.
fn refused_after(
    net: &mut Net,
    tag: &str,
    (later, changed): (&str, &str),
    (blocks, crossing): (&[Vec<u8>], u32),
    command: impl FnOnce(&mut ChainStore, &Net, u32),
) {
    swap(net, later);
    let scratch = Scratch::new(tag);
    let state = run(net, &scratch, blocks, LAST_OF_ROUND_FOUR + 6);
    let kept = rows(&scratch);
    let refusal = StartError::RecoveryChanged {
        round: 5,
        set_id: 2,
        height: crossing,
    };
    swap(net, changed);
    assert_eq!(start(net, &scratch).err(), Some(refusal.clone()), "{tag}");
    {
        let mut store = scratch.open();
        command(&mut store, net, state.height());
    }
    assert_eq!(start(net, &scratch).err(), Some(refusal), "{tag}");
    // The refused start changed nothing: the rows stand, and the release itself replays.
    assert_eq!(rows(&scratch), kept, "{tag}");
    swap(net, later);
    let (store, replayed) = start(net, &scratch).expect("the release itself");
    assert_eq!(replayed.path, RestorePath::Replayed, "{tag}");
    assert_eq!(
        store.database().recovery_decisions().expect("read"),
        kept,
        "{tag}"
    );
}

fn clear(store: &mut ChainStore, _: &Net, _: u32) {
    clear_state(store.database_mut()).expect("the clear");
}

/// The rollback from the tip in round 6 to the last block of round 5: the crossing block stays.
fn back_one_round(store: &mut ChainStore, net: &Net, tip: u32) {
    let plan = plan_on(
        store.database(),
        (Some(i64::from(tip - 1)), None),
        tip,
        &net.milestones,
    )
    .expect("a plan");
    roll_back(store, &plan).expect("the rollback");
}

#[test]
fn a_start_after_a_clear_or_a_rollback_refuses_a_release_that_changed_a_decided_record() {
    let mut net = net_enforced(CADENCE);
    let (blocks, finalized, crossing) = to_round_four(&net);
    let set = genesis_set(&net);
    let at = |height: u32| (height, id_at(&net, &blocks, height));
    let applied = entry(FAR, (5, 2), at(finalized), &set);
    let void = entry(FAR, (5, 2), at(finalized - 1), &set);
    let chain = (blocks.as_slice(), crossing);
    // The applied record with another set id.
    let other_set = entry(FAR, (5, 3), at(finalized), &set);
    let moved = entry(FAR, (5, 2), at(finalized + 1), &set);
    let net = &mut net;
    refused_after(
        net,
        "fin41-clear-set-id",
        (&applied, &other_set),
        chain,
        clear,
    );
    // The applied record with its anchor one block up the chain (still an ancestor).
    refused_after(net, "fin41-clear-anchor", (&applied, &moved), chain, clear);
    // The void record dropped from the release.
    refused_after(net, "fin41-clear-void-dropped", (&void, ""), chain, clear);
    // The rollback that keeps the crossing block, then the record with another set id.
    refused_after(
        net,
        "fin41-clear-rolled-back",
        (&applied, &other_set),
        chain,
        back_one_round,
    );
}
