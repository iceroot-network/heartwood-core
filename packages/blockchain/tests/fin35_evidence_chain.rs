//! A double sign on a chain of signed blocks through the block processor, on a chain by slot of four
//! seats that enforces finality with an election check every round. The double signer makes two
//! legal blocks for one slot (one carries a transfer the other does not), each signed once with its
//! key in force, and the first is applied; the next producer carries the `EVIDENCE` of the two
//! headers and a validator's registration. The accused is jailed and withheld, leaves at the next
//! election check for the validator registered beside the evidence, and forges blocks that pay its share of the reward to the burned counter
//! until it leaves. A follower that applies the same blocks holds the same state after every block,
//! and a replay of the chain from the genesis block ends in it too. Nothing here alters a byte or a
//! signature.

mod common;
mod lifted;

use common::LATE;
use heartwood_crypto::blocks::decode_block;
use heartwood_crypto::transactions::builders::evidence_transaction;
use heartwood_state::finality::penalties::{Evidence, SignedHeader};
use heartwood_transactions::pool_query::tx_rules;
use lifted::{Lifted, SetHash};

/// The header and witness of a block's bytes as one signed header of an evidence object.
fn signed_header(bytes: &[u8]) -> SignedHeader {
    let block = decode_block(bytes, |version, _| version == 1, true).expect("a block");
    SignedHeader::new(&block.header, &block.witness).expect("a signed header")
}

#[test]
fn a_double_sign_is_jailed_on_a_chain_of_signed_blocks() {
    let net = lifted::net_enforced(1);
    let mut chain = Lifted::new(&net);
    let mut follower = net.genesis_state();
    let follow = |chain: &Lifted<'_>, follower: &mut heartwood_state::State| {
        let bytes = chain.blocks.last().expect("a block").clone();
        net.process(follower, bytes, LATE).expect("the follower");
        assert_eq!(*follower, chain.state);
    };
    // The double sign in slot 1: two blocks of its producer, the first applied.
    let slot = 1;
    let accused = chain.scheduled(slot);
    let first = chain.forge(slot, &[], SetHash::Round);
    let second = chain.forge(slot, &[chain.transfer(1, 2, 1)], SetHash::Round);
    assert_ne!(first, second);
    chain.apply(first.clone()).expect("the first block");
    follow(&chain, &mut follower);
    // The next producer carries the evidence, and a validator registers that can take the seat.
    let object = Evidence::new(signed_header(&first), signed_header(&second)).expect("an object");
    let tx = evidence_transaction(&object.encode(), &tx_rules(net.milestones.at(2)))
        .expect("an evidence");
    assert_ne!(chain.scheduled(slot + 1), accused);
    let register = chain.register(0, "extraseat");
    chain.accept(slot + 1, &[tx, register]);
    follow(&chain, &mut follower);
    let evidence_round = chain.state.round().number();
    let record = (chain.state.rules())
        .and_then(|rules| rules.penalty(&accused).copied())
        .expect("a record");
    assert_eq!(record.last_round, evidence_round);
    assert_eq!(record.evidence_height, chain.state.height());
    // Forge every slot until the accused has left the seated set.
    let mut leaving_recorded = None;
    let mut withheld_blocks = 0;
    let mut slot = slot + 2;
    while chain.state.round().seated().contains(&accused) {
        assert!(slot < 80, "the accused left");
        let producer = chain.scheduled(slot);
        let before = chain.state.clone();
        chain.accept(slot, &[]);
        follow(&chain, &mut follower);
        if let Some(pending) = (chain.state.rules()).and_then(|r| r.set_change().pending)
            && leaving_recorded.is_none()
            && pending.election_height == chain.state.height()
        {
            leaving_recorded = Some(pending.leaving);
        }
        if producer == accused {
            let burned = |state: &heartwood_state::State| {
                (state
                    .ledger()
                    .supply()
                    .get(&heartwood_primitives::AssetId::ROOT))
                .expect("ROOT")
                .burned
            };
            assert!(
                burned(&chain.state) > burned(&before),
                "a withheld block burns"
            );
            withheld_blocks += 1;
        }
        slot += 1;
    }
    assert_eq!(
        leaving_recorded,
        Some(accused),
        "the jailed validator leaves first"
    );
    assert!(
        withheld_blocks > 0,
        "the accused forged while it was seated"
    );
    // A replay of the whole chain from the genesis block ends in the same state.
    let mut replayed = net.genesis_state();
    for bytes in &chain.blocks {
        net.process(&mut replayed, bytes.clone(), LATE)
            .expect("replayed");
    }
    assert_eq!(replayed, chain.state);
}

/// The double sign's chain with a consensus-key update of another validator in the evidence block,
/// written block by block to a node store through the commit's rows. After every block the store is
/// closed and a start reads the state back from its records (the chain record's rules part, the
/// tails of the validator and key-index records with the penalty, its pair, the registration and
/// the replaced key), equal to the running state; the state read back at the tip goes back to the
/// genesis block through the undo records the store put back.
#[test]
fn a_store_of_the_double_sign_chain_starts_from_its_records_after_every_block() {
    use common::Scratch;
    use heartwood_blockchain::{RestorePath, restore};
    let net = lifted::net_enforced(1);
    let mut chain = Lifted::new(&net);
    let slot = 1;
    let accused = chain.scheduled(slot);
    let first = chain.forge(slot, &[], SetHash::Round);
    let second = chain.forge(slot, &[chain.transfer(1, 2, 1)], SetHash::Round);
    chain.apply(first.clone()).expect("the first block");
    let object = Evidence::new(signed_header(&first), signed_header(&second)).expect("an object");
    let tx = evidence_transaction(&object.encode(), &tx_rules(net.milestones.at(2)))
        .expect("an evidence");
    let rotating = (chain.state.round().seated().iter().copied())
        .find(|v| *v != accused && *v != chain.scheduled(slot + 1))
        .expect("another validator");
    let register = chain.register(0, "extraseat");
    let update = chain.rotate(&rotating);
    chain.accept(slot + 1, &[tx, register, update]);
    for slot in slot + 2..slot + 14 {
        chain.accept(slot, &[]);
    }
    let rules = chain.state.rules().expect("an enforced chain");
    assert!(rules.penalty(&accused).is_some());
    let history = rules.penalties().history_of(&rotating).expect("a history");
    assert_eq!(history.entries.len(), 1, "the update was enacted");

    let scratch = Scratch::new("fin35-evidence-store");
    let mut store = scratch.open();
    let started = restore(&mut store, &net, &net.pinned, &net.genesis.bytes).expect("a start");
    assert_eq!(started.path, RestorePath::FirstStart);
    let mut state = started.state;
    let mut states = vec![state.clone()];
    for bytes in &chain.blocks {
        let processed = net
            .process(&mut state, bytes.clone(), LATE)
            .expect("a block");
        let mut writer = store.begin().expect("a chunk");
        writer
            .write_applied(&processed.block, &state, &processed.applied)
            .expect("the block's rows");
        writer.commit().expect("the chunk");
        states.push(state.clone());
        drop(store);
        store = scratch.open();
        let restored = restore(&mut store, &net, &net.pinned, &net.genesis.bytes).expect("a start");
        let height = state.height();
        assert_eq!(restored.path, RestorePath::FromRecords, "height {height}");
        assert_eq!(restored.state, state, "height {height}");
    }
    assert_eq!(state, chain.state);
    drop(store);
    let mut store = scratch.open();
    let mut back = (restore(&mut store, &net, &net.pinned, &net.genesis.bytes))
        .expect("a start")
        .state;
    for height in (2..=state.height()).rev() {
        back.revert_last_block()
            .unwrap_or_else(|error| panic!("the revert of {height}: {error}"));
        assert_eq!(&back, &states[height as usize - 2], "below {height}");
    }
}

/// The double sign's chain with a registration and a consensus-key update in the evidence block,
/// forged until the jailed validator has left its seat (the set change takes effect) and at least
/// fourteen slots on, written block by block to a node store. Every block is then taken back
/// through the store as the node does: a start reads the records back, the undo record the store
/// put back reverts the tip, and the revert's rows are written to the store; the next start reads
/// the records of the height below (the validator and key-index records the revert wrote back with
/// their tails) and holds the state of that height. A store written again to the tip and whose
/// state tables are cleared replays to the tip, and the start after it reads the replay's records.
#[test]
fn a_store_of_the_double_sign_chain_takes_every_block_back_and_starts_from_its_records() {
    use common::Scratch;
    use heartwood_blockchain::{ReplayReason, RestorePath, restore};
    use heartwood_state::digest::csd2;
    let net = lifted::net_enforced(1);
    let mut chain = Lifted::new(&net);
    let slot = 1;
    let accused = chain.scheduled(slot);
    let first = chain.forge(slot, &[], SetHash::Round);
    let second = chain.forge(slot, &[chain.transfer(1, 2, 1)], SetHash::Round);
    chain.apply(first.clone()).expect("the first block");
    let object = Evidence::new(signed_header(&first), signed_header(&second)).expect("an object");
    let tx = evidence_transaction(&object.encode(), &tx_rules(net.milestones.at(2)))
        .expect("an evidence");
    let rotating = (chain.state.round().seated().iter().copied())
        .find(|v| *v != accused && *v != chain.scheduled(slot + 1))
        .expect("another validator");
    let register = chain.register(0, "extraseat");
    let update = chain.rotate(&rotating);
    chain.accept(slot + 1, &[tx, register, update]);
    let mut next = slot + 2;
    while chain.state.round().seated().contains(&accused) || next < slot + 16 {
        assert!(next < 90, "the accused left");
        chain.accept(next, &[]);
        next += 1;
    }
    let rules = chain.state.rules().expect("an enforced chain");
    assert!(rules.set_change().sequence >= 1, "a set change took effect");
    let history = rules.penalties().history_of(&rotating).expect("a history");
    assert_eq!(history.entries.len(), 1, "the update was enacted");

    let scratch = Scratch::new("fin35-evidence-store-revert");
    let mut store = scratch.open();
    let started = restore(&mut store, &net, &net.pinned, &net.genesis.bytes).expect("a start");
    assert_eq!(started.path, RestorePath::FirstStart);
    let mut state = started.state;
    let mut states = vec![state.clone()];
    for bytes in &chain.blocks {
        let processed = net
            .process(&mut state, bytes.clone(), LATE)
            .expect("a block");
        let mut writer = store.begin().expect("a chunk");
        writer
            .write_applied(&processed.block, &state, &processed.applied)
            .expect("the block's rows");
        writer.commit().expect("the chunk");
        states.push(state.clone());
    }
    assert_eq!(state, chain.state);
    for height in (2..=state.height()).rev() {
        drop(store);
        store = scratch.open();
        let restored = restore(&mut store, &net, &net.pinned, &net.genesis.bytes).expect("a start");
        assert_eq!(
            restored.path,
            RestorePath::FromRecords,
            "the start at {height}"
        );
        let mut back = restored.state;
        assert_eq!(back, states[height as usize - 1], "the records at {height}");
        let (_, undo) = back
            .newest_undo()
            .expect("the undo record the store put back");
        let undo = undo.clone();
        back.revert_last_block()
            .unwrap_or_else(|error| panic!("the revert of {height}: {error}"));
        assert_eq!(back, states[height as usize - 2], "below {height}");
        assert_eq!(
            csd2(&back).expect("a digest").height_digest,
            csd2(&states[height as usize - 2])
                .expect("a digest")
                .height_digest
        );
        let mut writer = store.begin().expect("a chunk");
        writer
            .write_reverted(&back, &undo)
            .expect("the revert's rows");
        writer.commit().expect("the chunk");
    }
    drop(store);
    let mut store = scratch.open();
    let restored = restore(&mut store, &net, &net.pinned, &net.genesis.bytes).expect("a start");
    assert_eq!(restored.state, states[0], "the genesis state");

    drop(store);
    let replay = Scratch::new("fin35-evidence-store-replay");
    let mut store = replay.open();
    let mut again = (restore(&mut store, &net, &net.pinned, &net.genesis.bytes))
        .expect("a start")
        .state;
    for bytes in &chain.blocks {
        let processed = net
            .process(&mut again, bytes.clone(), LATE)
            .expect("a block");
        let mut writer = store.begin().expect("a chunk");
        writer
            .write_applied(&processed.block, &again, &processed.applied)
            .expect("the block's rows");
        writer.commit().expect("the chunk");
    }
    let mut writer = store.begin().expect("a chunk");
    writer.delete_state().expect("the state tables cleared");
    writer.commit().expect("the chunk");
    drop(store);
    let mut store = replay.open();
    let replayed = restore(&mut store, &net, &net.pinned, &net.genesis.bytes).expect("a start");
    assert_eq!(replayed.path, RestorePath::Replayed);
    assert_eq!(replayed.reason, Some(ReplayReason::NoState));
    assert_eq!(replayed.state, state);
    drop(store);
    let mut store = replay.open();
    let read = restore(&mut store, &net, &net.pinned, &net.genesis.bytes).expect("a start");
    assert_eq!(read.path, RestorePath::FromRecords);
    assert_eq!(read.state, state);
}
