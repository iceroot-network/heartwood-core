//! The store and the restart over the operations that change the key index, the validator records
//! and the names: a key rotation, a second key, a name, and a validator's consensus key that is
//! enacted at the start of a round. Every block is built by the production builders, signed with a
//! valid key, processed and committed in a chunk of its own; after each commit the store is closed
//! and opened again, and the state it reads back must be the state in memory, read from the
//! records (not replayed).

mod common;

use common::{Knobs, LATE, Limits, Net, Scratch};
use heartwood_blockchain::{ChainStore, RestorePath, Restored, restore};
use heartwood_crypto::transactions::types::RotateTarget;
use heartwood_database::ChainRead;
use heartwood_primitives::mldsa::MlDsaSeed;
use heartwood_primitives::{Address, AnySecretKey, KeyRole};
use heartwood_state::State;
use heartwood_state::persist::export_records;

fn start(net: &Net, scratch: &Scratch) -> (ChainStore, Restored) {
    let mut store = scratch.open();
    let restored = restore(&mut store, net, &net.pinned, &net.genesis.bytes).expect("a start");
    (store, restored)
}

fn fresh_key() -> AnySecretKey {
    AnySecretKey::MlDsa65(MlDsaSeed::generate().expect("a seed"))
}

/// Process `bytes` as the next block of `state`, commit it in a chunk of its own, close the store,
/// open it again and compare what it reads back with the state in memory.
fn commit_and_reopen(
    net: &Net,
    scratch: &Scratch,
    store: ChainStore,
    state: &mut State,
    bytes: Vec<u8>,
) -> ChainStore {
    let mut store = store;
    let processed = net.process(state, bytes, LATE).expect("a valid block");
    let mut writer = store.begin().expect("a chunk");
    writer
        .write_applied(&processed.block, state, &processed.applied)
        .expect("the block's rows");
    writer.commit().expect("the chunk");
    drop(store);
    let (store, restored) = start(net, scratch);
    assert_eq!(
        restored.path,
        RestorePath::FromRecords,
        "height {}",
        state.height()
    );
    assert_eq!(restored.state, *state, "height {}", state.height());
    assert_eq!(
        export_records(&restored.state).expect("records"),
        export_records(state).expect("records"),
        "height {}",
        state.height()
    );
    store
}

#[test]
fn key_rotations_names_and_an_enacted_consensus_key_survive_the_store_without_a_replay() {
    let mut net = Net::new(3, 4, Limits::default());
    let scratch = Scratch::new("store-keys");
    let (store, first) = start(&net, &scratch);
    let mut store = store;
    let mut state: State = first.state;

    // Block 2: a rotation of the account key of others[0], a second key for others[1], a name for
    // others[2] and the validator update of validators[0]'s consensus key (enacted at round 2).
    let new_account = fresh_key();
    let second = fresh_key();
    let new_consensus = fresh_key();
    let rotate = net.signed(&state, &net.others[0], &|b| {
        b.key_rotate(
            RotateTarget::Account,
            b.prove(KeyRole::Account, &new_account).expect("proof"),
        )
        .expect("a rotation")
    });
    let register_second = net.signed(&state, &net.others[1], &|b| {
        b.second_key_register(b.prove(KeyRole::Second, &second).expect("proof"))
            .expect("a second key")
    });
    let name = net.signed(&state, &net.others[2], &|b| {
        b.name_register("zqkeys").expect("a name")
    });
    let update = net.signed(&state, &net.validators[0].account, &|b| {
        b.validator_update(
            KeyRole::Consensus,
            b.prove(KeyRole::Consensus, &new_consensus).expect("proof"),
        )
        .expect("an update")
    });
    let bytes = net.forge(
        &state,
        &[rotate, register_second, name, update],
        &Knobs::default(),
    );
    store = commit_and_reopen(&net, &scratch, store, &mut state, bytes);
    let mut states = vec![state.clone()];
    let v0: Address = net.validators[0].account.address;

    // The rotated account signs with its new key from here on.
    net.others[0].secret = new_account;

    // Blocks 3 to 9: transfers by the rotated account, over three rounds. The block that ends
    // round 1 starts round 2, which enacts the pending consensus key; from then on the validator's
    // blocks are signed with the new key.
    let mut pending = Some(new_consensus);
    for n in 0..7_usize {
        if state.round().number() >= 2
            && let Some(key) = pending.take()
        {
            net.validators[0].consensus = key;
        }
        let to = net.others[3].address;
        let transfer = net.transfer(&state, 0, to, 1_000 + n as u128);
        let bytes = net.forge(&state, &[transfer], &Knobs::default());
        store = commit_and_reopen(&net, &scratch, store, &mut state, bytes);
        states.push(state.clone());
    }
    assert!(pending.is_none(), "the run crossed into round 2");
    assert!(state.ledger().validators().get(&v0).is_some());
    assert!(store.database().integrity().expect("a check").is_ok());

    // Revert every block back to block 2, across the start of rounds 3 and 2 (which restored the
    // validator's old key), writing each revert to the store and reading it back.
    while state.height() > 2 {
        let undo = state.newest_undo().expect("an undo record").1.clone();
        state.revert_last_block().expect("a revert");
        let mut writer = store.begin().expect("a chunk");
        writer.write_reverted(&state, &undo).expect("the revert");
        writer.commit().expect("the chunk");
        drop(store);
        let (reopened, restored) = start(&net, &scratch);
        store = reopened;
        let index = usize::try_from(state.height() - 2).expect("an index");
        assert_eq!(state, states[index], "reverted to {}", state.height());
        assert_eq!(restored.path, RestorePath::FromRecords);
        assert_eq!(restored.state, state, "reverted to {}", state.height());
    }
}
