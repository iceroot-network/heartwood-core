//! The asset layer through the store: a chain that crosses the block at which the asset layer comes
//! into being, stored block by block, read back at every height, taken back block by block and
//! replayed from its blocks (`docs/spec/assets.md` section 14).
//!
//! The chain is by height, three seats, and a second entry at height 4 sets `seedbed.assets` and
//! `seedbed.timeLocks`. Every transaction is built by the production builders and signed with a
//! test key; every block is forged by the producer the rules schedule and processed by the real
//! processor; the store is a real file, closed and opened again between the steps. Nothing is
//! altered after it is built.
//!
//! Past the activation block the chain holds a creation with a distribution, a transfer of the new
//! asset, a time-locked transfer of two entries, an exit with a memo, and a claim of one entry.

pub mod common;

use common::{BURN_MINIMUM, Knobs, LATE, Net, SECONDARY, Scratch, TIERS};
use heartwood_blockchain::{
    ChainRules, ChainStore, ReplayReason, RestorePath, Restored, restore, rollback,
};
use heartwood_crypto::Milestones;
use heartwood_crypto::assets::EscrowId;
use heartwood_crypto::transactions::builders::Builder;
use heartwood_crypto::transactions::types::Operation;
use heartwood_crypto::transactions::{MemberKey, Transaction, TransactionId, UnsignedTransaction};
use heartwood_database::{AssetFilter, ChainRead, ChainWrite, EscrowFilter, StateRead, UndoRow};
use heartwood_primitives::{Address, Amount, AssetId, Hrp};
use heartwood_state::State;
use heartwood_state::persist::{export_layers, export_records};
use heartwood_transactions::handlers::transaction::fee_floor;
use heartwood_transactions::pool_query::tx_rules;

pub const SEATS: u8 = 3;
pub const BLOCK_TIME: u32 = 8;
/// The height of the entry that sets the switches; the block at which they take effect is found by
/// reading the milestones.
pub const ENTRY: u32 = 4;
pub const SUPPLY_OF_ASSET: u128 = 10_000_000;
pub const ONE_UNIT: u128 = 1_000_000;

pub fn file() -> String {
    format!(
        r#"{{"milestones": [{{"height": 1, "activeValidators": {SEATS}, "blockTime": {BLOCK_TIME},
        "block.headerVersions": [1], "transaction.formats": [1], "feeBasisPoints": 9000,
        "block.maxTransactions": 150, "block.maxPayload": 4194304,
        "block.maxTransactionBytes": 32768, "validator.revokeDelay": 5,
        "dynamicFees.minFee": "31250000000000", "dynamicFees.witnessAllowance": {{"ml-dsa-65": 3000}},
        "dynamicFees.addonBytes": {{"transfer": 85}}, "names.listVersion": 1,
        "burn.minimumAmount": "{BURN_MINIMUM}",
        "reward.tiers": ["{}", "{}", "{}", "{}", "{}"], "reward.secondary": "{SECONDARY}",
        "voteWeight.supplyThresholdBasisPoints": 500,
        "donations": [{{"address": "{}", "basisPoints": 500}}, {{"address": "{}", "basisPoints": 250}}]}},
        {{"height": {ENTRY}, "seedbed.assets": true, "seedbed.timeLocks": true,
        "timeLocks.maxEntries": 256, "timeLocks.minEntryWholeUnits": 1,
        "dynamicFees.addonBytes": {{"transfer": 85, "assetCreate": 2400000,
        "assetMetadataUpdate": 32000, "authorityPropose": 32000, "authorityAccept": 32000,
        "authorityCancel": 32000, "authorityRenounce": 32000, "assetExit": 0,
        "timeLockTransfer": 32000, "timeLockClaim": 0}}}}]}}"#,
        TIERS[0],
        TIERS[1],
        TIERS[2],
        TIERS[3],
        TIERS[4],
        Address::from_bytes([0x60; 32]).to_text(Hrp::Tice),
        Address::from_bytes([0x61; 32]).to_text(Hrp::Tice),
    )
}

pub fn net() -> Net {
    let milestones = Milestones::load_seedbed(&file(), Hrp::Tice, common::CHAIN_ID)
        .expect("the milestones with the asset entry");
    Net::with_milestones(SEATS, 4, milestones)
}

/// The height of the first block at which the switches are in force.
pub fn activation(net: &Net) -> u32 {
    (2..100)
        .find(|height| net.params(*height).seedbed_features().assets)
        .expect("the switch takes effect")
}

/// A transaction of `net.others[who]` for the block after `state`, built under the rules of that
/// block (so that the asset kinds are active) at the fee floor.
pub fn signed(
    net: &Net,
    state: &State,
    who: usize,
    memo: Option<&str>,
    build: &dyn Fn(&Builder<'_>) -> UnsignedTransaction<Operation>,
) -> Transaction<Operation> {
    let sender = &net.others[who];
    let height = state.height() + 1;
    let rules = tx_rules(net.params(height));
    let ctx = net.block_context(height);
    let nonce = state
        .ledger()
        .account(&sender.address)
        .map_or(0, |a| a.nonce())
        + 1;
    let mut fee = 0u128;
    for _ in 0..4 {
        let mut builder = Builder::new(
            sender.address,
            nonce,
            Amount::new(fee),
            &net.chain_scope,
            &rules,
        );
        if let Some(text) = memo {
            builder = builder.with_memo(text).expect("a memo");
        }
        let unsigned = build(&builder);
        let transaction = builder
            .sign(
                &unsigned,
                &[MemberKey {
                    member: 0,
                    secret: &sender.secret,
                }],
            )
            .expect("signed");
        let floor = fee_floor(&ctx, &transaction).expect("a fee floor");
        if fee >= floor {
            return transaction;
        }
        fee = floor;
    }
    panic!("the fee did not settle");
}

/// The chain being built over a store.
pub struct World<'n> {
    pub net: &'n Net,
    pub scratch: Scratch,
    pub store: ChainStore,
    pub state: State,
    /// The state after each block, from the genesis block.
    pub states: Vec<State>,
    pub asset: Option<AssetId>,
    pub lock: Option<(TransactionId, u32)>,
}

pub fn start(net: &Net, scratch: &Scratch) -> (ChainStore, Restored) {
    let mut store = scratch.open();
    let restored = restore(&mut store, net, &net.pinned, &net.genesis.bytes).expect("a start");
    (store, restored)
}

impl<'n> World<'n> {
    pub fn new(net: &'n Net, name: &str) -> World<'n> {
        let scratch = Scratch::new(name);
        let (store, first) = start(net, &scratch);
        World {
            net,
            scratch,
            store,
            states: vec![first.state.clone()],
            state: first.state,
            asset: None,
            lock: None,
        }
    }

    /// Forge, process and commit the next block over `txs`.
    pub fn block(&mut self, txs: &[Transaction<Operation>]) {
        let bytes = self.net.forge(&self.state, txs, &Knobs::default());
        let processed = self
            .net
            .process(&mut self.state, bytes, LATE)
            .expect("a valid block");
        let mut writer = self.store.begin().expect("a chunk");
        writer
            .write_applied(&processed.block, &self.state, &processed.applied)
            .expect("the block's rows");
        writer.commit().expect("the chunk");
        self.states.push(self.state.clone());
    }

    /// Close the store and start again from it.
    pub fn restart(&mut self) -> Restored {
        let dummy = self.scratch.open();
        let old = std::mem::replace(&mut self.store, dummy);
        drop(old);
        let (store, restored) = start(self.net, &self.scratch);
        self.store = store;
        restored
    }

    /// The slot the next block has when no slot is skipped.
    pub fn next_slot(&self) -> u32 {
        self.state.tip().timestamp / BLOCK_TIME + 1
    }

    /// The next block of the plan: relative to `act`, the activation block.
    fn plan(&mut self, act: u32) {
        let height = self.state.height() + 1;
        let net = self.net;
        let ones = net.others[0].address;
        let two = net.others[1].address;
        let three = net.others[2].address;
        let txs: Vec<Transaction<Operation>> = match height.checked_sub(act) {
            Some(1) => {
                let tx = signed(net, &self.state, 0, None, &|b| {
                    b.asset_create(
                        "Test asset",
                        "TST",
                        6,
                        SUPPLY_OF_ASSET,
                        None,
                        &[(two, 4 * ONE_UNIT)],
                    )
                    .expect("a creation")
                });
                vec![tx]
            }
            Some(2) => {
                let asset = self.created();
                vec![signed(net, &self.state, 0, None, &|b| {
                    b.transfer_asset(asset, &[(three, Amount::new(ONE_UNIT))])
                        .expect("a transfer of the asset")
                })]
            }
            Some(3) => {
                let asset = self.created();
                let unlock = self.next_slot() + 2;
                let tx = signed(net, &self.state, 0, None, &|b| {
                    b.time_lock_transfer(asset, &[(two, ONE_UNIT, unlock), (two, ONE_UNIT, unlock)])
                        .expect("a time-locked transfer")
                });
                self.lock = Some((tx.id(), unlock));
                vec![tx]
            }
            Some(4) => {
                let asset = self.created();
                vec![signed(net, &self.state, 1, Some("exit1"), &|b| {
                    b.asset_exit(asset, ONE_UNIT / 2).expect("an exit")
                })]
            }
            Some(6) => {
                let asset = self.created();
                let (lock, unlock) = self.lock.expect("a lock");
                assert!(
                    self.next_slot() >= unlock,
                    "the claim is after the unlock slot"
                );
                vec![signed(net, &self.state, 1, None, &|b| {
                    b.time_lock_claim(asset, &[EscrowId::time_lock(&lock, 0)])
                        .expect("a claim")
                })]
            }
            _ => vec![net.transfer(&self.state, 3, ones, 1_000 + u128::from(height))],
        };
        self.block(&txs);
        if height == act + 1 {
            let registry = self
                .state
                .ledger()
                .assets()
                .expect("the asset layer exists");
            self.asset = Some(*registry.iter().next().expect("one asset").0);
        }
    }

    pub fn created(&self) -> AssetId {
        self.asset.expect("the creation was made")
    }
}

/// Grow the chain to `to` over the plan.
pub fn grow(world: &mut World<'_>, act: u32, to: u32) {
    while world.state.height() < to {
        world.plan(act);
    }
}

#[test]
fn the_state_read_back_equals_the_state_in_memory_at_every_height_across_the_activation_block() {
    let net = net();
    let act = activation(&net);
    let mut world = World::new(&net, "ac1-store-restart");
    while world.state.height() < act + 7 {
        world.plan(act);
        let height = world.state.height();
        let state = world.state.clone();
        let restored = world.restart();
        assert_eq!(restored.path, RestorePath::FromRecords, "height {height}");
        assert_eq!(restored.state, state, "height {height}");
        assert_eq!(
            export_records(&restored.state).expect("records"),
            export_records(&state).expect("records"),
            "height {height}"
        );
        assert_eq!(
            export_layers(&restored.state),
            export_layers(&state),
            "the layers' records at height {height}"
        );
        assert_eq!(
            restored.state.ledger().assets().is_some(),
            height >= act,
            "the layer exists from the activation block, height {height}"
        );
        assert!(world.store.database().integrity().expect("a check").is_ok());
    }
    // The derived rows of the whole chain.
    let database = world.store.database();
    let asset = world.created();
    let (index, total) = database
        .asset_index_page(&AssetFilter::All, 0, 10)
        .expect("the index");
    assert_eq!(total, 1);
    assert_eq!(index[0].asset_id, *asset.as_bytes());
    assert_eq!(index[0].creator, *net.others[0].address.as_bytes());
    assert_eq!(index[0].height, act + 1);
    assert_eq!(index[0].symbol, b"TST".to_vec());
    let (exits, total) = database
        .asset_exits(asset.as_bytes(), 0, 10)
        .expect("the exits");
    assert_eq!(total, 1);
    assert_eq!(exits[0].height, act + 4);
    assert_eq!(exits[0].sender, *net.others[1].address.as_bytes());
    assert_eq!(exits[0].amount, ONE_UNIT / 2);
    assert_eq!(exits[0].memo, b"exit1".to_vec());
    let (escrow, total) = database
        .escrow_index_page(&EscrowFilter::default(), 0, 10)
        .expect("the escrow index");
    assert_eq!(total, 2);
    let (lock, _) = world.lock.expect("a lock");
    let claimed = EscrowId::time_lock(&lock, 0);
    let open = EscrowId::time_lock(&lock, 1);
    let row = |id: &EscrowId| {
        escrow
            .iter()
            .find(|r| r.escrow_id == *id.as_bytes())
            .expect("a row")
    };
    assert_eq!(row(&claimed).state, heartwood_database::ESCROW_CLAIMED);
    assert_eq!(row(&claimed).closed_height, Some(act + 6));
    assert_eq!(row(&open).state, heartwood_database::ESCROW_OPEN);
    assert_eq!(
        database
            .escrow_records_page(None, 10)
            .expect("records")
            .len(),
        1,
        "the claimed entry left the state rows"
    );
}

#[test]
fn a_revert_of_each_block_written_to_the_store_is_what_a_restart_reads_back() {
    let net = net();
    let act = activation(&net);
    let mut world = World::new(&net, "ac1-store-revert");
    grow(&mut world, act, act + 7);
    let states = world.states.clone();
    let tip = world.state.height();
    for height in (act - 1..=tip).rev() {
        let undo = world.state.newest_undo().expect("an undo record").1.clone();
        world.state.revert_last_block().expect("a revert");
        let mut writer = world.store.begin().expect("a chunk");
        writer
            .write_reverted(&world.state, &undo)
            .expect("the revert");
        writer.commit().expect("the chunk");
        assert_eq!(
            world.state,
            states[usize::try_from(height).expect("index") - 2]
        );
        let expected = world.state.clone();
        let restored = world.restart();
        assert_eq!(
            restored.path,
            RestorePath::FromRecords,
            "reverted from {height}"
        );
        assert_eq!(restored.state, expected, "reverted from {height}");
        assert_eq!(
            restored.state.ledger().assets().is_some(),
            height > act,
            "the layer is gone with its activation block, reverted from {height}"
        );
        assert!(world.store.database().integrity().expect("a check").is_ok());
    }
    // Nothing of the layer is left in the store below its activation block.
    let stored = world.store.database().state_records().expect("records");
    assert!(stored.assets.is_empty() && stored.escrow.is_empty());
    assert_eq!(stored.asset_layer, None);
    let database = world.store.database();
    assert_eq!(
        database
            .asset_index_page(&AssetFilter::All, 0, 10)
            .expect("index")
            .1,
        0
    );
    assert_eq!(
        database
            .escrow_index_page(&EscrowFilter::default(), 0, 10)
            .expect("index")
            .1,
        0
    );
    // The chain grows again from the reverted tip and crosses the activation block once more.
    grow(&mut world, act, act + 7);
    let again = world.state.clone();
    let restored = world.restart();
    assert_eq!(restored.state, again);
}

#[test]
fn the_derived_rows_are_rebuilt_by_a_replay_after_the_state_is_cleared() {
    let net = net();
    let act = activation(&net);
    let mut world = World::new(&net, "ac1-store-replay");
    grow(&mut world, act, act + 7);
    let records = export_records(&world.state).expect("records");
    let layers = export_layers(&world.state);
    let asset = world.created();
    let index_before = world
        .store
        .database()
        .asset_index_page(&AssetFilter::All, 0, 10)
        .expect("index");
    let exits_before = world
        .store
        .database()
        .asset_exits(asset.as_bytes(), 0, 10)
        .expect("exits");
    let escrow_before = world
        .store
        .database()
        .escrow_index_page(&EscrowFilter::default(), 0, 10)
        .expect("escrow");
    rollback::clear_state(world.store.database_mut()).expect("the clear");
    let cleared = world.store.database().state_records().expect("records");
    assert!(cleared.chain.is_empty() && cleared.assets.is_empty() && cleared.escrow.is_empty());
    assert_eq!(
        world
            .store
            .database()
            .asset_index_page(&AssetFilter::All, 0, 10)
            .expect("index")
            .1,
        0
    );
    let replayed = world.restart();
    assert_eq!(replayed.path, RestorePath::Replayed);
    assert_eq!(replayed.reason, Some(ReplayReason::NoState));
    assert_eq!(replayed.state, world.state);
    assert_eq!(export_records(&replayed.state).expect("records"), records);
    assert_eq!(export_layers(&replayed.state), layers);
    let database = world.store.database();
    assert_eq!(
        database
            .asset_index_page(&AssetFilter::All, 0, 10)
            .expect("index"),
        index_before
    );
    assert_eq!(
        database
            .asset_exits(asset.as_bytes(), 0, 10)
            .expect("exits"),
        exits_before
    );
    assert_eq!(
        database
            .escrow_index_page(&EscrowFilter::default(), 0, 10)
            .expect("escrow"),
        escrow_before
    );
    assert!(database.integrity().expect("a check").is_ok());
    let again = world.restart();
    assert_eq!(again.path, RestorePath::FromRecords);
    assert_eq!(again.state, world.state);
}

/// The form byte of the layer part of a stored undo record (the last four bytes are its length).
fn layer_form_of(record: &[u8]) -> u8 {
    let (rest, tail) = record.split_last_chunk::<4>().expect("a suffix");
    let length = usize::try_from(u32::from_le_bytes(*tail)).expect("a length");
    rest[rest.len() - length]
}

/// The downgrade of a store that holds undo records of form 2 (the counters a block touched, from the
/// asset layer's first block on): an older build does not know the form, refuses the records, and the
/// start replays the state from the stored blocks and writes every undo record again, with no
/// loss. The older reader is stood for by a record whose layer part has a form no reader knows (the
/// refusal an older reader gives form 2 is the same one); the state and the records after the
/// replay are those before.
#[test]
fn undo_records_of_a_form_the_reader_does_not_know_are_replayed_and_written_again() {
    let net = net();
    let act = activation(&net);
    let mut world = World::new(&net, "ac1-store-downgrade");
    grow(&mut world, act, act + 7);
    let tip = world.state.height();
    let records = export_records(&world.state).expect("records");
    let layers = export_layers(&world.state);
    let mut undo_before = Vec::new();
    for height in act..=tip {
        let row = world
            .store
            .database()
            .undo(height)
            .expect("a read")
            .expect("an undo record");
        assert_eq!(
            layer_form_of(&row.record),
            2,
            "the record at height {height} is of form 2"
        );
        undo_before.push((height, row.record));
    }
    // The records an older build cannot read.
    let mut chunk = world.store.database_mut().begin().expect("a chunk");
    for (height, record) in &undo_before {
        let mut unknown = record.clone();
        let length = usize::try_from(u32::from_le_bytes(
            unknown[unknown.len() - 4..].try_into().expect("four bytes"),
        ))
        .expect("a length");
        let at = unknown.len() - 4 - length;
        unknown[at] = 0;
        chunk
            .put_undo(&UndoRow {
                height: *height,
                record: unknown,
            })
            .expect("the row");
    }
    chunk.commit().expect("the chunk");
    let replayed = world.restart();
    assert_eq!(replayed.path, RestorePath::Replayed);
    assert!(
        matches!(replayed.reason, Some(ReplayReason::RecordsRejected(_))),
        "the reason is the records: {:?}",
        replayed.reason
    );
    assert_eq!(replayed.state, world.state, "no data is lost");
    assert_eq!(export_records(&replayed.state).expect("records"), records);
    assert_eq!(export_layers(&replayed.state), layers);
    for (height, record) in &undo_before {
        let row = world
            .store
            .database()
            .undo(*height)
            .expect("a read")
            .expect("an undo record again");
        assert_eq!(
            &row.record, record,
            "the record at height {height} is written again"
        );
    }
    let again = world.restart();
    assert_eq!(again.path, RestorePath::FromRecords);
    assert_eq!(again.state, world.state);
}

/// What the store of the release before this one looks like: the tables the asset release adds are
/// gone and the numbers say version 3 (plain SQL on a closed file, run by the `sqlite3` command
/// line tool; `false` with a message when the tool is not installed; the rows of the chain, which
/// have no asset in them, are as they were).
fn put_back_to_version_three(scratch: &Scratch) -> bool {
    use std::io::Write;
    use std::process::{Command, Stdio};
    let spawned = Command::new("sqlite3")
        .arg(scratch.settings().path)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn();
    let mut tool = match spawned {
        Ok(tool) => tool,
        Err(error) => {
            eprintln!("skipped: the sqlite3 command line tool is not available: {error}");
            return false;
        }
    };
    tool.stdin
        .take()
        .expect("its input")
        .write_all(
            b"DROP TABLE asset_exits; DROP TABLE asset_index; DROP TABLE asset_records; \
              DROP TABLE asset_layer; DROP TABLE escrow_index; DROP TABLE escrow_entries; \
              UPDATE meta SET value = '3' WHERE key = 'schema_version'; \
              PRAGMA user_version = 3;",
        )
        .expect("the statements are written");
    let done = tool.wait_with_output().expect("sqlite3 ends");
    assert!(
        done.status.success(),
        "sqlite3: {}",
        String::from_utf8_lossy(&done.stderr)
    );
    true
}

#[test]
fn a_store_of_the_release_before_is_stepped_and_the_chain_then_crosses_the_activation_block() {
    let net = net();
    let act = activation(&net);
    let mut world = World::new(&net, "ac1-store-step");
    grow(&mut world, act, act - 2);
    let before = world.state.clone();
    let undo_window = world.store.database().undo_window().expect("a window");
    let records = export_records(&before).expect("records");
    // Close the file (the store is replaced by one of another directory), put the file back to what
    // the earlier release wrote, and start again.
    let elsewhere = Scratch::new("ac1-store-step-elsewhere");
    drop(std::mem::replace(&mut world.store, elsewhere.open()));
    if !put_back_to_version_three(&world.scratch) {
        return;
    }
    let (store, restored) = start(&net, &world.scratch);
    world.store = store;
    assert_eq!(restored.path, RestorePath::FromRecords);
    assert_eq!(restored.state, before);
    assert_eq!(export_records(&restored.state).expect("records"), records);
    assert_eq!(
        world.store.database().undo_window().expect("a window"),
        undo_window
    );
    assert!(world.store.database().integrity().expect("a check").is_ok());
    world.state = restored.state;
    // The chain goes on across the activation block and the operations of the asset layer.
    grow(&mut world, act, act + 7);
    let end = world.state.clone();
    let again = world.restart();
    assert_eq!(again.path, RestorePath::FromRecords);
    assert_eq!(again.state, end);
    assert!(end.ledger().assets().is_some());
}
