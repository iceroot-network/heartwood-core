//! The undo record of a block holds the image of each record once: what is stored, what a revert
//! gives back, and the index of the assets, which names the transaction of each creation.
//!
//! The chain is real: four seats, rounds by slot, the asset layer in force from its second round,
//! blocks made by the production builders and signed with test keys. Nothing is altered after
//! signing.

mod common;
mod lifted;

use common::{Actor, LATE, Net, Scratch};
use heartwood_blockchain::{ChainRules, ChainStore, Processed, RestorePath, restore, rollback};
use heartwood_crypto::Milestones;
use heartwood_crypto::assets::{EscrowId, SwapOffer, hash_lock, native_asset_id};
use heartwood_crypto::transactions::builders::Builder;
use heartwood_crypto::transactions::types::Operation;
use heartwood_crypto::transactions::{MemberKey, Transaction, UnsignedTransaction};
use heartwood_database::{AssetFilter, ChainRead};
use heartwood_primitives::{Address, Amount, AssetId, Hrp};
use heartwood_state::digest::csd2;
use heartwood_state::finality::stall::Pause;
use heartwood_state::persist::{encode_block_undo, export_layers, export_records};
use heartwood_state::undo::UndoLog;
use heartwood_state::{ApplyContext, BlockScope, Ledger, State, TransactionHandlers};
use heartwood_transactions::Handlers;
use heartwood_transactions::handlers::transaction::fee_floor;
use heartwood_transactions::pool_query::tx_rules;
use lifted::{Lifted, SEATS, SetHash};

/// Four seats, votes of one to four names, and the asset layer from the round that opens at or
/// after height 3.
fn net() -> Net {
    let later = r#", {"height": 3, "seedbed.assets": true, "seedbed.timeLocks": true,
        "timeLocks.maxEntries": 256, "timeLocks.minEntryWholeUnits": 1,
        "seedbed.htlc": true, "htlc.minLockBlocks": 5, "seedbed.swaps": true,
        "dynamicFees.addonBytes": {"transfer": 85, "validatorUpdate": 98,
        "validatorRegistration": 98, "vote": 98, "assetCreate": 2400000,
        "assetMetadataUpdate": 32000, "authorityPropose": 32000, "authorityAccept": 32000,
        "authorityCancel": 32000, "authorityRenounce": 32000, "assetExit": 0,
        "timeLockTransfer": 32000, "timeLockClaim": 0, "htlcLock": 32000, "htlcClaim": 0,
        "htlcRefund": 0, "swap": 0}}"#;
    let extra = r#""finality.rulesFrom": true, "finality.electionCheckRounds": 24,"#;
    let text = lifted::milestones_text(extra, later);
    let milestones =
        Milestones::load_seedbed(&text, Hrp::Tice, common::CHAIN_ID).expect("the milestones");
    Net::with_milestones(u8::try_from(SEATS).expect("seats"), 8, milestones)
}

type Build<'a> = &'a dyn Fn(&Builder<'_>) -> UnsignedTransaction<Operation>;

/// The transaction of `sender` that is its `later`-th after its last one in `state`, for the next
/// block, with the fee at its floor.
fn signed(
    net: &Net,
    state: &State,
    sender: &Actor,
    later: u64,
    build: Build<'_>,
) -> Transaction<Operation> {
    let height = state.height() + 1;
    let rules = tx_rules(net.milestones.at(height));
    let nonce = (state.ledger().account(&sender.address)).map_or(0, |a| a.nonce()) + later;
    let make = |fee| {
        let builder = Builder::new(
            sender.address,
            nonce,
            Amount::new(fee),
            &net.chain_scope,
            &rules,
        );
        let key = MemberKey {
            member: 0,
            secret: &sender.secret,
        };
        builder.sign(&build(&builder), &[key]).expect("signed")
    };
    make(fee_floor(&net.block_context(height), &make(0)).expect("a fee floor"))
}

/// A chain and its store.
struct World<'a> {
    chain: Lifted<'a>,
    /// The producer of each block above the genesis block, in order.
    made: Vec<Address>,
    store: ChainStore,
    scratch: Scratch,
}

impl<'a> World<'a> {
    /// A chain past the activation of the asset layer, whose accounts 0 to 3 vote for every seat.
    fn new(net: &'a Net, name: &str) -> World<'a> {
        let scratch = Scratch::new(name);
        let mut store = scratch.open();
        restore(&mut store, net, &net.pinned, &net.genesis.bytes).expect("a start");
        let mut world = World {
            chain: Lifted::new(net),
            made: Vec::new(),
            store,
            scratch,
        };
        let votes: Vec<_> = (net.others[..4].iter())
            .map(|voter| {
                signed(net, &world.chain.state, voter, 1, &|b| {
                    let names: Vec<_> = (0..4).map(common::validator_name).collect();
                    let entries: Vec<_> = (names.iter().map(String::as_str))
                        .zip([4_001, 2_999, 1_777, 1_223])
                        .collect();
                    b.vote(&entries).expect("a vote")
                })
            })
            .collect();
        world.accept(1, &votes);
        for slot in 2..=5 {
            world.accept(slot, &[]);
        }
        assert!(world.chain.state.ledger().assets().is_some());
        world
    }

    fn net(&self) -> &'a Net {
        self.chain.net
    }

    /// Apply `block` and store it.
    fn take(&mut self, block: &[u8]) -> Processed {
        let net = self.net();
        let processed =
            (net.process(&mut self.chain.state, block.to_vec(), LATE)).expect("a valid block");
        let mut writer = self.store.begin().expect("a chunk");
        writer
            .write_applied(&processed.block, &self.chain.state, &processed.applied)
            .expect("the block's rows");
        writer.commit().expect("the chunk");
        self.made
            .push(Address::from_bytes(processed.block.block.producer));
        processed
    }

    fn accept(&mut self, slot: u32, transactions: &[Transaction<Operation>]) -> Vec<u8> {
        let producer = self.chain.scheduled(slot);
        let latest = (self.made.iter().rposition(|made| *made == producer))
            .map_or(0, |at| u32::try_from(at).expect("a height") + 2);
        let block = (self.chain).forge_fields(
            slot,
            transactions,
            SetHash::Round,
            |expected| expected,
            |_| latest,
        );
        self.take(&block);
        block
    }

    /// Take the tip back, in the state and in the store.
    fn revert(&mut self) {
        let undo = (self.chain.state.newest_undo())
            .expect("a record")
            .1
            .clone();
        self.chain.state.revert_last_block().expect("a revert");
        self.made.pop();
        let mut writer = self.store.begin().expect("a chunk");
        writer
            .write_reverted(&self.chain.state, &undo)
            .expect("the revert's rows");
        writer.commit().expect("the chunk");
    }

    /// Close the store, start from it again and go on with the state it holds.
    fn restart(&mut self) -> RestorePath {
        self.store = ChainStore::open(&self.scratch.settings()).expect("the store");
        let net = self.net();
        let restored =
            restore(&mut self.store, net, &net.pinned, &net.genesis.bytes).expect("a start");
        self.chain.state = restored.state;
        restored.path
    }

    /// Every record of the state as the store writes it, and the digest over them.
    fn bytes(&self) -> impl PartialEq + std::fmt::Debug + use<'a> {
        let state = &self.chain.state;
        state.check().expect("the state's invariants");
        (
            export_records(state).expect("the records"),
            export_layers(state),
            csd2(state).expect("a digest"),
        )
    }

    /// A few transfers that have accounts in common, as payer and as payee, `salt` apart.
    fn payments(&self, salt: u128) -> Vec<Transaction<Operation>> {
        let net = self.net();
        let lines: Vec<(Address, Amount)> = (0..8_u128)
            .zip(net.others[..4].iter().cycle())
            .map(|(n, voter)| (voter.address, Amount::new(1_000_003 * (n + 1) + salt)))
            .collect();
        ([0, 4, 5].into_iter())
            .flat_map(|sender| [(sender, 1), (sender, 2)])
            .map(|(sender, later)| {
                signed(net, &self.chain.state, &net.others[sender], later, &|b| {
                    b.transfer(&lines).expect("a transfer")
                })
            })
            .collect()
    }
}

#[test]
fn a_block_keeps_one_image_of_each_record() {
    let net = net();
    let mut world = World::new(&net, "undo-once");
    let one = world.payments(1)[..1].to_vec();
    world.accept(6, &one);
    let (_, undo) = world.chain.state.newest_undo().expect("a record");
    let single = encode_block_undo(undo).expect("encoded").len();
    let many = world.payments(2);
    world.accept(7, &many);
    let (_, undo) = world.chain.state.newest_undo().expect("a record");
    assert_eq!(undo.transactions.len(), 1, "one log of the transactions");
    let touched = undo.transactions[0].touched_accounts().count();
    assert_eq!(touched, 6, "each account once");
    // No more than the images of the accounts that the block of one transaction does not touch.
    let stored = encode_block_undo(undo).expect("encoded").len();
    assert!(
        stored < single + 3 * 2_200,
        "{stored} bytes against {single} for one transaction"
    );
}

#[test]
fn a_fork_taken_back_and_applied_again_gives_the_same_bytes_across_restarts() {
    let net = net();
    let mut world = World::new(&net, "undo-fork");
    let fork = world.bytes();
    let base = world.chain.state.height();
    // One branch over a round start.
    let (mut branch, mut seen) = (Vec::new(), Vec::new());
    for slot in 6..=10 {
        let payments = world.payments(u128::from(slot));
        branch.push(world.accept(slot, &payments));
        seen.push(world.bytes());
    }
    // Back to the fork, with a restart in the middle: each state on the way is the one of before.
    for at in (0..branch.len()).rev() {
        assert_eq!(world.bytes(), seen[at], "above block {at}");
        world.revert();
        if at == 2 {
            assert_eq!(world.restart(), RestorePath::FromRecords);
        }
    }
    assert_eq!(world.chain.state.height(), base);
    assert_eq!(world.bytes(), fork, "the state at the fork");
    // The other branch, and back.
    let other: Vec<_> = (11..=12)
        .map(|slot| {
            let payments = world.payments(7_777 + u128::from(slot));
            world.accept(slot, &payments)
        })
        .collect();
    assert_ne!(world.bytes(), fork);
    for _ in &other {
        world.revert();
    }
    assert_eq!(world.bytes(), fork, "the state at the fork again");
    // The first branch again, the third block first in a chunk that is never committed.
    for (at, block) in branch.iter().enumerate() {
        if at == 2 {
            let mut lost = world.chain.state.clone();
            let processed = net
                .process(&mut lost, block.clone(), LATE)
                .expect("a block");
            let mut writer = world.store.begin().expect("a chunk");
            writer
                .write_applied(&processed.block, &lost, &processed.applied)
                .expect("the block's rows");
            drop(writer);
            assert_eq!(world.restart(), RestorePath::FromRecords);
        }
        world.take(block);
        assert_eq!(world.bytes(), seen[at], "block {at} again");
    }
}

#[test]
fn the_index_names_the_transaction_of_each_asset_that_a_block_creates() {
    let net = net();
    let mut world = World::new(&net, "undo-assets");
    let [first, second] = [&net.others[4], &net.others[5]];
    let create = |world: &World<'_>, who: &Actor, later: u64, symbol: &str| {
        signed(&net, &world.chain.state, who, later, &|b| {
            b.asset_create(
                "Test asset",
                symbol,
                0,
                9,
                None,
                &[(net.others[0].address, 4)],
            )
            .expect("a creation")
        })
    };
    let mut block = world.payments(3)[..2].to_vec();
    block.push(create(&world, first, 1, "ONE"));
    block.push(create(&world, second, 1, "TWO"));
    block.push(create(&world, first, 2, "THREE"));
    let wanted: Vec<_> = [(2, first, "ONE"), (3, second, "TWO"), (4, first, "THREE")]
        .map(|(at, who, symbol): (usize, &Actor, &str)| {
            (block[at].id().0, who.address, symbol.as_bytes().to_vec())
        })
        .into();
    // The block opens a round (slot 8): its record starts with the log of the round start.
    let before = world.bytes();
    let bytes = world.accept(8, &block);
    let rows = |world: &World<'_>| {
        let (rows, _) = (world.store.database())
            .asset_index_page(&AssetFilter::All, 0, 10)
            .expect("the index");
        let mut rows: Vec<_> = (rows.into_iter())
            .map(|row| {
                (
                    row.transaction_id,
                    Address::from_bytes(row.creator),
                    row.symbol,
                )
            })
            .collect();
        rows.sort();
        rows
    };
    let sorted = |mut list: Vec<_>| {
        list.sort();
        list
    };
    assert_eq!(rows(&world), sorted(wanted.clone()));
    let (_, undo) = world.chain.state.newest_undo().expect("a record");
    assert_eq!(undo.transactions.len(), 2, "the round start and the block");
    world.revert();
    assert_eq!(world.bytes(), before);
    assert!(rows(&world).is_empty(), "the rows go with the block");
    // A replay from the stored blocks writes the same rows.
    world.take(&bytes);
    let after = world.bytes();
    rollback::clear_state(world.store.database_mut()).expect("the clear");
    assert_eq!(world.restart(), RestorePath::Replayed);
    assert_eq!(world.bytes(), after);
    assert_eq!(rows(&world), sorted(wanted));
}

/// One asset in the hands of two accounts, by eight transactions: created, sent there and back,
/// locked and claimed, swapped for ROOT, taken out of the supply, and sent once more. The asset and
/// the block's transactions.
fn trade(net: &Net, state: &State) -> (AssetId, Vec<Transaction<Operation>>) {
    let [maker, taker] = [&net.others[4], &net.others[5]];
    let nonce = |who: &Actor| (state.ledger().account(&who.address)).map_or(0, |a| a.nonce());
    let chain = &net.chain_scope.chain;
    let (id, hash) = (chain.chain_id, &chain.genesis_hash);
    let asset = native_asset_id(id, hash, &maker.address, nonce(maker) + 1);
    let to = |who: &Actor, units| [(who.address, Amount::new(units))];
    let secret = [7; 32];
    let create = signed(net, state, maker, 1, &|b| {
        b.asset_create("Test asset", "ONE", 0, 1_000, None, &[(taker.address, 10)])
            .expect("a creation")
    });
    let there = signed(net, state, maker, 2, &|b| {
        b.transfer_asset(asset, &to(taker, 200))
            .expect("a transfer")
    });
    let back = signed(net, state, taker, 1, &|b| {
        b.transfer_asset(asset, &to(maker, 5)).expect("a transfer")
    });
    let lock = signed(net, state, maker, 3, &|b| {
        b.htlc_lock(asset, taker.address, 30, hash_lock(&secret), 5_000)
            .expect("a lock")
    });
    let claim = signed(net, state, taker, 2, &|b| {
        b.htlc_claim(asset, EscrowId::htlc(&lock.id()), secret)
            .expect("a claim")
    });
    // The swap takes the maker's fourth nonce.
    let named = nonce(maker) + 3;
    let offer = SwapOffer::new(maker.address, asset, 7, AssetId::ROOT, 9, 5_000, named);
    let offer = offer.expect("an offer");
    let swap = signed(net, state, taker, 3, &|b| {
        let key = MemberKey {
            member: 0,
            secret: &maker.secret,
        };
        let witness = b.sign_offer(&offer, &[key], false).expect("signed");
        b.swap(offer, witness).expect("a swap")
    });
    let exit = signed(net, state, maker, 5, &|b| {
        b.asset_exit(asset, 50).expect("an exit")
    });
    let last = signed(net, state, taker, 4, &|b| {
        b.transfer_asset(asset, &to(maker, 1)).expect("a transfer")
    });
    let block = vec![create, there, back, lock, claim, swap, exit, last];
    (asset, block)
}

/// The log of each transaction of `block`, each applied in a scope of its own.
fn single_logs(net: &Net, state: &State, block: &[Transaction<Operation>]) -> Vec<UndoLog> {
    let mut ledger = state.ledger().clone();
    let ctx = ApplyContext {
        finalized_height: Some(state.finalized_height().unwrap_or(0)),
        ..net.block_context(state.height() + 1)
    };
    let mut scope = BlockScope::plain(Pause::Free);
    let apply = |transaction| {
        ledger.begin_scope();
        let verdict = Handlers.apply(&ctx, &mut ledger, transaction, &mut scope);
        let log = ledger.end_scope();
        verdict.expect("a valid transaction");
        log
    };
    block.iter().map(apply).collect()
}

/// What a join of `logs` has to be, made without joining: the image of every record that one of
/// them names, and of the counters of ROOT and `asset`, taken from `before`, the ledger before the
/// first of them.
fn images_of(before: &Ledger, logs: &[UndoLog], asset: AssetId) -> UndoLog {
    let mut join = UndoLog::new();
    for log in logs {
        (log.touched_accounts()).for_each(|at| join.capture_account(before.accounts(), at));
        (log.touched_validators()).for_each(|at| join.capture_validator(before.validators(), at));
        (log.touched_keys()).for_each(|key| join.capture_key(before.key_index(), key));
        (log.touched_names()).for_each(|name| join.capture_name(before.names(), name));
        (log.asset_images().records.keys()).for_each(|id| join.capture_asset(before.assets(), id));
        (log.escrow_images().entries.keys())
            .for_each(|id| join.capture_escrow(before.escrow(), id, &asset));
    }
    // Every credit and debit names the counters of the asset it moves; a fee moves ROOT.
    join.capture_supply(before.supply(), &AssetId::ROOT);
    join.capture_supply(before.supply(), &asset);
    join
}

#[test]
fn a_block_that_writes_one_asset_and_one_account_many_times_keeps_the_oldest_images() {
    let net = net();
    let mut world = World::new(&net, "undo-trade");
    let start = world.payments(1);
    world.accept(6, &start);
    let (before, state) = (world.bytes(), world.chain.state.clone());
    let (asset, block) = trade(&net, &state);
    let logs = single_logs(&net, &state, &block);
    // What the test is about: records with an image in several logs.
    let maker = net.others[4].address;
    let held = |test: &dyn Fn(&UndoLog) -> bool| logs.iter().filter(|log| test(log)).count();
    assert!(held(&|log| log.touched_accounts().any(|at| *at == maker)) >= 7);
    assert_eq!(held(&|log| !log.escrow_images().is_empty()), 2);

    let bytes = world.accept(7, &block);
    let after = world.bytes();
    let (_, undo) = world.chain.state.newest_undo().expect("a record");
    assert_eq!(undo.transactions, [images_of(state.ledger(), &logs, asset)]);
    // The logs one by one, as an earlier release stores them, hold more bytes and restore the same.
    let mut one_by_one = undo.clone();
    one_by_one.transactions = logs;
    let stored = encode_block_undo(undo).expect("encoded");
    assert!(stored.len() < encode_block_undo(&one_by_one).expect("encoded").len());

    world.revert();
    assert_eq!(world.bytes(), before);
    assert_eq!(world.restart(), RestorePath::FromRecords);
    assert_eq!(world.bytes(), before);
    world.take(&bytes);
    assert_eq!(world.bytes(), after);
    assert_eq!(world.restart(), RestorePath::FromRecords);
    let (_, read) = world.chain.state.newest_undo().expect("a record");
    assert_eq!(encode_block_undo(read).expect("encoded"), stored);
    world.revert();
    assert_eq!(
        world.bytes(),
        before,
        "taken back through the stored record"
    );
}
