//! A short chain by slot through the real processor and the real store: several rounds, a missed
//! slot, a round that no block opens, a consensus key replaced across a round start, then the
//! chain taken back, replayed and restarted from its records.
//!
//! Every block is built with the production builders and signed with a real key; the expected
//! rounds, producers and rewards are computed here from the slot arithmetic, not read from the
//! code under test. A valid signature by the validator's previous key stands for the one refusal
//! (a valid key that is not the one in force); no byte of a block is altered.

mod common;

use std::collections::BTreeMap;

use common::{BURN_MINIMUM, Net, SECONDARY, Scratch, TIERS, entry};
use heartwood_blockchain::chain_state::params_for_next;
use heartwood_blockchain::{
    BAD_BLOCK_SIGNATURE, Committed, ProcessError, RestorePath, restore, rollback,
};
use heartwood_crypto::Milestones;
use heartwood_crypto::blocks::{
    BlockHeader, BlockWitness, BodyEntry, economics_hash, encode_block, header_id, summarise_body,
};
use heartwood_crypto::transactions::builders::Builder;
use heartwood_crypto::transactions::types::Operation;
use heartwood_crypto::transactions::{Transaction, public_key_of};
use heartwood_database::ChainRead;
use heartwood_primitives::mldsa::MlDsaSeed;
use heartwood_primitives::signing::sign;
use heartwood_primitives::{Address, Amount, AnySecretKey, Hrp, KeyRole, SigningTag};
use heartwood_state::State;
use heartwood_state::digest::csd2;
use heartwood_state::economics::{EconomicsRules, block_economics};
use heartwood_state::persist::export_records;
use heartwood_state::round_state::{RewardRules, plan_round};
use heartwood_state::slot_rounds::RoundRules;

/// Seats, and so slots in a round.
const SEATS: u32 = 4;
const BLOCK_TIME: u32 = 8;

/// The milestone of a network by slot from the genesis block: four seats and the tiers.
fn by_slot_milestones() -> Milestones {
    by_slot_milestones_with("")
}

/// [`by_slot_milestones`] with `later` (entries after the first, each with its comma) appended.
fn by_slot_milestones_with(later: &str) -> Milestones {
    Milestones::load(&by_slot_file_with(later), Hrp::Tice).expect("the milestones by slot")
}

/// The text of [`by_slot_milestones_with`].
fn by_slot_file_with(later: &str) -> String {
    format!(
        r#"{{"milestones": [{{"height": 1, "activeValidators": {SEATS}, "blockTime": {BLOCK_TIME},
        "block.headerVersions": [1], "transaction.formats": [1], "feeBasisPoints": 9000,
        "block.maxTransactions": 150, "block.maxPayload": 4194304,
        "block.maxTransactionBytes": 32768, "validator.revokeDelay": 5,
        "dynamicFees.minFee": "31250000000000", "dynamicFees.witnessAllowance": {{"ml-dsa-65": 3000}},
        "dynamicFees.addonBytes": {{"transfer": 85, "validatorUpdate": 98}}, "names.listVersion": 1,
        "burn.minimumAmount": "{BURN_MINIMUM}",
        "reward.tiers": ["{}", "{}", "{}", "{}", "{}"], "reward.secondary": "{SECONDARY}",
        "voteWeight.supplyThresholdBasisPoints": 500, "finality.roundsBySlot": true,
        "donations": [{{"address": "{}", "basisPoints": 500}}, {{"address": "{}", "basisPoints": 250}}]}}{later}]}}"#,
        TIERS[0],
        TIERS[1],
        TIERS[2],
        TIERS[3],
        TIERS[4],
        Address::from_bytes([0x60; 32]).to_text(Hrp::Tice),
        Address::from_bytes([0x61; 32]).to_text(Hrp::Tice),
    )
}

fn net() -> Net {
    Net::with_milestones(u8::try_from(SEATS).expect("seats"), 2, by_slot_milestones())
}

/// The round of `slot` by the arithmetic of the specification, the genesis block in slot 0.
fn round_of_slot(slot: u32) -> u32 {
    1 + slot / SEATS
}

/// A chain being built: the keys that replaced a validator's registered consensus key.
struct Chain<'a> {
    net: &'a Net,
    state: State,
    rotated: BTreeMap<Address, AnySecretKey>,
}

/// What building one block found.
struct Step {
    bytes: Vec<u8>,
    producer: Address,
}

impl<'a> Chain<'a> {
    fn new(net: &'a Net) -> Chain<'a> {
        Chain {
            net,
            state: net.genesis_state(),
            rotated: BTreeMap::new(),
        }
    }

    fn rules(&self) -> RoundRules {
        heartwood_blockchain::chain_state::round_rules(
            &self.net.milestones,
            self.state.height() + 1,
        )
        .expect("rules")
    }

    /// The round the block in `slot` is in as the state would plan it (the state's own round, or
    /// the round the block opens).
    fn round_for(&self, slot: u32) -> heartwood_state::round_state::RoundState {
        let number = round_of_slot(slot);
        if number > self.state.round().number() {
            let params = params_for_next(
                &self.net.milestones,
                &self.rules(),
                &self.state,
                slot * BLOCK_TIME,
            )
            .expect("the values in force");
            plan_round(self.state.ledger(), number, params).expect("a planned round")
        } else {
            self.state.round().clone()
        }
    }

    /// The block in `slot` over `txs`, signed by `signer` when given and else by the key in force
    /// of the producer the round schedules.
    fn forge(
        &self,
        slot: u32,
        txs: &[Transaction<Operation>],
        signer: Option<&AnySecretKey>,
    ) -> Step {
        let tip = *self.state.tip();
        let height = tip.height + 1;
        let round = self.round_for(slot);
        let index = usize::try_from(slot % SEATS).expect("index");
        let producer = round.order()[index];
        let params = params_for_next(
            &self.net.milestones,
            &self.rules(),
            &self.state,
            slot * BLOCK_TIME,
        )
        .expect("the values in force");
        let rewards = RewardRules::from_params_in(&self.rules(), params).expect("reward rules");
        // The tier of the seated rank, whatever else the producer made in the round.
        let rank = round.rank_of(&producer).expect("a seated producer");
        let reward = rewards.tier_amount(rank).expect("a tier").units();
        let fees: Vec<Amount> = txs.iter().map(|t| Amount::new(t.unsigned().fee)).collect();
        let economics = block_economics(
            &EconomicsRules::from_params(params).expect("economics rules"),
            producer,
            Amount::new(reward),
            &fees,
        )
        .expect("economic results");
        let entries: Vec<BodyEntry<'_>> = txs.iter().map(entry).collect();
        let summary = summarise_body(&entries).expect("a summary");
        let header = BlockHeader {
            version: 1,
            timestamp: slot * BLOCK_TIME,
            height,
            previous_block: *tip.id.as_bytes(),
            number_of_transactions: summary.count,
            total_fee: txs.iter().map(|t| t.unsigned().fee).sum(),
            reward,
            payload_length: summary.payload_length,
            payload_root: summary.payload_root,
            witness_root: summary.witness_root,
            economics_hash: economics_hash(&economics.results()).expect("a hash"),
            producer: *producer.as_bytes(),
            max_height_previously_forged: 0,
            max_height_prevoted: 0,
            validator_set_hash: [0; 32],
        };
        let id = header_id(&header).expect("an id");
        let signer = signer.unwrap_or_else(|| {
            self.rotated
                .get(&producer)
                .unwrap_or(&self.net.validator_of(&producer).consensus)
        });
        let signature = sign(
            signer,
            &self
                .net
                .chain_scope
                .message(SigningTag::Block, id.as_bytes()),
        )
        .expect("a signature");
        let bodies: Vec<&[u8]> = txs.iter().map(Transaction::bytes).collect();
        Step {
            bytes: encode_block(&header, &BlockWitness::Signature(signature), &bodies)
                .expect("a block"),
            producer,
        }
    }

    fn transfer(&self, n: usize) -> Transaction<Operation> {
        let to = self.net.others[(n + 1) % 2].address;
        self.net.transfer(&self.state, n % 2, to, 1_000 + n as u128)
    }
}

/// A key update by `account` replacing its consensus key, and the fresh secret.
fn key_update(chain: &Chain<'_>, account: &Address) -> (Transaction<Operation>, AnySecretKey) {
    let fresh = AnySecretKey::MlDsa65(MlDsaSeed::generate().expect("a seed"));
    let validator = chain.net.validator_of(account);
    let nonce = chain
        .state
        .ledger()
        .account(account)
        .map_or(0, |a| a.nonce())
        + 1;
    let proven = Builder::new(
        *account,
        nonce,
        Amount::ZERO,
        &chain.net.chain_scope,
        &chain.net.tx_rules,
    )
    .prove(KeyRole::Consensus, &fresh)
    .expect("a proof");
    let update = chain.net.signed(&chain.state, &validator.account, &|b| {
        b.validator_update(KeyRole::Consensus, proven.clone())
            .expect("an update")
    });
    (update, fresh)
}

/// What the test records of each block.
struct Record {
    bytes: Vec<u8>,
    slot: u32,
    producer: Address,
    opened: Option<u32>,
    missed: usize,
    digest: [u8; 32],
}

/// The layout: slots in which a block is made. Round 1 is slots 0 to 3 (the genesis block, then
/// slots 1, 2, 3); round 2 is slots 4 to 7 (an opener in slot 4, slot 5 missed, slots 6 and 7);
/// round 3 is slots 8 to 11 and has no block at all; round 4 is slots 12 to 15 and is opened late,
/// in slot 14, by a block that misses slots 8 to 13.
const SLOTS: [u32; 7] = [1, 2, 3, 4, 6, 7, 14];

/// Build the whole chain, with a consensus key replaced in the block of slot 2 so that it is
/// enacted at the start of round 2.
fn build(net: &Net) -> (Chain<'_>, Vec<Record>, Address) {
    let mut chain = Chain::new(net);
    let mut records = Vec::new();
    // The producer of the opener of round 2, planned from the state, is the validator whose key is
    // replaced: the opener must be signed with the key the round start enacts.
    let opener2 = chain.round_for(4).order()[0];
    let mut fresh: Option<AnySecretKey> = None;
    for slot in SLOTS {
        let mut txs = vec![];
        if slot == 2 {
            let (update, secret) = key_update(&chain, &opener2);
            txs.push(update);
            fresh = Some(secret);
        } else if slot % 2 == 1 {
            txs.push(chain.transfer(usize::try_from(slot).expect("slot")));
        }
        let step = chain.forge(slot, &txs, None);
        let before_round = chain.state.round().number();
        let processed = net
            .process(&mut chain.state, step.bytes.clone(), u32::MAX)
            .unwrap_or_else(|error| panic!("the block in slot {slot}: {error}"));
        let opened = processed.applied.round_started.as_ref().map(|r| r.number());
        assert_eq!(
            processed.applied.round_keys.is_some(),
            opened.is_some(),
            "a key table exactly when a round was opened"
        );
        assert_eq!(
            chain.state.round().number(),
            round_of_slot(slot),
            "the round of slot {slot}"
        );
        assert_eq!(
            opened.is_some(),
            round_of_slot(slot) > before_round,
            "slot {slot} opens a round exactly when its round is past the parent's"
        );
        if slot == 2 {
            // The update is enacted at the start of round 2: from the opener on, the replaced key
            // is the one in force (the opener itself is signed with it).
            if let Some(secret) = fresh.take() {
                chain.rotated.insert(opener2, secret);
            }
        }
        records.push(Record {
            bytes: step.bytes,
            slot,
            producer: step.producer,
            opened,
            missed: processed.applied.missed.len(),
            digest: csd2(&chain.state).expect("a digest").height_digest,
        });
    }
    (chain, records, opener2)
}

#[test]
fn the_rounds_follow_the_slots_through_the_processor() {
    let net = net();
    let (chain, records, opener2) = build(&net);
    // Rounds 1, 2 and 4 were opened (round 1 by the genesis block); round 3 had no block.
    let opened: Vec<(u32, u32)> = records
        .iter()
        .filter_map(|r| r.opened.map(|round| (r.slot, round)))
        .collect();
    assert_eq!(opened, vec![(4, 2), (14, 4)]);
    assert_eq!(chain.state.round().number(), 4);
    // The slots missed before each block: none, none, none, none (slot 4 follows slot 3), slot 5,
    // none, and slots 8 to 13 (six: the empty round and the head of round 4).
    let missed: Vec<usize> = records.iter().map(|r| r.missed).collect();
    assert_eq!(missed, vec![0, 0, 0, 0, 1, 0, 6]);
    // The producer of the late opener of round 4 is the entry at its index of the round's order
    // (slot 14 is position 2 of round 4).
    let last = records.last().expect("a block");
    assert_eq!(last.slot % SEATS, 2);
    assert_eq!(chain.state.round().order()[2], last.producer);
    // No validator forged twice in round 2 (slots 4, 6, 7 are three different producers).
    let round_two: Vec<Address> = records
        .iter()
        .filter(|r| round_of_slot(r.slot) == 2)
        .map(|r| r.producer)
        .collect();
    let distinct: std::collections::BTreeSet<_> = round_two.iter().collect();
    assert_eq!(distinct.len(), round_two.len());
    // The key replaced in round 1 signed the opener of round 2 and is the key in force now.
    assert_eq!(
        chain
            .state
            .ledger()
            .validators()
            .get(&opener2)
            .expect("record")
            .keys
            .consensus
            .key,
        public_key_of(&chain.rotated[&opener2])
    );
}

#[test]
fn the_opener_signed_with_the_key_it_replaced_is_refused_and_leaves_the_state() {
    let net = net();
    let mut chain = Chain::new(&net);
    let opener2 = chain.round_for(4).order()[0];
    let (update, _fresh) = key_update(&chain, &opener2);
    for slot in [1, 2, 3] {
        let txs = if slot == 2 {
            vec![update.clone()]
        } else {
            vec![]
        };
        let step = chain.forge(slot, &txs, None);
        net.process(&mut chain.state, step.bytes, u32::MAX)
            .expect("a valid block");
    }
    // The old key is a valid key of the validator and not the one in force in round 2.
    let step = chain.forge(4, &[], Some(&net.validator_of(&opener2).consensus));
    let before = chain.state.clone();
    let error = net
        .process(&mut chain.state, step.bytes, u32::MAX)
        .expect_err("refused");
    assert!(matches!(error, ProcessError::Block(code) if code == BAD_BLOCK_SIGNATURE));
    assert_eq!(chain.state, before);
}

#[test]
fn the_store_keeps_the_key_tables_of_the_rounds_that_opened_and_restarts_equal() {
    let net = net();
    let scratch = Scratch::new("fin13-slot-chain");
    let mut store = scratch.open();
    let first = restore(&mut store, &net, &net.pinned, &net.genesis.bytes).expect("a start");
    assert_eq!(first.path, RestorePath::FirstStart);
    // The genesis block's round has its key table in the store.
    assert!(store.database().round_keys(1).unwrap().is_some());

    let mut chain = Chain::new(&net);
    let (built, records, opener2) = build(&net);
    let fresh = built.rotated.get(&opener2).expect("the replaced key");
    let mut digests = vec![csd2(&chain.state).unwrap().height_digest];
    let mut applied_tables = BTreeMap::new();
    for record in &records {
        let processed = net
            .process(&mut chain.state, record.bytes.clone(), u32::MAX)
            .expect("the same chain again");
        let mut writer = store.begin().expect("a chunk");
        writer
            .write_applied(&processed.block, &chain.state, &processed.applied)
            .expect("the rows");
        writer.commit().expect("committed");
        if let (Some(started), Some(table)) = (
            &processed.applied.round_started,
            &processed.applied.round_keys,
        ) {
            applied_tables.insert(started.number(), (started.order().to_vec(), table.clone()));
        }
        digests.push(csd2(&chain.state).unwrap().height_digest);
        assert_eq!(digests.last(), Some(&record.digest));
    }
    // Rounds 1, 2 and 4 have a seated list and a key table; round 3 has neither.
    for round in [1, 2, 4] {
        assert!(
            store.database().round(round).unwrap().is_some(),
            "round {round}"
        );
        assert!(
            store.database().round_keys(round).unwrap().is_some(),
            "keys of {round}"
        );
    }
    assert!(store.database().round(3).unwrap().is_none());
    assert!(store.database().round_keys(3).unwrap().is_none());
    // The table of round 2 names the replaced key for the validator that replaced it.
    let (order, table) = &applied_tables[&2];
    let position = order.iter().position(|a| *a == opener2).expect("seated");
    let rows = store.database().round_keys(2).unwrap().expect("rows");
    assert_eq!(rows[position].key_id, public_key_of(fresh).key_id().0);
    assert_eq!(table.key_of(&opener2), Some(public_key_of(fresh).key_id()));
    assert!(store.database().integrity().unwrap().is_ok());

    // A restart reads the records back.
    let records_before = export_records(&chain.state).unwrap();
    drop(store);
    let mut store = scratch.open();
    let again = restore(&mut store, &net, &net.pinned, &net.genesis.bytes).expect("a restart");
    assert_eq!(again.path, RestorePath::FromRecords);
    assert_eq!(again.state, chain.state);

    // A replay from the blocks gives the same state and the same rows.
    rollback::clear_state(store.database_mut()).expect("the clear");
    drop(store);
    let mut store = scratch.open();
    let replayed = restore(&mut store, &net, &net.pinned, &net.genesis.bytes).expect("a replay");
    assert_eq!(replayed.path, RestorePath::Replayed);
    assert_eq!(replayed.state, chain.state);
    assert_eq!(export_records(&replayed.state).unwrap(), records_before);
    for round in [1, 2, 4] {
        assert!(
            store.database().round_keys(round).unwrap().is_some(),
            "replayed keys of {round}"
        );
    }
    assert!(store.database().round_keys(3).unwrap().is_none());
    assert!(store.database().integrity().unwrap().is_ok());

    // A revert of the last two blocks (the late opener of round 4, then slot 7) trims the rows of
    // round 4 and gives back the digests of the heights before.
    let mut state = replayed.state;
    for expected in digests.iter().rev().skip(1).take(2) {
        let undo = state.newest_undo().expect("an undo record").1.clone();
        state.revert_last_block().expect("a revert");
        let mut writer = store.begin().expect("a chunk");
        writer.write_reverted(&state, &undo).expect("the revert");
        writer.commit().expect("committed");
        assert_eq!(&csd2(&state).unwrap().height_digest, expected);
        if state.round().number() == 2 {
            assert!(store.database().round(4).unwrap().is_none());
            assert!(store.database().round_keys(4).unwrap().is_none());
            assert!(store.database().round_keys(2).unwrap().is_some());
        }
    }
    assert_eq!(state.round().number(), 2);
    assert_eq!(state.height(), 6);
    // The blocks go on again, and reach the same digest.
    for record in records.iter().skip(5) {
        let processed = net
            .process(&mut state, record.bytes.clone(), u32::MAX)
            .expect("again");
        let mut writer = store.begin().expect("a chunk");
        writer
            .write_applied(&processed.block, &state, &processed.applied)
            .expect("rows");
        writer.commit().expect("committed");
        assert_eq!(csd2(&state).unwrap().height_digest, record.digest);
    }
    assert!(store.database().round_keys(4).unwrap().is_some());
    assert!(store.database().integrity().unwrap().is_ok());
}

/// The first tier of the second entry of [`entries_by_slot`].
const NEW_TIER: u128 = 1_500_000_000_000_000_000;

/// A second entry at height 6 that changes the tiers. With four seats the by-height position of that
/// entry is height 9 (`(h - 1) mod 4 = 0`). The chain below makes blocks at heights 2 to 6 (slots
/// 1 to 5), then skips slots 6 and 7: the block at height 7 is in slot 8, the first slot of round
/// 3, so it is the first block at or after height 6 that opens a round.
fn entries_by_slot() -> Milestones {
    by_slot_milestones_with(&format!(
        r#", {{"height": 6, "reward.tiers": ["{NEW_TIER}", "{}", "{}", "{}", "{}"]}}"#,
        TIERS[1], TIERS[2], TIERS[3], TIERS[4]
    ))
}

#[test]
fn an_entry_takes_effect_at_the_first_block_that_opens_a_round_at_or_after_its_height() {
    let net = Net::with_milestones(u8::try_from(SEATS).expect("seats"), 2, entries_by_slot());
    // By height the entry would take effect at height 9, past the whole chain.
    assert_eq!(
        net.milestones.at(7).reward_tiers.map(|t| t[0]),
        Some(TIERS[0])
    );
    assert_eq!(
        net.milestones.at(9).reward_tiers.map(|t| t[0]),
        Some(NEW_TIER)
    );
    let scratch = Scratch::new("fin13-entries");
    let mut store = scratch.open();
    restore(&mut store, &net, &net.pinned, &net.genesis.bytes).expect("a start");
    let mut chain = Chain::new(&net);
    let mut rewards = Vec::new();
    for slot in [1, 2, 3, 4, 5, 8, 9] {
        let step = chain.forge(slot, &[], None);
        let processed = net
            .process(&mut chain.state, step.bytes, u32::MAX)
            .unwrap_or_else(|error| panic!("the block in slot {slot}: {error}"));
        let mut writer = store.begin().expect("a chunk");
        writer
            .write_applied(&processed.block, &chain.state, &processed.applied)
            .expect("rows");
        writer.commit().expect("committed");
        rewards.push((chain.state.height(), processed.block.block.reward));
    }
    // Heights 2 to 6 pay the old first tier; height 7 (slot 8, the opener of round 3) and the block
    // after it pay the new one, not height 9.
    let want: Vec<(u32, u128)> = vec![
        (2, TIERS[0]),
        (3, TIERS[0]),
        (4, TIERS[0]),
        (5, TIERS[0]),
        (6, TIERS[0]),
        (7, NEW_TIER),
        (8, NEW_TIER),
    ];
    assert_eq!(rewards, want);
    // A replay from the blocks reads the entries the same way.
    let before = chain.state.clone();
    rollback::clear_state(store.database_mut()).expect("the clear");
    drop(store);
    let mut store = scratch.open();
    let replayed = restore(&mut store, &net, &net.pinned, &net.genesis.bytes).expect("a replay");
    assert_eq!(replayed.path, RestorePath::Replayed);
    assert_eq!(replayed.state, before);
}

/// The entry's effective block is derived from the chain as it stands: after the opener that took
/// the entry is reverted, a later opener takes it again, and the blocks between pay the old values.
#[test]
fn an_entry_is_taken_again_by_the_opener_after_the_one_that_took_it_is_reverted() {
    let net = Net::with_milestones(u8::try_from(SEATS).expect("seats"), 2, entries_by_slot());
    let mut chain = Chain::new(&net);
    let reward_of = |chain: &mut Chain<'_>, slot: u32| -> u128 {
        let step = chain.forge(slot, &[], None);
        net.process(&mut chain.state, step.bytes, u32::MAX)
            .unwrap_or_else(|error| panic!("the block in slot {slot}: {error}"))
            .block
            .block
            .reward
    };
    for slot in [1, 2, 3, 4, 5] {
        assert_eq!(reward_of(&mut chain, slot), TIERS[0]);
    }
    // The opener of round 3 (height 7) takes the entry.
    assert_eq!(reward_of(&mut chain, 8), NEW_TIER);
    assert_eq!(reward_of(&mut chain, 9), NEW_TIER);
    // Back to height 6: the entry is not taken, the rest of round 2 pays the old values.
    for _ in 0..2 {
        chain.state.revert_last_block().expect("a revert");
    }
    assert_eq!(chain.state.height(), 6);
    assert_eq!(reward_of(&mut chain, 6), TIERS[0]);
    // Round 3 is empty this time; the opener of round 4 (height 8) takes the entry.
    assert_eq!(reward_of(&mut chain, 12), NEW_TIER);
    assert_eq!(chain.state.round().number(), 4);
}

#[test]
fn a_pending_key_does_not_sign_before_its_round_start() {
    let net = net();
    let mut chain = Chain::new(&net);
    // The producer of slot 3, in round 1, replaces its consensus key in the block of slot 2.
    let producer3 = chain.round_for(3).order()[3];
    let (update, fresh) = key_update(&chain, &producer3);
    let step = chain.forge(1, &[], None);
    net.process(&mut chain.state, step.bytes, u32::MAX)
        .expect("slot 1");
    let step = chain.forge(2, &[update], None);
    net.process(&mut chain.state, step.bytes, u32::MAX)
        .expect("slot 2");
    // In its own slot of round 1 the new key is pending and not yet in force: the block signed with
    // it is refused (a valid key of the validator, not the one in force), the old key is accepted.
    let early = chain.forge(3, &[], Some(&fresh));
    let before = chain.state.clone();
    let error = net
        .process(&mut chain.state, early.bytes, u32::MAX)
        .expect_err("refused");
    assert!(matches!(error, ProcessError::Block(code) if code == BAD_BLOCK_SIGNATURE));
    assert_eq!(chain.state, before);
    let step = chain.forge(3, &[], None);
    net.process(&mut chain.state, step.bytes, u32::MAX)
        .expect("slot 3");
    // It is the last block of round 1 that the update cannot be the last block of: the update was
    // carried by the block of slot 2, so the key is in force from round 2 on.
    chain.rotated.insert(producer3, fresh);
    let index = chain
        .round_for(4)
        .order()
        .iter()
        .position(|a| *a == producer3)
        .expect("seated");
    let slot = 4 + u32::try_from(index).expect("index");
    let step = chain.forge(slot, &[], None);
    net.process(&mut chain.state, step.bytes, u32::MAX)
        .expect("the new key signs in round 2");
}

#[test]
fn the_committed_view_of_a_chain_by_slot_holds_the_key_tables_and_plans_the_next_round() {
    let net = net();
    let (chain, _records, opener2) = build(&net);
    let committed =
        Committed::from_state(&chain.state, &net.milestones, Vec::new()).expect("a view");
    // The state is in round 4 (opened late); its key table is held, and the ranking table of the
    // round was taken from the state one block before the opener.
    assert_eq!(committed.round.number(), 4);
    // The view of a state that has just started also holds the table of the round before (round 2,
    // since round 3 had no block), taken from the state one block before the opener of round 4.
    let held: Vec<u32> = committed
        .key_tables
        .iter()
        .map(|(round, _)| *round)
        .collect();
    assert_eq!(held, vec![2, 4]);
    let two = &committed.key_tables[0].1;
    let four = &committed.key_tables[1].1;
    // The validator whose key was replaced for round 2 holds that key in round 2 and still in
    // round 4.
    let replaced = public_key_of(&chain.rotated[&opener2]).key_id();
    assert_eq!(two.key_of(&opener2), Some(replaced));
    assert_eq!(four.key_of(&opener2), Some(replaced));
    // Beside each table the view holds the key id of every registered validator in that round,
    // the seated ones included, so a validator that waited for a seat has its key there too.
    let listed: Vec<u32> = committed.registered_keys.iter().map(|(r, _)| *r).collect();
    assert_eq!(listed, vec![2, 4]);
    for (round, table) in [(2, two), (4, four)] {
        for record in committed.validators.iter() {
            let held =
                (committed.registered_keys_in(round)).and_then(|t| t.key_of(&record.account));
            assert_eq!(held, Some(record.keys.consensus.key_id()), "round {round}");
            if let Some(seated) = table.key_of(&record.account) {
                assert_eq!(held, Some(seated));
            }
        }
    }
    assert!(committed.registered_keys_in(3).is_none());
    assert!(committed.ranking().is_some());
    // The round planned is the one after, and a slot further on gives the same seated validators
    // in the order of its own number.
    let planned = committed.next_round.as_ref().expect("a planned round");
    assert_eq!(planned.number(), 5);
    let later = committed.round_for_slot(7).expect("a later round");
    assert_eq!(later.number(), 7);
    let mut a: Vec<_> = planned.seated().to_vec();
    let mut b: Vec<_> = later.seated().to_vec();
    a.sort();
    b.sort();
    assert_eq!(a, b);
    assert!(committed.round_for_slot(4).is_none());
    assert!(committed.validators.get(&opener2).is_some());
}

/// The registered keys of a round are shared by a commit that extends the tip inside the round and
/// adds no validator (keys are enacted only at a round start), and made again when a registration
/// adds one or when the commit does not extend the tip (a revert or a switch of branch).
#[test]
fn a_commit_that_adds_no_validator_shares_the_registered_keys_of_its_round() {
    use std::sync::Arc;
    let net = net();
    let mut chain = Chain::new(&net);
    let step = chain.forge(1, &[], None);
    net.process(&mut chain.state, step.bytes, u32::MAX)
        .expect("slot 1");
    let view = Committed::from_state(&chain.state, &net.milestones, Vec::new()).expect("a view");
    let held = |c: &Committed| Arc::clone(c.registered_keys_in(1).expect("round 1 is held"));
    let step = chain.forge(2, &[], None);
    let second = (net.process(&mut chain.state, step.bytes, u32::MAX)).expect("slot 2");
    let stored = vec![Arc::new(second.block)];
    let next = (view.advance(&chain.state, &net.milestones, stored, true)).expect("a view");
    assert!(Arc::ptr_eq(&held(&view), &held(&next)));
    let again = (view.advance(&chain.state, &net.milestones, Vec::new(), true)).expect("a view");
    assert!(!Arc::ptr_eq(&held(&view), &held(&again)));
    assert_eq!(held(&view), held(&again));
    // A holder funded at the genesis block registers in slot 3, still in round 1.
    let newcomer = &net.others[0];
    let consensus = AnySecretKey::MlDsa65(MlDsaSeed::generate().expect("a seed"));
    let node_key = AnySecretKey::MlDsa65(MlDsaSeed::generate().expect("a seed"));
    let nonce = (chain.state.ledger().account(&newcomer.address)).map_or(0, |a| a.nonce()) + 1;
    let proofs = Builder::new(
        newcomer.address,
        nonce,
        Amount::ZERO,
        &net.chain_scope,
        &net.tx_rules,
    );
    let proof = proofs
        .prove(KeyRole::Consensus, &consensus)
        .expect("a proof");
    let node_proof = proofs.prove(KeyRole::Node, &node_key).expect("a proof");
    let register = net.signed(&chain.state, newcomer, &|b| {
        b.validator_register(Some("newcomer"), proof.clone(), node_proof.clone())
            .expect("a registration")
    });
    let step = chain.forge(3, &[register], None);
    let third = (net.process(&mut chain.state, step.bytes, u32::MAX)).expect("slot 3");
    let stored = vec![Arc::new(third.block)];
    let after = (next.advance(&chain.state, &net.milestones, stored, true)).expect("a view");
    assert_eq!(after.round.number(), 1);
    assert_eq!(held(&after).len(), held(&next).len() + 1);
    let id = public_key_of(&consensus).key_id();
    assert_eq!(held(&after).key_of(&newcomer.address), Some(id));
    assert_eq!(held(&next).key_of(&newcomer.address), None);
}

#[test]
fn a_blocktime_that_changes_in_a_file_by_slot_is_refused_at_the_load() {
    use heartwood_crypto::errors::ConfigCode;
    // A second entry at height 6 with another block time: a block in a later round than the
    // state's that took the entry's values would read its slot with a different block time. The
    // loader refuses the file, so the processor never sees it. The processor's own check, if such a
    // file ever got through, is tested on its own in `chain_state` (`keep_block_time`).
    let file = by_slot_file_with(r#", {"height": 6, "blockTime": 4}"#);
    let refused = Milestones::load(&file, Hrp::Tice).expect_err("the file is refused");
    assert_eq!(refused.code, ConfigCode::BlockTimeChanged);
}

/// Two blocks of round 1 (slots 1 and 2).
fn two_blocks(net: &Net) -> Chain<'_> {
    let mut chain = Chain::new(net);
    for slot in [1, 2] {
        let step = chain.forge(slot, &[], None);
        net.process(&mut chain.state, step.bytes, u32::MAX)
            .expect("a block of round 1");
    }
    chain
}

/// The first slot at or after `first_slot` whose producer is `who`, in the round planned for it.
fn slot_of_in_round(chain: &Chain<'_>, first_slot: u32, who: &Address) -> u32 {
    let index = chain
        .round_for(first_slot)
        .order()
        .iter()
        .position(|a| a == who)
        .expect("seated");
    first_slot + u32::try_from(index).expect("index")
}

/// A key update carried by the last block of round 1 (slot 3) with round 2 opened by the next block:
/// the new key is not in force in round 2 (a valid signature by a valid key that is not the one in
/// force is refused; the old key is accepted) and signs from round 3.
#[test]
fn a_key_update_in_the_last_block_of_a_round_waits_one_round() {
    let net = net();
    let mut chain = two_blocks(&net);
    let who = chain.state.round().order()[0];
    let (update, fresh) = key_update(&chain, &who);
    let step = chain.forge(3, &[update], None);
    net.process(&mut chain.state, step.bytes, u32::MAX)
        .expect("slot 3 carries the update");
    let in_two = slot_of_in_round(&chain, 4, &who);
    let early = chain.forge(in_two, &[], Some(&fresh));
    let before = chain.state.clone();
    let error = net
        .process(&mut chain.state, early.bytes, u32::MAX)
        .expect_err("the new key is not in force in round 2");
    assert!(matches!(error, ProcessError::Block(code) if code == BAD_BLOCK_SIGNATURE));
    assert_eq!(chain.state, before);
    let step = chain.forge(in_two, &[], None);
    net.process(&mut chain.state, step.bytes, u32::MAX)
        .expect("the old key opens round 2");
    assert_eq!(chain.state.round().number(), 2);
    let in_three = slot_of_in_round(&chain, 8, &who);
    let old = chain.forge(in_three, &[], None);
    let before = chain.state.clone();
    let error = net
        .process(&mut chain.state, old.bytes, u32::MAX)
        .expect_err("the old key is not in force in round 3");
    assert!(matches!(error, ProcessError::Block(code) if code == BAD_BLOCK_SIGNATURE));
    assert_eq!(chain.state, before);
    chain.rotated.insert(who, fresh);
    let step = chain.forge(in_three, &[], None);
    net.process(&mut chain.state, step.bytes, u32::MAX)
        .expect("the new key opens round 3");
    assert_eq!(chain.state.round().number(), 3);
}

/// The same update with round 2 empty: the next round started is round 3, and its opener must be
/// signed with the new key (the old one is refused).
#[test]
fn a_key_update_in_the_last_block_of_a_round_signs_the_next_opener_after_an_empty_round() {
    let net = net();
    let mut chain = two_blocks(&net);
    let who = chain.state.round().order()[0];
    let (update, fresh) = key_update(&chain, &who);
    let step = chain.forge(3, &[update], None);
    net.process(&mut chain.state, step.bytes, u32::MAX)
        .expect("slot 3 carries the update");
    let in_three = slot_of_in_round(&chain, 8, &who);
    let old = chain.forge(in_three, &[], None);
    let before = chain.state.clone();
    let error = net
        .process(&mut chain.state, old.bytes, u32::MAX)
        .expect_err("the old key is not in force after an empty round");
    assert!(matches!(error, ProcessError::Block(code) if code == BAD_BLOCK_SIGNATURE));
    assert_eq!(chain.state, before);
    chain.rotated.insert(who, fresh);
    let step = chain.forge(in_three, &[], None);
    let processed = net
        .process(&mut chain.state, step.bytes, u32::MAX)
        .expect("the new key opens round 3");
    assert_eq!(processed.applied.round_started.map(|r| r.number()), Some(3));
}

/// The height that opened the round, derived from the round record, is checked against the block
/// that opened it: it holds at the opener and is refused at any other height.
#[test]
fn the_height_that_opened_a_round_is_checked_after_its_opener() {
    use heartwood_blockchain::chain_state::{check_round_opening, round_opened_at};
    let net = net();
    let mut chain = Chain::new(&net);
    for slot in [1, 2, 3, 4, 6] {
        let step = chain.forge(slot, &[], None);
        net.process(&mut chain.state, step.bytes, u32::MAX)
            .expect("a block");
        let rules = chain.rules();
        if slot == 4 {
            // Height 5 opened round 2.
            assert_eq!(round_opened_at(&chain.state, &rules), Some(5));
            assert!(check_round_opening(&chain.state, &rules, 5).is_ok());
            assert!(check_round_opening(&chain.state, &rules, 4).is_err());
            assert!(check_round_opening(&chain.state, &rules, 6).is_err());
        }
        if slot == 6 {
            // Still round 2, opened at height 5, and the tip is height 6.
            assert_eq!(round_opened_at(&chain.state, &rules), Some(5));
            assert!(check_round_opening(&chain.state, &rules, 6).is_err());
        }
    }
}

#[test]
fn a_switch_to_rounds_by_slot_above_height_one_is_refused_at_the_start() {
    use heartwood_blockchain::StartError;
    let file = format!(
        r#"{{"milestones": [{{"height": 1, "activeValidators": {SEATS}, "blockTime": {BLOCK_TIME},
        "block.headerVersions": [1], "transaction.formats": [1], "feeBasisPoints": 9000,
        "block.maxTransactions": 150, "block.maxPayload": 4194304,
        "block.maxTransactionBytes": 32768, "validator.revokeDelay": 5,
        "dynamicFees.minFee": "31250000000000", "dynamicFees.witnessAllowance": {{"ml-dsa-65": 3000}},
        "dynamicFees.addonBytes": {{"transfer": 85}}, "names.listVersion": 1,
        "burn.minimumAmount": "{BURN_MINIMUM}",
        "reward.tiers": ["{}", "{}", "{}", "{}", "{}"], "reward.secondary": "{SECONDARY}",
        "voteWeight.supplyThresholdBasisPoints": 500}},
        {{"height": 9, "finality.roundsBySlot": true}}]}}"#,
        TIERS[0], TIERS[1], TIERS[2], TIERS[3], TIERS[4]
    );
    let milestones = Milestones::load(&file, Hrp::Tice).expect("the milestones");
    let net = Net::with_milestones(u8::try_from(SEATS).expect("seats"), 2, milestones);
    let scratch = Scratch::new("fin13-in-place");
    let mut store = scratch.open();
    let Err(error) = restore(&mut store, &net, &net.pinned, &net.genesis.bytes) else {
        panic!("a switch above height 1 started");
    };
    assert!(matches!(error, StartError::Genesis(text) if text.contains("not built")));
}

/// The rules of a network shared between the test, which builds the blocks, and the node thread.
struct Rules(std::sync::Arc<Net>);

impl heartwood_blockchain::ChainRules for Rules {
    fn milestones(&self) -> &Milestones {
        &self.0.milestones
    }

    fn genesis_context(&self) -> heartwood_state::ApplyContext<'_> {
        self.0.genesis_context()
    }

    fn block_context(&self, height: u32) -> heartwood_state::ApplyContext<'_> {
        self.0.block_context(height)
    }
}

#[derive(Default)]
struct Events(std::sync::Mutex<Vec<heartwood_blockchain::NodeEvent>>);

impl heartwood_blockchain::NodeListener for Events {
    fn committed(&self, events: &[heartwood_blockchain::NodeEvent]) {
        self.0.lock().expect("events").extend_from_slice(events);
    }
}

#[test]
fn the_node_thread_ranks_each_round_on_the_state_before_its_opener_and_announces_an_entry_at_its_effective_block()
 {
    use heartwood_blockchain::{
        IncomingBlock, Node, NodeConfig, NodeEvent, NodeParts, QueueLimits,
    };
    use heartwood_state::dpos::rank_table;
    let net = std::sync::Arc::new(Net::with_milestones(
        u8::try_from(SEATS).expect("seats"),
        2,
        entries_by_slot(),
    ));
    // The chain, and the state before each opener (heights 5 and 7) to rank on.
    let mut chain = Chain::new(&net);
    let mut blocks = Vec::new();
    let mut before_opener = BTreeMap::new();
    // A holder is funded in slot 1 and registers as a validator in the opener of round 3 (slot 8):
    // the ranking on the state after that opener lists it, the ranking on the state before the
    // opener (the one the node must take) does not.
    let newcomer = common::actor();
    for slot in [1_u32, 2, 3, 4, 5, 8, 9] {
        let txs = match slot {
            1 => vec![net.transfer(&chain.state, 0, newcomer.address, common::SUPPLY / 50)],
            8 => {
                let consensus = AnySecretKey::MlDsa65(MlDsaSeed::generate().expect("a seed"));
                let node_key = AnySecretKey::MlDsa65(MlDsaSeed::generate().expect("a seed"));
                let nonce = chain
                    .state
                    .ledger()
                    .account(&newcomer.address)
                    .map_or(0, |a| a.nonce())
                    + 1;
                let proofs = Builder::new(
                    newcomer.address,
                    nonce,
                    Amount::ZERO,
                    &net.chain_scope,
                    &net.tx_rules,
                );
                let consensus = proofs
                    .prove(KeyRole::Consensus, &consensus)
                    .expect("a proof");
                let node_key = proofs.prove(KeyRole::Node, &node_key).expect("a proof");
                vec![net.signed(&chain.state, &newcomer, &|b| {
                    b.validator_register(Some("newcomer"), consensus.clone(), node_key.clone())
                        .expect("a registration")
                })]
            }
            _ => vec![],
        };
        let step = chain.forge(slot, &txs, None);
        if matches!(slot, 4 | 8) {
            before_opener.insert(round_of_slot(slot), chain.state.clone());
        }
        net.process(&mut chain.state, step.bytes.clone(), u32::MAX)
            .expect("a block");
        blocks.push(step.bytes);
    }
    let params = net.milestones.at(1);
    assert_ne!(
        rank_table(chain.state.ledger(), 3, params).expect("a table"),
        rank_table(before_opener[&3].ledger(), 3, params).expect("a table"),
        "the opener's registration adds a row, so the two states rank differently"
    );
    let scratch = Scratch::new("fin13-node");
    let events = std::sync::Arc::new(Events::default());
    let mut parts = NodeParts::new(std::sync::Arc::new(heartwood_kernel::ManualClock::new(
        10_000_000,
    )));
    parts.listener = events.clone();
    let node = Node::spawn(
        NodeConfig {
            rules: Rules(net.clone()),
            pinned: net.pinned.clone(),
            genesis_bytes: net.genesis.bytes.clone(),
            settings: scratch.settings(),
            epoch_seconds: 0,
            limits: QueueLimits::default(),
            journal_budget: 256 * 1024 * 1024,
        },
        parts,
        heartwood_blockchain::BlockProcessor,
    )
    .expect("the node starts");
    let handle = node.handle();
    for bytes in &blocks {
        handle
            .handle_incoming_block(
                IncomingBlock {
                    bytes: bytes.clone(),
                },
                false,
            )
            .expect("queued");
    }
    for _ in 0..6_000 {
        if handle.status().expect("a status").height >= 8 {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    let committed = handle.committed();
    assert_eq!(committed.tip, *chain.state.tip());
    // The table of each round opened in the job is the ranking of the state before its opener.
    for round in [2, 3] {
        let wanted = rank_table(before_opener[&round].ledger(), round, params).expect("a table");
        let held = committed
            .rankings
            .iter()
            .find(|(number, _)| *number == round)
            .map(|(_, table)| table)
            .unwrap_or_else(|| panic!("no table for round {round}"));
        assert_eq!(**held, wanted, "round {round}");
    }
    // The entry at height 6 takes effect at height 7, the opener of round 3, and is announced there.
    let changed: Vec<u32> = events
        .0
        .lock()
        .expect("events")
        .iter()
        .filter_map(|event| match event {
            NodeEvent::MilestoneChanged { height } => Some(*height),
            _ => None,
        })
        .collect();
    assert_eq!(changed, vec![7]);
    node.stop().expect("a clean stop");
}

// ---- a block whose slot has not started, with a body that does not decode ---------------------

/// The block `bytes` with the format byte of its first transaction set to a value no milestone
/// lists: the header, the block witness and the lengths of the body stay as they were.
fn with_an_unlisted_first_transaction(mut bytes: Vec<u8>, count: usize) -> Vec<u8> {
    use heartwood_crypto::blocks::{BLOCK_WITNESS_LEN, HEADER_V1_LEN};
    let first = HEADER_V1_LEN + BLOCK_WITNESS_LEN + 4 * count;
    assert_eq!(bytes[first], 1, "the format byte of the first transaction");
    bytes[first] = 2;
    bytes
}

/// Slots from the next round to the last one a timestamp holds: with the clock at the epoch none
/// has started. The header judgement of the body-fault paths ends in a refusal or a verdict about
/// the body, never in a stop of the node, whatever the slot.
#[test]
fn a_far_future_slot_with_an_undecodable_body_never_stops_the_node() {
    let net = net();
    for slot in [
        1_u32,
        4,
        5,
        40,
        4_000,
        100_000_000,
        536_870_908,
        536_870_911,
    ] {
        let chain = Chain::new(&net);
        let step = chain.forge(slot, &[chain.transfer(0)], None);
        let swapped = with_an_unlisted_first_transaction(step.bytes, 1);
        let mut state = chain.state.clone();
        let error = net
            .process(&mut state, swapped, 0)
            .expect_err("a refused block");
        eprintln!("slot {slot}: {error:?} {:?}", error.verdict());
        assert!(
            !matches!(
                error.verdict(),
                heartwood_blockchain::Verdict::Stop | heartwood_blockchain::Verdict::NotJudged
            ),
            "slot {slot}: {error:?}"
        );
        assert_eq!(state, chain.state);
    }
}

/// A valid block in `slot` (the opener of round 2 for slot 4) over one transfer, signed by its
/// producer, and the clock readings used below: `BEFORE` is before its slot starts and `AFTER` is
/// after.
fn opener_over_a_transfer(chain: &Chain<'_>, slot: u32) -> Vec<u8> {
    chain.forge(slot, &[chain.transfer(0)], None).bytes
}

const BEFORE: u32 = 0;
const AFTER: u32 = u32::MAX;

/// A body at fault under a header whose slot has not started is not judged: it is `Later`, as any
/// block of such a slot, whether its head would pass or not, and the node plans no round for it.
/// Once the slot has started the same bytes get their verdicts (a bad body under a head that
/// passes, the block's refusal under one that does not).
#[test]
fn a_framing_fault_for_a_slot_not_yet_started_is_later() {
    let net = net();
    let stranger = AnySecretKey::MlDsa65(MlDsaSeed::generate().expect("a seed"));
    let chain = Chain::new(&net);
    let slot = 4_u32;
    let slot_start = slot * BLOCK_TIME;
    let good = chain.forge(slot, &[chain.transfer(0)], None).bytes;
    let unsigned = chain
        .forge(slot, &[chain.transfer(0)], Some(&stranger))
        .bytes;
    for (name, bytes, after) in [
        ("a head that passes", good, "truncated"),
        ("a witness that fails", unsigned, "truncated"),
    ] {
        let mut cut = bytes;
        cut.pop();
        let mut state = chain.state.clone();
        let error = net
            .process(&mut state, cut.clone(), BEFORE)
            .expect_err("a block that waits");
        assert_eq!(
            error,
            ProcessError::Later {
                slot_start,
                judged: false
            },
            "{name}"
        );
        assert_eq!(state, chain.state, "{name}");
        // The same bytes once the slot has started.
        let error = net
            .process(&mut state, cut, AFTER)
            .expect_err("a refused block");
        assert_eq!(error.code(), Some(after), "{name}");
    }
}

/// The twin for a transaction that does not decode.
#[test]
fn an_undecodable_transaction_for_a_slot_not_yet_started_is_later() {
    let net = net();
    let stranger = AnySecretKey::MlDsa65(MlDsaSeed::generate().expect("a seed"));
    let chain = Chain::new(&net);
    let slot = 4_u32;
    let slot_start = slot * BLOCK_TIME;
    let good = opener_over_a_transfer(&chain, slot);
    let unsigned = chain
        .forge(slot, &[chain.transfer(0)], Some(&stranger))
        .bytes;
    for (name, bytes, bad_body) in [
        ("a head that passes", good, true),
        ("a witness that fails", unsigned, false),
    ] {
        let swapped = with_an_unlisted_first_transaction(bytes, 1);
        let mut state = chain.state.clone();
        let error = net
            .process(&mut state, swapped.clone(), BEFORE)
            .expect_err("a block that waits");
        assert_eq!(
            error,
            ProcessError::Later {
                slot_start,
                judged: false
            },
            "{name}"
        );
        assert_eq!(state, chain.state, "{name}");
        // The same bytes once the slot has started.
        let error = net
            .process(&mut state, swapped, AFTER)
            .expect_err("a refused block");
        assert_eq!(error.code(), Some("format_unlisted"), "{name}");
        assert_eq!(
            error.verdict() == heartwood_blockchain::Verdict::BadBody,
            bad_body,
            "{name}"
        );
    }
}

/// The round that a header opens is planned once for the judgement of its rows, its validator set
/// and its expected prevoted height, not once for each: the header rows and the set of the header
/// read the same plan, and what they answer is what each answers on its own.
#[test]
fn a_round_opening_head_is_planned_once_per_tip_and_round() {
    use heartwood_blockchain::processor::header_fields::{round_set_at, round_set_planned};
    use heartwood_crypto::blocks::{HEADER_V1_LEN, decode_header};
    use heartwood_state::OpeningPlans;
    use heartwood_state::finality::recovery::Crossing;

    let net = net();
    let chain = Chain::new(&net);
    let slot = 4_u32;
    let bytes = chain.forge(slot, &[], None).bytes;
    let header = decode_header(&bytes[..HEADER_V1_LEN], |_, _| true, false).expect("a header");
    let rules = chain.rules();
    let params = params_for_next(&net.milestones, &rules, &chain.state, header.timestamp)
        .expect("the values in force");
    let crossing = Crossing::none();

    let plans = OpeningPlans::new();
    assert_eq!(plans.computed(), 0);
    chain
        .state
        .judge_header_planned(&rules, &crossing, params, &header, &plans)
        .expect("the rows of a valid opener");
    assert_eq!(plans.computed(), 1, "the header rows plan the round");
    let planned = round_set_planned(&chain.state, (&rules, &crossing), params, &header, &plans)
        .expect("the set");
    assert_eq!(plans.computed(), 1, "the set of the header reads the plan");
    let expected = chain
        .state
        .expected_prevoted_planned(&rules, &crossing, 2, params, &plans)
        .expect("the height");
    assert_eq!(plans.computed(), 1, "the expected height reads the plan");
    // The same answers as without a shared plan, and a plan of each round that is asked for.
    let alone = round_set_at(&chain.state, (&rules, &crossing), params, &header).expect("the set");
    assert_eq!(planned, alone);
    assert_eq!(
        expected,
        chain
            .state
            .expected_prevoted_at(&rules, &crossing, 2, params)
            .expect("the height")
    );
    chain
        .state
        .round_after_tip_planned(&rules, &crossing, 3, params, &plans)
        .expect("another round");
    assert_eq!(plans.computed(), 2, "a round that is another is planned");
}
