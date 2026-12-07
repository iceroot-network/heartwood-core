//! A feature of the asset release takes effect per block, never by the height an entry names
//! (`docs/spec/assets.md` section 7: "from the first block at or after the entry's height that
//! opens a round"). Rounds by slot, four seats, a second entry at height 22 that sets
//! `seedbed.assets` with its seven surcharges. Blocks 21, 22 and 23 are in round 6 (slots 20, 21,
//! 22); slot 23 is left empty; block 24, in slot 24, opens round 7.
//!
//! The chain is built of real blocks (production builders, real signatures) and the transactions
//! are made by the production builders and signed with test keys. The processor's decode of the
//! honestly built `ASSET_CREATE` under the values the node's reader gives for the next block, the
//! pool's admission and the collation for that block are judged at each tip. Nothing is altered
//! after it is built, and no block that carries a refused transaction is made: the whole-block form
//! is an activation edge case.

pub mod common;

use common::{BURN_MINIMUM, Net, SECONDARY, TIERS};
use heartwood_blockchain::chain_state::{params_for_next, round_rules};
use heartwood_crypto::Milestones;
use heartwood_crypto::assets::TimeLockBounds;
use heartwood_crypto::blocks::{
    BlockHeader, BlockWitness, BodyEntry, economics_hash, encode_block, header_id, summarise_body,
};
use heartwood_crypto::transactions::builders::Builder;
use heartwood_crypto::transactions::types::Operation;
use heartwood_crypto::transactions::{MemberKey, Transaction, TxRules};
use heartwood_pool::{Entry, Options, Pool, PoolContext, ValidatorVersions};
use heartwood_primitives::signing::sign;
use heartwood_primitives::{Address, Amount, Hrp, SigningTag};
use heartwood_state::State;
use heartwood_state::economics::{EconomicsRules, block_economics};
use heartwood_state::finality::stall::Pause;
use heartwood_state::round_state::{RewardRules, plan_round};
use heartwood_transactions::pool_query::{SlotBounds, tx_rules};

const SEATS: u32 = 4;
const BLOCK_TIME: u32 = 8;
const ENTRY: u32 = 22;

fn file(later: &str) -> String {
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

/// The entry at `ENTRY` that sets `seedbed.assets` with the seven surcharges it needs.
fn assets_entry() -> String {
    format!(
        r#", {{"height": {ENTRY}, "seedbed.assets": true, "dynamicFees.addonBytes": {{"transfer": 85,
        "validatorUpdate": 98, "assetCreate": 2400000, "assetMetadataUpdate": 32000,
        "authorityPropose": 32000, "authorityAccept": 32000, "authorityCancel": 32000,
        "authorityRenounce": 32000, "assetExit": 0}}}}"#
    )
}

pub fn milestones() -> Milestones {
    Milestones::load_seedbed(&file(&assets_entry()), Hrp::Tice, common::CHAIN_ID)
        .expect("the milestones by slot with a second entry")
}

/// A chain by slot being built over `net`.
pub struct Chain<'a> {
    pub net: &'a Net,
    pub state: State,
}

impl<'a> Chain<'a> {
    pub fn new(net: &'a Net) -> Chain<'a> {
        Chain {
            net,
            state: net.genesis_state(),
        }
    }

    fn rules(&self) -> heartwood_state::slot_rounds::RoundRules {
        round_rules(&self.net.milestones, self.state.height() + 1).expect("rules")
    }

    /// The round a block in `slot` is in, as the state plans it.
    fn round_for(&self, slot: u32) -> heartwood_state::round_state::RoundState {
        let number = 1 + slot / SEATS;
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

    /// The block in `slot` over `txs`, signed by the producer the round schedules.
    pub fn forge(&self, slot: u32, txs: &[Transaction<Operation>]) -> Vec<u8> {
        let tip = *self.state.tip();
        let round = self.round_for(slot);
        let producer = round.order()[usize::try_from(slot % SEATS).expect("index")];
        let params = params_for_next(
            &self.net.milestones,
            &self.rules(),
            &self.state,
            slot * BLOCK_TIME,
        )
        .expect("the values in force");
        let rewards = RewardRules::from_params_in(&self.rules(), params).expect("reward rules");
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
        let entries: Vec<BodyEntry<'_>> = txs.iter().map(common::entry).collect();
        let summary = summarise_body(&entries).expect("a summary");
        let header = BlockHeader {
            version: 1,
            timestamp: slot * BLOCK_TIME,
            height: tip.height + 1,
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
        let signature = sign(
            &self.net.validator_of(&producer).consensus,
            &self
                .net
                .chain_scope
                .message(SigningTag::Block, id.as_bytes()),
        )
        .expect("a signature");
        let bodies: Vec<&[u8]> = txs.iter().map(Transaction::bytes).collect();
        encode_block(&header, &BlockWitness::Signature(signature), &bodies).expect("a block")
    }

    /// Process the block in `slot`, a transfer in it.
    pub fn step(&mut self, slot: u32) {
        let n = usize::try_from(slot).expect("slot");
        let to = self.net.others[(n + 1) % 2].address;
        let transfer = self.net.transfer(&self.state, n % 2, to, 1_000 + n as u128);
        let bytes = self.forge(slot, &[transfer]);
        self.net
            .process(&mut self.state, bytes, u32::MAX)
            .unwrap_or_else(|error| panic!("the block in slot {slot}: {error}"));
    }
}

/// An `ASSET_CREATE` by `others[0]` for the block after `state`, built with the production builder
/// under the rules of a network that has the switch on, at the fee floor of those rules.
fn creation(net: &Net, state: &State) -> Transaction<Operation> {
    let on = milestones();
    // The values of the entry at `ENTRY` once it is in force: by height it is in force far above it.
    let late = on.at(ENTRY + 1_000);
    let mut rules: TxRules = tx_rules(late);
    rules.seedbed = late.seedbed_features();
    rules.time_locks = TimeLockBounds::in_force(late);
    assert!(
        rules.seedbed.assets,
        "the entry at {ENTRY} turns the switch on"
    );
    let sender = &net.others[0];
    let nonce = state
        .ledger()
        .account(&sender.address)
        .map_or(0, |a| a.nonce())
        + 1;
    let builder = Builder::new(
        sender.address,
        nonce,
        Amount::new(10_000_000_000_000_000),
        &net.chain_scope,
        &rules,
    );
    let unsigned = builder
        .asset_create("Test asset", "TST", 6, 1_000_000, None, &[])
        .expect("a creation");
    builder
        .sign(
            &unsigned,
            &[MemberKey {
                member: 0,
                secret: &sender.secret,
            }],
        )
        .expect("signed")
}

/// The creation of [`creation`] for a block with the values `params`, at the fee floor of those
/// values.
pub fn creation_at(
    net: &Net,
    state: &State,
    params: &heartwood_crypto::Params,
) -> Transaction<Operation> {
    let mut rules: TxRules = tx_rules(params);
    rules.seedbed = params.seedbed_features();
    rules.time_locks = TimeLockBounds::in_force(params);
    let ctx = heartwood_blockchain::ChainRules::block_context_in(net, state.height() + 1, params);
    let sender = &net.others[0];
    let nonce = state
        .ledger()
        .account(&sender.address)
        .map_or(0, |a| a.nonce())
        + 1;
    let mut fee = 0u128;
    for _ in 0..4 {
        let builder = Builder::new(
            sender.address,
            nonce,
            Amount::new(fee),
            &net.chain_scope,
            &rules,
        );
        let unsigned = builder
            .asset_create("Test asset", "TST", 6, 1_000_000, None, &[])
            .expect("a creation");
        let transaction = builder
            .sign(
                &unsigned,
                &[MemberKey {
                    member: 0,
                    secret: &sender.secret,
                }],
            )
            .expect("signed");
        let floor = heartwood_transactions::handlers::transaction::fee_floor(&ctx, &transaction)
            .expect("a fee floor");
        if fee >= floor {
            return transaction;
        }
        fee = floor;
    }
    panic!("the fee did not settle");
}

/// A non-ROOT transfer by `others[0]`, built the same way.
fn asset_transfer(net: &Net, state: &State) -> Transaction<Operation> {
    let on = milestones();
    let late = on.at(ENTRY + 1_000);
    let mut rules: TxRules = tx_rules(late);
    rules.seedbed = late.seedbed_features();
    let sender = &net.others[0];
    let nonce = state
        .ledger()
        .account(&sender.address)
        .map_or(0, |a| a.nonce())
        + 1;
    let builder = Builder::new(
        sender.address,
        nonce,
        Amount::new(10_000_000_000_000_000),
        &net.chain_scope,
        &rules,
    );
    let other = heartwood_primitives::AssetId::from_bytes([0x55; 32]);
    let unsigned = builder
        .transfer_asset(other, &[(net.others[1].address, Amount::new(1))])
        .expect("an asset transfer");
    builder
        .sign(
            &unsigned,
            &[MemberKey {
                member: 0,
                secret: &sender.secret,
            }],
        )
        .expect("signed")
}

/// The chain up to block 23: blocks 2 to 21 in slots 1 to 20 (block 21 opens round 6), blocks 22
/// and 23 in slots 21 and 22 of the same round.
pub fn up_to(net: &Net, tip: u32) -> Chain<'_> {
    let mut chain = Chain::new(net);
    let slots: Vec<u32> = (1..=20).chain([21, 22]).collect();
    for slot in slots {
        if chain.state.height() >= tip {
            break;
        }
        chain.step(slot);
    }
    assert_eq!(chain.state.height(), tip);
    chain
}

pub fn net() -> Net {
    Net::with_milestones(4, 2, milestones())
}

/// What the node's reader gives for a block at `slot` after the tip of `chain`.
pub fn values_for<'n>(chain: &Chain<'n>, slot: u32) -> &'n heartwood_crypto::Params {
    let net: &'n Net = chain.net;
    params_for_next(
        &net.milestones,
        &chain.rules(),
        &chain.state,
        slot * BLOCK_TIME,
    )
    .expect("the values in force")
}

#[test]
fn the_decode_of_a_creation_follows_the_block_not_the_height_the_entry_names() {
    let net = net();
    for tip in [21, 22] {
        let chain = up_to(&net, tip);
        // The next block, at height 22 or 23, is in round 6 (slot 21 or 22): the entry has been
        // reached by height and has not taken effect.
        let slot = tip; // the block after block `tip` is in slot `tip`
        let params = values_for(&chain, slot);
        assert!(!params.seedbed_features().assets, "tip {tip}");
        let create = creation(&net, &chain.state);
        let read = Transaction::<Operation>::decode(create.bytes(), &tx_rules(params));
        assert_eq!(
            read.map(|_| ()).unwrap_err().code(),
            "reserved_type",
            "tip {tip}"
        );
        // A transfer that names a non-ROOT asset is not accepted yet either.
        let moved = asset_transfer(&net, &chain.state);
        let read = Transaction::<Operation>::decode(moved.bytes(), &tx_rules(params));
        assert_eq!(
            read.map(|_| ()).unwrap_err().code(),
            "asset_not_accepted",
            "tip {tip}"
        );
    }
    // After block 23 a block in slot 24 opens round 7: the entry takes effect there, and in no
    // earlier slot of round 6.
    let chain = up_to(&net, 23);
    assert!(
        !values_for(&chain, 23).seedbed_features().assets,
        "slot 23 is still round 6"
    );
    let params = values_for(&chain, 24);
    assert!(params.seedbed_features().assets, "slot 24 opens round 7");
    let create = creation(&net, &chain.state);
    assert!(Transaction::<Operation>::decode(create.bytes(), &tx_rules(params)).is_ok());
}

/// The pool for the block after `chain`'s tip with its clock at `slot`, and what it does with
/// `entries`: the reasons of the refusals and the number of candidates the collation holds.
fn pool_verdicts(chain: &mut Chain<'_>, slot: u32, entries: &[Vec<u8>]) -> (Vec<String>, usize) {
    let scratch = common::Scratch::new("ac1-activation");
    let mut pool = Pool::open(Options::defaults(&scratch.dir, 2), None).expect("a pool");
    let params = values_for(chain, slot);
    let net = chain.net;
    let height = chain.state.height() + 1;
    let tip_slot = chain.state.tip().timestamp / BLOCK_TIME;
    let mut apply = heartwood_blockchain::ChainRules::block_context_in(net, height, params);
    apply.slot = tip_slot + 1;
    let online = ValidatorVersions::default();
    chain
        .state
        .with_scratch(|ledger| {
            let mut ctx = PoolContext {
                apply,
                slots: SlotBounds::for_admission(tip_slot, slot),
                ledger,
                online: &online,
                pause: Pause::Free,
                finality: None,
            };
            let batch: Vec<Entry> = entries
                .iter()
                .map(|bytes| Entry {
                    bytes: bytes.clone(),
                })
                .collect();
            let result = pool.add_batch(&batch, &mut ctx).expect("a batch");
            let refusals: Vec<String> = result
                .refused
                .iter()
                .map(|refused| refused.refusal.reason.to_owned())
                .collect();
            let collated = pool.collate(&mut ctx, &[]).expect("a collation");
            (refusals, collated.candidates.len())
        })
        .expect("a scratch scope")
}

#[test]
fn the_pool_refuses_and_the_collation_leaves_out_a_creation_before_the_block_that_opens_the_round()
{
    let net = net();
    for tip in [21, 22] {
        let mut chain = up_to(&net, tip);
        let create = creation(&net, &chain.state);
        let (refusals, candidates) = pool_verdicts(&mut chain, tip, &[create.bytes().to_vec()]);
        assert_eq!(refusals, ["reserved_type"], "tip {tip}");
        assert_eq!(candidates, 0, "tip {tip}");
    }
    // At the parent of the block that opens round 7 the feature is on, so the creation is no
    // longer refused for its type (a later rule judges it).
    let mut chain = up_to(&net, 23);
    let create = creation(&net, &chain.state);
    let (refusals, _) = pool_verdicts(&mut chain, 24, &[create.bytes().to_vec()]);
    assert!(
        !refusals.iter().any(|reason| reason == "reserved_type"),
        "{refusals:?}"
    );
}

#[test]
fn a_creation_in_the_block_that_opens_the_round_is_accepted_after_the_migration_made_the_layer() {
    let net = net();
    let mut chain = up_to(&net, 23);
    assert!(
        chain.state.ledger().assets().is_none(),
        "no layer at block 23"
    );
    let params = values_for(&chain, 24);
    let create = creation_at(&net, &chain.state, params);
    let bytes = chain.forge(24, std::slice::from_ref(&create));
    net.process(&mut chain.state, bytes, u32::MAX)
        .expect("block 24, which opens round 7, carries the creation and is accepted");
    let registry = chain
        .state
        .ledger()
        .assets()
        .expect("the layer exists from block 24");
    assert_eq!(registry.since(), 24);
    assert_eq!(registry.len(), 1);
    // The revert takes the layer away with the block that made it.
    chain.state.revert_last_block().expect("a revert");
    assert!(chain.state.ledger().assets().is_none());
}

#[test]
fn on_a_chain_by_height_an_entry_inside_a_round_takes_effect_with_the_next_round() {
    // Four seats by height: rounds are heights 1 to 4, 5 to 8, and so on. An entry at height 6
    // takes effect at height 9, the first block of the next round.
    let text = format!(
        r#"{{"milestones": [{{"height": 1, "activeValidators": {SEATS}, "blockTime": {BLOCK_TIME},
        "block.headerVersions": [1], "transaction.formats": [1], "feeBasisPoints": 9000,
        "dynamicFees.minFee": "31250000000000", "dynamicFees.addonBytes": {{"transfer": 85}}}},
        {{"height": 6, "seedbed.assets": true, "dynamicFees.addonBytes": {{"transfer": 85,
        "assetCreate": 2400000, "assetMetadataUpdate": 32000, "authorityPropose": 32000,
        "authorityAccept": 32000, "authorityCancel": 32000, "authorityRenounce": 32000,
        "assetExit": 0}}}}]}}"#
    );
    let milestones =
        Milestones::load_seedbed(&text, Hrp::Tice, common::CHAIN_ID).expect("by height");
    for height in 1..=8 {
        assert!(
            !milestones.at(height).seedbed_features().assets,
            "height {height}"
        );
    }
    for height in 9..=12 {
        assert!(
            milestones.at(height).seedbed_features().assets,
            "height {height}"
        );
    }
}

#[test]
fn no_source_of_the_node_reads_the_switches_by_the_height_an_entry_names() {
    // A source test: the files of the node's blockchain crate that decode a block's transactions or
    // judge the pool read the values through the round-aware reader (`params_for_next`,
    // `params_after_tip`) and never build a decoder's rules from `Milestones::at` on a path that a
    // chain by slot takes above the genesis block.
    let root = concat!(env!("CARGO_MANIFEST_DIR"), "/src");
    let mut offenders = Vec::new();
    let mut stack = vec![std::path::PathBuf::from(root)];
    while let Some(dir) = stack.pop() {
        for item in std::fs::read_dir(&dir).expect("a directory") {
            let path = item.expect("an entry").path();
            if path.is_dir() {
                stack.push(path);
                continue;
            }
            if path.extension().is_none_or(|ext| ext != "rs") {
                continue;
            }
            let text = std::fs::read_to_string(&path).expect("a source");
            for (number, line) in text.lines().enumerate() {
                let code = line.split("//").next().unwrap_or("");
                if code.contains("seedbed_features(") && code.contains(".at(") {
                    offenders.push(format!("{}:{}", path.display(), number + 1));
                }
                if code.contains("tx_rules(") && code.contains("milestones.at(") {
                    // Genesis (height 1) is the one place the entry's own height is the block's.
                    if !path.ends_with("genesis.rs") {
                        offenders.push(format!("{}:{}", path.display(), number + 1));
                    }
                }
            }
        }
    }
    assert!(offenders.is_empty(), "{offenders:?}");
}
