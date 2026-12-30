//! A chain by slot whose first milestone entry sets `finality.fieldsFrom` and, for the enforcing
//! form, `finality.rulesFrom`: four seats of eight seconds, blocks forged by the production
//! builders with the finality fields an honest forger writes and signed with the producer's valid
//! key. Nothing here changes a byte after it was built. The forge is the one of the tally store
//! tests.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use heartwood_blockchain::chain_state::params_for_next;
use heartwood_blockchain::{
    BlockProcessor, ChainRules, Node, NodeConfig, NodeHandle, NodeParts, QueueLimits,
};
use heartwood_crypto::Milestones;
use heartwood_crypto::blocks::{
    BlockHeader, BlockWitness, BodyEntry, economics_hash, encode_block, header_id, summarise_body,
    validator_set_hash,
};
use heartwood_crypto::transactions::types::Operation;
use heartwood_crypto::transactions::{Transaction, public_key_of};
use heartwood_kernel::Clock;
use heartwood_primitives::signing::sign;
use heartwood_primitives::{Address, Amount, AnySecretKey, Hrp, KeyId, SigningTag};
use heartwood_state::economics::{EconomicsRules, block_economics};
use heartwood_state::round_state::{RewardRules, RoundState, plan_round};
use heartwood_state::slot_rounds::RoundRules;
use heartwood_state::{ApplyContext, State};

use super::{BURN_MINIMUM, LATE, Net, SECONDARY, Scratch, TIERS};

pub const SEATS: u32 = 4;
pub const BLOCK_TIME: u32 = 8;

/// Four seats, rounds by slot from height 1, `finality.fieldsFrom` in the first entry, and
/// `finality.rulesFrom` there too when `enforced`.
pub fn milestones(enforced: bool) -> Milestones {
    Milestones::load(&milestones_text(enforced, ""), Hrp::Tice).expect("the test milestones")
}

/// The text of [`milestones`], with `later` (entries after the first, each with its leading comma)
/// after the first entry.
pub fn milestones_text(enforced: bool, later: &str) -> String {
    let rules_from = if enforced {
        r#""finality.rulesFrom": true,"#
    } else {
        ""
    };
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
        "finality.roundsBySlot": true, "finality.fieldsFrom": true, {rules_from}
        "donations": [{{"address": "{}", "basisPoints": 500}}]}}{later}]}}"#,
        TIERS[0],
        TIERS[1],
        TIERS[2],
        TIERS[3],
        TIERS[4],
        Address::from_bytes([0x60; 32]).to_text(Hrp::Tice),
    )
}

pub fn rules(net: &Net, state: &State) -> RoundRules {
    heartwood_blockchain::chain_state::round_rules(&net.milestones, state.height() + 1)
        .expect("rules")
}

/// The round the block in `slot` is in: the state's own, or the one the block opens.
pub fn round_for(net: &Net, state: &State, slot: u32) -> RoundState {
    let number = 1 + slot / SEATS;
    if number > state.round().number() {
        let params = params_for_next(
            &net.milestones,
            &rules(net, state),
            state,
            slot * BLOCK_TIME,
        )
        .expect("the values in force");
        return plan_round(state.ledger(), number, params).expect("a planned round");
    }
    state.round().clone()
}

/// The block in `slot` by the producer its round schedules, with the fields an honest forger
/// writes: `MHPF` its previous height on the chain, `MHP` the expected prevoted height, and the set
/// hash of the round with the registered consensus keys.
pub fn forge(
    net: &Net,
    state: &State,
    slot: u32,
    last_own: &std::collections::BTreeMap<Address, u32>,
) -> Vec<u8> {
    forge_by(net, state, (slot, None), last_own)
}

/// As [`forge`], by `producer` when one is given: a seated validator that is not the one the
/// round schedules for the slot makes the block it would make there, signed with its own valid
/// key (a block the producer rule refuses; no byte is changed after it is built).
pub fn forge_by(
    net: &Net,
    state: &State,
    (slot, producer): (u32, Option<Address>),
    last_own: &std::collections::BTreeMap<Address, u32>,
) -> Vec<u8> {
    forge_with(net, state, (slot, producer), last_own, &[])
}

/// As [`forge_by`], over the transactions `txs` (built by the production builders, their fees in
/// the block's economics as `Net::forge` writes them): two blocks of one producer for one slot on
/// one parent, one empty and one with a transfer, are the legal double sign of the demotion tests.
pub fn forge_with(
    net: &Net,
    state: &State,
    (slot, producer): (u32, Option<Address>),
    last_own: &std::collections::BTreeMap<Address, u32>,
    txs: &[Transaction<Operation>],
) -> Vec<u8> {
    forge_keyed(
        net,
        state,
        (slot, producer),
        last_own,
        txs,
        &BTreeMap::new(),
    )
}

/// As [`forge_with`], with the consensus key of each validator in `keys` (one that replaced its
/// key) in place of its first one: for the set hash, and to sign when it is the producer.
pub fn forge_keyed(
    net: &Net,
    state: &State,
    (slot, producer): (u32, Option<Address>),
    last_own: &std::collections::BTreeMap<Address, u32>,
    txs: &[Transaction<Operation>],
    keys: &BTreeMap<Address, AnySecretKey>,
) -> Vec<u8> {
    let key_of = |v: &Address| keys.get(v).unwrap_or(&net.validator_of(v).consensus);
    let tip = *state.tip();
    let round = round_for(net, state, slot);
    let scheduled = round.order()[usize::try_from(slot % SEATS).expect("an index")];
    let producer = producer.unwrap_or(scheduled);
    let params = params_for_next(
        &net.milestones,
        &rules(net, state),
        state,
        slot * BLOCK_TIME,
    )
    .expect("the values in force");
    let rewards = RewardRules::from_params_in(&rules(net, state), params).expect("reward rules");
    let reward = rewards
        .tier_amount(round.rank_of(&producer).expect("a seated producer"))
        .expect("a tier")
        .units();
    let fees: Vec<Amount> = txs.iter().map(|t| Amount::new(t.unsigned().fee)).collect();
    let economics = block_economics(
        &EconomicsRules::from_params(params).expect("economics rules"),
        producer,
        Amount::new(reward),
        &fees,
    )
    .expect("economic results");
    let entries: Vec<BodyEntry<'_>> = txs.iter().map(super::entry).collect();
    let summary = summarise_body(&entries).expect("a summary");
    let seats: Vec<(Address, KeyId)> = (round.seated().iter())
        .map(|v| (*v, public_key_of(key_of(v)).key_id()))
        .collect();
    let chain = &net.chain_scope.chain;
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
        max_height_previously_forged: last_own.get(&producer).copied().unwrap_or(0),
        max_height_prevoted: state
            .tally()
            .expect("a tally")
            .expected_max_height_prevoted(),
        validator_set_hash: validator_set_hash(chain.chain_id, &chain.genesis_hash, 0, &seats),
    };
    let id = header_id(&header).expect("an id");
    let signature = sign(
        key_of(&producer),
        &net.chain_scope.message(SigningTag::Block, id.as_bytes()),
    )
    .expect("a signature");
    let bodies: Vec<&[u8]> = txs.iter().map(Transaction::bytes).collect();
    encode_block(&header, &BlockWitness::Signature(signature), &bodies).expect("a block")
}

/// The rules of the network, owned by the node thread.
pub struct Rules(pub Arc<Net>);

impl ChainRules for Rules {
    fn milestones(&self) -> &Milestones {
        self.0.milestones()
    }

    fn genesis_context(&self) -> ApplyContext<'_> {
        self.0.genesis_context()
    }

    fn block_context(&self, height: u32) -> ApplyContext<'_> {
        self.0.block_context(height)
    }
}

/// The rules of the network `net` started with `milestones` in its configuration instead of the
/// ones it was forged under: the same genesis and keys, another plain `crypto/milestones.json`.
pub struct Configured {
    pub net: Arc<Net>,
    pub milestones: Milestones,
}

impl ChainRules for Configured {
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

/// The milestones of [`milestones`] with one applied entry changed, a plain configuration file:
/// the first entry's revoke delay is 7 where the chain applied 5 (`at_3` false), or an entry at
/// height 3 is added (`at_3` true). Both change an entry at or below every tip above height 2.
pub fn changed_milestones(enforced: bool, at_3: bool) -> Milestones {
    let text = if at_3 {
        milestones_text(enforced, r#", {"height": 3, "validator.revokeDelay": 6}"#)
    } else {
        let text = milestones_text(enforced, "");
        assert_eq!(text.matches(r#""validator.revokeDelay": 5"#).count(), 1);
        text.replace(
            r#""validator.revokeDelay": 5"#,
            r#""validator.revokeDelay": 7"#,
        )
    };
    Milestones::load(&text, Hrp::Tice).expect("the changed milestones")
}

/// A node on the scratch store with `clock`.
pub fn spawn_node(net: &Arc<Net>, scratch: &Scratch, clock: Arc<dyn Clock>) -> Node {
    let config = NodeConfig {
        rules: Rules(Arc::clone(net)),
        pinned: net.pinned.clone(),
        genesis_bytes: net.genesis.bytes.clone(),
        settings: scratch.settings(),
        epoch_seconds: 0,
        limits: QueueLimits::default(),
        journal_budget: 256 * 1024 * 1024,
    };
    Node::spawn(config, NodeParts::new(clock), BlockProcessor).expect("the node starts")
}

/// Wait until the node's tip is at `height` or above.
pub fn wait_height(handle: &NodeHandle, height: u32) {
    // Sixty seconds, in steps of ten milliseconds (the test does not read the system clock).
    for _ in 0..6_000 {
        if handle.status().expect("a status").height >= height {
            return;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    panic!("timed out waiting for height {height}");
}

/// An honest chain: a block in each of `slots`, in order, on the genesis state of `net`. Answers
/// the blocks and the state after the last.
pub fn honest_chain(net: &Net, slots: impl IntoIterator<Item = u32>) -> (Vec<Vec<u8>>, State) {
    let mut state = net.genesis_state();
    let mut blocks = Vec::new();
    let mut last_own = BTreeMap::new();
    for slot in slots {
        let bytes = forge(net, &state, slot, &last_own);
        let processed = net
            .process(&mut state, bytes.clone(), LATE)
            .unwrap_or_else(|error| panic!("slot {slot}: {error}"));
        last_own.insert(
            Address::from_bytes(processed.block.block.producer),
            state.height(),
        );
        blocks.push(bytes);
    }
    (blocks, state)
}

/// The honest chain of the tally store tests (thirteen blocks over four rounds, slots 5 and 9
/// empty).
pub fn thirteen_slots() -> impl Iterator<Item = u32> {
    (1..16).filter(|s| ![5, 9].contains(s))
}

/// The blocks of an honest chain in `slots` on the genesis state of `net`, the state after them and
/// each producer's last height.
pub fn prefix(
    net: &Net,
    slots: impl IntoIterator<Item = u32>,
) -> (Vec<Vec<u8>>, State, BTreeMap<Address, u32>) {
    let mut state = net.genesis_state();
    let mut last_own = BTreeMap::new();
    let mut blocks = Vec::new();
    for slot in slots {
        let bytes = forge(net, &state, slot, &last_own);
        let processed = (net.process(&mut state, bytes.clone(), LATE))
            .unwrap_or_else(|error| panic!("slot {slot}: {error}"));
        last_own.insert(
            Address::from_bytes(processed.block.block.producer),
            state.height(),
        );
        blocks.push(bytes);
    }
    (blocks, state, last_own)
}

/// A branch on `state` (whose producers' last heights are `last_own`): a block in each slot from
/// `from` on whose scheduled producer `keep` accepts, until `count` blocks. Answers the blocks and
/// the state after them.
pub fn branch(
    net: &Net,
    (state, last_own): (&State, &BTreeMap<Address, u32>),
    from: u32,
    count: usize,
    keep: impl Fn(&Address) -> bool,
) -> (Vec<Vec<u8>>, State) {
    let (mut state, mut last_own) = (state.clone(), last_own.clone());
    let mut blocks = Vec::new();
    let mut slot = from;
    while blocks.len() < count {
        let round = round_for(net, &state, slot);
        let producer = round.order()[usize::try_from(slot % SEATS).expect("an index")];
        if keep(&producer) {
            let bytes = forge(net, &state, slot, &last_own);
            (net.process(&mut state, bytes.clone(), LATE)).expect("a valid block");
            last_own.insert(producer, state.height());
            blocks.push(bytes);
        }
        slot += 1;
    }
    (blocks, state)
}
