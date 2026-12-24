//! A chain by slot whose milestone sets `finality.fieldsFrom`, built with the production builders
//! and signed with valid keys: every block carries the finality fields an honest forger writes and
//! the set hash of its round. The chain can carry a validator registration and a vote (a seat
//! change at a round start) and a consensus key update (enacted at the next round start), and
//! leaves slots empty. A block is applied to the builder's own state through the processor; the
//! builder keeps the blocks it accepted, in order.
//!
//! The set hash of a block is a value of the header builder (`SetHash`); a block with the hash the
//! rule does not ask for is a well-formed block signed by the producer's valid key, never a block
//! whose bytes were changed after it was made.

#![allow(
    dead_code,
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing,
    clippy::too_many_lines,
    clippy::missing_panics_doc,
    clippy::missing_errors_doc
)]

use std::collections::BTreeMap;
use std::sync::Arc;

use crate::common::{Actor, BURN_MINIMUM, LATE, Net, SECONDARY, TIERS, entry};
use heartwood_blockchain::chain_state::{params_for_next, round_rules};
use heartwood_blockchain::{ChainRules, ProcessError};
use heartwood_crypto::Milestones;
use heartwood_crypto::blocks::BlockId;
use heartwood_crypto::blocks::{
    BlockHeader, BlockWitness, BodyEntry, economics_hash, encode_block, header_id, summarise_body,
    validator_set_hash,
};
use heartwood_crypto::transactions::builders::Builder;
use heartwood_crypto::transactions::types::{Operation, ResignKind};
use heartwood_crypto::transactions::{Transaction, public_key_of};
use heartwood_primitives::mldsa::MlDsaSeed;
use heartwood_primitives::signing::sign;
use heartwood_primitives::{Address, Amount, AnySecretKey, Hrp, KeyId, KeyRole, SigningTag};
use heartwood_state::State;
use heartwood_state::economics::{EconomicsRules, block_economics};
use heartwood_state::finality::recovery::Crossing;
use heartwood_state::round_state::{RewardRules, RoundState, plan_round};
use heartwood_state::slot_rounds::RoundRules;

pub const SEATS: u32 = 4;
pub const BLOCK_TIME: u32 = 8;
/// The funded accounts besides the validators: with four validators each of the twenty-four
/// accounts holds a twenty-fourth of the supply, under the five percent a vote may weigh.
pub const OTHERS: usize = 20;

/// Four seats, rounds by slot from height 1 and `finality.fieldsFrom` in the first entry.
pub fn milestones() -> Milestones {
    milestones_keyed("")
}

/// [`milestones`] of a network that enforces finality from its lift (`finality.rulesFrom`), with an
/// election check every `cadence` rounds.
pub fn milestones_enforced(cadence: u32) -> Milestones {
    milestones_keyed(&format!(
        r#""finality.rulesFrom": true, "finality.electionCheckRounds": {cadence},"#
    ))
}

/// [`milestones_enforced`] with more keys of the first entry: `extra` is a run of `"key": value,`
/// pairs, each followed by a comma.
pub fn milestones_enforced_with(cadence: u32, extra: &str) -> Milestones {
    milestones_keyed(&format!(
        r#""finality.rulesFrom": true, "finality.electionCheckRounds": {cadence}, {extra}"#
    ))
}

/// [`milestones_enforced`] with the penalty values `J` (`finality.jailElectionChecks`) and `R`
/// (`finality.withheldRounds`) written in the first entry.
pub fn milestones_penalised(cadence: u32, jail: u32, withheld: u32) -> Milestones {
    milestones_keyed(&format!(
        r#""finality.rulesFrom": true, "finality.electionCheckRounds": {cadence},
        "finality.jailElectionChecks": {jail}, "finality.withheldRounds": {withheld},"#
    ))
}

fn milestones_keyed(extra: &str) -> Milestones {
    Milestones::load(&milestones_text(extra, ""), Hrp::Tice).expect("the test milestones")
}

/// [`milestones_enforced`] with the later entries `later` (each preceded by a comma), as a release
/// appends them to the file.
pub fn milestones_enforced_released(cadence: u32, later: &str) -> Milestones {
    let extra =
        format!(r#""finality.rulesFrom": true, "finality.electionCheckRounds": {cadence},"#);
    Milestones::load(&milestones_text(&extra, later), Hrp::Tice).expect("the release's milestones")
}

/// [`milestones_enforced_with`] with the later entries `later`: a release of a network whose first
/// entry carries the keys `extra` (each followed by a comma).
pub fn milestones_enforced_released_with(cadence: u32, extra: &str, later: &str) -> Milestones {
    let extra = format!(
        r#""finality.rulesFrom": true, "finality.electionCheckRounds": {cadence}, {extra}"#
    );
    Milestones::load(&milestones_text(&extra, later), Hrp::Tice).expect("the release's milestones")
}

/// The text of the milestone file with the keys `extra` in the first entry and the later entries
/// `later`.
pub fn milestones_text(extra: &str, later: &str) -> String {
    milestones_text_seats(SEATS, extra, later)
}

/// [`milestones_text`] of a network of `seats` seats.
pub fn milestones_text_seats(seats: u32, extra: &str, later: &str) -> String {
    format!(
        r#"{{"milestones": [{{"height": 1, "activeValidators": {seats}, "blockTime": {BLOCK_TIME},
        "block.headerVersions": [1], "transaction.formats": [1], "feeBasisPoints": 9000,
        "block.maxTransactions": 150, "block.maxPayload": 4194304,
        "block.maxTransactionBytes": 32768, "validator.revokeDelay": 5,
        "dynamicFees.minFee": "31250000000000", "dynamicFees.witnessAllowance": {{"ml-dsa-65": 3000}},
        "dynamicFees.addonBytes": {{"transfer": 85, "validatorUpdate": 98, "validatorRegistration": 98, "vote": 98}},
        "names.listVersion": 1,
        "burn.minimumAmount": "{BURN_MINIMUM}",
        "reward.tiers": ["{}", "{}", "{}", "{}", "{}"], "reward.secondary": "{SECONDARY}",
        "voteWeight.supplyThresholdBasisPoints": 500,
        "vote": {{"minEntries": 1, "maxEntries": 53, "maxBasisPointsPerValidator": 10000,
        "maxContentBytes": 1280}},
        "finality.roundsBySlot": true, "finality.fieldsFrom": true, {extra}
        "donations": [{{"address": "{}", "basisPoints": 500}}]}}{later}]}}"#,
        TIERS[0],
        TIERS[1],
        TIERS[2],
        TIERS[3],
        TIERS[4],
        Address::from_bytes([0x60; 32]).to_text(Hrp::Tice),
    )
}

/// The network of this chain.
pub fn net() -> Net {
    Net::with_milestones(u8::try_from(SEATS).expect("seats"), OTHERS, milestones())
}

/// The network of [`milestones_enforced`].
pub fn net_enforced(cadence: u32) -> Net {
    Net::with_milestones(
        u8::try_from(SEATS).expect("seats"),
        OTHERS,
        milestones_enforced(cadence),
    )
}

/// The network of [`milestones_enforced`] with `seats` seats: the seats of a round and its slots
/// follow the network's validators.
pub fn net_enforced_seats(seats: u32, cadence: u32) -> Net {
    let extra =
        format!(r#""finality.rulesFrom": true, "finality.electionCheckRounds": {cadence},"#);
    let text = milestones_text_seats(seats, &extra, "");
    let milestones = Milestones::load(&text, Hrp::Tice).expect("the test milestones");
    Net::with_milestones(u8::try_from(seats).expect("seats"), OTHERS, milestones)
}

/// The network of [`milestones_penalised`].
pub fn net_penalised(cadence: u32, jail: u32, withheld: u32) -> Net {
    Net::with_milestones(
        u8::try_from(SEATS).expect("seats"),
        OTHERS,
        milestones_penalised(cadence, jail, withheld),
    )
}

/// The set hash a header carries.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SetHash {
    /// The hash of the block's round with the consensus keys that round has in force: what the
    /// rule asks.
    Round,
    /// The hash of the block's round with, for every validator that has a replacement key, that
    /// key, also in the rounds before the one that enacts it.
    WithReplacement,
}

/// A chain being built.
pub struct Lifted<'a> {
    pub net: &'a Net,
    pub state: State,
    /// The consensus keys of each validator besides the one it registered at the genesis block (the
    /// network holds those), with the round from which each is in force, oldest first.
    keys: BTreeMap<Address, Vec<(u32, AnySecretKey)>>,
    /// The fresh keys of updates in a block not applied yet, each with the rounds after the block's
    /// round from which it is in force (1, or 2 for an update in the last block of a round).
    staged: Vec<(Address, AnySecretKey, u32)>,
    /// The height of the last block each validator made.
    last_own: BTreeMap<Address, u32>,
    /// The accepted blocks, in order.
    pub blocks: Vec<Vec<u8>>,
    /// The accounts registered after the genesis block, by their index in `net.others`.
    registered: BTreeMap<Address, usize>,
    /// A valid key that signs the blocks made from now on instead of the producer's key in force
    /// (a valid signature by an unexpected key), when set.
    pub signer: Option<&'a AnySecretKey>,
}

/// What a builder holds besides its network: its state, its keys and its blocks.
pub struct Held {
    state: State,
    keys: BTreeMap<Address, Vec<(u32, AnySecretKey)>>,
    staged: Vec<(Address, AnySecretKey, u32)>,
    last_own: BTreeMap<Address, u32>,
    blocks: Vec<Vec<u8>>,
    registered: BTreeMap<Address, usize>,
}

impl<'a> Lifted<'a> {
    /// What this builder holds, to go on with it under a release of its network.
    pub fn into_held(self) -> Held {
        Held {
            state: self.state,
            keys: self.keys,
            staged: self.staged,
            last_own: self.last_own,
            blocks: self.blocks,
            registered: self.registered,
        }
    }

    /// A builder of `net` (a release of the network `held` was built on) that goes on from `held`.
    pub fn from_held(net: &'a Net, held: Held) -> Lifted<'a> {
        Lifted {
            net,
            state: held.state,
            keys: held.keys,
            staged: held.staged,
            last_own: held.last_own,
            blocks: held.blocks,
            registered: held.registered,
            signer: None,
        }
    }

    pub fn new(net: &'a Net) -> Lifted<'a> {
        Lifted {
            net,
            state: net.genesis_state(),
            keys: BTreeMap::new(),
            staged: Vec::new(),
            last_own: BTreeMap::new(),
            blocks: Vec::new(),
            registered: BTreeMap::new(),
            signer: None,
        }
    }

    /// The seats of a round: the network's validators ([`SEATS`] on every network but those of
    /// [`net_enforced_seats`]).
    pub fn seats(&self) -> u32 {
        u32::try_from(self.net.validators.len()).expect("seats")
    }

    fn rules(&self) -> RoundRules {
        round_rules(&self.net.milestones, self.state.height() + 1).expect("rules")
    }

    /// The slot after the tip's.
    pub fn next_slot(&self) -> u32 {
        self.state.tip().timestamp / BLOCK_TIME + 1
    }

    /// The round the block in `slot` is in: the state's own, or the one the block opens (on a
    /// chain that enforces finality, as the state plans it with the gated set change).
    pub fn round_for(&self, slot: u32) -> RoundState {
        self.round_and_sequence(slot).0
    }

    /// [`Lifted::round_for`] with the set sequence the round's set hash carries.
    pub fn round_and_sequence(&self, slot: u32) -> (RoundState, u32) {
        let number = 1 + slot / self.seats();
        if number > self.state.round().number() {
            let params = params_for_next(
                &self.net.milestones,
                &self.rules(),
                &self.state,
                slot * BLOCK_TIME,
            )
            .expect("the values in force");
            if self.state.rules().is_some() {
                return self
                    .state
                    .plan_opening_at(&self.rules(), &self.crossing(number), number, params)
                    .expect("a planned round");
            }
            let planned = plan_round(self.state.ledger(), number, params).expect("a planned round");
            return (planned, 0);
        }
        (self.state.round().clone(), self.state.set_sequence())
    }

    /// The ids of this chain at the anchors of the recovery records due at the round start of a
    /// block of round `number` after the tip (none on a network whose milestones name no record).
    pub fn crossing(&self, number: u32) -> Crossing {
        Crossing::gather(
            self.rules().recoveries(),
            self.state.round().number(),
            number,
            |at| {
                Ok::<_, ()>(
                    producer_in(self.net, &self.blocks, at).map(|b| BlockId::from_bytes(b.id)),
                )
            },
        )
        .expect("the blocks this chain holds")
    }

    /// The expected prevoted height of a block of round `number` after the tip: the tally's, or the
    /// anchor of the last recovery record its round start applies.
    fn expected_prevoted(&self, number: u32, params: &heartwood_crypto::Params) -> u32 {
        (self.state)
            .expected_prevoted_at(&self.rules(), &self.crossing(number), number, params)
            .expect("the expected prevoted height")
            .expect("a tally")
    }

    /// The height of the last block `validator` made on this chain, or 0 when it made none.
    pub fn latest_of(&self, validator: &Address) -> u32 {
        self.last_own.get(validator).copied().unwrap_or(0)
    }

    /// The validator the round of `slot` schedules there.
    pub fn scheduled(&self, slot: u32) -> Address {
        self.round_for(slot).order()[usize::try_from(slot % self.seats()).expect("an index")]
    }

    /// The consensus key of `validator` in force in `round`.
    pub fn key_in(&self, validator: &Address, round: u32) -> &AnySecretKey {
        self.key_list(validator)
            .into_iter()
            .rev()
            .find(|(from, _)| *from <= round)
            .expect("a key in force")
            .1
    }

    /// The keys of `validator` with the round from which each is in force, oldest first.
    fn key_list(&self, validator: &Address) -> Vec<(u32, &AnySecretKey)> {
        let mut list = Vec::new();
        if let Some(genesis) = self
            .net
            .validators
            .iter()
            .find(|v| v.account.address == *validator)
        {
            list.push((0, &genesis.consensus));
        }
        if let Some(later) = self.keys.get(validator) {
            list.extend(later.iter().map(|(from, key)| (*from, key)));
        }
        list
    }

    fn set_hash(&self, round: &RoundState, sequence: u32, kind: SetHash) -> [u8; 32] {
        let seats: Vec<(Address, KeyId)> = round
            .seated()
            .iter()
            .map(|validator| {
                let secret = match kind {
                    SetHash::Round => self.key_in(validator, round.number()),
                    SetHash::WithReplacement => self.key_list(validator).last().expect("a key").1,
                };
                (*validator, public_key_of(secret).key_id())
            })
            .collect();
        let chain = &self.net.chain_scope.chain;
        validator_set_hash(chain.chain_id, &chain.genesis_hash, sequence, &seats)
    }

    /// The account that signs for `address`: a genesis validator's or a funded account's.
    fn actor_of(&self, address: &Address) -> &'a Actor {
        self.net
            .validators
            .iter()
            .map(|v| &v.account)
            .chain(self.net.others.iter())
            .find(|a| a.address == *address)
            .expect("a known account")
    }

    /// The block in `slot` over `txs`, by the producer its round schedules, with the finality
    /// fields an honest forger writes (`MHPF` its previous height on the chain, `MHP` the expected
    /// prevoted height) and the set hash `kind`, signed with the producer's key in force.
    pub fn forge(&self, slot: u32, txs: &[Transaction<Operation>], kind: SetHash) -> Vec<u8> {
        self.forge_with(slot, txs, kind, |expected| expected)
    }

    /// As [`Lifted::forge`], with the `MHP` the header carries chosen by `prevoted` from the
    /// expected prevoted height: a plain value in the header the production builder encodes, which
    /// the producer signs as it signs any other (no byte is changed afterwards).
    pub fn forge_with(
        &self,
        slot: u32,
        txs: &[Transaction<Operation>],
        kind: SetHash,
        prevoted: impl FnOnce(u32) -> u32,
    ) -> Vec<u8> {
        self.forge_fields(slot, txs, kind, prevoted, |latest| latest)
    }

    /// As [`Lifted::forge_with`], with the `MHPF` the header carries chosen by `forged` from the
    /// height of the producer's latest block on this chain (0 when it has none): a plain value in
    /// the header the production builder encodes, which the producer signs as it signs any other
    /// (no byte is changed afterwards).
    pub fn forge_fields(
        &self,
        slot: u32,
        txs: &[Transaction<Operation>],
        kind: SetHash,
        prevoted: impl FnOnce(u32) -> u32,
        forged: impl FnOnce(u32) -> u32,
    ) -> Vec<u8> {
        self.forge_keyed(slot, txs, kind, prevoted, forged, None)
    }

    /// As [`Lifted::forge`], signed once with the producer's valid key in force in `key_round`
    /// instead of the one of the block's round: a valid signature by a valid key that the rules may
    /// not expect for the block (no byte is changed afterwards).
    pub fn forge_signed_in(
        &self,
        slot: u32,
        txs: &[Transaction<Operation>],
        key_round: u32,
    ) -> Vec<u8> {
        self.forge_keyed(slot, txs, SetHash::Round, |e| e, |l| l, Some(key_round))
    }

    fn forge_keyed(
        &self,
        slot: u32,
        txs: &[Transaction<Operation>],
        kind: SetHash,
        prevoted: impl FnOnce(u32) -> u32,
        forged: impl FnOnce(u32) -> u32,
        key_round: Option<u32>,
    ) -> Vec<u8> {
        let tip = *self.state.tip();
        let (round, sequence) = self.round_and_sequence(slot);
        let producer = round.order()[usize::try_from(slot % self.seats()).expect("an index")];
        let params = params_for_next(
            &self.net.milestones,
            &self.rules(),
            &self.state,
            slot * BLOCK_TIME,
        )
        .expect("the values in force");
        let rewards = RewardRules::from_params_in(&self.rules(), params).expect("reward rules");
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
        // A withheld producer (`docs/finality.md` 9.3: above the evidence height, below the bound)
        // burns its share of the reward; the header hashes the smaller payout.
        let withheld = (self.state.rules())
            .and_then(|rules| rules.penalty(&producer))
            .is_some_and(|p| {
                tip.height + 1 > p.evidence_height && round.number() < p.withheld_until
            });
        let economics = match withheld {
            true => economics.withhold().expect("a withheld payout"),
            false => economics,
        };
        let entries: Vec<BodyEntry<'_>> = txs.iter().map(entry).collect();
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
            max_height_previously_forged: forged(self.latest_of(&producer)),
            max_height_prevoted: prevoted(self.expected_prevoted(round.number(), params)),
            validator_set_hash: self.set_hash(&round, sequence, kind),
        };
        let id = header_id(&header).expect("an id");
        let signature = sign(
            (self.signer)
                .unwrap_or_else(|| self.key_in(&producer, key_round.unwrap_or(round.number()))),
            &self
                .net
                .chain_scope
                .message(SigningTag::Block, id.as_bytes()),
        )
        .expect("a signature");
        let bodies: Vec<&[u8]> = txs.iter().map(Transaction::bytes).collect();
        encode_block(&header, &BlockWitness::Signature(signature), &bodies).expect("a block")
    }

    /// Apply `bytes` as the next block of the chain: on an accepted block the builder keeps it, and
    /// the keys an update in it staged are in force from the next round.
    pub fn apply(&mut self, bytes: Vec<u8>) -> Result<(), ProcessError> {
        let processed = self.net.process(&mut self.state, bytes.clone(), LATE)?;
        self.last_own.insert(
            Address::from_bytes(processed.block.block.producer),
            self.state.height(),
        );
        let round = self.state.round().number();
        for (validator, fresh, after) in self.staged.drain(..) {
            (self.keys.entry(validator).or_default()).push((round + after, fresh));
        }
        self.blocks.push(bytes);
        Ok(())
    }

    /// The block in `slot` over `txs`, with the set hash of its round, applied; answers its bytes.
    pub fn accept(&mut self, slot: u32, txs: &[Transaction<Operation>]) -> Vec<u8> {
        let bytes = self.forge(slot, txs, SetHash::Round);
        self.apply(bytes.clone())
            .unwrap_or_else(|error| panic!("the block in slot {slot}: {error}"));
        bytes
    }

    /// The refusal of the block in `slot` with the set hash `kind`; the state stays as it was.
    pub fn refuse(&mut self, slot: u32, kind: SetHash) -> ProcessError {
        self.refuse_block(slot, kind).1
    }

    /// The block in `slot` with the set hash `kind`, and its refusal; the state stays as it was.
    pub fn refuse_block(&mut self, slot: u32, kind: SetHash) -> (Vec<u8>, ProcessError) {
        let bytes = self.forge(slot, &[], kind);
        let before = self.state.clone();
        let error = self
            .net
            .process(&mut self.state, bytes.clone(), LATE)
            .expect_err("the block is refused");
        assert_eq!(
            self.state, before,
            "a refused block leaves the state as it was"
        );
        (bytes, error)
    }

    /// The registration of `others[index]` as a validator named `name`, with a fresh consensus key
    /// that signs from the round the account is seated in.
    pub fn register(&mut self, index: usize, name: &str) -> Transaction<Operation> {
        let account = &self.net.others[index];
        let consensus = AnySecretKey::MlDsa65(MlDsaSeed::generate().expect("a seed"));
        let node = AnySecretKey::MlDsa65(MlDsaSeed::generate().expect("a seed"));
        let nonce = self
            .state
            .ledger()
            .account(&account.address)
            .map_or(0, |a| a.nonce())
            + 1;
        let proofs = Builder::new(
            account.address,
            nonce,
            Amount::ZERO,
            &self.net.chain_scope,
            &self.net.tx_rules,
        );
        let consensus_proof = proofs
            .prove(KeyRole::Consensus, &consensus)
            .expect("a proof");
        let node_proof = proofs.prove(KeyRole::Node, &node).expect("a proof");
        let transaction = self.net.signed(&self.state, account, &|b| {
            b.validator_register(Some(name), consensus_proof.clone(), node_proof.clone())
                .expect("a registration")
        });
        self.keys.insert(account.address, vec![(0, consensus)]);
        self.registered.insert(account.address, index);
        transaction
    }

    /// A vote of `others[index]` for the validator `name` with all its weight.
    pub fn vote(&self, index: usize, name: &str) -> Transaction<Operation> {
        self.net.signed(&self.state, &self.net.others[index], &|b| {
            b.vote(&[(name, 10_000)]).expect("a vote")
        })
    }

    /// A resignation of the validator `validator` of the kind `kind`.
    pub fn resign(&self, validator: &Address, kind: ResignKind) -> Transaction<Operation> {
        self.net
            .signed(&self.state, self.actor_of(validator), &|b| {
                b.validator_resign(kind).expect("a resignation")
            })
    }

    /// A transfer of `amount` from `others[from]` to `others[to]`.
    pub fn transfer(&self, from: usize, to: usize, amount: u128) -> Transaction<Operation> {
        self.net
            .transfer(&self.state, from, self.net.others[to].address, amount)
    }

    /// An update of the consensus key of `validator` by a fresh key; the key is in force from the
    /// round after the one of the block that carries the update.
    pub fn rotate(&mut self, validator: &Address) -> Transaction<Operation> {
        let by = self.actor_of(validator);
        self.rotate_signed_by(validator, by)
    }

    /// The same update of `validator`'s consensus key, signed by `by` (an account key the validator
    /// rotated to).
    pub fn rotate_signed_by(&mut self, validator: &Address, by: &Actor) -> Transaction<Operation> {
        self.rotate_in_force_after(validator, by, 1)
    }

    /// An update of the consensus key of `validator` carried by the last block of its round: the key
    /// is in force from the round after the next one (`docs/finality.md` section 4). The block after
    /// it must open a new round.
    pub fn rotate_in_last_block(&mut self, validator: &Address) -> Transaction<Operation> {
        let by = self.actor_of(validator);
        self.rotate_in_force_after(validator, by, 2)
    }

    fn rotate_in_force_after(
        &mut self,
        validator: &Address,
        by: &Actor,
        after: u32,
    ) -> Transaction<Operation> {
        let fresh = AnySecretKey::MlDsa65(MlDsaSeed::generate().expect("a seed"));
        let nonce = self
            .state
            .ledger()
            .account(validator)
            .map_or(0, |a| a.nonce())
            + 1;
        let proven = Builder::new(
            *validator,
            nonce,
            Amount::ZERO,
            &self.net.chain_scope,
            &self.net.tx_rules,
        )
        .prove(KeyRole::Consensus, &fresh)
        .expect("a proof");
        let transaction = self.net.signed(&self.state, by, &|b| {
            b.validator_update(KeyRole::Consensus, proven.clone())
                .expect("an update")
        });
        self.staged.push((*validator, fresh, after));
        transaction
    }
}

/// The producer of the block at `at` among the genesis block of `net` and `blocks` (from height 2),
/// `None` above them.
pub fn producer_in(
    net: &Net,
    blocks: &[Vec<u8>],
    at: u32,
) -> Option<heartwood_blockchain::processor::finality_rules::ChainBlock> {
    let bytes = match at {
        0 => return None,
        1 => &net.genesis.bytes,
        _ => blocks.get(usize::try_from(at - 2).expect("an index"))?,
    };
    let prefix = bytes.get(..heartwood_crypto::blocks::HEADER_V1_LEN)?;
    let header = heartwood_crypto::blocks::decode_header(prefix, |_, _| true, true)
        .expect("a block the builder made");
    let id = heartwood_crypto::blocks::header_id(&header).expect("an id");
    Some(
        heartwood_blockchain::processor::finality_rules::ChainBlock {
            id: *id.as_bytes(),
            producer: header.producer,
        },
    )
}

/// The rules of the network, owned by the node thread.
pub struct Rules(pub Arc<Net>);

impl ChainRules for Rules {
    fn milestones(&self) -> &Milestones {
        self.0.milestones()
    }

    fn genesis_context(&self) -> heartwood_state::ApplyContext<'_> {
        self.0.genesis_context()
    }

    fn block_context(&self, height: u32) -> heartwood_state::ApplyContext<'_> {
        self.0.block_context(height)
    }
}

/// The chain of the node tests: a validator registered and voted for in round 1 takes a seat at the
/// start of round 2, a seated validator updates its consensus key in round 2 (enacted at the start
/// of round 3), a transfer, and slots left empty, among them the opener of round 4.
pub struct Scenario {
    /// The accepted blocks, in order, from height 2.
    pub blocks: Vec<Vec<u8>>,
    /// Blocks the rules refuse, each to be given to a node after that many of the blocks above
    /// were accepted: the block of the pending round with the replacement key's set hash.
    pub refused: Vec<(usize, Vec<u8>)>,
    /// The validator registered after the genesis block.
    pub entered: Address,
    /// The validator that updated its key.
    pub rotated: Address,
    /// The finalized height the builder's tally holds at the tip.
    pub finalized: u32,
    /// The slots of the blocks.
    pub slots: Vec<u32>,
}

pub fn scenario(net: &Net) -> Scenario {
    let mut chain = Lifted::new(net);
    let mut refused = Vec::new();
    let mut slots = Vec::new();
    let register = chain.register(0, "extraseat");
    let entered = net.others[0].address;
    chain.accept(1, &[register]);
    slots.push(1);
    let vote = chain.vote(1, "extraseat");
    let pay = chain.transfer(2, 3, 1_000_000);
    chain.accept(2, &[vote, pay]);
    slots.push(2);
    chain.accept(3, &[]);
    slots.push(3);
    // Slot 4 opens round 2: the entered validator holds a seat from it.
    chain.accept(4, &[]);
    slots.push(4);
    assert_eq!(chain.state.round().number(), 2);
    assert!(
        chain.state.round().seated().contains(&entered),
        "the entered validator is seated in round 2"
    );
    let rotated = *chain
        .state
        .round()
        .seated()
        .iter()
        .find(|seat| net.validators.iter().any(|v| v.account.address == **seat))
        .expect("a seated genesis validator");
    let update = chain.rotate(&rotated);
    chain.accept(5, &[update]);
    slots.push(5);
    // Slot 6, still round 2: the replacement key is pending, so its set hash is refused.
    let (bytes, error) = chain.refuse_block(6, SetHash::WithReplacement);
    assert_eq!(error.code(), Some("set_hash_mismatch"));
    refused.push((chain.blocks.len(), bytes));
    for slot in [6, 8, 9, 11, 13, 14, 15, 16, 17, 19, 20, 21, 23] {
        chain.accept(slot, &[]);
        slots.push(slot);
    }
    let tally = chain.state.tally().expect("a tally");
    let finalized = tally.finalized_height();
    assert!(
        1 < finalized && finalized < chain.state.height(),
        "the chain finalizes part of itself"
    );
    Scenario {
        blocks: chain.blocks,
        refused,
        entered,
        rotated,
        finalized,
        slots,
    }
}
