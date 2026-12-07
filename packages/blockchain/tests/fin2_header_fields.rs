//! The header rules of the finality fields through the real processor: the zero rule before the
//! milestone key `finality.fieldsFrom`, and from it rule 1 (`MHPF < height`) and rule 4 (the set
//! hash of the round's seated set with its consensus keys). The zero rule runs on chains by height
//! and by slot; the rules of the lifted fields run on chains by slot only, because a milestone file
//! turns `finality.fieldsFrom` on only in its first entry and only with rounds by slot in force
//! (`config.md`), so a lift on a chain by height or at a later entry does not load.
//!
//! Every block is built with the production builders and signed with the producer's valid key in
//! force; the expected set hash is computed here from the round the test plans and the keys it
//! holds, with the hash function the vectors check, not read from the processor. A refused block is
//! a well-formed block whose header was built from a value the rule does not accept (a non-zero
//! value before the lift, an MHPF at the height, the hash of another set, the hash with a key that
//! is not the one in force), then signed; no byte of a block is changed after it was made.

mod common;

use std::collections::BTreeMap;

use common::{BURN_MINIMUM, LATE, Net, SECONDARY, TIERS, entry};
use heartwood_blockchain::chain_state::params_for_next;
use heartwood_blockchain::processor::header_fields::{
    PREVIOUS_FORGED_HEIGHT_NOT_BELOW_HEIGHT, SET_HASH_MISMATCH,
};
use heartwood_blockchain::{ProcessError, Verdict};
use heartwood_crypto::Milestones;
use heartwood_crypto::blocks::{
    BlockHeader, BlockWitness, BodyEntry, economics_hash, encode_block, header_id, summarise_body,
    validator_set_hash,
};
use heartwood_crypto::transactions::builders::Builder;
use heartwood_crypto::transactions::types::Operation;
use heartwood_crypto::transactions::{Transaction, public_key_of};
use heartwood_primitives::mldsa::MlDsaSeed;
use heartwood_primitives::signing::sign;
use heartwood_primitives::{Address, Amount, AnySecretKey, Hrp, KeyId, KeyRole, SigningTag};
use heartwood_state::State;
use heartwood_state::economics::{EconomicsRules, block_economics};
use heartwood_state::round_state::{RewardRules, RoundState, plan_round, reward_for};
use heartwood_state::slot_rounds::RoundRules;

const SEATS: u32 = 4;
const BLOCK_TIME: u32 = 8;

/// The milestone text: four seats, rounds by slot from height 1 when `by_slot`, and
/// `finality.fieldsFrom` set to `true` in the first entry when `lift`. A file loads the key only
/// there and only with rounds by slot (`config.md`), so `lift` needs `by_slot`.
fn milestones(by_slot: bool, lift: bool) -> Milestones {
    assert!(
        by_slot || !lift,
        "the lift is loaded only on a chain by slot"
    );
    let mut first = String::new();
    if by_slot {
        first.push_str(r#", "finality.roundsBySlot": true"#);
    }
    if lift {
        first.push_str(r#", "finality.fieldsFrom": true"#);
    }
    let text = format!(
        r#"{{"milestones": [{{"height": 1, "activeValidators": {SEATS}, "blockTime": {BLOCK_TIME},
        "block.headerVersions": [1], "transaction.formats": [1], "feeBasisPoints": 9000,
        "block.maxTransactions": 150, "block.maxPayload": 4194304,
        "block.maxTransactionBytes": 32768, "validator.revokeDelay": 5,
        "dynamicFees.minFee": "31250000000000", "dynamicFees.witnessAllowance": {{"ml-dsa-65": 3000}},
        "dynamicFees.addonBytes": {{"transfer": 85, "validatorUpdate": 98}}, "names.listVersion": 1,
        "burn.minimumAmount": "{BURN_MINIMUM}",
        "reward.tiers": ["{}", "{}", "{}", "{}", "{}"], "reward.secondary": "{SECONDARY}",
        "voteWeight.supplyThresholdBasisPoints": 500{first},
        "donations": [{{"address": "{}", "basisPoints": 500}}, {{"address": "{}", "basisPoints": 250}}]}}]}}"#,
        TIERS[0],
        TIERS[1],
        TIERS[2],
        TIERS[3],
        TIERS[4],
        Address::from_bytes([0x60; 32]).to_text(Hrp::Tice),
        Address::from_bytes([0x61; 32]).to_text(Hrp::Tice),
    );
    Milestones::load(&text, Hrp::Tice).expect("the test milestones")
}

/// The set hash a header carries.
#[derive(Clone, Copy)]
enum SetHash {
    /// The hash of the block's round with the keys in force: what the rule asks.
    Round,
    /// The hash of the block's round with every seat's registered key, also where a replacement
    /// key is in force.
    WithoutReplacement,
    /// The hash of the block's round with, for every validator that has a replacement key, that
    /// key, also in a round before the one that enacts it.
    WithReplacement,
    /// The hash of the block's round under sequence 1.
    Sequence1,
    /// The hash of the block's round on another chain id.
    OtherChain,
    /// 32 zero bytes.
    Zero,
}

/// The finality values of a header.
#[derive(Clone, Copy)]
struct Fields {
    mhpf: u32,
    mhp: u32,
    set_hash: SetHash,
}

/// All three values zero: the header before the lift.
const ZERO: Fields = Fields {
    mhpf: 0,
    mhp: 0,
    set_hash: SetHash::Zero,
};

/// A first block's values from the lift: MHPF 0, MHP 0 and the round's hash.
const LIFTED: Fields = Fields {
    mhpf: 0,
    mhp: 0,
    set_hash: SetHash::Round,
};

/// A chain being built, with the keys that replaced a validator's registered consensus key and the
/// round from which each is in force.
struct Chain<'a> {
    net: &'a Net,
    state: State,
    rotated: BTreeMap<Address, (AnySecretKey, u32)>,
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

    fn by_slot(&self) -> bool {
        self.rules().is_by_slot()
    }

    /// The next free slot after the tip.
    fn next_slot(&self) -> u32 {
        self.state.tip().timestamp / BLOCK_TIME + 1
    }

    /// The round of `slot` by slot (the genesis block in slot 0 of round 1).
    fn slot_round(slot: u32) -> u32 {
        1 + slot / SEATS
    }

    /// The round the block in `slot` is in: by slot the state's own round or the one the block
    /// opens, planned from the state; by height the state's round.
    fn round_for(&self, slot: u32) -> RoundState {
        if self.by_slot() {
            let number = Self::slot_round(slot);
            if number > self.state.round().number() {
                let params = params_for_next(
                    &self.net.milestones,
                    &self.rules(),
                    &self.state,
                    slot * BLOCK_TIME,
                )
                .expect("the values in force");
                return plan_round(self.state.ledger(), number, params).expect("a planned round");
            }
        }
        self.state.round().clone()
    }

    /// The consensus key of `validator` in force in round `round`.
    fn key_in(&self, validator: &Address, round: u32) -> &AnySecretKey {
        match self.rotated.get(validator) {
            Some((fresh, from)) if round >= *from => fresh,
            _ => &self.net.validator_of(validator).consensus,
        }
    }

    /// The set hash of `round` as `kind` asks for it.
    fn set_hash(&self, round: &RoundState, kind: SetHash) -> [u8; 32] {
        let seats: Vec<(Address, KeyId)> = round
            .seated()
            .iter()
            .map(|validator| {
                let registered = &self.net.validator_of(validator).consensus;
                let secret = match kind {
                    SetHash::WithoutReplacement => registered,
                    SetHash::WithReplacement => self
                        .rotated
                        .get(validator)
                        .map_or(registered, |(fresh, _)| fresh),
                    _ => self.key_in(validator, round.number()),
                };
                (*validator, public_key_of(secret).key_id())
            })
            .collect();
        let chain = &self.net.chain_scope.chain;
        let hash = |chain_id: u64, sequence: u32| {
            validator_set_hash(chain_id, &chain.genesis_hash, sequence, &seats)
        };
        match kind {
            SetHash::Round | SetHash::WithoutReplacement | SetHash::WithReplacement => {
                hash(chain.chain_id, 0)
            }
            SetHash::Sequence1 => hash(chain.chain_id, 1),
            SetHash::OtherChain => hash(chain.chain_id + 1, 0),
            SetHash::Zero => [0; 32],
        }
    }

    /// The validator the round of `slot` schedules there.
    fn scheduled(&self, slot: u32) -> Address {
        let round = self.round_for(slot);
        if self.by_slot() {
            round.order()[usize::try_from(slot % SEATS).expect("an index")]
        } else {
            *round.scheduled(u64::from(slot)).expect("a forging order")
        }
    }

    /// The block in `slot` over `txs` with the finality values `fields`, signed by the producer the
    /// round schedules with its key in force.
    fn forge(&self, slot: u32, txs: &[Transaction<Operation>], fields: Fields) -> Vec<u8> {
        self.forge_by(slot, txs, fields, self.scheduled(slot))
    }

    /// The block in `slot` over `txs` with the finality values `fields`, made by the seated
    /// validator `producer` (with the reward of its own seat) and signed with its key in force.
    fn forge_by(
        &self,
        slot: u32,
        txs: &[Transaction<Operation>],
        fields: Fields,
        producer: Address,
    ) -> Vec<u8> {
        let tip = *self.state.tip();
        let height = tip.height + 1;
        let round = self.round_for(slot);
        let params = params_for_next(
            &self.net.milestones,
            &self.rules(),
            &self.state,
            slot * BLOCK_TIME,
        )
        .expect("the values in force");
        let rewards = RewardRules::from_params_in(&self.rules(), params).expect("reward rules");
        let reward = if self.by_slot() {
            rewards
                .tier_amount(round.rank_of(&producer).expect("a seated producer"))
                .expect("a tier")
                .units()
        } else {
            reward_for(&round, &producer, &rewards)
                .expect("a reward")
                .units()
        };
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
            max_height_previously_forged: fields.mhpf,
            max_height_prevoted: fields.mhp,
            validator_set_hash: self.set_hash(&round, fields.set_hash),
        };
        let id = header_id(&header).expect("an id");
        let signature = sign(
            self.key_in(&producer, round.number()),
            &self
                .net
                .chain_scope
                .message(SigningTag::Block, id.as_bytes()),
        )
        .expect("a signature");
        let bodies: Vec<&[u8]> = txs.iter().map(Transaction::bytes).collect();
        encode_block(&header, &BlockWitness::Signature(signature), &bodies).expect("a block")
    }

    /// Apply the block in the next slot with `fields`, which must be accepted.
    fn accept(&mut self, fields: Fields) {
        self.accept_in(self.next_slot(), &[], fields);
    }

    fn accept_in(&mut self, slot: u32, txs: &[Transaction<Operation>], fields: Fields) {
        let bytes = self.forge(slot, txs, fields);
        let height = self.state.height() + 1;
        self.net
            .process(&mut self.state, bytes, LATE)
            .unwrap_or_else(|error| panic!("the block at height {height}: {error}"));
    }

    /// The refusal of the block in the next slot with `fields`; the state stays as it was.
    fn refuse(&mut self, fields: Fields) -> ProcessError {
        self.refuse_in(self.next_slot(), fields)
    }

    fn refuse_in(&mut self, slot: u32, fields: Fields) -> ProcessError {
        let bytes = self.forge(slot, &[], fields);
        self.refuse_bytes(bytes)
    }

    /// The refusal of the block in the next slot with `fields` made and signed by the seated
    /// validator `producer`; the state stays as it was.
    fn refuse_by(&mut self, producer: Address, fields: Fields) -> ProcessError {
        let bytes = self.forge_by(self.next_slot(), &[], fields, producer);
        self.refuse_bytes(bytes)
    }

    fn refuse_bytes(&mut self, bytes: Vec<u8>) -> ProcessError {
        let before = self.state.clone();
        let error = self
            .net
            .process(&mut self.state, bytes, LATE)
            .expect_err("the block is refused");
        assert_eq!(
            self.state, before,
            "a refused block leaves the state as it was"
        );
        error
    }
}

fn net(by_slot: bool, lift: bool) -> Net {
    Net::with_milestones(
        u8::try_from(SEATS).expect("seats"),
        2,
        milestones(by_slot, lift),
    )
}

fn is_block_refusal(error: &ProcessError, code: &str) {
    assert_eq!(error.code(), Some(code), "{error}");
    assert_eq!(error.verdict(), Verdict::InvalidBlock, "{error}");
}

#[test]
fn without_the_key_a_header_with_a_non_zero_finality_value_is_refused_as_before() {
    for by_slot in [false, true] {
        let net = net(by_slot, false);
        let mut chain = Chain::new(&net);
        chain.accept(ZERO);
        for fields in [
            Fields { mhpf: 1, ..ZERO },
            Fields { mhp: 1, ..ZERO },
            LIFTED,
        ] {
            is_block_refusal(&chain.refuse(fields), "reserved_field_nonzero");
        }
        chain.accept(ZERO);
        assert_eq!(chain.state.height(), 3);
    }
}

#[test]
fn from_the_key_at_height_one_every_block_carries_the_hash_of_its_round() {
    let net = net(true, true);
    let mut chain = Chain::new(&net);
    // Three rounds of four seats; every block's MHPF is below its height and its MHP free.
    for n in 0..10_u32 {
        let height = chain.state.height() + 1;
        chain.accept(Fields {
            mhpf: n % height,
            mhp: n,
            set_hash: SetHash::Round,
        });
    }
    assert_eq!(chain.state.height(), 11);
    assert!(chain.state.round().number() >= 3);
}

#[test]
fn from_the_key_rule_1_refuses_an_mhpf_at_or_above_the_height() {
    let net = net(true, true);
    let mut chain = Chain::new(&net);
    chain.accept(LIFTED);
    let height = chain.state.height() + 1;
    for mhpf in [height, height + 1, u32::MAX] {
        is_block_refusal(
            &chain.refuse(Fields { mhpf, ..LIFTED }),
            PREVIOUS_FORGED_HEIGHT_NOT_BELOW_HEIGHT,
        );
    }
    // Rule 1 comes before rule 4.
    is_block_refusal(
        &chain.refuse(Fields {
            mhpf: height,
            set_hash: SetHash::Zero,
            ..LIFTED
        }),
        PREVIOUS_FORGED_HEIGHT_NOT_BELOW_HEIGHT,
    );
    chain.accept(Fields {
        mhpf: height - 1,
        ..LIFTED
    });
}

#[test]
fn from_the_key_rule_4_refuses_the_hash_of_another_set_and_zero() {
    let net = net(true, true);
    let mut chain = Chain::new(&net);
    chain.accept(LIFTED);
    for kind in [SetHash::Zero, SetHash::Sequence1, SetHash::OtherChain] {
        is_block_refusal(
            &chain.refuse(Fields {
                set_hash: kind,
                ..LIFTED
            }),
            SET_HASH_MISMATCH,
        );
    }
    chain.accept(LIFTED);
}

/// Rules 1 and 4 follow the producer check (row 5): a block made and signed by a seated validator
/// that the round does not schedule in its slot is refused as `wrong_producer` even when its MHPF is
/// at its height or its set hash is wrong; the same values from the scheduled producer are refused
/// by rules 1 and 4.
#[test]
fn from_the_key_the_producer_is_judged_before_rules_1_and_4() {
    let net = net(true, true);
    let mut chain = Chain::new(&net);
    chain.accept(LIFTED);
    let slot = chain.next_slot();
    let scheduled = chain.scheduled(slot);
    let other = *chain
        .round_for(slot)
        .seated()
        .iter()
        .find(|validator| **validator != scheduled)
        .expect("another seat");
    let height = chain.state.height() + 1;
    let at_height = Fields {
        mhpf: height,
        ..LIFTED
    };
    let wrong_hash = Fields {
        set_hash: SetHash::OtherChain,
        ..LIFTED
    };
    let both = Fields {
        mhpf: height,
        set_hash: SetHash::OtherChain,
        ..LIFTED
    };
    for fields in [at_height, wrong_hash, both] {
        is_block_refusal(&chain.refuse_by(other, fields), "wrong_producer");
    }
    is_block_refusal(
        &chain.refuse(at_height),
        PREVIOUS_FORGED_HEIGHT_NOT_BELOW_HEIGHT,
    );
    is_block_refusal(&chain.refuse(wrong_hash), SET_HASH_MISMATCH);
    chain.accept(LIFTED);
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

/// By slot, a consensus key replaced in round 1 is enacted at the start of round 2: the block that
/// opens round 2 already carries the hash with the replacement key, and the hash with the key the
/// validator registered is refused there, though it was the right hash in round 1.
#[test]
fn by_slot_the_hash_of_an_opening_block_has_the_key_its_round_start_enacts() {
    let net = net(true, true);
    let mut chain = Chain::new(&net);
    let opener = chain.round_for(SEATS).order()[0];
    let (update, fresh) = key_update(&chain, &opener);
    chain.accept_in(1, &[update], LIFTED);
    chain.rotated.insert(opener, (fresh, 2));
    // Still round 1: the registered key is the one in force, so both hashes are the same.
    chain.accept_in(2, &[], LIFTED);
    chain.accept_in(3, &[], LIFTED);
    assert_eq!(chain.state.round().number(), 1);
    // Slot 4 opens round 2, produced by the validator whose key the round start enacts.
    is_block_refusal(
        &chain.refuse_in(
            SEATS,
            Fields {
                set_hash: SetHash::WithoutReplacement,
                ..LIFTED
            },
        ),
        SET_HASH_MISMATCH,
    );
    chain.accept_in(SEATS, &[], LIFTED);
    assert_eq!(chain.state.round().number(), 2);
    // A later block of round 2 by another producer carries the same hash.
    chain.accept_in(SEATS + 1, &[], LIFTED);
}

/// A key update is pending in the round of the block that carries it and enacted at the next round
/// start; a block of the pending round whose hash already has the replacement key is refused
/// (`set_hash_mismatch`), the block with the hash of the round is accepted, and the opener of the
/// next round carries the replacement key. The same in round 1 and in a later round, with the
/// update made by the production builders and no byte changed after a block was made.
#[test]
fn by_slot_a_key_update_is_pending_in_its_round_and_enacted_at_the_next_round_start() {
    let net = net(true, true);
    let mut chain = Chain::new(&net);
    // Round 1: the opener of round 2 replaces its key, in the block of slot 1.
    let first = chain.round_for(SEATS).order()[0];
    let (update, fresh) = key_update(&chain, &first);
    chain.accept_in(1, &[update], LIFTED);
    chain.rotated.insert(first, (fresh, 2));
    assert_eq!(chain.state.round().number(), 1);
    // Slot 2, still round 1: the replacement is pending, so its hash is refused and the round's
    // hash is accepted.
    is_block_refusal(
        &chain.refuse_in(
            2,
            Fields {
                set_hash: SetHash::WithReplacement,
                ..LIFTED
            },
        ),
        SET_HASH_MISMATCH,
    );
    chain.accept_in(2, &[], LIFTED);
    chain.accept_in(3, &[], LIFTED);
    assert_eq!(chain.state.round().number(), 1);
    // Slot 4 opens round 2: the registered key's hash is refused, both names of the replacement's
    // hash are accepted.
    is_block_refusal(
        &chain.refuse_in(
            SEATS,
            Fields {
                set_hash: SetHash::WithoutReplacement,
                ..LIFTED
            },
        ),
        SET_HASH_MISMATCH,
    );
    chain.accept_in(
        SEATS,
        &[],
        Fields {
            set_hash: SetHash::WithReplacement,
            ..LIFTED
        },
    );
    assert_eq!(chain.state.round().number(), 2);

    // Round 2: another validator, the opener of round 3, replaces its key in slot 5.
    let second = chain.round_for(2 * SEATS).order()[0];
    assert_ne!(second, first, "the second update is by another validator");
    let (update, fresh) = key_update(&chain, &second);
    chain.accept_in(SEATS + 1, &[update], LIFTED);
    chain.rotated.insert(second, (fresh, 3));
    is_block_refusal(
        &chain.refuse_in(
            SEATS + 2,
            Fields {
                set_hash: SetHash::WithReplacement,
                ..LIFTED
            },
        ),
        SET_HASH_MISMATCH,
    );
    chain.accept_in(SEATS + 2, &[], LIFTED);
    chain.accept_in(SEATS + 3, &[], LIFTED);
    assert_eq!(chain.state.round().number(), 2);
    is_block_refusal(
        &chain.refuse_in(
            2 * SEATS,
            Fields {
                set_hash: SetHash::WithoutReplacement,
                ..LIFTED
            },
        ),
        SET_HASH_MISMATCH,
    );
    chain.accept_in(2 * SEATS, &[], LIFTED);
    assert_eq!(chain.state.round().number(), 3);
    // Round 3 goes on with both replacement keys in force.
    chain.accept_in(2 * SEATS + 1, &[], LIFTED);
}
