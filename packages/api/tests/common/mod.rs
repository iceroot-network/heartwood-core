//! A small network for the route tests: the production builders make the genesis block, the
//! transactions and the blocks, and every block is signed with a real key and processed by the
//! block processor. Nothing here changes bytes after they are built. The chain is served to the
//! routes through the traits of `heartwood_api::views`.

#![allow(
    dead_code,
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing,
    clippy::too_many_lines,
    clippy::missing_panics_doc
)]

use heartwood_blockchain::{
    BlockProcess, BlockProcessor, ChainRules, IncomingBlock, PinnedGenesis, ProcessContext,
    ProcessError, Processed,
};
use heartwood_crypto::blocks::economics_hash;
use heartwood_crypto::blocks::{
    BlockHeader, BlockWitness, BodyEntry, BuiltBlock, build_genesis_block, encode_block, header_id,
    summarise_body,
};
use heartwood_crypto::transactions::builders::{Builder, assemble_genesis, genesis_issue};
use heartwood_crypto::transactions::types::Operation;
use heartwood_crypto::transactions::{
    MemberKey, Transaction, TxRules, UnsignedTransaction, public_key_of,
};
use heartwood_crypto::{Milestones, Params};
use heartwood_kernel::{RoundScheme, SlotOrigin};
use heartwood_primitives::mldsa::{AfterAccept, CrossCheckPolicy, MlDsaSeed, Sampling, selftest};
use heartwood_primitives::signing::sign;
use heartwood_primitives::{
    Address, Amount, AnySecretKey, ChainIdentity, Hrp, KeyRole, SigningContext, SigningScope,
    SigningTag,
};
use heartwood_state::economics::{EconomicsRules, block_economics};
use heartwood_state::milestone_values::params_after_tip;
use heartwood_state::round_state::{RewardRules, plan_round_with, reward_for};
use heartwood_state::slot_rounds::{RoundRules, reward_for_in};
use heartwood_state::{ApplyContext, State};
use heartwood_transactions::handlers::transaction::fee_floor;
use heartwood_transactions::pool_query::tx_rules;

pub const POLICY: CrossCheckPolicy = CrossCheckPolicy {
    transactions: Sampling { every: 0 },
    consensus_objects: AfterAccept,
};
pub const CHAIN_ID: u64 = 27_668;
pub const CEREMONY: [u8; 32] = [0x33; 32];
pub const SUPPLY: u128 = 100_000_000_000_000_000_000_000_000;
pub const TIERS: [u128; 5] = [
    1_800_000_000_000_000_000,
    1_900_000_000_000_000_000,
    2_000_000_000_000_000_000,
    2_100_000_000_000_000_000,
    2_200_000_000_000_000_000,
];
pub const SECONDARY: u128 = 1_700_000_000_000_000_000;
pub const BURN_MINIMUM: u128 = 20_000_000_000_000_000;
/// A clock far past every slot a test uses.
pub const LATE: u32 = u32::MAX;

pub struct Actor {
    pub secret: AnySecretKey,
    pub address: Address,
}

pub fn actor() -> Actor {
    let secret = AnySecretKey::MlDsa65(MlDsaSeed::generate().expect("a seed"));
    Actor {
        address: Address::from_public_key(&public_key_of(&secret)),
        secret,
    }
}

/// A validator: the account key and the consensus key it registered, which the blocks are signed
/// with.
pub struct Validator {
    pub account: Actor,
    pub consensus: AnySecretKey,
}

/// The limits and switches a test changes in the milestone.
#[derive(Clone, Copy)]
pub struct Limits {
    pub max_transactions: u32,
    pub max_payload: u32,
    pub block_time: u16,
}

impl Default for Limits {
    fn default() -> Limits {
        Limits {
            max_transactions: 150,
            max_payload: 4_194_304,
            block_time: 8,
        }
    }
}

pub fn milestones(seats: u8, limits: Limits, revoke_delay: u32) -> Milestones {
    milestones_with(seats, limits, revoke_delay, "", "")
}

/// [`milestones`] with `later` (entries after the first, each with its leading comma).
pub fn milestones_by_height_with(
    seats: u8,
    limits: Limits,
    revoke_delay: u32,
    later: &str,
) -> Milestones {
    milestones_with(seats, limits, revoke_delay, "", later)
}

/// [`milestones`] for a chain whose rounds are counted by slot from the genesis block.
pub fn milestones_by_slot(seats: u8, limits: Limits, revoke_delay: u32) -> Milestones {
    milestones_by_slot_with(seats, limits, revoke_delay, "")
}

/// [`milestones_by_slot`] with `later` (entries after the first, each with its leading comma).
pub fn milestones_by_slot_with(
    seats: u8,
    limits: Limits,
    revoke_delay: u32,
    later: &str,
) -> Milestones {
    milestones_with(
        seats,
        limits,
        revoke_delay,
        r#""finality.roundsBySlot": true,"#,
        later,
    )
}

fn milestones_with(
    seats: u8,
    limits: Limits,
    revoke_delay: u32,
    extra: &str,
    later: &str,
) -> Milestones {
    let file = format!(
        r#"{{"milestones": [{{"height": 1, {extra} "activeValidators": {seats}, "blockTime": {},
        "block.headerVersions": [1], "transaction.formats": [1], "feeBasisPoints": 9000,
        "block.maxTransactions": {}, "block.maxPayload": {},
        "block.maxTransactionBytes": 32768, "validator.revokeDelay": {revoke_delay},
        "dynamicFees.minFee": "31250000000000", "dynamicFees.witnessAllowance": {{"ml-dsa-65": 3000}},
        "dynamicFees.addonBytes": {{"transfer": 85}}, "names.listVersion": 1,
        "burn.minimumAmount": "{BURN_MINIMUM}",
        "reward.tiers": ["{}", "{}", "{}", "{}", "{}"], "reward.secondary": "{SECONDARY}",
        "voteWeight.supplyThresholdBasisPoints": 500,
        "vote": {{"minEntries": 1, "maxEntries": 53, "maxBasisPointsPerValidator": 10000,
        "maxContentBytes": 1280}}, "multisig.maxKeys": 5,
        "donations": [{{"address": "{}", "basisPoints": 500}}, {{"address": "{}", "basisPoints": 250}}]}}{later}]}}"#,
        limits.block_time,
        limits.max_transactions,
        limits.max_payload,
        TIERS[0],
        TIERS[1],
        TIERS[2],
        TIERS[3],
        TIERS[4],
        Address::from_bytes([0x60; 32]).to_text(Hrp::Tice),
        Address::from_bytes([0x61; 32]).to_text(Hrp::Tice),
    );
    Milestones::load(&file, Hrp::Tice).expect("the test milestones")
}

pub fn scope(context: SigningContext, genesis_hash: [u8; 32]) -> SigningScope {
    SigningScope {
        chain: ChainIdentity {
            chain_id: CHAIN_ID,
            genesis_hash,
            hrp: Hrp::Tice,
        },
        context,
    }
}

/// The network a test runs: its milestones, its keys, its genesis block.
pub struct Net {
    pub milestones: Milestones,
    pub genesis_scope: SigningScope,
    pub chain_scope: SigningScope,
    pub validators: Vec<Validator>,
    pub others: Vec<Actor>,
    pub genesis: BuiltBlock,
    pub pinned: PinnedGenesis,
    pub tx_rules: TxRules,
}

impl ChainRules for Net {
    fn milestones(&self) -> &Milestones {
        &self.milestones
    }

    fn genesis_context(&self) -> ApplyContext<'_> {
        ApplyContext {
            height: 1,
            params: self.milestones.at(1),
            scope: &self.genesis_scope,
            policy: &POLICY,
            slot: 0,
            finalized_height: None,
        }
    }

    fn block_context(&self, height: u32) -> ApplyContext<'_> {
        ApplyContext {
            height,
            params: self.milestones.at(height),
            scope: &self.chain_scope,
            policy: &POLICY,
            slot: 0,
            finalized_height: None,
        }
    }
}

/// The transactions of a genesis block: one issuance record funding everyone, and one
/// registration per validator.
pub struct GenesisParts {
    pub issuance: Transaction<Operation>,
    pub registrations: Vec<Transaction<Operation>>,
}

impl Net {
    pub fn new(seats: u8, others: usize, limits: Limits) -> Net {
        Net::with_milestones(seats, others, milestones(seats, limits, 5))
    }

    pub fn with_milestones(seats: u8, others: usize, milestones: Milestones) -> Net {
        selftest::run().expect("the verifier's self-test");
        let mut validators: Vec<Validator> = (0..seats)
            .map(|_| Validator {
                account: actor(),
                consensus: AnySecretKey::MlDsa65(MlDsaSeed::generate().expect("a seed")),
            })
            .collect();
        validators.sort_by_key(|v| v.account.address);
        let others: Vec<Actor> = (0..others).map(|_| actor()).collect();
        let genesis_scope = scope(SigningContext::Ceremony(CEREMONY), [0; 32]);
        let tx_rules = tx_rules(milestones.at(1));
        let parts = Net::genesis_parts(&validators, &others, &genesis_scope, &tx_rules);
        let genesis = Net::genesis_block(&parts, CEREMONY);
        Net {
            chain_scope: scope(SigningContext::Chain, *genesis.id.as_bytes()),
            pinned: PinnedGenesis {
                genesis_hash: *genesis.id.as_bytes(),
                ceremony_id: CEREMONY,
            },
            milestones,
            genesis_scope,
            validators,
            others,
            genesis,
            tx_rules,
        }
    }

    pub fn genesis_parts(
        validators: &[Validator],
        others: &[Actor],
        genesis_scope: &SigningScope,
        tx_rules: &TxRules,
    ) -> GenesisParts {
        let genesis_rules = tx_rules.clone().for_genesis();
        let funded: Vec<&Actor> = validators
            .iter()
            .map(|v| &v.account)
            .chain(others.iter())
            .collect();
        let each = SUPPLY / funded.len() as u128;
        let mut lines: Vec<(Address, Amount)> = funded
            .iter()
            .map(|a| (a.address, Amount::new(each)))
            .collect();
        lines[0].1 = Amount::new(each + (SUPPLY - each * funded.len() as u128));
        let issuance = assemble_genesis(
            &genesis_issue(&lines, &genesis_rules).expect("an issuance"),
            &genesis_rules,
        )
        .expect("assembled");
        let registrations = validators
            .iter()
            .enumerate()
            .map(|(index, validator)| register(validator, index, genesis_scope, &genesis_rules))
            .collect();
        GenesisParts {
            issuance,
            registrations,
        }
    }

    /// The genesis block over `parts` for the ceremony `ceremony`.
    pub fn genesis_block(parts: &GenesisParts, ceremony: [u8; 32]) -> BuiltBlock {
        let all: Vec<&Transaction<Operation>> = std::iter::once(&parts.issuance)
            .chain(parts.registrations.iter())
            .collect();
        Net::genesis_block_of(&all, ceremony)
    }

    pub fn genesis_block_of(all: &[&Transaction<Operation>], ceremony: [u8; 32]) -> BuiltBlock {
        let entries: Vec<BodyEntry<'_>> = all.iter().map(|t| entry(t)).collect();
        build_genesis_block(ceremony, &entries).expect("a genesis block")
    }

    pub fn params(&self, height: u32) -> &Params {
        self.milestones.at(height)
    }

    pub fn validator_of(&self, address: &Address) -> &Validator {
        self.validators
            .iter()
            .find(|v| v.account.address == *address)
            .expect("a validator")
    }

    /// A transaction by `sender` for the block after `state`'s tip, with the fee at the floor.
    pub fn signed(
        &self,
        state: &State,
        sender: &Actor,
        build: &dyn Fn(&Builder<'_>) -> UnsignedTransaction<Operation>,
    ) -> Transaction<Operation> {
        let nonce = state
            .ledger()
            .account(&sender.address)
            .map_or(0, |a| a.nonce())
            + 1;
        let height = state.height() + 1;
        let ctx = self.block_context(height);
        let mut fee = 0u128;
        for _ in 0..4 {
            let builder = Builder::new(
                sender.address,
                nonce,
                Amount::new(fee),
                &self.chain_scope,
                &self.tx_rules,
            );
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

    /// A transfer by `others[from]` of `amount` to the address of `to`.
    pub fn transfer(
        &self,
        state: &State,
        from: usize,
        to: Address,
        amount: u128,
    ) -> Transaction<Operation> {
        let outputs = [(to, Amount::new(amount))];
        self.signed(state, &self.others[from], &|b| {
            b.transfer(&outputs).expect("a transfer")
        })
    }

    pub fn block_time(&self) -> u16 {
        self.milestones.at(1).block_time.expect("blockTime")
    }

    /// The block the rules say the producer of the next slot makes, over `txs`, signed.
    pub fn forge(&self, state: &State, txs: &[Transaction<Operation>]) -> Vec<u8> {
        let block_time = u64::from(self.block_time());
        self.forge_in(
            state,
            txs,
            u64::from(state.tip().timestamp) / block_time + 1,
        )
    }

    /// The block of `slot` over `txs`, signed by the producer the rules schedule for that slot. On
    /// a chain by slot a slot past the state's round opens the round it lies in, whose seated
    /// validators and order are planned from the state as it stands, and the reward is the tier
    /// of the producer's seated rank in that round.
    pub fn forge_in(&self, state: &State, txs: &[Transaction<Operation>], slot: u64) -> Vec<u8> {
        let tip = *state.tip();
        let height = tip.height + 1;
        let block_time = u64::from(self.block_time());
        let timestamp = u32::try_from(slot * block_time).expect("a timestamp");
        let scheme = RoundScheme::in_force(&self.milestones, height, SlotOrigin::FRESH_GENESIS);
        // By slot the entry in force is that of the round the block is in.
        let params = match scheme {
            RoundScheme::ByHeight => self.params(height),
            RoundScheme::BySlot { .. } => {
                params_after_tip(&self.milestones, state.round(), tip.height, Some(timestamp))
            }
        };
        let (scheduled, reward) = match scheme {
            RoundScheme::ByHeight => {
                let scheduled = *state.round().scheduled(slot).expect("a forging order");
                let rewards = RewardRules::from_params(params).expect("reward rules");
                let reward = reward_for(state.round(), &scheduled, &rewards).expect("a reward");
                (scheduled, reward.units())
            }
            RoundScheme::BySlot { .. } => {
                let seats = self.milestones.seats();
                let rules = RoundRules::new(scheme, seats).expect("round rules");
                let number = rules
                    .round_of_block(height, u32::try_from(slot).expect("a slot"))
                    .expect("a round");
                let round = if number == state.round().number() {
                    state.round().clone()
                } else {
                    plan_round_with(
                        state.ledger(),
                        number,
                        u8::try_from(seats).expect("seats"),
                        params,
                    )
                    .expect("a planned round")
                };
                let scheduled = *round.scheduled_in(&scheme, slot).expect("a forging order");
                let rewards = RewardRules::from_params_in(&rules, params).expect("reward rules");
                let reward = reward_for_in(&rules, &round, &scheduled, &rewards).expect("a reward");
                (scheduled, reward.units())
            }
        };
        let producer = scheduled;
        let fees: Vec<Amount> = txs.iter().map(|t| Amount::new(t.unsigned().fee)).collect();
        let economics = {
            let results = block_economics(
                &EconomicsRules::from_params(params).expect("economics rules"),
                scheduled,
                Amount::new(reward),
                &fees,
            )
            .expect("economic results");
            economics_hash(&results.results()).expect("a hash")
        };
        let entries: Vec<BodyEntry<'_>> = txs.iter().map(entry).collect();
        let summary = summarise_body(&entries).expect("a summary");
        let header = BlockHeader {
            version: 1,
            timestamp,
            height,
            previous_block: *tip.id.as_bytes(),
            number_of_transactions: summary.count,
            total_fee: txs.iter().map(|t| t.unsigned().fee).sum(),
            reward,
            payload_length: summary.payload_length,
            payload_root: summary.payload_root,
            witness_root: summary.witness_root,
            economics_hash: economics,
            producer: *producer.as_bytes(),
            max_height_previously_forged: 0,
            max_height_prevoted: 0,
            validator_set_hash: [0; 32],
        };
        let id = header_id(&header).expect("an id");
        let signer = &self.validator_of(&producer).consensus;
        let signature = sign(
            signer,
            &self.chain_scope.message(SigningTag::Block, id.as_bytes()),
        )
        .expect("a signature");
        let bodies: Vec<&[u8]> = txs.iter().map(Transaction::bytes).collect();
        encode_block(&header, &BlockWitness::Signature(signature), &bodies).expect("a block")
    }

    /// Process `bytes` as the next block of `state`, the clock at `now`.
    pub fn process(
        &self,
        state: &mut State,
        bytes: Vec<u8>,
        now: u32,
    ) -> Result<Processed, ProcessError> {
        let ctx = ProcessContext::new(self, state.height() + 1, now);
        BlockProcessor.process(state, &ctx, &IncomingBlock { bytes })
    }

    /// The state after the genesis block, built through the processor's genesis path.
    pub fn genesis_state(&self) -> State {
        heartwood_blockchain::state_from_genesis(self, &self.pinned, &self.genesis.bytes)
            .expect("the genesis path")
            .state
    }
}

pub fn entry(transaction: &Transaction<Operation>) -> BodyEntry<'_> {
    BodyEntry {
        id: transaction.id().0,
        transaction: transaction.bytes(),
        witness: transaction.witness_bytes(),
    }
}

/// The name the `index`-th validator registers: a letter, and past 26 validators a second one
/// after a `z` (names are lower-case letters).
pub fn validator_name(index: usize) -> String {
    let letter = |n: usize| char::from(b'a' + u8::try_from(n).expect("a small index"));
    if index < 26 {
        format!("validator{}", letter(index))
    } else {
        format!(
            "validatorz{}{}",
            letter((index - 26) % 26),
            letter((index - 26) / 26)
        )
    }
}

/// The registration of `validator` as the `index`-th of the genesis block.
pub fn register(
    validator: &Validator,
    index: usize,
    genesis_scope: &SigningScope,
    genesis_rules: &TxRules,
) -> Transaction<Operation> {
    let builder = Builder::new(
        validator.account.address,
        1,
        Amount::ZERO,
        genesis_scope,
        genesis_rules,
    );
    let node = AnySecretKey::MlDsa65(MlDsaSeed::generate().expect("a seed"));
    let unsigned = builder
        .validator_register(
            Some(&validator_name(index)),
            builder
                .prove(KeyRole::Consensus, &validator.consensus)
                .expect("proof"),
            builder.prove(KeyRole::Node, &node).expect("proof"),
        )
        .expect("a registration");
    builder
        .sign(
            &unsigned,
            &[MemberKey {
                member: 0,
                secret: &validator.account.secret,
            }],
        )
        .expect("signed")
}

pub mod served;
