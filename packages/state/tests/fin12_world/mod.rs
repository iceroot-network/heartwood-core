//! A small chain for the tests of rounds by slot: validators registered in the genesis block,
//! voters with a fixed fraction of the supply (so that votes give the validators known weights),
//! blocks in chosen slots, built by the production builders with valid signatures and judged by the
//! real handlers. Each block is compared with a second computation made here from the
//! specification: the ranking by vote weight, the order of a round, the reward of a rank, the
//! slots missed. No signature is altered and no field of a block is changed to be refused.
//!
//! A world made by [`World::lifted`] sets `finality.fieldsFrom` too: its blocks carry the finality
//! fields an honest forger writes (`MHPF` the producer's previous height on the chain, `MHP` the
//! state's expected prevoted height), and the state keeps the tally from the lift. A world made by
//! [`World::enforced`] sets `finality.rulesFrom` and `finality.electionCheckRounds` as well: its
//! seated set changes only through the gated set change, and the producer and the reward of a
//! round a block opens are read from the state's own plan of that round. A world made by
//! [`World::enforcing`] also sets `finality.rulesFrom`, with the stall thresholds it is given.

#![allow(
    dead_code,
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing,
    clippy::too_many_lines
)]

use std::collections::{BTreeMap, BTreeSet};

use heartwood_crypto::blocks::{
    BlockHeader, BlockId, BlockWitness, EconomicResults, economics_hash, header_id,
};
use heartwood_crypto::transactions::builders::{
    Builder, assemble_genesis, evidence_transaction, genesis_issue,
};
use heartwood_crypto::transactions::types::{Operation, ResignKind};
use heartwood_crypto::transactions::{
    MemberKey, Transaction, TxRules, UnsignedTransaction, public_key_of,
};
use heartwood_crypto::{Milestones, Params};
use heartwood_finality::evidence::{Evidence, SignedHeader};
use heartwood_kernel::{RoundScheme, SlotOrigin};
use heartwood_primitives::mldsa::{AfterAccept, CrossCheckPolicy, MlDsaSeed, Sampling, selftest};
use heartwood_primitives::{
    Address, Amount, AnySecretKey, ChainIdentity, Hrp, KeyRole, SigningContext, SigningScope,
    SigningTag, sign,
};
use heartwood_state::ApplyContext;
use heartwood_state::dpos::forging_order;
use heartwood_state::errors::ApplyError;
use heartwood_state::finality::recovery::Crossing;
use heartwood_state::machine::{Applied, BlockInput, State};
use heartwood_state::slot_rounds::RoundRules;
use heartwood_transactions::Handlers;
use heartwood_transactions::errors::TxError;
use heartwood_transactions::handlers::transaction::fee_floor;

pub const POLICY: CrossCheckPolicy = CrossCheckPolicy {
    transactions: Sampling { every: 0 },
    consensus_objects: AfterAccept,
};

pub const GENESIS_ID: [u8; 32] = [0xB1; 32];
/// The five tiers of the specification's example milestone (`economics.md`): ranks 1 to 10, 11 to
/// 21, 22 to 32, 33 to 43 and 44 to 53.
pub const TIERS: [u128; 5] = [
    1_800_000_000_000_000_000,
    1_900_000_000_000_000_000,
    2_000_000_000_000_000_000,
    2_100_000_000_000_000_000,
    2_200_000_000_000_000_000,
];
pub const SUPPLY: u128 = 100_000_000_000_000_000_000_000_000;
/// Each voter holds 4 % of the supply: under the 5 % rule, so its whole balance is its weight.
pub const VOTER: u128 = SUPPLY / 25;
pub const FEE_BASIS_POINTS: u128 = 9_000;
pub const BLOCK_TIME: u32 = 8;

/// The tier amount of a seated rank, from the table of `economics.md`.
pub fn tier_amount(rank: usize) -> u128 {
    TIERS[match rank {
        1..=10 => 0,
        11..=21 => 1,
        22..=32 => 2,
        33..=43 => 3,
        _ => 4,
    }]
}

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

/// The milestone file of a network of `seats` that counts rounds by slot from its genesis block
/// and has no `reward.secondary`: the key is read by no block of a round by slot.
pub fn milestones(seats: u8) -> Milestones {
    milestones_with(seats, false)
}

/// [`milestones`], with `finality.fieldsFrom` set to `true` in the entry when `lift`.
pub fn milestones_with(seats: u8, lift: bool) -> Milestones {
    let key = if lift {
        r#""finality.fieldsFrom": true,"#
    } else {
        ""
    };
    milestones_keys(seats, key)
}

/// [`milestones`] of a network that enforces finality from its lift, with an election check every
/// `cadence` rounds.
pub fn milestones_enforced(seats: u8, cadence: u32) -> Milestones {
    let key = format!(
        r#""finality.fieldsFrom": true, "finality.rulesFrom": true, "finality.electionCheckRounds": {cadence},"#
    );
    milestones_keys(seats, &key)
}

/// [`milestones`], with the keys `key` (each followed by a comma) in the entry.
pub fn milestones_keys(seats: u8, key: &str) -> Milestones {
    Milestones::load(&milestones_text(seats, key, ""), Hrp::Tice).expect("the test milestones")
}

/// The text of [`milestones_enforced`]'s file followed by the later entries `later` (each preceded
/// by a comma), as a release appends them.
pub fn milestones_enforced_text(seats: u8, cadence: u32, later: &str) -> String {
    let key = format!(
        r#""finality.fieldsFrom": true, "finality.rulesFrom": true, "finality.electionCheckRounds": {cadence},"#
    );
    milestones_text(seats, &key, later)
}

/// The text of [`milestones_keys`]'s file followed by the later entries `later`.
pub fn milestones_text(seats: u8, key: &str, later: &str) -> String {
    format!(
        r#"{{"milestones": [{{"height": 1, "activeValidators": {seats}, "blockTime": {BLOCK_TIME},
        "finality.roundsBySlot": true, {key}
        "block.headerVersions": [1], "transaction.formats": [1], "feeBasisPoints": {FEE_BASIS_POINTS},
        "block.maxTransactions": 150, "block.maxPayload": 4194304,
        "block.maxTransactionBytes": 32768, "validator.revokeDelay": 5,
        "dynamicFees.minFee": "31250000000000", "dynamicFees.witnessAllowance": {{"ml-dsa-65": 3000}},
        "dynamicFees.addonBytes": {{"transfer": 85, "validatorUpdate": 0, "validatorRegistration": 8000000, "vote": 98}},
        "names.listVersion": 1,
        "burn.minimumAmount": "20000000000000000",
        "reward.tiers": ["{}", "{}", "{}", "{}", "{}"],
        "voteWeight.supplyThresholdBasisPoints": 500,
        "donations": []}}{later}]}}"#,
        TIERS[0], TIERS[1], TIERS[2], TIERS[3], TIERS[4],
    )
}

pub fn ceremony_scope() -> SigningScope {
    SigningScope {
        chain: ChainIdentity {
            chain_id: 27_668,
            genesis_hash: [0; 32],
            hrp: Hrp::Tice,
        },
        context: SigningContext::Ceremony([0x33; 32]),
    }
}

pub fn chain_scope() -> SigningScope {
    SigningScope {
        chain: ChainIdentity {
            chain_id: 27_668,
            genesis_hash: GENESIS_ID,
            hrp: Hrp::Tice,
        },
        context: SigningContext::Chain,
    }
}

/// One block as the state takes it, kept to be replayed.
#[derive(Clone)]
pub struct Stored {
    pub header: BlockHeader,
    pub id: BlockId,
    pub transactions: Vec<Transaction<Operation>>,
}

impl Stored {
    pub fn input(&self) -> BlockInput<'_> {
        BlockInput {
            header: &self.header,
            id: self.id,
            transactions: &self.transactions,
        }
    }

    pub fn slot(&self) -> u32 {
        self.header.timestamp / BLOCK_TIME
    }
}

pub fn header_of(
    height: u32,
    timestamp: u32,
    previous: [u8; 32],
    transactions: &[Transaction<Operation>],
    reward: u128,
    economics: [u8; 32],
    producer: [u8; 32],
) -> BlockHeader {
    BlockHeader {
        version: 1,
        timestamp,
        height,
        previous_block: previous,
        number_of_transactions: u32::try_from(transactions.len()).expect("a count"),
        total_fee: transactions.iter().map(|t| t.unsigned().fee).sum(),
        reward,
        payload_length: u32::try_from(transactions.iter().map(Transaction::len).sum::<usize>())
            .expect("a length"),
        payload_root: [0; 32],
        witness_root: [0; 32],
        economics_hash: economics,
        producer,
        max_height_previously_forged: 0,
        max_height_prevoted: 0,
        validator_set_hash: [0; 32],
    }
}

pub struct World {
    pub seats: u8,
    pub milestones: Milestones,
    pub rules: RoundRules,
    pub scope: SigningScope,
    pub tx_rules: TxRules,
    /// The validators registered in the genesis block, ascending by account.
    pub validators: Vec<Actor>,
    pub voters: Vec<Actor>,
    /// Funded accounts that may register as validators later.
    pub spare: Vec<Actor>,
    pub state: State,
    pub genesis: State,
    pub blocks: Vec<Stored>,
    /// The seated list and forging order of each round that a block opened, as this file computed
    /// them from the specification (and the state was compared with them).
    pub orders: BTreeMap<u32, (Vec<Address>, Vec<Address>)>,
    /// The slots in which a block was made.
    pub forged_slots: BTreeSet<u32>,
    /// The states and digests after the genesis block and after each block, to compare a replay.
    pub history: Vec<State>,
    pub names: BTreeMap<Address, String>,
    pub last_vote: BTreeMap<Address, String>,
    /// The genesis block, to build the chain again under other milestone values.
    pub genesis_block: Stored,
    /// Whether the milestone sets `finality.fieldsFrom`.
    pub lift: bool,
    /// The height of each validator's latest block on the chain.
    pub last_own: BTreeMap<Address, u32>,
    /// Whether the milestone sets `finality.rulesFrom`.
    pub enforced: bool,
    /// The consensus secret each validator registered with, the genesis ones and those registered
    /// later (a test that updates a key keeps the new secret itself).
    pub consensus: BTreeMap<Address, AnySecretKey>,
}

impl World {
    /// A network of `seats` validators registered at genesis, `voters` voters and `spare`
    /// funded accounts, after its genesis block.
    pub fn new(seats: u8, voters: usize, spare: usize) -> World {
        World::with_milestones(seats, voters, spare, milestones_with(seats, false))
    }

    /// [`World::new`] on a chain whose milestone sets `finality.fieldsFrom`.
    pub fn lifted(seats: u8, voters: usize, spare: usize) -> World {
        World::with_milestones(seats, voters, spare, milestones_with(seats, true))
    }

    /// [`World::new`] on a chain that enforces finality, with an election check every `cadence`
    /// rounds.
    pub fn enforced(seats: u8, voters: usize, spare: usize, cadence: u32) -> World {
        World::with_milestones(seats, voters, spare, milestones_enforced(seats, cadence))
    }

    /// [`World::enforced`] with the jail `jail` election checks long and the withheld period
    /// `withheld` rounds long.
    pub fn penalized(
        seats: u8,
        voters: usize,
        spare: usize,
        cadence: u32,
        (jail, withheld): (u32, u32),
    ) -> World {
        let keys = format!(
            r#""finality.fieldsFrom": true, "finality.rulesFrom": true, "finality.electionCheckRounds": {cadence},
            "finality.jailElectionChecks": {jail}, "finality.withheldRounds": {withheld},"#
        );
        World::with_milestones(seats, voters, spare, milestones_keys(seats, &keys))
    }

    /// [`World::lifted`] on a chain whose milestone also sets `finality.rulesFrom`, with the stall
    /// alert at `alert` rounds and the pause at `pause`.
    pub fn enforcing(seats: u8, voters: usize, spare: usize, alert: u32, pause: u32) -> World {
        let keys = format!(
            r#""finality.fieldsFrom": true, "finality.rulesFrom": true,
            "finality.stallAlertRounds": {alert}, "finality.stallPauseRounds": {pause},"#
        );
        World::with_milestones(seats, voters, spare, milestones_keys(seats, &keys))
    }

    fn with_milestones(seats: u8, voters: usize, spare: usize, milestones: Milestones) -> World {
        selftest::run().expect("the verifier's self-test");
        let lift = milestones.at(1).lifts_finality_fields();
        let enforced = milestones.at(1).rules_from == Some(true);
        let mut validators: Vec<Actor> = (0..seats).map(|_| actor()).collect();
        validators.sort_by_key(|a| a.address);
        let voters: Vec<Actor> = (0..voters).map(|_| actor()).collect();
        let spare: Vec<Actor> = (0..spare).map(|_| actor()).collect();
        let genesis_scope = ceremony_scope();
        let genesis_rules = TxRules::default().for_genesis();
        // Validators and spare accounts hold 10 ROOT for their fees, each voter 4 % of the supply,
        // and one account (over the 5 % threshold, so it has no weight) holds the rest.
        let small: u128 = 10_000_000_000_000_000_000;
        let whale = actor();
        let mut lines: Vec<(Address, Amount)> = Vec::new();
        let mut spent: u128 = 0;
        for a in &validators {
            lines.push((a.address, Amount::new(small)));
            spent += small;
        }
        // A registration pays the fee of a long record: the spare accounts hold 1 % of the supply.
        for a in &spare {
            lines.push((a.address, Amount::new(SUPPLY / 100)));
            spent += SUPPLY / 100;
        }
        for a in &voters {
            lines.push((a.address, Amount::new(VOTER)));
            spent += VOTER;
        }
        lines.push((whale.address, Amount::new(SUPPLY - spent)));
        let issuance = assemble_genesis(
            &genesis_issue(&lines, &genesis_rules).expect("an issuance"),
            &genesis_rules,
        )
        .expect("assembled");
        let mut transactions = vec![issuance];
        let mut names = BTreeMap::new();
        let mut consensus_keys = BTreeMap::new();
        for (index, validator) in validators.iter().enumerate() {
            let builder = Builder::new(
                validator.address,
                1,
                Amount::ZERO,
                &genesis_scope,
                &genesis_rules,
            );
            let consensus = AnySecretKey::MlDsa65(MlDsaSeed::generate().expect("a seed"));
            let node = AnySecretKey::MlDsa65(MlDsaSeed::generate().expect("a seed"));
            let name = format!("validator{}", validator_label(index));
            names.insert(validator.address, name.clone());
            let unsigned = builder
                .validator_register(
                    Some(&name),
                    builder
                        .prove(KeyRole::Consensus, &consensus)
                        .expect("proof"),
                    builder.prove(KeyRole::Node, &node).expect("proof"),
                )
                .expect("a registration");
            transactions.push(
                builder
                    .sign(
                        &unsigned,
                        &[MemberKey {
                            member: 0,
                            secret: &validator.secret,
                        }],
                    )
                    .expect("signed"),
            );
            consensus_keys.insert(validator.address, consensus);
        }
        let header = header_of(1, 0, [0x33; 32], &transactions, 0, [0; 32], [0; 32]);
        let block = BlockInput {
            header: &header,
            id: BlockId::from_bytes(GENESIS_ID),
            transactions: &transactions,
        };
        let ctx = ApplyContext {
            height: 1,
            params: milestones.at(1),
            scope: &genesis_scope,
            policy: &POLICY,
            slot: 0,
            finalized_height: None,
        };
        let state = State::from_genesis(&Handlers, &ctx, &block).expect("the genesis block");
        let genesis_block = Stored {
            header,
            id: BlockId::from_bytes(GENESIS_ID),
            transactions: transactions.clone(),
        };
        state.check().expect("the genesis state is consistent");
        let mut tx_rules = TxRules {
            evidence_active: enforced,
            ..TxRules::default()
        };
        tx_rules.votes.min_entries = 1;
        tx_rules.votes.max_basis_points = 10_000;
        let scheme = RoundScheme::in_force(&milestones, 2, SlotOrigin::FRESH_GENESIS);
        assert_eq!(
            scheme,
            RoundScheme::fresh_genesis(),
            "the milestone says so"
        );
        let rules = RoundRules::new(scheme, milestones.seats()).expect("rules");
        let mut orders = BTreeMap::new();
        // Round 1 started from the state after the genesis block.
        orders.insert(
            1,
            (
                state.round().seated().to_vec(),
                state.round().order().to_vec(),
            ),
        );
        let mut forged_slots = BTreeSet::new();
        forged_slots.insert(0);
        World {
            seats,
            milestones,
            rules,
            scope: chain_scope(),
            tx_rules,
            validators,
            voters,
            spare,
            genesis: state.clone(),
            history: vec![state.clone()],
            state,
            blocks: Vec::new(),
            orders,
            forged_slots,
            names,
            last_vote: BTreeMap::new(),
            genesis_block,
            lift,
            last_own: BTreeMap::new(),
            enforced,
            consensus: consensus_keys,
        }
    }

    pub fn params(&self) -> &Params {
        self.milestones.at(2)
    }

    pub fn find(&self, address: &Address) -> &Actor {
        self.validators
            .iter()
            .chain(self.voters.iter())
            .chain(self.spare.iter())
            .find(|a| &a.address == address)
            .expect("an actor of the world")
    }

    pub fn next_nonce(&self, address: &Address) -> u64 {
        self.state
            .ledger()
            .account(address)
            .map_or(0, |a| a.nonce())
            + 1
    }

    /// Sign `build(fee)` for `sender` with the least fee that clears the floor.
    pub fn signed(
        &self,
        height: u32,
        sender: &Actor,
        build: &dyn Fn(&Builder<'_>) -> UnsignedTransaction<Operation>,
    ) -> Transaction<Operation> {
        let ctx = ApplyContext {
            height,
            params: self.params(),
            scope: &self.scope,
            policy: &POLICY,
            slot: 0,
            finalized_height: None,
        };
        let nonce = self.next_nonce(&sender.address);
        let mut fee = 0u128;
        for _ in 0..4 {
            let builder = Builder::new(
                sender.address,
                nonce,
                Amount::new(fee),
                &self.scope,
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

    /// A vote of `voter` (an index into the voters) with all its weight for the validator
    /// `name`, as a transaction for the next block.
    pub fn vote(&self, voter: usize, name: &str) -> Transaction<Operation> {
        let height = self.state.height() + 1;
        self.signed(height, &self.voters[voter], &|b| {
            b.vote(&[(name, 10_000)]).expect("a vote")
        })
    }

    pub fn name_of(&self, validator: &Address) -> String {
        self.names[validator].clone()
    }

    /// A consensus-key update of `validator`, as a transaction for the next block, and the new
    /// secret key.
    pub fn key_update(&self, validator: &Address) -> (Transaction<Operation>, AnySecretKey) {
        let fresh = AnySecretKey::MlDsa65(MlDsaSeed::generate().expect("a seed"));
        let height = self.state.height() + 1;
        let nonce = self.next_nonce(validator);
        let proven = Builder::new(*validator, nonce, Amount::ZERO, &self.scope, &self.tx_rules)
            .prove(KeyRole::Consensus, &fresh)
            .expect("a proof");
        let tx = self.signed(height, self.find(validator), &|b| {
            b.validator_update(KeyRole::Consensus, proven.clone())
                .expect("an update")
        });
        (tx, fresh)
    }

    /// A resignation (or its revoke) of `validator`, as a transaction for the next block.
    pub fn resign(&self, validator: &Address, kind: ResignKind) -> Transaction<Operation> {
        let height = self.state.height() + 1;
        self.signed(height, self.find(validator), &|b| {
            b.validator_resign(kind).expect("a resignation")
        })
    }

    /// The registration of a spare account as a validator, as a transaction for the next block.
    pub fn register(&mut self, spare: usize, name: &str) -> Transaction<Operation> {
        let height = self.state.height() + 1;
        let address = self.spare[spare].address;
        let nonce = self.next_nonce(&address);
        let consensus = AnySecretKey::MlDsa65(MlDsaSeed::generate().expect("a seed"));
        let node = AnySecretKey::MlDsa65(MlDsaSeed::generate().expect("a seed"));
        let builder = Builder::new(address, nonce, Amount::ZERO, &self.scope, &self.tx_rules);
        let consensus_proof = builder
            .prove(KeyRole::Consensus, &consensus)
            .expect("a proof");
        let node_proof = builder.prove(KeyRole::Node, &node).expect("a proof");
        self.names.insert(address, name.to_owned());
        self.consensus.insert(address, consensus);
        self.signed(height, &self.spare[spare], &|b| {
            b.validator_register(Some(name), consensus_proof.clone(), node_proof.clone())
                .expect("a registration")
        })
    }

    /// The weight of each validator by the specification (`votes.md`): the balance of each voter
    /// who names it, in proportion to the basis points; a balance above 5 % of the supply and a
    /// validator account carry none. Computed from the account records.
    pub fn weights(&self, ledger_state: &State) -> BTreeMap<Address, u128> {
        let ledger = ledger_state.ledger();
        let by_name: BTreeMap<String, Address> = ledger
            .validators()
            .iter()
            .map(|v| (v.name.as_str().to_owned(), v.account))
            .collect();
        let mut weights: BTreeMap<Address, u128> =
            ledger.validators().iter().map(|v| (v.account, 0)).collect();
        for voter in &self.voters {
            let Some(account) = ledger.account(&voter.address) else {
                continue;
            };
            let balance = account.balance(heartwood_primitives::AssetId::ROOT).units();
            assert!(balance <= SUPPLY / 20, "a voter is under the 5 % rule");
            for entry in account.vote().unwrap_or(&[]) {
                if let Some(validator) = by_name.get(entry.validator.as_str()) {
                    *weights.get_mut(validator).expect("a validator") +=
                        balance * u128::from(entry.basis_points) / 10_000;
                }
            }
        }
        weights
    }

    /// The ranking of the registered validators by weight, highest first, equal weights by account
    /// ascending (`blocks.md`, Round start): the seated set is its first `seats`.
    pub fn expected_ranking(&self, at: &State) -> Vec<Address> {
        let weights = self.weights(at);
        let mut ranking: Vec<(u128, Address)> = weights.iter().map(|(a, w)| (*w, *a)).collect();
        ranking.sort_by(|a, b| b.0.cmp(&a.0).then(a.1.cmp(&b.1)));
        ranking.into_iter().map(|(_, a)| a).collect()
    }

    pub fn expected_seated(&self, at: &State) -> Vec<Address> {
        self.expected_ranking(at)
            .into_iter()
            .take(usize::from(self.seats))
            .collect()
    }

    pub fn round_of_slot(&self, slot: u32) -> u32 {
        1 + slot / u32::from(self.seats)
    }

    pub fn tip_slot(&self) -> u32 {
        self.state.tip().timestamp / BLOCK_TIME
    }

    /// The producer of `slot` in the next block, from the specification: the validator at index
    /// `slot mod N` of the forging order of the slot's round. A round that is not the state's has
    /// the order of the shuffle of the seated validators the round start would give.
    pub fn producer_of(&self, slot: u32) -> Address {
        let n = u32::from(self.seats);
        let round = self.round_of_slot(slot);
        let order = if round == self.state.round().number() {
            self.state.round().order().to_vec()
        } else if self.enforced {
            self.planned(round).order().to_vec()
        } else {
            let seated = self.expected_seated(&self.state);
            forging_order(round, &seated).expect("an order")
        };
        order[(slot % n) as usize]
    }

    /// The reward of a block by `producer` in the round of `slot`: the tier of its rank among the
    /// seated validators of the round, by the table.
    pub fn expected_reward(&self, slot: u32, producer: &Address) -> u128 {
        let round = self.round_of_slot(slot);
        let seated = if round == self.state.round().number() {
            self.state.round().seated().to_vec()
        } else if self.enforced {
            self.planned(round).seated().to_vec()
        } else {
            self.expected_seated(&self.state)
        };
        let rank = seated.iter().position(|a| a == producer).expect("seated") + 1;
        tier_amount(rank)
    }

    /// On an enforced chain: the round `round` as the state plans it for a block after the tip.
    pub fn planned(&self, round: u32) -> heartwood_state::round_state::RoundState {
        self.state
            .plan_opening_at(&self.rules, &self.crossing_for(round), round, self.params())
            .expect("a planned round")
            .0
    }

    /// The id of the block at `height` of the chain the world holds; `None` above its tip.
    pub fn id_at(&self, height: u32) -> Option<BlockId> {
        match height {
            0 => None,
            1 => Some(self.genesis_block.id),
            h => self.blocks.get(h as usize - 2).map(|block| block.id),
        }
    }

    /// The ids of the chain at the anchors of the recovery records due at a block of round `round`
    /// after the tip.
    pub fn crossing_for(&self, round: u32) -> Crossing {
        let parent_round = self.state.round().number();
        Crossing::gather(self.rules.recoveries(), parent_round, round, |height| {
            Ok::<_, ()>(self.id_at(height))
        })
        .expect("the world's chain")
    }

    /// The release that appends the entries `later` to the file of an enforced chain with an
    /// election check every `cadence` rounds: the milestones and the rules of the rounds that the
    /// next blocks are judged under.
    pub fn release(&mut self, cadence: u32, later: &str) {
        self.release_file(&milestones_enforced_text(self.seats, cadence, later));
    }

    /// The release whose milestone file is `text`: this chain's file with the later entries a
    /// release appends.
    pub fn release_file(&mut self, text: &str) {
        self.milestones = Milestones::load(text, Hrp::Tice).expect("the release's milestones");
        self.rules = (self.rules.clone()).with_recoveries(self.milestones.recoveries().cloned());
    }

    /// The block of `slot` carrying `transactions`, by the producer the specification names, with
    /// the reward and economics of the rules.
    pub fn block_at(&self, slot: u32, transactions: Vec<Transaction<Operation>>) -> Stored {
        let producer = self.producer_of(slot);
        self.block_by(slot, producer, transactions)
    }

    pub fn block_by(
        &self,
        slot: u32,
        producer: Address,
        transactions: Vec<Transaction<Operation>>,
    ) -> Stored {
        self.block_paying(slot, producer, transactions, self.withheld(slot, &producer))
    }

    /// Whether a block of `producer` in `slot` after the tip is withheld (`docs/finality.md` 9.3:
    /// above the evidence height, below the bound), by the record of the state after the tip.
    pub fn withheld(&self, slot: u32, producer: &Address) -> bool {
        let height = self.state.height() + 1;
        (self.state.rules())
            .and_then(|rules| rules.penalty(producer))
            .is_some_and(|p| {
                height > p.evidence_height && self.round_of_slot(slot) < p.withheld_until
            })
    }

    /// [`World::block_by`] whose economics pay the producer its share of the reward unless
    /// `withheld` (there are no donations here).
    pub fn block_paying(
        &self,
        slot: u32,
        producer: Address,
        transactions: Vec<Transaction<Operation>>,
        withheld: bool,
    ) -> Stored {
        let height = self.state.height() + 1;
        let reward = self.expected_reward(slot, &producer);
        let fees: Vec<u128> = transactions.iter().map(|t| t.unsigned().fee).collect();
        let total_fee: u128 = fees.iter().sum();
        let burned_fees: u128 = fees.iter().map(|f| f * FEE_BASIS_POINTS / 10_000).sum();
        let share = if withheld { 0 } else { reward };
        let hash = economics_hash(&EconomicResults {
            burned_fees,
            donations: Vec::new(),
            producer: *producer.as_bytes(),
            forger_payout: share + total_fee - burned_fees,
        })
        .expect("the hash");
        let mut header = header_of(
            height,
            slot * BLOCK_TIME + 3,
            *self.state.tip().id.as_bytes(),
            &transactions,
            reward,
            hash,
            *producer.as_bytes(),
        );
        if self.lift {
            // An honest forger's fields; the state judges neither the set hash nor rule 1 (the
            // processor does), so the set hash stays zero here.
            header.max_height_previously_forged =
                self.last_own.get(&producer).copied().unwrap_or(0);
            header.max_height_prevoted = self
                .state
                .expected_prevoted_at(
                    &self.rules,
                    &self.crossing_for(self.round_of_slot(slot)),
                    self.round_of_slot(slot),
                    self.params(),
                )
                .expect("the expected prevoted height")
                .expect("a tally");
        }
        Stored {
            id: header_id(&header).expect("an id"),
            header,
            transactions,
        }
    }

    /// The witness of `header` signed with `secret` under the block-signing message of the chain:
    /// what the production forger signs.
    pub fn header_witness(&self, header: &BlockHeader, secret: &AnySecretKey) -> BlockWitness {
        let id = header_id(header).expect("an id");
        let message = self.scope.message(SigningTag::Block, id.as_bytes());
        BlockWitness::Signature(sign(secret, &message).expect("a signature"))
    }

    /// The `EVIDENCE` of the two blocks `a` and `b`, each header signed once by `secret`: the
    /// production builder of the transaction over the object of the two signed headers.
    pub fn evidence(
        &self,
        a: &Stored,
        b: &Stored,
        secret: &AnySecretKey,
    ) -> Transaction<Operation> {
        let signed = |block: &Stored| {
            SignedHeader::new(&block.header, &self.header_witness(&block.header, secret))
                .expect("a signed header")
        };
        let object = Evidence::new(signed(a), signed(b)).expect("two different headers");
        evidence_transaction(&object.encode(), &self.tx_rules).expect("an evidence transaction")
    }

    pub fn apply_to(
        &self,
        state: &mut State,
        block: &Stored,
    ) -> Result<Applied, ApplyError<TxError>> {
        state.apply_block_at(
            &self.rules,
            &self.crossing_for(self.round_of_slot(block.slot())),
            &Handlers,
            self.milestones.at(block.header.height),
            &self.scope,
            &POLICY,
            &block.input(),
        )
    }

    /// Apply the block of `slot` and compare everything with the specification; returns what the
    /// state reported.
    pub fn step(&mut self, slot: u32, transactions: Vec<Transaction<Operation>>) -> Applied {
        let block = self.block_at(slot, transactions);
        self.step_block(block)
    }

    pub fn step_block(&mut self, block: Stored) -> Applied {
        let slot = block.slot();
        let parent_slot = self.tip_slot();
        let parent_round = self.state.round().number();
        let round = self.round_of_slot(slot);
        let opens = round > parent_round;
        let producer = Address::from_bytes(block.header.producer);
        let want_reward = block.header.reward;
        let before = self.state.clone();
        // What the round start would give, from the state before the block, by the specification.
        // On an enforced chain the seated set is the gate's (the test of the gate checks which set
        // it is); its rank order and the slots of an empty round are computed here: the ranking of
        // every registered validator restricted to the set, and a round with no block keeps the
        // parent round's set.
        let (expected_seated, between) = if self.enforced {
            let ranking = self.expected_ranking(&before);
            let restrict = |set: &[Address]| -> Vec<Address> {
                ranking
                    .iter()
                    .filter(|a| set.contains(a))
                    .copied()
                    .collect()
            };
            let planned = if opens {
                self.planned(round).seated().to_vec()
            } else {
                before.round().seated().to_vec()
            };
            (restrict(&planned), restrict(before.round().seated()))
        } else {
            let seated = self.expected_seated(&before);
            (seated.clone(), seated)
        };
        let expected_order = forging_order(round, &expected_seated).expect("an order");
        // The slots between the parent and the block, and who each was assigned to.
        let mut expected_missed = Vec::new();
        for s in parent_slot + 1..slot {
            let r = self.round_of_slot(s);
            let order = if let Some((_, order)) = self.orders.get(&r) {
                order.clone()
            } else if r == round {
                expected_order.clone()
            } else {
                forging_order(r, &between).expect("an order")
            };
            expected_missed.push((s * BLOCK_TIME, order[(s % u32::from(self.seats)) as usize]));
        }
        // The producer of the block is judged from the state before it, which has not started the
        // round the block opens.
        before
            .judge_header_at(
                &self.rules,
                &self.crossing_for(round),
                self.milestones.at(block.header.height),
                &block.header,
            )
            .expect("the header is judged");
        let mut state = before.clone();
        let applied = self
            .apply_to(&mut state, &block)
            .unwrap_or_else(|error| panic!("slot {slot}: {error}"));
        self.state = state;
        self.state.check().expect("the state is consistent");

        // The round of the block, whether it opened one, and the round start's result.
        assert_eq!(self.state.round().number(), round, "slot {slot}");
        assert_eq!(applied.round_started.is_some(), opens, "slot {slot}");
        assert_eq!(applied.round_keys.is_some(), opens, "slot {slot}");
        if opens {
            let started = applied.round_started.as_ref().expect("opened");
            assert_eq!(started.number(), round);
            assert_eq!(started.seated(), expected_seated.as_slice(), "slot {slot}");
            assert_eq!(started.order(), expected_order.as_slice(), "slot {slot}");
            assert!(started.produced().is_empty());
            self.orders
                .insert(round, (expected_seated.clone(), expected_order.clone()));
        }
        // One slot for each validator: the producer holds one block in the round at most.
        assert_eq!(
            self.state.round().produced().get(&producer).copied(),
            Some(1),
            "slot {slot}"
        );
        // The reward is the tier of the seated rank and nothing else.
        let rank = self
            .state
            .round()
            .seated()
            .iter()
            .position(|a| *a == producer)
            .expect("seated")
            + 1;
        assert_eq!(applied.economics.reward.units(), tier_amount(rank));
        assert_eq!(applied.economics.reward.units(), want_reward);
        // The slots missed, each charged to the validator assigned to it by its own round.
        let missed: Vec<(u32, Address)> = applied
            .missed
            .iter()
            .map(|m| (m.start_time, m.account))
            .collect();
        assert_eq!(missed, expected_missed, "slot {slot}");
        assert_eq!(self.state.missed(), applied.missed.as_slice());
        self.forged_slots.insert(slot);
        self.last_own.insert(producer, block.header.height);
        self.blocks.push(block);
        self.history.push(self.state.clone());
        applied
    }

    /// The record of the slots of the round the state is in, compared with the blocks made.
    pub fn check_slot_record(&self) {
        let record = self
            .state
            .slot_record(&self.rules, BLOCK_TIME as u16)
            .expect("a record");
        let n = u32::from(self.seats);
        let round = self.state.round().number();
        assert_eq!(record.len(), usize::from(self.seats));
        let tip_slot = self.tip_slot();
        let mut assignees = BTreeSet::new();
        for entry in &record {
            let slot = (round - 1) * n + entry.position;
            assert_eq!(entry.slot, slot);
            assert_eq!(
                entry.validator,
                self.state.round().order()[entry.position as usize]
            );
            assert!(assignees.insert(entry.validator), "one slot for each seat");
            let want = if slot == 0 {
                heartwood_state::slot_rounds::SlotOutcome::Genesis
            } else if self.forged_slots.contains(&slot) {
                heartwood_state::slot_rounds::SlotOutcome::Forged
            } else if slot < tip_slot {
                heartwood_state::slot_rounds::SlotOutcome::Missed
            } else {
                heartwood_state::slot_rounds::SlotOutcome::Open
            };
            assert_eq!(entry.outcome, want, "slot {slot}");
        }
    }
}

pub fn validator_label(index: usize) -> String {
    let mut text = String::new();
    text.push(char::from(b'a' + u8::try_from(index / 26).unwrap_or(0)));
    text.push(char::from(b'a' + u8::try_from(index % 26).unwrap_or(0)));
    text
}
