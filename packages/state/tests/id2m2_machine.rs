//! Glue 2: the state machine applies and reverts whole blocks.
//!
//! Real chains are built here with the production builders: a genesis block of registered
//! validators and funded accounts, then blocks of transfers, burns, name registrations and votes
//! (all signed with valid signatures, judged by the real handlers) in slots that are sometimes
//! skipped. After every block the economics, the missed slots, the round and the counters are
//! compared with a second computation written in this file from the specification, and
//! `State::check` must pass. Then the chain is taken back block by block and forward again, and
//! the digest (CSD-2) at every height must be the one seen the first time.
//!
//! No signature is ever altered and no witness is mismatched: the refusals made here are those of
//! the block rules (a wrong height, parent, slot, producer, reward or economics hash in the
//! header) and an ordinary refusal of a transaction (a wrong nonce).

#![allow(
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing,
    clippy::too_many_lines
)]

use heartwood_state::persist::StoreForms;
use std::collections::{BTreeMap, BTreeSet};

use heartwood_crypto::blocks::{BlockHeader, BlockId, EconomicResults, economics_hash, header_id};
use heartwood_crypto::transactions::builders::{Builder, assemble_genesis, genesis_issue};
use heartwood_crypto::transactions::types::Operation;
use heartwood_crypto::transactions::{
    MemberKey, Transaction, TxRules, UnsignedTransaction, public_key_of,
};
use heartwood_crypto::{Milestones, Params};
use heartwood_primitives::mldsa::{AfterAccept, CrossCheckPolicy, MlDsaSeed, Sampling, selftest};
use heartwood_primitives::{
    Address, Amount, AnySecretKey, AssetId, ChainIdentity, Hrp, KeyRole, SigningContext,
    SigningScope,
};
use heartwood_state::digest::{Csd2, csd2};
use heartwood_state::errors::{ApplyError, RevertError, StateError};
use heartwood_state::machine::{BlockInput, State};
use heartwood_state::persist::{export_records, import_records};
use heartwood_state::round_state::enactment_round;
use heartwood_state::{ApplyContext, Refusal};
use heartwood_transactions::Handlers;
use heartwood_transactions::errors::TxError;
use heartwood_transactions::handlers::transaction::fee_floor;

const POLICY: CrossCheckPolicy = CrossCheckPolicy {
    transactions: Sampling { every: 0 },
    consensus_objects: AfterAccept,
};

const GENESIS_ID: [u8; 32] = [0xB1; 32];
const TIERS: [u128; 5] = [
    1_800_000_000_000_000_000,
    1_900_000_000_000_000_000,
    2_000_000_000_000_000_000,
    2_100_000_000_000_000_000,
    2_200_000_000_000_000_000,
];
const SECONDARY: u128 = 1_700_000_000_000_000_000;
const SUPPLY: u128 = 100_000_000_000_000_000_000_000_000;
/// The donation list of the test milestone: `(address byte, basis points)`.
const DONATIONS: [(u8, u128); 2] = [(0x60, 500), (0x61, 250)];
const FEE_BASIS_POINTS: u128 = 9_000;
const BURN_MINIMUM: u128 = 20_000_000_000_000_000;

/// A xorshift64* generator, so a failure is reproduced from its seed.
struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Rng {
        Rng(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1)
    }
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    fn below(&mut self, bound: u64) -> u64 {
        if bound == 0 { 0 } else { self.next() % bound }
    }
    fn index(&mut self, bound: usize) -> usize {
        usize::try_from(self.below(u64::try_from(bound).unwrap_or(1))).unwrap_or(0)
    }
}

struct Actor {
    secret: AnySecretKey,
    address: Address,
}

fn actor() -> Actor {
    let secret = AnySecretKey::MlDsa65(MlDsaSeed::generate().expect("a seed"));
    Actor {
        address: Address::from_public_key(&public_key_of(&secret)),
        secret,
    }
}

fn milestones(seats: u8) -> Milestones {
    let donations: Vec<String> = DONATIONS
        .iter()
        .map(|(byte, bp)| {
            format!(
                "{{\"address\":\"{}\",\"basisPoints\":{bp}}}",
                Address::from_bytes([*byte; 32]).to_text(Hrp::Tice)
            )
        })
        .collect();
    let file = format!(
        r#"{{"milestones": [{{"height": 1, "activeValidators": {seats}, "blockTime": 8,
        "block.headerVersions": [1], "transaction.formats": [1], "feeBasisPoints": {FEE_BASIS_POINTS},
        "block.maxTransactions": 150, "block.maxPayload": 4194304,
        "block.maxTransactionBytes": 32768, "validator.revokeDelay": 5,
        "dynamicFees.minFee": "31250000000000", "dynamicFees.witnessAllowance": {{"ml-dsa-65": 3000}},
        "dynamicFees.addonBytes": {{"transfer": 85}}, "names.listVersion": 1,
        "burn.minimumAmount": "{BURN_MINIMUM}",
        "reward.tiers": ["{}", "{}", "{}", "{}", "{}"], "reward.secondary": "{SECONDARY}",
        "voteWeight.supplyThresholdBasisPoints": 500,
        "donations": [{}]}}]}}"#,
        TIERS[0],
        TIERS[1],
        TIERS[2],
        TIERS[3],
        TIERS[4],
        donations.join(",")
    );
    Milestones::load(&file, Hrp::Tice).expect("the test milestones")
}

/// One block as the state takes it, kept to be replayed.
#[derive(Clone)]
struct Stored {
    header: BlockHeader,
    id: BlockId,
    transactions: Vec<Transaction<Operation>>,
}

impl Stored {
    fn input(&self) -> BlockInput<'_> {
        BlockInput {
            header: &self.header,
            id: self.id,
            transactions: &self.transactions,
        }
    }
}

/// What the specification says a block pays, from the raw figures.
struct Expected {
    reward: u128,
    total_fee: u128,
    burned_fees: u128,
    donations: Vec<([u8; 32], u128)>,
    payout: u128,
}

struct World {
    seats: u8,
    milestones: Milestones,
    scope: SigningScope,
    rules: TxRules,
    validators: Vec<Actor>,
    others: Vec<Actor>,
    state: State,
    blocks: Vec<Stored>,
    rng: Rng,
    names_made: u64,
    named: BTreeSet<Address>,
    /// Kinds of transaction to make next (taken from the end), before the random ones.
    force_kinds: Vec<u64>,
    /// The last validator each account was given to vote for.
    last_vote: BTreeMap<Address, String>,
    /// The ROOT burned by `BURN` transactions that were applied.
    burned_by_burns: u128,
}

fn ceremony_scope() -> SigningScope {
    SigningScope {
        chain: ChainIdentity {
            chain_id: 27_668,
            genesis_hash: [0; 32],
            hrp: Hrp::Tice,
        },
        context: SigningContext::Ceremony([0x33; 32]),
    }
}

fn chain_scope() -> SigningScope {
    SigningScope {
        chain: ChainIdentity {
            chain_id: 27_668,
            genesis_hash: GENESIS_ID,
            hrp: Hrp::Tice,
        },
        context: SigningContext::Chain,
    }
}

impl World {
    /// A network of `seats` validators and `others` funded accounts, after its genesis block.
    fn new(seats: u8, others: usize, seed: u64) -> World {
        selftest::run().expect("the verifier's self-test");
        let milestones = milestones(seats);
        let mut validators: Vec<Actor> = (0..seats).map(|_| actor()).collect();
        validators.sort_by_key(|a| a.address);
        let others: Vec<Actor> = (0..others).map(|_| actor()).collect();
        let genesis_scope = ceremony_scope();
        let genesis_rules = TxRules::default().for_genesis();
        let funded: Vec<&Actor> = validators.iter().chain(others.iter()).collect();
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
        let mut transactions = vec![issuance];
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
            let unsigned = builder
                .validator_register(
                    Some(&format!("validator{}", char::from(b'a' + index as u8))),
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
        let named: BTreeSet<Address> = validators.iter().map(|v| v.address).collect();
        state.check().expect("the genesis state is consistent");
        // A vote may name one validator with all its weight in these networks of few seats.
        let mut rules = TxRules::default();
        rules.votes.min_entries = 1;
        rules.votes.max_basis_points = 10_000;
        World {
            seats,
            milestones,
            scope: chain_scope(),
            rules,
            validators,
            others,
            state,
            blocks: Vec::new(),
            rng: Rng::new(seed),
            names_made: 0,
            named,
            force_kinds: Vec::new(),
            last_vote: BTreeMap::new(),
            burned_by_burns: 0,
        }
    }

    fn params(&self) -> &Params {
        self.milestones.at(2)
    }

    fn actor_for(&self, address: &Address) -> &Actor {
        self.validators
            .iter()
            .chain(self.others.iter())
            .find(|a| &a.address == address)
            .expect("an actor of the world")
    }

    /// The next nonce of `address`, given the transactions already chosen for this block.
    fn next_nonce(&self, address: &Address, pending: &[(Address, u64)]) -> u64 {
        let base = self
            .state
            .ledger()
            .account(address)
            .map_or(0, |a| a.nonce());
        let queued = pending.iter().filter(|(a, _)| a == address).count() as u64;
        base + queued + 1
    }

    /// Sign `build(fee)` for `sender` with the least fee that clears the floor, plus `extra`.
    fn signed(
        &self,
        height: u32,
        sender: &Actor,
        nonce: u64,
        extra: u128,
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
        let mut fee = 0u128;
        for _ in 0..4 {
            let builder = Builder::new(
                sender.address,
                nonce,
                Amount::new(fee),
                &self.scope,
                &self.rules,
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
            if fee >= floor && (extra == 0 || fee == floor + extra) {
                return transaction;
            }
            fee = floor + extra;
        }
        panic!("the fee did not settle");
    }
}

fn header_of(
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

// ---- choosing the transactions of a block -----------------------------------------------------

impl World {
    /// A random valid transaction for the block of `height`, whose sender has `pending` queued.
    fn random_transaction(
        &mut self,
        height: u32,
        pending: &[(Address, u64)],
    ) -> (Transaction<Operation>, Option<u128>) {
        let everyone = self.validators.len() + self.others.len();
        let mut kind = self.force_kinds.pop().unwrap_or_else(|| self.rng.below(10));
        let pick = self.rng.index(everyone);
        let mut sender_address = if pick < self.validators.len() {
            self.validators[pick].address
        } else {
            self.others[pick - self.validators.len()].address
        };
        // An account holds one name (the validators have theirs); only accounts that are not
        // validators vote.
        if matches!(kind, 7 | 8) && self.named.contains(&sender_address) {
            match self
                .others
                .iter()
                .find(|a| !self.named.contains(&a.address))
            {
                Some(unnamed) => sender_address = unnamed.address,
                None => kind = 9,
            }
        }
        if kind >= 9 {
            let voter = self.rng.index(self.others.len());
            sender_address = self.others[voter].address;
        }
        let nonce = self.next_nonce(&sender_address, pending);
        let extra = if self.rng.below(3) == 0 {
            u128::from(self.rng.below(10_000_000_001))
        } else {
            0
        };
        // Every random choice before the sender is borrowed.
        let other = self.rng.index(everyone);
        let recipient = if self.rng.below(2) == 0 {
            if other < self.validators.len() {
                self.validators[other].address
            } else {
                self.others[other - self.validators.len()].address
            }
        } else {
            Address::from_bytes([0x80 + u8::try_from(self.rng.below(64)).unwrap_or(0); 32])
        };
        let moved = u128::from(self.rng.below(1 << 40)) + 1;
        let burn = BURN_MINIMUM + u128::from(self.rng.below(1 << 30));
        // A vote that differs from the voter's current one and from the last one chosen for it.
        let names: Vec<String> = self
            .state
            .ledger()
            .validators()
            .iter()
            .map(|v| v.name.as_str().to_owned())
            .collect();
        let current: Option<String> = self
            .state
            .ledger()
            .account(&sender_address)
            .and_then(|a| a.vote())
            .and_then(|entries| entries.first())
            .map(|entry| entry.validator.as_str().to_owned());
        let last = self.last_vote.get(&sender_address).cloned();
        let voted = loop {
            let name = names[self.rng.index(names.len())].clone();
            if Some(&name) != current.as_ref() && Some(&name) != last.as_ref() {
                break name;
            }
        };
        if kind >= 9 {
            self.last_vote.insert(sender_address, voted.clone());
        }
        let mut text = String::from("zq");
        if matches!(kind, 7 | 8) {
            self.names_made += 1;
            let mut n = self.names_made;
            while n > 0 {
                text.push(char::from(b"bcdfgh"[(n % 6) as usize]));
                n /= 6;
            }
            self.named.insert(sender_address);
        }
        let sender = self.actor_for(&sender_address);
        match kind {
            // A transfer to a funded account, or to an address that has no account yet.
            0..=4 => {
                let outputs = [(recipient, Amount::new(moved))];
                let tx = self.signed(height, sender, nonce, extra, &|b| {
                    b.transfer(&outputs).expect("a transfer")
                });
                (tx, None)
            }
            5 | 6 => {
                let tx = self.signed(height, sender, nonce, extra, &|b| {
                    b.burn(Amount::new(burn)).expect("a burn")
                });
                (tx, Some(burn))
            }
            7 | 8 => {
                let tx = self.signed(height, sender, nonce, extra, &|b| {
                    b.name_register(&text).expect("a name")
                });
                (tx, None)
            }
            _ => {
                let tx = self.signed(height, sender, nonce, extra, &|b| {
                    b.vote(&[(voted.as_str(), 10_000)]).expect("a vote")
                });
                (tx, None)
            }
        }
    }

    /// What a block of `transactions` by `producer` must pay, from the raw figures of the
    /// specification and the round the state is in.
    fn expected(&self, producer: &Address, transactions: &[Transaction<Operation>]) -> Expected {
        let round = self.state.round();
        let rank = round
            .seated()
            .iter()
            .position(|a| a == producer)
            .expect("seated")
            + 1;
        let produced = round.produced().get(producer).copied().unwrap_or(0);
        let reward = if produced > 0 {
            SECONDARY
        } else {
            TIERS[match rank {
                1..=10 => 0,
                11..=21 => 1,
                22..=32 => 2,
                33..=43 => 3,
                _ => 4,
            }]
        };
        let fees: Vec<u128> = transactions.iter().map(|t| t.unsigned().fee).collect();
        let total_fee: u128 = fees.iter().sum();
        let burned_fees: u128 = fees.iter().map(|f| f * FEE_BASIS_POINTS / 10_000).sum();
        let donations: Vec<([u8; 32], u128)> = DONATIONS
            .iter()
            .map(|(byte, bp)| ([*byte; 32], reward * bp / 10_000))
            .collect();
        let donated: u128 = donations.iter().map(|(_, m)| m).sum();
        Expected {
            reward,
            total_fee,
            burned_fees,
            donations,
            payout: reward - donated + total_fee - burned_fees,
        }
    }

    /// The block the rules say the producer of the next slot makes, `skip` slots after the next
    /// one, with `count` random transactions. Returns it with the burns it carries.
    fn next_block(&mut self, skip: u64, count: usize) -> (Stored, u128) {
        let tip = *self.state.tip();
        let height = tip.height + 1;
        let slot = u64::from(tip.timestamp / 8) + 1 + skip;
        let timestamp = u32::try_from(slot * 8 + self.rng.below(8)).expect("a timestamp");
        let producer = *self.state.round().scheduled(slot).expect("a forging order");
        let mut transactions = Vec::new();
        let mut pending: Vec<(Address, u64)> = Vec::new();
        let mut burns = 0u128;
        for _ in 0..count {
            let (tx, burn) = self.random_transaction(height, &pending);
            pending.push((
                Address::from_bytes(tx.unsigned().sender),
                tx.unsigned().nonce,
            ));
            burns += burn.unwrap_or(0);
            transactions.push(tx);
        }
        (
            self.assemble(height, timestamp, producer, transactions),
            burns,
        )
    }

    fn assemble(
        &self,
        height: u32,
        timestamp: u32,
        producer: Address,
        transactions: Vec<Transaction<Operation>>,
    ) -> Stored {
        let want = self.expected(&producer, &transactions);
        let hash = economics_hash(&EconomicResults {
            burned_fees: want.burned_fees,
            donations: want.donations.clone(),
            producer: *producer.as_bytes(),
            forger_payout: want.payout,
        })
        .expect("the hash");
        let header = header_of(
            height,
            timestamp,
            *self.state.tip().id.as_bytes(),
            &transactions,
            want.reward,
            hash,
            *producer.as_bytes(),
        );
        Stored {
            id: header_id(&header).expect("an id"),
            header,
            transactions,
        }
    }

    fn apply(
        &self,
        state: &mut State,
        block: &Stored,
    ) -> Result<heartwood_state::machine::Applied, ApplyError<TxError>> {
        state.apply_block(
            &Handlers,
            self.milestones.at(block.header.height),
            &self.scope,
            &POLICY,
            &block.input(),
        )
    }

    /// Apply the next block of the sequence and compare everything with the specification.
    fn step(&mut self, skip: u64, count: usize) -> Csd2 {
        let (block, burns) = self.next_block(skip, count);
        let before = self.state.clone();
        let want = self.expected(
            &Address::from_bytes(block.header.producer),
            &block.transactions,
        );
        let parent_slot = before.tip().timestamp / 8;
        let slot = block.header.timestamp / 8;
        let order = before.round().order().to_vec();
        let mut state = before.clone();
        let applied = self.apply(&mut state, &block).unwrap_or_else(|error| {
            panic!("height {}: {error}", block.header.height);
        });
        self.state = state;
        self.burned_by_burns += burns;
        let height = block.header.height;
        let seats = u32::from(self.seats);

        // The economics.
        let eco = &applied.economics;
        assert_eq!(eco.reward.units(), want.reward, "height {height}");
        assert_eq!(eco.total_fee.units(), want.total_fee);
        assert_eq!(eco.burned_fees.units(), want.burned_fees);
        assert_eq!(eco.forger_payout.units(), want.payout);
        let paid: Vec<([u8; 32], u128)> = eco
            .donations
            .iter()
            .map(|(a, m)| (*a.as_bytes(), m.units()))
            .collect();
        assert_eq!(paid, want.donations);

        // The slots missed before the block, each charged to the validator scheduled for it.
        let missed: Vec<(u32, Address)> = applied
            .missed
            .iter()
            .map(|m| (m.start_time, m.account))
            .collect();
        let expect_missed: Vec<(u32, Address)> = (parent_slot + 1..slot)
            .map(|s| (s * 8, order[s as usize % order.len()]))
            .collect();
        assert_eq!(missed, expect_missed, "height {height}");
        assert_eq!(self.state.missed(), applied.missed.as_slice());

        // The round: a new one starts after the block that ends a round.
        let ends_round = height % seats == 0;
        assert_eq!(
            applied.round_started.is_some(),
            ends_round,
            "height {height}"
        );
        let number = if ends_round {
            height / seats + 1
        } else {
            (height - 1) / seats + 1
        };
        assert_eq!(self.state.round().number(), number, "height {height}");
        if let Some(started) = &applied.round_started {
            assert_eq!(started, self.state.round());
            assert!(started.produced().is_empty());
        } else {
            let producer = Address::from_bytes(block.header.producer);
            let before_count = before
                .round()
                .produced()
                .get(&producer)
                .copied()
                .unwrap_or(0);
            let now = self
                .state
                .round()
                .produced()
                .get(&producer)
                .copied()
                .unwrap_or(0);
            assert_eq!(now, before_count + 1);
        }

        // The tip and the validator's counters.
        assert_eq!(self.state.tip().height, height);
        assert_eq!(self.state.tip().id, block.id);
        assert_eq!(self.state.tip().timestamp, block.header.timestamp);
        let record = self
            .state
            .ledger()
            .validators()
            .get(&Address::from_bytes(block.header.producer))
            .expect("the producer");
        assert_eq!(record.production.last_block, Some(*block.id.as_bytes()));

        // The counters and the conservation rule.
        let rewards: u128 = self.blocks.iter().map(|b| b.header.reward).sum::<u128>() + want.reward;
        self.blocks.push(block);
        let burned_fees_total: u128 = self
            .blocks
            .iter()
            .enumerate()
            .map(|(i, b)| {
                // The burned part of every fee of every block so far.
                let _ = i;
                b.transactions
                    .iter()
                    .map(|t| t.unsigned().fee * FEE_BASIS_POINTS / 10_000)
                    .sum::<u128>()
            })
            .sum();
        let root = self
            .state
            .ledger()
            .supply()
            .get(&AssetId::ROOT)
            .expect("ROOT");
        assert_eq!(root.issued.units(), SUPPLY + rewards);
        assert_eq!(
            root.burned.units(),
            burned_fees_total + self.burned_by_burns
        );
        assert_eq!(
            root.hosted.units(),
            root.issued.units() - root.burned.units()
        );
        let subtotals = root.root.expect("ROOT subtotals");
        assert_eq!(subtotals.block_rewards.units(), rewards);
        assert_eq!(subtotals.burned_fees.units(), burned_fees_total);
        self.state.check().expect("the state is consistent");
        csd2(&self.state).expect("a digest")
    }
}

// ---- the tests --------------------------------------------------------------------------------

/// Build `blocks` blocks of random transactions, some in skipped slots, comparing each with the
/// specification; then take them back one by one and forward again.
fn chain_round_trip(seats: u8, seed: u64, blocks: usize) {
    let mut world = World::new(seats, 4, seed);
    let genesis_digest = csd2(&world.state).expect("a digest");
    let mut states = vec![(world.state.clone(), genesis_digest)];
    for index in 0..blocks {
        // Every fourth slot is skipped, by one to three slots, and blocks carry none to three
        // transactions: the same shape in every run.
        let skip = if index % 4 == 2 {
            1 + (index as u64 / 4) % 3
        } else {
            0
        };
        let count = index % 4;
        let digest = world.step(skip, count);
        assert_eq!(digest.height, 2 + index as u32);
        states.push((world.state.clone(), digest));
    }
    assert!(world.state.round().number() >= 2 || blocks < usize::from(seats));
    assert!(world.blocks.iter().any(|b| b.transactions.len() >= 2));
    if blocks >= 4 {
        assert!(
            states.iter().any(|(s, _)| !s.missed().is_empty()),
            "a slot was skipped"
        );
    }

    // Back: each revert gives the state, and the digest, seen before the block.
    let mut state = world.state.clone();
    for expected in states.iter().rev().skip(1) {
        let height = state.height();
        let reverted = state.revert_last_block().expect("a revert");
        assert_eq!(reverted.height, height);
        assert_eq!(state, expected.0, "after reverting height {height}");
        assert_eq!(csd2(&state).expect("a digest"), expected.1);
        state.check().expect("consistent after the revert");
    }
    assert_eq!(state.height(), 1);
    assert_eq!(
        state.revert_last_block(),
        Err(RevertError::NothingToRevert),
        "the genesis block is not reverted"
    );

    // Forward again: the same blocks give the same digests.
    for (index, block) in world.blocks.iter().enumerate() {
        world.apply(&mut state, block).expect("the block again");
        assert_eq!(csd2(&state).expect("a digest"), states[index + 1].1);
        assert_eq!(state, states[index + 1].0);
    }
}

#[test]
fn a_chain_of_three_seats_is_reverted_and_replayed_to_the_same_digests() {
    chain_round_trip(3, 11, 14);
}

#[test]
fn a_chain_of_four_seats_is_reverted_and_replayed_to_the_same_digests() {
    chain_round_trip(4, 22, 13);
}

#[test]
fn a_chain_of_one_seat_starts_a_round_with_every_block() {
    chain_round_trip(1, 33, 8);
}

#[test]
fn twelve_seats_pay_the_tier_of_their_rank() {
    // Ranks 11 and 12 are in the second tier; the oracle of `step` reads the tier from the rank.
    let mut world = World::new(12, 3, 44);
    for _ in 0..13 {
        world.step(0, 1);
    }
    assert!(world.state.round().number() >= 2);
    let tiers: BTreeSet<u128> = world.blocks.iter().map(|b| b.header.reward).collect();
    assert!(
        tiers.contains(&TIERS[1]),
        "a validator of rank 11 or 12 produced"
    );
}

#[test]
fn a_block_applied_twice_to_equal_states_gives_one_digest() {
    let mut world = World::new(3, 4, 55);
    for _ in 0..4 {
        world.step(0, 2);
    }
    let (block, _) = world.next_block(1, 3);
    let mut one = world.state.clone();
    let mut two = world.state.clone();
    world.apply(&mut one, &block).expect("first");
    world.apply(&mut two, &block).expect("second");
    assert_eq!(one, two);
    assert_eq!(csd2(&one).expect("digest"), csd2(&two).expect("digest"));
    assert_ne!(
        csd2(&one).expect("digest"),
        csd2(&world.state).expect("digest"),
        "the block changed the state"
    );
    // The same block again is above the tip no longer.
    let again = world.apply(&mut one, &block);
    assert_eq!(
        again.map_err(|e| e.refusal()),
        Err(Some(Refusal::BadHeight))
    );
}

#[test]
fn a_refused_block_leaves_the_state_as_it_was() {
    let mut world = World::new(4, 4, 66);
    for _ in 0..3 {
        world.step(0, 2);
    }
    let before = world.state.clone();
    let digest = csd2(&before).expect("digest");
    let (good, _) = world.next_block(0, 2);
    let producer = Address::from_bytes(good.header.producer);
    let other = *world
        .state
        .round()
        .seated()
        .iter()
        .find(|a| **a != producer)
        .expect("another seat");

    let refuse = |world: &World, block: &Stored| {
        let mut state = world.state.clone();
        let result = world.apply(&mut state, block);
        assert_eq!(state, before, "a refused block changes nothing");
        assert_eq!(csd2(&state).expect("digest"), digest);
        assert_eq!(state.journal().len(), before.journal().len());
        result
    };
    let refused = |result: Result<heartwood_state::machine::Applied, ApplyError<TxError>>| {
        result.expect_err("refused").refusal()
    };

    // Well-formed blocks, built by the assembler, that come at the wrong height, in a slot that
    // is not the next one, or from a seat that is not scheduled.
    let height = good.header.height;
    let time = good.header.timestamp;
    let wrong_height = world.assemble(height + 1, time, producer, Vec::new());
    assert_eq!(
        refused(refuse(&world, &wrong_height)),
        Some(Refusal::BadHeight)
    );
    let parent_time = before.tip().timestamp;
    let wrong_slot = world.assemble(height, parent_time - parent_time % 8, producer, Vec::new());
    assert_eq!(refused(refuse(&world, &wrong_slot)), Some(Refusal::BadSlot));
    let wrong_producer = world.assemble(height, time, other, Vec::new());
    assert_eq!(
        refused(refuse(&world, &wrong_producer)),
        Some(Refusal::WrongProducer)
    );
}

#[test]
fn a_transaction_that_is_refused_takes_the_block_back_with_it() {
    let mut world = World::new(3, 4, 77);
    for _ in 0..3 {
        world.step(0, 2);
    }
    let before = world.state.clone();
    let height = before.height() + 1;
    let sender = world.validators[0].address;
    let nonce = world.next_nonce(&sender, &[]);
    let recipient = world.others[1].address;
    let outputs = [(recipient, Amount::new(1_000_003))];
    // The first transaction is right; the second repeats its nonce, so the second is refused.
    let first = world.signed(height, &world.validators[0], nonce, 0, &|b| {
        b.transfer(&outputs).expect("tx")
    });
    let second = world.signed(height, &world.validators[0], nonce, 0, &|b| {
        b.transfer(&outputs).expect("tx")
    });
    let slot = u64::from(before.tip().timestamp / 8) + 1;
    let producer = *before.round().scheduled(slot).expect("order");
    let block = world.assemble(
        height,
        u32::try_from(slot * 8).expect("time"),
        producer,
        vec![first.clone(), second],
    );
    let mut state = before.clone();
    match world.apply(&mut state, &block) {
        Err(ApplyError::Transaction { index, error }) => {
            assert_eq!(index, 1);
            assert_eq!(error.code(), Some("bad_nonce"));
        }
        other => panic!(
            "expected a refused transaction, got {:?}",
            other.map(|_| ())
        ),
    }
    assert_eq!(state, before, "the first transaction was taken back");
    state.check().expect("consistent");
    // With the refused transaction left out the block is accepted.
    let block = world.assemble(
        height,
        u32::try_from(slot * 8).expect("time"),
        producer,
        vec![first],
    );
    world.apply(&mut state, &block).expect("the block");
}

#[test]
fn a_pending_consensus_key_is_enacted_at_the_round_start_and_the_revert_brings_it_back() {
    let mut world = World::new(3, 2, 88);
    world.step(0, 0); // height 2
    let height = 3;
    // A validator that is not the producer of height 3 updates its consensus key in height 3...
    let slot = u64::from(world.state.tip().timestamp / 8) + 1;
    let producer = *world.state.round().scheduled(slot).expect("order");
    let index = world
        .validators
        .iter()
        .position(|v| v.address != producer)
        .expect("another validator");
    let updater_address = world.validators[index].address;
    let fresh = AnySecretKey::MlDsa65(MlDsaSeed::generate().expect("a seed"));
    let nonce = world.next_nonce(&updater_address, &[]);
    let proven = Builder::new(
        updater_address,
        nonce,
        Amount::ZERO,
        &world.scope,
        &world.rules,
    )
    .prove(KeyRole::Consensus, &fresh)
    .expect("a proof");
    let update = world.signed(height, &world.validators[index], nonce, 0, &|b| {
        b.validator_update(KeyRole::Consensus, proven.clone())
            .expect("an update")
    });
    let block = world.assemble(
        height,
        u32::try_from(slot * 8).expect("time"),
        producer,
        vec![update],
    );
    let before_update = world.state.clone();
    let mut state = world.state.clone();
    let applied = world.apply(&mut state, &block).expect("the update");
    // Height 3 ends round 1: by height the block reports the round its end started, and no key
    // table (key tables are kept per round by slot only).
    assert_eq!(applied.round_started.as_ref().map(|r| r.number()), Some(2));
    assert!(applied.round_keys.is_none());
    world.state = state.clone();
    world.blocks.push(block);
    // ...which round 1 (heights 1 to 3) hands to round 2 at its start, after height 3.
    let at_round = enactment_round(3, 3).expect("a round");
    assert_eq!(
        at_round, 3,
        "the update is in the last block of a round: enacted at round 3"
    );
    let record = |state: &State| {
        state
            .ledger()
            .validators()
            .get(&updater_address)
            .cloned()
            .expect("record")
    };
    let pending = record(&state);
    assert_eq!(
        pending.keys.pending_consensus.as_ref().map(|(_, r)| *r),
        Some(3)
    );
    let old_key = pending.keys.consensus.key.clone();
    state.check().expect("consistent");

    // Two more rounds' worth of blocks: the key is enacted at the start of round 3.
    let mut chain = vec![state.clone()];
    while state.round().number() < 3 {
        world.state = state.clone();
        world.step(0, 0);
        state = world.state.clone();
        chain.push(state.clone());
    }
    let enacted = record(&state);
    assert!(enacted.keys.pending_consensus.is_none());
    assert_ne!(enacted.keys.consensus.key, old_key);
    assert_eq!(public_key_of(&fresh), enacted.keys.consensus.key);
    state.check().expect("consistent after the enactment");

    // The revert of the block that ended round 2 brings the pending key back.
    let before_enactment = chain[chain.len() - 2].clone();
    state.revert_last_block().expect("a revert");
    assert_eq!(state, before_enactment);
    assert!(record(&state).keys.pending_consensus.is_some());
    assert_eq!(record(&state).keys.consensus.key, old_key);
    state.check().expect("consistent");
    // And back to before the update, as if it had never been.
    while state.height() > 2 {
        state.revert_last_block().expect("a revert");
    }
    assert_eq!(state, before_update);
}

#[test]
fn revert_and_apply_refuse_what_the_state_cannot_do() {
    // Before the genesis block there is nothing to revert and no block to apply.
    let mut empty = State::new();
    assert_eq!(empty.revert_last_block(), Err(RevertError::NothingToRevert));
    let mut world = World::new(3, 2, 99);
    let (block, _) = world.next_block(0, 0);
    let mut state = State::new();
    assert!(matches!(
        world.apply(&mut state, &block),
        Err(ApplyError::State(StateError::Invariant(_)))
    ));
    // A state read back from its records has no undo records in memory.
    for _ in 0..3 {
        world.step(0, 1);
    }
    let mut imported = import_records(
        &export_records(&world.state).expect("export"),
        &StoreForms::tally(None),
    )
    .expect("import");
    assert_eq!(imported, world.state);
    assert_eq!(
        imported.revert_last_block(),
        Err(RevertError::NotInMemory { height: 4 })
    );
    assert_eq!(imported, world.state, "a refused revert changes nothing");
    // It applies the next block like the original.
    let (next, _) = world.next_block(0, 2);
    let mut original = world.state.clone();
    world.apply(&mut original, &next).expect("original");
    world.apply(&mut imported, &next).expect("imported");
    assert_eq!(original, imported);
}

#[test]
fn a_block_of_every_kind_of_transaction_applies_and_reverts() {
    let mut world = World::new(3, 4, 123);
    world.step(0, 1);
    // A transfer, a burn, a name registration and a vote, in one block.
    world.force_kinds = vec![9, 7, 5, 0];
    let before = world.state.clone();
    let digest_before = csd2(&before).expect("digest");
    let (block, burns) = world.next_block(0, 4);
    assert!(burns >= BURN_MINIMUM);
    let kinds: Vec<_> = block
        .transactions
        .iter()
        .map(|t| t.unsigned().operation.kind())
        .collect();
    assert_eq!(kinds.len(), 4);
    let mut state = before.clone();
    let applied = world.apply(&mut state, &block).expect("the block");
    state.check().expect("consistent");
    assert_ne!(csd2(&state).expect("digest"), digest_before);
    assert!(applied.economics.burned_fees.units() > 0);
    let names = state
        .ledger()
        .accounts()
        .iter()
        .filter(|(_, a)| a.name().is_some())
        .count();
    assert_eq!(names, 3 + 1, "the validators' names and the one registered");
    let voters = state
        .ledger()
        .accounts()
        .iter()
        .filter(|(_, a)| a.vote().is_some())
        .count();
    assert_eq!(voters, 1);
    state.revert_last_block().expect("a revert");
    assert_eq!(state, before);
    assert_eq!(csd2(&state).expect("digest"), digest_before);
}
