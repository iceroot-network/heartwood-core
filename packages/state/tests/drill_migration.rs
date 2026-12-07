//! The migration drill, state half (feature `migration-drill`; the file is empty without it).
//!
//! A scripted chain is built with the production builders (valid signatures, the real handlers):
//! a genesis block of three validators and two funded accounts, then blocks of name registrations
//! and transfers. Its milestones add two entries after the first: a `drill.migration` entry at
//! height 7 (the one-shot migration of the name records runs in the block of height 7) and an entry
//! at height 13 that lists header version 2 instead of version 1. Every block header is written
//! by the production encoder in the version the milestone lists at its height.
//!
//! Checked: the migration runs once at its block and nowhere else and touches only the records
//! that exist then; the digest differs from a control chain of the same blocks under milestones
//! without the key in the names section alone and only from that block on; a revert across the
//! milestone restores every earlier state and digest exactly, and the blocks apply again to the
//! same digests; a replay from genesis gives the same digests at every height; a block whose
//! transaction is refused at the migration height leaves the state as it was and the migration
//! runs when the block is made properly; the header versions follow the milestones at the height
//! (a header of the other version, written by the same encoder, is refused by the decoder before
//! anything is read or hashed).
//!
//! Nothing is altered: no byte, signature or header field is changed to be refused. The headers of
//! the other version are legal headers of that version, built the same way as the chain's.

#![cfg(feature = "migration-drill")]
#![allow(
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing,
    clippy::too_many_arguments,
    clippy::too_many_lines
)]

use heartwood_crypto::blocks::{
    BlockError, BlockHeader, BlockId, EconomicResults, decode_header, economics_hash,
    encode_header, header_id,
};
use heartwood_crypto::transactions::builders::{Builder, assemble_genesis, genesis_issue};
use heartwood_crypto::transactions::types::Operation;
use heartwood_crypto::transactions::{
    MemberKey, Transaction, TxRules, UnsignedTransaction, public_key_of,
};
use heartwood_crypto::{Milestones, Params};
use heartwood_primitives::mldsa::{AfterAccept, CrossCheckPolicy, MlDsaSeed, Sampling, selftest};
use heartwood_primitives::{
    Address, Amount, AnySecretKey, ChainIdentity, Hrp, KeyRole, Name, SigningContext, SigningScope,
};
use heartwood_state::ApplyContext;
use heartwood_state::digest::{Csd2, csd2};
use heartwood_state::drill;
use heartwood_state::errors::ApplyError;
use heartwood_state::machine::{BlockInput, State};
use heartwood_state::persist::StoreForms;
use heartwood_state::persist::{export_records, import_records};
use heartwood_transactions::Handlers;
use heartwood_transactions::errors::TxError;
use heartwood_transactions::handlers::transaction::fee_floor;

const POLICY: CrossCheckPolicy = CrossCheckPolicy {
    transactions: Sampling { every: 0 },
    consensus_objects: AfterAccept,
};

const SEATS: u8 = 3;
/// The block that runs the migration, and the block from which header version 2 is listed. Both
/// open a round of three seats.
const MIGRATION_HEIGHT: u32 = 7;
const VERSION_HEIGHT: u32 = 13;
/// The last block of the scripted chain.
const LAST_HEIGHT: u32 = 19;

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
const DONATIONS: [(u8, u128); 2] = [(0x60, 500), (0x61, 250)];
const FEE_BASIS_POINTS: u128 = 9_000;
const BURN_MINIMUM: u128 = 20_000_000_000_000_000;
/// The names registered while the chain is built, and the height of the block each is in.
const NAMES_BEFORE: (&str, u32) = ("zqc", 3);
const NAMES_AFTER: (&str, u32) = ("zqd", 8);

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

/// The milestones: the first entry as the machine tests have it; then, when `drill`, the entry
/// that starts the migration and the entry that lists header version 2 in place of version 1.
fn milestones(drill: bool) -> Milestones {
    let donations: Vec<String> = DONATIONS
        .iter()
        .map(|(byte, bp)| {
            format!(
                "{{\"address\":\"{}\",\"basisPoints\":{bp}}}",
                Address::from_bytes([*byte; 32]).to_text(Hrp::Tice)
            )
        })
        .collect();
    let later = if drill {
        format!(
            r#", {{"height": {MIGRATION_HEIGHT}, "drill.migration": true}},
            {{"height": {VERSION_HEIGHT}, "block.headerVersions": [2]}}"#
        )
    } else {
        String::new()
    };
    let file = format!(
        r#"{{"milestones": [{{"height": 1, "activeValidators": {SEATS}, "blockTime": 8,
        "block.headerVersions": [1], "transaction.formats": [1], "feeBasisPoints": {FEE_BASIS_POINTS},
        "block.maxTransactions": 150, "block.maxPayload": 4194304,
        "block.maxTransactionBytes": 32768, "validator.revokeDelay": 5,
        "dynamicFees.minFee": "31250000000000", "dynamicFees.witnessAllowance": {{"ml-dsa-65": 3000}},
        "dynamicFees.addonBytes": {{"transfer": 85, "nameRegister": 4000000}}, "names.listVersion": 1,
        "burn.minimumAmount": "{BURN_MINIMUM}",
        "reward.tiers": ["{}", "{}", "{}", "{}", "{}"], "reward.secondary": "{SECONDARY}",
        "voteWeight.supplyThresholdBasisPoints": 500,
        "donations": [{}]}}{later}]}}"#,
        TIERS[0],
        TIERS[1],
        TIERS[2],
        TIERS[3],
        TIERS[4],
        donations.join(",")
    );
    Milestones::load(&file, Hrp::Tice).expect("the drill milestones")
}

/// A block as the state takes it, kept to be replayed.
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

struct World {
    milestones: Milestones,
    scope: SigningScope,
    rules: TxRules,
    validators: Vec<Actor>,
    others: Vec<Actor>,
    genesis_state: State,
    genesis_header: BlockHeader,
    genesis_transactions: Vec<Transaction<Operation>>,
    state: State,
    blocks: Vec<Stored>,
}

fn header_of(
    version: u8,
    height: u32,
    timestamp: u32,
    previous: [u8; 32],
    transactions: &[Transaction<Operation>],
    reward: u128,
    economics: [u8; 32],
    producer: [u8; 32],
) -> BlockHeader {
    BlockHeader {
        version,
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

impl World {
    /// Three validators and two funded accounts after the genesis block.
    fn new() -> World {
        selftest::run().expect("the verifier's self-test");
        let milestones = milestones(true);
        let mut validators: Vec<Actor> = (0..SEATS).map(|_| actor()).collect();
        validators.sort_by_key(|a| a.address);
        let others: Vec<Actor> = (0..2).map(|_| actor()).collect();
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
        let header = header_of(1, 1, 0, [0x33; 32], &transactions, 0, [0; 32], [0; 32]);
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
        state.check().expect("the genesis state is consistent");
        let mut rules = TxRules::default();
        rules.votes.min_entries = 1;
        rules.votes.max_basis_points = 10_000;
        World {
            milestones,
            scope: chain_scope(),
            rules,
            validators,
            others,
            genesis_state: state.clone(),
            genesis_header: header,
            genesis_transactions: transactions,
            state,
            blocks: Vec::new(),
        }
    }

    fn params_at(&self, height: u32) -> &Params {
        self.milestones.at(height)
    }

    /// The header version the production builder writes at `height`: the newest one the
    /// milestone lists there.
    fn version_at(&self, height: u32) -> u8 {
        *self
            .params_at(height)
            .header_versions
            .as_ref()
            .and_then(|list| list.last())
            .expect("a listed version")
    }

    fn signed(
        &self,
        height: u32,
        sender: &Actor,
        nonce: u64,
        build: &dyn Fn(&Builder<'_>) -> UnsignedTransaction<Operation>,
    ) -> Transaction<Operation> {
        let ctx = ApplyContext {
            height,
            params: self.params_at(height),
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
            if fee >= floor {
                return transaction;
            }
            fee = floor;
        }
        panic!("the fee did not settle");
    }

    fn nonce_of(&self, address: &Address) -> u64 {
        self.state
            .ledger()
            .account(address)
            .map_or(0, |a| a.nonce())
    }

    /// The transactions of the block of `height`: a name registration at the two scripted
    /// heights, a transfer now and then, nothing otherwise. `nonce_skew` is added to every nonce.
    fn script(&self, height: u32, nonce_skew: u64) -> Vec<Transaction<Operation>> {
        let sender = &self.others[0];
        let nonce = self.nonce_of(&sender.address) + 1 + nonce_skew;
        if height == NAMES_BEFORE.1 {
            return vec![self.signed(height, sender, nonce, &|b| {
                b.name_register(NAMES_BEFORE.0).expect("a name")
            })];
        }
        if height == NAMES_AFTER.1 {
            let second = &self.others[1];
            let nonce = self.nonce_of(&second.address) + 1 + nonce_skew;
            return vec![self.signed(height, second, nonce, &|b| {
                b.name_register(NAMES_AFTER.0).expect("a name")
            })];
        }
        if height.is_multiple_of(4) {
            let to = self.validators[0].address;
            let outputs = [(to, Amount::new(1_000_000 + u128::from(height)))];
            return vec![self.signed(height, sender, nonce, &|b| {
                b.transfer(&outputs).expect("a transfer")
            })];
        }
        Vec::new()
    }

    /// The block of the next height with `transactions`, written in the header version the
    /// milestone lists there.
    fn assemble(&self, transactions: Vec<Transaction<Operation>>) -> Stored {
        self.assemble_as(self.version_at(self.state.tip().height + 1), transactions)
    }

    /// The block of the next height with `transactions`, written in `version`: a legal header
    /// of that version, built whole by the same builder with the version as an argument.
    fn assemble_as(&self, version: u8, transactions: Vec<Transaction<Operation>>) -> Stored {
        let tip = *self.state.tip();
        let height = tip.height + 1;
        let slot = u64::from(tip.timestamp / 8) + 1;
        let timestamp = u32::try_from(slot * 8).expect("a timestamp");
        let producer = *self.state.round().scheduled(slot).expect("a forging order");
        let rank = self
            .state
            .round()
            .seated()
            .iter()
            .position(|a| *a == producer)
            .expect("seated")
            + 1;
        let produced = self
            .state
            .round()
            .produced()
            .get(&producer)
            .copied()
            .unwrap_or(0);
        let reward = if produced > 0 {
            SECONDARY
        } else {
            TIERS[if rank <= 10 { 0 } else { 1 }]
        };
        let fees: Vec<u128> = transactions.iter().map(|t| t.unsigned().fee).collect();
        let total_fee: u128 = fees.iter().sum();
        let burned_fees: u128 = fees.iter().map(|f| f * FEE_BASIS_POINTS / 10_000).sum();
        let donations: Vec<([u8; 32], u128)> = DONATIONS
            .iter()
            .map(|(byte, bp)| ([*byte; 32], reward * bp / 10_000))
            .collect();
        let donated: u128 = donations.iter().map(|(_, m)| m).sum();
        let payout = reward - donated + total_fee - burned_fees;
        let hash = economics_hash(&EconomicResults {
            burned_fees,
            donations,
            producer: *producer.as_bytes(),
            forger_payout: payout,
        })
        .expect("the hash");
        let header = header_of(
            version,
            height,
            timestamp,
            *tip.id.as_bytes(),
            &transactions,
            reward,
            hash,
            *producer.as_bytes(),
        );
        Stored {
            id: header_id(&header).expect("an id"),
            header,
            transactions,
        }
    }

    fn apply_to(
        &self,
        state: &mut State,
        milestones: &Milestones,
        block: &Stored,
    ) -> Result<(), ApplyError<TxError>> {
        state
            .apply_block(
                &Handlers,
                milestones.at(block.header.height),
                &self.scope,
                &POLICY,
                &block.input(),
            )
            .map(|_| ())
    }

    /// Build the whole scripted chain, checking the state after every block.
    fn build(&mut self) -> Vec<Csd2> {
        let mut digests = vec![csd2(&self.state).expect("a digest")];
        for height in 2..=LAST_HEIGHT {
            let block = self.assemble(self.script(height, 0));
            let mut state = self.state.clone();
            self.apply_to(&mut state, &self.milestones, &block)
                .unwrap_or_else(|error| panic!("height {height}: {error}"));
            self.state = state;
            self.state.check().expect("the state is consistent");
            self.blocks.push(block);
            digests.push(csd2(&self.state).expect("a digest"));
        }
        digests
    }

    /// The state after the genesis block, a copy.
    fn genesis(&self) -> State {
        self.genesis_state.clone()
    }
}

fn name(text: &str) -> Name {
    Name::new(text).expect("a name")
}

fn count_of(state: &State, text: &str) -> Option<u32> {
    state
        .ledger()
        .names()
        .get(&name(text))
        .map(|record| record.transfer_count)
}

/// The digest of the chain at `height` from a list that starts at height 1.
fn at(digests: &[Csd2], height: u32) -> &Csd2 {
    &digests[usize::try_from(height - 1).expect("an index")]
}

// ---- the tests --------------------------------------------------------------------------------

#[test]
fn the_migration_runs_once_at_its_block_and_touches_only_the_names_that_exist() {
    let mut world = World::new();
    let params = world.params_at(MIGRATION_HEIGHT).clone();
    assert!(drill::is_due(&params, MIGRATION_HEIGHT));
    // Not before, not after, and not at the later entry: the key is merged forward but started once.
    for height in (1..=LAST_HEIGHT).filter(|h| *h != MIGRATION_HEIGHT) {
        assert!(
            !drill::is_due(world.params_at(height), height),
            "height {height}"
        );
    }
    world.build();
    // Replay the chain block by block and read the counts around the migration.
    let mut state = world.genesis();
    let validator = "validatora";
    for block in &world.blocks {
        let height = block.header.height;
        world
            .apply_to(&mut state, &world.milestones, block)
            .expect("a block");
        let migrated = height >= MIGRATION_HEIGHT;
        assert_eq!(
            count_of(&state, validator),
            Some(u32::from(migrated)),
            "a name of the genesis block at height {height}"
        );
        if height >= NAMES_BEFORE.1 {
            assert_eq!(
                count_of(&state, NAMES_BEFORE.0),
                Some(u32::from(migrated)),
                "a name registered before the migration, at height {height}"
            );
        }
        if height >= NAMES_AFTER.1 {
            assert_eq!(
                count_of(&state, NAMES_AFTER.0),
                Some(0),
                "a name registered after the migration is not touched, at height {height}"
            );
        }
    }
    assert_eq!(count_of(&state, validator), Some(1), "once, not each round");
}

#[test]
fn the_digest_differs_from_a_chain_without_the_key_in_the_names_section_alone_from_its_block_on() {
    let mut world = World::new();
    let digests = world.build();
    let control = milestones(false);
    let mut state = world.genesis();
    for block in &world.blocks {
        let height = block.header.height;
        world
            .apply_to(&mut state, &control, block)
            .expect("the same block under milestones without the key");
        let (with, without) = (at(&digests, height), csd2(&state).expect("a digest"));
        let differing: Vec<usize> = (0..8)
            .filter(|i| with.section_hashes[*i] != without.section_hashes[*i])
            .collect();
        // The names section is the only one the migration changes; the block id of the control
        // chain is the drill chain's (the state does not read the header version).
        if height < MIGRATION_HEIGHT {
            assert!(differing.is_empty(), "height {height}: {differing:?}");
            assert_eq!(with, &without);
        } else {
            assert_eq!(differing, vec![7], "height {height}");
        }
    }
}

#[test]
fn a_revert_across_the_milestone_restores_every_earlier_state_and_digest_exactly() {
    let mut world = World::new();
    let digests = world.build();
    // The states seen on the way forward, from a replay.
    let mut states = vec![world.genesis()];
    let mut forward = world.genesis();
    for block in &world.blocks {
        world
            .apply_to(&mut forward, &world.milestones, block)
            .expect("a block");
        states.push(forward.clone());
    }
    let mut state = forward;
    assert_eq!(state.height(), LAST_HEIGHT);
    // Back to the genesis block, across the version milestone and the migration.
    for height in (2..=LAST_HEIGHT).rev() {
        let reverted = state.revert_last_block().expect("a revert");
        assert_eq!(reverted.height, height);
        let want = &states[usize::try_from(height - 2).expect("an index")];
        assert_eq!(&state, want, "after reverting height {height}");
        assert_eq!(&csd2(&state).expect("a digest"), at(&digests, height - 1));
        state.check().expect("consistent after the revert");
        if height == MIGRATION_HEIGHT {
            assert_eq!(
                count_of(&state, "validatora"),
                Some(0),
                "undone by the revert"
            );
        }
    }
    assert_eq!(state, world.genesis());
    // Forward again over the migration: the same digests, the migration once more.
    for block in &world.blocks {
        let height = block.header.height;
        world
            .apply_to(&mut state, &world.milestones, block)
            .expect("the block again");
        assert_eq!(&csd2(&state).expect("a digest"), at(&digests, height));
        if height == MIGRATION_HEIGHT {
            assert_eq!(count_of(&state, "validatora"), Some(1));
        }
    }
    assert_eq!(count_of(&state, "validatora"), Some(1));
}

#[test]
fn a_replay_from_genesis_gives_the_same_digests() {
    let mut world = World::new();
    let digests = world.build();
    // A second state built from the genesis block alone by the ordinary path, then the blocks.
    let genesis_scope = ceremony_scope();
    let block = BlockInput {
        header: &world.genesis_header,
        id: BlockId::from_bytes(GENESIS_ID),
        transactions: &world.genesis_transactions,
    };
    let ctx = ApplyContext {
        height: 1,
        params: world.milestones.at(1),
        scope: &genesis_scope,
        policy: &POLICY,
        slot: 0,
        finalized_height: None,
    };
    let mut replay = State::from_genesis(&Handlers, &ctx, &block).expect("the genesis block");
    assert_eq!(&csd2(&replay).expect("a digest"), at(&digests, 1));
    for stored in &world.blocks {
        let height = stored.header.height;
        world
            .apply_to(&mut replay, &world.milestones, stored)
            .expect("a block");
        assert_eq!(&csd2(&replay).expect("a digest"), at(&digests, height));
    }
    assert_eq!(replay, world.state);
    // The records a store keeps give the same state and digest after the migration.
    let records = export_records(&replay).expect("records");
    let restored =
        import_records(&records, &StoreForms::tally(None)).expect("a state from the records");
    assert_eq!(
        csd2(&restored).expect("a digest"),
        csd2(&replay).expect("a digest")
    );
    assert_eq!(count_of(&restored, "validatora"), Some(1));
}

#[test]
fn a_block_refused_at_the_migration_height_leaves_the_state_as_it_was_and_the_migration_with_it() {
    let mut world = World::new();
    for _ in 2..MIGRATION_HEIGHT {
        let block = world.assemble(world.script(world.state.height() + 1, 0));
        let mut state = world.state.clone();
        world
            .apply_to(&mut state, &world.milestones, &block)
            .expect("a block");
        world.state = state;
        world.blocks.push(block);
    }
    assert_eq!(world.state.height(), MIGRATION_HEIGHT - 1);
    let before = world.state.clone();
    let digest = csd2(&before).expect("a digest");
    // The block of the migration height with a transaction that the rules refuse in order: a
    // valid signature, a nonce that skips ahead. The migration ran first inside the block.
    let skewed = world.script(MIGRATION_HEIGHT, 5);
    let transactions = if skewed.is_empty() {
        let sender = &world.others[0];
        let nonce = world.nonce_of(&sender.address) + 6;
        let to = world.validators[0].address;
        let outputs = [(to, Amount::new(1))];
        vec![world.signed(MIGRATION_HEIGHT, sender, nonce, &|b| {
            b.transfer(&outputs).expect("a transfer")
        })]
    } else {
        skewed
    };
    let refused = world.assemble(transactions);
    let mut state = world.state.clone();
    let error = world
        .apply_to(&mut state, &world.milestones, &refused)
        .expect_err("a transaction out of order");
    assert!(matches!(error, ApplyError::Transaction { .. }), "{error}");
    assert_eq!(state, before, "the refused block changed nothing");
    assert_eq!(csd2(&state).expect("a digest"), digest);
    assert_eq!(count_of(&state, "validatora"), Some(0), "no migration kept");
    // The block made properly runs it, once.
    let proper = world.assemble(world.script(MIGRATION_HEIGHT, 0));
    world
        .apply_to(&mut state, &world.milestones, &proper)
        .expect("the block");
    assert_eq!(count_of(&state, "validatora"), Some(1));
    state.check().expect("consistent");
}

#[test]
fn the_header_versions_follow_the_milestones_at_the_height() {
    let mut world = World::new();
    world.build();
    let listed =
        |version: u8, height: u32| world.milestones.at(height).lists_header_version(version);
    for stored in &world.blocks {
        let header = &stored.header;
        let want = if header.height < VERSION_HEIGHT { 1 } else { 2 };
        assert_eq!(header.version, want, "the builder at {}", header.height);
        // The chain's own header, as the production encoder wrote it, reads back.
        let bytes = encode_header(header).expect("a header");
        assert_eq!(bytes.len(), if want == 1 { 249 } else { 253 });
        assert_eq!(
            &decode_header(&bytes, listed, false).expect("listed"),
            header
        );
        // A whole header of the other version at this height, built with the version as an
        // argument and written by the same encoder, is refused here before anything else is read.
        let other = header_of(
            3 - want,
            header.height,
            0,
            [0x33; 32],
            &[],
            0,
            [0; 32],
            [0; 32],
        );
        let other_bytes = encode_header(&other).expect("a legal header of the other version");
        assert_eq!(
            decode_header(&other_bytes, listed, false),
            Err(BlockError::HeaderVersionUnlisted),
            "version {} at height {}",
            other.version,
            header.height
        );
    }
    // The block after the tip, built whole by the block builder in the version the milestone
    // does not list there, is refused the same way.
    let next = world.state.tip().height + 1;
    let wrong = 3 - world.version_at(next);
    let block = world.assemble_as(wrong, world.script(next, 0));
    assert_eq!(block.header.version, wrong);
    assert_eq!(
        decode_header(
            &encode_header(&block.header).expect("a header"),
            listed,
            false
        ),
        Err(BlockError::HeaderVersionUnlisted)
    );
    // The two heights next to the activation, explicitly.
    let at_height = |version: u8, height: u32| {
        let header = header_of(version, height, 0, [0x33; 32], &[], 0, [0; 32], [0; 32]);
        decode_header(&encode_header(&header).expect("a header"), listed, false).map(|h| h.version)
    };
    assert_eq!(at_height(1, VERSION_HEIGHT - 1), Ok(1));
    assert_eq!(
        at_height(2, VERSION_HEIGHT - 1),
        Err(BlockError::HeaderVersionUnlisted)
    );
    assert_eq!(at_height(2, VERSION_HEIGHT), Ok(2));
    assert_eq!(
        at_height(1, VERSION_HEIGHT),
        Err(BlockError::HeaderVersionUnlisted)
    );
    assert_eq!(
        at_height(1, u32::MAX),
        Err(BlockError::HeaderVersionUnlisted)
    );
}
