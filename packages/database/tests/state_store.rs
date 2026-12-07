//! P-ID13 through the store: the state rebuilt from the stored records equals the state in
//! memory at every height, going forward, going back and going forward again, and across a
//! restart at every height.
//!
//! A small chain is built with the production builders and the real handlers (a genesis block of
//! registered validators and funded accounts, then blocks of transfers, burns, name registrations
//! and votes, all signed with valid signatures, in slots that are sometimes skipped). Each block's
//! effect on the records is written to the store the way the processor will write it: the records
//! that changed between two exports of the state, the balance rows of the changed accounts, the
//! round and the missed slots. After each step the store is closed and opened again, its records
//! are read back, imported with the state crate's checks (indexes, conservation, digest) and
//! compared with the state in memory and with a fresh export, byte for byte.
//!
//! The setup follows the state crate's `id2m2_machine` test. No signature is altered, nothing is
//! crafted: every block is one the rules accept.

#![allow(
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing,
    clippy::too_many_lines
)]

mod common;

use heartwood_state::persist::StoreForms;
use std::collections::{BTreeMap, BTreeSet};

use common::Scratch;
use heartwood_crypto::blocks::{BlockHeader, BlockId, EconomicResults, economics_hash, header_id};
use heartwood_crypto::transactions::builders::{Builder, assemble_genesis, genesis_issue};
use heartwood_crypto::transactions::types::Operation;
use heartwood_crypto::transactions::{
    MemberKey, Transaction, TxRules, UnsignedTransaction, public_key_of,
};
use heartwood_crypto::{Milestones, Params};
use heartwood_database::{
    BalanceRow, ChainRead, ChainRow, ChainWrite, Database, MissedRow, RecordWrite, RoundRow,
    StateWrite, StoredBlock, StoredState, TransactionRow, UndoRow,
};
use heartwood_primitives::mldsa::{AfterAccept, CrossCheckPolicy, MlDsaSeed, Sampling, selftest};
use heartwood_primitives::{
    Address, Amount, AnySecretKey, ChainIdentity, Hrp, KeyId, KeyRole, SigningContext, SigningScope,
};
use heartwood_state::ApplyContext;
use heartwood_state::machine::{Applied, BlockInput, State};
use heartwood_state::persist::{StateRecords, decode_name_record, export_records, import_records};
use heartwood_transactions::Handlers;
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
const DONATIONS: [(u8, u128); 2] = [(0x60, 500), (0x61, 250)];
const FEE_BASIS_POINTS: u128 = 9_000;
const BURN_MINIMUM: u128 = 20_000_000_000_000_000;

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

    /// The block as the store keeps it. The witness is the zero witness of the genesis block: the
    /// store keeps the bytes whole and the state does not read them.
    fn row(&self) -> StoredBlock {
        let h = &self.header;
        StoredBlock {
            block: heartwood_database::BlockRow {
                height: h.height,
                id: *self.id.as_bytes(),
                version: h.version,
                timestamp: h.timestamp,
                previous_block: h.previous_block,
                number_of_transactions: h.number_of_transactions,
                total_fee: h.total_fee,
                reward: h.reward,
                payload_length: h.payload_length,
                payload_root: h.payload_root,
                witness_root: h.witness_root,
                economics_hash: h.economics_hash,
                producer: h.producer,
                max_height_previously_forged: h.max_height_previously_forged,
                max_height_prevoted: h.max_height_prevoted,
                validator_set_hash: h.validator_set_hash,
                witness: vec![0, 0, 0],
            },
            transactions: (0u32..)
                .zip(&self.transactions)
                .map(|(sequence, transaction)| {
                    let (group, type_id) = transaction.unsigned().operation.type_pair();
                    TransactionRow {
                        id: transaction.id().0,
                        block_height: h.height,
                        sequence,
                        sender: transaction.unsigned().sender,
                        type_group: group,
                        type_id,
                        fee: transaction.unsigned().fee,
                        bytes: transaction.bytes().to_vec(),
                    }
                })
                .collect(),
        }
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

fn scope(context: SigningContext, genesis_hash: [u8; 32]) -> SigningScope {
    SigningScope {
        chain: ChainIdentity {
            chain_id: 27_668,
            genesis_hash,
            hrp: Hrp::Tice,
        },
        context,
    }
}

/// A chain being built: the rules' view of it, and the actors who sign.
struct Chain {
    milestones: Milestones,
    scope: SigningScope,
    rules: TxRules,
    validators: Vec<Actor>,
    others: Vec<Actor>,
    state: State,
    genesis: Stored,
    rng: Rng,
    names_made: u64,
    named: BTreeSet<Address>,
}

impl Chain {
    fn new(seats: u8, others: usize, seed: u64) -> Chain {
        selftest::run().expect("the verifier's self-test");
        let milestones = milestones(seats);
        let mut validators: Vec<Actor> = (0..seats).map(|_| actor()).collect();
        validators.sort_by_key(|a| a.address);
        let others: Vec<Actor> = (0..others).map(|_| actor()).collect();
        let genesis_scope = scope(SigningContext::Ceremony([0x33; 32]), [0; 32]);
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
        let genesis = Stored {
            header,
            id: BlockId::from_bytes(GENESIS_ID),
            transactions,
        };
        let ctx = ApplyContext {
            height: 1,
            params: milestones.at(1),
            scope: &genesis_scope,
            policy: &POLICY,
            slot: 0,
            finalized_height: None,
        };
        let state =
            State::from_genesis(&Handlers, &ctx, &genesis.input()).expect("the genesis block");
        state.check().expect("the genesis state is consistent");
        let named: BTreeSet<Address> = validators.iter().map(|v| v.address).collect();
        let mut rules = TxRules::default();
        rules.votes.min_entries = 1;
        rules.votes.max_basis_points = 10_000;
        Chain {
            milestones,
            scope: scope(SigningContext::Chain, GENESIS_ID),
            rules,
            validators,
            others,
            state,
            genesis,
            rng: Rng::new(seed),
            names_made: 0,
            named,
        }
    }

    fn params(&self) -> &Params {
        self.milestones.at(2)
    }

    fn signed(
        &self,
        height: u32,
        sender: &Actor,
        build: &dyn Fn(&Builder<'_>) -> UnsignedTransaction<Operation>,
    ) -> Transaction<Operation> {
        let nonce = self
            .state
            .ledger()
            .account(&sender.address)
            .map_or(0, |a| a.nonce())
            + 1;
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
            if fee >= floor {
                return transaction;
            }
            fee = floor;
        }
        panic!("the fee did not settle");
    }

    /// One transaction per distinct sender, of a random kind the sender can make.
    fn transactions(&mut self, height: u32, count: usize) -> Vec<Transaction<Operation>> {
        let everyone = self.validators.len() + self.others.len();
        let mut used = BTreeSet::new();
        let mut out = Vec::new();
        while out.len() < count && used.len() < everyone {
            let pick = self.rng.index(everyone);
            if !used.insert(pick) {
                continue;
            }
            let kind = self.rng.below(10);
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
            let sender_is_other = pick >= self.validators.len();
            let sender = if sender_is_other {
                &self.others[pick - self.validators.len()]
            } else {
                &self.validators[pick]
            };
            let unnamed = sender_is_other && !self.named.contains(&sender.address);
            let transaction = match kind {
                5 | 6 => self.signed(height, sender, &|b| {
                    b.burn(Amount::new(BURN_MINIMUM + 1)).expect("a burn")
                }),
                7 if unnamed => {
                    self.names_made += 1;
                    let mut text = String::from("zq");
                    let mut n = self.names_made;
                    while n > 0 {
                        text.push(char::from(b"bcdfgh"[(n % 6) as usize]));
                        n /= 6;
                    }
                    self.named.insert(sender.address);
                    self.signed(height, sender, &|b| b.name_register(&text).expect("a name"))
                }
                8 | 9 if sender_is_other => {
                    let current = self
                        .state
                        .ledger()
                        .account(&sender.address)
                        .and_then(|a| a.vote())
                        .and_then(|entries| entries.first())
                        .map(|entry| entry.validator.as_str().to_owned());
                    let names: Vec<String> = self
                        .state
                        .ledger()
                        .validators()
                        .iter()
                        .map(|v| v.name.as_str().to_owned())
                        .filter(|name| Some(name) != current.as_ref())
                        .collect();
                    let voted = names[self.rng.index(names.len())].clone();
                    self.signed(height, sender, &|b| {
                        b.vote(&[(voted.as_str(), 10_000)]).expect("a vote")
                    })
                }
                _ => {
                    let outputs = [(recipient, Amount::new(moved))];
                    self.signed(height, sender, &|b| {
                        b.transfer(&outputs).expect("a transfer")
                    })
                }
            };
            out.push(transaction);
        }
        out
    }

    /// The block the rules say the producer of the next slot makes, `skip` slots after the next
    /// one, with `count` transactions.
    fn next_block(&mut self, skip: u64, count: usize) -> Stored {
        let tip = *self.state.tip();
        let height = tip.height + 1;
        let slot = u64::from(tip.timestamp / 8) + 1 + skip;
        let timestamp = u32::try_from(slot * 8 + self.rng.below(8)).expect("a timestamp");
        let producer = *self.state.round().scheduled(slot).expect("a forging order");
        let transactions = self.transactions(height, count);
        let round = self.state.round();
        let rank = round
            .seated()
            .iter()
            .position(|a| *a == producer)
            .expect("seated")
            + 1;
        let produced = round.produced().get(&producer).copied().unwrap_or(0);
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
        let hash = economics_hash(&EconomicResults {
            burned_fees,
            donations,
            producer: *producer.as_bytes(),
            forger_payout: reward - donated + total_fee - burned_fees,
        })
        .expect("the hash");
        let header = header_of(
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

    fn apply(&self, state: &mut State, block: &Stored) -> Applied {
        state
            .apply_block(
                &Handlers,
                self.milestones.at(block.header.height),
                &self.scope,
                &POLICY,
                &block.input(),
            )
            .unwrap_or_else(|error| panic!("height {}: {error}", block.header.height))
    }
}

// ---- the store beside the chain ---------------------------------------------------------------

/// The records that differ between two exports, as the writes of a block.
fn changed<K: Ord + Clone>(
    before: &[(K, Vec<u8>)],
    after: &[(K, Vec<u8>)],
) -> Vec<(K, Option<Vec<u8>>)> {
    let before: BTreeMap<&K, &Vec<u8>> = before.iter().map(|(k, v)| (k, v)).collect();
    let after: BTreeMap<&K, &Vec<u8>> = after.iter().map(|(k, v)| (k, v)).collect();
    let mut out = Vec::new();
    for (key, record) in &after {
        if before.get(key) != Some(record) {
            out.push(((*key).clone(), Some((*record).clone())));
        }
    }
    for key in before.keys() {
        if !after.contains_key(*key) {
            out.push(((*key).clone(), None));
        }
    }
    out
}

fn writes32<K: Ord + Clone>(
    changes: Vec<(K, Option<Vec<u8>>)>,
    bytes: impl Fn(&K) -> [u8; 32],
) -> Vec<RecordWrite<[u8; 32]>> {
    changes
        .into_iter()
        .map(|(key, record)| RecordWrite {
            key: bytes(&key),
            record,
        })
        .collect()
}

/// What `after` changed in the store's tables since `before`.
fn state_write(before: &StateRecords, after: &StateRecords, state: &State) -> StateWrite {
    let accounts = changed(&before.accounts, &after.accounts);
    let mut balances = Vec::new();
    for (address, record) in &accounts {
        if record.is_some() {
            let account = state.ledger().account(address).expect("a stored account");
            for (asset, amount) in account.balances() {
                if amount.units() > 0 {
                    balances.push(BalanceRow {
                        address: *address.as_bytes(),
                        asset_id: *asset.as_bytes(),
                        amount: amount.units(),
                    });
                }
            }
        }
    }
    let names = changed(&before.names, &after.names);
    let name_holders = names
        .iter()
        .map(|(_, record)| {
            record.as_ref().map_or([0; 32], |bytes| {
                *decode_name_record(bytes)
                    .expect("a name record")
                    .holder
                    .as_bytes()
            })
        })
        .collect();
    StateWrite {
        accounts: writes32(accounts, |a| *a.as_bytes()),
        balances,
        validators: writes32(changed(&before.validators, &after.validators), |a| {
            *a.as_bytes()
        }),
        key_index: writes32(changed(&before.key_index, &after.key_index), |k| k.0),
        names: names
            .into_iter()
            .map(|(key, record)| RecordWrite { key, record })
            .collect(),
        name_holders,
        assets: Vec::new(),
        asset_layer: None,
        escrow: Vec::new(),
        supply: (before.supply != after.supply).then(|| after.supply.clone()),
        round: (before.round != after.round).then(|| (state.round().number(), after.round.clone())),
        chain: Some(ChainRow {
            height: state.tip().height,
            block_id: *state.tip().id.as_bytes(),
            record: after.chain.clone(),
        }),
    }
}

fn records_of(stored: StoredState) -> StateRecords {
    StateRecords {
        accounts: stored
            .accounts
            .into_iter()
            .map(|(key, record)| (Address::from_bytes(key), record))
            .collect(),
        validators: stored
            .validators
            .into_iter()
            .map(|(key, record)| (Address::from_bytes(key), record))
            .collect(),
        key_index: stored
            .key_index
            .into_iter()
            .map(|(key, record)| (KeyId(key), record))
            .collect(),
        names: stored.names,
        supply: stored.supply,
        round: stored.round,
        chain: stored.chain,
    }
}

struct Mirror {
    scratch: Scratch,
    database: Option<Database>,
    /// The records the store holds, as the last export of the state.
    stored: StateRecords,
    /// The forging order of each round that has started.
    orders: BTreeMap<u32, Vec<[u8; 32]>>,
    /// The missed slots recorded, in the order they were written.
    missed: Vec<MissedRow>,
}

impl Mirror {
    fn new(name: &str) -> Mirror {
        let scratch = Scratch::new(name);
        let database = Some(scratch.open());
        Mirror {
            scratch,
            database,
            stored: StateRecords::default(),
            orders: BTreeMap::new(),
            missed: Vec::new(),
        }
    }

    fn database(&mut self) -> &mut Database {
        self.database.as_mut().expect("open")
    }

    /// Write one block and the records it changed, in one chunk with one savepoint.
    fn write_block(&mut self, block: &Stored, state: &State, applied: Option<&Applied>) {
        let after = export_records(state).expect("export");
        let write = state_write(&self.stored, &after, state);
        let round = state.round().number();
        let order: Vec<[u8; 32]> = state
            .round()
            .order()
            .iter()
            .map(|a| *a.as_bytes())
            .collect();
        let new_round = !self.orders.contains_key(&round);
        let missed: Vec<MissedRow> = applied
            .map(|applied| {
                applied
                    .missed
                    .iter()
                    .map(|slot| MissedRow {
                        timestamp: slot.start_time,
                        height: block.header.height,
                        validator: *slot.account.as_bytes(),
                    })
                    .collect()
            })
            .unwrap_or_default();
        let mut chunk = self.database().begin().expect("a chunk");
        {
            let mut savepoint = chunk.savepoint().expect("a savepoint");
            savepoint.put_block(&block.row()).expect("the block");
            if new_round {
                savepoint
                    .put_round(&RoundRow {
                        round,
                        validators: order.clone(),
                    })
                    .expect("the round");
            }
            savepoint.put_missed(&missed).expect("the missed slots");
            savepoint.put_state(&write).expect("the state");
            if block.header.height > 1 {
                savepoint
                    .put_undo(&UndoRow {
                        height: block.header.height,
                        record: block.id.as_bytes().to_vec(),
                    })
                    .expect("the undo record");
            }
            savepoint.commit().expect("the block's savepoint");
        }
        chunk.commit().expect("the chunk");
        self.orders.insert(round, order);
        self.missed.extend(missed);
        self.stored = after;
    }

    /// Take the blocks above `height` out of the store and write the records of the state the
    /// chain is in again.
    fn write_revert(&mut self, height: u32, state: &State) {
        let after = export_records(state).expect("export");
        let write = state_write(&self.stored, &after, state);
        let mut chunk = self.database().begin().expect("a chunk");
        chunk.delete_blocks_above(height).expect("the rollback");
        chunk.put_state(&write).expect("the state");
        chunk.commit().expect("the chunk");
        self.missed.retain(|row| row.height <= height);
        let round = state.round().number();
        self.orders.retain(|number, _| *number <= round);
        self.stored = after;
    }

    /// Close the store and open it again: a restart.
    fn restart(&mut self) {
        drop(self.database.take());
        self.database = Some(self.scratch.open());
    }

    /// The state rebuilt from the stored records equals `state`, and so do the other tables.
    fn check(&mut self, state: &State, blocks: &[Stored]) {
        self.restart();
        let height = state.tip().height;
        let database = self.database();
        let records = records_of(database.state_records().expect("the records"));
        let rebuilt = import_records(&records, &StoreForms::tally(None))
            .unwrap_or_else(|error| panic!("height {height}: the stored records: {error}"));
        assert_eq!(&rebuilt, state, "height {height}: P-ID13");
        assert_eq!(
            records,
            export_records(state).expect("export"),
            "height {height}: the records are the state's, byte for byte"
        );
        assert_eq!(
            export_records(&rebuilt).expect("export"),
            records,
            "height {height}: the rebuilt state exports the same records"
        );
        // The chain.
        assert_eq!(database.tip_height().unwrap(), Some(height));
        let want: Vec<StoredBlock> = blocks[..usize::try_from(height).unwrap()]
            .iter()
            .map(Stored::row)
            .collect();
        assert_eq!(
            database.blocks(1, height, 400).unwrap(),
            want,
            "height {height}"
        );
        assert_eq!(
            database.undo_window().unwrap(),
            (height > 1).then_some((2, height)),
            "height {height}"
        );
        // Balances: the rows of the table are the balances of the accounts in the state.
        let reader = rusqlite::Connection::open_with_flags(
            self.scratch.settings().path,
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
        )
        .unwrap();
        let mut statement = reader
            .prepare("SELECT address, asset_id, amount FROM balances ORDER BY address, asset_id")
            .unwrap();
        let rows: Vec<(Vec<u8>, Vec<u8>, u128)> = statement
            .query_map([], |row| {
                Ok((
                    row.get::<_, Vec<u8>>(0)?,
                    row.get::<_, Vec<u8>>(1)?,
                    row.get::<_, Vec<u8>>(2)?,
                ))
            })
            .unwrap()
            .map(|row| {
                let (a, b, c) = row.unwrap();
                (a, b, u128::from_be_bytes(c.try_into().unwrap()))
            })
            .collect();
        let mut expected = Vec::new();
        for (address, account) in state.ledger().accounts().iter() {
            for (asset, amount) in account.balances() {
                if amount.units() > 0 {
                    expected.push((
                        address.as_bytes().to_vec(),
                        asset.as_bytes().to_vec(),
                        amount.units(),
                    ));
                }
            }
        }
        expected.sort();
        assert_eq!(rows, expected, "height {height}: the balances table");
        // The rounds and the missed slots.
        let database = self.database.as_ref().expect("open");
        for (number, order) in &self.orders {
            let stored = database.round(*number).unwrap().expect("a started round");
            assert_eq!(&stored.validators, order, "round {number}");
        }
        assert_eq!(database.round(state.round().number() + 1).unwrap(), None);
        let mut missed = self.missed.clone();
        missed.sort_by_key(|row| row.timestamp);
        assert_eq!(
            database.missed_blocks(0, 1_000).unwrap(),
            missed,
            "height {height}"
        );
        let report = database.integrity().unwrap();
        assert!(report.is_ok(), "height {height}: {:?}", report.problems);
    }
}

fn run(seats: u8, seed: u64, blocks: usize) {
    let mut chain = Chain::new(seats, 4, seed);
    let mut mirror = Mirror::new(&format!("p-id13-{seats}-{seed}"));
    // Forward from the genesis block, a block of the store per block of the chain. `states[i]`
    // is the state at height `i + 1`.
    let mut all = vec![chain.genesis.clone()];
    let mut states = vec![chain.state.clone()];
    mirror.write_block(&all[0], &chain.state, None);
    mirror.check(&chain.state, &all);
    for index in 0..blocks {
        // Every fourth slot is skipped, by one to three slots; blocks carry none to three
        // transactions: the same shape in every run.
        let skip = if index % 4 == 2 {
            1 + (index as u64 / 4) % 3
        } else {
            0
        };
        let block = chain.next_block(skip, index % 4);
        let mut state = chain.state.clone();
        let applied = chain.apply(&mut state, &block);
        chain.state = state;
        mirror.write_block(&block, &chain.state, Some(&applied));
        all.push(block);
        states.push(chain.state.clone());
        mirror.check(&chain.state, &all);
    }
    let tip = u32::try_from(states.len()).unwrap();
    // The chain carried the kinds of transaction that change the most records.
    let kinds: BTreeSet<_> = all
        .iter()
        .flat_map(|b| {
            b.transactions
                .iter()
                .map(|t| t.unsigned().operation.type_pair())
        })
        .collect();
    assert!(kinds.len() >= 4, "{kinds:?}");

    // Back, block by block, to the genesis block.
    for height in (2..=tip).rev() {
        chain.state.revert_last_block().expect("a revert");
        assert_eq!(chain.state, states[usize::try_from(height - 2).unwrap()]);
        mirror.write_revert(height - 1, &chain.state);
        mirror.check(&chain.state, &all);
    }
    // And forward again with the same blocks.
    for height in 2..=tip {
        let block = all[usize::try_from(height - 1).unwrap()].clone();
        let mut state = chain.state.clone();
        let applied = chain.apply(&mut state, &block);
        chain.state = state;
        assert_eq!(chain.state, states[usize::try_from(height - 1).unwrap()]);
        mirror.write_block(&block, &chain.state, Some(&applied));
        mirror.check(&chain.state, &all);
    }
}

#[test]
fn the_state_rebuilt_from_the_store_equals_the_state_at_every_height_of_three_seats() {
    run(3, 11, 9);
}

#[test]
fn the_state_rebuilt_from_the_store_equals_the_state_at_every_height_of_four_seats() {
    run(4, 29, 9);
}

#[test]
fn the_state_rebuilt_from_the_store_equals_the_state_at_every_height_of_a_longer_chain() {
    run(3, 77, 13);
}
