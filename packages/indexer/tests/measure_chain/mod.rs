//! A chain made from a script of the measurement corpus (`tests/measure/README.md`): the production
//! builders make every transaction and block, each signed with a real key, and the rules of the
//! state crate judge them. A script is plain data of valid operations; nothing here changes a byte
//! after it is built.

#![allow(dead_code, clippy::missing_panics_doc, clippy::too_many_lines)]

use std::collections::BTreeMap;
use std::path::Path;

use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use heartwood_blockchain::{
    BlockProcess, BlockProcessor, ChainRules, CommitObserver, IncomingBlock, PinnedGenesis,
    ProcessContext, Processed, state_from_genesis,
};
use heartwood_crypto::Milestones;
use heartwood_crypto::Network;
use heartwood_crypto::blocks::{
    BlockHeader, BlockWitness, BodyEntry, BuiltBlock, build_genesis_block, economics_hash,
    encode_block, header_id, summarise_body, validator_set_hash,
};
use heartwood_crypto::transactions::builders::{Builder, assemble_genesis, genesis_issue};
use heartwood_crypto::transactions::registry::OperationKind;
use heartwood_crypto::transactions::types::{Operation, ResignKind};
use heartwood_crypto::transactions::{MemberKey, Transaction, TxRules, public_key_of};
use heartwood_crypto::utils::fee_floor::addon_key;
use heartwood_indexer::reader::Reader;
use heartwood_indexer::routes::{Context, Request, respond};
use heartwood_indexer::{ChainPin, Health, Index, IndexerObserver, follower::Ingest};
use heartwood_kernel::{RoundScheme, SlotOrigin};
use heartwood_primitives::mldsa::{AfterAccept, CrossCheckPolicy, MlDsaSeed, Sampling, selftest};
use heartwood_primitives::signing::sign;
use heartwood_primitives::{
    Address, Amount, AnySecretKey, ChainIdentity, Hrp, KeyId, KeyRole, SigningContext,
    SigningScope, SigningTag, hex,
};
use heartwood_state::economics::{EconomicsRules, block_economics};
use heartwood_state::round_state::{RewardRules, RoundState, plan_round_with, reward_for};
use heartwood_state::slot_rounds::{RoundRules, reward_for_in};
use heartwood_state::{ApplyContext, State};
use heartwood_transactions::handlers::transaction::fee_floor;
use heartwood_transactions::pool_query::tx_rules;
use serde_json::{Value, json};

pub const HRP: Hrp = Hrp::Tice;
pub const CHAIN_ID: u64 = 27_668;
pub const CEREMONY: [u8; 32] = [0x33; 32];
pub const SUPPLY: u128 = 100_000_000_000_000_000_000_000_000;
pub const EPOCH: u64 = 1_767_225_600;
/// A clock far past every slot of a script.
pub const LATE: u32 = u32::MAX;

const POLICY: CrossCheckPolicy = CrossCheckPolicy {
    transactions: Sampling { every: 0 },
    consensus_objects: AfterAccept,
};

pub struct Actor {
    pub secret: AnySecretKey,
    pub address: Address,
}

fn actor() -> Actor {
    let secret = AnySecretKey::MlDsa65(MlDsaSeed::generate().expect("a seed"));
    Actor {
        address: Address::from_public_key(&public_key_of(&secret)),
        secret,
    }
}

pub fn scope(context: SigningContext, genesis_hash: [u8; 32]) -> SigningScope {
    SigningScope {
        chain: ChainIdentity {
            chain_id: CHAIN_ID,
            genesis_hash,
            hrp: HRP,
        },
        context,
    }
}

pub struct Rules {
    pub milestones: Milestones,
    pub genesis_scope: SigningScope,
    pub chain_scope: SigningScope,
}

impl ChainRules for Rules {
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

/// One operation of a script.
#[derive(Debug, Clone)]
pub enum Kind {
    Vote {
        who: String,
        entries: Vec<(String, u16)>,
    },
    Transfer {
        from: String,
        outputs: Vec<(String, u128)>,
    },
    Declare {
        validator: String,
        bp: u16,
        days: u8,
        payout: String,
    },
    Memo {
        validator: String,
    },
    Register {
        validator: String,
    },
    Resign {
        validator: String,
        kind: u8,
    },
}

#[derive(Debug, Clone)]
pub struct Event {
    pub at: i64,
    pub memo: String,
    pub kind: Kind,
}

#[derive(Debug, Clone)]
pub struct Script {
    pub name: String,
    pub seats: usize,
    pub block_time: i64,
    pub donations: Vec<([u8; 32], u16)>,
    pub accounts: BTreeMap<String, u128>,
    pub events: Vec<Event>,
    pub down: Vec<(String, i64, i64)>,
    pub end: i64,
    /// Whether the chain counts its rounds by slot from the genesis block.
    pub rounds_by_slot: bool,
    /// Whether the first milestone entry lifts the finality fields of the header, so that every
    /// block carries the validator-set hash of its round.
    pub fields_from: bool,
    /// The milestone entries after the first, as the milestone file writes them.
    pub later: Vec<Value>,
}

fn text(value: &Value, key: &str) -> String {
    value[key]
        .as_str()
        .unwrap_or_else(|| panic!("{key}"))
        .to_owned()
}

fn amount(value: &Value) -> u128 {
    value.as_str().expect("an amount").parse().expect("a u128")
}

fn int(value: &Value, key: &str) -> i64 {
    value[key].as_i64().unwrap_or_else(|| panic!("{key}"))
}

impl Script {
    /// The script of the line `{"script": ...}` of a corpus file.
    pub fn read(script: &Value) -> Script {
        let events = script["events"]
            .as_array()
            .expect("events")
            .iter()
            .map(|event| {
                let memo = event["memo"].as_str().unwrap_or("").to_owned();
                let kind = match event["kind"].as_str().expect("a kind") {
                    "vote" => Kind::Vote {
                        who: text(event, "who"),
                        entries: event["entries"]
                            .as_array()
                            .expect("entries")
                            .iter()
                            .map(|e| {
                                (
                                    e[0].as_str().expect("a label").to_owned(),
                                    u16::try_from(e[1].as_u64().expect("bp")).expect("bp"),
                                )
                            })
                            .collect(),
                    },
                    "transfer" => Kind::Transfer {
                        from: text(event, "from"),
                        outputs: event["outputs"]
                            .as_array()
                            .expect("outputs")
                            .iter()
                            .map(|o| (o[0].as_str().expect("a label").to_owned(), amount(&o[1])))
                            .collect(),
                    },
                    "declare" => Kind::Declare {
                        validator: text(event, "validator"),
                        bp: u16::try_from(int(event, "bp")).expect("bp"),
                        days: u8::try_from(int(event, "days")).expect("days"),
                        payout: text(event, "payout"),
                    },
                    "memo" => Kind::Memo {
                        validator: text(event, "validator"),
                    },
                    "register" => Kind::Register {
                        validator: text(event, "validator"),
                    },
                    "resign" => Kind::Resign {
                        validator: text(event, "validator"),
                        kind: u8::try_from(int(event, "resign_kind")).expect("kind"),
                    },
                    other => panic!("unknown event kind {other}"),
                };
                Event {
                    at: int(event, "at"),
                    memo,
                    kind,
                }
            })
            .collect();
        Script {
            name: text(script, "name"),
            seats: usize::try_from(int(script, "seats")).expect("seats"),
            block_time: int(script, "block_time"),
            donations: script["donations"]
                .as_array()
                .map(|list| {
                    list.iter()
                        .map(|d| {
                            (
                                hex::decode_array::<32>(d[0].as_str().expect("hex")).expect("32"),
                                u16::try_from(d[1].as_u64().expect("bp")).expect("bp"),
                            )
                        })
                        .collect()
                })
                .unwrap_or_default(),
            accounts: script["accounts"]
                .as_object()
                .expect("accounts")
                .iter()
                .map(|(label, value)| (label.clone(), amount(value)))
                .collect(),
            events,
            down: script["down"]
                .as_array()
                .expect("down")
                .iter()
                .map(|d| (text(d, "validator"), int(d, "from"), int(d, "to")))
                .collect(),
            end: int(script, "end"),
            rounds_by_slot: script["rounds_by_slot"].as_bool().unwrap_or(false),
            fields_from: script["fields_from"].as_bool().unwrap_or(false),
            later: script["later"].as_array().cloned().unwrap_or_default(),
        }
    }
}

/// `YYYY-MM-DDTHH:MM:SSZ` of seconds since 1970.
fn iso_text(seconds: u64) -> String {
    let days = i64::try_from(seconds / 86_400).expect("days");
    let rest = seconds % 86_400;
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        rest / 3_600,
        rest % 3_600 / 60,
        rest % 60
    )
}

pub fn epoch_text() -> String {
    iso_text(EPOCH)
}

fn whole(value: &Value, key: &str) -> u64 {
    value[key].as_u64().expect("a number")
}

/// The milestone file (one entry, from height 1) of the model configuration `config`.
fn milestone_text(config: &Value, script: &Script) -> String {
    let mut addon = serde_json::Map::new();
    for (pair, bytes) in config["addon_bytes"].as_object().expect("addon_bytes") {
        let (group, kind) = pair.split_once(',').expect("a pair");
        let operation =
            OperationKind::from_pair(group.parse().expect("group"), kind.parse().expect("kind"))
                .expect("an operation");
        if let Some(name) = addon_key(operation) {
            addon.insert(name.to_string(), bytes.clone());
        }
    }
    let donations: Vec<Value> = script
        .donations
        .iter()
        .map(|(address, bp)| {
            json!({ "address": Address::from_bytes(*address).to_text(HRP), "basisPoints": bp })
        })
        .collect();
    let entry = json!({
        "height": 1,
        "activeValidators": script.seats,
        "blockTime": script.block_time,
        "block.headerVersions": [1],
        "transaction.formats": [1],
        "feeBasisPoints": whole(config, "fee_basis_points"),
        "block.maxTransactions": whole(config, "max_transactions"),
        "block.maxPayload": whole(config, "max_payload"),
        "block.maxTransactionBytes": whole(config, "max_tx_bytes"),
        "validator.revokeDelay": 2 * script.seats,
        "names.listVersion": 1,
        "vote": {
            "minEntries": 1,
            "maxEntries": whole(config, "vote_max_entries"),
            "maxBasisPointsPerValidator": 10_000,
            "maxContentBytes": whole(config, "vote_max_content"),
        },
        "dynamicFees.minFee": config["min_fee"].clone(),
        "dynamicFees.witnessAllowance": {"ml-dsa-65": whole(config, "witness_allowance")},
        "dynamicFees.addonBytes": addon,
        "burn.minimumAmount": config["burn_minimum"].clone(),
        "reward.tiers": config["reward_tiers"].clone(),
        "reward.secondary": config["reward_secondary"].clone(),
        "voteWeight.supplyThresholdBasisPoints": whole(config, "supply_threshold_bp"),
        "multisig.maxKeys": whole(config, "multisig_max_keys"),
        "donations": donations,
    });
    let mut entry = entry;
    if script.rounds_by_slot {
        entry["finality.roundsBySlot"] = json!(true);
    }
    if script.fields_from {
        entry["finality.fieldsFrom"] = json!(true);
    }
    let mut entries = vec![entry];
    entries.extend(script.later.iter().cloned());
    json!({ "milestones": entries }).to_string()
}

fn validator_name(index: usize) -> String {
    let letter = |n: usize| char::from(b'a' + u8::try_from(n).expect("a small index"));
    format!("validator{}{}", letter(index / 26), letter(index % 26))
}

fn entry(transaction: &Transaction<Operation>) -> BodyEntry<'_> {
    BodyEntry {
        id: transaction.id().0,
        transaction: transaction.bytes(),
        witness: transaction.witness_bytes(),
    }
}

/// The network a script makes: its rules, its keys and its genesis block.
pub struct World {
    pub script: Script,
    pub rules: Rules,
    pub pinned: PinnedGenesis,
    pub genesis: BuiltBlock,
    pub tx_rules: TxRules,
    /// Every account by label; the validators are `v0`, `v1`, ...
    pub actors: BTreeMap<String, Actor>,
    consensus: BTreeMap<[u8; 32], AnySecretKey>,
    pub labels: BTreeMap<[u8; 32], String>,
}

impl World {
    /// The id of the consensus key of each validator, by address: the key its registration
    /// proved, which is the one in force for every round of the script.
    pub fn consensus_key_ids(&self) -> BTreeMap<[u8; 32], [u8; 32]> {
        (self.consensus.iter())
            .map(|(address, secret)| (*address, public_key_of(secret).key_id().0))
            .collect()
    }

    /// The world of `script`; `vectors` is the `vectors/id` directory (the model configuration
    /// comes from its genesis file of the tour chain).
    pub fn new(script: Script, vectors: &Path) -> World {
        selftest::run().expect("the verifier's self-test");
        let tour: Value = serde_json::from_str(
            &std::fs::read_to_string(vectors.join("genesis/tour.json")).expect("the tour file"),
        )
        .expect("JSON");
        let milestones_text = milestone_text(&tour["config"], &script);
        let milestones = Milestones::load(&milestones_text, HRP).expect("milestones");
        let extra = script
            .events
            .iter()
            .filter(|event| matches!(event.kind, Kind::Register { .. }))
            .count();
        let count = script.seats + extra;
        // validator addresses ascend with their number, so that equal weights rank in the order
        // v0, v1, ...
        let mut validators: Vec<(Actor, AnySecretKey)> = (0..count)
            .map(|_| {
                (
                    actor(),
                    AnySecretKey::MlDsa65(MlDsaSeed::generate().expect("a seed")),
                )
            })
            .collect();
        validators.sort_by_key(|(account, _)| account.address);
        let mut actors: BTreeMap<String, Actor> = BTreeMap::new();
        let mut consensus = BTreeMap::new();
        let mut labels = BTreeMap::new();
        for (index, (account, key)) in validators.into_iter().enumerate() {
            consensus.insert(*account.address.as_bytes(), key);
            labels.insert(*account.address.as_bytes(), format!("v{index}"));
            actors.insert(format!("v{index}"), account);
        }
        let mut world = World {
            rules: Rules {
                milestones,
                genesis_scope: scope(SigningContext::Ceremony(CEREMONY), [0; 32]),
                chain_scope: scope(SigningContext::Chain, [0; 32]),
            },
            pinned: PinnedGenesis {
                genesis_hash: [0; 32],
                ceremony_id: CEREMONY,
            },
            genesis: BuiltBlock {
                header: BlockHeader::genesis(CEREMONY, &summarise_body(&[]).expect("a summary")),
                id: header_id(&BlockHeader::genesis(
                    CEREMONY,
                    &summarise_body(&[]).expect("a summary"),
                ))
                .expect("an id"),
                bytes: Vec::new(),
            },
            tx_rules: tx_rules(
                Milestones::load(&milestones_text, HRP)
                    .expect("milestones")
                    .at(1),
            ),
            actors,
            consensus,
            labels,
            script,
        };
        world.make_genesis();
        world
    }

    /// The account of `label`, made when first named.
    pub fn account(&mut self, label: &str) -> &Actor {
        if !self.actors.contains_key(label) {
            let made = actor();
            self.labels
                .insert(*made.address.as_bytes(), label.to_owned());
            self.actors.insert(label.to_owned(), made);
        }
        &self.actors[label]
    }

    fn make_genesis(&mut self) {
        let genesis_rules = self.tx_rules.clone().for_genesis();
        let mut lines: BTreeMap<[u8; 32], u128> = BTreeMap::new();
        let accounts: Vec<(String, u128)> = self
            .script
            .accounts
            .iter()
            .map(|(label, balance)| (label.clone(), *balance))
            .collect();
        let mut total: u128 = 0;
        for (label, balance) in accounts {
            let address = *self.account(&label).address.as_bytes();
            *lines.entry(address).or_default() += balance;
            total += balance;
        }
        let treasury = *self.account("treasury").address.as_bytes();
        *lines.entry(treasury).or_default() += SUPPLY - total;
        let lines: Vec<(Address, Amount)> = lines
            .into_iter()
            .map(|(address, amount)| (Address::from_bytes(address), Amount::new(amount)))
            .collect();
        let issuance = assemble_genesis(
            &genesis_issue(&lines, &genesis_rules).expect("an issuance"),
            &genesis_rules,
        )
        .expect("assembled");
        let registrations: Vec<Transaction<Operation>> = (0..self.script.seats)
            .map(|index| {
                let label = format!("v{index}");
                self.registration(
                    &label,
                    &self.rules.genesis_scope,
                    &genesis_rules,
                    1,
                    Amount::ZERO,
                )
            })
            .collect();
        let all: Vec<&Transaction<Operation>> = std::iter::once(&issuance)
            .chain(registrations.iter())
            .collect();
        let entries: Vec<BodyEntry<'_>> = all.iter().map(|t| entry(t)).collect();
        let genesis = build_genesis_block(CEREMONY, &entries).expect("a genesis block");
        self.rules.chain_scope = scope(SigningContext::Chain, *genesis.id.as_bytes());
        self.pinned = PinnedGenesis {
            genesis_hash: *genesis.id.as_bytes(),
            ceremony_id: CEREMONY,
        };
        self.genesis = genesis;
    }

    fn registration(
        &self,
        label: &str,
        scope: &SigningScope,
        rules: &TxRules,
        nonce: u64,
        fee: Amount,
    ) -> Transaction<Operation> {
        let index: usize = label[1..].parse().expect("a validator label");
        let account = &self.actors[label];
        let consensus = &self.consensus[account.address.as_bytes()];
        let node = AnySecretKey::MlDsa65(MlDsaSeed::generate().expect("a seed"));
        let builder = Builder::new(account.address, nonce, fee, scope, rules);
        let unsigned = builder
            .validator_register(
                Some(&validator_name(index)),
                builder.prove(KeyRole::Consensus, consensus).expect("proof"),
                builder.prove(KeyRole::Node, &node).expect("proof"),
            )
            .expect("a registration");
        builder
            .sign(
                &unsigned,
                &[MemberKey {
                    member: 0,
                    secret: &account.secret,
                }],
            )
            .expect("signed")
    }

    /// The name of the validator `label`.
    pub fn name_of(&self, label: &str) -> String {
        validator_name(label[1..].parse().expect("a validator label"))
    }

    pub fn genesis_state(&self) -> State {
        state_from_genesis(&self.rules, &self.pinned, &self.genesis.bytes)
            .expect("the genesis path")
            .state
    }

    /// The transaction an event makes for the block after `state`'s tip, with the fee at the
    /// floor. `pending` counts the sender's transactions already in the block.
    pub fn transaction(
        &mut self,
        state: &State,
        event: &Event,
        pending: &mut BTreeMap<[u8; 32], u64>,
    ) -> Transaction<Operation> {
        let sender_label = match &event.kind {
            Kind::Vote { who, .. } => who.clone(),
            Kind::Transfer { from, .. } => from.clone(),
            Kind::Declare { validator, .. }
            | Kind::Memo { validator }
            | Kind::Register { validator }
            | Kind::Resign { validator, .. } => validator.clone(),
        };
        // recipients and payout accounts are made before the sender is borrowed
        let mut outputs: Vec<(Address, Amount)> = Vec::new();
        let mut payout = None;
        match &event.kind {
            Kind::Transfer { outputs: lines, .. } => {
                for (label, value) in lines {
                    outputs.push((self.account(label).address, Amount::new(*value)));
                }
            }
            Kind::Memo { .. } => outputs.push((self.account("sink").address, Amount::new(1))),
            Kind::Declare { payout: label, .. } => payout = Some(self.account(label).address),
            _ => {}
        }
        self.account(&sender_label);
        let sender = &self.actors[&sender_label];
        let held = pending.entry(*sender.address.as_bytes()).or_default();
        let nonce = state
            .ledger()
            .account(&sender.address)
            .map_or(0, |account| account.nonce())
            + *held
            + 1;
        *held += 1;
        let height = state.height() + 1;
        let ctx = self.rules.block_context(height);
        let mut fee = 0_u128;
        for _ in 0..4 {
            let builder = Builder::new(
                sender.address,
                nonce,
                Amount::new(fee),
                &self.rules.chain_scope,
                &self.tx_rules,
            )
            .with_memo(&event.memo)
            .expect("a memo");
            let unsigned = match &event.kind {
                Kind::Vote { entries, .. } => {
                    let named: Vec<(String, u16)> = entries
                        .iter()
                        .map(|(label, bp)| (validator_name(label[1..].parse().expect("v")), *bp))
                        .collect();
                    let refs: Vec<(&str, u16)> = named
                        .iter()
                        .map(|(name, bp)| (name.as_str(), *bp))
                        .collect();
                    builder.vote(&refs).expect("a vote")
                }
                Kind::Transfer { .. } | Kind::Memo { .. } => {
                    builder.transfer(&outputs).expect("a transfer")
                }
                Kind::Declare { bp, days, .. } => builder
                    .share_declare(*bp, *days, payout.expect("a payout"))
                    .expect("terms"),
                Kind::Resign { kind, .. } => builder
                    .validator_resign(match kind {
                        0 => ResignKind::Temporary,
                        1 => ResignKind::Permanent,
                        _ => ResignKind::Revoke,
                    })
                    .expect("a resignation"),
                Kind::Register { validator } => {
                    let index: usize = validator[1..].parse().expect("v");
                    let consensus = &self.consensus[sender.address.as_bytes()];
                    let node = AnySecretKey::MlDsa65(MlDsaSeed::generate().expect("a seed"));
                    builder
                        .validator_register(
                            Some(&validator_name(index)),
                            builder.prove(KeyRole::Consensus, consensus).expect("proof"),
                            builder.prove(KeyRole::Node, &node).expect("proof"),
                        )
                        .expect("a registration")
                }
            };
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

    /// The block the rules say the producer of `slot` makes over `txs`, signed.
    pub fn forge(&self, state: &State, txs: &[Transaction<Operation>], slot: u64) -> Vec<u8> {
        let tip = *state.tip();
        let height = tip.height + 1;
        let block_time = u64::try_from(self.script.block_time).expect("a block time");
        let timestamp = u32::try_from(slot * block_time).expect("a timestamp");
        let (round, scheme) = self.round_of(state, slot);
        let producer = *round.scheduled_in(&scheme, slot).expect("a forging order");
        let params = self.rules.milestones.at(height);
        let reward = match scheme {
            RoundScheme::ByHeight => {
                let rewards = RewardRules::from_params(params).expect("reward rules");
                reward_for(&round, &producer, &rewards)
            }
            RoundScheme::BySlot { .. } => {
                let rules = RoundRules::new(scheme, self.rules.milestones.seats()).expect("rules");
                let rewards = RewardRules::from_params_in(&rules, params).expect("reward rules");
                reward_for_in(&rules, &round, &producer, &rewards)
            }
        }
        .expect("a reward")
        .units();
        let fees: Vec<Amount> = txs.iter().map(|t| Amount::new(t.unsigned().fee)).collect();
        let results = block_economics(
            &EconomicsRules::from_params(params).expect("economics rules"),
            producer,
            Amount::new(reward),
            &fees,
        )
        .expect("economic results");
        let economics = economics_hash(&results.results()).expect("a hash");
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
            validator_set_hash: if self.script.fields_from {
                self.set_hash(&round)
            } else {
                [0; 32]
            },
        };
        let id = header_id(&header).expect("an id");
        let signature = sign(
            &self.consensus[producer.as_bytes()],
            &self
                .rules
                .chain_scope
                .message(SigningTag::Block, id.as_bytes()),
        )
        .expect("a signature");
        let bodies: Vec<&[u8]> = txs.iter().map(Transaction::bytes).collect();
        encode_block(&header, &BlockWitness::Signature(signature), &bodies).expect("a block")
    }

    /// The validator-set hash a lifted header carries: the seats of `round` with the consensus
    /// key each registered (this world rotates none), on this chain.
    fn set_hash(&self, round: &RoundState) -> [u8; 32] {
        let seats: Vec<(Address, KeyId)> = (round.seated().iter())
            .map(|validator| {
                let key = &self.consensus[validator.as_bytes()];
                (*validator, public_key_of(key).key_id())
            })
            .collect();
        let chain = &self.rules.chain_scope.chain;
        validator_set_hash(chain.chain_id, &chain.genesis_hash, 0, &seats)
    }

    /// Process `bytes` as the next block of `state`.
    pub fn process(&self, state: &mut State, bytes: Vec<u8>) -> Processed {
        let ctx = ProcessContext::new(&self.rules, state.height() + 1, LATE);
        BlockProcessor
            .process(state, &ctx, &IncomingBlock { bytes })
            .expect("a valid block")
    }

    /// The round that a block in `slot` would be in, with the scheme in force: the state's round
    /// by height; by slot the round of the slot, planned from the state when a block there opens
    /// a round.
    pub fn round_of(&self, state: &State, slot: u64) -> (RoundState, RoundScheme) {
        let height = state.height() + 1;
        let scheme =
            RoundScheme::in_force(&self.rules.milestones, height, SlotOrigin::FRESH_GENESIS);
        if matches!(scheme, RoundScheme::ByHeight) {
            return (state.round().clone(), scheme);
        }
        let seats = self.rules.milestones.seats();
        let rules = RoundRules::new(scheme, seats).expect("round rules");
        let number = rules
            .round_of_block(height, u32::try_from(slot).expect("a slot"))
            .expect("a round");
        let round = if number == state.round().number() {
            state.round().clone()
        } else {
            let seats = u8::try_from(seats).expect("seats");
            let params = self.rules.milestones.at(height);
            plan_round_with(state.ledger(), number, seats, params).expect("a planned round")
        };
        (round, scheme)
    }

    /// Whether the producer of `slot` is down at its start.
    pub fn is_down(&self, state: &State, slot: u64) -> bool {
        let start = i64::try_from(slot).expect("a slot") * self.script.block_time;
        let (round, scheme) = self.round_of(state, slot);
        let Some(producer) = round.scheduled_in(&scheme, slot) else {
            return false;
        };
        let Some(label) = self.labels.get(producer.as_bytes()) else {
            return false;
        };
        self.script
            .down
            .iter()
            .any(|(who, from, to)| who == label && *from <= start && start < *to)
    }
}

/// The blocks a script makes, one `step` at a time.
pub struct Run {
    pub state: State,
    events: Vec<Event>,
    next: usize,
    pub slot: u64,
}

/// One block of a run.
pub struct Made {
    pub bytes: Vec<u8>,
    pub processed: Processed,
    /// The block's time.
    pub time: i64,
}

impl Run {
    pub fn new(world: &World) -> Run {
        let mut events = world.script.events.clone();
        events.sort_by_key(|event| event.at);
        Run {
            state: world.genesis_state(),
            events,
            next: 0,
            slot: 1,
        }
    }

    /// Whether every event has entered a block.
    pub fn events_done(&self) -> bool {
        self.next == self.events.len()
    }

    /// The next block of the script, applied to the run's state; none when the script has ended.
    pub fn step(&mut self, world: &mut World) -> Option<Made> {
        let block_time = world.script.block_time;
        loop {
            let time = i64::try_from(self.slot).expect("slot") * block_time;
            if time > world.script.end {
                return None;
            }
            if world.is_down(&self.state, self.slot) {
                self.slot += 1;
                continue;
            }
            let mut pending = BTreeMap::new();
            let mut txs = Vec::new();
            while self.next < self.events.len() && self.events[self.next].at <= time {
                let event = self.events[self.next].clone();
                txs.push(world.transaction(&self.state, &event, &mut pending));
                self.next += 1;
            }
            let bytes = world.forge(&self.state, &txs, self.slot);
            let processed = world.process(&mut self.state, bytes.clone());
            self.slot += 1;
            return Some(Made {
                bytes,
                processed,
                time,
            });
        }
    }
}

// ---- the index of a replayed chain, with the routes over it -----------------------------------------

pub struct Scratch(pub PathBuf);

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// The index of a replayed chain with the routes over it.
pub struct Node {
    _scratch: Scratch,
    path: PathBuf,
    pin: ChainPin,
    pub index: Arc<Mutex<Index>>,
    pub observer: IndexerObserver,
    pub health: Health,
    pub context: Context,
}

impl Node {
    pub fn new(world: &World, tag: &str) -> Node {
        let dir = std::env::temp_dir().join(format!(
            "heartwood-measure-{tag}-{}-{}",
            world.script.name,
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let path = dir.join("index.sqlite");
        let pin = ChainPin {
            chain_id: CHAIN_ID,
            genesis_hash: world.pinned.genesis_hash,
            ceremony_id: CEREMONY,
        };
        let mut index = Index::open(&path).expect("an index");
        index.pin(&pin).expect("a pin");
        let index = Arc::new(Mutex::new(index));
        let health = Health::new();
        let milestones = Arc::new(world.rules.milestones.clone());
        let observer = IndexerObserver::new(
            Arc::clone(&index),
            Ingest::new(Arc::clone(&milestones)),
            world.genesis.bytes.clone(),
            health.clone(),
        );
        let network = Network::load(
            &json!({
                "name": "iceroot-devnet", "chainId": CHAIN_ID, "hrp": "tice",
                "genesisHash": hex::encode(&world.pinned.genesis_hash), "epoch": epoch_text(),
            })
            .to_string(),
        )
        .expect("the network");
        let context = Context {
            network: Arc::new(network),
            milestones,
            software_version: "0.1.0".into(),
            reader: Reader::open(&path, 2).expect("a reader"),
            wake: None,
        };
        Node {
            _scratch: Scratch(dir),
            path,
            pin,
            index,
            observer,
            health,
            context,
        }
    }

    /// Close the index and open the same file again, as a restart of the node does: a new
    /// connection, a new observer, and the state the node comes back with.
    pub fn reopen(&mut self, world: &World, state: &State) {
        let mut index = Index::open(&self.path).expect("the index again");
        index.pin(&self.pin).expect("the pin again");
        let index = Arc::new(Mutex::new(index));
        self.observer = IndexerObserver::new(
            Arc::clone(&index),
            Ingest::new(Arc::clone(&self.context.milestones)),
            world.genesis.bytes.clone(),
            self.health.clone(),
        );
        self.index = index;
        self.observer.restarted(state);
        assert_eq!(self.health.failure(), None, "the index did not come back");
    }

    pub fn ask(&self, path: &str, extra: Value) -> Value {
        let mut body = json!({
            "network_identifier": { "blockchain": "iceroot", "network": "iceroot-devnet" }
        });
        body.as_object_mut()
            .expect("an object")
            .extend(extra.as_object().expect("an object").clone());
        let bytes = serde_json::to_vec(&body).expect("a body");
        let reply = respond(
            &self.context,
            Request {
                path,
                method: "POST",
                content_type: Some("application/json"),
                body: &bytes,
            },
        );
        assert_eq!(reply.status, 200, "{path} {body}: {}", reply.body);
        reply.body
    }

    pub fn saved(&mut self, state: &State, bytes: &[u8], processed: &Processed) {
        self.observer.applied(state, bytes, &processed.applied);
        assert_eq!(
            self.health.failure(),
            None,
            "the observer stopped following"
        );
    }
}
