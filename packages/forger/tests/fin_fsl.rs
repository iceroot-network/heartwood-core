//! The forger on a chain that counts its rounds by slot, headless: the relay is a stand-in that
//! answers from a real state machine the way a node's relay does on such a chain (the round of the
//! clock's slot, the roster and the keys in force for it, the reward of the entry in force for it)
//! and hands every posted block to the block processor. A slot that nobody forges is a slot the
//! chain misses, and the round of the next slot is then not the round the block's height gives.
//!
//! Every block here is built from legal inputs: the forger's, with the keys the chain registered or
//! the replacement a key update carried, and the production builders for the transactions. No byte
//! of a block is altered.

#![allow(
    dead_code,
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing,
    clippy::too_many_lines,
    clippy::missing_panics_doc,
    clippy::unwrap_used,
    clippy::expect_used
)]

#[path = "../../blockchain/tests/common/mod.rs"]
mod common;

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use common::{BURN_MINIMUM, LATE, Net, SECONDARY, Scratch, TIERS};
use heartwood_blockchain::chain_state::{opened_at, params_for_next, params_of_round, round_rules};
use heartwood_blockchain::{ProcessError, Processed};
use heartwood_crypto::Milestones;
use heartwood_crypto::blocks::{BlockHeader, BlockId, BlockWitness, decode_block};
use heartwood_crypto::transactions::builders::Builder;
use heartwood_crypto::transactions::types::Operation;
use heartwood_crypto::transactions::{Transaction, public_key_of};
use heartwood_forger::attestation::{Attester, Schedule};
use heartwood_forger::errors::{AttestError, RelayError};
use heartwood_forger::forger_service::{
    AttemptEnd, ForgeValidator, ForgerParts, ForgerService, SignFailure, ValidatorKey,
};
use heartwood_forger::restart::RestartRefusal;
use heartwood_forger::round_entry::entry_of_round;
use heartwood_forger::seams::{
    AttestLink, Deadline, ForgerEvent, ForgingTransactions, RelayLink, ShutdownSignal, Signed,
};
use heartwood_forger::signing_record_by_validator::{
    SigningRecordByValidator, ValidatorRecords, record_path,
};
use heartwood_forger::{KeySignError, KeySigner};
use heartwood_kernel::{Clock, scheduled_index};
use heartwood_p2p_wire::RouteId;
use heartwood_p2p_wire::codecs::peer::StatusReply;
use heartwood_p2p_wire::internal::{
    AttestationRequest, CurrentRound, LastBlockData, NetworkState, NetworkStateStatus,
    QuorumDetails, ValidatorWallet,
};
use heartwood_primitives::mldsa::{
    AnyPublicKey, AnySignature, InputKind, MlDsaSeed, VerifyOutcome,
};
use heartwood_primitives::signing::{SigningMessage, sign, verify_outcome};
use heartwood_primitives::{Address, AnySecretKey, ChainIdentity, Hrp, KeyRole, SigningTag, hex};
use heartwood_state::State;
use heartwood_state::round_state::{RewardRules, plan_round};
use heartwood_state::slot_rounds::{Parent, consensus_key_for, reward_for_in};
use serde_json::Map;

/// Seats, and so slots in a round.
const SEATS: u32 = 4;
const BLOCK_TIME: u32 = 8;

/// The milestone file of a network by slot from the genesis block: four seats and the tiers, and
/// `later` (entries after the first, each with its comma) appended.
fn file_with(later: &str) -> String {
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

fn milestones_with(later: &str) -> Milestones {
    Milestones::load(&file_with(later), Hrp::Tice).expect("the milestones by slot")
}

fn net_with(later: &str) -> Arc<Net> {
    Arc::new(Net::with_milestones(
        u8::try_from(SEATS).expect("seats"),
        3,
        milestones_with(later),
    ))
}

fn chain_of(net: &Net) -> ChainIdentity {
    ChainIdentity {
        chain_id: common::CHAIN_ID,
        genesis_hash: *net.genesis.id.as_bytes(),
        hrp: Hrp::Tice,
    }
}

// ---------------------------------------------------------------------------------------------
// The stand-ins

/// A manual wall clock, in milliseconds since the Unix epoch (the network's epoch is 0).
#[derive(Debug, Default)]
struct ManualClock(AtomicI64);

impl Clock for ManualClock {
    fn now_ms(&self) -> i64 {
        self.0.load(Ordering::SeqCst)
    }
}

impl ManualClock {
    /// Half a second into `slot`.
    fn set_slot(&self, slot: u32) {
        let seconds = i64::from(slot) * i64::from(BLOCK_TIME);
        self.0.store(seconds * 1_000 + 500, Ordering::SeqCst);
    }
}

/// A consensus key of the network's validators, signing through the harness's secret.
struct NetKey {
    net: Arc<Net>,
    index: usize,
}

impl KeySigner for NetKey {
    fn public_key(&self) -> AnyPublicKey {
        public_key_of(&self.net.validators[self.index].consensus)
    }

    fn sign(&self, payload: &SigningMessage) -> Result<AnySignature, KeySignError> {
        Ok(sign(&self.net.validators[self.index].consensus, payload)?)
    }
}

/// An attester's link that the tests never use (they call `attest` themselves): it presents the
/// consensus key of the network's validator `index`.
struct UnusedLink {
    net: Arc<Net>,
    index: usize,
}

impl AttestLink for UnusedLink {
    fn presents(&self) -> AnyPublicKey {
        public_key_of(&self.net.validators[self.index].consensus)
    }

    fn failed(&self) {}

    async fn select(&self) -> Result<(), RelayError> {
        Ok(())
    }

    async fn attestation_request(&self) -> Result<AttestationRequest, RelayError> {
        Ok(AttestationRequest::Idle)
    }

    async fn post_attestation(&self, _: Vec<u8>) -> Result<(), RelayError> {
        Ok(())
    }
}

/// A consensus key the network did not generate (a replacement).
struct HeldKey {
    secret: AnySecretKey,
}

impl KeySigner for HeldKey {
    fn public_key(&self) -> AnyPublicKey {
        public_key_of(&self.secret)
    }

    fn sign(&self, payload: &SigningMessage) -> Result<AnySignature, KeySignError> {
        Ok(sign(&self.secret, payload)?)
    }
}

/// A relay on a chain by slot that answers from a real state and processes what is posted.
struct SlotRelay {
    net: Arc<Net>,
    clock: Arc<ManualClock>,
    state: Mutex<State>,
    pool: Mutex<Vec<Vec<u8>>>,
    posted: Mutex<Vec<Vec<u8>>>,
    outcomes: Mutex<Vec<Result<Processed, ProcessError>>>,
    /// The blocks the processor took, by height, as a relay serves them.
    blocks: Mutex<BTreeMap<u32, Vec<u8>>>,
    /// The height of each validator's latest block that the processor took.
    latest: Mutex<BTreeMap<Address, u32>>,
    /// How many blocks the relay has been asked for.
    block_reads: AtomicU64,
    /// Whether the relay refuses the round for the forger's protocol version at the next block.
    refuse_round: AtomicBool,
    /// Whether the relay serves no block (`getBlocks`): the answer of the trait's default.
    no_blocks: AtomicBool,
    /// Whether the relay answers that it has no block at the height asked.
    missing_blocks: AtomicBool,
    /// Whether the relay hands a posted block to the processor (else the chain stays as it is).
    leave_posted: AtomicBool,
    /// Blocks of another chain of the same network that the relay serves in place of its own, by
    /// height: a relay that has moved to another fork.
    other_fork: Mutex<BTreeMap<u32, Vec<u8>>>,
    /// A tip height the relay states in its round and its network state instead of the chain's,
    /// as a hostile or broken relay does.
    height_lie: Mutex<Option<u32>>,
    /// A latest block of every validator the relay states instead of the chain's.
    own_latest_lie: Mutex<Option<u32>>,
    /// A round number the relay states as the current round instead of the slot's.
    round_lie: Mutex<Option<u64>>,
}

impl SlotRelay {
    fn new(net: &Arc<Net>, clock: &Arc<ManualClock>) -> Arc<SlotRelay> {
        Arc::new(SlotRelay {
            net: net.clone(),
            clock: clock.clone(),
            state: Mutex::new(net.genesis_state()),
            pool: Mutex::default(),
            posted: Mutex::default(),
            outcomes: Mutex::default(),
            blocks: Mutex::default(),
            latest: Mutex::default(),
            block_reads: AtomicU64::new(0),
            refuse_round: AtomicBool::new(false),
            no_blocks: AtomicBool::new(false),
            missing_blocks: AtomicBool::new(false),
            leave_posted: AtomicBool::new(false),
            other_fork: Mutex::default(),
            height_lie: Mutex::new(None),
            own_latest_lie: Mutex::new(None),
            round_lie: Mutex::new(None),
        })
    }

    fn with_state<T>(&self, read: impl FnOnce(&State) -> T) -> T {
        read(&self.state.lock().unwrap_or_else(PoisonError::into_inner))
    }

    fn set_pool(&self, transactions: &[Transaction<Operation>]) {
        *self.pool.lock().unwrap() = transactions.iter().map(|t| t.bytes().to_vec()).collect();
    }

    fn posted(&self) -> Vec<Vec<u8>> {
        self.posted.lock().unwrap().clone()
    }

    fn tip_height(&self) -> u32 {
        self.with_state(State::height)
    }

    fn reads(&self) -> u64 {
        self.block_reads.load(Ordering::SeqCst)
    }

    /// The slot of the clock.
    fn clock_slot(&self) -> u32 {
        let seconds = self.clock.now_ms().div_euclid(1_000);
        u32::try_from(seconds / i64::from(BLOCK_TIME)).expect("a slot")
    }

    /// The validator the round of `slot` schedules for it.
    fn producer_of(&self, slot: u32) -> Address {
        let round = self.round_at(slot);
        round
            .current_forger
            .expect("a forger")
            .address(Hrp::Tice)
            .expect("an address")
    }

    /// The round answer a node gives in `slot`: the round of the slot (the state's own, or the
    /// round a block there would open, planned from the ledger at the tip and shuffled for its
    /// number), each seated validator with the consensus key in force for the round, the reward
    /// of the entry in force for it.
    fn round_at(&self, slot: u32) -> CurrentRound {
        let state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let tip = *state.tip();
        let height = state.height() + 1;
        let rules = round_rules(&self.net.milestones, height).expect("round rules");
        let current = state.round().number();
        let number = rules
            .scheme()
            .round_of_slot(slot, u32::from(rules.seats()))
            .expect("a round");
        let timestamp = slot * BLOCK_TIME;
        let round = if number <= current {
            state.round().clone()
        } else {
            let params = params_for_next(&self.net.milestones, &rules, &state, timestamp)
                .expect("the values in force");
            plan_round(state.ledger(), number, params).expect("a planned round")
        };
        let parent = Parent {
            height: tip.height,
            round: current,
        };
        let wallets: Vec<ValidatorWallet> = round
            .order()
            .iter()
            .map(|account| {
                let key = consensus_key_for(&rules, state.ledger(), &parent, slot, account)
                    .expect("a key")
                    .expect("a registered validator");
                let name = state.ledger().validators().get(account).expect("a record");
                ValidatorWallet::of_validator(
                    &hex::encode(key.as_bytes()),
                    name.name.as_str(),
                    account,
                    Hrp::Tice,
                    Some(&key.key_id()),
                )
            })
            .collect();
        let index = scheduled_index(u64::from(slot), wallets.len()).expect("a seat");
        let next = scheduled_index(u64::from(slot) + 1, wallets.len()).expect("a seat");
        let opened = if number > current {
            Some(height)
        } else {
            opened_at(state.round(), tip.height, &rules)
        };
        let params = opened.map_or_else(
            || self.net.milestones.at(height),
            |at| params_of_round(&self.net.milestones, at),
        );
        let rewards = RewardRules::from_params_in(&rules, params).expect("reward rules");
        let reward = reward_for_in(&rules, &round, &round.order()[index], &rewards)
            .expect("a reward")
            .units();
        let mut fields = Map::new();
        let stated = (*self.height_lie.lock().unwrap()).unwrap_or(state.height());
        fields.insert("height".to_owned(), stated.into());
        fields.insert("id".to_owned(), hex::encode(tip.id.as_bytes()).into());
        fields.insert("timestamp".to_owned(), tip.timestamp.into());
        CurrentRound {
            all_validators: wallets.clone(),
            can_forge: true,
            current: (*self.round_lie.lock().unwrap()).unwrap_or(u64::from(number)),
            current_forger: Some(wallets[index].clone()),
            validators: wallets.clone(),
            last_block: LastBlockData::new(fields).expect("a tip"),
            next_forger: Some(wallets[next].clone()),
            reward: reward.to_string(),
            timestamp: i64::from(timestamp),
        }
    }

    /// The processor takes `bytes` as the chain's next block.
    fn take_block(&self, bytes: &[u8]) {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let outcome = self.net.process(&mut state, bytes.to_vec(), LATE);
        if outcome.is_ok() {
            let block = decode_block(bytes, |_, _| true, false).expect("a block");
            self.latest.lock().unwrap().insert(
                Address::from_bytes(block.header.producer),
                block.header.height,
            );
            self.blocks
                .lock()
                .unwrap()
                .insert(block.header.height, bytes.to_vec());
        }
        self.outcomes.lock().unwrap().push(outcome);
    }
}

impl RelayLink for SlotRelay {
    async fn get_round(&self) -> Result<CurrentRound, RelayError> {
        if self.refuse_round.load(Ordering::SeqCst) {
            return Err(RelayError::Communication {
                endpoint: "stand-in<p2p.internal.getCurrentRound>".to_owned(),
                message: r#"{"error":"Unknown","message":"incompatible_protocol: the forger's protocol version at the next block is not this relay's; restart the forger on the relay's release"}"#.to_owned(),
            });
        }
        Ok(self.round_at(self.clock_slot()))
    }

    async fn get_slot_number(
        &self,
        _timestamp: Option<i64>,
        _deadline: Deadline,
    ) -> Result<i64, RelayError> {
        Ok(i64::from(self.clock_slot()))
    }

    async fn get_network_state(
        &self,
        _log: bool,
        _deadline: Deadline,
    ) -> Result<NetworkState, RelayError> {
        let (height, id, timestamp) =
            self.with_state(|s| (s.height(), s.tip().id, s.tip().timestamp));
        Ok(NetworkState {
            status: NetworkStateStatus::Default,
            node_height: Some((*self.height_lie.lock().unwrap()).unwrap_or(height)),
            last_block_id: Some(hex::encode(id.as_bytes())),
            last_generator: None,
            last_slot_number: Some(i64::from(timestamp / BLOCK_TIME)),
            quorum_details: QuorumDetails {
                has_quorum: 3,
                ..QuorumDetails::default()
            },
        })
    }

    async fn get_status(&self, _deadline: Deadline) -> Result<StatusReply, RelayError> {
        Err(RelayError::HostNoResponse {
            hosts: "stand-in".to_owned(),
        })
    }

    async fn get_transactions(
        &self,
        _deadline: Deadline,
    ) -> Result<Option<ForgingTransactions>, RelayError> {
        let transactions = self.pool.lock().unwrap().clone();
        Ok(Some(ForgingTransactions {
            pool_size: u32::try_from(transactions.len()).unwrap(),
            transactions,
        }))
    }

    async fn broadcast_block(&self, bytes: &[u8], _deadline: Deadline) {
        self.posted.lock().unwrap().push(bytes.to_vec());
        if !self.leave_posted.load(Ordering::SeqCst) {
            self.take_block(bytes);
        }
    }

    async fn get_own_latest(
        &self,
        validator: &Address,
        _deadline: Deadline,
    ) -> Result<u32, RelayError> {
        if let Some(lie) = *self.own_latest_lie.lock().unwrap() {
            return Ok(lie);
        }
        Ok(self
            .latest
            .lock()
            .unwrap()
            .get(validator)
            .copied()
            .unwrap_or(0))
    }

    async fn get_block(
        &self,
        height: u32,
        _deadline: Deadline,
    ) -> Result<Option<Vec<u8>>, RelayError> {
        self.block_reads.fetch_add(1, Ordering::SeqCst);
        if self.no_blocks.load(Ordering::SeqCst) {
            return Err(RelayError::not_served(RouteId::GetBlocks));
        }
        if self.missing_blocks.load(Ordering::SeqCst) {
            return Ok(None);
        }
        if let Some(bytes) = self.other_fork.lock().unwrap().get(&height) {
            return Ok(Some(bytes.clone()));
        }
        Ok(self.blocks.lock().unwrap().get(&height).cloned())
    }

    async fn sync_with_network(&self) -> Result<(), RelayError> {
        Ok(())
    }

    async fn emit_event(&self, _event: ForgerEvent) {}

    fn dispose(&self) {}
}

// ---------------------------------------------------------------------------------------------
// The forgers

/// The validators at `indexes` of the network, each with its registered key, active from round 0;
/// `replacement` gives one of them a second key, active from the round it names, and ends the
/// registered key there.
fn hold(
    net: &Arc<Net>,
    indexes: &[usize],
    replacement: Option<(usize, &Arc<HeldKey>, u32)>,
) -> Vec<ForgeValidator> {
    indexes
        .iter()
        .map(|index| {
            let schedule = Schedule::new(0);
            let mut keys = Vec::new();
            if let Some((_, key, from)) = replacement.filter(|(target, _, _)| target == index) {
                schedule.set(0, Some(from));
                keys.push(ValidatorKey::new(
                    Arc::new(NetKey {
                        net: net.clone(),
                        index: *index,
                    }),
                    schedule,
                ));
                keys.push(ValidatorKey::new(key.clone(), Schedule::new(from)));
            } else {
                keys.push(ValidatorKey::new(
                    Arc::new(NetKey {
                        net: net.clone(),
                        index: *index,
                    }),
                    schedule,
                ));
            }
            ForgeValidator {
                address: net.validators[*index].account.address,
                keys,
            }
        })
        .collect()
}

/// A record for each validator of `validators` from before the chain's first block.
fn seed_records(net: &Net, dir: &Scratch, indexes: &[usize]) {
    let mut records = ValidatorRecords::open(&dir.dir, &chain_of(net)).expect("the records");
    for index in indexes {
        let validator = &net.validators[*index];
        records
            .record(SigningRecordByValidator {
                chain_id: common::CHAIN_ID,
                genesis_hash: *net.genesis.id.as_bytes(),
                validator: validator.account.address,
                key_id: public_key_of(&validator.consensus).key_id(),
                last: Signed {
                    height: 1,
                    slot: 0,
                    id: BlockId::from_bytes(*net.genesis.id.as_bytes()),
                    bytes: net.genesis.bytes.clone(),
                },
                max_height_previously_forged: 0,
                max_height_prevoted: 0,
                confirmed_at: None,
            })
            .expect("a seed");
    }
}

/// A forger over `relay` that holds `validators`, signing under the records in `dir` (the records
/// of the finality release: the chain is by slot from its genesis), rebuilding a lost record
/// under the flag when `first_start`.
fn service(
    net: &Arc<Net>,
    relay: &Arc<SlotRelay>,
    clock: &Arc<ManualClock>,
    dir: &Scratch,
    validators: Vec<ForgeValidator>,
    first_start: bool,
) -> ForgerService<SlotRelay> {
    let parts = ForgerParts {
        link: relay.clone(),
        chain: chain_of(net),
        validators,
        milestones: Arc::new(net.milestones.clone()),
        record: None,
        clock: clock.clone(),
        epoch_ms: 0,
        delay: Duration::ZERO,
    };
    // Under the flag a validator with a block is rebuilt, and one with none is said never to have
    // signed.
    let never: Vec<Address> = {
        let signed = relay.latest.lock().unwrap();
        (net.validators.iter())
            .map(|validator| validator.account.address)
            .filter(|address| !signed.contains_key(address))
            .collect()
    };
    let flags = heartwood_forger::forger_service::FirstStart {
        rebuild: first_start,
        never_signed: match first_start {
            true => heartwood_forger::forger_service::NeverSigned::Only(never),
            false => heartwood_forger::forger_service::NeverSigned::Nobody,
        },
    };
    ForgerService::open_with(parts, &dir.dir, flags).expect("a service")
}

/// A network by slot, its relay and its clock.
struct World {
    net: Arc<Net>,
    relay: Arc<SlotRelay>,
    clock: Arc<ManualClock>,
}

impl World {
    fn new(later: &str) -> World {
        let net = net_with(later);
        let clock = Arc::new(ManualClock::default());
        let relay = SlotRelay::new(&net, &clock);
        World { net, relay, clock }
    }

    /// The order of the validators the round of `slot` has, planned from the genesis state.
    fn order_of(&self, slot: u32) -> Vec<Address> {
        self.relay
            .round_at(slot)
            .validators
            .iter()
            .map(|w| w.address(Hrp::Tice).expect("an address"))
            .collect()
    }

    fn index_of(&self, address: &Address) -> usize {
        (0..self.net.validators.len())
            .find(|i| self.net.validators[*i].account.address == *address)
            .expect("a validator of the network")
    }

    /// Every service tries `slot`: the clock goes half a second into it. The ends are those of
    /// the services, in order.
    async fn slot(
        &self,
        services: &[&ForgerService<SlotRelay>],
        slot: u32,
    ) -> Vec<Result<AttemptEnd, String>> {
        self.clock.set_slot(slot);
        let mut ends = Vec::new();
        for service in services {
            ends.push(
                service
                    .attempt_slot(true)
                    .await
                    .map_err(|failure| failure.to_string()),
            );
        }
        ends
    }

    /// The slot forged by the one service that holds the producer, with every other service not
    /// its own. `expect_block` states whether a block is made.
    async fn forged(&self, services: &[&ForgerService<SlotRelay>], slot: u32) -> u32 {
        let ends = self.slot(services, slot).await;
        let mut forged = Vec::new();
        for end in &ends {
            match end {
                Ok(AttemptEnd::Forged { height, .. }) => forged.push(*height),
                Ok(AttemptEnd::NotOurs) => {}
                other => panic!("slot {slot}: {other:?}"),
            }
        }
        assert_eq!(forged.len(), 1, "slot {slot}: {ends:?}");
        let outcomes = self.relay.outcomes.lock().unwrap();
        let last = outcomes.last().expect("the processor was given the block");
        assert!(
            last.is_ok(),
            "slot {slot}: the processor refused the block: {last:?}"
        );
        forged[0]
    }

    /// A transfer from `others[from]`, for the next block.
    fn transfer(&self, from: usize, amount: u128) -> Transaction<Operation> {
        let to = self.net.others[(from + 1) % self.net.others.len()].address;
        self.relay
            .with_state(|state| self.net.transfer(state, from, to, amount))
    }

    fn accepted(&self, count: usize) {
        let outcomes = self.relay.outcomes.lock().unwrap();
        assert_eq!(outcomes.len(), count, "{outcomes:?}");
        for outcome in outcomes.iter() {
            assert!(outcome.is_ok(), "{outcome:?}");
        }
    }

    fn block(&self, height: u32) -> (BlockHeader, BlockWitness, [u8; 32]) {
        let bytes = self.relay.blocks.lock().unwrap()[&height].clone();
        let block = decode_block(&bytes, |_, _| true, false).expect("a block");
        (block.header, block.witness, *block.id.as_bytes())
    }
}

/// The transaction that makes `replacement` the consensus key of validator `index`.
fn replace_key(
    net: &Net,
    state: &State,
    index: usize,
    replacement: &AnySecretKey,
) -> Transaction<Operation> {
    let account = &net.validators[index].account;
    net.signed(state, account, &|builder: &Builder<'_>| {
        builder
            .validator_update(
                KeyRole::Consensus,
                builder
                    .prove(KeyRole::Consensus, replacement)
                    .expect("a proof"),
            )
            .expect("an update")
    })
}

fn verifies(world: &World, key: &AnyPublicKey, height: u32) -> bool {
    let (_, witness, id) = world.block(height);
    let BlockWitness::Signature(signature) = &witness else {
        panic!("an unsigned block");
    };
    let message = world.net.chain_scope.message(SigningTag::Block, &id);
    verify_outcome(
        &common::POLICY,
        InputKind::ConsensusObject,
        key,
        &message,
        signature,
    ) == VerifyOutcome::Accepted
}

// ---------------------------------------------------------------------------------------------
// T1: a missed slot, the next round start, the key and the entry in force

/// Round 1 holds slots 0 to 3, round 2 slots 4 to 7, round 3 slots 8 to 11 and round 4 slots 12
/// to 15. The forger holds all four validators. Slot 3 is missed, so the block of slot 4 (the
/// opener of round 2) is the fourth block of the chain and its height gives round 1: the round of
/// the slot is round 2. The producer of slot 4 has replaced its consensus key in the block of
/// slot 1, and the replacement is enacted by the start of round 2. Round 3 stays empty and the
/// block of slot 12 opens round 4.
#[tokio::test]
async fn a_missed_slot_does_not_stop_the_next_round_start_and_the_key_of_the_round_it_opens_signs()
{
    let world = World::new("");
    let opener = world.order_of(4)[0];
    let target = world.index_of(&opener);
    let replacement = Arc::new(HeldKey {
        secret: AnySecretKey::MlDsa65(MlDsaSeed::generate().expect("a seed")),
    });
    let data = Scratch::new("fsl-t1a");
    seed_records(&world.net, &data, &[0, 1, 2, 3]);
    let forger = service(
        &world.net,
        &world.relay,
        &world.clock,
        &data,
        hold(&world.net, &[0, 1, 2, 3], Some((target, &replacement, 2))),
        false,
    );
    let update = world
        .relay
        .with_state(|state| replace_key(&world.net, state, target, &replacement.secret));
    world.relay.set_pool(&[update]);
    assert_eq!(world.forged(&[&forger], 1).await, 2);
    world.relay.set_pool(&[]);
    assert_eq!(world.forged(&[&forger], 2).await, 3);
    // Slot 3 is missed: nobody forges it.
    let opener_height = world.forged(&[&forger], 4).await;
    assert_eq!(opener_height, 4);
    for (slot, height) in [(5, 5), (6, 6), (7, 7)] {
        assert_eq!(world.forged(&[&forger], slot).await, height);
    }
    // Round 3 (slots 8 to 11) stays empty; slot 12 opens round 4.
    assert_eq!(world.forged(&[&forger], 12).await, 8);
    assert_eq!(world.forged(&[&forger], 13).await, 9);
    world.accepted(8);
    world.relay.with_state(|state| {
        assert_eq!(state.round().number(), 4);
    });
    // The replacement signed the opener of round 2 and the registered key did not.
    let old = public_key_of(&world.net.validators[target].consensus);
    let new = replacement.public_key();
    let (header, _, _) = world.block(opener_height);
    assert_eq!(Address::from_bytes(header.producer), opener);
    assert!(verifies(&world, &new, opener_height));
    assert!(!verifies(&world, &old, opener_height));
    // The key table of the round holds from its start: the validator's later blocks of the
    // round and the rounds after it are the replacement's too, and the block before it was the
    // registered key's.
    for height in 2..=9 {
        let (header, _, _) = world.block(height);
        if Address::from_bytes(header.producer) != opener {
            continue;
        }
        let by_new = verifies(&world, &new, height);
        assert_eq!(by_new, height >= opener_height, "height {height}");
        assert_eq!(verifies(&world, &old, height), !by_new, "height {height}");
    }
}

/// An entry above height 1: from its height on, a round that opens takes at most one transaction
/// of a block and the share of a fee that is burned is 80 percent. Round 2 is opened at height 4,
/// below the entry, so every block of round 2 is built under the first entry although the later
/// blocks of the round have heights at or above 5; round 3 is opened at height 8, above the
/// entry, and is built under it. Slot 3 is missed.
const LATER_ENTRY: &str = r#", {"height": 5, "block.maxTransactions": 1, "feeBasisPoints": 8000}"#;

#[tokio::test]
async fn blocks_are_built_under_the_entry_in_force_for_the_round_they_belong_to() {
    let world = World::new(LATER_ENTRY);
    let data = Scratch::new("fsl-t1b");
    seed_records(&world.net, &data, &[0, 1, 2, 3]);
    let forger = service(
        &world.net,
        &world.relay,
        &world.clock,
        &data,
        hold(&world.net, &[0, 1, 2, 3], None),
        false,
    );
    let two =
        |world: &World, n: u128| vec![world.transfer(0, 1_000 + n), world.transfer(1, 2_000 + n)];
    let mut counts: BTreeMap<u32, (usize, u64)> = BTreeMap::new();
    for (slot, height) in [
        (1, 2),
        (2, 3),
        (4, 4),
        (5, 5),
        (6, 6),
        (7, 7),
        (8, 8),
        (9, 9),
    ] {
        world.relay.set_pool(&two(&world, u128::from(slot)));
        let reads = world.relay.reads();
        assert_eq!(world.forged(&[&forger], slot).await, height, "slot {slot}");
        let (header, _, _) = world.block(height);
        counts.insert(
            height,
            (
                usize::try_from(header.number_of_transactions).unwrap(),
                world.relay.reads() - reads,
            ),
        );
    }
    world.accepted(8);
    // Rounds 1 and 2 are under the first entry (two transactions), round 3 under the later one
    // (one): the processor took every block, which holds the economics of each entry too.
    let transactions: Vec<usize> = (2..=9).map(|h| counts[&h].0).collect();
    assert_eq!(transactions, vec![2, 2, 2, 2, 2, 2, 1, 1]);
    // The opener of a round is told by the round answer alone; a block inside a round is told by
    // it too unless the entry lies between the earliest and the latest height that can have
    // opened the round, where the opener is read from the chain: heights 6 and 7 here.
    // Height 6 (bounds 4 and 5): the tip, the block at 4, the tip again. Height 7 (bounds 4 and 6):
    // the tip, the blocks at 5 and 4, the tip again.
    let reads: Vec<u64> = (2..=9).map(|h| counts[&h].1).collect();
    assert_eq!(reads, vec![0, 0, 0, 0, 3, 4, 0, 0]);
}

/// A relay that serves no block, or answers that it has none, cannot settle which round-opening
/// block an entry begins after: the slot is not forged, nothing is signed on a guess, and the next
/// attempt that the relay can answer forges it. The slot is the one of the chain above where the
/// entry lies between the earliest and the latest height that can have opened the round.
#[tokio::test]
async fn a_relay_without_the_blocks_leaves_a_slot_unforged_where_an_entry_lies_in_the_bounds() {
    let world = World::new(LATER_ENTRY);
    let data = Scratch::new("fsl-t1c");
    seed_records(&world.net, &data, &[0, 1, 2, 3]);
    let forger = service(
        &world.net,
        &world.relay,
        &world.clock,
        &data,
        hold(&world.net, &[0, 1, 2, 3], None),
        false,
    );
    for (slot, height) in [(1, 2), (2, 3), (4, 4), (5, 5)] {
        assert_eq!(world.forged(&[&forger], slot).await, height);
    }
    world.relay.no_blocks.store(true, Ordering::SeqCst);
    let ends = world.slot(&[&forger], 6).await;
    assert!(ends[0].is_err(), "{ends:?}");
    world.relay.no_blocks.store(false, Ordering::SeqCst);
    world.relay.missing_blocks.store(true, Ordering::SeqCst);
    let ends = world.slot(&[&forger], 6).await;
    assert!(ends[0].is_err(), "{ends:?}");
    assert_eq!(world.relay.tip_height(), 5);
    assert_eq!(world.relay.posted().len(), 4);
    world.relay.missing_blocks.store(false, Ordering::SeqCst);
    assert_eq!(world.forged(&[&forger], 6).await, 6);
    world.accepted(5);
}

/// What the forger settled for a tip is kept for the attempts that follow on the tip: a second
/// attempt in the slot (the chain has not taken the first block) sends the recorded block again
/// and reads no block of the chain.
#[tokio::test]
async fn the_opener_settled_for_a_tip_is_kept_for_the_attempts_that_follow() {
    let world = World::new(LATER_ENTRY);
    let data = Scratch::new("fsl-t1e");
    seed_records(&world.net, &data, &[0, 1, 2, 3]);
    let forger = service(
        &world.net,
        &world.relay,
        &world.clock,
        &data,
        hold(&world.net, &[0, 1, 2, 3], None),
        false,
    );
    for (slot, height) in [(1, 2), (2, 3), (4, 4), (5, 5)] {
        assert_eq!(world.forged(&[&forger], slot).await, height);
    }
    world.relay.leave_posted.store(true, Ordering::SeqCst);
    let before = world.relay.reads();
    let ends = world.slot(&[&forger], 6).await;
    assert!(
        matches!(ends[0], Ok(AttemptEnd::Forged { height: 6, .. })),
        "{ends:?}"
    );
    let settled = world.relay.reads();
    assert_eq!(settled - before, 3);
    let ends = world.slot(&[&forger], 6).await;
    assert!(
        matches!(ends[0], Ok(AttemptEnd::Resent { height: 6, .. })),
        "{ends:?}"
    );
    assert_eq!(world.relay.reads(), settled);
    assert_eq!(world.relay.posted().len(), 6);
}

/// A relay whose chain at the tip is another fork's block (a legal block of the same network, in
/// other slots) is out of sync for the slot where the chain must settle the entry: nothing is
/// signed on it.
#[tokio::test]
async fn a_relay_on_another_fork_at_the_tip_ends_the_attempt_out_of_sync_and_signs_nothing() {
    let world = World::new(LATER_ENTRY);
    let data = Scratch::new("fsl-t1f");
    seed_records(&world.net, &data, &[0, 1, 2, 3]);
    let forger = service(
        &world.net,
        &world.relay,
        &world.clock,
        &data,
        hold(&world.net, &[0, 1, 2, 3], None),
        false,
    );
    for (slot, height) in [(1, 2), (2, 3), (4, 4), (5, 5)] {
        assert_eq!(world.forged(&[&forger], slot).await, height);
    }
    // The other fork of the network: the same keys and genesis, blocks in the slots 1 to 4.
    let fork = World {
        net: world.net.clone(),
        relay: SlotRelay::new(&world.net, &world.clock),
        clock: world.clock.clone(),
    };
    let fork_data = Scratch::new("fsl-t1f-fork");
    seed_records(&fork.net, &fork_data, &[0, 1, 2, 3]);
    let fork_forger = service(
        &fork.net,
        &fork.relay,
        &fork.clock,
        &fork_data,
        hold(&fork.net, &[0, 1, 2, 3], None),
        false,
    );
    for (slot, height) in [(1, 2), (2, 3), (3, 4), (4, 5)] {
        assert_eq!(fork.forged(&[&fork_forger], slot).await, height);
    }
    *world.relay.other_fork.lock().unwrap() = fork.relay.blocks.lock().unwrap().clone();
    let ends = world.slot(&[&forger], 6).await;
    assert!(matches!(ends[0], Ok(AttemptEnd::OutOfSync)), "{ends:?}");
    assert_eq!(world.relay.posted().len(), 4);
    assert_eq!(world.relay.tip_height(), 5);
}

/// Two entries lie in the bounds of the height that opened round 2, and the chain settles which is
/// in force: round 2 is opened at height 5, so its later blocks are under the entry at 5 (one
/// transaction a block) and not the one at 6 (a share of the fee burned that the processor would
/// not take), and round 3, opened at height 9, is under the entry at 6.
const TWO_ENTRIES: &str =
    r#", {"height": 5, "block.maxTransactions": 1}, {"height": 6, "feeBasisPoints": 7000}"#;

#[tokio::test]
async fn the_chain_settles_which_of_two_entries_in_the_bounds_is_in_force() {
    let world = World::new(TWO_ENTRIES);
    let data = Scratch::new("fsl-t1d");
    seed_records(&world.net, &data, &[0, 1, 2, 3]);
    let forger = service(
        &world.net,
        &world.relay,
        &world.clock,
        &data,
        hold(&world.net, &[0, 1, 2, 3], None),
        false,
    );
    let mut counts = BTreeMap::new();
    for (slot, height) in [
        (1, 2),
        (2, 3),
        (3, 4),
        (4, 5),
        (5, 6),
        (6, 7),
        (7, 8),
        (8, 9),
    ] {
        world.relay.set_pool(&[
            world.transfer(0, 1_000 + u128::from(slot)),
            world.transfer(1, 2_000 + u128::from(slot)),
        ]);
        let reads = world.relay.reads();
        assert_eq!(world.forged(&[&forger], slot).await, height, "slot {slot}");
        let (header, _, _) = world.block(height);
        counts.insert(
            height,
            (
                usize::try_from(header.number_of_transactions).unwrap(),
                world.relay.reads() - reads,
            ),
        );
    }
    world.accepted(8);
    let transactions: Vec<usize> = (2..=9).map(|h| counts[&h].0).collect();
    assert_eq!(transactions, vec![2, 2, 2, 1, 1, 1, 1, 1]);
    // Height 7 (bounds 5 and 6): the tip, the block at 5, the tip again. Height 8 (bounds 5 and 7):
    // the tip, the blocks at 6 and 5, the tip again.
    let reads: Vec<u64> = (2..=9).map(|h| counts[&h].1).collect();
    assert_eq!(reads, vec![0, 0, 0, 0, 0, 3, 4, 0]);
}

/// The forger's read of the entry of a round is the state crate's, at every height.
#[test]
fn the_entry_of_a_round_is_the_one_the_state_crate_reads_at_every_height() {
    let milestones = milestones_with(
        r#", {"height": 5, "block.maxTransactions": 1}, {"height": 9, "feeBasisPoints": 7000}, {"height": 14, "block.maxTransactions": 7}"#,
    );
    for opened in 0..40 {
        assert!(
            std::ptr::eq(
                entry_of_round(&milestones, opened),
                params_of_round(&milestones, opened)
            ),
            "opened at {opened}"
        );
    }
}

// ---------------------------------------------------------------------------------------------
// T2, the restart drill and the upgrade: forgers that stop, restart and are refused

/// Five nodes' worth of the gate in one test: the forger of the validator at slot 2 of round 1 is
/// a forger of its own (as node D's is), the others are held by another. D's forger is stopped
/// (not running) from the start, so its seat is skipped in every round, and the chain goes on
/// through four rounds; then D's forger is started on its records and forges its next slot, and
/// restarted once more.
#[tokio::test]
async fn a_stopped_forgers_seat_is_skipped_while_the_others_continue_and_it_forges_when_started() {
    let world = World::new("");
    let stopped = world.order_of(2)[2];
    let d = world.index_of(&stopped);
    let others: Vec<usize> = (0..4).filter(|i| *i != d).collect();
    let data_a = Scratch::new("fsl-t2-a");
    let data_d = Scratch::new("fsl-t2-d");
    seed_records(&world.net, &data_a, &others);
    seed_records(&world.net, &data_d, &[d]);
    let forger_a = service(
        &world.net,
        &world.relay,
        &world.clock,
        &data_a,
        hold(&world.net, &others, None),
        false,
    );
    // Slots 1 to 11 are rounds 1 to 3: D's seat is one slot of each round, and nobody forges it.
    let mut made = 0_usize;
    let mut missed = Vec::new();
    for slot in 1..12_u32 {
        let producer = world.relay.producer_of(slot);
        let ends = world.slot(&[&forger_a], slot).await;
        if producer == stopped {
            assert!(
                matches!(ends[0], Ok(AttemptEnd::NotOurs)),
                "slot {slot}: {ends:?}"
            );
            missed.push(slot);
        } else {
            assert!(
                matches!(ends[0], Ok(AttemptEnd::Forged { .. })),
                "slot {slot}: {ends:?}"
            );
            made += 1;
        }
    }
    // One seat in each of the three rounds; round 1's slot 0 is the genesis block's, so a seat
    // of D at slot 0 is not a missed one, and slot 2 is D's in round 1.
    assert!(missed.contains(&2), "{missed:?}");
    assert!(missed.len() >= 3, "{missed:?}");
    assert_eq!(made + missed.len(), 11);
    world.accepted(made);
    assert_eq!(world.relay.tip_height(), 1 + u32::try_from(made).unwrap());
    // The producers of the blocks: never D.
    for height in 2..=world.relay.tip_height() {
        let (header, _, _) = world.block(height);
        assert_ne!(Address::from_bytes(header.producer), stopped);
    }
    // D's forger is started, on its own records. The slot of its next seat is forged by it.
    let forger_d = service(
        &world.net,
        &world.relay,
        &world.clock,
        &data_d,
        hold(&world.net, &[d], None),
        false,
    );
    let mut slot = 12_u32;
    while world.relay.producer_of(slot) != stopped {
        world.forged(&[&forger_a, &forger_d], slot).await;
        slot += 1;
    }
    let height = world.forged(&[&forger_a, &forger_d], slot).await;
    let (header, _, _) = world.block(height);
    assert_eq!(Address::from_bytes(header.producer), stopped);
    // The restart drill: D's forger restarted over the files it left forges its next seat, as
    // does the other's; a record deleted from disk refuses; under the flag it is rebuilt from the
    // chain and the validator forges again.
    drop(forger_d);
    let restarted = service(
        &world.net,
        &world.relay,
        &world.clock,
        &data_d,
        hold(&world.net, &[d], None),
        false,
    );
    slot += 1;
    while world.relay.producer_of(slot) != stopped {
        world.forged(&[&forger_a, &restarted], slot).await;
        slot += 1;
    }
    let again = world.forged(&[&forger_a, &restarted], slot).await;
    assert_eq!(Address::from_bytes(world.block(again).0.producer), stopped);
    drop(restarted);
    std::fs::remove_file(record_path(&data_d.dir, &stopped)).expect("the record file");
    let lost = service(
        &world.net,
        &world.relay,
        &world.clock,
        &data_d,
        hold(&world.net, &[d], None),
        false,
    );
    slot += 1;
    while world.relay.producer_of(slot) != stopped {
        world.forged(&[&forger_a, &lost], slot).await;
        slot += 1;
    }
    let ends = world.slot(&[&forger_a, &lost], slot).await;
    assert!(
        matches!(
            ends[1],
            Ok(AttemptEnd::Unsigned(SignFailure::Restart(
                RestartRefusal::Missing { .. }
            )))
        ),
        "{ends:?}"
    );
    drop(lost);
    let rebuilt = service(
        &world.net,
        &world.relay,
        &world.clock,
        &data_d,
        hold(&world.net, &[d], None),
        true,
    );
    slot += 1;
    while world.relay.producer_of(slot) != stopped {
        world.forged(&[&forger_a, &rebuilt], slot).await;
        slot += 1;
    }
    let last = world.forged(&[&forger_a, &rebuilt], slot).await;
    assert_eq!(Address::from_bytes(world.block(last).0.producer), stopped);
    world.accepted(usize::try_from(world.relay.tip_height() - 1).unwrap());
}

/// A forger of the previous release attached to a relay of this one is refused the round and
/// signs nothing; on the relay that accepts it again it forges.
#[tokio::test]
async fn a_forger_the_relay_refuses_the_round_for_signs_nothing_on_a_chain_by_slot() {
    let world = World::new("");
    let data = Scratch::new("fsl-t3");
    seed_records(&world.net, &data, &[0, 1, 2, 3]);
    let forger = service(
        &world.net,
        &world.relay,
        &world.clock,
        &data,
        hold(&world.net, &[0, 1, 2, 3], None),
        false,
    );
    world.relay.refuse_round.store(true, Ordering::SeqCst);
    let ends = world.slot(&[&forger], 1).await;
    assert!(
        matches!(&ends[0], Err(message) if message.contains("incompatible_protocol")),
        "{ends:?}"
    );
    assert!(world.relay.posted().is_empty());
    assert_eq!(world.relay.tip_height(), 1);
    world.relay.refuse_round.store(false, Ordering::SeqCst);
    assert_eq!(world.forged(&[&forger], 2).await, 2);
}

/// A relay that states a tip far above what the forger's own clock allows is not signed on, and
/// the record is not raised: the chain has had one slot, so its height cannot pass 2. The same
/// relay stating an honest tip is signed on at once.
#[tokio::test]
async fn a_tip_the_clock_cannot_reach_is_not_signed_on_and_the_record_is_not_raised() {
    let world = World::new("");
    let data = Scratch::new("fsl-j503-tip");
    seed_records(&world.net, &data, &[0, 1, 2, 3]);
    let forger = service(
        &world.net,
        &world.relay,
        &world.clock,
        &data,
        hold(&world.net, &[0, 1, 2, 3], None),
        false,
    );
    let producer = world.relay.producer_of(1);
    for lie in [3, 1_000, u32::MAX - 2] {
        *world.relay.height_lie.lock().unwrap() = Some(lie);
        let ends = world.slot(&[&forger], 1).await;
        assert!(
            matches!(
                &ends[0],
                Ok(AttemptEnd::Unsigned(SignFailure::AboveClock(above))) if above.ceiling == 2
            ),
            "{lie}: {ends:?}"
        );
        assert!(world.relay.posted().is_empty(), "{lie}");
        let on_disk = ValidatorRecords::open(&data.dir, &chain_of(&world.net)).unwrap();
        assert_eq!(on_disk.get(&producer).unwrap().last.height, 1, "{lie}");
    }
    *world.relay.height_lie.lock().unwrap() = None;
    assert_eq!(world.forged(&[&forger], 1).await, 2);
    let on_disk = ValidatorRecords::open(&data.dir, &chain_of(&world.net)).unwrap();
    assert_eq!(on_disk.get(&producer).unwrap().last.height, 2);
}

/// The same bound on the validator's latest block that the relay states.
#[tokio::test]
async fn a_latest_block_the_clock_cannot_reach_is_not_signed_on() {
    let world = World::new("");
    let data = Scratch::new("fsl-j503-latest");
    seed_records(&world.net, &data, &[0, 1, 2, 3]);
    let forger = service(
        &world.net,
        &world.relay,
        &world.clock,
        &data,
        hold(&world.net, &[0, 1, 2, 3], None),
        false,
    );
    let producer = world.relay.producer_of(1);
    *world.relay.own_latest_lie.lock().unwrap() = Some(1_000_000);
    let ends = world.slot(&[&forger], 1).await;
    assert!(
        matches!(
            &ends[0],
            Ok(AttemptEnd::Unsigned(SignFailure::AboveClock(above))) if above.value == 1_000_000
        ),
        "{ends:?}"
    );
    assert!(world.relay.posted().is_empty());
    let on_disk = ValidatorRecords::open(&data.dir, &chain_of(&world.net)).unwrap();
    assert_eq!(on_disk.get(&producer).unwrap().last.height, 1);
    *world.relay.own_latest_lie.lock().unwrap() = None;
    assert_eq!(world.forged(&[&forger], 1).await, 2);
}

/// The attester's window is anchored on the round of the forger's own clock: a relay that states a
/// round far ahead of the chain's does not move it.
#[tokio::test]
async fn a_round_the_relay_states_beyond_the_clock_is_not_what_the_attester_is_told() {
    let world = World::new("");
    let data = Scratch::new("fsl-j506");
    seed_records(&world.net, &data, &[0, 1, 2, 3]);
    let schedule = Schedule::new(0);
    let validators = vec![ForgeValidator {
        address: world.net.validators[0].account.address,
        keys: vec![ValidatorKey::new(
            Arc::new(NetKey {
                net: world.net.clone(),
                index: 0,
            }),
            schedule.clone(),
        )],
    }];
    let forger = service(
        &world.net,
        &world.relay,
        &world.clock,
        &data,
        validators,
        false,
    );
    *world.relay.round_lie.lock().unwrap() = Some(5_000);
    // Slot 1 is in round 1, slot 4 in round 2.
    let _ = world.slot(&[&forger], 1).await;
    assert_eq!(schedule.seen(), Some(1));
    let _ = world.slot(&[&forger], 4).await;
    assert_eq!(schedule.seen(), Some(2));
    // An honest relay says the same.
    *world.relay.round_lie.lock().unwrap() = None;
    let _ = world.slot(&[&forger], 5).await;
    assert_eq!(schedule.seen(), Some(2));
    let _ = world.slot(&[&forger], 8).await;
    assert_eq!(schedule.seen(), Some(3));
}

/// After a standstill of more than a round, the relay asks for the round of its tip, which is rounds
/// behind the forger's clock: the attester signs it, so that the validators can be counted online
/// again and the chain can go on. The window around the clock stays, and no round above the clock
/// is signed.
#[tokio::test]
async fn after_a_standstill_the_round_of_the_relays_tip_is_signed_and_none_above_the_clock() {
    let world = World::new("");
    let data = Scratch::new("fsl-standstill");
    seed_records(&world.net, &data, &[0, 1, 2, 3]);
    let schedule = Schedule::new(0);
    let address = world.net.validators[0].account.address;
    let key = || {
        Arc::new(NetKey {
            net: world.net.clone(),
            index: 0,
        })
    };
    let validators = vec![ForgeValidator {
        address,
        keys: vec![ValidatorKey::new(key(), schedule.clone())],
    }];
    let forger = service(
        &world.net,
        &world.relay,
        &world.clock,
        &data,
        validators,
        false,
    );
    let (_trigger, shutdown) = ShutdownSignal::new();
    let link = UnusedLink {
        net: world.net.clone(),
        index: 0,
    };
    let attester = Attester::new(
        link,
        address,
        key(),
        chain_of(&world.net),
        "0.4.2".to_owned(),
        schedule.clone(),
        shutdown,
    )
    .unwrap();
    // The chain stands at its first block: nothing posted is taken.
    world.relay.leave_posted.store(true, Ordering::SeqCst);
    let tip_slot = world.relay.with_state(|state| state.tip().timestamp) / BLOCK_TIME;
    let round_of = |slot: u32| u32::try_from(world.relay.round_at(slot).current).unwrap();
    let tip = round_of(tip_slot);
    let _ = world.slot(&[&forger], 5 * SEATS).await;
    let clock = round_of(5 * SEATS);
    assert_eq!(schedule.seen(), Some(clock));
    assert!(clock >= tip + 3, "tip {tip}, clock {clock}");
    assert_eq!(world.relay.tip_height(), 1);
    assert!(attester.attest(tip).is_ok(), "the round of the tip");
    for round in [clock - 1, clock, clock + 1] {
        assert!(attester.attest(round).is_ok(), "round {round}");
    }
    for round in [tip + 1, clock - 2, clock + 2, clock + 3] {
        assert_eq!(
            attester.attest(round),
            Err(AttestError::Window {
                round,
                known: clock
            }),
            "round {round}"
        );
    }
}
