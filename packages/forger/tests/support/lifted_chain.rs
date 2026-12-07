//! A chain that counts its rounds by slot from its genesis, headless, with or without the finality
//! fields lifted at height 1 (`finality.fieldsFrom`), or enforcing finality from there
//! (`finality.rulesFrom`, [`World::enforced`]): the relay is a stand-in that answers from a real
//! state machine the way a node's relay does (the round of the clock's slot, the roster and the
//! keys in force for it, the reward of the entry in force for it), hands every posted block to the
//! block processor, and gives the forger a finality view from the finality crate's tally, which it
//! applies to every block the processor takes. On a chain that enforces finality the round a block
//! opens is the state's plan with the gated set change, and the view carries the state's tally, the
//! set sequence of the round of the clock's slot and each validator's withheld bound (the node's
//! committed view's, `heartwood_blockchain::committed::withheld_bounds`), as a node's relay gives
//! them.
//!
//! The view is the node's side of the forger link (`getFinalityView`), which the node builds in a
//! later step: here it is a stand-in, fed from the same crate the node will use. Its knobs give the
//! forger ordinary, legal answers that do not suit it: no view at all, a view of another tip, or a
//! view whose expected prevoted height is below the one the forger signed.
//!
//! Every block here is built from legal inputs: the forger's, with the keys the chain registered or
//! the replacement a key update carried, and the production builders for the transactions. No byte
//! of a block is altered. The module is shared by the forger's tests and the forge replay of the
//! harness, which include it with the processor's test network (`common`).

#![allow(
    dead_code,
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing,
    clippy::missing_panics_doc,
    clippy::unwrap_used,
    clippy::expect_used
)]

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use heartwood_blockchain::chain_state::{opened_at, params_for_next, params_of_round, round_rules};
use heartwood_blockchain::committed::withheld_bounds;
use heartwood_blockchain::{ProcessError, Processed};
use heartwood_crypto::Milestones;
use heartwood_crypto::blocks::{BlockHeader, BlockId, decode_block};
use heartwood_crypto::transactions::builders::Builder;
use heartwood_crypto::transactions::types::Operation;
use heartwood_crypto::transactions::{Transaction, public_key_of};
use heartwood_finality::{HeaderVotes, Params as FinalityParams, Tally};
use heartwood_forger::attestation::Schedule;
use heartwood_forger::errors::RelayError;
use heartwood_forger::forger_service::{
    AttemptEnd, ForgeValidator, ForgerParts, ForgerService, ValidatorKey,
};
use heartwood_forger::seams::{Deadline, ForgerEvent, ForgingTransactions, RelayLink};
use heartwood_forger::signing_record_by_validator::ValidatorRecords;
use heartwood_forger::{KeySignError, KeySigner};
use heartwood_kernel::{Clock, scheduled_index};
use heartwood_p2p_wire::RouteId;
use heartwood_p2p_wire::codecs::peer::StatusReply;
use heartwood_p2p_wire::internal::finality_view::{FinalityView, ViewEntry};
use heartwood_p2p_wire::internal::{
    CurrentRound, LastBlockData, NetworkState, NetworkStateStatus, QuorumDetails, ValidatorWallet,
};
use heartwood_primitives::mldsa::{AnyPublicKey, AnySignature};
use heartwood_primitives::signing::{SigningMessage, sign};
use heartwood_primitives::{Address, AnySecretKey, ChainIdentity, Hrp, KeyRole, hex};
use heartwood_state::State;
use heartwood_state::round_state::{RewardRules, plan_round};
use heartwood_state::slot_rounds::{Parent, consensus_key_for, reward_for_in};
use serde_json::Map;

use super::common::{self, Actor, BURN_MINIMUM, LATE, Net, SECONDARY, Scratch, TIERS};

/// Seats, and so slots in a round.
pub const SEATS: u32 = 4;
/// Seconds of a slot.
pub const BLOCK_TIME: u32 = 8;

/// The milestone file of a network by slot from the genesis block with four seats and the tiers,
/// whose first entry lifts the finality fields when `lifted`.
pub fn file(lifted: bool) -> String {
    let fields_from = if lifted {
        r#", "finality.fieldsFrom": true"#
    } else {
        ""
    };
    format!(
        r#"{{"milestones": [{{"height": 1, "activeValidators": {SEATS}, "blockTime": {BLOCK_TIME},
        "block.headerVersions": [1], "transaction.formats": [1], "feeBasisPoints": 9000,
        "block.maxTransactions": 150, "block.maxPayload": 4194304,
        "block.maxTransactionBytes": 32768, "validator.revokeDelay": 5,
        "dynamicFees.minFee": "31250000000000", "dynamicFees.witnessAllowance": {{"ml-dsa-65": 3000}},
        "dynamicFees.addonBytes": {{"transfer": 85, "validatorUpdate": 98}}, "names.listVersion": 1,
        "burn.minimumAmount": "{BURN_MINIMUM}",
        "reward.tiers": ["{}", "{}", "{}", "{}", "{}"], "reward.secondary": "{SECONDARY}",
        "voteWeight.supplyThresholdBasisPoints": 500, "finality.roundsBySlot": true{fields_from},
        "donations": [{{"address": "{}", "basisPoints": 500}}, {{"address": "{}", "basisPoints": 250}}]}}]}}"#,
        TIERS[0],
        TIERS[1],
        TIERS[2],
        TIERS[3],
        TIERS[4],
        Address::from_bytes([0x60; 32]).to_text(Hrp::Tice),
        Address::from_bytes([0x61; 32]).to_text(Hrp::Tice),
    )
}

/// The funded accounts of a network of [`file_enforced`] besides the validators: each of the
/// twenty-four accounts holds a twenty-fourth of the supply, under the five percent a vote may
/// weigh, so one vote seats a registered validator.
pub const OTHERS_ENFORCED: usize = 20;

/// The milestone file of a network by slot from the genesis block with four seats that lifts the
/// finality fields and enforces finality in its first entry, with an election check every
/// `cadence` rounds, and that admits validator registrations and votes.
pub fn file_enforced(cadence: u32) -> String {
    format!(
        r#"{{"milestones": [{{"height": 1, "activeValidators": {SEATS}, "blockTime": {BLOCK_TIME},
        "block.headerVersions": [1], "transaction.formats": [1], "feeBasisPoints": 9000,
        "block.maxTransactions": 150, "block.maxPayload": 4194304,
        "block.maxTransactionBytes": 32768, "validator.revokeDelay": 5,
        "dynamicFees.minFee": "31250000000000", "dynamicFees.witnessAllowance": {{"ml-dsa-65": 3000}},
        "dynamicFees.addonBytes": {{"transfer": 85, "validatorUpdate": 98, "validatorRegistration": 98, "vote": 98}},
        "names.listVersion": 1, "burn.minimumAmount": "{BURN_MINIMUM}",
        "reward.tiers": ["{}", "{}", "{}", "{}", "{}"], "reward.secondary": "{SECONDARY}",
        "voteWeight.supplyThresholdBasisPoints": 500,
        "vote": {{"minEntries": 1, "maxEntries": 53, "maxBasisPointsPerValidator": 10000,
        "maxContentBytes": 1280}},
        "finality.roundsBySlot": true, "finality.fieldsFrom": true, "finality.rulesFrom": true,
        "finality.electionCheckRounds": {cadence},
        "donations": [{{"address": "{}", "basisPoints": 500}}, {{"address": "{}", "basisPoints": 250}}]}}]}}"#,
        TIERS[0],
        TIERS[1],
        TIERS[2],
        TIERS[3],
        TIERS[4],
        Address::from_bytes([0x60; 32]).to_text(Hrp::Tice),
        Address::from_bytes([0x61; 32]).to_text(Hrp::Tice),
    )
}

/// The network of [`file_enforced`].
pub fn net_enforced(cadence: u32) -> Arc<Net> {
    net_enforced_from(&file_enforced(cadence))
}

/// The milestone file of [`file_enforced`] with the penalty values `J`
/// (`finality.jailElectionChecks`) and `R` (`finality.withheldRounds`) in its first entry.
pub fn file_penalised(cadence: u32, jail: u32, withheld: u32) -> String {
    file_enforced(cadence).replace(
        r#""finality.rulesFrom": true,"#,
        &format!(
            r#""finality.rulesFrom": true, "finality.jailElectionChecks": {jail},
        "finality.withheldRounds": {withheld},"#
        ),
    )
}

/// The milestone file of [`file_enforced`] with the stall thresholds of a gate network in its first
/// entry: the alert after 1 round without an advance of the finalized height, the pause after 2.
pub fn file_stalling(cadence: u32) -> String {
    file_enforced(cadence).replace(
        r#""finality.rulesFrom": true,"#,
        r#""finality.rulesFrom": true, "finality.stallAlertRounds": 1,
        "finality.stallPauseRounds": 2,"#,
    )
}

fn net_enforced_from(text: &str) -> Arc<Net> {
    let milestones = Milestones::load(text, Hrp::Tice).expect("the enforcing milestones");
    Arc::new(Net::with_milestones(
        u8::try_from(SEATS).expect("seats"),
        OTHERS_ENFORCED,
        milestones,
    ))
}

/// The network of [`file`].
pub fn net(lifted: bool) -> Arc<Net> {
    let milestones = Milestones::load(&file(lifted), Hrp::Tice).expect("the milestones by slot");
    Arc::new(Net::with_milestones(
        u8::try_from(SEATS).expect("seats"),
        3,
        milestones,
    ))
}

/// The chain binding of `net`.
pub fn chain_of(net: &Net) -> ChainIdentity {
    ChainIdentity {
        chain_id: common::CHAIN_ID,
        genesis_hash: *net.genesis.id.as_bytes(),
        hrp: Hrp::Tice,
    }
}

/// The finality parameters of the stand-in's tally: four seats, `T = 3`, `W = 11`.
pub fn finality_params() -> FinalityParams {
    FinalityParams::scaled(u8::try_from(SEATS).expect("seats"))
}

/// A manual wall clock, in milliseconds since the Unix epoch (the network's epoch is 0).
#[derive(Debug, Default)]
pub struct ManualClock(AtomicI64);

impl Clock for ManualClock {
    fn now_ms(&self) -> i64 {
        self.0.load(Ordering::SeqCst)
    }
}

impl ManualClock {
    /// Half a second into `slot`.
    pub fn set_slot(&self, slot: u32) {
        let seconds = i64::from(slot) * i64::from(BLOCK_TIME);
        self.0.store(seconds * 1_000 + 500, Ordering::SeqCst);
    }
}

/// A consensus key of the network's validators, signing through the harness's secret.
pub struct NetKey {
    pub net: Arc<Net>,
    pub index: usize,
}

impl KeySigner for NetKey {
    fn public_key(&self) -> AnyPublicKey {
        public_key_of(&self.net.validators[self.index].consensus)
    }

    fn sign(&self, payload: &SigningMessage) -> Result<AnySignature, KeySignError> {
        Ok(sign(&self.net.validators[self.index].consensus, payload)?)
    }
}

/// A consensus key the network did not generate (a replacement).
pub struct HeldKey {
    pub secret: AnySecretKey,
}

impl KeySigner for HeldKey {
    fn public_key(&self) -> AnyPublicKey {
        public_key_of(&self.secret)
    }

    fn sign(&self, payload: &SigningMessage) -> Result<AnySignature, KeySignError> {
        Ok(sign(&self.secret, payload)?)
    }
}

/// What the relay's finality view says, in place of the tally's: legal values that do not suit
/// the forger.
#[derive(Debug, Default)]
pub struct ViewKnobs {
    /// The relay gives no view (it does not serve the route).
    pub off: AtomicBool,
    /// The relay gives this many views more, and then none (its view source stops between calls).
    pub views_left: Mutex<Option<u32>>,
    /// The height of the tip the view is of, instead of the relay's tip.
    pub tip_height: Mutex<Option<u32>>,
    /// The id of the tip the view is of, instead of the relay's tip's.
    pub tip_id: Mutex<Option<BlockId>>,
    /// The expected prevoted height the view says, instead of the tally's.
    pub expected: Mutex<Option<u32>>,
    /// The latest block the view names for every validator asked, instead of the chain's.
    pub own_latest: Mutex<Option<u32>>,
}

/// A relay on a chain by slot that answers from a real state, processes what is posted and keeps
/// the finality tally of its chain.
pub struct LiftedRelay {
    pub net: Arc<Net>,
    pub clock: Arc<ManualClock>,
    pub state: Mutex<State>,
    pub pool: Mutex<Vec<Vec<u8>>>,
    pub posted: Mutex<Vec<Vec<u8>>>,
    pub outcomes: Mutex<Vec<Result<Processed, ProcessError>>>,
    /// The blocks the processor took, by height.
    pub blocks: Mutex<BTreeMap<u32, Vec<u8>>>,
    /// The height of each validator's latest block that the processor took.
    pub latest: Mutex<BTreeMap<Address, u32>>,
    /// The tally of the chain from the genesis block (the anchor), every block applied.
    pub tally: Mutex<Tally>,
    /// The expected prevoted height the tally gave for each height, before the block there.
    pub expected_at: Mutex<BTreeMap<u32, u32>>,
    pub view: ViewKnobs,
    /// Whether the relay keeps a posted block without handing it to the processor.
    pub leave_posted: AtomicBool,
}

impl LiftedRelay {
    pub fn new(net: &Arc<Net>, clock: &Arc<ManualClock>) -> Arc<LiftedRelay> {
        let state = net.genesis_state();
        let members: Vec<Address> = state.round().order().to_vec();
        let tally = Tally::anchored(&finality_params(), state.height(), &members)
            .expect("the tally anchored at the genesis block");
        Arc::new(LiftedRelay {
            net: net.clone(),
            clock: clock.clone(),
            state: Mutex::new(state),
            pool: Mutex::default(),
            posted: Mutex::default(),
            outcomes: Mutex::default(),
            blocks: Mutex::default(),
            latest: Mutex::default(),
            tally: Mutex::new(tally),
            expected_at: Mutex::default(),
            view: ViewKnobs::default(),
            leave_posted: AtomicBool::new(false),
        })
    }

    pub fn with_state<T>(&self, read: impl FnOnce(&State) -> T) -> T {
        read(&self.state.lock().unwrap_or_else(PoisonError::into_inner))
    }

    pub fn set_pool(&self, transactions: &[Transaction<Operation>]) {
        *self.pool.lock().unwrap() = transactions.iter().map(|t| t.bytes().to_vec()).collect();
    }

    pub fn posted(&self) -> Vec<Vec<u8>> {
        self.posted.lock().unwrap().clone()
    }

    pub fn tip_height(&self) -> u32 {
        self.with_state(State::height)
    }

    /// The slot of the clock.
    pub fn clock_slot(&self) -> u32 {
        let seconds = self.clock.now_ms().div_euclid(1_000);
        u32::try_from(seconds / i64::from(BLOCK_TIME)).expect("a slot")
    }

    /// The round answer a node gives in `slot`: the round of the slot (the state's own, or the
    /// round a block there would open, planned from the ledger at the tip and shuffled for its
    /// number), each seated validator with the consensus key in force for the round, the reward
    /// of the entry in force for it, and, as the node lists them, every registered validator by
    /// name with the consensus key of its record.
    pub fn round_at(&self, slot: u32) -> CurrentRound {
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
            match state.rules() {
                // The state's plan with the gated set change that is due.
                Some(_) => {
                    state
                        .plan_opening(&rules, number, params)
                        .expect("a plan")
                        .0
                }
                None => plan_round(state.ledger(), number, params).expect("a planned round"),
            }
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
        let mut registered: Vec<_> = state.ledger().validators().iter().collect();
        registered.sort_by(|a, b| a.name.as_str().cmp(b.name.as_str()));
        let all_validators = (registered.iter())
            .map(|record| {
                let key = &record.keys.consensus.key;
                ValidatorWallet::of_validator(
                    &hex::encode(key.as_bytes()),
                    record.name.as_str(),
                    &record.account,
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
        fields.insert("height".to_owned(), state.height().into());
        fields.insert("id".to_owned(), hex::encode(tip.id.as_bytes()).into());
        fields.insert("timestamp".to_owned(), tip.timestamp.into());
        CurrentRound {
            all_validators,
            can_forge: true,
            current: u64::from(number),
            current_forger: Some(wallets[index].clone()),
            validators: wallets.clone(),
            last_block: LastBlockData::new(fields).expect("a tip"),
            next_forger: Some(wallets[next].clone()),
            reward: reward.to_string(),
            timestamp: i64::from(timestamp),
        }
    }

    /// The set sequence of the round of the block after the tip in `slot`: the state's round's, or
    /// that of the round a block there would open (0 on a chain that does not enforce finality).
    pub fn set_sequence_at(&self, slot: u32) -> u32 {
        let state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let rules = round_rules(&self.net.milestones, state.height() + 1).expect("round rules");
        let number = rules
            .scheme()
            .round_of_slot(slot, u32::from(rules.seats()))
            .expect("a round");
        if number <= state.round().number() || state.rules().is_none() {
            return state.set_sequence();
        }
        let params = params_for_next(&self.net.milestones, &rules, &state, slot * BLOCK_TIME)
            .expect("the values in force");
        state
            .plan_opening(&rules, number, params)
            .expect("a plan")
            .1
    }

    /// The processor takes `bytes` as the chain's next block, and the tally applies its header (on
    /// a chain that enforces finality the state's own tally does, with the seats its set changes
    /// give).
    pub fn take_block(&self, bytes: &[u8]) {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let enforced = state.rules().is_some();
        let expected = match state.tally().filter(|_| enforced) {
            Some(tally) => tally.expected_max_height_prevoted(),
            None => self.tally.lock().unwrap().expected_max_height_prevoted(),
        };
        let outcome = self.net.process(&mut state, bytes.to_vec(), LATE);
        if outcome.is_ok() {
            let block = decode_block(bytes, |_, _| true, true).expect("a block");
            let header = block.header;
            let producer = Address::from_bytes(header.producer);
            self.latest.lock().unwrap().insert(producer, header.height);
            self.blocks
                .lock()
                .unwrap()
                .insert(header.height, bytes.to_vec());
            self.expected_at
                .lock()
                .unwrap()
                .insert(header.height, expected);
            if enforced {
                self.outcomes.lock().unwrap().push(outcome);
                return;
            }
            self.tally
                .lock()
                .unwrap()
                .apply(&HeaderVotes {
                    height: header.height,
                    producer,
                    max_height_previously_forged: header.max_height_previously_forged,
                    max_height_prevoted: header.max_height_prevoted,
                    block_id: block.id,
                })
                .expect("the tally applies a block the processor took");
        }
        self.outcomes.lock().unwrap().push(outcome);
    }

    /// The header of the block at `height`.
    pub fn header(&self, height: u32) -> BlockHeader {
        let bytes = self.blocks.lock().unwrap()[&height].clone();
        decode_block(&bytes, |_, _| true, true)
            .expect("a block")
            .header
    }

    /// The validator account that produced the block at `height`.
    pub fn producer(&self, height: u32) -> Address {
        Address::from_bytes(self.header(height).producer)
    }
}

impl RelayLink for LiftedRelay {
    async fn get_round(&self) -> Result<CurrentRound, RelayError> {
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
            node_height: Some(height),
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
        Err(RelayError::not_served(RouteId::GetStatus))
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
        Ok(self
            .latest
            .lock()
            .unwrap()
            .get(validator)
            .copied()
            .unwrap_or(0))
    }

    async fn finality_view(
        &self,
        validators: &[Address],
        _deadline: Deadline,
    ) -> Result<FinalityView, RelayError> {
        let spent = (self.view.views_left.lock().unwrap().as_mut())
            .is_some_and(|left| left.checked_sub(1).map(|rest| *left = rest).is_none());
        if self.view.off.load(Ordering::SeqCst) || spent {
            return Err(RelayError::not_served(RouteId::GetFinalityView));
        }
        let (tip, id) = self.with_state(|s| (s.height(), s.tip().id));
        // On a chain that enforces finality the state keeps the tally the rules read.
        let enforced = self.with_state(|s| s.rules().is_some().then(|| s.tally().cloned()));
        let tally = match enforced.flatten() {
            Some(tally) => tally,
            None => self.tally.lock().unwrap().clone(),
        };
        let bounds = self.with_state(withheld_bounds);
        let latest = self.latest.lock().unwrap();
        let own_latest = (validators.iter())
            .map(|validator| ViewEntry {
                validator: *validator,
                height: (*self.view.own_latest.lock().unwrap())
                    .unwrap_or_else(|| latest.get(validator).copied().unwrap_or(0)),
                withheld_until_round: (bounds.iter())
                    .find(|(account, _)| account == validator.as_bytes())
                    .map_or(0, |(_, bound)| *bound),
            })
            .collect();
        Ok(FinalityView::with_entries(
            (*self.view.tip_height.lock().unwrap()).unwrap_or(tip),
            (*self.view.tip_id.lock().unwrap()).unwrap_or(id),
            (*self.view.expected.lock().unwrap())
                .unwrap_or_else(|| tally.expected_max_height_prevoted()),
            tally.finalized_height(),
            self.set_sequence_at(self.clock_slot()),
            own_latest,
        )
        .expect("a view"))
    }

    async fn get_block(
        &self,
        height: u32,
        _deadline: Deadline,
    ) -> Result<Option<Vec<u8>>, RelayError> {
        Ok(self.blocks.lock().unwrap().get(&height).cloned())
    }

    async fn sync_with_network(&self) -> Result<(), RelayError> {
        Ok(())
    }

    async fn emit_event(&self, _event: ForgerEvent) {}

    fn dispose(&self) {}
}

/// Every validator of the network with its registered key, active from round 0; `replacement`
/// gives the validator at its index a second key, active from the round it names, and ends the
/// registered key there.
pub fn hold_all(
    net: &Arc<Net>,
    replacement: Option<(usize, &Arc<HeldKey>, u32)>,
) -> Vec<ForgeValidator> {
    (0..net.validators.len())
        .map(|index| {
            let registered = Arc::new(NetKey {
                net: net.clone(),
                index,
            });
            let keys = match replacement.filter(|(target, _, _)| *target == index) {
                Some((_, key, from)) => {
                    let schedule = Schedule::new(0);
                    schedule.set(0, Some(from));
                    vec![
                        ValidatorKey::new(registered, schedule),
                        ValidatorKey::new(key.clone(), Schedule::new(from)),
                    ]
                }
                None => vec![ValidatorKey::new(registered, Schedule::new(0))],
            };
            ForgeValidator {
                address: net.validators[index].account.address,
                keys,
            }
        })
        .collect()
}

/// A forger over `relay` that holds `validators` and signs under the records of the finality
/// release in `dir`, started with `--first-start-without-record` (a validator with no record and
/// no block on the chain forges, and its first signature writes its record).
pub fn first_start_service(
    net: &Arc<Net>,
    relay: &Arc<LiftedRelay>,
    clock: &Arc<ManualClock>,
    dir: &Scratch,
    validators: Vec<ForgeValidator>,
) -> ForgerService<LiftedRelay> {
    // A validator with a block on the chain is rebuilt; one with none is said never to have signed.
    let signed: Vec<Address> = (2..=relay.tip_height())
        .map(|height| relay.producer(height))
        .collect();
    let never: Vec<Address> = (validators.iter())
        .map(|validator| validator.address)
        .filter(|address| !signed.contains(address))
        .collect();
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
    let first_start = heartwood_forger::forger_service::FirstStart {
        rebuild: true,
        never_signed: heartwood_forger::forger_service::NeverSigned::Only(never),
    };
    ForgerService::open_with(parts, &dir.dir, first_start).expect("a service")
}

/// The records on disk in `dir`, as a start reads them.
pub fn records_in(net: &Net, dir: &Scratch) -> ValidatorRecords {
    ValidatorRecords::open(&dir.dir, &chain_of(net)).expect("the records")
}

/// The transaction that makes `replacement` the consensus key of validator `index`.
pub fn replace_key(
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

/// The transaction that registers `account` as a validator named `name`, with the consensus key
/// `consensus` and the node key `node`.
pub fn register_validator(
    net: &Net,
    state: &State,
    account: &Actor,
    name: &str,
    (consensus, node): (&AnySecretKey, &AnySecretKey),
) -> Transaction<Operation> {
    net.signed(state, account, &|builder: &Builder<'_>| {
        builder
            .validator_register(
                Some(name),
                builder
                    .prove(KeyRole::Consensus, consensus)
                    .expect("a proof"),
                builder.prove(KeyRole::Node, node).expect("a proof"),
            )
            .expect("a registration")
    })
}

/// A network, its relay and its clock.
pub struct World {
    pub net: Arc<Net>,
    pub relay: Arc<LiftedRelay>,
    pub clock: Arc<ManualClock>,
}

impl World {
    pub fn new(lifted: bool) -> World {
        World::on(net(lifted))
    }

    /// A world on the network of [`file_enforced`]: finality is enforced from height 1.
    pub fn enforced(cadence: u32) -> World {
        World::on(net_enforced(cadence))
    }

    /// A world on the network of [`file_penalised`].
    pub fn penalised(cadence: u32, jail: u32, withheld: u32) -> World {
        World::on(net_enforced_from(&file_penalised(cadence, jail, withheld)))
    }

    /// A world on the network of [`file_stalling`].
    pub fn stalling(cadence: u32) -> World {
        World::on(net_enforced_from(&file_stalling(cadence)))
    }

    fn on(net: Arc<Net>) -> World {
        let clock = Arc::new(ManualClock::default());
        let relay = LiftedRelay::new(&net, &clock);
        World { net, relay, clock }
    }

    /// The validator the round of `slot` schedules for it.
    pub fn producer_of(&self, slot: u32) -> Address {
        let round = self.relay.round_at(slot);
        round
            .current_forger
            .expect("a forger")
            .address(Hrp::Tice)
            .expect("an address")
    }

    /// The index of `address` among the network's validators.
    pub fn index_of(&self, address: &Address) -> usize {
        (0..self.net.validators.len())
            .find(|i| self.net.validators[*i].account.address == *address)
            .expect("a validator of the network")
    }

    /// `service` tries `slot`: the clock goes half a second into it.
    pub async fn attempt(
        &self,
        service: &ForgerService<LiftedRelay>,
        slot: u32,
    ) -> Result<AttemptEnd, String> {
        self.clock.set_slot(slot);
        (service.attempt_slot(true).await).map_err(|failure| failure.to_string())
    }

    /// `service` forges `slot`, and the processor takes the block: its height.
    pub async fn forged(&self, service: &ForgerService<LiftedRelay>, slot: u32) -> u32 {
        let end = self.attempt(service, slot).await;
        let Ok(AttemptEnd::Forged { height, .. }) = end else {
            panic!("slot {slot}: {end:?}");
        };
        let outcomes = self.relay.outcomes.lock().unwrap();
        let last = outcomes.last().expect("the processor was given the block");
        assert!(
            last.is_ok(),
            "slot {slot}: the processor refused the block: {last:?}"
        );
        height
    }

    /// Every outcome so far is the processor's acceptance, and there are `count` of them.
    pub fn accepted(&self, count: usize) {
        let outcomes = self.relay.outcomes.lock().unwrap();
        assert_eq!(outcomes.len(), count, "{outcomes:?}");
        for outcome in outcomes.iter() {
            assert!(outcome.is_ok(), "{outcome:?}");
        }
    }

    /// A transfer from `others[from]`, for the next block.
    pub fn transfer(&self, from: usize, amount: u128) -> Transaction<Operation> {
        let to = self.net.others[(from + 1) % self.net.others.len()].address;
        self.relay
            .with_state(|state| self.net.transfer(state, from, to, amount))
    }
}

/// The milestone file of [`file`] with the fields lifted and finality enforced from the lift
/// (`finality.rulesFrom` in the first entry).
pub fn file_lift_enforced() -> String {
    file(true).replace(
        r#""finality.fieldsFrom": true"#,
        r#""finality.fieldsFrom": true, "finality.rulesFrom": true"#,
    )
}

/// The network of [`file_lift_enforced`].
pub fn net_lift_enforced() -> Arc<Net> {
    let milestones = Milestones::load(&file_lift_enforced(), Hrp::Tice)
        .expect("the enforced milestones by slot");
    Arc::new(Net::with_milestones(
        u8::try_from(SEATS).expect("seats"),
        3,
        milestones,
    ))
}

impl World {
    /// The world of [`net_lift_enforced`]: the fields lifted and finality enforced from the lift.
    pub fn lift_enforced() -> World {
        World::on(net_lift_enforced())
    }
}
