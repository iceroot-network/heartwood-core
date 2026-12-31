//! The forger over a real chain, headless: the relay is a stand-in that answers from a real state
//! machine (the round, the reward, the network state, the pool) and hands every posted block to
//! the block processor. No network, no clock but a manual one. The network, its keys and the
//! reference block builder are the blockchain crate's test harness, included as it stands, so
//! that "equal to the reference" means equal to the state crate's own arithmetic.
//!
//! Every block here is built from legal inputs: the forger's, the harness's and signatures by the
//! keys the chain registered.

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

use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use common::{
    Actor, CHAIN_ID, Knobs, LATE, Limits, Net, POLICY, SECONDARY, Scratch, TIERS, milestones,
};
use heartwood_blockchain::{BlockProcess, BlockProcessor, IncomingBlock, ProcessContext};
use heartwood_blockchain::{ProcessError, Processed};
use heartwood_crypto::blocks::economics::EconomicResults;
use heartwood_crypto::blocks::{BlockHeader, BlockWitness, decode_block};
use heartwood_crypto::transactions::MemberKey;
use heartwood_crypto::transactions::builders::Builder;
use heartwood_crypto::transactions::types::Operation;
use heartwood_crypto::transactions::{Transaction, public_key_of};
use heartwood_forger::attestation::{Attester, Schedule};
use heartwood_forger::block::{BlockRules, Cut, choose, economics, withhold};
use heartwood_forger::errors::RelayError;
use heartwood_forger::first_start::{self, FirstStartRefusal};
use heartwood_forger::forger_service::{
    AttemptEnd, FirstStart, ForgeValidator, ForgerParts, ForgerService, NeverSigned, SignFailure,
    ValidatorKey, scheduled_producer,
};
use heartwood_forger::restart::{self, ChainFacts, ConfirmError, RestartRefusal, Skip};
use heartwood_forger::seams::{
    AttestLink, Deadline, ForgerEvent, ForgingTransactions, RelayLink, ShutdownSignal, Signed,
};
use heartwood_forger::signing_record_by_key::{self, KeyIdRecord};
use heartwood_forger::signing_record_by_validator::{SigningRecordByValidator, ValidatorRecords};
use heartwood_forger::{KeySignError, KeySigner};
use heartwood_kernel::Clock;
use heartwood_p2p_wire::RouteId;
use heartwood_p2p_wire::codecs::peer::StatusReply;
use heartwood_p2p_wire::internal::finality_view::FinalityView;
use heartwood_p2p_wire::internal::{
    AttestationRequest, CurrentRound, LastBlockData, NetworkState, NetworkStateStatus, OwnLatest,
    QuorumDetails, ValidatorWallet,
};
use heartwood_primitives::mldsa::{
    AnyPublicKey, AnySignature, InputKind, MlDsaSeed, VerifyOutcome,
};
use heartwood_primitives::signing::{SigningMessage, sign, verify_outcome};
use heartwood_primitives::{
    Address, Amount, AnySecretKey, ChainIdentity, Hrp, KeyId, KeyRole, SigningTag, hex,
};
use heartwood_state::State;
use heartwood_state::economics::{EconomicsRules, block_economics};
use heartwood_state::round_state::{RewardRules, reward_for};
use heartwood_transactions::pool_query::tx_rules;
use serde_json::Map;
use zeroize::Zeroizing;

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

fn no_response() -> RelayError {
    RelayError::HostNoResponse {
        hosts: "stand-in".to_owned(),
    }
}

thread_local! {
    /// The lines this thread logs while a test holds a capture.
    static CAPTURE: std::cell::RefCell<Option<Arc<Mutex<Vec<u8>>>>> =
        const { std::cell::RefCell::new(None) };
}

/// The capture of a test whose lines are written on the threads that block (the signing call): a
/// thread with no capture of its own writes here. Other tests' lines land here while a test holds
/// it, so such a test looks only for lines no other test writes.
static ANY_THREAD: Mutex<Option<Arc<Mutex<Vec<u8>>>>> = Mutex::new(None);

/// Where the tests' subscriber writes: to the capture of the thread that logged, if it has one,
/// else to [`ANY_THREAD`]'s.
struct ToCapture;

impl std::io::Write for ToCapture {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        CAPTURE.with_borrow(|capture| match capture {
            Some(lines) => lines.lock().unwrap().extend_from_slice(bytes),
            None => {
                let any = ANY_THREAD.lock().unwrap_or_else(PoisonError::into_inner);
                if let Some(lines) = any.as_ref() {
                    lines.lock().unwrap().extend_from_slice(bytes);
                }
            }
        });
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// The log lines this thread writes from now on, as one text. The logger's line layer is the
/// process's one subscriber, installed once, and every test captures only its own thread's lines.
fn capture_lines() -> Arc<Mutex<Vec<u8>>> {
    use tracing_subscriber::layer::SubscriberExt;
    use tracing_subscriber::util::SubscriberInitExt;
    static INSTALLED: std::sync::Once = std::sync::Once::new();
    INSTALLED.call_once(|| {
        let clock = Arc::new(heartwood_kernel::ManualClock::new(0));
        let layer = heartwood_logger::LineLayer::new(false, clock).output(
            heartwood_logger::Level::Debug,
            false,
            Box::new(ToCapture),
        );
        tracing_subscriber::registry()
            .with(layer)
            .try_init()
            .expect("the process's only subscriber");
        // A call site reached while the subscriber was being installed is asked again.
        tracing::callsite::rebuild_interest_cache();
    });
    let lines = Arc::new(Mutex::new(Vec::new()));
    CAPTURE.set(Some(lines.clone()));
    lines
}

/// The lines of `capture` that contain `part`.
fn lines_with(capture: &Mutex<Vec<u8>>, part: &str) -> Vec<String> {
    let text = String::from_utf8(capture.lock().unwrap().clone()).expect("UTF-8 lines");
    (text.lines())
        .filter(|line| line.contains(part))
        .map(str::to_owned)
        .collect()
}

/// A relay that answers from a real state and processes what is posted.
struct ChainRelay {
    net: Arc<Net>,
    state: Mutex<State>,
    pool: Mutex<Vec<Vec<u8>>>,
    posted: Mutex<Vec<Vec<u8>>>,
    /// A file whose presence is noted at every broadcast: the record that must be on disk before
    /// a block leaves the forger.
    watch: Mutex<Option<std::path::PathBuf>>,
    /// For each broadcast, whether the watched file existed.
    watched: Mutex<Vec<bool>>,
    outcomes: Mutex<Vec<Result<Processed, ProcessError>>>,
    events: Mutex<Vec<ForgerEvent>>,
    /// Slots missed before the next block.
    skip: AtomicU64,
    /// Whether posted blocks go to the processor.
    process: bool,
    status: Mutex<NetworkStateStatus>,
    /// What the relay says of its tip height, instead of the state's.
    height_override: Mutex<Option<u32>>,
    /// The consensus key id the relay names for the scheduled validator, instead of the state's.
    key_override: Mutex<Option<Option<KeyId>>>,
    /// The reward the relay reports, instead of the state's.
    reward_override: Mutex<Option<u128>>,
    /// The tip id the network state names, instead of the state's.
    network_tip_override: Mutex<Option<[u8; 32]>>,
    /// The tip id the round names, instead of the state's.
    round_tip_override: Mutex<Option<[u8; 32]>>,
    /// The validator the relay names as the slot's forger, instead of the one its order gives.
    forger_override: Mutex<Option<Address>>,
    /// When set, the round is the slot of this clock, as a relay's is; else the slot after the
    /// tip's.
    clock: Option<Arc<dyn Clock>>,
    /// The height of each validator's latest block that the processor took, as a relay's chain
    /// shows it.
    latest: Mutex<std::collections::BTreeMap<Address, u32>>,
    /// What the relay says of a validator's latest block, instead of the chain's.
    own_latest_override: Mutex<Option<u32>>,
    /// Whether the relay serves no `getOwnLatest` route: the answer of the trait's default.
    no_own_latest_route: AtomicBool,
    /// The expected `MHP` of the relay's finality view; none: the relay serves no view.
    view_mhp: Mutex<Option<u32>>,
    /// The height the relay's finality view is for, instead of the tip's.
    view_height_override: Mutex<Option<u32>>,
    /// When set, the relay's tip height is this once it has answered a validator's latest block,
    /// as a relay that reorganised between two calls.
    tip_after_own_latest: Mutex<Option<u32>>,
    /// When set, the relay's tip height is this once it has served a block.
    tip_after_block: Mutex<Option<u32>>,
    /// The tip height the relay's round names once one of those two has moved the tip.
    round_height_override: Mutex<Option<u32>>,
    /// The blocks the processor took, by height, as a relay serves them.
    blocks: Mutex<std::collections::BTreeMap<u32, Vec<u8>>>,
    /// How many times the relay has been asked for its network state.
    state_calls: AtomicU64,
    /// A block the relay takes once it has answered its network state for the given time: the
    /// chain moves on between two reads and then stands still.
    advance_after_state_call: Mutex<Option<(u64, Vec<u8>)>>,
    /// How many times the relay has been asked for its round.
    round_calls: AtomicU64,
    /// [`ChainRelay::advance_after_state_call`], for the round.
    advance_after_round_call: Mutex<Option<(u64, Vec<u8>)>>,
    /// Whether the relay refuses the round for the forger's protocol version at the next block.
    refuse_round: AtomicBool,
    /// How many times the forger asked to link again.
    relinks: AtomicU64,
    /// How many of the first relinks learn nothing of the relay's tip.
    relinks_unlearned: AtomicU64,
    /// The slots by which the next round answers run ahead of the relay's own clock, one entry for
    /// each answer in turn; an empty script answers on the clock.
    ahead_script: Mutex<std::collections::VecDeque<u64>>,
    /// How many times the forger asked to pass the relay over for another one.
    passed_over: AtomicU64,
    /// The round number the relay names, instead of the state's.
    current_override: Mutex<Option<u64>>,
    /// The forging order the relay lists instead of the state's, its current and next forger read
    /// from it by the one index function, as a relay whose answer is all of that one list.
    order_override: Mutex<Option<Vec<Address>>>,
}

impl ChainRelay {
    fn new(net: &Arc<Net>, process: bool) -> Arc<ChainRelay> {
        Arc::new(ChainRelay {
            net: net.clone(),
            state: Mutex::new(net.genesis_state()),
            pool: Mutex::default(),
            posted: Mutex::default(),
            watch: Mutex::default(),
            watched: Mutex::default(),
            outcomes: Mutex::default(),
            events: Mutex::default(),
            skip: AtomicU64::new(0),
            process,
            status: Mutex::new(NetworkStateStatus::Default),
            height_override: Mutex::new(None),
            key_override: Mutex::new(None),
            forger_override: Mutex::new(None),
            reward_override: Mutex::new(None),
            round_tip_override: Mutex::new(None),
            network_tip_override: Mutex::new(None),
            clock: None,
            latest: Mutex::default(),
            own_latest_override: Mutex::new(None),
            no_own_latest_route: AtomicBool::new(false),
            view_mhp: Mutex::new(None),
            view_height_override: Mutex::new(None),
            tip_after_own_latest: Mutex::new(None),
            tip_after_block: Mutex::new(None),
            round_height_override: Mutex::new(None),
            blocks: Mutex::default(),
            state_calls: AtomicU64::new(0),
            advance_after_state_call: Mutex::new(None),
            round_calls: AtomicU64::new(0),
            advance_after_round_call: Mutex::new(None),
            refuse_round: AtomicBool::new(false),
            relinks: AtomicU64::new(0),
            relinks_unlearned: AtomicU64::new(0),
            ahead_script: Mutex::default(),
            passed_over: AtomicU64::new(0),
            current_override: Mutex::new(None),
            order_override: Mutex::new(None),
        })
    }

    fn with_clock(net: &Arc<Net>, clock: Arc<dyn Clock>) -> Arc<ChainRelay> {
        let relay = ChainRelay::new(net, true);
        let mut relay = Arc::into_inner(relay).expect("one reference");
        relay.clock = Some(clock);
        Arc::new(relay)
    }

    fn with_state<T>(&self, read: impl FnOnce(&State) -> T) -> T {
        read(&self.state.lock().unwrap_or_else(PoisonError::into_inner))
    }

    fn set_pool(&self, transactions: &[Transaction<Operation>]) {
        *self.pool.lock().unwrap() = transactions.iter().map(|t| t.bytes().to_vec()).collect();
    }

    /// The processor takes `bytes` as the chain's next block.
    fn take_block(&self, bytes: &[u8]) {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let ctx = ProcessContext::new(self.net.as_ref(), state.height() + 1, LATE);
        let outcome = BlockProcessor.process(
            &mut state,
            &ctx,
            &IncomingBlock {
                bytes: bytes.to_vec(),
            },
        );
        if outcome.is_ok() {
            let (header, _, _) = decode(bytes);
            self.latest
                .lock()
                .unwrap()
                .insert(Address::from_bytes(header.producer), header.height);
            self.blocks
                .lock()
                .unwrap()
                .insert(header.height, bytes.to_vec());
        }
        self.outcomes.lock().unwrap().push(outcome);
    }

    fn wallet(&self, state: &State, account: &Address) -> ValidatorWallet {
        let record = state
            .ledger()
            .validators()
            .get(account)
            .expect("a validator");
        let enacted = match self.key_override.lock().unwrap().as_ref() {
            Some(over) => *over,
            None => Some(record.keys.consensus.key_id()),
        };
        ValidatorWallet::of_validator(
            &hex::encode(&record.keys.consensus.key_id().0),
            record.name.as_str(),
            account,
            Hrp::Tice,
            enacted.as_ref(),
        )
    }

    /// The slot of the next block.
    fn next_slot(&self, state: &State) -> u64 {
        let block_time = u64::from(self.net.block_time());
        if let Some(clock) = &self.clock {
            return u64::try_from(clock.now_ms()).unwrap_or_default() / 1_000 / block_time;
        }
        u64::from(state.tip().timestamp) / block_time + 1 + self.skip.load(Ordering::SeqCst)
    }

    fn round_now(&self) -> CurrentRound {
        self.round_ahead(0)
    }

    /// The round answer for the slot `ahead` slots after the next block's.
    fn round_ahead(&self, ahead: u64) -> CurrentRound {
        let state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let slot = self.next_slot(&state) + ahead;
        let height = state.height() + 1;
        let order = (self.order_override.lock().unwrap().clone())
            .unwrap_or_else(|| state.round().order().to_vec());
        let at = |slot: u64| order[heartwood_kernel::scheduled_index(slot, order.len()).unwrap()];
        let (scheduled, next) = (at(slot), at(slot + 1));
        let rewards = RewardRules::from_params(self.net.params(height)).expect("rules");
        let reward = reward_for(state.round(), &scheduled, &rewards).expect("a reward");
        let wallets: Vec<ValidatorWallet> = (order.iter())
            .map(|account| self.wallet(&state, account))
            .collect();
        let mut fields = Map::new();
        let height = (*self.round_height_override.lock().unwrap()).unwrap_or(state.height());
        fields.insert("height".to_owned(), height.into());
        let tip_id =
            (*self.round_tip_override.lock().unwrap()).unwrap_or(*state.tip().id.as_bytes());
        fields.insert("id".to_owned(), hex::encode(&tip_id).into());
        CurrentRound {
            all_validators: wallets.clone(),
            can_forge: true,
            current: (*self.current_override.lock().unwrap())
                .unwrap_or_else(|| u64::from(state.round().number())),
            current_forger: Some(self.wallet(
                &state,
                &self.forger_override.lock().unwrap().unwrap_or(scheduled),
            )),
            validators: wallets,
            last_block: LastBlockData::new(fields).expect("a tip"),
            next_forger: Some(self.wallet(&state, &next)),
            reward: self
                .reward_override
                .lock()
                .unwrap()
                .unwrap_or(reward.units())
                .to_string(),
            timestamp: i64::try_from(slot * u64::from(self.net.block_time())).unwrap(),
        }
    }

    fn tip_height(&self) -> u32 {
        self.with_state(State::height)
    }

    fn posted(&self) -> Vec<Vec<u8>> {
        self.posted.lock().unwrap().clone()
    }
}

impl RelayLink for ChainRelay {
    async fn get_round(&self) -> Result<CurrentRound, RelayError> {
        if self.refuse_round.load(Ordering::SeqCst) {
            return Err(RelayError::Communication {
                endpoint: "stand-in<p2p.internal.getCurrentRound>".to_owned(),
                message: r#"{"error":"Unknown","message":"incompatible_protocol: the forger's protocol version at the next block is not this relay's; restart the forger on the relay's release"}"#.to_owned(),
            });
        }
        let ahead = self.ahead_script.lock().unwrap().pop_front().unwrap_or(0);
        let answer = self.round_ahead(ahead);
        let calls = self.round_calls.fetch_add(1, Ordering::SeqCst) + 1;
        let mut hook = self.advance_after_round_call.lock().unwrap();
        if hook.as_ref().is_some_and(|(at, _)| *at == calls)
            && let Some((_, bytes)) = hook.take()
        {
            self.take_block(&bytes);
        }
        Ok(answer)
    }

    async fn get_slot_number(
        &self,
        _timestamp: Option<i64>,
        _deadline: Deadline,
    ) -> Result<i64, RelayError> {
        Err(no_response())
    }

    async fn get_network_state(
        &self,
        _log: bool,
        _deadline: Deadline,
    ) -> Result<NetworkState, RelayError> {
        let (height, id) = self.with_state(|s| (s.height(), s.tip().id));
        // This answer describes the tip as it is now; a scripted block comes after it.
        let answer = NetworkState {
            status: *self.status.lock().unwrap(),
            node_height: Some(self.height_override.lock().unwrap().unwrap_or(height)),
            last_block_id: Some(hex::encode(
                &(*self.network_tip_override.lock().unwrap()).unwrap_or(*id.as_bytes()),
            )),
            last_generator: None,
            last_slot_number: Some(i64::from(
                self.with_state(|s| s.tip().timestamp) / u32::from(self.net.block_time()),
            )),
            quorum_details: QuorumDetails {
                has_quorum: 3,
                ..QuorumDetails::default()
            },
        };
        let calls = self.state_calls.fetch_add(1, Ordering::SeqCst) + 1;
        let mut hook = self.advance_after_state_call.lock().unwrap();
        if hook.as_ref().is_some_and(|(at, _)| *at == calls)
            && let Some((_, bytes)) = hook.take()
        {
            self.take_block(&bytes);
        }
        Ok(answer)
    }

    async fn get_status(&self, _deadline: Deadline) -> Result<StatusReply, RelayError> {
        Err(no_response())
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
        let present = (self.watch.lock().unwrap().as_ref()).map(|path| path.exists());
        self.watched.lock().unwrap().extend(present);
        self.posted.lock().unwrap().push(bytes.to_vec());
        if self.process {
            self.take_block(bytes);
        }
    }

    async fn get_own_latest(
        &self,
        validator: &Address,
        _deadline: Deadline,
    ) -> Result<u32, RelayError> {
        if self.no_own_latest_route.load(Ordering::SeqCst) {
            return Err(RelayError::not_served(RouteId::GetOwnLatest));
        }
        if let Some(moved) = *self.tip_after_own_latest.lock().unwrap() {
            *self.height_override.lock().unwrap() = Some(moved);
            *self.round_height_override.lock().unwrap() = Some(moved);
        }
        if let Some(over) = *self.own_latest_override.lock().unwrap() {
            return Ok(over);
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
        if let Some(moved) = *self.tip_after_block.lock().unwrap() {
            *self.height_override.lock().unwrap() = Some(moved);
            *self.round_height_override.lock().unwrap() = Some(moved);
        }
        Ok(self.blocks.lock().unwrap().get(&height).cloned())
    }

    async fn finality_view(
        &self,
        validators: &[Address],
        _deadline: Deadline,
    ) -> Result<FinalityView, RelayError> {
        let Some(expected_mhp) = *self.view_mhp.lock().unwrap() else {
            return Err(RelayError::not_served(RouteId::GetFinalityView));
        };
        let (tip, id) = self.with_state(|s| (s.height(), s.tip().id));
        let height = (*self.view_height_override.lock().unwrap()).unwrap_or(tip);
        // The latest block of each validator asked, as `getOwnLatest` answers it.
        let own_latest = (validators.iter())
            .map(|validator| OwnLatest {
                validator: *validator,
                height: (*self.own_latest_override.lock().unwrap()).unwrap_or_else(|| {
                    self.latest
                        .lock()
                        .unwrap()
                        .get(validator)
                        .copied()
                        .unwrap_or(0)
                }),
            })
            .collect();
        Ok(FinalityView::new(height, id, expected_mhp, 0, own_latest).expect("a view"))
    }

    async fn sync_with_network(&self) -> Result<(), RelayError> {
        Ok(())
    }

    async fn emit_event(&self, event: ForgerEvent) {
        self.events.lock().unwrap().push(event);
    }

    async fn relink(&self) -> bool {
        let before = self.relinks.fetch_add(1, Ordering::SeqCst);
        before >= self.relinks_unlearned.load(Ordering::SeqCst)
    }

    fn pass_over(&self) {
        self.passed_over.fetch_add(1, Ordering::SeqCst);
    }

    fn relay_name(&self) -> Option<String> {
        Some("stand-in.test:6002".to_owned())
    }

    fn dispose(&self) {}
}

/// The forger, the relay and the clock of a test.
struct Rig {
    net: Arc<Net>,
    relay: Arc<ChainRelay>,
    service: ForgerService<ChainRelay>,
    clock: Arc<ManualClock>,
    scratch: Scratch,
}

fn chain_of(net: &Net) -> ChainIdentity {
    ChainIdentity {
        chain_id: CHAIN_ID,
        genesis_hash: *net.genesis.id.as_bytes(),
        hrp: Hrp::Tice,
    }
}

fn open_record(scratch: &Scratch, net: &Net) -> KeyIdRecord {
    KeyIdRecord::open(&signing_record_by_key::path(&scratch.dir), &chain_of(net)).expect("a record")
}

/// A forger that holds every validator of the network, each with its one key, active from round 0.
fn hold_all(net: &Arc<Net>) -> Vec<ForgeValidator> {
    (0..net.validators.len())
        .map(|index| ForgeValidator {
            address: net.validators[index].account.address,
            keys: vec![ValidatorKey::new(
                Arc::new(NetKey {
                    net: net.clone(),
                    index,
                }),
                Schedule::new(0),
            )],
        })
        .collect()
}

fn rig_with(
    name: &str,
    seats: u8,
    others: usize,
    limits: Limits,
    process: bool,
    hold: impl Fn(&Arc<Net>) -> Vec<ForgeValidator>,
) -> Rig {
    let net = Arc::new(Net::new(seats, others, limits));
    let relay = ChainRelay::new(&net, process);
    let scratch = Scratch::new(name);
    let clock = Arc::new(ManualClock::default());
    let service = ForgerService::new(ForgerParts {
        link: relay.clone(),
        chain: chain_of(&net),
        validators: hold(&net),
        milestones: Arc::new(milestones(seats, limits, 5)),
        record: Some(open_record(&scratch, &net)),
        clock: clock.clone(),
        epoch_ms: 0,
        delay: Duration::ZERO,
    })
    .expect("a service");
    Rig {
        net,
        relay,
        service,
        clock,
        scratch,
    }
}

fn rig(name: &str, seats: u8, others: usize) -> Rig {
    rig_with(name, seats, others, Limits::default(), true, hold_all)
}

impl Rig {
    /// Put the clock half a second into the slot of the next block.
    fn clock_into_slot(&self) -> CurrentRound {
        let round = self.relay.round_now();
        self.clock
            .0
            .store(round.timestamp * 1_000 + 500, Ordering::SeqCst);
        round
    }

    async fn step(&self, first: bool) -> AttemptEnd {
        self.clock_into_slot();
        self.service.attempt_slot(first).await.expect("an attempt")
    }

    /// The block the harness builds for the next slot over `transactions`.
    fn reference(&self, transactions: &[Transaction<Operation>]) -> Vec<u8> {
        let knobs = Knobs {
            skip: self.relay.skip.load(Ordering::SeqCst),
            ..Knobs::default()
        };
        self.relay
            .with_state(|state| self.net.forge(state, transactions, &knobs))
    }

    fn transfer(&self, from: usize, amount: u128) -> Transaction<Operation> {
        let to = self.net.others[(from + 1) % self.net.others.len()].address;
        self.relay
            .with_state(|state| self.net.transfer(state, from, to, amount))
    }
}

/// The validator scheduled for the next slot.
fn scheduled_address(relay: &ChainRelay) -> Address {
    relay
        .round_now()
        .current_forger
        .expect("a forger")
        .address(Hrp::Tice)
        .expect("an address")
}

fn decode(bytes: &[u8]) -> (BlockHeader, [u8; 32], BlockWitness) {
    let block = decode_block(bytes, |_, _| true, false).expect("a block");
    (block.header, *block.id.as_bytes(), block.witness)
}

fn accepted(relay: &ChainRelay, count: usize) {
    let outcomes = relay.outcomes.lock().unwrap();
    assert_eq!(outcomes.len(), count, "{outcomes:?}");
    for outcome in outcomes.iter() {
        assert!(outcome.is_ok(), "{outcome:?}");
    }
}

// ---------------------------------------------------------------------------------------------
// Forged blocks through the processor

#[tokio::test]
async fn forged_blocks_pass_the_processor_and_equal_the_harness_block_by_block() {
    let rig = rig("pass", 3, 3);
    let mut forged = 0;
    for n in 0..8_usize {
        // A block of one transfer, then of two, then empty, in turn.
        let transactions: Vec<Transaction<Operation>> = match n % 3 {
            0 => vec![rig.transfer(n % 3, 1_000 + n as u128)],
            1 => vec![
                rig.transfer(0, 2_000 + n as u128),
                rig.transfer(1, 3_000 + n as u128),
            ],
            _ => Vec::new(),
        };
        rig.relay.set_pool(&transactions);
        let reference = decode(&rig.reference(&transactions));
        let end = rig.step(true).await;
        forged += 1;
        let AttemptEnd::Forged { id, height } = end else {
            panic!("block {n}: {end:?}");
        };
        let posted = rig.relay.posted();
        assert_eq!(posted.len(), forged);
        let (header, block_id, _) = decode(posted.last().unwrap());
        // The lockstep rebuild: the same unsigned header, so the same id, as the harness builds
        // from the state crate's own arithmetic.
        assert_eq!(header, reference.0, "block {n}");
        assert_eq!(block_id, reference.1, "block {n}");
        assert_eq!(*id.as_bytes(), block_id);
        assert_eq!(height, u32::try_from(n).unwrap() + 2);
        assert_eq!(
            usize::try_from(header.number_of_transactions).unwrap(),
            transactions.len()
        );
    }
    accepted(&rig.relay, forged);
    assert_eq!(rig.relay.tip_height(), 9);
}

#[tokio::test]
async fn every_witness_verifies_against_the_key_the_chain_registered() {
    let rig = rig("witness", 3, 3);
    for n in 0..6_usize {
        rig.relay.set_pool(&[rig.transfer(n % 3, 500 + n as u128)]);
        assert!(matches!(rig.step(true).await, AttemptEnd::Forged { .. }));
    }
    accepted(&rig.relay, 6);
    let scope = rig.net.chain_scope;
    for bytes in rig.relay.posted() {
        let block = decode_block(&bytes, |_, _| true, false).expect("a block");
        let BlockWitness::Signature(signature) = &block.witness else {
            panic!("an unsigned block");
        };
        let producer = Address::from_bytes(block.header.producer);
        let registered = rig.relay.with_state(|state| {
            state
                .ledger()
                .validators()
                .get(&producer)
                .expect("a registered producer")
                .keys
                .consensus
                .key
                .clone()
        });
        let message = scope.message(SigningTag::Block, block.id.as_bytes());
        assert_eq!(
            verify_outcome(
                &POLICY,
                InputKind::ConsensusObject,
                &registered,
                &message,
                signature
            ),
            VerifyOutcome::Accepted
        );
    }
}

#[tokio::test]
async fn the_second_block_of_a_validator_in_a_round_carries_the_secondary_reward() {
    let rig = rig("secondary", 3, 2);
    // Block 2 is by the producer of slot 1. Two missed slots later the same producer has slot 4,
    // in the same round (a round is three blocks by height).
    assert!(matches!(rig.step(true).await, AttemptEnd::Forged { .. }));
    rig.relay.skip.store(2, Ordering::SeqCst);
    assert!(matches!(rig.step(true).await, AttemptEnd::Forged { .. }));
    accepted(&rig.relay, 2);
    let blocks: Vec<BlockHeader> = rig.relay.posted().iter().map(|b| decode(b).0).collect();
    assert_eq!(blocks[0].producer, blocks[1].producer);
    assert!(TIERS.contains(&blocks[0].reward), "a tier reward");
    assert_eq!(blocks[1].reward, SECONDARY);
}

#[test]
fn the_economic_results_and_the_rules_equal_the_state_machines() {
    let net = Net::new(3, 1, Limits::default());
    let params = net.params(2);
    let rules = BlockRules::from_params(params).expect("rules");
    let state_rules = EconomicsRules::from_params(params).expect("rules");
    assert_eq!(rules.fee_basis_points, state_rules.fee_basis_points);
    let state_donations: Vec<([u8; 32], u16)> = state_rules
        .donations
        .iter()
        .map(|(address, points)| (*address.as_bytes(), *points))
        .collect();
    assert_eq!(rules.donations, state_donations);
    assert_eq!(rules.transactions, tx_rules(params));
    assert_eq!(Some(rules.max_transactions), params.max_transactions);
    assert_eq!(Some(rules.max_payload), params.max_payload);
    // Deterministic pseudo-random rewards and fees, including zeros and large values.
    let mut seed: u64 = 0x2545_f491_4f6c_dd1d;
    let mut next = move || {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed
    };
    for case in 0..400 {
        let reward = match case % 4 {
            0 => 0,
            1 => u128::from(next()) * 1_000_000_007,
            2 => u128::from(next() % 3_000) * 1_000_000_000_000_000,
            _ => u128::from(next()),
        };
        let count = usize::try_from(next() % 6).unwrap();
        let fees: Vec<u128> = (0..count)
            .map(|_| match next() % 3 {
                0 => u128::from(next() % 10),
                1 => u128::from(next()),
                _ => u128::from(next()) << 40,
            })
            .collect();
        let producer = Address::from_bytes([0x44; 32]);
        let state_fees: Vec<heartwood_primitives::Amount> = fees
            .iter()
            .map(|f| heartwood_primitives::Amount::new(*f))
            .collect();
        let block = block_economics(
            &state_rules,
            producer,
            heartwood_primitives::Amount::new(reward),
            &state_fees,
        )
        .expect("economics");
        let theirs = block.results();
        let ours = economics(&rules, *producer.as_bytes(), reward, &fees).expect("economics");
        assert_eq!(ours, theirs, "case {case}: reward {reward}, fees {fees:?}");
        // A withheld block: the processor's payout and the forger's are one.
        let theirs = block.withhold().expect("a withheld payout").results();
        let ours = withhold(ours, reward).expect("a withheld payout");
        assert_eq!(ours, theirs, "case {case} withheld");
    }
    // Fee sums past 128 bits and donations past the reward are refused by both.
    let huge = [u128::MAX, 1];
    let state_huge: Vec<heartwood_primitives::Amount> = huge
        .iter()
        .map(|f| heartwood_primitives::Amount::new(*f))
        .collect();
    assert!(
        block_economics(
            &state_rules,
            Address::ZERO,
            heartwood_primitives::Amount::new(5),
            &state_huge
        )
        .is_err()
    );
    assert!(economics(&rules, [0; 32], 5, &huge).is_err());
    let _: EconomicResults = economics(&rules, [0; 32], 0, &[]).expect("empty");
}

#[tokio::test]
async fn the_offer_is_cut_to_the_limits_of_the_milestone() {
    let limits = Limits {
        max_transactions: 2,
        ..Limits::default()
    };
    let rig = rig_with("cut", 3, 4, limits, true, hold_all);
    let offer = [
        rig.transfer(0, 1_000),
        rig.transfer(1, 1_001),
        rig.transfer(2, 1_002),
    ];
    rig.relay.set_pool(&offer);
    let reference = decode(&rig.reference(&offer[..2]));
    assert!(matches!(rig.step(true).await, AttemptEnd::Forged { .. }));
    accepted(&rig.relay, 1);
    let (header, id, _) = decode(&rig.relay.posted()[0]);
    assert_eq!(header.number_of_transactions, 2);
    assert_eq!(id, reference.1);
}

// ---------------------------------------------------------------------------------------------
// The signing record

#[tokio::test]
async fn a_slot_is_signed_once_and_a_retry_sends_the_same_bytes() {
    let rig = rig_with("resend", 3, 2, Limits::default(), false, hold_all);
    let first = rig.step(true).await;
    let AttemptEnd::Forged { id, .. } = first else {
        panic!("{first:?}");
    };
    // The relay did not take the block (nothing is processed): the next attempt in the slot sends
    // the recorded block, though the pool has changed since.
    rig.relay.set_pool(&[rig.transfer(0, 1_234)]);
    let second = rig.step(false).await;
    assert_eq!(second, AttemptEnd::Resent { id, height: 2 });
    let posted = rig.relay.posted();
    assert_eq!(posted.len(), 2);
    assert_eq!(posted[0], posted[1]);
    // A restart reads the record from its files and sends the same block.
    let again = ForgerService::new(ForgerParts {
        link: rig.relay.clone(),
        chain: chain_of(&rig.net),
        validators: hold_all(&rig.net),
        milestones: Arc::new(milestones(3, Limits::default(), 5)),
        record: Some(open_record(&rig.scratch, &rig.net)),
        clock: rig.clock.clone(),
        epoch_ms: 0,
        delay: Duration::ZERO,
    })
    .expect("a service");
    let third = again.attempt_slot(true).await.expect("an attempt");
    assert_eq!(third, AttemptEnd::Resent { id, height: 2 });
    assert_eq!(rig.relay.posted()[2], posted[0]);
}

#[tokio::test]
async fn a_recorded_block_on_another_tip_is_not_posted_again() {
    let rig = rig_with("superseded", 3, 2, Limits::default(), false, hold_all);
    assert!(matches!(rig.step(true).await, AttemptEnd::Forged { .. }));
    // The relay's tip is another block now (both its answers say so), and the slot is still the
    // forger's: the key cannot sign the slot again, and the recorded block is not on the tip.
    *rig.relay.network_tip_override.lock().unwrap() = Some([9; 32]);
    *rig.relay.round_tip_override.lock().unwrap() = Some([9; 32]);
    let end = rig.step(false).await;
    assert_eq!(
        end,
        AttemptEnd::Unsigned(SignFailure::Superseded { height: 2 })
    );
    assert_eq!(rig.relay.posted().len(), 1);
}

/// A signer that names the validator's registered key and signs with another key of its own, as a
/// stale or wrong remote signer would: its signatures are valid, by a key the chain does not expect.
struct Misnamed {
    names: AnyPublicKey,
    signs: AnySecretKey,
}

impl KeySigner for Misnamed {
    fn public_key(&self) -> AnyPublicKey {
        self.names.clone()
    }

    fn sign(&self, payload: &SigningMessage) -> Result<AnySignature, KeySignError> {
        Ok(sign(&self.signs, payload)?)
    }
}

#[tokio::test]
async fn a_signature_that_does_not_verify_under_the_signers_key_makes_no_block() {
    let hold_misnamed = |net: &Arc<Net>| {
        let mut held = hold_all(net);
        for (index, validator) in held.iter_mut().enumerate() {
            let signer = Misnamed {
                names: public_key_of(&net.validators[index].consensus),
                signs: AnySecretKey::MlDsa65(MlDsaSeed::from_bytes(Zeroizing::new([0x5a; 32]))),
            };
            validator.keys[0] = ValidatorKey::new(Arc::new(signer), Schedule::new(0));
        }
        held
    };
    let rig = rig_with("misnamed", 3, 2, Limits::default(), true, hold_misnamed);
    rig.clock_into_slot();
    let error = rig.service.attempt_slot(true).await.unwrap_err();
    assert_eq!(
        error.to_string(),
        SignFailure::Witness.to_string(),
        "no block is made, and the text says the signature does not verify under the signer's key"
    );
    assert!(rig.relay.posted().is_empty());
}

/// A signer that names the validator's registered key and cannot be reached, as a remote signer
/// that is not running.
struct Unreachable {
    names: AnyPublicKey,
}

impl KeySigner for Unreachable {
    fn public_key(&self) -> AnyPublicKey {
        self.names.clone()
    }

    fn sign(&self, _: &SigningMessage) -> Result<AnySignature, KeySignError> {
        Err(KeySignError::Unavailable(
            "the signer is not running".into(),
        ))
    }
}

#[tokio::test]
async fn a_signer_that_cannot_be_reached_makes_no_block_and_posts_nothing() {
    let hold_unreachable = |net: &Arc<Net>| {
        let mut held = hold_all(net);
        for (index, validator) in held.iter_mut().enumerate() {
            let signer = Unreachable {
                names: public_key_of(&net.validators[index].consensus),
            };
            validator.keys[0] = ValidatorKey::new(Arc::new(signer), Schedule::new(0));
        }
        held
    };
    let rig = rig_with(
        "unreachable",
        3,
        2,
        Limits::default(),
        true,
        hold_unreachable,
    );
    rig.clock_into_slot();
    let error = rig.service.attempt_slot(true).await.unwrap_err();
    assert_eq!(
        error.to_string(),
        "the key is not available: the signer is not running",
        "no block is made, and the text says the key is not available"
    );
    assert!(rig.relay.posted().is_empty());
}

#[tokio::test]
async fn a_slot_below_one_already_signed_is_refused() {
    let rig = rig_with("below", 3, 2, Limits::default(), false, hold_all);
    // Slot 4 and slot 1 are the same validator's (three seats).
    rig.relay.skip.store(3, Ordering::SeqCst);
    assert!(matches!(rig.step(true).await, AttemptEnd::Forged { .. }));
    // The relay reports the earlier slot again: the key has signed a later one.
    rig.relay.skip.store(0, Ordering::SeqCst);
    let end = rig.step(false).await;
    assert!(
        matches!(
            end,
            AttemptEnd::Unsigned(SignFailure::Refused {
                slot: 1,
                recorded_slot: 4
            })
        ),
        "{end:?}"
    );
    assert_eq!(rig.relay.posted().len(), 1);
}

// ---------------------------------------------------------------------------------------------
// The key in force for the round

/// A forger that holds, for the validator at `index`, the key it has and a replacement that is
/// active from `from_round`, and the other validators with their one key.
fn hold_with_replacement(
    net: &Arc<Net>,
    index: usize,
    replacement: &Arc<HeldKey>,
    from_round: u32,
) -> Vec<ForgeValidator> {
    let mut held = hold_all(net);
    let old_schedule = Schedule::new(0);
    old_schedule.set(0, Some(from_round));
    held[index].keys[0] = ValidatorKey::new(
        Arc::new(NetKey {
            net: net.clone(),
            index,
        }),
        old_schedule,
    );
    held[index].keys.push(ValidatorKey::new(
        replacement.clone(),
        Schedule::new(from_round),
    ));
    held
}

/// The transaction that makes `replacement` the consensus key of validator `index`.
fn replace_key(
    net: &Net,
    state: &State,
    index: usize,
    replacement: &AnySecretKey,
) -> Transaction<Operation> {
    let account: &Actor = &net.validators[index].account;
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

#[tokio::test]
async fn a_pending_key_signs_from_the_round_it_is_enacted_and_the_old_key_stops_there() {
    let replacement = Arc::new(HeldKey {
        secret: AnySecretKey::MlDsa65(MlDsaSeed::generate().expect("a seed")),
    });
    // The update is carried at height 2 (round 1 of 3-block rounds): enacted at round 2.
    let net = Arc::new(Net::new(3, 2, Limits::default()));
    let target = 0_usize;
    let net_for_hold = net.clone();
    let _ = net_for_hold;
    let rig = {
        let relay = ChainRelay::new(&net, true);
        let scratch = Scratch::new("rotate");
        let clock = Arc::new(ManualClock::default());
        let service = ForgerService::new(ForgerParts {
            link: relay.clone(),
            chain: chain_of(&net),
            validators: hold_with_replacement(&net, target, &replacement, 2),
            milestones: Arc::new(milestones(3, Limits::default(), 5)),
            record: Some(open_record(&scratch, &net)),
            clock: clock.clone(),
            epoch_ms: 0,
            delay: Duration::ZERO,
        })
        .expect("a service");
        Rig {
            net: net.clone(),
            relay,
            service,
            clock,
            scratch,
        }
    };
    // Block 2 carries the update.
    let update = rig
        .relay
        .with_state(|state| replace_key(&net, state, target, &replacement.secret));
    rig.relay.set_pool(&[update]);
    assert!(matches!(rig.step(true).await, AttemptEnd::Forged { .. }));
    rig.relay.set_pool(&[]);
    // Rounds 1 (heights 1 to 3) and 2 (heights 4 to 6) and 3: every block passes the processor,
    // so the chain accepted the replacement's signatures from round 2 and the old key's before.
    for _ in 0..8 {
        let end = rig.step(true).await;
        assert!(matches!(end, AttemptEnd::Forged { .. }), "{end:?}");
    }
    accepted(&rig.relay, 9);
    let producer = rig.net.validators[target].account.address;
    let old = public_key_of(&rig.net.validators[target].consensus);
    let new = replacement.public_key();
    let scope = rig.net.chain_scope;
    let mut signed_by_new = 0;
    for bytes in rig.relay.posted() {
        let block = decode_block(&bytes, |_, _| true, false).expect("a block");
        if Address::from_bytes(block.header.producer) != producer {
            continue;
        }
        let BlockWitness::Signature(signature) = &block.witness else {
            panic!("unsigned");
        };
        let message = scope.message(SigningTag::Block, block.id.as_bytes());
        let by = |key: &AnyPublicKey| {
            verify_outcome(
                &POLICY,
                InputKind::ConsensusObject,
                key,
                &message,
                signature,
            ) == VerifyOutcome::Accepted
        };
        // Round of the block: three blocks by height.
        let round = (block.header.height - 1) / 3 + 1;
        if round >= 2 {
            assert!(by(&new) && !by(&old), "height {}", block.header.height);
            signed_by_new += 1;
        } else {
            assert!(by(&old) && !by(&new), "height {}", block.header.height);
        }
    }
    assert!(signed_by_new >= 1, "the replacement signed no block");
}

#[tokio::test]
async fn a_key_the_schedule_does_not_open_signs_nothing() {
    let replacement = Arc::new(HeldKey {
        secret: AnySecretKey::MlDsa65(MlDsaSeed::generate().expect("a seed")),
    });
    let net = Arc::new(Net::new(3, 2, Limits::default()));
    let relay = ChainRelay::new(&net, true);
    // The relay names the replacement as the key in force for the scheduled validator, though this
    // forger holds it as a key that opens one round later: nothing is signed.
    let scratch = Scratch::new("late-key");
    let clock = Arc::new(ManualClock::default());
    let mut held = hold_all(&net);
    let scheduled = scheduled_address(&relay);
    for validator in held.iter_mut().filter(|v| v.address == scheduled) {
        validator
            .keys
            .push(ValidatorKey::new(replacement.clone(), Schedule::new(9)));
    }
    let service = ForgerService::new(ForgerParts {
        link: relay.clone(),
        chain: chain_of(&net),
        validators: held,
        milestones: Arc::new(milestones(3, Limits::default(), 5)),
        record: Some(open_record(&scratch, &net)),
        clock: clock.clone(),
        epoch_ms: 0,
        delay: Duration::ZERO,
    })
    .expect("a service");
    let replacement_id = replacement.key_id();
    *relay.key_override.lock().unwrap() = Some(Some(replacement_id));
    let round = relay.round_now();
    clock
        .0
        .store(round.timestamp * 1_000 + 500, Ordering::SeqCst);
    let end = service.attempt_slot(true).await.expect("an attempt");
    assert_eq!(
        end,
        AttemptEnd::Unsigned(SignFailure::KeyMismatch { round: 1 })
    );
    // A relay that names no key in force gets no signature either.
    *relay.key_override.lock().unwrap() = Some(None);
    let end = service.attempt_slot(false).await.expect("an attempt");
    assert_eq!(
        end,
        AttemptEnd::Unsigned(SignFailure::NoKeyInForce { round: 1 })
    );
    assert!(relay.posted().is_empty());
}

#[tokio::test]
async fn another_key_of_the_validator_that_signed_the_slot_refuses_it() {
    let replacement = Arc::new(HeldKey {
        secret: AnySecretKey::MlDsa65(MlDsaSeed::generate().expect("a seed")),
    });
    let net = Arc::new(Net::new(3, 2, Limits::default()));
    let relay = ChainRelay::new(&net, false);
    let scratch = Scratch::new("other-key");
    let clock = Arc::new(ManualClock::default());
    // Both keys of every validator are open from round 0 here, so only the record stands between
    // the second key and a second block for the slot.
    let mut held = hold_all(&net);
    let scheduled = scheduled_address(&relay);
    for validator in held.iter_mut().filter(|v| v.address == scheduled) {
        validator
            .keys
            .push(ValidatorKey::new(replacement.clone(), Schedule::new(0)));
    }
    let service = ForgerService::new(ForgerParts {
        link: relay.clone(),
        chain: chain_of(&net),
        validators: held,
        milestones: Arc::new(milestones(3, Limits::default(), 5)),
        record: Some(open_record(&scratch, &net)),
        clock: clock.clone(),
        epoch_ms: 0,
        delay: Duration::ZERO,
    })
    .expect("a service");
    let round = relay.round_now();
    clock
        .0
        .store(round.timestamp * 1_000 + 500, Ordering::SeqCst);
    assert!(matches!(
        service.attempt_slot(true).await.expect("an attempt"),
        AttemptEnd::Forged { .. }
    ));
    *relay.key_override.lock().unwrap() = Some(Some(replacement.key_id()));
    let end = service.attempt_slot(false).await.expect("an attempt");
    assert!(
        matches!(
            end,
            AttemptEnd::Unsigned(SignFailure::OtherKey { recorded_slot: 1 })
        ),
        "{end:?}"
    );
    assert_eq!(relay.posted().len(), 1);
}

// ---------------------------------------------------------------------------------------------
// The gates of an attempt

#[tokio::test]
async fn nothing_is_signed_when_the_relay_is_cold_behind_or_the_slot_is_late() {
    let rig = rig_with("gates", 3, 2, Limits::default(), false, hold_all);
    *rig.relay.status.lock().unwrap() = NetworkStateStatus::ColdStart;
    assert_eq!(rig.step(true).await, AttemptEnd::Gate);
    *rig.relay.status.lock().unwrap() = NetworkStateStatus::Unknown;
    assert_eq!(rig.step(false).await, AttemptEnd::Gate);
    *rig.relay.status.lock().unwrap() = NetworkStateStatus::Default;
    *rig.relay.height_override.lock().unwrap() = Some(7);
    assert_eq!(rig.step(false).await, AttemptEnd::OutOfSync);
    *rig.relay.height_override.lock().unwrap() = None;
    // Less than two seconds left in the slot.
    let round = rig.relay.round_now();
    rig.clock
        .0
        .store(round.timestamp * 1_000 + 7_000, Ordering::SeqCst);
    assert_eq!(
        rig.service.attempt_slot(false).await.expect("an attempt"),
        AttemptEnd::Late
    );
    // The clock in another slot than the round's.
    rig.clock
        .0
        .store(round.timestamp * 1_000 + 20_000, Ordering::SeqCst);
    assert_eq!(
        rig.service.attempt_slot(false).await.expect("an attempt"),
        AttemptEnd::Late
    );
    assert!(rig.relay.posted().is_empty());
}

/// A transfer by `others[from]` with the fee `fee`, whatever the floor says.
fn transfer_with_fee(rig: &Rig, from: usize, fee: u128) -> Transaction<Operation> {
    let sender = &rig.net.others[from];
    let to = rig.net.others[(from + 1) % rig.net.others.len()].address;
    let nonce = rig
        .relay
        .with_state(|s| s.ledger().account(&sender.address).map_or(0, |a| a.nonce()))
        + 1;
    let builder = Builder::new(
        sender.address,
        nonce,
        Amount::new(fee),
        &rig.net.chain_scope,
        &rig.net.tx_rules,
    );
    let unsigned = builder
        .transfer(&[(to, Amount::new(1))])
        .expect("a transfer");
    builder
        .sign(
            &unsigned,
            &[MemberKey {
                member: 0,
                secret: &sender.secret,
            }],
        )
        .expect("signed")
}

#[test]
fn an_offer_is_cut_before_the_fee_total_passes_128_bits_and_at_the_payload_limit() {
    let rig = rig("fees", 3, 3);
    let rules = BlockRules::from_params(rig.net.params(2)).expect("rules");
    let big = u128::MAX / 2 + 1;
    let offer = [
        transfer_with_fee(&rig, 0, big),
        transfer_with_fee(&rig, 1, big),
    ];
    let bytes: Vec<Vec<u8>> = offer.iter().map(|t| t.bytes().to_vec()).collect();
    let chosen = choose(&rules, &bytes);
    assert_eq!((chosen.kept, chosen.cut), (1, Some(Cut::Fees(1))));
    // The same two with ordinary fees fit, unless the payload limit holds one.
    let small = [
        transfer_with_fee(&rig, 0, 1_000),
        transfer_with_fee(&rig, 1, 1_000),
    ];
    let bytes: Vec<Vec<u8>> = small.iter().map(|t| t.bytes().to_vec()).collect();
    assert_eq!(choose(&rules, &bytes).kept, 2);
    let mut tight = rules.clone();
    tight.max_payload = u32::try_from(bytes[0].len() + 10).unwrap();
    let chosen = choose(&tight, &bytes);
    assert_eq!((chosen.kept, chosen.cut), (1, Some(Cut::Payload(1))));
}

#[tokio::test]
async fn an_offer_from_an_earlier_slot_is_not_used_after_an_early_return() {
    let rig = rig("stale", 3, 3);
    rig.relay.set_pool(&[rig.transfer(0, 1_000)]);
    assert!(matches!(rig.step(true).await, AttemptEnd::Forged { .. }));
    // The pool lost the transaction with the block. The next slot's first attempt is cut short
    // (the relay is behind), and the attempt after it must fetch the pool, not reuse the offer.
    rig.relay.set_pool(&[]);
    *rig.relay.height_override.lock().unwrap() = Some(7);
    assert_eq!(rig.step(true).await, AttemptEnd::OutOfSync);
    *rig.relay.height_override.lock().unwrap() = None;
    assert!(matches!(rig.step(false).await, AttemptEnd::Forged { .. }));
    accepted(&rig.relay, 2);
    assert_eq!(decode(&rig.relay.posted()[1]).0.number_of_transactions, 0);
}

#[tokio::test]
async fn a_reward_outside_the_milestones_and_two_answers_about_two_tips_are_not_signed() {
    let rig = rig("answers", 3, 2);
    *rig.relay.reward_override.lock().unwrap() = Some(1);
    rig.clock_into_slot();
    let failure = rig.service.attempt_slot(true).await.expect_err("a reward");
    assert!(failure.to_string().contains("reward"), "{failure}");
    *rig.relay.reward_override.lock().unwrap() = None;
    // The round names another tip than the network state does.
    *rig.relay.round_tip_override.lock().unwrap() = Some([9; 32]);
    assert_eq!(rig.step(false).await, AttemptEnd::OutOfSync);
    *rig.relay.round_tip_override.lock().unwrap() = None;
    assert!(rig.relay.posted().is_empty());
    assert!(matches!(rig.step(false).await, AttemptEnd::Forged { .. }));
}

#[tokio::test]
async fn a_round_whose_current_forger_is_not_the_one_its_order_gives_is_not_signed_on() {
    let rig = rig("contradiction", 3, 2);
    let scheduled = scheduled_address(&rig.relay);
    let other = rig
        .net
        .validators
        .iter()
        .map(|v| v.account.address)
        .find(|address| *address != scheduled)
        .expect("another validator");
    *rig.relay.forger_override.lock().unwrap() = Some(other);
    rig.clock_into_slot();
    let failure = rig
        .service
        .attempt_slot(true)
        .await
        .expect_err("a contradiction");
    assert!(failure.to_string().contains("forging order"), "{failure}");
    assert!(rig.relay.posted().is_empty());
}

#[tokio::test]
async fn a_slot_of_a_validator_the_forger_does_not_hold_is_not_its_own() {
    let rig = rig_with("not-ours", 3, 2, Limits::default(), false, |net| {
        // Hold the validators the slot does not belong to.
        let round = ChainRelay::new(net, false).round_now();
        let scheduled = round.current_forger.unwrap().address(Hrp::Tice).unwrap();
        hold_all(net)
            .into_iter()
            .filter(|v| v.address != scheduled)
            .collect()
    });
    assert_eq!(rig.step(true).await, AttemptEnd::NotOurs);
    assert!(rig.relay.posted().is_empty());
}

// ---------------------------------------------------------------------------------------------
// The length of the relay's forging order

/// The milestone file of [`milestones`] for three seats, with `later` (entries after the first,
/// each with its comma) appended.
fn three_seats_with(later: &str) -> String {
    format!(
        r#"{{"milestones": [{{"height": 1, "activeValidators": 3, "blockTime": 8,
        "block.headerVersions": [1], "transaction.formats": [1], "feeBasisPoints": 9000,
        "block.maxTransactions": 150, "block.maxPayload": 4194304,
        "block.maxTransactionBytes": 32768, "validator.revokeDelay": 5,
        "dynamicFees.minFee": "31250000000000", "dynamicFees.witnessAllowance": {{"ml-dsa-65": 3000}},
        "dynamicFees.addonBytes": {{"transfer": 85}}, "names.listVersion": 1,
        "burn.minimumAmount": "{}",
        "reward.tiers": ["{}", "{}", "{}", "{}", "{}"], "reward.secondary": "{SECONDARY}",
        "voteWeight.supplyThresholdBasisPoints": 500,
        "donations": [{{"address": "{}", "basisPoints": 500}}, {{"address": "{}", "basisPoints": 250}}]}}{later}]}}"#,
        common::BURN_MINIMUM,
        TIERS[0],
        TIERS[1],
        TIERS[2],
        TIERS[3],
        TIERS[4],
        Address::from_bytes([0x60; 32]).to_text(Hrp::Tice),
        Address::from_bytes([0x61; 32]).to_text(Hrp::Tice),
    )
}

/// Forge the next `blocks` blocks, each on a round answer that lists `seats` validators; the slots
/// of validators the forger does not hold are missed. The relay is never passed over.
async fn forge_listing(rig: &Rig, seats: usize, blocks: u32) {
    let mut forged = 0;
    let mut first = true;
    while forged < blocks {
        let round = rig.relay.round_now();
        assert_eq!(
            round.validators.len(),
            seats,
            "at height {}",
            rig.relay.tip_height()
        );
        match rig.step(first).await {
            AttemptEnd::Forged { .. } => {
                forged += 1;
                rig.relay.skip.store(0, Ordering::SeqCst);
            }
            AttemptEnd::NotOurs => {
                rig.relay.skip.fetch_add(1, Ordering::SeqCst);
            }
            other => panic!("at height {}: {other:?}", rig.relay.tip_height()),
        }
        first = false;
    }
    assert_eq!(rig.relay.passed_over.load(Ordering::SeqCst), 0);
    accepted(&rig.relay, usize::try_from(blocks).unwrap());
}

#[tokio::test]
async fn a_forging_order_of_another_length_than_the_seats_or_with_a_validator_twice_is_refused() {
    // Each relay lists the state's order of three seats with one wallet dropped, one added, or
    // one named in place of another, and reads its current forger from that same list.
    type Edit = fn(&mut Vec<Address>);
    let edits: [(&str, &str, Edit); 3] = [
        ("short", "lists 2 validators", |order| {
            order.pop();
        }),
        ("long", "lists 4 validators", |order| order.push(order[0])),
        ("twice", "twice", |order| order[1] = order[0]),
    ];
    let mut signed = Vec::new();
    for (name, part, edit) in edits {
        let rig = rig(&format!("order-{name}"), 3, 2);
        let mut order = rig.relay.with_state(|state| state.round().order().to_vec());
        edit(&mut order);
        *rig.relay.order_override.lock().unwrap() = Some(order);
        rig.clock_into_slot();
        let failure = match rig.service.attempt_slot(true).await {
            Err(failure) => failure,
            Ok(end) => {
                signed.push(format!(
                    "{name}: {end:?}, {} posted",
                    rig.relay.posted().len()
                ));
                continue;
            }
        };
        let text = failure.to_string();
        assert!(text.contains(part), "{name}: {text}");
        assert!(text.contains("stand-in.test:6002"), "{name}: {text}");
        if name != "twice" {
            assert!(text.contains("the chain seats 3"), "{name}: {text}");
        }
        assert!(rig.relay.passed_over.load(Ordering::SeqCst) >= 1, "{name}");
        assert!(rig.relay.posted().is_empty(), "{name}");
        // Nothing was signed or recorded for the slot: the honest answer is signed on in it.
        *rig.relay.order_override.lock().unwrap() = None;
        assert!(
            matches!(rig.step(false).await, AttemptEnd::Forged { .. }),
            "{name}"
        );
        accepted(&rig.relay, 1);
    }
    assert!(signed.is_empty(), "signed on: {signed:?}");
}

#[tokio::test]
async fn the_genesis_round_lists_every_seat_though_it_has_a_block_fewer_to_forge() {
    // Round 1 is opened by the genesis block, so two of its three slots are forged; the relay's
    // order for it seats all three, as for the rounds after it.
    let rig = rig("order-genesis", 3, 2);
    assert_eq!(rig.relay.tip_height(), 1);
    forge_listing(&rig, 3, 6).await;
    assert_eq!(rig.relay.tip_height(), 7);
}

#[tokio::test]
async fn a_devnet_that_runs_fewer_validators_than_seats_lists_every_seat() {
    // Five seats, two of them held here and the others run by no one: the relay lists the five
    // seated validators, and the slots of the three are missed.
    let rig = rig_with("order-few", 5, 2, Limits::default(), true, |net| {
        hold_all(net).into_iter().take(2).collect()
    });
    forge_listing(&rig, 5, 4).await;
}

#[tokio::test]
async fn a_milestone_at_the_next_round_keeps_the_seats_the_order_lists() {
    // A milestone may not set another `activeValidators` than the first entry's: the round length
    // and so the seats of every round, the one asked for included, are the first entry's.
    let refused = heartwood_crypto::Milestones::load(
        &three_seats_with(r#", {"height": 4, "activeValidators": 2}"#),
        Hrp::Tice,
    );
    let refused = refused.expect_err("another count of seats");
    assert!(
        refused.to_string().contains("activeValidators at height 4"),
        "{refused}"
    );
    // An entry at height 4, which opens round 2, that repeats the count and changes another value.
    let later = r#", {"height": 4, "activeValidators": 3, "block.maxTransactions": 100}"#;
    let load = || heartwood_crypto::Milestones::load(&three_seats_with(later), Hrp::Tice);
    let net = Arc::new(Net::with_milestones(3, 2, load().expect("milestones")));
    let relay = ChainRelay::new(&net, true);
    let scratch = Scratch::new("order-milestone");
    let clock = Arc::new(ManualClock::default());
    let service = ForgerService::new(ForgerParts {
        link: relay.clone(),
        chain: chain_of(&net),
        validators: hold_all(&net),
        milestones: Arc::new(load().expect("milestones")),
        record: Some(open_record(&scratch, &net)),
        clock: clock.clone(),
        epoch_ms: 0,
        delay: Duration::ZERO,
    })
    .expect("a service");
    let rig = Rig {
        net,
        relay,
        service,
        clock,
        scratch,
    };
    // Heights 2 and 3 end round 1, height 4 opens round 2 under the new entry.
    forge_listing(&rig, 3, 6).await;
    assert_eq!(rig.relay.tip_height(), 7);
}

// ---------------------------------------------------------------------------------------------
// The attester and the round the forger has seen

/// A link that answers each request with the next of a script and keeps what is posted.
struct ScriptedLink {
    key: AnyPublicKey,
    requests: Mutex<Vec<u32>>,
    posted: Arc<Mutex<Vec<Vec<u8>>>>,
}

impl AttestLink for ScriptedLink {
    fn presents(&self) -> AnyPublicKey {
        self.key.clone()
    }

    fn failed(&self) {}

    async fn select(&self) -> Result<(), RelayError> {
        Ok(())
    }

    async fn attestation_request(&self) -> Result<AttestationRequest, RelayError> {
        let next = self.requests.lock().unwrap().pop();
        match next {
            Some(round) => Ok(AttestationRequest::Round(round)),
            None => {
                // Nothing more to ask: hold the poll as a relay does.
                tokio::time::sleep(Duration::from_secs(3_600)).await;
                Ok(AttestationRequest::Idle)
            }
        }
    }

    async fn post_attestation(&self, attestation: Vec<u8>) -> Result<(), RelayError> {
        self.posted.lock().unwrap().push(attestation);
        Ok(())
    }
}

#[tokio::test(start_paused = true)]
async fn the_relay_asking_for_the_round_after_the_one_the_forger_saw_is_answered() {
    let net = Arc::new(Net::new(3, 1, Limits::default()));
    let relay = ChainRelay::new(&net, true);
    let signer: Arc<dyn KeySigner> = Arc::new(NetKey {
        net: net.clone(),
        index: 0,
    });
    let schedule = Schedule::new(0);
    let held = vec![ForgeValidator {
        address: net.validators[0].account.address,
        keys: vec![ValidatorKey::new(signer.clone(), schedule.clone())],
    }];
    let scratch = Scratch::new("attest");
    let clock = Arc::new(ManualClock::default());
    let service = ForgerService::new(ForgerParts {
        link: relay.clone(),
        chain: chain_of(&net),
        validators: held,
        milestones: Arc::new(milestones(3, Limits::default(), 5)),
        record: Some(open_record(&scratch, &net)),
        clock,
        epoch_ms: 0,
        delay: Duration::ZERO,
    })
    .expect("a service");
    // Before the service has looked at the relay, no round is signed.
    assert_eq!(schedule.seen(), None);
    // The service loads the round from the relay's reply: round 1.
    service.boot().await;
    assert_eq!(schedule.seen(), Some(1));
    let (trigger, shutdown) = ShutdownSignal::new();
    let posted = Arc::new(Mutex::new(Vec::new()));
    let link = ScriptedLink {
        key: signer.public_key(),
        // Popped from the end: round 2, which the relay's chain reached at a block the forger has
        // not looked at yet, then round 3, which it cannot have reached.
        requests: Mutex::new(vec![3, 2]),
        posted: posted.clone(),
    };
    let mut attester = Attester::new(
        link,
        net.validators[0].account.address,
        signer,
        chain_of(&net),
        "0.4.2".to_owned(),
        schedule.clone(),
        shutdown,
    )
    .expect("an attester");
    {
        let run = attester.run();
        tokio::pin!(run);
        // Let the attester ask twice, then end it.
        tokio::select! {
            () = &mut run => panic!("the attester ended by itself"),
            () = tokio::time::sleep(Duration::from_secs(30)) => {}
        }
        trigger.trigger();
        run.await;
    }
    // Round 2 was answered; round 3, two after the one the forger saw, was not.
    assert_eq!(posted.lock().unwrap().len(), 1);
    // Once the service looks at the relay again after a block, the next round is the seen one.
    schedule.observe(2);
    assert!(attester.attest(3).is_ok());
    assert!(attester.attest(4).is_err());
}

/// A link whose relay refuses every poll with the text of `failure`.
struct RefusingLink {
    key: AnyPublicKey,
    failure: Arc<Mutex<String>>,
}

impl AttestLink for RefusingLink {
    fn presents(&self) -> AnyPublicKey {
        self.key.clone()
    }

    fn failed(&self) {}

    async fn select(&self) -> Result<(), RelayError> {
        Ok(())
    }

    async fn attestation_request(&self) -> Result<AttestationRequest, RelayError> {
        Err(RelayError::Communication {
            endpoint: "stand-in<p2p.internal.getAttestationRequest>".to_owned(),
            message: self.failure.lock().unwrap().clone(),
        })
    }

    async fn post_attestation(&self, _: Vec<u8>) -> Result<(), RelayError> {
        Ok(())
    }
}

/// A poll that fails the same way every two seconds is told once a minute, and at once when its
/// text changes: a refusal that lasts is not a warning every two seconds.
#[tokio::test(start_paused = true)]
async fn an_attester_tells_a_lasting_failure_once_a_minute_and_a_new_one_at_once() {
    let lines = capture_lines();
    let net = Arc::new(Net::new(3, 1, Limits::default()));
    let signer: Arc<dyn KeySigner> = Arc::new(NetKey {
        net: net.clone(),
        index: 0,
    });
    let schedule = Schedule::new(0);
    schedule.observe(1);
    let failure = Arc::new(Mutex::new("incompatible_protocol: refused".to_owned()));
    let link = RefusingLink {
        key: signer.public_key(),
        failure: failure.clone(),
    };
    let (trigger, shutdown) = ShutdownSignal::new();
    let mut attester = Attester::new(
        link,
        net.validators[0].account.address,
        signer,
        chain_of(&net),
        "0.4.2".to_owned(),
        schedule,
        shutdown,
    )
    .expect("an attester");
    let told = || lines_with(&lines, "Attestation: ").len();
    {
        let run = attester.run();
        tokio::pin!(run);
        let wait = |seconds| tokio::time::sleep(Duration::from_secs(seconds));
        tokio::select! {
            () = &mut run => panic!("the attester ended by itself"),
            () = wait(20) => {}
        }
        assert_eq!(told(), 1, "one line in 20 s of the same failure");
        *failure.lock().unwrap() = "another failure".to_owned();
        tokio::select! {
            () = &mut run => panic!("the attester ended by itself"),
            () = wait(5) => {}
        }
        assert_eq!(told(), 2, "a new text is told at once");
        tokio::select! {
            () = &mut run => panic!("the attester ended by itself"),
            () = wait(60) => {}
        }
        assert_eq!(told(), 3, "the same text again after a minute");
        trigger.trigger();
        run.await;
    }
}

// ---------------------------------------------------------------------------------------------
// The loop

/// A wall clock that follows tokio's (paused) time.
struct LoopClock {
    base_ms: i64,
    start: tokio::time::Instant,
}

impl Clock for LoopClock {
    fn now_ms(&self) -> i64 {
        self.base_ms
            .saturating_add(i64::try_from(self.start.elapsed().as_millis()).unwrap_or(i64::MAX))
    }
}

#[tokio::test(start_paused = true)]
async fn the_loop_forges_a_block_for_each_slot_and_stops_at_the_shutdown() {
    let net = Arc::new(Net::new(3, 2, Limits::default()));
    // 100 ms into slot 1.
    let clock: Arc<dyn Clock> = Arc::new(LoopClock {
        base_ms: 8_100,
        start: tokio::time::Instant::now(),
    });
    let relay = ChainRelay::with_clock(&net, clock.clone());
    let scratch = Scratch::new("loop");
    let service = ForgerService::new(ForgerParts {
        link: relay.clone(),
        chain: chain_of(&net),
        validators: hold_all(&net),
        milestones: Arc::new(milestones(3, Limits::default(), 5)),
        record: Some(open_record(&scratch, &net)),
        clock,
        epoch_ms: 0,
        delay: Duration::ZERO,
    })
    .expect("a service");
    service.boot().await;
    let (trigger, shutdown) = ShutdownSignal::new();
    {
        let run = service.run(shutdown);
        tokio::pin!(run);
        tokio::select! {
            () = &mut run => panic!("the loop ended by itself"),
            () = tokio::time::sleep(Duration::from_secs(60)) => {}
        }
        trigger.trigger();
        run.await;
    }
    let posted = relay.posted();
    // Slots 1 to 8 started within the minute (the clock began in slot 1 and ran 60 s): one block
    // each, every one taken by the processor, none sent twice.
    assert!((7..=8).contains(&posted.len()), "{}", posted.len());
    accepted(&relay, posted.len());
    let mut ids: Vec<[u8; 32]> = posted.iter().map(|b| decode(b).1).collect();
    ids.sort_unstable();
    ids.dedup();
    assert_eq!(ids.len(), posted.len());
    assert_eq!(
        usize::try_from(relay.tip_height()).unwrap(),
        posted.len() + 1
    );
    // The relay saw the start of the forger.
    assert!(
        relay
            .events
            .lock()
            .unwrap()
            .iter()
            .any(|event| matches!(event, ForgerEvent::Started { .. }))
    );
}

/// One answer whose timestamp is a thousand slots ahead of the forger's clock must not hold the
/// slot loop: the wait is cut by the forger's own clock, and the operator is told once.
#[tokio::test(start_paused = true)]
async fn a_round_far_ahead_of_the_clock_does_not_park_the_slot_loop() {
    let lines = capture_lines();
    let net = Arc::new(Net::new(3, 2, Limits::default()));
    let clock: Arc<dyn Clock> = Arc::new(LoopClock {
        base_ms: 8_100,
        start: tokio::time::Instant::now(),
    });
    let relay = ChainRelay::with_clock(&net, clock.clone());
    let scratch = Scratch::new("far-round");
    let service = ForgerService::new(ForgerParts {
        link: relay.clone(),
        chain: chain_of(&net),
        validators: hold_all(&net),
        milestones: Arc::new(milestones(3, Limits::default(), 5)),
        record: Some(open_record(&scratch, &net)),
        clock,
        epoch_ms: 0,
        delay: Duration::ZERO,
    })
    .expect("a service");
    // The boot answer is on the clock, the first answer of the loop is a thousand slots ahead and
    // every later one is honest.
    relay.ahead_script.lock().unwrap().extend([0, 1_000]);
    service.boot().await;
    let (trigger, shutdown) = ShutdownSignal::new();
    {
        let run = service.run(shutdown);
        tokio::pin!(run);
        // Three slots of eight seconds, and the part of the slot the loop starts in.
        tokio::select! {
            () = &mut run => panic!("the loop ended by itself"),
            () = tokio::time::sleep(Duration::from_secs(30)) => {}
        }
        trigger.trigger();
        run.await;
    }
    assert!(
        relay.ahead_script.lock().unwrap().is_empty(),
        "the far answer was served"
    );
    let posted = relay.posted();
    assert!(
        posted.len() >= 2,
        "the loop went on to forge on the honest answers: {}",
        posted.len()
    );
    let told = lines_with(&lines, "slots from this forger's own clock");
    assert_eq!(told.len(), 1, "{:?}", lines_with(&lines, ""));
    assert_eq!(
        relay.passed_over.load(Ordering::SeqCst),
        1,
        "a relay whose round is far from the clock is passed over once"
    );
}

/// A validator of this forger that the relay's round does not seat (resigned, or ranked below the
/// seats) is told once with one warning, at the start: the loop reads the round at every slot and
/// says it again only when a validator loses a seat it held. The seated ones forge as before.
#[tokio::test(start_paused = true)]
async fn a_held_validator_without_a_seat_is_told_once_at_the_start() {
    let lines = capture_lines();
    let net = Arc::new(Net::new(3, 2, Limits::default()));
    let clock: Arc<dyn Clock> = Arc::new(LoopClock {
        base_ms: 8_100,
        start: tokio::time::Instant::now(),
    });
    let relay = ChainRelay::with_clock(&net, clock.clone());
    let scratch = Scratch::new("no-seat");
    let mut validators = hold_all(&net);
    let unseated = net.others[0].address;
    validators.push(ForgeValidator {
        address: unseated,
        keys: vec![ValidatorKey::new(
            Arc::new(HeldKey {
                secret: AnySecretKey::MlDsa65(MlDsaSeed::generate().expect("a seed")),
            }),
            Schedule::new(0),
        )],
    });
    let service = ForgerService::new(ForgerParts {
        link: relay.clone(),
        chain: chain_of(&net),
        validators,
        milestones: Arc::new(milestones(3, Limits::default(), 5)),
        record: Some(open_record(&scratch, &net)),
        clock,
        epoch_ms: 0,
        delay: Duration::ZERO,
    })
    .expect("a service");
    service.boot().await;
    let (trigger, shutdown) = ShutdownSignal::new();
    {
        let run = service.run(shutdown);
        tokio::pin!(run);
        // Seven slots: more than two rounds of three seats.
        tokio::select! {
            () = &mut run => panic!("the loop ended by itself"),
            () = tokio::time::sleep(Duration::from_secs(60)) => {}
        }
        trigger.trigger();
        run.await;
    }
    let posted = relay.posted();
    assert!((7..=8).contains(&posted.len()), "{}", posted.len());
    let told = lines_with(&lines, "holds no seat");
    assert_eq!(told.len(), 1, "{:?}", lines_with(&lines, ""));
    assert!(told[0].contains(&unseated.to_text(Hrp::Tice)), "{told:?}");
    assert!(told[0].contains("WARN"), "{told:?}");
    for seated in &net.validators {
        let address = seated.account.address.to_text(Hrp::Tice);
        assert!(
            lines_with(&lines, "holds no seat")
                .iter()
                .all(|l| !l.contains(&address))
        );
    }
}

/// A relay that leaves every attempt out of sync (its network state names another tip than its
/// round) is passed over after two such ends in a row, so that a failover relay that is ready is
/// asked next.
#[tokio::test(start_paused = true)]
async fn a_relay_that_leaves_attempts_out_of_sync_is_passed_over_after_two_in_a_row() {
    let net = Arc::new(Net::new(3, 2, Limits::default()));
    let clock: Arc<dyn Clock> = Arc::new(LoopClock {
        base_ms: 8_100,
        start: tokio::time::Instant::now(),
    });
    let relay = ChainRelay::with_clock(&net, clock.clone());
    let scratch = Scratch::new("out-of-sync-pass-over");
    let service = ForgerService::new(ForgerParts {
        link: relay.clone(),
        chain: chain_of(&net),
        validators: hold_all(&net),
        milestones: Arc::new(milestones(3, Limits::default(), 5)),
        record: Some(open_record(&scratch, &net)),
        clock,
        epoch_ms: 0,
        delay: Duration::ZERO,
    })
    .expect("a service");
    *relay.network_tip_override.lock().unwrap() = Some([9; 32]);
    service.boot().await;
    let (trigger, shutdown) = ShutdownSignal::new();
    {
        let run = service.run(shutdown);
        tokio::pin!(run);
        tokio::select! {
            () = &mut run => panic!("the loop ended by itself"),
            () = tokio::time::sleep(Duration::from_millis(500)) => {}
        }
        let early = relay.passed_over.load(Ordering::SeqCst);
        assert_eq!(early, 0, "one end out of sync passes nothing over");
        tokio::select! {
            () = &mut run => panic!("the loop ended by itself"),
            () = tokio::time::sleep(Duration::from_secs(3)) => {}
        }
        trigger.trigger();
        run.await;
    }
    assert!(relay.posted().is_empty(), "nothing is signed out of sync");
    assert!(
        relay.passed_over.load(Ordering::SeqCst) >= 1,
        "two ends out of sync in a row pass the relay over"
    );
}

/// Two stand-in relays behind one link, as the client holds a forger's relays: the calls go to the
/// relay in use, and a pass-over takes the other one. The first relay stops allowing forging (it
/// reports a cold start) once it has been sent a block.
struct TwoRelays {
    relays: [Arc<ChainRelay>; 2],
    using: std::sync::atomic::AtomicUsize,
    passed_over: AtomicU64,
}

impl TwoRelays {
    fn now(&self) -> &ChainRelay {
        &self.relays[self.using.load(Ordering::SeqCst)]
    }
}

impl RelayLink for TwoRelays {
    async fn get_round(&self) -> Result<CurrentRound, RelayError> {
        self.now().get_round().await
    }

    async fn get_slot_number(
        &self,
        at: Option<i64>,
        deadline: Deadline,
    ) -> Result<i64, RelayError> {
        self.now().get_slot_number(at, deadline).await
    }

    async fn get_network_state(
        &self,
        log: bool,
        deadline: Deadline,
    ) -> Result<NetworkState, RelayError> {
        self.now().get_network_state(log, deadline).await
    }

    async fn get_status(&self, deadline: Deadline) -> Result<StatusReply, RelayError> {
        self.now().get_status(deadline).await
    }

    async fn get_transactions(
        &self,
        deadline: Deadline,
    ) -> Result<Option<ForgingTransactions>, RelayError> {
        self.now().get_transactions(deadline).await
    }

    async fn get_own_latest(&self, who: &Address, deadline: Deadline) -> Result<u32, RelayError> {
        self.now().get_own_latest(who, deadline).await
    }

    async fn broadcast_block(&self, bytes: &[u8], deadline: Deadline) {
        self.now().broadcast_block(bytes, deadline).await;
        *self.relays[0].status.lock().unwrap() = NetworkStateStatus::ColdStart;
    }

    async fn sync_with_network(&self) -> Result<(), RelayError> {
        Ok(())
    }

    async fn emit_event(&self, _event: ForgerEvent) {}

    fn pass_over(&self) {
        self.passed_over.fetch_add(1, Ordering::SeqCst);
        self.using.fetch_xor(1, Ordering::SeqCst);
    }

    fn dispose(&self) {}
}

/// A relay that answers but does not allow forging (here it took no block it was sent and then
/// reports a cold start) is passed over as a relay out of sync is, so the forger goes on on its
/// next relay. The block it had signed for the slot is sent there again, not a second one: the
/// signing record still allows one block for each slot over both relays.
#[tokio::test(start_paused = true)]
async fn a_relay_that_does_not_allow_forging_is_passed_over_and_each_slot_keeps_one_block() {
    let lines = capture_lines();
    let net = Arc::new(Net::new(3, 2, Limits::default()));
    let clock: Arc<dyn Clock> = Arc::new(LoopClock {
        base_ms: 8_100,
        start: tokio::time::Instant::now(),
    });
    let mut first = Arc::into_inner(ChainRelay::new(&net, false)).expect("one reference");
    first.clock = Some(clock.clone());
    let (first, second) = (Arc::new(first), ChainRelay::with_clock(&net, clock.clone()));
    let link = Arc::new(TwoRelays {
        relays: [first.clone(), second.clone()],
        using: std::sync::atomic::AtomicUsize::new(0),
        passed_over: AtomicU64::new(0),
    });
    let scratch = Scratch::new("gate-pass-over");
    let service = ForgerService::new(ForgerParts {
        link: link.clone(),
        chain: chain_of(&net),
        validators: hold_all(&net),
        milestones: Arc::new(milestones(3, Limits::default(), 5)),
        record: Some(open_record(&scratch, &net)),
        clock,
        epoch_ms: 0,
        delay: Duration::ZERO,
    })
    .expect("a service");
    service.boot().await;
    let (trigger, shutdown) = ShutdownSignal::new();
    {
        let run = service.run(shutdown);
        tokio::pin!(run);
        tokio::select! {
            () = &mut run => panic!("the loop ended by itself"),
            () = tokio::time::sleep(Duration::from_secs(30)) => {}
        }
        trigger.trigger();
        run.await;
    }
    assert_eq!(first.posted().len(), 1, "one block on the first relay");
    assert!(
        link.passed_over.load(Ordering::SeqCst) >= 1,
        "the relay that does not allow forging is passed over"
    );
    let (on_first, on_second) = (first.posted(), second.posted());
    assert!(
        on_second.len() >= 3,
        "forged on the second relay: {}",
        on_second.len()
    );
    assert_eq!(
        decode(&on_second[0]).1,
        decode(&on_first[0]).1,
        "the slot's block is sent again, not signed again"
    );
    accepted(&second, on_second.len());
    // One block for each slot, over both relays.
    let mut by_slot = std::collections::BTreeMap::new();
    for bytes in on_first.iter().chain(&on_second) {
        let (header, id, _) = decode(bytes);
        let slot = header.timestamp / u32::from(net.block_time());
        assert_eq!(*by_slot.entry(slot).or_insert(id), id, "slot {slot}");
    }
    assert_eq!(by_slot.len(), on_second.len());
    let told = lines_with(&lines, "does not allow forging now");
    assert_eq!(told.len(), 1, "{:?}", lines_with(&lines, "allow forging"));
}

/// A forger's relays as the client holds them, the first cut off from the network: it answers, but
/// it counts no validator online, so it never allows forging, and its round lists the order of its
/// own tip turned by `cut_off` places (0: the live order). The second relay is the live chain. A
/// selection takes the first relay that is not passed over, else the first one passed over; a
/// pass-over lasts 30 s. With no cut-off relay the live one is the forger's only relay.
struct CutOffLink {
    live: Arc<ChainRelay>,
    clock: Arc<dyn Clock>,
    cut_off: Option<usize>,
    using: std::sync::atomic::AtomicUsize,
    demoted: Mutex<[Option<tokio::time::Instant>; 2]>,
    passed_over: AtomicU64,
    /// For each network state read: the relay read and the clock's time.
    state_reads: Mutex<Vec<(usize, i64)>>,
}

impl CutOffLink {
    fn count(&self) -> usize {
        1 + usize::from(self.cut_off.is_some())
    }

    fn on_cut_off(&self) -> bool {
        self.cut_off.is_some() && self.using.load(Ordering::SeqCst) == 0
    }

    fn select(&self) {
        let now = tokio::time::Instant::now();
        let demoted = *self.demoted.lock().unwrap();
        let ready =
            (0..self.count()).find(|relay| demoted[*relay].is_none_or(|until| now >= until));
        self.using.store(ready.unwrap_or(0), Ordering::SeqCst);
    }
}

impl RelayLink for CutOffLink {
    async fn get_round(&self) -> Result<CurrentRound, RelayError> {
        self.select();
        let mut round = self.live.get_round().await?;
        if let Some(turn) = self.cut_off.filter(|_| self.on_cut_off()) {
            round.validators.rotate_left(turn);
            round.all_validators.clone_from(&round.validators);
            let slot = u64::try_from(round.timestamp).unwrap() / 8;
            round.current_forger = scheduled_producer(&round.validators, slot).cloned();
            round.next_forger = scheduled_producer(&round.validators, slot + 1).cloned();
        }
        Ok(round)
    }

    async fn get_slot_number(
        &self,
        at: Option<i64>,
        deadline: Deadline,
    ) -> Result<i64, RelayError> {
        self.select();
        self.live.get_slot_number(at, deadline).await
    }

    async fn get_network_state(
        &self,
        log: bool,
        deadline: Deadline,
    ) -> Result<NetworkState, RelayError> {
        let read = (self.using.load(Ordering::SeqCst), self.clock.now_ms());
        self.state_reads.lock().unwrap().push(read);
        let mut state = self.live.get_network_state(log, deadline).await?;
        if self.on_cut_off() {
            state.quorum_details = QuorumDetails::default();
        }
        Ok(state)
    }

    async fn get_status(&self, deadline: Deadline) -> Result<StatusReply, RelayError> {
        self.live.get_status(deadline).await
    }

    async fn get_transactions(
        &self,
        deadline: Deadline,
    ) -> Result<Option<ForgingTransactions>, RelayError> {
        self.live.get_transactions(deadline).await
    }

    async fn get_own_latest(&self, who: &Address, deadline: Deadline) -> Result<u32, RelayError> {
        self.live.get_own_latest(who, deadline).await
    }

    async fn broadcast_block(&self, bytes: &[u8], deadline: Deadline) {
        // A block sent to the cut-off relay does not reach the network.
        if !self.on_cut_off() {
            self.live.broadcast_block(bytes, deadline).await;
        }
    }

    async fn sync_with_network(&self) -> Result<(), RelayError> {
        self.select();
        Ok(())
    }

    async fn emit_event(&self, _event: ForgerEvent) {}

    fn pass_over(&self) {
        self.passed_over.fetch_add(1, Ordering::SeqCst);
        let until = tokio::time::Instant::now() + Duration::from_secs(30);
        self.demoted.lock().unwrap()[self.using.load(Ordering::SeqCst)] = Some(until);
    }

    fn relay_name(&self) -> Option<String> {
        Some(format!(
            "relay-{}.test:6002",
            self.using.load(Ordering::SeqCst)
        ))
    }

    fn relays(&self) -> usize {
        self.count()
    }

    fn dispose(&self) {}
}

/// The own slots of the validator a forger holds among twelve seats, as their remainder by 12.
const OWN_SLOT: i64 = 4;

/// Twelve seats, one of them held by the forger (the validator of slot 4, so of every slot 12
/// after), its relays a [`CutOffLink`], and ten rounds of 8 s slots: the link and the live relay.
async fn ten_rounds_beside(
    cut_off: Option<usize>,
    name: &str,
) -> (Arc<CutOffLink>, Arc<ChainRelay>) {
    let net = Arc::new(Net::new(12, 2, Limits::default()));
    let clock: Arc<dyn Clock> = Arc::new(LoopClock {
        base_ms: 8_100,
        start: tokio::time::Instant::now(),
    });
    let live = ChainRelay::with_clock(&net, clock.clone());
    let wallet = live.round_ahead(3).current_forger.expect("a forger");
    let ours = wallet.address(Hrp::Tice).expect("an address");
    let index = (net.validators.iter())
        .position(|v| v.account.address == ours)
        .expect("a seat");
    let link = Arc::new(CutOffLink {
        live: live.clone(),
        clock: clock.clone(),
        cut_off,
        using: std::sync::atomic::AtomicUsize::new(0),
        demoted: Mutex::default(),
        passed_over: AtomicU64::new(0),
        state_reads: Mutex::default(),
    });
    let scratch = Scratch::new(name);
    let key = NetKey {
        net: net.clone(),
        index,
    };
    let service = ForgerService::new(ForgerParts {
        link: link.clone(),
        chain: chain_of(&net),
        validators: vec![ForgeValidator {
            address: ours,
            keys: vec![ValidatorKey::new(Arc::new(key), Schedule::new(0))],
        }],
        milestones: Arc::new(milestones(12, Limits::default(), 5)),
        record: Some(open_record(&scratch, &net)),
        clock,
        epoch_ms: 0,
        delay: Duration::ZERO,
    })
    .expect("a service");
    service.boot().await;
    let (trigger, shutdown) = ShutdownSignal::new();
    {
        let run = service.run(shutdown);
        tokio::pin!(run);
        tokio::select! {
            () = &mut run => panic!("the loop ended by itself"),
            () = tokio::time::sleep(Duration::from_secs(10 * 12 * 8)) => {}
        }
        trigger.trigger();
        run.await;
    }
    (link, live)
}

/// Every block of the live relay is in an own slot, one for each, and the processor took them all.
fn one_block_in_each_own_slot(live: &ChainRelay) -> usize {
    let posted = live.posted();
    accepted(live, posted.len());
    let mut slots: Vec<i64> = (posted.iter())
        .map(|bytes| i64::from(decode(bytes).0.timestamp) / 8)
        .collect();
    assert!(slots.iter().all(|slot| slot % 12 == OWN_SLOT), "{slots:?}");
    slots.dedup();
    assert_eq!(slots.len(), posted.len(), "{slots:?}");
    posted.len()
}

/// The reporter's control: the cut-off first relay still lists today's order, so it names the
/// right slots and is passed over in them. Ten rounds, ten blocks.
#[tokio::test(start_paused = true)]
async fn beside_a_cut_off_first_relay_that_lists_todays_order_every_own_slot_has_its_block() {
    let (link, live) = ten_rounds_beside(Some(0), "cut-off-today").await;
    assert_eq!(one_block_in_each_own_slot(&live), 10);
    assert!(link.passed_over.load(Ordering::SeqCst) >= 1);
}

/// The reporter's case: the cut-off first relay lists an older order, so its slots are not the
/// live ones. Its network state is read outside the own slots too (when the loop comes to it, then
/// once a round, never twice within 30 s) and it is passed over there, so the slot is read from
/// the second relay. Ten rounds, ten blocks.
#[tokio::test(start_paused = true)]
async fn beside_a_cut_off_first_relay_that_lists_an_older_order_every_own_slot_has_its_block() {
    let lines = capture_lines();
    let (link, live) = ten_rounds_beside(Some(6), "cut-off-older").await;
    assert_eq!(one_block_in_each_own_slot(&live), 10);
    // The operator is told once that the first relay is passed over.
    let told = lines_with(
        &lines,
        "is passed over: its network state does not allow forging",
    );
    assert_eq!(told.len(), 1, "{told:?}");
    assert!(told[0].contains("relay-0.test:6002"), "{told:?}");
    assert!(link.passed_over.load(Ordering::SeqCst) >= 1);
    // Outside the own slots each relay is read at most once in 30 s.
    let reads = link.state_reads.lock().unwrap().clone();
    for relay in 0..2 {
        let times: Vec<i64> = (reads.iter())
            .filter(|(read, at)| *read == relay && (at / 8_000) % 12 != OWN_SLOT)
            .map(|(_, at)| *at)
            .collect();
        assert!(!times.is_empty(), "relay {relay}: {reads:?}");
        assert!(
            times.windows(2).all(|pair| pair[1] - pair[0] >= 30_000),
            "relay {relay}: {times:?}"
        );
    }
}

/// With one relay nothing changes: its network state is read in the own slots alone, as before,
/// it is never passed over, and every own slot has its block.
#[tokio::test(start_paused = true)]
async fn with_one_relay_its_network_state_is_read_in_the_own_slots_alone() {
    let (link, live) = ten_rounds_beside(None, "one-relay").await;
    assert_eq!(one_block_in_each_own_slot(&live), 10);
    assert_eq!(link.passed_over.load(Ordering::SeqCst), 0);
    let reads = link.state_reads.lock().unwrap().clone();
    assert!(!reads.is_empty());
    assert!(
        reads.iter().all(|(_, at)| (at / 8_000) % 12 == OWN_SLOT),
        "{reads:?}"
    );
}

/// What one relay behind a [`TroubledLink`] is, beside how slow it answers.
#[derive(Clone, Copy, Debug)]
enum Kind {
    /// The live chain.
    Live,
    /// Cut off from the network, as [`CutOffLink`]'s first relay: its round lists the order of its
    /// tip turned by 47 places (it names each validator's slot six slots late), it counts no
    /// validator online, and a block sent to it does not
    /// reach the network.
    CutOff,
    /// [`Kind::CutOff`], and its round names no current forger.
    Nameless,
    /// The live chain, but gone (its link down) for this many seconds once a round.
    Gone(i64),
    /// The live chain, but its network state does not allow forging for this many seconds once a
    /// round.
    SaysNo(i64),
}

impl Kind {
    fn cut_off(self) -> bool {
        matches!(self, Kind::CutOff | Kind::Nameless)
    }
}

/// A relay behind a [`TroubledLink`]: what it is, how long each network state read takes and how
/// long each other call takes, in ms.
#[derive(Clone, Copy, Debug)]
struct Plan(Kind, u64, u64);

/// A forger's two relays, as the client holds them, in front of one live chain. A selection takes
/// the first relay that is up and not passed over, else the first one up; a relay that is down
/// cannot be selected, and a call on it fails. A failed round or network state read passes the
/// relay over, as `pass_over` does; a pass-over lasts 30 s. The troubles of a relay start at a
/// slot's start, once in each round of 53 slots, at a place in the round that changes from round to
/// round and from run to run.
struct TroubledLink {
    live: Arc<ChainRelay>,
    clock: Arc<dyn Clock>,
    plans: [Plan; 2],
    run: u64,
    using: std::sync::atomic::AtomicUsize,
    demoted: Mutex<[Option<tokio::time::Instant>; 2]>,
}

/// The seats of the table's network, and its slot in ms.
const TABLE_SEATS: u64 = 53;
const TABLE_SLOT_MS: i64 = 8_000;

impl TroubledLink {
    /// The window of the trouble of `relay` in `round`, in ms of the clock: from a slot's start.
    fn window(&self, relay: usize, round: i64) -> Option<(i64, i64)> {
        let (Kind::Gone(secs) | Kind::SaysNo(secs)) = self.plans[relay].0 else {
            return None;
        };
        let mix =
            (self.run * 1_000 + u64::try_from(round).unwrap()).wrapping_mul(0x9E37_79B9_7F4A_7C15);
        let place = 1 + i64::try_from((mix >> 33) % (TABLE_SEATS - 1)).unwrap();
        let start = (round * i64::try_from(TABLE_SEATS).unwrap() + place) * TABLE_SLOT_MS;
        Some((start, start + secs * 1_000))
    }

    /// Whether the trouble of `relay` covers some of `from..to`, in ms of the clock.
    fn troubled(&self, relay: usize, from: i64, to: i64) -> bool {
        let round = from / (TABLE_SLOT_MS * i64::try_from(TABLE_SEATS).unwrap());
        (round - 1..=round)
            .filter_map(|round| self.window(relay, round.max(0)))
            .any(|(start, end)| start < to && end > from)
    }

    fn troubled_now(&self, relay: usize) -> bool {
        let now = self.clock.now_ms();
        self.troubled(relay, now, now + 1)
    }

    fn up(&self, relay: usize) -> bool {
        !(matches!(self.plans[relay].0, Kind::Gone(_)) && self.troubled_now(relay))
    }

    fn select(&self) -> Result<usize, RelayError> {
        let now = tokio::time::Instant::now();
        let demoted = *self.demoted.lock().unwrap();
        let up: Vec<usize> = (0..2).filter(|relay| self.up(*relay)).collect();
        let ready = (up.iter()).find(|relay| demoted[**relay].is_none_or(|until| now >= until));
        let relay = *ready.or(up.first()).ok_or_else(no_response)?;
        self.using.store(relay, Ordering::SeqCst);
        Ok(relay)
    }

    fn demote(&self, relay: usize) {
        let until = tokio::time::Instant::now() + Duration::from_secs(30);
        self.demoted.lock().unwrap()[relay] = Some(until);
    }

    /// A call on the relay in use that takes `ms`: the relay, or the failure of a relay that went
    /// down or did not answer before `deadline`.
    async fn call(&self, ms: u64, deadline: Option<Deadline>) -> Result<usize, RelayError> {
        let relay = self.using.load(Ordering::SeqCst);
        let wait = Duration::from_millis(ms);
        let late = deadline.is_some_and(|deadline| deadline.remaining() < wait);
        let wait = deadline.map_or(wait, |deadline| wait.min(deadline.remaining()));
        tokio::time::sleep(wait).await;
        if late || !self.up(relay) {
            return Err(no_response());
        }
        Ok(relay)
    }
}

impl RelayLink for TroubledLink {
    async fn get_round(&self) -> Result<CurrentRound, RelayError> {
        let relay = self.select()?;
        let Ok(relay) = self.call(self.plans[relay].2, None).await else {
            self.demote(relay);
            return Err(no_response());
        };
        let mut round = self.live.get_round().await?;
        if self.plans[relay].0.cut_off() {
            round.validators.rotate_left(47);
            round.all_validators.clone_from(&round.validators);
            let slot = u64::try_from(round.timestamp).unwrap() / 8;
            round.current_forger = scheduled_producer(&round.validators, slot).cloned();
            round.next_forger = scheduled_producer(&round.validators, slot + 1).cloned();
        }
        if matches!(self.plans[relay].0, Kind::Nameless) {
            round.current_forger = None;
        }
        Ok(round)
    }

    async fn get_slot_number(
        &self,
        at: Option<i64>,
        deadline: Deadline,
    ) -> Result<i64, RelayError> {
        self.select()?;
        self.live.get_slot_number(at, deadline).await
    }

    async fn get_network_state(
        &self,
        log: bool,
        deadline: Deadline,
    ) -> Result<NetworkState, RelayError> {
        let relay = self.using.load(Ordering::SeqCst);
        let Ok(relay) = self.call(self.plans[relay].1, Some(deadline)).await else {
            self.demote(relay);
            return Err(no_response());
        };
        let mut state = self.live.get_network_state(log, deadline).await?;
        let no = match self.plans[relay].0 {
            Kind::CutOff | Kind::Nameless => true,
            Kind::SaysNo(_) => self.troubled_now(relay),
            Kind::Live | Kind::Gone(_) => false,
        };
        if no {
            state.quorum_details = QuorumDetails::default();
        }
        Ok(state)
    }

    async fn get_status(&self, deadline: Deadline) -> Result<StatusReply, RelayError> {
        self.live.get_status(deadline).await
    }

    async fn get_transactions(
        &self,
        deadline: Deadline,
    ) -> Result<Option<ForgingTransactions>, RelayError> {
        let relay = self.using.load(Ordering::SeqCst);
        self.call(self.plans[relay].2, Some(deadline)).await?;
        self.live.get_transactions(deadline).await
    }

    async fn get_own_latest(&self, who: &Address, deadline: Deadline) -> Result<u32, RelayError> {
        let relay = self.using.load(Ordering::SeqCst);
        self.call(self.plans[relay].2, Some(deadline)).await?;
        self.live.get_own_latest(who, deadline).await
    }

    async fn broadcast_block(&self, bytes: &[u8], deadline: Deadline) {
        let relay = self.using.load(Ordering::SeqCst);
        let sent = self.call(self.plans[relay].2, Some(deadline)).await;
        if sent.is_ok_and(|relay| !self.plans[relay].0.cut_off()) {
            self.live.broadcast_block(bytes, deadline).await;
        }
    }

    async fn sync_with_network(&self) -> Result<(), RelayError> {
        self.select().map(drop)
    }

    async fn emit_event(&self, _event: ForgerEvent) {}

    fn pass_over(&self) {
        self.demote(self.using.load(Ordering::SeqCst));
    }

    fn relay_name(&self) -> Option<String> {
        Some(format!(
            "relay-{}.test:6002",
            self.using.load(Ordering::SeqCst)
        ))
    }

    fn relays(&self) -> usize {
        2
    }

    fn dispose(&self) {}
}

/// The runs of each row of the table and the rounds of each run.
const TABLE_RUNS: u64 = 10;
const TABLE_ROUNDS: u64 = 10;

/// One run of a row: the real service holding one of 53 seats (which one changes from run to run)
/// over a [`TroubledLink`] for ten rounds of 8 s slots. The own slots in which some relay could
/// take the block (the possible ones: no trouble of the live relay covers any of the slot, where
/// the other relay is cut off) and the blocks the live chain took.
async fn table_run(net: &Arc<Net>, plans: [Plan; 2], row: usize, run: u64) -> (usize, usize) {
    let clock: Arc<dyn Clock> = Arc::new(LoopClock {
        base_ms: 8_100,
        start: tokio::time::Instant::now(),
    });
    let live = ChainRelay::with_clock(net, clock.clone());
    let ahead = (run * 23) % TABLE_SEATS;
    let wallet = live.round_ahead(ahead).current_forger.expect("a forger");
    let ours = wallet.address(Hrp::Tice).expect("an address");
    let index = (net.validators.iter())
        .position(|v| v.account.address == ours)
        .expect("a seat");
    let link = Arc::new(TroubledLink {
        live: live.clone(),
        clock: clock.clone(),
        plans,
        run,
        using: std::sync::atomic::AtomicUsize::new(0),
        demoted: Mutex::default(),
    });
    let scratch = Scratch::new(&format!("relay-table-{row}-{run}"));
    let service = ForgerService::new(ForgerParts {
        link: link.clone(),
        chain: chain_of(net),
        validators: vec![ForgeValidator {
            address: ours,
            keys: vec![ValidatorKey::new(
                Arc::new(NetKey {
                    net: net.clone(),
                    index,
                }),
                Schedule::new(0),
            )],
        }],
        milestones: Arc::new(milestones(53, Limits::default(), 5)),
        record: Some(open_record(&scratch, net)),
        clock,
        epoch_ms: 0,
        delay: Duration::ZERO,
    })
    .expect("a service");
    let slots = TABLE_ROUNDS * TABLE_SEATS;
    service.boot().await;
    let (trigger, shutdown) = ShutdownSignal::new();
    {
        let run = service.run(shutdown);
        tokio::pin!(run);
        tokio::select! {
            () = &mut run => panic!("the loop ended by itself"),
            () = tokio::time::sleep(Duration::from_millis(slots * 8_000 - 200)) => {}
        }
        trigger.trigger();
        run.await;
    }
    let order = live.round_now().validators;
    let own: Vec<i64> = (1..=slots)
        .filter(|slot| {
            let producer = scheduled_producer(&order, *slot).expect("a producer");
            producer.address(Hrp::Tice).ok() == Some(ours)
        })
        .map(|slot| i64::try_from(slot).unwrap())
        .collect();
    let possible = (own.iter())
        .filter(|slot| {
            let (from, to) = (*slot * TABLE_SLOT_MS, (*slot + 1) * TABLE_SLOT_MS);
            (0..2).any(|relay| !plans[relay].0.cut_off() && !link.troubled(relay, from, to))
        })
        .count();
    let taken: Vec<i64> = (live.blocks.lock().unwrap().values())
        .map(|bytes| i64::from(decode(bytes).0.timestamp) / 8)
        .collect();
    assert!(
        taken.iter().all(|slot| own.contains(slot)),
        "{taken:?} {own:?}"
    );
    (possible, taken.len())
}

/// The table of the report of the second relay's short troubles beside a cut-off first relay
/// (and a relay that reads slowly), over this stand-in: for each row the two relays, the own slots
/// in which some relay could take the block, and the blocks wanted at the least. Ten runs of ten
/// rounds with 53 seats each. A trouble once a round is far more often than in practice; it shows
/// what one costs. A relay that said no stays passed over for 30 s after its last refusal, so an own
/// slot just after such a trouble may still be lost.
const RELAY_TABLE: [(&str, [Plan; 2], usize, usize); 8] = [
    (
        "good, good",
        [Plan(Kind::Live, 0, 0), Plan(Kind::Live, 0, 0)],
        100,
        100,
    ),
    (
        "cut off, good",
        [Plan(Kind::CutOff, 0, 0), Plan(Kind::Live, 0, 0)],
        100,
        100,
    ),
    (
        "cut off, gone for 40 s once a round",
        [Plan(Kind::CutOff, 0, 0), Plan(Kind::Gone(40), 0, 0)],
        88,
        88,
    ),
    (
        "cut off, gone for 15 s once a round",
        [Plan(Kind::CutOff, 0, 0), Plan(Kind::Gone(15), 0, 0)],
        95,
        95,
    ),
    (
        "cut off, says no for 40 s once a round",
        [Plan(Kind::CutOff, 0, 0), Plan(Kind::SaysNo(40), 0, 0)],
        88,
        83,
    ),
    (
        "cut off, good, each state read 2 s and 100 ms a call",
        [Plan(Kind::CutOff, 2_000, 100), Plan(Kind::Live, 2_000, 100)],
        100,
        100,
    ),
    (
        "good with a state read of 2.5 s and 400 ms a call, good",
        [Plan(Kind::Live, 2_500, 400), Plan(Kind::Live, 0, 0)],
        100,
        100,
    ),
    (
        "cut off and names no forger, good",
        [Plan(Kind::Nameless, 0, 0), Plan(Kind::Live, 0, 0)],
        100,
        100,
    ),
];

/// One row of [`RELAY_TABLE`]: its possible slots are the ones counted, and the live chain took
/// at least the wanted blocks.
async fn relay_table_row(row: usize) {
    let (name, plans, possible, wanted) = RELAY_TABLE[row];
    let net = Arc::new(Net::new(53, 2, Limits::default()));
    let (mut counted, mut made) = (0, 0);
    for run in 0..TABLE_RUNS {
        let (can, did) = table_run(&net, plans, row, run).await;
        assert!(did <= can, "{name}, run {run}: {did} of {can}");
        (counted, made) = (counted + can, made + did);
    }
    eprintln!("relay table: {name}: possible {counted}, made {made}, wanted {wanted}");
    assert_eq!(counted, possible, "{name}");
    assert!(
        made >= wanted,
        "{name}: {made} of {possible}, wanted {wanted}"
    );
}

#[tokio::test(start_paused = true)]
async fn relay_table_good_and_good() {
    relay_table_row(0).await;
}

#[tokio::test(start_paused = true)]
async fn relay_table_cut_off_and_good() {
    relay_table_row(1).await;
}

#[tokio::test(start_paused = true)]
async fn relay_table_cut_off_and_gone_for_40_s_once_a_round() {
    relay_table_row(2).await;
}

#[tokio::test(start_paused = true)]
async fn relay_table_cut_off_and_gone_for_15_s_once_a_round() {
    relay_table_row(3).await;
}

#[tokio::test(start_paused = true)]
async fn relay_table_cut_off_and_says_no_for_40_s_once_a_round() {
    relay_table_row(4).await;
}

#[tokio::test(start_paused = true)]
async fn relay_table_cut_off_and_good_with_state_reads_of_2_s() {
    relay_table_row(5).await;
}

#[tokio::test(start_paused = true)]
async fn relay_table_a_slow_good_first_relay_and_good() {
    relay_table_row(6).await;
}

#[tokio::test(start_paused = true)]
async fn relay_table_cut_off_and_names_no_forger_and_good() {
    relay_table_row(7).await;
}

/// On a chain whose rounds are counted by height the round is the relay's word, but it cannot be
/// above what the forger's own clock allows: a relay that names a round far ahead does not open the
/// window of the keys for it.
#[tokio::test]
async fn a_round_far_ahead_of_the_clock_does_not_open_the_schedule_of_a_chain_by_height() {
    let schedule = Schedule::new(0);
    let held = schedule.clone();
    let rig = rig_with(
        "by-height-clamp",
        3,
        2,
        Limits::default(),
        true,
        move |net| {
            let mut validators = hold_all(net);
            for (index, validator) in validators.iter_mut().enumerate() {
                let signer = NetKey {
                    net: net.clone(),
                    index,
                };
                validator.keys[0] = ValidatorKey::new(Arc::new(signer), held.clone());
            }
            validators
        },
    );
    *rig.relay.current_override.lock().unwrap() = Some(10_000);
    rig.clock_into_slot();
    let _ = rig.service.attempt_slot(true).await;
    let seen = schedule.seen().expect("a round was seen");
    assert!(seen <= 2, "the far round opened the schedule: {seen}");
    // The honest round is the one seen once the relay says it.
    *rig.relay.current_override.lock().unwrap() = None;
    let _ = rig.service.attempt_slot(false).await;
    assert_eq!(schedule.seen(), Some(1));
}

#[tokio::test(start_paused = true)]
async fn a_round_the_relay_refuses_for_the_version_is_logged_once_and_nothing_is_forged() {
    let lines = capture_lines();
    let net = Arc::new(Net::new(3, 2, Limits::default()));
    let clock: Arc<dyn Clock> = Arc::new(LoopClock {
        base_ms: 8_100,
        start: tokio::time::Instant::now(),
    });
    let relay = ChainRelay::with_clock(&net, clock.clone());
    let scratch = Scratch::new("refused-round");
    let service = ForgerService::new(ForgerParts {
        link: relay.clone(),
        chain: chain_of(&net),
        validators: hold_all(&net),
        milestones: Arc::new(milestones(3, Limits::default(), 5)),
        record: Some(open_record(&scratch, &net)),
        clock,
        epoch_ms: 0,
        delay: Duration::ZERO,
    })
    .expect("a service");
    let refusals = || lines_with(&lines, "The relay refused the round").len();
    relay.refuse_round.store(true, Ordering::SeqCst);
    service.boot().await;
    assert_eq!(refusals(), 1, "the refusal at boot is named");
    assert!(
        lines_with(&lines, "Waiting for a responsive host").is_empty(),
        "a relay that answers is not waited for as unresponsive"
    );
    let (trigger, shutdown) = ShutdownSignal::new();
    let run = service.run(shutdown);
    tokio::pin!(run);
    let mut pass = async |seconds: u64| {
        tokio::select! {
            () = &mut run => panic!("the loop ended by itself"),
            () = tokio::time::sleep(Duration::from_secs(seconds)) => {}
        }
    };
    // Several slots pass with the round refused: nothing is forged and one line is written.
    pass(40).await;
    assert!(
        relay.posted().is_empty(),
        "nothing is forged on a refused round"
    );
    assert_eq!(refusals(), 1, "{:?}", lines_with(&lines, ""));
    assert_eq!(
        relay.relinks.load(Ordering::SeqCst),
        1,
        "linked again once for the run"
    );
    // The relay serves the round again: the forger forges.
    relay.refuse_round.store(false, Ordering::SeqCst);
    pass(30).await;
    let forged = relay.posted().len();
    assert!(forged >= 3, "{forged}");
    // A second run of refusals is a new episode: one more line, and no block after the first
    // slot of it.
    relay.refuse_round.store(true, Ordering::SeqCst);
    pass(10).await;
    let before = relay.posted().len();
    pass(40).await;
    assert_eq!(
        relay.posted().len(),
        before,
        "nothing is forged on a refused round"
    );
    assert_eq!(refusals(), 2, "{:?}", lines_with(&lines, ""));
    assert_eq!(
        relay.relinks.load(Ordering::SeqCst),
        2,
        "and again for the next run"
    );
    trigger.trigger();
    run.await;
}

/// A failure that is no relay's (here a signer that cannot be reached) is told to the operator, once
/// for each slot and kind, and not retried in silence.
#[tokio::test(start_paused = true)]
async fn a_failure_that_is_no_relays_is_logged_once_for_each_slot_and_kind() {
    let lines = capture_lines();
    let net = Arc::new(Net::new(3, 2, Limits::default()));
    let clock: Arc<dyn Clock> = Arc::new(LoopClock {
        base_ms: 8_100,
        start: tokio::time::Instant::now(),
    });
    let relay = ChainRelay::with_clock(&net, clock.clone());
    let scratch = Scratch::new("failure-logged");
    let mut held = hold_all(&net);
    for (index, validator) in held.iter_mut().enumerate() {
        let signer = Unreachable {
            names: public_key_of(&net.validators[index].consensus),
        };
        validator.keys[0] = ValidatorKey::new(Arc::new(signer), Schedule::new(0));
    }
    let service = ForgerService::new(ForgerParts {
        link: relay.clone(),
        chain: chain_of(&net),
        validators: held,
        milestones: Arc::new(milestones(3, Limits::default(), 5)),
        record: Some(open_record(&scratch, &net)),
        clock,
        epoch_ms: 0,
        delay: Duration::ZERO,
    })
    .expect("a service");
    service.boot().await;
    let (trigger, shutdown) = ShutdownSignal::new();
    {
        let run = service.run(shutdown);
        tokio::pin!(run);
        tokio::select! {
            () = &mut run => panic!("the loop ended by itself"),
            () = tokio::time::sleep(Duration::from_secs(40)) => {}
        }
        trigger.trigger();
        run.await;
    }
    assert!(relay.posted().is_empty(), "nothing is signed");
    let told = lines_with(
        &lines,
        "the key is not available: the signer is not running",
    );
    // Five slots of eight seconds pass, with several attempts in each: a line for each slot.
    assert!((1..=6).contains(&told.len()), "{told:?}");
}

#[tokio::test(start_paused = true)]
async fn a_link_that_learned_nothing_of_the_relays_tip_is_made_again_on_the_next_refusal() {
    let lines = capture_lines();
    let net = Arc::new(Net::new(3, 2, Limits::default()));
    let clock: Arc<dyn Clock> = Arc::new(LoopClock {
        base_ms: 8_100,
        start: tokio::time::Instant::now(),
    });
    let relay = ChainRelay::with_clock(&net, clock.clone());
    let scratch = Scratch::new("refused-round-unlearned");
    let service = ForgerService::new(ForgerParts {
        link: relay.clone(),
        chain: chain_of(&net),
        validators: hold_all(&net),
        milestones: Arc::new(milestones(3, Limits::default(), 5)),
        record: Some(open_record(&scratch, &net)),
        clock,
        epoch_ms: 0,
        delay: Duration::ZERO,
    })
    .expect("a service");
    // The first link learns nothing (the relay's status is not answered in time); the second does.
    relay.relinks_unlearned.store(1, Ordering::SeqCst);
    relay.refuse_round.store(true, Ordering::SeqCst);
    service.boot().await;
    let (trigger, shutdown) = ShutdownSignal::new();
    let run = service.run(shutdown);
    tokio::pin!(run);
    tokio::select! {
        () = &mut run => panic!("the loop ended by itself"),
        () = tokio::time::sleep(Duration::from_secs(40)) => {}
    }
    assert_eq!(
        relay.relinks.load(Ordering::SeqCst),
        2,
        "a link that learned nothing is tried again, and one that learned is not"
    );
    assert!(relay.posted().is_empty());
    assert_eq!(
        lines_with(&lines, "The relay refused the round").len(),
        1,
        "{:?}",
        lines_with(&lines, "")
    );
    trigger.trigger();
    run.await;
}

#[tokio::test(start_paused = true)]
async fn the_attempts_of_a_slot_end_when_the_relay_refuses_the_round_they_reload() {
    let net = Arc::new(Net::new(3, 2, Limits::default()));
    let clock: Arc<dyn Clock> = Arc::new(LoopClock {
        base_ms: 8_100,
        start: tokio::time::Instant::now(),
    });
    let relay = ChainRelay::with_clock(&net, clock.clone());
    // A relay that is cold: every attempt of the slot ends at the gate and is tried again after a
    // reload of the round.
    *relay.status.lock().unwrap() = NetworkStateStatus::ColdStart;
    let scratch = Scratch::new("refused-reload");
    let service = ForgerService::new(ForgerParts {
        link: relay.clone(),
        chain: chain_of(&net),
        validators: hold_all(&net),
        milestones: Arc::new(milestones(3, Limits::default(), 5)),
        record: Some(open_record(&scratch, &net)),
        clock,
        epoch_ms: 0,
        delay: Duration::ZERO,
    })
    .expect("a service");
    service.boot().await;
    let (trigger, shutdown) = ShutdownSignal::new();
    let run = service.run(shutdown);
    tokio::pin!(run);
    let mut pass = async |seconds: u64| {
        tokio::select! {
            () = &mut run => panic!("the loop ended by itself"),
            () = tokio::time::sleep(Duration::from_secs(seconds)) => {}
        }
    };
    let calls = || relay.state_calls.load(Ordering::SeqCst);
    pass(3).await;
    assert!(
        calls() >= 2,
        "the attempts go on while the round reloads: {}",
        calls()
    );
    // From here the round is refused, and the slot has more than five seconds left.
    relay.refuse_round.store(true, Ordering::SeqCst);
    pass(1).await;
    let settled = calls();
    pass(4).await;
    assert_eq!(calls(), settled, "no attempt goes on past a refused reload");
    assert!(relay.posted().is_empty());
    trigger.trigger();
    run.await;
}

// ---------------------------------------------------------------------------------------------
// The record of the finality release: one file per validator, the live previous height, the
// restart rule and the confirmation

/// A forger that signs under the per-validator records in a data directory of its own, over the
/// relay of `rig`.
struct ValidatorRig {
    rig: Rig,
    data: Scratch,
    seats: u8,
    /// The name of the test, which keeps the scratch directories of the restarts apart.
    name: String,
    service: ForgerService<ChainRelay>,
}

/// How many restarts every rig of this binary has made: the tests run on threads of one process,
/// and the scratch directory is named by the process.
static RESTARTS: AtomicU64 = AtomicU64::new(0);

fn validator_service(
    rig: &Rig,
    data: &Scratch,
    seats: u8,
    by_key: &Scratch,
) -> ForgerService<ChainRelay> {
    let records = ValidatorRecords::open(&data.dir, &chain_of(&rig.net)).expect("the records");
    ForgerService::with_validator_records(
        ForgerParts {
            link: rig.relay.clone(),
            chain: chain_of(&rig.net),
            validators: hold_all(&rig.net),
            milestones: Arc::new(milestones(seats, Limits::default(), 5)),
            record: Some(open_record(by_key, &rig.net)),
            clock: rig.clock.clone(),
            epoch_ms: 0,
            delay: Duration::ZERO,
        },
        records,
    )
    .expect("a service")
}

/// The record of validator `index` for a block of `height` and `slot`: the bytes and id are a
/// block of the chain's own harness (the record keeps what it is given).
fn record_of(
    rig: &Rig,
    index: usize,
    height: u32,
    slot: i64,
    prevoted: u32,
) -> SigningRecordByValidator {
    let bytes = rig.reference(&[]);
    let (_, id, _) = decode(&bytes);
    let validator = &rig.net.validators[index];
    SigningRecordByValidator {
        chain_id: CHAIN_ID,
        genesis_hash: *rig.net.genesis.id.as_bytes(),
        validator: validator.account.address,
        key_id: public_key_of(&validator.consensus).key_id(),
        last: Signed {
            height,
            slot,
            id: heartwood_crypto::blocks::BlockId::from_bytes(id),
            bytes,
        },
        max_height_previously_forged: height.saturating_sub(1),
        max_height_prevoted: prevoted,
        confirmed_at: None,
    }
}

fn index_of(rig: &Rig, validator: &Address) -> usize {
    (0..rig.net.validators.len())
        .find(|index| rig.net.validators[*index].account.address == *validator)
        .expect("a validator of the network")
}

impl ValidatorRig {
    /// A forger with a record for each validator of the network, from before the chain's first
    /// block, when `seeded`.
    fn new(name: &str, seats: u8, seeded: bool) -> ValidatorRig {
        let rig = rig_with(name, seats, 2, Limits::default(), true, hold_all);
        let data = Scratch::new(&format!("{name}-records"));
        if seeded {
            let mut records =
                ValidatorRecords::open(&data.dir, &chain_of(&rig.net)).expect("the records");
            for index in 0..rig.net.validators.len() {
                records
                    .record(record_of(&rig, index, 1, 0, 0))
                    .expect("a seed");
            }
        }
        let by_key = Scratch::new(&format!("{name}-by-key"));
        let service = validator_service(&rig, &data, seats, &by_key);
        ValidatorRig {
            rig,
            data,
            seats,
            name: name.to_owned(),
            service,
        }
    }

    /// The forger restarted: its service is built again over the files on disk.
    fn restart(&mut self) {
        let count = RESTARTS.fetch_add(1, Ordering::SeqCst);
        let by_key = Scratch::new(&format!("{}-restart-by-key-{count}", self.name));
        self.service = validator_service(&self.rig, &self.data, self.seats, &by_key);
    }

    async fn attempt(&self, first: bool) -> Result<AttemptEnd, String> {
        self.rig.clock_into_slot();
        (self.service.attempt_slot(first).await).map_err(|failure| failure.to_string())
    }

    async fn step(&self, first: bool) -> AttemptEnd {
        self.attempt(first).await.expect("an attempt")
    }

    /// The records on disk, as a start reads them.
    fn on_disk(&self) -> ValidatorRecords {
        ValidatorRecords::open(&self.data.dir, &chain_of(&self.rig.net)).expect("the records")
    }

    /// The validator the relay names for the next slot.
    fn next_validator(&self) -> Address {
        scheduled_address(&self.rig.relay)
    }

    /// Forge until `validator` is the next slot's forger, every block through the processor.
    async fn until_next(&self, validator: &Address) {
        for _ in 0..20 {
            if self.next_validator() == *validator {
                return;
            }
            let end = self.step(true).await;
            assert!(matches!(end, AttemptEnd::Forged { .. }), "{end:?}");
        }
        panic!("the validator is not scheduled in twenty slots");
    }
}

#[tokio::test]
async fn a_forger_restarted_with_its_records_forges_its_next_slot_and_the_blocks_are_the_reference()
{
    let mut forger = ValidatorRig::new("vrec-restart", 3, true);
    let first = forger.next_validator();
    let reference = forger.rig.reference(&[]);
    let end = forger.step(true).await;
    let AttemptEnd::Forged { id, height: 2 } = end else {
        panic!("{end:?}");
    };
    // The block is the reference's, and the processor takes it: the chain does not change with
    // the record.
    assert_eq!(decode(&reference).1, *id.as_bytes());
    accepted(&forger.rig.relay, 1);
    // The record is written before the block leaves, with the triple of the header: the previous
    // forged height is the record's height bound (1), the prevoted height the view's (none: 0).
    let records = forger.on_disk();
    let written = records.get(&first).expect("a record");
    assert_eq!(written.last.id, id);
    assert_eq!(
        (
            written.last.height,
            written.max_height_previously_forged,
            written.max_height_prevoted,
            written.confirmed_at
        ),
        (2, 1, 0, None)
    );
    assert_eq!(
        std::fs::read_to_string(heartwood_forger::signing_record_by_validator::record_path(
            &forger.data.dir,
            &first
        ))
        .expect("the file"),
        written.to_text()
    );
    // Restart: the service reads the files, and forges the next slot, and its own again.
    forger.restart();
    let end = forger.step(true).await;
    assert!(
        matches!(end, AttemptEnd::Forged { height: 3, .. }),
        "{end:?}"
    );
    forger.until_next(&first).await;
    forger.restart();
    let reference = forger.rig.reference(&[]);
    let AttemptEnd::Forged { id, height } = forger.step(true).await else {
        panic!("the validator forges again after a restart");
    };
    assert_eq!(decode(&reference).1, *id.as_bytes());
    let again = forger.on_disk();
    let again = again.get(&first).expect("a record");
    assert_eq!(again.last.height, height);
    // Its previous forged height is its own earlier block: the record read after the restart.
    assert_eq!(again.max_height_previously_forged, written.last.height);
    accepted(&forger.rig.relay, forger.rig.relay.posted().len());
}

#[tokio::test]
async fn a_forger_whose_record_was_deleted_refuses_and_the_record_cannot_be_rebuilt_from_the_chain_alone()
 {
    let mut forger = ValidatorRig::new("vrec-deleted", 3, true);
    let lost = forger.next_validator();
    forger.restart();
    let path = heartwood_forger::signing_record_by_validator::record_path(&forger.data.dir, &lost);
    std::fs::remove_file(&path).expect("the file");
    forger.restart();
    let end = forger.step(true).await;
    assert_eq!(
        end,
        AttemptEnd::Unsigned(SignFailure::Restart(RestartRefusal::Missing {
            earlier_layout: false
        }))
    );
    assert!(forger.rig.relay.posted().is_empty());
    // The confirmation needs the block the record holds: with no record it says so, and writes
    // nothing, so the validator keeps refusing until the point is decided.
    let facts = ChainFacts {
        own_latest: 0,
        tip: 1,
        expected_mhp: 0,
    };
    assert_eq!(
        restart::confirm_record(forger.on_disk().get(&lost), facts, None, None),
        Err(ConfirmError::NothingToConfirm)
    );
    assert!(!path.exists());
    assert!(matches!(
        forger.step(false).await,
        AttemptEnd::Unsigned(SignFailure::Restart(RestartRefusal::Missing { .. }))
    ));
}

#[tokio::test]
async fn files_of_the_earlier_layout_alone_do_not_let_the_validator_forge() {
    let lines = capture_lines();
    let rig = rig_with("vrec-earlier", 3, 2, Limits::default(), true, hold_all);
    let data = Scratch::new("vrec-earlier-data");
    // The earlier record in the same data directory: nothing converts it.
    let earlier = open_record(&data, &rig.net);
    drop(earlier);
    let service = validator_service(&rig, &data, 3, &Scratch::new("vrec-earlier-by-key"));
    rig.clock_into_slot();
    let end = service.attempt_slot(true).await.expect("an attempt");
    assert_eq!(
        end,
        AttemptEnd::Unsigned(SignFailure::Restart(RestartRefusal::Missing {
            earlier_layout: true
        }))
    );
    assert!(rig.relay.posted().is_empty());
    let warnings = lines_with(&lines, "Validator will not sign");
    assert!(
        warnings
            .iter()
            .any(|line| line.contains("the earlier per-key layout")),
        "{warnings:?}"
    );
    assert!(
        warnings.iter().all(|line| !line.contains("--never-signed")),
        "{warnings:?}"
    );
}

#[tokio::test]
async fn a_record_older_than_the_chain_refuses_until_confirmed_with_the_values_of_the_specification()
 {
    let mut forger = ValidatorRig::new("vrec-stale", 3, true);
    let stale = forger.next_validator();
    let index = index_of(&forger.rig, &stale);
    assert!(matches!(forger.step(true).await, AttemptEnd::Forged { .. }));
    // Two more blocks, and the validator's record goes back to what it was before its block (a
    // restored backup).
    for _ in 0..2 {
        assert!(matches!(forger.step(true).await, AttemptEnd::Forged { .. }));
    }
    let old = record_of(&forger.rig, index, 1, 0, 0);
    // The file is replaced by the restored copy, as the operator's tools would (the store itself
    // does not take a record below its slot).
    let path = heartwood_forger::signing_record_by_validator::record_path(&forger.data.dir, &stale);
    std::fs::write(&path, old.to_text()).expect("the restored file");
    forger.restart();
    forger.until_next(&stale).await;
    let own_latest = *forger.rig.relay.latest.lock().unwrap().get(&stale).unwrap();
    let refused = forger.step(true).await;
    assert_eq!(
        refused,
        AttemptEnd::Unsigned(SignFailure::Restart(RestartRefusal::BelowChain {
            bound: 1,
            own_latest
        }))
    );
    // The operator confirms: the bound is max(ownLatest, tip), the prevoted height the view's.
    let tip = forger.rig.relay.tip_height();
    *forger.rig.relay.view_mhp.lock().unwrap() = Some(1);
    let facts = ChainFacts {
        own_latest,
        tip,
        expected_mhp: 1,
    };
    let records = forger.on_disk();
    let confirmed =
        restart::confirm_record(records.get(&stale), facts, None, None).expect("a confirmation");
    assert_eq!(
        (
            confirmed.max_height_previously_forged,
            confirmed.max_height_prevoted,
            confirmed.confirmed_at
        ),
        (tip.max(own_latest), 1, Some(tip))
    );
    drop(records);
    ValidatorRecords::open(&forger.data.dir, &chain_of(&forger.rig.net))
        .expect("the records")
        .record(confirmed)
        .expect("written");
    forger.restart();
    let reference = forger.rig.reference(&[]);
    let AttemptEnd::Forged { id, height } = forger.step(true).await else {
        panic!("the confirmed validator forges");
    };
    assert_eq!(decode(&reference).1, *id.as_bytes());
    let after = forger.on_disk();
    let after = after.get(&stale).expect("a record");
    assert_eq!(after.last.height, height);
    assert_eq!(
        after.max_height_previously_forged, tip,
        "the confirmation's bound is the new prev"
    );
    assert_eq!(after.max_height_prevoted, 1);
    assert_eq!(after.confirmed_at, None, "a record written by signing");
}

#[tokio::test]
async fn a_failed_write_refuses_the_slot_and_nothing_is_posted() {
    use std::os::unix::fs::PermissionsExt;
    let mut forger = ValidatorRig::new("vrec-failed", 3, true);
    let directory = forger.on_disk().directory().to_owned();
    let mode = |bits| std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(bits));
    mode(0o500).expect("read only");
    let error = forger.attempt(true).await.expect_err("the write fails");
    mode(0o700).expect("writable again");
    assert!(error.contains("cannot be written"), "{error}");
    assert!(forger.rig.relay.posted().is_empty());
    // The disk works again, and the slot is still refused for the rest of the process: the file
    // may have been replaced before the error, and no block was sent.
    let end = forger.step(false).await;
    assert!(
        matches!(end, AttemptEnd::Unsigned(SignFailure::Refused { .. })),
        "{end:?}"
    );
    assert!(forger.rig.relay.posted().is_empty());
    // A restart reads what is on disk, and signs the slot.
    forger.restart();
    assert!(matches!(forger.step(true).await, AttemptEnd::Forged { .. }));
}

#[tokio::test]
async fn a_view_at_or_above_the_height_of_the_block_is_not_signed_on() {
    let forger = ValidatorRig::new("vrec-view-high", 3, true);
    // The block is at height 2: a view whose MHP is 2 or more is not a view of its parent chain.
    for mhp in [2, 3, 1_000] {
        *forger.rig.relay.view_mhp.lock().unwrap() = Some(mhp);
        let end = forger.step(true).await;
        assert_eq!(
            end,
            AttemptEnd::Unsigned(SignFailure::ViewNotBelowHeight {
                view: mhp,
                height: 2
            }),
            "{mhp}"
        );
    }
    assert!(forger.rig.relay.posted().is_empty());
    // A view below the height is signed on, and the record carries it.
    *forger.rig.relay.view_mhp.lock().unwrap() = Some(1);
    let who = forger.next_validator();
    assert!(matches!(forger.step(true).await, AttemptEnd::Forged { .. }));
    assert_eq!(forger.on_disk().get(&who).unwrap().max_height_prevoted, 1);
}

#[tokio::test]
async fn a_view_for_another_tip_means_no_forging_in_that_attempt() {
    let forger = ValidatorRig::new("vrec-view-tip", 3, true);
    *forger.rig.relay.view_mhp.lock().unwrap() = Some(0);
    *forger.rig.relay.view_height_override.lock().unwrap() = Some(7);
    assert_eq!(
        forger.step(true).await,
        AttemptEnd::Unsigned(SignFailure::ViewForAnotherTip {
            view_tip: 7,
            tip: 1
        })
    );
    assert!(forger.rig.relay.posted().is_empty());
    *forger.rig.relay.view_height_override.lock().unwrap() = None;
    assert!(matches!(forger.step(true).await, AttemptEnd::Forged { .. }));
}

#[tokio::test]
async fn a_view_below_the_recorded_prevoted_height_skips_until_the_chain_reaches_it() {
    let forger = ValidatorRig::new("vrec-view-low", 3, false);
    let mut records =
        ValidatorRecords::open(&forger.data.dir, &chain_of(&forger.rig.net)).expect("records");
    for index in 0..forger.rig.net.validators.len() {
        records
            .record(record_of(&forger.rig, index, 1, 0, 1))
            .expect("a seed");
    }
    drop(records);
    let mut forger = forger;
    forger.restart();
    // The record says 1 was prevoted; the relay's view says 0.
    *forger.rig.relay.view_mhp.lock().unwrap() = Some(0);
    let end = forger.step(true).await;
    assert_eq!(
        end,
        AttemptEnd::Unsigned(SignFailure::Skipped(Skip::PrevotedDecreased {
            view: 0,
            recorded: 1
        }))
    );
    assert!(forger.rig.relay.posted().is_empty());
    *forger.rig.relay.view_mhp.lock().unwrap() = Some(1);
    assert!(matches!(forger.step(true).await, AttemptEnd::Forged { .. }));
}

#[tokio::test]
async fn a_forger_that_already_signed_at_or_above_the_height_skips_the_slot() {
    // The record says a block of height 5 was signed (on a longer branch the relay has left): the
    // relay's chain is at 1, the next block is at 2, and prev = 5 is not below it.
    let mut forger = ValidatorRig::new("vrec-skip", 3, false);
    let mut records =
        ValidatorRecords::open(&forger.data.dir, &chain_of(&forger.rig.net)).expect("records");
    for index in 0..forger.rig.net.validators.len() {
        records
            .record(record_of(&forger.rig, index, 5, 0, 0))
            .expect("a seed");
    }
    drop(records);
    forger.restart();
    let end = forger.step(true).await;
    assert_eq!(
        end,
        AttemptEnd::Unsigned(SignFailure::Skipped(Skip::PreviousForgedNotBelowHeight {
            prev: 5,
            height: 2
        }))
    );
    assert!(forger.rig.relay.posted().is_empty());
    // The relay says the validator's latest block is at the record's bound (1): the block is
    // signed.
    let forger = ValidatorRig::new("vrec-skip-chain", 3, true);
    *forger.rig.relay.own_latest_override.lock().unwrap() = Some(1);
    assert!(matches!(forger.step(true).await, AttemptEnd::Forged { .. }));
    let forger = ValidatorRig::new("vrec-skip-own", 3, true);
    *forger.rig.relay.own_latest_override.lock().unwrap() = Some(2);
    // A latest block above the record's bound is a record older than the chain, before it is a
    // skip.
    assert!(matches!(
        forger.step(true).await,
        AttemptEnd::Unsigned(SignFailure::Restart(RestartRefusal::BelowChain { .. }))
    ));
}

#[tokio::test]
async fn a_refusal_of_the_restart_rule_holds_when_a_later_answer_shows_a_lower_height() {
    // The record's bound is 1. One relay shows a block of the validator at 5, which the record
    // does not know: the forger refuses. Another relay (the same link, a lower answer) shows the
    // chain's own height for the validator: the refusal stands, nothing is posted or written.
    let forger = ValidatorRig::new("vrec-latch", 3, true);
    let before: Vec<_> = {
        let records = forger.on_disk();
        records
            .validators()
            .map(|v| records.get(v).unwrap().to_text())
            .collect()
    };
    let refused = AttemptEnd::Unsigned(SignFailure::Restart(RestartRefusal::BelowChain {
        bound: 1,
        own_latest: 5,
    }));
    *forger.rig.relay.own_latest_override.lock().unwrap() = Some(5);
    assert_eq!(forger.step(true).await, refused);
    *forger.rig.relay.own_latest_override.lock().unwrap() = None;
    for _ in 0..3 {
        assert_eq!(forger.step(true).await, refused);
    }
    assert!(forger.rig.relay.posted().is_empty());
    let records = forger.on_disk();
    let after: Vec<_> = records
        .validators()
        .map(|v| records.get(v).unwrap().to_text())
        .collect();
    assert_eq!(after, before);
}

/// The refusal that holds for the process names the relay that showed the height, once for each
/// height that raises it.
#[tokio::test]
async fn a_height_above_the_bound_that_starts_the_latch_is_logged_with_its_relay() {
    // The signing call runs on a thread that blocks, so its lines go to the any-thread capture.
    let lines = capture_lines();
    *ANY_THREAD.lock().unwrap() = Some(lines.clone());
    let forger = ValidatorRig::new("vrec-latch-log", 3, true);
    let told = || {
        let mut lines = lines_with(&lines, "showed its latest block at height");
        lines.retain(|line| {
            ["height 73,", "height 61,", "height 79,"]
                .iter()
                .any(|h| line.contains(h))
        });
        lines
    };
    *forger.rig.relay.own_latest_override.lock().unwrap() = Some(73);
    assert!(matches!(
        forger.step(true).await,
        AttemptEnd::Unsigned(SignFailure::Restart(RestartRefusal::BelowChain { .. }))
    ));
    let first = told();
    assert!(!first.is_empty(), "{:?}", lines_with(&lines, ""));
    assert!(first[0].contains("stand-in.test:6002"), "{first:?}");
    assert!(first[0].contains("height 73"), "{first:?}");
    let count = first.len();
    // The same height again, and a lower one: nothing new is said about the latch.
    forger.step(true).await;
    *forger.rig.relay.own_latest_override.lock().unwrap() = Some(61);
    forger.step(true).await;
    assert_eq!(told().len(), count, "{:?}", told());
    // A higher one raises it and is said.
    *forger.rig.relay.own_latest_override.lock().unwrap() = Some(79);
    forger.step(true).await;
    let said = told();
    *ANY_THREAD.lock().unwrap() = None;
    assert!(said.len() > count);
    assert!(said.iter().any(|line| line.contains("height 79")));
}

/// A record file last written long ago is named when the records are read, with the advice not to
/// restore a record from a copy.
#[test]
fn a_record_file_last_written_long_ago_is_named_at_start() {
    let lines = capture_lines();
    let forger = ValidatorRig::new("vrec-stale-log", 3, true);
    let chain = chain_of(&forger.rig.net);
    let before = lines_with(&lines, "was last written").len();
    drop(ValidatorRecords::open(&forger.data.dir, &chain).expect("records"));
    assert_eq!(
        lines_with(&lines, "was last written").len(),
        before,
        "files just written are not old"
    );
    let now = Duration::from_millis(u64::try_from(heartwood_kernel::SystemClock.now_ms()).unwrap());
    let old = std::time::UNIX_EPOCH + (now - Duration::from_secs(3 * 24 * 3600));
    for entry in std::fs::read_dir(forger.data.dir.join("forger/signing-record-by-validator"))
        .expect("the directory")
    {
        let file = entry.expect("an entry").path();
        let file = std::fs::OpenOptions::new()
            .write(true)
            .open(file)
            .expect("a record file");
        file.set_modified(old).expect("a time");
    }
    drop(ValidatorRecords::open(&forger.data.dir, &chain).expect("records"));
    let told = lines_with(&lines, "was last written");
    assert_eq!(told.len(), before + 3, "{told:?}");
    assert!(told[0].contains("3 days"), "{told:?}");
    assert!(told[0].contains("never restore"), "{told:?}");
}

/// A forger over a chain of `blocks` blocks (the harness's, taken by the relay without the forger)
/// whose records, at `height` and `slot`, are older than the chain, and whose relay says the
/// validators' own latest block is 1 (an answer that makes the restart rule pass).
fn forger_over_a_long_chain(
    name: &str,
    blocks: usize,
    height: u32,
    slot_behind: i64,
) -> ValidatorRig {
    let mut forger = ValidatorRig::new(name, 3, false);
    for _ in 0..blocks {
        let block = forger.rig.reference(&[]);
        forger.rig.relay.take_block(&block);
    }
    let own_slot = forger.rig.clock_into_slot().timestamp / i64::from(forger.rig.net.block_time());
    let mut records =
        ValidatorRecords::open(&forger.data.dir, &chain_of(&forger.rig.net)).expect("records");
    for index in 0..forger.rig.net.validators.len() {
        let record = record_of(&forger.rig, index, height, own_slot - slot_behind, 0);
        records.record(record).expect("a seed");
    }
    drop(records);
    forger.restart();
    *forger.rig.relay.own_latest_override.lock().unwrap() = Some(1);
    forger
}

/// A relay's chain far above the record's last block, more than the slots since it and the fork
/// margin allow, is not signed on, and the record on disk does not change.
#[tokio::test]
async fn a_view_far_above_the_last_signed_block_is_not_signed_on_and_writes_no_record() {
    // 112 blocks on the chain, a record of height 2 signed 4 slots ago: the chain has gone 109
    // blocks past what 4 slots and a margin of 106 allow.
    let forger = forger_over_a_long_chain("rise-refused", 112, 2, 4);
    let records = forger.data.dir.join("forger/signing-record-by-validator");
    let before = files_of(&records);
    let end = forger.step(true).await;
    assert!(
        matches!(
            end,
            AttemptEnd::Unsigned(SignFailure::Restart(RestartRefusal::FarAboveRecord { .. }))
        ),
        "{end:?}"
    );
    assert!(forger.rig.relay.posted().is_empty());
    assert_eq!(files_of(&records), before, "no record is written");
}

/// The same chain with a record whose slot is far enough back that the blocks since are within
/// the margin: the forger signs as before.
#[tokio::test]
async fn a_view_within_the_margin_above_the_last_signed_block_is_signed_on() {
    let forger = forger_over_a_long_chain("rise-allowed", 112, 2, 20);
    let end = forger.step(true).await;
    assert!(matches!(end, AttemptEnd::Forged { .. }), "{end:?}");
    assert_eq!(forger.rig.relay.posted().len(), 1);
}

/// The files of a record directory with their contents.
fn files_of(
    directory: &std::path::Path,
) -> std::collections::BTreeMap<std::path::PathBuf, Vec<u8>> {
    std::fs::read_dir(directory)
        .expect("the directory")
        .map(|entry| {
            let path = entry.expect("an entry").path();
            let text = std::fs::read(&path).expect("a record");
            (path, text)
        })
        .collect()
}

#[tokio::test]
async fn a_relay_that_serves_no_latest_block_route_leaves_the_forger_unsigned() {
    let forger = ValidatorRig::new("vrec-no-route", 3, true);
    let before = files_of(forger.on_disk().directory());
    forger
        .rig
        .relay
        .no_own_latest_route
        .store(true, Ordering::SeqCst);
    assert!(forger.attempt(true).await.is_err());
    assert!(forger.rig.relay.posted().is_empty());
    let after = files_of(forger.on_disk().directory());
    assert_eq!(after, before);
    // The route served again: the same forger signs.
    forger
        .rig
        .relay
        .no_own_latest_route
        .store(false, Ordering::SeqCst);
    assert!(matches!(forger.step(true).await, AttemptEnd::Forged { .. }));
}

#[tokio::test]
async fn a_relay_that_serves_no_view_leaves_the_recorded_prevoted_height_standing() {
    let mut forger = ValidatorRig::new("vrec-no-view", 3, false);
    let mut records =
        ValidatorRecords::open(&forger.data.dir, &chain_of(&forger.rig.net)).expect("records");
    for index in 0..forger.rig.net.validators.len() {
        records
            .record(record_of(&forger.rig, index, 1, 0, 4))
            .expect("a seed");
    }
    drop(records);
    forger.restart();
    // The record says 4 was prevoted and the relay serves no view: nothing contradicts the record,
    // and the next record states the height it had.
    let who = forger.next_validator();
    assert!(matches!(forger.step(true).await, AttemptEnd::Forged { .. }));
    assert_eq!(forger.on_disk().get(&who).unwrap().max_height_prevoted, 4);
}

#[tokio::test]
async fn a_tip_that_moved_between_the_relays_answers_means_no_forging_in_that_attempt() {
    let forger = ValidatorRig::new("vrec-moved", 3, true);
    // The relay answers the round and the state at the tip, then the latest block of the
    // validator, and its tip is another when the state is read again.
    *forger.rig.relay.tip_after_own_latest.lock().unwrap() = Some(9);
    // The first state read happens before the answer moves the tip, so the attempt gets as far
    // as the validator's latest block and no further.
    assert_eq!(forger.step(true).await, AttemptEnd::OutOfSync);
    assert!(forger.rig.relay.posted().is_empty());
    *forger.rig.relay.tip_after_own_latest.lock().unwrap() = None;
    *forger.rig.relay.height_override.lock().unwrap() = None;
    *forger.rig.relay.round_height_override.lock().unwrap() = None;
    assert!(matches!(forger.step(true).await, AttemptEnd::Forged { .. }));
}

// ---------------------------------------------------------------------------------------------
// The first start without a record

/// A consensus key of the network that reads the validator's record file at every signature and
/// keeps what it found: the file as it was on disk when the signature was made.
struct Witnessed {
    inner: NetKey,
    record: std::path::PathBuf,
    seen: Arc<Mutex<Vec<Option<String>>>>,
}

impl KeySigner for Witnessed {
    fn public_key(&self) -> AnyPublicKey {
        self.inner.public_key()
    }

    fn sign(&self, payload: &SigningMessage) -> Result<AnySignature, KeySignError> {
        let found = std::fs::read_to_string(&self.record).ok();
        self.seen.lock().unwrap().push(found);
        self.inner.sign(payload)
    }
}

/// What each validator's signer found in its record file at its signatures, by validator.
type Seen = std::collections::BTreeMap<Address, Arc<Mutex<Vec<Option<String>>>>>;

/// A forger over the records of `data` that holds every validator through signers that look at
/// the validator's record file when they sign, and the flag `first_start`.
fn witnessed_service(
    rig: &Rig,
    data: &Scratch,
    seats: u8,
    first_start: bool,
) -> (ForgerService<ChainRelay>, Seen) {
    let flags = FirstStart {
        rebuild: first_start,
        never_signed: NeverSigned::Nobody,
    };
    witnessed_service_with(rig, data, seats, flags, false)
}

/// [`witnessed_service`] with the statements of the operator.
fn witnessed_service_flags(
    rig: &Rig,
    data: &Scratch,
    seats: u8,
    first_start: FirstStart,
) -> (ForgerService<ChainRelay>, Seen) {
    witnessed_service_with(rig, data, seats, first_start, false)
}

/// [`witnessed_service`]; with `pending_first` every validator also holds a replacement key, active
/// only from a far round, listed before the key in force.
fn witnessed_service_with(
    rig: &Rig,
    data: &Scratch,
    seats: u8,
    first_start: FirstStart,
    pending_first: bool,
) -> (ForgerService<ChainRelay>, Seen) {
    let mut seen = Seen::new();
    let validators: Vec<ForgeValidator> = (0..rig.net.validators.len())
        .map(|index| {
            let address = rig.net.validators[index].account.address;
            let log = Arc::new(Mutex::new(Vec::new()));
            seen.insert(address, log.clone());
            let pending = pending_first.then(|| {
                let secret = AnySecretKey::MlDsa65(MlDsaSeed::generate().expect("a seed"));
                ValidatorKey::new(Arc::new(HeldKey { secret }), Schedule::new(1_000))
            });
            ForgeValidator {
                address,
                keys: pending
                    .into_iter()
                    .chain([ValidatorKey::new(
                        Arc::new(Witnessed {
                            inner: NetKey {
                                net: rig.net.clone(),
                                index,
                            },
                            record: heartwood_forger::signing_record_by_validator::record_path(
                                &data.dir, &address,
                            ),
                            seen: log,
                        }),
                        Schedule::new(0),
                    )])
                    .collect(),
            }
        })
        .collect();
    let records = ValidatorRecords::open(&data.dir, &chain_of(&rig.net)).expect("the records");
    let parts = ForgerParts {
        link: rig.relay.clone(),
        chain: chain_of(&rig.net),
        validators,
        milestones: Arc::new(milestones(seats, Limits::default(), 5)),
        record: None,
        clock: rig.clock.clone(),
        epoch_ms: 0,
        delay: Duration::ZERO,
    };
    let service = ForgerService::with_first_start_flags(parts, records, first_start);
    (service.expect("a service"), seen)
}

/// A rig whose validators all signed once: `lost` is the validator that signed the first block,
/// and its file is deleted. Returns the rig, the validator, its block's height and the bytes the
/// chain holds there.
async fn rig_with_a_lost_record(name: &str) -> (ValidatorRig, Address, u32, Vec<u8>) {
    let forger = ValidatorRig::new(name, 3, true);
    let lost = forger.next_validator();
    assert!(matches!(forger.step(true).await, AttemptEnd::Forged { .. }));
    let height = *forger.rig.relay.latest.lock().unwrap().get(&lost).unwrap();
    let block = forger.rig.relay.blocks.lock().unwrap()[&height].clone();
    let path = heartwood_forger::signing_record_by_validator::record_path(&forger.data.dir, &lost);
    std::fs::remove_file(&path).expect("the file");
    (forger, lost, height, block)
}

#[tokio::test]
async fn under_the_flag_a_validator_with_no_record_gets_it_from_the_chain_before_its_first_signature()
 {
    let (mut forger, lost, height, block) = rig_with_a_lost_record("first-start").await;
    let (service, seen) = witnessed_service(&forger.rig, &forger.data, forger.seats, true);
    forger.service = service;
    forger.until_next(&lost).await;
    let reference = forger.rig.reference(&[]);
    let AttemptEnd::Forged { id, height: next } = forger.step(true).await else {
        panic!("the validator forges under the flag");
    };
    assert_eq!(decode(&reference).1, *id.as_bytes());
    // The signer found the rebuilt record on disk when it signed: the validator's block on the
    // chain, no confirmation, the heights of that block's header.
    let found = seen[&lost].lock().unwrap().clone();
    assert_eq!(found.len(), 1, "one signature of the validator");
    let text = found[0].clone().expect("a record on disk at the signature");
    let rebuilt = SigningRecordByValidator::from_text(text.as_bytes()).expect("a valid record");
    let header = decode(&block).0;
    assert_eq!(
        (
            rebuilt.last.height,
            rebuilt.last.bytes,
            rebuilt.last.id.as_bytes(),
            rebuilt.confirmed_at,
            rebuilt.max_height_previously_forged,
            rebuilt.max_height_prevoted
        ),
        (
            height,
            block,
            &decode(&forger.rig.relay.blocks.lock().unwrap()[&height]).1,
            None,
            header.max_height_previously_forged,
            header.max_height_prevoted
        )
    );
    // Then the record is the new block's, as after any signature.
    let after = forger.on_disk();
    let after = after.get(&lost).expect("a record");
    assert_eq!(after.last.height, next);
    assert_eq!(after.max_height_previously_forged, height);
}

#[tokio::test]
async fn without_the_flag_a_validator_with_no_record_still_refuses() {
    let lines = capture_lines();
    let (mut forger, lost, _, _) = rig_with_a_lost_record("first-start-no-flag").await;
    let (service, seen) = witnessed_service(&forger.rig, &forger.data, forger.seats, false);
    forger.service = service;
    forger.until_next(&lost).await;
    assert_eq!(
        forger.step(true).await,
        AttemptEnd::Unsigned(SignFailure::Restart(RestartRefusal::Missing {
            earlier_layout: false
        }))
    );
    assert!(seen[&lost].lock().unwrap().is_empty(), "no signature");
    let path = heartwood_forger::signing_record_by_validator::record_path(&forger.data.dir, &lost);
    assert!(!path.exists());
    let warnings = lines_with(&lines, "Validator will not sign");
    assert!(
        warnings
            .iter()
            .any(|line| line.contains("the validator has no signing record")
                && line.contains("recovery procedure")),
        "{warnings:?}"
    );
    assert!(
        warnings.iter().all(|line| !line.contains("--never-signed")),
        "{warnings:?}"
    );
}

#[tokio::test]
async fn under_the_flag_a_validator_with_no_block_and_no_file_forges_and_its_record_is_on_disk_before_the_block_is_posted()
 {
    let forger = ValidatorRig::new("first-start-fresh", 3, false);
    let (service, seen) =
        witnessed_service_flags(&forger.rig, &forger.data, forger.seats, never_signed_all());
    let first = forger.next_validator();
    let path = heartwood_forger::signing_record_by_validator::record_path(&forger.data.dir, &first);
    *forger.rig.relay.watch.lock().unwrap() = Some(path.clone());
    forger.rig.clock_into_slot();
    let end = service.attempt_slot(true).await.expect("an attempt");
    let AttemptEnd::Forged { id, height } = end else {
        panic!("a validator that never signed forges under the flag: {end:?}");
    };
    // No record existed at the signature (there was no block to rebuild one from); the record was
    // on disk at the broadcast, and it holds the block that was posted.
    assert_eq!(seen[&first].lock().unwrap().clone(), vec![None]);
    assert_eq!(*forger.rig.relay.watched.lock().unwrap(), vec![true]);
    let posted = forger.rig.relay.posted();
    assert_eq!(posted.len(), 1);
    let record = SigningRecordByValidator::from_text(&std::fs::read(&path).expect("a file"))
        .expect("a valid record");
    assert_eq!(
        (
            record.last.height,
            record.last.id.as_bytes(),
            &record.last.bytes
        ),
        (height, id.as_bytes(), &posted[0])
    );
}

#[tokio::test]
async fn without_the_flag_a_validator_with_no_block_and_no_file_still_refuses() {
    let lines = capture_lines();
    let forger = ValidatorRig::new("first-start-fresh-no-flag", 3, false);
    let first = forger.next_validator();
    assert_eq!(
        forger.step(true).await,
        AttemptEnd::Unsigned(SignFailure::Restart(RestartRefusal::Missing {
            earlier_layout: false
        }))
    );
    assert!(forger.rig.relay.posted().is_empty());
    let path = heartwood_forger::signing_record_by_validator::record_path(&forger.data.dir, &first);
    assert!(!path.exists());
    // Another attempt in this slot gives the same refusal and no second warning.
    assert!(matches!(
        forger.step(false).await,
        AttemptEnd::Unsigned(SignFailure::Restart(RestartRefusal::Missing { .. }))
    ));
    let warned = lines_with(&lines, "Validator will not sign");
    assert_eq!(warned.len(), 1, "{warned:?}");
    let address = first.to_text(Hrp::Tice);
    let warning = &warned[0];
    for phrase in [
        "no signing record to confirm",
        "synced relay shows no block",
        "never signed on this chain",
        "unpublished blocks",
        "no other forger",
        "heartwood service install --role forger",
        "heartwood forger run",
        &format!("--never-signed {address}"),
        "Remove the flag after the first signature",
    ] {
        assert!(warning.contains(phrase), "{phrase} missing in {warning}");
    }
    assert!(!warning.contains("until it is confirmed"));
    assert!(forger.rig.relay.posted().is_empty());
    assert!(!path.exists());
}

#[tokio::test]
async fn under_the_flag_a_validator_with_no_block_and_a_file_of_the_earlier_layout_is_refused() {
    let lines = capture_lines();
    let forger = ValidatorRig::new("first-start-earlier-file", 3, false);
    // A record file of the earlier layout in the same data directory: nothing converts it, and a
    // forger that may have signed under it does not start without a record.
    drop(open_record(&forger.data, &forger.rig.net));
    let (service, seen) =
        witnessed_service_flags(&forger.rig, &forger.data, forger.seats, never_signed_all());
    let first = forger.next_validator();
    forger.rig.clock_into_slot();
    let end = service.attempt_slot(true).await.expect("an attempt");
    assert_eq!(
        end,
        AttemptEnd::Unsigned(SignFailure::FirstStart(FirstStartRefusal::NoBlockOnChain))
    );
    assert!(seen[&first].lock().unwrap().is_empty(), "no signature");
    assert!(forger.rig.relay.posted().is_empty());
    let path = heartwood_forger::signing_record_by_validator::record_path(&forger.data.dir, &first);
    assert!(!path.exists(), "no file is written");
    let warnings = lines_with(&lines, "Validator will not sign");
    assert!(
        warnings
            .iter()
            .any(|line| line.contains("no record can be rebuilt")),
        "{warnings:?}"
    );
    assert!(
        warnings.iter().all(|line| !line.contains("--never-signed")),
        "{warnings:?}"
    );
}

#[test]
fn only_a_validator_with_no_block_and_no_file_of_any_layout_starts_without_a_record() {
    assert!(first_start::fresh_start(0, false));
    assert!(
        !first_start::fresh_start(0, true),
        "a file of the earlier layout"
    );
    assert!(!first_start::fresh_start(1, false), "a block on the chain");
    assert!(!first_start::fresh_start(7, true));
}

#[tokio::test]
async fn under_the_flag_a_tip_that_moves_while_the_record_is_read_means_no_forging_and_no_file() {
    let (mut forger, lost, height, _) = rig_with_a_lost_record("first-start-moves").await;
    let (service, seen) = witnessed_service(&forger.rig, &forger.data, forger.seats, true);
    forger.service = service;
    forger.until_next(&lost).await;
    // The relay's tip moves once it has served the validator's block.
    let tip = forger.rig.relay.tip_height();
    *forger.rig.relay.tip_after_block.lock().unwrap() = Some(tip + 1);
    assert_eq!(forger.step(true).await, AttemptEnd::OutOfSync);
    assert!(seen[&lost].lock().unwrap().is_empty());
    let path = heartwood_forger::signing_record_by_validator::record_path(&forger.data.dir, &lost);
    assert!(!path.exists(), "nothing is written while the tip moves");
    let _ = height;
}

#[tokio::test]
async fn under_the_flag_a_tip_that_moved_before_the_record_was_read_means_no_forging_and_no_file() {
    let (mut forger, lost, _, _) = rig_with_a_lost_record("first-start-moved-before").await;
    let (service, seen) = witnessed_service(&forger.rig, &forger.data, forger.seats, true);
    forger.service = service;
    forger.until_next(&lost).await;
    // The chain takes one more block after the attempt's last read of the tip and before the
    // rebuild's pass, and then stands still: the pass is stable, on a tip other than the attempt's.
    let next = forger.rig.reference(&[]);
    let posted = forger.rig.relay.posted().len();
    let calls = forger.rig.relay.round_calls.load(Ordering::SeqCst);
    // The attempt asks for the round, and the chain inputs ask again after their other answers:
    // the second is the attempt's last read of the tip before the rebuild's pass.
    *forger.rig.relay.advance_after_round_call.lock().unwrap() = Some((calls + 2, next));
    assert_eq!(forger.step(true).await, AttemptEnd::OutOfSync);
    assert!(seen[&lost].lock().unwrap().is_empty(), "no signature");
    assert_eq!(forger.rig.relay.posted().len(), posted, "no block posted");
    let path = heartwood_forger::signing_record_by_validator::record_path(&forger.data.dir, &lost);
    assert!(
        !path.exists(),
        "nothing is written for a pass on another tip"
    );
}

/// The flag that rebuilds a record from the chain, and nothing else.
fn rebuild_only() -> FirstStart {
    FirstStart {
        rebuild: true,
        never_signed: NeverSigned::Nobody,
    }
}

/// The statement that every validator this forger holds has never signed, and nothing else.
fn never_signed_all() -> FirstStart {
    FirstStart {
        rebuild: false,
        never_signed: NeverSigned::All,
    }
}

/// A relay that says a validator has no block, for a validator that has blocks and has lost its
/// record, gets no signature under the flag that rebuilds a record: a validator with no block is
/// not started by that flag, whatever the relay says.
#[tokio::test]
async fn under_the_flag_a_relay_that_says_no_block_for_a_validator_with_blocks_gets_no_signature() {
    let (mut forger, lost, _, _) = rig_with_a_lost_record("first-start-lying-zero").await;
    let (service, seen) = witnessed_service(&forger.rig, &forger.data, forger.seats, true);
    forger.service = service;
    forger.until_next(&lost).await;
    let posted = forger.rig.relay.posted().len();
    *forger.rig.relay.own_latest_override.lock().unwrap() = Some(0);
    assert_eq!(
        forger.step(true).await,
        AttemptEnd::Unsigned(SignFailure::FirstStart(FirstStartRefusal::NoBlockOnChain))
    );
    assert!(seen[&lost].lock().unwrap().is_empty(), "no signature");
    assert_eq!(forger.rig.relay.posted().len(), posted, "no block posted");
    let path = heartwood_forger::signing_record_by_validator::record_path(&forger.data.dir, &lost);
    assert!(!path.exists(), "no record is written");
}

/// The flag that rebuilds a record does not start a validator that really has no block either:
/// the operator says so with the other statement.
#[tokio::test]
async fn under_the_flag_alone_a_validator_with_no_block_and_no_file_is_refused() {
    let forger = ValidatorRig::new("first-start-fresh-flag-only", 3, false);
    let (service, seen) = witnessed_service(&forger.rig, &forger.data, forger.seats, true);
    let first = forger.next_validator();
    forger.rig.clock_into_slot();
    let end = service.attempt_slot(true).await.expect("an attempt");
    assert_eq!(
        end,
        AttemptEnd::Unsigned(SignFailure::FirstStart(FirstStartRefusal::NoBlockOnChain))
    );
    assert!(seen[&first].lock().unwrap().is_empty(), "no signature");
    assert!(forger.rig.relay.posted().is_empty());
    let path = heartwood_forger::signing_record_by_validator::record_path(&forger.data.dir, &first);
    assert!(!path.exists(), "no file is written");
}

/// A relay that names no consensus key in force is told under either first-start flag as it is
/// without one (with a record): which slot is skipped and why, once for the slot.
#[tokio::test]
async fn under_either_first_start_flag_a_key_not_in_force_is_told_as_without_one() {
    let cases = [
        ("none", true, FirstStart::default()),
        ("rebuild", false, rebuild_only()),
        ("never", false, never_signed_all()),
    ];
    for (name, seeded, flags) in cases {
        let lines = capture_lines();
        let forger = ValidatorRig::new(&format!("not-in-force-{name}"), 3, seeded);
        let (service, seen) = witnessed_service_flags(&forger.rig, &forger.data, 3, flags);
        *forger.rig.relay.key_override.lock().unwrap() = Some(None);
        forger.rig.clock_into_slot();
        for first in [true, false] {
            let end = service.attempt_slot(first).await.unwrap();
            assert!(
                matches!(end, AttemptEnd::Unsigned(SignFailure::NoKeyInForce { .. })),
                "{name}: {end:?}"
            );
        }
        let told = lines_with(
            &lines,
            "Validator will not sign: the relay names no consensus key",
        );
        assert_eq!(told.len(), 1, "{name}");
        assert!(seen.values().all(|s| s.lock().unwrap().is_empty()));
    }
}

/// A skipped first attempt writes no record, so the next slot requires a fresh sync report.
#[tokio::test]
async fn a_never_signed_validator_waits_for_a_synced_relay() {
    let forger = ValidatorRig::new("never-signed-sync", 3, false);
    let (service, seen) =
        witnessed_service_flags(&forger.rig, &forger.data, forger.seats, never_signed_all());
    for status in [
        NetworkStateStatus::ColdStart,
        NetworkStateStatus::BelowMinimumValidators,
        NetworkStateStatus::Unknown,
    ] {
        *forger.rig.relay.status.lock().unwrap() = status;
        forger.rig.clock_into_slot();
        assert_eq!(service.attempt_slot(true).await.unwrap(), AttemptEnd::Gate);
        assert!(
            seen.values()
                .all(|signatures| signatures.lock().unwrap().is_empty())
        );
        assert!(forger.rig.relay.posted().is_empty());
    }
    *forger.rig.relay.status.lock().unwrap() = NetworkStateStatus::Default;
    let end = service.attempt_slot(true).await.unwrap();
    assert!(matches!(end, AttemptEnd::Forged { .. }), "{end:?}");
}

/// A validator the operator said has never signed, and for which the relay shows a block, is
/// refused: the statement is contradicted, and nothing is rebuilt or signed.
#[tokio::test]
async fn a_validator_said_to_have_never_signed_that_the_relay_shows_a_block_for_is_refused() {
    let (mut forger, lost, height, _) = rig_with_a_lost_record("never-signed-contradicted").await;
    let (service, seen) =
        witnessed_service_flags(&forger.rig, &forger.data, forger.seats, never_signed_all());
    forger.service = service;
    forger.until_next(&lost).await;
    let posted = forger.rig.relay.posted().len();
    assert_eq!(
        forger.step(true).await,
        AttemptEnd::Unsigned(SignFailure::FirstStart(FirstStartRefusal::NotNeverSigned {
            height: *forger.rig.relay.latest.lock().unwrap().get(&lost).unwrap()
        }))
    );
    let _ = height;
    assert!(seen[&lost].lock().unwrap().is_empty(), "no signature");
    assert_eq!(forger.rig.relay.posted().len(), posted);
    let path = heartwood_forger::signing_record_by_validator::record_path(&forger.data.dir, &lost);
    assert!(!path.exists(), "no record is written");
}

/// A devnet by slot starts its forgers with the statement that every validator never signed at
/// every start: a validator that has a record forges under it as it would without it, and one
/// that has a block on the chain and whose record was deleted by hand is refused, at that start
/// and at the next.
#[tokio::test]
async fn under_the_statement_a_record_is_used_and_a_record_deleted_by_hand_is_refused() {
    let mut forger = ValidatorRig::new("never-signed-deleted", 3, true);
    let path = |validator: &Address| {
        heartwood_forger::signing_record_by_validator::record_path(&forger.data.dir, validator)
    };
    for _ in 0..3 {
        assert!(matches!(forger.step(true).await, AttemptEnd::Forged { .. }));
    }
    let kept = forger.next_validator();
    let latest = forger.rig.relay.latest.lock().unwrap().clone();
    let deleted: Vec<Address> = latest.keys().copied().filter(|v| *v != kept).collect();
    assert!(!deleted.is_empty());
    for validator in &deleted {
        std::fs::remove_file(path(validator)).expect("the file");
    }
    let (service, seen) =
        witnessed_service_flags(&forger.rig, &forger.data, forger.seats, never_signed_all());
    forger.service = service;
    // The validators with a record (the first one is `kept`) forge until a deleted one is next.
    let mut used = Vec::new();
    while !deleted.contains(&forger.next_validator()) && used.len() < 20 {
        let next = forger.next_validator();
        let AttemptEnd::Forged { height, .. } = forger.step(true).await else {
            panic!("a validator with a record forges");
        };
        // Its record was on disk at the signature, and the signature wrote the new block to it.
        let found = seen[&next].lock().unwrap().last().cloned().flatten();
        assert!(found.is_some(), "the record is used");
        let record = SigningRecordByValidator::from_text(&std::fs::read(path(&next)).unwrap())
            .expect("a valid record");
        assert_eq!(record.last.height, height);
        used.push(next);
    }
    assert_eq!(used.first(), Some(&kept));
    let refused = forger.next_validator();
    assert!(
        deleted.contains(&refused),
        "a deleted record's validator is scheduled"
    );
    let height = *forger
        .rig
        .relay
        .latest
        .lock()
        .unwrap()
        .get(&refused)
        .unwrap();
    for _ in 0..2 {
        let posted = forger.rig.relay.posted().len();
        assert_eq!(
            forger.step(true).await,
            AttemptEnd::Unsigned(SignFailure::FirstStart(FirstStartRefusal::NotNeverSigned {
                height
            }))
        );
        assert_eq!(forger.rig.relay.posted().len(), posted, "no block posted");
        assert!(!path(&refused).exists(), "no record is written");
        // The next start of the devnet gives the statement again.
        let (service, _) =
            witnessed_service_flags(&forger.rig, &forger.data, forger.seats, never_signed_all());
        forger.service = service;
    }
    assert!(seen[&refused].lock().unwrap().is_empty(), "no signature");
}

/// The statement covers the validators it names and no others.
#[tokio::test]
async fn the_statement_of_a_validator_that_never_signed_covers_the_validators_it_names() {
    let forger = ValidatorRig::new("never-signed-only", 3, false);
    let first = forger.next_validator();
    let other = forger
        .rig
        .net
        .validators
        .iter()
        .map(|validator| validator.account.address)
        .find(|address| *address != first)
        .expect("another validator");
    let named_other = FirstStart {
        rebuild: false,
        never_signed: NeverSigned::Only(vec![other]),
    };
    let (service, seen) =
        witnessed_service_flags(&forger.rig, &forger.data, forger.seats, named_other);
    forger.rig.clock_into_slot();
    let end = service.attempt_slot(true).await.expect("an attempt");
    assert_eq!(
        end,
        AttemptEnd::Unsigned(SignFailure::Restart(RestartRefusal::Missing {
            earlier_layout: false
        })),
        "the scheduled validator is not named"
    );
    assert!(seen[&first].lock().unwrap().is_empty());
    let named_first = FirstStart {
        rebuild: false,
        never_signed: NeverSigned::Only(vec![first]),
    };
    let (service, _) =
        witnessed_service_flags(&forger.rig, &forger.data, forger.seats, named_first);
    forger.rig.clock_into_slot();
    let end = service.attempt_slot(true).await.expect("an attempt");
    assert!(matches!(end, AttemptEnd::Forged { .. }), "{end:?}");
}

/// The network state is the read that makes the relay ping its peers, so an attempt that signs
/// makes it once: the record of the validator is read from the relay's other answers, and the
/// tip is checked again by the round.
#[tokio::test]
async fn an_attempt_that_signs_reads_the_network_state_once() {
    let forger = ValidatorRig::new("reads-state-once", 3, true);
    let reads = || forger.rig.relay.state_calls.load(Ordering::SeqCst);
    for _ in 0..3 {
        let before = reads();
        let end = forger.step(true).await;
        assert!(matches!(end, AttemptEnd::Forged { .. }), "{end:?}");
        assert_eq!(reads() - before, 1, "one network state for one attempt");
    }
}

/// A first signature of a validator the operator said has never signed rebuilds nothing from the
/// chain, but its pass over the relay's answers used to read the network state twice more: it is
/// one read like any other attempt.
#[tokio::test]
async fn a_first_signature_under_never_signed_reads_the_network_state_once() {
    let forger = ValidatorRig::new("never-signed-reads-once", 3, false);
    let first = forger.next_validator();
    let named = FirstStart {
        rebuild: false,
        never_signed: NeverSigned::Only(vec![first]),
    };
    let (service, _) = witnessed_service_flags(&forger.rig, &forger.data, forger.seats, named);
    forger.rig.clock_into_slot();
    let before = forger.rig.relay.state_calls.load(Ordering::SeqCst);
    let end = service.attempt_slot(true).await.expect("an attempt");
    assert!(matches!(end, AttemptEnd::Forged { .. }), "{end:?}");
    let reads = forger.rig.relay.state_calls.load(Ordering::SeqCst) - before;
    assert_eq!(reads, 1, "one network state for a first signature");
}

#[tokio::test]
async fn the_flag_does_nothing_for_a_validator_that_has_a_record() {
    let mut forger = ValidatorRig::new("first-start-has-record", 3, true);
    let stale = forger.next_validator();
    let index = index_of(&forger.rig, &stale);
    for _ in 0..3 {
        assert!(matches!(forger.step(true).await, AttemptEnd::Forged { .. }));
    }
    // A record older than the chain, as a restored backup: the restart rule refuses it, flag or not.
    let old = record_of(&forger.rig, index, 1, 0, 0);
    let path = heartwood_forger::signing_record_by_validator::record_path(&forger.data.dir, &stale);
    std::fs::write(&path, old.to_text()).expect("the restored file");
    let (service, _) = witnessed_service(&forger.rig, &forger.data, forger.seats, true);
    forger.service = service;
    forger.until_next(&stale).await;
    let own_latest = *forger.rig.relay.latest.lock().unwrap().get(&stale).unwrap();
    assert_eq!(
        forger.step(true).await,
        AttemptEnd::Unsigned(SignFailure::Restart(RestartRefusal::BelowChain {
            bound: 1,
            own_latest
        }))
    );
    assert_eq!(
        std::fs::read_to_string(&path).expect("the file"),
        old.to_text()
    );
}

#[test]
fn a_block_of_another_validator_does_not_rebuild_a_record() {
    let forger = rig("first-start-other", 3, 2);
    let bytes = forger.reference(&[]);
    let (header, ..) = decode(&bytes);
    let other = forger
        .net
        .validators
        .iter()
        .map(|validator| validator.account.address)
        .find(|address| *address.as_bytes() != header.producer)
        .expect("another validator");
    let key_id = public_key_of(&forger.net.validators[0].consensus).key_id();
    let refused = first_start::rebuilt_record(
        &chain_of(&forger.net),
        &other,
        key_id,
        header.height,
        &bytes,
        5,
    );
    assert_eq!(
        refused,
        Err(FirstStartRefusal::NotItsBlock {
            height: header.height
        })
    );
    let producer = Address::from_bytes(header.producer);
    let rebuilt = first_start::rebuilt_record(
        &chain_of(&forger.net),
        &producer,
        key_id,
        header.height,
        &bytes,
        5,
    )
    .expect("the producer's record");
    assert_eq!(
        (rebuilt.last.height, rebuilt.last.bytes),
        (header.height, bytes)
    );
    assert_eq!(
        first_start::rebuilt_record(&chain_of(&forger.net), &producer, key_id, 0, &[], 5),
        Err(FirstStartRefusal::NoBlockOnChain)
    );
}

// ---------------------------------------------------------------------------------------------
// Which record a service opens

const BY_SLOT: &str = r#"{"milestones":[{"height":1,"activeValidators":6,"blockTime":8,"finality.roundsBySlot":true}]}"#;
const BY_HEIGHT: &str = r#"{"milestones":[{"height":1,"activeValidators":6,"blockTime":8}]}"#;
const SLOT_LATER: &str = r#"{"milestones":[{"height":1,"activeValidators":6,"blockTime":8},{"height":8,"finality.roundsBySlot":true}]}"#;

fn opened_over(text: &str, name: &str, first_start: bool) -> (Scratch, ForgerService<ChainRelay>) {
    let rig = rig(name, 3, 2);
    let data = Scratch::new(&format!("{name}-open"));
    let milestones = heartwood_crypto::Milestones::load(text, Hrp::Tice).expect("milestones");
    let service = ForgerService::open(
        ForgerParts {
            link: rig.relay.clone(),
            chain: chain_of(&rig.net),
            validators: hold_all(&rig.net),
            milestones: Arc::new(milestones),
            record: None,
            clock: rig.clock.clone(),
            epoch_ms: 0,
            delay: Duration::ZERO,
        },
        &data.dir,
        first_start,
    )
    .expect("a service");
    (data, service)
}

#[test]
fn a_chain_by_slot_from_its_genesis_signs_under_the_records_by_validator() {
    for first_start in [false, true] {
        let (data, _) = opened_over(BY_SLOT, "open-slot", first_start);
        let directory = data.dir.join("forger").join("signing-record-by-validator");
        assert!(directory.is_dir(), "{}", directory.display());
        assert!(!signing_record_by_key::path(&data.dir).exists());
    }
}

#[test]
fn a_chain_by_height_keeps_the_record_by_key_and_the_flag_changes_nothing() {
    for text in [BY_HEIGHT, SLOT_LATER] {
        for first_start in [false, true] {
            let (data, _) = opened_over(text, "open-height", first_start);
            let directory = data.dir.join("forger").join("signing-record-by-validator");
            assert!(!directory.exists(), "{}", directory.display());
            assert!(signing_record_by_key::path(&data.dir).exists());
        }
    }
}

#[tokio::test]
async fn the_rebuilt_record_names_the_key_in_force_not_the_first_key_held() {
    let (mut forger, lost, _, _) = rig_with_a_lost_record("first-start-key").await;
    let (service, seen) = witnessed_service_with(
        &forger.rig,
        &forger.data,
        forger.seats,
        rebuild_only(),
        true,
    );
    forger.service = service;
    forger.until_next(&lost).await;
    // The replacement is listed first and not active; the key in force is the network's.
    assert!(matches!(forger.step(true).await, AttemptEnd::Forged { .. }));
    let index = index_of(&forger.rig, &lost);
    let in_force = public_key_of(&forger.rig.net.validators[index].consensus).key_id();
    // The record as the signer found it, which is the rebuilt one.
    let found = seen[&lost].lock().unwrap()[0].clone().expect("a record");
    let rebuilt = SigningRecordByValidator::from_text(found.as_bytes()).expect("a record");
    assert_eq!(rebuilt.key_id, in_force);
}

// ---------------------------------------------------------------------------------------------
// A chain by height keeps its output

/// The whole output of a forger on a chain that counts its rounds by height, over four rounds with
/// slots missed before some of the blocks and transactions in some: every block it posts is
/// the block the chain's harness builds (the same header and id; the signature is a fresh one by
/// the same key, and verifies), the processor takes each one, and the record on disk after each is
/// the record of the block that was posted, in the text the file holds. The expected values come
/// from the harness and the record's own writer, not from the forger, so the test says the same on
/// the code before a change to how the round of a block is found and on the code after it.
#[tokio::test]
async fn a_chain_by_height_across_rounds_with_missed_slots_keeps_its_blocks_signatures_and_records()
{
    let forger = ValidatorRig::new("vrec-by-height-output", 3, true);
    // Three blocks make a round by height whatever the slots: eleven forged blocks (twelve with the
    // genesis block) fill four rounds.
    let misses = [0_u64, 2, 0, 1, 0, 0, 3, 0, 1, 0, 2];
    for (n, skip) in misses.iter().enumerate() {
        forger.rig.relay.skip.store(*skip, Ordering::SeqCst);
        let transactions: Vec<Transaction<Operation>> = match n % 3 {
            0 => vec![forger.rig.transfer(n % 2, 1_000 + n as u128)],
            1 => vec![
                forger.rig.transfer(0, 2_000 + n as u128),
                forger.rig.transfer(1, 3_000 + n as u128),
            ],
            _ => Vec::new(),
        };
        forger.rig.relay.set_pool(&transactions);
        let reference = decode(&forger.rig.reference(&transactions));
        let producer = forger.next_validator();
        let AttemptEnd::Forged { id, height } = forger.step(true).await else {
            panic!("block {n} is not forged");
        };
        assert_eq!(height, u32::try_from(n).unwrap() + 2);
        let posted = forger.rig.relay.posted();
        let sent = posted.last().expect("a posted block");
        let (header, block_id, _) = decode(sent);
        assert_eq!((header, block_id), (reference.0, reference.1), "block {n}");
        assert_eq!(*id.as_bytes(), block_id);
        // The record on disk is the record of this block, and the file holds its text.
        let records = forger.on_disk();
        let written = records.get(&producer).expect("a record");
        assert_eq!(&written.last.bytes, sent, "block {n}");
        assert_eq!((written.last.height, written.last.id), (height, id));
        let file =
            heartwood_forger::signing_record_by_validator::record_path(&forger.data.dir, &producer);
        assert_eq!(
            std::fs::read_to_string(file).expect("the file"),
            written.to_text()
        );
    }
    accepted(&forger.rig.relay, misses.len());
    assert_eq!(forger.rig.relay.tip_height(), 12);
    // The state starts a round as soon as the block that ends the one before it is applied: the
    // twelfth block ends round 4.
    forger.rig.relay.with_state(|state| {
        assert_eq!(state.round().number(), 5);
    });
}
