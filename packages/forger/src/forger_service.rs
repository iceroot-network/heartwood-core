//! The forger service: the slot loop that asks the relay for the slot's offer, assembles the block
//! ([`crate::block`]), signs it with the consensus key active for the round through the signing
//! record's rules (a slot is signed once and a retry re-sends the same bytes), and posts it.
//!
//! - **Boot.** The first round is loaded; when no relay answers, "Waiting for a responsive host" is
//!   logged and the check runs after 2 s, else at once.
//! - **The slot check**, at every slot: load the round from the relay. A round whose forging order
//!   does not list the chain's seats, each validator once, is refused and its relay passed over.
//!   Every key's [`Schedule`] is told the round before anything else, so the attester answers the relay's next request with
//!   the round the chain is in. When the slot's forger is not one of the validators this forger
//!   holds: if the next one is, ask the relay to sync; wait until the slot's end. When it is: start
//!   the slot's attempts on their own task and check again at the slot's end. A relay's error is
//!   logged gracefully; any other sends `forger.failed`; the next check is in 2 s. With more than
//!   one relay, the network state of the relay in use is read at the check too, when the loop
//!   comes to the relay, again while it did not allow forging at its last read, and then once a
//!   round, never twice within 30 s: a relay that does not allow forging is passed over and the
//!   round loaded again, since a relay cut off from the network gives the forging order of its own
//!   tip, and a validator's slot there is not its slot. An own slot is left to the attempt, which
//!   reads the state itself, unless the relay did not allow forging at its last read.
//! - **An attempt**: the slot's producer from the round's forging order (the relay's current forger
//!   must be the same validator), the relay's network state (its tip must be the round's, its
//!   slot must have no block yet, and its quorum must allow forging), the round of the block's
//!   height (the relay's round number must be the same; on a chain that counts its rounds by slot,
//!   the round of the block's slot, and the milestone entry in force for the round, see
//!   [`crate::round_entry`]), the pool's transactions (fetched once for
//!   each slot), the time left in the slot by the forger's own clock (at least 2,000 ms), the
//!   block from the offer cut to the limits, the key, the signature, and the post. The key is the one the relay names as in force for the validator
//!   in the slot's round, and only when this forger holds it and its schedule says it is active
//!   for that round: a pending key signs from the round in which it becomes active, and the key it
//!   replaces stops there. A block is signed under the record's rules: a slot is signed once, a
//!   second attempt in the slot sends the recorded block again, and a validator's other key that
//!   signed the slot, or a later one, refuses it.
//! - **The finality fields**, from the milestone entry in force for the block's round that lifts
//!   them (`finality.fieldsFrom`): the header carries the previous forged height (the record's
//!   bound or the validator's latest block on the chain), the expected prevoted height of the
//!   relay's finality view (`getFinalityView`, which must be of the round's tip; no view, no
//!   block) and the set hash of the round's seats and keys with the set sequence the same view
//!   gives, and the contradiction predicate is run against the record before the signature.
//!   Before the lift the three are zero.
//! - **Seats.** At the first round read, and whenever a validator this forger holds loses a seat
//!   the last round gave it, one warning names each validator the round seats nowhere: it forges
//!   nothing until it is elected again (a resigned validator only after a revoke).
//! - **Shutdown.** Scheduling stops and the relay calls in flight are dropped, but a `postBlock` in
//!   flight runs to its deadline; then the sessions close.

use std::future::Future;
use std::path::Path;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use heartwood_crypto::blocks::{BlockId, decode_block_head, validator_set_hash};
use heartwood_crypto::crypto::slots;
use heartwood_crypto::{Milestones, Params};
use heartwood_finality::{Contradiction, HeaderVotes};
use heartwood_kernel::{
    Clock, RoundScheme, SlotOrigin, calculate_round, debug, info, scheduled_index, warning,
};
use heartwood_p2p_wire::RouteId;
use heartwood_p2p_wire::internal::{
    CurrentRound, NetworkState, NetworkStateStatus, ValidatorWallet,
};
use heartwood_primitives::mldsa::{
    AfterAccept, CrossCheckPolicy, InputKind, Sampling, VerifyOutcome,
};
use heartwood_primitives::signing::verify_outcome;
use heartwood_primitives::{
    Address, Amount, ChainIdentity, KeyId, SigningContext, SigningScope, SigningTag, hex,
};
use serde_json::{Value, json};
use thiserror::Error;
use tokio::task::JoinSet;

use crate::attestation::Schedule;
use crate::block::{
    BlockRules, ForgeError, ForgedBlock, SlotFacts, UnsignedBlock, assemble_chosen, choose, seal,
    withheld_in,
};
use crate::chain_read::{
    AboveClock, ReadError, height_ceiling, read_chain_at, tip_id_of, tip_unmoved,
};
use crate::deadlines::{self, POLL_FLOOR};
use crate::errors::{RecordError, RelayError};
use crate::first_start::{self, FirstStartRefusal};
use crate::key_signer::{KeySignError, KeySigner};
use crate::restart::{self, RestartRefusal, Skip};
use crate::round_entry::{entry_of_round, opener_bounds};
use crate::seams::{Deadline, ForgerEvent, RelayLink, ShutdownSignal, Signed, SignedOutcome};
use crate::signing_record::Decision;
use crate::signing_record_by_key::{self, KeyIdRecord};
use crate::signing_record_by_validator::{SigningRecordByValidator, ValidatorRecords};

/// The test-only misbehaviour mode, a child of the slot loop so that it reads the loop's private types.
#[cfg(feature = "malicious")]
#[path = "malicious.rs"]
pub mod malicious;

/// The margin the forger keeps before a slot's end: a block is not sent with less time left.
pub const MINIMUM_MS: i64 = 2_000;
/// The wait after a failed slot check.
pub const RETRY_MS: u64 = 2_000;
/// The most slots the relay's round may be from the forger's own clock before the operator is told.
const MAX_SLOTS_OFF: u64 = 1;
/// How many attempts in a row may end out of sync before the relay is passed over for another.
const PASS_OVER_AFTER: u32 = 2;
/// The wait between two attempts in a slot.
pub const ATTEMPT_PAUSE_MS: u64 = 1_000;
/// The least time between two reads of a relay's network state at the slot check.
const CHECK_GAP: Duration = Duration::from_secs(30);

/// The cross-check a block signature is verified under: every consensus object, no transaction.
pub(crate) const POLICY: CrossCheckPolicy = CrossCheckPolicy {
    transactions: Sampling { every: 0 },
    consensus_objects: AfterAccept,
};

/// One consensus key of a validator, and the rounds it is active for.
#[derive(Clone)]
pub struct ValidatorKey {
    signer: Arc<dyn KeySigner>,
    schedule: Arc<Schedule>,
}

impl ValidatorKey {
    /// The key `signer` holds, active in the rounds `schedule` says; the attester of the same key
    /// shares the schedule, so the service tells it the round the chain is in.
    pub fn new(signer: Arc<dyn KeySigner>, schedule: Arc<Schedule>) -> ValidatorKey {
        ValidatorKey { signer, schedule }
    }

    fn key_id(&self) -> KeyId {
        self.signer.key_id()
    }
}

impl std::fmt::Debug for ValidatorKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ValidatorKey")
            .field("key_id", &self.key_id())
            .finish_non_exhaustive()
    }
}

/// A validator this forger signs for: its account and the consensus keys it holds, the one in
/// force and, when the validator has registered a replacement, the pending one.
#[derive(Debug, Clone)]
pub struct ForgeValidator {
    /// The validator's account.
    pub address: Address,
    /// The keys held for it.
    pub keys: Vec<ValidatorKey>,
}

/// What a forger service is made of.
pub struct ForgerParts<L> {
    /// The link to the relays.
    pub link: Arc<L>,
    /// The chain the blocks are signed for.
    pub chain: ChainIdentity,
    /// The validators this forger signs for.
    pub validators: Vec<ForgeValidator>,
    /// The network's milestones: the rules of each block's height.
    pub milestones: Arc<Milestones>,
    /// The signing record by key, opened for `chain`: the record a service made with
    /// [`ForgerService::new`] signs under. A service made with
    /// [`ForgerService::with_validator_records`] reads none, and this may be `None`.
    pub record: Option<KeyIdRecord>,
    /// The wall clock.
    pub clock: Arc<dyn Clock>,
    /// The network's epoch, in milliseconds since the Unix epoch.
    pub epoch_ms: i64,
    /// The wait before each attempt to forge, a debugging aid.
    pub delay: Duration,
}

/// Whether the forger of a chain with `milestones` signs under the records of the finality
/// release (one file per validator): the chain is by slot from its genesis, the shape of a fresh
/// chain of the release. A chain that is by height, or that would switch to slots at a later
/// height, keeps the earlier record by key.
pub fn uses_records_by_validator(milestones: &Milestones) -> bool {
    matches!(
        RoundScheme::in_force(milestones, 1, SlotOrigin::FRESH_GENESIS),
        RoundScheme::BySlot { .. }
    )
}

/// The service could not be opened over a data directory.
#[derive(Debug, Error)]
pub enum OpenError {
    /// The parts are wrong.
    #[error(transparent)]
    Parts(#[from] PartsError),
    /// A record could not be opened.
    #[error(transparent)]
    Record(#[from] RecordError),
}

/// The service could not be made from its parts.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum PartsError {
    /// No validator was given.
    #[error("the forger holds no validator")]
    NoValidators,
    /// The service signs under the record by key, and none was given.
    #[error("the forger has no signing record by key")]
    NoRecord,
    /// A validator has no key.
    #[error("the validator at position {index} holds no consensus key")]
    NoKeys {
        /// Its position.
        index: usize,
    },
    /// Two validators are one account, or two keys are one key.
    #[error("the validator or key at position {index} is listed twice")]
    Repeated {
        /// The position of the second.
        index: usize,
    },
}

/// How one attempt of a slot ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AttemptEnd {
    /// The block was signed and posted.
    Forged {
        /// Its id.
        id: BlockId,
        /// Its height.
        height: u32,
    },
    /// The slot's block had been signed before: the recorded block was posted again.
    Resent {
        /// Its id.
        id: BlockId,
        /// Its height.
        height: u32,
    },
    /// The slot's forger is not a validator of this forger.
    NotOurs,
    /// The validator is no longer the slot's forger on the round the attempt reloaded.
    Stopped,
    /// The relay's quorum does not allow forging.
    Gate,
    /// Less than 2,000 ms were left, or the forger's clock is in another slot than the round's.
    Late,
    /// The relay's tip is not the round's.
    OutOfSync,
    /// The signer refused to sign: nothing was posted.
    Unsigned(SignFailure),
}

/// Why a block was not signed.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum SignFailure {
    /// The relay names no consensus key in force for the validator in the round.
    #[error("the relay names no consensus key in force for the validator in round {round}")]
    NoKeyInForce {
        /// The round.
        round: u32,
    },
    /// The key the relay names is not a key this forger holds as active for the round.
    #[error("the consensus key in force in round {round} is not a key this forger holds as active")]
    KeyMismatch {
        /// The round.
        round: u32,
    },
    /// The record holds a later slot for the key.
    #[error("slot {slot} is below slot {recorded_slot}, which this key has already signed")]
    Refused {
        /// The slot.
        slot: i64,
        /// The key's recorded slot.
        recorded_slot: i64,
    },
    /// Another key of the validator signed this slot or a later one.
    #[error("another key of this validator has signed slot {recorded_slot}")]
    OtherKey {
        /// The slot recorded for the validator's other key.
        recorded_slot: i64,
    },
    /// The block signed for the slot is not on the relay's tip: no other block can be signed for
    /// the slot, and this one cannot be taken.
    #[error("the block signed for this slot (height {height}) is not on the relay's tip")]
    Superseded {
        /// The recorded block's height.
        height: u32,
    },
    /// The slot is more than one away from the slot of the forger's own clock.
    #[error("slot {slot} is more than one slot away from this forger's slot {own_slot}")]
    OutOfWindow {
        /// The slot.
        slot: i64,
        /// The forger's own slot.
        own_slot: i64,
    },
    /// The relay states a height above what a chain can have at this forger's own slot.
    #[error(transparent)]
    AboveClock(#[from] AboveClock),
    /// The restart check refused a missing, stale or inconsistent signing record.
    #[error(transparent)]
    Restart(#[from] RestartRefusal),
    /// The slot is skipped: the previous forged height is not below the block's height, or the
    /// relay's view is below the record's.
    #[error("the slot is skipped: {0}")]
    Skipped(#[from] Skip),
    /// The relay's view says a previously prevoted height that is not below the height of the
    /// block: the view is not consistent, and nothing is signed on it.
    #[error("the relay's view says {view}, which is not below the height {height} of the block")]
    ViewNotBelowHeight {
        /// The view's expected `MHP`.
        view: u32,
        /// The height of the block.
        height: u32,
    },
    /// From the lift of the finality fields, the relay gives no finality view: the forger does not
    /// forge without one.
    #[error("the relay gives no finality view, and the finality fields are lifted")]
    NoView,
    /// The relay's finality view is not of the round's tip (another height, or another block at
    /// the same height).
    #[error(
        "the relay's finality view (tip at height {view_tip}) is not of the round's tip at height {tip}: another height or another block"
    )]
    ViewForAnotherTip {
        /// The height of the view's tip.
        view_tip: u32,
        /// The height of the round's tip.
        tip: u32,
    },
    /// The round names no consensus key, or no account, for a seat: the validator-set hash of the
    /// round cannot be made.
    #[error(
        "the round does not name every seat with its consensus key, so its set hash cannot be made"
    )]
    NoSetHash,
    /// The header would contradict the last one the validator signed (the check before signing).
    #[error("the header would contradict the one on record ({0:?})")]
    WouldContradict(Contradiction),
    /// The block could not be made.
    #[error(transparent)]
    Block(#[from] ForgeError),
    /// The key could not sign.
    #[error(transparent)]
    Key(#[from] KeySignError),
    /// The signer's signature does not verify under its own public key.
    #[error("the signer's signature does not verify under its own public key")]
    Witness,
    /// The signature verifier has not passed its self-test.
    #[error("the signature verifier is not available to check the signer's signature")]
    VerifierUnavailable,
    /// The record could not be written, so the block is not sent.
    #[error(transparent)]
    Record(#[from] RecordError),
    /// A validator with no record cannot start forging under the flag.
    #[error("the signing record cannot be rebuilt from the chain: {0}")]
    FirstStart(#[from] FirstStartRefusal),
}

impl SignFailure {
    /// Whether this is the record's or the key schedule's refusal, which the loop tells the
    /// operator and goes on, and not a failure of the block, the signer or the disk.
    pub fn is_refusal(&self) -> bool {
        matches!(
            self,
            SignFailure::NoKeyInForce { .. }
                | SignFailure::KeyMismatch { .. }
                | SignFailure::Refused { .. }
                | SignFailure::OtherKey { .. }
                | SignFailure::Superseded { .. }
                | SignFailure::OutOfWindow { .. }
                | SignFailure::AboveClock(_)
                | SignFailure::Restart(_)
                | SignFailure::Skipped(_)
                | SignFailure::ViewNotBelowHeight { .. }
                | SignFailure::FirstStart(_)
                | SignFailure::NoView
                | SignFailure::ViewForAnotherTip { .. }
                | SignFailure::NoSetHash
                | SignFailure::WouldContradict(_)
        )
    }
}

/// Why a check or an attempt failed: a relay's error, logged gracefully, or any other, whose
/// message a failed check sends as `forger.failed`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Failure {
    /// A call to the relay failed.
    Relay(RelayError),
    /// Anything else, with its message.
    Other(String),
}

impl From<RelayError> for Failure {
    fn from(error: RelayError) -> Failure {
        Failure::Relay(error)
    }
}

impl From<ForgeError> for Failure {
    fn from(error: ForgeError) -> Failure {
        Failure::Other(error.to_string())
    }
}

impl std::fmt::Display for Failure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Failure::Relay(error) => error.fmt(f),
            Failure::Other(message) => f.write_str(message),
        }
    }
}

fn other(message: &str) -> Failure {
    Failure::Other(message.to_owned())
}

/// The forger's loop.
pub struct ForgerService<L> {
    inner: Arc<Inner<L>>,
}

struct Inner<L> {
    link: Arc<L>,
    scope: SigningScope,
    validators: Vec<ForgeValidator>,
    milestones: Arc<Milestones>,
    /// How the chain counts its rounds, from its genesis: by slot on a chain of the finality
    /// release, else by height. A chain that would switch in place is read as by height, as the
    /// record it signs under is (`uses_records_by_validator`).
    scheme: RoundScheme,
    records: Records,
    clock: Arc<dyn Clock>,
    epoch_ms: i64,
    delay: Duration,
    state: Mutex<State>,
    /// Rounds are loaded one at a time, so the schedules are told them in the order the relay
    /// answered.
    loading: tokio::sync::Mutex<()>,
    /// The misbehaviour plan of the test-only mode, if the service was given one.
    #[cfg(feature = "malicious")]
    plan: Option<malicious::Plan>,
}

/// The validators the operator says have never signed on this chain (`--never-signed`): the only
/// ones that may start with no block on the chain and no record.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum NeverSigned {
    /// None: a validator with no block on the chain is refused.
    #[default]
    Nobody,
    /// Every validator this forger holds.
    All,
    /// These validators.
    Only(Vec<Address>),
}

impl NeverSigned {
    /// Whether the operator said `validator` has never signed.
    pub fn covers(&self, validator: &Address) -> bool {
        match self {
            NeverSigned::Nobody => false,
            NeverSigned::All => true,
            NeverSigned::Only(listed) => listed.contains(validator),
        }
    }
}

/// How a start without a signing record is allowed (`docs/finality.md` section 12, "Restart"): two
/// separate statements by the operator.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FirstStart {
    /// `--first-start-without-record`: a validator with no record is rebuilt from its latest block
    /// on the chain. A validator that has no block is refused, whatever the relay says.
    pub rebuild: bool,
    /// `--never-signed`: the validators that have never signed. One of them with no record and no
    /// block on the chain starts without a record; one the relay shows a block for is refused.
    pub never_signed: NeverSigned,
}

impl FirstStart {
    /// Whether `validator` with no record is looked at by the first-start step at all.
    fn covers(&self, validator: &Address) -> bool {
        self.rebuild || self.never_signed.covers(validator)
    }

    fn is_set(&self) -> bool {
        self.rebuild || self.never_signed != NeverSigned::Nobody
    }
}

/// The records a service signs under.
enum Records {
    /// The earlier record, one file per key.
    ByKey(Mutex<KeyIdRecord>),
    /// The records of the finality release, one file per validator: the restart rule, the live
    /// previous forged height, the skip and the check of the relay's view decide what is signed.
    ByValidator {
        records: Mutex<ValidatorRecords>,
        /// How a validator with no record may start (`first_start`).
        first_start: FirstStart,
    },
}

/// What the service keeps between its checks and attempts.
#[derive(Default)]
struct State {
    round: Option<CurrentRound>,
    initialised: bool,
    error_count: u64,
    log_app_ready: bool,
    /// Whether the current run of refused rounds has been logged, and whether the links were made
    /// again for it.
    version_refused: bool,
    relinked: bool,
    out_of_sync: bool,
    /// The height that opened a round the chain settled from its blocks, with the round's number and
    /// the tip it was settled at (`entry_by_slot`).
    opener: Option<(u32, [u8; 32], u32)>,
    /// The slot's transactions, fetched by the first attempt that gets past the checks.
    offered: Arc<Vec<Vec<u8>>>,
    /// The slot and the tip the offer was fetched for.
    offered_for: Option<(i64, [u8; 32])>,
    /// The slot whose attempts were started last: one task for each slot.
    attempting: Option<i64>,
    /// The slot whose refusals were logged last, with the kinds logged in it: each kind of
    /// refusal is logged once for each slot.
    refusals_logged: (Option<i64>, Vec<std::mem::Discriminant<SignFailure>>),
    /// The slot whose failures that are no relay's were logged last, with the texts logged in it.
    failures_logged: (Option<i64>, Vec<String>),
    /// The slot of the forger's own clock in which a round off the clock was logged last.
    round_off_logged: Option<i64>,
    /// How many attempts in a row ended out of sync or on a relay that does not allow forging.
    out_of_sync_ends: u32,
    /// Whether the run of such ends was told to the operator for a relay that does not allow it.
    gate_told: bool,
    /// The relay the slot check used last, and for each relay when the slot check last read its
    /// network state and whether the relay did not allow forging at that read (and was told so).
    checked_relay: Option<Option<String>>,
    network_checks: Vec<(Option<String>, tokio::time::Instant, bool)>,
    first_check: Duration,
    /// For each validator this forger holds, whether the last round read seated it.
    seated: Option<Vec<bool>>,
}

impl<L> ForgerService<L> {
    /// The service over `parts`, signing under the record by key.
    pub fn new(parts: ForgerParts<L>) -> Result<ForgerService<L>, PartsError> {
        ForgerService::build(parts, None, FirstStart::default())
    }

    /// The service over `parts` that signs under the records of the finality release, one file
    /// per validator (`records`, opened for the same chain): the restart rule, the live previous
    /// forged height, the skip and the check of the relay's view decide each block, and the
    /// record by key in `parts` is not consulted.
    pub fn with_validator_records(
        parts: ForgerParts<L>,
        records: ValidatorRecords,
    ) -> Result<ForgerService<L>, PartsError> {
        ForgerService::build(parts, Some(records), FirstStart::default())
    }

    /// [`ForgerService::with_validator_records`] for a forger started with the flag
    /// `--first-start-without-record`: a validator with no record is rebuilt from its latest block
    /// on the chain (see [`crate::first_start`]) instead of refused. The flag does nothing for a
    /// validator that has a record.
    pub fn with_first_start(
        parts: ForgerParts<L>,
        records: ValidatorRecords,
    ) -> Result<ForgerService<L>, PartsError> {
        let first_start = FirstStart {
            rebuild: true,
            never_signed: NeverSigned::Nobody,
        };
        ForgerService::build(parts, Some(records), first_start)
    }

    /// [`ForgerService::with_validator_records`] with the statements of the operator in
    /// `first_start`.
    pub fn with_first_start_flags(
        parts: ForgerParts<L>,
        records: ValidatorRecords,
        first_start: FirstStart,
    ) -> Result<ForgerService<L>, PartsError> {
        ForgerService::build(parts, Some(records), first_start)
    }

    /// The service over `parts` with the records `chain` calls for, opened in `data_dir`: on a
    /// chain by slot from its genesis the records of the finality release, one file per validator
    /// (with `first_start`, the flag of [`ForgerService::with_first_start`]); on any other chain
    /// the earlier record by key, as before, and the flag does nothing. `parts.record` is not
    /// read.
    pub fn open(
        parts: ForgerParts<L>,
        data_dir: &Path,
        first_start: bool,
    ) -> Result<ForgerService<L>, OpenError> {
        let first_start = FirstStart {
            rebuild: first_start,
            never_signed: NeverSigned::Nobody,
        };
        ForgerService::open_with(parts, data_dir, first_start)
    }

    /// [`ForgerService::open`] with the statements of the operator in `first_start`
    /// (`--first-start-without-record` and `--never-signed`).
    pub fn open_with(
        mut parts: ForgerParts<L>,
        data_dir: &Path,
        first_start: FirstStart,
    ) -> Result<ForgerService<L>, OpenError> {
        if uses_records_by_validator(&parts.milestones) {
            let records = ValidatorRecords::open(data_dir, &parts.chain)?;
            return Ok(ForgerService::build(parts, Some(records), first_start)?);
        }
        if first_start.is_set() {
            first_start::say_ignored();
        }
        let path = signing_record_by_key::path(data_dir);
        parts.record = Some(KeyIdRecord::open(&path, &parts.chain)?);
        Ok(ForgerService::build(parts, None, FirstStart::default())?)
    }

    fn build(
        parts: ForgerParts<L>,
        records: Option<ValidatorRecords>,
        first_start: FirstStart,
    ) -> Result<ForgerService<L>, PartsError> {
        if parts.validators.is_empty() {
            return Err(PartsError::NoValidators);
        }
        let mut seen_keys: Vec<KeyId> = Vec::new();
        for (index, validator) in parts.validators.iter().enumerate() {
            let earlier = parts.validators.iter().take(index);
            if earlier
                .clone()
                .any(|other| other.address == validator.address)
            {
                return Err(PartsError::Repeated { index });
            }
            if validator.keys.is_empty() {
                return Err(PartsError::NoKeys { index });
            }
            for key in &validator.keys {
                if seen_keys.contains(&key.key_id()) {
                    return Err(PartsError::Repeated { index });
                }
                seen_keys.push(key.key_id());
            }
        }
        let scheme = RoundScheme::in_force(&parts.milestones, 1, SlotOrigin::FRESH_GENESIS);
        let inner = Inner {
            link: parts.link,
            scope: SigningScope {
                chain: parts.chain,
                context: SigningContext::Chain,
            },
            validators: parts.validators,
            milestones: parts.milestones,
            scheme,
            records: match records {
                Some(records) => Records::ByValidator {
                    records: Mutex::new(records),
                    first_start,
                },
                None => Records::ByKey(Mutex::new(parts.record.ok_or(PartsError::NoRecord)?)),
            },
            clock: parts.clock,
            epoch_ms: parts.epoch_ms,
            delay: parts.delay,
            state: Mutex::new(State {
                log_app_ready: true,
                ..State::default()
            }),
            loading: tokio::sync::Mutex::new(()),
            #[cfg(feature = "malicious")]
            plan: None,
        };
        Ok(ForgerService {
            inner: Arc::new(inner),
        })
    }
}

impl<L: RelayLink + 'static> ForgerService<L> {
    /// Boot: load the first round. A relay that does not answer is no boot failure: the loop waits
    /// for it.
    pub async fn boot(&self) {
        self.inner.trim_record();
        let first_check = match self.inner.load_round().await {
            Ok(_) => Duration::ZERO,
            Err(failure) => {
                // A relay that refuses the round for the version, or whose forging order is not
                // the chain's, answers: the named line says so.
                if matches!(&failure, Failure::Relay(error) if !error.is_version_refusal()) {
                    warning!("Waiting for a responsive host");
                } else {
                    self.inner.failed(&Err::<(), _>(failure));
                }
                Duration::from_millis(RETRY_MS)
            }
        };
        self.inner.state().first_check = first_check;
    }

    /// Run the slot loop until `shutdown` is asked for, then let an in-flight `postBlock` finish up
    /// to its deadline.
    pub async fn run(&self, shutdown: ShutdownSignal) {
        let (mut signal, mut attempts) = (shutdown.clone(), JoinSet::new());
        let mut wait = self.inner.state().first_check;
        while until(&mut signal, tokio::time::sleep(wait)).await.is_some() && !signal.is_requested()
        {
            while attempts.try_join_next().is_some() {}
            let check = self.inner.check_slot(&mut attempts, &shutdown);
            match until(&mut signal, check).await {
                Some(next) => wait = next,
                None => break,
            }
        }
        while attempts.join_next().await.is_some() {}
    }

    /// One attempt for the slot of the round the relay reports now, without the pause and the
    /// reload after it: the loop's step. `first` fetches the pool's transactions. The round is
    /// loaded (and the schedules told of it) before anything else.
    pub async fn attempt_slot(&self, first: bool) -> Result<AttemptEnd, Failure> {
        let round = self.inner.load_round().await?;
        let wallet = self.inner.scheduled(&round, 0)?;
        let Some(index) = self.inner.ours(wallet) else {
            return Ok(AttemptEnd::NotOurs);
        };
        let (_trigger, mut never) = ShutdownSignal::new();
        match self.inner.attempt(index, first, &round, &mut never).await {
            Some(end) => end,
            None => Ok(AttemptEnd::Stopped),
        }
    }

    /// The round last loaded.
    pub fn round(&self) -> Option<CurrentRound> {
        self.inner.state().round.clone()
    }

    /// Stop scheduling and close the relay sessions. The loop of [`ForgerService::run`] has ended
    /// before, with its `postBlock` finished.
    pub fn dispose(&self) {
        self.inner.link.dispose();
    }
}

impl<L: RelayLink + 'static> Inner<L> {
    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The place of the validator `wallet` names, if this forger holds it.
    fn ours(&self, wallet: &ValidatorWallet) -> Option<usize> {
        let address = wallet.address(self.scope.chain.hrp).ok()?;
        self.validators.iter().position(|v| v.address == address)
    }

    /// The wallet of the validator scheduled `ahead` slots after the round's slot, from the round's
    /// own forging order through the one index function the state's producer check and the peer
    /// verifier read ([`scheduled_producer`]). The relay's answer for the current slot must name
    /// the same validator, else its round contradicts itself and nothing is signed on it.
    fn scheduled<'r>(
        &self,
        round: &'r CurrentRound,
        ahead: u64,
    ) -> Result<&'r ValidatorWallet, Failure> {
        let height = round.last_block.height.saturating_add(1);
        let block_time = self.block_time(height)?;
        let slot = u64::try_from(slots::slot_number(round.timestamp, block_time))
            .map_err(|_| other("the round's slot is before the epoch"))?;
        let wallet = scheduled_producer(&round.validators, slot.saturating_add(ahead))
            .ok_or_else(|| other("the round lists no validator for the slot"))?;
        if ahead == 0 {
            let hrp = self.scope.chain.hrp;
            let named = (round.current_forger.as_ref()).and_then(|w| w.address(hrp).ok());
            if named.is_none() || named != wallet.address(hrp).ok() {
                return Err(other(
                    "the relay's current forger is not the validator its forging order gives for the slot",
                ));
            }
        }
        Ok(wallet)
    }

    fn block_time(&self, height: u32) -> Result<u64, Failure> {
        (self.milestones.at(height).block_time)
            .map(u64::from)
            .ok_or_else(|| other("blockTime is unset"))
    }

    /// The most height a chain can have at the slot of this forger's own clock
    /// ([`height_ceiling`]); `None` by height.
    fn ceiling(&self) -> Option<u32> {
        height_ceiling(&self.milestones, self.clock.now_ms(), self.epoch_ms)
    }

    /// The milliseconds left in the slot `timestamp` falls in (negative once it ended).
    fn time_left(&self, timestamp: i64, block_time: u64) -> i64 {
        let slot = slots::slot_number(timestamp, block_time);
        let end = slots::slot_time(slot.saturating_add(1), block_time);
        self.epoch_ms
            .saturating_add(end.saturating_mul(1_000))
            .saturating_sub(self.clock.now_ms())
    }

    /// The wait until the round's slot ends, at least [`POLL_FLOOR`] and at most the time to the end
    /// of the slot after the current one by this forger's own clock: the relay's timestamp says
    /// when the round's slot ends, but a timestamp far ahead of the clock must not park the loop.
    fn until_slot_end(&self, round: &CurrentRound) -> Duration {
        let height = round.last_block.height.saturating_add(1);
        let block_time = self.block_time(height).unwrap_or(1);
        let left = u64::try_from(self.time_left(round.timestamp, block_time)).unwrap_or_default();
        let own = deadlines::to_next_slot_end(self.clock.now_ms(), self.epoch_ms, block_time);
        self.tell_round_off_the_clock(round, block_time);
        Duration::from_millis(left)
            .max(POLL_FLOOR)
            .min(own.max(POLL_FLOOR))
    }

    /// Tell the operator, once for each slot of the forger's own clock, that the relay's round is
    /// for a slot more than [`MAX_SLOTS_OFF`] from it.
    fn tell_round_off_the_clock(&self, round: &CurrentRound, block_time: u64) {
        let own = slots::slot_number(
            slots::epoch_time(self.clock.now_ms(), self.epoch_ms),
            block_time,
        );
        let theirs = slots::slot_number(round.timestamp, block_time);
        let off = theirs.abs_diff(own);
        if off <= MAX_SLOTS_OFF || self.state().round_off_logged == Some(own) {
            return;
        }
        self.state().round_off_logged = Some(own);
        warning!(
            "The relay's round is for slot {theirs}, {off} slots from this forger's own clock (slot {own}): the next check is at most one slot away, and another relay is taken if one is ready"
        );
        self.link.pass_over();
    }

    fn deadline(&self, route: RouteId, block_time: u64) -> Deadline {
        let now = self.clock.now_ms();
        let next_end = deadlines::to_next_slot_end(now, self.epoch_ms, block_time);
        deadlines::deadline(route, next_end)
    }

    /// Trim the signing record of the keys this forger no longer holds: a retired key's block is
    /// dropped once its slot is behind, and its file once the slot is far behind.
    fn trim_record(&self) {
        let Records::ByKey(record) = &self.records else {
            return;
        };
        let held: Vec<KeyId> = (self.validators.iter())
            .flat_map(|v| &v.keys)
            .map(ValidatorKey::key_id)
            .collect();
        let mut record = record.lock().unwrap_or_else(PoisonError::into_inner);
        match record.retire_except(&held) {
            Ok(0) => {}
            Ok(changed) => info!("Trimmed {changed} retired key file(s) of the signing record"),
            Err(error) => warning!("The signing record could not be trimmed: {error}"),
        }
    }

    /// The reference's graceful error log.
    fn graceful(&self, error: &RelayError) {
        let text = error.to_string();
        if error.is_version_refusal() {
            if !std::mem::replace(&mut self.state().version_refused, true) {
                warning!(
                    "The relay refused the round: {text}. This forger's protocol version at the next block is not the relay's; it links again with the relay's tip, and if the refusal stays, restart it on the relay's release"
                );
            }
        } else if !text.contains("blockchain isn't ready") && !text.contains("App is not ready") {
            warning!("{text}");
        } else if std::mem::replace(&mut self.state().log_app_ready, false) {
            info!("Waiting for relay to become ready");
        }
    }

    /// Send `event` without waiting for the relay.
    fn emit(&self, event: ForgerEvent) {
        let link = self.link.clone();
        tokio::spawn(async move { link.emit_event(event).await });
    }

    /// Whether `result` failed, a relay's error logged gracefully.
    fn failed<T>(&self, result: &Result<T, Failure>) -> bool {
        match result {
            Err(Failure::Relay(error)) => self.graceful(error),
            Err(Failure::Other(failure)) => self.tell_other(failure),
            Ok(_) => {}
        }
        result.is_err()
    }

    /// A failure that is no relay's (the record cannot be written, the key cannot sign, the
    /// signature does not verify, the block cannot be made, the relay's answers contradict each
    /// other), logged once for each slot of the forger's own clock and each text: the attempts
    /// go on until the slot ends, and the operator is told what stops them.
    fn tell_other(&self, failure: &str) {
        let slot = self.clock_slot();
        let first = {
            let mut state = self.state();
            let logged = &mut state.failures_logged;
            if logged.0 != Some(slot) {
                *logged = (Some(slot), Vec::new());
            }
            let first = !logged.1.iter().any(|told| told == failure);
            if first {
                logged.1.push(failure.to_owned());
            }
            first
        };
        if first {
            warning!("Forging failed: {failure}");
        }
    }

    /// The round the schedules are told the chain is in. Under rounds by slot it is the round of
    /// the slot of this forger's own clock, and not the relay's number, which is the relay's word
    /// alone: a relay that names a round ahead of the clock does not open the attester's window
    /// for it (none is told when the clock is not in a round). By height the relay's, at most the
    /// round the clock allows ([`ForgerService::round_ceiling_by_height`]).
    fn observed_round(&self, round: &CurrentRound) -> Option<u32> {
        if self.scheme.origin().is_none() {
            let reported = u32::try_from(round.current).ok()?;
            return Some(reported.min(self.round_ceiling_by_height()));
        }
        let height = round.last_block.height.saturating_add(1);
        let block_time = self.block_time(height).ok()?;
        let now = slots::epoch_time(self.clock.now_ms(), self.epoch_ms);
        self.round_of_slot(slots::slot_number(now, block_time))
    }

    /// Under rounds by slot, the round of the relay's tip: the round of the slot of its timestamp,
    /// by the block time at its height, the round a relay asks its forgers' attestations for.
    /// `None` by height and when the answer names no timestamp.
    fn tip_round(&self, round: &CurrentRound) -> Option<u32> {
        self.scheme.origin()?;
        let block_time = self.block_time(round.last_block.height).ok()?;
        let timestamp = (round.last_block.fields.get("timestamp")).and_then(Value::as_i64)?;
        self.round_of_slot(slots::slot_number(timestamp, block_time))
    }

    /// The most round a chain by height can be in at the slot of this forger's own clock: a block's
    /// slot is strictly above its parent's, so the tip is at a height of at most one more than the
    /// slot ([`height_ceiling`]), and the block after it one more again.
    fn round_ceiling_by_height(&self) -> u32 {
        let height = self.clock_slot().saturating_add(2).max(0);
        let height = u32::try_from(height).unwrap_or(u32::MAX);
        let round = calculate_round(height, self.milestones.as_ref()).round;
        u32::try_from(round).unwrap_or(u32::MAX)
    }

    /// The slot of this forger's own clock, counted with the shortest block time of the milestones.
    fn clock_slot(&self) -> i64 {
        let block_time = (self.milestones.all().iter())
            .filter_map(|params| params.block_time)
            .min()
            .unwrap_or(1);
        let now = slots::epoch_time(self.clock.now_ms(), self.epoch_ms);
        slots::slot_number(now, u64::from(block_time))
    }

    /// Load the round from the relay, tell every key's schedule the round the chain is in, and
    /// keep the answer.
    async fn load_round(&self) -> Result<CurrentRound, Failure> {
        let _one_at_a_time = self.loading.lock().await;
        let round = match self.link.get_round().await {
            Ok(round) => round,
            Err(error) => {
                // A refusal of a run: link again, stating the facts at the relay's tip now, until
                // that tip is learned.
                let relinked = self.state().relinked;
                if error.is_version_refusal() && !relinked && self.link.relink().await {
                    self.state().relinked = true;
                }
                return Err(error.into());
            }
        };
        self.check_order(&round)?;
        // Before anything else: the attesters read the schedules, and the relay's next request
        // may be for this round.
        if let Some(number) = self.observed_round(&round) {
            let tip = self.tip_round(&round);
            for key in self.validators.iter().flat_map(|v| &v.keys) {
                key.schedule.observe_tip(tip);
                key.schedule.observe(number);
            }
        }
        let first = {
            let mut state = self.state();
            state.round = Some(round.clone());
            state.version_refused = false;
            state.relinked = false;
            !std::mem::replace(&mut state.initialised, true)
        };
        if first {
            let names: Vec<String> = (self.validators.iter())
                .map(|v| v.address.to_text(self.scope.chain.hrp))
                .collect();
            info!("Loaded {} validator(s): {}", names.len(), names.join(", "));
            self.emit(ForgerEvent::Started {
                active_validators: names,
            });
            info!("Forger Manager started");
        }
        self.tell_seats(&round);
        Ok(round)
    }

    /// Tell the operator, at the first round and whenever a validator of this forger loses a seat
    /// it held, that the relay's round seats it nowhere: it forges nothing then.
    fn tell_seats(&self, round: &CurrentRound) {
        let hrp = self.scope.chain.hrp;
        let seats: Vec<Address> = (round.validators.iter())
            .filter_map(|wallet| wallet.address(hrp).ok())
            .collect();
        let seated = (self.validators.iter()).map(|v| seats.contains(&v.address));
        let lost = newly_unseated(&mut self.state().seated, seated.collect());
        for validator in lost.iter().filter_map(|index| self.validators.get(*index)) {
            let (name, number) = (validator.address.to_text(hrp), round.current);
            warning!(
                "Validator {name} holds no seat in round {number}, so it forges no block: it ranks below the seats or it is resigned, and a validator resigned for inactivity stays out until its resignation is revoked (heartwood doctor --check slots.status reads its status from the relay)"
            );
        }
    }

    /// The relay's forging order seats the chain's seats, each validator once: every round of a
    /// chain, by height or by slot and from the genesis round on, seats the first milestone
    /// entry's `activeValidators` ([`Milestones::seats`]; no later entry may set another, the
    /// genesis block registers that many, and a gated change swaps one seat for one). The slot is
    /// taken modulo the order's length, so another length or a validator named twice is a round
    /// that is not the network's: nothing is signed on it, and its relay is passed over.
    fn check_order(&self, round: &CurrentRound) -> Result<(), Failure> {
        let hrp = self.scope.chain.hrp;
        let (listed, seats) = (round.validators.len(), self.milestones.seats());
        let mut seen = std::collections::BTreeSet::new();
        let twice = (round.validators.iter())
            .filter_map(|wallet| wallet.address(hrp).ok())
            .find(|address| !seen.insert(*address));
        let relay = self.link.relay_name().unwrap_or_else(|| "in use".into());
        let refusal = if u32::try_from(listed).ok() != Some(seats) {
            format!("lists {listed} validators in its forging order and the chain seats {seats}")
        } else if let Some(address) = twice {
            format!("names {} twice in its forging order", address.to_text(hrp))
        } else {
            return Ok(());
        };
        self.link.pass_over();
        Err(Failure::Other(format!(
            "the relay {relay} {refusal}: it is passed over and nothing is signed on its round"
        )))
    }

    /// The slot check, giving the wait before the next check.
    async fn check_slot(
        self: &Arc<Self>,
        attempts: &mut JoinSet<()>,
        shutdown: &ShutdownSignal,
    ) -> Duration {
        let checked = self.slot(attempts, shutdown).await;
        if let Err(Failure::Other(error)) = &checked {
            let error = error.clone();
            self.emit(ForgerEvent::Failed { error });
        }
        self.failed(&checked);
        checked.unwrap_or(Duration::from_millis(RETRY_MS))
    }

    async fn slot(
        self: &Arc<Self>,
        attempts: &mut JoinSet<()>,
        shutdown: &ShutdownSignal,
    ) -> Result<Duration, Failure> {
        let round = self.load_round().await?;
        if round.timestamp < 0 {
            return Ok(self.until_slot_end(&round));
        }
        let round = self.round_of_a_relay_that_allows_forging(round).await?;
        let current = self.scheduled(&round, 0)?;
        let Some(index) = self.ours(current) else {
            if self.ours(self.scheduled(&round, 1)?).is_some() {
                info!("A validator of this forger is due to forge next");
                self.link.sync_with_network().await?;
            }
            return Ok(self.until_slot_end(&round));
        };
        let slot = self
            .slot_of(&round)
            .ok_or_else(|| other("blockTime is unset"))?;
        {
            let mut state = self.state();
            if state.attempting == Some(slot) {
                return Ok(self.until_slot_end(&round));
            }
            state.attempting = Some(slot);
            state.error_count = 0;
        }
        if !self.delay.is_zero() {
            tokio::time::sleep(self.delay).await;
        }
        attempts.spawn(
            self.clone()
                .attempts(index, round.clone(), shutdown.clone()),
        );
        self.state().log_app_ready = true;
        Ok(self.until_slot_end(&round))
    }

    /// `round`, or, when the network state of the relay in use is due to be read and it does not
    /// allow forging, the round of the next relay the link takes after it is passed over (with
    /// more than one relay; [`Inner::network_check_due`]).
    async fn round_of_a_relay_that_allows_forging(
        &self,
        mut round: CurrentRound,
    ) -> Result<CurrentRound, Failure> {
        for _ in 0..self.link.relays() {
            // A round that contradicts itself is no own slot here: its relay is read all the same.
            let own = (self.scheduled(&round, 0)).is_ok_and(|who| self.ours(who).is_some());
            let Some(relay) = self.network_check_due(&round, own) else {
                break;
            };
            let height = round.last_block.height.saturating_add(1);
            let seats = u32::from(self.milestones.at(height).active_validators.unwrap_or(0));
            let deadline = self.deadline(RouteId::GetNetworkState, self.block_time(height)?);
            let state = self.link.get_network_state(false, deadline).await?;
            let allows = state.can_forge(seats)
                && matches!(
                    state.status,
                    NetworkStateStatus::Default | NetworkStateStatus::Test
                );
            let tell = {
                let mut checks = self.state();
                let told = (checks.network_checks.iter_mut()).find(|(name, ..)| *name == relay);
                told.is_some_and(|(.., told)| !std::mem::replace(told, !allows) && !allows)
            };
            if tell {
                let relay = relay.unwrap_or_else(|| "in use".into());
                warning!(
                    "The relay {relay} is passed over: its network state does not allow forging (it is not synced, or its quorum is too small), and the forging order of a relay cut off from the network is not the network's"
                );
            }
            if allows {
                break;
            }
            self.link.pass_over();
            round = self.load_round().await?;
        }
        Ok(round)
    }

    /// The relay in use, when the slot check is to read its network state: with more than one
    /// relay, when the loop has come to it since the last check, when it did not allow forging at
    /// its last read, or when a round has passed since that read, and never within [`CHECK_GAP`]
    /// of it.
    /// In an own slot (`own`) the attempt reads the state itself: the check reads it there only
    /// when the relay did not allow forging at its last read.
    fn network_check_due(&self, round: &CurrentRound, own: bool) -> Option<Option<String>> {
        if self.link.relays() < 2 {
            return None;
        }
        let relay = self.link.relay_name();
        let params = self
            .milestones
            .at(round.last_block.height.saturating_add(1));
        let seats = u64::from(params.active_validators.unwrap_or(0));
        let round_time = seats.saturating_mul(u64::from(params.block_time.unwrap_or(0)));
        let round_time = Duration::from_secs(round_time);
        let now = tokio::time::Instant::now();
        let mut state = self.state();
        let refused = (state.network_checks.iter()).any(|(name, .., no)| *name == relay && *no);
        if own && !refused {
            return None;
        }
        let came = state.checked_relay.replace(relay.clone()) != Some(relay.clone());
        let checks = &mut state.network_checks;
        let Some(check) = checks.iter_mut().find(|(name, ..)| *name == relay) else {
            checks.push((relay.clone(), now, false));
            return Some(relay);
        };
        let since = now.saturating_duration_since(check.1);
        let due = since >= CHECK_GAP && (came || refused || since >= round_time);
        due.then(|| {
            check.1 = now;
            relay
        })
    }

    /// The slot the round is for, by the block time at the height of its block.
    fn slot_of(&self, round: &CurrentRound) -> Option<i64> {
        let height = round.last_block.height.saturating_add(1);
        let block_time = self.block_time(height).ok()?;
        Some(slots::slot_number(round.timestamp, block_time))
    }

    /// The attempts of a slot, the first one after the debug delay that the slot check waited. The
    /// task is the slot's: when it ends, for any reason, the slot may be taken up again.
    async fn attempts(
        self: Arc<Self>,
        index: usize,
        round: CurrentRound,
        shutdown: ShutdownSignal,
    ) {
        let slot = self.slot_of(&round);
        self.attempts_of(slot, index, round, shutdown).await;
        let mut state = self.state();
        if state.attempting == slot {
            state.attempting = None;
        }
    }

    async fn attempts_of(
        self: &Arc<Self>,
        slot: Option<i64>,
        index: usize,
        mut round: CurrentRound,
        mut shutdown: ShutdownSignal,
    ) {
        let mut first = true;
        loop {
            let Some(end) = self.attempt(index, first, &round, &mut shutdown).await else {
                return;
            };
            self.failed(&end);
            self.count_out_of_sync(&end);
            // Stopped: the slot has its block, or is another's. Superseded: the slot's block is on
            // a tip that is gone, and no other can be signed for it.
            if matches!(
                end,
                Ok(AttemptEnd::Stopped | AttemptEnd::Unsigned(SignFailure::Superseded { .. }))
            ) {
                return;
            }
            let pause = tokio::time::sleep(Duration::from_millis(ATTEMPT_PAUSE_MS));
            if shutdown.is_requested() || until(&mut shutdown, pause).await.is_none() {
                return;
            }
            let Some(reloaded) = until(&mut shutdown, self.load_round()).await else {
                return;
            };
            let reload_failed = self.failed(&reloaded);
            // A relay that refuses the round gets no further attempt on the one before it.
            if matches!(&reloaded, Err(Failure::Relay(error)) if error.is_version_refusal()) {
                return;
            }
            let errored = end.is_err() || reload_failed;
            let next = {
                let mut state = self.state();
                state.error_count = match errored {
                    true => state.error_count.saturating_add(1),
                    false => 0,
                };
                let height = round.last_block.height.saturating_add(1);
                let block_time = self.block_time(height).unwrap_or(1);
                let again = state.error_count < block_time.saturating_sub(1);
                again.then(|| state.round.clone())
            };
            let Some(next) = next else {
                return;
            };
            round = next.unwrap_or(round);
            // The slot is over once the relay's round is another's.
            if self.slot_of(&round) != slot {
                return;
            }
            first = false;
        }
    }

    /// Count the attempts that end out of sync, or on a relay that does not allow forging, in a
    /// row: after [`PASS_OVER_AFTER`] of them the relay is passed over for another that is ready,
    /// and the count starts again. A relay that does not allow forging is told once for each run.
    fn count_out_of_sync(&self, end: &Result<AttemptEnd, Failure>) {
        let gate = matches!(end, Ok(AttemptEnd::Gate));
        let pass = {
            let mut state = self.state();
            if gate && !std::mem::replace(&mut state.gate_told, true) {
                let relay = (self.link.relay_name()).unwrap_or_else(|| "in use".into());
                warning!(
                    "The relay {relay} does not allow forging now (it is not synced, or its quorum is too small): after two such attempts in a row another relay is taken if one is ready"
                );
            }
            match end {
                Ok(AttemptEnd::OutOfSync | AttemptEnd::Gate) => {
                    state.out_of_sync_ends = state.out_of_sync_ends.saturating_add(1);
                    let pass = state.out_of_sync_ends >= PASS_OVER_AFTER;
                    if pass {
                        state.out_of_sync_ends = 0;
                    }
                    pass
                }
                _ => {
                    (state.out_of_sync_ends, state.gate_told) = (0, false);
                    false
                }
            }
        };
        if pass {
            self.link.pass_over();
        }
    }

    /// One attempt to its end, its post never cut short: `None` when the shutdown stopped it.
    async fn attempt(
        self: &Arc<Self>,
        index: usize,
        first: bool,
        round: &CurrentRound,
        shutdown: &mut ShutdownSignal,
    ) -> Option<Result<AttemptEnd, Failure>> {
        if !self.delay.is_zero() && !first {
            until(shutdown, tokio::time::sleep(self.delay)).await?;
        }
        let ready = until(shutdown, self.prepare(index, first, round)).await?;
        Some(match ready {
            Ok(Ok(ready)) => self.forge(index, round, ready).await,
            Ok(Err(end)) => Ok(end),
            Err(failure) => Err(failure),
        })
    }

    /// The checks of an attempt, on the relay's answers: a block's inputs, or how the attempt
    /// ended.
    async fn prepare(
        &self,
        index: usize,
        first: bool,
        round: &CurrentRound,
    ) -> Result<Result<Ready, AttemptEnd>, Failure> {
        let validator = self
            .validators
            .get(index)
            .ok_or_else(|| other("no such validator"))?;
        // The validator is still the slot's forger on this round.
        if self.scheduled(round, 0)?.address(self.scope.chain.hrp).ok() != Some(validator.address) {
            return Ok(Err(AttemptEnd::Stopped));
        }
        let tip = round.last_block.height;
        let height = tip
            .checked_add(1)
            .ok_or_else(|| other("no block can follow the tip"))?;
        let params = self.milestones.at(height);
        let block_time = self.block_time(height)?;
        let slot = slots::slot_number(round.timestamp, block_time);
        // The relay's height is bound by this forger's own clock before anything is signed on it.
        let ceiling = self.ceiling();
        if let Err(above) =
            AboveClock::check("the height of the block after its tip", height, ceiling)
        {
            return Ok(Err(self.will_not_sign(slot, above.into())));
        }
        let seats = u32::from(params.active_validators.unwrap_or(0));
        let state = (self.link)
            .get_network_state(first, self.deadline(RouteId::GetNetworkState, block_time))
            .await?;
        let node_height = (state.node_height)
            .ok_or_else(|| other("the relay's network state names no height"))?;
        if node_height != tip {
            if !std::mem::replace(&mut self.state().out_of_sync, true) {
                warning!(
                    "The NetworkState height ({node_height}) and round height ({tip}) are out of sync. This indicates delayed blocks on the network"
                );
            }
            return Ok(Err(AttemptEnd::OutOfSync));
        }
        self.state().out_of_sync = false;
        // The slot has its block (this forger's, taken by the relay, or another's): nothing more
        // is forged for it.
        if state.last_slot_number.is_some_and(|last| last >= slot) {
            return Ok(Err(AttemptEnd::Stopped));
        }
        let synced = matches!(
            state.status,
            NetworkStateStatus::Default | NetworkStateStatus::Test
        );
        if !synced || !state.can_forge(seats) {
            if !synced
                && let Records::ByValidator {
                    records,
                    first_start,
                } = &self.records
                && first_start.never_signed.covers(&validator.address)
                && records
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .get(&validator.address)
                    .is_none()
            {
                let address = validator.address.to_text(self.scope.chain.hrp);
                warning!(
                    "Validator {address} skips slot {slot}: the relay does not report itself synced ({:?}); --never-signed requires a synced relay for the first signature",
                    state.status
                );
            } else {
                debug!("The relay's quorum does not allow forging");
            }
            return Ok(Err(AttemptEnd::Gate));
        }
        // The round of the block is the one its height gives (by slot, the one its slot gives); a
        // relay that reports another has not caught up with its own tip, and the key for the wrong
        // round would not verify.
        let (number, early_rules) = match self.scheme {
            RoundScheme::ByHeight => {
                let Some(number) =
                    round_of(height, seats).filter(|number| u64::from(*number) == round.current)
                else {
                    return Err(other(
                        "the relay's round number is not the round of the block's height",
                    ));
                };
                let rules = BlockRules::from_params(params)?;
                (number, Some((rules, params.lifts_finality_fields())))
            }
            RoundScheme::BySlot { .. } => (self.number_by_slot(round, slot)?, None),
        };
        let previous_block: [u8; 32] = state
            .last_block_id
            .as_deref()
            .and_then(|text| hex::decode_array(text).ok())
            .ok_or_else(|| other("the relay's network state names no tip id"))?;
        // The round and the network state are two answers: they must describe one tip.
        match tip_id_of(round) {
            Some(tip_id) if tip_id == previous_block => {}
            Some(_) => return Ok(Err(AttemptEnd::OutOfSync)),
            None => {
                warning!(
                    "The relay's round names no id for its last block, so its two answers cannot be matched"
                );
                return Ok(Err(AttemptEnd::OutOfSync));
            }
        }
        // By slot the entry in force for the block's round is read once the two answers are known to
        // describe one tip: it may need blocks of the chain.
        // Whether the finality fields are lifted for the block is read from the same entry.
        let (rules, lifted) = match early_rules {
            Some(early) => early,
            None => {
                match self
                    .entry_by_slot(round, number, previous_block, block_time)
                    .await?
                {
                    Ok(params) => (
                        BlockRules::from_params(params)?,
                        params.lifts_finality_fields(),
                    ),
                    Err(end) => return Ok(Err(end)),
                }
            }
        };
        // From the lift the header carries the set hash of the round's seated set and keys.
        let seats = match (lifted, self.seats(round)) {
            (false, _) => None,
            (true, Some(seats)) => Some(seats),
            (true, None) => return Ok(Err(self.will_not_sign(slot, SignFailure::NoSetHash))),
        };
        // The finality release's record decides on what the chain shows of this validator.
        let inputs = match &self.records {
            // The record by key holds no previous forged or prevoted height to fill the fields.
            Records::ByKey(_) if lifted => {
                return Err(other(
                    "the finality fields are lifted and this forger signs under the record by key",
                ));
            }
            Records::ByKey(_) => ChainInputs::default(),
            Records::ByValidator {
                records,
                first_start,
            } => {
                let at = (tip, previous_block, block_time);
                let mut inputs =
                    match (self.chain_inputs(validator, at, lifted, (slot, ceiling))).await? {
                        Ok(inputs) => inputs,
                        Err(end) => return Ok(Err(end)),
                    };
                // Under the flag, a validator with no record gets one from the chain, on disk
                // before any block of it is made.
                if first_start.covers(&validator.address) {
                    let of = ((round, &state), number);
                    let rebuilt = (self.rebuild_missing(
                        records,
                        validator,
                        of,
                        (block_time, slot, lifted),
                        (ceiling, first_start.never_signed.covers(&validator.address)),
                        &mut inputs,
                    ))
                    .await?;
                    if let Some(end) = rebuilt {
                        return Ok(Err(end));
                    }
                }
                inputs
            }
        };
        // The set sequence is the finality view's, read with the other inputs at the same tip.
        let set_hash = seats.map_or([0; 32], |seats| self.set_hash(&seats, inputs.set_sequence));
        let cached = {
            let state = self.state();
            (state.offered_for == Some((slot, previous_block))).then(|| state.offered.clone())
        };
        let offered = match cached {
            Some(offered) => offered,
            None => {
                let fetched = (self.link)
                    .get_transactions(
                        self.deadline(RouteId::GetUnconfirmedTransactions, block_time),
                    )
                    .await?;
                let offered = Arc::new(fetched.map(|f| f.transactions).unwrap_or_default());
                let mut state = self.state();
                state.offered = offered.clone();
                state.offered_for = Some((slot, previous_block));
                offered
            }
        };
        let reward = Amount::parse(&round.reward)
            .map_err(|_| other("the round's reward is not an amount"))?
            .units();
        let timestamp = u32::try_from(round.timestamp)
            .map_err(|_| other("the round's timestamp is not a block timestamp"))?;
        let now = slots::epoch_time(self.clock.now_ms(), self.epoch_ms);
        let own_slot = slots::slot_number(now, block_time);
        if self.time_left(round.timestamp, block_time) < MINIMUM_MS || own_slot != slot {
            return Ok(Err(AttemptEnd::Late));
        }
        Ok(Ok(Ready {
            rules,
            facts: SlotFacts {
                height,
                timestamp,
                previous_block,
                producer: *validator.address.as_bytes(),
                reward,
                withheld: withheld_in(number, inputs.withheld_until_round),
            },
            slot,
            own_slot,
            block_time,
            round: number,
            offered,
            inputs,
            lifted,
            set_hash,
        }))
    }

    /// The round's seated set with the consensus key each seat holds for the round, as the round
    /// answer names them (`docs/finality.md` section 5): the same seats and keys the processor
    /// reads for the block's round (by slot, those its round start enacts when the block opens the
    /// round). `None` when a seat is named without its key.
    fn seats(&self, round: &CurrentRound) -> Option<Vec<(Address, KeyId)>> {
        let hrp = self.scope.chain.hrp;
        (round.validators.iter())
            .map(|wallet| {
                Some((
                    wallet.address(hrp).ok()?,
                    wallet.enacted_consensus_key_id().ok()??,
                ))
            })
            .collect()
    }

    /// The validator-set hash of `seats` with the set sequence `sequence` of the round, the one
    /// the relay's finality view gives: 0 on a chain that does not enforce finality, the count of
    /// gated changes on one that does.
    fn set_hash(&self, seats: &[(Address, KeyId)], sequence: u32) -> [u8; 32] {
        let chain = &self.scope.chain;
        validator_set_hash(chain.chain_id, &chain.genesis_hash, sequence, seats)
    }

    /// The refusal `failure` in `slot`, its kind logged once for each slot (also when the relay's
    /// answers change between the slot's attempts), as how the attempt ends.
    fn will_not_sign(&self, slot: i64, failure: SignFailure) -> AttemptEnd {
        self.refuse(slot, failure, None)
    }

    fn refuse(&self, slot: i64, refusal: SignFailure, advice: Option<String>) -> AttemptEnd {
        let kind = std::mem::discriminant(&refusal);
        {
            let mut state = self.state();
            let logged = &mut state.refusals_logged;
            if logged.0 != Some(slot) {
                *logged = (Some(slot), Vec::new());
            }
            if logged.1.contains(&kind) {
                return AttemptEnd::Unsigned(refusal);
            }
            logged.1.push(kind);
        }
        let failure = advice.unwrap_or_else(|| refusal.to_string());
        warning!("Validator will not sign: {failure}");
        AttemptEnd::Unsigned(refusal)
    }

    /// The round of `slot` under rounds by slot (the kernel's one slot-to-round function, with the
    /// round length of the first milestone entry); `None` by height, before the origin and for a
    /// slot that is not a block's.
    fn round_of_slot(&self, slot: i64) -> Option<u32> {
        let slot = u32::try_from(slot).ok()?;
        self.scheme.round_of_slot(slot, self.milestones.seats())
    }

    /// Under rounds by slot: the round of the block in `slot`, which must be the relay's
    /// (`round.current`: the state's own round, or the later one the block opens). The key and the
    /// schedules are read for it, whatever the block's height.
    fn number_by_slot(&self, round: &CurrentRound, slot: i64) -> Result<u32, Failure> {
        (self.round_of_slot(slot))
            .filter(|number| u64::from(*number) == round.current)
            .ok_or_else(|| other("the relay's round number is not the round of the block's slot"))
    }

    /// Under rounds by slot: the milestone values in force for the block of round `number` after
    /// the tip `tip_id` of `round`, those of the last entry at or below the height that opened the
    /// round ([`entry_of_round`]; `docs/finality.md` section 3.3). The height is the block's own
    /// when it opens the round, which the round answer shows (its round is past the tip's). Else
    /// the answer's round number, tip height and tip slot bound it ([`opener_bounds`]); where one
    /// entry is in force at both bounds that is the entry, and where an entry begins between them
    /// the chain settles it ([`Inner::opener_between`]). `Err` is how the attempt ends instead.
    async fn entry_by_slot(
        &self,
        round: &CurrentRound,
        number: u32,
        tip_id: [u8; 32],
        block_time: u64,
    ) -> Result<Result<&Params, AttemptEnd>, Failure> {
        let tip = round.last_block.height;
        let height = tip
            .checked_add(1)
            .ok_or_else(|| other("no block can follow the tip"))?;
        let tip_slot = (round.last_block.fields.get("timestamp"))
            .and_then(Value::as_i64)
            .map(|timestamp| slots::slot_number(timestamp, block_time))
            .ok_or_else(|| other("the relay's round names no timestamp for its last block"))?;
        let tip_round = (self.round_of_slot(tip_slot))
            .ok_or_else(|| other("the slot of the relay's last block is not in a round"))?;
        // The block opens its round: the entry is that of its own height.
        if number > tip_round {
            return Ok(Ok(entry_of_round(&self.milestones, height)));
        }
        if number < tip_round {
            return Err(other(
                "the relay's round number is before the round of its last block",
            ));
        }
        // The block belongs to the round the tip is in. The first round is opened by the genesis
        // block.
        let origin = (self.scheme.origin()).ok_or_else(|| other("the chain is not by slot"))?;
        if number == origin.round {
            return Ok(Ok(entry_of_round(&self.milestones, 1)));
        }
        let first_slot = (self
            .scheme
            .first_slot_of_round(number, self.milestones.seats()))
        .ok_or_else(|| other("the round has no first slot"))?;
        let tip_slot = u32::try_from(tip_slot).map_err(|_| other("the last block has no slot"))?;
        let (lowest, highest) = opener_bounds(tip, tip_slot, first_slot)
            .ok_or_else(|| other("the relay's last block is in a slot before its round"))?;
        let early = entry_of_round(&self.milestones, lowest);
        let late = entry_of_round(&self.milestones, highest);
        if early.height() == late.height() {
            return Ok(Ok(late));
        }
        let cached = (self.state().opener)
            .filter(|(held, id, _)| *held == number && *id == tip_id)
            .map(|(_, _, opened)| opened);
        let opened = match cached {
            Some(opened) => opened,
            None => {
                let found = self
                    .opener_between(number, tip_id, (lowest, highest), block_time)
                    .await?;
                let Some(opened) = found else {
                    return Ok(Err(AttemptEnd::OutOfSync));
                };
                self.state().opener = Some((number, tip_id, opened));
                opened
            }
        };
        Ok(Ok(entry_of_round(&self.milestones, opened)))
    }

    /// The height at which the round `number` was opened, between the heights `(low, high)`, the
    /// highest of which is the tip `tip_id` and is in the round: the first height whose block is
    /// in the round, found by reading blocks at the middle heights from the relay (`getBlocks`; a
    /// round's blocks are in order). The tip is read first and again at the end: a relay whose chain
    /// is not the tip the round named (`None`) is out of sync. A relay that does not serve a block leaves the
    /// slot unforged.
    async fn opener_between(
        &self,
        number: u32,
        tip_id: [u8; 32],
        (mut low, mut high): (u32, u32),
        block_time: u64,
    ) -> Result<Option<u32>, Failure> {
        let tip_height = high;
        let (_, id) = self.block_at(tip_height, block_time).await?;
        if id != tip_id {
            return Ok(None);
        }
        while low < high {
            let middle = low.saturating_add(high.saturating_sub(low) / 2);
            let (timestamp, _) = self.block_at(middle, block_time).await?;
            let slot = slots::slot_number(i64::from(timestamp), block_time);
            match self.round_of_slot(slot) == Some(number) {
                true => high = middle,
                false => low = middle.saturating_add(1),
            }
        }
        // The reads were of one chain: the tip is still the one the round named.
        let (_, again) = self.block_at(tip_height, block_time).await?;
        Ok((again == tip_id).then_some(low))
    }

    /// The timestamp and the id of the block at `height` on the relay's chain.
    async fn block_at(&self, height: u32, block_time: u64) -> Result<(u32, [u8; 32]), Failure> {
        let bytes = (self.link)
            .get_block(height, self.deadline(RouteId::GetBlocks, block_time))
            .await?
            .ok_or_else(|| other("the relay has no block below its tip"))?;
        // The head is enough (height, timestamp, id), and it reads with the finality fields on:
        // a block that carries them must read as well as one that does not.
        let head = decode_block_head(first_start::signed_header(&bytes), |_, _| true, true)
            .map_err(|error| Failure::Other(format!("a block cannot be read: {}", error.code())))?;
        if head.header.height != height {
            return Err(other("the relay answered another block than the one asked"));
        }
        Ok((head.header.timestamp, *head.id.as_bytes()))
    }

    /// Under `--first-start-without-record`: when `validator` has no record, read the chain
    /// ([`read_chain_at`], the pass of the confirmation command, from the round and the network
    /// state the attempt has read), rebuild the record from the
    /// validator's latest block ([`first_start::rebuilt_record`]), say what the flag risks and
    /// write the record. Nothing is signed here: the signature comes after, in the same attempt,
    /// and reads the record from the store. `Some` is how the attempt ends instead: out of sync
    /// while the relay is not synced or its tip moves, unsigned when the validator has no block on
    /// the chain, or from the lift when the relay gives no finality view.
    async fn rebuild_missing(
        &self,
        records: &Mutex<ValidatorRecords>,
        validator: &ForgeValidator,
        (read, number): ((&CurrentRound, &NetworkState), u32),
        (block_time, slot, lifted): (u64, i64, bool),
        (ceiling, never_signed): (Option<u32>, bool),
        inputs: &mut ChainInputs,
    ) -> Result<Option<AttemptEnd>, Failure> {
        let locked = || records.lock().unwrap_or_else(PoisonError::into_inner);
        if locked().get(&validator.address).is_some() {
            return Ok(None);
        }
        let key = match self.key_in_force(validator, read.0, number)? {
            Ok(key) => key,
            Err(refusal) => return Ok(Some(self.will_not_sign(slot, refusal))),
        };
        let within = |route| self.deadline(route, block_time);
        let read = match read_chain_at(
            &*self.link,
            &validator.address,
            true,
            lifted,
            ceiling,
            within,
            Some(read),
        )
        .await
        {
            Ok(read) => read,
            Err(ReadError::NoView) => {
                return Ok(Some(self.will_not_sign(slot, SignFailure::NoView)));
            }
            Err(error) if error.is_waiting() => return Ok(Some(AttemptEnd::OutOfSync)),
            Err(ReadError::AboveClock(above)) => {
                return Ok(Some(self.will_not_sign(slot, above.into())));
            }
            Err(ReadError::Relay(error)) => return Err(Failure::Relay(error)),
            Err(error) => return Err(Failure::Other(error.to_string())),
        };
        // The pass starts from this attempt's own round and network state, so it describes the
        // tip the attempt was made on, and a tip that moved ends it ([`ReadError::TipMoved`]).
        // A validator the operator says has never signed on this chain, that has no block on the
        // relay's chain and no record file of any layout, starts without a rebuilt record. Its
        // record is written by its first signature, before the block leaves the forger. Only the
        // operator's statement starts a validator with no block: the relay's "no block" does not,
        // since a relay that lies about it would have the forger sign with a previous height of 0.
        // A validator that was named and has a block on the chain is refused: the statement is
        // contradicted.
        let earlier_layout = locked().earlier_layout_present();
        if never_signed && read.facts.own_latest != 0 {
            let refusal = FirstStartRefusal::NotNeverSigned {
                height: read.facts.own_latest,
            };
            first_start::say_refused(&refusal);
            return Ok(Some(AttemptEnd::Unsigned(refusal.into())));
        }
        if never_signed && first_start::fresh_start(read.facts.own_latest, earlier_layout) {
            first_start::warn_fresh_start(&validator.address.to_text(self.scope.chain.hrp));
            inputs.fresh_start = true;
            return Ok(None);
        }
        // The block is the relay's word: its witness must verify under a key this forger holds for
        // the validator before a record is rebuilt from it (never under a key the relay names).
        let block = read.block.as_deref().unwrap_or_default();
        let held: Vec<_> = validator
            .keys
            .iter()
            .map(|k| k.signer.public_key())
            .collect();
        let rebuilt = if heartwood_crypto::managers::config::SEALING_HEIGHT.is_some() {
            first_start::authenticated_bound(
                &self.scope,
                &validator.address,
                read.facts.own_latest,
                block,
                block_time,
                &held,
            )
        } else {
            first_start::rebuilt_record(
                &self.scope.chain,
                &validator.address,
                key.key_id(),
                read.facts.own_latest,
                block,
                block_time,
            )
            .and_then(|record| {
                first_start::witness_is_held(&self.scope, block, read.facts.own_latest, &held)?;
                Ok(record)
            })
        };
        match rebuilt {
            Ok(record) => {
                let name = validator.address.to_text(self.scope.chain.hrp);
                first_start::warn_before_writing(&name, earlier_layout);
                locked()
                    .record(record)
                    .map_err(|error| Failure::Other(error.to_string()))?;
                Ok(None)
            }
            Err(refusal) => {
                first_start::say_refused(&refusal);
                Ok(Some(AttemptEnd::Unsigned(refusal.into())))
            }
        }
    }

    /// The consensus key the relay names as in force for the scheduled producer of `round`.
    fn enacted_key(&self, round: &CurrentRound) -> Result<Option<KeyId>, Failure> {
        self.scheduled(round, 0)?
            .enacted_consensus_key_id()
            .map_err(|error| Failure::Other(error.to_string()))
    }

    /// The consensus key of `validator` in force in the round `number` of `round`, as the signing
    /// path picks it.
    fn key_in_force<'v>(
        &self,
        validator: &'v ForgeValidator,
        round: &CurrentRound,
        number: u32,
    ) -> Result<Result<&'v ValidatorKey, SignFailure>, Failure> {
        let enacted = self.enacted_key(round)?;
        Ok(pick_key(validator, number, enacted))
    }

    /// What the relay shows of `validator` at the tip `tip` (with the id `tip_id`): its latest block
    /// on the relay's chain and the expected `MHP` of the relay's finality view (`getFinalityView`,
    /// asked for the validator). Before the lift a relay that gives no view leaves the record's
    /// prevoted height standing; from the lift no view is a refusal (`docs/finality.md` section 12,
    /// release at an activation). A view of another tip than the round's is a refusal, and a view
    /// whose latest block of the validator is not the other answer's ends the attempt out of sync.
    /// The answers are separate calls, and the latest-block answer does not say which tip it is
    /// for: the relay's round is read again after them ([`tip_unmoved`]: the attempt reads the
    /// network state once, and the round costs the relay no ping), and the attempt ends out of sync
    /// when the tip is not the one the answers were asked at (a reorganisation, or a failover to
    /// another relay, between the calls).
    async fn chain_inputs(
        &self,
        validator: &ForgeValidator,
        (tip, tip_id, block_time): (u32, [u8; 32], u64),
        lifted: bool,
        (slot, ceiling): (i64, Option<u32>),
    ) -> Result<Result<ChainInputs, AttemptEnd>, Failure> {
        let own_latest = (self.link)
            .get_own_latest(
                &validator.address,
                self.deadline(RouteId::GetOwnLatest, block_time),
            )
            .await?;
        let what = "the validator's latest block height";
        if let Err(above) = AboveClock::check(what, own_latest, ceiling) {
            return Ok(Err(self.will_not_sign(slot, above.into())));
        }
        let asked = [validator.address];
        let deadline = self.deadline(RouteId::GetFinalityView, block_time);
        let view = match self.link.finality_view(&asked, deadline).await {
            Ok(view) => Some(view),
            Err(_) if !lifted => None,
            Err(_) => return Ok(Err(self.will_not_sign(slot, SignFailure::NoView))),
        };
        if let Some(view) = &view {
            if (view.tip_height(), *view.tip_id().as_bytes()) != (tip, tip_id) {
                let view_tip = view.tip_height();
                let refused = SignFailure::ViewForAnotherTip { view_tip, tip };
                return Ok(Err(self.will_not_sign(slot, refused)));
            }
            if view.own_latest_of(&validator.address) != Some(own_latest) {
                return Ok(Err(AttemptEnd::OutOfSync));
            }
        }
        if !tip_unmoved(&*self.link, tip, tip_id).await? {
            return Ok(Err(AttemptEnd::OutOfSync));
        }
        Ok(Ok(ChainInputs {
            own_latest,
            view_mhp: view
                .as_ref()
                .map(|view| view.expected_max_height_prevoted()),
            withheld_until_round: (view.as_ref())
                .and_then(|view| view.withheld_until_round_of(&validator.address))
                .unwrap_or(0),
            set_sequence: view.map_or(0, |view| view.set_sequence()),
            fresh_start: false,
        }))
    }

    /// Sign the block of `ready` and post it.
    async fn forge(
        self: &Arc<Self>,
        index: usize,
        round: &CurrentRound,
        ready: Ready,
    ) -> Result<AttemptEnd, Failure> {
        let validator = self
            .validators
            .get(index)
            .ok_or_else(|| other("no such validator"))?;
        let enacted = self.enacted_key(round)?;
        // The signature and the record's write and syncs (20 to 100 ms for a large block) run off
        // the runtime's thread, so the attester's poll and the sessions' heartbeats go on; the
        // step is the same one, and a panic in it errs. The write is not cut short if this task
        // is dropped.
        let (inner, owned) = (Arc::clone(self), validator.clone());
        let signing = tokio::task::spawn_blocking(move || {
            let outcome = inner.sign_or_resend(&owned, ready.round, enacted, &ready);
            (outcome, ready)
        });
        let (outcome, ready) = signing
            .await
            .map_err(|error| Failure::Other(error.to_string()))?;
        let outcome = match outcome {
            Ok(outcome) => outcome,
            Err(failure) if failure.is_refusal() => {
                let tip = matches!(failure,
                    SignFailure::Restart(RestartRefusal::Missing { earlier_layout })
                        if first_start::fresh_start(ready.inputs.own_latest, earlier_layout)
                )
                .then(|| {
                    first_start::first_block_tip(&validator.address.to_text(self.scope.chain.hrp))
                });
                return Ok(self.refuse(ready.slot, failure, tip));
            }
            Err(failure) => return Err(Failure::Other(failure.to_string())),
        };
        let signed = outcome.signed();
        let (id, height) = (signed.id, signed.height);
        // A block recorded for the slot on another parent than the relay's tip is not posted: the
        // slot cannot be signed again, and the chain would refuse it.
        let (timestamp, reward) = match &outcome {
            SignedOutcome::New(_) => (ready.facts.timestamp, ready.facts.reward),
            SignedOutcome::Resent(_) => {
                // A block recorded from the lift carries the finality fields.
                let head = (decode_block_head(&signed.bytes, |_, _| true, ready.lifted)).map_err(
                    |error| {
                        Failure::Other(format!(
                            "the recorded block cannot be read: {}",
                            error.code()
                        ))
                    },
                )?;
                let header = head.header;
                if header.height != ready.facts.height
                    || header.previous_block != ready.facts.previous_block
                {
                    let failure = SignFailure::Superseded {
                        height: header.height,
                    };
                    warning!("Validator will not send its block: {failure}");
                    return Ok(AttemptEnd::Unsigned(failure));
                }
                (header.timestamp, header.reward)
            }
        };
        let name = validator.address.to_text(self.scope.chain.hrp);
        match &outcome {
            SignedOutcome::New(_) => {
                info!(
                    "Validator {name} forged a new block {} at height {height}",
                    hex::encode(id.as_bytes())
                );
            }
            SignedOutcome::Resent(_) => {
                info!(
                    "Validator {name} sends block {} at height {height} again",
                    hex::encode(id.as_bytes())
                );
            }
        }
        let deadline = self.deadline(RouteId::PostBlock, ready.block_time);
        self.link.broadcast_block(&signed.bytes, deadline).await;
        #[cfg(feature = "malicious")]
        if matches!(outcome, SignedOutcome::New(_)) {
            let bytes = &signed.bytes;
            self.misbehave(validator, enacted, &ready, bytes, deadline)
                .await;
        }
        self.emit(ForgerEvent::BlockForged {
            header: json!({
                "id": hex::encode(id.as_bytes()),
                "height": height,
                "timestamp": timestamp,
                "reward": reward.to_string(),
            }),
        });
        Ok(match outcome {
            SignedOutcome::New(_) => AttemptEnd::Forged { id, height },
            SignedOutcome::Resent(_) => AttemptEnd::Resent { id, height },
        })
    }

    /// The key for the round, the record's decision for it, and the block: signed and recorded
    /// before it is returned, or the block recorded for the slot before.
    fn sign_or_resend(
        &self,
        validator: &ForgeValidator,
        round: u32,
        enacted: Option<KeyId>,
        ready: &Ready,
    ) -> Result<SignedOutcome, SignFailure> {
        let key = pick_key(validator, round, enacted)?;
        let key_id = key.key_id();
        let record = match &self.records {
            Records::ByValidator { records, .. } => {
                return self.sign_by_validator(records, validator, key, ready);
            }
            Records::ByKey(record) => record,
        };
        let mut record = record.lock().unwrap_or_else(PoisonError::into_inner);
        let decision = record.decide(&key_id, ready.slot, ready.own_slot);
        if let Some(signed) = gate(decision, ready)? {
            return Ok(SignedOutcome::Resent(signed));
        }
        if let Some(recorded_slot) = record
            .validator_through(&validator.address, &key_id)
            .filter(|recorded| *recorded >= ready.slot)
        {
            return Err(SignFailure::OtherKey { recorded_slot });
        }
        let unsigned = assemble_offered(ready)?;
        let block = self.sign(&key.signer, &unsigned)?;
        let signed = Signed {
            height: ready.facts.height,
            slot: ready.slot,
            id: block.id,
            bytes: block.bytes,
        };
        record.record_for(Some(&validator.address), &key_id, signed.clone())?;
        Ok(SignedOutcome::New(signed))
    }

    /// The block of `ready` signed under the record of the validator, or the one recorded for the
    /// slot: in this order, the restart rule (a missing record, or one older than the chain,
    /// refuses), the slot's decision (a slot below the recorded one is refused, the recorded one
    /// is sent again), the check of the relay's view, the live previous forged height and the
    /// skip, then the signature and the record of the triple before the block is returned. A
    /// failed write refuses the slot.
    fn sign_by_validator(
        &self,
        records: &Mutex<ValidatorRecords>,
        validator: &ForgeValidator,
        key: &ValidatorKey,
        ready: &Ready,
    ) -> Result<SignedOutcome, SignFailure> {
        let mut records = records.lock().unwrap_or_else(PoisonError::into_inner);
        let inputs = ready.inputs;
        // A height above the record's bound that this process was shown stays shown: a refusal
        // of the restart rule holds until the operator confirms the record, whichever relay
        // answers the next attempt.
        let own_latest = inputs
            .own_latest
            .max(records.seen_above(&validator.address));
        // A first start under the flag (see `first_start::fresh_start`): no record, no block on the
        // chain, no earlier-layout file. Every condition is read again here.
        let fresh = inputs.fresh_start
            && records.get(&validator.address).is_none()
            && first_start::fresh_start(own_latest, records.earlier_layout_present());
        let verdict = match fresh {
            true => Ok(()),
            false => restart::restart_check(
                records.get(&validator.address),
                own_latest,
                records.earlier_layout_present(),
            ),
        };
        if let Err(refusal) = verdict {
            if let RestartRefusal::BelowChain { bound, own_latest } = refusal
                && records.note_above(&validator.address, own_latest)
            {
                let relay = self.link.relay_name().map_or_else(
                    || "the relay".to_owned(),
                    |name| format!("the relay {name}"),
                );
                let address = validator.address.to_text(self.scope.chain.hrp);
                warning!(
                    "Validator {address}: {relay} showed its latest block at height {own_latest}, above the signing record's height bound {bound}. A lower answer from any relay does not lift the refusal: this forger signs nothing for the validator until it is restarted with its record confirmed"
                );
            }
            return Err(refusal.into());
        }
        let held = records.get(&validator.address);
        let decision = records.decide(&validator.address, ready.slot, ready.own_slot);
        if let Some(signed) = gate(decision, ready)? {
            return Ok(SignedOutcome::Resent(signed));
        }
        let height = ready.facts.height;
        if let Some(record) = held {
            restart::check_rise(record, height, ready.own_slot)?;
        }
        // A relay that serves no view gives nothing to compare: the record's own prevoted height
        // stands, and nothing in the view can contradict it.
        let view = inputs.view_mhp;
        if let Some(view) = view.filter(|view| !restart::view_is_consistent(height, *view)) {
            return Err(SignFailure::ViewNotBelowHeight { view, height });
        }
        let kept = held.map_or(0, |record| record.max_height_prevoted);
        let decided = restart::forge_decision(held, own_latest, height, view.unwrap_or(kept))?;
        let mut unsigned = assemble_offered(ready)?;
        // From the lift the header carries the two heights and the set hash, and the check before
        // signing runs the contradiction predicate against the record (`docs/finality.md`
        // section 12). Before it the three are zero and no pair of headers is judged.
        if ready.lifted {
            let header = &mut unsigned.header;
            header.max_height_previously_forged = decided.prev;
            header.max_height_prevoted = decided.prevoted;
            header.validator_set_hash = ready.set_hash;
            let candidate = HeaderVotes {
                height,
                producer: validator.address,
                max_height_previously_forged: decided.prev,
                max_height_prevoted: decided.prevoted,
                block_id: unsigned.id()?,
            };
            if let Some(found) = restart::would_contradict(held, &candidate) {
                return Err(SignFailure::WouldContradict(found));
            }
        }
        let block = self.sign(&key.signer, &unsigned)?;
        let signed = Signed {
            height,
            slot: ready.slot,
            id: block.id,
            bytes: block.bytes,
        };
        // The record states the two heights: from the lift the header's own, before it a bound at
        // least as high as the header's zeros, which is the safe side of a bound. It is written
        // and synced before the block is returned.
        records.record(SigningRecordByValidator {
            chain_id: self.scope.chain.chain_id,
            genesis_hash: self.scope.chain.genesis_hash,
            validator: validator.address,
            key_id: key.key_id(),
            last: signed.clone(),
            max_height_previously_forged: decided.prev,
            max_height_prevoted: decided.prevoted,
            confirmed_at: None,
        })?;
        Ok(SignedOutcome::New(signed))
    }

    /// The block of `unsigned` with the signature of `signer` over its id, which must verify under
    /// the signer's own public key.
    fn sign(
        &self,
        signer: &Arc<dyn KeySigner>,
        unsigned: &UnsignedBlock,
    ) -> Result<ForgedBlock, SignFailure> {
        let id = unsigned.id()?;
        let message = self.scope.message(SigningTag::Block, id.as_bytes());
        let signature = signer.sign(&message)?;
        match verify_outcome(
            &POLICY,
            InputKind::ConsensusObject,
            &signer.public_key(),
            &message,
            &signature,
        ) {
            VerifyOutcome::Accepted => {}
            VerifyOutcome::Rejected => return Err(SignFailure::Witness),
            VerifyOutcome::Unavailable => return Err(SignFailure::VerifierUnavailable),
        }
        Ok(seal(unsigned, signature.as_bytes())?)
    }
}

/// The round of the block at `height` when a round is `seats` blocks by height: `⌊(height − 1) /
/// seats⌋ + 1` (`blocks.md`). The rule changes where rounds become slots (the finality milestone),
/// and this follows it.
fn round_of(height: u32, seats: u32) -> Option<u32> {
    height.checked_sub(1)?.checked_div(seats)?.checked_add(1)
}

/// The wallet of the validator scheduled for `slot` in the forging order `order`: the entry at
/// `slot mod seats`, by [`scheduled_index`]. `None` when the order is empty.
pub fn scheduled_producer(order: &[ValidatorWallet], slot: u64) -> Option<&ValidatorWallet> {
    order.get(scheduled_index(slot, order.len())?)
}

/// What the relay shows of the validator and of finality at the tip: the inputs of the finality
/// release's record rules. Zero where the service signs under the record by key.
#[derive(Debug, Clone, Copy, Default)]
struct ChainInputs {
    /// The height of the validator's latest block on the relay's current chain.
    own_latest: u32,
    /// The expected `MHP` of the relay's finality view; none where the relay serves no view.
    view_mhp: Option<u32>,
    /// The set sequence of the round of the block after the tip, from the same view; 0 where the
    /// relay serves no view (which is only before the lift, where the set hash is zero).
    set_sequence: u32,
    /// The validator's withheld bound from the same view ([`withheld_in`]); 0 where none is
    /// given.
    withheld_until_round: u32,
    /// Set by the first-start step ([`first_start::fresh_start`]): under the flag, the validator
    /// has no block on the chain and no record file of any layout, so the restart rule does not
    /// refuse its missing record. Its first signature writes the record, in the normal order.
    fresh_start: bool,
}

/// A block's inputs, checked for the slot of the round.
struct Ready {
    /// The round the block's height is in.
    round: u32,
    /// The slot's transactions, as the relay offered them.
    offered: Arc<Vec<Vec<u8>>>,
    rules: BlockRules,
    facts: SlotFacts,
    slot: i64,
    own_slot: i64,
    block_time: u64,
    inputs: ChainInputs,
    /// Whether the finality fields are lifted for the block (`finality.fieldsFrom` of the entry in
    /// force for its round).
    lifted: bool,
    /// The set hash the header carries: the round's from the lift, zero before it.
    set_hash: [u8; 32],
}

/// The record's decision for the slot of `ready`: the block to send again, `None` to sign a new
/// one, or the refusal.
fn gate(decision: Decision, ready: &Ready) -> Result<Option<Signed>, SignFailure> {
    match decision {
        Decision::OutOfWindow { own_slot } => Err(SignFailure::OutOfWindow {
            slot: ready.slot,
            own_slot,
        }),
        Decision::Refuse { recorded_slot } => Err(SignFailure::Refused {
            slot: ready.slot,
            recorded_slot,
        }),
        Decision::Resend(signed) => Ok(Some(signed)),
        Decision::SignNew => Ok(None),
    }
}

/// The unsigned block of the transactions the relay offered for `ready`, with the cut logged.
fn assemble_offered(ready: &Ready) -> Result<UnsignedBlock, SignFailure> {
    let chosen = choose(&ready.rules, &ready.offered);
    if let Some(cut) = chosen.cut {
        warning!("The offered transactions are cut: {cut:?}");
    }
    Ok(assemble_chosen(&ready.facts, &ready.rules, &chosen)?)
}

/// The key of `validator` that signs in `round`: the one the relay names as in force, when this
/// forger holds it and its schedule says it is active for the round. A relay that names none, or a
/// key this forger does not hold as active, signs nothing: a pending key is not in force before its
/// round, and the key it replaces is not after it.
fn pick_key(
    validator: &ForgeValidator,
    round: u32,
    enacted: Option<KeyId>,
) -> Result<&ValidatorKey, SignFailure> {
    let enacted = enacted.ok_or(SignFailure::NoKeyInForce { round })?;
    validator
        .keys
        .iter()
        .find(|key| key.key_id() == enacted && key.schedule.is_active(round))
        .ok_or(SignFailure::KeyMismatch { round })
}

/// The places of the validators that `seated` (one flag a validator) leaves without a seat and that
/// held one at the last round in `told`, or all of them at the first; `told` becomes `seated`.
fn newly_unseated(told: &mut Option<Vec<bool>>, seated: Vec<bool>) -> Vec<usize> {
    let was = told.replace(seated);
    let held = |index: usize| {
        was.as_ref()
            .is_none_or(|was| was.get(index) != Some(&false))
    };
    (told.iter().flatten().enumerate())
        .filter(|(index, seat)| !**seat && held(*index))
        .map(|(index, _)| index)
        .collect()
}

/// `future`, or `None` when the shutdown comes first.
async fn until<T>(signal: &mut ShutdownSignal, future: impl Future<Output = T>) -> Option<T> {
    tokio::select! {
        () = signal.requested() => None,
        value = future => Some(value),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `round_1_of_53` of the specification (`blocks.md`, The forging order): indices into the
    /// rank order, in forging order.
    const ROUND_1_OF_53: [u8; 53] = [
        8, 15, 41, 21, 36, 47, 40, 50, 38, 10, 35, 16, 20, 31, 4, 48, 1, 18, 34, 0, 25, 46, 42, 9,
        3, 22, 17, 13, 39, 28, 45, 33, 30, 6, 44, 7, 26, 51, 24, 43, 19, 37, 12, 29, 32, 49, 14, 2,
        23, 5, 11, 52, 27,
    ];

    fn seat(rank: u8) -> Address {
        let mut bytes = [0_u8; 32];
        bytes[0] = rank;
        Address::from_bytes(bytes)
    }

    fn wallet(rank: u8) -> ValidatorWallet {
        ValidatorWallet::of_validator(
            "00",
            &format!("seat{rank}"),
            &seat(rank),
            heartwood_primitives::Hrp::Tice,
            None,
        )
    }

    #[test]
    fn a_validator_without_a_seat_is_told_at_the_first_round_and_again_only_when_it_loses_one() {
        let mut seated = None;
        let none: Vec<usize> = Vec::new();
        assert_eq!(
            newly_unseated(&mut seated, vec![true, false, false]),
            [1, 2]
        );
        assert_eq!(newly_unseated(&mut seated, vec![true, false, false]), none);
        // The first loses its seat, the second gets one: only the loss is told.
        assert_eq!(newly_unseated(&mut seated, vec![false, true, false]), [0]);
        assert_eq!(newly_unseated(&mut seated, vec![false, true, false]), none);
        assert_eq!(newly_unseated(&mut seated, vec![true, false, false]), [1]);
    }

    #[test]
    fn the_producer_of_a_slot_is_the_specification_order_at_the_slot_modulo_the_seats() {
        let order: Vec<ValidatorWallet> = ROUND_1_OF_53.iter().map(|rank| wallet(*rank)).collect();
        for slot in 0..130_u64 {
            let expected = seat(ROUND_1_OF_53[usize::try_from(slot % 53).unwrap()]);
            let producer = scheduled_producer(&order, slot).expect("a seat");
            assert_eq!(
                producer.address(heartwood_primitives::Hrp::Tice).unwrap(),
                expected,
                "slot {slot}"
            );
        }
        // The last entry of the order and the wrap to the first.
        let at = |slot| scheduled_producer(&order, slot).unwrap().name.clone();
        assert_eq!(at(52), "seat27");
        assert_eq!(at(53), "seat8");
        assert!(scheduled_producer(&[], 7).is_none());
    }
}
