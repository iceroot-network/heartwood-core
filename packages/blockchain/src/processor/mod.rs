//! The block processor: the rows of `blocks.md` (Validity) in their order, from the bytes of a
//! block to the state machine.
//!
//! A block arrives as its wire bytes. The processor
//!
//! 0. decodes it: the header with its version checked against the list at the block's height and
//!    the finality fields zero until `finality.fieldsFrom` lifts them, the block witness, the
//!    framed body, and every transaction (`transactions.md`, stage 1);
//! 1. to 5. judges the header against the tip: the height, the parent, the slot above the parent's
//!    and the producer scheduled for the slot ([`heartwood_state::State::judge_header_in`], with
//!    the rules of the chain's rounds: by height or by slot, see [`crate::chain_state`]); once the
//!    finality fields are lifted, their rules 1 and 4 follow the producer ([`header_fields`]), and
//!    where finality is enforced (`finality.rulesFrom`) rules 2 and 3 follow them
//!    ([`finality_rules`]);
//! 6. checks the body against the header: the count, the payload length and the limits, the fee
//!    sum, the payload root and the witness root ([`body::check_body`]);
//! 7. verifies the block witness under the producer's consensus key in force for the block's
//!    round ([`heartwood_state::State::verify_block_witness_in`]; by slot a block that opens a
//!    round is verified against the key the round start enacts, so this runs before the apply);
//! 8. to 10. hands the decoded block to [`heartwood_state::State::apply_block_in`], which applies the
//!    transactions, recomputes the reward and the economic-results hash, and judges the supply
//!    counters; the node's own conservation check runs once more on the state afterwards
//!    ([`crate::apply::check_conservation`]).
//!
//! The first failing row names the refusal. The verdict is separate from the code: [`Verdict`] says
//! whom the refusal is held against (the block, the peer's body, nobody, or the node itself). A
//! refusal that compares the body with the header (a framing fault of row 0, a mismatch of row 6) is
//! a bad body only when the head passes: the header against rows 1 to 5 and the block witness
//! (row 7). Otherwise it is the block's, with the same code. The cheap checks come first: the
//! length conditions of the framing fault, then the header's own claims against the limits of
//! row 6 (`block.maxTransactions`, `block.maxPayload`: a header over a limit has no body that can
//! be valid, so the block is the one at fault), then rows 1 to 5. The witness is verified once,
//! last, and only for a block that passed all of these. The genesis block takes the other path
//! ([`crate::genesis`]).

pub mod body;
pub mod finality_rules;
pub mod header_fields;
mod twin;

pub use twin::{Signer, Twin};

use heartwood_crypto::blocks::{
    BLOCK_WITNESS_LEN, Block, BlockError, BlockHead, BlockHeader, BlockId, BlockWitness,
    GENESIS_HEIGHT, HEADER_V1_LEN, decode_block, decode_block_head, decode_header,
    validator_set_hash,
};
use heartwood_crypto::transactions::Transaction;
use heartwood_crypto::transactions::types::Operation;
use heartwood_crypto::{Milestones, Params};
use heartwood_database::StoredBlock;
use heartwood_state::block_witness::WitnessVerdict;
use heartwood_state::errors::ApplyError;
use heartwood_state::finality::recovery::Crossing;
use heartwood_state::machine::{Applied, BlockInput};
use heartwood_state::slot_rounds::{RoundRules, slot_of};
use heartwood_state::{ApplyContext, OpeningPlans, Refusal, State, StateError};
use heartwood_transactions::Handlers;
use heartwood_transactions::pool_query::tx_rules;
use thiserror::Error;

use crate::apply::{ApplyStop, ConservationStop, check_conservation, stop_of};
use crate::chain_state::{check_round_opening, params_for_next, round_rules};
use crate::commit::stored_block;
use crate::rules::ChainRules;
use body::{BodyLimits, BodyRefusal, check_body, decode_transactions};

/// The refusal code of a block whose witness does not verify under the producer's consensus key
/// that the state holds (row 7).
pub const BAD_BLOCK_SIGNATURE: &str = "bad_block_signature";

/// What the processor judges a block with: the rules of the block's height.
#[derive(Clone, Copy)]
pub struct ProcessContext<'a> {
    /// The block's expected height (the tip's plus one), the milestone merged at that height, the
    /// signing scope and the verification policy.
    pub apply: ApplyContext<'a>,
    /// The milestones, for the list of header versions at the height a header names.
    pub milestones: &'a Milestones,
    /// The clock reading, in seconds since the network epoch, for the not-ahead-of-the-clock rule.
    pub now: u32,
    /// The chain the block extends, below it, which header rule 3 reads on a network that
    /// enforces finality ([`finality_rules::ChainReader`]). Without it such a network's blocks
    /// are not judged: the processor answers the node's error.
    pub chain: Option<finality_rules::ChainReader<'a>>,
    /// How far ahead of the clock, in seconds, the slot of a block may start for the node to hold
    /// it ([`crate::QueueLimits::held_ahead`]): a block whose slot has not started and starts no
    /// further ahead is judged for its place among the held blocks
    /// ([`ProcessError::Later`]'s `judged`). `None` (a context that holds no block): no such
    /// judgement, and `judged` is false.
    pub held_ahead: Option<u32>,
}

impl<'a> ProcessContext<'a> {
    /// The context for the block at `height` (above 1) under `rules`, with the clock at `now`.
    pub fn new(rules: &'a impl ChainRules, height: u32, now: u32) -> ProcessContext<'a> {
        ProcessContext {
            apply: rules.block_context(height),
            milestones: rules.milestones(),
            now,
            chain: None,
            held_ahead: None,
        }
    }

    /// This context for a node that holds a block whose slot starts at most `held_ahead`
    /// seconds ahead of the clock.
    #[must_use]
    pub fn with_held_ahead(self, held_ahead: u32) -> ProcessContext<'a> {
        ProcessContext {
            held_ahead: Some(held_ahead),
            ..self
        }
    }

    /// This context with `chain`, the chain the block extends, for header rule 3.
    #[must_use]
    pub fn with_chain(self, chain: finality_rules::ChainReader<'a>) -> ProcessContext<'a> {
        ProcessContext {
            chain: Some(chain),
            ..self
        }
    }
}

impl std::fmt::Debug for ProcessContext<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProcessContext")
            .field("height", &self.apply.height)
            .field("now", &self.now)
            .finish()
    }
}

/// A block the node was handed: its wire bytes, whole.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IncomingBlock {
    /// The block's bytes (`blocks.md`): header, block witness and body.
    pub bytes: Vec<u8>,
}

/// What processing a block did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Processed {
    /// The block's id.
    pub id: BlockId,
    /// What the state found and changed.
    pub applied: Applied,
    /// The block as the store keeps it, for the commit.
    pub block: StoredBlock,
}

/// Whom a refusal is held against, and what the node does about it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    /// The block is invalid: its id is refused and the peer that sent it is scored.
    InvalidBlock,
    /// The body does not belong to the header: drop it and fetch the block from another peer.
    /// The block id stays valid. The sender is scored only once the node holds a body that matches
    /// the same header (`blocks.md`, after the roots): the sink hears of that through
    /// [`crate::sink::BlockSink::matched`]. Also the verdict of a bad object
    /// ([`ProcessError::BadObject`]).
    BadBody,
    /// The block's slot has not started by this node's clock: keep the block and judge it again
    /// when the slot starts. Nothing is held against the block or its sender.
    Later,
    /// This node could not judge (its signature verifier is unavailable): nothing is held against
    /// the block or its sender.
    NotJudged,
    /// The node stops (conservation, or a broken invariant): nothing is committed.
    Stop,
    /// The block lies at the height of the persisted finality anchor of a node still below it, and
    /// is not the anchored block: it is not applied. A conflict with local finality is no fault:
    /// nothing is held against the block, and its sender has no score and no offence; a relay
    /// hands the sender to the finality conflict sanction.
    ConflictsWithFinality,
    /// The node holds for an activation its software does not know and the finality supermajority
    /// of the seats announce ([`crate::activation_hold`]): the block, at or above the activation's
    /// height, is not applied. No fault: nothing is held against the block or its sender, and the
    /// node takes the same block once it runs software that knows the activation.
    HeldForActivation,
}

/// Why a block was not processed.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ProcessError {
    /// A rule that needs no state refused the block: the code of `blocks.md` (a decoding
    /// refusal, a limit, the block signature; the mismatches between header and body are
    /// [`ProcessError::BadBody`]). A code written here as a literal is a code of the posted-block
    /// offence table of the node: make it a named constant, like [`BAD_BLOCK_SIGNATURE`], so that
    /// the table's completeness test reads it.
    #[error("{0}")]
    Block(&'static str),
    /// A rule of the state refused the block (rows 1 to 5, 9 and 10).
    #[error("{0}")]
    Refused(Refusal),
    /// The transaction at `index` was refused with `code`.
    #[error("transaction {index}: {code}")]
    Transaction {
        /// Its position in the block.
        index: usize,
        /// The refusal code.
        code: &'static str,
    },
    /// The body is not the one the header commits to (its payload length, fee sum, payload root
    /// or witness root differ): a bad body from the peer that sent it, not an invalid block id.
    /// The specification does not say which of the row 6 mismatches are body defects; all that
    /// compare the header with the body are, because a peer that serves an honest header with
    /// another body would otherwise get the honest block's id refused. PROVISIONAL.
    #[error("{0}: the body is not the one the header commits to")]
    BadBody(&'static str),
    /// A refusal of header rule 2 or rule 3 (`code`) whose block witness does not verify under
    /// the producer's consensus key for the round: a bad object from its supplier, not a block the
    /// producer signed (`blocks.md`, after the table; `docs/finality.md` section 7). It is held
    /// like a bad body ([`Verdict::BadBody`]): dropped and fetched again, its id not refused.
    #[error("{0}: the block witness does not verify, so the block is a bad object")]
    BadObject(&'static str),
    /// The block's slot starts at `slot_start`, after this node's clock reading.
    #[error("the slot of the block starts at {slot_start}, after the clock")]
    Later {
        /// The first second of the block's slot, since the network epoch.
        slot_start: u32,
        /// Whether the block follows the tip and its header, body and block witness pass on the
        /// tip's state (rows 1 to 7): such a block keeps its place among the held
        /// blocks before any that does not ([`crate::BlockQueue::hold`]). Nothing else follows
        /// from it: the block is judged in full when its slot starts.
        judged: bool,
    },
    /// This node could not judge `what`.
    #[error("not judged: {0}")]
    NotJudged(&'static str),
    /// The supply counters do not balance after the block: the node stops.
    #[error(transparent)]
    Conservation(#[from] ConservationStop),
    /// The state broke an invariant (or a transaction rule answered with no verdict): a defect of
    /// this node, never of the block.
    #[error("internal error: {0}")]
    Internal(String),
    /// The block at `height`, the height of the persisted finality anchor of a node still below
    /// it, is not the anchored block.
    #[error("the block at height {height} is not the finality anchor's block")]
    ConflictsWithFinality {
        /// The anchor's height.
        height: u32,
    },
    /// The node holds below `height` for an activation its software does not know.
    #[error("held below height {height} for an activation this node's software does not know")]
    HeldForActivation {
        /// The activation's height: the first height the node does not apply.
        height: u32,
    },
}

impl ProcessError {
    /// The refusal's stable code, when it has one.
    pub fn code(&self) -> Option<&'static str> {
        match self {
            ProcessError::Block(code) | ProcessError::Transaction { code, .. } => Some(code),
            ProcessError::Refused(refusal) => Some(refusal.code()),
            ProcessError::BadBody(code) | ProcessError::BadObject(code) => Some(code),
            ProcessError::Conservation(_) => Some(Refusal::ConservationViolation.code()),
            ProcessError::Later { .. }
            | ProcessError::NotJudged(_)
            | ProcessError::Internal(_)
            | ProcessError::ConflictsWithFinality { .. }
            | ProcessError::HeldForActivation { .. } => None,
        }
    }

    /// Whom the refusal is held against.
    pub fn verdict(&self) -> Verdict {
        match self {
            ProcessError::Block(_)
            | ProcessError::Refused(_)
            | ProcessError::Transaction { .. } => Verdict::InvalidBlock,
            ProcessError::BadBody(_) | ProcessError::BadObject(_) => Verdict::BadBody,
            ProcessError::Later { .. } => Verdict::Later,
            ProcessError::NotJudged(_) => Verdict::NotJudged,
            ProcessError::Conservation(_) | ProcessError::Internal(_) => Verdict::Stop,
            ProcessError::ConflictsWithFinality { .. } => Verdict::ConflictsWithFinality,
            ProcessError::HeldForActivation { .. } => Verdict::HeldForActivation,
        }
    }
}

/// What the head of a block, its header and its block witness, came to when the body was found at
/// fault.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum HeadVerdict {
    /// The header passes rows 1 to 5 (with the rules of the finality fields once they are lifted)
    /// and the witness verifies: the producer signed a header that the body in hand does not fit,
    /// so the copy is the sender's fault and the block is not.
    Passes,
    /// The header or the witness does not pass: the block is invalid whatever its body is.
    Fails,
    /// The block's slot starts at `slot_start`, after this node's clock reading: nothing is judged
    /// before it has, as for any block ([`ProcessError::Later`]).
    Later(u32),
    /// This node could not judge the head: nothing is held against the block or its sender.
    NotJudged(&'static str),
    /// The node itself is at fault (the state broke an invariant, or a parameter is unset): the
    /// error is the one the normal path gives for the same defect, and the node stops on it.
    Node(ProcessError),
}

/// The head of a block: the header's own claims against the limits of row 6 (`within_limits`),
/// then the header against the tip (rows 1 to 5, and the rules of the lifted finality fields) and,
/// only when both pass, the block witness (row 7), the one costly check, made once. A refusal of
/// the header is the block's; any other error of it is the node's, as on the normal path.
pub(crate) fn head_verdict(
    within_limits: bool,
    header: impl FnOnce() -> Result<(), ProcessError>,
    witness: impl FnOnce() -> WitnessVerdict,
) -> HeadVerdict {
    if !within_limits {
        return HeadVerdict::Fails;
    }
    match header() {
        Ok(()) => {}
        Err(refusal) if refusal.verdict() == Verdict::InvalidBlock => return HeadVerdict::Fails,
        Err(other) => return HeadVerdict::Node(other),
    }
    witness_verdict(witness)
}

/// The head's verdict from the block witness alone.
fn witness_verdict(witness: impl FnOnce() -> WitnessVerdict) -> HeadVerdict {
    match witness() {
        WitnessVerdict::Accepted => HeadVerdict::Passes,
        WitnessVerdict::Rejected => HeadVerdict::Fails,
        WitnessVerdict::Unavailable => {
            HeadVerdict::NotJudged("the block signature: the verifier is unavailable")
        }
    }
}

/// What rows 0 to 7 ask of the state at the block's parent: the header against rows 1 to 5, the
/// rules of the lifted finality fields and the block witness. [`Judge`] answers on that state;
/// the take-in's judge (`twin`) answers before a copy of the state is taken back to the parent, or answers
/// the node's error, so that the copy judges the block.
pub(crate) trait HeadJudge {
    /// Rows 1 to 5 for `header` as the block after the parent.
    fn header(&self, header: &BlockHeader) -> Result<(), StateError>;

    /// [`HeadJudge::header`] without a log line, for a block only placed among the held blocks.
    fn header_quiet(&self, header: &BlockHeader) -> Result<(), StateError> {
        self.header(header)
    }

    /// The rules of the lifted finality fields; call it after [`HeadJudge::header`] passed.
    fn fields(&self, header: &BlockHeader) -> Result<(), ProcessError>;

    /// Row 7, the verdict, or the state's error when the key cannot be looked up.
    fn witness_checked(
        &self,
        header: &BlockHeader,
        id: &BlockId,
        witness: &BlockWitness,
    ) -> Result<WitnessVerdict, StateError>;

    /// The header of a head: [`HeadJudge::header`], then [`HeadJudge::fields`].
    fn head(&self, header: &BlockHeader) -> Result<(), ProcessError> {
        self.header(header)?;
        self.fields(header)
    }

    /// Row 7 for a block already refused for another reason: a key that cannot be looked up
    /// because of the block does not verify; one that cannot be looked up because this node's
    /// state is at fault is not judged, so the supplier is not blamed for it.
    fn witness(
        &self,
        header: &BlockHeader,
        id: &BlockId,
        witness: &BlockWitness,
    ) -> WitnessVerdict {
        match self.witness_checked(header, id, witness) {
            Ok(verdict) => verdict,
            Err(error) => witness_of_error(error),
        }
    }
}

/// The one place that judges a header and checks a block witness against the state: the rows 1 to
/// 5 of `blocks.md` under the rules of the chain's rounds, and row 7 under the key of the block's
/// own round (by slot, a block that opens a round is judged against the order the round start
/// would give and verified against the key it would enact, both before the block is applied).
pub(crate) struct Judge<'a> {
    state: &'a State,
    rules: &'a RoundRules,
    params: &'a Params,
    ctx: &'a ApplyContext<'a>,
    /// Whether the finality fields are lifted for the block (`finality.fieldsFrom`).
    lifted: bool,
    /// Whether finality is enforced for the block (`finality.rulesFrom`): header rules 2 and 3
    /// refuse ([`finality_rules`]).
    enforced: bool,
    /// The chain the block extends, for header rule 3.
    chain: Option<finality_rules::ChainReader<'a>>,
    /// The round start of the block, planned once for the judgement of its head.
    plans: OpeningPlans,
}

impl Judge<'_> {
    /// The ids of the chain the block extends at the anchors of the recovery records due at the
    /// round start of the block of `header` (`docs/finality.md` section 14.2), read from the
    /// processor's chain reader: none on a chain whose milestone file names no record, and none at
    /// a block at whose round start no record is due. A chain that cannot be read there is the
    /// node's error.
    pub(crate) fn crossing(&self, header: &BlockHeader) -> Result<Crossing, StateError> {
        let records = self.rules.recoveries();
        if records.is_empty() || !self.rules.is_by_slot() {
            return Ok(Crossing::none());
        }
        // A header whose slot or round cannot be read gets no ids: the judgement of its rows that
        // follows names its refusal.
        let round = (self.params.block_time)
            .and_then(|block_time| slot_of(header.timestamp, block_time).ok())
            .and_then(|slot| self.rules.round_of_block(header.height, slot).ok());
        let parent_round = self.state.round().number();
        let Some(round) = round.filter(|round| *round > parent_round) else {
            return Ok(Crossing::none());
        };
        if Crossing::heights_due(records, parent_round, round).is_empty() {
            return Ok(Crossing::none());
        }
        let chain = self.chain.ok_or(StateError::Invariant(
            "the processor holds no reader of the chain the block extends, which a round start with a recovery record reads",
        ))?;
        Crossing::gather(records, parent_round, round, |at| {
            chain(at).map(|block| block.map(|block| BlockId::from_bytes(block.id)))
        })
        .map_err(|_| {
            StateError::Invariant(
                "the chain the block extends cannot be read at a recovery record's anchor",
            )
        })
    }

    /// [`HeadJudge::header`], with the log line of a refusal `recovery_not_applicable` only when
    /// `log`.
    fn header_logged(&self, header: &BlockHeader, log: bool) -> Result<(), StateError> {
        let crossing = self.crossing(header)?;
        let judged = (self.state).judge_header_planned(
            self.rules,
            &crossing,
            self.params,
            header,
            &self.plans,
        );
        if let Err(StateError::Refused(Refusal::RecoveryNotApplicable)) = judged
            && log
        {
            self.log_not_applicable(header, &crossing);
        }
        judged
    }

    /// The node's log line of a block refused `recovery_not_applicable`: the record and the reason
    /// (`docs/finality.md` section 14.2).
    fn log_not_applicable(&self, header: &BlockHeader, crossing: &Crossing) {
        let round = (self.params.block_time)
            .and_then(|block_time| slot_of(header.timestamp, block_time).ok())
            .and_then(|slot| self.rules.round_of_block(header.height, slot).ok());
        let found = round.and_then(|round| {
            (self.state)
                .recovery_not_applicable_at(self.rules, crossing, round)
                .ok()
                .flatten()
        });
        if let Some((record, why)) = found {
            heartwood_kernel::warning!(
                "The block at height {} is refused: the recovery record for round {} (set {}) is not applicable: {}",
                header.height,
                record.round,
                record.set_id,
                why.reason()
            );
        }
    }
}

impl HeadJudge for Judge<'_> {
    /// Rows 1, 2, 4 and 5 for `header` as the block after the tip; at a round start with a due
    /// recovery record that is not applicable, `recovery_not_applicable` before the producer.
    fn header(&self, header: &BlockHeader) -> Result<(), StateError> {
        self.header_logged(header, true)
    }

    fn header_quiet(&self, header: &BlockHeader) -> Result<(), StateError> {
        self.header_logged(header, false)
    }

    /// Rules 1 and 4 of the finality fields once they are lifted ([`header_fields`]), then rules
    /// 2 and 3 where finality is enforced ([`finality_rules`]); nothing before the lift. Call it
    /// after [`Judge::header`] passed.
    fn fields(&self, header: &BlockHeader) -> Result<(), ProcessError> {
        if !self.lifted {
            return Ok(());
        }
        let chain = &self.ctx.scope.chain;
        let (chain_id, genesis_hash) = (chain.chain_id, &chain.genesis_hash);
        let crossing = self.crossing(header)?;
        let Judge {
            state,
            rules,
            params,
            plans,
            ..
        } = self;
        header_fields::judge_lifted(header, || {
            let set = (*rules, &crossing);
            let (seats, sequence) =
                header_fields::round_set_planned(state, set, params, header, plans)?;
            Ok(validator_set_hash(chain_id, genesis_hash, sequence, &seats))
        })?;
        if !self.enforced {
            return Ok(());
        }
        let block_time = (params.block_time).ok_or(StateError::Invariant("blockTime is unset"))?;
        let round = match rules.is_by_slot() {
            true => rules.round_of_block(header.height, slot_of(header.timestamp, block_time)?)?,
            false => state.round().number(),
        };
        let expected = state.expected_prevoted_planned(rules, &crossing, round, params, plans)?;
        finality_rules::judge_enforced(header, (self.state.tally(), expected), self.chain)
    }

    /// Row 7, the verdict, or the state's error when the key cannot be looked up.
    fn witness_checked(
        &self,
        header: &BlockHeader,
        id: &BlockId,
        witness: &BlockWitness,
    ) -> Result<WitnessVerdict, StateError> {
        let block_time = self
            .params
            .block_time
            .ok_or(StateError::Invariant("blockTime is unset"))?;
        self.state.verify_block_witness_in(
            self.rules,
            block_time,
            self.ctx.scope,
            self.ctx.policy,
            header,
            id,
            witness,
        )
    }
}

/// The verdict of a witness whose key could not be looked up: the node's own fault (the error
/// the normal path stops on) is not judged, any other error is the block's and does not verify.
fn witness_of_error(error: StateError) -> WitnessVerdict {
    match ProcessError::from(error).verdict() {
        Verdict::Stop => WitnessVerdict::Unavailable,
        _ => WitnessVerdict::Rejected,
    }
}

/// The header at the start of `bytes`, read before the version is judged, or `None` when the bytes
/// do not hold a whole header: the milestone values of a block by slot depend on its slot, and
/// whether its finality fields are lifted on its height. `finality_on` is whether a header with
/// non-zero finality values reads (only when some milestone entry lifts them, so that a chain that
/// never does reads its headers exactly as before).
fn peek_header(bytes: &[u8], finality_on: bool) -> Option<BlockHeader> {
    let prefix = bytes.get(..HEADER_V1_LEN)?;
    decode_header(prefix, |_, _| true, finality_on).ok()
}

/// The process error of a body that does not fit its header, `code` being the refusal's: a bad
/// body when the head passes, the block's own refusal when it does not. The code is the same.
fn bad_copy_error(code: &'static str, head: HeadVerdict) -> ProcessError {
    match head {
        HeadVerdict::Passes => ProcessError::BadBody(code),
        HeadVerdict::Fails => ProcessError::Block(code),
        HeadVerdict::Later(slot_start) => ProcessError::Later {
            slot_start,
            judged: false,
        },
        HeadVerdict::NotJudged(why) => ProcessError::NotJudged(why),
        HeadVerdict::Node(error) => error,
    }
}

/// The first second of the slot of `header`, under the values `params`.
fn slot_start(params: &Params, header: &BlockHeader) -> Result<u32, ProcessError> {
    let block_time = params
        .block_time
        .ok_or_else(|| ProcessError::Internal("blockTime is unset".to_owned()))?;
    header
        .timestamp
        .checked_div(u32::from(block_time))
        .and_then(|slot| slot.checked_mul(u32::from(block_time)))
        .ok_or_else(|| ProcessError::Internal("blockTime is 0".to_owned()))
}

/// The process error of the transaction at `index` that does not decode (`code`): a bad body when
/// the head passes (a body that is not the one the signed header commits to is the sender's
/// fault, and the transaction's id cannot be computed to compare it), the block's own refusal,
/// with the same code and position, when the head does not.
fn undecodable_transaction_error(
    index: usize,
    code: &'static str,
    head: HeadVerdict,
) -> ProcessError {
    match head {
        HeadVerdict::Fails => ProcessError::Transaction { index, code },
        other => bad_copy_error(code, other),
    }
}

/// The process error of a refusal of row 6, whose header passed rows 1 to 5: a limit is the
/// block's; a mismatch between the header and the body is a bad body only when the header is
/// within the limits (`within_limits`: the header's own claims; over a limit no body can be valid,
/// so the block is at fault, with the same code) and the block witness verifies. `witness` runs
/// only for a mismatch under a header within the limits, so a block over a limit costs no
/// signature.
fn body_error(
    refusal: BodyRefusal,
    within_limits: bool,
    witness: impl FnOnce() -> WitnessVerdict,
) -> ProcessError {
    if refusal.is_body_defect() && within_limits {
        bad_copy_error(refusal.code(), witness_verdict(witness))
    } else {
        ProcessError::Block(refusal.code())
    }
}

impl From<StateError> for ProcessError {
    fn from(error: StateError) -> ProcessError {
        match error {
            StateError::Refused(refusal) => ProcessError::Refused(refusal),
            StateError::AmountOverflow => ProcessError::Refused(Refusal::AmountOverflow),
            StateError::Conservation(_) => match stop_of(error, 0) {
                ApplyStop::Conservation(stop) => ProcessError::Conservation(stop),
                ApplyStop::Invariant { detail, .. } => ProcessError::Internal(detail),
            },
            other => ProcessError::Internal(other.to_string()),
        }
    }
}

/// Whether a refusal of row 0 is a body whose framing does not match the header (the length
/// conditions only; whether the head passes is [`row_zero_verdict`]'s): the header and
/// the block witness are whole (`header_reads`, and `length` holds both), so the bytes that are
/// short or left over are the body's, and the header's transaction count and payload length
/// disagree with it. Only the two framing refusals are; a block whose header or witness is cut is
/// an invalid block.
pub(crate) fn is_framing_fault(
    error: BlockError,
    header_reads: bool,
    height: u32,
    length: usize,
) -> bool {
    let whole = HEADER_V1_LEN.saturating_add(BLOCK_WITNESS_LEN);
    matches!(error, BlockError::Truncated | BlockError::TrailingBytes)
        && header_reads
        && height > GENESIS_HEIGHT
        && length >= whole
}

/// The process error of a row 0 refusal, from the plain values of the block: `shape` is whether
/// the header reads, its height and the block's length. A body whose framing disagrees with a
/// whole header and witness (see [`is_framing_fault`]) is a bad body only when the head passes
/// (`head` judges it, and runs only for such a body, after those length conditions); any other
/// refusal, and a head that does not pass, is the block's. The refusal's code is the same in
/// every case.
fn row_zero_verdict(
    error: BlockError,
    shape: (bool, u32, usize),
    head: impl FnOnce() -> HeadVerdict,
) -> ProcessError {
    let (header_reads, height, length) = shape;
    if is_framing_fault(error, header_reads, height, length) {
        bad_copy_error(error.code(), head())
    } else {
        ProcessError::Block(error.code())
    }
}

/// The process error of a row 0 refusal of the block `bytes`: [`row_zero_verdict`] with the head
/// read from the bytes (with the finality fields lifted when `lifted`, as the block was decoded),
/// and judged by `judge` once it reads.
fn row_zero_error(
    error: BlockError,
    bytes: &[u8],
    (listed, lifted): (impl Fn(u8, u32) -> bool, bool),
    judge: impl FnOnce(&BlockHead) -> HeadVerdict,
) -> ProcessError {
    let header = bytes
        .get(..HEADER_V1_LEN)
        .and_then(|prefix| decode_header(prefix, &listed, lifted).ok());
    let shape = (
        header.is_some(),
        header.map_or(0, |header| header.height),
        bytes.len(),
    );
    row_zero_verdict(error, shape, || {
        decode_block_head(bytes, listed, lifted).map_or(HeadVerdict::Fails, |head| judge(&head))
    })
}

/// The error of applying a block, as a process error.
pub(crate) fn from_apply(error: ApplyError<heartwood_transactions::TxError>) -> ProcessError {
    use heartwood_state::Rejection;
    match error {
        ApplyError::Refused(refusal) => ProcessError::Refused(refusal),
        ApplyError::Transaction { index, error } => {
            if error.is_unjudged() {
                ProcessError::NotJudged("a transaction's signature: the verifier is unavailable")
            } else if let Some(code) = error.code() {
                ProcessError::Transaction { index, code }
            } else {
                ProcessError::Internal(format!("transaction {index}: {error}"))
            }
        }
        ApplyError::State(error) => error.into(),
    }
}

/// The values of the block's round that rows 0 to 7 read beside the judge's answers.
#[derive(Clone, Copy)]
pub(crate) struct RowValues<'a> {
    /// The milestones, for the list of header versions at the height a header names.
    pub(crate) milestones: &'a Milestones,
    /// The rules of the chain's rounds at the block's height.
    pub(crate) rules: &'a RoundRules,
    /// The milestone values in force for the block.
    pub(crate) params: &'a Params,
    /// Whether the finality fields are lifted for the block.
    pub(crate) lifted: bool,
    /// The clock reading, in seconds since the network epoch.
    pub(crate) now: u32,
    /// The refusal of a slot that has no values, with the height and the id of the parent the
    /// block is judged after: given after rows 1 and 2.
    pub(crate) slot_refusal: Option<(Refusal, u32, BlockId)>,
    /// How far ahead of the clock a block's slot may start for the node to hold the block
    /// ([`ProcessContext::held_ahead`]).
    pub(crate) held_ahead: Option<u32>,
}

/// A block that passed rows 0 to 7: its header, the decoded block and its transactions.
pub(crate) struct Judged<'b> {
    header: BlockHeader,
    decoded: Block<'b>,
    transactions: Vec<Transaction<Operation>>,
}

/// Rows 0 to 7 of the block `bytes`, in their order, under `values`, with the state's answers
/// from `judge`: the first failing row names the refusal.
pub(crate) fn judge_rows<'b>(
    judge: &impl HeadJudge,
    values: &RowValues<'_>,
    bytes: &'b [u8],
) -> Result<Judged<'b>, ProcessError> {
    let RowValues {
        milestones,
        rules,
        params,
        lifted,
        now,
        slot_refusal,
        held_ahead,
    } = *values;
    let limits = BodyLimits::of(params);
    let limits_unset =
        || ProcessError::Internal("block.maxTransactions or block.maxPayload is unset".to_owned());

    // Row 0: the bytes decode. The version is checked against the list at the height the
    // header names, before anything is hashed; the finality fields are zero unless lifted.
    let listed = |version, height| {
        if rules.is_by_slot() {
            params.lists_header_version(version)
        } else {
            milestones.at(height).lists_header_version(version)
        }
    };
    // The head of a block whose body is at fault, judged as the block's own rows are, and in
    // their order: a slot that has not started is `Later` before anything else is judged.
    let head_of = |header: &BlockHeader, id: &BlockId, witness: &BlockWitness| {
        match slot_start(params, header) {
            Ok(slot_start) if slot_start > now => return HeadVerdict::Later(slot_start),
            Ok(_) => {}
            Err(error) => return HeadVerdict::Node(error),
        }
        let Some(limits) = limits else {
            return HeadVerdict::Node(limits_unset());
        };
        head_verdict(
            limits.holds(header.number_of_transactions, header.payload_length),
            || judge.head(header),
            || judge.witness(header, id, witness),
        )
    };
    let decoded = decode_block(bytes, listed, lifted).map_err(|error| {
        row_zero_error(error, bytes, (listed, lifted), |head| {
            head_of(&head.header, &head.id, &head.witness)
        })
    })?;
    let header = decoded.header;
    // By height the transactions decode under the values of the height the header names;
    // by slot under those of the block's round.
    let tx_params = if rules.is_by_slot() {
        params
    } else {
        milestones.at(header.height)
    };
    // A transaction that does not decode is held against the block only when the head is the
    // block's own: the head is judged first, as for a framing fault. A body that is not the one
    // the signed header commits to is the sender's fault (the transaction's id cannot be
    // computed to compare it), so under a head that passes the copy is a bad body; under one
    // that does not, the refusal is the block's with the transaction's code and position.
    let transactions = decode_transactions(&decoded.transactions, &tx_rules(tx_params)).map_err(
        |(index, code)| {
            let head = head_of(&header, &decoded.id, &decoded.witness);
            undecodable_transaction_error(index, code, head)
        },
    )?;

    // Local behaviour, not a rule: a block whose slot has not started is judged when it has.
    // Only its place among the held blocks is decided now, for a block the node will hold: one
    // that follows the tip and passes rows 1 to 7 on the tip's state is not pushed out by
    // blocks nobody could judge yet. Nothing is refused here and nobody is blamed, whatever
    // the rows say; a block too far ahead to be held costs no judgement.
    let slot_start = slot_start(params, &header)?;
    if slot_start > now {
        let held = held_ahead.is_some_and(|ahead| slot_start <= now.saturating_add(ahead));
        let judged = held
            && slot_refusal.is_none()
            && judge.header_quiet(&header).is_ok()
            && judge.fields(&header).is_ok()
            && limits.is_some_and(|l| check_body(&header, &transactions, Some(l)).is_ok())
            && matches!(
                judge.witness_checked(&header, &decoded.id, &decoded.witness),
                Ok(WitnessVerdict::Accepted)
            );
        return Err(ProcessError::Later { slot_start, judged });
    }

    // A slot with no values is refused after the height and the parent (rows 1 and 2), which
    // come before the slot in the order of the table.
    if let Some((refusal, tip_height, tip_id)) = slot_refusal {
        if tip_height.checked_add(1) != Some(header.height) {
            return Err(ProcessError::Refused(Refusal::BadHeight));
        }
        if header.previous_block != *tip_id.as_bytes() {
            return Err(ProcessError::Refused(Refusal::BadPrevious));
        }
        return Err(ProcessError::Refused(refusal));
    }

    // Rows 1 to 5, then the rules of the lifted finality fields (after the producer): rules 1
    // and 4, and where finality is enforced rules 2 and 3.
    // A refusal of rule 2 or rule 3 is the supplier's fault only when the block witness
    // verifies, which is checked here, on the refusal path.
    judge.header(&header)?;
    judge.fields(&header).map_err(|error| {
        finality_rules::fault_by_witness(error, || {
            judge.witness(&header, &decoded.id, &decoded.witness)
        })
    })?;

    // Row 6.
    let limits = limits.ok_or_else(limits_unset)?;
    check_body(&header, &transactions, Some(limits)).map_err(|refusal| {
        let within = limits.holds(header.number_of_transactions, header.payload_length);
        body_error(refusal, within, || {
            judge.witness(&header, &decoded.id, &decoded.witness)
        })
    })?;

    // Row 7.
    match judge.witness_checked(&header, &decoded.id, &decoded.witness)? {
        WitnessVerdict::Accepted => {}
        WitnessVerdict::Rejected => return Err(ProcessError::Block(BAD_BLOCK_SIGNATURE)),
        WitnessVerdict::Unavailable => {
            return Err(ProcessError::NotJudged(
                "the block signature: the verifier is unavailable",
            ));
        }
    }
    Ok(Judged {
        header,
        decoded,
        transactions,
    })
}

/// Something that processes blocks, so that the node thread can be tested against a fake.
pub trait BlockProcess {
    /// Judge `block` and, if it passes, apply it to `state`. A refused block leaves the state as it
    /// was.
    fn process(
        &self,
        state: &mut State,
        ctx: &ProcessContext<'_>,
        block: &IncomingBlock,
    ) -> Result<Processed, ProcessError>;

    /// The refusal [`BlockProcess::process`] would give `block` on a copy of the state taken back
    /// to its parent, found without the copy from `twin`, or `None` where only the copy can tell
    /// (and for a block the rows 0 to 7 pass). `ctx` is the context the copy would be judged with.
    /// The fakes find nothing.
    fn refusal_before_copy(
        &self,
        _ctx: &ProcessContext<'_>,
        _block: &IncomingBlock,
        _twin: &Twin<'_>,
    ) -> Option<ProcessError> {
        None
    }

    /// The refusal of `block`, taken in where [`BlockProcess::refusal_before_copy`] finds none,
    /// when its witness verifies under no key the state at its parent could verify it under, as
    /// `signer` tells them: the copy would not take it. `None` where the copy must judge it.
    /// The fakes find nothing.
    fn unsigned_before_copy(
        &self,
        _ctx: &ProcessContext<'_>,
        _block: &IncomingBlock,
        _signer: &Signer<'_>,
    ) -> Option<ProcessError> {
        None
    }
}

/// The block processor.
#[derive(Debug, Clone, Copy, Default)]
pub struct BlockProcessor;

impl BlockProcess for BlockProcessor {
    fn refusal_before_copy(
        &self,
        ctx: &ProcessContext<'_>,
        block: &IncomingBlock,
        twin: &Twin<'_>,
    ) -> Option<ProcessError> {
        twin::refusal_before_copy(ctx, block, twin)
    }

    fn unsigned_before_copy(
        &self,
        ctx: &ProcessContext<'_>,
        block: &IncomingBlock,
        signer: &Signer<'_>,
    ) -> Option<ProcessError> {
        twin::unsigned_before_copy(ctx, block, signer)
    }

    fn process(
        &self,
        state: &mut State,
        ctx: &ProcessContext<'_>,
        block: &IncomingBlock,
    ) -> Result<Processed, ProcessError> {
        if state.height() == 0 {
            return Err(ProcessError::Internal(
                "a block above height 1 is processed after the genesis block".to_owned(),
            ));
        }
        if state.height().checked_add(1) != Some(ctx.apply.height) {
            return Err(ProcessError::Internal(
                "the context is not the context of the block after the tip".to_owned(),
            ));
        }
        let milestones = ctx.milestones;
        let rules = round_rules(milestones, ctx.apply.height)?;
        let may_lift = header_fields::lifted_anywhere(milestones);
        let peeked = peek_header(&block.bytes, may_lift);
        // The values in force for the block: by height those of its height; by slot those of the
        // round it is in, which the block's own slot decides (see `chain_state`).
        // A slot that has no values (past the last round, or a round start that changes
        // `blockTime`) is the block's refusal, but it is given after the rows that come before it
        // (row 0), so the decode runs on the context's values and the refusal waits.
        let (params, slot_refusal) = match peeked
            .map(|header| header.timestamp)
            .filter(|_| rules.is_by_slot())
        {
            Some(timestamp) => match params_for_next(milestones, &rules, state, timestamp) {
                Ok(params) => (params, None),
                Err(StateError::Refused(refusal)) => (ctx.apply.params, Some(refusal)),
                Err(other) => return Err(other.into()),
            },
            None => (ctx.apply.params, None),
        };
        // Whether the finality fields are lifted for the block: by slot under the values of its
        // round, by height under those of the height its header names, as the version list.
        let lifted = may_lift
            && match peeked.filter(|_| !rules.is_by_slot()) {
                Some(header) => milestones.at(header.height).lifts_finality_fields(),
                None => params.lifts_finality_fields(),
            };
        // Whether finality is enforced for the block: only the first entry can set the key, and
        // only with the fields lifted, so it holds for every block above the genesis block.
        let enforced = lifted && milestones.enforces_finality_rules_at(ctx.apply.height);
        let judge = Judge {
            state: &*state,
            rules: &rules,
            params,
            ctx: &ctx.apply,
            lifted,
            enforced,
            chain: ctx.chain,
            plans: OpeningPlans::new(),
        };
        let tip = state.tip();
        let values = RowValues {
            milestones,
            rules: &rules,
            params,
            lifted,
            now: ctx.now,
            slot_refusal: slot_refusal.map(|refusal| (refusal, tip.height, tip.id)),
            held_ahead: ctx.held_ahead,
        };
        let Judged {
            header,
            decoded,
            transactions,
        } = judge_rows(&judge, &values, &block.bytes)?;

        // Rows 8 to 10, after the round start (with the recovery records that are due).
        let input = BlockInput {
            header: &header,
            id: decoded.id,
            transactions: &transactions,
        };
        let crossing = judge.crossing(&header)?;
        let round_before = state.round().number();
        let applied = state
            .apply_block_at(
                &rules,
                &crossing,
                &Handlers,
                params,
                ctx.apply.scope,
                ctx.apply.policy,
                &input,
            )
            .map_err(from_apply)?;
        if state.round().number() != round_before {
            check_round_opening(state, &rules, header.height)
                .map_err(|error| ProcessError::Internal(error.to_string()))?;
        }
        // The node's own check, on the state it now holds. A state that fails here is ahead of
        // what may be committed: the node stops and the store is untouched.
        check_conservation(state, header.height).map_err(|stop| match stop {
            ApplyStop::Conservation(stop) => ProcessError::Conservation(stop),
            ApplyStop::Invariant { detail, .. } => ProcessError::Internal(detail),
        })?;
        let block = stored_block(&header, decoded.id, &decoded.witness, &transactions)
            .map_err(|error| ProcessError::Internal(error.to_string()))?;
        Ok(Processed {
            id: decoded.id,
            applied,
            block,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const WHOLE: usize = HEADER_V1_LEN.saturating_add(BLOCK_WITNESS_LEN);

    #[test]
    fn only_the_framing_refusals_of_a_whole_header_and_witness_are_body_faults() {
        for error in [BlockError::Truncated, BlockError::TrailingBytes] {
            assert!(is_framing_fault(error, true, 2, WHOLE));
            assert!(is_framing_fault(
                error,
                true,
                9_000,
                WHOLE.saturating_add(4_000)
            ));
            // The header does not read, the witness is cut, or the block is the genesis block.
            assert!(!is_framing_fault(error, false, 2, WHOLE.saturating_add(10)));
            assert!(!is_framing_fault(error, true, 2, WHOLE.saturating_sub(1)));
            assert!(!is_framing_fault(
                error,
                true,
                GENESIS_HEIGHT,
                WHOLE.saturating_add(10)
            ));
        }
        for error in [
            BlockError::HeaderVersionUnlisted,
            BlockError::ReservedFieldNonzero,
            BlockError::BadScheme,
            BlockError::BadSignatureLength,
        ] {
            assert!(!is_framing_fault(error, true, 2, WHOLE.saturating_add(10)));
        }
    }

    #[test]
    fn a_node_side_error_in_the_key_lookup_is_not_judged_and_a_block_side_one_is_rejected() {
        let internal = [
            StateError::Invariant("blockTime is unset"),
            StateError::Invariant("the state broke"),
        ];
        for error in internal {
            assert_eq!(witness_of_error(error), WitnessVerdict::Unavailable);
        }
        for error in [
            StateError::Refused(Refusal::BadHeight),
            StateError::AmountOverflow,
        ] {
            assert_eq!(witness_of_error(error), WitnessVerdict::Rejected);
        }
        assert!(matches!(
            witness_verdict(|| witness_of_error(StateError::Invariant("x"))),
            HeadVerdict::NotJudged(_)
        ));
    }

    #[test]
    fn a_judge_whose_state_is_at_fault_does_not_blame_the_supplier() {
        use heartwood_crypto::blocks::BodySummary;
        use heartwood_primitives::mldsa::{AfterAccept, CrossCheckPolicy, Sampling};
        use heartwood_primitives::{ChainIdentity, Hrp, SigningContext, SigningScope};

        let milestones = Milestones::load(r#"{"milestones": [{"height": 1}]}"#, Hrp::Tice)
            .expect("a milestone file");
        let params = milestones.at(1);
        // The block time is unset: the state cannot look the key up, which no block causes.
        assert!(params.block_time.is_none());
        let scope = SigningScope {
            chain: ChainIdentity {
                chain_id: 1,
                genesis_hash: [0; 32],
                hrp: Hrp::Tice,
            },
            context: SigningContext::Chain,
        };
        let policy = CrossCheckPolicy {
            transactions: Sampling { every: 0 },
            consensus_objects: AfterAccept,
        };
        let ctx = ApplyContext {
            height: 2,
            params,
            scope: &scope,
            policy: &policy,
            slot: 0,
            finalized_height: None,
        };
        let state = State::new();
        let rules = RoundRules::by_height(1).expect("rules");
        let judge = Judge {
            state: &state,
            rules: &rules,
            params,
            ctx: &ctx,
            lifted: false,
            enforced: false,
            chain: None,
            plans: OpeningPlans::new(),
        };
        let header = BlockHeader::genesis(
            [0; 32],
            &BodySummary {
                count: 0,
                payload_length: 0,
                payload_root: [0; 32],
                witness_root: [0; 32],
            },
        );
        let id = BlockId::of_header_bytes(&[]);
        let verdict = judge.witness(&header, &id, &BlockWitness::Genesis);
        assert_eq!(verdict, WitnessVerdict::Unavailable);
        assert!(matches!(
            witness_verdict(|| verdict),
            HeadVerdict::NotJudged(_)
        ));
    }

    use std::cell::Cell;

    /// A head that is judged: counts how often the header and the witness are asked.
    struct Counts {
        header: Cell<u32>,
        witness: Cell<u32>,
    }

    impl Counts {
        fn new() -> Counts {
            Counts {
                header: Cell::new(0),
                witness: Cell::new(0),
            }
        }

        fn head(&self, header: Result<(), StateError>, witness: WitnessVerdict) -> HeadVerdict {
            self.head_within(true, header, witness)
        }

        fn head_within(
            &self,
            within_limits: bool,
            header: Result<(), StateError>,
            witness: WitnessVerdict,
        ) -> HeadVerdict {
            head_verdict(
                within_limits,
                || {
                    self.header.set(self.header.get().saturating_add(1));
                    header.map_err(ProcessError::from)
                },
                || {
                    self.witness.set(self.witness.get().saturating_add(1));
                    witness
                },
            )
        }
    }

    fn refused_header() -> Result<(), StateError> {
        Err(StateError::Refused(Refusal::BadHeight))
    }

    #[test]
    fn the_witness_is_checked_once_and_only_after_the_header_passes() {
        let counts = Counts::new();
        assert_eq!(
            counts.head(refused_header(), WitnessVerdict::Accepted),
            HeadVerdict::Fails
        );
        assert_eq!((counts.header.get(), counts.witness.get()), (1, 0));

        let counts = Counts::new();
        assert_eq!(
            counts.head(Ok(()), WitnessVerdict::Accepted),
            HeadVerdict::Passes
        );
        assert_eq!((counts.header.get(), counts.witness.get()), (1, 1));
        assert_eq!(
            counts.head(Ok(()), WitnessVerdict::Rejected),
            HeadVerdict::Fails
        );
        assert!(matches!(
            counts.head(Ok(()), WitnessVerdict::Unavailable),
            HeadVerdict::NotJudged(_)
        ));
    }

    #[test]
    fn a_state_error_that_is_no_refusal_is_the_error_the_normal_path_gives() {
        let error = StateError::Invariant("the state is broken");
        let counts = Counts::new();
        let verdict = counts.head(Err(error.clone()), WitnessVerdict::Accepted);
        // The same error as `judge_header` gives on the normal path, which stops the node, and
        // the witness is not asked.
        assert_eq!(verdict, HeadVerdict::Node(ProcessError::from(error)));
        assert_eq!(counts.witness.get(), 0);
        let HeadVerdict::Node(node) = verdict else {
            panic!("a node error");
        };
        assert_eq!(node.verdict(), Verdict::Stop);
        assert_eq!(
            bad_copy_error("truncated", HeadVerdict::Node(node.clone())),
            node
        );
    }

    const LIMITS: BodyLimits = BodyLimits {
        max_transactions: 100,
        max_payload: 5_000,
    };

    #[test]
    fn the_headers_own_claims_are_judged_against_the_limits_inclusively() {
        assert!(LIMITS.holds(0, 0));
        assert!(LIMITS.holds(100, 5_000));
        assert!(!LIMITS.holds(101, 0));
        assert!(!LIMITS.holds(0, 5_001));
        assert!(!LIMITS.holds(u32::MAX, u32::MAX));
    }

    #[test]
    fn a_header_over_a_limit_asks_neither_the_header_check_nor_the_witness() {
        for (count, length) in [(101, 10), (1, 5_001), (u32::MAX, u32::MAX)] {
            let counts = Counts::new();
            let within = LIMITS.holds(count, length);
            assert_eq!(
                counts.head_within(within, Ok(()), WitnessVerdict::Accepted),
                HeadVerdict::Fails
            );
            assert_eq!((counts.header.get(), counts.witness.get()), (0, 0));
        }
        // At the limits the head is judged and the witness is asked once.
        let counts = Counts::new();
        let within = LIMITS.holds(100, 5_000);
        assert_eq!(
            counts.head_within(within, Ok(()), WitnessVerdict::Accepted),
            HeadVerdict::Passes
        );
        assert_eq!((counts.header.get(), counts.witness.get()), (1, 1));
    }

    #[test]
    fn a_framing_fault_under_a_header_over_a_limit_is_the_blocks_with_no_signature_work() {
        let counts = Counts::new();
        let shape = (true, 2, WHOLE.saturating_add(7));
        for error in [BlockError::Truncated, BlockError::TrailingBytes] {
            let within = LIMITS.holds(101, 10);
            assert_eq!(
                row_zero_verdict(error, shape, || {
                    counts.head_within(within, Ok(()), WitnessVerdict::Accepted)
                }),
                ProcessError::Block(error.code())
            );
        }
        assert_eq!((counts.header.get(), counts.witness.get()), (0, 0));
    }

    #[test]
    fn a_framing_fault_is_a_bad_body_only_when_the_head_passes_and_the_code_stays() {
        for error in [BlockError::Truncated, BlockError::TrailingBytes] {
            let shape = (true, 2, WHOLE.saturating_add(7));
            let code = error.code();
            assert_eq!(
                row_zero_verdict(error, shape, || HeadVerdict::Passes),
                ProcessError::BadBody(code)
            );
            assert_eq!(
                row_zero_verdict(error, shape, || HeadVerdict::Fails),
                ProcessError::Block(code)
            );
            assert_eq!(
                row_zero_verdict(error, shape, || HeadVerdict::NotJudged("x")),
                ProcessError::NotJudged("x")
            );
            assert_eq!(
                row_zero_verdict(error, shape, || HeadVerdict::Node(ProcessError::Internal(
                    "y".to_owned()
                ))),
                ProcessError::Internal("y".to_owned())
            );
            assert_eq!(
                row_zero_verdict(error, shape, || HeadVerdict::Fails).code(),
                Some(code)
            );
        }
    }

    #[test]
    fn an_undecodable_transaction_is_a_bad_body_only_when_the_head_passes_and_the_code_stays() {
        let code = "format_unlisted";
        assert_eq!(
            undecodable_transaction_error(3, code, HeadVerdict::Passes),
            ProcessError::BadBody(code)
        );
        assert_eq!(
            undecodable_transaction_error(3, code, HeadVerdict::Fails),
            ProcessError::Transaction { index: 3, code }
        );
        assert_eq!(
            undecodable_transaction_error(3, code, HeadVerdict::NotJudged("x")),
            ProcessError::NotJudged("x")
        );
        assert_eq!(
            undecodable_transaction_error(
                3,
                code,
                HeadVerdict::Node(ProcessError::Internal("y".to_owned()))
            ),
            ProcessError::Internal("y".to_owned())
        );
    }

    #[test]
    fn a_block_that_is_no_framing_fault_never_asks_for_the_head() {
        let asked = Cell::new(0_u32);
        let head = || {
            asked.set(asked.get().saturating_add(1));
            HeadVerdict::Passes
        };
        let long = WHOLE.saturating_add(4_000);
        // Every length condition in front of the head: a header that does not read, a body of the
        // genesis height, a witness that is cut, and refusals that are no framing fault.
        let shapes = [
            (BlockError::Truncated, (false, 2, long)),
            (BlockError::TrailingBytes, (true, GENESIS_HEIGHT, long)),
            (BlockError::Truncated, (true, 2, WHOLE.saturating_sub(1))),
            (BlockError::TrailingBytes, (true, 2, 0)),
            (BlockError::HeaderVersionUnlisted, (true, 2, long)),
            (BlockError::BadScheme, (true, 2, long)),
        ];
        for (error, shape) in shapes {
            assert_eq!(
                row_zero_verdict(error, shape, head),
                ProcessError::Block(error.code())
            );
        }
        assert_eq!(asked.get(), 0);
        row_zero_verdict(BlockError::Truncated, (true, 2, long), head);
        assert_eq!(asked.get(), 1);
    }

    #[test]
    fn a_refusal_of_row_6_is_a_bad_body_only_when_the_witness_verifies() {
        let asked = Cell::new(0_u32);
        let asked_ref = &asked;
        let witness = |verdict| {
            move || {
                asked_ref.set(asked_ref.get().saturating_add(1));
                verdict
            }
        };
        let mismatches = [
            BodyRefusal::PayloadLengthMismatch,
            BodyRefusal::AmountOverflow,
            BodyRefusal::TotalFeeMismatch,
            BodyRefusal::PayloadRootMismatch,
            BodyRefusal::WitnessRootMismatch,
        ];
        for refusal in mismatches {
            let code = refusal.code();
            assert_eq!(
                body_error(refusal, true, witness(WitnessVerdict::Accepted)),
                ProcessError::BadBody(code)
            );
            assert_eq!(
                body_error(refusal, true, witness(WitnessVerdict::Rejected)),
                ProcessError::Block(code)
            );
            assert!(matches!(
                body_error(refusal, true, witness(WitnessVerdict::Unavailable)),
                ProcessError::NotJudged(_)
            ));
            // A header over a limit: the block's, with the same code, and no witness is asked.
            let asked_before = asked.get();
            assert_eq!(
                body_error(refusal, false, witness(WitnessVerdict::Accepted)),
                ProcessError::Block(code)
            );
            assert_eq!(asked.get(), asked_before);
        }
        assert_eq!(asked.get(), 15);
        // The limits are the block's whatever the witness is, and cost no signature.
        for refusal in [
            BodyRefusal::TooManyTransactions,
            BodyRefusal::PayloadTooLarge,
        ] {
            for within in [true, false] {
                assert_eq!(
                    body_error(refusal, within, witness(WitnessVerdict::Accepted)),
                    ProcessError::Block(refusal.code())
                );
            }
        }
        assert_eq!(asked.get(), 15);
    }

    #[test]
    fn the_verdict_of_each_refusal_of_row_6_with_a_head_that_passes() {
        let table = [
            (BodyRefusal::PayloadLengthMismatch, Verdict::BadBody),
            (BodyRefusal::AmountOverflow, Verdict::BadBody),
            (BodyRefusal::TotalFeeMismatch, Verdict::BadBody),
            (BodyRefusal::PayloadRootMismatch, Verdict::BadBody),
            (BodyRefusal::WitnessRootMismatch, Verdict::BadBody),
            (BodyRefusal::TooManyTransactions, Verdict::InvalidBlock),
            (BodyRefusal::PayloadTooLarge, Verdict::InvalidBlock),
        ];
        for (refusal, verdict) in table {
            let error = body_error(refusal, true, || WitnessVerdict::Accepted);
            assert_eq!(error.verdict(), verdict, "{}", refusal.code());
            assert_eq!(error.code(), Some(refusal.code()));
        }
    }
}
