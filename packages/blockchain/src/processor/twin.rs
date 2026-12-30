//! A second block of a slot judged before a copy of the state is taken back to its parent (the
//! node's take-in of a block that collides with one it holds). Rows 0 to 7 run in their order, the
//! same code as on the copy ([`super::judge_rows`]); what they ask of the state at the parent is
//! answered from the node's block at the same height on the same parent, with the same producer
//! and slot, which that state passed:
//!
//! - rows 1 to 5 read the height, the parent, the slot and the producer, which are the block's;
//! - finality rules 1 and 4: rule 1 reads only the header; rule 4 compares the set hash with the
//!   value the state gives for the block's height and slot, which is the block's set hash;
//! - rules 2 and 3: rule 2 compares `MHP` with the value the parent's tally gives, which is the
//!   block's `MHP`; rule 3 walks the chain below the parent with the tally's reach, which the tip's
//!   tally holds too (the parameters are set at the anchor and kept by a re-anchor);
//! - row 7: the key in force for the round is the one that verifies the block's own witness; it is
//!   looked for among the producer's consensus keys at the tip (the current one, then a pending
//!   one); the signed message carries the key, so no other key verifies that witness;
//! - the milestone values of the slot are the block's ([`Twin::params`] by slot, the context's by
//!   height), and a slot with values gives no slot refusal.
//!
//! Anything else (another header, no key that verifies the block's witness) is answered with the
//! node's error, which ends the judgement here: the copy judges the block as before. So a verdict
//! found here is the copy's, only sooner.
//!
//! A block of another height or parent ([`unsigned_before_copy`]) is refused before the copy when
//! its witness verifies under none of its producer's consensus keys at the tip and those hold every
//! key the state at its parent could verify it under ([`Signer::settled`]): the copy takes no such
//! block. Row 0 and the header's limits of row 6 are judged first, as the copy would.

use std::cell::OnceCell;

use heartwood_crypto::Params;
use heartwood_crypto::blocks::{
    BlockHeader, BlockId, BlockWitness, decode_block_head, encode_header,
};
use heartwood_database::BlockRow;
use heartwood_finality::Tally;
use heartwood_state::block_witness::{WitnessVerdict, verify_with};
use heartwood_state::slot_rounds::slot_of;
use heartwood_state::validators::ValidatorKeys;
use heartwood_state::{ApplyContext, State, StateError};

use super::body::{BodyLimits, BodyRefusal};
use super::finality_rules::{ChainReader, judge_enforced};
use super::header_fields::{judge_lifted, lifted_anywhere};
use super::{
    BAD_BLOCK_SIGNATURE, HeadJudge, IncomingBlock, ProcessContext, ProcessError, RowValues,
    Verdict, judge_rows, peek_header,
};
use crate::branch::stored_header;
use crate::chain_state::round_rules;

/// What the node knows of the parent of a second block of a slot without a copy of the state.
#[derive(Debug, Clone, Copy)]
pub struct Twin<'a> {
    /// The row of the node's block at the height of the block.
    pub block: &'a BlockRow,
    /// The milestone values in force for that block on a chain by slot (by height the values of
    /// the context are taken, as on the copy).
    pub params: &'a Params,
    /// The state at the node's tip: the producer's consensus keys and the tally's parameters.
    pub tip: &'a State,
}

const ACCEPTED: WitnessVerdict = WitnessVerdict::Accepted;

/// The node's error that sends the block to the copy.
const UNDECIDED: &str = "only a copy of the state at the parent can tell";

/// The answers of the state at the parent, read from the node's block on that parent.
struct TwinJudge<'a> {
    /// The header of the node's block.
    other: BlockHeader,
    /// Its id and witness.
    other_id: BlockId,
    other_witness: BlockWitness,
    block_time: u16,
    lifted: bool,
    enforced: bool,
    /// The producer's keys at the tip: its current consensus key, then a pending one.
    keys: &'a ValidatorKeys,
    tally: Option<&'a Tally>,
    chain: Option<ChainReader<'a>>,
    /// The signing scope and the verification policy of the block's height.
    apply: ApplyContext<'a>,
    /// Whether the pending key (not the current one) verifies the node's block, looked for once;
    /// `None` inside when neither does.
    key: OnceCell<Option<bool>>,
}

impl TwinJudge<'_> {
    /// Whether `header` has the height, the parent, the producer and the slot of the node's block.
    fn same(&self, header: &BlockHeader) -> bool {
        let slot = |timestamp| slot_of(timestamp, self.block_time).ok();
        header.height == self.other.height
            && header.previous_block == self.other.previous_block
            && header.producer == self.other.producer
            && slot(header.timestamp).is_some_and(|at| Some(at) == slot(self.other.timestamp))
    }
}

impl HeadJudge for TwinJudge<'_> {
    fn header(&self, header: &BlockHeader) -> Result<(), StateError> {
        match self.same(header) {
            true => Ok(()),
            false => Err(StateError::Invariant(UNDECIDED)),
        }
    }

    fn fields(&self, header: &BlockHeader) -> Result<(), ProcessError> {
        self.header(header)?;
        if !self.lifted {
            return Ok(());
        }
        judge_lifted(header, || Ok(self.other.validator_set_hash))?;
        if !self.enforced {
            return Ok(());
        }
        let expected = Some(self.other.max_height_prevoted);
        judge_enforced(header, (self.tally, expected), self.chain)
    }

    fn witness_checked(
        &self,
        header: &BlockHeader,
        id: &BlockId,
        witness: &BlockWitness,
    ) -> Result<WitnessVerdict, StateError> {
        self.header(header)?;
        let (scope, policy) = (self.apply.scope, self.apply.policy);
        let current = Some(&self.keys.consensus.key);
        let pending = (self.keys.pending_consensus.as_ref()).map(|(record, _)| &record.key);
        let pick = |pending_one: bool| if pending_one { pending } else { current };
        let found = self.key.get_or_init(|| {
            let (other, signed) = (&self.other_id, &self.other_witness);
            [false, true].into_iter().find(|pending_one| {
                let key = pick(*pending_one);
                key.is_some() && verify_with(key, scope, policy, other, signed) == ACCEPTED
            })
        });
        let pending_one = found.ok_or(StateError::Invariant(UNDECIDED))?;
        Ok(verify_with(pick(pending_one), scope, policy, id, witness))
    }
}

/// The refusal the processor would give `block` on a copy of the state taken back to its parent,
/// found from `twin` without the copy: an invalid block, a bad body or a slot not started. `None`
/// where the copy must judge it (and for a block that rows 0 to 7 pass).
pub(super) fn refusal_before_copy(
    ctx: &ProcessContext<'_>,
    block: &IncomingBlock,
    twin: &Twin<'_>,
) -> Option<ProcessError> {
    let milestones = ctx.milestones;
    let rules = round_rules(milestones, ctx.apply.height).ok()?;
    let may_lift = lifted_anywhere(milestones);
    let peeked = peek_header(&block.bytes, may_lift)?;
    let params = match rules.is_by_slot() {
        true => twin.params,
        false => ctx.apply.params,
    };
    let other = stored_header(twin.block);
    let mut head = encode_header(&other).ok()?;
    head.extend_from_slice(&twin.block.witness);
    let head = decode_block_head(&head, |_, _| true, true).ok()?;
    let validators = twin.tip.ledger().validators();
    let record = (validators.iter()).find(|record| *record.account.as_bytes() == other.producer)?;
    // As the copy reads them: by slot under the values of the block's round, by height under those
    // of its height.
    let lifted = may_lift
        && match rules.is_by_slot() {
            true => params.lifts_finality_fields(),
            false => milestones.at(peeked.height).lifts_finality_fields(),
        };
    let judge = TwinJudge {
        other,
        other_id: head.id,
        other_witness: head.witness,
        block_time: params.block_time?,
        lifted,
        enforced: lifted && milestones.enforces_finality_rules_at(ctx.apply.height),
        keys: &record.keys,
        tally: twin.tip.tally(),
        chain: ctx.chain,
        apply: ctx.apply,
        key: OnceCell::new(),
    };
    if *head.id.as_bytes() != twin.block.id
        || peeked.height != ctx.apply.height
        || !judge.same(&peeked)
    {
        return None;
    }
    let values = RowValues {
        milestones,
        rules: &rules,
        params,
        lifted,
        now: ctx.now,
        slot_refusal: None,
        held_ahead: ctx.held_ahead,
    };
    match judge_rows(&judge, &values, &block.bytes) {
        Err(refusal)
            if matches!(
                refusal.verdict(),
                Verdict::InvalidBlock | Verdict::BadBody | Verdict::Later
            ) =>
        {
            Some(refusal)
        }
        _ => None,
    }
}

/// What the node knows of the producer of a block taken in, for
/// [`BlockProcess::unsigned_before_copy`](super::BlockProcess::unsigned_before_copy).
#[derive(Debug, Clone, Copy)]
pub struct Signer<'a> {
    /// The state at the node's tip: the producer's consensus keys.
    pub tip: &'a State,
    /// Whether the producer's consensus key at the tip was its consensus key at the block's
    /// parent already, so that the tip's two keys (that one and a pending one) hold the key the
    /// state at the parent verifies the block under. A pending key is enacted at the first or the
    /// second round start after its block and no key update replaces a pending key, so a key of
    /// the genesis block, and a key registered below the parent at least two rounds before the
    /// parent's round, are settled. A producer with no record at the tip had none at the parent.
    pub settled: bool,
    /// The milestone values in force for the block on a chain by slot, as the copy reads them
    /// (by height the values of the context are taken); `None` when the chain cannot tell.
    pub params: Option<&'a Params>,
}

/// The answers of the state at the parent for a block whose witness verifies under no key the
/// state at the parent can use: rows 1 to 5 are left open, and the judgement stops where the
/// rules of the finality fields would start, with the block's signature refused.
struct Unsigned;

impl HeadJudge for Unsigned {
    fn header(&self, _header: &BlockHeader) -> Result<(), StateError> {
        Ok(())
    }

    fn fields(&self, _header: &BlockHeader) -> Result<(), ProcessError> {
        Err(ProcessError::Block(BAD_BLOCK_SIGNATURE))
    }

    fn witness_checked(
        &self,
        _header: &BlockHeader,
        _id: &BlockId,
        _witness: &BlockWitness,
    ) -> Result<WitnessVerdict, StateError> {
        Ok(WitnessVerdict::Rejected)
    }
}

/// The refusal the copy cannot avoid for `block` (`None` where the copy must judge it), when its
/// witness verifies under none of its producer's consensus keys at the tip and `signer` says
/// those hold the key the state at the parent would use (the signed message carries the key, so
/// no other key verifies it):
///
/// - row 0 (the bytes, every transaction) and a slot that has not started give what the copy
///   gives, for they come before rows 1 to 5 there;
/// - then a header over a limit of row 6 (`block.maxTransactions`, `block.maxPayload`) is
///   refused with the limit's code, and anything else as `bad_block_signature`;
/// - both are the block's, or where finality is enforced a bad object (held like a bad body, as
///   the copy holds a rule 2 or rule 3 refusal under a witness that does not verify, which it
///   judges before row 6 and only once rows 1 to 5 pass, so it cannot be told here).
pub(super) fn unsigned_before_copy(
    ctx: &ProcessContext<'_>,
    block: &IncomingBlock,
    signer: &Signer<'_>,
) -> Option<ProcessError> {
    let validators = signer.tip.ledger().validators();
    if let Ok(head) = decode_block_head(&block.bytes, |_, _| true, true) {
        let producer = head.header.producer;
        let record = (validators.iter()).find(|record| *record.account.as_bytes() == producer);
        let keys = record.map(|record| {
            let pending = (record.keys.pending_consensus.as_ref()).map(|(record, _)| &record.key);
            [Some(&record.keys.consensus.key), pending]
        });
        let (scope, policy) = (ctx.apply.scope, ctx.apply.policy);
        let verify = |key| verify_with(Some(key), scope, policy, &head.id, &head.witness);
        if (keys.into_iter().flatten().flatten()).any(|key| verify(key) != WitnessVerdict::Rejected)
        {
            return None;
        }
    }
    if !signer.settled {
        return None;
    }
    let milestones = ctx.milestones;
    let rules = round_rules(milestones, ctx.apply.height).ok()?;
    let may_lift = lifted_anywhere(milestones);
    let header = peek_header(&block.bytes, may_lift)?;
    let params = match rules.is_by_slot() {
        true => signer.params?,
        false => ctx.apply.params,
    };
    let lifted = may_lift
        && match rules.is_by_slot() {
            true => params.lifts_finality_fields(),
            false => milestones.at(header.height).lifts_finality_fields(),
        };
    let values = RowValues {
        milestones,
        rules: &rules,
        params,
        lifted,
        now: ctx.now,
        slot_refusal: None,
        held_ahead: ctx.held_ahead,
    };
    match judge_rows(&Unsigned, &values, &block.bytes) {
        Err(ProcessError::Block(BAD_BLOCK_SIGNATURE)) => {}
        Err(refusal @ (ProcessError::Block(_) | ProcessError::Transaction { .. })) => {
            return Some(refusal);
        }
        Err(later @ ProcessError::Later { .. }) => return Some(later),
        _ => return None,
    }
    // Where finality is enforced the copy judges rules 2 and 3 before row 6, and holds a refusal
    // of theirs under such a witness as a bad object: what follows is held so too, never worse.
    let enforced = lifted && milestones.enforces_finality_rules_at(ctx.apply.height);
    let held = |code| match enforced {
        true => ProcessError::BadObject(code),
        false => ProcessError::Block(code),
    };
    let limits = BodyLimits::of(params)?;
    if header.number_of_transactions > limits.max_transactions {
        return Some(held(BodyRefusal::TooManyTransactions.code()));
    }
    if header.payload_length > limits.max_payload {
        return Some(held(BodyRefusal::PayloadTooLarge.code()));
    }
    Some(held(BAD_BLOCK_SIGNATURE))
}
