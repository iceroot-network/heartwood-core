//! `EVIDENCE` (0/1, `operations.md` section 7.14): the rules of stage 3 in the order of the table
//! (EVR-1, 2, 3, 4, 8, 5, 6, 7, 10, 11), stage 5 (EVR-9: the two header witnesses under the keys in
//! force for the accused in each header's round) and the effects. The transaction has no sender:
//! stages 2 and 4 and the common effects do not apply to it.
//!
//! The rules read the book of the penalties through the block's [`EvidenceScope`]: the book after
//! the parent with the changes of the transactions before it in the block. The block's round and
//! height are the carrying block's; in the pool, the next block's.

use heartwood_crypto::transactions::types::EvidenceBody;
use heartwood_primitives::Address;
use heartwood_state::finality::penalties::{
    Barred, Evidence, EvidenceScope, FinalityParams, HeaderVotes, KeysInForce, PenaltyRecord,
    StructureError, WitnessError, already_penalized, barred, penalty, structure,
};
use heartwood_state::{ApplyContext, Ledger, Refusal, StateError};

use crate::errors::TxError;

/// The first height at which the finality rules are enforced on a network created with
/// `finality.rulesFrom` (`operations.md` 7.14, EVR-2): the block above the genesis block.
pub const FIRST_ENFORCED_HEIGHT: u32 = 2;

/// An `EVIDENCE` that passed stage 3: the object, its accused, its pair and the record it leaves.
#[derive(Debug, Clone)]
pub struct Judged {
    evidence: Evidence,
    accused: Address,
    record: PenaltyRecord,
}

impl Judged {
    /// The accused validator.
    pub fn accused(&self) -> Address {
        self.accused
    }
}

/// What stage 3 reads of an `EVIDENCE`, as plain values: the two headers' fields, their rounds
/// (`None`: a slot with no round), the carrying block's round and height, whether the accused is a
/// registered validator, whether an earlier `EVIDENCE` of the block accuses it, its last penalty
/// and whether the pair is recorded.
#[derive(Debug, Clone, Copy)]
pub struct Facts<'a> {
    /// Header A's fields and header B's.
    pub headers: (HeaderVotes, HeaderVotes),
    /// Each header's round.
    pub header_rounds: (Option<u32>, Option<u32>),
    /// `r` and the height of the carrying block.
    pub block: (u32, u32),
    /// Whether the accused is a registered validator.
    pub registered: bool,
    /// Whether an earlier `EVIDENCE` of the block accuses it.
    pub accused_in_block: bool,
    /// Its last penalty.
    pub last: Option<&'a PenaltyRecord>,
    /// Whether the ordered pair of the two block ids is recorded under it.
    pub pair_recorded: bool,
}

/// The rules of stage 3 on plain values, in the order of the table of section 7.14 (EVR-1, 2, 3,
/// 4, 8, 5, 6, 7, 10, 11): the record the evidence leaves, or the first refusal.
pub fn stage_three(facts: &Facts<'_>, params: &FinalityParams) -> Result<PenaltyRecord, Refusal> {
    let (a, b) = &facts.headers;
    let (round, height) = facts.block;
    let verdict = structure(a, b, FIRST_ENFORCED_HEIGHT);
    match verdict {
        Err(StructureError::DifferentProducers) => return Err(Refusal::EvidenceProducersDiffer),
        Err(StructureError::BelowFirstHeight) => return Err(Refusal::EvidenceHeight),
        _ => {}
    }
    let rounds = match facts.header_rounds {
        (Some(x), Some(y)) if x <= round && y <= round => (x, y),
        _ => return Err(Refusal::EvidenceHeight),
    };
    if verdict.is_err() {
        return Err(Refusal::EvidenceNotContradicting);
    }
    if !facts.registered {
        return Err(Refusal::EvidenceNotValidator);
    }
    if facts.accused_in_block {
        return Err(Refusal::EvidenceAccusedTwice);
    }
    match facts.last.and_then(|record| barred(round, record)) {
        Some(Barred::Jailed) => return Err(Refusal::EvidenceAccusedJailed),
        Some(Barred::Withheld) => return Err(Refusal::EvidenceAccusedWithheld),
        None => {}
    }
    if facts.pair_recorded {
        return Err(Refusal::EvidencePairRecorded);
    }
    if already_penalized(facts.last, rounds) {
        return Err(Refusal::EvidenceAlreadyPenalized);
    }
    penalty(round, height, params).map_err(|_| Refusal::EvidenceRoundOverflow)
}

/// Stage 3 of `body` in the block of `scope`, against `ledger`: [`stage_three`] of what they hold.
pub fn judge(
    scope: &EvidenceScope<'_>,
    ledger: &Ledger,
    body: &EvidenceBody,
) -> Result<Judged, TxError> {
    let evidence = Evidence::decode(body.object())
        .map_err(|_| StateError::Invariant("a decoded EVIDENCE body does not read again"))?;
    let (a, b) = (evidence.first(), evidence.second());
    let accused = Address::from_bytes(a.header().producer);
    let pair = evidence.pair();
    let view = scope.view();
    let facts = Facts {
        headers: (a.votes(), b.votes()),
        header_rounds: (scope.round_of(a.header()), scope.round_of(b.header())),
        block: (scope.round, scope.height),
        registered: ledger.validators().get(&accused).is_some(),
        accused_in_block: view.accused_in_block(&accused),
        last: view.record_of(&accused),
        pair_recorded: view.pair_recorded(&accused, (*pair.0.as_bytes(), *pair.1.as_bytes())),
    };
    let record = stage_three(&facts, &scope.params)?;
    Ok(Judged {
        evidence,
        accused,
        record,
    })
}

/// Stage 5 (EVR-9): each witness signs its header under the consensus key in force for the accused
/// in that header's round. A verifier that could not judge holds nothing against the object
/// ([`TxError::Unjudged`]).
pub fn verify(
    ctx: &ApplyContext<'_>,
    scope: &EvidenceScope<'_>,
    ledger: &Ledger,
    judged: &Judged,
) -> Result<(), TxError> {
    let keys = KeysInForce {
        ledger,
        view: scope.view(),
        rounds: scope.rounds,
        block_time: scope.block_time,
    };
    match (judged.evidence).check_witnesses(&ctx.scope.chain, ctx.policy, &keys) {
        Ok(()) => Ok(()),
        Err(WitnessError::Unavailable(_)) => Err(TxError::Unjudged),
        Err(WitnessError::NoKey(_) | WitnessError::Rejected(_)) => {
            Err(Refusal::EvidenceSignature.into())
        }
    }
}

/// The effects, in the order of section 7.14: the pair recorded under the accused, the round of
/// the last penalty, the jail and the withheld bounds and the evidence height.
pub fn record(scope: &mut EvidenceScope<'_>, judged: Judged) {
    let pair = judged.evidence.pair();
    (scope.delta).record(
        judged.accused,
        (*pair.0.as_bytes(), *pair.1.as_bytes()),
        judged.record,
    );
}

/// Stage 3, stage 5 and the effects of `body` in the block of `scope`.
pub fn apply(
    ctx: &ApplyContext<'_>,
    scope: &mut EvidenceScope<'_>,
    ledger: &Ledger,
    body: &EvidenceBody,
) -> Result<(), TxError> {
    let judged = judge(scope, ledger, body)?;
    verify(ctx, scope, ledger, &judged)?;
    record(scope, judged);
    Ok(())
}
