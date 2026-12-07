//! `/finality/proof` (`docs/spec/api.md` section 4.28): a proof that a block is final, for a
//! verifier that trusts an earlier final block (`docs/finality.md` section 15).
//!
//! The request names the target (`block_identifier`, an index, a hash or both), the verifier's
//! trusted point (`trusted_block_identifier`, the index and the hash, both required) and whether
//! the proof is extended for the successor point (`successor`, default false). The request has
//! no list and no field of free length: its size is bounded by the edge's body limit, and each
//! field is judged before it is used (a hash is 64 lowercase hexadecimal characters, an index a
//! whole number). Both blocks are looked up on the chain of the tip the answer is stamped with,
//! on every network, then the trusted block must lie below the target; a network that does not
//! enforce finality then answers the stamp and `enforced: false`. On a network that enforces it the
//! node's builder ([`crate::views::FinalityProofSource`]) reads the store at that tip: a block above
//! the finalized height gives `final: false` and no proof, never a guess; the proof's bytes are sent
//! in hexadecimal.

use serde_json::{Map, Value, json};

use crate::context::ApiContext;
use crate::controllers::finality::enforced;
use crate::errors::ApiError;
use crate::render;
use crate::request::{Fields, PartialBlock, resolve_block_at};
use crate::response::{self, Answer, Reply, block_identifier};
use crate::text;
use crate::views::{BlockAt, ProofOutcome, ProofQuery};

/// The members of the answer beyond the stamp on a network that enforces finality, in the order
/// the answer writes them; the last four only when `final` is true.
pub const PROOF_MEMBERS: [&str; 9] = [
    "enforced",
    "target",
    "trusted",
    "final",
    "finalized_height",
    "finalizing_index",
    "complete",
    "successor",
    "proof",
];

/// The `details.refusal` of a trusted block at or above the target.
pub const TRUSTED_ABOVE_TARGET: &str = "trusted_above_target";
/// The `details.refusal` of a span across an applied recovery record.
pub const PROOF_CROSSES_RECOVERY: &str = "proof_crosses_recovery";
/// The `details.refusal` of a change followed by more headers than a proof holds before it is final.
pub const SEGMENT_OVER_LIMIT: &str = "segment_over_limit";
/// The `details.refusal` of a count that cannot become final: more seats are silent than the margin
/// `N - T` allows.
pub const TOO_MANY_SILENT_SEATS: &str = "too_many_silent_seats";

/// The field of the trusted point.
const TRUSTED: &str = "trusted_block_identifier";

fn at(block: &heartwood_database::StoredBlock) -> BlockAt {
    BlockAt {
        height: block.block.height,
        id: block.block.id,
    }
}

fn named(block: BlockAt) -> Value {
    block_identifier(block.height, &block.id)
}

/// `/finality/proof`.
pub async fn proof(context: &ApiContext, fields: &Fields) -> Answer {
    // The shapes first, in the order of the request's fields, then the lookups.
    let target = PartialBlock::read(fields, "block_identifier")?;
    fields.req_object(TRUSTED, &["index", "hash"], &["index", "hash"])?;
    let trusted = PartialBlock::read(fields, TRUSTED)?;
    let successor = fields.flag("successor", false)?;
    let (tip, _) = render::head(context);
    let target = at(&*resolve_block_at(context, tip, target).await?);
    let trusted = at(&*resolve_block_at(context, tip, trusted).await?);
    if trusted.height >= target.height {
        return Err(ApiError::invalid(TRUSTED_ABOVE_TARGET, Some(TRUSTED)));
    }
    let mut answer: Map<String, Value> = response::stamp_at(context, tip)?;
    if !enforced(context) {
        answer.insert("enforced".into(), json!(false));
        return Ok(Reply::ok(answer));
    }
    let source = context
        .chain
        .finality_proofs()
        .ok_or_else(ApiError::unavailable)?;
    let query = ProofQuery {
        tip,
        target,
        trusted,
        successor,
    };
    let read = source.finality_proof(query).await?;
    // A read of another tip is a view caught between two commits: the request may be repeated.
    if read.tip != tip {
        return Err(ApiError::unavailable());
    }
    let built = match read.outcome {
        ProofOutcome::NotFinal => None,
        ProofOutcome::Proof(built) => Some(built),
        ProofOutcome::CrossesRecovery { round } => {
            return Err(ApiError::invalid(PROOF_CROSSES_RECOVERY, None).with("round", round));
        }
        ProofOutcome::SegmentOverLimit { height } => {
            return Err(ApiError::invalid(SEGMENT_OVER_LIMIT, None).with("height", height));
        }
        ProofOutcome::TooManySilentSeats { silent, margin } => {
            return Err(ApiError::invalid(TOO_MANY_SILENT_SEATS, None)
                .with("silent", silent)
                .with("margin", margin));
        }
    };
    answer.insert("enforced".into(), json!(true));
    let shown = built.as_ref().map_or(target, |built| built.target);
    answer.insert("target".into(), named(shown));
    answer.insert("trusted".into(), named(trusted));
    answer.insert("final".into(), json!(built.is_some()));
    answer.insert("finalized_height".into(), json!(read.finalized_height));
    if let Some(built) = built {
        answer.insert("finalizing_index".into(), json!(built.finalizing_height));
        answer.insert("complete".into(), json!(built.complete));
        answer.insert("successor".into(), json!(built.successor));
        answer.insert("proof".into(), json!(text::hex_text(&built.bytes)));
    }
    Ok(Reply::ok(answer))
}

#[cfg(test)]
mod tests;
