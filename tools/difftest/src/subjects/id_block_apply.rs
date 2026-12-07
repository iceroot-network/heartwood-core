//! `block_apply`: a block of a scenario record judged against the state of a stored chain.
//!
//! The record names a chain and a height. The genesis block and the first `after_height - 1`
//! blocks of `vectors/id/chains/<chain>.json` are applied by the production state machine and
//! handlers (the signatures in them are the real ones, judged by the handlers); then the record's
//! block is applied the same way. An accepted block answers with its id and the height digest of
//! the state after it; a refused block answers with the specification's code of the refusal. A
//! block or transaction the decoders cannot read, or a state the handlers cannot judge, is a fault
//! of the harness or the vectors and is reported as one, never as a refusal.

use heartwood_primitives::hex;
use serde_json::json;

use super::id_rules::start;
use super::{Case, Outcome, Verdict, bytes, failed, number, output, refused, text};

/// The answer of the production code to the block of `case`.
pub(super) fn block_apply(case: &Case<'_>) -> Outcome<Verdict> {
    let name = text(case.input, "chain")?;
    let after = usize::try_from(number(case.input, "after_height")?)
        .map_err(|_| failed("after_height does not fit"))?;
    let block = bytes(case.input, "block")?;
    let (mut chain, later) = start(name).map_err(failed)?;
    let prefix = after
        .checked_sub(1)
        .ok_or_else(|| failed("after_height is below 1"))?;
    if prefix > later.len() {
        return Err(failed(format!(
            "{name} has {} later blocks, the record wants {prefix}",
            later.len()
        )));
    }
    for (index, wire) in later.iter().take(prefix).enumerate() {
        chain
            .apply(wire)
            .map_err(|e| failed(format!("{name}: block {}: {e}", index.saturating_add(2))))?;
    }
    match chain.apply(&block) {
        Ok(()) => {
            let digests = chain.digests().map_err(failed)?;
            output(json!({
                "accepted": true,
                "block_id": hex::encode(chain.tip_id().as_bytes()),
                "csd2_height_digest": hex::encode(&digests.height_digest),
            }))
        }
        Err(error) => match error.code() {
            Some(code) => refused(code),
            None => Err(failed(format!("the block could not be judged: {error}"))),
        },
    }
}
