//! The block witness against the producer's consensus key (`docs/spec/blocks.md`, Block witness,
//! and Validity row 7).
//!
//! The key is not carried in a block: the verifier takes the producer's consensus key from the
//! state, which holds the key in force for the round the block is in (a replacement key is
//! enacted at the start of its round and is not read before). A signature by another validator's
//! key, or by a key that is still pending, is a signature that does not verify here.

use heartwood_crypto::blocks::{BlockHeader, BlockId, BlockWitness};
use heartwood_primitives::mldsa::{CrossCheckPolicy, InputKind, VerifyOutcome};
use heartwood_primitives::signing::verify_outcome;
use heartwood_primitives::{Address, AnyPublicKey, SigningScope, SigningTag};

use crate::errors::StateError;
use crate::machine::State;
use crate::slot_rounds::RoundRules;

/// What checking a block witness found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WitnessVerdict {
    /// The signature verifies under the producer's consensus key.
    Accepted,
    /// It does not: the block is refused (`bad_block_signature`).
    Rejected,
    /// This node could not judge (its verifier is unavailable): nothing is held against the
    /// block or its sender.
    Unavailable,
}

impl State {
    /// Check `witness` as the signature of the block `id` by the header's producer, for the block
    /// after the tip under `rules`, with the cross-check `policy`: the key is the
    /// one of the block's own round ([`State::consensus_key_for_next`]), so that by slot the block
    /// that opens a round is verified against the pending key its producer has when the round
    /// start enacts it. `block_time` is the milestone's. Call it before the block is applied.
    #[allow(clippy::too_many_arguments)]
    pub fn verify_block_witness_in(
        &self,
        rules: &RoundRules,
        block_time: u16,
        scope: &SigningScope,
        policy: &CrossCheckPolicy,
        header: &BlockHeader,
        id: &BlockId,
        witness: &BlockWitness,
    ) -> Result<WitnessVerdict, StateError> {
        let producer = Address::from_bytes(header.producer);
        let key = self.consensus_key_for_next(rules, block_time, header.timestamp, &producer)?;
        Ok(verify_with(key.as_ref(), scope, policy, id, witness))
    }
}

/// The verdict of `witness` as the signature of the block `id` under `key`; no key (no
/// validator) and the genesis witness are rejected.
pub fn verify_with(
    key: Option<&AnyPublicKey>,
    scope: &SigningScope,
    policy: &CrossCheckPolicy,
    id: &BlockId,
    witness: &BlockWitness,
) -> WitnessVerdict {
    let BlockWitness::Signature(signature) = witness else {
        return WitnessVerdict::Rejected;
    };
    let Some(key) = key else {
        return WitnessVerdict::Rejected;
    };
    let message = scope.message(SigningTag::Block, id.as_bytes());
    match verify_outcome(policy, InputKind::ConsensusObject, key, &message, signature) {
        VerifyOutcome::Accepted => WitnessVerdict::Accepted,
        VerifyOutcome::Rejected => WitnessVerdict::Rejected,
        VerifyOutcome::Unavailable => WitnessVerdict::Unavailable,
    }
}
