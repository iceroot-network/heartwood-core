//! Stage 5 for a key introduced with a proof of possession (`SECOND_KEY_REGISTER`, `KEY_ROTATE`).
//!
//! The proof is the new key's signature over the digest that names the role, the sender's address
//! and the nonce, in the signing scope of the block (`transactions.md`). A verifier that cannot
//! judge in this process is not a refusal of the transaction ([`TxError::Unjudged`]).

use heartwood_crypto::transactions::types::{ProvenKey, proof_digest};
use heartwood_primitives::mldsa::{InputKind, VerifyOutcome};
use heartwood_primitives::signing;
use heartwood_primitives::{KeyRole, SigningTag};
use heartwood_state::Refusal;

use crate::errors::TxError;
use crate::handlers::TxEnv;

/// Verify `proven` for `role` as the sender's key at the transaction's nonce (`bad_proof`).
pub fn verify_proven_key(
    env: &TxEnv<'_>,
    role: KeyRole,
    proven: &ProvenKey,
) -> Result<(), TxError> {
    let digest = proof_digest(role, env.sender.as_bytes(), env.nonce, &proven.key);
    let message = env.ctx.scope.message(SigningTag::Proof(role), &digest);
    match signing::verify_outcome(
        env.ctx.policy,
        InputKind::Transaction,
        &proven.key,
        &message,
        &proven.proof,
    ) {
        VerifyOutcome::Accepted => Ok(()),
        VerifyOutcome::Rejected => Err(Refusal::BadProof.into()),
        VerifyOutcome::Unavailable => Err(TxError::Unjudged),
    }
}
