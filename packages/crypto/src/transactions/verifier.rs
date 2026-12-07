//! Checking the signatures of transactions against the account's authentication record.
//!
//! The record (`docs/spec/transactions.md`, "Who signs") decides which members must sign: the
//! account key alone; the account key and the second key, both; or at least the threshold of a
//! multisig account's members. The members present are compared first (`witness_members`), and
//! then every signature is verified, member 0 first (`bad_signature`).

use heartwood_primitives::AnyPublicKey;
use heartwood_primitives::mldsa::{CrossCheckPolicy, InputKind, VerifyOutcome};
use heartwood_primitives::signing::{self, SigningMessage, SigningScope, SigningTag};

use super::codec::{OperationBody, Transaction, Witness};
use super::signer::signing_payload;
use crate::assets::Swap;

/// What an account's authentication record requires of a transaction's witness.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Authentication {
    /// The account key on record: member 0 signs.
    Key(AnyPublicKey),
    /// The account key and a second key: members 0 and 1 sign, both.
    KeyAndSecond {
        /// The account key.
        account: AnyPublicKey,
        /// The second key.
        second: AnyPublicKey,
    },
    /// A multisig account: at least `threshold` distinct members sign; the member index is the
    /// index in `members`.
    Multisig {
        /// The number of members that must sign.
        threshold: u8,
        /// The member keys, in order.
        members: Vec<AnyPublicKey>,
    },
}

impl Authentication {
    /// The record of an account that has no key on record and sends its first transaction: the
    /// key that transaction carries.
    pub fn from_carried_key<O>(transaction: &Transaction<O>) -> Option<Authentication> {
        transaction.carried_key().cloned().map(Authentication::Key)
    }

    /// The key of `member`, if the record has one at that index.
    fn key_of(&self, member: u8) -> Option<&AnyPublicKey> {
        match (self, member) {
            (Authentication::Key(key), 0) => Some(key),
            (Authentication::KeyAndSecond { account, .. }, 0) => Some(account),
            (Authentication::KeyAndSecond { second, .. }, 1) => Some(second),
            (Authentication::Multisig { members, .. }, index) => members.get(usize::from(index)),
            _ => None,
        }
    }

    /// Whether the members present are exactly those the record requires.
    fn members_ok(&self, present: &[u8]) -> bool {
        match self {
            Authentication::Key(_) => present == [0],
            Authentication::KeyAndSecond { .. } => present == [0, 1],
            Authentication::Multisig { threshold, members } => {
                // The members are strictly increasing (the decoder checked it), so they are
                // distinct; each must be below the member count and there must be enough.
                present.len() >= usize::from(*threshold)
                    && present.iter().all(|&m| usize::from(m) < members.len())
            }
        }
    }
}

/// The signatures of a transaction were not accepted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VerifyError {
    /// The members that signed are not the members the record requires (`witness_members`).
    WitnessMembers,
    /// A signature does not verify under the key of its member (`bad_signature`).
    BadSignature {
        /// The member whose signature failed.
        member: u8,
    },
    /// The verifier could not judge here (the self-test has not passed in this process): nothing
    /// is known of the signature, and the sender is not at fault.
    Unavailable,
}

impl VerifyError {
    /// The stable code of the refusal; `Unavailable` has none because it is not a verdict.
    pub fn code(&self) -> Option<&'static str> {
        match self {
            VerifyError::WitnessMembers => Some("witness_members"),
            VerifyError::BadSignature { .. } => Some("bad_signature"),
            VerifyError::Unavailable => None,
        }
    }
}

impl core::fmt::Display for VerifyError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            VerifyError::WitnessMembers => f.write_str("witness_members"),
            VerifyError::BadSignature { member } => {
                write!(f, "bad_signature: member {member}")
            }
            VerifyError::Unavailable => f.write_str("the signature verifier is unavailable"),
        }
    }
}

impl std::error::Error for VerifyError {}

impl Authentication {
    /// Check `entries` against this record over `message`: the members present first
    /// (`witness_members`), then every signature, member 0 first (`bad_signature`). It is the one
    /// function behind a transaction's witness and a swap offer's witness, so that the two framings
    /// cannot drift.
    pub fn verify_entries(
        &self,
        entries: &[Witness],
        message: &SigningMessage,
        policy: &CrossCheckPolicy,
    ) -> Result<(), VerifyError> {
        let present: Vec<u8> = entries.iter().map(|w| w.member).collect();
        if !self.members_ok(&present) {
            return Err(VerifyError::WitnessMembers);
        }
        for witness in entries {
            let Some(key) = self.key_of(witness.member) else {
                return Err(VerifyError::WitnessMembers);
            };
            match signing::verify_outcome(
                policy,
                InputKind::Transaction,
                key,
                message,
                &witness.signature,
            ) {
                VerifyOutcome::Accepted => {}
                VerifyOutcome::Rejected => {
                    return Err(VerifyError::BadSignature {
                        member: witness.member,
                    });
                }
                VerifyOutcome::Unavailable => return Err(VerifyError::Unavailable),
            }
        }
        Ok(())
    }
}

impl<O: OperationBody> Transaction<O> {
    /// Check the witness against the authentication record `record`: the members present, then
    /// every signature over the message for this transaction under `binding` (whose
    /// `context` is the context: the genesis hash, or the ceremony id inside block 1).
    ///
    /// The carried key is not judged here: the decoder already checked that it hashes to the
    /// sender. A transaction whose sender has no key on record is checked against
    /// [`Authentication::from_carried_key`].
    pub fn verify_witness(
        &self,
        record: &Authentication,
        binding: &SigningScope,
        policy: &CrossCheckPolicy,
    ) -> Result<(), VerifyError> {
        let payload = signing_payload(&self.id, binding);
        record.verify_entries(&self.witnesses, &payload, policy)
    }
}

/// Check a swap's offer witness against the maker's authentication record over the offer message
/// (`SM("heartwood/sign/offer/v1", offer id)` under `binding`), by the function that checks a
/// transaction's witness. A wrong member set is [`VerifyError::WitnessMembers`] and a wrong
/// signature [`VerifyError::BadSignature`]; the swap rule answers both `offer_invalid_signature`.
pub fn verify_offer_witness(
    swap: &Swap,
    record: &Authentication,
    binding: &SigningScope,
    policy: &CrossCheckPolicy,
) -> Result<(), VerifyError> {
    let message = binding.message(SigningTag::Offer, swap.offer().id().as_bytes());
    record.verify_entries(swap.witness(), &message, policy)
}
