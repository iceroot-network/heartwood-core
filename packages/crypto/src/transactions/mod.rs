//! Transactions: the wire format, ids, signing messages, the operations and their builders.
//!
//! - [`codec`]: the common part of the wire format: the header fields, the memo, the witness
//!   entries, the rules a decoder reads by and the seam to the operation bodies.
//! - [`serialiser`], [`deserialiser`]: `U` and `W` to and from bytes; the id.
//! - [`signer`], [`verifier`]: the signing message, one witness entry, and the check of a
//!   witness against the account's authentication record.
//! - The other modules are placeholders until the operations and their builders are written.

pub mod builders;
pub mod codec;
pub mod deserialiser;
pub mod json;
pub mod registry;
pub mod serialiser;
pub mod signer;
pub mod types;
pub mod verifier;

pub use self::codec::{
    Address, BodyContext, BodyError, DecodeError, EncodeError, Memo, MemoError, OperationBody,
    Refusal, Transaction, TransactionId, TxRules, TypeClass, UnsignedTransaction, VoteLimits,
    Witness,
};
pub use self::deserialiser::{AuthorizationError, address_of_key, read_authorization};
pub use self::serialiser::{TooManyWitnesses, encode_unsigned, encode_witness, transaction_id};
pub use self::signer::{
    MemberKey, SignError, public_key_of, sign_entry, sign_transaction, signing_payload,
};
pub use self::verifier::{Authentication, VerifyError, verify_offer_witness};
