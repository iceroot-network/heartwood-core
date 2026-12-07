//! Signing transactions: the signing message of a transaction, one witness entry, and the
//! assembly of a complete signed transaction.
//!
//! Every required key signs the same message, `SM("heartwood/sign/tx/v1", txid)`, so signers can
//! work in parallel and offline, each making its own [`Witness`]; the transaction is complete when
//! [`Transaction::from_parts`] accepts the entries.

use heartwood_primitives::errors::SigError;
use heartwood_primitives::signing::{self, AnySecretKey, SigningMessage, SigningScope, SigningTag};
use heartwood_primitives::{AnyPublicKey, SchemeId};

use super::codec::{
    EncodeError, OperationBody, Transaction, TransactionId, TxRules, UnsignedTransaction, Witness,
};

/// The message every key signs for the transaction `id`.
///
/// `binding.context` is the signing context: the network's genesis hash at every height
/// above 1, and the genesis ceremony id for a transaction inside the genesis block. The caller
/// passes the one that applies; the same transaction signed for the genesis block and for a later
/// block has two different messages.
pub fn signing_payload(id: &TransactionId, binding: &SigningScope) -> SigningMessage {
    binding.message(SigningTag::Transaction, &id.0)
}

impl<O> Transaction<O> {
    /// The message the keys of this transaction signed (or must sign) under `binding`.
    pub fn signing_message(&self, binding: &SigningScope) -> SigningMessage {
        signing_payload(&self.id, binding)
    }
}

impl<O: OperationBody> UnsignedTransaction<O> {
    /// The message the keys must sign under `binding`.
    pub fn signing_message(
        &self,
        binding: &SigningScope,
    ) -> Result<SigningMessage, EncodeError<O::Error>> {
        Ok(signing_payload(&self.id()?, binding))
    }
}

/// The public key of a secret key.
pub fn public_key_of(secret: &AnySecretKey) -> AnyPublicKey {
    match secret {
        AnySecretKey::MlDsa65(seed) => seed.public_key(),
    }
}

/// One witness entry: `member`'s signature over the message for `id`. The entry carries the
/// account key exactly when `carry_key` says so (member 0 of a transaction with nonce 1).
pub fn sign_entry(
    id: &TransactionId,
    member: u8,
    secret: &AnySecretKey,
    carry_key: bool,
    binding: &SigningScope,
) -> Result<Witness, SigError> {
    let payload = signing_payload(id, binding);
    let signature = signing::sign(secret, &payload)?;
    Ok(Witness {
        scheme: SchemeId::MlDsa65,
        member,
        public_key: carry_key.then(|| public_key_of(secret)),
        signature,
    })
}

/// Signing a transaction failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SignError<E> {
    /// The unsigned transaction would not encode, or the entries do not make a transaction.
    Transaction(EncodeError<E>),
    /// A signature could not be made.
    Signature(SigError),
}

impl<E> From<EncodeError<E>> for SignError<E> {
    fn from(error: EncodeError<E>) -> SignError<E> {
        SignError::Transaction(error)
    }
}

/// A key that signs: the member it signs as, and its secret key.
pub struct MemberKey<'a> {
    /// 0 the account key, 1 the second key, or the member index of a multisig account.
    pub member: u8,
    /// The secret key.
    pub secret: &'a AnySecretKey,
}

/// Sign `unsigned` with every key in `keys` and assemble the transaction. The entries are put in
/// the order of the keys, which must be by increasing member; the account key (member 0) is
/// carried when the nonce is 1. The genesis issuance takes no key.
pub fn sign_transaction<O: OperationBody>(
    unsigned: &UnsignedTransaction<O>,
    keys: &[MemberKey<'_>],
    binding: &SigningScope,
    rules: &TxRules,
) -> Result<Transaction<O>, SignError<O::Error>> {
    let id = unsigned.id()?;
    let mut witnesses = Vec::with_capacity(keys.len());
    for key in keys {
        let carry = unsigned.nonce == 1 && key.member == 0;
        witnesses.push(
            sign_entry(&id, key.member, key.secret, carry, binding)
                .map_err(SignError::Signature)?,
        );
    }
    Ok(Transaction::from_parts(unsigned, &witnesses, rules)?)
}
