//! Transactions to bytes: `U`, `W`, the id, and the assembly of parts into a transaction.

use heartwood_primitives::domain::{DomainTag, tagged_hash};

use super::codec::{
    EncodeError, FORMAT_V1, OperationBody, Transaction, TransactionId, TxRules,
    UnsignedTransaction, Witness, write_entry,
};
use crate::utils::bytes::Writer;

/// The id of the unsigned bytes `U`: `TH("heartwood/tx-id/v1", U)`.
pub fn transaction_id(unsigned_bytes: &[u8]) -> TransactionId {
    TransactionId(tagged_hash(DomainTag::TxId, &[unsigned_bytes]))
}

/// The unsigned bytes `U` of `unsigned`: the format, the type pair, the nonce, the sender, the fee,
/// the memo and the body.
pub fn encode_unsigned<O: OperationBody>(
    unsigned: &UnsignedTransaction<O>,
) -> Result<Vec<u8>, EncodeError<O::Error>> {
    let (group, ty) = unsigned.operation.type_pair();
    let mut out = Writer::with_capacity(128);
    out.u8(FORMAT_V1);
    out.u32_le(group);
    out.u16_le(ty);
    out.u64_le(unsigned.nonce);
    out.bytes(&unsigned.sender);
    out.bytes(&unsigned.fee.to_le_bytes());
    // The memo type bounds its length at 255.
    out.u8(u8::try_from(unsigned.memo.len()).unwrap_or(u8::MAX));
    out.bytes(unsigned.memo.as_str().as_bytes());
    unsigned
        .operation
        .encode_body(&mut out)
        .map_err(EncodeError::Body)?;
    Ok(out.into_vec())
}

/// A witness of more than 255 entries cannot be written: the count is a byte.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TooManyWitnesses;

/// The witness bytes `W` of `witnesses`: the count, then the entries as given. The count is a
/// byte, so more than 255 entries are refused; every other rule of a witness is the decoder's.
pub fn encode_witness(witnesses: &[Witness]) -> Result<Vec<u8>, TooManyWitnesses> {
    let count = u8::try_from(witnesses.len()).map_err(|_| TooManyWitnesses)?;
    let mut out = Writer::with_capacity(1 + witnesses.len() * 3_400);
    out.u8(count);
    for witness in witnesses {
        write_entry(&mut out, witness);
    }
    Ok(out.into_vec())
}

impl<O: OperationBody> UnsignedTransaction<O> {
    /// The unsigned bytes `U`.
    pub fn to_bytes(&self) -> Result<Vec<u8>, EncodeError<O::Error>> {
        encode_unsigned(self)
    }

    /// The id the unsigned transaction will have: it does not depend on any witness.
    pub fn id(&self) -> Result<TransactionId, EncodeError<O::Error>> {
        Ok(transaction_id(&encode_unsigned(self)?))
    }
}

impl<O: OperationBody> Transaction<O> {
    /// A transaction of `unsigned` and `witnesses`, in the given order.
    ///
    /// The parts are written to bytes and the bytes are decoded again by `rules`, so the result
    /// is a transaction a decoder accepts and nothing else: a witness out of order, a key carried
    /// where none is allowed, a missing key at nonce 1, an operation the rules do not admit or a
    /// transaction above the size limit is refused with the decoder's refusal. The genesis
    /// issuance takes no witness.
    pub fn from_parts(
        unsigned: &UnsignedTransaction<O>,
        witnesses: &[Witness],
        rules: &TxRules,
    ) -> Result<Transaction<O>, EncodeError<O::Error>> {
        let mut bytes = encode_unsigned(unsigned)?;
        bytes.extend_from_slice(&encode_witness(witnesses)?);
        Transaction::decode(&bytes, rules).map_err(EncodeError::Invalid)
    }

    /// This transaction with `witness` added at its place among the members. A member that is
    /// already present is refused (`member_order`), as is every other state a decoder refuses.
    pub fn attach(
        &self,
        witness: Witness,
        rules: &TxRules,
    ) -> Result<Transaction<O>, EncodeError<O::Error>> {
        let mut witnesses = self.witnesses.clone();
        let place = witnesses.partition_point(|w| w.member < witness.member);
        witnesses.insert(place, witness);
        Transaction::from_parts(&self.unsigned, &witnesses, rules)
    }
}

impl<O: OperationBody> Transaction<O> {
    /// The name of the operation (`TRANSFER`, ...).
    pub fn type_name(&self) -> &'static str {
        self.unsigned.operation.type_name()
    }

    /// The number of ML-DSA-65 signatures the fee floor counts: the witness entries, the proofs
    /// of possession in the body and the entries of an embedded authorization. It is counted from
    /// the decoded structure, never from the bytes.
    pub fn signature_count(&self) -> usize {
        self.witnesses
            .len()
            .saturating_add(self.unsigned.operation.signatures_in_body())
    }
}
