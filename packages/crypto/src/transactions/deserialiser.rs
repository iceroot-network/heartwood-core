//! Transactions from bytes, in the order of `docs/spec/transactions.md` ("Decoding order"): the
//! decoder reads from the first byte to the last, refuses each field as soon as it has read it,
//! hashes nothing before the format and type checks have passed, and returns the first refusal.

use heartwood_primitives::domain::{DomainTag, tagged_hash};
use heartwood_primitives::{AnyPublicKey, AnySignature, SchemeId};

use super::codec::{
    BodyContext, BodyError, DecodeError, EVIDENCE_PAIR, EntryError, FORMAT_V1, GENESIS_ISSUE_PAIR,
    GENESIS_PAIRS, Memo, OperationBody, RawEntry, Transaction, TxRules, TypeClass,
    UnsignedTransaction, Witness, read_entries,
};
use super::serialiser::{encode_unsigned, transaction_id};
use crate::utils::bytes::Reader;

/// The address of the key `scheme` `key`: `TH("heartwood/address/v1", u8 scheme ‖ key bytes)`.
pub fn address_of_key(key: &AnyPublicKey) -> [u8; 32] {
    tagged_hash(
        DomainTag::Address,
        &[&[key.scheme().wire_value()], key.as_bytes()],
    )
}

impl<O: OperationBody> Transaction<O> {
    /// Decode `bytes` as one transaction under `rules`.
    pub fn decode(bytes: &[u8], rules: &TxRules) -> Result<Transaction<O>, DecodeError<O::Error>> {
        if bytes.len() > rules.max_transaction_bytes {
            return Err(DecodeError::TxTooLarge {
                len: bytes.len(),
                max: rules.max_transaction_bytes,
            });
        }
        let mut reader = Reader::new(bytes);
        let format = reader.u8().map_err(DecodeError::Truncated)?;
        if format != FORMAT_V1 || !rules.listed_formats.contains(&format) {
            return Err(DecodeError::FormatUnlisted(format));
        }
        let group = reader.u32_le().map_err(DecodeError::Truncated)?;
        let ty = reader.u16_le().map_err(DecodeError::Truncated)?;
        match O::classify(group, ty) {
            TypeClass::Registered => {}
            // The asset group's pairs are reserved by the registry; the decoder takes one where its
            // feature switch is on at the height (`docs/spec/assets.md` section 2).
            TypeClass::Reserved if rules.takes_asset_pair(group, ty) => {}
            TypeClass::Reserved => return Err(DecodeError::ReservedType),
            TypeClass::Unknown => return Err(DecodeError::UnknownType),
        }
        // The evidence transaction is taken only where the network enforces finality, above
        // height 1; elsewhere its pair answers as a reserved one.
        if (group, ty) == EVIDENCE_PAIR && !rules.evidence_active {
            return Err(DecodeError::ReservedType);
        }
        if rules.in_genesis && !GENESIS_PAIRS.contains(&(group, ty)) {
            return Err(DecodeError::GenesisTypeNotAllowed);
        }
        // The sender-less types: their header fields are fixed and their witness is empty.
        let issuance = (group, ty) == GENESIS_ISSUE_PAIR || (group, ty) == EVIDENCE_PAIR;

        let nonce = reader.u64_le().map_err(DecodeError::Truncated)?;
        if issuance {
            if nonce != 0 {
                return Err(DecodeError::NonceZeroOnly);
            }
        } else if nonce == 0 {
            return Err(DecodeError::NonceZero);
        }
        let sender: [u8; 32] = reader.array().map_err(DecodeError::Truncated)?;
        if issuance && sender.iter().any(|&b| b != 0) {
            return Err(DecodeError::SenderNotZero);
        }
        let fee = u128::from_le_bytes(reader.array().map_err(DecodeError::Truncated)?);
        if issuance && fee != 0 {
            return Err(DecodeError::FeeNotZero);
        }
        let memo_len = usize::from(reader.u8().map_err(DecodeError::Truncated)?);
        if issuance && memo_len != 0 {
            return Err(DecodeError::MemoNotEmpty);
        }
        let memo_bytes = reader.bytes(memo_len).map_err(DecodeError::Truncated)?;
        let memo = Memo::from_bytes(memo_bytes).map_err(|_| DecodeError::BadUtf8)?;

        let context = BodyContext {
            fee,
            nonce,
            sender,
            max_transaction_bytes: rules.max_transaction_bytes,
            max_witness_entries: rules.max_witness_entries,
            votes: rules.votes,
            time_locks: rules.time_locks,
            other_assets: rules.seedbed.assets,
        };
        let operation = O::decode_body(group, ty, &mut reader, &context).map_err(|e| match e {
            BodyError::Truncated(end) => DecodeError::Truncated(end),
            BodyError::Refused(e) => DecodeError::Body(e),
        })?;
        let unsigned_len = reader.offset();

        let witnesses = read_witness(&mut reader, nonce, &sender, issuance, rules)?;
        if !reader.is_empty() {
            return Err(DecodeError::TrailingBytes);
        }

        let unsigned = UnsignedTransaction {
            nonce,
            sender,
            fee,
            memo,
            operation,
        };
        let id = transaction_id(bytes.get(..unsigned_len).unwrap_or_default());
        let transaction = Transaction {
            unsigned,
            witnesses,
            bytes: bytes.to_vec(),
            unsigned_len,
            id,
        };
        transaction.check_canonical()?;
        Ok(transaction)
    }

    /// Strict decoding: the fields encode to the bytes they were read from. Every field has one
    /// encoding, so this guard is not reached by any input; it stands between a defect in a body's
    /// codec and a transaction whose id is not the id of its bytes. The witness is read byte for
    /// byte into its fields (every length is fixed), so only `U` is encoded again.
    fn check_canonical(&self) -> Result<(), DecodeError<O::Error>> {
        let again = encode_unsigned(&self.unsigned).map_err(|_| DecodeError::NotCanonical)?;
        if again.as_slice() == self.unsigned_bytes() {
            Ok(())
        } else {
            Err(DecodeError::NotCanonical)
        }
    }
}

/// Read `W` and judge the carried key.
///
/// The count first; then each entry in order; and only when every entry has been read, the key
/// rules: at nonce 1 the first entry is member 0 with a key that has a non-zero t1 and hashes to
/// the sender, and no other entry carries a key.
fn read_witness<E>(
    reader: &mut Reader<'_>,
    nonce: u64,
    sender: &[u8; 32],
    issuance: bool,
    rules: &TxRules,
) -> Result<Vec<Witness>, DecodeError<E>> {
    if issuance {
        let count = reader.u8().map_err(DecodeError::Truncated)?;
        if count != 0 {
            return Err(DecodeError::WitnessCountUnexpected);
        }
        return Ok(Vec::new());
    }
    let entries = read_entries(reader, rules.max_witness_entries)?;
    judge_keys(&entries, nonce, sender)
}

/// The key rules of `transactions.md`, applied to entries that have all been read.
fn judge_keys<E>(
    entries: &[RawEntry<'_>],
    nonce: u64,
    sender: &[u8; 32],
) -> Result<Vec<Witness>, DecodeError<E>> {
    let mut carried: Option<AnyPublicKey> = None;
    let mut rest = entries;
    if nonce == 1 {
        let Some((first, tail)) = entries.split_first() else {
            return Err(DecodeError::KeyMissing);
        };
        let Some(key_bytes) = first.key.filter(|_| first.member == 0) else {
            return Err(DecodeError::KeyMissing);
        };
        // The key type refuses a key whose t1 part (bytes 32 to 1,951) is all zero (the weak-key
        // rule); a key of another length cannot get here.
        let key = AnyPublicKey::from_bytes(SchemeId::MlDsa65, key_bytes)
            .map_err(|_| DecodeError::KeyT1Zero)?;
        if address_of_key(&key) != *sender {
            return Err(DecodeError::KeyAddressMismatch);
        }
        carried = Some(key);
        rest = tail;
    }
    if rest.iter().any(|entry| entry.key.is_some()) {
        return Err(DecodeError::KeyNotAllowed);
    }
    entries
        .iter()
        .enumerate()
        .map(|(index, entry)| entry_witness(entry, if index == 0 { carried.take() } else { None }))
        .collect::<Result<Vec<_>, _>>()
        .map_err(DecodeError::from)
}

/// The witness entry of a raw entry whose key, if any, has been judged.
fn entry_witness(
    entry: &RawEntry<'_>,
    public_key: Option<AnyPublicKey>,
) -> Result<Witness, EntryError> {
    let signature = AnySignature::from_bytes(SchemeId::MlDsa65, entry.signature)
        .map_err(|_| EntryError::BadSignatureLength)?;
    Ok(Witness {
        scheme: SchemeId::MlDsa65,
        member: entry.member,
        public_key,
        signature,
    })
}

/// Read the entries of an authorization witness embedded in a body, as a name claim's: the same
/// framing as a transaction's witness, with no key in any entry. A key in an entry is
/// `key_not_allowed`, judged after the last entry has been read. The entries are returned with
/// their signatures.
pub fn read_authorization(
    reader: &mut Reader<'_>,
    max_entries: u8,
) -> Result<Vec<Witness>, AuthorizationError> {
    let entries = read_entries(reader, max_entries)?;
    if entries.iter().any(|entry| entry.key.is_some()) {
        return Err(AuthorizationError::KeyNotAllowed);
    }
    entries
        .iter()
        .map(|entry| entry_witness(entry, None))
        .collect::<Result<Vec<_>, _>>()
        .map_err(AuthorizationError::Entry)
}

/// An embedded authorization was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthorizationError {
    /// The framing of the entries.
    Entry(EntryError),
    /// An entry carries a key (`key_not_allowed`).
    KeyNotAllowed,
}

impl From<EntryError> for AuthorizationError {
    fn from(error: EntryError) -> AuthorizationError {
        AuthorizationError::Entry(error)
    }
}

impl From<crate::errors::UnexpectedEnd> for AuthorizationError {
    fn from(end: crate::errors::UnexpectedEnd) -> AuthorizationError {
        AuthorizationError::Entry(EntryError::Truncated(end))
    }
}

impl AuthorizationError {
    /// The stable code of the refusal.
    pub fn code(&self) -> &'static str {
        match self {
            AuthorizationError::Entry(e) => e.code(),
            AuthorizationError::KeyNotAllowed => "key_not_allowed",
        }
    }
}
