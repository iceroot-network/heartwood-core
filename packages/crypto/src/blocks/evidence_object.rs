//! The byte-order reader of the evidence object (`docs/finality.md` section 9.1; `operations.md`,
//! `EVIDENCE`): kind `0x01`, then for each of the two headers a length field of 249, the unsigned
//! header of version 1 and its witness of 3,312 bytes; then the two headers differ and come in the
//! order of section 8, `(MHPF, MHP, height, block_id)`.
//!
//! It is the one reader of the object: the transaction codec reads an `EVIDENCE` body with it and
//! `heartwood_finality::evidence::Evidence::read` builds its typed object from what it answers. It
//! checks each field when it has read it and returns the first refusal; the witnesses are opaque
//! here.

use std::cmp::Ordering;

use super::block::{BLOCK_WITNESS_LEN, BlockHeader, BlockId, HEADER_V1_LEN, HEADER_VERSION_1};
use super::deserialiser::decode_header;
use crate::errors::UnexpectedEnd;
use crate::utils::bytes::Reader;

/// The kind byte of the one kind of object there is: two contradicting headers.
pub const KIND_CONTRADICTING_HEADERS: u8 = 0x01;
/// The value of both length fields: the unsigned header of version 1.
pub const HEADER_LEN_FIELD: u16 = 249;
/// The length of an object: `1 + 2 + 249 + 3,312 + 2 + 249 + 3,312`.
pub const OBJECT_LEN: usize = 7_127;

/// Why the reader refused an object, in the order it checks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ObjectError {
    /// The bytes end before a field is complete.
    #[error("the bytes end before the evidence object is complete")]
    Truncated,
    /// The kind byte is not 0x01.
    #[error("the evidence kind is not 0x01")]
    Kind,
    /// A length field is not 249.
    #[error("a header length field of the evidence object is not 249")]
    HeaderLength,
    /// A header's first byte, its version, is not 1.
    #[error("a header of the evidence object is not of version 1")]
    HeaderVersion,
    /// The two unsigned headers are the same bytes.
    #[error("the two headers of the evidence object are the same header")]
    Identical,
    /// Header A does not come before header B in the order of section 8.
    #[error("the headers of the evidence object are not in their order")]
    Order,
}

impl ObjectError {
    /// The refusal's code.
    pub const fn code(self) -> &'static str {
        match self {
            ObjectError::Truncated => "truncated",
            ObjectError::Kind => "evidence_kind",
            ObjectError::HeaderLength => "evidence_header_length",
            ObjectError::HeaderVersion => "evidence_header_version",
            ObjectError::Identical => "evidence_identical",
            ObjectError::Order => "evidence_order",
        }
    }
}

impl From<UnexpectedEnd> for ObjectError {
    fn from(_: UnexpectedEnd) -> ObjectError {
        ObjectError::Truncated
    }
}

/// One header of an object as read: the header, its 249 bytes, its block id and its witness bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObjectHeader {
    /// The header of version 1.
    pub header: BlockHeader,
    /// The unsigned header's 249 bytes.
    pub bytes: Vec<u8>,
    /// The block id of the unsigned header.
    pub id: BlockId,
    /// The witness's 3,312 bytes, unread.
    pub witness: Vec<u8>,
}

/// The two headers of an object, A first.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObjectParts {
    /// Header A.
    pub a: ObjectHeader,
    /// Header B.
    pub b: ObjectHeader,
}

/// The order key of section 8 of a header with the block id `id`: `(MHPF, MHP, height, id)`.
pub fn order_key(header: &BlockHeader, id: &BlockId) -> (u32, u32, u32, [u8; 32]) {
    (
        header.max_height_previously_forged,
        header.max_height_prevoted,
        header.height,
        *id.as_bytes(),
    )
}

/// The order of section 8 of two order keys: the integers as numbers, the block ids bytewise.
pub fn compare_keys(x: &(u32, u32, u32, [u8; 32]), y: &(u32, u32, u32, [u8; 32])) -> Ordering {
    x.cmp(y)
}

/// A length field, a header and its witness at the cursor.
fn read_header(r: &mut Reader<'_>) -> Result<ObjectHeader, ObjectError> {
    if r.u16_le()? != HEADER_LEN_FIELD {
        return Err(ObjectError::HeaderLength);
    }
    if r.peek_u8()? != HEADER_VERSION_1 {
        return Err(ObjectError::HeaderVersion);
    }
    let bytes = r.bytes(HEADER_V1_LEN)?;
    // 249 bytes of version 1 always read: the layout has no other check.
    let header = decode_header(bytes, |version, _| version == HEADER_VERSION_1, true)
        .map_err(|_| ObjectError::HeaderVersion)?;
    let witness = r.bytes(BLOCK_WITNESS_LEN)?;
    Ok(ObjectHeader {
        header,
        bytes: bytes.to_vec(),
        id: BlockId::of_header_bytes(bytes),
        witness: witness.to_vec(),
    })
}

/// Read an object at the cursor, in byte order; the cursor is left after it.
pub fn read_object(r: &mut Reader<'_>) -> Result<ObjectParts, ObjectError> {
    if r.u8()? != KIND_CONTRADICTING_HEADERS {
        return Err(ObjectError::Kind);
    }
    let a = read_header(r)?;
    let b = read_header(r)?;
    if a.bytes == b.bytes {
        return Err(ObjectError::Identical);
    }
    if compare_keys(&order_key(&a.header, &a.id), &order_key(&b.header, &b.id)) != Ordering::Less {
        return Err(ObjectError::Order);
    }
    Ok(ObjectParts { a, b })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_sizes_and_the_codes() {
        assert_eq!(usize::from(HEADER_LEN_FIELD), HEADER_V1_LEN);
        assert_eq!(OBJECT_LEN, 1 + 2 * (2 + HEADER_V1_LEN + BLOCK_WITNESS_LEN));
        assert_eq!(ObjectError::Truncated.code(), "truncated");
        assert_eq!(ObjectError::Order.code(), "evidence_order");
    }

    /// The order of section 8 on plain keys: the integers first, the block ids last, bytewise.
    #[test]
    fn the_order_key_is_the_order_of_section_8() {
        let k = |mhpf, mhp, height, id: u8| (mhpf, mhp, height, [id; 32]);
        assert_eq!(compare_keys(&k(1, 9, 9, 9), &k(2, 0, 0, 0)), Ordering::Less);
        assert_eq!(compare_keys(&k(2, 1, 9, 9), &k(2, 2, 0, 0)), Ordering::Less);
        assert_eq!(compare_keys(&k(2, 2, 3, 9), &k(2, 2, 4, 0)), Ordering::Less);
        assert_eq!(compare_keys(&k(2, 2, 4, 1), &k(2, 2, 4, 2)), Ordering::Less);
        assert_eq!(
            compare_keys(&k(2, 2, 4, 2), &k(2, 2, 4, 2)),
            Ordering::Equal
        );
        assert_eq!(
            compare_keys(&k(3, 0, 0, 0), &k(2, 9, 9, 9)),
            Ordering::Greater
        );
    }
}
