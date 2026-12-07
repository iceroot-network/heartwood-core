//! Blocks and headers from bytes: strict decoding that refuses and never normalises.
//!
//! The first byte is the header version. A version that the caller's list does not name at the
//! block's height, or that no layout here reads, is refused before anything else is read or hashed.
//! Every length is checked against the bytes that are left before anything is allocated for it.

use heartwood_primitives::{AnySignature, SchemeId};

use super::block::{
    Block, BlockHeader, BlockId, BlockWitness, GENESIS_BLOCK_WITNESS, GENESIS_HEIGHT,
    HEADER_VERSION_1,
};
use super::errors::BlockError;
use crate::errors::UnexpectedEnd;
use crate::utils::bytes::Reader;

/// The offset of the `height` field in every header layout.
const HEIGHT_OFFSET: usize = 5;

impl From<UnexpectedEnd> for BlockError {
    fn from(_: UnexpectedEnd) -> BlockError {
        BlockError::Truncated
    }
}

type LayoutReader = fn(&mut Reader<'_>) -> Result<BlockHeader, BlockError>;

/// The reader of a header version's layout. A version with no layout here is not readable, whatever
/// the milestone lists. A later layout is added in this one place.
fn layout(version: u8) -> Option<LayoutReader> {
    match version {
        HEADER_VERSION_1 => Some(read_v1),
        #[cfg(feature = "migration-drill")]
        super::drill_v2::HEADER_VERSION_2 => Some(super::drill_v2::read_v2),
        _ => None,
    }
}

fn hash(r: &mut Reader<'_>) -> Result<[u8; 32], BlockError> {
    Ok(r.array::<32>()?)
}

fn amount(r: &mut Reader<'_>) -> Result<u128, BlockError> {
    Ok(u128::from_le_bytes(r.array::<16>()?))
}

/// Version 1: 249 bytes in the order of `docs/spec/blocks.md`.
pub(super) fn read_v1(r: &mut Reader<'_>) -> Result<BlockHeader, BlockError> {
    Ok(BlockHeader {
        version: r.u8()?,
        timestamp: r.u32_le()?,
        height: r.u32_le()?,
        previous_block: hash(r)?,
        number_of_transactions: r.u32_le()?,
        total_fee: amount(r)?,
        reward: amount(r)?,
        payload_length: r.u32_le()?,
        payload_root: hash(r)?,
        witness_root: hash(r)?,
        economics_hash: hash(r)?,
        producer: hash(r)?,
        max_height_previously_forged: r.u32_le()?,
        max_height_prevoted: r.u32_le()?,
        validator_set_hash: hash(r)?,
    })
}

/// Reads a header at the cursor. `listed(version, height)` says whether `block.headerVersions`
/// lists the version at the height; the height is read from the bytes before the layout is.
fn read_header<L: Fn(u8, u32) -> bool>(
    r: &mut Reader<'_>,
    listed: &L,
    finality_on: bool,
) -> Result<BlockHeader, BlockError> {
    let version = r.peek_u8()?;
    let reader = layout(version).ok_or(BlockError::HeaderVersionUnlisted)?;
    let height_bytes = r
        .rest()
        .get(HEIGHT_OFFSET..HEIGHT_OFFSET + 4)
        .and_then(|bytes| <[u8; 4]>::try_from(bytes).ok())
        .ok_or(BlockError::Truncated)?;
    if !listed(version, u32::from_le_bytes(height_bytes)) {
        return Err(BlockError::HeaderVersionUnlisted);
    }
    let header = reader(r)?;
    if !finality_on && !header.finality_fields_are_zero() {
        return Err(BlockError::ReservedFieldNonzero);
    }
    Ok(header)
}

/// Decodes an unsigned header that fills `bytes` exactly. `listed(version, height)` says whether
/// the version is listed at the height; `finality_on` says whether the finality fields may be
/// nonzero.
pub fn decode_header<L: Fn(u8, u32) -> bool>(
    bytes: &[u8],
    listed: L,
    finality_on: bool,
) -> Result<BlockHeader, BlockError> {
    let mut r = Reader::new(bytes);
    let header = read_header(&mut r, &listed, finality_on)?;
    if r.is_empty() {
        Ok(header)
    } else {
        Err(BlockError::TrailingBytes)
    }
}

/// Reads the block witness: `00 00 00` for a genesis block, a full ML-DSA-65 signature with its
/// scheme byte and length otherwise.
fn read_block_witness(r: &mut Reader<'_>, genesis: bool) -> Result<BlockWitness, BlockError> {
    if genesis {
        return if r.array::<3>()? == GENESIS_BLOCK_WITNESS {
            Ok(BlockWitness::Genesis)
        } else {
            Err(BlockError::BadBlockWitness)
        };
    }
    let scheme = SchemeId::from_wire(r.u8()?).map_err(|_| BlockError::BadScheme)?;
    let length = usize::from(r.u16_le()?);
    if length != scheme.signature_len() {
        return Err(BlockError::BadSignatureLength);
    }
    let signature = r.bytes(length)?;
    AnySignature::from_bytes(scheme, signature)
        .map(BlockWitness::Signature)
        .map_err(|_| BlockError::BadSignatureLength)
}

/// Reads the body of `count` transactions: every `u32` length, then the transactions.
fn read_body<'a>(r: &mut Reader<'a>, count: u32) -> Result<Vec<&'a [u8]>, BlockError> {
    let count = usize::try_from(count).map_err(|_| BlockError::Truncated)?;
    let lengths = r.bytes(count.checked_mul(4).ok_or(BlockError::Truncated)?)?;
    // `count` is now bounded by the bytes that were there.
    let mut transactions = Vec::with_capacity(count);
    let (chunks, _) = lengths.as_chunks::<4>();
    for chunk in chunks {
        let length =
            usize::try_from(u32::from_le_bytes(*chunk)).map_err(|_| BlockError::Truncated)?;
        transactions.push(r.bytes(length)?);
    }
    Ok(transactions)
}

/// Reads the header, takes its id and reads the block witness.
fn read_head<L: Fn(u8, u32) -> bool>(
    bytes: &[u8],
    r: &mut Reader<'_>,
    listed: &L,
    finality_on: bool,
    genesis: bool,
) -> Result<BlockHead, BlockError> {
    let header = read_header(r, listed, finality_on)?;
    let header_bytes = bytes.get(..r.offset()).ok_or(BlockError::Truncated)?;
    let id = BlockId::of_header_bytes(header_bytes);
    let witness = read_block_witness(r, genesis || header.height == GENESIS_HEIGHT)?;
    Ok(BlockHead {
        header,
        id,
        witness,
    })
}

fn read_block<'a, L: Fn(u8, u32) -> bool>(
    bytes: &'a [u8],
    listed: &L,
    finality_on: bool,
    genesis: bool,
) -> Result<Block<'a>, BlockError> {
    let mut r = Reader::new(bytes);
    let BlockHead {
        header,
        id,
        witness,
    } = read_head(bytes, &mut r, listed, finality_on, genesis)?;
    let transactions = read_body(&mut r, header.number_of_transactions)?;
    if !r.is_empty() {
        return Err(BlockError::TrailingBytes);
    }
    Ok(Block {
        header,
        id,
        witness,
        transactions,
    })
}

/// Decodes a block: the header, the block witness, then the body; no byte may be left over. The
/// witness form follows the header's height (`00 00 00` at height 1). The transactions are
/// returned as their bytes (`T = U || W`); the transaction codecs read them.
///
/// `finality_on` is as for [`decode_header`]. The specification judges the reserved fields at row 3
/// of the validity table, after the height and the previous block; a caller that wants that order
/// passes `true` here and calls [`BlockHeader::check_reserved`] at row 3. Passing `false` refuses
/// the block here instead, with the same verdict (the block is refused either way) and possibly
/// another code when the block has more than one defect.
pub fn decode_block<L: Fn(u8, u32) -> bool>(
    bytes: &[u8],
    listed: L,
    finality_on: bool,
) -> Result<Block<'_>, BlockError> {
    read_block(bytes, &listed, finality_on, false)
}

/// What precedes a block's body: the header, its id and the block witness.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlockHead {
    /// The header.
    pub header: BlockHeader,
    /// The id of the header's bytes.
    pub id: BlockId,
    /// The block witness.
    pub witness: BlockWitness,
}

/// Reads the head of a block (the header and the block witness) and stops there: the lengths and
/// the transactions behind it are not read, and the bytes after the witness are not judged. The
/// head is read as [`decode_block`] reads it, with the same refusals for it, so a block that
/// [`decode_block`] refuses for its body (`truncated` or `trailing_bytes` after a whole head)
/// has a head that reads. A caller that uses this holds a block whose body framing is still to be
/// judged by [`decode_block`] (the node's processor does, at row 0).
pub fn decode_block_head<L: Fn(u8, u32) -> bool>(
    bytes: &[u8],
    listed: L,
    finality_on: bool,
) -> Result<BlockHead, BlockError> {
    let mut r = Reader::new(bytes);
    read_head(bytes, &mut r, &listed, finality_on, false)
}

/// Decodes a candidate genesis block, whatever its header says: the witness is `00 00 00` and
/// nothing else, so a header of another height is the header check's to refuse
/// ([`BlockHeader::check_genesis`], which also judges the reserved fields in its own order).
pub fn decode_genesis_block<L: Fn(u8, u32) -> bool>(
    bytes: &[u8],
    listed: L,
) -> Result<Block<'_>, BlockError> {
    read_block(bytes, &listed, true, true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::blocks::block::BodySummary;
    use crate::blocks::serialiser::{encode_block, encode_header};
    use heartwood_primitives::hex;
    use proptest::prelude::*;

    /// The 249-byte header of the specification's example (`blocks.md`, "Example: a header").
    const EXAMPLE_HEADER: &str = "01e0010000360000002797389a01f0fad1737bc45fd06752ef5d06034f732edc93ab9e23d11057d0990200000082841e0000000000000000000000000000003ef1ee275e1a0000000000000000ac2200002be5f146e3da9ea6d55678dce3310aea280ff81bc54ac0fbdd245947968c2e38927b2ea471f2d737cf1df942a425cb7bbc6ed76b45baba86c79631d8c730eae466de11453c535f796e3278a895c7d9b04de6f1a98760e98fdd713f2232761902424242424242424242424242424242424242424242424242424242424242424200000000000000000000000000000000000000000000000000000000000000000000000000000000";
    const EXAMPLE_ID: &str = "59a05cae1adf565219b57dbb8f07cef2023ffc4d3f5ea90ddd3205452c0e94a5";
    /// The empty block of height 55 of the same section.
    const EMPTY_HEADER: &str = "01e80100003700000059a05cae1adf565219b57dbb8f07cef2023ffc4d3f5ea90ddd3205452c0e94a500000000000000000000000000000000000000000000b49376e2fa180000000000000000000000002e0caa6dc066de71e91e2c1087416ff53fa06bcc599e59c5b51c2587d752ff262e0caa6dc066de71e91e2c1087416ff53fa06bcc599e59c5b51c2587d752ff26f5c9647ef56f95073516ed8e30119222fe0d996324732c3fbdbcd7e0ffcd7811434343434343434343434343434343434343434343434343434343434343434300000000000000000000000000000000000000000000000000000000000000000000000000000000";
    const EMPTY_ID: &str = "59c4c136b5e7d52bf207ddf51b03d7a2442cc2cbea330c9c66ee51fc2052934a";

    fn only_v1(version: u8, _height: u32) -> bool {
        version == 1
    }

    fn unhex(text: &str) -> Vec<u8> {
        (0..text.len() / 2)
            .map(|i| u8::from_str_radix(&text[2 * i..2 * i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn the_specification_example_headers_decode_to_their_ids() {
        for (header, id) in [(EXAMPLE_HEADER, EXAMPLE_ID), (EMPTY_HEADER, EMPTY_ID)] {
            let wire = unhex(header);
            assert_eq!(wire.len(), 249);
            let decoded = decode_header(&wire, only_v1, false).unwrap();
            assert_eq!(encode_header(&decoded).unwrap(), wire);
            assert_eq!(hex::encode(BlockId::of_header_bytes(&wire).as_bytes()), id);
        }
        let decoded = decode_header(&unhex(EXAMPLE_HEADER), only_v1, false).unwrap();
        assert_eq!(decoded.timestamp, 480);
        assert_eq!(decoded.height, 54);
        assert_eq!(decoded.total_fee, 2_000_002);
        assert_eq!(decoded.reward, 1_900_000_000_000_000_000);
        assert_eq!(decoded.payload_length, 8_876);
        assert_eq!(decoded.producer, [0x42; 32]);
    }

    #[test]
    fn a_version_the_list_does_not_name_is_refused_before_the_fields_are_read() {
        let wire = unhex(EXAMPLE_HEADER);
        // A valid version 1 header, but the list at its height holds only 2.
        let error = decode_header(&wire, |version, _| version == 2, false).unwrap_err();
        assert_eq!(error, BlockError::HeaderVersionUnlisted);
        assert_eq!(error.code(), "header_version_unlisted");
        // The height the list is asked about is the header's own.
        let at = std::cell::Cell::new(0);
        let list = |_: u8, height: u32| {
            at.set(height);
            true
        };
        decode_header(&wire, list, false).unwrap();
        assert_eq!(at.get(), 54);
    }

    #[cfg(not(feature = "migration-drill"))]
    #[test]
    fn only_version_one_has_a_layout() {
        assert!(layout(1).is_some());
        for version in [0u8, 2, 3, 127, 255] {
            assert!(layout(version).is_none(), "{version}");
        }
    }

    #[cfg(feature = "migration-drill")]
    #[test]
    fn the_drill_build_reads_versions_one_and_two_and_no_other() {
        assert!(layout(1).is_some());
        assert!(layout(2).is_some());
        for version in [0u8, 3, 4, 127, 255] {
            assert!(layout(version).is_none(), "{version}");
        }
    }

    #[test]
    fn the_finality_fields_are_reserved_until_finality_is_on() {
        let mut header = decode_header(&unhex(EXAMPLE_HEADER), only_v1, false).unwrap();
        for change in [
            (&|h: &mut BlockHeader| h.max_height_previously_forged = 5)
                as &dyn Fn(&mut BlockHeader),
            &|h| h.max_height_prevoted = 5,
            &|h| h.validator_set_hash = [9; 32],
        ] {
            change(&mut header);
            let wire = encode_header(&header).unwrap();
            assert_eq!(
                decode_header(&wire, only_v1, false),
                Err(BlockError::ReservedFieldNonzero)
            );
            assert_eq!(decode_header(&wire, only_v1, true), Ok(header));
            header = decode_header(&unhex(EXAMPLE_HEADER), only_v1, false).unwrap();
        }
    }

    prop_compose! {
        fn headers()(
            timestamp in any::<u32>(),
            height in any::<u32>(),
            previous in any::<[u8; 32]>(),
            count in any::<u32>(),
            total_fee in any::<u128>(),
            reward in any::<u128>(),
            payload_length in any::<u32>(),
            roots in any::<([u8; 32], [u8; 32], [u8; 32], [u8; 32])>(),
            finality in any::<(u32, u32, [u8; 32])>(),
        ) -> BlockHeader {
            BlockHeader {
                version: 1,
                timestamp,
                height,
                previous_block: previous,
                number_of_transactions: count,
                total_fee,
                reward,
                payload_length,
                payload_root: roots.0,
                witness_root: roots.1,
                economics_hash: roots.2,
                producer: roots.3,
                max_height_previously_forged: finality.0,
                max_height_prevoted: finality.1,
                validator_set_hash: finality.2,
            }
        }
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(96))]

        #[test]
        fn the_head_of_a_whole_block_reads_as_the_block_does(
            transactions in proptest::collection::vec(proptest::collection::vec(any::<u8>(), 0..40), 0..6),
            ceremony in any::<[u8; 32]>(),
        ) {
            let count = u32::try_from(transactions.len()).unwrap();
            let length: usize = transactions.iter().map(Vec::len).sum();
            let body = BodySummary {
                count,
                payload_length: u32::try_from(length).unwrap(),
                payload_root: [1; 32],
                witness_root: [2; 32],
            };
            let header = BlockHeader::genesis(ceremony, &body);
            let wire = encode_block(&header, &BlockWitness::Genesis, &transactions).unwrap();
            let block = decode_block(&wire, only_v1, false).unwrap();
            let head = decode_block_head(&wire, only_v1, false).unwrap();
            prop_assert_eq!((head.header, head.id, head.witness), (block.header, block.id, block.witness));
        }

        #[test]
        fn a_header_reads_back_as_written(header in headers()) {
            let wire = encode_header(&header).unwrap();
            prop_assert_eq!(wire.len(), 249);
            prop_assert_eq!(decode_header(&wire, only_v1, true), Ok(header));
            prop_assert_eq!(
                decode_header(&wire, only_v1, false).is_ok(),
                header.finality_fields_are_zero()
            );
        }

        #[test]
        fn a_body_reads_back_as_written(
            transactions in proptest::collection::vec(proptest::collection::vec(any::<u8>(), 0..40), 0..12),
            ceremony in any::<[u8; 32]>(),
        ) {
            let count = u32::try_from(transactions.len()).unwrap();
            let length: usize = transactions.iter().map(Vec::len).sum();
            let body = BodySummary {
                count,
                payload_length: u32::try_from(length).unwrap(),
                payload_root: [1; 32],
                witness_root: [2; 32],
            };
            let header = BlockHeader::genesis(ceremony, &body);
            let wire = encode_block(&header, &BlockWitness::Genesis, &transactions).unwrap();
            let block = decode_block(&wire, only_v1, false).unwrap();
            prop_assert_eq!(block.header, header);
            prop_assert_eq!(block.witness, BlockWitness::Genesis);
            let got: Vec<Vec<u8>> = block.transactions.iter().map(|t| t.to_vec()).collect();
            prop_assert_eq!(got, transactions);
            prop_assert_eq!(block.id, BlockId::of_header_bytes(&wire[..249]));
        }
    }
}
