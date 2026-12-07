//! Blocks and headers to bytes.

use heartwood_primitives::SchemeId;

use super::block::{
    BlockHeader, BlockWitness, GENESIS_BLOCK_WITNESS, HEADER_V1_LEN, HEADER_VERSION_1,
};
use super::errors::EncodeError;
use crate::utils::bytes::Writer;

/// The unsigned header's bytes in the layout of its version.
pub fn encode_header(header: &BlockHeader) -> Result<Vec<u8>, EncodeError> {
    match header.version {
        HEADER_VERSION_1 => Ok(write_v1(header)),
        #[cfg(feature = "migration-drill")]
        super::drill_v2::HEADER_VERSION_2 => Ok(super::drill_v2::write_v2(header)),
        _ => Err(EncodeError::UnsupportedVersion),
    }
}

/// Version 1: 249 bytes (`docs/spec/blocks.md`, Header, version 1).
pub(super) fn write_v1(header: &BlockHeader) -> Vec<u8> {
    let mut w = Writer::with_capacity(HEADER_V1_LEN);
    w.u8(header.version);
    w.u32_le(header.timestamp);
    w.u32_le(header.height);
    w.bytes(&header.previous_block);
    w.u32_le(header.number_of_transactions);
    w.bytes(&header.total_fee.to_le_bytes());
    w.bytes(&header.reward.to_le_bytes());
    w.u32_le(header.payload_length);
    w.bytes(&header.payload_root);
    w.bytes(&header.witness_root);
    w.bytes(&header.economics_hash);
    w.bytes(&header.producer);
    w.u32_le(header.max_height_previously_forged);
    w.u32_le(header.max_height_prevoted);
    w.bytes(&header.validator_set_hash);
    w.into_vec()
}

/// The block witness's bytes: `00 00 00` for the genesis block, otherwise the scheme byte, the
/// `u16` signature length and the signature.
pub fn encode_block_witness(witness: &BlockWitness) -> Vec<u8> {
    match witness {
        BlockWitness::Genesis => GENESIS_BLOCK_WITNESS.to_vec(),
        BlockWitness::Signature(signature) => {
            let bytes = signature.as_bytes();
            let mut w = Writer::with_capacity(3 + bytes.len());
            w.u8(SchemeId::MlDsa65.wire_value());
            // An `AnySignature` has its scheme's length, 3,309, which fits.
            w.u16_le(u16::try_from(bytes.len()).unwrap_or(u16::MAX));
            w.bytes(bytes);
            w.into_vec()
        }
    }
}

/// The body: every transaction's `u32` length in block order, then the transactions' bytes in the
/// same order with nothing between them.
pub fn encode_body<T: AsRef<[u8]>>(transactions: &[T]) -> Result<Vec<u8>, EncodeError> {
    let total = transactions
        .iter()
        .try_fold(0usize, |sum, t| sum.checked_add(t.as_ref().len()))
        .ok_or(EncodeError::TooLarge)?;
    let mut w = Writer::with_capacity(total.saturating_add(4 * transactions.len()));
    for transaction in transactions {
        let length =
            u32::try_from(transaction.as_ref().len()).map_err(|_| EncodeError::TooLarge)?;
        w.u32_le(length);
    }
    for transaction in transactions {
        w.bytes(transaction.as_ref());
    }
    Ok(w.into_vec())
}

/// A block's bytes: the header, the witness and the body. The header's transaction count must be
/// the number of transactions given.
pub fn encode_block<T: AsRef<[u8]>>(
    header: &BlockHeader,
    witness: &BlockWitness,
    transactions: &[T],
) -> Result<Vec<u8>, EncodeError> {
    if usize::try_from(header.number_of_transactions).ok() != Some(transactions.len()) {
        return Err(EncodeError::CountMismatch);
    }
    let mut out = encode_header(header)?;
    out.extend_from_slice(&encode_block_witness(witness));
    out.extend_from_slice(&encode_body(transactions)?);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_body_writes_all_lengths_before_any_transaction() {
        let body = encode_body(&[&b"\xaa\xbb\xcc"[..], &b"\xdd\xee"[..]]).unwrap();
        assert_eq!(body, [3, 0, 0, 0, 2, 0, 0, 0, 0xaa, 0xbb, 0xcc, 0xdd, 0xee]);
        assert!(encode_body::<&[u8]>(&[]).unwrap().is_empty());
    }

    #[test]
    fn an_unwritable_header_version_is_the_callers_mistake() {
        let mut header = super::super::block::BlockHeader::genesis(
            [0; 32],
            &super::super::block::BodySummary {
                count: 0,
                payload_length: 0,
                payload_root: [0; 32],
                witness_root: [0; 32],
            },
        );
        assert_eq!(encode_header(&header).unwrap().len(), HEADER_V1_LEN);
        header.number_of_transactions = 1;
        let none: [&[u8]; 0] = [];
        assert_eq!(
            encode_block(&header, &BlockWitness::Genesis, &none),
            Err(EncodeError::CountMismatch)
        );
        // Version 2 has a layout only in the drill's test build.
        header.version = if cfg!(feature = "migration-drill") {
            3
        } else {
            2
        };
        assert_eq!(encode_header(&header), Err(EncodeError::UnsupportedVersion));
    }
}
