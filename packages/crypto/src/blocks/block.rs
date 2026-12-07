//! The block and header types, block ids, the roots of a body and the genesis header.
//!
//! Header version 1 is 249 bytes long (`docs/spec/blocks.md`). Hashes and addresses are plain
//! 32-byte arrays and amounts are `u128` base units here; the address and amount types of the
//! primitives crate provide the canonical types.

use heartwood_primitives::domain::{DomainTag, tagged_hash};
use heartwood_primitives::mldsa::SIGNATURE_LEN;
use heartwood_primitives::{AnySignature, SchemeId};

use super::economics;
use super::errors::{BlockError, EncodeError};
use super::merkle;

/// The length of the unsigned header of version 1.
pub const HEADER_V1_LEN: usize = 249;
/// The header version this specification reads and writes.
pub const HEADER_VERSION_1: u8 = 1;
/// The length of a signed block witness: scheme byte, `u16` length and the signature.
pub const BLOCK_WITNESS_LEN: usize = 3 + SIGNATURE_LEN;
/// The block witness of the genesis block: no signature.
pub const GENESIS_BLOCK_WITNESS: [u8; 3] = [0, 0, 0];
/// The height of the genesis block.
pub const GENESIS_HEIGHT: u32 = 1;

/// A block id: `TH("heartwood/block-id/v1", the unsigned header bytes)`. The genesis hash of a
/// network is the id of its first block.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct BlockId([u8; 32]);

impl BlockId {
    /// The id of a header, from the header's bytes.
    pub fn of_header_bytes(header: &[u8]) -> BlockId {
        BlockId(tagged_hash(DomainTag::BlockId, &[header]))
    }

    /// The id with these 32 bytes.
    pub const fn from_bytes(bytes: [u8; 32]) -> BlockId {
        BlockId(bytes)
    }

    /// The id's bytes.
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

/// The fields of a block header. `version` selects the layout that reads and writes them; version
/// 1 is the only one at the start of a network.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BlockHeader {
    /// The header version, which must be listed in `block.headerVersions` at the block's height.
    pub version: u8,
    /// Seconds since the network epoch; the block's slot is this divided by the block time.
    pub timestamp: u32,
    /// The parent's height plus 1.
    pub height: u32,
    /// The parent's block id; at height 1 the ceremony id.
    pub previous_block: [u8; 32],
    /// The number of transactions in the body.
    pub number_of_transactions: u32,
    /// The sum of the transactions' fees in ROOT base units.
    pub total_fee: u128,
    /// The block reward in ROOT base units.
    pub reward: u128,
    /// The sum of the transactions' byte lengths.
    pub payload_length: u32,
    /// Merkle root over the transaction ids.
    pub payload_root: [u8; 32],
    /// Merkle root over the witness leaves.
    pub witness_root: [u8; 32],
    /// The economic-results hash.
    pub economics_hash: [u8; 32],
    /// The address of the validator account scheduled for the slot.
    pub producer: [u8; 32],
    /// Zero until finality is switched on.
    pub max_height_previously_forged: u32,
    /// Zero until finality is switched on.
    pub max_height_prevoted: u32,
    /// 32 zero bytes until finality is switched on.
    pub validator_set_hash: [u8; 32],
}

impl BlockHeader {
    /// Whether the finality fields and the set hash are all zero.
    pub fn finality_fields_are_zero(&self) -> bool {
        self.max_height_previously_forged == 0
            && self.max_height_prevoted == 0
            && self.validator_set_hash == [0; 32]
    }

    /// Row 3 of the validity table: the finality fields and the validator-set hash are zero until
    /// finality is switched on.
    pub fn check_reserved(&self, finality_on: bool) -> Result<(), BlockError> {
        if finality_on || self.finality_fields_are_zero() {
            Ok(())
        } else {
            Err(BlockError::ReservedFieldNonzero)
        }
    }

    /// The header of the genesis block (`docs/spec/genesis.md`): version 1, timestamp 0, height 1,
    /// the ceremony id as the previous block, no fees, no reward, no producer, the economic-results
    /// hash of zero values and zero finality fields. The count, the payload length and the roots
    /// come from the body.
    pub fn genesis(ceremony_id: [u8; 32], body: &BodySummary) -> BlockHeader {
        BlockHeader {
            version: HEADER_VERSION_1,
            timestamp: 0,
            height: GENESIS_HEIGHT,
            previous_block: ceremony_id,
            number_of_transactions: body.count,
            total_fee: 0,
            reward: 0,
            payload_length: body.payload_length,
            payload_root: body.payload_root,
            witness_root: body.witness_root,
            economics_hash: economics::genesis_economics_hash(),
            producer: [0; 32],
            max_height_previously_forged: 0,
            max_height_prevoted: 0,
            validator_set_hash: [0; 32],
        }
    }

    /// Checks the fixed fields of a genesis header against the ceremony id. The first difference,
    /// in the order of the specification's reference, is the refusal: a nonzero finality field,
    /// then the previous block, then the economic-results hash, then any other field. The count,
    /// the payload length and the roots are the body's to check.
    pub fn check_genesis(&self, ceremony_id: &[u8; 32]) -> Result<(), BlockError> {
        if !self.finality_fields_are_zero() {
            return Err(BlockError::ReservedFieldNonzero);
        }
        if self.previous_block != *ceremony_id {
            return Err(BlockError::BadPrevious);
        }
        if self.economics_hash != economics::genesis_economics_hash() {
            return Err(BlockError::BadEconomics);
        }
        let fixed = self.version == HEADER_VERSION_1
            && self.timestamp == 0
            && self.height == GENESIS_HEIGHT
            && self.total_fee == 0
            && self.reward == 0
            && self.producer == [0; 32];
        if fixed {
            Ok(())
        } else {
            Err(BlockError::BadGenesisHeader)
        }
    }
}

/// A block witness: the producer's signature, or nothing in the genesis block.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BlockWitness {
    /// `00 00 00`, valid at height 1 and nowhere else.
    Genesis,
    /// The ML-DSA-65 signature over the block-signing message.
    Signature(AnySignature),
}

impl BlockWitness {
    /// The witness of a signature given as bytes.
    pub fn signed(signature: &[u8]) -> Result<BlockWitness, EncodeError> {
        AnySignature::from_bytes(SchemeId::MlDsa65, signature)
            .map(BlockWitness::Signature)
            .map_err(|_| EncodeError::SignatureLength)
    }
}

/// A block read from bytes: its header, id, witness and the bytes of its transactions
/// (`T = U || W` each, in block order).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Block<'a> {
    /// The header.
    pub header: BlockHeader,
    /// The id of the header's bytes.
    pub id: BlockId,
    /// The block witness.
    pub witness: BlockWitness,
    /// The transactions' bytes.
    pub transactions: Vec<&'a [u8]>,
}

/// What the body's roots need of one transaction: its id, its bytes `T = U || W` (without the
/// 4-byte length prefix of the body) and the witness part `W` of them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BodyEntry<'a> {
    /// The transaction id.
    pub id: [u8; 32],
    /// The transaction's bytes `T`.
    pub transaction: &'a [u8],
    /// The witness bytes `W`.
    pub witness: &'a [u8],
}

/// The header fields that follow from a body: the count, the payload length and the two roots.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BodySummary {
    /// The number of transactions.
    pub count: u32,
    /// The sum of the transactions' byte lengths.
    pub payload_length: u32,
    /// Merkle root over the transaction ids.
    pub payload_root: [u8; 32],
    /// Merkle root over the witness leaves.
    pub witness_root: [u8; 32],
}

/// The count, payload length and roots of a body, from its transactions in block order.
pub fn summarise_body(entries: &[BodyEntry<'_>]) -> Result<BodySummary, EncodeError> {
    let count = u32::try_from(entries.len()).map_err(|_| EncodeError::TooLarge)?;
    let payload_length = entries
        .iter()
        .try_fold(0usize, |sum, entry| {
            sum.checked_add(entry.transaction.len())
        })
        .and_then(|sum| u32::try_from(sum).ok())
        .ok_or(EncodeError::TooLarge)?;
    let ids: Vec<[u8; 32]> = entries.iter().map(|entry| entry.id).collect();
    let witnesses: Vec<&[u8]> = entries.iter().map(|entry| entry.witness).collect();
    Ok(BodySummary {
        count,
        payload_length,
        payload_root: merkle::payload_root(&ids),
        witness_root: merkle::witness_root(&witnesses),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn summary(count: u32) -> BodySummary {
        BodySummary {
            count,
            payload_length: 245,
            payload_root: [7; 32],
            witness_root: [8; 32],
        }
    }

    #[test]
    fn a_genesis_header_passes_its_own_check_and_each_fixed_field_is_checked() {
        let ceremony = [3; 32];
        let genesis = BlockHeader::genesis(ceremony, &summary(2));
        assert_eq!(genesis.check_genesis(&ceremony), Ok(()));
        assert_eq!(genesis.height, 1);
        assert_eq!(genesis.timestamp, 0);

        let mutate = |change: &dyn Fn(&mut BlockHeader)| {
            let mut header = genesis;
            change(&mut header);
            header.check_genesis(&ceremony)
        };
        assert_eq!(
            mutate(&|h| h.max_height_prevoted = 1),
            Err(BlockError::ReservedFieldNonzero)
        );
        assert_eq!(
            mutate(&|h| h.validator_set_hash = [1; 32]),
            Err(BlockError::ReservedFieldNonzero)
        );
        assert_eq!(
            mutate(&|h| h.previous_block = [4; 32]),
            Err(BlockError::BadPrevious)
        );
        assert_eq!(
            mutate(&|h| h.economics_hash = [0; 32]),
            Err(BlockError::BadEconomics)
        );
        for change in [
            (&|h: &mut BlockHeader| h.version = 2) as &dyn Fn(&mut BlockHeader),
            &|h| h.timestamp = 8,
            &|h| h.height = 2,
            &|h| h.total_fee = 1,
            &|h| h.reward = 1,
            &|h| h.producer = [1; 32],
        ] {
            assert_eq!(mutate(change), Err(BlockError::BadGenesisHeader));
        }
        // The first difference in the specification's order wins.
        assert_eq!(
            mutate(&|h| {
                h.previous_block = [4; 32];
                h.height = 9;
            }),
            Err(BlockError::BadPrevious)
        );
    }

    #[test]
    fn the_summary_of_a_body_counts_lengths_and_roots() {
        let a = BodyEntry {
            id: [1; 32],
            transaction: b"abc",
            witness: b"w1",
        };
        let b = BodyEntry {
            id: [2; 32],
            transaction: b"de",
            witness: b"w22",
        };
        let both = summarise_body(&[a, b]).unwrap();
        assert_eq!(both.count, 2);
        assert_eq!(both.payload_length, 5);
        assert_eq!(both.payload_root, merkle::payload_root(&[[1; 32], [2; 32]]));
        assert_eq!(
            both.witness_root,
            merkle::witness_root(&[&b"w1"[..], &b"w22"[..]])
        );
        let none = summarise_body(&[]).unwrap();
        assert_eq!((none.count, none.payload_length), (0, 0));
        assert_eq!(none.payload_root, none.witness_root);
    }

    #[test]
    fn the_reserved_fields_are_judged_by_check_reserved() {
        let mut header = BlockHeader::genesis([0; 32], &summary(0));
        assert_eq!(header.check_reserved(false), Ok(()));
        header.max_height_previously_forged = 1;
        assert_eq!(
            header.check_reserved(false),
            Err(BlockError::ReservedFieldNonzero)
        );
        assert_eq!(header.check_reserved(true), Ok(()));
    }
}
