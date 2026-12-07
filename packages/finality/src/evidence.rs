//! The evidence object (docs/finality.md section 9.1): two headers of one producer that
//! contradict, with their witnesses, under kind `0x01`.
//!
//! | Offset | Size | Field |
//! |---:|---:|---|
//! | 0 | 1 | `kind` = 0x01 |
//! | 1 | 2 | `len_a`, u16 little-endian: 249 |
//! | 3 | 249 | header A, unsigned bytes |
//! | 252 | 3,312 | witness A |
//! | 3,564 | 2 | `len_b`: 249 |
//! | 3,566 | 249 | header B |
//! | 3,815 | 3,312 | witness B |
//!
//! - The codec: [`Evidence::decode`] reads an object that fills its input; [`Evidence::read`]
//!   reads one at the start of a longer input (a transaction's body, which the witness count
//!   follows) and returns the rest; [`Evidence::encode`] writes it. A and B are in the order of
//!   section 8, so a pair of unsigned headers has exactly one encoding: [`Evidence::new`] sorts
//!   them and the decoder refuses any other order.
//! - The structure, which needs no state: [`Evidence::check_structure`], and [`structure`] on plain
//!   values. It reuses the crate's predicate ([`contradicting`]).
//! - The witnesses: [`Evidence::check_witnesses`], under keys the caller supplies through
//!   [`HeaderKeys`]. Where the keys come from is the caller's; this module holds none.
//!
//! The decoder reads in byte order and checks each field when it has read it: the kind, the first
//! length field, header A (its version byte first), witness A, the second length field, header B,
//! witness B; then that the two unsigned headers differ, then that A comes first; read alone, the
//! object then has no byte left over. The reading is the codec's
//! (`heartwood_crypto::blocks::evidence_object`), the one reader the transaction codec uses too. The witnesses are opaque to the decoder: one that is not a
//! block witness's framing cannot verify, and the witness check refuses it.

use std::cmp::Ordering;

use heartwood_crypto::blocks::evidence_object::{self, ObjectError, ObjectHeader};
use heartwood_crypto::blocks::{
    BLOCK_WITNESS_LEN, BlockHeader, BlockId, BlockWitness, HEADER_V1_LEN, HEADER_VERSION_1,
    encode_block_witness, encode_header,
};
use heartwood_crypto::utils::bytes::{Reader, Writer};
use heartwood_primitives::domain::{DomainTag, tagged_hash};
use heartwood_primitives::mldsa::{CrossCheckPolicy, InputKind, VerifyOutcome};
use heartwood_primitives::signing::verify_outcome;
use heartwood_primitives::{
    Address, AnyPublicKey, AnySignature, ChainIdentity, SchemeId, SigningContext, SigningMessage,
    SigningTag,
};

use crate::evidence_predicate::evidence_order;
use crate::{Contradiction, HeaderVotes, contradicting};

pub use heartwood_crypto::blocks::evidence_object::{
    HEADER_LEN_FIELD, KIND_CONTRADICTING_HEADERS, OBJECT_LEN,
};
/// The length of each witness: one ML-DSA-65 signature in the block witness framing.
pub const WITNESS_LEN: usize = BLOCK_WITNESS_LEN;

/// Why the decoder refused an object, in the order it checks. [`EvidenceError::code`] names
/// each refusal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum EvidenceError {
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
    /// Bytes are left after the object read on its own.
    #[error("bytes are left after the evidence object")]
    TrailingBytes,
}

impl EvidenceError {
    /// The refusal's code. This is the one table of the codes: `truncated` and `trailing_bytes`
    /// are the codes the other decoders share, the others are the object's own.
    pub const fn code(self) -> &'static str {
        match self {
            EvidenceError::Truncated => "truncated",
            EvidenceError::Kind => "evidence_kind",
            EvidenceError::HeaderLength => "evidence_header_length",
            EvidenceError::HeaderVersion => "evidence_header_version",
            EvidenceError::Identical => "evidence_identical",
            EvidenceError::Order => "evidence_order",
            EvidenceError::TrailingBytes => "trailing_bytes",
        }
    }
}

impl From<ObjectError> for EvidenceError {
    fn from(error: ObjectError) -> EvidenceError {
        match error {
            ObjectError::Truncated => EvidenceError::Truncated,
            ObjectError::Kind => EvidenceError::Kind,
            ObjectError::HeaderLength => EvidenceError::HeaderLength,
            ObjectError::HeaderVersion => EvidenceError::HeaderVersion,
            ObjectError::Identical => EvidenceError::Identical,
            ObjectError::Order => EvidenceError::Order,
        }
    }
}

/// Why a signed header cannot enter an object, or a pair cannot form one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum BuildError {
    /// The header is not of version 1.
    #[error("the header is not of version 1")]
    HeaderVersion,
    /// The witness is not a signature (the genesis block's witness).
    #[error("the witness holds no signature")]
    NotSigned,
    /// The two headers are the same unsigned header.
    #[error("the two headers are the same header")]
    Identical,
}

/// One header of an object: the unsigned header read as version 1, its bytes, its block id and
/// its witness, kept as the 3,312 bytes the object carries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedHeader {
    header: BlockHeader,
    bytes: Vec<u8>,
    id: BlockId,
    witness: Vec<u8>,
}

impl SignedHeader {
    /// A header of version 1 with the witness that signs it.
    pub fn new(header: &BlockHeader, witness: &BlockWitness) -> Result<SignedHeader, BuildError> {
        let bytes = encode_header(header).map_err(|_| BuildError::HeaderVersion)?;
        if header.version != HEADER_VERSION_1 || bytes.len() != HEADER_V1_LEN {
            return Err(BuildError::HeaderVersion);
        }
        let witness = encode_block_witness(witness);
        if witness.len() != WITNESS_LEN {
            return Err(BuildError::NotSigned);
        }
        Ok(SignedHeader {
            header: *header,
            id: BlockId::of_header_bytes(&bytes),
            bytes,
            witness,
        })
    }

    /// The header the codec's reader read.
    pub(crate) fn of_parts(part: ObjectHeader) -> SignedHeader {
        SignedHeader {
            header: part.header,
            bytes: part.bytes,
            id: part.id,
            witness: part.witness,
        }
    }

    fn write(&self, w: &mut Writer) {
        w.u16_le(HEADER_LEN_FIELD);
        w.bytes(&self.bytes);
        w.bytes(&self.witness);
    }

    /// The header.
    pub fn header(&self) -> &BlockHeader {
        &self.header
    }

    /// The unsigned header's 249 bytes.
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// The block id of the unsigned header.
    pub fn id(&self) -> BlockId {
        self.id
    }

    /// The witness's 3,312 bytes, as the object carries them.
    pub fn witness(&self) -> &[u8] {
        &self.witness
    }

    /// What the predicate reads from the header.
    pub fn votes(&self) -> HeaderVotes {
        HeaderVotes {
            height: self.header.height,
            producer: Address::from_bytes(self.header.producer),
            max_height_previously_forged: self.header.max_height_previously_forged,
            max_height_prevoted: self.header.max_height_prevoted,
            block_id: self.id,
        }
    }

    /// Whether the witness is a signature of the block id under `key`, in the block domain of
    /// `chain`. A witness that is not the block witness framing (scheme byte and signature length)
    /// does not verify.
    pub(crate) fn verify(
        &self,
        chain: &ChainIdentity,
        policy: &CrossCheckPolicy,
        key: &AnyPublicKey,
    ) -> VerifyOutcome {
        let Some(signature) = signature_of(&self.witness) else {
            return VerifyOutcome::Rejected;
        };
        let message = SigningMessage::new(
            SigningTag::Block,
            chain,
            SigningContext::Chain,
            self.id.as_bytes(),
        );
        verify_outcome(
            policy,
            InputKind::ConsensusObject,
            key,
            &message,
            &signature,
        )
    }
}

/// The signature a block witness's bytes hold: the scheme byte, the `u16` length of the scheme's
/// signatures and the signature, with nothing after it.
fn signature_of(witness: &[u8]) -> Option<AnySignature> {
    let mut r = Reader::new(witness);
    let scheme = SchemeId::from_wire(r.u8().ok()?).ok()?;
    let length = usize::from(r.u16_le().ok()?);
    if length != scheme.signature_len() {
        return None;
    }
    let signature = AnySignature::from_bytes(scheme, r.bytes(length).ok()?).ok()?;
    r.is_empty().then_some(signature)
}

/// An evidence object of kind `0x01`: header A and header B in the order of section 8.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Evidence {
    a: SignedHeader,
    b: SignedHeader,
}

impl Evidence {
    /// The object of two signed headers, in either order: they are sorted.
    pub fn new(x: SignedHeader, y: SignedHeader) -> Result<Evidence, BuildError> {
        if x.bytes == y.bytes {
            return Err(BuildError::Identical);
        }
        if evidence_order(&x.votes(), &y.votes()) == Ordering::Greater {
            Ok(Evidence { a: y, b: x })
        } else {
            Ok(Evidence { a: x, b: y })
        }
    }

    /// Reads an object at the start of `bytes` and returns it with the bytes after it.
    pub fn read(bytes: &[u8]) -> Result<(Evidence, &[u8]), EvidenceError> {
        let mut r = Reader::new(bytes);
        let parts = evidence_object::read_object(&mut r)?;
        Ok((
            Evidence {
                a: SignedHeader::of_parts(parts.a),
                b: SignedHeader::of_parts(parts.b),
            },
            r.rest(),
        ))
    }

    /// Reads an object that fills `bytes` exactly.
    pub fn decode(bytes: &[u8]) -> Result<Evidence, EvidenceError> {
        let (evidence, rest) = Evidence::read(bytes)?;
        (rest.is_empty())
            .then_some(evidence)
            .ok_or(EvidenceError::TrailingBytes)
    }

    /// The object's bytes.
    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::with_capacity(OBJECT_LEN);
        w.u8(KIND_CONTRADICTING_HEADERS);
        self.a.write(&mut w);
        self.b.write(&mut w);
        w.into_vec()
    }

    /// Header A, the first in the order of section 8.
    pub fn first(&self) -> &SignedHeader {
        &self.a
    }

    /// Header B, the second.
    pub fn second(&self) -> &SignedHeader {
        &self.b
    }

    /// The identity of the recorded pair: the block ids of A and B.
    pub fn pair(&self) -> (BlockId, BlockId) {
        (self.a.id, self.b.id)
    }

    /// The evidence id: `TH("heartwood/evidence/v1", u64 chain_id || [32] genesis_hash ||
    /// object bytes)`.
    pub fn id(&self, chain: &ChainIdentity) -> [u8; 32] {
        tagged_hash(
            DomainTag::Evidence,
            &[
                &chain.chain_id.to_le_bytes(),
                &chain.genesis_hash,
                &self.encode(),
            ],
        )
    }

    /// The checks that need no state: [`structure`] of the two headers.
    pub fn check_structure(
        &self,
        first_enforced_height: u32,
    ) -> Result<Contradiction, StructureError> {
        structure(&self.a.votes(), &self.b.votes(), first_enforced_height)
    }

    /// Whether each witness signs its header under the consensus key that `keys` gives for the
    /// producer and that header, A first.
    pub fn check_witnesses<K: HeaderKeys + ?Sized>(
        &self,
        chain: &ChainIdentity,
        policy: &CrossCheckPolicy,
        keys: &K,
    ) -> Result<(), WitnessError> {
        for (side, signed) in [(Side::A, &self.a), (Side::B, &self.b)] {
            let producer = Address::from_bytes(signed.header.producer);
            let key = keys
                .consensus_key(&producer, &signed.header)
                .ok_or(WitnessError::NoKey(side))?;
            match signed.verify(chain, policy, &key) {
                VerifyOutcome::Accepted => {}
                VerifyOutcome::Rejected => return Err(WitnessError::Rejected(side)),
                VerifyOutcome::Unavailable => return Err(WitnessError::Unavailable(side)),
            }
        }
        Ok(())
    }

    /// The structure, then the witnesses: the kind of the contradiction when both hold.
    pub fn verify<K: HeaderKeys + ?Sized>(
        &self,
        first_enforced_height: u32,
        chain: &ChainIdentity,
        policy: &CrossCheckPolicy,
        keys: &K,
    ) -> Result<Contradiction, VerifyError> {
        let kind = self.check_structure(first_enforced_height)?;
        self.check_witnesses(chain, policy, keys)?;
        Ok(kind)
    }
}

/// The contradiction the two headers of the object `bytes` make, when the bytes read as one object
/// and the headers contradict (section 8).
pub fn contradiction_of(bytes: &[u8]) -> Option<Contradiction> {
    let evidence = Evidence::decode(bytes).ok()?;
    contradicting(&evidence.a.votes(), &evidence.b.votes())
}

/// Why the structure of a pair is refused, in the order [`structure`] checks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum StructureError {
    /// The two headers name different producers.
    #[error("the two headers name different producers")]
    DifferentProducers,
    /// A header is below the first height at which the rules are enforced.
    #[error("a header is below the first height at which the rules are enforced")]
    BelowFirstHeight,
    /// The two headers do not contradict.
    #[error("the two headers do not contradict")]
    NotContradicting,
}

/// The structure of a pair: one producer, both heights at or above `first_enforced_height`, and
/// the pair contradicts (section 8); the kind of the contradiction when it holds. Seating is not
/// a condition.
pub fn structure(
    a: &HeaderVotes,
    b: &HeaderVotes,
    first_enforced_height: u32,
) -> Result<Contradiction, StructureError> {
    if a.producer != b.producer {
        return Err(StructureError::DifferentProducers);
    }
    if a.height < first_enforced_height || b.height < first_enforced_height {
        return Err(StructureError::BelowFirstHeight);
    }
    contradicting(a, b).ok_or(StructureError::NotContradicting)
}

/// Header A or header B of an object.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Side {
    /// The first header.
    A,
    /// The second header.
    B,
}

/// Why the witnesses of an object are refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum WitnessError {
    /// No consensus key is known for the producer and the header.
    #[error("no consensus key is known for header {0:?}")]
    NoKey(Side),
    /// The witness does not sign the header under the key.
    #[error("the witness of header {0:?} does not verify")]
    Rejected(Side),
    /// This node's verifier could not judge: nothing is held against the object.
    #[error("the verifier could not judge the witness of header {0:?}")]
    Unavailable(Side),
}

/// Why an object is refused by [`Evidence::verify`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum VerifyError {
    /// The structure.
    #[error(transparent)]
    Structure(#[from] StructureError),
    /// A witness.
    #[error(transparent)]
    Witness(#[from] WitnessError),
}

/// The consensus key that a validator signed a header with: the key in force for the validator
/// at that header's round. The caller decides where the answer comes from.
pub trait HeaderKeys {
    /// The key of `producer` for `header`, when it is known.
    fn consensus_key(&self, producer: &Address, header: &BlockHeader) -> Option<AnyPublicKey>;
}

impl<F> HeaderKeys for F
where
    F: Fn(&Address, &BlockHeader) -> Option<AnyPublicKey>,
{
    fn consensus_key(&self, producer: &Address, header: &BlockHeader) -> Option<AnyPublicKey> {
        self(producer, header)
    }
}

#[cfg(test)]
mod tests {
    use heartwood_crypto::blocks::BlockId;

    use super::*;

    #[test]
    fn the_sizes_are_those_of_the_specification() {
        assert_eq!(usize::from(HEADER_LEN_FIELD), HEADER_V1_LEN);
        assert_eq!(WITNESS_LEN, 3_312);
        assert_eq!(OBJECT_LEN, 1 + 2 * (2 + HEADER_V1_LEN + WITNESS_LEN));
    }

    /// The codes are distinct lowercase identifiers, the shared ones as the other decoders
    /// write them.
    #[test]
    fn every_refusal_has_its_own_code() {
        let codes: Vec<&str> = [
            EvidenceError::Truncated,
            EvidenceError::Kind,
            EvidenceError::HeaderLength,
            EvidenceError::HeaderVersion,
            EvidenceError::Identical,
            EvidenceError::Order,
            EvidenceError::TrailingBytes,
        ]
        .iter()
        .map(|e| e.code())
        .collect();
        for (i, code) in codes.iter().enumerate() {
            assert!(
                code.bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_'),
                "{code}"
            );
            assert!(!codes[..i].contains(code), "{code}");
        }
        assert_eq!(EvidenceError::Truncated.code(), "truncated");
        assert_eq!(EvidenceError::TrailingBytes.code(), "trailing_bytes");
    }

    fn hv(producer: u8, height: u32, mhpf: u32, mhp: u32, id: u8) -> HeaderVotes {
        HeaderVotes {
            height,
            producer: Address::from_bytes([producer; 32]),
            max_height_previously_forged: mhpf,
            max_height_prevoted: mhp,
            block_id: BlockId::from_bytes([id; 32]),
        }
    }

    /// The structure on plain values, in the reference's order: the producers, then the
    /// heights, then the predicate.
    #[test]
    fn the_structure_on_plain_values() {
        let a = hv(7, 100, 40, 20, 1);
        assert_eq!(
            structure(&a, &hv(7, 100, 40, 20, 2), 2),
            Ok(Contradiction::DoubleForge)
        );
        assert_eq!(
            structure(&a, &hv(7, 110, 60, 20, 2), 2),
            Ok(Contradiction::OverlappingVotes)
        );
        assert_eq!(
            structure(&a, &hv(7, 110, 100, 19, 2), 2),
            Ok(Contradiction::PrevotedDecreased)
        );
        assert_eq!(
            structure(&a, &hv(7, 110, 100, 20, 2), 2),
            Err(StructureError::NotContradicting)
        );
        assert_eq!(
            structure(&a, &hv(8, 100, 40, 20, 2), 2),
            Err(StructureError::DifferentProducers)
        );
        // the first height applies to both headers, at the boundary
        assert_eq!(
            structure(&a, &hv(7, 100, 40, 20, 2), 100),
            Ok(Contradiction::DoubleForge)
        );
        assert_eq!(
            structure(&a, &hv(7, 100, 40, 20, 2), 101),
            Err(StructureError::BelowFirstHeight)
        );
        assert_eq!(
            structure(&hv(7, 90, 80, 20, 2), &a, 95),
            Err(StructureError::BelowFirstHeight)
        );
        // only the second header is below the first height (in the order of section 8 the
        // second header may be the lower one)
        assert_eq!(
            structure(&a, &hv(7, 90, 80, 20, 2), 95),
            Err(StructureError::BelowFirstHeight)
        );
        assert_eq!(
            structure(&a, &hv(7, 90, 80, 20, 2), 90),
            Ok(Contradiction::DoubleForge)
        );
        // the producers are judged first, the heights before the predicate
        assert_eq!(
            structure(&a, &hv(8, 100, 40, 20, 2), 101),
            Err(StructureError::DifferentProducers)
        );
        assert_eq!(
            structure(&a, &hv(7, 110, 100, 20, 2), 101),
            Err(StructureError::BelowFirstHeight)
        );
        // equal block ids are no evidence
        assert_eq!(structure(&a, &a, 2), Err(StructureError::NotContradicting));
    }
}
