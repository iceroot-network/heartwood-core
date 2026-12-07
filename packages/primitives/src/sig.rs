//! Signature schemes and signing domains.
//!
//! ML-DSA-65 is the only signature scheme. What a signature signs, and the signing and
//! verification entry points, are in [`crate::signing`]; the key and signature types are in
//! [`crate::mldsa`].

use crate::errors::SigError;

/// A signature scheme.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum SchemeId {
    /// ML-DSA-65 (FIPS 204): the signature scheme of every account, validator and node key.
    MlDsa65,
}

impl SchemeId {
    /// The length of the scheme's public keys in bytes.
    pub const fn key_len(self) -> usize {
        match self {
            SchemeId::MlDsa65 => crate::mldsa::PUBLIC_KEY_LEN,
        }
    }

    /// The length of the scheme's signatures in bytes.
    pub const fn signature_len(self) -> usize {
        match self {
            SchemeId::MlDsa65 => crate::mldsa::SIGNATURE_LEN,
        }
    }

    /// The scheme's byte on the wire.
    pub const fn wire_value(self) -> u8 {
        match self {
            SchemeId::MlDsa65 => 0x02,
        }
    }

    /// The scheme of the witness scheme byte `byte`, if it is a known wire value.
    pub fn from_wire(byte: u8) -> Result<SchemeId, SigError> {
        match byte {
            0x02 => Ok(SchemeId::MlDsa65),
            _ => Err(SigError::UnknownScheme { byte }),
        }
    }
}

/// What a signature is for.
///
/// The domain names the purpose of every signature. A signature signs a tagged message, the
/// domain's tag from the signing-tag registry followed by the chain id, the context (the genesis
/// hash, or the ceremony id inside the genesis block) and the digest of the object signed, so that
/// a signature made for one domain, one chain or one genesis is never valid for another.
///
/// The proof domains share one tag text, so they change no signed bytes, and a verifier does not
/// look at them (only the block domain changes how a signature is checked). A proof's role is
/// told apart by the role byte inside the proof body that the signed hash covers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SigningDomain {
    /// A transaction's signature.
    Transaction,
    /// A block header.
    Block,
    /// An off-chain message, which is never a transaction or a block.
    Message,
    /// A new account key's proof of possession (role 0 of the proof body).
    AccountKeyProof,
    /// A second key's proof of possession (role 1).
    SecondKeyProof,
    /// A consensus key's proof of possession (role 2).
    ConsensusKeyProof,
    /// A node key's proof of possession (role 3).
    NodeKeyProof,
    /// An online attestation by a consensus key.
    Attestation,
    /// A holder's off-chain authorization of a name transfer.
    NameTransfer,
    /// A maker's swap offer (`docs/spec/assets.md` section 5): the message over the offer id under
    /// the tag `heartwood/sign/offer/v1`.
    SwapOffer,
    /// A TLS 1.3 CertificateVerify signature of the peer-to-peer transport: the input is shaped
    /// as the TLS protocol shapes it, never as a signing message of the chain.
    Tls13CertificateVerify,
}
