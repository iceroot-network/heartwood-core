//! The online attestation, version 2 (`docs/spec/wire.md`, "Online attestation, version 2").
//!
//! ```text
//! body    = [32] validator || u32 round || u8 version_len (1 to 32) || version (printable ASCII)
//! digest  = TH("heartwood/attestation/v1", body)
//! message = SM("heartwood/sign/attestation/v1", digest)
//! object  = body || W      with W a witness of one entry (count 1, scheme 0x02, member 0,
//!                          key_len 0, sig_len 3,309, the signature)
//! ```
//!
//! The object is 3,354 to 3,385 bytes. This module reads and writes the object and builds the
//! bytes the signature covers; it makes and checks no signature. The consensus key that signs is
//! never carried: the verifier takes it from its state.
//!
//! The reader judges the bytes' format only: the count, scheme, member and key length of the
//! witness, the signature length, the version's length and characters, and that nothing is cut or
//! left over. Whether the signature is valid, and whether the round is current, is for the node.

use heartwood_primitives::domain::{DomainTag, tagged_hash};
use heartwood_primitives::{ChainIdentity, SigningContext, SigningMessage, SigningTag};
use thiserror::Error;

/// The length of the witness that follows the body: its head and the signature.
pub const WITNESS_LEN: usize = WITNESS_HEAD.len() + SIGNATURE_LEN;
/// The length of the ML-DSA-65 signature in the witness: the scheme's own, so that a change of it
/// there is a change here.
pub const SIGNATURE_LEN: usize = heartwood_primitives::mldsa::SIGNATURE_LEN;
/// The longest software version.
pub const MAX_VERSION_LEN: usize = 32;
/// The length of a body before the version: the validator, the round and the version's length.
pub const BODY_PREFIX_LEN: usize = 37;
/// The shortest object: a one-byte version.
pub const MIN_OBJECT_LEN: usize = BODY_PREFIX_LEN + 1 + WITNESS_LEN;
/// The longest object: a 32-byte version.
pub const MAX_OBJECT_LEN: usize = BODY_PREFIX_LEN + MAX_VERSION_LEN + WITNESS_LEN;

/// The scheme byte of ML-DSA-65 in a witness entry.
const SCHEME_ML_DSA_65: u8 = 0x02;
/// The first seven bytes of the witness: the count 1, the scheme, the member 0, the key length 0
/// and the signature length 3,309 (`0x0ced`).
const WITNESS_HEAD: [u8; 7] = [1, SCHEME_ML_DSA_65, 0, 0, 0, 0xed, 0x0c];

/// The body an attestation signs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttestationBody {
    /// The validator account's address.
    pub validator: [u8; 32],
    /// The round attested.
    pub round: u32,
    /// The software version, 1 to 32 printable ASCII bytes.
    pub version: String,
}

/// An attestation object: the body and the signature of the validator's consensus key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Attestation {
    /// The signed body.
    pub body: AttestationBody,
    /// The ML-DSA-65 signature (3,309 bytes).
    pub signature: Vec<u8>,
}

/// An attestation object that does not parse (`bad_attestation`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[error("bad_attestation")]
pub struct BadAttestation;

/// Whether `version` is 1 to 32 printable ASCII bytes (`0x20` to `0x7e`).
pub fn version_is_valid(version: &[u8]) -> bool {
    (1..=MAX_VERSION_LEN).contains(&version.len())
        && version.iter().all(|byte| (0x20..=0x7e).contains(byte))
}

impl AttestationBody {
    /// The body's bytes; [`BadAttestation`] when the version is outside its limits.
    pub fn to_bytes(&self) -> Result<Vec<u8>, BadAttestation> {
        let version = self.version.as_bytes();
        if !version_is_valid(version) {
            return Err(BadAttestation);
        }
        let length = u8::try_from(version.len()).map_err(|_| BadAttestation)?;
        let mut out = Vec::with_capacity(BODY_PREFIX_LEN.saturating_add(version.len()));
        out.extend_from_slice(&self.validator);
        out.extend_from_slice(&self.round.to_le_bytes());
        out.push(length);
        out.extend_from_slice(version);
        Ok(out)
    }

    /// `TH("heartwood/attestation/v1", body)`.
    pub fn digest(&self) -> Result<[u8; 32], BadAttestation> {
        Ok(tagged_hash(DomainTag::Attestation, &[&self.to_bytes()?]))
    }

    /// The message the consensus key signs: `SM("heartwood/sign/attestation/v1", digest)` under
    /// the chain's id and genesis hash.
    pub fn signing_message(&self, chain: &ChainIdentity) -> Result<SigningMessage, BadAttestation> {
        Ok(SigningMessage::new(
            SigningTag::Attestation,
            chain,
            SigningContext::Chain,
            &self.digest()?,
        ))
    }
}

/// The bytes of `attestation`; [`BadAttestation`] when the version is outside its limits or the
/// signature is not 3,309 bytes.
pub fn encode(attestation: &Attestation) -> Result<Vec<u8>, BadAttestation> {
    if attestation.signature.len() != SIGNATURE_LEN {
        return Err(BadAttestation);
    }
    let mut out = attestation.body.to_bytes()?;
    out.extend_from_slice(&WITNESS_HEAD);
    out.extend_from_slice(&attestation.signature);
    Ok(out)
}

/// The attestation in `bytes`; [`BadAttestation`] for any other shape: a count, scheme, member or
/// key length other than the fixed ones, a signature length other than 3,309, a cut or longer
/// object, or a version outside its limits.
pub fn decode(bytes: &[u8]) -> Result<Attestation, BadAttestation> {
    if !(MIN_OBJECT_LEN..=MAX_OBJECT_LEN).contains(&bytes.len()) {
        return Err(BadAttestation);
    }
    let (validator, rest) = bytes.split_at_checked(32).ok_or(BadAttestation)?;
    let (round, rest) = rest.split_at_checked(4).ok_or(BadAttestation)?;
    let (length, rest) = rest.split_first().ok_or(BadAttestation)?;
    let (version, witness) = rest
        .split_at_checked(usize::from(*length))
        .ok_or(BadAttestation)?;
    if !version_is_valid(version) {
        return Err(BadAttestation);
    }
    let (head, signature) = witness
        .split_at_checked(WITNESS_HEAD.len())
        .ok_or(BadAttestation)?;
    if head != WITNESS_HEAD || signature.len() != SIGNATURE_LEN {
        return Err(BadAttestation);
    }
    Ok(Attestation {
        body: AttestationBody {
            validator: validator.try_into().map_err(|_| BadAttestation)?,
            round: u32::from_le_bytes(round.try_into().map_err(|_| BadAttestation)?),
            version: String::from_utf8(version.to_vec()).map_err(|_| BadAttestation)?,
        },
        signature: signature.to_vec(),
    })
}

#[cfg(test)]
mod tests {
    use heartwood_primitives::hex;

    use super::*;

    fn object(version: &str, round: u32) -> Vec<u8> {
        let attestation = Attestation {
            body: AttestationBody {
                validator: [0x61; 32],
                round,
                version: version.to_owned(),
            },
            signature: vec![0x5a; SIGNATURE_LEN],
        };
        encode(&attestation).unwrap_or_default()
    }

    #[test]
    fn round_trips_every_version_length() {
        for length in 1..=MAX_VERSION_LEN {
            let version = "v".repeat(length);
            let bytes = object(&version, 7);
            assert_eq!(bytes.len(), BODY_PREFIX_LEN + length + WITNESS_LEN);
            let decoded = decode(&bytes).unwrap_or_else(|_| panic!("length {length}"));
            assert_eq!(decoded.body.version, version);
            assert_eq!(decoded.body.round, 7);
            assert_eq!(encode(&decoded).as_deref(), Ok(bytes.as_slice()));
        }
    }

    #[test]
    fn the_bounds_are_the_specifications() {
        assert_eq!(MIN_OBJECT_LEN, 3_354);
        assert_eq!(MAX_OBJECT_LEN, 3_385);
        assert_eq!(WITNESS_LEN, WITNESS_HEAD.len() + SIGNATURE_LEN);
        assert_eq!(&WITNESS_HEAD, &[1, 2, 0, 0, 0, 0xed, 0x0c]);
        assert_eq!(0x0ced, SIGNATURE_LEN);
    }

    #[test]
    fn the_round_is_little_endian() {
        let bytes = object("1", 0x0102_0304);
        assert_eq!(bytes.get(32..36), Some(&[4, 3, 2, 1][..]));
        assert_eq!(bytes.get(36), Some(&1));
    }

    #[test]
    fn a_version_outside_its_limits_is_refused_both_ways() {
        for version in [
            "",
            &"v".repeat(33),
            "bad\u{e9}",
            "tab\there",
            "nul\0",
            "\u{7f}",
        ] {
            let body = AttestationBody {
                validator: [0; 32],
                round: 1,
                version: version.to_owned(),
            };
            assert_eq!(body.to_bytes(), Err(BadAttestation), "{version:?}");
        }
        // The printable range includes the space and the tilde.
        assert!(version_is_valid(b" ~"));
        assert!(!version_is_valid(&[0x1f]));
        assert!(!version_is_valid(&[0x7f]));
    }

    #[test]
    fn a_cut_or_longer_object_is_refused() {
        let bytes = object("0.4.2", 1);
        for length in 0..bytes.len() {
            assert_eq!(
                decode(bytes.get(..length).unwrap_or_default()),
                Err(BadAttestation)
            );
        }
        let mut longer = bytes.clone();
        longer.push(0);
        assert_eq!(decode(&longer), Err(BadAttestation));
        assert!(decode(&bytes).is_ok());
    }

    #[test]
    fn a_length_byte_that_disagrees_with_the_object_is_refused() {
        let bytes = object("0.4.2", 1);
        for length in [0_u8, 4, 6, 32, 33, 255] {
            let mut changed = bytes.clone();
            if let Some(byte) = changed.get_mut(36) {
                *byte = length;
            }
            assert_eq!(decode(&changed), Err(BadAttestation), "length {length}");
        }
    }

    #[test]
    fn a_signature_of_another_length_is_not_encoded() {
        let mut attestation = Attestation {
            body: AttestationBody {
                validator: [1; 32],
                round: 1,
                version: "1".into(),
            },
            signature: vec![0; SIGNATURE_LEN - 1],
        };
        assert_eq!(encode(&attestation), Err(BadAttestation));
        attestation.signature = vec![0; SIGNATURE_LEN + 1];
        assert_eq!(encode(&attestation), Err(BadAttestation));
    }

    #[test]
    fn the_specification_example_message() {
        let chain = ChainIdentity {
            chain_id: 27_668,
            genesis_hash: <[u8; 32]>::try_from(
                hex::decode("bf5f853553b87f45ec9b186fd944d1f6b640d6a93f0fca3c1ae0254399960f7e")
                    .unwrap_or_default()
                    .as_slice(),
            )
            .unwrap_or_default(),
            hrp: heartwood_primitives::Hrp::Tice,
        };
        let body = AttestationBody {
            validator: [0x61; 32],
            round: 7,
            version: "0.4.2".into(),
        };
        assert_eq!(
            hex::encode(&body.to_bytes().unwrap_or_default()),
            "61616161616161616161616161616161616161616161616161616161616161610700000005302e342e32"
        );
        assert_eq!(
            hex::encode(&body.digest().unwrap_or_default()),
            "1175dec2d2e28d86fcd242dae2a20365ff20a7e73e4d5c42fe4ce50d19f040f7"
        );
        let message = body
            .signing_message(&chain)
            .map(|m| hex::encode(m.as_bytes()));
        assert_eq!(
            message.as_deref(),
            Ok(
                "1d6865617274776f6f642f7369676e2f6174746573746174696f6e2f7631146c000000000000bf5f853553b87f45ec9b186fd944d1f6b640d6a93f0fca3c1ae0254399960f7e1175dec2d2e28d86fcd242dae2a20365ff20a7e73e4d5c42fe4ce50d19f040f7"
            )
        );
    }
}
