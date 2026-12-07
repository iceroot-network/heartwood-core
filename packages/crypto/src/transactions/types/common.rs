//! The fragments the operation bodies share: a public key, a proof, a name, a proven key, and the
//! proof of possession's body, digest and check.
//!
//! | Fragment | Layout |
//! |---|---|
//! | public key | `u8 scheme ‖ u16 len ‖ [len] key`, scheme `0x02`, `len` 1,952, `t1` not all zero |
//! | proof | `u16 proof_len ‖ [proof_len] signature`, `proof_len` 3,309 |
//! | name | `u8 len ‖ [len] bytes`, 1 to 20 letters |
//! | proven key | public key ‖ proof |
//!
//! Each reader checks a field as soon as it has read it, and returns the first refusal.

use heartwood_primitives::errors::RoleError;
use heartwood_primitives::mldsa::{CrossCheckPolicy, InputKind, SIGNATURE_LEN, VerifyOutcome};

use heartwood_primitives::signing::{self, SigningScope, SigningTag, pop_digest};
use heartwood_primitives::{Address, AnyPublicKey, AnySignature, KeyRole, SchemeId};

use super::error::BodyError;
use crate::utils::bytes::{Reader, Writer};
use crate::validation::names::{MAX_NAME_LEN, check_syntax};

/// ROOT's asset id: 32 zero bytes. Before the asset release it is the only asset id a body may
/// name.
pub const ROOT_ASSET: [u8; 32] = [0; 32];

/// A 32-byte address, as the bodies carry it.
pub type AddressBytes = [u8; 32];

/// The most recipients of a transfer.
pub const MAX_TRANSFER_OUTPUTS: u16 = 256;

/// The next 16 bytes as a little-endian `u128`.
pub(super) fn read_u128(reader: &mut Reader<'_>) -> Result<u128, BodyError> {
    Ok(u128::from_le_bytes(reader.array::<16>()?))
}

/// Append a little-endian `u128`.
pub(super) fn write_u128(writer: &mut Writer, value: u128) {
    writer.bytes(&value.to_le_bytes());
}

/// Read an asset id and refuse any but ROOT's.
pub(super) fn read_root_asset(reader: &mut Reader<'_>) -> Result<[u8; 32], BodyError> {
    let asset = reader.array::<32>()?;
    if asset != ROOT_ASSET {
        return Err(BodyError::AssetNotAccepted);
    }
    Ok(asset)
}

/// Read an asset id: ROOT's always, any other only where `other_assets` is true (the lift of
/// `seedbed.assets`); elsewhere another asset is `asset_not_accepted`.
pub(super) fn read_asset(
    reader: &mut Reader<'_>,
    other_assets: bool,
) -> Result<[u8; 32], BodyError> {
    let asset = reader.array::<32>()?;
    if asset != ROOT_ASSET && !other_assets {
        return Err(BodyError::AssetNotAccepted);
    }
    Ok(asset)
}

/// A public key: `u8 scheme ‖ u16 len ‖ key`. Refusals, in order: `bad_scheme`,
/// `bad_key_length`, `key_t1_zero`.
pub fn read_public_key(reader: &mut Reader<'_>) -> Result<AnyPublicKey, BodyError> {
    let scheme = SchemeId::from_wire(reader.u8()?).map_err(|_| BodyError::BadScheme)?;
    if usize::from(reader.u16_le()?) != scheme.key_len() {
        return Err(BodyError::BadKeyLength);
    }
    let bytes = reader.bytes(scheme.key_len())?;
    // The length is exact, so the only refusal left is the key type's weak-key rule (an all-zero
    // t1): that rule is kept in one place, `AnyPublicKey::from_bytes`.
    AnyPublicKey::from_bytes(scheme, bytes).map_err(|_| BodyError::KeyT1Zero)
}

/// Append a public key in the body form.
pub fn write_public_key(writer: &mut Writer, key: &AnyPublicKey) -> Result<(), BodyError> {
    writer.u8(key.scheme().wire_value());
    writer.u16_le(u16::try_from(key.as_bytes().len()).map_err(|_| BodyError::BadKeyLength)?);
    writer.bytes(key.as_bytes());
    Ok(())
}

/// A proof: `u16 proof_len ‖ signature`, `proof_len` exactly 3,309 (`bad_signature_length`).
pub fn read_proof(reader: &mut Reader<'_>) -> Result<AnySignature, BodyError> {
    if usize::from(reader.u16_le()?) != SIGNATURE_LEN {
        return Err(BodyError::BadSignatureLength);
    }
    let bytes = reader.bytes(SIGNATURE_LEN)?;
    AnySignature::from_bytes(SchemeId::MlDsa65, bytes).map_err(|_| BodyError::BadSignatureLength)
}

/// Append a proof in the body form.
pub fn write_proof(writer: &mut Writer, proof: &AnySignature) -> Result<(), BodyError> {
    writer
        .u16_le(u16::try_from(proof.as_bytes().len()).map_err(|_| BodyError::BadSignatureLength)?);
    writer.bytes(proof.as_bytes());
    Ok(())
}

/// A name: `u8 len ‖ bytes`, 1 to 20 letters `a` to `z` (`bad_name`). The length is judged before
/// the bytes are read, so a name of 21 is `bad_name` even when its bytes are missing.
pub fn read_name(reader: &mut Reader<'_>) -> Result<String, BodyError> {
    let len = usize::from(reader.u8()?);
    if len == 0 || len > MAX_NAME_LEN {
        return Err(BodyError::BadName);
    }
    let bytes = reader.bytes(len)?;
    check_syntax(bytes)
        .map(str::to_owned)
        .map_err(|_| BodyError::BadName)
}

/// Append a name: its length byte and its bytes. A name longer than 255 bytes has no length byte
/// and is `bad_name`; one of 21 to 255 bytes is written and refused on reading.
pub fn write_name(writer: &mut Writer, name: &str) -> Result<(), BodyError> {
    writer.u8(u8::try_from(name.len()).map_err(|_| BodyError::BadName)?);
    writer.bytes(name.as_bytes());
    Ok(())
}

/// The length of an array as a count of `T`, or `count_out_of_range` when it does not fit.
pub(super) fn count<T: TryFrom<usize>>(len: usize) -> Result<T, BodyError> {
    T::try_from(len).map_err(|_| BodyError::CountOutOfRange)
}

/// The sum of amounts in checked `u128`; `None` on overflow.
pub(super) fn checked_sum(amounts: impl IntoIterator<Item = u128>) -> Option<u128> {
    amounts.into_iter().try_fold(0u128, u128::checked_add)
}

/// A name that may be empty: `u8 len ‖ bytes` with `len` 0 to 20, `None` for 0. A length above 20
/// or a byte outside `a` to `z` is `bad_name`.
pub(super) fn read_optional_name(reader: &mut Reader<'_>) -> Result<Option<String>, BodyError> {
    let len = usize::from(reader.u8()?);
    if len > MAX_NAME_LEN {
        return Err(BodyError::BadName);
    }
    let bytes = reader.bytes(len)?;
    if len == 0 {
        return Ok(None);
    }
    check_syntax(bytes)
        .map(|name| Some(name.to_owned()))
        .map_err(|_| BodyError::BadName)
}

/// Append a name that may be absent: a length of 0 for `None`. `Some("")` has no encoding of its
/// own (the length 0 means "no name") and is `bad_name`.
pub(super) fn write_optional_name(
    writer: &mut Writer,
    name: Option<&str>,
) -> Result<(), BodyError> {
    match name {
        Some("") => Err(BodyError::BadName),
        Some(name) => write_name(writer, name),
        None => {
            writer.u8(0);
            Ok(())
        }
    }
}

/// A public key and the proof of possession made by its holder: a second key, a rotation's new
/// key, or one of a validator's two keys. The proof is checked in the last stage
/// ([`ProvenKey::verify`]), once the transaction has passed the stages before it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProvenKey {
    /// The key.
    pub key: AnyPublicKey,
    /// The signature by `key` over the proof of possession's message.
    pub proof: AnySignature,
}

impl ProvenKey {
    /// Read a public key and its proof.
    pub fn read(reader: &mut Reader<'_>) -> Result<ProvenKey, BodyError> {
        let key = read_public_key(reader)?;
        let proof = read_proof(reader)?;
        Ok(ProvenKey { key, proof })
    }

    /// Append the key and its proof.
    pub fn write(&self, writer: &mut Writer) -> Result<(), BodyError> {
        write_public_key(writer, &self.key)?;
        write_proof(writer, &self.proof)
    }

    /// Whether the proof is the key holder's for `role`, `account` and `nonce`, under `scope`
    /// (the context is the genesis hash, or the ceremony id inside the genesis block). The role is part of what
    /// the proof signs, so a proof made for another role, another account or another nonce does
    /// not verify here. A verifier that could not judge ([`VerifyOutcome::Unavailable`]) gives
    /// the same refusal as a wrong proof; a caller that must tell the two apart uses
    /// [`ProvenKey::verify_outcome`].
    pub fn verify(
        &self,
        policy: &CrossCheckPolicy,
        role: KeyRole,
        account: &AddressBytes,
        nonce: u64,
        scope: &SigningScope,
    ) -> Result<(), BodyError> {
        match self.verify_outcome(policy, role, account, nonce, scope) {
            VerifyOutcome::Accepted => Ok(()),
            VerifyOutcome::Rejected | VerifyOutcome::Unavailable => Err(BodyError::BadProof),
        }
    }

    /// As [`ProvenKey::verify`], telling a verifier that could not judge (the self-test has not
    /// passed in this process, or the verifier panicked) from a proof that is wrong: the first
    /// says nothing about the proof, and is never put on the sender.
    pub fn verify_outcome(
        &self,
        policy: &CrossCheckPolicy,
        role: KeyRole,
        account: &AddressBytes,
        nonce: u64,
        scope: &SigningScope,
    ) -> VerifyOutcome {
        let digest = proof_digest(role, account, nonce, &self.key);
        let payload = scope.message(SigningTag::Proof(role), &digest);
        signing::verify_outcome(
            policy,
            InputKind::Transaction,
            &self.key,
            &payload,
            &self.proof,
        )
    }
}

/// The digest a proof of possession signs under the proof tag
/// (`heartwood_primitives::signing::pop_digest`).
pub fn proof_digest(
    role: KeyRole,
    account: &AddressBytes,
    nonce: u64,
    key: &AnyPublicKey,
) -> [u8; 32] {
    pop_digest(role, &Address::from_bytes(*account), nonce, key)
}

/// The role of a validator-registration slot: the byte must be `expected`. Refusals: 4 is
/// `retired_role`, 5 or above `unknown_role`, any other value that is not the slot's
/// `role_mismatch`.
pub fn slot_role(byte: u8, expected: KeyRole) -> Result<KeyRole, BodyError> {
    match KeyRole::from_wire(byte) {
        Ok(role) if role == expected => Ok(role),
        Ok(_) => Err(BodyError::RoleMismatch),
        Err(error) => Err(role_refusal(error)),
    }
}

/// The role of a `VALIDATOR_UPDATE`: 2 (consensus) or 3 (node). Refusals: 4 is `retired_role`,
/// 5 or above `unknown_role`, 0 and 1 `role_mismatch`.
pub fn update_role(byte: u8) -> Result<KeyRole, BodyError> {
    match KeyRole::from_wire(byte) {
        Ok(role @ (KeyRole::Consensus | KeyRole::Node)) => Ok(role),
        Ok(KeyRole::Account | KeyRole::Second) => Err(BodyError::RoleMismatch),
        Err(error) => Err(role_refusal(error)),
    }
}

fn role_refusal(error: RoleError) -> BodyError {
    match error {
        RoleError::Retired => BodyError::RetiredRole,
        RoleError::Unknown { .. } => BodyError::UnknownRole,
    }
}
