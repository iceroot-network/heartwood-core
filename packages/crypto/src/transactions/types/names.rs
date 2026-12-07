//! The operations of group 4: `NAME_REGISTER` (4/0), `NAME_CLAIM` (4/1) and `SHARE_DECLARE`
//! (4/2).

use heartwood_primitives::{AnySignature, SchemeId};

use super::common::{AddressBytes, count, read_name, write_name};
use super::error::BodyError;
use super::limits::BodyLimits;
use crate::utils::bytes::{Reader, Writer};

/// One signature of a name-transfer authorization: the holder's member `member` signed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthorizationEntry {
    /// The signer's member index in the holder's authentication record.
    pub member: u8,
    /// The signature over the name-transfer message.
    pub signature: AnySignature,
}

/// `NAME_CLAIM`: a fresh account claims a name its holder authorised off chain.
///
/// Body: `name ‖ [32] holder ‖ u64 holder_nonce ‖ u32 expiry ‖ authorization`, where
/// `authorization` is a witness (`u8 count ‖ count × (u8 scheme ‖ u8 member ‖ u16 key_len ‖ key ‖
/// u16 sig_len ‖ signature)`) of one to five entries that carry no key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NameClaim {
    /// The claimed name.
    pub name: String,
    /// The account that holds the name now.
    pub holder: AddressBytes,
    /// The holder's nonce the authorization is bound to.
    pub holder_nonce: u64,
    /// The block height from which the authorization is void.
    pub expiry: u32,
    /// The holder's signatures, members strictly increasing.
    pub authorization: Vec<AuthorizationEntry>,
}

impl NameClaim {
    /// Read the body. The authorization is a witness, so its entry count is 1 to the milestone's
    /// `multisig.maxKeys` ([`BodyLimits::multisig_max_keys`]), and a member index is below the same
    /// number, as in a transaction's witness. Refusals in byte order: `bad_name`,
    /// then the authorization's `witness_count_zero`, `witness_count_high`, per entry `bad_scheme`, `member_out_of_range`,
    /// `member_order`, `bad_key_length` (a key length other than 0 or 1,952) and
    /// `bad_signature_length`, and after the last entry `key_not_allowed` if any entry carried a
    /// key.
    pub fn read(reader: &mut Reader<'_>, limits: &BodyLimits) -> Result<NameClaim, BodyError> {
        let name = read_name(reader)?;
        let holder = reader.array::<32>()?;
        let holder_nonce = reader.u64_le()?;
        let expiry = reader.u32_le()?;
        let count = usize::from(reader.u8()?);
        if count == 0 {
            return Err(BodyError::WitnessCountZero);
        }
        if count > limits.multisig_max_keys {
            return Err(BodyError::WitnessCountHigh);
        }
        let mut authorization: Vec<AuthorizationEntry> = Vec::with_capacity(count);
        let mut carries_key = false;
        for _ in 0..count {
            let scheme = SchemeId::from_wire(reader.u8()?).map_err(|_| BodyError::BadScheme)?;
            let member = reader.u8()?;
            if usize::from(member) >= limits.multisig_max_keys {
                return Err(BodyError::MemberOutOfRange);
            }
            if authorization
                .last()
                .is_some_and(|previous| member <= previous.member)
            {
                return Err(BodyError::MemberOrder);
            }
            let key_len = usize::from(reader.u16_le()?);
            if key_len != 0 && key_len != scheme.key_len() {
                return Err(BodyError::BadKeyLength);
            }
            reader.bytes(key_len)?;
            carries_key |= key_len != 0;
            if usize::from(reader.u16_le()?) != scheme.signature_len() {
                return Err(BodyError::BadSignatureLength);
            }
            let bytes = reader.bytes(scheme.signature_len())?;
            let signature = AnySignature::from_bytes(scheme, bytes)
                .map_err(|_| BodyError::BadSignatureLength)?;
            authorization.push(AuthorizationEntry { member, signature });
        }
        if carries_key {
            return Err(BodyError::KeyNotAllowed);
        }
        Ok(NameClaim {
            name,
            holder,
            holder_nonce,
            expiry,
            authorization,
        })
    }

    /// Append the body. The authorization's entries are written without keys; more than 255
    /// entries is `count_out_of_range`.
    pub fn write(&self, writer: &mut Writer) -> Result<(), BodyError> {
        write_name(writer, &self.name)?;
        writer.bytes(&self.holder);
        writer.u64_le(self.holder_nonce);
        writer.u32_le(self.expiry);
        writer.u8(count(self.authorization.len())?);
        for entry in &self.authorization {
            writer.u8(entry.signature.scheme().wire_value());
            writer.u8(entry.member);
            writer.u16_le(0);
            writer.u16_le(count(entry.signature.as_bytes().len())?);
            writer.bytes(entry.signature.as_bytes());
        }
        Ok(())
    }
}

/// `SHARE_DECLARE`: a validator's reward-sharing terms. Consensus pays nothing and checks nothing
/// further; the indexer measures the terms.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ShareTerms {
    /// The share of the validator's rewards in basis points, 0 to 10,000.
    pub share_basis_points: u16,
    /// Days between payouts: 1 or 7.
    pub interval_days: u8,
    /// The address the shares are paid from.
    pub payout: AddressBytes,
}

/// The most basis points of a share.
pub const MAX_SHARE_BASIS_POINTS: u16 = 10_000;

impl ShareTerms {
    /// Read the 35-byte body: `share_range`, then `bad_flag` for an interval other than 1 or 7.
    pub fn read(reader: &mut Reader<'_>) -> Result<ShareTerms, BodyError> {
        let share_basis_points = reader.u16_le()?;
        if share_basis_points > MAX_SHARE_BASIS_POINTS {
            return Err(BodyError::ShareRange);
        }
        let interval_days = reader.u8()?;
        if interval_days != 1 && interval_days != 7 {
            return Err(BodyError::BadFlag);
        }
        let payout = reader.array::<32>()?;
        Ok(ShareTerms {
            share_basis_points,
            interval_days,
            payout,
        })
    }

    /// Append the body.
    pub fn write(&self, writer: &mut Writer) -> Result<(), BodyError> {
        writer.u16_le(self.share_basis_points);
        writer.u8(self.interval_days);
        writer.bytes(&self.payout);
        Ok(())
    }
}
