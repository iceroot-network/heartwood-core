//! The operations of group 2: `BURN` (2/0), `VOTE` (2/2), `KEY_ROTATE` (2/3), `VALIDATOR_UPDATE`
//! (2/4) and `MULTISIG_REGISTER` (2/5).

use std::collections::HashSet;

use heartwood_primitives::{AnyPublicKey, KeyId, KeyRole};

use super::common::{
    ProvenKey, count, read_asset, read_name, read_public_key, read_u128, update_role, write_name,
    write_public_key, write_u128,
};
use super::error::BodyError;
use super::limits::BodyLimits;
use crate::utils::bytes::{Reader, Writer};

/// `BURN`: an amount of ROOT removed from the supply.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Burn {
    /// The asset: ROOT's id until the asset release.
    pub asset_id: [u8; 32],
    /// The amount in base units; above 0. The minimum burn is a state rule.
    pub amount: u128,
}

impl Burn {
    /// Read the 48-byte body: `asset_not_accepted` (another asset than ROOT, unless
    /// `other_assets`), then `amount_zero`.
    pub fn read(reader: &mut Reader<'_>, other_assets: bool) -> Result<Burn, BodyError> {
        let asset_id = read_asset(reader, other_assets)?;
        let amount = read_u128(reader)?;
        if amount == 0 {
            return Err(BodyError::AmountZero);
        }
        Ok(Burn { asset_id, amount })
    }

    /// Append the body.
    pub fn write(&self, writer: &mut Writer) -> Result<(), BodyError> {
        writer.bytes(&self.asset_id);
        write_u128(writer, self.amount);
        Ok(())
    }
}

/// One entry of a vote.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VoteEntry {
    /// The validator's name.
    pub name: String,
    /// The share of the voter's weight in basis points.
    pub basis_points: u16,
}

/// `VOTE`: shares of the voter's weight for validators, names strictly increasing; no entries
/// withdraws the vote.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Vote {
    /// The entries; empty for a withdrawal.
    pub entries: Vec<VoteEntry>,
}

impl Vote {
    /// Read the body. Refusals in byte order: `count_out_of_range` (0 withdraws; otherwise the
    /// entry count must be in the milestone's range, judged before any entry is read), then per
    /// entry `bad_name`, `vote_share_range` and `not_increasing`, and after the last entry
    /// `vote_too_large` and `vote_sum`.
    pub fn read(reader: &mut Reader<'_>, limits: &BodyLimits) -> Result<Vote, BodyError> {
        let start = reader.offset();
        let count = usize::from(reader.u8()?);
        if count == 0 {
            return Ok(Vote::default());
        }
        if count < limits.vote_min_entries || count > limits.vote_max_entries {
            return Err(BodyError::CountOutOfRange);
        }
        let mut entries: Vec<VoteEntry> = Vec::with_capacity(count);
        let mut total = 0u32;
        for _ in 0..count {
            let name = read_name(reader)?;
            let basis_points = reader.u16_le()?;
            if basis_points == 0 || basis_points > limits.vote_max_basis_points {
                return Err(BodyError::VoteShareRange);
            }
            if entries
                .last()
                .is_some_and(|previous| name.as_bytes() <= previous.name.as_bytes())
            {
                return Err(BodyError::NotIncreasing);
            }
            total += u32::from(basis_points);
            entries.push(VoteEntry { name, basis_points });
        }
        if reader.offset().saturating_sub(start) > limits.vote_max_content_bytes {
            return Err(BodyError::VoteTooLarge);
        }
        if total != VOTE_TOTAL_BASIS_POINTS {
            return Err(BodyError::VoteSum);
        }
        Ok(Vote { entries })
    }

    /// Append the body. More than 255 entries is `count_out_of_range`.
    pub fn write(&self, writer: &mut Writer) -> Result<(), BodyError> {
        writer.u8(count(self.entries.len())?);
        for entry in &self.entries {
            write_name(writer, &entry.name)?;
            writer.u16_le(entry.basis_points);
        }
        Ok(())
    }
}

/// The basis points a non-empty vote sums to.
pub const VOTE_TOTAL_BASIS_POINTS: u32 = 10_000;

/// Which key a `KEY_ROTATE` replaces.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RotateTarget {
    /// 0: the account key.
    Account,
    /// 1: the second key.
    Second,
}

impl RotateTarget {
    /// The role the proof of the new key is made for: the target's number.
    pub const fn proof_role(self) -> KeyRole {
        match self {
            RotateTarget::Account => KeyRole::Account,
            RotateTarget::Second => KeyRole::Second,
        }
    }
}

/// `KEY_ROTATE`: a new account key or second key, with its proof for the target's role.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyRotation {
    /// The key replaced.
    pub target: RotateTarget,
    /// The new key and its proof.
    pub key: ProvenKey,
}

impl KeyRotation {
    /// Read the body. A target other than 0 and 1 is `bad_flag`, judged before the key and the
    /// proof are read.
    pub fn read(reader: &mut Reader<'_>) -> Result<KeyRotation, BodyError> {
        let target = match reader.u8()? {
            0 => RotateTarget::Account,
            1 => RotateTarget::Second,
            _ => return Err(BodyError::BadFlag),
        };
        Ok(KeyRotation {
            target,
            key: ProvenKey::read(reader)?,
        })
    }

    /// Append the body.
    pub fn write(&self, writer: &mut Writer) -> Result<(), BodyError> {
        writer.u8(self.target.proof_role().wire_value());
        self.key.write(writer)
    }
}

/// `VALIDATOR_UPDATE`: a validator's new consensus or node key, with its proof for that role.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatorKeyUpdate {
    /// The role of the key: consensus (2) or node (3).
    pub role: KeyRole,
    /// The new key and its proof.
    pub key: ProvenKey,
}

impl ValidatorKeyUpdate {
    /// Read the body. Role refusals come first: 4 is `retired_role`, 5 and above `unknown_role`,
    /// 0 and 1 `role_mismatch`; then the key's and the proof's.
    pub fn read(reader: &mut Reader<'_>) -> Result<ValidatorKeyUpdate, BodyError> {
        let role = update_role(reader.u8()?)?;
        Ok(ValidatorKeyUpdate {
            role,
            key: ProvenKey::read(reader)?,
        })
    }

    /// Append the body.
    pub fn write(&self, writer: &mut Writer) -> Result<(), BodyError> {
        writer.u8(self.role.wire_value());
        self.key.write(writer)
    }
}

/// `MULTISIG_REGISTER`: a threshold and the member keys. Members carry no proof.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MultisigRegistration {
    /// How many members must sign.
    pub threshold: u8,
    /// The members, in signer order.
    pub members: Vec<AnyPublicKey>,
}

impl MultisigRegistration {
    /// Read the body. Refusals in byte order: `count_out_of_range` (2 to `multisig.maxKeys`, read
    /// before the threshold is judged), `threshold_range` (1 to the count), then per member the
    /// key's refusals and `duplicate_member`.
    pub fn read(
        reader: &mut Reader<'_>,
        limits: &BodyLimits,
    ) -> Result<MultisigRegistration, BodyError> {
        let threshold = reader.u8()?;
        let count = usize::from(reader.u8()?);
        if !(2..=limits.multisig_max_keys).contains(&count) {
            return Err(BodyError::CountOutOfRange);
        }
        if threshold == 0 || usize::from(threshold) > count {
            return Err(BodyError::ThresholdRange);
        }
        let mut members = Vec::with_capacity(count);
        let mut ids: HashSet<KeyId> = HashSet::with_capacity(count);
        for _ in 0..count {
            let key = read_public_key(reader)?;
            if !ids.insert(key.key_id()) {
                return Err(BodyError::DuplicateMember);
            }
            members.push(key);
        }
        Ok(MultisigRegistration { threshold, members })
    }

    /// Append the body. More than 255 members is `count_out_of_range`.
    pub fn write(&self, writer: &mut Writer) -> Result<(), BodyError> {
        writer.u8(self.threshold);
        writer.u8(count(self.members.len())?);
        for member in &self.members {
            write_public_key(writer, member)?;
        }
        Ok(())
    }
}
