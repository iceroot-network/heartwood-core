//! The operations of group 1: `SECOND_KEY_REGISTER` (1/1), `VALIDATOR_REGISTER` (1/2),
//! `TRANSFER` (1/6) and `VALIDATOR_RESIGN` (1/7).

use heartwood_primitives::KeyRole;

use super::common::{
    AddressBytes, MAX_TRANSFER_OUTPUTS, ProvenKey, ROOT_ASSET, checked_sum, count, read_asset,
    read_optional_name, read_u128, slot_role, write_optional_name, write_u128,
};
use super::error::BodyError;
use crate::utils::bytes::{Reader, Writer};

/// `SECOND_KEY_REGISTER`: the second key and its proof of possession, made for role 1.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecondKey {
    /// The key and its proof.
    pub key: ProvenKey,
}

impl SecondKey {
    /// The role the proof is made for.
    pub const PROOF_ROLE: KeyRole = KeyRole::Second;

    /// Read the body: a public key and a proof.
    pub fn read(reader: &mut Reader<'_>) -> Result<SecondKey, BodyError> {
        Ok(SecondKey {
            key: ProvenKey::read(reader)?,
        })
    }

    /// Append the body.
    pub fn write(&self, writer: &mut Writer) -> Result<(), BodyError> {
        self.key.write(writer)
    }
}

/// `VALIDATOR_REGISTER`: an optional name and two keys, the consensus key (slot role 2) then the
/// node key (slot role 3), each with its proof of possession for the role of its slot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatorRegistration {
    /// The new name, or `None` (name length 0) to use the name the account already holds.
    pub name: Option<String>,
    /// The consensus key and its proof, made for role 2.
    pub consensus: ProvenKey,
    /// The node key and its proof, made for role 3.
    pub node: ProvenKey,
}

impl ValidatorRegistration {
    /// Read the body. Refusals in byte order: `bad_name` (length above 20 or a byte outside
    /// `a` to `z`), then per slot `retired_role`, `unknown_role`, `role_mismatch`, the key's
    /// `bad_scheme`, `bad_key_length`, `key_t1_zero` and the proof's `bad_signature_length`.
    pub fn read(reader: &mut Reader<'_>) -> Result<ValidatorRegistration, BodyError> {
        let name = read_optional_name(reader)?;
        let consensus = read_slot(reader, KeyRole::Consensus)?;
        let node = read_slot(reader, KeyRole::Node)?;
        Ok(ValidatorRegistration {
            name,
            consensus,
            node,
        })
    }

    /// The registration's rule VR-5, which reads the body alone: the consensus key and the node key
    /// are two different keys (`duplicate_key`). The rules apply it in stage 3, after the
    /// registration's own state checks, and before the keys are looked up in the key index.
    pub fn check_distinct_keys(&self) -> Result<(), BodyError> {
        if self.consensus.key.key_id() == self.node.key.key_id() {
            return Err(BodyError::DuplicateKey);
        }
        Ok(())
    }

    /// Append the body.
    pub fn write(&self, writer: &mut Writer) -> Result<(), BodyError> {
        write_optional_name(writer, self.name.as_deref())?;
        write_slot(writer, KeyRole::Consensus, &self.consensus)?;
        write_slot(writer, KeyRole::Node, &self.node)
    }
}

fn read_slot(reader: &mut Reader<'_>, expected: KeyRole) -> Result<ProvenKey, BodyError> {
    slot_role(reader.u8()?, expected)?;
    ProvenKey::read(reader)
}

fn write_slot(writer: &mut Writer, role: KeyRole, key: &ProvenKey) -> Result<(), BodyError> {
    writer.u8(role.wire_value());
    key.write(writer)
}

/// One line of a transfer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TransferLine {
    /// The amount in base units; above 0.
    pub amount: u128,
    /// The recipient's address: any 32 bytes.
    pub recipient: AddressBytes,
}

/// `TRANSFER`: ROOT to one or more recipients.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Transfer {
    /// The asset: ROOT's id until the asset release.
    pub asset_id: [u8; 32],
    /// The lines, 1 to 256; recipients may repeat.
    pub lines: Vec<TransferLine>,
}

impl Transfer {
    /// Read the body of a transfer whose header carries `fee`. Refusals in byte order:
    /// `asset_not_accepted` (another asset than ROOT, unless `other_assets`), `count_out_of_range`,
    /// per line `amount_zero`, and after the last line, for ROOT only, `amount_overflow` when the
    /// sum of the amounts plus the fee does not fit in 128 bits. The fee of a transfer of another
    /// asset is in ROOT and does not join the sum, and no sum is formed here: the rule judges it.
    pub fn read(
        reader: &mut Reader<'_>,
        fee: u128,
        other_assets: bool,
    ) -> Result<Transfer, BodyError> {
        let asset_id = read_asset(reader, other_assets)?;
        let count = reader.u16_le()?;
        if !(1..=MAX_TRANSFER_OUTPUTS).contains(&count) {
            return Err(BodyError::CountOutOfRange);
        }
        let mut lines = Vec::with_capacity(usize::from(count));
        for _ in 0..count {
            let amount = read_u128(reader)?;
            if amount == 0 {
                return Err(BodyError::AmountZero);
            }
            let recipient = reader.array::<32>()?;
            lines.push(TransferLine { amount, recipient });
        }
        let transfer = Transfer { asset_id, lines };
        if asset_id == ROOT_ASSET {
            transfer
                .total()
                .and_then(|sum| sum.checked_add(fee))
                .ok_or(BodyError::AmountOverflow)?;
        }
        Ok(transfer)
    }

    /// Append the body. More lines than a `u16` count holds is `count_out_of_range`.
    pub fn write(&self, writer: &mut Writer) -> Result<(), BodyError> {
        writer.bytes(&self.asset_id);
        writer.u16_le(count(self.lines.len())?);
        for line in &self.lines {
            write_u128(writer, line.amount);
            writer.bytes(&line.recipient);
        }
        Ok(())
    }

    /// The sum of the amounts in checked `u128`; `None` on overflow.
    pub fn total(&self) -> Option<u128> {
        checked_sum(self.lines.iter().map(|line| line.amount))
    }
}

/// What a `VALIDATOR_RESIGN` does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResignKind {
    /// 0: resign temporarily.
    Temporary,
    /// 1: resign permanently.
    Permanent,
    /// 2: revoke a temporary resignation.
    Revoke,
}

impl ResignKind {
    /// The kind of the byte `byte`; any other value is `bad_flag`.
    pub fn from_wire(byte: u8) -> Result<ResignKind, BodyError> {
        match byte {
            0 => Ok(ResignKind::Temporary),
            1 => Ok(ResignKind::Permanent),
            2 => Ok(ResignKind::Revoke),
            _ => Err(BodyError::BadFlag),
        }
    }

    /// The kind's byte.
    pub const fn wire_value(self) -> u8 {
        match self {
            ResignKind::Temporary => 0,
            ResignKind::Permanent => 1,
            ResignKind::Revoke => 2,
        }
    }

    /// Read the one-byte body.
    pub fn read(reader: &mut Reader<'_>) -> Result<ResignKind, BodyError> {
        ResignKind::from_wire(reader.u8()?)
    }

    /// Append the one-byte body.
    pub fn write(self, writer: &mut Writer) -> Result<(), BodyError> {
        writer.u8(self.wire_value());
        Ok(())
    }
}
