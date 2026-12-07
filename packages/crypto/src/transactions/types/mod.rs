//! The body of each operation: layouts, reading, writing and the static checks.
//!
//! [`Operation`] is the fourteen operations of the registry ([`OperationKind`]) and the thirteen
//! of the asset group, whose bodies are the asset layer's ([`crate::assets`]). A body is read
//! with [`Operation::read`] after the transaction header has named its type pair and the registry
//! has accepted it: the reader checks every field as soon as it has read it and returns the first
//! refusal ([`BodyError::code`] is the stable code). It checks what depends on the bytes alone:
//! counts, ranges, ordering, key and signature shapes, the role of a registration slot or an
//! update. Rules that read the state (who holds a name, which keys are on record, whether a
//! validator exists), the fee and the proofs' verification (the last stage, [`ProvenKey::verify`])
//! belong to the rules.
//!
//! Where the header and the body meet: a `TRANSFER` also checks that the sum of its amounts plus
//! the header's `fee` fits in 128 bits, so [`Operation::read`] takes the fee; the genesis issuance
//! takes the transaction size limit through [`BodyLimits`], a time-locked transfer the time-lock
//! bounds and a swap the witness limit of its offer.

mod common;
mod core;
mod error;
mod evidence;
mod genesis;
mod group2;
mod limits;
mod names;
mod seam;

pub use self::common::{
    AddressBytes, MAX_TRANSFER_OUTPUTS, ProvenKey, ROOT_ASSET, proof_digest, read_name, read_proof,
    read_public_key, slot_role, update_role, write_name, write_proof, write_public_key,
};
pub use self::core::{ResignKind, SecondKey, Transfer, TransferLine, ValidatorRegistration};
pub use self::error::BodyError;
pub use self::evidence::EvidenceBody;
pub use self::genesis::{GenesisIssue, IssueLine};
pub use self::group2::{
    Burn, KeyRotation, MultisigRegistration, RotateTarget, VOTE_TOTAL_BASIS_POINTS,
    ValidatorKeyUpdate, Vote, VoteEntry,
};
pub use self::limits::BodyLimits;
pub use self::names::{AuthorizationEntry, MAX_SHARE_BASIS_POINTS, NameClaim, ShareTerms};

use crate::assets::{
    AssetBodyError, AssetCreate, AssetExit, AssetMetadataUpdate, AuthorityPropose, AuthorityTarget,
    HtlcClaim, HtlcLock, HtlcRefund, Swap, TimeLockClaim, TimeLockTransfer,
};
use crate::transactions::registry::OperationKind;
use crate::utils::bytes::{Reader, Writer};

/// The operation a transaction performs, with its body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Operation {
    /// 0/0: the issuance of ROOT in the genesis block.
    GenesisIssue(GenesisIssue),
    /// 0/1: the evidence of a double sign.
    Evidence(EvidenceBody),
    /// 1/1: the second key of an account.
    SecondKeyRegister(SecondKey),
    /// 1/2: a validator's registration.
    ValidatorRegister(ValidatorRegistration),
    /// 1/6: a transfer.
    Transfer(Transfer),
    /// 1/7: a validator's resignation or revocation.
    ValidatorResign(ResignKind),
    /// 2/0: a burn.
    Burn(Burn),
    /// 2/2: a vote.
    Vote(Vote),
    /// 2/3: a key rotation.
    KeyRotate(KeyRotation),
    /// 2/4: a validator's key update.
    ValidatorUpdate(ValidatorKeyUpdate),
    /// 2/5: the conversion to a multisig account.
    MultisigRegister(MultisigRegistration),
    /// 4/0: a name registration; the name is 1 to 20 letters.
    NameRegister(String),
    /// 4/1: a name claim.
    NameClaim(NameClaim),
    /// 4/2: a validator's reward-sharing terms.
    ShareDeclare(ShareTerms),
    /// 3/0: the creation of a native asset.
    AssetCreate(AssetCreate),
    /// 3/1: the update of an asset's metadata pointer.
    AssetMetadataUpdate(AssetMetadataUpdate),
    /// 3/2: the proposal of a new holder of an asset's authority.
    AuthorityPropose(AuthorityPropose),
    /// 3/3: the acceptance of a proposed authority.
    AuthorityAccept(AuthorityTarget),
    /// 3/4: the cancellation of a proposal.
    AuthorityCancel(AuthorityTarget),
    /// 3/5: the renouncement of an asset's authority.
    AuthorityRenounce(AuthorityTarget),
    /// 3/6: a time-locked transfer.
    TimeLockTransfer(TimeLockTransfer),
    /// 3/7: the claim of time-locked entries.
    TimeLockClaim(TimeLockClaim),
    /// 3/8: a hash time-locked transfer.
    HtlcLock(HtlcLock),
    /// 3/9: the claim of a hash time-locked entry.
    HtlcClaim(HtlcClaim),
    /// 3/10: the refund of a hash time-locked entry.
    HtlcRefund(HtlcRefund),
    /// 3/11: an atomic swap; the taker is the transaction's sender.
    Swap(Swap),
    /// 3/12: the exit of an asset; the destination is the envelope's memo.
    AssetExit(AssetExit),
}

impl Operation {
    /// The registry entry of the operation.
    pub fn kind(&self) -> OperationKind {
        match self {
            Operation::GenesisIssue(_) => OperationKind::GenesisIssue,
            Operation::Evidence(_) => OperationKind::Evidence,
            Operation::SecondKeyRegister(_) => OperationKind::SecondKeyRegister,
            Operation::ValidatorRegister(_) => OperationKind::ValidatorRegister,
            Operation::Transfer(_) => OperationKind::Transfer,
            Operation::ValidatorResign(_) => OperationKind::ValidatorResign,
            Operation::Burn(_) => OperationKind::Burn,
            Operation::Vote(_) => OperationKind::Vote,
            Operation::KeyRotate(_) => OperationKind::KeyRotate,
            Operation::ValidatorUpdate(_) => OperationKind::ValidatorUpdate,
            Operation::MultisigRegister(_) => OperationKind::MultisigRegister,
            Operation::NameRegister(_) => OperationKind::NameRegister,
            Operation::NameClaim(_) => OperationKind::NameClaim,
            Operation::ShareDeclare(_) => OperationKind::ShareDeclare,
            Operation::AssetCreate(_) => OperationKind::AssetCreate,
            Operation::AssetMetadataUpdate(_) => OperationKind::AssetMetadataUpdate,
            Operation::AuthorityPropose(_) => OperationKind::AuthorityPropose,
            Operation::AuthorityAccept(_) => OperationKind::AuthorityAccept,
            Operation::AuthorityCancel(_) => OperationKind::AuthorityCancel,
            Operation::AuthorityRenounce(_) => OperationKind::AuthorityRenounce,
            Operation::TimeLockTransfer(_) => OperationKind::TimeLockTransfer,
            Operation::TimeLockClaim(_) => OperationKind::TimeLockClaim,
            Operation::HtlcLock(_) => OperationKind::HtlcLock,
            Operation::HtlcClaim(_) => OperationKind::HtlcClaim,
            Operation::HtlcRefund(_) => OperationKind::HtlcRefund,
            Operation::Swap(_) => OperationKind::Swap,
            Operation::AssetExit(_) => OperationKind::AssetExit,
        }
    }

    /// The operation's type name (D13).
    pub fn type_name(&self) -> &'static str {
        self.kind().name()
    }

    /// The `type_group` and `type` numbers.
    pub fn type_pair(&self) -> (u32, u16) {
        let kind = self.kind();
        (kind.group(), kind.type_id())
    }

    /// Read the body of an operation of `kind` from `reader`, leaving the reader after it.
    /// `fee` is the header's fee (read by a transfer's overflow check); `limits` are the
    /// milestone values at the block's height. Whether the network takes the operation is the
    /// decoder's rule, judged before the body is read.
    pub fn read(
        kind: OperationKind,
        reader: &mut Reader<'_>,
        fee: u128,
        limits: &BodyLimits,
    ) -> Result<Operation, BodyError> {
        Ok(match kind {
            OperationKind::GenesisIssue => {
                Operation::GenesisIssue(GenesisIssue::read(reader, limits.max_transaction_bytes)?)
            }
            OperationKind::Evidence => Operation::Evidence(EvidenceBody::read(reader)?),
            OperationKind::SecondKeyRegister => {
                Operation::SecondKeyRegister(SecondKey::read(reader)?)
            }
            OperationKind::ValidatorRegister => {
                Operation::ValidatorRegister(ValidatorRegistration::read(reader)?)
            }
            OperationKind::Transfer => {
                Operation::Transfer(Transfer::read(reader, fee, limits.other_assets)?)
            }
            OperationKind::ValidatorResign => Operation::ValidatorResign(ResignKind::read(reader)?),
            OperationKind::Burn => Operation::Burn(Burn::read(reader, limits.other_assets)?),
            OperationKind::Vote => Operation::Vote(Vote::read(reader, limits)?),
            OperationKind::KeyRotate => Operation::KeyRotate(KeyRotation::read(reader)?),
            OperationKind::ValidatorUpdate => {
                Operation::ValidatorUpdate(ValidatorKeyUpdate::read(reader)?)
            }
            OperationKind::MultisigRegister => {
                Operation::MultisigRegister(MultisigRegistration::read(reader, limits)?)
            }
            OperationKind::NameRegister => Operation::NameRegister(read_name(reader)?),
            OperationKind::NameClaim => Operation::NameClaim(NameClaim::read(reader, limits)?),
            OperationKind::ShareDeclare => Operation::ShareDeclare(ShareTerms::read(reader)?),
            OperationKind::AssetCreate => Operation::AssetCreate(AssetCreate::read(reader)?),
            OperationKind::AssetMetadataUpdate => {
                Operation::AssetMetadataUpdate(AssetMetadataUpdate::read(reader)?)
            }
            OperationKind::AuthorityPropose => {
                Operation::AuthorityPropose(AuthorityPropose::read(reader)?)
            }
            OperationKind::AuthorityAccept => {
                Operation::AuthorityAccept(AuthorityTarget::read(reader)?)
            }
            OperationKind::AuthorityCancel => {
                Operation::AuthorityCancel(AuthorityTarget::read(reader)?)
            }
            OperationKind::AuthorityRenounce => {
                Operation::AuthorityRenounce(AuthorityTarget::read(reader)?)
            }
            OperationKind::TimeLockTransfer => {
                // No entry limit in force: no count is in range.
                let bounds = limits.time_locks.ok_or(AssetBodyError::CountOutOfRange)?;
                Operation::TimeLockTransfer(TimeLockTransfer::read(reader, bounds)?)
            }
            OperationKind::TimeLockClaim => Operation::TimeLockClaim(TimeLockClaim::read(reader)?),
            OperationKind::HtlcLock => Operation::HtlcLock(HtlcLock::read(reader)?),
            OperationKind::HtlcClaim => Operation::HtlcClaim(HtlcClaim::read(reader)?),
            OperationKind::HtlcRefund => Operation::HtlcRefund(HtlcRefund::read(reader)?),
            OperationKind::Swap => {
                let max = u8::try_from(limits.multisig_max_keys).unwrap_or(u8::MAX);
                Operation::Swap(Swap::read(reader, max)?)
            }
            OperationKind::AssetExit => Operation::AssetExit(AssetExit::read(reader)?),
        })
    }

    /// Append the body. Writing does not judge the values: a body a rule refuses is written as
    /// it is, and the reader refuses it. A value that has no encoding (a count that does not fit
    /// its prefix, a name longer than 255 bytes) is an error and nothing is promised about the
    /// bytes already appended.
    pub fn write(&self, writer: &mut Writer) -> Result<(), BodyError> {
        match self {
            Operation::GenesisIssue(body) => body.write(writer),
            Operation::Evidence(body) => body.write(writer),
            Operation::SecondKeyRegister(body) => body.write(writer),
            Operation::ValidatorRegister(body) => body.write(writer),
            Operation::Transfer(body) => body.write(writer),
            Operation::ValidatorResign(body) => body.write(writer),
            Operation::Burn(body) => body.write(writer),
            Operation::Vote(body) => body.write(writer),
            Operation::KeyRotate(body) => body.write(writer),
            Operation::ValidatorUpdate(body) => body.write(writer),
            Operation::MultisigRegister(body) => body.write(writer),
            Operation::NameRegister(name) => write_name(writer, name),
            Operation::NameClaim(body) => body.write(writer),
            Operation::ShareDeclare(body) => body.write(writer),
            // The asset layer's bodies always hold their field rules, so writing one cannot fail.
            Operation::AssetCreate(body) => written(writer, |out| body.write(out)),
            Operation::AssetMetadataUpdate(body) => written(writer, |out| body.write(out)),
            Operation::AuthorityPropose(body) => written(writer, |out| body.write(out)),
            Operation::AuthorityAccept(body)
            | Operation::AuthorityCancel(body)
            | Operation::AuthorityRenounce(body) => written(writer, |out| body.write(out)),
            Operation::TimeLockTransfer(body) => written(writer, |out| body.write(out)),
            Operation::TimeLockClaim(body) => written(writer, |out| body.write(out)),
            Operation::HtlcLock(body) => written(writer, |out| body.write(out)),
            Operation::HtlcClaim(body) => written(writer, |out| body.write(out)),
            Operation::HtlcRefund(body) => written(writer, |out| body.write(out)),
            Operation::Swap(body) => written(writer, |out| body.write(out)),
            Operation::AssetExit(body) => written(writer, |out| body.write(out)),
        }
    }

    /// The body's bytes.
    pub fn to_bytes(&self) -> Result<Vec<u8>, BodyError> {
        let mut writer = Writer::new();
        self.write(&mut writer)?;
        Ok(writer.as_slice().to_vec())
    }

    /// The signatures the body carries outside the witness: the proofs of possession, a name
    /// claim's authorization entries, or a swap offer's witness entries. The fee floor counts them
    /// with the witness's.
    pub fn body_signature_count(&self) -> usize {
        match self {
            Operation::NameClaim(claim) => claim.authorization.len(),
            Operation::Swap(swap) => swap.witness().len(),
            other => other.kind().fixed_body_signatures(),
        }
    }
}

/// Append a body whose writer cannot fail.
fn written(writer: &mut Writer, write: impl FnOnce(&mut Writer)) -> Result<(), BodyError> {
    write(writer);
    Ok(())
}

#[cfg(test)]
mod tests;
