//! A validator with no record at all, and the flag that lets its forger start anyway
//! (`docs/finality.md` section 12, "Restart").
//!
//! A validator whose record is missing (a first start, or a lost file) is refused by the restart
//! rule. The operator lets such a validator forge with one of two separate statements, under the
//! conditions below, which this module and the service together keep:
//!
//! - `--first-start-without-record`: the validator has blocks on the chain and lost its record. A
//!   record is rebuilt from its latest block. A validator the relay shows no block for is refused,
//!   whatever the relay says: the relay's "no block" never starts a validator.
//! - `--never-signed [ADDRESS...]`: the validator has never signed on this chain (every validator
//!   the forger holds, or the addresses named). One with no block on the chain and no record file
//!   of any layout starts without a record ([`fresh_start`]); one the relay shows a block for is
//!   refused ([`FirstStartRefusal::NotNeverSigned`]).
//!
//! Both read the chain as follows:
//!
//! - the relay is synced and its tip does not move while the forger reads
//!   ([`crate::chain_read::read_chain`], the pass `heartwood forger confirm-record` uses too);
//! - the record is rebuilt from the validator's latest block on the chain ([`rebuilt_record`]);
//!   a validator that has none is refused, with the reason said, unless it is named by
//!   `--never-signed` and no record file of any layout is on disk ([`fresh_start`]);
//! - the operator is told what the flag risks ([`RISK`] or [`NEVER_SIGNED_RISK`]);
//! - a rebuilt record is written before signing. On the never-signed path, the first signature
//!   supplies the record, which must reach disk before the block is sent.
//!
//! The flags do nothing for a validator that has a record.

use heartwood_crypto::blocks::{BlockWitness, HEADER_VERSION_1, decode_block, decode_block_head};
use heartwood_crypto::crypto::slots;
use heartwood_kernel::warning;
use heartwood_primitives::mldsa::{AnyPublicKey, InputKind, VerifyOutcome};
use heartwood_primitives::signing::verify_outcome;
use heartwood_primitives::{Address, ChainIdentity, KeyId, SigningScope, SigningTag};
use thiserror::Error;

use crate::forger_service::POLICY;
use crate::seams::Signed;
use crate::signing_record_by_validator::{RecordRefusal, SigningRecordByValidator};

/// A local marker outside the range of supported header versions. It is never
/// sent on the network. Even an empty sealed block cannot become a resend.
pub(crate) const BOUND: &[u8] = b"\x00header-bound/v1\x00";

pub(crate) fn header_bound(block: &[u8]) -> Option<Vec<u8>> {
    use heartwood_crypto::blocks::{BLOCK_WITNESS_LEN, HEADER_V1_LEN};
    let header = block.get(..HEADER_V1_LEN + BLOCK_WITNESS_LEN)?;
    Some([BOUND, header].concat())
}

pub(crate) fn signed_header(block: &[u8]) -> &[u8] {
    if heartwood_crypto::managers::config::SEALING_HEIGHT.is_some() {
        return block.strip_prefix(BOUND).unwrap_or(block);
    }
    block
}

/// What the operator is told before a rebuilt record is written.
pub const RISK: &str = "A block this validator signed and the chain never received is not in the \
record rebuilt from the chain, and a header that follows it can contradict that block. A \
contradiction is evidence against the validator. Start with this flag only when the validator's \
record was lost and no other forger holds its key.";

/// What the operator is told when using the first-signature assertion.
pub const NEVER_SIGNED_RISK: &str = "--never-signed asserts that each covered validator has never \
signed on this chain, including blocks that never reached it. If the assertion is wrong, a new \
signature can contradict an earlier block and become evidence against the validator. Use this flag \
only when the assertion is true and no other forger holds the validator's key.";

/// Why a validator with no record cannot forge under the flag.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum FirstStartRefusal {
    /// The validator has no block on the relay's chain, so there is nothing to rebuild a record
    /// from.
    #[error(
        "the validator has no block on the relay's chain, so no record can be rebuilt. Check for earlier signing records and verify the validator's signing history before restarting"
    )]
    NoBlockOnChain,
    /// The operator said the validator has never signed (`--never-signed`), and the relay shows a
    /// block of it.
    #[error(
        "the validator was named as one that never signed, and the relay shows its block at height {height}"
    )]
    NotNeverSigned {
        /// The height of the validator's latest block that the relay showed.
        height: u32,
    },
    /// The block the relay served for the validator's latest height does not read.
    #[error("the validator's latest block does not read: {0}")]
    Unreadable(&'static str),
    /// The block the relay served is not the validator's block at its latest height.
    #[error("the block the relay served is not the validator's block at height {height}")]
    NotItsBlock {
        /// The height the relay named as the validator's latest.
        height: u32,
    },
    /// The witness of the block the relay served verifies under none of the consensus keys this
    /// forger holds for the validator, or the signature verifier is not available to check it
    /// (either way the block is not trusted). The block's signer is not one of the forger's own
    /// keys, so nothing is rebuilt from it; a first start after a key rotation needs the replaced key
    /// still held.
    #[error(
        "the witness of the validator's block at height {height} verifies under none of the consensus keys this forger holds for it"
    )]
    WitnessNotListed {
        /// The height of the block read.
        height: u32,
    },
    /// The record rebuilt from the block is refused by the record check.
    #[error("the record rebuilt from the chain is refused: {0}")]
    Refused(RecordRefusal),
}

/// Whether a validator with no record starts without a rebuilt record: it has no block on the
/// chain (`own_latest` 0) and no record file of any layout is on disk. The operator must also have
/// said the validator never signed (`--never-signed`): this function is the chain's half of the
/// condition. Its first signature writes its record, before the block leaves the forger, as every
/// signature does.
pub fn fresh_start(own_latest: u32, earlier_layout: bool) -> bool {
    own_latest == 0 && !earlier_layout
}

/// A missing record and an empty chain history cannot rule out an unpublished signature.
/// Give the operator a scoped first-start command without changing the refusal.
pub fn first_block_tip(validator: &str) -> String {
    format!(
        "the validator has no signing record to confirm. The synced relay shows no block. \
         Stop the forger. Only if this validator has never signed on this chain (including unpublished \
         blocks) and no other forger holds its key, repeat your `heartwood service install --role forger`, \
         `heartwood forger run` or `heartwood core run` command with `--never-signed {validator}`. For systemd, reload the \
         manager and restart the unit. Remove the flag after the first signature. If unsure, keep the \
         forger stopped. See https://docs.iceroot.com/validators/start/#6-start-one-forger"
    )
}

/// Tell the operator that a validator with no block and no record file starts without a record.
pub fn warn_fresh_start(validator: &str) {
    warning!(
        "Validator {validator} was named with --never-signed, has no block on the chain and no signing record: it starts without a rebuilt record, and its first signature writes one. {NEVER_SIGNED_RISK}"
    );
}

/// The record of `validator` rebuilt from its latest block `block` at the height `own_latest`: the
/// block, its slot, and the two heights its header carries. The key id is the key the forger holds
/// in force for the validator (the block's own key is not in the block).
pub fn rebuilt_record(
    chain: &ChainIdentity,
    validator: &Address,
    key_id: KeyId,
    own_latest: u32,
    block: &[u8],
    block_time: u64,
) -> Result<SigningRecordByValidator, FirstStartRefusal> {
    if own_latest == 0 {
        return Err(FirstStartRefusal::NoBlockOnChain);
    }
    let v1 = |version, _| version == HEADER_VERSION_1;
    let bytes = signed_header(block);
    let (header, id) = if bytes.len() != block.len() {
        // The client has already checked the whole frame. Keep only its signed
        // header and the non-resend marker. Verify with held keys before writing.
        let head = decode_block_head(bytes, v1, true)
            .map_err(|error| FirstStartRefusal::Unreadable(error.code()))?;
        (head.header, head.id)
    } else {
        let read = decode_block(block, v1, true)
            .map_err(|error| FirstStartRefusal::Unreadable(error.code()))?;
        (read.header, read.id)
    };
    if header.height != own_latest || header.producer != *validator.as_bytes() {
        return Err(FirstStartRefusal::NotItsBlock { height: own_latest });
    }
    let record = SigningRecordByValidator {
        chain_id: chain.chain_id,
        genesis_hash: chain.genesis_hash,
        validator: *validator,
        key_id,
        last: Signed {
            height: header.height,
            slot: slots::slot_number(i64::from(header.timestamp), block_time),
            id,
            bytes: block.to_vec(),
        },
        max_height_previously_forged: header.max_height_previously_forged,
        max_height_prevoted: header.max_height_prevoted,
        confirmed_at: None,
    };
    record.check().map_err(FirstStartRefusal::Refused)?;
    Ok(record)
}

/// A relay can supply a signed lower bound, never a retry. Identify the
/// actual held signing key even after a rotation. An absent key stops recovery.
pub fn authenticated_bound(
    scope: &SigningScope,
    validator: &Address,
    own_latest: u32,
    block: &[u8],
    block_time: u64,
    held: &[AnyPublicKey],
) -> Result<SigningRecordByValidator, FirstStartRefusal> {
    if own_latest == 0 {
        return Err(FirstStartRefusal::NoBlockOnChain);
    }
    if signed_header(block).len() == block.len() {
        return Err(FirstStartRefusal::Unreadable(
            "expected a signed header bound",
        ));
    }
    let key = held
        .iter()
        .find(|key| witness_is_held(scope, block, own_latest, std::slice::from_ref(*key)).is_ok())
        .ok_or(FirstStartRefusal::WitnessNotListed { height: own_latest })?;
    rebuilt_record(
        &scope.chain,
        validator,
        key.key_id(),
        own_latest,
        block,
        block_time,
    )
}

/// Whether the witness of `block` verifies under one of `held`, the public keys of the consensus
/// keys this forger holds for the validator (every key, whatever its schedule). The relay is the
/// party being checked, so no key it names is a root of trust: the keys are the forger's own. A
/// block whose witness verifies under none of them (or that has no signature) is refused.
pub fn witness_is_held(
    scope: &SigningScope,
    block: &[u8],
    own_latest: u32,
    held: &[AnyPublicKey],
) -> Result<(), FirstStartRefusal> {
    let refused = FirstStartRefusal::WitnessNotListed { height: own_latest };
    let head = decode_block_head(
        signed_header(block),
        |version, _| version == HEADER_VERSION_1,
        true,
    )
    .map_err(|error| FirstStartRefusal::Unreadable(error.code()))?;
    let BlockWitness::Signature(signature) = &head.witness else {
        return Err(refused);
    };
    let message = scope.message(SigningTag::Block, head.id.as_bytes());
    let verifies = |key| {
        verify_outcome(
            &POLICY,
            InputKind::ConsensusObject,
            key,
            &message,
            signature,
        ) == VerifyOutcome::Accepted
    };
    match held.iter().any(verifies) {
        true => Ok(()),
        false => Err(refused),
    }
}

/// Tell the operator what the flag risks, before a rebuilt record is written.
pub fn warn_before_writing(validator: &str, earlier_layout: bool) {
    let earlier = match earlier_layout {
        true => {
            " Files of the earlier per-key layout are on disk and are not read: a block they hold that the chain never received is not in the rebuilt record either."
        }
        false => "",
    };
    warning!(
        "Validator {validator} has no signing record and is rebuilt from the chain: {RISK}{earlier}"
    );
}

/// Tell the operator why a validator with no record does not forge under the flag.
pub fn say_refused(refusal: &FirstStartRefusal) {
    warning!("Validator will not sign: {refusal}");
}

/// Say that the flag does nothing on a chain whose records are not per validator.
pub fn say_ignored() {
    warning!(
        "--first-start-without-record does nothing on a chain by height: its signing record is the earlier one, by key"
    );
}
