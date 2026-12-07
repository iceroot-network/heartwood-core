//! The genesis builder: from the network, the milestones, a profile and the signed inputs to the
//! genesis block, its hash and the manifest that makes the build reproducible
//! (`docs/spec/genesis.md`).
//!
//! The builder is pure: no I/O, no clock, no randomness (the ceremony nonce is an input). The same
//! inputs give the same bytes on any machine. It refuses every transaction type outside the list of
//! height 1: there is no slot for other transactions.
//!
//! - [`build`] makes the block; [`verify`] rebuilds it from the same inputs and compares it byte
//!   for byte and hash for hash.
//! - [`devnet`]: the development profile, with every key from the public seed fixture and
//!   deterministic signing (`mldsa-deterministic`, which no release build has).
//! - [`manifest`]: [`GenesisManifest`], every input and output with its SHA-256.
//! - [`distribution`]: the distribution profile (DRAFT data), its policy and its build and verify.
//! - `body`: the judgement of the inputs and the assembly of the body, shared by the profiles.
//!
//! Every refusal is a [`GenesisError::Refused`] with the stable code of the specification
//! ([`GenesisError::code`]). The builder judges what the inputs alone show: the transaction types
//! and their groups, the order, the issuance and its sum, the fees, the nonces, the names, the keys
//! against one another and against the exclusion list, every signature and proof under the
//! ceremony id, and the validator count. The rules that read a state (the balance of an account,
//! the effect of an operation) are the processor's and run when the block is applied.

mod body;
pub mod devnet;
pub mod distribution;
pub mod manifest;

use heartwood_primitives::signing::{self, ChainIdentity, SigningContext, SigningScope};
use thiserror::Error;

pub use self::devnet::{AccountSeed, DevnetSeeds, DevnetSpec, ValidatorSeeds};
pub use self::manifest::{GenesisManifest, ManifestEntry};
use crate::blocks::{BuiltBlock, EncodeError, decode_genesis_block, header_id};
use crate::managers::{Milestones, Network};
use crate::transactions::TxRules;
use crate::validation::names::NameRules;

/// One line of a distribution: a recipient and an amount of ROOT in base units.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DistributionLine {
    /// The recipient's address.
    pub recipient: [u8; 32],
    /// The amount.
    pub amount: u128,
}

/// A distribution pool: its account and its allocation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PoolSpec {
    /// The pool's name, as `genesis.md` lists them.
    pub name: String,
    /// The pool account's address.
    pub account: [u8; 32],
    /// The pool's allocation in base units.
    pub amount: u128,
}

/// The distribution profile's own inputs: the seven pools and the issuance lines.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DistributionSpec {
    /// The pools.
    pub pools: Vec<PoolSpec>,
    /// The lines, in the order of the distribution file.
    pub lines: Vec<DistributionLine>,
}

/// The profile of a genesis block.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GenesisProfile {
    /// A development network: every key from the public seed fixture.
    Devnet(DevnetSpec),
    /// A public test network or mainnet: pools and lines from a distribution file, validators and
    /// conversions from offline-signed inputs.
    Distribution(DistributionSpec),
}

/// A transaction signed offline, as its wire bytes `T = U ‖ W`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedTransaction(pub Vec<u8>);

/// A validator registration signed offline, as its wire bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedRegistration(pub SignedTransaction);

/// The key ids and addresses of an earlier public network, which no genesis account or validator
/// may use.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct KeyExclusionList {
    /// The key ids.
    pub key_ids: Vec<[u8; 32]>,
    /// The addresses.
    pub addresses: Vec<[u8; 32]>,
}

/// Everything a genesis block is built from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GenesisInputs {
    /// The network (`network.json`; the genesis hash is what the build produces).
    pub network: Network,
    /// The milestones (`milestones.json`).
    pub milestones: Milestones,
    /// The profile.
    pub profile: GenesisProfile,
    /// The ceremony nonce, 32 bytes drawn once and recorded in the manifest.
    pub ceremony_nonce: [u8; 32],
    /// The validators' registrations (`activeValidators` of them), signed offline. The
    /// development profile makes its own and takes none.
    pub validator_requests: Vec<SignedRegistration>,
    /// The conversions of the pool and donation accounts to multisig, signed offline.
    pub pool_conversions: Vec<SignedTransaction>,
    /// The team's own names, signed offline.
    pub names: Vec<SignedTransaction>,
    /// The keys of an earlier public network, when the profile excludes them.
    pub excluded_keys: Option<KeyExclusionList>,
}

/// What a build produces.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GenesisOutput {
    /// The genesis block: header, id (the genesis hash) and bytes.
    pub block: BuiltBlock,
    /// The genesis hash, the block's id.
    pub genesis_hash: [u8; 32],
    /// The ceremony id every signature in the block is bound to; it is the block's `previous_block`.
    pub ceremony_id: [u8; 32],
    /// The manifest.
    pub manifest: GenesisManifest,
}

/// A genesis block that cannot be built or does not verify.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum GenesisError {
    /// An input is refused; `code` is the specification's stable code and `detail` names the
    /// input.
    #[error("{code}: {detail}")]
    Refused {
        /// The stable code of the refusal.
        code: &'static str,
        /// What was refused.
        detail: String,
    },
    /// A part of the block could not be written.
    #[error(transparent)]
    Encode(#[from] EncodeError),
}

impl GenesisError {
    /// A refusal with `code`.
    pub fn refused(code: &'static str, detail: impl Into<String>) -> GenesisError {
        GenesisError::Refused {
            code,
            detail: detail.into(),
        }
    }

    /// The stable code of the refusal; a block that cannot be written has `encode_failed`.
    pub fn code(&self) -> &'static str {
        match self {
            GenesisError::Refused { code, .. } => code,
            GenesisError::Encode(_) => "encode_failed",
        }
    }
}

/// What the inputs fix for every profile: the signing scope of the ceremony, the rules the
/// transactions are read by and the milestone values the body is judged under.
pub(crate) struct Context {
    pub(crate) scope: SigningScope,
    pub(crate) ceremony: [u8; 32],
    pub(crate) rules: TxRules,
    pub(crate) active_validators: u8,
    pub(crate) max_transaction_bytes: u32,
    pub(crate) names: NameRules,
}

impl Context {
    fn new(inputs: &GenesisInputs) -> Result<Context, GenesisError> {
        let network = &inputs.network;
        inputs
            .milestones
            .require_complete()
            .map_err(|error| GenesisError::refused("missing_key", error.to_string()))?;
        let values = inputs.milestones.at(1);
        let missing = |key: &str| GenesisError::refused("missing_key", key.to_owned());
        let active_validators = values
            .active_validators
            .ok_or_else(|| missing("activeValidators"))?;
        let max_transaction_bytes = values
            .max_transaction_bytes
            .ok_or_else(|| missing("block.maxTransactionBytes"))?;
        let list_version = values
            .names_list_version
            .ok_or_else(|| missing("names.listVersion"))?;
        let names = NameRules::for_version(u32::from(list_version))
            .map_err(|error| GenesisError::refused("unknown_version", error.to_string()))?;
        let rules = TxRules {
            listed_formats: values
                .transaction_formats
                .clone()
                .ok_or_else(|| missing("transaction.formats"))?,
            max_transaction_bytes: usize::try_from(max_transaction_bytes)
                .map_err(|_| GenesisError::refused("bad_value", "block.maxTransactionBytes"))?,
            max_witness_entries: values
                .multisig_max_keys
                .ok_or_else(|| missing("multisig.maxKeys"))?,
            // The switches and the time-lock bounds of the height-1 entry, as the pool's query
            // reads them for a block: a group-3 request is then refused in the type pair's own
            // order (`genesis_type_not_allowed` where its switch is on, `reserved_type` where it
            // is off), as the node's reader answers for the same bytes.
            seedbed: values.seedbed_features(),
            time_locks: crate::assets::TimeLockBounds::in_force(values),
            ..TxRules::default()
        };
        let ceremony = signing::ceremony_id(
            network.chain_id,
            &network.name,
            network.epoch_seconds,
            &inputs.ceremony_nonce,
        )
        .map_err(|error| GenesisError::refused("bad_network_name", error.to_string()))?;
        let scope = SigningScope {
            chain: ChainIdentity {
                chain_id: network.chain_id,
                genesis_hash: [0; 32],
                hrp: network.hrp,
            },
            context: SigningContext::Ceremony(ceremony),
        };
        Ok(Context {
            scope,
            ceremony,
            rules: rules.for_genesis(),
            active_validators,
            max_transaction_bytes,
            names,
        })
    }
}

/// Build the genesis block of `inputs`. Pure: the same inputs give the same bytes on any machine.
///
/// Signatures are verified by the process-wide verifier, whose start-up self-test is run here if
/// the process has not run it yet (a deterministic check over embedded vectors).
///
/// The `builder_commit` of the manifest is empty; the caller that knows its own commit sets it
/// (the manifest is a value, and a commit is not a property of the inputs).
pub fn build(inputs: &GenesisInputs) -> Result<GenesisOutput, GenesisError> {
    let context = Context::new(inputs)?;
    let requests = match &inputs.profile {
        GenesisProfile::Devnet(spec) => {
            if !(inputs.validator_requests.is_empty()
                && inputs.pool_conversions.is_empty()
                && inputs.names.is_empty())
            {
                return Err(GenesisError::refused(
                    "genesis_order",
                    "the development profile makes its own requests and takes none",
                ));
            }
            devnet::requests(spec, &context)?
        }
        GenesisProfile::Distribution(spec) => body::distribution_requests(spec, inputs, &context)?,
    };
    let block = body::assemble(&context, requests, inputs.excluded_keys.as_ref())?;
    let genesis_hash = *block.id.as_bytes();
    let manifest = manifest::of_build(inputs, &context.ceremony, &block);
    Ok(GenesisOutput {
        block,
        genesis_hash,
        ceremony_id: context.ceremony,
        manifest,
    })
}

/// Rebuild from `inputs` and compare with `output`, byte for byte and hash for hash.
///
/// The first difference is the refusal: the header's fixed fields (`bad_previous`,
/// `bad_economics`, `reserved_field_nonzero`, `bad_genesis_header`, `bad_block_witness`), then
/// `genesis_hash_mismatch` when the hash is not the id of the bytes or is not the one `network.json`
/// pins, then `genesis_mismatch` when the block or its manifest differ from the rebuild. The
/// builder's own commit is not compared: another builder may verify.
pub fn verify(output: &GenesisOutput, inputs: &GenesisInputs) -> Result<(), GenesisError> {
    let context = Context::new(inputs)?;
    let listed = |version: u8, _height: u32| version == crate::blocks::HEADER_VERSION_1;
    let block = decode_genesis_block(&output.block.bytes, listed)
        .map_err(|error| GenesisError::refused(error.code(), "the genesis block's bytes"))?;
    block
        .header
        .check_genesis(&context.ceremony)
        .map_err(|error| GenesisError::refused(error.code(), "the genesis header"))?;
    let id = header_id(&block.header)?;
    let pinned = inputs.network.genesis_hash;
    let hash_ok = id == output.block.id
        && *id.as_bytes() == output.genesis_hash
        && pinned.is_none_or(|hash| hash == output.genesis_hash);
    if !hash_ok {
        return Err(GenesisError::refused(
            "genesis_hash_mismatch",
            "the genesis hash is not the id of the block's bytes",
        ));
    }
    let rebuilt = build(inputs)?;
    if rebuilt.block.bytes != output.block.bytes {
        return Err(GenesisError::refused(
            "genesis_mismatch",
            "the block differs from the rebuild",
        ));
    }
    if rebuilt.genesis_hash != output.genesis_hash || rebuilt.ceremony_id != output.ceremony_id {
        return Err(GenesisError::refused(
            "genesis_hash_mismatch",
            "the hash or the ceremony id differs from the rebuild",
        ));
    }
    if !rebuilt.manifest.same_as(&output.manifest) {
        return Err(GenesisError::refused(
            "genesis_mismatch",
            "the manifest differs from the rebuild",
        ));
    }
    Ok(())
}
