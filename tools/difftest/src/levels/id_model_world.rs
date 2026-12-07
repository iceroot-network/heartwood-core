//! A chain of the production state machine built from a model configuration.
//!
//! The reference model and the specification vectors describe a network by a configuration (the
//! `config` object of `vectors/id/genesis/<chain>.json`). This module turns one into the milestone
//! file of the production code, reads the genesis block and the blocks of a chain from their bytes
//! and applies them with the production state machine and the production handlers, so that its
//! digest (CSD-2) and its snapshots can be compared with the model's.
//!
//! Nothing here makes a signature or alters one: the blocks come with the signatures their maker
//! gave them, and the handlers judge those.

use std::sync::OnceLock;

use heartwood_crypto::blocks::{decode_block, decode_genesis_block};
use heartwood_crypto::transactions::codec::VoteLimits;
use heartwood_crypto::transactions::registry::OperationKind;
use heartwood_crypto::transactions::types::Operation;
use heartwood_crypto::transactions::{Transaction, TxRules};
use heartwood_crypto::utils::fee_floor::addon_key;
use heartwood_crypto::{Milestones, blocks::BlockId};
use heartwood_primitives::hex;
use heartwood_primitives::mldsa::{AfterAccept, CrossCheckPolicy, Sampling, selftest};
use heartwood_primitives::{Address, ChainIdentity, Hrp, SigningContext, SigningScope};
use heartwood_state::digest::{self, ChainDigest, SECTION_NAMES};
use heartwood_state::errors::{ApplyError, GenesisError};
use heartwood_state::machine::{BlockInput, State};
use heartwood_state::{ApplyContext, Refusal};
use heartwood_transactions::Handlers;
use heartwood_transactions::errors::TxError;
use serde_json::{Value, json};

const POLICY: CrossCheckPolicy = CrossCheckPolicy {
    transactions: Sampling { every: 0 },
    consensus_objects: AfterAccept,
};

/// The address prefix of the networks that are not mainnet.
const HRP: Hrp = Hrp::Tice;

/// The verifier's self-test, run once per process.
fn self_test() -> Result<(), String> {
    static DONE: OnceLock<Result<(), String>> = OnceLock::new();
    DONE.get_or_init(|| {
        selftest::run()
            .map(|_| ())
            .map_err(|e| format!("the signature verifier's self-test failed: {e:?}"))
    })
    .clone()
}

fn text<'a>(value: &'a Value, key: &str) -> Result<&'a str, String> {
    value
        .get(key)
        .and_then(Value::as_str)
        .ok_or_else(|| format!("the configuration has no text {key}"))
}

fn whole(value: &Value, key: &str) -> Result<u64, String> {
    value
        .get(key)
        .and_then(Value::as_u64)
        .ok_or_else(|| format!("the configuration has no number {key}"))
}

fn bytes32(text: &str) -> Result<[u8; 32], String> {
    hex::decode_array::<32>(text).map_err(|_| format!("{text} is not 32 bytes of hex"))
}

/// The milestone file (one entry, from height 1) that holds the values of the model configuration
/// `config`, in the form the vectors' genesis files and the model server write it.
pub fn milestone_text(config: &Value) -> Result<String, String> {
    let mut addon = serde_json::Map::new();
    for (pair, bytes) in config
        .get("addon_bytes")
        .and_then(Value::as_object)
        .ok_or("the configuration has no addon_bytes")?
    {
        let (group, kind) = pair
            .split_once(',')
            .ok_or_else(|| format!("addon key {pair}"))?;
        let group: u32 = group.parse().map_err(|_| format!("addon key {pair}"))?;
        let kind: u16 = kind.parse().map_err(|_| format!("addon key {pair}"))?;
        let operation =
            OperationKind::from_pair(group, kind).ok_or_else(|| format!("no operation {pair}"))?;
        // an operation that has no floor has no surcharge to set
        if let Some(name) = addon_key(operation) {
            addon.insert(name.to_string(), bytes.clone());
        }
    }
    let donations: Vec<Value> = config
        .get("donations")
        .and_then(Value::as_array)
        .ok_or("the configuration has no donations")?
        .iter()
        .map(|entry| {
            let address = bytes32(entry.get(0).and_then(Value::as_str).ok_or("a donation")?)?;
            Ok(json!({
                "address": Address::from_bytes(address).to_text(HRP),
                "basisPoints": entry.get(1).cloned().ok_or("a donation")?,
            }))
        })
        .collect::<Result<_, String>>()?;
    let mut entry = json!({
        "height": 1,
        "activeValidators": whole(config, "active_validators")?,
        "blockTime": whole(config, "block_time")?,
        "block.headerVersions": [1],
        "transaction.formats": [1],
        "feeBasisPoints": whole(config, "fee_basis_points")?,
        "block.maxTransactions": whole(config, "max_transactions")?,
        "block.maxPayload": whole(config, "max_payload")?,
        "block.maxTransactionBytes": whole(config, "max_tx_bytes")?,
        "validator.revokeDelay": whole(config, "revoke_delay")?,
        "names.listVersion": 1,
        "vote": {
            "minEntries": whole(config, "vote_min_entries")?,
            "maxEntries": whole(config, "vote_max_entries")?,
            "maxBasisPointsPerValidator": whole(config, "vote_max_bp")?,
            "maxContentBytes": whole(config, "vote_max_content")?,
        },
        "dynamicFees.minFee": text(config, "min_fee")?,
        "dynamicFees.witnessAllowance": {"ml-dsa-65": whole(config, "witness_allowance")?},
        "dynamicFees.addonBytes": addon,
        "burn.minimumAmount": text(config, "burn_minimum")?,
        "reward.tiers": config.get("reward_tiers").cloned().ok_or("reward_tiers")?,
        "reward.secondary": text(config, "reward_secondary")?,
        "voteWeight.supplyThresholdBasisPoints": whole(config, "supply_threshold_bp")?,
        "multisig.maxKeys": whole(config, "multisig_max_keys")?,
        "donations": donations,
    });
    // a chain whose rounds are counted by slot from height 1 (the stored chains of `vectors/fin`)
    if config.get("rounds_by_slot").and_then(Value::as_bool) == Some(true) {
        entry["finality.roundsBySlot"] = Value::Bool(true);
    }
    // a chain that lifts the finality fields from height 2 (the stored lifted chain of the tests)
    if config.get("fields_from").and_then(Value::as_bool) == Some(true) {
        entry["finality.fieldsFrom"] = Value::Bool(true);
    }
    Ok(json!({ "milestones": [entry] }).to_string())
}

/// The decoder rules of the configuration: the vote limits of its milestone.
pub fn tx_rules(config: &Value) -> Result<TxRules, String> {
    let size = |key: &str| -> Result<usize, String> {
        usize::try_from(whole(config, key)?).map_err(|_| format!("{key} is too large"))
    };
    Ok(TxRules {
        votes: VoteLimits {
            min_entries: size("vote_min_entries")?,
            max_entries: size("vote_max_entries")?,
            max_basis_points: u16::try_from(whole(config, "vote_max_bp")?)
                .map_err(|_| "vote_max_bp is too large".to_string())?,
            max_content_bytes: size("vote_max_content")?,
        },
        ..TxRules::default()
    })
}

/// Why a block was not applied.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChainError {
    /// The bytes are not a block or one of its transactions.
    Decode(String),
    /// A rule of the block refused; the specification's code.
    Refused(String),
    /// The transaction at `index` was refused; the specification's code.
    Transaction {
        /// Its position in the block, from 0.
        index: usize,
        /// The refusal code.
        code: String,
    },
    /// The state could not be changed or checked.
    State(String),
}

impl std::fmt::Display for ChainError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ChainError::Decode(why) => write!(f, "decode: {why}"),
            ChainError::Refused(code) => write!(f, "refused: {code}"),
            ChainError::Transaction { index, code } => {
                write!(f, "refused: {code} (transaction {index})")
            }
            ChainError::State(why) => write!(f, "state: {why}"),
        }
    }
}

impl ChainError {
    /// The specification's code of a refusal, when the block was refused by a rule.
    pub fn code(&self) -> Option<&str> {
        match self {
            ChainError::Refused(code) | ChainError::Transaction { code, .. } => Some(code),
            ChainError::Decode(_) | ChainError::State(_) => None,
        }
    }
}

fn refusal_code(refusal: Refusal) -> String {
    refusal.code().to_string()
}

/// A production chain: the milestones, the state, and the running digest.
pub struct Chain {
    milestones: Milestones,
    rules: TxRules,
    scope: SigningScope,
    state: State,
    digest: ChainDigest,
}

/// The digests of one state: the hash of each of the eight sections, the length of each payload and
/// the height digest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Digests {
    /// The height.
    pub height: u32,
    /// The hash of each section, in the order of [`SECTION_NAMES`].
    pub sections: [[u8; 32]; 8],
    /// The length of each section's payload.
    pub lengths: [usize; 8],
    /// The height digest.
    pub height_digest: [u8; 32],
    /// The chain digest after this height.
    pub chain_digest: [u8; 32],
}

impl Digests {
    /// The sections as the vectors write them.
    pub fn sections_json(&self) -> Value {
        Value::Array(
            SECTION_NAMES
                .iter()
                .zip(self.lengths.iter().zip(&self.sections))
                .map(|(name, (length, hash))| {
                    json!({"name": name, "payload_length": length, "hash": hex::encode(hash)})
                })
                .collect(),
        )
    }
}

impl Chain {
    /// The chain after its genesis block: `config` is the model configuration, `ceremony_id` the id
    /// of the genesis ceremony and `genesis` the bytes of block 1.
    pub fn start(config: &Value, ceremony_id: [u8; 32], genesis: &[u8]) -> Result<Chain, String> {
        Chain::start_coded(config, ceremony_id, genesis).map_err(|e| e.to_string())
    }

    /// [`Chain::start`] with the refusal of the genesis block as the specification's code.
    pub fn start_coded(
        config: &Value,
        ceremony_id: [u8; 32],
        genesis: &[u8],
    ) -> Result<Chain, ChainError> {
        Chain::start_entries(config, ceremony_id, genesis, &[])
    }

    /// [`Chain::start_coded`] with `later` entries of a milestone file after the configuration's
    /// own first entry, read by the loader of the asset release (the entries may set `seedbed.*`).
    /// The previous release has no such entries: the comparison with it starts its chain with `&[]`.
    pub fn start_entries(
        config: &Value,
        ceremony_id: [u8; 32],
        genesis: &[u8],
        later: &[Value],
    ) -> Result<Chain, ChainError> {
        let state_error = ChainError::State;
        self_test().map_err(state_error)?;
        let text = milestone_text(config).map_err(state_error)?;
        let milestones = if later.is_empty() {
            Milestones::load(&text, HRP)
        } else {
            let mut file: Value = serde_json::from_str(&text)
                .map_err(|e| ChainError::State(format!("the milestone file: {e}")))?;
            if let Some(list) = file["milestones"].as_array_mut() {
                list.extend(later.iter().cloned());
            }
            let chain_id = whole(config, "chain_id").map_err(state_error)?;
            Milestones::load_seedbed(&file.to_string(), HRP, chain_id)
        }
        .map_err(|e| ChainError::State(format!("the milestone file is refused: {e:?}")))?;
        let rules = tx_rules(config).map_err(state_error)?;
        let chain_id = whole(config, "chain_id").map_err(state_error)?;
        let block = decode_genesis_block(genesis, |version, _| version == 1)
            .map_err(|e| ChainError::Decode(format!("the genesis block: {}", e.code())))?;
        let genesis_rules = TxRules::default().for_genesis();
        let transactions: Vec<Transaction<Operation>> = block
            .transactions
            .iter()
            .map(|bytes| Transaction::decode(bytes, &genesis_rules))
            .collect::<Result<_, _>>()
            .map_err(|e| ChainError::Decode(format!("a genesis transaction: {}", e.code())))?;
        let scope_at = |genesis_hash: [u8; 32], context: SigningContext| SigningScope {
            chain: ChainIdentity {
                chain_id,
                genesis_hash,
                hrp: HRP,
            },
            context,
        };
        let ceremony = scope_at([0; 32], SigningContext::Ceremony(ceremony_id));
        let input = BlockInput {
            header: &block.header,
            id: block.id,
            transactions: &transactions,
        };
        let ctx = ApplyContext {
            height: 1,
            params: milestones.at(1),
            scope: &ceremony,
            policy: &POLICY,
            slot: 0,
            finalized_height: None,
        };
        let state = State::from_genesis(&Handlers, &ctx, &input).map_err(genesis_chain_error)?;
        let scope = scope_at(*block.id.as_bytes(), SigningContext::Chain);
        let mut digest = ChainDigest::new();
        digest
            .update(&state)
            .map_err(|e| ChainError::State(format!("the genesis digest: {e}")))?;
        Ok(Chain {
            milestones,
            rules,
            scope,
            state,
            digest,
        })
    }

    /// The state.
    pub fn state(&self) -> &State {
        &self.state
    }

    /// The milestones.
    pub fn milestones(&self) -> &Milestones {
        &self.milestones
    }

    /// The id of the last block applied.
    pub fn tip_id(&self) -> BlockId {
        self.state.tip().id
    }

    /// The digests of the state as it stands.
    pub fn digests(&self) -> Result<Digests, String> {
        let payloads = digest::section_payloads(&self.state).map_err(|e| format!("{e}"))?;
        let csd = digest::csd2(&self.state).map_err(|e| format!("{e}"))?;
        let mut lengths = [0usize; 8];
        for (slot, payload) in lengths.iter_mut().zip(&payloads) {
            *slot = payload.len();
        }
        Ok(Digests {
            height: csd.height,
            sections: csd.section_hashes,
            lengths,
            height_digest: csd.height_digest,
            chain_digest: *self.digest.current(),
        })
    }

    /// Apply the block with these bytes (above height 1) with the production state machine and
    /// handlers, and take its state into the running digest.
    pub fn apply(&mut self, wire: &[u8]) -> Result<(), ChainError> {
        let block = decode_block(wire, |version, _| version == 1, false)
            .map_err(|e| ChainError::Decode(format!("the block: {}", e.code())))?;
        let transactions: Vec<Transaction<Operation>> = block
            .transactions
            .iter()
            .map(|bytes| Transaction::decode(bytes, &self.rules))
            .collect::<Result<_, _>>()
            .map_err(|e| ChainError::Decode(format!("a transaction: {}", e.code())))?;
        let input = BlockInput {
            header: &block.header,
            id: block.id,
            transactions: &transactions,
        };
        self.apply_input(&input)
    }

    /// Apply a decoded block.
    pub fn apply_input(&mut self, input: &BlockInput<'_>) -> Result<(), ChainError> {
        let params = self.milestones.at(input.header.height);
        self.state
            .apply_block(&Handlers, params, &self.scope, &POLICY, input)
            .map_err(chain_error)?;
        self.digest
            .update(&self.state)
            .map_err(|e| ChainError::State(format!("{e}")))?;
        Ok(())
    }

    /// Take the last block back (the genesis block is not taken back). The running chain digest is
    /// not rewound: after a revert only the digests of the state itself are meaningful.
    pub fn revert_last(&mut self) -> Result<(), String> {
        self.state
            .revert_last_block()
            .map(|_| ())
            .map_err(|e| format!("{e}"))
    }

    /// The milestone values at the tip's height.
    pub fn params(&self) -> &heartwood_crypto::Params {
        self.milestones.at(self.state.height())
    }
}

fn genesis_chain_error(error: GenesisError<TxError>) -> ChainError {
    match error {
        GenesisError::Refused(refusal) => ChainError::Refused(refusal_code(refusal)),
        GenesisError::Transaction { index, error } => match error.code() {
            Some(code) => ChainError::Transaction {
                index,
                code: code.to_string(),
            },
            None => ChainError::State(format!("transaction {index} could not be judged: {error}")),
        },
        GenesisError::State(heartwood_state::StateError::Refused(refusal)) => {
            ChainError::Refused(refusal_code(refusal))
        }
        GenesisError::State(other) => ChainError::State(format!("{other}")),
    }
}

fn chain_error(error: ApplyError<TxError>) -> ChainError {
    match error {
        ApplyError::Refused(refusal) => ChainError::Refused(refusal_code(refusal)),
        ApplyError::Transaction { index, error } => match error.code() {
            Some(code) => ChainError::Transaction {
                index,
                code: code.to_string(),
            },
            None => ChainError::State(format!("transaction {index} could not be judged: {error}")),
        },
        ApplyError::State(error) => match error {
            heartwood_state::StateError::Refused(refusal) => {
                ChainError::Refused(refusal_code(refusal))
            }
            other => ChainError::State(format!("{other}")),
        },
    }
}
