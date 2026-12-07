//! The strict schema of the crypto files (`docs/spec/config.md`).
//!
//! `milestones.json` is `{ "milestones": [ entry, ... ] }` and its entries use flat dotted keys
//! (`block.headerVersions`, `dynamicFees.minFee`, ...). This schema runs before the crypto
//! crate's loaders and names the file, the height of the entry (where it has a usable one) and the
//! key path of the first problem: a key the schema does not know, a key under an old name (with
//! the name to use), a `null` at any depth, an entry height used twice, the wrong shape of a
//! nested object. The value of every key is the crypto crate's loaders' to check.
//! `network.json`: the keys of the specification; `genesisHash` alone may be `null`.
//! `exceptions.json`: exactly `{}`.

use heartwood_crypto::managers::hints;
use serde_json::Value;
use thiserror::Error;

/// A crypto file breaks the strict schema.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum SchemaError {
    /// A key, or a value inside it, breaks the schema.
    #[error("{file}{}: {path} {problem}", height.map(|h| format!(" at height {h}")).unwrap_or_default())]
    Key {
        /// The file.
        file: &'static str,
        /// The entry's height, for a milestone key whose entry has a valid height.
        height: Option<u64>,
        /// The key's dotted path; array items are numbered from 0.
        path: String,
        /// What is wrong with it.
        problem: KeyProblem,
    },
    /// `milestones.json` is not an object with the one key `milestones`, a list.
    #[error("milestones.json must be {{\"milestones\": [...]}}")]
    Shape,
    /// Two entries at the same height.
    #[error("milestones.json: two milestones at height {height}")]
    DuplicateHeight {
        /// The height.
        height: u64,
    },
    /// `exceptions.json` is not exactly `{}`.
    #[error("exceptions.json must be an empty object")]
    Exceptions,
}

/// What is wrong with a key of a crypto file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum KeyProblem {
    /// The file's schema does not know the key.
    #[error("is not a known key")]
    Unknown,
    /// The key is a name from an earlier generation of the software; the text says what to use.
    #[error("is an old name: {0}")]
    Renamed(&'static str),
    /// The value is `null`.
    #[error("is null")]
    Null,
    /// The value is of another shape than the key's; the text says what the key takes.
    #[error("must be {0}")]
    Type(&'static str),
}

/// What a key holds.
#[derive(Debug, Clone, Copy)]
enum Rule {
    /// Anything without a `null`; the crypto crate's loaders check the value.
    Any,
    /// Anything, `null` included.
    Nullable,
    /// An object with these keys.
    Object(&'static [(&'static str, Rule)]),
    /// A list of values that each follow the rule.
    List(&'static Rule),
}

use Rule::{Any, List, Nullable, Object};

/// The keys of an entry.
#[rustfmt::skip]
const ENTRY: &[(&str, Rule)] = &[
    ("height", Any), ("block.headerVersions", Any), ("transaction.formats", Any), ("activeValidators", Any),
    ("blockTime", Any), ("reward.tiers", Any), ("reward.secondary", Any),
    ("donations", List(&Object(&[("address", Any), ("basisPoints", Any)]))),
    ("feeBasisPoints", Any), ("dynamicFees.minFee", Any),
    ("dynamicFees.witnessAllowance", Object(&[("ml-dsa-65", Any)])),
    ("dynamicFees.addonBytes", Object(ADDON_BYTES)), ("burn.minimumAmount", Any), ("validator.revokeDelay", Any),
    ("vote", Object(&[("minEntries", Any), ("maxEntries", Any), ("maxBasisPointsPerValidator", Any),
                      ("maxContentBytes", Any)])),
    ("voteWeight.supplyThresholdBasisPoints", Any), ("names.listVersion", Any), ("block.maxTransactions", Any),
    ("block.maxPayload", Any), ("block.maxTransactionBytes", Any), ("multisig.maxKeys", Any),
    ("seedbed.assets", Any), ("seedbed.timeLocks", Any), ("seedbed.htlc", Any), ("seedbed.swaps", Any),
    ("timeLocks.maxEntries", Any), ("timeLocks.minEntryWholeUnits", Any), ("htlc.minLockBlocks", Any),
    ("p2p.minimumVersions", List(&Any)), ("protocolVersion", Any),
    ("finality.roundsBySlot", Any), ("finality.fieldsFrom", Any), ("finality.rulesFrom", Any),
    ("finality.electionCheckRounds", Any), ("finality.stallAlertRounds", Any), ("finality.stallPauseRounds", Any),
    ("finality.jailElectionChecks", Any), ("finality.withheldRounds", Any),
    ("finality.recovery", Object(&[("round", Any), ("setId", Any),
                                   ("anchor", Object(&[("height", Any), ("blockId", Any)])),
                                   ("validators", List(&Any))])),
];

/// The names of `dynamicFees.addonBytes`: the operations of this release and of the asset release.
#[rustfmt::skip]
const ADDON_BYTES: &[(&str, Rule)] = &[
    ("transfer", Any), ("secondKeyRegister", Any), ("keyRotate", Any), ("multiSignature", Any), ("vote", Any),
    ("validatorUpdate", Any), ("validatorRegistration", Any), ("nameRegister", Any), ("nameClaim", Any),
    ("shareDeclare", Any), ("assetCreate", Any), ("assetMetadataUpdate", Any), ("authorityPropose", Any),
    ("authorityAccept", Any), ("authorityCancel", Any), ("authorityRenounce", Any), ("timeLockTransfer", Any),
    ("timeLockClaim", Any), ("htlcLock", Any), ("htlcClaim", Any), ("htlcRefund", Any), ("swap", Any),
    ("assetExit", Any),
];

/// The keys of `network.json`.
#[rustfmt::skip]
const NETWORK: &[(&str, Rule)] = &[
    ("name", Any), ("chainId", Any), ("hrp", Any), ("genesisHash", Nullable), ("epoch", Any),
    ("token", Object(&[("symbol", Any), ("decimals", Any)])), ("slip44", Any),
    ("ports", Object(&[("p2p", Any), ("api", Any), ("indexer", Any)])),
];

/// The keys of the earlier milestone files that have no key of the same name now, and what to use.
#[rustfmt::skip]
const OLD_MILESTONE_KEYS: &[(&str, &str)] = &[
    ("epoch", "the epoch is a key of network.json"),
    ("reward", "use reward.tiers and reward.secondary"),
    ("dynamicReward", "use reward.tiers and reward.secondary"),
    ("block", "use block.headerVersions, block.maxTransactions, block.maxPayload and block.maxTransactionBytes"),
    ("transaction", "use transaction.formats"),
    ("schemes", "removed: ML-DSA-65 is the only scheme"),
    ("ranking", "removed: ties are broken by address"),
    ("multisig", "use multisig.maxKeys"),
    ("blocksToRevokeDelegateResignation", "use validator.revokeDelay"),
    ("burn", "use feeBasisPoints and burn.minimumAmount"),
    ("fees", "removed: fees are dynamic, see dynamicFees.minFee"),
    ("dynamicFees", "use the flat keys dynamicFees.minFee, dynamicFees.witnessAllowance and dynamicFees.addonBytes"),
    ("transfer", "removed: a transfer has one recipient"),
    ("p2p", "use p2p.minimumVersions"),
    ("legacyTransfer", "removed with the earlier transaction formats"),
    ("legacyVote", "removed with the earlier transaction formats"),
    ("bip340", "removed: ML-DSA-65 is the only scheme"),
    ("acceptLegacySchnorrTransactions", "removed: ML-DSA-65 is the only scheme"),
    ("htlcEnabled", "use seedbed.htlc"),
];

/// The keys of the earlier network files that have no key of the same name now.
#[rustfmt::skip]
const OLD_NETWORK_KEYS: &[(&str, &str)] = &[
    ("messagePrefix", "removed: there is no message prefix"),
    ("addressCharacter", "removed: addresses are Bech32m text with the prefix hrp"),
    ("bip32", "removed: there is no key derivation"),
    ("client", "use token and, for the prefix of addresses, hrp"),
];

/// Where a value is: the file, the entry's height and the old names of the file.
struct Place {
    file: &'static str,
    height: Option<u64>,
    old: &'static [(&'static str, &'static str)],
}

impl Place {
    fn fail(&self, path: &str, problem: KeyProblem) -> Result<(), SchemaError> {
        Err(SchemaError::Key {
            file: self.file,
            height: self.height,
            path: path.to_owned(),
            problem,
        })
    }

    /// Check `value`, at the dotted `path`, against `rule`.
    fn check(&self, path: &str, value: &Value, rule: Rule) -> Result<(), SchemaError> {
        let inner = |key: &str| format!("{path}{}{key}", if path.is_empty() { "" } else { "." });
        match (rule, value) {
            (Nullable, _) => Ok(()),
            (_, Value::Null) => self.fail(path, KeyProblem::Null),
            (Object(keys), Value::Object(map)) => map.iter().try_for_each(|(key, item)| match keys
                .iter()
                .find(|(known, _)| known == key)
            {
                Some((_, rule)) => self.check(&inner(key), item, *rule),
                None => {
                    let top = path.is_empty();
                    let found = self.old.iter().find(|(old, _)| top && old == key);
                    let hint = found
                        .map(|(_, hint)| *hint)
                        .or_else(|| hints::network_old_name(key));
                    self.fail(
                        &inner(key),
                        hint.map_or(KeyProblem::Unknown, KeyProblem::Renamed),
                    )
                }
            }),
            (List(each), Value::Array(items)) => items
                .iter()
                .enumerate()
                .try_for_each(|(index, item)| self.check(&inner(&index.to_string()), item, *each)),
            (Any, Value::Object(map)) => {
                (map.iter()).try_for_each(|(key, item)| self.check(&inner(key), item, Any))
            }
            (Any, Value::Array(items)) => (items.iter().enumerate())
                .try_for_each(|(index, item)| self.check(&inner(&index.to_string()), item, Any)),
            (Any, _) => Ok(()),
            (Object(_), _) => self.fail(path, KeyProblem::Type("an object")),
            (List(_), _) => self.fail(path, KeyProblem::Type("a list")),
        }
    }
}

/// Check the parsed `milestones.json`: its shape, then every entry in list order.
pub fn check_milestones(json: &Value) -> Result<(), SchemaError> {
    let list = json
        .as_object()
        .filter(|map| map.len() == 1)
        .and_then(|map| map.get("milestones"))
        .and_then(Value::as_array)
        .ok_or(SchemaError::Shape)?;
    let (mut heights, file) = (Vec::new(), "milestones.json");
    for entry in list {
        let height = entry.get("height").and_then(Value::as_u64);
        if let Some(height) = height.filter(|height| heights.contains(height)) {
            return Err(SchemaError::DuplicateHeight { height });
        }
        heights.extend(height);
        let place = Place {
            file,
            height,
            old: OLD_MILESTONE_KEYS,
        };
        place.check("", entry, Object(ENTRY))?;
    }
    Ok(())
}

/// Check the parsed `network.json`. A file that is not an object is left to the crypto crate's
/// loader, which refuses it.
pub fn check_network(json: &Value) -> Result<(), SchemaError> {
    let place = Place {
        file: "network.json",
        height: None,
        old: OLD_NETWORK_KEYS,
    };
    json.as_object()
        .map_or(Ok(()), |_| place.check("", json, Object(NETWORK)))
}

/// Check the parsed `exceptions.json`: exactly `{}`.
pub fn check_exceptions(json: &Value) -> Result<(), SchemaError> {
    match json {
        Value::Object(map) if map.is_empty() => Ok(()),
        _ => Err(SchemaError::Exceptions),
    }
}
