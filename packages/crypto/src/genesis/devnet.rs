//! The development profile: every key from the 32-byte seeds of the public fixture
//! `tools/devnet-fixtures/devnet-seeds.json` (format `idref-devnet-seeds/1`), the allocations of
//! `genesis.md` to `team-placeholder-1`, `genesis-1` and `genesis-2`, 53 validators named
//! `validatoraa` to `validatorca`.
//!
//! Signing is deterministic under the `mldsa-deterministic` seam (no release build has it).
//! Without it the profile is refused with `devnet_unavailable`. The profile reads 32-byte seeds
//! only; it contains no phrase handling. The seeds are public: no network that holds value may
//! use them.

use heartwood_primitives::hash::sha256;
use heartwood_primitives::hex;
use heartwood_primitives::mldsa::MlDsaSeed;
use heartwood_primitives::{Address, Hrp};
use serde_json::{Value, json};
use zeroize::Zeroizing;

use super::body::Requests;
use super::{Context, GenesisError};

/// The `format` member of the seed fixture.
pub const FIXTURE_FORMAT: &str = "idref-devnet-seeds/1";

/// The allocations of the development profile in whole ROOT: 34,000,000, 33,000,000 and
/// 33,000,000, to the three plain accounts of the fixture in order.
pub const ALLOCATIONS_ROOT: [u128; 3] = [34_000_000, 33_000_000, 33_000_000];

/// One of the three plain accounts of the fixture.
#[derive(Clone, PartialEq, Eq)]
pub struct AccountSeed {
    /// The fixture's index.
    pub index: u32,
    /// The derivation path, as text.
    pub path: String,
    /// The account key's seed.
    pub seed: [u8; 32],
}

/// The seeds of one validator of the fixture.
#[derive(Clone, PartialEq, Eq)]
pub struct ValidatorSeeds {
    /// The fixture's index.
    pub index: u32,
    /// The validator's name.
    pub name: String,
    /// The account key's seed.
    pub account: [u8; 32],
    /// The consensus key's seed.
    pub consensus: [u8; 32],
    /// The node key's seed.
    pub node: [u8; 32],
}

// The fixture's seeds are public, but a type that holds seeds does not print them: a profile made
// from a file that is not the public one must not leak through a log line or a failed assertion.
impl std::fmt::Debug for AccountSeed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AccountSeed")
            .field("index", &self.index)
            .field("path", &self.path)
            .finish_non_exhaustive()
    }
}

impl std::fmt::Debug for ValidatorSeeds {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ValidatorSeeds")
            .field("index", &self.index)
            .field("name", &self.name)
            .finish_non_exhaustive()
    }
}

/// The seed fixture, read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DevnetSeeds {
    /// The three plain accounts.
    pub accounts: Vec<AccountSeed>,
    /// The 53 validators.
    pub validators: Vec<ValidatorSeeds>,
}

fn bad_fixture(detail: impl Into<String>) -> GenesisError {
    GenesisError::refused("bad_fixture", detail)
}

fn seed_field(value: &Value, key: &str) -> Result<[u8; 32], GenesisError> {
    let text = value
        .get(key)
        .and_then(Value::as_str)
        .ok_or_else(|| bad_fixture(format!("{key}: a seed as 64 hexadecimal digits")))?;
    hex::decode_array::<32>(text)
        .map_err(|_| bad_fixture(format!("{key}: a seed as 64 hexadecimal digits")))
}

fn text_field(value: &Value, key: &str) -> Result<String, GenesisError> {
    value
        .get(key)
        .and_then(Value::as_str)
        .map(str::to_owned)
        .ok_or_else(|| bad_fixture(format!("{key}: text")))
}

/// An entry's `index`: the entries are numbered 0, 1, 2 ... in order.
fn index_field(value: &Value, expected: usize) -> Result<u32, GenesisError> {
    value
        .get("index")
        .and_then(Value::as_u64)
        .filter(|index| usize::try_from(*index).is_ok_and(|index| index == expected))
        .and_then(|index| u32::try_from(index).ok())
        .ok_or_else(|| bad_fixture(format!("entry {expected}: index {expected}")))
}

impl DevnetSeeds {
    /// Read the fixture's JSON text: the format, three accounts and 1 to 53 validators, numbered
    /// from 0, every seed 64 hexadecimal digits. Other members (`coinType`, `status`, labels and
    /// the validators' paths) are the generator's and are not read.
    pub fn parse(text: &str) -> Result<DevnetSeeds, GenesisError> {
        let document: Value =
            serde_json::from_str(text).map_err(|error| bad_fixture(error.to_string()))?;
        if document.get("format").and_then(Value::as_str) != Some(FIXTURE_FORMAT) {
            return Err(bad_fixture(format!("not a {FIXTURE_FORMAT} file")));
        }
        let list = |key: &str| {
            document
                .get(key)
                .and_then(Value::as_array)
                .ok_or_else(|| bad_fixture(format!("{key}: a list")))
        };
        let accounts = list("accounts")?
            .iter()
            .enumerate()
            .map(|(at, entry)| {
                Ok(AccountSeed {
                    index: index_field(entry, at)?,
                    path: text_field(entry, "path")?,
                    seed: seed_field(entry, "seed")?,
                })
            })
            .collect::<Result<Vec<_>, GenesisError>>()?;
        if accounts.len() != ALLOCATIONS_ROOT.len() {
            return Err(bad_fixture("accounts: exactly three"));
        }
        let validators = list("validators")?
            .iter()
            .enumerate()
            .map(|(at, entry)| {
                Ok(ValidatorSeeds {
                    index: index_field(entry, at)?,
                    name: text_field(entry, "name")?,
                    account: seed_field(entry, "account")?,
                    consensus: seed_field(entry, "consensus")?,
                    node: seed_field(entry, "node")?,
                })
            })
            .collect::<Result<Vec<_>, GenesisError>>()?;
        if !(1..=53).contains(&validators.len()) {
            return Err(bad_fixture("validators: 1 to 53"));
        }
        Ok(DevnetSeeds {
            accounts,
            validators,
        })
    }

    /// SHA-256 over the seeds in a fixed layout (the manifest's `devnet-seeds` entry): the format
    /// text, then each account's index, path and seed, then each validator's index, name and three
    /// seeds.
    pub fn digest(&self) -> [u8; 32] {
        let mut bytes = FIXTURE_FORMAT.as_bytes().to_vec();
        for account in &self.accounts {
            bytes.extend_from_slice(&account.index.to_le_bytes());
            super::manifest::put_length(&mut bytes, account.path.len());
            bytes.extend_from_slice(account.path.as_bytes());
            bytes.extend_from_slice(&account.seed);
        }
        for validator in &self.validators {
            bytes.extend_from_slice(&validator.index.to_le_bytes());
            super::manifest::put_length(&mut bytes, validator.name.len());
            bytes.extend_from_slice(validator.name.as_bytes());
            bytes.extend_from_slice(&validator.account);
            bytes.extend_from_slice(&validator.consensus);
            bytes.extend_from_slice(&validator.node);
        }
        sha256(&bytes)
    }
}

/// The address of the account key made from `seed`.
pub fn address_of_seed(seed: &[u8; 32]) -> Address {
    Address::from_public_key(&MlDsaSeed::from_bytes(Zeroizing::new(*seed)).public_key())
}

/// The most validators the fixture holds.
pub const MAX_FIXTURE_VALIDATORS: u32 = 53;

/// Refuse a pair of donation recipients (fixture validator indices) that repeats an index or
/// names a validator the fixture does not hold: `count` validators, numbered from 0.
pub fn check_donation_validators(pair: [u32; 2], count: u32) -> Result<(), GenesisError> {
    if pair[0] == pair[1] {
        return Err(GenesisError::refused(
            "bad_value",
            format!("donation validators: {} twice", pair[0]),
        ));
    }
    if let Some(index) = pair.into_iter().find(|index| *index >= count) {
        return Err(GenesisError::refused(
            "bad_value",
            format!(
                "donation validators: {index} names no fixture validator (0 to {})",
                count.saturating_sub(1)
            ),
        ));
    }
    Ok(())
}

/// The text of the development `milestones.json` for `active_validators` seats (1 to 53): the
/// values for a development network. The two donation recipients, the
/// Development fund and the Ecosystem fund at 500 basis points each, are the fixture's accounts
/// `genesis-1` and `genesis-2` (PROVISIONAL: the specification names no development addresses).
pub fn milestones_json(
    seeds: &DevnetSeeds,
    hrp: Hrp,
    active_validators: u8,
) -> Result<String, GenesisError> {
    milestones_json_for(seeds, hrp, active_validators, None)
}

/// [`milestones_json`] with the donation recipients named: with `Some([a, b])` they are the
/// ACCOUNT addresses of the fixture validators numbered `a` and `b` instead of `genesis-1` and
/// `genesis-2` (a chain whose end-to-end funders are the three plain accounts must not have
/// them as recipients). The two indices differ and name validators of the fixture. With `None`
/// the text is [`milestones_json`]'s, byte for byte. The genesis manifest holds a digest of the
/// text, so a chain made with recipients named has another manifest; the genesis hash, which
/// does not cover the milestones, does not change.
pub fn milestones_json_for(
    seeds: &DevnetSeeds,
    hrp: Hrp,
    active_validators: u8,
    recipients: Option<[u32; 2]>,
) -> Result<String, GenesisError> {
    milestones_json_with(seeds, hrp, active_validators, recipients, false)
}

/// [`milestones_json_for`] with the switch for rounds by slot: with `rounds_by_slot` the entry at
/// height 1 also sets `finality.roundsBySlot` to `true`, so the chain counts its rounds by slot
/// from its first block (the loader then holds the round length and the block time to this
/// entry's). Without it the text is [`milestones_json_for`]'s, byte for byte. The genesis manifest
/// holds a digest of the text, so a chain made with the switch has another manifest; the genesis
/// hash, which does not cover the milestones, does not change.
pub fn milestones_json_with(
    seeds: &DevnetSeeds,
    hrp: Hrp,
    active_validators: u8,
    recipients: Option<[u32; 2]>,
    rounds_by_slot: bool,
) -> Result<String, GenesisError> {
    milestones_json_entries(
        seeds,
        hrp,
        active_validators,
        recipients,
        rounds_by_slot,
        &[],
    )
}

/// The key of the fee table's surcharges, an object of names.
const ADDON_BYTES: &str = "dynamicFees.addonBytes";

/// One setting of an extra milestone entry of a development chain, the text `HEIGHT:KEY=VALUE`
/// of `devnet init --milestone-entry`: the entry at `height` sets `key` to `value`, which is JSON
/// (`54:protocolVersion=2`). A height of 2 or more makes an entry of its own, on a chain whose
/// rounds are counted by height; height 1 is the first entry of a chain by slot, to which the
/// setting is added ([`check_entry_scope`]). The key and the value are the milestones file's own;
/// the loader judges them, this type does not.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EntrySetting {
    /// The entry's height, 1 or more.
    pub height: u32,
    /// The key, as the milestones file spells it.
    pub key: String,
    /// The value, as JSON.
    pub value: Value,
}

impl std::str::FromStr for EntrySetting {
    type Err = String;

    fn from_str(text: &str) -> Result<EntrySetting, String> {
        let invalid =
            || format!("{text:?} is not a milestone entry setting such as 54:protocolVersion=2");
        let (height, rest) = text.split_once(':').ok_or_else(invalid)?;
        let (key, value) = rest.split_once('=').ok_or_else(invalid)?;
        let digits = !height.is_empty() && height.chars().all(|c| c.is_ascii_digit());
        let height: u32 = height.parse().ok().filter(|_| digits).ok_or_else(invalid)?;
        if height < 1 {
            return Err(format!("{text:?}: an extra entry is at height 1 or more"));
        }
        let value = serde_json::from_str(value).map_err(|_| invalid())?;
        let key = key.to_owned();
        if key.is_empty() || key == "height" {
            return Err(invalid());
        }
        Ok(EntrySetting { height, key, value })
    }
}

/// [`milestones_json_with`] with extra entries: each distinct height of `extra` above 1 becomes one
/// entry after the one at height 1, in the existing format (a `height` and the keys it sets), in
/// height order, and the settings at height 1 (a chain by slot only) are added to the entry at
/// height 1, none of them a key that entry already sets. With no `extra` the text is
/// [`milestones_json_with`]'s, byte for byte. The genesis manifest holds a digest of the text, so a
/// chain made with extra entries has another manifest; the genesis hash does not change. Entries
/// above height 1 on a chain by slot are written after the first entry as on any chain. The text
/// is not judged here; the loader judges it.
pub fn milestones_json_entries(
    seeds: &DevnetSeeds,
    hrp: Hrp,
    active_validators: u8,
    recipients: Option<[u32; 2]>,
    rounds_by_slot: bool,
    extra: &[EntrySetting],
) -> Result<String, GenesisError> {
    milestones_json_fields(
        seeds,
        hrp,
        active_validators,
        recipients,
        rounds_by_slot,
        false,
        extra,
    )
}

/// [`milestones_json_entries`] with the switch for the finality fields. With `fields_from` the
/// entry at height 1 also sets `finality.fieldsFrom` to `true`, so the header carries the finality
/// fields from the first block above the genesis block. The loader allows the key at height 1
/// only, and only for a chain by slot, so `fields_from` without `rounds_by_slot` is refused here.
/// Without it the text is [`milestones_json_entries`]'s, byte for byte.
pub fn milestones_json_fields(
    seeds: &DevnetSeeds,
    hrp: Hrp,
    active_validators: u8,
    recipients: Option<[u32; 2]>,
    rounds_by_slot: bool,
    fields_from: bool,
    extra: &[EntrySetting],
) -> Result<String, GenesisError> {
    if fields_from && !rounds_by_slot {
        return Err(GenesisError::refused(
            "bad_value",
            "the finality fields are lifted for a chain by slot only",
        ));
    }
    check_entry_scope(extra, rounds_by_slot)?;
    check_entry_settings(extra)?;
    let mut funds: Vec<Address> = match recipients {
        None => seeds
            .accounts
            .get(1..3)
            .ok_or_else(|| bad_fixture("accounts: exactly three"))?
            .iter()
            .map(|account| address_of_seed(&account.seed))
            .collect(),
        Some(pair) => {
            let count = u32::try_from(seeds.validators.len()).unwrap_or(u32::MAX);
            check_donation_validators(pair, count)?;
            pair.iter()
                .map(|index| {
                    let at = usize::try_from(*index).unwrap_or(usize::MAX);
                    let validator = seeds.validators.get(at);
                    validator
                        .map(|validator| address_of_seed(&validator.account))
                        .ok_or_else(|| bad_fixture("donation validators: not in the fixture"))
                })
                .collect::<Result<_, _>>()?
        }
    };
    funds.sort();
    let donations: Vec<Value> = funds
        .iter()
        .map(|fund| json!({"address": fund.to_text(hrp), "basisPoints": 500}))
        .collect();
    let mut entry = json!({
        "height": 1,
        "block.headerVersions": [1],
        "transaction.formats": [1],
        "activeValidators": active_validators,
        "blockTime": 8,
        "reward.tiers": [
            "1800000000000000000", "1900000000000000000", "2000000000000000000",
            "2100000000000000000", "2200000000000000000"
        ],
        "reward.secondary": "1800000000000000000",
        "donations": donations,
        "feeBasisPoints": 9000,
        "dynamicFees.minFee": "31250000000000",
        "dynamicFees.witnessAllowance": {"ml-dsa-65": 3000},
        "dynamicFees.addonBytes": {
            "transfer": 85, "secondKeyRegister": 99, "keyRotate": 99, "multiSignature": 16,
            "vote": 98, "validatorUpdate": 0, "validatorRegistration": 8_000_000,
            "nameRegister": 4_000_000, "nameClaim": 4_000_000, "shareDeclare": 800_000
        },
        "burn.minimumAmount": "20000000000000000",
        "validator.revokeDelay": 106,
        "vote": {
            "minEntries": 20, "maxEntries": 53, "maxBasisPointsPerValidator": 500,
            "maxContentBytes": 1280
        },
        "voteWeight.supplyThresholdBasisPoints": 500,
        "names.listVersion": 1,
        "block.maxTransactions": 150,
        "block.maxPayload": 4_194_304,
        "block.maxTransactionBytes": 32_768,
        "multisig.maxKeys": 5,
        "protocolVersion": 1
    });
    if let (true, Some(object)) = (rounds_by_slot, entry.as_object_mut()) {
        object.insert("finality.roundsBySlot".to_owned(), json!(true));
    }
    if let (true, Some(object)) = (fields_from, entry.as_object_mut()) {
        object.insert("finality.fieldsFrom".to_owned(), json!(true));
    }
    if let Some(object) = entry.as_object_mut() {
        for setting in extra.iter().filter(|setting| setting.height == 1) {
            // The surcharges of the fee table are one object: a setting adds names to it and may
            // not set a name the entry holds already.
            let names = (setting.key == ADDON_BYTES)
                .then(|| setting.value.as_object())
                .flatten();
            if let (Some(names), Some(Value::Object(held))) = (names, object.get_mut(ADDON_BYTES)) {
                if let Some(name) = names.keys().find(|name| held.contains_key(*name)) {
                    let detail =
                        format!("{ADDON_BYTES}.{name}: the entry at height 1 sets it already");
                    return Err(GenesisError::refused("bad_value", detail));
                }
                held.extend(
                    names
                        .iter()
                        .map(|(name, value)| (name.clone(), value.clone())),
                );
                continue;
            }
            if object.contains_key(&setting.key) {
                let detail = format!("{}: the entry at height 1 sets it already", setting.key);
                return Err(GenesisError::refused("bad_value", detail));
            }
            object.insert(setting.key.clone(), setting.value.clone());
        }
    }
    let later: Vec<EntrySetting> = extra.iter().filter(|s| s.height > 1).cloned().collect();
    let mut list = vec![entry];
    list.extend(extra_entries(&later)?);
    let mut text = serde_json::to_string_pretty(&json!({"milestones": list}))
        .map_err(|error| GenesisError::refused("bad_value", error.to_string()))?;
    text.push('\n');
    Ok(text)
}

/// Whether `settings` fit the chain's counting: a setting at height 1 is for a chain by slot (it is
/// added to the first entry), a chain by height has the entry at height 1 of its profile and takes
/// settings above it, and a chain by slot takes both (an entry above height 1 takes effect at the
/// first round start at or after its height).
pub fn check_entry_scope(
    settings: &[EntrySetting],
    rounds_by_slot: bool,
) -> Result<(), GenesisError> {
    if !rounds_by_slot && settings.iter().any(|setting| setting.height == 1) {
        return Err(GenesisError::refused(
            "bad_value",
            "a setting at height 1 is for a chain by slot only",
        ));
    }
    Ok(())
}

/// Whether `settings` can make extra entries: no key is `height` and no key is set twice at one
/// height. This is the one place the rule is judged: `devnet init` asks it before it writes
/// anything, the devnet manifest's reader asks it of what it reads, and the writer asks it again.
/// The keys and values themselves are the milestones loader's to judge.
pub fn check_entry_settings(settings: &[EntrySetting]) -> Result<(), GenesisError> {
    for (at, setting) in settings.iter().enumerate() {
        let earlier = settings.get(..at).unwrap_or_default();
        let same =
            |other: &EntrySetting| (other.height, &other.key) == (setting.height, &setting.key);
        if setting.key == "height" || earlier.iter().any(same) {
            let (key, height) = (&setting.key, setting.height);
            let detail = format!("{key}: not a key to set, or set twice, at height {height}");
            return Err(GenesisError::refused("bad_value", detail));
        }
    }
    Ok(())
}

/// The extra entries of `settings`: one object per distinct height, in height order, with the
/// keys in the order given (see [`check_entry_settings`]).
fn extra_entries(settings: &[EntrySetting]) -> Result<Vec<Value>, GenesisError> {
    check_entry_settings(settings)?;
    let mut heights: Vec<u32> = settings.iter().map(|setting| setting.height).collect();
    heights.sort_unstable();
    heights.dedup();
    heights
        .into_iter()
        .map(|height| {
            let mut entry = serde_json::Map::new();
            entry.insert("height".to_owned(), json!(height));
            for setting in settings.iter().filter(|setting| setting.height == height) {
                entry.insert(setting.key.clone(), setting.value.clone());
            }
            Ok(Value::Object(entry))
        })
        .collect()
}

/// What a node option's value is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NodeOptionKind {
    /// A whole number of at least the given minimum.
    Integer(u64),
    /// `true` or `false`.
    Boolean,
    /// A string that is an absolute path (the deny file of a devnet node's partition seam).
    AbsolutePath,
}

/// The options of a node's components that a devnet can set (`devnet init --node-option`): the
/// option as the component's entry in `app.json` spells it, `<component>.<option>` with a dotted
/// path inside the component's options, and what its value is. Each is one that the component's
/// reader of its options takes today; a test holds the table to the reader's source, so an option
/// that is added to the reader is added here with its row, and a row whose option the reader
/// does not read fails there.
pub const NODE_OPTIONS: [(&str, NodeOptionKind); 21] = [
    ("p2p.server.banSeconds", NodeOptionKind::Integer(0)),
    ("p2p.minimumNetworkReach", NodeOptionKind::Integer(0)),
    ("p2p.verifyTimeout", NodeOptionKind::Integer(0)),
    ("p2p.getBlocksTimeout", NodeOptionKind::Integer(0)),
    ("p2p.maxSameSubnetPeers", NodeOptionKind::Integer(0)),
    ("p2p.maxSubnetConnections", NodeOptionKind::Integer(1)),
    ("p2p.maxSubnetHandshakes", NodeOptionKind::Integer(1)),
    ("p2p.maxAddressConnections", NodeOptionKind::Integer(1)),
    ("p2p.maxPeersPerSubnet", NodeOptionKind::Integer(1)),
    ("p2p.maxInboundConnections", NodeOptionKind::Integer(1)),
    ("p2p.reservedInboundConnections", NodeOptionKind::Integer(0)),
    ("p2p.maxPeerSequentialErrors", NodeOptionKind::Integer(0)),
    ("p2p.rateLimit", NodeOptionKind::Integer(1)),
    ("p2p.rateLimitPostTransactions", NodeOptionKind::Integer(1)),
    ("p2p.minimumValidatorReach", NodeOptionKind::Integer(0)),
    ("p2p.networkStart", NodeOptionKind::Boolean),
    ("p2p.disableDiscovery", NodeOptionKind::Boolean),
    ("p2p.skipDiscovery", NodeOptionKind::Boolean),
    ("p2p.ignoreMinimumNetworkReach", NodeOptionKind::Boolean),
    ("p2p.devnet.denyFile", NodeOptionKind::AbsolutePath),
    (
        "p2p.finalityConflictDisconnectSeconds",
        NodeOptionKind::Integer(1),
    ),
];

/// The largest whole number a node option takes: the JSON numbers' safe integers.
const MAX_OPTION_NUMBER: u64 = (1 << 53) - 1;

/// One setting of the nodes of a development network, the text `[NODE:]KEY=VALUE` of `devnet init
/// --node-option`: the node `node` (every node when `None`) runs with its component's option `key`
/// (an entry of [`NODE_OPTIONS`], such as `p2p.minimumNetworkReach`) set to `value`, which is JSON.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NodeOption {
    /// The node, by number from 1; every node when `None`.
    pub node: Option<u32>,
    /// The option, `<component>.<option>`.
    pub key: String,
    /// The value, as JSON.
    pub value: Value,
}

impl std::str::FromStr for NodeOption {
    type Err = String;

    fn from_str(text: &str) -> Result<NodeOption, String> {
        let invalid = || {
            format!(
                "{text:?} is not a node option such as p2p.minimumNetworkReach=3 or 2:p2p.minimumNetworkReach=3"
            )
        };
        let (name, value) = text.split_once('=').ok_or_else(invalid)?;
        let (node, key) = match name.split_once(':') {
            Some((node, key)) => {
                let digits = !node.is_empty() && node.chars().all(|c| c.is_ascii_digit());
                let node: u32 = node.parse().ok().filter(|_| digits).ok_or_else(invalid)?;
                (Some(node), key)
            }
            None => (None, name),
        };
        let value = serde_json::from_str(value).map_err(|_| invalid())?;
        if key.is_empty() || node == Some(0) {
            return Err(invalid());
        }
        let key = key.to_owned();
        Ok(NodeOption { node, key, value })
    }
}

impl std::fmt::Display for NodeOption {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if let Some(node) = self.node {
            write!(f, "{node}:")?;
        }
        write!(f, "{}={}", self.key, self.value)
    }
}

/// Refuse node options that a devnet of `nodes` nodes cannot give its nodes: a node that is none
/// of the devnet's, a key that is no entry of [`NODE_OPTIONS`] (the node's configuration does not
/// know it), a value of the wrong kind, and an option set twice for one node, whether by a
/// setting for every node and one for the node, or by two for the same node.
pub fn check_node_options(options: &[NodeOption], nodes: u32) -> Result<(), GenesisError> {
    let refused = |detail: String| GenesisError::refused("bad_value", detail);
    for (at, option) in options.iter().enumerate() {
        let key = &option.key;
        let Some((_, kind)) = NODE_OPTIONS.iter().find(|(known, _)| known == key) else {
            let known: Vec<&str> = NODE_OPTIONS.iter().map(|(known, _)| *known).collect();
            return Err(refused(format!(
                "{key}: not an option of the nodes' configuration (known: {})",
                known.join(", ")
            )));
        };
        let fits = match (kind, &option.value) {
            (NodeOptionKind::Boolean, Value::Bool(_)) => true,
            (NodeOptionKind::AbsolutePath, Value::String(path)) => path.starts_with('/'),
            (NodeOptionKind::Integer(min), value) => value
                .as_u64()
                .is_some_and(|n| (*min..=MAX_OPTION_NUMBER).contains(&n)),
            _ => false,
        };
        if !fits {
            let want = match kind {
                NodeOptionKind::Boolean => "true or false".to_owned(),
                NodeOptionKind::Integer(min) => format!("a whole number of at least {min}"),
                NodeOptionKind::AbsolutePath => "an absolute path, a string".to_owned(),
            };
            return Err(refused(format!("{key}: the value must be {want}")));
        }
        if let Some(node) = option.node.filter(|node| !(1..=nodes).contains(node)) {
            return Err(refused(format!(
                "{key}: node {node} is not a node of the devnet (1 to {nodes})"
            )));
        }
        let earlier = options.get(..at).unwrap_or_default();
        let overlaps = |other: &NodeOption| {
            other.key == option.key
                && (other.node == option.node || other.node.is_none() || option.node.is_none())
        };
        if earlier.iter().any(overlaps) {
            return Err(refused(format!("{key}: set twice for one node")));
        }
    }
    Ok(())
}

/// The development profile's input: the fixture.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DevnetSpec {
    /// The seeds every key comes from.
    pub seeds: DevnetSeeds,
}

/// Without the deterministic signing seam there is no development profile.
#[cfg(not(feature = "mldsa-deterministic"))]
pub(super) fn requests(_: &DevnetSpec, _: &Context) -> Result<Requests, GenesisError> {
    Err(GenesisError::refused(
        "devnet_unavailable",
        "this build has no deterministic signing: the development profile is a development tool",
    ))
}

/// The requests of the development profile: the three allocations, and the first
/// `activeValidators` registrations of the fixture, each signed by its account key and proved by
/// its consensus and node keys, all deterministically under the ceremony id.
#[cfg(feature = "mldsa-deterministic")]
pub(super) fn requests(spec: &DevnetSpec, context: &Context) -> Result<Requests, GenesisError> {
    use heartwood_primitives::mldsa::{AnySignature, sign_deterministic};
    use heartwood_primitives::signing::{SigningMessage, SigningScope, SigningTag};
    use heartwood_primitives::{Amount, KeyRole, SchemeId};

    use crate::transactions::builders::Builder;
    use crate::transactions::types::{ProvenKey, proof_digest};
    use crate::transactions::{Transaction, Witness, signing_payload};

    fn seed(bytes: &[u8; 32]) -> MlDsaSeed {
        MlDsaSeed::from_bytes(Zeroizing::new(*bytes))
    }

    fn sign(seed: &MlDsaSeed, message: &SigningMessage) -> Result<AnySignature, GenesisError> {
        sign_deterministic(seed, &[], message.as_bytes())
            .map_err(|error| GenesisError::refused("signing_failed", error.to_string()))
    }

    fn prove(
        scope: &SigningScope,
        sender: &Address,
        role: KeyRole,
        key_seed: &MlDsaSeed,
    ) -> Result<ProvenKey, GenesisError> {
        let key = key_seed.public_key();
        let digest = proof_digest(role, sender.as_bytes(), 1, &key);
        let proof = sign(key_seed, &scope.message(SigningTag::Proof(role), &digest))?;
        Ok(ProvenKey { key, proof })
    }

    let seeds = &spec.seeds;
    if seeds.accounts.len() != ALLOCATIONS_ROOT.len() {
        return Err(bad_fixture("accounts: exactly three"));
    }
    let count = usize::from(context.active_validators);
    let chosen = seeds.validators.get(..count).ok_or_else(|| {
        GenesisError::refused(
            "genesis_validator_count",
            format!(
                "activeValidators is {count} and the fixture has {} validators",
                seeds.validators.len()
            ),
        )
    })?;
    let one_root = heartwood_primitives::asset::ONE_ROOT.units();
    let lines = seeds
        .accounts
        .iter()
        .zip(ALLOCATIONS_ROOT)
        .map(|(account, whole)| {
            let address = Address::from_public_key(&seed(&account.seed).public_key());
            let amount = whole
                .checked_mul(one_root)
                .ok_or_else(|| GenesisError::refused("amount_overflow", "an allocation"))?;
            Ok((address, Amount::new(amount)))
        })
        .collect::<Result<Vec<_>, GenesisError>>()?;
    let mut validators = Vec::with_capacity(chosen.len());
    for entry in chosen {
        let account = seed(&entry.account);
        let account_key = account.public_key();
        let sender = Address::from_public_key(&account_key);
        let builder = Builder::new(sender, 1, Amount::ZERO, &context.scope, &context.rules);
        let consensus = prove(
            &context.scope,
            &sender,
            KeyRole::Consensus,
            &seed(&entry.consensus),
        )?;
        let node = prove(&context.scope, &sender, KeyRole::Node, &seed(&entry.node))?;
        let unsigned = builder
            .validator_register(Some(&entry.name), consensus, node)
            .map_err(|error| {
                GenesisError::refused(error.code().unwrap_or("encode_failed"), error.to_string())
            })?;
        let id = unsigned
            .id()
            .map_err(|error| GenesisError::refused("encode_failed", format!("{error:?}")))?;
        let witness = Witness {
            scheme: SchemeId::MlDsa65,
            member: 0,
            public_key: Some(account_key),
            signature: sign(&account, &signing_payload(&id, &context.scope))?,
        };
        let transaction = Transaction::from_parts(&unsigned, &[witness], &context.rules)
            .map_err(|error| GenesisError::refused("encode_failed", format!("{error:?}")))?;
        validators.push(transaction);
    }
    Ok(Requests {
        lines,
        conversions: Vec::new(),
        names: Vec::new(),
        validators,
    })
}
