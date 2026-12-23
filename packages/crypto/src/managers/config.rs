//! The milestones, `milestones.json` (`docs/spec/config.md`): strict loading, merging, the
//! fingerprint of an entry and the values in force at a height.
//!
//! The file is `{ "milestones": [ entry, ... ] }`. An entry holds a `height` and any of the keys
//! of the specification's table; a key applies from its entry until a later entry sets it again,
//! and `dynamicFees.addonBytes` merges name by name. Every refusal has a stable code
//! ([`ConfigCode`]); the order in which a file is examined is the specification's.
//!
//! A key that no entry sets is `None` in [`Values`]: the loader supplies no default, and
//! [`Milestones::require_complete`] is the check a node makes before it starts.
//!
//! The key `finality.recovery` is an event, not a value in force: a recovery record
//! ([`Recovery`], `docs/finality.md` section 14.2) that a later entry carries alone among the
//! consensus keys. It is never merged, inherited or replaced; [`Entry::recovery`] holds it and
//! [`Milestones::recoveries`] lists the file's records in file order.

use std::collections::BTreeMap;
use std::ops::Deref;

use serde_json::{Map, Value};

use heartwood_primitives::domain::{DomainTag, tagged_hash};
use heartwood_primitives::hex;

use crate::blocks::GENESIS_HEIGHT;
use crate::errors::{ConfigCode, ConfigError, bad};
use crate::managers::recovery::{self, Recovery};
use crate::managers::seedbed::{self, TimeLockParams};
use crate::managers::{Hrp, address_text, hints};
use crate::transactions::codec::{FORMAT_V1, MAX_TRANSACTION_BYTES};

const U32: u64 = u32::MAX as u64;
const U128_DIGITS: usize = 39;

/// The keys of an entry, in the order the specification's table lists them for checking.
const KEYS: [&str; 40] = [
    "height",
    "block.headerVersions",
    "transaction.formats",
    "activeValidators",
    "blockTime",
    "reward.tiers",
    "reward.secondary",
    "donations",
    "feeBasisPoints",
    "dynamicFees.minFee",
    "dynamicFees.witnessAllowance",
    "dynamicFees.addonBytes",
    "burn.minimumAmount",
    "validator.revokeDelay",
    "vote",
    "voteWeight.supplyThresholdBasisPoints",
    "names.listVersion",
    "block.maxTransactions",
    "block.maxPayload",
    "block.maxTransactionBytes",
    "multisig.maxKeys",
    "seedbed.assets",
    "seedbed.timeLocks",
    "seedbed.htlc",
    "seedbed.swaps",
    "timeLocks.maxEntries",
    "timeLocks.minEntryWholeUnits",
    "htlc.minLockBlocks",
    "p2p.minimumVersions",
    "protocolVersion",
    "finality.roundsBySlot",
    "finality.fieldsFrom",
    "finality.rulesFrom",
    "finality.electionCheckRounds",
    "finality.stallAlertRounds",
    "finality.stallPauseRounds",
    "finality.jailElectionChecks",
    "finality.withheldRounds",
    "finality.inactivityRounds",
    recovery::KEY,
];

/// The parameter keys of enforced finality, in the order of the key table.
const FINALITY_PARAMETERS: [&str; 6] = [
    "finality.electionCheckRounds",
    "finality.stallAlertRounds",
    "finality.stallPauseRounds",
    "finality.jailElectionChecks",
    "finality.withheldRounds",
    "finality.inactivityRounds",
];

/// Reserved network activation for sealed history. No preset selects a height.
pub const SEALING_HEIGHT: Option<u32> = None;

/// Election height for the testnet and enforced development presets.
/// The testnet rewards entry at 32,437 remains in force.
pub const ELECTION_MILESTONE_HEIGHT: Option<u32> = Some(36_000);

const ELECTION_ROUNDS: u32 = 3;
const JAIL_CHECKS: u32 = 68;
/// Complete assigned rounds without production required for temporary resignation.
pub const INACTIVITY_ROUNDS: u32 = 24;

/// The network step is at this height. Election rules wait for the first opener from it.
pub fn election_milestone(height: u32) -> Value {
    serde_json::json!({
        "height": height,
        "p2p.minimumVersions": [">=0.2.0"],
        "protocolVersion": 3,
        "finality.electionCheckRounds": ELECTION_ROUNDS,
        "finality.jailElectionChecks": JAIL_CHECKS,
        "finality.inactivityRounds": INACTIVITY_ROUNDS,
    })
}

/// The names `dynamicFees.addonBytes` accepts: the ten operations of this release and the thirteen
/// of the asset release.
pub const ADDON_NAMES: [&str; 23] = [
    "transfer",
    "secondKeyRegister",
    "keyRotate",
    "multiSignature",
    "vote",
    "validatorUpdate",
    "validatorRegistration",
    "nameRegister",
    "nameClaim",
    "shareDeclare",
    "assetCreate",
    "assetMetadataUpdate",
    "authorityPropose",
    "authorityAccept",
    "authorityCancel",
    "authorityRenounce",
    "timeLockTransfer",
    "timeLockClaim",
    "htlcLock",
    "htlcClaim",
    "htlcRefund",
    "swap",
    "assetExit",
];

/// The keys that only decide which peers a node talks to: validated, never fingerprinted.
const NETWORK_SCOPE: [&str; 2] = ["p2p.minimumVersions", "protocolVersion"];

/// The test-only milestone key of the migration drill (`migration-drill` feature): `true` makes the
/// entry's activation block run the drill's one-shot migration of the name records. A consensus-scope
/// key, so the entry's fingerprint covers it. No default build knows it (`unknown_key`).
///
/// Three corners of the key are left as they fall, because the drill's milestones use none of them:
/// an entry that sets `false` at the same effective height as an earlier entry that set `true`
/// still starts the migration there (and the merged value then reads `false`); a second entry that
/// sets `true` at a later effective height runs the migration a second time; and a `true` in the
/// entry at height 1 never runs it, because the genesis state has no migration hook.
#[cfg(feature = "migration-drill")]
pub const DRILL_MIGRATION_KEY: &str = "drill.migration";

const VOTE_KEYS: [&str; 4] = [
    "minEntries",
    "maxEntries",
    "maxBasisPointsPerValidator",
    "maxContentBytes",
];

/// A donation recipient: an address and its share of every block reward in basis points.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Donation {
    /// The 32 bytes of the recipient's address.
    pub address: [u8; 32],
    /// The share of the block reward, 0 to 10,000.
    pub basis_points: u16,
}

/// The `vote` limits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VoteLimits {
    /// The fewest entries a vote may hold.
    pub min_entries: u16,
    /// The most entries a vote may hold.
    pub max_entries: u16,
    /// The most basis points one validator may receive in a vote.
    pub max_basis_points_per_validator: u16,
    /// The most bytes a vote's content may hold.
    pub max_content_bytes: u16,
}

/// The consensus and network values an entry sets, or the values in force after merging. `None`
/// is a key that nothing sets.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Values {
    /// `block.headerVersions`: the header versions accepted at a height.
    pub header_versions: Option<Vec<u8>>,
    /// `transaction.formats`: the transaction formats accepted at a height.
    pub transaction_formats: Option<Vec<u8>>,
    /// `activeValidators`, 1 to 53.
    pub active_validators: Option<u8>,
    /// `blockTime` in seconds, 1 to 3,600.
    pub block_time: Option<u16>,
    /// `reward.tiers`: the reward in base units for the five rank tiers.
    pub reward_tiers: Option<[u128; 5]>,
    /// `reward.secondary` in base units.
    pub reward_secondary: Option<u128>,
    /// `donations`, in ascending address order (an entry that sets it replaces the list).
    pub donations: Option<Vec<Donation>>,
    /// `feeBasisPoints`, 0 to 10,000.
    pub fee_basis_points: Option<u16>,
    /// `dynamicFees.minFee`: the base rate in base units.
    pub min_fee: Option<u128>,
    /// `dynamicFees.witnessAllowance` for ML-DSA-65, 0 to 32,768.
    pub witness_allowance: Option<u16>,
    /// `dynamicFees.addonBytes` by name (merged name by name).
    pub addon_bytes: Option<BTreeMap<String, u64>>,
    /// `burn.minimumAmount` in base units.
    pub burn_minimum_amount: Option<u128>,
    /// `validator.revokeDelay` in blocks.
    pub revoke_delay: Option<u32>,
    /// `vote`.
    pub vote: Option<VoteLimits>,
    /// `voteWeight.supplyThresholdBasisPoints`, 0 to 10,000.
    pub supply_threshold_basis_points: Option<u16>,
    /// `names.listVersion`, 1 to 65,535.
    pub names_list_version: Option<u16>,
    /// `block.maxTransactions`.
    pub max_transactions: Option<u32>,
    /// `block.maxPayload` in bytes.
    pub max_payload: Option<u32>,
    /// `block.maxTransactionBytes`.
    pub max_transaction_bytes: Option<u32>,
    /// `multisig.maxKeys`, 2 to 5.
    pub multisig_max_keys: Option<u8>,
    /// `seedbed.assets` (a switch of the asset release).
    pub seedbed_assets: Option<bool>,
    /// `seedbed.timeLocks` (a switch of the asset release).
    pub seedbed_time_locks: Option<bool>,
    /// `seedbed.htlc` (a switch of the asset release).
    pub seedbed_htlc: Option<bool>,
    /// `seedbed.swaps` (a switch of the asset release).
    pub seedbed_swaps: Option<bool>,
    /// `timeLocks.maxEntries` (a parameter of the asset release).
    pub time_locks_max_entries: Option<i128>,
    /// `timeLocks.minEntryWholeUnits` (a parameter of the asset release).
    pub time_locks_min_entry_whole_units: Option<i128>,
    /// `htlc.minLockBlocks` (a parameter of the asset release).
    pub htlc_min_lock_blocks: Option<i128>,
    /// `p2p.minimumVersions`, each `>=MAJOR.MINOR.PATCH` (network scope).
    pub minimum_versions: Option<Vec<String>>,
    /// `protocolVersion` (network scope).
    pub protocol_version: Option<u16>,
    /// `finality.roundsBySlot` (a consensus-scope switch of the finality release): `true` makes a
    /// round `activeValidators` consecutive slots from the entry's activation (FIN-PLAN sections
    /// 3.2 and 5.3; `docs/finality.md` section 3.2, `round_slots = N`). The
    /// loader only reads and merges it; which block opens the first slot round is the chain's to
    /// decide, not the loader's. Nothing reads it yet: a chain that sets it still has its rounds by
    /// height until the finality release's rules do. PROVISIONAL: the plan does not fix the key's
    /// value type.
    pub rounds_by_slot: Option<bool>,
    /// `finality.fieldsFrom` (a consensus-scope switch of the finality release): `true` lifts the
    /// zero rule of the two finality fields and the validator-set hash of the block header from
    /// the entry's activation, and the header rules of the lifted fields apply instead
    /// (`docs/finality.md` section 5). A boolean switch, as `finality.roundsBySlot` is. The loader
    /// reads and merges it and judges its three file rules (`check_fields_from`); the block
    /// processor reads it.
    pub fields_from: Option<bool>,
    /// `finality.rulesFrom` (a consensus-scope switch of the finality release): `true` enforces
    /// finality from the entry's activation, the rules that `docs/finality.md` states as applying
    /// from enforcement (header rules 2 and 3 refuse instead of being counted, the fork choice, the
    /// gated set change, evidence and the stall rule). A boolean switch, as `finality.fieldsFrom`
    /// is. The loader reads and merges it and judges its three file rules (`check_rules_from`): it
    /// is turned on only by the first entry, with the fields lifted, and never turned off.
    /// [`Milestones::enforces_finality_rules_at`] is its reader for a block; the merged value at
    /// the genesis block's height says nothing of that block, which the rules never judge.
    pub rules_from: Option<bool>,
    /// `finality.electionCheckRounds`, 1 to 2^32 - 1: the cadence of the election check
    /// (`docs/finality.md` section 11). Updated by the election milestone.
    pub election_check_rounds: Option<u32>,
    /// `finality.stallAlertRounds`, 1 to 2^32 - 1 and below the pause: the stall alert threshold
    /// (`docs/finality.md` section 13). First entry only, with `finality.rulesFrom`.
    pub stall_alert_rounds: Option<u32>,
    /// `finality.stallPauseRounds`, 1 to 2^32 - 1 and above the alert: the stall pause threshold
    /// (`docs/finality.md` section 13). First entry only, with `finality.rulesFrom`.
    pub stall_pause_rounds: Option<u32>,
    /// `finality.jailElectionChecks`, 1 to 2^32 - 1: the jail length `J` in election checks
    /// (`docs/finality.md` section 9.3). Updated by the election milestone.
    pub jail_election_checks: Option<u32>,
    /// `finality.withheldRounds`, 1 to 2^32 - 1: the withheld period `R` in rounds
    /// (`docs/finality.md` section 9.3). First entry only, with `finality.rulesFrom`.
    pub withheld_rounds: Option<u32>,
    /// `finality.inactivityRounds` counts complete silent rounds. Absent until activated.
    pub inactivity_rounds: Option<u32>,
    /// `drill.migration` (the migration drill's test key).
    #[cfg(feature = "migration-drill")]
    pub drill_migration: Option<bool>,
}

impl Values {
    /// Apply `later` on top of `self`: a key `later` sets replaces the value, and the addon bytes
    /// merge name by name.
    pub(crate) fn apply(&mut self, later: &Values) {
        macro_rules! replace {
            ($($field:ident),*) => { $( if later.$field.is_some() { self.$field.clone_from(&later.$field); } )* };
        }
        replace!(
            header_versions,
            transaction_formats,
            active_validators,
            block_time,
            reward_tiers,
            reward_secondary,
            donations,
            fee_basis_points,
            min_fee,
            witness_allowance,
            burn_minimum_amount,
            revoke_delay,
            vote,
            supply_threshold_basis_points,
            names_list_version,
            max_transactions,
            max_payload,
            max_transaction_bytes,
            multisig_max_keys,
            seedbed_assets,
            seedbed_time_locks,
            seedbed_htlc,
            seedbed_swaps,
            time_locks_max_entries,
            time_locks_min_entry_whole_units,
            htlc_min_lock_blocks,
            minimum_versions,
            protocol_version,
            rounds_by_slot,
            fields_from,
            rules_from,
            election_check_rounds,
            stall_alert_rounds,
            stall_pause_rounds,
            jail_election_checks,
            withheld_rounds,
            inactivity_rounds
        );
        #[cfg(feature = "migration-drill")]
        replace!(drill_migration);
        if let Some(names) = &later.addon_bytes {
            let own = self.addon_bytes.get_or_insert_with(BTreeMap::new);
            own.extend(names.iter().map(|(name, value)| (name.clone(), *value)));
        }
    }

    /// Whether `version` is a header version listed at this height (`block.headerVersions`).
    pub fn lists_header_version(&self, version: u8) -> bool {
        (self.header_versions.iter().flatten()).any(|listed| *listed == version)
    }

    /// Whether `version` is a transaction format listed at this height (`transaction.formats`).
    pub fn lists_transaction_format(&self, version: u8) -> bool {
        (self.transaction_formats.iter().flatten()).any(|listed| *listed == version)
    }

    /// Whether the finality fields of the block header are lifted at this height
    /// (`finality.fieldsFrom` set to `true`): before, they are zero (`reserved_field_nonzero`).
    pub fn lifts_finality_fields(&self) -> bool {
        self.fields_from == Some(true)
    }

    /// The parameter keys of enforced finality, in the order of [`FINALITY_PARAMETERS`].
    fn finality_values(&self) -> [Option<u32>; 6] {
        [
            self.election_check_rounds,
            self.stall_alert_rounds,
            self.stall_pause_rounds,
            self.jail_election_checks,
            self.withheld_rounds,
            self.inactivity_rounds,
        ]
    }

    /// Whether the values set a parameter key of enforced finality: the first such key of the key
    /// table, if any.
    fn finality_parameter(&self) -> Option<&'static str> {
        (FINALITY_PARAMETERS.iter().zip(self.finality_values()))
            .find(|(_, value)| value.is_some())
            .map(|(key, _)| *key)
    }

    fn has_election_settings(&self) -> bool {
        self.election_check_rounds == Some(ELECTION_ROUNDS)
            && self.jail_election_checks == Some(JAIL_CHECKS)
            && self.inactivity_rounds == Some(INACTIVITY_ROUNDS)
    }

    /// Whether the values set a key of consensus scope: any key but the two of network scope.
    fn sets_consensus_key(&self) -> bool {
        let mut consensus = self.clone();
        consensus.minimum_versions = None;
        consensus.protocol_version = None;
        consensus != Values::default()
    }

    /// The first of the keys a node needs in force at height 1 before it starts (see
    /// [`Milestones::require_complete`]) that has no value, by its name in the file.
    fn first_unset_required(&self) -> Option<&'static str> {
        [
            ("block.headerVersions", self.header_versions.is_some()),
            ("transaction.formats", self.transaction_formats.is_some()),
            ("activeValidators", self.active_validators.is_some()),
            ("blockTime", self.block_time.is_some()),
            ("reward.tiers", self.reward_tiers.is_some()),
            ("reward.secondary", self.reward_secondary.is_some()),
            ("feeBasisPoints", self.fee_basis_points.is_some()),
            ("dynamicFees.minFee", self.min_fee.is_some()),
            (
                "dynamicFees.witnessAllowance",
                self.witness_allowance.is_some(),
            ),
            ("dynamicFees.addonBytes", self.addon_bytes.is_some()),
            ("burn.minimumAmount", self.burn_minimum_amount.is_some()),
            ("validator.revokeDelay", self.revoke_delay.is_some()),
            ("vote", self.vote.is_some()),
            (
                "voteWeight.supplyThresholdBasisPoints",
                self.supply_threshold_basis_points.is_some(),
            ),
            ("names.listVersion", self.names_list_version.is_some()),
            ("block.maxTransactions", self.max_transactions.is_some()),
            ("block.maxPayload", self.max_payload.is_some()),
            (
                "block.maxTransactionBytes",
                self.max_transaction_bytes.is_some(),
            ),
            ("multisig.maxKeys", self.multisig_max_keys.is_some()),
        ]
        .into_iter()
        .find_map(|(key, set)| (!set).then_some(key))
    }
}

/// The parameters of enforced finality under the milestone effective at the round opener.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FinalityParameters {
    /// `finality.electionCheckRounds`: the election check runs every this many rounds.
    pub election_check_rounds: u32,
    /// `finality.stallAlertRounds`: rounds without new finality before the stall alert.
    pub stall_alert_rounds: u32,
    /// `finality.stallPauseRounds`: rounds without new finality before the pause.
    pub stall_pause_rounds: u32,
    /// `finality.jailElectionChecks`: the jail length `J`, in election checks.
    pub jail_election_checks: u32,
    /// `finality.withheldRounds`: the withheld period `R`, in rounds.
    pub withheld_rounds: u32,
    /// `finality.inactivityRounds` or `None` before activation.
    pub inactivity_rounds: Option<u32>,
}

impl FinalityParameters {
    /// The values when the first entry writes none: an election check every 24 rounds, the stall
    /// alert after 4 rounds and the pause after 24, `J` 8 election checks and `R` 128 rounds.
    pub const DEFAULT: FinalityParameters = FinalityParameters {
        election_check_rounds: 24,
        stall_alert_rounds: 4,
        stall_pause_rounds: 24,
        jail_election_checks: 8,
        withheld_rounds: 128,
        inactivity_rounds: None,
    };

    /// Read the merged values of the actual opener, each absent setting at its default.
    pub fn of(values: &Values) -> FinalityParameters {
        let defaults = FinalityParameters::DEFAULT;
        let [election, alert, pause, jail, withheld, inactivity_rounds] = values.finality_values();
        FinalityParameters {
            election_check_rounds: election.unwrap_or(defaults.election_check_rounds),
            stall_alert_rounds: alert.unwrap_or(defaults.stall_alert_rounds),
            stall_pause_rounds: pause.unwrap_or(defaults.stall_pause_rounds),
            jail_election_checks: jail.unwrap_or(defaults.jail_election_checks),
            withheld_rounds: withheld.unwrap_or(defaults.withheld_rounds),
            inactivity_rounds,
        }
    }
}

impl Default for FinalityParameters {
    fn default() -> FinalityParameters {
        FinalityParameters::DEFAULT
    }
}

/// The merged values in force from one entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Params {
    height: u32,
    effective_height: u64,
    values: Values,
    /// The time-lock parameters of the asset release, computed once from `values`.
    time_locks: Option<TimeLockParams>,
    /// Whether the entry itself sets `drill.migration` to `true` (the merged value stays set in
    /// the entries after it).
    #[cfg(feature = "migration-drill")]
    starts_drill_migration: bool,
    /// The height of the latest entry, this one or an earlier one, that itself sets
    /// `drill.migration` to `true`.
    #[cfg(feature = "migration-drill")]
    drill_since: Option<u32>,
}

impl Params {
    /// The height of the entry these values start at.
    pub fn height(&self) -> u32 {
        self.height
    }

    /// The first height at which a block is judged under these values: the first block at or
    /// after the entry's height that opens a round (`config.md`).
    pub fn effective_height(&self) -> u64 {
        self.effective_height
    }

    /// Whether the entry these values start at itself sets `drill.migration` to `true`: the block
    /// at [`Params::effective_height`] then runs the drill's migration, once.
    #[cfg(feature = "migration-drill")]
    pub fn starts_drill_migration(&self) -> bool {
        self.starts_drill_migration
    }

    /// The height of the latest entry at or below these values' entry that itself sets
    /// `drill.migration` to `true`, `None` when none does. On a chain by slot the migration runs
    /// at the first block that opens a round at or after that height, whatever entries land with
    /// it ([`Params::starts_drill_migration`] is by the entries' effective heights, by height).
    #[cfg(feature = "migration-drill")]
    pub fn drill_since(&self) -> Option<u32> {
        self.drill_since
    }

    /// `dynamicFees.addonBytes[name]`, `None` when no entry sets the name.
    pub fn addon_bytes(&self, name: &str) -> Option<u64> {
        (self.values.addon_bytes.as_ref()).and_then(|names| names.get(name).copied())
    }

    /// The time-lock parameters of the asset release in force, with the entry minimum for every
    /// number of decimals; `None` unless both parameters are set within their ranges.
    pub fn time_lock_params(&self) -> Option<TimeLockParams> {
        self.time_locks
    }
}

impl Deref for Params {
    type Target = Values;

    fn deref(&self) -> &Values {
        &self.values
    }
}

/// One validated entry of the file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    /// The entry's height.
    pub height: u32,
    /// The values the entry itself sets.
    pub values: Values,
    /// The fingerprint of the entry: `TH("heartwood/milestone-entry", canonical JSON)`.
    pub fingerprint: [u8; 32],
    /// The recovery record the entry carries (`finality.recovery`), if any: an event of its own
    /// round, not a value in force.
    pub recovery: Option<Recovery>,
}

/// The milestones of a network.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Milestones {
    /// Never empty; the first entry is at height 1 and heights increase.
    entries: Vec<Entry>,
    /// The merged values from each entry, in the same order.
    merged: Vec<Params>,
}

fn error(code: ConfigCode, detail: impl Into<String>) -> ConfigError {
    ConfigError::new(code, detail)
}

/// A JSON integer (a boolean is never an integer) from `lo` to `hi`.
fn int(value: &Value, lo: u64, hi: u64, key: &str) -> Result<u64, ConfigError> {
    value
        .as_u64()
        .filter(|number| (lo..=hi).contains(number))
        .ok_or_else(|| bad(key, &format!("an integer from {lo} to {hi}")))
}

/// An integer in a range that a narrower type holds.
fn small<T: TryFrom<u64>>(value: &Value, lo: u64, hi: u64, key: &str) -> Result<T, ConfigError> {
    T::try_from(int(value, lo, hi, key)?).map_err(|_| bad(key, "an integer in range"))
}

/// An amount: a decimal string of base units, at most `2^128 - 1`.
fn amount(value: &Value, key: &str) -> Result<u128, ConfigError> {
    let Value::String(text) = value else {
        return Err(bad(key, "amounts are decimal strings"));
    };
    let digits = text.as_bytes();
    if digits.is_empty()
        || !digits.iter().all(u8::is_ascii_digit)
        || (digits.len() > 1 && digits.first() == Some(&b'0'))
    {
        return Err(error(ConfigCode::BadAmountText, key));
    }
    if digits.len() > U128_DIGITS {
        return Err(error(ConfigCode::AmountOverflow, key));
    }
    text.parse::<u128>()
        .map_err(|_| error(ConfigCode::AmountOverflow, key))
}

/// The versions this build has a layout for under `key`: version 1 of both lists, and with the
/// `migration-drill` feature the drill's test header version 2.
fn known_versions(key: &str) -> &'static [u8] {
    #[cfg(feature = "migration-drill")]
    if key == "block.headerVersions" {
        return &[1, crate::blocks::drill_v2::HEADER_VERSION_2];
    }
    let _ = key;
    &[1]
}

/// A version list: non-empty, strictly increasing, every version one this release lays out.
fn versions(value: &Value, key: &str) -> Result<Vec<u8>, ConfigError> {
    versions_in(value, key, known_versions(key))
}

/// [`versions`] for a release that has layouts for `known`.
pub(crate) fn versions_in(value: &Value, key: &str, known: &[u8]) -> Result<Vec<u8>, ConfigError> {
    let list = value
        .as_array()
        .filter(|list| !list.is_empty())
        .ok_or_else(|| bad(key, "a non-empty list"))?;
    let out: Vec<u8> = list
        .iter()
        .map(|item| small(item, 0, 255, key))
        .collect::<Result<_, _>>()?;
    if !out.windows(2).all(|pair| pair.first() < pair.get(1)) {
        return Err(error(ConfigCode::NotIncreasing, key));
    }
    if let Some(version) = out.iter().find(|version| !known.contains(version)) {
        return Err(error(
            ConfigCode::UnknownVersion,
            format!("{key}: {version}"),
        ));
    }
    Ok(out)
}

fn object<'a>(
    value: &'a Value,
    keys: &[&str],
    key: &str,
) -> Result<&'a Map<String, Value>, ConfigError> {
    value
        .as_object()
        .filter(|map| map.len() == keys.len() && keys.iter().all(|k| map.contains_key(*k)))
        .ok_or_else(|| bad(key, &keys.join(", ")))
}

fn donations(value: &Value, hrp: Hrp) -> Result<Vec<Donation>, ConfigError> {
    let list = value.as_array().ok_or_else(|| bad("donations", "a list"))?;
    let mut out: Vec<Donation> = Vec::with_capacity(list.len());
    let mut total = 0_u64;
    for item in list {
        let item = object(item, &["address", "basisPoints"], "donations")?;
        let text = (item.get("address").and_then(Value::as_str))
            .ok_or_else(|| bad("donations", "address text"))?;
        let address = address_text::parse(text, hrp).map_err(|code| error(code, text))?;
        let basis_points = int(
            item.get("basisPoints").unwrap_or(&Value::Null),
            0,
            u64::MAX,
            "donations.basisPoints",
        )?;
        if let Some(previous) = out.last() {
            if previous.address == address {
                return Err(error(ConfigCode::DonationsDuplicate, text));
            }
            if address < previous.address {
                return Err(error(ConfigCode::DonationsUnsorted, text));
            }
        }
        total = total.saturating_add(basis_points);
        out.push(Donation {
            address,
            basis_points: u16::try_from(basis_points).unwrap_or(u16::MAX),
        });
    }
    if total > 10_000 {
        return Err(error(ConfigCode::DonationsTotal, total.to_string()));
    }
    if out.len() > 255 {
        return Err(error(ConfigCode::DonationsTooMany, out.len().to_string()));
    }
    Ok(out)
}

fn addon_bytes(value: &Value) -> Result<BTreeMap<String, u64>, ConfigError> {
    let map = value
        .as_object()
        .ok_or_else(|| bad("dynamicFees.addonBytes", "an object"))?;
    for key in map.keys() {
        if let Some(hint) = hints::old_name_hint(key) {
            return Err(error(ConfigCode::RenamedKey, format!("{key}: {hint}")));
        }
        if !ADDON_NAMES.contains(&key.as_str()) {
            return Err(error(ConfigCode::UnknownKey, format!("addonBytes.{key}")));
        }
    }
    map.iter()
        .map(|(name, item)| Ok((name.clone(), int(item, 0, 1 << 40, name)?)))
        .collect()
}

fn vote(value: &Value) -> Result<VoteLimits, ConfigError> {
    let map = object(value, &VOTE_KEYS, "vote")?;
    let field = |key: &str| small::<u16>(map.get(key).unwrap_or(&Value::Null), 0, 65_535, key);
    let limits = VoteLimits {
        min_entries: field("minEntries")?,
        max_entries: field("maxEntries")?,
        max_basis_points_per_validator: field("maxBasisPointsPerValidator")?,
        max_content_bytes: field("maxContentBytes")?,
    };
    if limits.min_entries > limits.max_entries {
        return Err(bad("vote", "minEntries above maxEntries"));
    }
    Ok(limits)
}

/// `>=MAJOR.MINOR.PATCH`, each part `0` or digits without a leading zero, at most 65,535.
fn version_floor(text: &str) -> bool {
    let Some(rest) = text.strip_prefix(">=") else {
        return false;
    };
    let parts: Vec<&str> = rest.split('.').collect();
    parts.len() == 3
        && parts.iter().all(|part| {
            let digits = part.as_bytes();
            (1..=5).contains(&digits.len())
                && digits.iter().all(u8::is_ascii_digit)
                && (digits.len() == 1 || digits.first() != Some(&b'0'))
                && part.parse::<u32>().is_ok_and(|number| number <= 65_535)
        })
}

fn minimum_versions(value: &Value) -> Result<Vec<String>, ConfigError> {
    let key = "p2p.minimumVersions";
    let list = value
        .as_array()
        .filter(|list| (1..=8).contains(&list.len()))
        .ok_or_else(|| bad(key, "one to eight floors"))?;
    list.iter()
        .map(|item| {
            item.as_str()
                .filter(|text| version_floor(text))
                .map(str::to_owned)
                .ok_or_else(|| bad(key, ">=MAJOR.MINOR.PATCH"))
        })
        .collect()
}

fn switch(value: &Value, key: &str) -> Result<bool, ConfigError> {
    value.as_bool().ok_or_else(|| bad(key, "a boolean"))
}

fn parameter(value: &Value, key: &str) -> Result<i128, ConfigError> {
    let number = (value.as_i64().map(i128::from)).or_else(|| value.as_u64().map(i128::from));
    number.ok_or_else(|| bad(key, "an integer"))
}

/// Whether `key` is a key of an entry in this build: the specification's table, and with the
/// `migration-drill` feature the drill's test key.
fn is_known_key(key: &str) -> bool {
    #[cfg(feature = "migration-drill")]
    if key == DRILL_MIGRATION_KEY {
        return true;
    }
    KEYS.contains(&key)
}

/// One entry checked: its height, its values, the fingerprint of its canonical JSON and its
/// recovery record. `first_seats` is the first entry's `activeValidators` (1 when it sets none), or
/// `None` while the first entry itself is read: the record of a recovery holds that many validators.
fn parse_entry(
    raw: &Value,
    hrp: Hrp,
    inherited: &Values,
    first_seats: Option<u8>,
) -> Result<Parsed, ConfigError> {
    let Value::Object(entry) = raw else {
        return Err(error(ConfigCode::BadJson, "a milestone entry is an object"));
    };
    for key in entry.keys() {
        if let Some(hint) = hints::old_name_hint(key) {
            return Err(error(ConfigCode::RenamedKey, format!("{key}: {hint}")));
        }
        if !is_known_key(key) {
            return Err(error(ConfigCode::UnknownKey, key.clone()));
        }
    }
    let height_value = entry
        .get("height")
        .ok_or_else(|| error(ConfigCode::MissingKey, "height"))?;
    let height = small::<u32>(height_value, 1, U32, "height")?;
    let mut out = Values::default();
    let get = |key: &str| entry.get(key);
    if let Some(v) = get("block.headerVersions") {
        out.header_versions = Some(versions(v, "block.headerVersions")?);
    }
    if let Some(v) = get("transaction.formats") {
        out.transaction_formats = Some(versions(v, "transaction.formats")?);
    }
    if let Some(v) = get("activeValidators") {
        out.active_validators = Some(small(v, 1, 53, "activeValidators")?);
    }
    if let Some(v) = get("blockTime") {
        out.block_time = Some(small(v, 1, 3_600, "blockTime")?);
    }
    if let Some(v) = get("reward.tiers") {
        let list = (v.as_array().filter(|list| list.len() == 5))
            .ok_or_else(|| bad("reward.tiers", "five amounts"))?;
        let tiers: Vec<u128> = (list.iter())
            .map(|item| amount(item, "reward.tiers"))
            .collect::<Result<_, _>>()?;
        out.reward_tiers = <[u128; 5]>::try_from(tiers).ok();
    }
    if let Some(v) = get("reward.secondary") {
        out.reward_secondary = Some(amount(v, "reward.secondary")?);
    }
    if let Some(v) = get("donations") {
        out.donations = Some(donations(v, hrp)?);
    }
    if let Some(v) = get("feeBasisPoints") {
        out.fee_basis_points = Some(small(v, 0, 10_000, "feeBasisPoints")?);
    }
    if let Some(v) = get("dynamicFees.minFee") {
        let rate = amount(v, "dynamicFees.minFee")?;
        if rate == 0 {
            return Err(bad("dynamicFees.minFee", "an amount above 0"));
        }
        out.min_fee = Some(rate);
    }
    if let Some(v) = get("dynamicFees.witnessAllowance") {
        let map = object(v, &["ml-dsa-65"], "dynamicFees.witnessAllowance")?;
        let item = map.get("ml-dsa-65").unwrap_or(&Value::Null);
        out.witness_allowance = Some(small(item, 0, 32_768, "witnessAllowance")?);
    }
    if let Some(v) = get("dynamicFees.addonBytes") {
        out.addon_bytes = Some(addon_bytes(v)?);
    }
    if let Some(v) = get("burn.minimumAmount") {
        out.burn_minimum_amount = Some(amount(v, "burn.minimumAmount")?);
    }
    if let Some(v) = get("validator.revokeDelay") {
        out.revoke_delay = Some(small(v, 1, U32, "validator.revokeDelay")?);
    }
    if let Some(v) = get("vote") {
        out.vote = Some(vote(v)?);
    }
    if let Some(v) = get("voteWeight.supplyThresholdBasisPoints") {
        let key = "voteWeight.supplyThresholdBasisPoints";
        out.supply_threshold_basis_points = Some(small(v, 0, 10_000, key)?);
    }
    if let Some(v) = get("names.listVersion") {
        out.names_list_version = Some(small(v, 1, 65_535, "names.listVersion")?);
    }
    if let Some(v) = get("block.maxTransactions") {
        out.max_transactions = Some(small(v, 1, U32, "block.maxTransactions")?);
    }
    if let Some(v) = get("block.maxPayload") {
        out.max_payload = Some(small(v, 1, U32, "block.maxPayload")?);
    }
    if let Some(v) = get("block.maxTransactionBytes") {
        out.max_transaction_bytes = Some(small(v, 1, U32, "block.maxTransactionBytes")?);
    }
    if let Some(v) = get("multisig.maxKeys") {
        out.multisig_max_keys = Some(small(v, 2, 5, "multisig.maxKeys")?);
    }
    for (key, slot) in [
        ("seedbed.assets", &mut out.seedbed_assets),
        ("seedbed.timeLocks", &mut out.seedbed_time_locks),
        ("seedbed.htlc", &mut out.seedbed_htlc),
        ("seedbed.swaps", &mut out.seedbed_swaps),
    ] {
        if let Some(v) = get(key) {
            *slot = Some(switch(v, key)?);
        }
    }
    for (key, slot) in [
        ("timeLocks.maxEntries", &mut out.time_locks_max_entries),
        (
            "timeLocks.minEntryWholeUnits",
            &mut out.time_locks_min_entry_whole_units,
        ),
        ("htlc.minLockBlocks", &mut out.htlc_min_lock_blocks),
    ] {
        if let Some(v) = get(key) {
            *slot = Some(parameter(v, key)?);
        }
    }
    if let Some(v) = get("p2p.minimumVersions") {
        out.minimum_versions = Some(minimum_versions(v)?);
    }
    if let Some(v) = get("protocolVersion") {
        out.protocol_version = Some(small(v, 1, 65_535, "protocolVersion")?);
    }
    if let Some(v) = get("finality.roundsBySlot") {
        out.rounds_by_slot = Some(switch(v, "finality.roundsBySlot")?);
    }
    if let Some(v) = get("finality.fieldsFrom") {
        out.fields_from = Some(switch(v, "finality.fieldsFrom")?);
    }
    if let Some(v) = get("finality.rulesFrom") {
        out.rules_from = Some(switch(v, "finality.rulesFrom")?);
    }
    for (key, slot) in [
        (
            "finality.electionCheckRounds",
            &mut out.election_check_rounds,
        ),
        ("finality.stallAlertRounds", &mut out.stall_alert_rounds),
        ("finality.stallPauseRounds", &mut out.stall_pause_rounds),
    ] {
        if let Some(v) = get(key) {
            *slot = Some(small(v, 1, U32, key)?);
        }
    }
    check_stall_thresholds(&out, inherited)?;
    for (key, slot) in [
        ("finality.jailElectionChecks", &mut out.jail_election_checks),
        ("finality.withheldRounds", &mut out.withheld_rounds),
        ("finality.inactivityRounds", &mut out.inactivity_rounds),
    ] {
        if let Some(v) = get(key) {
            *slot = Some(small(v, 1, U32, key)?);
        }
    }
    let seats = first_seats.or(out.active_validators).unwrap_or(1);
    let recovery = (get(recovery::KEY))
        .map(|v| Recovery::from_value(v, u32::from(seats)))
        .transpose()?;
    #[cfg(feature = "migration-drill")]
    if let Some(v) = get(DRILL_MIGRATION_KEY) {
        out.drill_migration = Some(switch(v, DRILL_MIGRATION_KEY)?);
    }
    let fingerprint = fingerprint(entry, &out);
    Ok(Parsed {
        height,
        values: out,
        fingerprint,
        recovery,
    })
}

/// What [`parse_entry`] reads from one entry.
struct Parsed {
    height: u32,
    values: Values,
    fingerprint: [u8; 32],
    recovery: Option<Recovery>,
}

/// The stall alert is below the pause (`config.md`, `bad_value` otherwise), judged with the
/// entry's values when it writes either threshold: the thresholds in force at the entry, its own
/// value, else the last earlier entry's, else the default. For the first entry, the only one whose
/// thresholds the file rules accept, that is its own value or the default. `config.md` says so: each
/// threshold is the one in force at the entry, also for an entry that writes only the alert and for
/// a later entry.
fn check_stall_thresholds(entry: &Values, inherited: &Values) -> Result<(), ConfigError> {
    if entry.stall_alert_rounds.is_none() && entry.stall_pause_rounds.is_none() {
        return Ok(());
    }
    let mut in_force = inherited.clone();
    in_force.apply(entry);
    let thresholds = FinalityParameters::of(&in_force);
    if thresholds.stall_alert_rounds < thresholds.stall_pause_rounds {
        return Ok(());
    }
    Err(bad(
        "finality.stallAlertRounds",
        "below finality.stallPauseRounds",
    ))
}

/// The canonical JSON of a validated entry: only its consensus keys, every donation address as 64
/// lowercase hexadecimal digits, keys sorted bytewise at every level, no whitespace.
pub(crate) fn canonical_text(entry: &Map<String, Value>, values: &Values) -> String {
    let mut doc = entry.clone();
    for key in NETWORK_SCOPE {
        doc.shift_remove(key);
    }
    if let (Some(Value::Array(items)), Some(parsed)) =
        (doc.get_mut("donations"), values.donations.as_ref())
    {
        for (item, donation) in items.iter_mut().zip(parsed) {
            if let Some(address) = item.get_mut("address") {
                *address = Value::String(hex::encode(&donation.address));
            }
        }
    }
    let mut out = String::new();
    write_sorted(&Value::Object(doc), &mut out);
    out
}

fn write_sorted(value: &Value, out: &mut String) {
    match value {
        Value::Object(map) => {
            let mut pairs: Vec<(&String, &Value)> = map.iter().collect();
            pairs.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
            out.push('{');
            for (index, (key, item)) in pairs.into_iter().enumerate() {
                if index > 0 {
                    out.push(',');
                }
                out.push_str(&Value::String(key.clone()).to_string());
                out.push(':');
                write_sorted(item, out);
            }
            out.push('}');
        }
        Value::Array(items) => {
            out.push('[');
            for (index, item) in items.iter().enumerate() {
                if index > 0 {
                    out.push(',');
                }
                write_sorted(item, out);
            }
            out.push(']');
        }
        other => out.push_str(&other.to_string()),
    }
}

fn fingerprint(entry: &Map<String, Value>, values: &Values) -> [u8; 32] {
    tagged_hash(
        DomainTag::MilestoneEntry,
        &[canonical_text(entry, values).as_bytes()],
    )
}

/// The loader bound: `( A + ceil(L / 2) ) x minFee` fits `u128` for the values in force from an
/// entry (`config.md`, Loader bounds). `A` is the largest `addonBytes` value, with
/// `timeLockTransfer` counted `timeLocks.maxEntries` times while `seedbed.timeLocks` is on. Every
/// entry is checked, also one that names none of `minFee`, the `addonBytes` or the block limit,
/// with the values it inherits.
fn check_floor_bound(entry: &Values, inherited: &Values) -> Result<(), ConfigError> {
    let overflow = || {
        error(
            ConfigCode::AmountOverflow,
            "the fee floor does not fit u128",
        )
    };
    let mut pool = inherited.clone();
    pool.apply(entry);
    let Some(min_fee) = pool.min_fee else {
        return Ok(());
    };
    let per_entry = match (pool.seedbed_time_locks, pool.time_locks_max_entries) {
        (Some(true), Some(count)) => u128::try_from(count).unwrap_or(1).max(1),
        _ => 1,
    };
    let mut largest = 0_u128;
    for (name, value) in pool.addon_bytes.iter().flatten() {
        let times = if name == "timeLockTransfer" {
            per_entry
        } else {
            1
        };
        let counted = u128::from(*value).checked_mul(times).ok_or_else(overflow)?;
        largest = largest.max(counted);
    }
    let length = u128::from(pool.max_transaction_bytes.unwrap_or(32_768));
    largest
        .checked_add(length.div_ceil(2))
        .and_then(|units| units.checked_mul(min_fee))
        .map(|_| ())
        .ok_or_else(overflow)
}

/// The three file rules of rounds by slot (`config.md`, `finality.roundsBySlot`). They bind only a
/// file that sets the key, which no file of the previous release does, so every file valid under
/// the previous release's rules still loads.
///
/// * The switch is one way: an entry may not set `finality.roundsBySlot` to `false` after an
///   earlier entry set it to `true` (`rounds_by_slot_reverted`).
/// * In every file the round length is the first entry's `activeValidators` (1 when it sets
///   none), so no entry may set another value (`active_validators_changed`): `blocks.md` fixes it
///   from height 1, and a later value would move the seats, the producer, the resignation guard
///   and the key enactment but not the round length. This rule binds a file by height too.
/// * In a file whose rounds are by slot, no entry sets a `blockTime` other than the first entry's
///   (`block_time_changed`; when the first entry sets none, no entry sets one): a change of the
///   block time under rounds by slot is a designed activation of its own, not a milestone edit.
///   Under rounds by height a changing `blockTime` stays accepted, as before.
fn check_slot_rounds(entries: &[Entry]) -> Result<(), ConfigError> {
    let mut by_slot = false;
    for entry in entries {
        match entry.values.rounds_by_slot {
            Some(true) => by_slot = true,
            Some(false) if by_slot => {
                return Err(error(
                    ConfigCode::RoundsBySlotReverted,
                    format!("finality.roundsBySlot at height {}", entry.height),
                ));
            }
            _ => {}
        }
    }
    let seats = first_seats(entries);
    if let Some(entry) = entries
        .iter()
        .find(|entry| entry.values.active_validators.is_some_and(|n| n != seats))
    {
        return Err(error(
            ConfigCode::ActiveValidatorsChanged,
            format!("activeValidators at height {}", entry.height),
        ));
    }
    if !by_slot {
        return Ok(());
    }
    let block_time = entries.first().and_then(|entry| entry.values.block_time);
    match entries.iter().find(|entry| {
        entry
            .values
            .block_time
            .is_some_and(|t| Some(t) != block_time)
    }) {
        Some(entry) => Err(error(
            ConfigCode::BlockTimeChanged,
            format!("blockTime at height {}", entry.height),
        )),
        None => Ok(()),
    }
}

/// The three file rules of a one-way switch that needs another switch (`key`, read by `get`,
/// needing `prerequisite`), in the order of their codes: reverted, not at the start, and set
/// without the prerequisite in force at its entry.
fn check_switch(
    entries: &[Entry],
    key: &str,
    get: fn(&Values) -> Option<bool>,
    prerequisite: fn(&Values) -> Option<bool>,
    [reverted, not_at_start, without]: [ConfigCode; 3],
) -> Result<(), ConfigError> {
    let refused =
        |code: ConfigCode, entry: &Entry| error(code, format!("{key} at height {}", entry.height));
    let mut on = false;
    for entry in entries {
        match get(&entry.values) {
            Some(true) => on = true,
            Some(false) if on => return Err(refused(reverted, entry)),
            _ => {}
        }
    }
    let needed = (entries.iter()).any(|entry| prerequisite(&entry.values) == Some(true));
    let turned_on =
        (entries.iter().enumerate()).find(|(_, entry)| get(&entry.values) == Some(true));
    if let Some((index, entry)) = turned_on
        && needed
        && index > 0
    {
        return Err(refused(not_at_start, entry));
    }
    let mut in_force = false;
    for entry in entries {
        if let Some(value) = prerequisite(&entry.values) {
            in_force = value;
        }
        if get(&entry.values) == Some(true) && !in_force {
            return Err(refused(without, entry));
        }
    }
    Ok(())
}

/// The three file rules of `finality.fieldsFrom` (`config.md`), judged after the rules of rounds by
/// slot and in this order. They bind only a file that sets the key to `true`, so every file that
/// does not loads as before.
///
/// * The switch is one way: an entry may not set it to `false` after an earlier entry set it to
///   `true` (`fields_from_reverted`).
/// * In a file whose rounds are by slot (any entry sets `finality.roundsBySlot` to `true`) only the
///   first entry turns the switch on: the first entry that sets it to `true`, when it is not the
///   file's first entry, is refused (`fields_from_not_at_start`). A later entry that sets it to
///   `true` again after the first entry did is accepted.
/// * An entry that sets it to `true` needs `finality.roundsBySlot` set to `true` in force at that
///   entry, its own value or else the last earlier entry's (`fields_from_without_slot_rounds`), so
///   the lift on a chain by height cannot arise.
fn check_fields_from(entries: &[Entry]) -> Result<(), ConfigError> {
    check_switch(
        entries,
        "finality.fieldsFrom",
        |values| values.fields_from,
        |values| values.rounds_by_slot,
        [
            ConfigCode::FieldsFromReverted,
            ConfigCode::FieldsFromNotAtStart,
            ConfigCode::FieldsFromWithoutSlotRounds,
        ],
    )
}

/// The three file rules of `finality.rulesFrom` (`config.md`), judged after the rules of
/// `finality.fieldsFrom` and in this order. They bind only a file that sets the key to `true`, so
/// every file that does not loads as before.
///
/// * The switch is one way: an entry may not set it to `false` after an earlier entry set it to
///   `true` (`rules_from_reverted`).
/// * In a file whose finality fields are lifted (any entry sets `finality.fieldsFrom` to `true`)
///   only the first entry turns the switch on: the first entry that sets it to `true`, when it is
///   not the file's first entry, is refused (`rules_from_not_at_start`). A later entry that sets it
///   to `true` again after the first entry did is accepted.
/// * An entry that sets it to `true` needs `finality.fieldsFrom` set to `true` in force at that
///   entry, its own value or else the last earlier entry's (`rules_from_without_fields_from`);
///   since the lift needs rounds by slot, enforcement on a chain by height cannot arise.
fn check_rules_from(entries: &[Entry]) -> Result<(), ConfigError> {
    check_switch(
        entries,
        "finality.rulesFrom",
        |values| values.rules_from,
        |values| values.fields_from,
        [
            ConfigCode::RulesFromReverted,
            ConfigCode::RulesFromNotAtStart,
            ConfigCode::RulesFromWithoutFieldsFrom,
        ],
    )
}

/// After the switch checks, only an enforcing chain may carry the election milestone, once.
/// Later entries must keep the three settings together, isolated from other consensus changes.
/// Recovery is a separate event checked by `check_recovery`.
fn check_finality_parameters(entries: &[Entry]) -> Result<(), ConfigError> {
    let Some((first, later)) = entries.split_first() else {
        return Ok(());
    };
    let refused = |code: ConfigCode, key: &str, entry: &Entry| {
        error(code, format!("{key} at height {}", entry.height))
    };
    let enforced = first.values.rules_from == Some(true);
    let mut activated = first.values.inactivity_rounds.is_some();
    for entry in later {
        let values = &entry.values;
        let Some(key) = values.finality_parameter() else {
            continue;
        };
        let mut other = values.clone();
        other.election_check_rounds = None;
        other.jail_election_checks = None;
        other.inactivity_rounds = None;
        if activated || !values.has_election_settings() || other.sets_consensus_key() {
            return Err(refused(ConfigCode::FinalityParameterNotAtStart, key, entry));
        }
        if !enforced {
            return Err(refused(
                ConfigCode::FinalityParameterWithoutRules,
                key,
                entry,
            ));
        }
        activated = true;
    }
    if let Some(key) = first.values.finality_parameter()
        && !enforced
    {
        return Err(refused(
            ConfigCode::FinalityParameterWithoutRules,
            key,
            first,
        ));
    }
    if first.values.inactivity_rounds.is_some() && !first.values.has_election_settings() {
        return Err(bad(
            "finality.inactivityRounds",
            "expected the complete election milestone",
        ));
    }
    Ok(())
}

/// The four file rules of `finality.recovery` (`config.md`), judged after the rules of the
/// parameter keys and in this order, each over the whole file: an entry that carries a record while
/// the `finality.rulesFrom` in force at that entry (its own value, else the last earlier entry's) is
/// not `true` is refused (`recovery_without_rules`); so is the first entry when it carries one
/// (`recovery_in_first_entry`), and an entry that sets another key of consensus scope beside it
/// (`recovery_not_alone`; `protocolVersion` and `p2p.minimumVersions` are of network scope and may
/// sit beside it). Each record's `round` and `setId` must be above those of the record of every
/// earlier entry (`recovery_not_increasing`). A file without a record is judged as before.
fn check_recovery(entries: &[Entry]) -> Result<(), ConfigError> {
    let refused = |code: ConfigCode, entry: &Entry| {
        error(
            code,
            format!("{} at height {}", recovery::KEY, entry.height),
        )
    };
    let mut rules = false;
    for entry in entries {
        if let Some(value) = entry.values.rules_from {
            rules = value;
        }
        if entry.recovery.is_some() && !rules {
            return Err(refused(ConfigCode::RecoveryWithoutRules, entry));
        }
    }
    if let Some(first) = entries.first()
        && first.recovery.is_some()
    {
        return Err(refused(ConfigCode::RecoveryInFirstEntry, first));
    }
    if let Some(entry) =
        (entries.iter()).find(|entry| entry.recovery.is_some() && entry.values.sets_consensus_key())
    {
        return Err(refused(ConfigCode::RecoveryNotAlone, entry));
    }
    let mut earlier: Option<&Recovery> = None;
    for entry in entries {
        let Some(record) = &entry.recovery else {
            continue;
        };
        if let Some(before) = earlier
            && (record.round() <= before.round() || record.set_id() <= before.set_id())
        {
            return Err(refused(ConfigCode::RecoveryNotIncreasing, entry));
        }
        earlier = Some(record);
    }
    Ok(())
}

/// The file rule of the transaction rules of a network that enforces finality (`config.md`,
/// `transaction_rules_not_default`), judged after the rules of `finality.recovery`. Finality
/// proofs, the prover's stored transactions and the genesis point read a transaction under the
/// default rules (`docs/finality.md` section 15), so on a file whose first entry sets
/// `finality.rulesFrom` to `true` no later entry lists a `transaction.formats` other than the first
/// format or sets a `block.maxTransactionBytes` above 32,768: the first such entry is refused, its
/// formats key before its limit. The first entry is not judged (the candidate vectors of the asset
/// release hold a first entry with the largest limit), a lower limit is accepted, and so is a
/// file that does not enforce finality.
pub(super) fn check_transaction_rules(entries: &[Entry]) -> Result<(), ConfigError> {
    if entries.first().and_then(|entry| entry.values.rules_from) != Some(true) {
        return Ok(());
    }
    let default_bytes = u32::try_from(MAX_TRANSACTION_BYTES).unwrap_or(u32::MAX);
    for entry in entries.iter().skip(1) {
        let key = if (entry.values.transaction_formats.as_deref()).is_some_and(|f| f != [FORMAT_V1])
        {
            "transaction.formats"
        } else if entry.values.max_transaction_bytes > Some(default_bytes) {
            "block.maxTransactionBytes"
        } else {
            continue;
        };
        return Err(error(
            ConfigCode::TransactionRulesNotDefault,
            format!("{key} at height {}", entry.height),
        ));
    }
    Ok(())
}

impl Milestones {
    /// Read `milestones.json` for a network whose address prefix is `hrp`.
    ///
    /// The keys of the asset release are judged by `config.md`'s table only (their types); the
    /// release's own rules are [`Milestones::load_seedbed`]'s.
    pub fn load(text: &str, hrp: Hrp) -> Result<Milestones, ConfigError> {
        Milestones::load_checked(text, hrp, None)
    }

    /// Read `milestones.json` as the asset release reads it, for the network of `chain_id` whose
    /// address prefix is `hrp`: every check of [`Milestones::load`], and the release's rules of its
    /// milestone keys (`docs/spec/assets.md`, section 7) at the places of section 7's order, each
    /// entry's own values after `config.md`'s checks of the entry, its bound on the fee floor
    /// included, and the rules over the file after `config.md`'s
    /// ([`crate::managers::seedbed`]). A file that names no key of the release loads exactly as
    /// [`Milestones::load`] loads it.
    pub fn load_seedbed(text: &str, hrp: Hrp, chain_id: u64) -> Result<Milestones, ConfigError> {
        Milestones::load_checked(text, hrp, Some(chain_id))
    }

    /// [`Milestones::load`], with the asset release's rules when `release` names the chain id.
    fn load_checked(text: &str, hrp: Hrp, release: Option<u64>) -> Result<Milestones, ConfigError> {
        let doc: Value = serde_json::from_str(text)
            .map_err(|failure| error(ConfigCode::BadJson, failure.to_string()))?;
        let list = doc
            .as_object()
            .filter(|map| map.len() == 1)
            .and_then(|map| map.get("milestones"))
            .and_then(Value::as_array)
            .filter(|list| !list.is_empty())
            .ok_or_else(|| error(ConfigCode::BadJson, "expected {\"milestones\": [...]}"))?;
        let mut entries: Vec<Entry> = Vec::with_capacity(list.len());
        let mut inherited = Values::default();
        for raw in list {
            let seats = (entries.first()).map(|first| first_seats(std::slice::from_ref(first)));
            let parsed = parse_entry(raw, hrp, &inherited, seats)?;
            check_floor_bound(&parsed.values, &inherited)?;
            if let Some(chain_id) = release {
                seedbed::check_entry(&parsed.values, chain_id)?;
            }
            inherited.apply(&parsed.values);
            entries.push(Entry {
                height: parsed.height,
                values: parsed.values,
                fingerprint: parsed.fingerprint,
                recovery: parsed.recovery,
            });
        }
        if entries.first().map(|entry| entry.height) != Some(1) {
            return Err(bad("height", "the first entry is at height 1"));
        }
        if !entries
            .windows(2)
            .all(|pair| pair.first().map(|e| e.height) < pair.get(1).map(|e| e.height))
        {
            return Err(error(ConfigCode::NotIncreasing, "milestone heights"));
        }
        check_slot_rounds(&entries)?;
        check_fields_from(&entries)?;
        check_rules_from(&entries)?;
        check_finality_parameters(&entries)?;
        check_recovery(&entries)?;
        check_transaction_rules(&entries)?;
        if release.is_some() {
            seedbed::check_file(&entries)?;
        }
        let merged = merge(&entries);
        Ok(Milestones { entries, merged })
    }

    /// The validated entries, in file order.
    pub fn entries(&self) -> &[Entry] {
        &self.entries
    }

    /// The merged values from each entry, in height order.
    pub fn all(&self) -> &[Params] {
        &self.merged
    }

    /// The recovery records of the file, in file order (so in ascending `(round, setId)`).
    pub fn recoveries(&self) -> impl Iterator<Item = &Recovery> + '_ {
        (self.entries.iter()).filter_map(|entry| entry.recovery.as_ref())
    }

    /// Whether the finality rules are enforced for the block at `height`: on a chain whose first
    /// entry sets `finality.rulesFrom` to `true`, from the first block above the genesis block
    /// (height 2) on; on every other chain at no height. The genesis block is judged only by
    /// `genesis.md`, as for the lift of the finality fields.
    ///
    /// No lookup by effective height is needed: the loader accepts the switch turned on only in
    /// the first entry (effective at height 1) and never turned off, so the value in force at any
    /// height above the genesis block is the first entry's.
    pub fn enforces_finality_rules_at(&self, height: u32) -> bool {
        height > GENESIS_HEIGHT
            && (self.entries.first()).is_some_and(|entry| entry.values.rules_from == Some(true))
    }

    /// The genesis parameters. For blocks use [`FinalityParameters::of`] on the actual round's
    /// merged values so an election milestone is effective from its produced opener.
    pub fn finality_parameters(&self) -> FinalityParameters {
        (self.entries.first()).map_or(FinalityParameters::DEFAULT, |entry| {
            FinalityParameters::of(&entry.values)
        })
    }

    /// The seats `N` of the chain, which is also the number of slots of a round by slot and the
    /// number of blocks of a round by height: the `activeValidators` of the FIRST entry, 1 when it
    /// sets none (`require_complete` refuses that before a node starts).
    ///
    /// This is the only source of the round length. A later entry may carry `activeValidators`
    /// only with the same value (the loader refuses another, `active_validators_changed`), so the
    /// value merged at any height is this one.
    pub fn seats(&self) -> u32 {
        u32::from(first_seats(&self.entries))
    }

    /// The values in force at `height`: those of the last entry whose effective height is at or
    /// below it (the first entry for height 0).
    #[expect(
        clippy::indexing_slicing,
        reason = "load never builds an empty list, and the index is below its length"
    )]
    pub fn at(&self, height: u32) -> &Params {
        let height = u64::from(height);
        let started = self
            .merged
            .partition_point(|params| params.effective_height <= height);
        &self.merged[started.saturating_sub(1)]
    }

    /// The protocol of the hello and network status, by entry height even inside a round.
    pub fn protocol_at(&self, tip: u32) -> u16 {
        let reached = self.merged.partition_point(|p| p.height <= tip);
        self.merged
            .get(reached.saturating_sub(1))
            .and_then(|p| p.protocol_version)
            .unwrap_or(1)
    }

    /// The most recent upgrade setting both network keys after genesis.
    /// The initial entry sets the baseline for request headers.
    pub fn protocol_upgrade(&self, tip: u32) -> Option<&Params> {
        let reached = self.entries.partition_point(|e| e.height <= tip);
        self.entries
            .iter()
            .zip(&self.merged)
            .take(reached)
            .skip(1)
            .rev()
            .find(|(entry, _)| {
                entry.values.protocol_version.is_some() && entry.values.minimum_versions.is_some()
            })
            .map(|(_, params)| params)
    }

    /// A floor set alongside a protocol step moves with that step. A standalone floor
    /// keeps the round timing of `active`. Use this result only for the software gate.
    pub fn floor_at<'a>(&'a self, tip: u32, active: &'a Params) -> &'a Params {
        self.protocol_upgrade(tip)
            .filter(|p| p.height > active.height)
            .unwrap_or(active)
    }

    /// The first key a node needs at height 1 that no entry sets there, as `missing_key`.
    ///
    /// The loader itself accepts any entry that is valid (a fingerprint example holds one seat and
    /// no fees); a node that starts needs every consensus value, so it asks this before it starts.
    pub fn require_complete(&self) -> Result<(), ConfigError> {
        let first = self.merged.first().map(|params| &params.values);
        match first.map_or(Some("block.headerVersions"), Values::first_unset_required) {
            Some(key) => Err(error(ConfigCode::MissingKey, key)),
            None => Ok(()),
        }
    }
}

/// The `activeValidators` of the first entry, 1 when it sets none: the round length of the chain
/// ([`Milestones::seats`]).
fn first_seats(entries: &[Entry]) -> u8 {
    entries
        .first()
        .and_then(|entry| entry.values.active_validators)
        .unwrap_or(1)
}

/// The merged values from each entry, with the effective heights of the round rule: an entry takes
/// effect at the first block at or after its height that opens a round (a height `h` with `h = 1`
/// or `(h - 1) mod activeValidators = 0`, `activeValidators` as the first entry sets it, 1 when it
/// sets none).
fn merge(entries: &[Entry]) -> Vec<Params> {
    let seats = u64::from(first_seats(entries));
    let mut values = Values::default();
    let mut out = Vec::with_capacity(entries.len());
    for entry in entries {
        values.apply(&entry.values);
        let height = u64::from(entry.height);
        let effective_height = (height - 1).div_ceil(seats) * seats + 1;
        out.push(Params {
            height: entry.height,
            effective_height,
            time_locks: values.derive_time_lock_params(),
            values: values.clone(),
            // An entry that shares its effective height with the one before it is the one `at`
            // answers for; the migration still starts there if either of the two set the key.
            #[cfg(feature = "migration-drill")]
            starts_drill_migration: entry.values.drill_migration == Some(true)
                || out.last().is_some_and(|previous: &Params| {
                    previous.effective_height == effective_height && previous.starts_drill_migration
                }),
            #[cfg(feature = "migration-drill")]
            drill_since: if entry.values.drill_migration == Some(true) {
                Some(entry.height)
            } else {
                out.last()
                    .and_then(|previous: &Params| previous.drill_since)
            },
        });
    }
    out
}
