//! The milestone keys of the asset release (`docs/spec/assets.md`, section 7): the loader rules
//! of the four `seedbed.*` switches and the three parameters, and their values in force.
//!
//! `config.md` judges the type of every key of the release; this module adds the release's own
//! rules, which [`crate::Milestones::load_seedbed`] applies in the order of section 7:
//!
//! - (a) for each entry, after `config.md`'s checks of the entry (its bound on the fee floor, rule
//!   8, included: the bound is made where `config.md` makes it, entry by entry),
//!   [`check_entry`]: rule 1 (a switch is never `false`) for each switch the entry names, then the
//!   ranges of rules 6 and 5;
//! - (c) after `config.md`'s rules over the file, [`check_file`], entry by entry on the effective
//!   values: rule 4 (a parameter only where its feature is in force) for each parameter the entry
//!   names, then for each feature the entry turns on, rule 2 (its dependencies; hash locks also
//!   need `finality.rulesFrom` in force) and rule 3 (its required keys).
//!
//! A feature absent from every entry is off: an operation of the feature is refused at every
//! height until a milestone turns it on.

use crate::assets::fields::{DECIMALS_MAX, Decimals};
use crate::errors::{ConfigCode, ConfigError};
use crate::managers::config::{Entry, Values};

/// The chain ids of the networks whose profile holds `htlc.minLockBlocks` at 900 or more: mainnet
/// (7,668) and the public test network (17,668).
pub const PUBLIC_CHAIN_IDS: [u64; 2] = [7_668, 17_668];

/// The least `htlc.minLockBlocks` on the public networks.
pub const PUBLIC_MIN_LOCK_BLOCKS: u32 = 900;

/// The most entries a time-locked transfer may hold, the top of `timeLocks.maxEntries`.
pub const MAX_ENTRIES_LIMIT: u16 = 256;

const SWITCHES: [&str; 4] = [
    "seedbed.assets",
    "seedbed.timeLocks",
    "seedbed.htlc",
    "seedbed.swaps",
];

const PARAMETERS: [&str; 3] = [
    "timeLocks.maxEntries",
    "timeLocks.minEntryWholeUnits",
    "htlc.minLockBlocks",
];

/// The switch each parameter belongs to, in the order of [`PARAMETERS`].
const PARAMETER_FEATURE: [&str; 3] = ["seedbed.timeLocks", "seedbed.timeLocks", "seedbed.htlc"];

/// The switches a switch needs in force (rule 2), in the order of [`SWITCHES`]: hash locks also
/// need enforced finality (`finality.rulesFrom`), since a claim and a refund read the enforced
/// finalized height (`assets.md` section 10).
const NEEDS: [&[&str]; 4] = [
    &[],
    &["seedbed.assets"],
    &["seedbed.timeLocks", "finality.rulesFrom"],
    &["seedbed.assets"],
];

/// The keys a switch needs in force where it turns on (rule 3), in the order of [`SWITCHES`]: the
/// parameters by their key, the surcharges by their name in `dynamicFees.addonBytes`.
const REQUIRES: [&[&str]; 4] = [
    &[
        "assetCreate",
        "assetMetadataUpdate",
        "authorityPropose",
        "authorityAccept",
        "authorityCancel",
        "authorityRenounce",
        "assetExit",
    ],
    &[
        "timeLocks.maxEntries",
        "timeLocks.minEntryWholeUnits",
        "timeLockTransfer",
        "timeLockClaim",
    ],
    &["htlc.minLockBlocks", "htlcLock", "htlcClaim", "htlcRefund"],
    &["swap"],
];

/// The four switches of the asset release in force at a height; a switch no entry sets is off.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SeedbedFeatures {
    /// `seedbed.assets`: native assets, their authority and the exit.
    pub assets: bool,
    /// `seedbed.timeLocks`: time-locked transfers and their claims.
    pub time_locks: bool,
    /// `seedbed.htlc`: hash time-locked transfers.
    pub htlc: bool,
    /// `seedbed.swaps`: the atomic swap.
    pub swaps: bool,
}

impl SeedbedFeatures {
    /// Whether any feature of the asset release is on.
    pub const fn any(self) -> bool {
        self.assets || self.time_locks || self.htlc || self.swaps
    }
}

/// The time-lock parameters in force: the most entries of a transfer and the least amount of an
/// entry for every number of decimals, computed once when the milestones are loaded
/// ([`crate::Params::time_lock_params`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TimeLockParams {
    max_entries: u16,
    min_entry_whole_units: u64,
    min_entry_base_units: [u128; DECIMALS_MAX as usize + 1],
}

impl TimeLockParams {
    /// `timeLocks.maxEntries`, 1 to 256.
    pub fn max_entries(&self) -> u16 {
        self.max_entries
    }

    /// `timeLocks.minEntryWholeUnits`, 1 to 2^64 - 1.
    pub fn min_entry_whole_units(&self) -> u64 {
        self.min_entry_whole_units
    }

    /// The least amount of a time-locked entry of an asset with `decimals`, in base units:
    /// `minEntryWholeUnits x 10^decimals`.
    pub fn min_entry_base_units(&self, decimals: Decimals) -> u128 {
        let table = &self.min_entry_base_units;
        (table.get(usize::from(decimals.get()))).map_or(u128::MAX, |minimum| *minimum)
    }
}

/// The hash time-lock parameters in force.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HtlcParams {
    /// `htlc.minLockBlocks`, 1 to 2^32 - 1 (at least 900 on the public networks).
    pub min_lock_blocks: u32,
}

/// `minEntryWholeUnits x 10^decimals`. It always fits `u128`: at most (2^64 - 1) x 10^18.
pub const fn entry_minimum(min_entry_whole_units: u64, decimals: Decimals) -> u128 {
    // 10^18 < 2^60 and the units are below 2^64, so the product is below 2^124.
    (min_entry_whole_units as u128) * 10_u128.pow(decimals.get() as u32)
}

impl Values {
    /// The four switches of the asset release as these values hold them (off when unset).
    pub fn seedbed_features(&self) -> SeedbedFeatures {
        let on = |switch: Option<bool>| switch == Some(true);
        SeedbedFeatures {
            assets: on(self.seedbed_assets),
            time_locks: on(self.seedbed_time_locks),
            htlc: on(self.seedbed_htlc),
            swaps: on(self.seedbed_swaps),
        }
    }

    /// The time-lock parameters, when both are set within their ranges (the release's loader
    /// refuses a file in which `seedbed.timeLocks` is on without them). The merge computes them
    /// once per entry; [`crate::Params::time_lock_params`] reads the result.
    pub(crate) fn derive_time_lock_params(&self) -> Option<TimeLockParams> {
        let max_entries = u16::try_from(self.time_locks_max_entries?).ok()?;
        let whole_units = u64::try_from(self.time_locks_min_entry_whole_units?).ok()?;
        if !(1..=MAX_ENTRIES_LIMIT).contains(&max_entries) || whole_units == 0 {
            return None;
        }
        let mut min_entry_base_units = [0; DECIMALS_MAX as usize + 1];
        for (decimals, slot) in (0..=DECIMALS_MAX).zip(min_entry_base_units.iter_mut()) {
            *slot = entry_minimum(whole_units, Decimals::new(decimals).ok()?);
        }
        Some(TimeLockParams {
            max_entries,
            min_entry_whole_units: whole_units,
            min_entry_base_units,
        })
    }

    /// The hash time-lock parameters, when `htlc.minLockBlocks` is set within its range.
    pub fn htlc_params(&self) -> Option<HtlcParams> {
        let min_lock_blocks = u32::try_from(self.htlc_min_lock_blocks?).ok()?;
        (min_lock_blocks >= 1).then_some(HtlcParams { min_lock_blocks })
    }

    fn switch(&self, key: &str) -> Option<bool> {
        match key {
            "seedbed.assets" => self.seedbed_assets,
            "seedbed.timeLocks" => self.seedbed_time_locks,
            "seedbed.htlc" => self.seedbed_htlc,
            "seedbed.swaps" => self.seedbed_swaps,
            "finality.rulesFrom" => self.rules_from,
            _ => None,
        }
    }

    fn parameter(&self, key: &str) -> Option<i128> {
        match key {
            "timeLocks.maxEntries" => self.time_locks_max_entries,
            "timeLocks.minEntryWholeUnits" => self.time_locks_min_entry_whole_units,
            "htlc.minLockBlocks" => self.htlc_min_lock_blocks,
            _ => None,
        }
    }

    /// Whether a key a switch requires is in force: a parameter by its key, a surcharge by its
    /// name in `dynamicFees.addonBytes`.
    fn holds(&self, key: &str) -> bool {
        if PARAMETERS.contains(&key) {
            return self.parameter(key).is_some();
        }
        (self.addon_bytes.as_ref()).is_some_and(|names| names.contains_key(key))
    }
}

fn refused(code: ConfigCode, detail: impl Into<String>) -> ConfigError {
    ConfigError::new(code, detail)
}

/// The release's rules of one entry's own values (section 7 (a)): rule 1 for each switch the entry
/// names (`feature_switched_off`), in the order `assets`, `timeLocks`, `htlc`, `swaps`; then the
/// ranges of `timeLocks.maxEntries` (`max_entries_out_of_range`), `timeLocks.minEntryWholeUnits`
/// (`min_entry_out_of_range`) and `htlc.minLockBlocks` (above 2^32 - 1 `bad_value`, below 1, or
/// below 900 on a network of [`PUBLIC_CHAIN_IDS`], `min_lock_blocks_too_low`).
pub fn check_entry(values: &Values, chain_id: u64) -> Result<(), ConfigError> {
    if let Some(key) = SWITCHES
        .iter()
        .find(|key| values.switch(key) == Some(false))
    {
        return Err(refused(ConfigCode::FeatureSwitchedOff, *key));
    }
    if let Some(count) = values.time_locks_max_entries
        && !(1..=i128::from(MAX_ENTRIES_LIMIT)).contains(&count)
    {
        return Err(refused(
            ConfigCode::MaxEntriesOutOfRange,
            "timeLocks.maxEntries",
        ));
    }
    if let Some(units) = values.time_locks_min_entry_whole_units
        && !(1..=i128::from(u64::MAX)).contains(&units)
    {
        return Err(refused(
            ConfigCode::MinEntryOutOfRange,
            "timeLocks.minEntryWholeUnits",
        ));
    }
    if let Some(blocks) = values.htlc_min_lock_blocks {
        if blocks > i128::from(u32::MAX) {
            return Err(refused(
                ConfigCode::BadValue,
                "htlc.minLockBlocks: an integer up to 2^32 - 1",
            ));
        }
        let floor = if PUBLIC_CHAIN_IDS.contains(&chain_id) {
            i128::from(PUBLIC_MIN_LOCK_BLOCKS)
        } else {
            1
        };
        if blocks < floor {
            return Err(refused(
                ConfigCode::MinLockBlocksTooLow,
                format!("htlc.minLockBlocks below {floor}"),
            ));
        }
    }
    Ok(())
}

/// The release's rules over the file (section 7 (c)), entry by entry in file order on the values
/// in force at the entry: rule 4 for each parameter the entry names (`key_before_feature`), then,
/// for each switch the entry turns on in the order `assets`, `timeLocks`, `htlc`, `swaps`, rule 2
/// (`feature_dependency`, naming the first switch it lacks: for `seedbed.htlc`, `seedbed.timeLocks`
/// and then `finality.rulesFrom`) and rule 3 (`feature_missing_key`, naming the first missing key).
/// It runs after `config.md`'s rules over the file, those of `finality.rulesFrom` included.
pub fn check_file(entries: &[Entry]) -> Result<(), ConfigError> {
    let mut in_force = Values::default();
    for entry in entries {
        let before = SWITCHES.map(|switch| in_force.switch(switch) == Some(true));
        in_force.apply(&entry.values);
        for (key, feature) in PARAMETERS.iter().zip(PARAMETER_FEATURE) {
            if entry.values.parameter(key).is_some() && in_force.switch(feature) != Some(true) {
                return Err(refused(ConfigCode::KeyBeforeFeature, *key));
            }
        }
        for (((switch, needs), requires), was_on) in
            SWITCHES.iter().zip(NEEDS).zip(REQUIRES).zip(before)
        {
            let turned_on = in_force.switch(switch) == Some(true) && !was_on;
            if !turned_on {
                continue;
            }
            if let Some(need) = needs
                .iter()
                .find(|need| in_force.switch(need) != Some(true))
            {
                return Err(refused(
                    ConfigCode::FeatureDependency,
                    format!("{switch} needs {need}"),
                ));
            }
            if let Some(key) = requires.iter().find(|key| !in_force.holds(key)) {
                return Err(refused(
                    ConfigCode::FeatureMissingKey,
                    format!("{switch} needs {key}"),
                ));
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests;
