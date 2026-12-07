//! Errors of the network description, the milestones and the reward rule.

use thiserror::Error;

/// The stable refusal code of a configuration file (`docs/spec/config.md`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ConfigCode {
    /// The text is not JSON, or its top level has the wrong shape.
    BadJson,
    /// A key the file does not know.
    UnknownKey,
    /// A required key is missing.
    MissingKey,
    /// A key under a name of an earlier generation of the software.
    RenamedKey,
    /// A value of the wrong type, out of range or of the wrong shape.
    BadValue,
    /// A version list names a version this release has no layout for.
    UnknownVersion,
    /// A list that must be strictly increasing is not.
    NotIncreasing,
    /// An entry sets `finality.roundsBySlot` to `false` after an earlier entry set it to `true`:
    /// the switch to rounds by slot is one way.
    RoundsBySlotReverted,
    /// An entry sets an `activeValidators` that differs from the first entry's in a file whose
    /// rounds are by slot: the round length of a chain by slot is the first entry's.
    ActiveValidatorsChanged,
    /// An entry sets a `blockTime` that differs from the first entry's in a file whose rounds are
    /// by slot: the block time of a chain by slot is the first entry's.
    BlockTimeChanged,
    /// An entry sets `finality.fieldsFrom` to `false` after an earlier entry set it to `true`: the
    /// lift of the header's finality fields is one way.
    FieldsFromReverted,
    /// An entry other than the first turns `finality.fieldsFrom` on in a file whose rounds are by
    /// slot: on a chain by slot the lift is set by the first entry only.
    FieldsFromNotAtStart,
    /// An entry sets `finality.fieldsFrom` to `true` while `finality.roundsBySlot` in force at that
    /// entry is not `true`: the lift is defined only on a chain by slot.
    FieldsFromWithoutSlotRounds,
    /// An entry sets `finality.rulesFrom` to `false` after an earlier entry set it to `true`: the
    /// enforcement of finality is one way.
    RulesFromReverted,
    /// An entry other than the first turns `finality.rulesFrom` on in a file whose finality fields
    /// are lifted: enforcement is set by the first entry only.
    RulesFromNotAtStart,
    /// An entry sets `finality.rulesFrom` to `true` while `finality.fieldsFrom` in force at that
    /// entry is not `true`: enforcement needs the lifted finality fields.
    RulesFromWithoutFieldsFrom,
    /// An entry other than the first sets one of the five parameter keys of enforced finality
    /// (`finality.electionCheckRounds`, `finality.stallAlertRounds`, `finality.stallPauseRounds`,
    /// `finality.jailElectionChecks`, `finality.withheldRounds`): they are set by the first entry
    /// only, one value for the chain's life.
    FinalityParameterNotAtStart,
    /// The first entry sets one of the five parameter keys of enforced finality without setting
    /// `finality.rulesFrom` to `true`.
    FinalityParameterWithoutRules,
    /// An entry carries a recovery record (`finality.recovery`) while `finality.rulesFrom` in force
    /// at that entry is not `true`: a recovery needs enforced finality.
    RecoveryWithoutRules,
    /// The first entry carries a recovery record: a record belongs to a later release's entry.
    RecoveryInFirstEntry,
    /// An entry carries a recovery record beside another key of consensus scope.
    RecoveryNotAlone,
    /// A recovery record's `round` or `setId` is not above those of every earlier entry's record.
    RecoveryNotIncreasing,
    /// An entry of a file that enforces finality lists a transaction format other than the first
    /// (`transaction.formats`) or a transaction limit above 32,768 (`block.maxTransactionBytes`):
    /// finality proofs read transactions under the default rules.
    TransactionRulesNotDefault,
    /// An entry sets a `seedbed.*` switch to `false`: a feature of the asset release is only ever
    /// turned on (`docs/spec/assets.md`, section 7, rule 1).
    FeatureSwitchedOff,
    /// A `seedbed.*` switch turns on while a switch it needs is not on (rule 2).
    FeatureDependency,
    /// A `seedbed.*` switch turns on while a key it requires is not in force (rule 3).
    FeatureMissingKey,
    /// A parameter of a feature of the asset release is set where the feature is not on (rule 4).
    KeyBeforeFeature,
    /// `htlc.minLockBlocks` below 1, or below 900 on a public network (rule 5).
    MinLockBlocksTooLow,
    /// `timeLocks.maxEntries` outside 1 to 256 (rule 6).
    MaxEntriesOutOfRange,
    /// `timeLocks.minEntryWholeUnits` outside 1 to 2^64 - 1 (rule 6).
    MinEntryOutOfRange,
    /// The donation list is not in ascending address order.
    DonationsUnsorted,
    /// An address appears twice in the donation list.
    DonationsDuplicate,
    /// The donation shares add up to more than 10,000 basis points.
    DonationsTotal,
    /// The donation list has more than 255 entries.
    DonationsTooMany,
    /// An amount string breaks the digit rules.
    BadAmountText,
    /// An amount is above `2^128 - 1`, or a bound computed from the values overflows.
    AmountOverflow,
    /// Address text with both letter cases.
    MixedCase,
    /// Address text that is not Bech32m text of an address prefix.
    BadFormat,
    /// Address text with a wrong checksum.
    BadChecksum,
    /// Address text with the prefix of another network.
    WrongNetwork,
    /// Address text with the wrong number of symbols.
    BadLength,
    /// Address text whose padding bits are not zero.
    BadPadding,
}

impl ConfigCode {
    /// The code as the specification writes it.
    pub const fn as_str(self) -> &'static str {
        match self {
            ConfigCode::BadJson => "bad_json",
            ConfigCode::UnknownKey => "unknown_key",
            ConfigCode::MissingKey => "missing_key",
            ConfigCode::RenamedKey => "renamed_key",
            ConfigCode::BadValue => "bad_value",
            ConfigCode::UnknownVersion => "unknown_version",
            ConfigCode::NotIncreasing => "not_increasing",
            ConfigCode::RoundsBySlotReverted => "rounds_by_slot_reverted",
            ConfigCode::ActiveValidatorsChanged => "active_validators_changed",
            ConfigCode::BlockTimeChanged => "block_time_changed",
            ConfigCode::FieldsFromReverted => "fields_from_reverted",
            ConfigCode::FieldsFromNotAtStart => "fields_from_not_at_start",
            ConfigCode::FieldsFromWithoutSlotRounds => "fields_from_without_slot_rounds",
            ConfigCode::RulesFromReverted => "rules_from_reverted",
            ConfigCode::RulesFromNotAtStart => "rules_from_not_at_start",
            ConfigCode::RulesFromWithoutFieldsFrom => "rules_from_without_fields_from",
            ConfigCode::FinalityParameterNotAtStart => "finality_parameter_not_at_start",
            ConfigCode::FinalityParameterWithoutRules => "finality_parameter_without_rules",
            ConfigCode::RecoveryWithoutRules => "recovery_without_rules",
            ConfigCode::RecoveryInFirstEntry => "recovery_in_first_entry",
            ConfigCode::RecoveryNotAlone => "recovery_not_alone",
            ConfigCode::RecoveryNotIncreasing => "recovery_not_increasing",
            ConfigCode::TransactionRulesNotDefault => "transaction_rules_not_default",
            ConfigCode::FeatureSwitchedOff => "feature_switched_off",
            ConfigCode::FeatureDependency => "feature_dependency",
            ConfigCode::FeatureMissingKey => "feature_missing_key",
            ConfigCode::KeyBeforeFeature => "key_before_feature",
            ConfigCode::MinLockBlocksTooLow => "min_lock_blocks_too_low",
            ConfigCode::MaxEntriesOutOfRange => "max_entries_out_of_range",
            ConfigCode::MinEntryOutOfRange => "min_entry_out_of_range",
            ConfigCode::DonationsUnsorted => "donations_unsorted",
            ConfigCode::DonationsDuplicate => "donations_duplicate",
            ConfigCode::DonationsTotal => "donations_total",
            ConfigCode::DonationsTooMany => "donations_too_many",
            ConfigCode::BadAmountText => "bad_amount_text",
            ConfigCode::AmountOverflow => "amount_overflow",
            ConfigCode::MixedCase => "mixed_case",
            ConfigCode::BadFormat => "bad_format",
            ConfigCode::BadChecksum => "bad_checksum",
            ConfigCode::WrongNetwork => "wrong_network",
            ConfigCode::BadLength => "bad_length",
            ConfigCode::BadPadding => "bad_padding",
        }
    }
}

/// The network description or the milestones were refused at load.
///
/// A node refuses to start on any of these. The message names the code and the key (and, for an
/// old name, the name to use instead).
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("{}{}{detail}", code.as_str(), if detail.is_empty() { "" } else { ": " })]
pub struct ConfigError {
    /// The stable code.
    pub code: ConfigCode,
    /// What is wrong, with the key; may be empty.
    pub detail: String,
}

impl ConfigError {
    /// A refusal with `code` and `detail`.
    pub fn new(code: ConfigCode, detail: impl Into<String>) -> ConfigError {
        ConfigError {
            code,
            detail: detail.into(),
        }
    }

    /// The code as the specification writes it.
    pub fn code(&self) -> &'static str {
        self.code.as_str()
    }
}

/// A `bad_value` refusal of `key` with `detail`.
pub(crate) fn bad(key: &str, detail: &str) -> ConfigError {
    ConfigError::new(ConfigCode::BadValue, format!("{key}: {detail}"))
}
