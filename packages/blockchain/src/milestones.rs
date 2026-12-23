//! The applied milestone entries: once the tip reaches an entry's height, the entry is applied,
//! and a start refuses a configuration in which an applied entry changed.
//!
//! An entry's digest is its fingerprint (`config.md`): the tagged hash of the entry as the file
//! states it, over the keys of consensus scope. The commit records an entry's digest when the tip
//! first reaches its height, and a revert below the height deletes it. At start, a stored entry
//! whose digest differs or whose entry is gone, or an entry at or below the tip with no stored
//! digest, refuses the start.

use heartwood_crypto::Milestones;
use heartwood_crypto::validation::names::{NameRules, RulesError};
use heartwood_database::MilestoneEntryRow;
use thiserror::Error;

use crate::errors::StartError;

/// Why the applied first entry of a store that holds blocks refuses a configuration.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum FirstEntry {
    /// The store's entry at height 1 is not the configured one.
    #[error("the milestone entry at height 1 differs from the one this chain applied")]
    Changed,
    /// The store holds blocks and no entry at height 1: it cannot show what they were applied
    /// under.
    #[error(
        "the store holds blocks and no applied milestone entry at height 1: delete the database and let the node sync again"
    )]
    Missing,
}

/// The check of the first entry, for a store that holds blocks, at the start and before an
/// operator's rollback: the `stored` entry at height 1 must be there and be in `configured` with
/// the same digest. The first entry carries the enforcement key and the chain's base values, and
/// the genesis block writes it, so a store that holds blocks holds it whatever the chain enforces.
/// The check reads nothing from the configuration but the entries' digests.
pub fn first_entry(
    stored: &[MilestoneEntryRow],
    configured: &[MilestoneEntryRow],
) -> Result<(), FirstEntry> {
    match stored.iter().find(|entry| entry.height == 1) {
        Some(entry) if configured.contains(entry) => Ok(()),
        Some(_) => Err(FirstEntry::Changed),
        None => Err(FirstEntry::Missing),
    }
}

/// The height and digest of every entry of `milestones`, in file order.
pub fn entry_rows(milestones: &Milestones) -> Vec<MilestoneEntryRow> {
    milestones
        .entries()
        .iter()
        .map(|entry| MilestoneEntryRow {
            height: entry.height,
            digest: entry.fingerprint,
        })
        .collect()
}

/// The check at start: every `stored` entry must be in `configured` with the same digest, and
/// every configured entry at or below `tip` must be stored. Answers the lowest height at which the
/// check fails, if any.
pub fn first_changed(
    stored: &[MilestoneEntryRow],
    configured: &[MilestoneEntryRow],
    tip: u32,
) -> Option<u32> {
    let changed = stored.iter().filter(|entry| !configured.contains(entry));
    let is_stored = |height: u32| stored.iter().any(|entry| entry.height == height);
    let missing = configured
        .iter()
        .filter(|entry| entry.height <= tip && !is_stored(entry.height));
    changed.chain(missing).map(|entry| entry.height).min()
}

/// Resolve the single election entry on the branch held by this read. The
/// parent of H and the next N blocks suffice: a round has at most N blocks.
/// An unreached entry or a tip still in the parent's round has no opener.
pub(crate) fn election_opener(
    milestones: &Milestones,
    read: &dyn heartwood_database::ChainRead,
) -> Result<Option<u32>, heartwood_database::DatabaseError> {
    let Some(entry) = milestones
        .all()
        .iter()
        .find(|p| p.inactivity_rounds.is_some())
    else {
        return Ok(None);
    };
    if entry.height() == 1 {
        return Ok(Some(1));
    }
    let start = entry.height().saturating_sub(1);
    let n = milestones.seats();
    let end = read.tip_height()?.unwrap_or(0).min(start.saturating_add(n));
    if end <= start {
        return Ok(None);
    }
    let rows = read.block_rows(start, end, n.saturating_add(1))?;
    let mut parent = None;
    let mut expected = start;
    let mut last = None;
    for row in rows {
        let round = crate::chain_state::round_of_timestamp(milestones, row.timestamp);
        if row.height != expected || round.is_none() || round < parent {
            return Err(heartwood_database::DatabaseError::CorruptRow {
                table: "blocks",
                detail: "missing or invalid block at the election boundary".into(),
            });
        }
        if parent.is_some() && parent != round {
            return Ok(Some(row.height));
        }
        parent = round;
        last = Some(row.height);
        expected = expected.saturating_add(1);
    }
    if last != Some(end) || start.checked_add(n) == Some(end) {
        return Err(heartwood_database::DatabaseError::CorruptRow {
            table: "blocks",
            detail: "incomplete election boundary".into(),
        });
    }
    Ok(None)
}

/// A reader of penalty rows and undo records uses the same opening height as a proof.
pub(crate) fn store_forms(
    milestones: &Milestones,
    read: &dyn heartwood_database::ChainRead,
) -> Result<heartwood_state::persist::StoreForms, crate::errors::StoreError> {
    let mut forms = heartwood_state::persist::StoreForms::of(milestones)?;
    if let Some(height) = election_opener(milestones, read)? {
        let params = crate::chain_state::params_of_round(milestones, height);
        forms.election = Some((
            height,
            heartwood_state::finality::penalties::penalty_params(params),
        ));
    }
    Ok(forms)
}

/// The start's check of the name lists: every list version a milestone entry names loads from
/// this build. A list that does not load would stop the node at the first name registration a
/// block brings, so the start refuses it, before the store is opened: a list that is not well
/// formed is a damaged build ([`StartError::DamagedBuild`]), a version the release does not have
/// is [`StartError::UnknownNameList`].
pub(crate) fn check_name_lists(milestones: &Milestones) -> Result<(), StartError> {
    for entry in milestones.entries() {
        let Some(version) = entry.values.names_list_version else {
            continue;
        };
        let height = entry.height;
        match NameRules::for_version(u32::from(version)) {
            Ok(_) => {}
            Err(RulesError::MalformedList(_)) => {
                return Err(StartError::DamagedBuild { version, height });
            }
            Err(RulesError::UnknownVersion(_)) => {
                return Err(StartError::UnknownNameList { version, height });
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(height: u32, byte: u8) -> MilestoneEntryRow {
        MilestoneEntryRow {
            height,
            digest: [byte; 32],
        }
    }

    /// The first entry on a store that holds blocks: the configured one passes whatever else
    /// the store and the file hold, another digest is a changed entry, and a store without an
    /// entry at height 1 (an empty list, or later entries only) is a missing one.
    #[test]
    fn the_first_entry_is_there_and_is_the_configured_one() {
        let configured = [row(1, 1), row(100, 2)];
        assert_eq!(first_entry(&[row(1, 1)], &configured), Ok(()));
        assert_eq!(first_entry(&[row(1, 1), row(100, 9)], &configured), Ok(()));
        assert_eq!(
            first_entry(&[row(1, 9)], &configured),
            Err(FirstEntry::Changed)
        );
        assert_eq!(
            first_entry(&[row(1, 2)], &configured),
            Err(FirstEntry::Changed)
        );
        assert_eq!(first_entry(&[], &configured), Err(FirstEntry::Missing));
        assert_eq!(
            first_entry(&[row(100, 2)], &configured),
            Err(FirstEntry::Missing)
        );
        assert_eq!(first_entry(&[], &[]), Err(FirstEntry::Missing));
        let missing = FirstEntry::Missing.to_string();
        assert!(missing.contains("height 1") && missing.contains("delete the database"));
        assert!(FirstEntry::Changed.to_string().contains("height 1"));
    }

    #[test]
    fn a_changed_or_missing_entry_at_or_below_the_tip_is_named() {
        let configured = [row(1, 1), row(100, 2)];
        assert_eq!(first_changed(&[row(1, 1)], &configured, 50), None);
        assert_eq!(
            first_changed(&[row(1, 1), row(100, 2)], &configured, 150),
            None
        );
        // The tip passed 100 but its entry was never recorded.
        assert_eq!(first_changed(&[row(1, 1)], &configured, 150), Some(100));
        // An applied entry whose digest changed in the configuration.
        assert_eq!(first_changed(&[row(1, 9)], &configured, 50), Some(1));
        // A stored entry the configuration no longer has.
        assert_eq!(
            first_changed(&[row(1, 1), row(70, 3)], &configured, 80),
            Some(70)
        );
        // The lowest height is the one named.
        assert_eq!(
            first_changed(&[row(1, 9), row(100, 9)], &configured, 150),
            Some(1)
        );
    }

    /// Every entry that names a list version is checked, with its own height; entries that name
    /// none are passed over. The shipped list of version 1 loads.
    #[test]
    fn every_named_list_version_must_load() {
        let load = |text: &str| Milestones::load(text, heartwood_crypto::Hrp::Tice).unwrap();
        let none = load(r#"{"milestones": [{"height": 1, "activeValidators": 1}]}"#);
        assert_eq!(check_name_lists(&none), Ok(()));
        let one = load(r#"{"milestones": [{"height": 1, "names.listVersion": 1}]}"#);
        assert_eq!(check_name_lists(&one), Ok(()));
        let later = load(
            r#"{"milestones": [{"height": 1, "names.listVersion": 1},
            {"height": 40, "validator.revokeDelay": 5}, {"height": 90, "names.listVersion": 3}]}"#,
        );
        assert_eq!(
            check_name_lists(&later),
            Err(StartError::UnknownNameList {
                version: 3,
                height: 90
            })
        );
    }
}
