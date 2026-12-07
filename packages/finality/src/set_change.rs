//! The finality-gated set change on plain values (docs/finality.md section 11) and the jail end of
//! section 9.3.
//!
//! The functions here decide; they keep no state. The node's state keeps the set sequence and the
//! pending change and calls them at a round start in the order of section 11: the effect that is
//! due ([`takes_effect`], [`apply_effect`], [`next_sequence`]) and then the election check
//! ([`election_check`]). The caller excludes the round the genesis block opens: the check itself
//! answers for any round number.

use std::collections::BTreeSet;

use heartwood_primitives::Address;

use crate::Params;

/// A change recorded by the opening block of a check round (the election block) and not yet in
/// effect.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Pending {
    /// `E`: the height of the election block.
    pub election_height: u32,
    /// The seated validator that leaves.
    pub leaving: Address,
    /// The validator that enters.
    pub entering: Address,
}

/// What an election check found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CheckOutcome {
    /// No check ran: the round is not a check round, or a change is pending.
    NotChecked,
    /// One seat changes: the election block records `(E, leaving, entering)`.
    Recorded {
        /// The seated validator that leaves.
        leaving: Address,
        /// The validator that enters.
        entering: Address,
    },
    /// A seated validator is jailed and no eligible validator can enter: nothing is recorded and
    /// the jailed validators keep their seats. Every jailed seated validator, the lowest-ranked of
    /// them in the ranking of every registered validator first.
    KeptJailed {
        /// The jailed seated validators that keep their seats.
        jailed: Vec<Address>,
    },
    /// A seated validator is not eligible for another reason (resigned) and no eligible validator
    /// can enter: nothing is recorded.
    NoEntrant,
    /// Nothing differs: nothing is recorded.
    Unchanged,
}

impl CheckOutcome {
    /// The change to record, when the check found one: `(leaving, entering)`.
    pub fn change(&self) -> Option<(Address, Address)> {
        match self {
            CheckOutcome::Recorded { leaving, entering } => Some((*leaving, *entering)),
            _ => None,
        }
    }

    /// The jailed seated validators the check kept for lack of an entrant, the lowest-ranked
    /// first; none for any other outcome.
    pub fn kept_jailed(&self) -> &[Address] {
        match self {
            CheckOutcome::KeptJailed { jailed } => jailed,
            _ => &[],
        }
    }
}

/// Why a set-change operation was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum SetChangeError {
    /// A round number or the set sequence would leave the u32 range (section 3.4).
    #[error("a round number or the set sequence would leave the u32 range")]
    Overflow,
    /// The cadence of the election check is 0 (the loader refuses it).
    #[error("the election check cadence is 0")]
    Cadence,
    /// The leaving validator of a change is not seated, or the entering one already is.
    #[error("the change does not apply to the seated set")]
    BadChange,
}

/// Whether an election check is due in round `round`: its number is a multiple of
/// `election_check_rounds`. A cadence of 0 has no check round.
///
/// This is the bare arithmetic. The caller excludes the round the genesis block opens: no check
/// runs in that round, and the first check is in the first later round whose number is a multiple
/// of the cadence (`docs/finality.md` section 11).
pub fn is_check_round(round: u32, election_check_rounds: u32) -> bool {
    round.checked_rem(election_check_rounds) == Some(0)
}

/// The election check of round `round` (section 11, "Election check" and "One seat").
///
/// `ranking` lists every registered validator by vote weight, descending, ties broken by the
/// block format's tie-break, the jailed and the resigned included. `seated` is the seated set after
/// any effect of the same round start. `jailed` are the validators jailed at the check and the
/// seated validators that must leave although their jail has ended ([`must_leave`], section 9.3),
/// and `eligible` the registered validators that are not resigned; a validator of `jailed` is never
/// eligible, whatever `eligible` says. A seated validator that `ranking` does not list ranks below
/// every listed one, ties among such by account.
///
/// A jailed seated validator leaves first (the lowest-ranked of them); with none, a seated
/// validator that is not eligible leaves (the last of them in the ranking); with none, the
/// lowest-ranked seated validator outside the first `params.seats` eligible leaves. The
/// highest-ranked eligible validator that is not seated (inside the first `params.seats` eligible
/// in the last case) enters. One seat changes.
pub fn election_check(
    round: u32,
    params: &Params,
    ranking: &[Address],
    seated: &[Address],
    jailed: &BTreeSet<Address>,
    eligible: &BTreeSet<Address>,
    pending: Option<&Pending>,
) -> CheckOutcome {
    if pending.is_some() || !is_check_round(round, params.election_check_rounds) {
        return CheckOutcome::NotChecked;
    }
    let position = |validator: &Address| {
        (
            ranking
                .iter()
                .position(|listed| listed == validator)
                .unwrap_or(ranking.len()),
            *validator,
        )
    };
    let seated_set: BTreeSet<&Address> = seated.iter().collect();
    let is_eligible =
        |validator: &Address| eligible.contains(validator) && !jailed.contains(validator);
    let in_order: Vec<&Address> = ranking.iter().filter(|v| is_eligible(v)).collect();
    let entrant = in_order
        .iter()
        .find(|v| !seated_set.contains(**v))
        .map(|v| **v);
    let ineligible: Vec<Address> = seated.iter().filter(|v| !is_eligible(v)).copied().collect();
    let mut jailed_seated: Vec<Address> = ineligible
        .iter()
        .filter(|v| jailed.contains(*v))
        .copied()
        .collect();
    if !jailed_seated.is_empty() {
        jailed_seated.sort_by_key(|v| std::cmp::Reverse(position(v)));
        return match (entrant, jailed_seated.first()) {
            (Some(entering), Some(leaving)) => CheckOutcome::Recorded {
                leaving: *leaving,
                entering,
            },
            _ => CheckOutcome::KeptJailed {
                jailed: jailed_seated,
            },
        };
    }
    if let Some(leaving) = ineligible.iter().max_by_key(|v| position(v)) {
        return match entrant {
            Some(entering) => CheckOutcome::Recorded {
                leaving: *leaving,
                entering,
            },
            None => CheckOutcome::NoEntrant,
        };
    }
    let target: BTreeSet<&Address> = in_order
        .iter()
        .take(usize::from(params.seats))
        .copied()
        .collect();
    let leaving = seated
        .iter()
        .filter(|v| !target.contains(v))
        .max_by_key(|v| position(v));
    let entering = in_order
        .iter()
        .take(usize::from(params.seats))
        .find(|v| !seated_set.contains(**v));
    match (leaving, entering) {
        (Some(leaving), Some(entering)) => CheckOutcome::Recorded {
            leaving: *leaving,
            entering: **entering,
        },
        _ => CheckOutcome::Unchanged,
    }
}

/// Whether a seated validator must leave at an election check whatever its jail end says (section
/// 9.3): the last evidence recorded against it, at `evidence_height`, is at or above its
/// `seat_start` in the tally after the parent of the opening block, so it was found guilty in the
/// seat it still holds. It stays so until a change removes it. A validator that enters at this round
/// start (no `seat_start` there), one with no evidence, and one seated again after its last evidence
/// are not.
pub fn must_leave(seat_start: Option<u32>, evidence_height: Option<u32>) -> bool {
    match (seat_start, evidence_height) {
        (Some(start), Some(height)) => height >= start,
        _ => false,
    }
}

/// Whether `pending` takes effect: at a round start whose parent block already has a finalized
/// height at or above the election block's height (section 11, "Effect").
pub fn takes_effect(pending: &Pending, finalized_at_parent: u32, at_round_start: bool) -> bool {
    at_round_start && finalized_at_parent >= pending.election_height
}

/// The seated set after `pending` takes effect, sorted by account: the leaving validator out, the
/// entering one in. Refused when the leaving validator is not seated or the entering one is.
pub fn apply_effect(seated: &[Address], pending: &Pending) -> Result<Vec<Address>, SetChangeError> {
    if !seated.contains(&pending.leaving) || seated.contains(&pending.entering) {
        return Err(SetChangeError::BadChange);
    }
    let mut after: Vec<Address> = seated
        .iter()
        .filter(|v| **v != pending.leaving)
        .copied()
        .chain(std::iter::once(pending.entering))
        .collect();
    after.sort();
    Ok(after)
}

/// The set sequence after one gated change; refused at the u32 limit (section 3.4).
pub fn next_sequence(sequence: u32) -> Result<u32, SetChangeError> {
    sequence.checked_add(1).ok_or(SetChangeError::Overflow)
}

/// `jail_end(r) = (floor(r / C) + 1 + J) * C` (section 9.3): the first round at which a validator
/// whose evidence was recorded in round `evidence_round` is eligible again. Refused when the result
/// leaves the u32 range or the cadence `C` is 0.
pub fn jail_end_round(evidence_round: u32, params: &Params) -> Result<u32, SetChangeError> {
    let cadence = params.election_check_rounds;
    let checks = evidence_round
        .checked_div(cadence)
        .ok_or(SetChangeError::Cadence)?;
    checks
        .checked_add(1)
        .and_then(|c| c.checked_add(params.jail_election_checks))
        .and_then(|c| c.checked_mul(cadence))
        .ok_or(SetChangeError::Overflow)
}

/// Whether at most `seats_per_change` validators of `new` are not in `old` (the bound of section 11
/// between two consecutive finalized heights).
pub fn one_seat_ok(old: &[Address], new: &[Address], seats_per_change: u8) -> bool {
    let old: BTreeSet<&Address> = old.iter().collect();
    new.iter()
        .collect::<BTreeSet<_>>()
        .iter()
        .filter(|v| !old.contains(*v))
        .count()
        <= usize::from(seats_per_change)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn address(i: u8) -> Address {
        Address::from_bytes([i; 32])
    }

    fn params(cadence: u32) -> Params {
        Params {
            election_check_rounds: cadence,
            ..Params::scaled(4)
        }
    }

    /// The worked example of section 9.3: `C = 24`, `J = 8`, evidence in round 30 jails until round
    /// 240 and in round 23 until round 216.
    #[test]
    fn the_jail_end_of_the_worked_example() {
        let p = Params::iceroot();
        assert_eq!(jail_end_round(30, &p), Ok(240));
        assert_eq!(jail_end_round(23, &p), Ok(216));
        assert_eq!(jail_end_round(24, &p), Ok(240));
        let gate = params(1);
        assert_eq!(jail_end_round(5, &gate), Ok(14));
        assert_eq!(
            jail_end_round(u32::MAX, &gate),
            Err(SetChangeError::Overflow)
        );
        assert_eq!(jail_end_round(5, &params(0)), Err(SetChangeError::Cadence));
    }

    #[test]
    fn check_rounds_are_the_multiples_of_the_cadence() {
        assert!(is_check_round(24, 24));
        assert!(is_check_round(48, 24));
        assert!(!is_check_round(25, 24));
        assert!(is_check_round(2, 1));
        assert!(
            is_check_round(0, 24),
            "the caller excludes the genesis round"
        );
        assert!(!is_check_round(3, 0));
    }

    /// The example of section 11: ranking 0..59, seated {0..49, 55, 56, 57}, no one jailed: 57
    /// leaves, 50 enters.
    #[test]
    fn the_example_of_section_11() {
        let ranking: Vec<Address> = (0..60).map(address).collect();
        let seated: Vec<Address> = (0..50).chain([55, 56, 57]).map(address).collect();
        let eligible: BTreeSet<Address> = ranking.iter().copied().collect();
        let p = Params {
            election_check_rounds: 24,
            ..Params::iceroot()
        };
        let out = election_check(24, &p, &ranking, &seated, &BTreeSet::new(), &eligible, None);
        assert_eq!(out.change(), Some((address(57), address(50))));
        let pending = Pending {
            election_height: 9,
            leaving: address(57),
            entering: address(50),
        };
        assert_eq!(
            election_check(
                24,
                &p,
                &ranking,
                &seated,
                &BTreeSet::new(),
                &eligible,
                Some(&pending)
            ),
            CheckOutcome::NotChecked
        );
        assert_eq!(
            election_check(23, &p, &ranking, &seated, &BTreeSet::new(), &eligible, None),
            CheckOutcome::NotChecked
        );
    }

    /// A jailed seated validator with no one to enter keeps its seat; the outcome names every jailed
    /// seated validator, the lowest-ranked first. A resigned one with no one to enter: no entrant.
    #[test]
    fn a_jailed_validator_is_kept_when_no_one_can_enter() {
        let p = params(1);
        let ranking: Vec<Address> = (1..=4).map(address).collect();
        let seated = ranking.clone();
        let all: BTreeSet<Address> = ranking.iter().copied().collect();
        let jailed: BTreeSet<Address> = [address(2), address(3)].into();
        assert_eq!(
            election_check(5, &p, &ranking, &seated, &jailed, &all, None),
            CheckOutcome::KeptJailed {
                jailed: vec![address(3), address(2)]
            }
        );
        let resigned: BTreeSet<Address> = [1, 2, 4].map(address).into();
        assert_eq!(
            election_check(5, &p, &ranking, &seated, &BTreeSet::new(), &resigned, None),
            CheckOutcome::NoEntrant
        );
        assert_eq!(
            election_check(5, &p, &ranking, &seated, &BTreeSet::new(), &all, None),
            CheckOutcome::Unchanged
        );
    }

    #[test]
    fn only_a_check_that_keeps_a_jailed_validator_names_one() {
        let kept = CheckOutcome::KeptJailed {
            jailed: vec![address(3), address(2)],
        };
        assert_eq!(kept.kept_jailed(), [address(3), address(2)]);
        let recorded = CheckOutcome::Recorded {
            leaving: address(2),
            entering: address(5),
        };
        for other in [
            recorded,
            CheckOutcome::NoEntrant,
            CheckOutcome::Unchanged,
            CheckOutcome::NotChecked,
        ] {
            assert!(other.kept_jailed().is_empty(), "{other:?}");
        }
    }

    /// A seat holds the "must leave" mark when its last evidence is at or above its seat start, and
    /// not when it entered after the evidence, has no seat start or has no evidence.
    #[test]
    fn a_seat_must_leave_when_its_evidence_is_at_or_above_its_seat_start() {
        assert!(must_leave(Some(2), Some(2)));
        assert!(must_leave(Some(2), Some(40)));
        assert!(!must_leave(Some(41), Some(40)));
        assert!(!must_leave(None, Some(40)));
        assert!(!must_leave(Some(2), None));
        assert!(!must_leave(None, None));
    }

    #[test]
    fn the_effect_the_sequence_and_the_bound() {
        let pending = Pending {
            election_height: 10,
            leaving: address(2),
            entering: address(9),
        };
        assert!(!takes_effect(&pending, 9, true));
        assert!(takes_effect(&pending, 10, true));
        assert!(!takes_effect(&pending, 11, false));
        let seated = [3, 1, 2].map(address);
        assert_eq!(
            apply_effect(&seated, &pending),
            Ok(vec![address(1), address(3), address(9)])
        );
        assert_eq!(
            apply_effect(&[address(1)], &pending),
            Err(SetChangeError::BadChange)
        );
        assert_eq!(
            apply_effect(&[address(2), address(9)], &pending),
            Err(SetChangeError::BadChange)
        );
        assert_eq!(next_sequence(0), Ok(1));
        assert_eq!(next_sequence(u32::MAX), Err(SetChangeError::Overflow));
        assert!(one_seat_ok(&seated, &[1, 3, 9].map(address), 1));
        assert!(!one_seat_ok(&seated, &[1, 8, 9].map(address), 1));
        assert!(one_seat_ok(&seated, &seated, 1));
    }
}
