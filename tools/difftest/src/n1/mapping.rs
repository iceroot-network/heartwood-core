//! What ties a previous-release chain to an ID chain (plan 6.5, "Mapping").
//!
//! Validators are mapped by genesis position (position 1 is the previous release's `genesis_1` and
//! this release's `validatoraa`), accounts by their role in the scenario (each release makes its own
//! keys), amounts by 10^10 (8 decimals to 18), intents by their position in the scenario, and
//! heights by a fixed shift that keeps the two chains' rounds aligned.

/// The factor between the previous release's base unit (8 decimals) and this one's (18 decimals).
pub const K: u128 = 10_000_000_000;

/// The smallest ROOT burn in the previous release's unit (`burn.txAmount` 2,000,000, 0.02 of a
/// coin); times `K` it is this release's `burn.minimumAmount`, 20,000,000,000,000,000 (BU-1 in
/// `docs/spec/operations.md`). A burn below it is refused by both releases.
pub const BURN_MINIMUM: u128 = 2_000_000;

/// Genesis validators on both sides, and so the length of a round.
pub const SEATS: u32 = 53;

/// The most genesis positions: one validator name is `validator` and two letters.
pub const MAX_POSITION: u32 = 676;

/// The shift between an ID height and the previous release's height when the setup prefix is the
/// formats-only one (plan 6.5 as recorded by the prefix measurement): the ID chain's round `r` is
/// the previous chain's round `r + 2`, so ID height 1 is the previous release's height 107.
pub const SHIFT_ROUNDS: u32 = 2 * SEATS;

/// The same for the full-ladder prefix, which leaves one round: ID height 1 is the previous
/// release's height 212, the round start before the first free height.
pub const SHIFT_LADDER: u32 = 4 * SEATS;

/// The round of a height (the genesis block is in round 1).
pub fn round_of(height: u32) -> u32 {
    (height - 1) / SEATS + 1
}

/// The first height of a round.
pub fn round_first(round: u32) -> u32 {
    1 + (round - 1) * SEATS
}

/// The last height of a round.
pub fn round_last(round: u32) -> u32 {
    round * SEATS
}

/// The name this release gives the validator at genesis `position` (1 to 676): `validatoraa`,
/// `validatorab`, ... as in the specification's profiles.
pub fn id_validator_name(position: u32) -> String {
    assert!(
        (1..=MAX_POSITION).contains(&position),
        "position {position}"
    );
    let index = position - 1;
    let first = char::from(b'a' + (index / 26) as u8);
    let second = char::from(b'a' + (index % 26) as u8);
    format!("validator{first}{second}")
}

/// The position of an ID validator name, if it is one of the profile's.
pub fn id_validator_position(name: &str) -> Option<u32> {
    let letters = name.strip_prefix("validator")?;
    let bytes = letters.as_bytes();
    if bytes.len() != 2 || !bytes.iter().all(u8::is_ascii_lowercase) {
        return None;
    }
    let position = u32::from(bytes[0] - b'a') * 26 + u32::from(bytes[1] - b'a') + 1;
    (position <= MAX_POSITION).then_some(position)
}

/// The label the previous release gives the validator at `position`.
pub fn pq_validator_label(position: u32) -> String {
    format!("genesis_{position}")
}

/// The position of a previous-release validator label.
pub fn pq_validator_position(label: &str) -> Option<u32> {
    let digits = label.strip_prefix("genesis_")?;
    if digits.is_empty() || digits.starts_with('0') || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    digits
        .parse()
        .ok()
        .filter(|p| (1..=MAX_POSITION).contains(p))
}

/// An amount of the previous release as this release's amount. `None` when it does not fit.
pub fn to_id_amount(pq_units: u128) -> Option<u128> {
    pq_units.checked_mul(K)
}

/// An ID amount as the previous release's, `None` when it is not a whole number of that release's
/// base units (a residual of the precision change, not a mapping).
pub fn to_pq_amount(id_units: u128) -> Option<u128> {
    id_units.is_multiple_of(K).then_some(id_units / K)
}

/// The height on the previous chain of an ID height, for the prefix named by `ladder`.
pub fn pq_height(id_height: u32, ladder: bool) -> u32 {
    id_height + if ladder { SHIFT_LADDER } else { SHIFT_ROUNDS }
}

/// The ID height of a previous-chain height, if the chain has one.
pub fn id_height(pq_height: u32, ladder: bool) -> Option<u32> {
    pq_height
        .checked_sub(if ladder { SHIFT_LADDER } else { SHIFT_ROUNDS })
        .filter(|h| *h >= 1)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validator_names_follow_the_profile_and_read_back() {
        assert_eq!(id_validator_name(1), "validatoraa");
        assert_eq!(id_validator_name(26), "validatoraz");
        assert_eq!(id_validator_name(27), "validatorba");
        assert_eq!(id_validator_name(53), "validatorca");
        for position in 1..=MAX_POSITION {
            assert_eq!(
                id_validator_position(&id_validator_name(position)),
                Some(position)
            );
        }
        assert_eq!(id_validator_position("validatoraaa"), None);
        assert_eq!(id_validator_position("validator1a"), None);
        assert_eq!(id_validator_position("iceroot"), None);
    }

    #[test]
    fn previous_release_labels_read_back_and_refuse_other_text() {
        assert_eq!(pq_validator_label(7), "genesis_7");
        assert_eq!(pq_validator_position("genesis_7"), Some(7));
        assert_eq!(pq_validator_position("genesis_07"), None);
        assert_eq!(pq_validator_position("genesis_0"), None);
        assert_eq!(pq_validator_position("genesis-1"), None);
        assert_eq!(pq_validator_position("genesis_"), None);
    }

    #[test]
    fn amounts_scale_by_ten_to_the_tenth_and_back_only_when_whole() {
        assert_eq!(to_id_amount(1), Some(10_000_000_000));
        assert_eq!(to_id_amount(u128::MAX), None);
        assert_eq!(to_pq_amount(30_000_000_000), Some(3));
        assert_eq!(to_pq_amount(30_000_000_001), None);
    }

    #[test]
    fn rounds_line_up_with_a_shift_of_two_rounds() {
        assert_eq!(round_of(1), 1);
        assert_eq!(round_of(53), 1);
        assert_eq!(round_of(54), 2);
        assert_eq!(round_first(3), 107);
        assert_eq!(round_last(3), 159);
        for r in 1..=3 {
            assert_eq!(pq_height(round_first(r), false), round_first(r + 2));
            assert_eq!(pq_height(round_last(r), false), round_last(r + 2));
        }
        assert_eq!(pq_height(1, true), round_first(5));
        assert_eq!(pq_height(2, true), 214);
        assert_eq!(id_height(108, false), Some(2));
        assert_eq!(id_height(106, false), None);
    }
}
