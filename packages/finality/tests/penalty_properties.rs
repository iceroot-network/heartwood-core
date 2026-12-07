//! P-F10, the repeat offence, on plain values (FIN plan section 6.3): after release from the jail
//! and the withheld period, new evidence against the same validator is accepted and applied; while
//! it is jailed or withheld it is refused; a pair already recorded and an incident already
//! penalized are refused whatever the round.
//!
//! Each case draws the parameters (`C` of 1, 2 or 24, `J` and `R`) and a run of evidence against
//! one validator in rounds that do not go down, each with two header rounds at or below the
//! carrying round and a pair drawn from a small set. The book of `heartwood_finality::penalty`
//! judges each one through a block's view and applies the admitted ones; the verdict and the record
//! are compared with the formulas of docs/finality.md section 9.3 written out here. The count
//! defaults to 100,000 cases and follows `PF10_CASES` when it is set; each run prints the count it
//! used and how many second offences it applied.

use heartwood_finality::Params;
use heartwood_finality::penalty::{
    self, Barred, PenaltyBook, PenaltyDelta, already_penalized, barred,
};
use heartwood_primitives::Address;

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn below(&mut self, n: u32) -> u32 {
        u32::try_from(self.next() % u64::from(n.max(1))).unwrap()
    }
}

/// The verdict of section 9.3 and rules EVR-5, 6, 7 and 10, written out from the last record's
/// round: `(jail_end, withheld_until, last_round)` of the last applied evidence.
fn model(
    last: Option<(u64, u64, u64)>,
    round: u64,
    header_rounds: (u64, u64),
    recorded: bool,
) -> Result<(), &'static str> {
    if let Some((jail_end, withheld_until, last_round)) = last {
        if round < jail_end {
            return Err("jailed");
        }
        if round < withheld_until {
            return Err("withheld");
        }
        if recorded {
            return Err("pair");
        }
        if header_rounds.0 <= last_round && header_rounds.1 <= last_round {
            return Err("penalized");
        }
    } else if recorded {
        return Err("pair");
    }
    Ok(())
}

#[test]
fn p_f10_a_repeat_offence_is_applied_after_release_and_refused_before() {
    let cases: usize = std::env::var("PF10_CASES")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(100_000);
    let mut rng = Rng(0x00F1_0F10);
    let accused = Address::from_bytes([9; 32]);
    let (mut applied, mut repeats, mut refused) = (0usize, 0usize, 0usize);
    for case in 0..cases {
        let p = Params {
            election_check_rounds: [1, 2, 24][rng.below(3) as usize],
            jail_election_checks: 1 + rng.below(12),
            withheld_rounds: 1 + rng.below(300),
            ..Params::iceroot()
        };
        let mut book = PenaltyBook::default();
        let mut last: Option<(u64, u64, u64)> = None;
        let mut round = rng.below(50);
        for step in 0..(1 + rng.below(8)) {
            round += rng.below(3 * (p.election_check_rounds + p.jail_election_checks) + 300);
            let header_rounds = (
                round - rng.below(round.min(20) + 1),
                round - rng.below(round.min(20) + 1),
            );
            let pair = ([rng.below(4) as u8; 32], [9; 32]);
            let height = 10 + round * 3 + step;
            let none = PenaltyDelta::default();
            let view = book.view(&none);
            let record = view.record_of(&accused).copied();
            let recorded = view.pair_recorded(&accused, pair);
            let verdict = match record.as_ref().and_then(|r| barred(round, r)) {
                Some(Barred::Jailed) => Err("jailed"),
                Some(Barred::Withheld) => Err("withheld"),
                None if recorded => Err("pair"),
                None if already_penalized(record.as_ref(), header_rounds) => Err("penalized"),
                None => Ok(()),
            };
            let wanted = model(
                last,
                u64::from(round),
                (u64::from(header_rounds.0), u64::from(header_rounds.1)),
                recorded,
            );
            assert_eq!(
                verdict, wanted,
                "case {case} step {step}: round {round} {p:?}"
            );
            if verdict.is_err() {
                refused += 1;
                continue;
            }
            let next = penalty::penalty(round, height, &p).unwrap();
            let c = u64::from(p.election_check_rounds);
            let r = u64::from(round);
            let jail_end = (r / c + 1 + u64::from(p.jail_election_checks)) * c;
            let withheld_until = r + u64::from(p.withheld_rounds);
            assert_eq!(
                (u64::from(next.jail_end), u64::from(next.withheld_until)),
                (jail_end, withheld_until),
                "case {case} step {step}"
            );
            let mut delta = PenaltyDelta::default();
            delta.record(accused, pair, next);
            book.apply(delta);
            assert_eq!(book.record_of(&accused), Some(&next));
            if last.is_some() {
                repeats += 1;
            }
            last = Some((jail_end, withheld_until, r));
            applied += 1;
        }
    }
    assert!(
        repeats > 0 && refused > 0,
        "{repeats} repeats, {refused} refusals"
    );
    eprintln!(
        "P-F10: {cases} cases, {applied} evidence applied ({repeats} second or later offences), \
         {refused} refused"
    );
}
