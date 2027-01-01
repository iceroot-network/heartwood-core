//! Full-size slot schedules and production tally, including a loss of quorum.
mod fin12_world;

use fin12_world::{POLICY, World, milestones_enforced_text};
use heartwood_crypto::transactions::{
    Transaction,
    types::{Operation, ResignKind},
};
use heartwood_finality::set_change::CheckOutcome;
use heartwood_primitives::Address;
use heartwood_state::finality::{SetChangeOutcome, stall::Pause};
use heartwood_state::milestone_values::params_after;
use heartwood_state::validators::{Activity, ValidatorStatus};
use heartwood_transactions::Handlers;
use std::collections::BTreeSet;

fn world() -> World {
    let mut w = World::enforced(53, 1, 3, 24);
    let text = milestones_enforced_text(
        53,
        24,
        r#",{"height":2,"finality.electionCheckRounds":3,"finality.jailElectionChecks":68,"finality.inactivityRounds":24}"#,
    );
    w.release_file(&text.replace(
        r#""validator.revokeDelay": 5"#,
        r#""validator.revokeDelay": 106"#,
    ));
    w
}

// Keep only the live state. Every round checks the preview and the actual
// status changes independently of the number of local attestations.
fn step(w: &mut World, slot: u32, txs: Vec<Transaction<Operation>>) -> Option<SetChangeOutcome> {
    let block = w.block_at(slot, txs);
    let number = w.round_of_slot(slot);
    let params = params_after(
        &w.milestones,
        &w.rules,
        w.state.round(),
        w.state.height(),
        block.header.timestamp,
    )
    .unwrap();
    let before = w.state.round().seated().to_vec();
    let opening = number > w.state.round().number();
    let preview = opening.then(|| {
        let digest = heartwood_state::digest::csd2(&w.state).unwrap();
        let h = block.header.height;
        let result = w
            .state
            .with_round_preview(&w.rules, params, number, |ledger, _| {
                Ok(ledger
                    .validators()
                    .iter()
                    .filter(|v| v.resigned == h)
                    .filter_map(|v| v.inactivity_round().map(|r| (v.account, r)))
                    .collect::<Vec<_>>())
            })
            .unwrap();
        assert_eq!(heartwood_state::digest::csd2(&w.state).unwrap(), digest);
        result
    });
    let crossing = w.crossing_for(number);
    let applied = w
        .state
        .apply_block_at(
            &w.rules,
            &crossing,
            &Handlers,
            params,
            &w.scope,
            &POLICY,
            &block.input(),
        )
        .unwrap();
    let after = w.state.round().seated();
    assert_eq!(after.iter().collect::<BTreeSet<_>>().len(), 53);
    let count = before
        .iter()
        .filter(|account| !after.contains(account))
        .count();
    assert_eq!(
        count,
        usize::from(
            applied
                .set_change
                .as_ref()
                .is_some_and(|s| s.effect.is_some())
        )
    );
    assert_eq!(
        preview.as_ref(),
        applied.set_change.as_ref().map(|s| &s.inactive)
    );
    w.last_own.insert(
        Address::from_bytes(block.header.producer),
        block.header.height,
    );
    applied.set_change
}

fn round(
    w: &mut World,
    number: u32,
    offline: &BTreeSet<Address>,
    mut txs: Vec<Transaction<Operation>>,
) -> SetChangeOutcome {
    let mut change = None;
    for slot in (number - 1) * 53..number * 53 {
        if !offline.contains(&w.producer_of(slot))
            && let Some(open) = step(w, slot, std::mem::take(&mut txs))
        {
            assert!(change.replace(open).is_none());
        }
    }
    let open = change.unwrap();
    if !number.is_multiple_of(3) {
        assert_eq!(open.check, CheckOutcome::NotChecked);
    }
    w.state.check().unwrap();
    open
}

#[test]
fn seventeen_offline_keep_all_assignments_then_move_one_seat_per_finalized_check() {
    let mut w = world();
    let offline: BTreeSet<_> = w.validators.iter().take(17).map(|v| v.address).collect();
    let mut decisions = Vec::new();
    let mut pairs = Vec::new();
    let mut effects = Vec::new();
    let mut progress = 1;
    for r in 2..=41 {
        let txs = if r == 31 {
            vec![
                w.register(0, "spareone"),
                w.register(1, "sparetwo"),
                w.register(2, "sparethree"),
            ]
        } else {
            vec![]
        };
        let parent_final = w.state.finalized_height().unwrap();
        let change = round(&mut w, r, &offline, txs);
        if !change.inactive.is_empty() {
            assert!(r > 25);
            assert_eq!(
                change.inactive,
                offline.iter().map(|a| (*a, 25)).collect::<Vec<_>>()
            );
            decisions.push(r);
        }
        if r == 30 {
            assert_eq!(change.check, CheckOutcome::NoEntrant);
            assert_eq!(
                w.state
                    .ledger()
                    .validators()
                    .count_with_status(ValidatorStatus::Active),
                36
            );
            assert!(offline.iter().all(|a| w.state.round().seated().contains(a)));
        }
        if let Some((leaving, entering)) = change.check.change() {
            assert!(offline.contains(&leaving));
            assert!(w.spare.iter().any(|v| v.address == entering));
            pairs.push(r);
        }
        if let Some(effect) = change.effect {
            assert!(parent_final >= effect.election_height);
            effects.push(effect);
        }
        let now = w.state.finalized_height().unwrap();
        if now > parent_final {
            progress = r;
        }
        assert!(r - progress < 4, "stalled in round {r}");
    }
    assert_eq!(decisions.len(), 1);
    assert_eq!(pairs, [33, 36, 39]);
    assert_eq!(effects.len(), 3);
    assert_eq!(w.state.set_sequence(), 3);
}

#[test]
fn eighteen_unavailable_never_trigger_without_finality_and_reconnect_latches_even_after_success() {
    let mut w = world();
    let offline: BTreeSet<_> = w.validators.iter().take(18).map(|v| v.address).collect();
    for r in 2..=27 {
        let change = round(&mut w, r, &offline, vec![]);
        assert!(change.inactive.is_empty());
        assert_eq!(w.state.finalized_height(), Some(1));
    }
    assert_eq!(w.state.pause_at(27), Pause::Paused);
    let mut changes = Vec::new();
    for r in 28..=34 {
        changes.extend(round(&mut w, r, &BTreeSet::new(), vec![]).inactive);
    }
    assert_eq!(
        changes,
        offline.iter().map(|a| (*a, 25)).collect::<Vec<_>>()
    );
    assert!(w.state.finalized_height().unwrap() > 900);
    assert_eq!(w.state.pause_at(34), Pause::Free);
    assert_eq!(w.state.set_sequence(), 0);
}

#[test]
fn a_success_resets_twenty_three_misses_and_a_revoke_restarts_observation() {
    let mut w = world();
    let account = w.validators[0].address;
    let silent = BTreeSet::from([account]);
    let record = |w: &World| w.state.ledger().validators().get(&account).unwrap().clone();
    let voter = w.voters[0].address;
    let vote = w.vote(0, &w.name_of(&account));
    round(&mut w, 2, &silent, vec![vote]);
    let ballot = |w: &World| {
        w.state
            .ledger()
            .account(&voter)
            .unwrap()
            .vote()
            .unwrap()
            .to_vec()
    };
    let original = ballot(&w);
    for r in 3..=24 {
        round(&mut w, r, &silent, vec![]);
    }
    round(&mut w, 25, &BTreeSet::new(), vec![]);
    assert_eq!(record(&w).activity, Activity::Tracking(23));
    round(&mut w, 26, &silent, vec![]);
    assert_eq!(record(&w).activity, Activity::Tracking(0));
    // Empty rounds 27 through 49 need the covering block itself to finalize.
    round(&mut w, 50, &BTreeSet::new(), vec![]);
    assert!(matches!(
        record(&w).activity,
        Activity::Pending { through: 49, .. }
    ));
    for r in 51..=55 {
        if record(&w).inactivity_round().is_some() {
            break;
        }
        round(&mut w, r, &BTreeSet::new(), vec![]);
    }
    assert_eq!(record(&w).inactivity_round(), Some(49));
    assert_eq!(ballot(&w), original);
    let h = record(&w).resigned;
    while w.state.height() < h + 105 {
        let slot = w.tip_slot() + 1;
        step(&mut w, slot, vec![]);
    }
    let tx = w.resign(&account, ResignKind::Revoke);
    let early = w.block_at(w.tip_slot() + 1, vec![tx.clone()]);
    let mut trial = w.state.clone_without_journal();
    let error = w.apply_to(&mut trial, &early).unwrap_err();
    assert!(format!("{error:?}").contains("RevokeTooEarly"), "{error:?}");
    let slot = w.tip_slot() + 1;
    step(&mut w, slot, vec![]);
    step(&mut w, slot + 1, vec![tx]);
    assert_eq!(record(&w).status, ValidatorStatus::Active);
    assert_eq!(record(&w).resigned, h + 107);
    assert_eq!(ballot(&w), original);
    assert_eq!(record(&w).inactivity_round(), None);
    let next = w.state.round().number() + 1;
    round(&mut w, next, &silent, vec![]);
    assert_eq!(record(&w).activity, Activity::Tracking(0));
}

// A standstill: every seat forges through round 4, no block at all is made
// for `empty` rounds, then every seat forges again for eight rounds. This
// pins the current rule: a round without any block counts toward every
// seat's silent run like a round the seat missed. Returns the rounds whose
// opening block resigned validators for inactivity, with those resignations.
type Resigned = Vec<(u32, Vec<(Address, u32)>)>;

fn standstill(empty: u32) -> (World, Resigned) {
    let mut w = world();
    let all = BTreeSet::new();
    for r in 2..=4 {
        assert!(round(&mut w, r, &all, vec![]).inactive.is_empty());
    }
    let restart = 5 + empty;
    let mut inactive = Vec::new();
    for r in restart..restart + 8 {
        let change = round(&mut w, r, &all, vec![]);
        if !change.inactive.is_empty() {
            inactive.push((r, change.inactive));
        }
    }
    assert!(w.state.finalized_height().unwrap() > w.blocks.len() as u32 / 2);
    (w, inactive)
}

#[test]
fn a_standstill_of_twenty_three_empty_rounds_resigns_no_validator() {
    let (w, inactive) = standstill(23);
    assert!(inactive.is_empty());
    let validators = w.state.ledger().validators();
    assert_eq!(validators.count_with_status(ValidatorStatus::Active), 53);
    for v in &w.validators {
        let record = validators.get(&v.address).unwrap();
        assert!(
            matches!(record.activity, Activity::Tracking(n) if n < 2),
            "{:?}",
            record.activity
        );
    }
}

#[test]
fn a_standstill_of_twenty_four_empty_rounds_resigns_every_validator_for_inactivity() {
    let (w, inactive) = standstill(24);
    // Rounds 5 through 28 hold no block; each seat's run ends in round 28.
    // All 53 are resigned by one opening block, once finality covers the
    // first block after the standstill.
    let mut all: Vec<_> = w.validators.iter().map(|v| (v.address, 28)).collect();
    all.sort_unstable();
    assert_eq!(inactive.len(), 1);
    assert!(inactive[0].0 > 29);
    assert_eq!(inactive[0].1, all);
    let validators = w.state.ledger().validators();
    assert_eq!(validators.count_with_status(ValidatorStatus::Active), 0);
    for v in &w.validators {
        let record = validators.get(&v.address).unwrap();
        assert_eq!(record.status, ValidatorStatus::ResignedTemporarily);
        assert_eq!(record.inactivity_round(), Some(28));
        assert!(w.state.round().seated().contains(&v.address));
    }
}
