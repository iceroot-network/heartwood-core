//! What a node of a network that enforces finality hands its readers (`docs/spec/api.md` 4.22 to
//! 4.27): no recorder of the shadow period runs there, and the committed view carries the rules
//! state and the stall status of the tip, equal to the builder's own state at every tip, a revert
//! included, and the round-start ranking of the tip's round: every registered validator ranked on
//! the state after the parent of the round's opening block, with whether each was eligible.
//!
//! The chains are honest chains by slot, forged by the production builders and signed with valid
//! keys (a registration, a vote and a resignation among their transactions); nothing is altered.

mod common;
mod lifted;

use std::collections::BTreeMap;
use std::sync::Arc;

use common::lifted::{honest_chain, milestones, spawn_node, thirteen_slots, wait_height};
use common::{LATE, Net, Scratch};
use heartwood_blockchain::IncomingBlock;
use heartwood_crypto::transactions::types::ResignKind;
use heartwood_kernel::ManualClock;
use heartwood_primitives::Address;
use heartwood_state::State;
use heartwood_state::accounts::VoteWeightRules;
use heartwood_state::dpos::{RankedValidator, rank_all_validators};
use heartwood_state::finality::JailView;
use heartwood_state::validators::ValidatorStatus;
use lifted::Lifted;

#[test]
fn the_recorder_is_inert_where_finality_is_enforced() {
    for enforced in [true, false] {
        let net = Arc::new(Net::with_milestones(4, 2, milestones(enforced)));
        let scratch = Scratch::new(&format!("fin39-recorder-{enforced}"));
        let node = spawn_node(&net, &scratch, Arc::new(ManualClock::new(10_000_000)));
        assert_eq!(
            node.handle().shadow_reader().is_none(),
            enforced,
            "the recorder runs on a lifted network that does not enforce finality only"
        );
        node.stop().expect("a clean stop");
    }
}

#[test]
fn the_view_holds_the_rules_state_and_stall_status_of_each_tip_and_of_a_reverted_one() {
    for enforced in [true, false] {
        let net = Arc::new(Net::with_milestones(4, 2, milestones(enforced)));
        let (blocks, _) = honest_chain(&net, thirteen_slots());
        let scratch = Scratch::new(&format!("fin39-view-{enforced}"));
        let node = spawn_node(&net, &scratch, Arc::new(ManualClock::new(10_000_000)));
        let mut state = net.genesis_state();
        let genesis = node.handle().committed();
        assert_eq!(genesis.rules.is_some(), enforced);
        assert_eq!(genesis.rules.as_deref(), state.rules());
        assert_eq!(genesis.stall, state.stall_status(), "the genesis tip");
        let mut seen = vec![(state.rules().cloned(), state.stall_status())];
        for bytes in blocks {
            net.process(&mut state, bytes.clone(), LATE)
                .expect("an honest block");
            node.handle()
                .handle_incoming_block(IncomingBlock { bytes }, false)
                .expect("queued");
            wait_height(&node.handle(), state.height());
            let committed = node.handle().committed();
            assert_eq!(committed.tip, *state.tip());
            assert_eq!(
                committed.rules.as_deref(),
                state.rules(),
                "at {}",
                state.height()
            );
            assert_eq!(
                committed.stall,
                state.stall_status(),
                "at {}",
                state.height()
            );
            assert_eq!(committed.stall.is_some(), enforced);
            seen.push((state.rules().cloned(), state.stall_status()));
        }
        // Take back five blocks: the view holds the rules state and the stall status of the new tip.
        let tip = state.height();
        assert_eq!(node.handle().remove_blocks_blocking(5), Ok(5));
        let committed = node.handle().committed();
        assert_eq!(committed.tip.height, tip - 5);
        let (rules, stall) = &seen[usize::try_from(tip - 5 - 1).expect("an index")];
        assert_eq!(committed.rules.as_deref(), rules.as_ref());
        assert_eq!(committed.stall, *stall);
        node.stop().expect("a clean stop");
    }
}

/// The round-start ranking of round `round` opened on `before`, the state after the parent of its
/// opening block: every registered validator by weight, and whether each is active and not jailed.
fn expected_start(net: &Net, before: &State, round: u32) -> (Vec<RankedValidator>, Vec<bool>) {
    let params = net.milestones.at(before.height() + 1);
    let rules = VoteWeightRules::from_params(params).expect("vote weight rules");
    let ranked = rank_all_validators(before.ledger(), &rules).expect("a ranking");
    let jail = before.rules().expect("an enforcing chain");
    let eligible = (ranked.iter())
        .map(|entry| {
            let record = before.ledger().validators().get(&entry.account);
            record.is_some_and(|record| record.status == ValidatorStatus::Active)
                && !jail.is_jailed(&entry.account, round)
        })
        .collect();
    (ranked, eligible)
}

#[test]
fn the_round_start_ranking_is_the_check_s_ranking_at_every_opener() {
    let net = Arc::new(lifted::net_enforced(1));
    let mut chain = Lifted::new(&net);
    let scratch = Scratch::new("fin39-start-ranking");
    let node = spawn_node(&net, &scratch, Arc::new(ManualClock::new(10_000_000)));
    let resigning = net.validators[3].account.address;
    let mut expected = BTreeMap::from([(1, expected_start(&net, &chain.state, 1))]);
    let genesis = node.handle().committed();
    let held = genesis.start_ranking().expect("the genesis round's");
    assert_eq!((held.round, &*held.ranked), (1, expected[&1].0.as_slice()));
    let register = chain.register(0, "extraseat");
    let (mut ineligible_seen, mut opener_voted) = (false, false);
    for slot in 1..=28 {
        // A vote carried by a block that opens a round counts from the next round only: the
        // round-start ranking is that of the state before that block.
        let opens = chain.round_for(slot).number() != chain.state.round().number();
        let vote_here = opens && slot > 4 && !opener_voted;
        let txs = match slot {
            1 => vec![register.clone()],
            2 => vec![chain.vote(1, "extraseat")],
            3 => vec![chain.resign(&resigning, ResignKind::Temporary)],
            _ if vote_here => vec![chain.vote(2, "extraseat")],
            _ => Vec::new(),
        };
        opener_voted |= vote_here;
        let before = chain.state.clone();
        let bytes = chain.accept(slot, &txs);
        let round = chain.state.round().number();
        if round != before.round().number() {
            let start = expected_start(&net, &before, round);
            // The round start ranked its seated validators by this ranking.
            let seated = chain.state.round().seated();
            let order: Vec<Address> = (start.0.iter())
                .map(|entry| entry.account)
                .filter(|account| seated.contains(account))
                .collect();
            assert_eq!(order, seated, "round {round}");
            ineligible_seen |= start.1.contains(&false);
            if vote_here {
                let after = expected_start(&net, &chain.state, round);
                assert_ne!(
                    after.0, start.0,
                    "the opener's vote is not in its round's ranking"
                );
            }
            expected.insert(round, start);
        }
        node.handle()
            .handle_incoming_block(IncomingBlock { bytes }, false)
            .expect("queued");
        wait_height(&node.handle(), chain.state.height());
        let committed = node.handle().committed();
        let held = committed.start_ranking().expect("a round-start ranking");
        let (ranked, eligible) = &expected[&round];
        assert_eq!(held.round, round);
        assert_eq!(&*held.ranked, ranked.as_slice(), "slot {slot}");
        assert_eq!(&*held.eligible, eligible.as_slice(), "slot {slot}");
    }
    assert!(
        ineligible_seen,
        "the resigned validator is ranked and not eligible"
    );
    assert!(opener_voted, "a block that opened a round carried a vote");
    assert!(expected.len() > 5, "the chain opened several rounds");
    // Take back six blocks: the view holds the ranking of the reverted tip's round.
    assert_eq!(node.handle().remove_blocks_blocking(6), Ok(6));
    let committed = node.handle().committed();
    let round = committed.round.number();
    let held = committed.start_ranking().expect("a round-start ranking");
    assert_eq!(held.round, round);
    assert_eq!(&*held.ranked, expected[&round].0.as_slice());
    assert_eq!(&*held.eligible, expected[&round].1.as_slice());
    node.stop().expect("a clean stop");
    // A node started again on the same store replays the chain and holds the same ranking.
    let node = spawn_node(&net, &scratch, Arc::new(ManualClock::new(10_000_000)));
    let restarted = node.handle().committed();
    assert_eq!(restarted.round.number(), round);
    assert_eq!(restarted.start_ranking(), Some(held));
    node.stop().expect("a clean stop");
}

#[test]
fn a_network_that_does_not_enforce_finality_has_no_round_start_ranking() {
    let net = Arc::new(Net::with_milestones(4, 2, milestones(false)));
    let (blocks, _) = honest_chain(&net, thirteen_slots());
    let scratch = Scratch::new("fin39-start-lifted");
    let node = spawn_node(&net, &scratch, Arc::new(ManualClock::new(10_000_000)));
    for bytes in blocks {
        node.handle()
            .handle_incoming_block(IncomingBlock { bytes }, false)
            .expect("queued");
    }
    wait_height(&node.handle(), 14);
    let committed = node.handle().committed();
    assert!(committed.ranking().is_some());
    assert!(committed.start_ranking().is_none());
    assert!(committed.start_rankings.is_empty());
    node.stop().expect("a clean stop");
}
