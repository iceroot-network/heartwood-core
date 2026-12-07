//! The withheld bound the committed view publishes for the relay's finality view
//! (`docs/finality.md` section 9.3), on a chain by slot of four seats that enforces finality with an
//! election check every round, `J = 1` and `R = 3`, and on the same chain without the key.
//!
//! The double signer makes two legal blocks for one slot (one carries a transfer the other does
//! not), each signed once with its key in force, and the first is applied; the next producer
//! carries the `EVIDENCE` of the two headers. No other validator is eligible, so the accused keeps
//! its seat and goes on forging with its rewards withheld. Before every block the view made from
//! the state at the tip, and the view carried forward by every commit, give the accused the bound
//! `r + R` of its record while the tip's round is below it (round `r + R - 1` included) and 0 from
//! the tip in round `r + R` on; every other validator has 0. Nothing here alters a byte or a
//! signature.

mod common;
mod lifted;

use heartwood_blockchain::Committed;
use heartwood_crypto::blocks::decode_block;
use heartwood_crypto::transactions::builders::evidence_transaction;
use heartwood_state::finality::penalties::{Evidence, SignedHeader};
use heartwood_transactions::pool_query::tx_rules;
use lifted::{Lifted, SetHash};

/// The withheld period `R` of the test network.
const WITHHELD: u32 = 3;

/// The header and witness of a block's bytes as one signed header of an evidence object.
fn signed_header(bytes: &[u8]) -> SignedHeader {
    let block = decode_block(bytes, |version, _| version == 1, true).expect("a block");
    SignedHeader::new(&block.header, &block.witness).expect("a signed header")
}

#[test]
fn the_view_gives_the_withheld_bound_while_the_tip_s_round_is_below_it() {
    let net = lifted::net_penalised(1, 1, WITHHELD);
    let mut chain = Lifted::new(&net);
    let view_of = |chain: &Lifted<'_>| {
        Committed::from_state(&chain.state, &net.milestones, Vec::new()).expect("a view")
    };
    let mut carried = view_of(&chain);
    assert!(
        carried.withheld.is_empty(),
        "no penalty at the genesis block"
    );
    // The double sign in slot 1: two blocks of its producer, the first applied.
    let slot = 1;
    let accused = chain.scheduled(slot);
    let first = chain.forge(slot, &[], SetHash::Round);
    let second = chain.forge(slot, &[chain.transfer(1, 2, 1)], SetHash::Round);
    chain.apply(first.clone()).expect("the first block");
    carried = carried
        .advance(&chain.state, &net.milestones, Vec::new(), true)
        .expect("the view after the first block");
    assert!(carried.withheld.is_empty(), "no evidence yet");
    // The next producer carries the evidence.
    let object = Evidence::new(signed_header(&first), signed_header(&second)).expect("an object");
    let tx = evidence_transaction(&object.encode(), &tx_rules(net.milestones.at(2)))
        .expect("an evidence");
    assert_ne!(chain.scheduled(slot + 1), accused);
    chain.accept(slot + 1, &[tx]);
    carried = carried
        .advance(&chain.state, &net.milestones, Vec::new(), true)
        .expect("the view after the evidence");
    let record = (chain.state.rules())
        .and_then(|rules| rules.penalty(&accused).copied())
        .expect("a record");
    let bound = record.withheld_until;
    assert_eq!(bound, record.last_round + WITHHELD);
    // Every slot until the tip is a round past the bound.
    let validators: Vec<_> = (net.validators.iter())
        .map(|validator| validator.account.address)
        .collect();
    let (mut last_withheld, mut first_paid) = (false, false);
    let mut slot = slot + 2;
    loop {
        let tip_round = chain.state.round().number();
        let started = view_of(&chain);
        let expected = if tip_round < bound { bound } else { 0 };
        for view in [&started, &carried] {
            assert_eq!(
                view.withheld_until_round(accused.as_bytes()),
                expected,
                "slot {slot}, tip in round {tip_round}"
            );
            for other in validators.iter().filter(|v| **v != accused) {
                assert_eq!(view.withheld_until_round(other.as_bytes()), 0);
            }
        }
        assert_eq!(started.withheld, carried.withheld, "slot {slot}");
        last_withheld |= tip_round + 1 == bound;
        first_paid |= tip_round == bound;
        if tip_round > bound {
            break;
        }
        assert!(slot < 80, "the tip passes the bound");
        assert!(
            chain.state.round().seated().contains(&accused),
            "the accused keeps its seat"
        );
        chain.accept(slot, &[]);
        carried = carried
            .advance(&chain.state, &net.milestones, Vec::new(), true)
            .expect("the view after the block");
        slot += 1;
    }
    assert!(last_withheld && first_paid, "both sides of the bound seen");
}

#[test]
fn on_a_chain_that_does_not_enforce_finality_the_view_holds_no_bound() {
    let net = lifted::net();
    let mut chain = Lifted::new(&net);
    for slot in 1..=12 {
        let view =
            Committed::from_state(&chain.state, &net.milestones, Vec::new()).expect("a view");
        assert!(view.withheld.is_empty(), "slot {slot}");
        for validator in &net.validators {
            let account = validator.account.address;
            assert_eq!(view.withheld_until_round(account.as_bytes()), 0);
        }
        chain.accept(slot, &[]);
    }
}
