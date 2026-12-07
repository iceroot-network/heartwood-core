//! The forger of a penalized validator on a chain that enforces finality from height 1
//! (`finality.rulesFrom`, an election check every round, `J = 1`, `R = 3`): through the withheld
//! rounds its blocks hash the withheld payout (`docs/finality.md` section 9.3, `economics.md`) and
//! the processor takes them; from the round of the bound on they hash the full payout and the
//! processor takes them too.
//!
//! The penalty comes from a legal double sign: the validator's own key, held by two forgers that
//! each keep their own record (an operator who runs one key twice), signs two blocks of one slot
//! that differ by one valid transfer; the relay takes the first. The next producer carries the
//! `EVIDENCE` of the two headers, built by the production builders. No other validator is eligible,
//! so the accused keeps its seat and forges once a round. The relay is the stand-in of
//! `support/lifted_chain.rs`, whose view gives each validator the withheld bound the node's
//! committed view publishes. Every block is made and signed by the production forger; nothing here
//! alters a byte or a signature.

#![allow(
    dead_code,
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing,
    clippy::missing_panics_doc,
    clippy::unwrap_used,
    clippy::expect_used
)]

#[path = "../../blockchain/tests/common/mod.rs"]
mod common;
#[path = "support/lifted_chain.rs"]
mod lifted_chain;

use std::sync::atomic::Ordering;

use common::Scratch;
use heartwood_blockchain::committed::withheld_bounds;
use heartwood_crypto::blocks::decode_block;
use heartwood_crypto::transactions::builders::evidence_transaction;
use heartwood_forger::forger_service::AttemptEnd;
use heartwood_primitives::{Amount, AssetId};
use heartwood_state::State;
use heartwood_state::finality::penalties::{Evidence, SignedHeader};
use heartwood_transactions::pool_query::tx_rules;
use lifted_chain::{World, first_start_service, hold_all};

/// The withheld period `R` of the test network.
const WITHHELD: u32 = 3;

/// The header and witness of a block's bytes as one signed header of an evidence object.
fn signed_header(bytes: &[u8]) -> SignedHeader {
    let block = decode_block(bytes, |version, _| version == 1, true).expect("a block");
    SignedHeader::new(&block.header, &block.witness).expect("a signed header")
}

/// The ROOT burned so far.
fn burned(state: &State) -> Amount {
    let supply = state.ledger().supply().get(&AssetId::ROOT).expect("ROOT");
    supply.burned
}

#[tokio::test]
async fn a_penalized_validator_s_forger_forges_withheld_blocks_then_paid_ones_and_all_are_taken() {
    let world = World::penalised(1, 1, WITHHELD);
    let net = &world.net;
    let dir = Scratch::new("fin35-withheld");
    let service = first_start_service(net, &world.relay, &world.clock, &dir, hold_all(net, None));

    // Slot 1: the accused's key signs two blocks of the slot, one in each forger; the relay takes
    // the first.
    let slot = 1;
    let accused = world.producer_of(slot);
    let twin_dir = Scratch::new("fin35-withheld-twin");
    let mut held = hold_all(net, None);
    let own = held.swap_remove(world.index_of(&accused));
    let twin = first_start_service(net, &world.relay, &world.clock, &twin_dir, vec![own]);
    world.relay.leave_posted.store(true, Ordering::SeqCst);
    world.relay.set_pool(&[]);
    let end = world.attempt(&service, slot).await;
    assert!(matches!(end, Ok(AttemptEnd::Forged { .. })), "{end:?}");
    world.relay.set_pool(&[world.transfer(0, 1)]);
    let end = world.attempt(&twin, slot).await;
    assert!(matches!(end, Ok(AttemptEnd::Forged { .. })), "{end:?}");
    world.relay.leave_posted.store(false, Ordering::SeqCst);
    let posted = world.relay.posted();
    assert_eq!(posted.len(), 2);
    assert_ne!(posted[0], posted[1]);
    world.relay.take_block(&posted[0]);
    world.accepted(1);

    // Slot 2: the next producer carries the evidence.
    assert_ne!(world.producer_of(slot + 1), accused);
    let object =
        Evidence::new(signed_header(&posted[0]), signed_header(&posted[1])).expect("an object");
    let tx = evidence_transaction(&object.encode(), &tx_rules(net.milestones.at(2)))
        .expect("an evidence");
    world.relay.set_pool(&[tx]);
    world.forged(&service, slot + 1).await;
    world.relay.set_pool(&[]);
    let record = world
        .relay
        .with_state(|state| {
            state
                .rules()
                .and_then(|rules| rules.penalty(&accused).copied())
        })
        .expect("a record");
    let bound = record.withheld_until;
    assert_eq!(bound, record.last_round + WITHHELD);

    // Every slot until the accused has forged in the round after the bound's. The slots of the
    // bound's round before the accused's are left empty (missed slots are legal), so its block
    // there opens the round on a tip of round `bound - 1`, whose view still gives it the bound: the
    // forger itself must pay the bound's own round.
    let given = |world: &World| {
        let bounds = world.relay.with_state(withheld_bounds);
        let entry = bounds
            .iter()
            .find(|(account, _)| account == accused.as_bytes());
        entry.map_or(0, |(_, bound)| *bound)
    };
    let mut accused_rounds = Vec::new();
    let mut slot = slot + 2;
    loop {
        assert!(slot < 80, "the accused forges past the bound");
        let producer = world.producer_of(slot);
        let round = u32::try_from(world.relay.round_at(slot).current).expect("a round");
        if round == bound && producer != accused && !accused_rounds.contains(&bound) {
            slot += 1;
            continue;
        }
        let view_bound = given(&world);
        let before = world.relay.with_state(burned);
        world.forged(&service, slot).await;
        let after = world.relay.with_state(burned);
        if producer == accused {
            // An empty block burns no fee: only a withheld share moves the burned counter.
            let withheld = round < bound;
            assert_eq!(after > before, withheld, "slot {slot}, round {round}");
            // The view gives the bound up to the bound's own round (opened on a tip of the round
            // before), and 0 once the tip has reached it.
            let expected = if round <= bound { bound } else { 0 };
            assert_eq!(view_bound, expected, "slot {slot}, round {round}: the view");
            accused_rounds.push(round);
            if round > bound {
                break;
            }
        } else {
            assert_eq!(after, before, "slot {slot}: no other producer is withheld");
        }
        slot += 1;
    }
    assert!(
        accused_rounds.contains(&(bound - 1)),
        "the last withheld round is forged: {accused_rounds:?}"
    );
    assert!(
        accused_rounds.contains(&bound),
        "the first paid round is forged: {accused_rounds:?}"
    );
    let taken = world.relay.outcomes.lock().unwrap().len();
    world.accepted(taken);
}
