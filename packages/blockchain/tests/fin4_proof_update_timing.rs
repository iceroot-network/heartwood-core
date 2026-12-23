//! The builder of finality proofs over one consensus-key update of an elected validator, at the two
//! times where the segment that shows the update is followed by one the verifier opens with a state
//! that does not yet hold the update in its place.
//!
//! - The entrant of an election updates its key in the last block before the round of its seat, so
//!   the update is in force from the round after the seat (the election names its old key). A
//!   segment that ends where the update's block is final leaves the election pending in the state
//!   the verifier carries on; the next segment opens in a later round, where the update is due and
//!   the election takes effect at once. The builder runs that segment on until the election's effect
//!   header is final. Controls: no update, and the update one block earlier (named by the
//!   election).
//! - On 4 to 6 seats two validators are elected one after the other, and long after, with no
//!   election in flight, the first of them updates its key. The segment that shows the update is the
//!   first one after the second election's effect, so the second entrant and the updater are both
//!   silent there, one more than the margin allows. A proof that shows the second effect until it is
//!   final exists: the builder plans one with each election's effect header as a segment start of
//!   its own where the first plan has no proof. Controls: the update of the last elected, and of a
//!   validator seated at the genesis block.
//!
//! Every final block (in the second part, from the second election on) is proven from the genesis
//! point, with and without the successor extension, and the production verifier accepts each proof
//! with the builder's finalizing height and extension.
//!
//! Every block is made by the production builders and signed with its producer's valid key; every
//! transaction is made by the production transaction builder and signed with the account's valid
//! keys; the processor judges each one. Nothing here alters a byte.

#![allow(
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::unwrap_used,
    clippy::expect_used
)]

mod common;
mod fin4_chain;
mod lifted;

use std::sync::Arc;

use common::Net;
use fin4_chain::{Shape, assert_clean, at, builder, genesis_point, shaped_chain, stored, verdicts};
use heartwood_blockchain::finality_proof::Built;
use lifted::{Lifted, net_enforced, net_enforced_seats};

/// When the entrant of the first election updates its consensus key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Entrant {
    /// It makes no update (control).
    None,
    /// One block earlier, which is not the last of its round, so the election names the update
    /// (control).
    Earlier,
    /// In the last block before its seat's round: in force from the round after the seat.
    Last,
}

/// `others[0]` registers as `extraseat` in slot 1 and `others[1]` votes for it in `vote_slot`; with
/// `update`, `extraseat` updates its consensus key in that slot (in the last block of its round when
/// the flag is set); every slot made, to `last`. The blocks, and the first slot in which `extraseat`
/// holds a seat.
fn entrant_chain(
    net: &Net,
    vote_slot: u32,
    update: Option<(u32, bool)>,
    last: u32,
) -> (Vec<Vec<u8>>, u32) {
    let mut chain = Lifted::new(net);
    let entrant = net.others[0].address;
    let reg = chain.register(0, "extraseat");
    chain.accept(1, &[reg]);
    let mut seated = None;
    for slot in 2..=last {
        if seated.is_none() && chain.round_for(slot).order().contains(&entrant) {
            seated = Some(slot);
        }
        let mut txs = Vec::new();
        if slot == vote_slot {
            txs.push(chain.vote(1, "extraseat"));
        }
        match update {
            Some((at, true)) if at == slot => txs.push(chain.rotate_in_last_block(&entrant)),
            Some((at, false)) if at == slot => txs.push(chain.rotate(&entrant)),
            _ => {}
        }
        chain.accept(slot, &txs);
    }
    (chain.blocks, seated.expect("the entrant took its seat"))
}

/// The entrant chain of `vote_slot` with `update`: the chain without the update gives the slot of
/// the seat, and the update goes into the last slot before it, or the one before that.
fn timed_chain(net: &Net, vote_slot: u32, update: Entrant, last: u32) -> Vec<Vec<u8>> {
    let (plain, seat) = entrant_chain(net, vote_slot, None, last);
    let seats = u32::try_from(net.validators.len()).expect("seats");
    assert_eq!(seat % seats, 0, "a seat opens a round");
    let at = match update {
        Entrant::None => return plain,
        Entrant::Earlier => (seat - 2, false),
        Entrant::Last => (seat - 1, true),
    };
    let (blocks, again) = entrant_chain(net, vote_slot, Some(at), last);
    assert_eq!(again, seat, "the update leaves the seat where it was");
    blocks
}

/// The verdicts on the entrant chains of `net`, one per vote slot, with `update`: the proofs
/// accepted, and a line for each chain with a proof the verifier did not accept as named.
fn entrant_verdicts(net: &Net, update: Entrant, last: u32) -> (usize, Vec<String>) {
    let genesis = genesis_point(net);
    let (mut accepted, mut failed) = (0, Vec::new());
    for vote_slot in [2, 4] {
        let blocks = timed_chain(net, vote_slot, update, last);
        let name = format!("fin4-update-timing-{update:?}-{vote_slot}");
        let (_scratch, store, rows, state) = stored(net, &blocks, &name);
        assert!(!rows.is_empty(), "the election took effect: {vote_slot}");
        let b = builder(net, &store, &state);
        let all = verdicts(net, &store, &b, (1, &genesis), 2..=b.finalized);
        let what = format!("{update:?}, vote in slot {vote_slot}");
        eprintln!(
            "VERDICTS {what}: accepted {}, waiting {}, refused {:?}, moved {:?}, points {:?}",
            all.accepted, all.waiting, all.refused, all.moved, all.points
        );
        accepted += all.accepted;
        if !all.clean() {
            failed.push(format!("{what}: refused {}", all.refused.len()));
        }
    }
    (accepted, failed)
}

#[test]
fn an_entrant_update_in_the_last_block_before_its_seat_is_proven_at_every_final_block() {
    let net = Arc::new(net_enforced(1));
    let mut failed = Vec::new();
    for update in [Entrant::None, Entrant::Earlier, Entrant::Last] {
        let (accepted, f) = entrant_verdicts(&net, update, 60);
        assert!(accepted > 0, "{update:?}");
        failed.extend(f);
    }
    assert!(failed.is_empty(), "{failed:?}");
}

/// Which validator updates its consensus key long after both elections.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Updater {
    /// A validator seated at the genesis block that holds a seat throughout (control).
    Genesis,
    /// The second elected (control).
    Second,
    /// The first elected.
    First,
}

/// The chain on `seats` seats: `extraseat` elected, `secondseat` voted for two slots after
/// `extraseat`'s seat, and `updater` updating its key long after both took effect; to `last`.
fn two_elections_chain(net: &Net, updater: Updater, last: u32) -> Vec<Vec<u8>> {
    let shape = Shape {
        last,
        vote: Some(2),
        ..Shape::default()
    };
    let shape = match updater {
        Updater::First => Shape {
            update: Some(40),
            ..shape
        },
        Updater::Second => Shape {
            second_update: Some(30),
            ..shape
        },
        Updater::Genesis => shape,
    };
    match updater {
        Updater::Genesis => genesis_update_chain(net, last),
        _ => shaped_chain(net, &shape),
    }
}

/// [`two_elections_chain`] where a validator seated at the genesis block, and in every round since,
/// updates its key instead.
fn genesis_update_chain(net: &Net, last: u32) -> Vec<Vec<u8>> {
    let mut chain = Lifted::new(net);
    let (first, second) = (net.others[0].address, net.others[2].address);
    let reg = chain.register(0, "extraseat");
    chain.accept(1, &[reg]);
    let vote = chain.vote(1, "extraseat");
    let reg = chain.register(2, "secondseat");
    chain.accept(2, &[vote, reg]);
    let seats = chain.seats();
    let (mut seated, mut voted, mut updated) = (None::<u32>, false, false);
    for slot in 3..=last {
        let order = chain.state.round().order().to_vec();
        if seated.is_none() && order.contains(&first) {
            seated = Some(slot);
        }
        let rel = seated.map(|s| slot - s);
        let mut txs = Vec::new();
        if !voted && rel.is_some_and(|r| r >= 2) {
            voted = true;
            txs.push(chain.vote(3, "secondseat"));
        }
        let keyed = (slot + 1) % seats != 0;
        if !updated && keyed && rel.is_some_and(|r| r >= 40) {
            let both = order.contains(&first) && order.contains(&second);
            let stayed = order
                .iter()
                .find(|a| net.validators.iter().any(|v| v.account.address == **a));
            if let (true, Some(genesis)) = (both, stayed.copied()) {
                updated = true;
                txs.push(chain.rotate(&genesis));
            }
        }
        chain.accept(slot, &txs);
    }
    assert!(updated, "a genesis validator updated its key");
    chain.blocks
}

/// The answers for the final blocks above the update on `seats` seats: how many proofs, how many
/// `TooManySilentSeats`, with every proof accepted as the builder named it.
fn two_elections_answers(seats: u32, updater: Updater) -> (usize, usize) {
    let net = Arc::new(net_enforced_seats(seats, 1));
    let last = 90 + 10 * seats;
    let blocks = two_elections_chain(&net, updater, last);
    let name = format!("fin4-update-two-{seats}-{updater:?}");
    let (_scratch, store, rows, state) = stored(&net, &blocks, &name);
    assert_eq!(rows.len(), 2, "two elections took effect: {rows:?}");
    let b = builder(&net, &store, &state);
    let genesis = genesis_point(&net);
    let trusted = at(&store, 1);
    let lo = rows[1].election_height;
    let (mut proofs, mut cut) = (0, 0);
    for height in lo..=b.finalized {
        match b.build(trusted, at(&store, height), false).expect("a read") {
            Built::Proof { .. } => proofs += 1,
            Built::TooManySilentSeats { .. } => cut += 1,
            _ => {}
        }
    }
    let all = verdicts(&net, &store, &b, (1, &genesis), lo..=b.finalized);
    assert_clean(&format!("{seats} seats, {updater:?}"), &all);
    eprintln!("ANSWERS {seats} seats, {updater:?}: proofs {proofs}, cut {cut}");
    (proofs, cut)
}

/// The three updaters on `seats` seats: only the first elected's update cut the count before.
fn two_elections_on(seats: u32) {
    let mut failed = Vec::new();
    for updater in [Updater::Genesis, Updater::Second, Updater::First] {
        let (proofs, cut) = two_elections_answers(seats, updater);
        if proofs == 0 || cut > 0 {
            failed.push(format!(
                "{seats} seats, {updater:?}: {proofs} proofs, {cut} cut"
            ));
        }
    }
    assert!(failed.is_empty(), "{failed:?}");
}

#[test]
fn an_update_of_the_first_of_two_elected_validators_is_proven_on_4_seats() {
    two_elections_on(4);
}

#[test]
fn an_update_of_the_first_of_two_elected_validators_is_proven_on_5_seats() {
    two_elections_on(5);
}

#[test]
fn an_update_of_the_first_of_two_elected_validators_is_proven_on_6_seats() {
    two_elections_on(6);
}
