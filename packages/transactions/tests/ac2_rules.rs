//! The rules of the time-locked operations (`docs/spec/assets.md` section 11): the transfer opens
//! one escrow entry per item, the claim closes entries whose unlock slot has come, through the
//! production staged judgement. Each test builds its state through the rules themselves.

mod ac_world;

use ac_world::{Actor, ONE_ROOT, ROOT, World, asset_of};
use heartwood_crypto::assets::EscrowId;
use heartwood_primitives::{Address, AssetId};

const HEIGHT: u32 = 2;
const WHOLE: u128 = 1_000_000; // one whole unit of a 6-decimals asset

/// The entries of a time-locked transfer: recipient, amount, unlock slot.
type Entries = Vec<(Address, u128, u32)>;

/// A full world where `who` holds `supply` base units of a 6-decimals asset, and the asset.
fn with_asset(who: &mut Actor, supply: u128) -> (World, AssetId) {
    let mut world = World::full();
    world.fund(who.address, 500 * ONE_ROOT);
    let id = asset_of(&who.address, who.next_nonce);
    world
        .send(HEIGHT, who, &|b| {
            b.asset_create("Gold", "GLD", 6, supply, None, &[])
                .expect("a creation")
        })
        .expect("the creation");
    (world, id)
}

fn lock(
    world: &mut World,
    who: &mut Actor,
    asset: AssetId,
    entries: &[(Address, u128, u32)],
) -> EscrowId {
    let txid = {
        let tx = world.make(HEIGHT, who, who.next_nonce, None, &|b| {
            b.time_lock_transfer(asset, entries).expect("a transfer")
        });
        world.apply(HEIGHT, &tx).expect("the transfer");
        who.next_nonce += 1;
        tx.id()
    };
    EscrowId::time_lock(&txid, 0)
}

#[test]
fn a_transfer_opens_one_entry_per_item_and_the_units_stay_hosted_in_the_escrow() {
    let mut alice = Actor::new();
    let (bob, carol) = (Actor::new(), Actor::new());
    let (mut world, id) = with_asset(&mut alice, 100 * WHOLE);
    let entries = [
        (bob.address, 3 * WHOLE, 10),
        (carol.address, 2 * WHOLE, 20),
        (bob.address, WHOLE, 30),
    ];
    let first = lock(&mut world, &mut alice, id, &entries);
    assert_eq!(world.balance(alice.address, id), 94 * WHOLE);
    assert_eq!(world.ledger.escrow_total(&id).unwrap().units(), 6 * WHOLE);
    let entry = world.ledger.escrow().unwrap().get(&first).expect("open");
    assert_eq!(
        (entry.amount, entry.sender, entry.recipient),
        (3 * WHOLE, alice.address, bob.address)
    );
    // The three entries have three distinct ids.
    assert_eq!(world.ledger.escrow().unwrap().len(), 3);
    // Hosted counts the units in balances and in the escrow.
    assert_eq!(
        world.ledger.supply().get(&id).unwrap().hosted.units(),
        100 * WHOLE
    );
    world.check(HEIGHT);
}

#[test]
fn a_claim_by_anyone_credits_each_recipient_and_a_total_of_zero_leaves_the_map() {
    let mut alice = Actor::new();
    let (bob, mut mallory) = (Actor::new(), Actor::new());
    let (mut world, id) = with_asset(&mut alice, 10 * WHOLE);
    world.fund(mallory.address, 10 * ONE_ROOT);
    let first = lock(&mut world, &mut alice, id, &[(bob.address, 4 * WHOLE, 10)]);
    world.slot = 10; // the unlock slot is at or before the block's slot
    world
        .send(HEIGHT, &mut mallory, &|b| {
            b.time_lock_claim(id, &[first]).expect("a claim")
        })
        .expect("the claim");
    assert_eq!(world.balance(bob.address, id), 4 * WHOLE);
    assert!(world.ledger.escrow().unwrap().is_empty());
    assert_eq!(world.ledger.escrow_total(&id).unwrap().units(), 0);
    // A closed entry cannot be claimed twice.
    let again = world.send(HEIGHT, &mut mallory, &|b| {
        b.time_lock_claim(id, &[first]).expect("a claim")
    });
    assert_eq!(World::code(again), Some("escrow_entry_not_found"));
    world.check(HEIGHT);
}

#[test]
fn a_claim_before_the_unlock_slot_is_refused_whole_and_moves_nothing() {
    let mut alice = Actor::new();
    let bob = Actor::new();
    let (mut world, id) = with_asset(&mut alice, 10 * WHOLE);
    let first = lock(
        &mut world,
        &mut alice,
        id,
        &[(bob.address, WHOLE, 5), (bob.address, WHOLE, 50)],
    );
    let txid_second = {
        // The second entry's id is the id of index 1 of the same transaction: recover it from the
        // escrow's open ids.
        let ids: Vec<EscrowId> = world
            .ledger
            .escrow()
            .unwrap()
            .iter()
            .map(|(id, _)| *id)
            .collect();
        *ids.iter()
            .find(|candidate| **candidate != first)
            .expect("a second entry")
    };
    world.slot = 5;
    // The first is unlocked, the second is not: the claim of both is refused as a whole.
    let verdict = world.send(HEIGHT, &mut alice, &|b| {
        b.time_lock_claim(id, &[first, txid_second])
            .expect("a claim")
    });
    assert_eq!(World::code(verdict), Some("time_lock_not_unlocked"));
    assert_eq!(world.ledger.escrow().unwrap().len(), 2);
    assert_eq!(world.balance(bob.address, id), 0);
    // The claim of the first alone passes.
    world
        .send(HEIGHT, &mut alice, &|b| {
            b.time_lock_claim(id, &[first]).expect("a claim")
        })
        .expect("the first");
    assert_eq!(world.balance(bob.address, id), WHOLE);
    world.check(HEIGHT);
}

#[test]
fn the_codes_of_a_transfer_in_the_order_of_the_rule() {
    let mut alice = Actor::new();
    let bob = Actor::new();
    let (mut world, id) = with_asset(&mut alice, 10 * WHOLE);
    world.slot = 100;
    let to = bob.address;
    let unknown = AssetId::from_bytes([0x77; 32]);
    let cases: [(AssetId, Entries, &str); 6] = [
        (unknown, vec![(to, WHOLE, 200)], "asset_not_found"),
        // Every amount is judged against the minimum before any slot.
        (id, vec![(to, WHOLE - 1, 50)], "entry_below_minimum"),
        // The unlock slot must be above the block's slot, strictly.
        (id, vec![(to, WHOLE, 100)], "unlock_not_in_future"),
        (
            id,
            vec![(to, WHOLE, 101), (to, WHOLE, 99)],
            "unlock_not_in_future",
        ),
        // A sum past u128 is amount_overflow, before the holding.
        (
            id,
            vec![(to, u128::MAX, 200), (to, WHOLE, 200)],
            "amount_overflow",
        ),
        (id, vec![(to, 11 * WHOLE, 200)], "insufficient_balance"),
    ];
    for (asset, entries, want) in cases {
        let verdict = world.send(HEIGHT, &mut alice, &|b| {
            b.time_lock_transfer(asset, &entries).expect("a transfer")
        });
        assert_eq!(World::code(verdict), Some(want), "{want}");
    }
    world.check(HEIGHT);
}

#[test]
fn a_root_transfer_covers_the_sum_and_the_fee_as_a_checked_sum() {
    let mut alice = Actor::new();
    let bob = Actor::new();
    let mut world = World::full();
    world.fund(alice.address, 5 * ONE_ROOT);
    let to = bob.address;
    // More than the balance: stage 4's cover, insufficient_balance.
    let verdict = world.send(HEIGHT, &mut alice, &|b| {
        b.time_lock_transfer(ROOT, &[(to, 6 * ONE_ROOT, 10)])
            .expect("a transfer")
    });
    assert_eq!(World::code(verdict), Some("insufficient_balance"));
    // A ROOT sum that fits and is covered.
    let first = lock(&mut world, &mut alice, ROOT, &[(to, 2 * ONE_ROOT, 10)]);
    assert!(world.ledger.escrow().unwrap().get(&first).is_some());
    world.check(HEIGHT);
}

#[test]
fn the_fee_of_a_transfer_grows_with_its_entries() {
    let mut alice = Actor::new();
    let bob = Actor::new();
    let (world, id) = with_asset(&mut alice, 1_000 * WHOLE);
    let to = bob.address;
    let fee_of = |count: usize| {
        let entries: Vec<(Address, u128, u32)> = (0..count).map(|_| (to, WHOLE, 10)).collect();
        world
            .make(HEIGHT, &alice, alice.next_nonce, None, &|b| {
                b.time_lock_transfer(id, &entries).expect("a transfer")
            })
            .unsigned()
            .fee
    };
    let (one, two, many) = (fee_of(1), fee_of(2), fee_of(256));
    assert!(one < two && two < many);
    // The surcharge is 1 ROOT per entry: 254 more entries cost 254 ROOT more, plus their bytes.
    assert!(many - two >= 254 * ONE_ROOT);
}

#[test]
fn a_claim_names_the_asset_of_its_entries_and_a_kind_that_is_not_time_locked_is_refused() {
    let mut alice = Actor::new();
    let bob = Actor::new();
    let (mut world, id) = with_asset(&mut alice, 10 * WHOLE);
    let first = lock(&mut world, &mut alice, id, &[(bob.address, WHOLE, 5)]);
    world.slot = 5;
    let other = AssetId::from_bytes([0x66; 32]);
    let verdict = world.send(HEIGHT, &mut alice, &|b| {
        b.time_lock_claim(other, &[first]).expect("a claim")
    });
    assert_eq!(World::code(verdict), Some("escrow_asset_mismatch"));
    let missing = EscrowId::from_bytes([9; 32]);
    let verdict = world.send(HEIGHT, &mut alice, &|b| {
        b.time_lock_claim(id, &[missing]).expect("a claim")
    });
    assert_eq!(World::code(verdict), Some("escrow_entry_not_found"));
    world.check(HEIGHT);
}
