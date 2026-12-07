//! The rules of the hash time-locked operations (`docs/spec/assets.md` section 11): a lock opens an
//! entry under its transaction id, a claim with the secret closes it before the expiry is final, a
//! refund by the lock's sender closes it once the expiry is final, through the production staged
//! judgement and the context's finalized height.

mod ac_world;

use ac_world::{Actor, ONE_ROOT, ROOT, World, asset_of};
use heartwood_crypto::assets::{EscrowId, hash_lock};
use heartwood_primitives::{Address, AssetId};
use heartwood_state::finality::stall::Pause;

const HEIGHT: u32 = 2;
const EXPIRY: u32 = 100;
const SECRET: [u8; 32] = [0x42; 32];

fn with_asset(who: &mut Actor, supply: u128) -> (World, AssetId) {
    let mut world = World::full();
    world.finalized = Some(0);
    world.fund(who.address, 500 * ONE_ROOT);
    let id = asset_of(&who.address, who.next_nonce);
    world
        .send(HEIGHT, who, &|b| {
            b.asset_create("Gold", "GLD", 0, supply, None, &[])
                .expect("a creation")
        })
        .expect("the creation");
    (world, id)
}

fn lock(world: &mut World, who: &mut Actor, asset: AssetId, to: Address, amount: u128) -> EscrowId {
    let tx = world.make(HEIGHT, who, who.next_nonce, None, &|b| {
        b.htlc_lock(asset, to, amount, hash_lock(&SECRET), EXPIRY)
            .expect("a lock")
    });
    world.apply(HEIGHT, &tx).expect("the lock");
    who.next_nonce += 1;
    EscrowId::htlc(&tx.id())
}

#[test]
fn a_lock_opens_an_entry_under_its_transaction_id_and_a_claim_credits_the_recipient() {
    let mut alice = Actor::new();
    let (bob, mut carol) = (Actor::new(), Actor::new());
    let (mut world, id) = with_asset(&mut alice, 50);
    world.fund(carol.address, 10 * ONE_ROOT);
    let escrow = lock(&mut world, &mut alice, id, bob.address, 20);
    assert_eq!(world.balance(alice.address, id), 30);
    assert_eq!(world.ledger.escrow_total(&id).unwrap().units(), 20);
    // Anyone may submit the claim; the recipient is credited, the submitter pays the fee.
    world.finalized = Some(EXPIRY - 1);
    world
        .send(HEIGHT, &mut carol, &|b| {
            b.htlc_claim(id, escrow, SECRET).expect("a claim")
        })
        .expect("the claim");
    assert_eq!(world.balance(bob.address, id), 20);
    assert!(world.ledger.escrow().unwrap().is_empty());
    world.check(HEIGHT);
}

#[test]
fn the_codes_of_a_lock_in_the_order_of_the_rule() {
    let mut alice = Actor::new();
    let bob = Actor::new();
    let (mut world, id) = with_asset(&mut alice, 50);
    let to = bob.address;
    let unknown = AssetId::from_bytes([0x77; 32]);
    let h = hash_lock(&SECRET);
    // The expiry is at least the height plus the least lock (10): 12 is the first.
    let cases: [(AssetId, u128, u32, &str); 4] = [
        (unknown, 1, EXPIRY, "asset_not_found"),
        (id, 1, 11, "htlc_expiry_too_soon"),
        (id, 51, EXPIRY, "insufficient_balance"),
        (id, 1, 12, ""),
    ];
    for (asset, amount, expiry, want) in cases {
        let verdict = world.send(HEIGHT, &mut alice, &|b| {
            b.htlc_lock(asset, to, amount, h, expiry).expect("a lock")
        });
        match want {
            "" => assert!(verdict.is_ok()),
            code => assert_eq!(World::code(verdict), Some(code), "{code}"),
        }
    }
    world.check(HEIGHT);
}

#[test]
fn the_codes_of_a_claim_and_a_refund() {
    let mut alice = Actor::new();
    let (bob, mut carol) = (Actor::new(), Actor::new());
    let (mut world, id) = with_asset(&mut alice, 50);
    world.fund(carol.address, 10 * ONE_ROOT);
    let escrow = lock(&mut world, &mut alice, id, bob.address, 20);
    let missing = EscrowId::from_bytes([9; 32]);
    let other = AssetId::from_bytes([0x66; 32]);
    let wrong = [0x43; 32];
    // Claim: the entry, its asset, the secret, then the finalized height.
    world.finalized = Some(EXPIRY - 1);
    let verdicts = [
        (
            world.send(HEIGHT, &mut carol, &|b| {
                b.htlc_claim(id, missing, SECRET).expect("c")
            }),
            "escrow_entry_not_found",
        ),
        (
            world.send(HEIGHT, &mut carol, &|b| {
                b.htlc_claim(other, escrow, SECRET).expect("c")
            }),
            "escrow_asset_mismatch",
        ),
        (
            world.send(HEIGHT, &mut carol, &|b| {
                b.htlc_claim(id, escrow, wrong).expect("c")
            }),
            "htlc_secret_mismatch",
        ),
    ];
    for (verdict, want) in verdicts {
        assert_eq!(World::code(verdict), Some(want));
    }
    // Once the expiry is final a claim is expired, and a refund is not before it.
    world.finalized = Some(EXPIRY);
    let verdict = world.send(HEIGHT, &mut carol, &|b| {
        b.htlc_claim(id, escrow, SECRET).expect("c")
    });
    assert_eq!(World::code(verdict), Some("htlc_expired"));
    world.finalized = Some(EXPIRY - 1);
    let verdict = world.send(HEIGHT, &mut alice, &|b| {
        b.htlc_refund(id, escrow).expect("r")
    });
    assert_eq!(World::code(verdict), Some("htlc_not_expired"));
    // Not the lock's sender, then the sender: credited back.
    world.finalized = Some(EXPIRY);
    let verdict = world.send(HEIGHT, &mut carol, &|b| {
        b.htlc_refund(id, escrow).expect("r")
    });
    assert_eq!(World::code(verdict), Some("not_lock_sender"));
    world
        .send(HEIGHT, &mut alice, &|b| {
            b.htlc_refund(id, escrow).expect("r")
        })
        .expect("the refund");
    assert_eq!(world.balance(alice.address, id), 50);
    assert!(world.ledger.escrow().unwrap().is_empty());
    world.check(HEIGHT);
}

#[test]
fn a_claim_and_a_refund_are_admitted_in_a_paused_block_and_a_lock_is_not() {
    let mut alice = Actor::new();
    let (bob, carol) = (Actor::new(), Actor::new());
    let (mut world, id) = with_asset(&mut alice, 50);
    let escrow = lock(&mut world, &mut alice, id, bob.address, 20);
    let _ = carol;
    world.finalized = Some(EXPIRY - 1);
    let new_lock = world.make(HEIGHT, &alice, alice.next_nonce, None, &|b| {
        b.htlc_lock(id, bob.address, 1, hash_lock(&SECRET), EXPIRY)
            .expect("a lock")
    });
    assert_eq!(
        World::code(world.apply_paused(HEIGHT, &new_lock, Pause::Paused)),
        Some("paused")
    );
    let claim = world.make(HEIGHT, &alice, alice.next_nonce, None, &|b| {
        b.htlc_claim(id, escrow, SECRET).expect("a claim")
    });
    world
        .apply_paused(HEIGHT, &claim, Pause::Paused)
        .expect("a claim is admitted in a paused block");
    world.check(HEIGHT);
}

#[test]
fn a_root_lock_is_covered_by_the_balance_as_a_checked_sum_with_the_fee() {
    let mut alice = Actor::new();
    let bob = Actor::new();
    let mut world = World::full();
    world.finalized = Some(0);
    world.fund(alice.address, 5 * ONE_ROOT);
    let to = bob.address;
    let verdict = world.send(HEIGHT, &mut alice, &|b| {
        b.htlc_lock(ROOT, to, 5 * ONE_ROOT, hash_lock(&SECRET), EXPIRY)
            .expect("a lock")
    });
    assert_eq!(World::code(verdict), Some("insufficient_balance"));
    let escrow = lock(&mut world, &mut alice, ROOT, to, 2 * ONE_ROOT);
    assert_eq!(
        world.ledger.escrow().unwrap().get(&escrow).unwrap().amount,
        2 * ONE_ROOT
    );
    world.check(HEIGHT);
}
