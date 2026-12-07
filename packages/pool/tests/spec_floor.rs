//! The pool's fee floor against the worked values of `fees.md` (section 5), written as the
//! specification gives them (units of `minFee`), not computed by the function under test: a
//! transaction paying one base unit less is refused `fee_too_low`, one paying the floor is
//! admitted. Every transaction is made and signed honestly.

mod common;

use common::*;
use heartwood_crypto::transactions::MemberKey;
use heartwood_pool::PoolCode;

/// `dynamicFees.minFee` of the test milestone and of the first milestone entry of the network.
const MIN_FEE: u128 = 31_250_000_000_000;

#[test]
fn a_transfer_with_its_key_on_record_pays_316_units() {
    let mut world = World::new();
    let (a, b) = (Actor::new(), Actor::new());
    world.activate(&a, 100 * ONE_ROOT);
    let dir = TempDir::new("spec-floor-transfer");
    let mut pool = pool_in(&dir, |_| {});
    let floor = 316 * MIN_FEE;
    assert_eq!(floor, 9_875_000_000_000_000, "0.009875 ROOT");
    let low = world.transfer_with_fee(&a, 2, b.address, floor - 1);
    let refused = post(&mut pool, &mut world, &low).expect_err("one base unit below the floor");
    assert_eq!(refused.refusal.code, PoolCode::LowFee);
    assert_eq!(refused.refusal.reason, "fee_too_low");
    let at = world.transfer_with_fee(&a, 2, b.address, floor);
    post(&mut pool, &mut world, &at).expect("the floor of fees.md");
    assert_eq!(at.bytes().len(), 3_462, "the length fees.md works from");
}

#[test]
fn the_first_transaction_of_an_account_pays_for_the_key_it_carries() {
    let mut world = World::new();
    let (a, b) = (Actor::new(), Actor::new());
    world.fund(a.address, 100 * ONE_ROOT);
    let dir = TempDir::new("spec-floor-first");
    let mut pool = pool_in(&dir, |_| {});
    let floor = 1_292 * MIN_FEE;
    let low = world.transfer_with_fee(&a, 1, b.address, floor - 1);
    assert_eq!(low.bytes().len(), 5_414, "the length fees.md works from");
    assert_eq!(
        reason(&post(&mut pool, &mut world, &low)),
        Some("fee_too_low")
    );
    let at = world.transfer_with_fee(&a, 1, b.address, floor);
    post(&mut pool, &mut world, &at).expect("the floor of fees.md");
}

#[test]
fn a_name_register_pays_4_000_193_units() {
    let mut world = World::new();
    let a = Actor::new();
    world.activate(&a, 400 * ONE_ROOT);
    let dir = TempDir::new("spec-floor-name");
    let mut pool = pool_in(&dir, |_| {});
    let floor = 4_000_193 * MIN_FEE;
    let make = |fee| {
        world.make(a.address, 2, &[(0, &a.secret)], Some(fee), &|b| {
            b.name_register("alice").expect("a name")
        })
    };
    let (low, high) = (make(floor - 1), make(floor));
    assert_eq!(low.bytes().len(), 3_386, "the length fees.md works from");
    assert_eq!(
        reason(&post(&mut pool, &mut world, &low)),
        Some("fee_too_low")
    );
    post(&mut pool, &mut world, &high).expect("the floor of fees.md");
}

#[test]
fn a_name_claim_of_a_one_key_holder_pays_4_001_349_units() {
    let mut world = World::new();
    let (holder, claimant) = (Actor::new(), Actor::new());
    world.activate(&holder, 400 * ONE_ROOT);
    let register = world.tx(&holder, 2, &|b| b.name_register("alice").expect("a name"));
    world.confirm(&register).expect("a name");
    world.fund(claimant.address, 300 * ONE_ROOT);
    let dir = TempDir::new("spec-floor-claim");
    let mut pool = pool_in(&dir, |_| {});
    let floor = 4_001_349 * MIN_FEE;
    let make = |fee| {
        world.make(
            claimant.address,
            1,
            &[(0, &claimant.secret)],
            Some(fee),
            &|b| {
                let authorization = b
                    .authorize_name_claim(
                        "alice",
                        holder.address,
                        2,
                        1_000_000,
                        &[MemberKey {
                            member: 0,
                            secret: &holder.secret,
                        }],
                    )
                    .expect("an authorization");
                b.name_claim("alice", holder.address, 2, 1_000_000, authorization)
                    .expect("a claim")
            },
        )
    };
    let (low, high) = (make(floor - 1), make(floor));
    assert_eq!(low.bytes().len(), 8_698, "the length fees.md works from");
    assert_eq!(
        reason(&post(&mut pool, &mut world, &low)),
        Some("fee_too_low")
    );
    post(&mut pool, &mut world, &high).expect("the floor of fees.md");
}
