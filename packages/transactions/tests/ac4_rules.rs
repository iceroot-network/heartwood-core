//! The rules of the swap (`docs/spec/assets.md` section 11, "The swap"): the taker submits the
//! maker's signed offer; the checks run cheap first and the offer's witness last; the four balance
//! moves, the maker's nonce and the maker's carried key are effects. Through the production staged
//! judgement, with offers signed honestly by test keys.

mod ac_world;

use ac_world::{Actor, ONE_ROOT, ROOT, World, asset_of};
use heartwood_crypto::assets::SwapOffer;
use heartwood_crypto::transactions::MemberKey;
use heartwood_crypto::transactions::builders::Builder;
use heartwood_primitives::AssetId;
use heartwood_state::finality::stall::Pause;

const HEIGHT: u32 = 5;
const EXPIRY: u32 = 400;

/// Alice holds 100 of an asset GOLD; Bob holds 100 of an asset SILV and ROOT; both have sent their
/// first transaction, so their keys are on chain.
fn market() -> (World, Actor, Actor, AssetId, AssetId) {
    let (mut alice, mut bob) = (Actor::new(), Actor::new());
    let mut world = World::full();
    world.fund(alice.address, 500 * ONE_ROOT);
    world.fund(bob.address, 500 * ONE_ROOT);
    let (gold, silver) = (asset_of(&alice.address, 1), asset_of(&bob.address, 1));
    world
        .send(2, &mut alice, &|b| {
            b.asset_create("Gold", "GLD", 0, 100, None, &[]).unwrap()
        })
        .expect("gold");
    world
        .send(2, &mut bob, &|b| {
            b.asset_create("Silver", "SLV", 0, 100, None, &[]).unwrap()
        })
        .expect("silver");
    (world, alice, bob, gold, silver)
}

/// The offer of `maker` and its witness, signed by `signer` (the maker's own key unless the test
/// signs with another).
struct Offer {
    offer: SwapOffer,
    witness: Vec<heartwood_crypto::transactions::Witness>,
}

fn offer(
    world: &World,
    maker: &Actor,
    signer: &Actor,
    terms: (AssetId, u128, AssetId, u128),
    expiry: u32,
    nonce: u64,
    carry: bool,
) -> Offer {
    let offer = SwapOffer::new(
        maker.address,
        terms.0,
        terms.1,
        terms.2,
        terms.3,
        expiry,
        nonce,
    )
    .expect("an offer");
    let builder = Builder::new(
        maker.address,
        1,
        heartwood_primitives::Amount::new(0),
        &world.scope,
        &world.rules,
    );
    let witness = builder
        .sign_offer(
            &offer,
            &[MemberKey {
                member: 0,
                secret: &signer.secret,
            }],
            carry,
        )
        .expect("signed");
    Offer { offer, witness }
}

fn take(
    world: &mut World,
    taker: &mut Actor,
    offer: &Offer,
) -> Result<(), heartwood_transactions::errors::TxError> {
    world.send(HEIGHT, taker, &|b| {
        b.swap(offer.offer, offer.witness.clone()).expect("a swap")
    })
}

#[test]
fn a_swap_moves_both_assets_advances_the_makers_nonce_and_costs_the_taker_the_fee() {
    let (mut world, alice, mut bob, gold, silver) = market();
    // Alice has sent one transaction: her nonce is 1, and the offer names it.
    let signed = offer(
        &world,
        &alice,
        &alice,
        (gold, 10, silver, 4),
        EXPIRY,
        1,
        false,
    );
    let before = world.balance(bob.address, ROOT);
    take(&mut world, &mut bob, &signed).expect("the swap");
    assert_eq!(world.balance(alice.address, gold), 90);
    assert_eq!(world.balance(alice.address, silver), 4);
    assert_eq!(world.balance(bob.address, gold), 10);
    assert_eq!(world.balance(bob.address, silver), 96);
    assert_eq!(world.ledger.account(&alice.address).unwrap().nonce(), 2);
    assert!(
        before > world.balance(bob.address, ROOT),
        "the taker paid the fee in ROOT"
    );
    world.check(HEIGHT);
}

#[test]
fn a_swap_against_root_covers_the_want_amount_as_a_checked_sum_with_the_fee() {
    let (mut world, alice, mut bob, gold, _) = market();
    let signed = offer(
        &world,
        &alice,
        &alice,
        (gold, 10, ROOT, 3 * ONE_ROOT),
        EXPIRY,
        1,
        false,
    );
    let (a, b) = (
        world.balance(alice.address, ROOT),
        world.balance(bob.address, ROOT),
    );
    take(&mut world, &mut bob, &signed).expect("the swap");
    assert_eq!(world.balance(alice.address, ROOT), a + 3 * ONE_ROOT);
    assert!(world.balance(bob.address, ROOT) < b - 3 * ONE_ROOT);
    // A want amount past the taker's ROOT balance is insufficient_balance of stage 4.
    let big = offer(
        &world,
        &alice,
        &alice,
        (gold, 10, ROOT, 900 * ONE_ROOT),
        EXPIRY,
        2,
        false,
    );
    let verdict = take(&mut world, &mut bob, &big);
    assert_eq!(World::code(verdict), Some("insufficient_balance"));
    world.check(HEIGHT);
}

#[test]
fn a_maker_with_no_key_on_chain_carries_it_and_the_swap_binds_it() {
    let (mut world, _, mut bob, _, silver) = market();
    let mut dora = Actor::new();
    // Dora has never sent: no key, no nonce, but she holds a balance a swap may take.
    world.fund(dora.address, 5 * ONE_ROOT);
    let signed = offer(
        &world,
        &dora,
        &dora,
        (ROOT, ONE_ROOT, silver, 2),
        EXPIRY,
        0,
        true,
    );
    take(&mut world, &mut bob, &signed).expect("the swap");
    assert_eq!(world.ledger.account(&dora.address).unwrap().nonce(), 1);
    assert_eq!(world.balance(dora.address, silver), 2);
    // Her key is bound: her next transaction is nonce 2 and carries no key.
    dora.next_nonce = 2;
    world
        .send(HEIGHT, &mut dora, &|b| {
            b.burn(heartwood_primitives::Amount::new(ac_world::BURN_MINIMUM))
                .unwrap()
        })
        .expect("her own transaction");
    world.check(HEIGHT);
}

#[test]
fn the_codes_of_a_swap_in_the_order_of_the_rule() {
    let (mut world, alice, mut bob, gold, silver) = market();
    let unknown = AssetId::from_bytes([0x77; 32]);
    let mallory = Actor::new();
    let cases: Vec<(Offer, &str)> = vec![
        // Cheap checks first: the maker is the taker is judged before the assets.
        (
            offer(&world, &bob, &bob, (silver, 1, gold, 1), EXPIRY, 1, false),
            "swap_self_trade",
        ),
        (
            offer(
                &world,
                &alice,
                &alice,
                (unknown, 1, silver, 1),
                EXPIRY,
                1,
                false,
            ),
            "asset_not_found",
        ),
        (
            offer(
                &world,
                &alice,
                &alice,
                (gold, 1, silver, 1),
                HEIGHT,
                1,
                false,
            ),
            "offer_expired",
        ),
        (
            offer(
                &world,
                &alice,
                &alice,
                (gold, 1, silver, 1),
                EXPIRY,
                7,
                false,
            ),
            "offer_nonce_mismatch",
        ),
        (
            offer(
                &world,
                &alice,
                &alice,
                (gold, 1, silver, 1),
                EXPIRY,
                u64::MAX,
                false,
            ),
            "offer_nonce_mismatch",
        ),
        // The maker has keys on chain: no key is carried.
        (
            offer(
                &world,
                &alice,
                &alice,
                (gold, 1, silver, 1),
                EXPIRY,
                1,
                true,
            ),
            "offer_key_mismatch",
        ),
        (
            offer(
                &world,
                &alice,
                &alice,
                (gold, 101, silver, 1),
                EXPIRY,
                1,
                false,
            ),
            "maker_insufficient_balance",
        ),
        (
            offer(
                &world,
                &alice,
                &alice,
                (gold, 1, silver, 101),
                EXPIRY,
                1,
                false,
            ),
            "insufficient_balance",
        ),
        // Signed by another key: the offer's witness is judged last.
        (
            offer(
                &world,
                &alice,
                &mallory,
                (gold, 1, silver, 1),
                EXPIRY,
                1,
                false,
            ),
            "offer_invalid_signature",
        ),
    ];
    for (signed, want) in &cases {
        let verdict = take(&mut world, &mut bob, signed);
        assert_eq!(World::code(verdict), Some(*want), "{want}");
    }
    world.check(HEIGHT);
}

#[test]
fn the_makers_own_transaction_cancels_every_open_offer_it_signed() {
    let (mut world, mut alice, mut bob, gold, silver) = market();
    let signed = offer(
        &world,
        &alice,
        &alice,
        (gold, 10, silver, 4),
        EXPIRY,
        1,
        false,
    );
    // Any transaction by the maker advances the nonce the offer names.
    world
        .send(HEIGHT, &mut alice, &|b| b.authority_renounce(gold).unwrap())
        .expect("her own transaction");
    let verdict = take(&mut world, &mut bob, &signed);
    assert_eq!(World::code(verdict), Some("offer_nonce_mismatch"));
    world.check(HEIGHT);
}

#[test]
fn a_swap_is_refused_in_a_paused_block() {
    let (mut world, alice, mut bob, gold, silver) = market();
    let signed = offer(
        &world,
        &alice,
        &alice,
        (gold, 10, silver, 4),
        EXPIRY,
        1,
        false,
    );
    let tx = world.make(HEIGHT, &bob, bob.next_nonce, None, &|b| {
        b.swap(signed.offer, signed.witness.clone()).unwrap()
    });
    assert_eq!(
        World::code(world.apply_paused(HEIGHT, &tx, Pause::Paused)),
        Some("paused")
    );
    bob.next_nonce += 0;
    world.check(HEIGHT);
}
