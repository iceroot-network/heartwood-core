//! The operations, received rows and records of the asset group, derived from real transactions
//! built with the production builders and signed with real keys (`api.md` section 5, `indexer.md`
//! sections 2.19 to 2.22 and 3). Every input is a legal transaction.

mod support;

use heartwood_crypto::assets::{EscrowId, SwapOffer, hash_lock, native_asset_id};
use heartwood_indexer::assets::{AssetError, AssetRows, Env, LockFact, LockTerms, derive};
use heartwood_indexer::effects::Sign;
use heartwood_primitives::{Amount, AssetId};
use support::*;

const CHAIN: (u64, [u8; 32]) = (27_668, [0x44; 32]);

fn no_lock(_: &[u8; 32]) -> Option<LockFact> {
    None
}

fn address_of(actor: &Actor) -> [u8; 32] {
    *actor.address.as_bytes()
}

/// The id the creation by `creator` with nonce `nonce` derives on the chain of these tests.
fn asset_of(creator: &Actor, nonce: u64) -> [u8; 32] {
    *native_asset_id(CHAIN.0, &CHAIN.1, &creator.address, nonce).as_bytes()
}

#[test]
fn a_creation_credits_the_list_then_the_creator_and_names_the_new_asset() {
    let (creator, alice, bob) = (actor(), actor(), actor());
    let transaction = sign_assets(&creator, 1, 5, |b| {
        b.asset_create(
            "Gold",
            "GLD",
            6,
            1_000,
            None,
            &[(alice.address, 300), (bob.address, 200)],
        )
        .unwrap()
    });
    let mut env = Env::new(Some(CHAIN), &no_lock);
    let mut rows = AssetRows::default();
    let derived = derive(3, &transaction, &mut env, &mut rows)
        .unwrap()
        .expect("a creation is of the asset group");
    let asset = asset_of(&creator, 1);

    // The fee, the list in recipient order, then the creator's remainder.
    let kinds: Vec<&str> = derived.operations.iter().map(|op| op.kind).collect();
    assert_eq!(
        kinds,
        ["FEE", "ASSET_CREATE", "ASSET_CREATE", "ASSET_CREATE"]
    );
    let credited: Vec<([u8; 32], u128)> = derived.operations[1..]
        .iter()
        .map(|op| (op.address, op.change.unwrap().amount))
        .collect();
    let mut list = vec![(address_of(&alice), 300), (address_of(&bob), 200)];
    list.sort_unstable();
    list.push((address_of(&creator), 500));
    assert_eq!(credited, list);
    assert!(
        derived.operations[1..]
            .iter()
            .all(|op| op.change.unwrap().asset == asset && op.change.unwrap().sign == Sign::Credit)
    );

    // One received row per credit, in the same order, from the creator.
    assert_eq!(derived.credits.len(), 3);
    for (credit, (address, amount)) in derived.credits.iter().zip(&list) {
        assert_eq!(credit.kind, "asset_create");
        assert_eq!(credit.index, 3);
        assert_eq!((credit.address, credit.amount), (*address, *amount));
        assert_eq!(credit.sender, Some(address_of(&creator)));
        assert_eq!(credit.asset, asset);
    }

    // The table of native assets is written from the body.
    assert_eq!(rows.assets.len(), 1);
    let created = &rows.assets[0];
    assert_eq!(created.asset, asset);
    assert_eq!((created.symbol.as_str(), created.decimals), ("GLD", 6));
    assert_eq!(created.creator, address_of(&creator));
    assert_eq!(created.tx_id, transaction.id().0);
    assert_eq!(created.position, 3);
    assert_eq!(rows.named, vec![(3, asset)]);
}

#[test]
fn a_creation_with_an_empty_list_credits_the_whole_supply_to_the_creator() {
    let creator = actor();
    let transaction = sign_assets(&creator, 4, 0, |b| {
        b.asset_create("Gold", "GLD", 0, 77, None, &[]).unwrap()
    });
    let mut rows = AssetRows::default();
    let derived = derive(
        0,
        &transaction,
        &mut Env::new(Some(CHAIN), &no_lock),
        &mut rows,
    )
    .unwrap()
    .unwrap();
    // No fee operation for a fee of zero.
    assert_eq!(derived.operations.len(), 1);
    assert_eq!(derived.credits.len(), 1);
    assert_eq!(derived.credits[0].amount, 77);
    assert_eq!(derived.credits[0].address, address_of(&creator));
    assert_eq!(rows.assets[0].asset, asset_of(&creator, 4));
}

#[test]
fn a_creation_on_an_unknown_chain_is_refused_not_guessed() {
    let creator = actor();
    let transaction = sign_assets(&creator, 1, 0, |b| {
        b.asset_create("Gold", "GLD", 0, 1, None, &[]).unwrap()
    });
    let refused = derive(
        0,
        &transaction,
        &mut Env::new(None, &no_lock),
        &mut AssetRows::default(),
    );
    assert_eq!(refused.unwrap_err(), AssetError::NoChain);
}

#[test]
fn time_locks_open_one_lock_per_entry_and_a_claim_credits_each_recipient() {
    let (alice, bob, carol) = (actor(), actor(), actor());
    let asset = AssetId::from_bytes([9; 32]);
    let opened = sign_assets(&alice, 2, 3, |b| {
        b.time_lock_transfer(asset, &[(bob.address, 100, 10), (carol.address, 50, 20)])
            .unwrap()
    });
    let mut env = Env::new(Some(CHAIN), &no_lock);
    let mut rows = AssetRows::default();
    let derived = derive(0, &opened, &mut env, &mut rows).unwrap().unwrap();
    // The sender is debited each entry and nobody is credited: the units are in escrow.
    let kinds: Vec<&str> = derived.operations.iter().map(|op| op.kind).collect();
    assert_eq!(kinds, ["FEE", "TIME_LOCK_TRANSFER", "TIME_LOCK_TRANSFER"]);
    assert!(
        derived.operations[1..]
            .iter()
            .all(|op| op.change.unwrap().sign == Sign::Debit && op.address == address_of(&alice))
    );
    assert!(derived.credits.is_empty());
    assert_eq!(rows.locks.len(), 2);
    let ids = [
        EscrowId::time_lock(&opened.id(), 0),
        EscrowId::time_lock(&opened.id(), 1),
    ];
    for (lock, (id, (recipient, amount, slot))) in rows
        .locks
        .iter()
        .zip(ids.iter().zip([(&bob, 100_u128, 10_u32), (&carol, 50, 20)]))
    {
        assert_eq!(lock.id, *id.as_bytes());
        assert_eq!(lock.terms, LockTerms::TimeLock { unlock_slot: slot });
        assert_eq!(lock.fact.amount, amount);
        assert_eq!(lock.fact.recipient, address_of(recipient));
        assert_eq!(lock.fact.sender, address_of(&alice));
        assert_eq!(lock.fact.asset, *asset.as_bytes());
    }

    // A claim in the same block reads the locks the block opened.
    let claim = sign_assets(&bob, 2, 1, |b| b.time_lock_claim(asset, &ids).unwrap());
    let derived = derive(1, &claim, &mut env, &mut rows).unwrap().unwrap();
    let credited: Vec<([u8; 32], u128)> = derived.operations[1..]
        .iter()
        .map(|op| (op.address, op.change.unwrap().amount))
        .collect();
    assert_eq!(
        credited,
        [(address_of(&bob), 100), (address_of(&carol), 50)]
    );
    let rows_of_claim: Vec<_> = derived
        .credits
        .iter()
        .map(|credit| (credit.kind, credit.address, credit.sender))
        .collect();
    assert_eq!(
        rows_of_claim,
        [
            (
                "time_lock_claim",
                address_of(&bob),
                Some(address_of(&alice))
            ),
            (
                "time_lock_claim",
                address_of(&carol),
                Some(address_of(&alice))
            ),
        ]
    );
    assert_eq!(rows.closures.len(), 2);
    assert_eq!(rows.closures[0].id, *ids[0].as_bytes());
    assert!(
        rows.closures
            .iter()
            .all(|closure| !closure.refunded && closure.secret.is_none())
    );
}

#[test]
fn a_claim_reads_a_lock_of_an_earlier_block_from_the_index() {
    let bob = actor();
    let asset = AssetId::from_bytes([9; 32]);
    let id = EscrowId::from_bytes([0x61; 32]);
    let held = move |key: &[u8; 32]| {
        (key == id.as_bytes()).then_some(LockFact {
            asset: [9; 32],
            amount: 400,
            sender: [1; 32],
            recipient: [2; 32],
        })
    };
    let claim = sign_assets(&bob, 2, 0, |b| b.time_lock_claim(asset, &[id]).unwrap());
    let mut rows = AssetRows::default();
    let derived = derive(5, &claim, &mut Env::new(Some(CHAIN), &held), &mut rows)
        .unwrap()
        .unwrap();
    // The claim credits the lock's recipient, whoever sent the claim.
    assert_eq!(derived.operations.len(), 1);
    assert_eq!(derived.operations[0].address, [2; 32]);
    assert_eq!(derived.operations[0].change.unwrap().amount, 400);
    assert_eq!(derived.credits[0].sender, Some([1; 32]));
    assert_eq!(rows.closures[0].position, 5);
}

#[test]
fn a_claim_of_a_lock_the_index_does_not_hold_is_refused() {
    let bob = actor();
    let id = EscrowId::from_bytes([0x62; 32]);
    let claim = sign_assets(&bob, 2, 0, |b| {
        b.htlc_claim(AssetId::from_bytes([9; 32]), id, [1; 32])
            .unwrap()
    });
    let refused = derive(
        0,
        &claim,
        &mut Env::new(Some(CHAIN), &no_lock),
        &mut AssetRows::default(),
    );
    assert_eq!(refused.unwrap_err(), AssetError::UnknownLock([0x62; 32]));
}

#[test]
fn a_hash_lock_is_claimed_with_its_secret_or_refunded_to_its_sender() {
    let (alice, bob) = (actor(), actor());
    let asset = AssetId::from_bytes([9; 32]);
    let secret = [7_u8; 32];
    let opened = sign_assets(&alice, 2, 0, |b| {
        b.htlc_lock(asset, bob.address, 40, hash_lock(&secret), 100)
            .unwrap()
    });
    let id = EscrowId::htlc(&opened.id());
    let mut env = Env::new(Some(CHAIN), &no_lock);
    let mut rows = AssetRows::default();
    let derived = derive(0, &opened, &mut env, &mut rows).unwrap().unwrap();
    assert_eq!(derived.operations.len(), 1);
    assert_eq!(derived.operations[0].change.unwrap().sign, Sign::Debit);
    assert_eq!(
        rows.locks[0].terms,
        LockTerms::Htlc {
            hash_lock: hash_lock(&secret),
            expiry_height: 100
        }
    );
    assert_eq!(rows.locks[0].id, *id.as_bytes());

    let claim = sign_assets(&bob, 2, 0, |b| b.htlc_claim(asset, id, secret).unwrap());
    let derived = derive(1, &claim, &mut env, &mut rows).unwrap().unwrap();
    assert_eq!(derived.operations[0].address, address_of(&bob));
    assert_eq!(derived.credits[0].kind, "htlc_claim");
    assert_eq!(derived.credits[0].address, address_of(&bob));
    assert_eq!(rows.closures[0].secret, Some(secret));
    assert!(!rows.closures[0].refunded);

    // A refund (of another lock of the same block) credits the sender, who is also the sender of
    // the row.
    let refund = sign_assets(&alice, 3, 0, |b| b.htlc_refund(asset, id).unwrap());
    let derived = derive(2, &refund, &mut env, &mut rows).unwrap().unwrap();
    assert_eq!(derived.operations[0].address, address_of(&alice));
    assert_eq!(derived.credits[0].kind, "htlc_refund");
    assert_eq!(derived.credits[0].address, address_of(&alice));
    assert_eq!(derived.credits[0].sender, Some(address_of(&alice)));
    assert!(rows.closures[1].refunded);
    assert_eq!(rows.closures[1].secret, None);
}

#[test]
fn a_swap_is_two_pairs_and_two_received_rows_with_the_taker_first() {
    let (maker, taker) = (actor(), actor());
    let gold = AssetId::from_bytes([9; 32]);
    let offer = SwapOffer::new(maker.address, gold, 10, AssetId::ROOT, 25, 500, 7).unwrap();
    let transaction = sign_assets(&taker, 2, 2, |b| {
        let witness = witness_of(b, &offer, &maker);
        b.swap(offer, witness).unwrap()
    });
    let mut rows = AssetRows::default();
    let derived = derive(
        4,
        &transaction,
        &mut Env::new(Some(CHAIN), &no_lock),
        &mut rows,
    )
    .unwrap()
    .unwrap();
    // The fee, then the taker pays the want side to the maker, then the maker pays the give side
    // to the taker; each credit names its debit.
    let ops = &derived.operations;
    assert_eq!(ops.len(), 5);
    let parts: Vec<_> = ops[1..]
        .iter()
        .map(|op| {
            let change = op.change.unwrap();
            (
                op.address,
                change.sign,
                change.asset,
                change.amount,
                op.related,
            )
        })
        .collect();
    assert_eq!(
        parts,
        [
            (address_of(&taker), Sign::Debit, [0; 32], 25, None),
            (address_of(&maker), Sign::Credit, [0; 32], 25, Some(1)),
            (address_of(&maker), Sign::Debit, [9; 32], 10, None),
            (address_of(&taker), Sign::Credit, [9; 32], 10, Some(3)),
        ]
    );
    assert!(ops[1..].iter().all(|op| op.kind == "SWAP"));
    // The received rows: the taker's credit (the give asset), then the maker's (the want asset).
    assert_eq!(derived.credits.len(), 2);
    assert_eq!(
        (
            derived.credits[0].address,
            derived.credits[0].asset,
            derived.credits[0].amount,
            derived.credits[0].sender
        ),
        (address_of(&taker), [9; 32], 10, Some(address_of(&maker)))
    );
    assert_eq!(
        (
            derived.credits[1].address,
            derived.credits[1].asset,
            derived.credits[1].amount,
            derived.credits[1].sender
        ),
        (address_of(&maker), [0; 32], 25, Some(address_of(&taker)))
    );
    assert!(derived.credits.iter().all(|credit| credit.kind == "swap"));
    // The swap table.
    let swap = rows.swaps[0];
    assert_eq!(swap.offer_id, *offer.id().as_bytes());
    assert_eq!(
        (swap.maker, swap.taker),
        (address_of(&maker), address_of(&taker))
    );
    assert_eq!((swap.give_asset, swap.give_amount), ([9; 32], 10));
    assert_eq!((swap.want_asset, swap.want_amount), ([0; 32], 25));
    assert_eq!(swap.position, 4);
    // Both assets are named by the transaction.
    assert!(rows.named.contains(&(4, [9; 32])));
    assert!(rows.named.contains(&(4, [0; 32])));
}

#[test]
fn an_exit_burns_from_the_sender_and_the_metadata_and_authority_operations_credit_nobody() {
    let alice = actor();
    let asset = AssetId::from_bytes([9; 32]);
    let exit = sign_assets(&alice, 2, 1, |b| b.asset_exit(asset, 12).unwrap());
    let mut rows = AssetRows::default();
    let derived = derive(0, &exit, &mut Env::new(Some(CHAIN), &no_lock), &mut rows)
        .unwrap()
        .unwrap();
    assert_eq!(derived.operations.len(), 2);
    assert_eq!(derived.operations[1].kind, "ASSET_EXIT");
    assert_eq!(derived.operations[1].change.unwrap().sign, Sign::Debit);
    assert_eq!(derived.operations[1].change.unwrap().amount, 12);
    assert!(derived.credits.is_empty());
    assert_eq!(rows.named, vec![(0, [9; 32])]);
}

#[test]
fn a_transaction_outside_the_asset_group_is_not_derived_here() {
    let (alice, bob) = (actor(), actor());
    let transfer = sign_assets(&alice, 2, 1, |b| {
        b.transfer(&[(bob.address, Amount::new(5))]).unwrap()
    });
    let mut rows = AssetRows::default();
    assert!(
        derive(
            0,
            &transfer,
            &mut Env::new(Some(CHAIN), &no_lock),
            &mut rows
        )
        .unwrap()
        .is_none()
    );
    assert!(rows.is_empty());
}
