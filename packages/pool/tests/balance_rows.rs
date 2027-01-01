//! The pool's limit on the work a transaction does on balances (`docs/spec/assets.md` section 13):
//! the rows of the accounts it writes, once for each credit. The rows of the sender alone refuse
//! nothing, a claim or a refund is never refused for rows, and what is over the limit waits and
//! goes into a block within bounds.
//!
//! Every transaction is made with the production builders and signed with a real key. The balances
//! are written straight to the ledger, as confirmed state; the blocks are applied with the rules of
//! a block, which know nothing of the pool's limit.

// The clock is read only to print how long a collation takes; no test depends on it.
#![allow(clippy::disallowed_types)]

mod common;

use std::sync::OnceLock;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use common::assets::*;
use common::*;
use heartwood_crypto::assets::{AssetName, AssetSymbol, Decimals, EscrowId, SwapOffer, hash_lock};
use heartwood_crypto::transactions::builders::Builder;
use heartwood_crypto::transactions::public_key_of;
use heartwood_crypto::transactions::types::Operation;
use heartwood_crypto::transactions::{MemberKey, Transaction, TransactionId, UnsignedTransaction};
use heartwood_pool::{Collated, Pool, PoolCode};
use heartwood_primitives::mldsa::MlDsaSeed;
use heartwood_primitives::{Address, Amount, AnySecretKey, AssetId};
use heartwood_state::assets::record::AssetRecord;
use heartwood_state::escrow::{EscrowEntry, EscrowKind};
use heartwood_state::finality::stall::Pause;
use heartwood_state::{ApplyContext, BlockScope, TransactionHandlers};
use heartwood_transactions::Handlers;

/// The limit of most tests.
const LIMIT: usize = 5;
/// How many transactions over the limit one sender may have waiting.
const WAITING: usize = 16;
/// The finalized height the pool and the blocks of these tests see.
const FINALIZED: u32 = 10;
/// The expiry height of a hash lock that can still be claimed.
const OPEN: u32 = 500;
/// Each balance the tests hand out, in base units.
const HELD: u128 = 1_000;
const SECRET: [u8; 32] = [7; 32];

/// The number `index` asset, registered on first use (no decimals).
fn asset(world: &mut World, index: usize) -> AssetId {
    let mut id = [0xa5; 32];
    id[..8].copy_from_slice(&(index as u64).to_be_bytes());
    let id = AssetId::from_bytes(id);
    if world.ledger.assets().expect("the layer").get(&id).is_none() {
        let record = AssetRecord::native(
            id,
            AssetName::parse(b"Test asset").expect("a name"),
            AssetSymbol::parse(b"TST").expect("a symbol"),
            Decimals::new(0).expect("decimals"),
            Address::from_bytes([0xcc; 32]),
        );
        world.ledger.register_native(record).expect("registered");
    }
    id
}

/// Give `to` a balance of each of the assets `from..until`: a row each.
fn hold(world: &mut World, to: Address, assets: std::ops::Range<usize>) {
    for index in assets {
        let id = asset(world, index);
        (world.ledger.credit_asset(to, id, Amount::new(HELD))).expect("a credit");
    }
}

/// An account with ROOT for fees that holds `rows` balances in all, ROOT's among them.
fn holder(world: &mut World, rows: usize) -> Actor {
    // `Actor::new` runs the verifier's self-test each time: once is enough for a test.
    static TESTED: OnceLock<Actor> = OnceLock::new();
    let _ = TESTED.get_or_init(Actor::new);
    let secret = AnySecretKey::MlDsa65(MlDsaSeed::generate().expect("a seed"));
    let address = Address::from_public_key(&public_key_of(&secret));
    let actor = Actor { secret, address };
    world.fund(actor.address, 10_000 * ONE_ROOT);
    hold(world, actor.address, 0..rows - 1);
    actor
}

/// An address that holds `rows` balances, ROOT not among them.
fn payee(world: &mut World, byte: u8, rows: usize) -> Address {
    let address = Address::from_bytes([byte; 32]);
    hold(world, address, 0..rows);
    address
}

fn rows(world: &World, address: Address) -> usize {
    (world.ledger.account(&address)).map_or(0, |account| account.balances().count())
}

/// Open the escrow entry number `id` of asset 0 on the ledger.
fn open(world: &mut World, id: u16, kind: EscrowKind, sender: &Actor, to: Address) -> EscrowId {
    let held = asset(world, 0);
    let mut bytes = [0x77; 32];
    bytes[..2].copy_from_slice(&id.to_be_bytes());
    let id = EscrowId::from_bytes(bytes);
    let entry = EscrowEntry {
        kind,
        asset: held,
        amount: 1,
        sender: sender.address,
        recipient: to,
    };
    (world.ledger.open_escrow_entry(id, entry)).expect("an entry");
    id
}

fn hash_locked(expiry_height: u32) -> EscrowKind {
    EscrowKind::Htlc {
        hash_lock: hash_lock(&SECRET),
        expiry_height,
    }
}

const UNLOCKED: EscrowKind = EscrowKind::TimeLock { unlock_slot: 1 };

type Body<'a> = &'a dyn Fn(&Builder<'_>) -> UnsignedTransaction<Operation>;

/// Post `transaction`: the refusal's reason when it is not taken.
fn offer(
    pool: &mut Pool,
    world: &mut World,
    transaction: &Transaction<Operation>,
) -> Result<TransactionId, &'static str> {
    let mut ctx = context(world, CLOCK, None, Some(FINALIZED), Pause::Free);
    post_in(pool, &mut ctx, transaction).map_err(|refused| {
        if refused.refusal.reason == "sender_pool_limit" {
            assert_eq!(refused.refusal.code, PoolCode::ExceedsMaxCount);
        }
        assert!(!refused.refusal.attributable, "{}", refused.refusal.reason);
        refused.refusal.reason
    })
}

fn collate(pool: &mut Pool, world: &mut World) -> Collated {
    let mut ctx = context(world, CLOCK, Some(CLOCK), Some(FINALIZED), Pause::Free);
    pool.collate(&mut ctx, &[]).expect("a collation")
}

/// Apply `transaction` with the rules of a block, which must take it.
fn apply(world: &mut World, transaction: &Transaction<Operation>) {
    let ctx = ApplyContext {
        height: world.tip + 1,
        params: world.milestones.at(world.tip + 1),
        scope: &world.scope,
        policy: &POLICY,
        slot: CLOCK,
        finalized_height: Some(FINALIZED),
    };
    let mut block = BlockScope::plain(Pause::Free);
    Handlers
        .apply(&ctx, &mut world.ledger, transaction, &mut block)
        .expect("valid in a block");
}

/// Forge the block the pool collates out of `known` and take what it holds out of the pool; the
/// transactions it holds.
fn forge(
    pool: &mut Pool,
    world: &mut World,
    known: &[Transaction<Operation>],
) -> Vec<TransactionId> {
    let collated = collate(pool, world);
    assert_eq!(collated.removed, vec![], "nothing is thrown out");
    let mut forged = Vec::new();
    for bytes in &collated.candidates {
        let transaction = (known.iter().find(|known| known.bytes() == bytes)).expect("known");
        apply(world, transaction);
        forged.push(transaction.id());
    }
    world.tip += 1;
    let mut ctx = context(world, CLOCK, None, Some(FINALIZED), Pause::Free);
    let changes = pool.remove_forged(&forged, &mut ctx).expect("removed");
    assert!(changes.dropped.is_empty());
    forged
}

#[test]
fn a_senders_own_rows_refuse_no_kind_of_operation() {
    let to = Address::from_bytes([0xbb; 32]);
    let mut left_out = Vec::new();
    for held in [LIMIT - 1, LIMIT, LIMIT + 1, 3 * LIMIT] {
        let mut world = world();
        let (one, two) = (asset(&mut world, 0), asset(&mut world, 1));
        let all = Amount::new(HELD);
        let sender = holder(&mut world, held);
        let maker = holder(&mut world, 2);
        let give = SwapOffer::new(maker.address, one, 1, ROOT, 5, OPEN, 0).expect("an offer");
        let witness = Builder::new(sender.address, 1, Amount::ZERO, &world.scope, &world.rules)
            .sign_offer(
                &give,
                &[MemberKey {
                    member: 0,
                    secret: &maker.secret,
                }],
                true,
            );
        let witness = witness.expect("the offer's witness");
        let refundable = open(&mut world, 1, hash_locked(FINALIZED), &sender, to);
        let claimable = open(&mut world, 2, hash_locked(OPEN), &maker, sender.address);
        let unlocked = open(&mut world, 3, UNLOCKED, &maker, sender.address);
        let many = vec![(sender.address, Amount::new(1)); 256];
        let entries = vec![(to, 1, OPEN); 256];
        let kinds: [(&str, Body<'_>); 12] = [
            ("ROOT transfer", &|b| {
                b.transfer(&[(to, Amount::new(1))]).expect("a body")
            }),
            ("asset transfer", &|b| {
                b.transfer_asset(two, &[(to, all)]).expect("a body")
            }),
            ("transfer to itself", &|b| {
                b.transfer(&many).expect("a body")
            }),
            ("burn", &|b| b.burn_asset(two, all).expect("a body")),
            ("exit", &|b| b.asset_exit(two, HELD).expect("a body")),
            ("creation", &|b| {
                b.asset_create("New", "NEW", 0, 9, None, &[(to, 1)])
                    .expect("a body")
            }),
            ("swap", &|b| b.swap(give, witness.clone()).expect("a body")),
            ("hash lock", &|b| {
                b.htlc_lock(two, to, HELD, hash_lock(&SECRET), OPEN)
                    .expect("a body")
            }),
            ("hash lock claim", &|b| {
                b.htlc_claim(one, claimable, SECRET).expect("a body")
            }),
            ("hash lock refund", &|b| {
                b.htlc_refund(one, refundable).expect("a body")
            }),
            ("time lock", &|b| {
                b.time_lock_transfer(two, &entries).expect("a body")
            }),
            ("time lock claim", &|b| {
                b.time_lock_claim(one, &[unlocked]).expect("a body")
            }),
        ];
        for (kind, body) in kinds {
            let transaction = world.tx(&sender, 1, body);
            let dir = TempDir::new("rows-kinds");
            let mut pool = pool_in(&dir, |options| options.max_touched_balance_rows = LIMIT);
            let taken = offer(&mut pool, &mut world, &transaction);
            let block = collate(&mut pool, &mut world).candidates;
            if taken.is_err() || block != vec![transaction.bytes().to_vec()] {
                left_out.push((held, kind, taken.err()));
            }
        }
    }
    assert_eq!(left_out, vec![]);
}

/// What a pool with the limit of 5 says to `body` of an account that holds ROOT alone, and what a
/// block says, which must take it whatever the pool says.
fn judged(world: &mut World, body: Body<'_>) -> Result<(), &'static str> {
    let sender = holder(world, 1);
    let transaction = world.tx(&sender, 1, body);
    // Two tests ask at the same time: a folder for each call.
    static CALLS: AtomicUsize = AtomicUsize::new(0);
    let call = CALLS.fetch_add(1, Ordering::Relaxed);
    let dir = TempDir::new(&format!("rows-others-{call}"));
    let mut pool = pool_in(&dir, |options| options.max_touched_balance_rows = LIMIT);
    let answer = offer(&mut pool, world, &transaction).map(drop);
    let expected = usize::from(answer.is_ok());
    assert_eq!(collate(&mut pool, world).candidates.len(), expected);
    apply(world, &transaction);
    answer
}

#[test]
fn the_rows_of_others_count_once_for_each_credit() {
    const OVER: Result<(), &str> = Err("too_many_balance_rows");
    // The sender's one row and those of the account it credits, below, at and above the limit of 5.
    for (held, expected) in [(3, Ok(())), (4, Ok(())), (5, OVER)] {
        let mut world = world();
        let to = payee(&mut world, 0xbb, held);
        let one_line = judged(&mut world, &|b| {
            b.transfer(&[(to, Amount::new(1))]).expect("a body")
        });
        assert_eq!(one_line, expected, "a transfer to {held} rows");
        let mut world = self::world();
        let to = payee(&mut world, 0xbb, held);
        let creation = judged(&mut world, &|b| {
            b.asset_create("New", "NEW", 0, 9, None, &[(to, 1)])
                .expect("a body")
        });
        assert_eq!(creation, expected, "a creation for {held} rows");
        let mut world = self::world();
        let one = asset(&mut world, 0);
        let maker = holder(&mut world, held);
        let give = SwapOffer::new(maker.address, one, 1, ROOT, 5, OPEN, 0).expect("an offer");
        let swap = judged(&mut world, &|b| {
            let member = MemberKey {
                member: 0,
                secret: &maker.secret,
            };
            let witness = b.sign_offer(&give, &[member], true).expect("a witness");
            b.swap(give, witness).expect("a body")
        });
        assert_eq!(swap, expected, "a swap with a maker of {held} rows");
    }
    // Two credits of one account count its rows twice.
    for (held, expected) in [(1, Ok(())), (2, Ok(())), (3, OVER)] {
        let mut world = world();
        let to = payee(&mut world, 0xbb, held);
        let line = (to, Amount::new(1));
        let twice = judged(&mut world, &|b| b.transfer(&[line, line]).expect("a body"));
        assert_eq!(twice, expected, "two credits of {held} rows");
    }
}

#[test]
fn many_lines_to_one_recipient_count_as_many_credits() {
    let mut world = world();
    let to = payee(&mut world, 0xbb, 16);
    let sender = holder(&mut world, 1);
    let lines = |count| {
        let outputs = vec![(to, Amount::new(1)); count];
        world.tx(&sender, 1, &|b| b.transfer(&outputs).expect("a body"))
    };
    // The default limit of 4,096: the sender's row and 255 credits of 16 rows are 4,081, and 256
    // credits pass it by one.
    let (most, over) = (lines(255), lines(256));
    let dir = TempDir::new("rows-lines");
    let mut pool = pool_in(&dir, |_| {});
    let refused = offer(&mut pool, &mut world, &over);
    assert_eq!(refused, Err("too_many_balance_rows"));
    assert_eq!(offer(&mut pool, &mut world, &most), Ok(most.id()));
    // A rule of the pool only: the block another node makes with it is valid.
    apply(&mut world, &over);
}

/// The refusal of `body`, a transfer of an account that holds ROOT alone, under the limit of 5.
fn refusal_text(world: &mut World, body: Body<'_>) -> String {
    let sender = holder(world, 1);
    let transaction = world.tx(&sender, 1, body);
    let dir = TempDir::new("rows-text");
    let mut pool = pool_in(&dir, |options| options.max_touched_balance_rows = LIMIT);
    let mut ctx = context(world, CLOCK, None, Some(FINALIZED), Pause::Free);
    let refused = post_in(&mut pool, &mut ctx, &transaction).expect_err("over the limit");
    assert_eq!(refused.refusal.reason, "too_many_balance_rows");
    refused.refusal.message
}

#[test]
fn the_refusal_says_to_split_the_transaction_only_where_that_helps() {
    const SPLIT: &str = "too_many_balance_rows: the transaction has to be split into several with fewer credits each: every credit counts all the balances of the account it pays, and together they pass the limit of 5";
    const HOLDS: &str = "too_many_balance_rows: an account the transaction pays holds too many balances, with the sender's own, for even one credit under the limit of 5: splitting the transaction does not help for it, the account has to hold fewer assets first";
    let mut world = world();
    let small = [0xb1, 0xb2].map(|byte| (payee(&mut world, byte, 3), Amount::new(1)));
    let large = (payee(&mut world, 0xb3, LIMIT + 1), Amount::new(1));
    // One account paid twice, or two accounts paid once: each credit passes alone.
    for lines in [vec![small[0]; 2], small.to_vec()] {
        let text = refusal_text(&mut world, &|b| b.transfer(&lines).expect("a body"));
        assert_eq!(text, SPLIT);
        for line in lines {
            let alone = judged(&mut world, &|b| b.transfer(&[line]).expect("a body"));
            assert_eq!(alone, Ok(()), "split, it is taken");
        }
    }
    // An account above the limit is over it with one credit, alone or among others.
    for lines in [vec![large], vec![large; 2], vec![small[0], large]] {
        let text = refusal_text(&mut world, &|b| b.transfer(&lines).expect("a body"));
        assert_eq!(text, HOLDS);
    }
}

#[test]
fn a_claim_and_a_refund_get_through_however_many_rows_the_account_they_pay_holds() {
    for held in [LIMIT - 1, LIMIT, LIMIT + 1, 10 * LIMIT] {
        let mut world = world();
        let one = asset(&mut world, 0);
        let recipient = holder(&mut world, held);
        let (locker, third) = (holder(&mut world, held), holder(&mut world, 1));
        let to = recipient.address;
        let claimable = open(&mut world, 1, hash_locked(OPEN), &locker, to);
        let another = open(&mut world, 2, hash_locked(OPEN), &locker, to);
        let expired = open(&mut world, 3, hash_locked(FINALIZED), &locker, to);
        let unlocked: Vec<EscrowId> = (4..40)
            .map(|id| open(&mut world, id, UNLOCKED, &locker, to))
            .collect();
        let claims = [
            world.tx(&recipient, 1, &|b| {
                b.htlc_claim(one, claimable, SECRET).expect("a body")
            }),
            world.tx(&third, 1, &|b| {
                b.htlc_claim(one, another, SECRET).expect("a body")
            }),
            world.tx(&third, 2, &|b| {
                b.time_lock_claim(one, &unlocked).expect("a body")
            }),
            world.tx(&locker, 1, &|b| {
                b.htlc_refund(one, expired).expect("a body")
            }),
        ];
        let dir = TempDir::new("rows-claims");
        let mut pool = pool_in(&dir, |options| options.max_touched_balance_rows = LIMIT);
        let answers: Vec<_> = (claims.iter())
            .map(|claim| offer(&mut pool, &mut world, claim).map(drop))
            .collect();
        assert_eq!(answers, vec![Ok(()); 4], "a recipient of {held} rows");
        assert_eq!(forge(&mut pool, &mut world, &claims).len(), 4);
        let escrow = world.ledger.escrow().expect("the escrow");
        for id in [claimable, another, expired].iter().chain(&unlocked) {
            assert!(escrow.get(id).is_none(), "paid");
        }
    }
}

#[test]
fn a_recipient_above_the_limit_is_paid_before_the_sender_can_take_the_amount_back() {
    let mut world = world();
    let one = asset(&mut world, 0);
    let recipient = payee(&mut world, 0xbb, LIMIT + 1);
    let (locker, third) = (holder(&mut world, 2), holder(&mut world, 1));
    let expiry = FINALIZED + 1;
    let locked = open(&mut world, 1, hash_locked(expiry), &locker, recipient);
    let claim = world.tx(&third, 1, &|b| {
        b.htlc_claim(one, locked, SECRET).expect("a body")
    });
    let refund = world.tx(&locker, 1, &|b| b.htlc_refund(one, locked).expect("a body"));
    let dir = TempDir::new("rows-loss");
    let mut pool = pool_in(&dir, |options| options.max_touched_balance_rows = LIMIT);
    // The claim is in time; then the expiry becomes final and the sender asks for the amount.
    let claimed = offer(&mut pool, &mut world, &claim).map(drop);
    forge(&mut pool, &mut world, &[claim]);
    let mut ctx = context(&mut world, CLOCK, None, Some(expiry), Pause::Free);
    let refunded =
        (post_in(&mut pool, &mut ctx, &refund).map(drop)).map_err(|refused| refused.refusal.reason);
    assert_eq!(
        (claimed, refunded),
        (Ok(()), Err("escrow_entry_not_found")),
        "the claim, then the refund"
    );
}

#[test]
fn a_claim_of_a_name_is_taken_whatever_its_holder_holds() {
    let mut world = World::new();
    world.ledger.activate_assets(1).expect("the asset layer");
    let alice = holder(&mut world, 1);
    let register = world.tx(&alice, 1, &|b| b.name_register("alice").expect("a body"));
    world.confirm(&register).expect("registered");
    hold(&mut world, alice.address, 0..3 * LIMIT);
    let claimant = holder(&mut world, 1);
    let claim = world.tx(&claimant, 1, &|b| {
        let member = MemberKey {
            member: 0,
            secret: &alice.secret,
        };
        let signed = b
            .authorize_name_claim("alice", alice.address, 1, OPEN, &[member])
            .expect("an authorization");
        b.name_claim("alice", alice.address, 1, OPEN, signed)
            .expect("a body")
    });
    let dir = TempDir::new("rows-name");
    let mut pool = pool_in(&dir, |options| options.max_touched_balance_rows = LIMIT);
    assert_eq!(offer(&mut pool, &mut world, &claim), Ok(claim.id()));
    assert_eq!(collate(&mut pool, &mut world).candidates.len(), 1);
}

#[test]
fn a_sender_above_the_limit_works_down_below_it_step_by_step() {
    let mut world = world();
    let start = LIMIT + 2 * WAITING + 3;
    let sender = holder(&mut world, start);
    let to = Address::from_bytes([0xbb; 32]);
    let steps: Vec<Transaction<Operation>> = (0..start - 1)
        .map(|index| {
            let id = asset(&mut world, index);
            let nonce = index as u64 + 1;
            world.tx(&sender, nonce, &|b| {
                match index % 4 {
                    0 => b.transfer_asset(
                        id,
                        &[(Address::from_bytes([index as u8; 32]), {
                            Amount::new(HELD)
                        })],
                    ),
                    1 => b.burn_asset(id, Amount::new(HELD)),
                    2 => b.asset_exit(id, HELD),
                    _ => b.htlc_lock(id, to, HELD, hash_lock(&SECRET), OPEN),
                }
                .expect("a body")
            })
        })
        .collect();
    let dir = TempDir::new("rows-down");
    let mut pool = pool_in(&dir, |options| options.max_touched_balance_rows = LIMIT);
    let mut sent = 0;
    let mut blocks = Vec::new();
    while rows(&world, sender.address) > LIMIT {
        while let Some(step) = steps.get(sent) {
            match offer(&mut pool, &mut world, step) {
                Ok(_) => sent += 1,
                Err(reason) => {
                    // The share is used up, not the way out: the next block makes room again.
                    assert_eq!(reason, "sender_pool_limit");
                    break;
                }
            }
        }
        blocks.push(forge(&mut pool, &mut world, &steps).len());
    }
    // 40 rows: 16 leave with each of the first two blocks and the account is below after the third.
    assert_eq!(blocks.get(..2), Some(&[WAITING, WAITING][..]));
    assert_eq!(blocks.len(), 3);
    assert!(rows(&world, sender.address) <= LIMIT);
    // Below the limit the sender has its whole share again.
    let nonce = world.nonce(sender.address);
    for next in 1..=2 * WAITING as u64 {
        let transfer = world.transfer(&sender, nonce + next, to, 1);
        assert_eq!(offer(&mut pool, &mut world, &transfer), Ok(transfer.id()));
    }
}

#[test]
fn what_an_account_has_waiting_stays_and_is_forged_when_its_rows_pass_the_limit() {
    let mut world = world();
    let sender = holder(&mut world, LIMIT);
    let to = Address::from_bytes([0xbb; 32]);
    let waiting = [
        world.transfer(&sender, 1, to, 1),
        world.transfer(&sender, 2, to, 1),
    ];
    let dir = TempDir::new("rows-grown");
    let mut pool = pool_in(&dir, |options| options.max_touched_balance_rows = LIMIT);
    for transfer in &waiting {
        assert!(offer(&mut pool, &mut world, transfer).is_ok());
    }
    // Somebody sends the account one asset more.
    hold(&mut world, sender.address, LIMIT..LIMIT + 1);
    assert_eq!(rows(&world, sender.address), LIMIT + 1);
    assert_eq!(forge(&mut pool, &mut world, &waiting).len(), 2);
}

#[test]
fn a_block_takes_over_the_limit_work_within_bounds_and_the_rest_waits() {
    // The bound of a block is 150 transactions at the limit: 750 rows at the limit of 5.
    let mut world = world();
    let to = Address::from_bytes([0xbb; 32]);
    let big: Vec<Actor> = (0..5).map(|_| holder(&mut world, 100)).collect();
    let one = asset(&mut world, 0);
    let dir = TempDir::new("rows-block");
    let mut pool = pool_in(&dir, |options| options.max_touched_balance_rows = LIMIT);
    let mut known = Vec::new();
    let mut post = |pool: &mut Pool, world: &mut World, transaction: Transaction<Operation>| {
        offer(pool, world, &transaction).expect("taken");
        known.push(transaction);
    };
    // Two transactions whose own work passes the whole bound, at the highest fees.
    let itself = |who: &Actor| vec![(who.address, Amount::new(1)); 256];
    for who in &big[..2] {
        let body = itself(who);
        let sent = world.make(who.address, 1, &[(0, &who.secret)], Some(ONE_ROOT), &|b| {
            b.transfer(&body).expect("a body")
        });
        post(&mut pool, &mut world, sent);
    }
    // Fifteen plain ones over the limit, 101 rows each with the recipient's.
    for who in &big[2..] {
        for nonce in 1..=5 {
            let sent = world.transfer(who, nonce, to, 1);
            post(&mut pool, &mut world, sent);
        }
    }
    // A claim of a hash lock for an account over the limit, at the floor.
    let third = holder(&mut world, 1);
    let locked = open(&mut world, 1, hash_locked(OPEN), &big[0], big[1].address);
    let claim = world.tx(&third, 1, &|b| {
        b.htlc_claim(one, locked, SECRET).expect("a body")
    });
    let claim_id = claim.id();
    post(&mut pool, &mut world, claim);
    // An ordinary transfer, which no bound on the others holds up.
    let ordinary = world.transfer(&third, 2, to, 1);
    let ordinary_id = ordinary.id();
    post(&mut pool, &mut world, ordinary);
    let first = forge(&mut pool, &mut world, &known);
    // One past the whole bound, seven of 101 rows (707 of 750), the claim and the ordinary one.
    assert_eq!(first.len(), 1 + 7 + 2);
    assert!(first.contains(&claim_id), "the claim is held up by nothing");
    assert!(first.contains(&ordinary_id));
    assert_eq!(pool.size(), 1 + 8);
    let second = forge(&mut pool, &mut world, &known);
    assert_eq!(second.len(), 1 + 7);
    assert_eq!(forge(&mut pool, &mut world, &known).len(), 1);
    assert_eq!(pool.size(), 0);
}

#[test]
fn a_reverted_block_puts_back_what_the_waiting_bound_takes() {
    let mut world = world();
    // Each of the sender's transactions credits itself 256 times: 257 x 6 rows, past the bound of
    // 150 x 5 on its own. The pool takes one such transaction at a time, and a revert puts back no
    // more.
    let sender = holder(&mut world, LIMIT + 1);
    let body = vec![(sender.address, Amount::new(1)); 256];
    let sent: Vec<Transaction<Operation>> = (1..=3)
        .map(|nonce| world.tx(&sender, nonce, &|b| b.transfer(&body).expect("a body")))
        .collect();
    let dir = TempDir::new("rows-revert");
    let mut pool = pool_in(&dir, |options| options.max_touched_balance_rows = LIMIT);
    assert!(offer(&mut pool, &mut world, &sent[0]).is_ok());
    let refused = offer(&mut pool, &mut world, &sent[1]);
    assert_eq!(refused, Err("sender_pool_limit"));
    pool.flush().expect("flushed");
    let entries: Vec<heartwood_pool::Entry> = sent.iter().map(entry).collect();
    let mut ctx = context(&mut world, CLOCK, None, Some(FINALIZED), Pause::Free);
    let changes = pool.readd(&entries, &mut ctx).expect("a re-add");
    assert_eq!(changes.added, vec![sent[0].id()]);
}

/// What the pool took of `offered`, and the candidates of the block it then builds with the time
/// the collation took.
fn build(
    pool: &mut Pool,
    world: &mut World,
    offered: &[Transaction<Operation>],
) -> (usize, Vec<Vec<u8>>, Duration) {
    let taken = (offered.iter())
        .filter(|transaction| offer(pool, world, transaction).is_ok())
        .count();
    let start = Instant::now();
    let collated = collate(pool, world);
    let time = start.elapsed();
    pool.flush().expect("flushed");
    (taken, collated.candidates, time)
}

/// The heaviest blocks the pool can be made to build under `limit`, with accounts over the limit
/// that hold twice its rows; the times are printed.
fn heaviest_blocks(limit: usize) {
    let mut world = world();
    let dir = TempDir::new(&format!("rows-worst-{limit}"));
    let mut pool = pool_in(&dir, |options| options.max_touched_balance_rows = limit);
    let to = Address::from_bytes([0xbb; 32]);
    // An ordinary block, for comparison: the signatures are most of its time.
    let small: Vec<Actor> = (0..150).map(|_| holder(&mut world, 1)).collect();
    let plain: Vec<_> = (small.iter())
        .map(|who| world.transfer(who, 1, to, 1))
        .collect();
    let (taken, block, time) = build(&mut pool, &mut world, &plain);
    println!("limit {limit}: 150 plain transfers: {time:?}");
    assert_eq!((taken, block.len()), (150, 150));

    // 256 lines each to one account just below the limit, from 150 senders.
    let popular = payee(&mut world, 0xee, limit - 2);
    world.fund(popular, 1);
    let lines = vec![(popular, Amount::new(1)); 256];
    let repeated: Vec<_> = (small.iter())
        .map(|who| world.tx(who, 1, &|b| b.transfer(&lines).expect("a body")))
        .collect();
    let (taken, block, time) = build(&mut pool, &mut world, &repeated);
    println!(
        "limit {limit}: 256 credits of {} rows: {taken} of 150 taken, {} in the block: {time:?}",
        limit - 1,
        block.len()
    );
    let repeated_taken = taken;

    // What passes the limit and is taken: one transaction past the whole bound of a block, then as
    // much as the two bounds take of 75 transactions each, of senders with twice the limit. Without
    // them the same block is filled by a sender at the limit.
    let one = asset(&mut world, 0);
    let past = holder(&mut world, 2 * limit);
    let own = vec![(past.address, Amount::new(1)); 256];
    let mut offered = vec![world.make(
        past.address,
        1,
        &[(0, &past.secret)],
        Some(ONE_ROOT),
        &|b| b.transfer(&own).expect("a body"),
    )];
    let floor = plain[0].unsigned().fee;
    let paid = Address::from_bytes([0xbd; 32]);
    let mut entry_id = 0;
    for _ in 0..5 {
        let (sender, claimant) = (holder(&mut world, 2 * limit), holder(&mut world, 2 * limit));
        for nonce in 1..=16 {
            let transfer = world.transfer_with_fee(&sender, nonce, to, floor + 2_000);
            offered.push(transfer);
            entry_id += 1;
            let locked = open(&mut world, entry_id, hash_locked(OPEN), &past, paid);
            let body: Body<'_> = &|b| b.htlc_claim(one, locked, SECRET).expect("a body");
            let least = world.tx(&claimant, nonce, body).unsigned().fee;
            let (signer, fee) = ([(0, &claimant.secret)], Some(least.max(floor) + 1_000));
            offered.push(world.make(claimant.address, nonce, &signer, fee, body));
        }
    }
    let at_the_limit = holder(&mut world, limit - 1);
    let fillers: Vec<_> = (1..=150)
        .map(|nonce| world.transfer(&at_the_limit, nonce, to, 1))
        .collect();
    let (taken, block, time) = build(&mut pool, &mut world, &fillers);
    println!("limit {limit}: 150 transfers of a sender at the limit: {time:?}");
    assert_eq!((taken, block.len()), (150, 150));
    offered.extend(fillers);
    let (taken, block, time) = build(&mut pool, &mut world, &offered);
    let count = |from: usize, until: usize| {
        (offered[from..until].iter())
            .filter(|transaction| block.iter().any(|bytes| bytes == transaction.bytes()))
            .count()
    };
    println!(
        "limit {limit}: over the limit: {taken} taken, {} in the block, {} of them over it: {time:?}",
        block.len(),
        count(0, 161)
    );
    assert_eq!(repeated_taken, 0, "repeated credits are counted");
    assert_eq!(block.len(), 150);
    // 150 x limit rows of a kind are 75 transactions of 2 x limit rows.
    assert!(count(1, 161) <= 150);
    assert_eq!(count(0, 1), 1);
}

#[test]
fn the_heaviest_block_the_pool_builds_is_bounded() {
    heaviest_blocks(64);
}
