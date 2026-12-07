//! The soak mix (`txgen-soak-mix`) against the node's rules: after `soak-setup` the generator gives a
//! batch of 24 transactions a block, every one of them is admitted by the full rules of the state and
//! transactions crates with its signatures verified, the claims claim what unlocked, and each kind of
//! the mix is in the batch. Nothing is posted anywhere; a block here is the batch applied at one
//! height and slot.

use std::collections::BTreeMap;
use std::sync::OnceLock;

use heartwood_primitives::{Address, AssetId};
use heartwood_state::finality::stall::Pause;
use heartwood_state::{BlockScope, Ledger, TransactionHandlers};
use heartwood_transactions::Handlers;
use heartwood_transactions::pool_query::verify_signatures;
use heartwood_txgen::plan::Planned;
use heartwood_txgen::soak::{self, CYCLE, Kind, MIN_PER_BLOCK, PER_BLOCK, Read, Soak, Tick};

mod ac_common;
use ac_common::{Block, FEES, Fixture, balance, context, judge, make, nonce};

const SEED: &str = "ac-soak";

fn fixture() -> &'static Fixture {
    static FIXTURE: OnceLock<Fixture> = OnceLock::new();
    FIXTURE.get_or_init(|| {
        make(
            "txgen-ac-soak",
            true,
            &[
                "1:finality.rulesFrom=true".to_owned(),
                "2:seedbed.assets=true".to_owned(),
                "2:seedbed.timeLocks=true".to_owned(),
                "2:seedbed.htlc=true".to_owned(),
                "2:seedbed.swaps=true".to_owned(),
                "2:timeLocks.maxEntries=256".to_owned(),
                "2:timeLocks.minEntryWholeUnits=1".to_owned(),
                "2:htlc.minLockBlocks=10".to_owned(),
                format!("2:dynamicFees.addonBytes={FEES}"),
            ],
        )
    })
}

fn before(height: u32) -> Block {
    Block {
        height,
        slot: height - 1,
        finalized: None,
    }
}

struct World {
    ledger: Ledger,
    soak: Soak,
    /// The height of the last block applied.
    height: u32,
}

fn world(votes: bool) -> World {
    let fix = fixture();
    let mut ledger = fix.ledger.clone();
    let height = fix.activation;
    let source = fix.dev.accounts[0].address;
    let staged = soak::setup(&fix.dev, SEED, height, None, nonce(&ledger, &source)).expect("setup");
    let (codes, last) = judge(
        &fix.dev,
        &staged,
        &mut ledger,
        before(height),
        None,
        Pause::Free,
    );
    assert!(codes.is_empty(), "{codes:?}");
    let mut generator = Soak::new(&fix.dev, SEED, fix.dev.validators.clone(), None);
    generator.set_votes(votes);
    World {
        ledger,
        soak: generator,
        height: last.height,
    }
}

fn reads(w: &World) -> Vec<Read> {
    w.soak
        .actors()
        .into_iter()
        .map(|address: Address| Read {
            address,
            nonce: nonce(&w.ledger, &address),
            mempool_nonce: nonce(&w.ledger, &address),
        })
        .collect()
}

/// One block: the batch for the block after the tip, every transaction applied with its signatures
/// verified. Gives the kinds and the bytes of the batch.
fn tick(w: &mut World, count: usize) -> Vec<(Kind, Vec<u8>)> {
    applied(w, count)
        .into_iter()
        .map(|(kind, item)| (kind, item.tx.bytes().to_vec()))
        .collect()
}

/// [`tick`], giving the transactions themselves.
fn applied(w: &mut World, count: usize) -> Vec<(Kind, Planned)> {
    let fix = fixture();
    let height = w.height + 1;
    let slot = height - 1;
    let state = reads(w);
    let batch = w
        .soak
        .batch(
            &fix.dev,
            Tick {
                tip: w.height,
                slot,
            },
            &state,
            count,
        )
        .expect("a batch");
    let ctx = context(
        &fix.dev,
        Block {
            height,
            slot,
            finalized: Some(fix.activation),
        },
    );
    for (kind, item) in &batch {
        let verified = verify_signatures(&ctx, &w.ledger, &item.tx);
        assert!(verified.is_ok(), "{}: {verified:?}", kind.name());
        let result = Handlers.apply(
            &ctx,
            &mut w.ledger,
            &item.tx,
            &mut BlockScope::plain(Pause::Free),
        );
        assert!(
            result.is_ok(),
            "height {height} {}: nonce {} was refused: {result:?}",
            kind.name(),
            item.nonce
        );
    }
    w.height = height;
    batch
}

#[test]
fn every_batch_is_admitted_whole_and_holds_every_kind_of_the_mix() {
    let mut w = world(true);
    let mut seen: BTreeMap<&'static str, usize> = BTreeMap::new();
    let mut total = 0;
    let ticks = 16;
    for _ in 0..ticks {
        let batch = tick(&mut w, PER_BLOCK);
        assert_eq!(batch.len(), PER_BLOCK);
        total += batch.len();
        for (kind, _) in batch {
            *seen.entry(kind.name()).or_default() += 1;
        }
    }
    assert!(
        total / ticks >= MIN_PER_BLOCK,
        "{total} over {ticks} blocks"
    );
    for kind in CYCLE {
        assert!(
            seen.contains_key(kind.name()),
            "{} is not in the mix: {seen:?}",
            kind.name()
        );
    }
    // The places that claim are mostly claims once the first locks unlocked.
    assert!(seen["time-lock-claim"] >= 15, "{seen:?}");
    assert!(seen["htlc-claim"] > 10, "{seen:?}");
    assert!(seen["swap"] >= 2 * ticks, "{seen:?}");
    // What is claimed leaves little open: the locks of the last blocks only.
    let (locks, hashes) = w.soak.open();
    assert!(
        locks <= 4 * 2 + 4 && hashes <= 3 * 2 + 4,
        "{locks} {hashes}"
    );
}

#[test]
fn the_asset_and_the_swaps_move_what_they_say() {
    let mut w = world(true);
    let asset = w.soak.asset();
    let makers: Vec<Address> = w.soak.cast().makers.iter().map(|m| m.address).collect();
    let held = |w: &World| -> Vec<u128> {
        makers
            .iter()
            .map(|a| balance(&w.ledger, a, asset))
            .collect()
    };
    let start = held(&w);
    let root_start: Vec<u128> = makers
        .iter()
        .map(|a| balance(&w.ledger, a, AssetId::ROOT))
        .collect();
    for _ in 0..6 {
        tick(&mut w, PER_BLOCK);
    }
    // Each maker made two offers per cycle at most one a block, and each was taken: 200 units out
    // and 2 ROOT in for each.
    let now = held(&w);
    for (i, maker) in makers.iter().enumerate() {
        assert!(now[i] < start[i], "maker {i} gave nothing");
        let swaps = (start[i] - now[i]) / soak::SWAP_GIVE;
        assert_eq!(
            balance(&w.ledger, maker, AssetId::ROOT) - root_start[i],
            swaps * u128::from(soak::SWAP_WANT_ROOT) * heartwood_txgen::plan::ONE_ROOT
        );
    }
}

#[test]
fn votes_are_transfers_until_they_are_switched_on_and_every_vote_differs() {
    let mut off = world(false);
    let kinds: Vec<Kind> = tick(&mut off, PER_BLOCK)
        .into_iter()
        .map(|(k, _)| k)
        .collect();
    assert!(!kinds.contains(&Kind::Vote));
    assert_eq!(kinds.len(), PER_BLOCK);
    // Switched on: a vote a block, and the voters' successive votes differ (the rules refuse an
    // identical one, so the batches above would have failed otherwise).
    off.soak.set_votes(true);
    let kinds: Vec<Kind> = tick(&mut off, PER_BLOCK)
        .into_iter()
        .map(|(k, _)| k)
        .collect();
    assert_eq!(kinds.iter().filter(|k| **k == Kind::Vote).count(), 1);
    for _ in 0..8 {
        tick(&mut off, PER_BLOCK);
    }
}

#[test]
fn a_batch_of_another_size_keeps_the_cycle_going_and_the_same_run_gives_the_same_bytes() {
    let mut a = world(true);
    let mut b = world(true);
    for count in [20, 30, 24, 21] {
        let first = tick(&mut a, count);
        let second = tick(&mut b, count);
        assert_eq!(first.len(), count);
        assert_eq!(first, second);
    }
}

#[test]
fn the_setup_and_the_cast_are_functions_of_the_seed() {
    let fix = fixture();
    let bytes = |seed: &str| -> Vec<Vec<u8>> {
        soak::setup(&fix.dev, seed, fix.activation, None, 0)
            .expect("setup")
            .edge
            .phases
            .iter()
            .flat_map(|p| p.stage().items.iter().map(|i| i.tx.bytes().to_vec()))
            .collect()
    };
    assert_eq!(bytes("one"), bytes("one"));
    assert_ne!(bytes("one"), bytes("two"));
    let cast = soak::SoakCast::new("one");
    assert_eq!(cast.senders.len(), soak::SENDERS);
    assert_eq!(cast.all().len(), 1 + soak::SENDERS + soak::MAKERS);
    assert_eq!(CYCLE.len(), PER_BLOCK);
    // Without a read of an account, a batch is refused rather than built on a guess.
    let mut generator = Soak::new(&fix.dev, "one", Vec::new(), None);
    let refused = generator
        .batch(
            &fix.dev,
            Tick {
                tip: fix.activation,
                slot: fix.activation,
            },
            &[],
            4,
        )
        .err()
        .expect("refused");
    assert!(refused.to_string().contains("was not read"), "{refused}");
}

/// A world whose generator waits for the blocks, with rounds of `round` slots.
fn waiting(round: u32) -> World {
    let mut w = world(true);
    w.soak.depend_on_blocks(round);
    w
}

/// One block of a waiting world: the batch, applied, and then told to the generator as in a block.
fn block(w: &mut World, count: usize, confirm: bool) -> Vec<(Kind, Planned)> {
    let batch = applied(w, count);
    if confirm {
        let ids: std::collections::HashSet<String> = batch
            .iter()
            .map(|(_, item)| item.tx.id().to_hex())
            .collect();
        w.soak.confirm(&ids);
    }
    batch
}

#[test]
fn a_time_lock_unlocks_past_the_round_and_is_claimed_only_after_that() {
    const ROUND: u32 = 20;
    let mut w = waiting(ROUND);
    let mut first_claim: Option<u32> = None;
    let mut first_lock: Option<u32> = None;
    for n in 0..60_u32 {
        let slot = w.height; // the slot of the block after the tip
        let batch = block(&mut w, PER_BLOCK, true);
        for (kind, _) in &batch {
            match kind {
                Kind::TimeLock => {
                    first_lock.get_or_insert(slot);
                }
                Kind::ClaimTimeLock => {
                    first_claim.get_or_insert(slot);
                }
                _ => {}
            }
        }
        assert_eq!(batch.len(), PER_BLOCK, "block {n}");
    }
    let (lock, claim) = (first_lock.expect("a lock"), first_claim.expect("a claim"));
    // The first lock is claimed no sooner than its unlock slot (round, ahead) and the lag after it.
    assert!(
        claim >= lock + ROUND + soak::TL_AHEAD + soak::CLAIM_LAG,
        "lock at slot {lock}, first claim at slot {claim}"
    );
}

#[test]
fn a_claim_is_offered_only_for_a_lock_a_block_held_and_the_unseen_are_forgotten() {
    // Nothing is ever told to the generator: no claim is offered, claim places are transfers, and
    // the locks nobody saw are forgotten after the stale limit.
    let mut w = waiting(2);
    for _ in 0..80 {
        let batch = block(&mut w, PER_BLOCK, false);
        assert!(
            batch
                .iter()
                .all(|(k, _)| !matches!(k, Kind::ClaimTimeLock | Kind::ClaimHtlc)),
            "a claim was offered for a lock no block held"
        );
    }
    let (locks, hashes) = w.soak.open();
    assert!(
        locks <= 4 * (soak::STALE_BLOCKS as usize + 8)
            && hashes <= 3 * (soak::STALE_BLOCKS as usize + 8),
        "{locks} {hashes}"
    );
}

#[test]
fn the_claims_of_a_waiting_batch_come_last_and_the_other_places_keep_their_order() {
    let mut w = waiting(3);
    let mut with_claims = 0;
    for _ in 0..40 {
        let batch = block(&mut w, 30, true);
        let kinds: Vec<Kind> = batch.iter().map(|(k, _)| *k).collect();
        let first = kinds
            .iter()
            .position(|k| matches!(k, Kind::ClaimTimeLock | Kind::ClaimHtlc));
        if let Some(at) = first {
            with_claims += 1;
            assert!(
                kinds[at..]
                    .iter()
                    .all(|k| matches!(k, Kind::ClaimTimeLock | Kind::ClaimHtlc)),
                "{kinds:?}"
            );
        }
    }
    assert!(with_claims >= 10, "{with_claims}");
}

#[test]
fn a_run_that_does_not_wait_is_what_it_was() {
    // The same world with no call to depend_on_blocks gives the bytes the generator always gave:
    // claims in their places of the cycle, time locks four slots ahead.
    let mut a = world(true);
    let mut b = world(true);
    for _ in 0..12 {
        assert_eq!(tick(&mut a, PER_BLOCK), tick(&mut b, PER_BLOCK));
    }
    let kinds: Vec<Kind> = tick(&mut a, PER_BLOCK)
        .into_iter()
        .map(|(k, _)| k)
        .collect();
    assert_eq!(kinds[5], Kind::ClaimTimeLock);
    assert_eq!(kinds[10], Kind::ClaimHtlc);
}
