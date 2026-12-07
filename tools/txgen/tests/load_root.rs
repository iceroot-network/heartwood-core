//! The ROOT-only load of the stage runs against the node's rules: `load-setup` (one confirmed phase
//! that pays the load's 12 senders) and the `root` mix of `ramp` (a cycle of 10: six one-recipient
//! transfers, three multipayments of 2 to 16 recipients, one burn of the minimum). Nothing is posted
//! anywhere; a block here is the batch applied at one height and slot, with every signature verified.
//!
//! Also the balance budget: what the setup pays covers the fees (and what the mix sends out) of the
//! busiest sender at the plan's largest load, 6 tx/s for 6,000 s.

use std::collections::BTreeMap;
use std::sync::OnceLock;

use heartwood_crypto::utils::fee_floor::minimum_fee_of;
use heartwood_primitives::Address;
use heartwood_state::finality::stall::Pause;
use heartwood_state::{BlockScope, Ledger, TransactionHandlers};
use heartwood_transactions::Handlers;
use heartwood_transactions::pool_query::verify_signatures;
use heartwood_txgen::edge::Phase;
use heartwood_txgen::plan::{ONE_ROOT, Planned};
use heartwood_txgen::rootmix::{
    self, BOUND_S, CYCLE, LINE_UNITS, MAX_LINES, MAX_RATE, RootKind, RootMix,
};
use heartwood_txgen::soak::{SENDERS, SoakCast};

mod ac_common;
use ac_common::{Block, FEES, Fixture, balance, context, judge, make, nonce};

const SEED: &str = rootmix::LOAD_SEED;

fn fixture() -> &'static Fixture {
    static FIXTURE: OnceLock<Fixture> = OnceLock::new();
    FIXTURE.get_or_init(|| {
        make(
            "txgen-load-root",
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
    mix: RootMix,
    /// The height of the last block applied.
    height: u32,
}

/// The chain after `load-setup`, applied by the full rules.
fn world() -> World {
    world_of(SENDERS)
}

/// The chain after `load-setup --senders n`, applied by the full rules.
fn world_of(senders: usize) -> World {
    let fix = fixture();
    let mut ledger = fix.ledger.clone();
    let height = fix.activation;
    let source = fix.dev.accounts[0].address;
    let staged = rootmix::setup_for(
        &fix.dev,
        SEED,
        senders,
        height,
        None,
        nonce(&ledger, &source),
        rootmix::PAY_PER_PHASE,
    )
    .expect("setup");
    let (codes, last) = judge(
        &fix.dev,
        &staged,
        &mut ledger,
        before(height),
        None,
        Pause::Free,
    );
    assert!(codes.is_empty(), "{codes:?}");
    World {
        ledger,
        mix: RootMix::with_senders(SEED, senders).expect("senders"),
        height: last.height,
    }
}

/// One block: the batch for the block after the tip, every transaction applied with its signatures
/// verified. Gives the kinds and the transactions, and the nonces the batch started from.
fn applied(w: &mut World, count: usize) -> (Vec<(RootKind, Planned)>, BTreeMap<Address, u64>) {
    let fix = fixture();
    let height = w.height + 1;
    let slot = height - 1;
    let starts: BTreeMap<Address, u64> = w
        .mix
        .actors()
        .into_iter()
        .map(|a| (a, nonce(&w.ledger, &a)))
        .collect();
    let reads: Vec<_> = starts
        .iter()
        .map(|(address, n)| heartwood_txgen::soak::Read {
            address: *address,
            nonce: *n,
            mempool_nonce: *n,
        })
        .collect();
    let batch = w
        .mix
        .batch(&fix.dev, w.height, None, &reads, count)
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
        assert!(verified.is_ok(), "{kind:?}: {verified:?}");
        let result = Handlers.apply(
            &ctx,
            &mut w.ledger,
            &item.tx,
            &mut BlockScope::plain(Pause::Free),
        );
        assert!(
            result.is_ok(),
            "height {height} {kind:?}: nonce {} was refused: {result:?}",
            item.nonce
        );
    }
    w.height = height;
    (batch, starts)
}

fn floor_of(item: &Planned, height: u32) -> u128 {
    let fix = fixture();
    minimum_fee_of(
        &item.tx.unsigned().operation,
        item.tx.len(),
        item.tx.signature_count(),
        height,
        fix.dev.params(height),
    )
    .expect("the floor")
}

#[test]
fn the_setup_is_one_confirmed_phase_that_pays_the_twelve_senders_of_the_seed_and_nothing_else() {
    let fix = fixture();
    let staged = rootmix::setup(&fix.dev, SEED, fix.activation, None, 0).expect("setup");
    assert_eq!(staged.edge.name, "load-setup");
    assert_eq!(staged.edge.phases.len(), 1, "one phase");
    let Phase::Confirmed(stage) = &staged.edge.phases[0] else {
        panic!("the phase is confirmed");
    };
    assert_eq!(stage.items.len(), 1, "one transaction pays everyone");
    let pay = &stage.items[0];
    assert_eq!(
        pay.sender, fix.dev.accounts[0].address,
        "the first genesis account pays"
    );
    use heartwood_crypto::transactions::types::Operation;
    let Operation::Transfer(t) = &pay.tx.unsigned().operation else {
        panic!("a transfer");
    };
    assert_eq!(
        t.asset_id,
        *heartwood_primitives::AssetId::ROOT.as_bytes(),
        "ROOT only"
    );
    let cast = SoakCast::new(SEED);
    let paid: Vec<[u8; 32]> = t.lines.iter().map(|l| l.recipient).collect();
    let want: Vec<[u8; 32]> = cast.senders.iter().map(|w| *w.address.as_bytes()).collect();
    assert_eq!(
        paid, want,
        "the 12 senders, in order, and no maker or issuer"
    );
    assert_eq!(paid.len(), SENDERS);
    assert!(
        t.lines
            .iter()
            .all(|l| l.amount == rootmix::PAY_ROOT * ONE_ROOT)
    );
}

#[test]
fn the_cycle_is_six_transfers_three_multipayments_and_one_burn() {
    let mut count: BTreeMap<&str, usize> = BTreeMap::new();
    for kind in CYCLE {
        *count.entry(kind.name()).or_default() += 1;
    }
    assert_eq!(CYCLE.len(), 10);
    assert_eq!(count["transfer"], 6);
    assert_eq!(count["multipayment"], 3);
    assert_eq!(count["burn"], 1);
}

#[test]
fn every_batch_is_the_cycle_root_only_with_no_vote_at_the_floor_and_applies_whole() {
    let mut w = world();
    let fix = fixture();
    let burn_minimum = fix
        .dev
        .params(w.height + 1)
        .burn_minimum_amount
        .expect("a burn minimum");
    let mut seen_lines: BTreeMap<usize, usize> = BTreeMap::new();
    let mut kinds: BTreeMap<&str, usize> = BTreeMap::new();
    let mut last_nonce: BTreeMap<Address, u64> = BTreeMap::new();
    let mut all = Vec::new();
    for tick in 0..6 {
        // 6 blocks of 10: six whole cycles, and a block that does not end at a cycle edge too.
        let count = if tick == 5 { 7 } else { 10 };
        let height = w.height + 1;
        let (batch, starts) = applied(&mut w, count);
        assert_eq!(batch.len(), count);
        // Gapless nonces per sender: the batch continues exactly where the node showed the sender.
        let mut next = starts.clone();
        for (_, item) in &batch {
            let at = next.get_mut(&item.sender).expect("a sender of the cast");
            assert_eq!(item.nonce, *at + 1, "a gap in the nonces of a sender");
            *at += 1;
        }
        for (sender, n) in next {
            if let Some(before) = last_nonce.insert(sender, n) {
                assert!(n >= before);
            }
        }
        all.extend(batch.into_iter().map(|(k, i)| (height, k, i)));
    }
    assert_eq!(all.len(), 57);
    // The cycle runs on across the blocks: place `n` is CYCLE[n % 10].
    for (n, (height, kind, item)) in all.iter().enumerate() {
        assert_eq!(*kind, CYCLE[n % CYCLE.len()], "place {n}");
        *kinds.entry(kind.name()).or_default() += 1;
        let op = item.operation();
        assert!(
            matches!(op, "TRANSFER" | "BURN"),
            "{op}: no vote, no asset, no lock"
        );
        // ROOT only, one recipient or 2 to 16, the burn at the minimum.
        use heartwood_crypto::transactions::types::Operation;
        match &item.tx.unsigned().operation {
            Operation::Transfer(t) => {
                assert_eq!(t.asset_id, *heartwood_primitives::AssetId::ROOT.as_bytes());
                let lines = t.lines.len();
                match kind {
                    RootKind::Transfer => {
                        assert_eq!(lines, 1);
                        assert_eq!(t.lines[0].amount, ONE_ROOT, "1 ROOT");
                    }
                    RootKind::Multipayment => {
                        assert!((2..=MAX_LINES).contains(&lines), "{lines} recipients");
                        assert!(t.lines.iter().all(|l| l.amount == LINE_UNITS));
                        assert!(
                            t.lines
                                .iter()
                                .all(|l| l.recipient != *item.sender.as_bytes()),
                            "a payment to oneself"
                        );
                        *seen_lines.entry(lines).or_default() += 1;
                    }
                    RootKind::Burn => panic!("a burn is a burn"),
                }
            }
            Operation::Burn(b) => {
                assert_eq!(*kind, RootKind::Burn);
                assert_eq!(b.asset_id, *heartwood_primitives::AssetId::ROOT.as_bytes());
                assert_eq!(b.amount, burn_minimum, "the minimum");
            }
            other => panic!("{other:?}"),
        }
        // The fee is the floor of the transaction as signed.
        assert_eq!(
            item.tx.unsigned().fee,
            floor_of(item, *height),
            "{kind:?} nonce {} is not at the floor",
            item.nonce
        );
    }
    assert_eq!(kinds["transfer"], 6 * 5 + 4, "{kinds:?}");
    // 2 to 16 recipients, across the whole range, over the multipayments seen.
    assert_eq!(seen_lines.keys().next(), Some(&2), "{seen_lines:?}");
    assert_eq!(seen_lines.keys().next_back(), Some(&MAX_LINES));
    assert_eq!(MAX_LINES, 16);
}

#[test]
fn the_same_chain_gives_the_same_bytes_and_a_sender_of_the_cast_signs_each() {
    let (mut a, mut b) = (world(), world());
    let (x, _) = applied(&mut a, 10);
    let (y, _) = applied(&mut b, 10);
    let bytes = |v: &[(RootKind, Planned)]| -> Vec<Vec<u8>> {
        v.iter().map(|(_, i)| i.tx.bytes().to_vec()).collect()
    };
    assert_eq!(bytes(&x), bytes(&y));
    let cast: Vec<Address> = SoakCast::new(SEED)
        .senders
        .iter()
        .map(|w| w.address)
        .collect();
    assert!(x.iter().all(|(_, i)| cast.contains(&i.sender)));
}

/// The ROOT a sender's transactions use up, counting every one of them at its most expensive:
/// the fee of the dearest transaction of its kind seen, and what it sends out.
#[test]
fn what_the_setup_pays_covers_the_fees_and_the_outflow_of_the_busiest_sender_at_the_largest_load() {
    let mut w = world();
    let fix = fixture();
    let params = fix.dev.params(w.height + 1);
    let burn_minimum = params.burn_minimum_amount.expect("a burn minimum");
    // The dearest fee of each kind over fifteen cycles: every length of a multipayment, the first
    // transaction of each sender (which carries its key) and the later ones.
    let mut dearest: BTreeMap<&str, u128> = BTreeMap::new();
    for _ in 0..15 {
        let height = w.height + 1;
        let (batch, _) = applied(&mut w, 10);
        for (kind, item) in &batch {
            let fee = floor_of(item, height);
            let slot = dearest.entry(kind.name()).or_default();
            *slot = (*slot).max(fee);
        }
    }
    // A multipayment of the most recipients is the dearest of its kind: the same transaction with
    // the one the batches never reach is not needed, it is in the range.
    let fee = |kind: RootKind| dearest[kind.name()];
    let out = |kind: RootKind| -> u128 {
        match kind {
            RootKind::Transfer => ONE_ROOT,
            RootKind::Multipayment => u128::try_from(MAX_LINES).expect("small") * LINE_UNITS,
            RootKind::Burn => burn_minimum,
        }
    };
    // The transactions offered: rate x bound, one in twelve to each sender in turn.
    let total = u64::from(MAX_RATE) * BOUND_S;
    assert_eq!(total, 36_000);
    let mut use_of = [0_u128; SENDERS];
    let mut count = [0_u64; SENDERS];
    for n in 0..total {
        let sender = usize::try_from(n % SENDERS as u64).expect("small");
        let kind = CYCLE[usize::try_from(n % CYCLE.len() as u64).expect("small")];
        use_of[sender] += fee(kind) + out(kind);
        count[sender] += 1;
    }
    let busiest = use_of.iter().copied().max().expect("senders");
    assert!(count.iter().all(|c| *c >= 3_000), "{count:?}");
    let pay = rootmix::PAY_ROOT * ONE_ROOT;
    assert!(
        pay >= busiest.saturating_mul(2),
        "pay {pay} must cover twice the busiest sender's use {busiest}"
    );
    // The account of a sender right after the setup holds exactly the pay, and the first genesis
    // account affords the twelve pays and holds ROOT after them.
    let fresh = world();
    let sender = SoakCast::new(SEED).senders[0].address;
    let root = heartwood_primitives::AssetId::ROOT;
    assert_eq!(balance(&fresh.ledger, &sender, root), pay);
    let source = fix.dev.accounts[0].address;
    assert!(
        balance(&fresh.ledger, &source, root) > 0,
        "the genesis account still holds ROOT after the pay"
    );
    eprintln!("budget: busiest use {busiest} pay {pay} dearest {dearest:?}");
}

#[test]
fn the_sender_count_is_twelve_to_a_thousand_and_twenty_four() {
    assert!(rootmix::check_senders(11).is_err());
    assert_eq!(rootmix::check_senders(12).expect("12"), 12);
    assert_eq!(rootmix::check_senders(240).expect("240"), 240);
    assert_eq!(rootmix::check_senders(1_024).expect("1024"), 1_024);
    assert!(rootmix::check_senders(1_025).is_err());
    assert!(RootMix::with_senders(SEED, 5).is_err());
}

#[test]
fn twelve_senders_by_the_new_path_give_the_bytes_of_the_old_one() {
    let (mut a, mut b) = (world(), world_of(12));
    let (x, _) = applied(&mut a, 20);
    let (y, _) = applied(&mut b, 20);
    let bytes = |v: &[(RootKind, Planned)]| -> Vec<Vec<u8>> {
        v.iter().map(|(_, i)| i.tx.bytes().to_vec()).collect()
    };
    assert_eq!(bytes(&x), bytes(&y));
}

#[test]
fn the_pay_is_cut_by_the_lines_of_a_transaction_and_the_transactions_of_a_phase() {
    use rootmix::pay_plan;
    // 1,024 senders, 256 lines a transaction: four transactions, which one submission holds.
    assert_eq!(
        pay_plan(1_024, 256, 40),
        vec![vec![0..256, 256..512, 512..768, 768..1_024]]
    );
    assert_eq!(pay_plan(240, 256, 40), vec![vec![0..240]]);
    assert_eq!(pay_plan(12, 256, 40), vec![vec![0..12]]);
    // A phase holds the fewer of a submission's 40 and the block's transactions.
    assert_eq!(
        pay_plan(1_024, 256, 3),
        vec![vec![0..256, 256..512, 512..768], vec![768..1_024]]
    );
    assert_eq!(
        pay_plan(13, 4, 2),
        vec![vec![0..4, 4..8], vec![8..12, 12..13]]
    );
    // Whatever the cut, every sender is paid once, in order.
    for (senders, lines, per) in [(240, 7, 5), (1_024, 256, 1), (33, 4, 3)] {
        let flat: Vec<usize> = pay_plan(senders, lines, per)
            .into_iter()
            .flatten()
            .flatten()
            .collect();
        assert_eq!(flat, (0..senders).collect::<Vec<_>>());
    }
}

#[test]
fn two_hundred_and_forty_senders_are_paid_in_one_confirmed_phase_and_share_the_cycle() {
    let fix = fixture();
    let source = fix.dev.accounts[0].address;
    let staged = rootmix::setup_for(
        &fix.dev,
        SEED,
        240,
        fix.activation,
        None,
        0,
        rootmix::PAY_PER_PHASE,
    )
    .expect("setup");
    assert_eq!(staged.edge.phases.len(), 1);
    assert_eq!(
        staged.edge.phases[0].stage().items.len(),
        1,
        "240 lines fit one transaction"
    );
    let mut w = world_of(240);
    let pay = rootmix::PAY_ROOT * ONE_ROOT;
    let senders = w.mix.actors();
    assert_eq!(senders.len(), 240);
    assert!(
        senders
            .iter()
            .all(|a| balance(&w.ledger, a, heartwood_primitives::AssetId::ROOT) == pay)
    );
    // The first twelve are the senders the twelve-sender run has.
    let old: Vec<Address> = SoakCast::new(SEED)
        .senders
        .iter()
        .map(|x| x.address)
        .collect();
    assert_eq!(&senders[..12], &old[..]);
    assert!(balance(&w.ledger, &source, heartwood_primitives::AssetId::ROOT) > 0);
    // Three blocks of 200 transactions: place n belongs to sender n % 240, so every sender has
    // gapless nonces and the first 120 senders take 3 of the 600 places, the others 2 or 3.
    let mut owner: Vec<(usize, Address)> = Vec::new();
    let mut count: BTreeMap<Address, u64> = BTreeMap::new();
    let mut last: BTreeMap<Address, u64> = BTreeMap::new();
    let mut place = 0_usize;
    for _ in 0..3 {
        let (batch, starts) = applied(&mut w, 200);
        for (_, item) in &batch {
            owner.push((place, item.sender));
            place += 1;
            *count.entry(item.sender).or_default() += 1;
            let at = last
                .get(&item.sender)
                .copied()
                .unwrap_or_else(|| starts[&item.sender]);
            assert_eq!(item.nonce, at + 1, "a gap in the nonces of a sender");
            last.insert(item.sender, item.nonce);
        }
    }
    assert!(
        owner.iter().all(|(n, a)| *a == senders[n % 240]),
        "place n is sender n % 240"
    );
    assert_eq!(count.len(), 240, "every sender sent");
    assert!(count.values().all(|c| (2..=3).contains(c)), "{count:?}");
    // The multipayments pay other senders of the 240, never the sender itself.
    let mut paid = std::collections::BTreeSet::new();
    let (batch, _) = applied(&mut w, 240);
    for (kind, item) in &batch {
        use heartwood_crypto::transactions::types::Operation;
        if let (RootKind::Multipayment, Operation::Transfer(t)) =
            (kind, &item.tx.unsigned().operation)
        {
            for l in &t.lines {
                assert_ne!(l.recipient, *item.sender.as_bytes());
                assert!(senders.iter().any(|a| *a.as_bytes() == l.recipient));
                paid.insert(l.recipient);
            }
        }
    }
    assert!(
        paid.len() > 12,
        "the payments reach past twelve senders: {}",
        paid.len()
    );
}

#[test]
fn a_thousand_and_twenty_four_senders_are_paid_by_four_transactions_of_one_phase() {
    let w = world_of(1_024);
    let pay = rootmix::PAY_ROOT * ONE_ROOT;
    let senders = w.mix.actors();
    assert_eq!(senders.len(), 1_024);
    let root = heartwood_primitives::AssetId::ROOT;
    assert_eq!(balance(&w.ledger, &senders[0], root), pay);
    assert_eq!(balance(&w.ledger, &senders[255], root), pay);
    assert_eq!(balance(&w.ledger, &senders[256], root), pay);
    assert_eq!(balance(&w.ledger, &senders[1_023], root), pay);
    let source = fixture().dev.accounts[0].address;
    assert!(
        balance(&w.ledger, &source, root) > 0,
        "the genesis account affords 1,024 pays"
    );
}

/// The pay per sender covers its share at the largest load of the realnet ceiling kind: the ramp of
/// 25 tx/s rising by 1.5 a step of 12 blocks of 8 s, 12 steps, at most 2,000 tx/s (11 steps fit), is
/// 410,400 transactions, 1,710 for each of 240 senders. (Every step at 2,000 tx/s, 2,304,000
/// transactions, the bound `CEILING_MAX_RATE x CEILING_BOUND_S`, is not a load the ramp can offer; it
/// is what the guard is tested against below.)
#[test]
fn the_pay_covers_the_busiest_of_240_senders_at_the_ceiling_ramp_s_largest_load() {
    use heartwood_txgen::ramp::{Config, Growth};
    let cfg = Config {
        start_rate: 25.0,
        growth: Growth::Mul(1.5),
        step_blocks: 12,
        steps: 12,
        max_rate: 2_000.0,
        block_time: 8,
        stall_slots: 3,
        pinned_blocks: 3,
        max_limited_per_step: 5,
        max_refused_percent: 5.0,
        max_failed_calls: 3,
        wall_cap: std::time::Duration::from_secs(10_000),
        rss_cap: None,
        disk_cap: None,
        disk_floor: None,
        recover_blocks: 40,
        poll: std::time::Duration::from_millis(500),
        hold_at_ceiling: false,
    };
    let total = cfg
        .schedule()
        .iter()
        .map(|r| r * 8.0 * 12.0)
        .sum::<f64>()
        .ceil() as u64;
    assert_eq!(
        cfg.schedule().len(),
        11,
        "2,000 tx/s caps the 12 steps at 11"
    );
    assert!((410_300..=410_500).contains(&total), "{total}");
    let mut w = world_of(240);
    let fix = fixture();
    let params = fix.dev.params(w.height + 1);
    let burn_minimum = params.burn_minimum_amount.expect("a burn minimum");
    let mut dearest: BTreeMap<&str, u128> = BTreeMap::new();
    for _ in 0..3 {
        let height = w.height + 1;
        let (batch, _) = applied(&mut w, 240);
        for (kind, item) in &batch {
            let slot = dearest.entry(kind.name()).or_default();
            *slot = (*slot).max(floor_of(item, height));
        }
    }
    let out = |kind: RootKind| -> u128 {
        match kind {
            RootKind::Transfer => ONE_ROOT,
            RootKind::Multipayment => u128::try_from(MAX_LINES).expect("small") * LINE_UNITS,
            RootKind::Burn => burn_minimum,
        }
    };
    // Place n belongs to sender n % 240 and the cycle has 10 places: a sender has one kind of
    // transaction for the whole run, so the busiest is a sender of transfers.
    let busiest_of = |total: u64| -> u128 {
        let mut use_of = vec![0_u128; 240];
        for n in 0..total {
            let sender = usize::try_from(n % 240).expect("small");
            let kind = CYCLE[usize::try_from(n % 10).expect("small")];
            use_of[sender] += dearest[kind.name()] + out(kind);
        }
        use_of.iter().copied().max().expect("senders")
    };
    let busiest = busiest_of(total);
    let pay = rootmix::PAY_ROOT * ONE_ROOT;
    assert!(
        pay >= busiest.saturating_mul(2),
        "pay {pay} must cover twice {busiest}"
    );
    eprintln!(
        "budget at 240 senders, 410,400 transactions: busiest use {} ROOT of {} ROOT paid; at 2,304,000 transactions {} ROOT",
        busiest / ONE_ROOT,
        pay / ONE_ROOT,
        busiest_of(rootmix::CEILING_MAX_RATE * rootmix::CEILING_BOUND_S) / ONE_ROOT
    );
    // The guard the ramp makes before it posts uses one figure for every transaction: it must not
    // be below the dearest kind's fee and outflow.
    for kind in CYCLE {
        assert!(
            dearest[kind.name()] + out(kind) <= rootmix::WORST_UNITS_PER_TX,
            "{kind:?} costs more than the guard's figure"
        );
    }
    assert!(rootmix::guard_budget(240, total).is_ok());
    assert!(
        rootmix::guard_budget(12, total).is_err(),
        "twelve senders cannot carry it"
    );
    let every_step_at_max = rootmix::CEILING_MAX_RATE * rootmix::CEILING_BOUND_S;
    assert_eq!(every_step_at_max, 2_304_000);
    assert!(rootmix::guard_budget(1_024, every_step_at_max).is_ok());
    let refused =
        rootmix::guard_budget(240, every_step_at_max).expect_err("240 cannot carry 2.3 million");
    assert!(refused.0.contains("--senders"), "{}", refused.0);
}
