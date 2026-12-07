//! The stages of the time-locked and hash time-locked milestones against the node's rules, on a
//! chain by slot whose first entry enforces finality and whose second entry turns the whole asset
//! release on (the release takes effect at the first block of the round after the entry). Every
//! transaction is judged by the full rules of the state and transactions crates, with its
//! signatures verified; the confirmed phases are applied, and the refused ones are refused with the
//! code they expect. Nothing is posted anywhere. Heights are counted from the activation `a`, and
//! the slot of a block is its height less 1.

use std::path::PathBuf;
use std::sync::OnceLock;

use heartwood_crypto::assets::EscrowId;
use heartwood_primitives::{Address, AssetId, hex};
use heartwood_state::Ledger;
use heartwood_state::finality::stall::Pause;
use heartwood_txgen::assets::{Ctx, Fact, Staged};
use heartwood_txgen::devnet::Devnet;
use heartwood_txgen::edge::Phase;
use heartwood_txgen::locks::{self, Act, LockCast};
use heartwood_txgen::plan::Cast;

mod ac_common;
use ac_common::{Block, FEES, Fixture, balance, judge, make, nonce};

const SEED: &str = "ac-locks";

fn fixture() -> &'static Fixture {
    static FIXTURE: OnceLock<Fixture> = OnceLock::new();
    FIXTURE.get_or_init(|| {
        make(
            "txgen-ac-locks",
            true,
            &[
                "1:finality.rulesFrom=true".to_owned(),
                "2:seedbed.assets=true".to_owned(),
                "2:seedbed.timeLocks=true".to_owned(),
                "2:seedbed.htlc=true".to_owned(),
                "2:timeLocks.maxEntries=256".to_owned(),
                "2:timeLocks.minEntryWholeUnits=1".to_owned(),
                "2:htlc.minLockBlocks=10".to_owned(),
                format!("2:dynamicFees.addonBytes={FEES}"),
            ],
        )
    })
}

/// The slot the entries are spread from, 30 slots after the activation.
fn base_slot(fix: &Fixture) -> u32 {
    fix.activation + 30
}

fn ctx<'a>(fix: &'a Fixture, cast: &'a Cast, tip: u32) -> Ctx<'a> {
    Ctx {
        dev: &fix.dev,
        cast,
        seed: SEED,
        tip,
        activation: None,
        source_nonce: 0,
    }
}

/// The block before the one of the first transaction: a block's slot is its height less 1.
fn before(height: u32) -> Block {
    Block {
        height,
        slot: height - 1,
        finalized: None,
    }
}

/// The same with the slot of the first transaction given.
fn before_at(height: u32, slot: u32) -> Block {
    Block {
        height,
        slot: slot - 1,
        finalized: None,
    }
}

fn fact(staged: &Staged, kind: &str, label: &str) -> String {
    let found: Vec<&Fact> = staged
        .facts
        .iter()
        .filter(|f| f.kind == kind && f.label == label)
        .collect();
    assert_eq!(found.len(), 1, "{kind} {label}");
    found[0].value.clone()
}

struct World {
    ledger: Ledger,
    cast: Cast,
    created: Staged,
    /// The height of the last block applied.
    height: u32,
}

/// The chain after `lock-setup`, `lock-vote` and `lock-create`.
fn world() -> World {
    let fix = fixture();
    let base = base_slot(fix);
    let cast = Cast::new(SEED).expect("a cast");
    let mut ledger = fix.ledger.clone();
    let mut height = fix.activation;
    let run = |name: &str, ledger: &mut Ledger, height: &mut u32| -> Staged {
        let staged = locks::stage(name, &ctx(fix, &cast, *height), Some(base)).expect(name);
        let (refusals, last) = judge(
            &fix.dev,
            &staged,
            ledger,
            before(*height),
            None,
            Pause::Free,
        );
        assert!(refusals.is_empty(), "{name}: {refusals:?}");
        *height = last.height;
        staged
    };
    run("lock-setup", &mut ledger, &mut height);
    run("lock-vote", &mut ledger, &mut height);
    let created = run("lock-create", &mut ledger, &mut height);
    World {
        ledger,
        cast: Cast::new(SEED).expect("a cast"),
        created,
        height,
    }
}

fn act<'a>(
    c: &'a Ctx<'a>,
    who: &Address,
    ledger: &Ledger,
    refused: Option<&'static str>,
) -> Act<'a> {
    Act {
        ctx: c,
        nonce: nonce(ledger, who),
        refused,
    }
}

#[test]
fn the_sequence_is_admitted_and_its_refusals_are_the_ones_it_says() {
    let fix = fixture();
    let a = fix.activation;
    let mut w = world();
    let lock_cast = LockCast::new(SEED);
    // The 16 entries pay the multisig account itself; the 256 pay recipients nobody holds.
    let entries = |prefix: &str, count: usize| -> Vec<String> {
        (0..count)
            .map(|i| fact(&w.created, "lock", &format!("{prefix}-{i}")))
            .collect()
    };
    assert_eq!(entries("multisig", locks::MULTISIG_ENTRIES).len(), 16);
    assert_eq!(entries("wide", locks::WIDE_FACTS).len(), 50);
    // lock-refusals: both refused by the rules, at a slot past the one the second names.
    let refusals = locks::stage(
        "lock-refusals",
        &ctx(fix, &w.cast, w.height),
        Some(base_slot(fix)),
    )
    .expect("stage");
    let (codes, last) = judge(
        &fix.dev,
        &refusals,
        &mut w.ledger,
        before_at(w.height, a + 40),
        None,
        Pause::Free,
    );
    assert_eq!(codes, ["entry_below_minimum", "unlock_not_in_future"]);
    w.height = last.height;
    // lock-weight: the voter locks a quarter of the threshold, so that its balance is lower.
    let voter = lock_cast.voter.address;
    let held = balance(&w.ledger, &voter, AssetId::ROOT);
    let weight = locks::stage(
        "lock-weight",
        &ctx(fix, &w.cast, w.height),
        Some(base_slot(fix)),
    )
    .expect("stage");
    judge(
        &fix.dev,
        &weight,
        &mut w.ledger,
        before(w.height),
        None,
        Pause::Free,
    );
    let left = balance(&w.ledger, &voter, AssetId::ROOT);
    let threshold =
        heartwood_txgen::stages::genesis_threshold(&fix.dev, w.height).expect("threshold");
    assert!(
        held < threshold,
        "the voter is paid under the vote threshold"
    );
    assert!(held - left >= threshold / 4, "{held} {left} {threshold}");
}

#[test]
fn claims_at_the_unlock_slot_are_admitted_and_one_slot_before_it_refused() {
    let fix = fixture();
    let mut w = world();
    let c = ctx(fix, &w.cast, w.height);
    let third = LockCast::new(SEED).third.address;
    let first = locks::escrow_ids(&[fact(&w.created, "lock", "multisig-0")]).expect("an id");
    let slot_of = |label: &str| -> u32 { fact(&w.created, "slot", label).parse().expect("a slot") };
    let (unlock_first, unlock_last) = (slot_of("multisig-0"), slot_of("multisig-15"));
    let base = base_slot(fix);
    assert_eq!(unlock_first, base + 6);
    assert_eq!(unlock_last, base + 6 + 5 * 15);
    // One slot before the unlock slot of the first entry: refused.
    let early = locks::claim(
        &act(&c, &third, &w.ledger, Some("time_lock_not_unlocked")),
        AssetId::ROOT,
        &first,
    )
    .expect("stage");
    let (codes, _) = judge(
        &fix.dev,
        &early,
        &mut w.ledger,
        before_at(w.height, unlock_first - 1),
        None,
        Pause::Free,
    );
    assert_eq!(codes, ["time_lock_not_unlocked"]);
    // At the unlock slot: admitted, and the recipient (the multisig account) is credited.
    let multisig = LockCast::new(SEED).multisig.address;
    let held = balance(&w.ledger, &multisig, AssetId::ROOT);
    let due =
        locks::claim(&act(&c, &third, &w.ledger, None), AssetId::ROOT, &first).expect("stage");
    judge(
        &fix.dev,
        &due,
        &mut w.ledger,
        before_at(w.height + 1, unlock_first),
        None,
        Pause::Free,
    );
    assert!(balance(&w.ledger, &multisig, AssetId::ROOT) > held);
    // A second claim of the same entry is refused: it is closed.
    let again = locks::claim(
        &act(&c, &third, &w.ledger, Some("escrow_entry_not_found")),
        AssetId::ROOT,
        &first,
    )
    .expect("stage");
    let (codes, _) = judge(
        &fix.dev,
        &again,
        &mut w.ledger,
        before_at(w.height + 2, unlock_first + 4),
        None,
        Pause::Free,
    );
    assert_eq!(codes, ["escrow_entry_not_found"]);
    // A batch claim of the 50 entries whose ids the stage told, after all of them unlocked.
    let wide: Vec<String> = (0..locks::WIDE_FACTS)
        .map(|i| fact(&w.created, "lock", &format!("wide-{i}")))
        .collect();
    let ids = locks::escrow_ids(&wide).expect("ids");
    let batch =
        locks::claim(&act(&c, &third, &w.ledger, None), AssetId::ROOT, &ids).expect("stage");
    judge(
        &fix.dev,
        &batch,
        &mut w.ledger,
        before_at(w.height + 3, base + 20 + 13 + 2),
        None,
        Pause::Free,
    );
    assert_eq!(batch.edge.phases.len(), 1);
}

#[test]
fn a_hash_lock_is_claimed_with_its_secret_refused_when_claimed_again_and_refunded_after_its_expiry_is_final()
 {
    let fix = fixture();
    let a = fix.activation;
    let mut w = world();
    let c = ctx(fix, &w.cast, w.height);
    let lock_cast = LockCast::new(SEED);
    let (sender, third) = (lock_cast.sender.address, lock_cast.third.address);
    let expiry = a + 60;
    // Too soon: refused by the minimum lock (the block is above the activation; the least expiry is 10 on).
    let soon = locks::htlc_lock(
        &act(&c, &sender, &w.ledger, Some("htlc_expiry_too_soon")),
        "soon",
        AssetId::ROOT,
        w.height + 5,
    )
    .expect("stage");
    let (codes, _) = judge(
        &fix.dev,
        &soon,
        &mut w.ledger,
        before(w.height),
        Some(a),
        Pause::Free,
    );
    assert_eq!(codes, ["htlc_expiry_too_soon"]);
    // Two locks: one claimed, one refunded.
    let mut ids = Vec::new();
    let mut secrets = Vec::new();
    for label in ["a", "b"] {
        let made = locks::htlc_lock(
            &act(&c, &sender, &w.ledger, None),
            label,
            AssetId::ROOT,
            expiry,
        )
        .expect("stage");
        judge(
            &fix.dev,
            &made,
            &mut w.ledger,
            before(w.height),
            Some(a),
            Pause::Free,
        );
        ids.push(EscrowId::from_bytes(
            hex::decode_array::<32>(&fact(&made, "lock", &format!("htlc-{label}"))).expect("id"),
        ));
        secrets.push(
            hex::decode_array::<32>(&fact(&made, "secret", &format!("htlc-{label}")))
                .expect("secret"),
        );
    }
    // A claim with the secret is admitted, also in a paused block (the claim is on the pause list).
    let claim = locks::htlc_claim(
        &act(&c, &third, &w.ledger, None),
        AssetId::ROOT,
        ids[0],
        secrets[0],
    )
    .expect("stage");
    let held = balance(&w.ledger, &third, AssetId::ROOT);
    judge(
        &fix.dev,
        &claim,
        &mut w.ledger,
        before(w.height + 5),
        Some(a),
        Pause::Paused,
    );
    assert_eq!(
        balance(&w.ledger, &third, AssetId::ROOT),
        held + locks::HTLC_AMOUNT - fee_of(&claim)
    );
    // The second claim of the same lock is refused.
    let again = locks::htlc_claim(
        &act(&c, &third, &w.ledger, Some("escrow_entry_not_found")),
        AssetId::ROOT,
        ids[0],
        secrets[0],
    )
    .expect("stage");
    let (codes, _) = judge(
        &fix.dev,
        &again,
        &mut w.ledger,
        before(w.height + 6),
        Some(a),
        Pause::Free,
    );
    assert_eq!(codes, ["escrow_entry_not_found"]);
    // A refund before the expiry is final is refused; after it, admitted.
    let early = locks::htlc_refund(
        &act(&c, &sender, &w.ledger, Some("htlc_not_expired")),
        AssetId::ROOT,
        ids[1],
    )
    .expect("stage");
    let (codes, _) = judge(
        &fix.dev,
        &early,
        &mut w.ledger,
        before(w.height + 7),
        Some(expiry - 1),
        Pause::Free,
    );
    assert_eq!(codes, ["htlc_not_expired"]);
    let held = balance(&w.ledger, &sender, AssetId::ROOT);
    let refund = locks::htlc_refund(&act(&c, &sender, &w.ledger, None), AssetId::ROOT, ids[1])
        .expect("stage");
    judge(
        &fix.dev,
        &refund,
        &mut w.ledger,
        before(expiry + 1),
        Some(expiry),
        Pause::Free,
    );
    // The lock's amount comes back to its sender, less the refund's own fee.
    assert_eq!(
        balance(&w.ledger, &sender, AssetId::ROOT),
        held + locks::HTLC_AMOUNT - fee_of(&refund)
    );
}

/// The fee of the first transaction of a staged single action.
fn fee_of(staged: &Staged) -> u128 {
    staged
        .edge
        .phases
        .iter()
        .flat_map(|p| p.stage().items.iter())
        .map(|i| i.tx.unsigned().fee)
        .next()
        .expect("an item")
}

#[test]
fn in_a_paused_block_a_transfer_and_a_time_lock_claim_are_refused_and_nothing_else_moves() {
    let fix = fixture();
    let mut w = world();
    let c = ctx(fix, &w.cast, w.height);
    let third = LockCast::new(SEED).third.address;
    let lock = locks::escrow_ids(&[fact(&w.created, "lock", "multisig-0")]).expect("an id");
    let probe = locks::pause_probe(&c, nonce(&w.ledger, &third), lock[0]).expect("stage");
    let (codes, _) = judge(
        &fix.dev,
        &probe,
        &mut w.ledger,
        before(w.height + 40),
        None,
        Pause::Paused,
    );
    assert_eq!(codes, ["paused", "paused"]);
}

#[test]
fn the_arguments_of_the_single_actions_are_read_strictly() {
    assert!(locks::code_of("time_lock_not_unlocked").is_ok());
    assert!(locks::code_of("made_up").is_err());
    assert!(locks::escrow_ids(&["zz".to_owned()]).is_err());
    assert!(locks::escrow_ids(&["00".repeat(32)]).is_ok());
    assert_eq!(locks::asset_of("ROOT").expect("root"), AssetId::ROOT);
    assert!(locks::asset_of("12").is_err());
    assert!(locks::asset_of(&"ab".repeat(32)).is_ok());
}

#[test]
fn a_transfer_that_unlocks_near_is_posted_and_not_awaited() {
    let fix = fixture();
    let w = world();
    let c = ctx(fix, &w.cast, w.height);
    let sender = LockCast::new(SEED).sender.address;
    let near = locks::near(&act(&c, &sender, &w.ledger, None), base_slot(fix)).expect("stage");
    // The block two slots later leaves it out, so there is no nonce to wait for.
    assert!(matches!(near.edge.phases.as_slice(), [Phase::Pending(_)]));
}

#[test]
fn the_generator_reads_the_milestones_the_nodes_load_and_not_the_genesis_copy() {
    let fix = fixture();
    let from = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("txgen-ac-locks");
    let copy = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("txgen-ac-locks-late");
    let _ = std::fs::remove_dir_all(&copy);
    std::fs::create_dir_all(copy.join("genesis/crypto")).expect("a directory");
    std::fs::create_dir_all(copy.join("node1/config/crypto")).expect("a directory");
    std::fs::copy(
        from.join("genesis/wallets.json"),
        copy.join("genesis/wallets.json"),
    )
    .expect("wallets");
    std::fs::copy(
        from.join("genesis/crypto/network.json"),
        copy.join("genesis/crypto/network.json"),
    )
    .expect("network");
    // The genesis directory's copy has only the first entry; the nodes' file has the release.
    let full = std::fs::read_to_string(from.join("genesis/crypto/milestones.json")).expect("file");
    let mut doc: serde_json::Value = serde_json::from_str(&full).expect("JSON");
    doc["milestones"]
        .as_array_mut()
        .expect("a list")
        .retain(|entry| entry["height"] == 1);
    std::fs::write(copy.join("genesis/crypto/milestones.json"), doc.to_string()).expect("write");
    assert_eq!(
        Devnet::load(&copy).expect("loads").nominal_activation(),
        None
    );
    std::fs::write(copy.join("node1/config/crypto/milestones.json"), full).expect("write");
    assert_eq!(
        Devnet::load(&copy).expect("loads").nominal_activation(),
        Some(fix.activation)
    );
}

#[test]
fn equal_entries_and_equal_bodies_make_six_ids_and_every_entry_is_open() {
    let fix = fixture();
    let mut w = world();
    let c = ctx(fix, &w.cast, w.height);
    let sender = LockCast::new(SEED).sender.address;
    let staged = locks::equal(&act(&c, &sender, &w.ledger, None), base_slot(fix)).expect("stage");
    let ids: Vec<String> = ["a", "b"]
        .iter()
        .flat_map(|name| (0..locks::EQUAL_ENTRIES).map(move |i| format!("equal-{name}-{i}")))
        .map(|label| fact(&staged, "lock", &label))
        .collect();
    assert_eq!(ids.len(), 6);
    let distinct: std::collections::BTreeSet<&String> = ids.iter().collect();
    assert_eq!(
        distinct.len(),
        6,
        "every entry has an id of its own: {ids:?}"
    );
    let held = w
        .ledger
        .escrow_total(&AssetId::ROOT)
        .expect("total")
        .units();
    let (codes, last) = judge(
        &fix.dev,
        &staged,
        &mut w.ledger,
        before(w.height),
        None,
        Pause::Free,
    );
    assert!(codes.is_empty());
    assert_eq!(
        w.ledger
            .escrow_total(&AssetId::ROOT)
            .expect("total")
            .units()
            - held,
        6 * 10_u128.pow(18),
        "the six entries are held in escrow"
    );
    // Every id is one a claim can name: each claim, once its entry unlocks, is admitted, and the six
    // claims close the six entries and nothing else.
    let third = LockCast::new(SEED).third.address;
    let unlock = base_slot(fix) + 6;
    w.height = last.height;
    for id in &ids {
        let one = locks::escrow_ids(std::slice::from_ref(id)).expect("an id");
        let c = ctx(fix, &w.cast, w.height);
        let claim =
            locks::claim(&act(&c, &third, &w.ledger, None), AssetId::ROOT, &one).expect("stage");
        let (codes, last) = judge(
            &fix.dev,
            &claim,
            &mut w.ledger,
            before_at(w.height, unlock + 1),
            None,
            Pause::Free,
        );
        assert!(codes.is_empty());
        w.height = last.height;
    }
    assert_eq!(
        w.ledger
            .escrow_total(&AssetId::ROOT)
            .expect("total")
            .units(),
        held
    );
}

#[test]
fn a_wide_transfer_under_its_floor_is_refused_as_fee_too_low_and_at_its_floor_admitted() {
    let fix = fixture();
    let mut w = world();
    let c = ctx(fix, &w.cast, w.height);
    let sender = LockCast::new(SEED).sender.address;
    let staged =
        locks::wide_fee(&act(&c, &sender, &w.ledger, None), base_slot(fix)).expect("stage");
    let floor = |label: &str| -> u128 { fact(&staged, "fee", label).parse().expect("a fee") };
    let (one, many, full) = (floor("floor-1"), floor("floor-255"), floor("floor-256"));
    assert!(one < many && many < full, "{one} {many} {full}");
    let held = w
        .ledger
        .escrow_total(&AssetId::ROOT)
        .expect("total")
        .units();
    let (codes, _) = judge(
        &fix.dev,
        &staged,
        &mut w.ledger,
        before(w.height),
        None,
        Pause::Free,
    );
    assert_eq!(codes, ["fee_too_low", "fee_too_low", "fee_too_low"]);
    assert_eq!(
        w.ledger
            .escrow_total(&AssetId::ROOT)
            .expect("total")
            .units()
            - held,
        256 * 10_u128.pow(18),
        "only the transfer at its floor opened its 256 entries"
    );
}

#[test]
fn entry_spam_at_the_floor_is_admitted_and_its_price_and_size_are_told() {
    let fix = fixture();
    let mut w = world();
    let c = ctx(fix, &w.cast, w.height);
    let sender = LockCast::new(SEED).sender.address;
    // The judge applies one block to each transaction, so the entries unlock well after the thirty-second.
    let staged =
        locks::spam(&act(&c, &sender, &w.ledger, None), base_slot(fix) + 40).expect("stage");
    let told =
        |label: &str| -> u128 { fact(&staged, "measured", label).parse().expect("a number") };
    let (bytes, fee) = (
        told("lock-spam-bytes-per-entry"),
        told("lock-spam-fee-per-entry"),
    );
    assert!(bytes > 0 && fee > 0, "{bytes} {fee}");
    let held = w
        .ledger
        .escrow_total(&AssetId::ROOT)
        .expect("total")
        .units();
    let (codes, _) = judge(
        &fix.dev,
        &staged,
        &mut w.ledger,
        before(w.height),
        None,
        Pause::Free,
    );
    assert!(codes.is_empty());
    assert_eq!(
        w.ledger
            .escrow_total(&AssetId::ROOT)
            .expect("total")
            .units()
            - held,
        u128::try_from(locks::SPAM_COUNT).expect("a count") * 10_u128.pow(18),
        "one minimum entry for each of the transfers"
    );
}
