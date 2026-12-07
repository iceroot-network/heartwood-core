//! The stages of the ladder (`txgen-ladder-mix`) against the node's rules: a created token goes
//! from the asset cast to the lock cast and is locked in a hash lock, locked in a time-locked
//! entry, offered in a swap and exited, with the lock and swap stages' own commands. Every
//! transaction is judged by the full rules of the state and transactions crates with its
//! signatures verified; the confirmed phases are applied and the refused ones refused with the code
//! they expect. Nothing is posted anywhere.

use std::sync::OnceLock;

use heartwood_crypto::assets::EscrowId;
use heartwood_primitives::{Address, AssetId, hex};
use heartwood_state::Ledger;
use heartwood_state::finality::stall::Pause;
use heartwood_txgen::assets::{self, Ctx, Staged};
use heartwood_txgen::ladder::{self, Params};
use heartwood_txgen::locks::{self, Act, LockCast};
use heartwood_txgen::plan::{Cast, ONE_ROOT};

mod ac_common;
use ac_common::{Block, FEES, Fixture, balance, judge, make, nonce};

const SEED: &str = "ac-ladder";

fn fixture() -> &'static Fixture {
    static FIXTURE: OnceLock<Fixture> = OnceLock::new();
    FIXTURE.get_or_init(|| {
        make(
            "txgen-ac-ladder",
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

fn before_at(height: u32, slot: u32) -> Block {
    Block {
        height,
        slot: slot - 1,
        finalized: None,
    }
}

fn fact(staged: &Staged, kind: &str, label: &str) -> String {
    let found: Vec<_> = staged
        .facts
        .iter()
        .filter(|f| f.kind == kind && f.label == label)
        .collect();
    assert_eq!(found.len(), 1, "{kind} {label}");
    found[0].value.clone()
}

/// The ledger after the asset cast made its assets and the lock cast was paid.
struct World {
    ledger: Ledger,
    cast: Cast,
    height: u32,
}

fn ctx<'a>(fix: &'a Fixture, cast: &'a Cast, tip: u32, source_nonce: u64) -> Ctx<'a> {
    Ctx {
        dev: &fix.dev,
        cast,
        seed: SEED,
        tip,
        activation: None,
        source_nonce,
    }
}

fn world() -> World {
    world_in(fixture())
}

fn world_in(fix: &'static Fixture) -> World {
    let cast = Cast::new(SEED).expect("a cast");
    let mut ledger = fix.ledger.clone();
    let mut height = fix.activation;
    let source = fix.dev.accounts[0].address;
    for name in ["asset-setup", "asset-create"] {
        let made = assets::stage(name, &ctx(fix, &cast, height, 0)).expect(name);
        // The replayed stages count from the source's nonce 0: asset-setup is the only one that
        // uses it, and it runs first.
        let (codes, last) = judge(
            &fix.dev,
            &made,
            &mut ledger,
            before(height),
            None,
            Pause::Free,
        );
        assert!(codes.is_empty(), "{name}: {codes:?}");
        height = last.height;
    }
    let source_nonce = nonce(&ledger, &source);
    let made = locks::stage(
        "lock-setup",
        &ctx(fix, &cast, height, source_nonce),
        Some(height + 1),
    )
    .expect("lock-setup");
    let (codes, last) = judge(
        &fix.dev,
        &made,
        &mut ledger,
        before(height),
        None,
        Pause::Free,
    );
    assert!(codes.is_empty(), "{codes:?}");
    World {
        ledger,
        cast,
        height: last.height,
    }
}

/// The nonces the ladder stage `name` needs, read from `ledger`.
fn params(fix: &Fixture, w: &World, name: &str, slot: Option<u32>) -> Params {
    let mut p = Params {
        slot,
        ..Params::default()
    };
    let wanted = ladder::actors(name, &ctx(fix, &w.cast, w.height, 0), &p).expect("actors");
    p.nonces = wanted
        .into_iter()
        .map(|a| (a, nonce(&w.ledger, &a)))
        .collect();
    p
}

fn held(w: &World, who: &Address, asset: AssetId) -> u128 {
    balance(&w.ledger, who, asset)
}

#[test]
fn a_created_token_goes_through_every_operation_and_then_an_exit() {
    let fix = fixture();
    let mut w = world();
    let locks_cast = LockCast::new(SEED);
    let (poster, third) = (locks_cast.sender.address, locks_cast.third.address);
    let (token, _) = assets::asset_ids(&fix.dev, &w.cast).expect("ids");
    let creator = w.cast.payers[0].address;
    let creator_before = held(&w, &creator, token);

    // The token is given to the lock cast's poster.
    let p = params(fix, &w, "ladder-give", None);
    let give = ladder::stage("ladder-give", &ctx(fix, &w.cast, w.height, 0), &p).expect("give");
    assert_eq!(
        fact(&give, "asset", "ladder-token"),
        hex::encode(token.as_bytes())
    );
    let (codes, last) = judge(
        &fix.dev,
        &give,
        &mut w.ledger,
        before(w.height),
        None,
        Pause::Free,
    );
    assert!(codes.is_empty());
    w.height = last.height;
    assert_eq!(held(&w, &poster, token), ladder::GIVEN);
    assert_eq!(held(&w, &creator, token), creator_before - ladder::GIVEN);

    // The hash lock of the token, by the lock stages: locked by the poster, claimed by the third.
    let expiry = locks::least_expiry(&fix.dev, w.height + 1, None).expect("expiry") + 20;
    let c = ctx(fix, &w.cast, w.height, 0);
    let act = |who: &Address, ledger: &Ledger| Act {
        ctx: &c,
        nonce: nonce(ledger, who),
        refused: None,
    };
    let lock = locks::htlc_lock(&act(&poster, &w.ledger), "t", token, expiry).expect("htlc-lock");
    let (codes, last) = judge(
        &fix.dev,
        &lock,
        &mut w.ledger,
        before(w.height),
        Some(fix.activation),
        Pause::Free,
    );
    assert!(codes.is_empty());
    w.height = last.height;
    assert_eq!(held(&w, &poster, token), ladder::GIVEN - locks::HTLC_AMOUNT);
    let id = EscrowId::from_bytes(hex::decode_array::<32>(&fact(&lock, "lock", "htlc-t")).unwrap());
    let secret = hex::decode_array::<32>(&fact(&lock, "secret", "htlc-t")).unwrap();
    let c = ctx(fix, &w.cast, w.height, 0);
    let act = |who: &Address, ledger: &Ledger| Act {
        ctx: &c,
        nonce: nonce(ledger, who),
        refused: None,
    };
    let claim = locks::htlc_claim(&act(&third, &w.ledger), token, id, secret).expect("claim");
    let (codes, last) = judge(
        &fix.dev,
        &claim,
        &mut w.ledger,
        before(w.height),
        Some(fix.activation),
        Pause::Free,
    );
    assert!(codes.is_empty());
    w.height = last.height;
    assert_eq!(held(&w, &third, token), locks::HTLC_AMOUNT);

    // The time-locked entry of the token, claimed at its slot by the lock stages' claim.
    let slot = w.height + 1;
    let p = params(fix, &w, "ladder-timelock", Some(slot));
    let tl = ladder::stage("ladder-timelock", &ctx(fix, &w.cast, w.height, 0), &p).expect("lock");
    let unlock: u32 = fact(&tl, "slot", "ladder-timelock").parse().unwrap();
    assert_eq!(unlock, slot + ladder::UNLOCK_AHEAD);
    let (codes, last) = judge(
        &fix.dev,
        &tl,
        &mut w.ledger,
        before_at(w.height, slot),
        None,
        Pause::Free,
    );
    assert!(codes.is_empty());
    w.height = last.height;
    let entry = ladder::timelock_entry(&ctx(fix, &w.cast, w.height, 0)).expect("entry");
    assert_eq!(entry, 200);
    let escrow = EscrowId::from_bytes(
        hex::decode_array::<32>(&fact(&tl, "lock", "ladder-timelock")).unwrap(),
    );
    let c = ctx(fix, &w.cast, w.height, 0);
    let early = locks::claim(
        &Act {
            ctx: &c,
            nonce: nonce(&w.ledger, &third),
            refused: Some("time_lock_not_unlocked"),
        },
        token,
        &[escrow],
    )
    .expect("early claim");
    let (codes, _) = judge(
        &fix.dev,
        &early,
        &mut w.ledger,
        before_at(w.height, unlock - 1),
        None,
        Pause::Free,
    );
    assert_eq!(codes, ["time_lock_not_unlocked"]);
    let due = locks::claim(
        &Act {
            ctx: &c,
            nonce: nonce(&w.ledger, &third),
            refused: None,
        },
        token,
        &[escrow],
    )
    .expect("claim");
    let (codes, last) = judge(
        &fix.dev,
        &due,
        &mut w.ledger,
        before_at(w.height + 1, unlock),
        None,
        Pause::Free,
    );
    assert!(codes.is_empty());
    w.height = last.height.max(unlock);
    assert_eq!(held(&w, &third, token), locks::HTLC_AMOUNT + entry);

    // The swap: the poster gives part of the token for ROOT, the third takes it.
    let root_before = held(&w, &poster, AssetId::ROOT);
    let p = params(fix, &w, "ladder-swap", None);
    let swap = ladder::stage("ladder-swap", &ctx(fix, &w.cast, w.height, 0), &p).expect("swap");
    let (codes, last) = judge(
        &fix.dev,
        &swap,
        &mut w.ledger,
        before(w.height),
        None,
        Pause::Free,
    );
    assert!(codes.is_empty());
    w.height = last.height;
    assert_eq!(
        held(&w, &third, token),
        locks::HTLC_AMOUNT + entry + ladder::SWAP_GIVE
    );
    assert_eq!(
        held(&w, &poster, AssetId::ROOT),
        root_before + u128::from(ladder::WANT_ROOT) * ONE_ROOT
    );

    // The exit with a memo, and the refused exit of ROOT.
    let p = params(fix, &w, "ladder-exit", None);
    let exit = ladder::stage("ladder-exit", &ctx(fix, &w.cast, w.height, 0), &p).expect("exit");
    let (codes, _) = judge(
        &fix.dev,
        &exit,
        &mut w.ledger,
        before(w.height),
        None,
        Pause::Free,
    );
    assert_eq!(codes, ["root_cannot_exit"]);
    assert_eq!(held(&w, &poster, token), 0, "the 1,000 units are all spent");
    assert_eq!(fact(&exit, "memo", "ladder-exit").len(), ladder::MEMO_BYTES);
}

#[test]
fn the_amounts_of_the_ladder_add_up_to_what_the_poster_is_given() {
    let fix = fixture();
    let w = world();
    let entry = ladder::timelock_entry(&ctx(fix, &w.cast, w.height, 0)).expect("entry");
    assert_eq!(
        locks::HTLC_AMOUNT + entry + ladder::SWAP_GIVE + ladder::EXIT_UNITS,
        ladder::GIVEN
    );
}

#[test]
fn a_ladder_stage_is_a_function_of_the_seed_and_the_nonces_it_is_given() {
    let fix = fixture();
    let w = world();
    let bytes = |seed: &str, name: &str| -> Vec<Vec<u8>> {
        let cast = Cast::new(seed).expect("a cast");
        let c = Ctx {
            dev: &fix.dev,
            cast: &cast,
            seed,
            tip: w.height,
            activation: None,
            source_nonce: 0,
        };
        let mut p = Params::default();
        p.nonces = ladder::actors(name, &c, &p)
            .expect("actors")
            .into_iter()
            .map(|a| (a, 3))
            .collect();
        ladder::stage(name, &c, &p)
            .expect("stage")
            .edge
            .phases
            .iter()
            .flat_map(|p| p.stage().items.iter().map(|i| i.tx.bytes().to_vec()))
            .collect()
    };
    for name in ladder::STAGES {
        assert_eq!(bytes("one", name), bytes("one", name), "{name}");
        assert_ne!(bytes("one", name), bytes("two", name), "{name}");
    }
}

#[test]
fn a_stage_that_is_not_the_ladders_and_a_missing_nonce_are_refused() {
    let fix = fixture();
    let w = world();
    let c = ctx(fix, &w.cast, w.height, 0);
    let p = Params::default();
    let unknown = ladder::stage("ladder-nothing", &c, &p)
        .err()
        .expect("refused");
    assert!(
        unknown.to_string().contains("not a ladder stage"),
        "{unknown}"
    );
    assert!(ladder::actors("ladder-nothing", &c, &p).is_err());
    let missing = ladder::stage("ladder-give", &c, &p).err().expect("refused");
    assert!(
        missing.to_string().contains("no nonce was read"),
        "{missing}"
    );
}

#[test]
fn the_cases_of_an_open_entry_of_the_token_are_refused_as_they_say_and_the_claimed_units_exit() {
    let fix = fixture();
    let mut w = world();
    let locks_cast = LockCast::new(SEED);
    let (poster, third) = (locks_cast.sender.address, locks_cast.third.address);
    let (token, _) = assets::asset_ids(&fix.dev, &w.cast).expect("ids");
    let run = |w: &mut World, name: &str, slot: Option<u32>, lock: Option<&str>| {
        let first = match slot {
            Some(slot) => before_at(w.height, slot),
            None => before(w.height),
        };
        let mut p = params(fix, w, name, slot);
        p.lock = lock.map(|l| EscrowId::from_bytes(hex::decode_array::<32>(l).expect("an id")));
        let staged = ladder::stage(name, &ctx(fix, &w.cast, w.height, 0), &p).expect(name);
        let (codes, last) = judge(&fix.dev, &staged, &mut w.ledger, first, None, Pause::Free);
        w.height = last.height;
        (staged, codes)
    };
    run(&mut w, "ladder-give", None, None);
    let slot = w.height + 1;
    let (tl, codes) = run(&mut w, "ladder-timelock", Some(slot), None);
    assert!(codes.is_empty());
    let unlock: u32 = fact(&tl, "slot", "ladder-timelock").parse().unwrap();
    let lock = fact(&tl, "lock", "ladder-timelock");
    let entry = ladder::timelock_entry(&ctx(fix, &w.cast, w.height, 0)).expect("entry");
    // A stage that names no entry is refused up front.
    let mut missing = params(fix, &w, "ladder-revoke", None);
    missing.lock = None;
    let failed = ladder::stage("ladder-revoke", &ctx(fix, &w.cast, w.height, 0), &missing)
        .err()
        .expect("refused");
    assert!(failed.to_string().contains("needs the --lock"), "{failed}");

    // The cases of the open entry: each refusal is the one the stage says, and the entry stays.
    let (revoke, codes) = run(&mut w, "ladder-revoke", None, Some(&lock));
    assert_eq!(
        codes,
        [
            "time_lock_not_unlocked",
            "escrow_kind_mismatch",
            "insufficient_balance",
            "insufficient_balance",
            "insufficient_balance",
            "not_authority_holder",
            "not_authority_holder"
        ]
    );
    assert_eq!(fact(&revoke, "lock", "revoke-entry"), lock);
    assert_eq!(
        w.ledger.escrow_total(&token).expect("total").units(),
        entry,
        "the entry and the escrow total are as they were"
    );
    assert_eq!(
        held(&w, &poster, token),
        ladder::GIVEN - entry - ladder::BURN_UNITS
    );

    // The claim at the unlock slot, then the third party exits the claimed units.
    let escrow = EscrowId::from_bytes(hex::decode_array::<32>(&lock).unwrap());
    let c = ctx(fix, &w.cast, w.height, 0);
    let due = locks::claim(
        &Act {
            ctx: &c,
            nonce: nonce(&w.ledger, &third),
            refused: None,
        },
        token,
        &[escrow],
    )
    .expect("claim");
    let (codes, last) = judge(
        &fix.dev,
        &due,
        &mut w.ledger,
        before_at(w.height + 1, unlock),
        None,
        Pause::Free,
    );
    assert!(codes.is_empty());
    w.height = last.height.max(unlock);
    assert_eq!(held(&w, &third, token), entry);
    assert_eq!(w.ledger.escrow_total(&token).expect("total").units(), 0);
    let (exit, codes) = run(&mut w, "ladder-claimed-exit", None, None);
    assert!(codes.is_empty());
    assert_eq!(held(&w, &third, token), 0, "the claimed units are exited");
    assert_eq!(
        fact(&exit, "memo", "ladder-claimed-exit").len(),
        ladder::MEMO_BYTES
    );
}

/// The same chain with the time-lock release and no hash locks and no swaps (the time-lock run's).
fn fixture_without_hash_locks() -> &'static Fixture {
    static FIXTURE: OnceLock<Fixture> = OnceLock::new();
    FIXTURE.get_or_init(|| {
        make(
            "txgen-ac-ladder-timelocks",
            true,
            &[
                "1:finality.rulesFrom=true".to_owned(),
                "2:seedbed.assets=true".to_owned(),
                "2:seedbed.timeLocks=true".to_owned(),
                "2:timeLocks.maxEntries=256".to_owned(),
                "2:timeLocks.minEntryWholeUnits=1".to_owned(),
                format!("2:dynamicFees.addonBytes={FEES}"),
            ],
        )
    })
}

#[test]
fn where_the_hash_lock_release_is_not_in_force_the_open_entry_has_no_refund_to_refuse() {
    let fix = fixture_without_hash_locks();
    let mut w = world_in(fix);
    let run = |w: &mut World, name: &str, slot: Option<u32>, lock: Option<&str>| {
        let first = match slot {
            Some(slot) => before_at(w.height, slot),
            None => before(w.height),
        };
        let mut p = params(fix, w, name, slot);
        p.lock = lock.map(|l| EscrowId::from_bytes(hex::decode_array::<32>(l).expect("an id")));
        let staged = ladder::stage(name, &ctx(fix, &w.cast, w.height, 0), &p).expect(name);
        let (codes, last) = judge(&fix.dev, &staged, &mut w.ledger, first, None, Pause::Free);
        w.height = last.height;
        (staged, codes)
    };
    run(&mut w, "ladder-give", None, None);
    let slot = w.height + 1;
    let (tl, _) = run(&mut w, "ladder-timelock", Some(slot), None);
    let lock = fact(&tl, "lock", "ladder-timelock");
    let (_, codes) = run(&mut w, "ladder-revoke", None, Some(&lock));
    assert_eq!(
        codes,
        [
            "time_lock_not_unlocked",
            "insufficient_balance",
            "insufficient_balance",
            "insufficient_balance",
            "not_authority_holder",
            "not_authority_holder"
        ]
    );
}

#[test]
fn ladder_create_makes_the_first_asset_and_a_tag_names_its_facts() {
    let fix = fixture();
    let cast = Cast::new(SEED).expect("a cast");
    let mut ledger = fix.ledger.clone();
    let setup = assets::stage("asset-setup", &ctx(fix, &cast, fix.activation, 0)).expect("setup");
    let (codes, last) = judge(
        &fix.dev,
        &setup,
        &mut ledger,
        before(fix.activation),
        None,
        Pause::Free,
    );
    assert!(codes.is_empty());
    let mut w = World {
        ledger,
        cast,
        height: last.height,
    };
    let (token, _) = assets::asset_ids(&fix.dev, &w.cast).expect("ids");
    let creator = w.cast.payers[0].address;
    let mut p = params(fix, &w, "ladder-create", None);
    p.tag = Some("t".to_owned());
    let made = ladder::stage("ladder-create", &ctx(fix, &w.cast, w.height, 0), &p).expect("create");
    assert_eq!(
        fact(&made, "asset", "ladder-token-t"),
        hex::encode(token.as_bytes()),
        "the asset is the first one of the cast, and the tag is in the label"
    );
    let (codes, _) = judge(
        &fix.dev,
        &made,
        &mut w.ledger,
        before(w.height),
        None,
        Pause::Free,
    );
    assert!(codes.is_empty());
    assert_eq!(held(&w, &creator, token), assets::FIRST_SUPPLY);
    // Made again, the creator is past the nonce of the first creation: refused up front.
    let again = params(fix, &w, "ladder-create", None);
    let refused = ladder::stage("ladder-create", &ctx(fix, &w.cast, w.height, 0), &again)
        .err()
        .expect("refused");
    assert!(
        refused.to_string().contains("first asset is made at nonce"),
        "{refused}"
    );
    // Without a tag the labels are the ladder's own.
    let plain = params(fix, &w, "ladder-give", None);
    let give = ladder::stage("ladder-give", &ctx(fix, &w.cast, w.height, 0), &plain).expect("give");
    assert_eq!(
        fact(&give, "asset", "ladder-token"),
        hex::encode(token.as_bytes())
    );
}
