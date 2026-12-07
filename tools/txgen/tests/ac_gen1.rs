//! The stages of the first-generation rehearsal (`txgen-gen1`) against the node's rules: the Team
//! account votes with 20 entries, its 16 drafts of the schedule (the real schedule of
//! `heartwood genesis team-lock build`) are admitted as ordinary transactions signed by two of its
//! three members, and the flagship-shaped asset goes through its whole sequence under a neutral name.
//! Every transaction is judged by the full rules of the state and transactions crates with its
//! signatures verified. The accounts here are derived wallets converted to 2-of-3 on the ledger, as
//! the distribution genesis converts its pools. Nothing is posted anywhere.

use std::fs;
use std::path::PathBuf;
use std::sync::OnceLock;

use heartwood_cli::genesis::team_lock::{self, Inputs, Profile};
use heartwood_crypto::transactions::MemberKey;
use heartwood_primitives::{Address, Amount, AssetId, hex};
use heartwood_state::Ledger;
use heartwood_state::finality::stall::Pause;
use heartwood_txgen::assets::{Fact, Staged};
use heartwood_txgen::edge::{Edge, Phase};
use heartwood_txgen::gen1::{self, Account, Ctx, Flagship, Tranche};
use heartwood_txgen::keys::{Wallet, derived_seed};
use heartwood_txgen::make::{Fee, Maker, built};
use heartwood_txgen::plan::{ONE_ROOT, Planned, Stage};

mod ac_common;
use ac_common::{Block, FEES, Fixture, balance, judge, make, nonce};

const SEED: &str = "ac-gen1";

fn fixture() -> &'static Fixture {
    static FIXTURE: OnceLock<Fixture> = OnceLock::new();
    FIXTURE.get_or_init(|| {
        make(
            "txgen-ac-gen1",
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
    team: Account,
    funder: Account,
    height: u32,
    /// The Team account's balance after its conversion (the conversion pays its fee).
    team_start: u128,
}

/// A transfer of ROOT made by hand from `sender` (a plain account): the setup the distribution
/// genesis does before the first block, when it pays the pools.
fn pay(fix: &Fixture, height: u32, sender: &Wallet, nonce: u64, to: &[(Address, u128)]) -> Planned {
    let maker = Maker::new(&fix.dev.scope, fix.dev.params(height), height);
    let secret = [MemberKey {
        member: 0,
        secret: &sender.secret,
    }];
    let outputs: Vec<(Address, Amount)> = to.iter().map(|(a, n)| (*a, Amount::new(*n))).collect();
    let tx = maker
        .make(sender.address, nonce, &secret, Fee::Floor, &|b| {
            built(b.builder.transfer(&outputs))
        })
        .expect("a transaction");
    Planned {
        sender: sender.address,
        nonce,
        tx,
        expect: None,
        moved: None,
    }
}

fn staged_of(name: &'static str, items: Vec<Planned>) -> Staged {
    Staged {
        edge: Edge {
            name,
            assumes: Vec::new(),
            phases: vec![Phase::Confirmed(Stage { name, items })],
        },
        facts: Vec::new(),
    }
}

fn world() -> World {
    let fix = fixture();
    let mut ledger = fix.ledger.clone();
    let mut height = fix.activation;
    let team = Account::derived(SEED, "pool-team");
    let funder = Account::derived(SEED, "pool-reserve");
    let source = &fix.dev.accounts[0];
    let start = nonce(&ledger, &source.address);
    let pay = pay(
        fix,
        height + 1,
        source,
        start + 1,
        &[
            (team.account.address, 20_000_000 * ONE_ROOT),
            (funder.account.address, 3_000_000 * ONE_ROOT),
        ],
    );
    let (codes, last) = judge(
        &fix.dev,
        &staged_of("setup-pay", vec![pay]),
        &mut ledger,
        before(height),
        None,
        Pause::Free,
    );
    assert!(codes.is_empty());
    height = last.height;
    // Each pool is converted to 2-of-3, by its own key, as the distribution genesis does.
    for pool in [&team, &funder] {
        let publics = pool.publics().expect("members");
        let maker = Maker::new(&fix.dev.scope, fix.dev.params(height + 1), height + 1);
        let secret = [MemberKey {
            member: 0,
            secret: &pool.account.secret,
        }];
        let tx = maker
            .make(pool.account.address, 1, &secret, Fee::Floor, &|b| {
                built(b.builder.multisig_register(2, &publics))
            })
            .expect("a conversion");
        let item = Planned {
            sender: pool.account.address,
            nonce: 1,
            tx,
            expect: None,
            moved: None,
        };
        let (codes, last) = judge(
            &fix.dev,
            &staged_of("setup-convert", vec![item]),
            &mut ledger,
            before(height),
            None,
            Pause::Free,
        );
        assert!(codes.is_empty());
        height = last.height;
    }
    let team_start = balance(&ledger, &team.account.address, AssetId::ROOT);
    World {
        ledger,
        team,
        funder,
        height,
        team_start,
    }
}

fn draft_schedule() -> Vec<Tranche> {
    let inputs = Inputs {
        epoch: "2026-12-01T00:00:00Z".to_owned(),
        genesis_date: "2026-12-01T00:00:00Z".to_owned(),
        block_time: 8,
    };
    let schedule = team_lock::build(&inputs, &Profile::DRAFT).expect("the draft schedule");
    gen1::read_schedule(&schedule.to_json()).expect("the schedule file reads back")
}

fn nonces_of(w: &World, name: &str) -> Vec<(Address, u64)> {
    gen1::actors(name, &w.team, &w.funder, SEED)
        .expect("actors")
        .into_iter()
        .map(|a| (a, nonce(&w.ledger, &a)))
        .collect()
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

fn built_stage(w: &World, name: &str, schedule: &[Tranche], nonces: &[(Address, u64)]) -> Staged {
    let fix = fixture();
    let validators = fix.dev.validators.clone();
    let ctx = Ctx {
        dev: &fix.dev,
        seed: SEED,
        tip: w.height,
        activation: None,
        team: &w.team,
        funder: &w.funder,
        validators: &validators,
        nonces,
        slot: Some(w.height + 1),
        expiry: None,
        schedule,
    };
    gen1::stage(name, &ctx).unwrap_or_else(|e| panic!("{name}: {e}"))
}

#[test]
fn the_team_votes_locks_its_schedule_and_the_flagship_goes_through_its_sequence() {
    let fix = fixture();
    let mut w = world();
    let schedule = draft_schedule();
    assert_eq!(schedule.len(), 16);
    let team = w.team.account.address;

    // The vote of 20 entries, signed by two of the three members.
    let nonces = nonces_of(&w, "gen1-team-vote");
    let vote = built_stage(&w, "gen1-team-vote", &schedule, &nonces);
    let (codes, last) = judge(
        &fix.dev,
        &vote,
        &mut w.ledger,
        before(w.height),
        None,
        Pause::Free,
    );
    assert!(codes.is_empty());
    w.height = last.height;
    assert_eq!(fact(&vote, "votes", "gen1-team"), "20");

    // The 16 drafts: one transaction each, 16 open entries of the tranche amount.
    let before_lock = balance(&w.ledger, &team, AssetId::ROOT);
    let nonces = nonces_of(&w, "gen1-team-lock");
    let lock = built_stage(&w, "gen1-team-lock", &schedule, &nonces);
    assert_eq!(lock.edge.phases[0].stage().items.len(), 16);
    assert!(
        lock.edge.phases[0]
            .stage()
            .items
            .iter()
            .all(|i| i.tx.signature_count() == 2),
        "each draft is signed by two members"
    );
    let (codes, last) = judge(
        &fix.dev,
        &lock,
        &mut w.ledger,
        before(w.height),
        None,
        Pause::Free,
    );
    assert!(codes.is_empty());
    w.height = last.height;
    let locked: u128 = schedule.iter().map(|t| t.amount).sum();
    assert_eq!(locked, 18_000_000 * ONE_ROOT);
    // The entries pay themselves back to the Team account: what leaves its balance is the lock.
    let after_lock = balance(&w.ledger, &team, AssetId::ROOT);
    assert_eq!(before_lock - after_lock - locked, fees_of(&lock));
    assert_eq!(
        after_lock,
        w.team_start - locked - fees_of(&vote) - fees_of(&lock)
    );

    // The flagship: every phase admitted, the exit of ROOT refused.
    let nonces = nonces_of(&w, "gen1-flagship");
    let flagship = built_stage(&w, "gen1-flagship", &schedule, &nonces);
    let (codes, last) = judge(
        &fix.dev,
        &flagship,
        &mut w.ledger,
        before(w.height),
        None,
        Pause::Free,
    );
    assert_eq!(codes, ["root_cannot_exit"]);
    w.height = last.height;
    let asset = AssetId::from_bytes(
        hex::decode_array::<32>(&fact(&flagship, "asset", "gen1-flagship")).expect("an id"),
    );
    let cast = Flagship::new(SEED);
    let issuer = cast.issuer.account.address;
    let spent = u128::try_from(gen1::LIST_ENTRIES).unwrap() * gen1::LIST_AMOUNT
        + 3 * gen1::VEST_AMOUNT
        + u128::try_from(gen1::SPREAD_RECIPIENTS).unwrap() * gen1::SPREAD_AMOUNT
        + heartwood_txgen::locks::HTLC_AMOUNT
        + gen1::EXIT_UNITS;
    assert_eq!(balance(&w.ledger, &issuer, asset), gen1::SUPPLY - spent);
    // The authority went to the second account, which holds no asset itself.
    assert_eq!(balance(&w.ledger, &cast.heir.account.address, asset), 0);
    // The funder paid the two accounts and nothing else; the Team account paid only its own fees.
    assert_eq!(
        balance(&w.ledger, &w.team.account.address, AssetId::ROOT),
        after_lock
    );
    let fact_asset = fact(&flagship, "asset", "gen1-flagship");
    assert_eq!(fact_asset, hex::encode(asset.as_bytes()));
}

fn fees_of(staged: &Staged) -> u128 {
    staged
        .edge
        .phases
        .iter()
        .flat_map(|p| p.stage().items.iter())
        .map(|i| i.tx.unsigned().fee)
        .sum()
}

#[test]
fn a_stage_is_a_function_of_the_seed_and_the_nonces_it_is_given() {
    let w = world();
    let schedule = draft_schedule();
    let bytes = |name: &str| -> Vec<Vec<u8>> {
        let nonces = nonces_of(&w, name);
        built_stage(&w, name, &schedule, &nonces)
            .edge
            .phases
            .iter()
            .flat_map(|p| p.stage().items.iter().map(|i| i.tx.bytes().to_vec()))
            .collect()
    };
    for name in gen1::STAGES {
        assert_eq!(bytes(name), bytes(name), "{name}");
    }
    assert_ne!(bytes("gen1-team-vote"), bytes("gen1-team-lock"));
}

#[test]
fn a_missing_nonce_a_missing_schedule_and_another_stage_are_refused() {
    let w = world();
    let fix = fixture();
    let validators = fix.dev.validators.clone();
    let make_ctx = |nonces: &'static [(Address, u64)], schedule: &'static [Tranche]| Ctx {
        dev: &fix.dev,
        seed: SEED,
        tip: w.height,
        activation: None,
        team: &w.team,
        funder: &w.funder,
        validators: &validators,
        nonces,
        slot: None,
        expiry: None,
        schedule,
    };
    let missing = gen1::stage("gen1-team-vote", &make_ctx(&[], &[]))
        .err()
        .expect("refused");
    assert!(
        missing.to_string().contains("no nonce was read"),
        "{missing}"
    );
    let nonces = nonces_of(&w, "gen1-team-lock");
    let leaked: &'static [(Address, u64)] = Box::leak(nonces.into_boxed_slice());
    let no_schedule = gen1::stage("gen1-team-lock", &make_ctx(leaked, &[]))
        .err()
        .expect("refused");
    assert!(
        no_schedule.to_string().contains("needs a schedule"),
        "{no_schedule}"
    );
    let other = gen1::stage("gen1-nothing", &make_ctx(leaked, &[]))
        .err()
        .expect("refused");
    assert!(other.to_string().contains("not a gen1 stage"), "{other}");
}

#[test]
fn the_schedule_file_is_read_strictly() {
    let good = draft_schedule();
    assert_eq!(good[0].index, 1);
    assert_eq!(good[15].index, 16);
    assert!(good.windows(2).all(|p| p[0].unlock_slot < p[1].unlock_slot));
    assert!(gen1::read_schedule("{}").is_err());
    assert!(gen1::read_schedule("{\"format\":\"heartwood-team-lock/1\",\"tranches\":[]}").is_err());
    assert!(gen1::read_schedule("{\"format\":\"other\",\"tranches\":[]}").is_err());
    assert!(gen1::read_schedule("not json").is_err());
}

#[test]
fn the_validators_of_the_distribution_genesis_are_named_as_its_builder_names_them() {
    let names = gen1::validator_names();
    assert_eq!(names.len(), 53);
    assert_eq!(names[0], "validatoraa");
    assert_eq!(names[26], "validatorba");
    assert_eq!(names[52], "validatorca");
}

#[test]
fn a_chain_without_wallets_and_the_key_files_of_a_ceremony_load() {
    let fix = fixture();
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("txgen-ac-gen1");
    // The chain of the fixture read as a distribution chain reads: no wallets.json is looked at.
    let chain = gen1::load_chain(&dir).expect("the chain loads");
    assert_eq!(chain.scope.chain.chain_id, fix.dev.scope.chain.chain_id);
    assert_eq!(
        chain.scope.chain.genesis_hash,
        fix.dev.scope.chain.genesis_hash
    );
    assert_eq!(chain.name, fix.dev.name);
    assert!(chain.accounts.is_empty());
    assert_eq!(chain.validators.len(), 53);
    assert_eq!(
        chain.params(fix.activation).seedbed_features().assets,
        fix.dev.params(fix.activation).seedbed_features().assets
    );
    assert!(gen1::load_chain(&dir.join("nowhere")).is_err());
    // The key files of a ceremony: `<label with / as _>.seed`, 64 hexadecimal digits and a newline.
    let keys = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("txgen-ac-gen1-keys");
    let _ = fs::remove_dir_all(&keys);
    fs::create_dir_all(&keys).expect("a directory");
    let mut expected = Vec::new();
    for (label, index) in [
        ("pool/team/account", 0_u32),
        ("pool/team/member/0", 1),
        ("pool/team/member/1", 2),
        ("pool/team/member/2", 3),
    ] {
        let seed = derived_seed("keys", "ceremony", index);
        fs::write(
            gen1::seed_file(&keys, label),
            format!("{}\n", hex::encode(&*seed)),
        )
        .expect("a file");
        expected.push(Wallet::from_seed(label, *seed).address);
    }
    assert!(keys.join("pool_team_member_2.seed").exists());
    let team = gen1::pool_account(&keys, "team").expect("the pool's account");
    assert_eq!(team.account.address, expected[0]);
    let members: Vec<Address> = team.members.iter().map(|m| m.address).collect();
    assert_eq!(members, expected[1..]);
    // A pool whose files are not there, and a file that is not a seed, are refused.
    assert!(gen1::pool_account(&keys, "reserve").is_err());
    fs::write(keys.join("pool_reserve_account.seed"), "nonsense\n").expect("a file");
    assert!(gen1::pool_account(&keys, "reserve").is_err());
}
