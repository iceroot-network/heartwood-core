//! The stage of the first-generation rehearsal (`txgen-gen1`) against the node's rules: the
//! flagship-shaped asset goes through its whole sequence under a neutral name, paid by a pool account
//! with the signatures of two of its three members. Every transaction is judged by the full rules of
//! the state and transactions crates with its signatures verified. The accounts here are derived
//! wallets converted to 2-of-3 on the ledger, as the distribution genesis converts its pools. Nothing
//! is posted anywhere.

use std::fs;
use std::path::PathBuf;
use std::sync::OnceLock;

use heartwood_crypto::transactions::MemberKey;
use heartwood_primitives::{Address, Amount, AssetId, hex};
use heartwood_state::Ledger;
use heartwood_state::finality::stall::Pause;
use heartwood_txgen::assets::{Fact, Staged};
use heartwood_txgen::edge::{Edge, Phase};
use heartwood_txgen::gen1::{self, Account, Ctx, Flagship};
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
    funder: Account,
    height: u32,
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
    let funder = Account::derived(SEED, "pool-reserve");
    let source = &fix.dev.accounts[0];
    let start = nonce(&ledger, &source.address);
    let pay = pay(
        fix,
        height + 1,
        source,
        start + 1,
        &[(funder.account.address, 3_000_000 * ONE_ROOT)],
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
    // The pool is converted to 2-of-3, by its own key, as the distribution genesis does.
    let publics = funder.publics().expect("members");
    let maker = Maker::new(&fix.dev.scope, fix.dev.params(height + 1), height + 1);
    let secret = [MemberKey {
        member: 0,
        secret: &funder.account.secret,
    }];
    let tx = maker
        .make(funder.account.address, 1, &secret, Fee::Floor, &|b| {
            built(b.builder.multisig_register(2, &publics))
        })
        .expect("a conversion");
    let item = Planned {
        sender: funder.account.address,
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
    World {
        ledger,
        funder,
        height,
    }
}

fn nonces_of(w: &World, name: &str) -> Vec<(Address, u64)> {
    gen1::actors(name, &w.funder, SEED)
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

fn stage(w: &World, name: &str, nonces: &[(Address, u64)]) -> heartwood_txgen::Result<Staged> {
    let ctx = Ctx {
        dev: &fixture().dev,
        seed: SEED,
        tip: w.height,
        activation: None,
        funder: &w.funder,
        nonces,
        slot: Some(w.height + 1),
        expiry: None,
    };
    gen1::stage(name, &ctx)
}

fn built_stage(w: &World, name: &str, nonces: &[(Address, u64)]) -> Staged {
    stage(w, name, nonces).unwrap_or_else(|e| panic!("{name}: {e}"))
}

fn fees_of(phase: &Phase) -> u128 {
    phase
        .stage()
        .items
        .iter()
        .map(|i| i.tx.unsigned().fee)
        .sum()
}

#[test]
fn the_flagship_goes_through_its_sequence() {
    let fix = fixture();
    let mut w = world();
    let pool = w.funder.account.address;
    let pool_start = balance(&w.ledger, &pool, AssetId::ROOT);

    // Every phase is admitted, the exit of ROOT is refused.
    let nonces = nonces_of(&w, "gen1-flagship");
    let flagship = built_stage(&w, "gen1-flagship", &nonces);
    let fund = &flagship.edge.phases[0];
    assert_eq!(fund.stage().name, "gen1-flagship-fund");
    assert!(
        fund.stage()
            .items
            .iter()
            .all(|i| i.tx.signature_count() == 2),
        "the pool's payment is signed by two members"
    );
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
    // The pool paid the two accounts and the fee of that payment, and nothing else.
    assert_eq!(
        pool_start - balance(&w.ledger, &pool, AssetId::ROOT),
        2 * u128::from(gen1::FLAGSHIP_ROOT) * ONE_ROOT + fees_of(fund)
    );
    let fact_asset = fact(&flagship, "asset", "gen1-flagship");
    assert_eq!(fact_asset, hex::encode(asset.as_bytes()));
}

#[test]
fn a_stage_is_a_function_of_the_seed_and_the_nonces_it_is_given() {
    let w = world();
    let bytes = |name: &str, nonces: &[(Address, u64)]| -> Vec<Vec<u8>> {
        built_stage(&w, name, nonces)
            .edge
            .phases
            .iter()
            .flat_map(|p| p.stage().items.iter().map(|i| i.tx.bytes().to_vec()))
            .collect()
    };
    for name in gen1::STAGES {
        let nonces = nonces_of(&w, name);
        let later: Vec<(Address, u64)> = nonces.iter().map(|(a, n)| (*a, n + 1)).collect();
        assert_eq!(bytes(name, &nonces), bytes(name, &nonces), "{name}");
        assert_ne!(bytes(name, &nonces), bytes(name, &later), "{name}");
    }
}

#[test]
fn a_missing_nonce_and_another_stage_are_refused() {
    let w = world();
    let refused = |name: &str, nonces: &[(Address, u64)]| {
        stage(&w, name, nonces).err().expect("refused").to_string()
    };
    let missing = refused("gen1-flagship", &[]);
    assert!(missing.contains("no nonce was read"), "{missing}");
    let other = refused("gen1-nothing", &nonces_of(&w, "gen1-flagship"));
    assert!(other.contains("not a gen1 stage"), "{other}");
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
        ("pool/developer/account", 0_u32),
        ("pool/developer/member/0", 1),
        ("pool/developer/member/1", 2),
        ("pool/developer/member/2", 3),
    ] {
        let seed = derived_seed("keys", "ceremony", index);
        fs::write(
            gen1::seed_file(&keys, label),
            format!("{}\n", hex::encode(&*seed)),
        )
        .expect("a file");
        expected.push(Wallet::from_seed(label, *seed).address);
    }
    assert!(keys.join("pool_developer_member_2.seed").exists());
    let developer = gen1::pool_account(&keys, "developer").expect("the pool's account");
    assert_eq!(developer.account.address, expected[0]);
    let members: Vec<Address> = developer.members.iter().map(|m| m.address).collect();
    assert_eq!(members, expected[1..]);
    // A pool whose files are not there, and a file that is not a seed, are refused.
    assert!(gen1::pool_account(&keys, "reserve").is_err());
    fs::write(keys.join("pool_reserve_account.seed"), "nonsense\n").expect("a file");
    assert!(gen1::pool_account(&keys, "reserve").is_err());
}
