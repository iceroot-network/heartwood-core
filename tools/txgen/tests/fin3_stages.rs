//! The stages of the finality drills against the node's rules: the seatless validators (keys,
//! registration and vote) and the stages that post the kinds of the pause list. A devnet is made by
//! the command line crate's generator, each stage is planned from it and every transaction is judged by the full
//! rules of the state and transactions crates (every signature verified) on the ledger of the
//! genesis block. Nothing is posted anywhere and no node runs. Every transaction is built by the
//! production builders and signed once by its own key; none holds an altered byte.

use std::collections::BTreeMap;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::OnceLock;

use heartwood_cli::config_forger;
use heartwood_cli::network::generate;
use heartwood_cli::{GenerateOptions, Profile};
use heartwood_crypto::blocks::decode_genesis_block;
use heartwood_crypto::transactions::types::{Operation, ResignKind};
use heartwood_crypto::transactions::{Transaction, TxRules};
use heartwood_kernel::SystemClock;
use heartwood_primitives::mldsa::{AfterAccept, CrossCheckPolicy, Sampling, selftest};
use heartwood_primitives::signing::SigningScope;
use heartwood_primitives::{Address, AssetId, ChainIdentity, Hrp, Name, SigningContext, hex};
use heartwood_state::accounts::VoteWeightRules;
use heartwood_state::dpos::snapshot::take_snapshot;
use heartwood_state::finality::stall::{Pause, PauseKind, pause_kind};
use heartwood_state::machine::{BlockInput, State};
use heartwood_state::validators::ValidatorStatus;
use heartwood_state::{ApplyContext, BlockScope, Ledger, TransactionHandlers};
use heartwood_transactions::Handlers;
use heartwood_transactions::pool_query::{
    OnlineValidators, PoolQuery, check_pool_entry, judge_unsigned, verify_signatures,
};
use heartwood_txgen::devnet::{Devnet, GENESIS_VALIDATOR_NONCE, is_devnet_name};
use heartwood_txgen::edge::{Edge, Phase};
use heartwood_txgen::pause;
use heartwood_txgen::plan::{Cast, FUND_ROOT, ONE_ROOT};
use heartwood_txgen::seatless::{self, SEATLESS, Seatless};
use serde_json::Value;

const POLICY: CrossCheckPolicy = CrossCheckPolicy {
    transactions: Sampling { every: 1 },
    consensus_objects: AfterAccept,
};

const TIP: u32 = 1;
const SEED: &str = "fin3-stages";

/// The devnet, and the ledger of its genesis block.
struct Fixture {
    dev: Devnet,
    ledger: Ledger,
    dir: PathBuf,
}

fn fixture() -> &'static Fixture {
    static FIXTURE: OnceLock<Fixture> = OnceLock::new();
    FIXTURE.get_or_init(|| {
        selftest::run().expect("the verifier's self-test");
        let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join("txgen-fin3-stages");
        let _ = std::fs::remove_dir_all(&dir);
        let genesis = dir.join("genesis");
        let options = GenerateOptions {
            network: "devnet".into(),
            seed: "unused".into(),
            epoch: Some("2026-01-01T00:00:00Z".into()),
            profile: Profile::Devnet,
            hrp: None,
            ceremony_nonce: Some("5a".repeat(32)),
            token: None,
            symbol: None,
            explorer: None,
            out: genesis.clone(),
            chain_only: true,
            force: false,
            donation_validators: None,
            rounds_by_slot: false,
            fields_from: false,
            milestone_entries: Vec::new(),
        };
        generate(&options, &SystemClock).expect("the chain is generated");
        let dev = Devnet::load(&dir).expect("the generator reads the devnet");
        let ledger = genesis_ledger(&genesis, &dev);
        Fixture { dev, ledger, dir }
    })
}

/// The ledger after the genesis block of `genesis/crypto/genesisBlock.json`, applied by the rules.
fn genesis_ledger(genesis: &Path, dev: &Devnet) -> Ledger {
    let text = std::fs::read_to_string(genesis.join("crypto/genesisBlock.json")).expect("the file");
    let file: Value = serde_json::from_str(&text).expect("JSON");
    let bytes = hex::decode(file["block"].as_str().expect("the block")).expect("hex");
    let ceremony =
        hex::decode_array::<32>(file["ceremonyId"].as_str().expect("the id")).expect("hex");
    let block = decode_genesis_block(&bytes, |version, _| version == 1).expect("decodes");
    let rules = TxRules::default().for_genesis();
    let transactions: Vec<Transaction<Operation>> = block
        .transactions
        .iter()
        .map(|raw| Transaction::decode(raw, &rules).expect("a transaction"))
        .collect();
    let scope = SigningScope {
        chain: ChainIdentity {
            chain_id: dev.scope.chain.chain_id,
            genesis_hash: [0; 32],
            hrp: Hrp::Tice,
        },
        context: SigningContext::Ceremony(ceremony),
    };
    let ctx = ApplyContext {
        height: 1,
        params: dev.params(1),
        scope: &scope,
        policy: &POLICY,
        slot: 0,
        finalized_height: None,
    };
    let input = BlockInput {
        header: &block.header,
        id: block.id,
        transactions: &transactions,
    };
    let state = State::from_genesis(&Handlers, &ctx, &input).expect("the genesis applies");
    state.ledger().clone()
}

fn context<'a>(dev: &'a Devnet, height: u32) -> ApplyContext<'a> {
    ApplyContext {
        height,
        params: dev.params(height),
        scope: &dev.scope,
        policy: &POLICY,
        slot: 0,
        finalized_height: None,
    }
}

/// The pool's view when every validator is online and nothing is pending.
struct Quiet;

impl PoolQuery for Quiet {
    fn has_pending_from(&self, _: &[u8; 32]) -> bool {
        false
    }
    fn has_pending_claim_for(&self, _: &[u8; 32]) -> bool {
        false
    }
}

impl OnlineValidators for Quiet {
    fn is_online(&self, _: &[u8; 32]) -> bool {
        true
    }
}

/// What running an edge stage against the rules found.
struct Outcome {
    ledger: Ledger,
    height: u32,
    /// The refusal codes of the refused phases, in order.
    refusals: Vec<&'static str>,
    /// The operations of every transaction, in order.
    operations: Vec<&'static str>,
}

/// Judge every phase of `edge` on `ledger` at `height`: the confirmed ones are applied (every
/// signature verified) one block per transaction; the refused ones leave the ledger as it is, are
/// refused with the code they expect, and have their signatures verified on that ledger.
fn judge(fix: &Fixture, edge: &Edge, mut ledger: Ledger, mut height: u32) -> Outcome {
    let mut refusals = Vec::new();
    let mut operations = Vec::new();
    for phase in &edge.phases {
        for item in &phase.stage().items {
            operations.push(item.operation());
            height += 1;
            let ctx = context(&fix.dev, height);
            let pool = judge_unsigned(&ctx, &ledger, &item.tx);
            assert_eq!(
                pool.as_ref().err().and_then(|e| e.code()),
                item.expect,
                "{}: the pool's judgement: {pool:?}",
                item.operation()
            );
            assert_eq!(
                check_pool_entry(&ledger, &item.tx, &Quiet, &Quiet),
                Ok(()),
                "{}",
                item.operation()
            );
            match phase {
                Phase::Confirmed(stage) => {
                    assert_eq!(item.expect, None, "{}", stage.name);
                    let result = Handlers.apply(
                        &ctx,
                        &mut ledger,
                        &item.tx,
                        &mut BlockScope::plain(Pause::Free),
                    );
                    assert!(
                        result.is_ok(),
                        "{}: {} by nonce {} was refused: {result:?}",
                        stage.name,
                        item.operation(),
                        item.nonce
                    );
                }
                Phase::Refused(stage) => {
                    let expected = item.expect.expect("a refused item names its refusal");
                    let mut scratch = ledger.clone();
                    let result = Handlers.apply(
                        &ctx,
                        &mut scratch,
                        &item.tx,
                        &mut BlockScope::plain(Pause::Free),
                    );
                    let got = result.as_ref().err().and_then(|e| e.code());
                    assert_eq!(
                        got,
                        Some(expected),
                        "{}: {}: {result:?}",
                        stage.name,
                        item.operation()
                    );
                    verify_signatures(&ctx, &ledger, &item.tx).unwrap_or_else(|failure| {
                        panic!(
                            "{}: {} has a bad signature: {failure:?}",
                            stage.name,
                            item.operation()
                        )
                    });
                    refusals.push(expected);
                }
                Phase::Pending(_) | Phase::Await(..) => {
                    unreachable!("a pool phase in a stage of this test")
                }
            }
        }
    }
    Outcome {
        ledger,
        height,
        refusals,
        operations,
    }
}

fn balance(ledger: &Ledger, address: &Address) -> u128 {
    ledger
        .accounts()
        .get(address)
        .map_or(0, |account| account.balance(AssetId::ROOT).units())
}

/// A copy of the generated key file as node 5's, in a directory of its own.
fn node_five(tag: &str) -> (PathBuf, PathBuf) {
    let fix = fixture();
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("txgen-fin3-{tag}"));
    let _ = std::fs::remove_dir_all(&dir);
    let config = dir.join("node5").join("config");
    std::fs::create_dir_all(&config).expect("the node's directory");
    let file = config.join("validators.json");
    std::fs::copy(fix.dir.join("genesis/validators.json"), &file).expect("the key file");
    (dir, config)
}

#[test]
fn the_seatless_keys_are_appended_to_the_named_node() {
    let fix = fixture();
    let seatless = Seatless::new(SEED).expect("the seatless validators");
    let (dir, config) = node_five("keys");
    let file = seatless::keys_path(&dir, 5);
    assert_eq!(file, config.join("validators.json"));
    let before = config_forger::load(&config).expect("the generated file loads");
    assert_eq!(before.len(), fix.dev.validators.len());

    let added = seatless::append_keys(&file, &seatless, &fix.dev).expect("appended");
    assert_eq!(added, SEATLESS);
    let after = config_forger::load(&config).expect("the file still loads, private, one format");
    assert_eq!(after.len(), before.len() + SEATLESS);
    for (held, validator) in after[before.len()..].iter().zip(&seatless.validators) {
        assert_eq!(held.address, validator.account.address);
        assert_eq!(held.enacted.id, validator.consensus.public.key_id());
        assert!(held.pending.is_none());
    }
    // The genesis validators' entries are as they were.
    for (was, now) in before.iter().zip(&after) {
        assert_eq!((was.address, was.enacted.id), (now.address, now.enacted.id));
    }
    let mode = std::fs::metadata(&file)
        .expect("metadata")
        .permissions()
        .mode();
    assert_eq!(mode & 0o777, 0o600);

    // A second call changes nothing.
    let bytes = std::fs::read(&file).expect("the file");
    assert_eq!(seatless::append_keys(&file, &seatless, &fix.dev), Ok(0));
    assert_eq!(std::fs::read(&file).expect("the file"), bytes);
    assert!(!file.with_extension("json.new").exists());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn the_seatless_keys_are_refused_where_there_is_no_key_file() {
    let fix = fixture();
    let seatless = Seatless::new(SEED).expect("the seatless validators");
    let missing = Path::new(env!("CARGO_TARGET_TMPDIR")).join("txgen-fin3-nothing/validators.json");
    let error = seatless::append_keys(&missing, &seatless, &fix.dev).expect_err("no file");
    assert!(error.0.contains("the key file"), "{error}");
}

#[test]
fn the_command_appends_the_keys_and_prints_the_validators_without_a_seed() {
    let fix = fixture();
    let (dir, config) = node_five("command");
    // The command reads the devnet's genesis from its directory.
    std::fs::create_dir_all(dir.join("genesis/crypto")).expect("the genesis directory");
    for name in [
        "crypto/network.json",
        "crypto/milestones.json",
        "wallets.json",
    ] {
        std::fs::copy(
            fix.dir.join("genesis").join(name),
            dir.join("genesis").join(name),
        )
        .expect("a genesis file");
    }
    let run = Command::new(env!("CARGO_BIN_EXE_heartwood-txgen"))
        .arg("--dir")
        .arg(&dir)
        .args([
            "--offline",
            "--tip",
            "1",
            "--seed",
            SEED,
            "seatless-keys",
            "--to-node",
            "5",
        ])
        .output()
        .expect("the command runs");
    let out = String::from_utf8_lossy(&run.stdout).into_owned();
    assert!(
        run.status.success(),
        "{out} {}",
        String::from_utf8_lossy(&run.stderr)
    );
    assert!(out.starts_with("seatless-keys\tnode 5\t2 added\t"), "{out}");
    let seatless = Seatless::new(SEED).expect("the seatless validators");
    for validator in &seatless.validators {
        assert!(out.contains(&validator.name), "{out}");
    }
    // No seed is printed.
    let text = std::fs::read_to_string(config.join("validators.json")).expect("the file");
    let document: Value = serde_json::from_str(&text).expect("JSON");
    let entries = document["validators"].as_array().expect("validators");
    for entry in &entries[entries.len() - SEATLESS..] {
        let seed = entry["consensus"]["seed"].as_str().expect("a seed");
        assert!(!out.contains(seed), "the output holds a seed");
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// The seatless registration applied to the genesis ledger.
fn registered(fix: &Fixture, seatless: &Seatless) -> Outcome {
    let edge = seatless::register(&fix.dev, seatless, TIP, 0).expect("planned");
    judge(fix, &edge, fix.ledger.clone(), TIP)
}

#[test]
fn the_seatless_registration_registers_two_validators() {
    let fix = fixture();
    let seatless = Seatless::new(SEED).expect("the seatless validators");
    let outcome = registered(fix, &seatless);
    assert_eq!(
        outcome.operations,
        ["TRANSFER", "VALIDATOR_REGISTER", "VALIDATOR_REGISTER"]
    );
    assert!(outcome.refusals.is_empty());
    for validator in &seatless.validators {
        let record = outcome
            .ledger
            .validators()
            .get(&validator.account.address)
            .expect("the validator is registered");
        assert_eq!(record.status, ValidatorStatus::Active);
        // The registration's fee (250 ROOT, `operations.md`) and the floor of its witnesses are paid.
        let held = balance(&outcome.ledger, &validator.account.address);
        assert!(
            held < FUND_ROOT - 250 * ONE_ROOT && held > FUND_ROOT - 251 * ONE_ROOT,
            "{held}"
        );
        let name = outcome
            .ledger
            .account(&validator.account.address)
            .and_then(|a| a.name().map(|n| n.as_str().to_owned()));
        assert_eq!(name.as_deref(), Some(validator.name.as_str()));
    }
}

/// The validators by rank at the snapshot of `ledger`: weight, highest first, and equal weights by
/// the account's address, lowest bytes first (`votes.md`, section 4). `accounts` pairs each
/// validator's name with its account address.
fn ranking(fix: &Fixture, ledger: &Ledger, accounts: &[(String, Address)]) -> Vec<String> {
    let rules = VoteWeightRules::from_params(fix.dev.params(TIP + 1)).expect("rules");
    let snapshot = take_snapshot(ledger, &rules).expect("a snapshot");
    let mut rows: Vec<(u128, [u8; 32], &String)> = accounts
        .iter()
        .map(|(name, address)| {
            let key = Name::new(name).expect("a name");
            let weight = snapshot.weights.get(&key).map_or(0, |w| w.units());
            (weight, *address.as_bytes(), name)
        })
        .collect();
    rows.sort_by(|a, b| b.0.cmp(&a.0).then(a.1.cmp(&b.1)));
    rows.into_iter().map(|(_, _, name)| name.clone()).collect()
}

fn weight_of(fix: &Fixture, ledger: &Ledger, name: &str) -> u128 {
    let rules = VoteWeightRules::from_params(fix.dev.params(TIP + 1)).expect("rules");
    let snapshot = take_snapshot(ledger, &rules).expect("a snapshot");
    let key = Name::new(name).expect("a name");
    snapshot.weights.get(&key).map_or(0, |w| w.units())
}

#[test]
fn the_seatless_vote_outweighs_the_lowest_seated() {
    let fix = fixture();
    let seatless = Seatless::new(SEED).expect("the seatless validators");
    let after_registration = registered(fix, &seatless);
    let mut accounts: Vec<(String, Address)> = fix
        .dev
        .validators
        .iter()
        .cloned()
        .zip(fix.dev.validator_accounts.iter().map(|w| w.address))
        .collect();
    accounts.extend(
        seatless
            .validators
            .iter()
            .map(|v| (v.name.clone(), v.account.address)),
    );
    // Before the vote nobody has weight: the genesis block carries no vote.
    let seated: Vec<String> = fix.dev.validators.clone();
    assert!(
        ranking(fix, &after_registration.ledger, &accounts)
            .iter()
            .all(|name| weight_of(fix, &after_registration.ledger, name) == 0)
    );

    // The source account has paid once (the registration's funding), so its next nonce is 1.
    let edge =
        seatless::vote(&fix.dev, &seatless, after_registration.height, 1, 0).expect("planned");
    assert_eq!(edge.name, "seatless-vote");
    let outcome = judge(
        fix,
        &edge,
        after_registration.ledger.clone(),
        after_registration.height,
    );
    assert_eq!(outcome.operations, ["TRANSFER", "VOTE"]);
    let second = &seatless.validators[1].name;
    let limits = fix.dev.params(TIP + 1).vote.expect("vote limits");
    let lowest_seated = seated
        .iter()
        .map(|name| weight_of(fix, &outcome.ledger, name))
        .min()
        .expect("seated validators");
    let second_weight = weight_of(fix, &outcome.ledger, second);
    assert!(
        second_weight > lowest_seated,
        "the second holds {second_weight}, the lowest seated {lowest_seated}"
    );
    // The share is the cap's: the voter's balance times the cap over 10,000, rounded down.
    let voter = balance(&outcome.ledger, &seatless.voter.address);
    assert_eq!(
        second_weight,
        voter * u128::from(limits.max_basis_points_per_validator) / 10_000
    );
    // The first seatless validator holds none; the second ranks among the seats.
    assert_eq!(
        weight_of(fix, &outcome.ledger, &seatless.validators[0].name),
        0
    );
    let order = ranking(fix, &outcome.ledger, &accounts);
    let place = order
        .iter()
        .position(|name| name == second)
        .expect("ranked");
    let seats = 53;
    assert!(
        place < seats,
        "the second ranks {} of {}",
        place + 1,
        order.len()
    );
    // It outranks every genesis validator the vote does not name but one of those named.
    let named = usize::from(limits.min_entries);
    assert!(
        place < named,
        "it ranks among the {named} the vote names: {}",
        place + 1
    );
    // The voter is not a validator and holds no vote before.
    assert!(
        outcome
            .ledger
            .validators()
            .get(&seatless.voter.address)
            .is_none()
    );
}

#[test]
fn the_seatless_vote_pays_the_voter_what_the_lowest_weight_needs() {
    let fix = fixture();
    let seatless = Seatless::new(SEED).expect("the seatless validators");
    let after_registration = registered(fix, &seatless);
    let lowest = 5_000_000_000_000_000_000_000_u128; // 5,000 ROOT of weight
    let edge =
        seatless::vote(&fix.dev, &seatless, after_registration.height, 1, lowest).expect("planned");
    let outcome = judge(
        fix,
        &edge,
        after_registration.ledger.clone(),
        after_registration.height,
    );
    let paid = balance(&outcome.ledger, &seatless.voter.address);
    assert!(paid > FUND_ROOT, "{paid}");
    assert!(weight_of(fix, &outcome.ledger, &seatless.validators[1].name) > lowest);
    // A weight no voter under the supply threshold can outweigh is refused up front.
    let threshold = fix.dev.genesis_supply * 500 / 10_000;
    assert!(
        seatless::vote(&fix.dev, &seatless, TIP, 0, threshold * 20).is_err(),
        "a voter over the threshold carries no weight"
    );
}

#[test]
fn the_seatless_stages_follow_their_seed() {
    let fix = fixture();
    let bytes = |edge: &Edge| -> Vec<Vec<u8>> {
        edge.phases
            .iter()
            .flat_map(|p| p.stage().items.iter().map(|i| i.tx.bytes().to_vec()))
            .collect()
    };
    let one = Seatless::new("one").expect("seatless");
    let two = Seatless::new("two").expect("seatless");
    let a = bytes(&seatless::register(&fix.dev, &one, TIP, 0).expect("planned"));
    assert_eq!(
        a,
        bytes(&seatless::register(&fix.dev, &one, TIP, 0).expect("planned"))
    );
    assert_ne!(
        a,
        bytes(&seatless::register(&fix.dev, &two, TIP, 0).expect("planned"))
    );
    let v = bytes(&seatless::vote(&fix.dev, &one, TIP, 0, 0).expect("planned"));
    assert_eq!(
        v,
        bytes(&seatless::vote(&fix.dev, &one, TIP, 0, 0).expect("planned"))
    );
    assert_ne!(
        v,
        bytes(&seatless::vote(&fix.dev, &two, TIP, 0, 0).expect("planned"))
    );
}

/// The same devnet under another network name: the stages must not be planned for it.
fn renamed(fix: &Fixture, name: &str) -> Devnet {
    let genesis = fix.dir.join("genesis");
    let read = |file: &str| std::fs::read_to_string(genesis.join(file)).expect("a genesis file");
    let mut network: Value = serde_json::from_str(&read("crypto/network.json")).expect("JSON");
    network["name"] = Value::String(name.to_owned());
    Devnet::parse(
        &network.to_string(),
        &read("crypto/milestones.json"),
        &read("wallets.json"),
    )
    .expect("the devnet")
}

/// The tool's own copy of the devnet name rule is the kernel's.
#[test]
fn the_devnet_name_rule_is_the_kernels() {
    for name in [
        "devnet",
        "devnet-",
        "devnet-x",
        "devnet-fin3",
        "devnetx",
        "Devnet",
        "testnet",
        "mainnet",
        "",
        "dev",
        "xdevnet",
        "devnet_x",
    ] {
        assert_eq!(
            is_devnet_name(name),
            heartwood_kernel::is_devnet_network(name),
            "{name:?}"
        );
    }
}

#[test]
fn the_stages_are_refused_off_a_devnet() {
    let fix = fixture();
    let seatless = Seatless::new(SEED).expect("the seatless validators");
    let cast = Cast::new(SEED).expect("a cast");
    for name in ["testnet", "mainnet", "devnetx"] {
        let other = renamed(fix, name);
        let refusals = [
            pause::prepare(&other, &cast, TIP, 0).err(),
            pause::validator_update(&other, &cast, SEED, TIP).err(),
            pause::validator_register(&other, &cast, TIP).err(),
            pause::validator_resign(&other, TIP).err(),
            pause::validator_revoke(&other, TIP).err(),
            seatless::register(&other, &seatless, TIP, 0).err(),
            seatless::vote(&other, &seatless, TIP, 0, 0).err(),
            seatless::append_keys(Path::new("/nonexistent/validators.json"), &seatless, &other)
                .err(),
        ];
        for refusal in refusals {
            let error = refusal.unwrap_or_else(|| panic!("{name}: a stage was planned"));
            assert!(error.0.contains("development network"), "{name}: {error}");
        }
    }
    // The devnet's own names are accepted.
    for name in ["devnet", "devnet-fin3"] {
        let other = renamed(fix, name);
        assert!(
            seatless::register(&other, &seatless, TIP, 0).is_ok(),
            "{name}"
        );
    }
}

/// A map of the operations a stage holds, by name, for the assertions that count them.
fn counts(operations: &[&'static str]) -> BTreeMap<&'static str, usize> {
    let mut map = BTreeMap::new();
    for name in operations {
        *map.entry(*name).or_insert(0) += 1;
    }
    map
}

#[test]
fn the_registration_has_one_funding_and_one_registration_for_each() {
    let fix = fixture();
    let seatless = Seatless::new(SEED).expect("the seatless validators");
    let outcome = registered(fix, &seatless);
    let map = counts(&outcome.operations);
    assert_eq!(map.get("TRANSFER"), Some(&1));
    assert_eq!(map.get("VALIDATOR_REGISTER"), Some(&SEATLESS));
}

// ---- the stages of the pause list ------------------------------------------------------------

/// The kinds the pause admits, as the registry of `operations.md` numbers them (`finality.md`,
/// section 13): evidence 0 / 1, validator registration 1 / 2, validator resignation (every kind,
/// the revoke too) 1 / 7 and validator key update 2 / 4. The claims and refunds of hash
/// time-locked transfers come with the asset release and are not operations of this chain yet.
const PAUSE_LIST: [(u32, u16); 4] = [(0, 1), (1, 2), (1, 7), (2, 4)];

fn bytes_of(edge: &Edge) -> Vec<Vec<u8>> {
    edge.phases
        .iter()
        .flat_map(|p| p.stage().items.iter().map(|i| i.tx.bytes().to_vec()))
        .collect()
}

/// The four stages posted during the pause, planned on `fix`'s devnet for the cast of `SEED`.
fn pause_stages(fix: &Fixture, cast: &Cast, tip: u32) -> Vec<Edge> {
    vec![
        pause::validator_update(&fix.dev, cast, SEED, tip).expect("planned"),
        pause::validator_register(&fix.dev, cast, tip).expect("planned"),
        pause::validator_resign(&fix.dev, tip).expect("planned"),
        pause::validator_revoke(&fix.dev, tip).expect("planned"),
    ]
}

#[test]
fn each_pause_stage_makes_one_transaction_of_its_kind() {
    let fix = fixture();
    let cast = Cast::new(SEED).expect("a cast");
    let prepare = pause::prepare(&fix.dev, &cast, TIP, 0).expect("planned");
    let ops = |edge: &Edge| -> Vec<&'static str> {
        edge.phases
            .iter()
            .flat_map(|p| p.stage().items.iter().map(|i| i.operation()))
            .collect()
    };
    assert_eq!(
        ops(&prepare),
        ["TRANSFER", "VALIDATOR_REGISTER", "VALIDATOR_RESIGN"]
    );
    let stages = pause_stages(fix, &cast, TIP);
    let kinds: Vec<(&str, Vec<&'static str>)> = stages.iter().map(|e| (e.name, ops(e))).collect();
    assert_eq!(
        kinds,
        [
            ("pause-validator-update", vec!["VALIDATOR_UPDATE"]),
            ("pause-validator-register", vec!["VALIDATOR_REGISTER"]),
            ("pause-validator-resign", vec!["VALIDATOR_RESIGN"]),
            ("pause-validator-revoke", vec!["VALIDATOR_RESIGN"]),
        ]
    );
    // The first three are confirmed; the revoke is refused by its own rule.
    let refused: Vec<bool> = stages
        .iter()
        .map(|e| e.phases.iter().any(|p| matches!(p, Phase::Refused(_))))
        .collect();
    assert_eq!(refused, [false, false, false, true]);
    // The resignations are of the kinds the stages name.
    let resign_kinds: Vec<ResignKind> = prepare
        .phases
        .iter()
        .chain(stages[2].phases.iter())
        .chain(stages[3].phases.iter())
        .flat_map(|p| p.stage().items.iter())
        .filter_map(|i| match &i.tx.unsigned().operation {
            Operation::ValidatorResign(kind) => Some(*kind),
            _ => None,
        })
        .collect();
    assert_eq!(
        resign_kinds,
        [
            ResignKind::Temporary,
            ResignKind::Temporary,
            ResignKind::Revoke
        ]
    );
}

/// The stages that run during the pause post nothing but the kinds the pause list admits; the
/// transfer that `pause-prepare` posts is not of the list, which is why it runs in round 1.
#[test]
fn every_pause_stage_is_a_kind_the_pause_admits() {
    let fix = fixture();
    let cast = Cast::new(SEED).expect("a cast");
    for edge in pause_stages(fix, &cast, TIP) {
        for item in edge.phases.iter().flat_map(|p| p.stage().items.iter()) {
            let pair = item.tx.unsigned().operation.type_pair();
            assert!(
                PAUSE_LIST.contains(&pair),
                "{}: {} is {pair:?}, not a kind of the pause list",
                edge.name,
                item.operation()
            );
        }
    }
    // The same stages judged by the state's own pause list: each transaction is of the kind its
    // stage names.
    let expected = [
        PauseKind::ValidatorUpdate,
        PauseKind::ValidatorRegistration,
        PauseKind::ValidatorResignation,
        PauseKind::ValidatorResignationRevoke,
    ];
    for (edge, kind) in pause_stages(fix, &cast, TIP).iter().zip(expected) {
        for item in edge.phases.iter().flat_map(|p| p.stage().items.iter()) {
            assert_eq!(
                pause_kind(&item.tx.unsigned().operation),
                Some(kind),
                "{}: {}",
                edge.name,
                item.operation()
            );
        }
    }
    let prepare = pause::prepare(&fix.dev, &cast, TIP, 0).expect("planned");
    let transfer = prepare
        .phases
        .iter()
        .flat_map(|p| p.stage().items.iter())
        .find(|i| i.operation() == "TRANSFER")
        .expect("the funding");
    assert!(!PAUSE_LIST.contains(&transfer.tx.unsigned().operation.type_pair()));
    assert_eq!(pause_kind(&transfer.tx.unsigned().operation), None);
}

#[test]
fn the_pause_stages_run_in_order_on_the_ledger_and_the_revoke_is_refused_by_its_own_rule() {
    let fix = fixture();
    let cast = Cast::new(SEED).expect("a cast");
    let prepare = pause::prepare(&fix.dev, &cast, TIP, 0).expect("planned");
    let mut outcome = judge(fix, &prepare, fix.ledger.clone(), TIP);
    assert_eq!(
        outcome.operations,
        ["TRANSFER", "VALIDATOR_REGISTER", "VALIDATOR_RESIGN"]
    );
    let candidate = &cast.candidates[0];
    assert_eq!(
        balance(&outcome.ledger, &candidate.account.address),
        FUND_ROOT
    );
    // The spare candidate registered before the genesis validator resigned: 53 stay active.
    let spare = outcome
        .ledger
        .validators()
        .get(&cast.candidates[1].account.address)
        .expect("the spare is registered");
    assert_eq!(spare.status, ValidatorStatus::Active);
    let first = &fix.dev.validator_accounts[0];
    let record = outcome
        .ledger
        .validators()
        .get(&first.address)
        .expect("a validator");
    assert_eq!(record.status, ValidatorStatus::ResignedTemporarily);

    let mut refusals = Vec::new();
    for edge in pause_stages(fix, &cast, outcome.height) {
        let next = judge(fix, &edge, outcome.ledger.clone(), outcome.height);
        refusals.extend(next.refusals.iter().copied());
        outcome = next;
    }
    assert_eq!(refusals, [pause::REVOKE_REFUSAL]);
    // The registration took effect, and the second genesis validator resigned too.
    let registered = outcome.ledger.validators().get(&candidate.account.address);
    assert_eq!(registered.map(|r| r.status), Some(ValidatorStatus::Active));
    let second = &fix.dev.validator_accounts[1];
    let record = outcome
        .ledger
        .validators()
        .get(&second.address)
        .expect("a validator");
    assert_eq!(record.status, ValidatorStatus::ResignedTemporarily);
    // The spare candidate that updated its node key is still active, and paid the update's fee.
    let spare = &cast.candidates[1].account;
    let record = outcome
        .ledger
        .validators()
        .get(&spare.address)
        .expect("a validator");
    assert_eq!(record.status, ValidatorStatus::Active);
    assert!(balance(&outcome.ledger, &spare.address) < FUND_ROOT - 250 * ONE_ROOT);
}

#[test]
fn the_pause_stages_assume_the_nonces_the_earlier_stages_leave() {
    let fix = fixture();
    let cast = Cast::new(SEED).expect("a cast");
    let [first, second, ..] = fix.dev.validator_accounts.as_slice() else {
        panic!("two genesis validators");
    };
    let assumed = |edge: &Edge| {
        edge.assumes
            .iter()
            .map(|(a, n)| (*a, *n))
            .collect::<Vec<_>>()
    };
    let prepare = pause::prepare(&fix.dev, &cast, TIP, 0).expect("planned");
    assert_eq!(
        assumed(&prepare),
        [(first.address, GENESIS_VALIDATOR_NONCE)]
    );
    let stages = pause_stages(fix, &cast, TIP);
    assert_eq!(
        assumed(&stages[0]),
        [(cast.candidates[1].account.address, pause::REGISTERED_NONCE)]
    );
    assert_eq!(
        assumed(&stages[1]),
        [(cast.candidates[0].account.address, 0)]
    );
    assert_eq!(
        assumed(&stages[2]),
        [(second.address, GENESIS_VALIDATOR_NONCE)]
    );
    assert_eq!(
        assumed(&stages[3]),
        [(first.address, pause::RESIGNED_NONCE)]
    );
    assert_eq!(pause::RESIGNED_NONCE, GENESIS_VALIDATOR_NONCE + 1);
}

#[test]
fn the_pause_stages_follow_their_seed() {
    let fix = fixture();
    let one = Cast::new("one").expect("a cast");
    let two = Cast::new("two").expect("a cast");
    let a: Vec<Vec<u8>> = [
        pause::prepare(&fix.dev, &one, TIP, 0).expect("planned"),
        pause::validator_update(&fix.dev, &one, "one", TIP).expect("planned"),
        pause::validator_register(&fix.dev, &one, TIP).expect("planned"),
    ]
    .iter()
    .flat_map(bytes_of)
    .collect();
    let again: Vec<Vec<u8>> = [
        pause::prepare(&fix.dev, &one, TIP, 0).expect("planned"),
        pause::validator_update(&fix.dev, &one, "one", TIP).expect("planned"),
        pause::validator_register(&fix.dev, &one, TIP).expect("planned"),
    ]
    .iter()
    .flat_map(bytes_of)
    .collect();
    assert_eq!(a, again);
    let other: Vec<Vec<u8>> = [
        pause::prepare(&fix.dev, &two, TIP, 0).expect("planned"),
        pause::validator_update(&fix.dev, &two, "two", TIP).expect("planned"),
        pause::validator_register(&fix.dev, &two, TIP).expect("planned"),
    ]
    .iter()
    .flat_map(bytes_of)
    .collect();
    assert_ne!(a, other);
}

/// The genesis seats exactly `activeValidators` validators, so a resignation from the genesis set
/// alone leaves too few: `pause-prepare` registers a spare validator first, and the stage that
/// resigns during the pause runs after the registration.
#[test]
fn a_resignation_with_no_spare_validator_is_refused_as_too_few_validators() {
    let fix = fixture();
    let edge = pause::validator_resign(&fix.dev, TIP).expect("planned");
    let item = &edge.phases[0].stage().items[0];
    let ctx = context(&fix.dev, TIP + 1);
    let pool = judge_unsigned(&ctx, &fix.ledger, &item.tx);
    assert_eq!(
        pool.as_ref().err().and_then(|e| e.code()),
        Some("too_few_validators"),
        "{pool:?}"
    );
}
