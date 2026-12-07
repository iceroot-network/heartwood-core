//! The generator's output against the node's rules. A devnet is made by the command line crate's
//! generator (the same files `heartwood devnet init` writes), the generator reads it back, and
//! every transaction it plans is applied with the full rules of the state and transactions
//! crates, every signature verified, to the ledger of the genesis block: `fund` and `traffic` are
//! accepted, in order, and each transaction of the negative set is refused with the code it
//! expects. Nothing is posted anywhere and no node runs; every transaction is well formed and
//! correctly signed by its own key.

use std::cell::RefCell;
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::time::Duration;

use heartwood_cli::network::generate;
use heartwood_cli::{GenerateOptions, Profile};
use heartwood_crypto::blocks::decode_genesis_block;
use heartwood_crypto::transactions::types::Operation;
use heartwood_crypto::transactions::{Transaction, TxRules};
use heartwood_kernel::SystemClock;
use heartwood_primitives::mldsa::{AfterAccept, CrossCheckPolicy, Sampling, selftest};
use heartwood_primitives::signing::SigningScope;
use heartwood_primitives::{Address, AssetId, ChainIdentity, Hrp, SigningContext, hex};
use heartwood_state::finality::stall::Pause;
use heartwood_state::machine::{BlockInput, State};
use heartwood_state::{ApplyContext, BlockScope, Ledger, TransactionHandlers};
use heartwood_transactions::Handlers;
use heartwood_transactions::errors::TxError;
use heartwood_txgen::api::{Api, Reply};
use heartwood_txgen::devnet::Devnet;
use heartwood_txgen::make::tx_rules;
use heartwood_txgen::plan::{self, Cast, FUND_ROOT, Planned, Stage};
use heartwood_txgen::run::{AttestWait, Runner};
use serde_json::{Value, json};

const POLICY: CrossCheckPolicy = CrossCheckPolicy {
    transactions: Sampling { every: 1 },
    consensus_objects: AfterAccept,
};

const SEED: &str = "txgen-test";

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
        let dir = std::env::temp_dir().join(format!("hw-txgen-rules-{}", std::process::id()));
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
    assert_eq!(
        hex::encode(state.tip().id.as_bytes()),
        dev_genesis_hash(dev)
    );
    state.ledger().clone()
}

fn dev_genesis_hash(dev: &Devnet) -> String {
    hex::encode(&dev.scope.chain.genesis_hash)
}

/// Apply `item` as the transaction of the block at `height`.
fn apply(dev: &Devnet, ledger: &mut Ledger, height: u32, item: &Planned) -> Result<(), TxError> {
    let ctx = ApplyContext {
        height,
        params: dev.params(height),
        scope: &dev.scope,
        policy: &POLICY,
        slot: 0,
        finalized_height: None,
    };
    Handlers.apply(&ctx, ledger, &item.tx, &mut BlockScope::plain(Pause::Free))
}

/// Apply every transaction of `stages` in order and give the height reached.
fn run(dev: &Devnet, ledger: &mut Ledger, mut height: u32, stages: &[Stage]) -> u32 {
    for stage in stages {
        for item in &stage.items {
            height += 1;
            let result = apply(dev, ledger, height, item);
            assert!(
                result.is_ok(),
                "stage {}: {} by nonce {} was refused: {result:?}",
                stage.name,
                item.operation(),
                item.nonce
            );
        }
    }
    height
}

fn balance(ledger: &Ledger, address: &Address) -> u128 {
    ledger
        .accounts()
        .get(address)
        .map_or(0, |account| account.balance(AssetId::ROOT).units())
}

const TIP: u32 = 1;

#[test]
fn the_generators_rules_are_those_of_the_transactions_crate() {
    let fix = fixture();
    for height in [2, 100, 100_000] {
        let params = fix.dev.params(height);
        assert_eq!(
            tx_rules(params),
            heartwood_transactions::pool_query::tx_rules(params)
        );
    }
}

#[test]
fn fund_and_traffic_of_every_operation_are_accepted_by_the_rules() {
    let fix = fixture();
    let cast = Cast::new(SEED).expect("a cast");
    let mut ledger = fix.ledger.clone();
    let fund = plan::fund(&fix.dev, &cast, TIP, 0).expect("fund");
    let height = run(&fix.dev, &mut ledger, TIP, std::slice::from_ref(&fund));
    for wallet in cast.funded() {
        assert!(
            balance(&ledger, &wallet.address) >= FUND_ROOT - 1,
            "{}",
            wallet.label
        );
    }
    let stages = plan::traffic(&fix.dev, &cast, SEED, TIP, 2).expect("traffic");
    run(&fix.dev, &mut ledger, height, &stages);
    // Every operation a transaction can carry after the genesis block was sent.
    let sent: BTreeSet<&str> = stages
        .iter()
        .flat_map(|stage| stage.items.iter().map(Planned::operation))
        .collect();
    let every = [
        "TRANSFER",
        "BURN",
        "VOTE",
        "SECOND_KEY_REGISTER",
        "KEY_ROTATE",
        "MULTISIG_REGISTER",
        "NAME_REGISTER",
        "NAME_CLAIM",
        "VALIDATOR_REGISTER",
        "VALIDATOR_UPDATE",
        "VALIDATOR_RESIGN",
        "SHARE_DECLARE",
    ];
    assert_eq!(sent, every.into_iter().collect::<BTreeSet<_>>());
    // The effects: the name moved, the validators exist.
    let held = |wallet: &heartwood_txgen::keys::Wallet| {
        ledger
            .account(&wallet.address)
            .map(|a| a.name().map(|n| n.as_str().to_owned()))
    };
    assert_eq!(held(&cast.holder).flatten(), None);
    assert_eq!(
        held(&cast.claimant).flatten().as_deref(),
        Some(cast.name.as_str())
    );
    // Both resigned validators are on record.
    for candidate in &cast.candidates {
        let account = ledger
            .account(&candidate.account.address)
            .expect("an account");
        assert!(account.ever_validator(), "{}", candidate.name);
    }
}

#[test]
fn the_negative_set_is_refused_with_the_codes_it_expects() {
    let fix = fixture();
    let cast = Cast::new(SEED).expect("a cast");
    let mut ledger = fix.ledger.clone();
    let fund = plan::fund(&fix.dev, &cast, TIP, 0).expect("fund");
    let height = run(&fix.dev, &mut ledger, TIP, std::slice::from_ref(&fund));
    let set = plan::negative(&fix.dev, &cast, height).expect("the negative set");
    assert!(set.items.len() >= 5);
    let mut codes = BTreeSet::new();
    for item in &set.items {
        let mut scratch = ledger.clone();
        let refused = apply(&fix.dev, &mut scratch, height + 1, item);
        let expected = item.expect.expect("every case names its refusal");
        let got = refused.as_ref().err().and_then(TxError::code);
        assert_eq!(got, Some(expected), "{}: {refused:?}", item.operation());
        codes.insert(expected);
    }
    for wanted in [
        "insufficient_balance",
        "bad_nonce",
        "name_taken",
        "burn_below_minimum",
        "fee_too_low",
    ] {
        assert!(codes.contains(wanted), "{wanted}");
    }
    // The set changes nothing, so it can be sent again, before or after the traffic.
    assert_eq!(balance(&ledger, &cast.probe.address), FUND_ROOT);
}

#[test]
fn a_plan_follows_its_seed() {
    let fix = fixture();
    let bytes = |seed: &str, rounds: u32| -> Vec<Vec<u8>> {
        let cast = Cast::new(seed).expect("a cast");
        let stages = plan::traffic(&fix.dev, &cast, seed, TIP, rounds).expect("traffic");
        stages
            .iter()
            .flat_map(|s| s.items.iter().map(|i| i.tx.bytes().to_vec()))
            .collect()
    };
    let first = bytes("one", 1);
    assert_eq!(first, bytes("one", 1));
    assert_ne!(first, bytes("two", 1));
    // More rounds add transactions after the same first ones.
    let longer = bytes("one", 2);
    assert!(longer.len() > first.len());
    assert_eq!(longer.get(..first.len()), Some(first.as_slice()));
    // Every transaction reads back through the strict decoder as what it was made as.
    let rules = tx_rules(fix.dev.params(TIP + 1));
    for raw in &first {
        let read: Transaction<Operation> = Transaction::decode(raw, &rules).expect("decodes");
        assert_eq!(read.bytes(), raw.as_slice());
    }
}

#[test]
fn the_devnet_is_read_back_from_the_directory_the_generator_wrote() {
    let fix = fixture();
    assert_eq!(fix.dev.name, "devnet");
    assert_eq!(fix.dev.scope.chain.chain_id, 27_668);
    assert_eq!(fix.dev.accounts.len(), 3);
    assert_eq!(fix.dev.validators.len(), 53);
    // The genesis supply is the sum of the accounts' genesis balances: 100,000,000 ROOT.
    assert_eq!(
        fix.dev.genesis_supply,
        100_000_000 * 1_000_000_000_000_000_000
    );
    assert!(fix.dir.join("genesis/wallets.json").exists());
    let missing = Devnet::load(&fix.dir.join("nowhere"));
    assert!(missing.is_err());
}

/// A node in memory behind the API trait: it keeps the ledger of the genesis block and applies
/// each submitted transaction to it, one block per transaction, with the full rules. It answers
/// `/account/details` and `/transaction/submit` as `api.md` says and nothing else. No socket is
/// opened.
struct MemoryNode<'a> {
    dev: &'a Devnet,
    chain: RefCell<(Ledger, u32)>,
}

impl Api for MemoryNode<'_> {
    fn post(&self, route: &str, body: &str) -> heartwood_txgen::Result<Reply> {
        let request: Value = serde_json::from_str(body).expect("a request the generator wrote");
        let mut chain = self.chain.borrow_mut();
        let answer = match route {
            "/account/details" => {
                let text = request["account_identifier"]["address"]
                    .as_str()
                    .expect("an address");
                let address = Address::parse(text, self.dev.hrp()).expect("an address");
                let nonce = chain
                    .0
                    .account(&address)
                    .map_or(0, |account| account.nonce());
                json!({ "block_identifier": { "index": chain.1, "hash": "00" },
                        "nonce": nonce.to_string(), "mempool_nonce": nonce.to_string() })
            }
            "/transaction/submit" => {
                let rules = tx_rules(self.dev.params(chain.1 + 1));
                let mut accepted = Vec::new();
                let mut invalid = Vec::new();
                for (index, entry) in request["transactions"]
                    .as_array()
                    .expect("a list")
                    .iter()
                    .enumerate()
                {
                    let raw = hex::decode(entry["signed_transaction"].as_str().expect("hex"))
                        .expect("hex");
                    let tx: Transaction<Operation> =
                        Transaction::decode(&raw, &rules).expect("decodes");
                    let mut scratch = chain.0.clone();
                    let height = chain.1 + 1;
                    let ctx = ApplyContext {
                        height,
                        params: self.dev.params(height),
                        scope: &self.dev.scope,
                        policy: &POLICY,
                        slot: 0,
                        finalized_height: None,
                    };
                    match Handlers.apply(
                        &ctx,
                        &mut scratch,
                        &tx,
                        &mut BlockScope::plain(Pause::Free),
                    ) {
                        Ok(()) => {
                            *chain = (scratch, height);
                            accepted.push(json!({ "hash": tx.id().to_hex() }));
                        }
                        Err(error) => invalid.push(json!({ "index": index,
                            "error": { "code": 3000, "message": "transaction_refused",
                                       "retriable": false,
                                       "details": { "refusal": error.code() } } })),
                    }
                }
                json!({ "accepted": accepted, "broadcast": [], "excess": [], "invalid": invalid })
            }
            // This node runs no pool policy: it shows every genesis validator attested.
            "/validator/list" => {
                let rows: Vec<(String, bool)> = (self.dev.validators.iter())
                    .map(|name| (name.clone(), true))
                    .collect();
                validator_list(&request, &rows)
            }
            other => panic!("the generator called {other}"),
        };
        let status = if route == "/transaction/submit"
            && answer["accepted"].as_array().is_some_and(Vec::is_empty)
        {
            422
        } else {
            200
        };
        Ok(Reply {
            status,
            body: answer.to_string(),
        })
    }
}

/// The answer of `/validator/list` for the active validators `rows` (name, whether the node holds an
/// attestation for it), paged by the request's `offset` and `limit`.
fn validator_list(request: &Value, rows: &[(String, bool)]) -> Value {
    let offset = usize::try_from(request["offset"].as_u64().unwrap_or(0)).expect("an offset");
    let limit = usize::try_from(request["limit"].as_u64().unwrap_or(100)).expect("a limit");
    let page: Vec<Value> = rows
        .iter()
        .skip(offset)
        .take(limit)
        .map(|(name, attested)| {
            let mut row = json!({ "name": name, "status": "active" });
            if *attested {
                row["attestation"] = json!({ "round": 1, "software_version": "0.1.0" });
            }
            row
        })
        .collect();
    json!({ "validators": page, "total_count": rows.len().to_string() })
}

#[test]
fn the_runner_posts_a_plan_to_a_node_waits_for_it_and_reads_the_refusals() {
    let fix = fixture();
    let cast = Cast::new("runner").expect("a cast");
    let node = MemoryNode {
        dev: &fix.dev,
        chain: RefCell::new((fix.ledger.clone(), TIP)),
    };
    let posted = RefCell::new(Vec::new());
    let report = |item: &Planned, _: &str| posted.borrow_mut().push(item.operation());
    let pauses = RefCell::new(0_u32);
    let pause = |_: Duration| *pauses.borrow_mut() += 1;
    let runner = Runner {
        api: &node,
        network: &fix.dev.name,
        pause: &pause,
        polls: 3,
        report: &report,
        waited: &|_: &AttestWait| {},
    };
    // Fund: the source account's nonce is read from the node, and the stage is confirmed.
    runner
        .check_fresh(&fix.dev, &cast, 0)
        .expect("a fresh cast");
    let fund = plan::fund(&fix.dev, &cast, TIP, 0).expect("fund");
    let done = runner.post(&fix.dev, &fund).expect("posted");
    assert_eq!((done.accepted, done.refused.len()), (1, 0));
    runner.confirm(&fix.dev, &fund).expect("confirmed");
    // The negative set is refused one by one, with the codes it expects, and changes nothing.
    let tip = node.chain.borrow().1;
    let set = plan::negative(&fix.dev, &cast, tip).expect("the set");
    let verdicts = runner.negative(&fix.dev, &set).expect("verdicts");
    assert!(verdicts.iter().all(|v| v.agrees()), "{verdicts:?}");
    assert_eq!(node.chain.borrow().1, tip);
    // The traffic goes stage by stage; a second run of the same seed is refused up front.
    let stages = plan::traffic(&fix.dev, &cast, "runner", tip, 1).expect("traffic");
    for stage in &stages {
        let done = runner.post(&fix.dev, stage).expect("posted");
        assert_eq!(done.refused, Vec::new(), "stage {}", stage.name);
        assert_eq!(done.accepted, stage.items.len());
        runner.confirm(&fix.dev, stage).expect("confirmed");
    }
    let used = runner.check_fresh(&fix.dev, &cast, 0).unwrap_err();
    assert!(used.to_string().contains("has been used"), "{used}");
    assert!(posted.borrow().contains(&"NAME_CLAIM"));
    // A stage that is posted twice is refused by the node, and the runner says which.
    let again = runner.post(&fix.dev, &stages[0]).expect("posted");
    assert_eq!(again.accepted, 0);
    assert_eq!(again.refused.len(), stages[0].items.len(), "{again:?}");
}

#[test]
fn a_stage_that_is_never_confirmed_is_given_up_after_its_polls() {
    let fix = fixture();
    let cast = Cast::new("giveup").expect("a cast");
    // A node that keeps its ledger as it is: nothing it is sent is ever confirmed.
    struct Frozen<'a>(MemoryNode<'a>);
    impl Api for Frozen<'_> {
        fn post(&self, route: &str, body: &str) -> heartwood_txgen::Result<Reply> {
            let reply = self.0.post(route, body)?;
            if route == "/transaction/submit" {
                *self.0.chain.borrow_mut() = (fixture().ledger.clone(), TIP);
            }
            Ok(reply)
        }
    }
    let node = Frozen(MemoryNode {
        dev: &fix.dev,
        chain: RefCell::new((fix.ledger.clone(), TIP)),
    });
    let pauses = RefCell::new(0_u32);
    let pause = |_: Duration| *pauses.borrow_mut() += 1;
    let runner = Runner {
        api: &node,
        network: &fix.dev.name,
        pause: &pause,
        polls: 4,
        report: &|_, _| {},
        waited: &|_: &AttestWait| {},
    };
    let fund = plan::fund(&fix.dev, &cast, TIP, 0).expect("fund");
    runner.post(&fix.dev, &fund).expect("posted");
    let error = runner.confirm(&fix.dev, &fund).unwrap_err();
    assert!(error.to_string().contains("not confirmed"), "{error}");
    assert_eq!(*pauses.borrow(), 4);
}
