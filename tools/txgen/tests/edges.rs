//! The edge stages of the live runs (`burn-edge`, `votes-edge`, `names-edge`,
//! `registration-edge`, and the last three: `wide`, `weight`, `offline-vote`) against the node's rules. A devnet is made by the command line crate's
//! generator, each stage is planned from it, and every transaction is judged by the full rules of
//! the state and transactions crates: the confirmed phases are applied in order and accepted,
//! and each transaction of a refused phase is refused with the code it expects, with its
//! signatures (witness, proofs, authorization) verified on the same ledger, so that the rule it
//! breaks is the only one. Nothing is posted anywhere and no node runs; every transaction is well
//! formed and correctly signed by its own key, and none holds an altered byte.

use std::cell::RefCell;
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::process::Command;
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
use heartwood_primitives::{Address, AssetId, ChainIdentity, Hrp, Name, SigningContext, hex};
use heartwood_state::accounts::VoteWeightRules;
use heartwood_state::dpos::snapshot::take_snapshot;
use heartwood_state::finality::stall::Pause;
use heartwood_state::machine::{BlockInput, State};
use heartwood_state::validators::ValidatorStatus;
use heartwood_state::{ApplyContext, BlockScope, Ledger, TransactionHandlers};
use heartwood_transactions::Handlers;
use heartwood_transactions::pool_query::{
    EntryRefusal, OnlineValidators, PoolQuery, check_pool_entry, judge_unsigned, verify_signatures,
};
use heartwood_txgen::api::{Api, Reply};
use heartwood_txgen::devnet::{Devnet, GENESIS_VALIDATOR_NONCE};
use heartwood_txgen::edge::{self, BANNED_NAME, Edge, Phase, RESERVED_NAME};
use heartwood_txgen::make::tx_rules;
use heartwood_txgen::plan::{self, Cast, Planned};
use heartwood_txgen::run::{AttestWait, POLL, Runner};
use heartwood_txgen::stages::{self, WeightPhase};
use serde_json::{Value, json};

const POLICY: CrossCheckPolicy = CrossCheckPolicy {
    transactions: Sampling { every: 1 },
    consensus_objects: AfterAccept,
};

const TIP: u32 = 1;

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
        let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join("txgen-edges");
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

fn balance(ledger: &Ledger, address: &Address) -> u128 {
    ledger
        .accounts()
        .get(address)
        .map_or(0, |account| account.balance(AssetId::ROOT).units())
}

/// The ledger after `fund` of the cast of `seed`, and the height reached.
fn funded(fix: &Fixture, cast: &Cast) -> (Ledger, u32) {
    let mut ledger = fix.ledger.clone();
    let fund = plan::fund(&fix.dev, cast, TIP, 0).expect("fund");
    let height = TIP + 1;
    for item in &fund.items {
        Handlers
            .apply(
                &context(&fix.dev, height),
                &mut ledger,
                &item.tx,
                &mut BlockScope::plain(Pause::Free),
            )
            .expect("fund is admitted");
    }
    (ledger, height)
}

/// What running an edge stage against the rules found.
struct Outcome {
    ledger: Ledger,
    /// The refusal codes of the refused phases, in order.
    refusals: Vec<&'static str>,
    /// The operations of every transaction, in order.
    operations: Vec<&'static str>,
}

/// Judge every phase of `edge` on `ledger`: the confirmed ones are applied (every signature
/// verified) one block per transaction; the refused ones leave the ledger as it is, are refused
/// with the code they expect and have their signatures verified on that ledger.
fn judge(fix: &Fixture, edge: &Edge, mut ledger: Ledger, mut height: u32) -> Outcome {
    let mut refusals = Vec::new();
    let mut operations = Vec::new();
    for phase in &edge.phases {
        for item in &phase.stage().items {
            operations.push(item.operation());
            height += 1;
            let ctx = context(&fix.dev, height);
            // What the pool judges first, on the same ledger: the rules without signatures give
            // the verdict the item expects, and the pool's own policy takes the item.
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
                    // The refusal is by a rule of the state: the signatures are all good.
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
        refusals,
        operations,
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

fn names() -> [&'static str; 4] {
    ["burn-edge", "votes-edge", "names-edge", "registration-edge"]
}

fn plan_of(fix: &Fixture, stage: &str, seed: &str, tip: u32) -> Edge {
    let cast = Cast::new(seed).expect("a cast");
    let dev = &fix.dev;
    match stage {
        "burn-edge" => edge::burn_edge(dev, &cast, tip),
        "votes-edge" => edge::votes_edge(dev, &cast, seed, tip),
        "names-edge" => edge::names_edge(dev, &cast, tip),
        "registration-edge" => edge::registration_edge(dev, &cast, seed, tip),
        other => panic!("no stage {other}"),
    }
    .expect("the stage is planned")
}

fn bytes_of(edge: &Edge) -> Vec<Vec<u8>> {
    edge.phases
        .iter()
        .flat_map(|p| p.stage().items.iter().map(|i| i.tx.bytes().to_vec()))
        .collect()
}

#[test]
fn every_edge_stage_is_admitted_and_refused_as_it_says() {
    let fix = fixture();
    let want: [(&str, &[&str]); 4] = [
        ("burn-edge", &["burn_below_minimum"]),
        ("votes-edge", &["vote_unchanged", "validator_cannot_vote"]),
        (
            "names-edge",
            &[
                "holder_was_validator",
                "name_reserved",
                "name_banned",
                "claim_not_first",
            ],
        ),
        (
            "registration-edge",
            &["has_active_vote", "revoke_too_early"],
        ),
    ];
    for (stage, codes) in want {
        let cast = Cast::new("edge-seed").expect("a cast");
        let (ledger, height) = funded(fix, &cast);
        let edge = plan_of(fix, stage, "edge-seed", height);
        assert_eq!(edge.name, stage);
        let outcome = judge(fix, &edge, ledger, height);
        assert_eq!(outcome.refusals, codes, "{stage}");
    }
}

#[test]
fn a_refused_transaction_moves_nothing_and_the_next_real_one_takes_its_nonce() {
    let fix = fixture();
    let cast = Cast::new("nonces").expect("a cast");
    let (ledger, height) = funded(fix, &cast);
    let edge = plan_of(fix, "votes-edge", "nonces", height);
    let outcome = judge(fix, &edge, ledger, height);
    // p1 voted once (nonce 1) and its identical vote asked for nonce 2; the genesis validator
    // is at its genesis nonce and its refused vote asked for the next. Neither moved.
    let nonce = |w: &heartwood_txgen::keys::Wallet| {
        outcome.ledger.account(&w.address).map_or(0, |a| a.nonce())
    };
    assert_eq!(nonce(&cast.payers[1]), 1);
    assert_eq!(
        outcome
            .ledger
            .account(&fix.dev.validator_accounts[0].address)
            .map(|a| a.nonce()),
        Some(GENESIS_VALIDATOR_NONCE)
    );
    let refused: Vec<u64> = edge
        .phases
        .iter()
        .filter(|p| matches!(p, Phase::Refused(_)))
        .flat_map(|p| p.stage().items.iter().map(|i| i.nonce))
        .collect();
    assert_eq!(refused, [2, 2]);
}

#[test]
fn the_burn_stage_burns_exactly_the_minimum_for_nothing_and_refuses_one_unit_less() {
    let fix = fixture();
    let cast = Cast::new("burns").expect("a cast");
    let (ledger, height) = funded(fix, &cast);
    let minimum = fix.dev.params(height + 1).burn_minimum_amount.expect("set");
    let edge = plan_of(fix, "burn-edge", "burns", height);
    let burns: Vec<(u128, u128, bool)> = edge
        .phases
        .iter()
        .flat_map(|p| {
            p.stage().items.iter().map(|i| {
                let Operation::Burn(burn) = &i.tx.unsigned().operation else {
                    panic!("{} in the burn stage", i.operation());
                };
                (burn.amount, i.tx.unsigned().fee, i.expect.is_some())
            })
        })
        .collect();
    assert_eq!(burns, [(minimum, 0, false), (minimum - 1, 0, true)]);
    let before = balance(&ledger, &cast.payers[0].address);
    let outcome = judge(fix, &edge, ledger, height);
    assert_eq!(
        balance(&outcome.ledger, &cast.payers[0].address),
        before - minimum
    );
    assert_eq!(
        balance(&outcome.ledger, &cast.payers[1].address),
        plan::FUND_ROOT
    );
}

#[test]
fn the_votes_stage_has_the_fewest_and_the_most_entries_and_a_withdrawal() {
    let fix = fixture();
    let cast = Cast::new("votes").expect("a cast");
    let (ledger, height) = funded(fix, &cast);
    let limits = fix.dev.params(height + 1).vote.expect("vote limits");
    let edge = plan_of(fix, "votes-edge", "votes", height);
    let counts: Vec<(usize, u32)> = edge
        .phases
        .iter()
        .flat_map(|p| p.stage().items.iter())
        .filter_map(|i| match &i.tx.unsigned().operation {
            Operation::Vote(vote) => Some((
                vote.entries.len(),
                vote.entries.iter().map(|e| u32::from(e.basis_points)).sum(),
            )),
            _ => None,
        })
        .collect();
    let (fewest, most) = (
        usize::from(limits.min_entries),
        usize::from(limits.max_entries),
    );
    assert_eq!((fewest, most), (20, 53));
    // Sizes in the order sent: 20, 53, 20, the withdrawal, the identical 53, the validator's 20.
    assert_eq!(
        counts,
        [
            (20, 10_000),
            (53, 10_000),
            (20, 10_000),
            (0, 0),
            (53, 10_000),
            (20, 10_000)
        ]
    );
    // The refused repeat is the vote it repeats, byte for byte in the body.
    let votes: Vec<_> = edge
        .phases
        .iter()
        .flat_map(|p| p.stage().items.iter())
        .filter_map(|i| match &i.tx.unsigned().operation {
            Operation::Vote(vote) => Some(vote.entries.clone()),
            _ => None,
        })
        .collect();
    assert_eq!(votes[1], votes[4]);
    let outcome = judge(fix, &edge, ledger, height);
    // p0 and p1 hold a vote, p2 withdrew its.
    let voted = |i: usize| {
        outcome
            .ledger
            .account(&cast.payers[i].address)
            .is_some_and(|a| a.vote().is_some())
    };
    assert_eq!((voted(0), voted(1), voted(2)), (true, true, false));
}

#[test]
fn the_names_stage_moves_a_name_to_a_fresh_account_and_refuses_the_four_other_claims() {
    let fix = fixture();
    let cast = Cast::new("names").expect("a cast");
    let (ledger, height) = funded(fix, &cast);
    let edge = plan_of(fix, "names-edge", "names", height);
    let outcome = judge(fix, &edge, ledger, height);
    assert_eq!(
        outcome.operations,
        [
            "NAME_REGISTER",
            "NAME_CLAIM",
            "NAME_REGISTER",
            "NAME_REGISTER",
            "NAME_CLAIM",
            "NAME_CLAIM"
        ]
    );
    let name_of = |w: &heartwood_txgen::keys::Wallet| {
        outcome
            .ledger
            .account(&w.address)
            .and_then(|a| a.name().map(|n| n.as_str().to_owned()))
    };
    assert_eq!(name_of(&cast.holder), None);
    assert_eq!(name_of(&cast.claimant).as_deref(), Some(cast.name.as_str()));
    // The genesis validator keeps its name.
    assert_eq!(
        name_of(&fix.dev.validator_accounts[0]).as_deref(),
        Some(fix.dev.validators[0].as_str())
    );
    // The reserved and banned names are legal strings of letters that only the lists refuse.
    let texts: BTreeSet<&str> = [RESERVED_NAME, BANNED_NAME].into_iter().collect();
    assert_eq!(texts.len(), 2);
    assert!(edge.phases.iter().any(|p| {
        p.stage().items.iter().any(|i| {
            matches!(&i.tx.unsigned().operation,
                Operation::NameRegister(n) if n.as_str() == RESERVED_NAME)
        })
    }));
}

#[test]
fn the_registration_stage_refuses_a_voting_account_and_an_early_revoke() {
    let fix = fixture();
    let cast = Cast::new("regs").expect("a cast");
    let (ledger, height) = funded(fix, &cast);
    let edge = plan_of(fix, "registration-edge", "regs", height);
    let outcome = judge(fix, &edge, ledger, height);
    assert_eq!(
        outcome.operations,
        [
            "VOTE",
            "VALIDATOR_REGISTER",
            "VALIDATOR_RESIGN",
            "VALIDATOR_REGISTER",
            "VALIDATOR_RESIGN"
        ]
    );
    let record = outcome
        .ledger
        .validators()
        .get(&cast.candidates[0].account.address)
        .expect("the validator is registered");
    assert_eq!(
        record.status,
        ValidatorStatus::ResignedTemporarily,
        "the temporary resignation stands"
    );
    // The voter is not a validator.
    assert!(
        outcome
            .ledger
            .validators()
            .get(&cast.payers[0].address)
            .is_none()
    );
}

#[test]
fn a_stage_follows_its_seed_and_reads_back_through_the_decoder() {
    let fix = fixture();
    let rules = tx_rules(fix.dev.params(TIP + 1));
    for stage in names() {
        let first = bytes_of(&plan_of(fix, stage, "one", TIP));
        assert_eq!(first, bytes_of(&plan_of(fix, stage, "one", TIP)), "{stage}");
        assert_ne!(first, bytes_of(&plan_of(fix, stage, "two", TIP)), "{stage}");
        for raw in &first {
            let read: Transaction<Operation> = Transaction::decode(raw, &rules).expect("decodes");
            assert_eq!(read.bytes(), raw.as_slice(), "{stage}");
        }
    }
}

#[test]
fn the_stages_of_one_seed_do_not_reuse_a_name_or_a_nonce_of_the_cast() {
    let fix = fixture();
    // The plan of every stage keeps one nonce per account in the confirmed phases.
    for stage in names() {
        let edge = plan_of(fix, stage, "nonce-check", TIP);
        let mut seen = BTreeSet::new();
        for phase in &edge.phases {
            if let Phase::Confirmed(stage_items) = phase {
                for item in &stage_items.items {
                    assert!(
                        seen.insert((*item.sender.as_bytes(), item.nonce)),
                        "{stage}: a nonce is taken twice"
                    );
                }
            }
        }
    }
}

#[test]
fn a_node_in_memory_runs_every_stage_and_the_refusals_agree() {
    let fix = fixture();
    run_every_stage(fix, "memory", None);
}

/// With the pool's offline rule on, a refusal of the state's rules still comes first: the revoke
/// of `registration-edge` names a candidate no attestation shows online, and the node answers
/// `revoke_too_early`, as the pool does.
#[test]
fn the_state_rules_are_answered_before_the_offline_rule() {
    let fix = fixture();
    run_every_stage(fix, "pool", Some(genesis_online(fix)));
}

fn run_every_stage(fix: &Fixture, label: &str, online: Option<BTreeSet<[u8; 32]>>) {
    for stage in names() {
        let seed = format!("{label}-{stage}");
        let cast = Cast::new(&seed).expect("a cast");
        let node = MemoryNode {
            dev: &fix.dev,
            chain: RefCell::new((fix.ledger.clone(), TIP)),
            online: online.clone(),
        };
        let runner = Runner {
            api: &node,
            network: &fix.dev.name,
            pause: &|_: Duration| {},
            polls: 3,
            report: &|_: &Planned, _: &str| {},
            waited: &|_: &AttestWait| {},
        };
        runner.check_fresh(&fix.dev, &cast, 0).expect("fresh");
        let fund = plan::fund(&fix.dev, &cast, TIP, 0).expect("fund");
        assert_eq!(runner.post(&fix.dev, &fund).expect("posted").accepted, 1);
        runner.confirm(&fix.dev, &fund).expect("confirmed");
        let tip = node.chain.borrow().1;
        let edge = plan_of(fix, stage, &seed, tip);
        let verdicts = runner.edge(&fix.dev, &edge).expect("the stage runs");
        let expected = edge
            .phases
            .iter()
            .filter(|p| matches!(p, Phase::Refused(_)))
            .map(|p| p.stage().items.len())
            .sum::<usize>();
        assert_eq!(verdicts.len(), expected, "{stage}");
        assert!(verdicts.iter().all(|v| v.agrees()), "{stage}: {verdicts:?}");
    }
}

#[test]
fn the_offline_command_prints_every_phase_with_the_refusals_it_expects() {
    let fix = fixture();
    let binary = env!("CARGO_BIN_EXE_heartwood-txgen");
    let dir = fix.dir.to_str().expect("a path");
    for (stage, transactions, expects) in [
        ("burn-edge", 2, 1),
        ("votes-edge", 6, 2),
        ("names-edge", 6, 4),
        ("registration-edge", 5, 2),
    ] {
        let run = |seed: &str| {
            let out = Command::new(binary)
                .args([
                    "--dir",
                    dir,
                    "--offline",
                    "--tip",
                    "1",
                    "--seed",
                    seed,
                    stage,
                ])
                .output()
                .expect("the generator runs");
            assert!(out.status.success(), "{stage}: {out:?}");
            String::from_utf8(out.stdout).expect("text")
        };
        let text = run("offline");
        assert_eq!(text.lines().count(), transactions, "{stage}\n{text}");
        assert_eq!(
            text.matches("\texpects ").count(),
            expects,
            "{stage}\n{text}"
        );
        assert_eq!(text, run("offline"), "{stage}");
        assert_ne!(text, run("other"), "{stage}");
        assert!(text.lines().all(|l| l.starts_with(stage)), "{text}");
    }
}

/// A node in memory behind the API trait: it keeps the ledger of the genesis block and applies
/// each submitted transaction to it, one block per transaction, with the full rules. It answers
/// `/account/details` and `/transaction/submit` as `api.md` says and nothing else. No socket is
/// opened.
struct MemoryNode<'a> {
    dev: &'a Devnet,
    chain: RefCell<(Ledger, u32)>,
    /// The validators the node's attestations show online; `None` models no pool policy.
    online: Option<BTreeSet<[u8; 32]>>,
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
                    // The pool's order: the rules of the state first, then its offline rule.
                    match Handlers.apply(
                        &context(self.dev, height),
                        &mut scratch,
                        &tx,
                        &mut BlockScope::plain(Pause::Free),
                    ) {
                        Err(error) => invalid.push(json!({ "index": index,
                            "error": { "code": 3000, "message": "transaction_refused",
                                       "retriable": false,
                                       "details": { "refusal": error.code() } } })),
                        Ok(())
                            if self.online.as_ref().is_some_and(|online| {
                                check_pool_entry(&chain.0, &tx, &Quiet, &OnlineSet(online)).is_err()
                            }) =>
                        {
                            invalid.push(json!({ "index": index,
                                "error": { "code": 3000, "message": "transaction_refused",
                                           "retriable": false,
                                           "details": { "refusal": "validator_offline" } } }));
                        }
                        Ok(()) => {
                            *chain = (scratch, height);
                            accepted.push(json!({ "hash": tx.id().to_hex() }));
                        }
                    }
                }
                json!({ "accepted": accepted, "broadcast": [], "excess": [], "invalid": invalid })
            }
            // The validators the node shows, with an attestation for those it holds one for (all of
            // them when it runs no pool policy).
            "/validator/list" => {
                let rows: Vec<(String, bool)> = (self.dev.validators.iter())
                    .zip(&self.dev.validator_accounts)
                    .map(|(name, wallet)| {
                        let attested = (self.online.as_ref())
                            .is_none_or(|online| online.contains(wallet.address.as_bytes()));
                        (name.clone(), attested)
                    })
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
fn only_the_registration_stage_registers_a_validator() {
    let fix = fixture();
    for stage in names() {
        let edge = plan_of(fix, stage, "registers", TIP);
        let registers = edge
            .phases
            .iter()
            .flat_map(|p| p.stage().items.iter())
            .any(|i| i.operation() == "VALIDATOR_REGISTER");
        assert_eq!(registers, stage == "registration-edge", "{stage}");
    }
}

#[test]
fn a_stage_that_assumes_a_genesis_account_is_stopped_when_it_is_not_there() {
    let fix = fixture();
    let cast = Cast::new("moved").expect("a cast");
    let node = MemoryNode {
        dev: &fix.dev,
        chain: RefCell::new((fix.ledger.clone(), TIP)),
        online: None,
    };
    let runner = Runner {
        api: &node,
        network: &fix.dev.name,
        pause: &|_: Duration| {},
        polls: 1,
        report: &|_: &Planned, _: &str| {},
        waited: &|_: &AttestWait| {},
    };
    let mut edge = edge::votes_edge(&fix.dev, &cast, "moved", TIP).expect("planned");
    // The genesis ledger has the validator at its genesis nonce, so the plan stands ...
    assert_eq!(
        edge.assumes,
        [(
            fix.dev.validator_accounts[0].address,
            GENESIS_VALIDATOR_NONCE
        )]
    );
    // ... and a plan that assumed another nonce is stopped before anything is posted.
    edge.assumes[0].1 = GENESIS_VALIDATOR_NONCE + 8;
    let error = runner.edge(&fix.dev, &edge).unwrap_err();
    assert!(error.to_string().contains("assumes 9"), "{error}");
}

/// The validators a node's attestations show online: exactly these.
struct OnlineSet<'a>(&'a BTreeSet<[u8; 32]>);

impl OnlineValidators for OnlineSet<'_> {
    fn is_online(&self, validator: &[u8; 32]) -> bool {
        self.0.contains(validator)
    }
}

/// Every genesis validator is attested; nobody else is.
fn genesis_online(fix: &Fixture) -> BTreeSet<[u8; 32]> {
    fix.dev
        .validator_accounts
        .iter()
        .map(|w| *w.address.as_bytes())
        .collect()
}

fn lines_of(item: &Planned) -> Vec<(u128, [u8; 32])> {
    let Operation::Transfer(transfer) = &item.tx.unsigned().operation else {
        panic!("{} is not a transfer", item.operation());
    };
    transfer
        .lines
        .iter()
        .map(|l| (l.amount, l.recipient))
        .collect()
}

fn entries_of(item: &Planned) -> Vec<String> {
    let Operation::Vote(vote) = &item.tx.unsigned().operation else {
        panic!("{} is not a vote", item.operation());
    };
    vote.entries.iter().map(|e| e.name.clone()).collect()
}

fn items(edge: &Edge) -> Vec<&Planned> {
    edge.phases
        .iter()
        .flat_map(|p| p.stage().items.iter())
        .collect()
}

/// Apply every item of `edge` in order, a block each, by the full rules; none may be refused.
fn apply_all(fix: &Fixture, edge: &Edge, ledger: &mut Ledger, mut height: u32) -> u32 {
    for item in items(edge) {
        height += 1;
        let ctx = context(&fix.dev, height);
        verify_signatures(&ctx, ledger, &item.tx).unwrap_or_else(|failure| {
            panic!("{} has a bad signature: {failure:?}", item.operation())
        });
        let result = Handlers.apply(&ctx, ledger, &item.tx, &mut BlockScope::plain(Pause::Free));
        assert!(result.is_ok(), "{}: {result:?}", item.operation());
    }
    height
}

/// The three last stages, planned for a chain at `tip` whose source account is at `source_nonce`.
fn last_plan(fix: &Fixture, stage: &str, seed: &str, tip: u32, source_nonce: u64) -> Edge {
    let cast = Cast::new(seed).expect("a cast");
    let dev = &fix.dev;
    match stage {
        "wide" => stages::wide(dev, &cast, seed, tip),
        "weight-above" => stages::weight(dev, &cast, seed, tip, source_nonce, WeightPhase::Above),
        "weight-below" => stages::weight(dev, &cast, seed, tip, source_nonce, WeightPhase::Below),
        "offline-vote" => stages::offline_vote(dev, &cast, seed, tip, source_nonce),
        other => panic!("no stage {other}"),
    }
    .expect("the stage is planned")
}

const LAST: [&str; 4] = ["wide", "weight-above", "weight-below", "offline-vote"];

#[test]
fn the_wide_stage_transfers_to_one_and_to_the_most_recipients_with_memos() {
    let fix = fixture();
    let cast = Cast::new("wide").expect("a cast");
    let (mut ledger, height) = funded(fix, &cast);
    let edge = last_plan(fix, "wide", "wide", height, 1);
    let sent = items(&edge);
    assert_eq!(sent.len(), 2);
    let (one, many) = (lines_of(sent[0]), lines_of(sent[1]));
    assert_eq!((one.len(), many.len()), (1, stages::WIDE_RECIPIENTS));
    assert_eq!(many.len(), 256);
    let distinct: BTreeSet<[u8; 32]> = many.iter().map(|(_, r)| *r).collect();
    assert_eq!(distinct.len(), 256);
    assert!(many.iter().all(|(amount, _)| *amount > 0));
    let memo = |i: usize| sent[i].tx.unsigned().memo.as_str().to_owned();
    assert!(!memo(0).is_empty() && memo(0).len() < stages::MEMO_BYTES);
    assert_eq!(memo(1).len(), stages::MEMO_BYTES);
    // Both from the first payer, nonces 1 and 2, no refusal expected.
    assert!(sent.iter().all(|i| i.sender == cast.payers[0].address));
    assert_eq!(sent.iter().map(|i| i.nonce).collect::<Vec<_>>(), [1, 2]);
    assert!(sent.iter().all(|i| i.expect.is_none()));
    // The pool takes both, and the rules admit both with every signature good.
    for item in &sent {
        assert_eq!(check_pool_entry(&ledger, &item.tx, &Quiet, &Quiet), Ok(()));
    }
    let before = balance(&ledger, &cast.payers[0].address);
    apply_all(fix, &edge, &mut ledger, height);
    assert!(balance(&ledger, &cast.payers[0].address) < before);
    for (amount, recipient) in one.iter().chain(&many) {
        let credited = balance(&ledger, &Address::from_bytes(*recipient));
        assert!(credited >= *amount, "a recipient was credited");
    }
}

#[test]
fn the_weight_stage_puts_the_voter_over_the_threshold_and_then_under_it() {
    let fix = fixture();
    let cast = Cast::new("weights").expect("a cast");
    let (mut ledger, height) = funded(fix, &cast);
    let rules = VoteWeightRules::from_params(fix.dev.params(height + 1)).expect("rules");
    let first = Name::new(&fix.dev.validators[0]).expect("a name");
    let voter = cast.payers[0].address;
    let base = take_snapshot(&ledger, &rules).expect("a snapshot");
    // The plan's threshold is the snapshot's at the genesis supply.
    let planned = stages::genesis_threshold(&fix.dev, height + 1).expect("threshold");
    assert_eq!(planned, base.threshold.units());

    let above = last_plan(fix, "weight-above", "weights", height, 1);
    let sent = items(&above);
    assert_eq!(
        sent.iter().map(|i| i.operation()).collect::<Vec<_>>(),
        ["TRANSFER", "VOTE"]
    );
    // The vote names the first genesis validator and the fewest entries.
    let names = entries_of(sent[1]);
    assert!(names.contains(&fix.dev.validators[0]));
    assert_eq!(names.len(), 20);
    assert_eq!(sent[1].sender, voter);
    let height = apply_all(fix, &above, &mut ledger, height);
    let over = take_snapshot(&ledger, &rules).expect("a snapshot");
    assert!(balance(&ledger, &voter) > over.threshold.units());
    // Over the threshold the voter carries no weight: every weight is what it was.
    assert_eq!(over.weights, base.weights);
    assert!(
        ledger.account(&voter).is_some_and(|a| a.vote().is_some()),
        "the vote is recorded"
    );

    let below = last_plan(fix, "weight-below", "weights", height, 1);
    assert_eq!(below.assumes, [(voter, 1)]);
    let sent = items(&below);
    assert_eq!((sent.len(), sent[0].nonce), (1, 2));
    apply_all(fix, &below, &mut ledger, height);
    let under = take_snapshot(&ledger, &rules).expect("a snapshot");
    assert!(balance(&ledger, &voter) <= under.threshold.units());
    assert!(balance(&ledger, &voter) > 0);
    // Under it the vote counts again: the first validator's weight is up.
    let weight = |snapshot: &heartwood_state::dpos::snapshot::Snapshot| {
        snapshot.weights.get(&first).map_or(0, |w| w.units())
    };
    assert!(weight(&under) > weight(&base));
}

/// The validators the attestations show online, and the ones a round seats: the pool expects only
/// the seated ones to be online.
struct SeatedOnline<'a> {
    online: &'a BTreeSet<[u8; 32]>,
    seated: &'a BTreeSet<[u8; 32]>,
}

impl OnlineValidators for SeatedOnline<'_> {
    fn is_online(&self, validator: &[u8; 32]) -> bool {
        self.online.contains(validator)
    }

    fn expects_online(&self, validator: &[u8; 32]) -> bool {
        self.seated.contains(validator)
    }
}

#[test]
fn a_vote_for_a_candidate_no_round_seats_is_not_judged_offline_and_one_for_a_seated_one_is() {
    let fix = fixture();
    let cast = Cast::new("offline").expect("a cast");
    let online = genesis_online(fix);
    let candidate = *cast.candidates[0].account.address.as_bytes();
    let edge = last_plan(fix, "offline-vote", "offline", TIP, 0);
    let refused = edge
        .phases
        .iter()
        .find_map(|phase| match phase {
            Phase::Refused(stage) => stage.items.first(),
            _ => None,
        })
        .expect("a refused vote");
    let mut ledger = fix.ledger.clone();
    // The confirmed phases first, so the candidate is registered as the stage expects.
    let mut height = TIP;
    for phase in &edge.phases {
        if let Phase::Confirmed(stage) = phase {
            for item in &stage.items {
                height += 1;
                let ctx = context(&fix.dev, height);
                let result = Handlers.apply(
                    &ctx,
                    &mut ledger,
                    &item.tx,
                    &mut BlockScope::plain(Pause::Free),
                );
                assert!(result.is_ok(), "{result:?}");
            }
        }
    }
    // The genesis validators are seated and attested; the candidate is neither.
    let seated = online.clone();
    let judged = |seats: &BTreeSet<[u8; 32]>| {
        let record = SeatedOnline {
            online: &online,
            seated: seats,
        };
        check_pool_entry(&ledger, &refused.tx, &Quiet, &record)
    };
    assert_eq!(judged(&seated), Ok(()), "the candidate is not seated");
    let mut with_candidate = seated;
    with_candidate.insert(candidate);
    assert_eq!(
        judged(&with_candidate),
        Err(EntryRefusal::Offline {
            validator: candidate
        }),
        "the candidate is seated and silent"
    );
}

#[test]
fn the_offline_vote_stage_is_refused_by_the_pool_and_only_by_the_pool() {
    let fix = fixture();
    let cast = Cast::new("offline").expect("a cast");
    let online = genesis_online(fix);
    let mut ledger = fix.ledger.clone();
    let edge = last_plan(fix, "offline-vote", "offline", TIP, 0);
    let candidate = &cast.candidates[0];
    let mut height = TIP;
    let mut refused = 0;
    for phase in &edge.phases {
        for item in &phase.stage().items {
            height += 1;
            let ctx = context(&fix.dev, height);
            verify_signatures(&ctx, &ledger, &item.tx).unwrap_or_else(|failure| {
                panic!("{} has a bad signature: {failure:?}", item.operation())
            });
            let pool = check_pool_entry(&ledger, &item.tx, &Quiet, &OnlineSet(&online));
            match phase {
                Phase::Confirmed(_) => {
                    assert_eq!(item.expect, None);
                    assert_eq!(pool, Ok(()), "{}", item.operation());
                    let result = Handlers.apply(
                        &ctx,
                        &mut ledger,
                        &item.tx,
                        &mut BlockScope::plain(Pause::Free),
                    );
                    assert!(result.is_ok(), "{}: {result:?}", item.operation());
                }
                Phase::Refused(_) => {
                    refused += 1;
                    assert_eq!(item.expect, Some(stages::OFFLINE_REFUSAL));
                    // The rules of the state admit it; the pool turns it away because the
                    // candidate is not attested.
                    assert_eq!(
                        pool,
                        Err(EntryRefusal::Offline {
                            validator: *candidate.account.address.as_bytes()
                        })
                    );
                    assert!(judge_unsigned(&ctx, &ledger, &item.tx).is_ok());
                    let mut scratch = ledger.clone();
                    assert!(
                        Handlers
                            .apply(
                                &ctx,
                                &mut scratch,
                                &item.tx,
                                &mut BlockScope::plain(Pause::Free)
                            )
                            .is_ok()
                    );
                    assert!(entries_of(item).contains(&candidate.name));
                    assert_eq!(entries_of(item).len(), 20);
                    // Nothing is applied: the admitted vote takes the same block and nonce.
                    height -= 1;
                }
                Phase::Pending(_) | Phase::Await(..) => {
                    unreachable!("a pool phase in a stage of this test")
                }
            }
        }
    }
    assert_eq!(refused, 1);
    let all = items(&edge);
    assert_eq!(all.len(), 4);
    assert_eq!((all[2].nonce, all[3].nonce), (1, 1));
    assert_eq!(all[2].sender, all[3].sender);
    let record = ledger.validators().get(&candidate.account.address);
    assert_eq!(record.map(|r| r.status), Some(ValidatorStatus::Active));
    // The admitted vote names the first genesis validator and no candidate.
    let admitted = entries_of(all[3]);
    assert!(admitted.contains(&fix.dev.validators[0]));
    assert!(!admitted.contains(&candidate.name));
    assert!(
        ledger
            .account(&cast.payers[0].address)
            .is_some_and(|a| a.vote().is_some())
    );
}

#[test]
fn the_last_stages_follow_their_seed_and_read_back_through_the_decoder() {
    let fix = fixture();
    let rules = tx_rules(fix.dev.params(TIP + 1));
    for stage in LAST {
        let bytes = |seed: &str| bytes_of(&last_plan(fix, stage, seed, TIP, 1));
        let first = bytes("one");
        assert_eq!(first, bytes("one"), "{stage}");
        assert_ne!(first, bytes("two"), "{stage}");
        for raw in &first {
            let read: Transaction<Operation> = Transaction::decode(raw, &rules).expect("decodes");
            assert_eq!(read.bytes(), raw.as_slice(), "{stage}");
        }
    }
}

#[test]
fn only_the_registration_stages_register_a_validator() {
    let fix = fixture();
    // The offline-vote stage runs after the check of the validator scenario that counts the
    // generator's registrations; the stages before it register none.
    let registers = |edge: &Edge| {
        items(edge)
            .iter()
            .any(|i| i.operation() == "VALIDATOR_REGISTER")
    };
    for stage in names() {
        assert_eq!(
            registers(&plan_of(fix, stage, "registers", TIP)),
            stage == "registration-edge",
            "{stage}"
        );
    }
    for stage in LAST {
        assert_eq!(
            registers(&last_plan(fix, stage, "registers", TIP, 1)),
            stage == "offline-vote",
            "{stage}"
        );
    }
}

#[test]
fn a_node_in_memory_runs_the_last_stages_and_the_refusal_agrees() {
    let fix = fixture();
    let online = genesis_online(fix);
    for stage in ["wide", "weight", "offline-vote"] {
        let seed = format!("memory-{stage}");
        let cast = Cast::new(&seed).expect("a cast");
        let node = MemoryNode {
            dev: &fix.dev,
            chain: RefCell::new((fix.ledger.clone(), TIP)),
            online: Some(online.clone()),
        };
        let runner = Runner {
            api: &node,
            network: &fix.dev.name,
            pause: &|_: Duration| {},
            polls: 3,
            report: &|_: &Planned, _: &str| {},
            waited: &|_: &AttestWait| {},
        };
        runner.check_fresh(&fix.dev, &cast, 0).expect("fresh");
        let mut source_nonce = 0;
        if stage != "offline-vote" {
            let fund = plan::fund(&fix.dev, &cast, TIP, 0).expect("fund");
            assert_eq!(runner.post(&fix.dev, &fund).expect("posted").accepted, 1);
            runner.confirm(&fix.dev, &fund).expect("confirmed");
            source_nonce = 1;
        }
        let tip = node.chain.borrow().1;
        let plans: Vec<Edge> = match stage {
            "weight" => vec![
                last_plan(fix, "weight-below", &seed, tip, source_nonce),
                last_plan(fix, "weight-above", &seed, tip, source_nonce),
                last_plan(fix, "weight-below", &seed, tip, source_nonce),
            ],
            other => vec![last_plan(fix, other, &seed, tip, source_nonce)],
        };
        for (at, edge) in plans.iter().enumerate() {
            let outcome = runner.edge(&fix.dev, edge);
            if stage == "weight" && at == 0 {
                // The second half before the first is stopped before anything is posted.
                let error = outcome.unwrap_err();
                assert!(error.to_string().contains("assumes 1"), "{error}");
                continue;
            }
            let verdicts = outcome.expect("the stage runs");
            let refusals = edge
                .phases
                .iter()
                .filter(|p| matches!(p, Phase::Refused(_)))
                .map(|p| p.stage().items.len())
                .sum::<usize>();
            assert_eq!(verdicts.len(), refusals, "{stage}");
            assert!(verdicts.iter().all(|v| v.agrees()), "{stage}: {verdicts:?}");
        }
    }
}

#[test]
fn the_offline_command_prints_the_last_stages_with_the_refusals_they_expect() {
    let fix = fixture();
    let binary = env!("CARGO_BIN_EXE_heartwood-txgen");
    let dir = fix.dir.to_str().expect("a path");
    let cases: [(&[&str], usize, usize); 4] = [
        (&["wide"], 2, 0),
        (&["weight", "--phase", "above"], 2, 0),
        (&["weight", "--phase", "below"], 1, 0),
        (&["offline-vote"], 4, 1),
    ];
    for (command, transactions, expects) in cases {
        let run = |seed: &str| {
            let out = Command::new(binary)
                .args(["--dir", dir, "--offline", "--tip", "1", "--seed", seed])
                .args(command)
                .output()
                .expect("the generator runs");
            assert!(out.status.success(), "{command:?}: {out:?}");
            String::from_utf8(out.stdout).expect("text")
        };
        let text = run("offline");
        assert_eq!(text.lines().count(), transactions, "{command:?}\n{text}");
        assert_eq!(text.matches("\texpects ").count(), expects, "{text}");
        assert_eq!(text, run("offline"), "{command:?}");
        assert_ne!(text, run("other"), "{command:?}");
    }
    // The weight stage needs its half named.
    let out = Command::new(binary)
        .args(["--dir", dir, "--offline", "--tip", "1", "weight"])
        .output()
        .expect("the generator runs");
    assert!(!out.status.success());
}

/// A node whose attestations arrive one by one: each time its validator list is read it shows one
/// more validator with an attestation, from `shown` on. Everything else is the memory node's.
struct Arriving<'a> {
    inner: MemoryNode<'a>,
    shown: RefCell<usize>,
    lists: RefCell<u32>,
}

impl Api for Arriving<'_> {
    fn post(&self, route: &str, body: &str) -> heartwood_txgen::Result<Reply> {
        let reply = self.inner.post(route, body)?;
        if route != "/validator/list" {
            return Ok(reply);
        }
        let request: Value = serde_json::from_str(body).expect("a request the generator wrote");
        let offset = usize::try_from(request["offset"].as_u64().unwrap_or(0)).expect("an offset");
        let mut answer: Value = serde_json::from_str(&reply.body).expect("an answer");
        let shown = *self.shown.borrow();
        for (at, row) in answer["validators"]
            .as_array_mut()
            .expect("a list")
            .iter_mut()
            .enumerate()
        {
            if offset + at >= shown {
                row.as_object_mut().expect("a row").remove("attestation");
            }
        }
        // The pass over the pages of one read counts once.
        if offset == 0 {
            *self.lists.borrow_mut() += 1;
            *self.shown.borrow_mut() += 1;
        }
        Ok(Reply {
            status: reply.status,
            body: answer.to_string(),
        })
    }
}

/// The stages that vote wait, before they post, until the node shows an attestation for every
/// validator their votes name, and then vote for all of them: the 53-entry vote of `votes-edge`
/// is posted whole and admitted, after one asking more for each validator that had none, and the
/// wait is reported.
#[test]
fn a_stage_that_votes_waits_for_the_attestations_it_names_and_votes_for_all_of_them() {
    let fix = fixture();
    let cast = Cast::new("arriving").expect("a cast");
    let seats = fix.dev.validators.len();
    let first = seats - 13;
    let node = Arriving {
        inner: MemoryNode {
            dev: &fix.dev,
            chain: RefCell::new((fix.ledger.clone(), TIP)),
            online: Some(genesis_online(fix)),
        },
        shown: RefCell::new(first),
        lists: RefCell::new(0),
    };
    let pauses = RefCell::new(Vec::new());
    let pause = |time: Duration| pauses.borrow_mut().push(time);
    let waits = RefCell::new(Vec::new());
    let waited = |wait: &AttestWait| waits.borrow_mut().push(wait.clone());
    let runner = Runner {
        api: &node,
        network: &fix.dev.name,
        pause: &pause,
        polls: 20,
        report: &|_: &Planned, _: &str| {},
        waited: &waited,
    };
    let fund = plan::fund(&fix.dev, &cast, TIP, 0).expect("fund");
    assert_eq!(runner.post(&fix.dev, &fund).expect("posted").accepted, 1);
    assert!(
        waits.borrow().is_empty(),
        "a stage with no vote waits for nothing"
    );
    assert_eq!(*node.lists.borrow(), 0);
    runner.confirm(&fix.dev, &fund).expect("confirmed");
    let tip = node.inner.chain.borrow().1;
    let edge = plan_of(fix, "votes-edge", "arriving", tip);
    let most = items(&edge)
        .into_iter()
        .map(|item| entries_of(item).len())
        .max()
        .expect("a vote");
    assert_eq!(most, seats, "the stage votes for every genesis validator");
    let verdicts = runner.edge(&fix.dev, &edge).expect("the stage runs");
    assert!(verdicts.iter().all(|v| v.agrees()), "{verdicts:?}");
    let waits = waits.borrow();
    let wait = waits
        .iter()
        .find(|wait| wait.stage == "votes-edge")
        .expect("the voting phase waited");
    let names = &fix.dev.validators;
    assert_eq!(wait.named, seats);
    assert_eq!(wait.missing_first, {
        let mut late: Vec<String> = names[first..].to_vec();
        late.sort();
        late
    });
    assert_eq!(wait.polls, 13, "one more validator is shown at each asking");
    assert_eq!(
        pauses.borrow().iter().filter(|p| **p == POLL).count(),
        13,
        "the wait is the runner's own poll, never a fixed sleep"
    );
    // The plan's vote names all of them, and the phase was admitted whole (the edge run returned).
    let voted = items(&edge)
        .iter()
        .any(|item| entries_of(item).len() == seats);
    assert!(voted);
}

/// When the node never shows the attestations, the stage is not posted and the error names the
/// validators still missing.
#[test]
fn a_stage_that_votes_gives_up_when_the_node_never_shows_an_attestation_and_names_who_is_missing() {
    let fix = fixture();
    let node = Arriving {
        inner: MemoryNode {
            dev: &fix.dev,
            chain: RefCell::new((fix.ledger.clone(), TIP)),
            online: Some(genesis_online(fix)),
        },
        shown: RefCell::new(0),
        lists: RefCell::new(0),
    };
    // Each asking shows one more validator: the 3 askings of 2 polls show 2 before the last.
    let runner = Runner {
        api: &node,
        network: &fix.dev.name,
        pause: &|_: Duration| {},
        polls: 2,
        report: &|_: &Planned, _: &str| panic!("nothing is posted"),
        waited: &|_: &AttestWait| panic!("no wait is over"),
    };
    let edge = plan_of(fix, "votes-edge", "never", TIP);
    let stage = edge.phases[0].stage();
    let error = runner.post(&fix.dev, stage).unwrap_err().to_string();
    let seats = fix.dev.validators.len();
    assert!(
        error.contains(&format!("votes for {seats} validators")),
        "{error}"
    );
    assert!(
        error.contains(&format!("no attestation for {} of them", seats - 2)),
        "{error}"
    );
    let mut late: Vec<&String> = fix.dev.validators[2..].iter().collect();
    late.sort();
    assert!(error.contains(late[0].as_str()), "{error}");
    assert!(
        error.contains(&format!("and {} more", seats - 2 - 20)),
        "{error}"
    );
}
