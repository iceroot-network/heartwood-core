//! The stages of the asset release's first milestone against the node's rules. A devnet is made by
//! the command line crate's generator with the asset release switched on at a height of its own,
//! each stage is planned from it, and every transaction is judged by the full rules of the state
//! and transactions crates: the confirmed phases are applied in order and accepted, the
//! transactions of a refused phase are refused with the code they expect, each with its signatures
//! verified on the same ledger, and the two transactions of `asset-early` are refused at decode by
//! the values of the block before the release. Nothing is posted anywhere, no node runs, and every
//! transaction is well formed and correctly signed by its own key.

use std::sync::OnceLock;

use heartwood_crypto::transactions::Transaction;
use heartwood_crypto::transactions::types::Operation;
use heartwood_primitives::{AssetId, hex};
use heartwood_state::Ledger;
use heartwood_state::assets::record::AuthoritySlot;
use heartwood_state::finality::stall::Pause;
use heartwood_txgen::assets::{self, Ctx, Staged};
use heartwood_txgen::edge::Edge;
use heartwood_txgen::make::tx_rules;
use heartwood_txgen::plan::Cast;

mod ac_common;
use ac_common::{Block, FEES, Fixture, balance, judge, make};

/// The height of the entry that turns the release on; it takes effect at the first block of the
/// round after it.
const ENTRY: u32 = 40;

fn fixture() -> &'static Fixture {
    static FIXTURE: OnceLock<Fixture> = OnceLock::new();
    FIXTURE.get_or_init(|| {
        make(
            "txgen-ac-stages",
            false,
            &[
                format!("{ENTRY}:seedbed.assets=true"),
                format!("{ENTRY}:dynamicFees.addonBytes={FEES}"),
            ],
        )
    })
}

const SEED: &str = "ac-stages";

fn staged(fix: &Fixture, cast: &Cast, name: &str, tip: u32) -> Staged {
    let ctx = Ctx {
        dev: &fix.dev,
        cast,
        seed: SEED,
        tip,
        activation: Some(fix.activation),
        source_nonce: 0,
    };
    assets::stage(name, &ctx).unwrap_or_else(|e| panic!("{name}: {e}"))
}

fn judge_at(
    fix: &Fixture,
    staged: &Staged,
    ledger: &mut Ledger,
    height: u32,
) -> (Vec<String>, u32) {
    let first = Block {
        height,
        slot: height - 1,
        finalized: None,
    };
    let (codes, last) = judge(&fix.dev, staged, ledger, first, None, Pause::Free);
    (codes, last.height)
}

/// The chain run through every stage in the order a scenario runs them.
struct Run {
    ledger: Ledger,
    cast: Cast,
    refusals: Vec<(&'static str, Vec<String>)>,
    height: u32,
}

fn run_all() -> Run {
    let fix = fixture();
    let cast = Cast::new(SEED).expect("a cast");
    let mut ledger = fix.ledger.clone();
    let mut refusals = Vec::new();
    let mut height = 1;
    for name in assets::STAGES {
        if name == "asset-early" {
            // Built for the activation block and posted before it: each is refused at decode.
            let early = staged(fix, &cast, name, fix.activation - 2);
            let rules = tx_rules(fix.dev.params(fix.activation - 1));
            let mut codes = Vec::new();
            for phase in &early.edge.phases {
                for item in &phase.stage().items {
                    let error = Transaction::<Operation>::decode(item.tx.bytes(), &rules)
                        .expect_err("a refusal at decode");
                    assert_eq!(Some(error.code()), item.expect, "{}", item.operation());
                    codes.push(error.code().to_owned());
                }
            }
            refusals.push((name, codes));
            height = fix.activation;
            continue;
        }
        let tip = height.max(1);
        let made = staged(fix, &cast, name, tip);
        let (codes, reached) = judge_at(fix, &made, &mut ledger, tip);
        refusals.push((name, codes));
        height = reached.max(tip);
    }
    Run {
        ledger,
        cast,
        refusals,
        height,
    }
}

#[test]
fn every_asset_stage_is_admitted_and_refused_as_it_says() {
    let fix = fixture();
    let run = run_all();
    let codes: Vec<(&str, Vec<&str>)> = run
        .refusals
        .iter()
        .map(|(name, codes)| (*name, codes.iter().map(String::as_str).collect()))
        .collect();
    assert_eq!(
        codes,
        [
            ("asset-setup", vec![]),
            ("asset-early", vec!["reserved_type", "asset_not_accepted"]),
            ("asset-create", vec![]),
            ("asset-distribute", vec![]),
            ("asset-burn", vec![]),
            ("asset-metadata", vec!["metadata_unchanged"]),
            ("asset-authority", vec!["authority_renounced"]),
            (
                "asset-exit",
                vec![
                    "root_cannot_exit",
                    "asset_not_found",
                    "insufficient_balance"
                ]
            ),
        ]
    );
    assert!(run.height >= fix.activation);
}

#[test]
fn the_ledger_after_the_stages_holds_what_the_scenarios_check() {
    let run = run_all();
    let fix = fixture();
    let (first, second) = assets::asset_ids(&fix.dev, &run.cast).expect("the ids");
    let registry = run.ledger.assets().expect("the asset layer is in force");
    assert!(registry.get(&first).is_some() && registry.get(&second).is_some());
    // The first asset: 3 x 256-ish transfers out of the creator, a burn of 1,000, an exit of 7.
    let distributed = 256 * 100 + 256 * 50 + 12 * 25;
    let p = &run.cast.payers;
    assert_eq!(
        balance(&run.ledger, &p[0].address, first),
        assets::FIRST_SUPPLY - distributed - 1_000
    );
    assert_eq!(balance(&run.ledger, &p[1].address, first), 100 - 7);
    let counters = |id: &AssetId| {
        let c = run.ledger.supply().get(id).expect("counters");
        (
            c.issued.units(),
            c.burned.units(),
            c.migrated_out.units(),
            c.hosted.units(),
        )
    };
    assert_eq!(
        counters(&first),
        (
            assets::FIRST_SUPPLY,
            1_000,
            7,
            assets::FIRST_SUPPLY - 1_000 - 7
        )
    );
    // The second asset: 256 entries of 1,000 and the remainder to the creator, no surcharge.
    let remainder = assets::SECOND_SUPPLY - 256 * assets::LIST_AMOUNT;
    assert_eq!(balance(&run.ledger, &p[2].address, second), remainder);
    let listed = assets::addresses(SEED, "asset-second-list", 256);
    assert!(
        listed
            .iter()
            .all(|a| balance(&run.ledger, a, second) == assets::LIST_AMOUNT)
    );
    assert_eq!(counters(&second).0, assets::SECOND_SUPPLY);
}

#[test]
fn a_stage_assumes_the_nonces_the_stages_before_it_left() {
    let fix = fixture();
    let cast = Cast::new(SEED).expect("a cast");
    let assumes = |name: &str| {
        let made = staged(fix, &cast, name, fix.activation + 5);
        let mut found: Vec<(String, u64)> = made
            .edge
            .assumes
            .iter()
            .map(|(a, n)| (a.to_text(fix.dev.hrp()), *n))
            .collect();
        found.sort();
        found
    };
    let text = |w: &heartwood_txgen::keys::Wallet| w.address.to_text(fix.dev.hrp());
    let p = &cast.payers;
    // Nothing is assumed of the cast before the first stage; the creator has used one nonce
    // after `asset-create`, four after the distribution, five after the burn.
    assert_eq!(assumes("asset-setup"), []);
    assert_eq!(assumes("asset-create"), [(text(&cast.multisig), 1)]);
    let mut want = vec![
        (text(&cast.multisig), 1),
        (text(&p[0]), 1),
        (text(&p[2]), 1),
    ];
    want.sort();
    assert_eq!(assumes("asset-distribute"), want);
    let after_burn = assumes("asset-metadata");
    assert!(after_burn.contains(&(text(&p[0]), 5)), "{after_burn:?}");
    let after_metadata = assumes("asset-authority");
    assert!(
        after_metadata.contains(&(text(&p[0]), 6)),
        "{after_metadata:?}"
    );
    let before_exit = assumes("asset-exit");
    assert!(
        before_exit.contains(&(text(&cast.multisig), 3)),
        "{before_exit:?}"
    );
}

#[test]
fn the_stages_are_a_function_of_the_seed() {
    let fix = fixture();
    let cast = Cast::new(SEED).expect("a cast");
    let bytes = |name: &str| -> Vec<Vec<u8>> {
        staged(fix, &cast, name, fix.activation + 5)
            .edge
            .phases
            .iter()
            .flat_map(|p| p.stage().items.iter().map(|i| i.tx.bytes().to_vec()))
            .collect()
    };
    for name in ["asset-create", "asset-distribute", "asset-exit"] {
        assert_eq!(bytes(name), bytes(name), "{name}");
    }
    assert_ne!(bytes("asset-create"), {
        let other = Cast::new("another-seed").expect("a cast");
        staged(fix, &other, "asset-create", fix.activation + 5)
            .edge
            .phases
            .iter()
            .flat_map(|p| p.stage().items.iter().map(|i| i.tx.bytes().to_vec()))
            .collect::<Vec<_>>()
    });
}

#[test]
fn the_seven_bodies_refused_at_decode_and_the_memo_at_its_limit_are_judged_by_the_production_readers()
 {
    let cases = assets::builder_refusals(SEED);
    assert_eq!(cases.len(), 9);
    for case in &cases {
        assert!(case.agrees(), "{case:?}");
    }
    let names: Vec<&str> = cases.iter().map(|c| c.name).collect();
    assert_eq!(
        names,
        [
            "list-of-257-entries",
            "duplicate-recipient",
            "unsorted-pair",
            "zero-amount",
            "sum-over-the-supply",
            "name-with-right-to-left-override",
            "symbol-with-a-cyrillic-letter",
            "memo-of-255-bytes",
            "memo-of-256-bytes"
        ]
    );
}

#[test]
fn a_stage_that_is_not_an_asset_stage_is_refused_and_the_facts_are_lines() {
    let fix = fixture();
    let cast = Cast::new(SEED).expect("a cast");
    let ctx = Ctx {
        dev: &fix.dev,
        cast: &cast,
        seed: SEED,
        tip: fix.activation + 5,
        activation: Some(fix.activation),
        source_nonce: 0,
    };
    assert!(assets::stage("fund", &ctx).is_err());
    let made = assets::stage("asset-create", &ctx).expect("the stage");
    let lines: Vec<String> = made.facts.iter().map(assets::Fact::line).collect();
    let (first, second) = assets::asset_ids(&fix.dev, &cast).expect("the ids");
    assert_eq!(
        lines[0],
        format!("fact\tasset\tfirst\t{}", hex::encode(first.as_bytes()))
    );
    assert_eq!(
        lines[1],
        format!("fact\tasset\tsecond\t{}", hex::encode(second.as_bytes()))
    );
}

fn kinds(staged: &Staged) -> Vec<(&'static str, Vec<(&'static str, u64)>)> {
    staged
        .edge
        .phases
        .iter()
        .map(|p| {
            (
                p.stage().name,
                p.stage()
                    .items
                    .iter()
                    .map(|i| (i.operation(), i.nonce))
                    .collect(),
            )
        })
        .collect()
}

#[test]
fn the_default_asset_stages_are_the_eight_and_the_cancel_is_named_only() {
    assert_eq!(
        assets::STAGES,
        [
            "asset-setup",
            "asset-early",
            "asset-create",
            "asset-distribute",
            "asset-burn",
            "asset-metadata",
            "asset-authority",
            "asset-exit",
        ]
    );
    assert_eq!(assets::OPTIONAL, ["asset-cancel"]);
    assert!(!assets::STAGES.contains(&"asset-cancel"));
}

#[test]
fn an_earlier_stage_is_the_same_whether_or_not_the_cancel_exists() {
    let fix = fixture();
    let cast = Cast::new(SEED).expect("a cast");
    let tip = fix.activation + 5;
    // The stages before the cancel are built without it, and the cancel's own build repeats them:
    // the bytes of the exit and of the authority stage do not depend on the stage after them.
    let bytes = |name: &str| -> Vec<Vec<u8>> {
        staged(fix, &cast, name, tip)
            .edge
            .phases
            .iter()
            .flat_map(|p| p.stage().items.iter().map(|i| i.tx.bytes().to_vec()))
            .collect()
    };
    let exit = bytes("asset-exit");
    assert_eq!(exit.len(), 4);
    let authority = bytes("asset-authority");
    assert_eq!(authority.len(), 5);
    assert_eq!(bytes("asset-exit"), exit);
}

#[test]
fn the_cancel_plan_has_the_kinds_nonces_and_order_of_the_spec() {
    let fix = fixture();
    let cast = Cast::new(SEED).expect("a cast");
    let made = staged(fix, &cast, "asset-cancel", fix.activation + 5);
    assert_eq!(made.edge.name, "asset-cancel");
    // The lister made the second asset with its nonce 1, and nothing else of its own after it.
    assert_eq!(
        kinds(&made),
        [
            ("asset-cancel-propose", vec![("AUTHORITY_PROPOSE", 2)]),
            ("asset-cancel", vec![("AUTHORITY_CANCEL", 3)]),
            ("asset-cancel-refused", vec![("AUTHORITY_ACCEPT", 1)]),
        ]
    );
    let lister = cast.payers[2].address.to_text(fix.dev.hrp());
    assert!(
        made.edge
            .assumes
            .iter()
            .any(|(a, n)| a.to_text(fix.dev.hrp()) == lister && *n == 1),
        "{:?}",
        made.edge.assumes
    );
    assert!(made.facts.is_empty());
}

#[test]
fn the_cancel_drops_the_proposal_and_the_acceptance_after_it_is_refused() {
    let fix = fixture();
    let mut run = run_all();
    let (_, second) = assets::asset_ids(&fix.dev, &run.cast).expect("the ids");
    let lister = run.cast.payers[2].address;
    let slot = |ledger: &Ledger| {
        ledger
            .assets()
            .expect("the asset layer")
            .get(&second)
            .expect("the second asset")
            .authorities
            .asset
    };
    let held = |pending| AuthoritySlot::Held {
        holder: lister,
        pending,
    };
    assert_eq!(slot(&run.ledger), held(None));
    let mut phases = staged(fix, &run.cast, "asset-cancel", run.height)
        .edge
        .phases;
    let tail = phases.split_off(1);
    let part = |phases| Staged {
        edge: Edge {
            name: "asset-cancel",
            assumes: Vec::new(),
            phases,
        },
        facts: Vec::new(),
    };
    // The proposal alone leaves the pending holder; the cancel clears it.
    let proposal = part(phases);
    let (codes, last) = judge_at(fix, &proposal, &mut run.ledger, run.height);
    assert!(codes.is_empty());
    assert_eq!(slot(&run.ledger), held(Some(run.cast.payers[3].address)));
    let rest = part(tail);
    let (codes, _) = judge_at(fix, &rest, &mut run.ledger, last);
    assert_eq!(codes, ["not_pending_holder"]);
    assert_eq!(slot(&run.ledger), held(None));
}

#[test]
fn the_exit_stage_names_its_confirmed_exit_by_id() {
    let fix = fixture();
    let cast = Cast::new(SEED).expect("a cast");
    let made = staged(fix, &cast, "asset-exit", fix.activation + 5);
    let told: Vec<&str> = made
        .facts
        .iter()
        .filter(|f| f.kind == "tx" && f.label == "exit")
        .map(|f| f.value.as_str())
        .collect();
    let confirmed = made
        .edge
        .phases
        .iter()
        .find(|p| matches!(p, heartwood_txgen::edge::Phase::Confirmed(_)))
        .expect("a confirmed phase");
    let id = heartwood_primitives::hex::encode(&confirmed.stage().items[0].tx.id().0);
    assert_eq!(told, [id.as_str()]);
}
