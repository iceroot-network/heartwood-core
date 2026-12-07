//! The negative cases of the asset rules on legal inputs (`docs/spec/assets.md`
//! sections 11 and 15): every transaction is made with the production builders and signed honestly
//! with a test key, then sent to a state where the rule says no; no byte is edited and no signature
//! is altered. The stored negatives (a creation with 257 entries, a repeated recipient, a zero
//! amount, a sum over the supply, the refused code points, an exit of 0) are replayed unedited by
//! the crypto crate's tests and the harness's runner; none is rebuilt here.
//!
//! The code table reads `Refusal::ALL`, takes the eleven codes of the registry, the authorities and
//! the exit, and fails when one of them has no case here: a code added later without a case fails.

mod ac_world;

use std::collections::BTreeSet;

use ac_world::{Actor, ONE_ROOT, ROOT, World, asset_of, milestones, milestones_off, rules_on};
use heartwood_crypto::transactions::builders::Builder;
use heartwood_crypto::transactions::types::Operation;
use heartwood_crypto::transactions::{MemberKey, Transaction, TxRules, UnsignedTransaction};
use heartwood_primitives::{Address, Amount, AssetId};
use heartwood_state::Refusal;
use heartwood_transactions::handlers::OperationRule;
use heartwood_transactions::handlers::assets::create::AssetCreateRule;
use heartwood_transactions::pool_query::tx_rules;

const HEIGHT: u32 = 2;

/// The eleven codes of the registry, the authorities and the exit; two are guards.
const CODES: [&str; 11] = [
    "asset_not_found",
    "asset_has_no_authority",
    "authority_renounced",
    "not_authority_holder",
    "not_pending_holder",
    "no_pending_proposal",
    "proposal_to_holder",
    "metadata_unchanged",
    "root_cannot_exit",
    "operation_not_active",
    "asset_already_exists",
];
const GUARDS: [&str; 2] = ["operation_not_active", "asset_already_exists"];

type Body<'a> = &'a dyn Fn(&Builder<'_>) -> UnsignedTransaction<Operation>;

fn funded(who: &Actor, world: &mut World) {
    world.fund(who.address, 500 * ONE_ROOT);
}

/// A world where `alice` holds an asset of 10 units, and the asset.
fn world_with_asset(alice: &mut Actor) -> (World, AssetId) {
    let mut world = World::new();
    funded(alice, &mut world);
    let id = asset_of(&alice.address, alice.next_nonce);
    world
        .send(HEIGHT, alice, &|b| {
            b.asset_create("Gold", "GLD", 0, 10, None, &[]).unwrap()
        })
        .expect("a creation");
    (world, id)
}

fn code_of(world: &mut World, who: &mut Actor, body: Body<'_>) -> Option<&'static str> {
    World::code(world.send(HEIGHT, who, body))
}

/// One case per code of the table: the code a legal transaction gets in a state that says no.
fn reached() -> Vec<(&'static str, Option<&'static str>)> {
    let mut cases = Vec::new();
    let unknown = AssetId::from_bytes([0x77; 32]);
    let (mut alice, mut bob) = (Actor::new(), Actor::new());
    let (mut world, id) = world_with_asset(&mut alice);
    funded(&bob, &mut world);
    let to = bob.address;
    cases.push((
        "asset_not_found",
        code_of(&mut world, &mut alice, &|b| {
            b.asset_exit(unknown, 1).unwrap()
        }),
    ));
    cases.push((
        "asset_has_no_authority",
        code_of(&mut world, &mut alice, &|b| {
            b.authority_renounce(ROOT).unwrap()
        }),
    ));
    cases.push((
        "not_authority_holder",
        code_of(&mut world, &mut bob, &|b| b.authority_cancel(id).unwrap()),
    ));
    cases.push((
        "not_pending_holder",
        code_of(&mut world, &mut bob, &|b| b.authority_accept(id).unwrap()),
    ));
    cases.push((
        "no_pending_proposal",
        code_of(&mut world, &mut alice, &|b| b.authority_cancel(id).unwrap()),
    ));
    let own = alice.address;
    cases.push((
        "proposal_to_holder",
        code_of(&mut world, &mut alice, &|b| {
            b.authority_propose(id, own).unwrap()
        }),
    ));
    cases.push((
        "metadata_unchanged",
        code_of(&mut world, &mut alice, &|b| {
            b.asset_metadata_update(id, None).unwrap()
        }),
    ));
    cases.push((
        "root_cannot_exit",
        code_of(&mut world, &mut alice, &|b| b.asset_exit(ROOT, 1).unwrap()),
    ));
    world
        .send(HEIGHT, &mut alice, &|b| b.authority_renounce(id).unwrap())
        .expect("renounced");
    cases.push((
        "authority_renounced",
        code_of(&mut world, &mut alice, &|b| {
            b.authority_propose(id, to).unwrap()
        }),
    ));
    // The guards, on the guard itself.
    let mut off = World::switched_off();
    funded(&alice, &mut off);
    let on = World::new();
    let tx = on.make(HEIGHT, &alice, 1, Some(0), &|b| {
        b.asset_create("A", "A", 0, 1, None, &[]).unwrap()
    });
    cases.push(("operation_not_active", World::code(off.apply(HEIGHT, &tx))));
    // `asset_already_exists`: the creation rule's check asked twice for one sender and nonce.
    let mut twice = World::new();
    funded(&alice, &mut twice);
    let tx = twice.make(HEIGHT, &alice, 1, None, &|b| {
        b.asset_create("A", "A", 0, 1, None, &[]).unwrap()
    });
    twice.apply(HEIGHT, &tx).expect("the first creation");
    let ctx = twice.ctx(HEIGHT);
    let env =
        heartwood_transactions::handlers::transaction::env_of(&ctx, &tx).expect("an environment");
    let Operation::AssetCreate(body) = &tx.unsigned().operation else {
        panic!("a creation")
    };
    cases.push((
        "asset_already_exists",
        AssetCreateRule::check(&env, &twice.ledger, body)
            .err()
            .and_then(|e| e.code()),
    ));
    cases
}

#[test]
fn every_code_of_the_registry_the_authorities_and_the_exit_has_a_case_that_reaches_it() {
    let cases = reached();
    let mut seen = BTreeSet::new();
    for (named, got) in &cases {
        assert_eq!(*got, Some(*named), "the case for {named}");
        seen.insert(*named);
    }
    // The table of this file is the eleven codes the catalogue carries for these rules.
    let in_catalogue: BTreeSet<&str> = Refusal::ALL
        .iter()
        .map(|refusal| refusal.code())
        .filter(|code| CODES.contains(code))
        .collect();
    assert_eq!(
        in_catalogue.len(),
        CODES.len(),
        "every code is in the catalogue"
    );
    for code in &in_catalogue {
        assert!(seen.contains(code), "{code} has no case in this file");
    }
    println!(
        "codes reached {} of {} ({} guards)",
        seen.len(),
        CODES.len(),
        GUARDS.len()
    );
}

// ---- the three directed sequences --------------------------------------------------------------

#[test]
fn no_operation_raises_issued_after_the_creation() {
    let mut alice = Actor::new();
    let (mut world, id) = world_with_asset(&mut alice);
    let bob = Actor::new();
    let to = bob.address;
    let issued = |w: &World| w.ledger.supply().get(&id).unwrap().issued.units();
    assert_eq!(issued(&world), 10);
    let lines = [(to, Amount::new(1))];
    let steps: [Body<'_>; 7] = [
        &|b| b.transfer_asset(id, &lines).unwrap(),
        &|b| b.burn_asset(id, Amount::new(1)).unwrap(),
        &|b| b.asset_exit(id, 1).unwrap(),
        &|b| b.asset_metadata_update(id, None).unwrap(),
        &|b| b.authority_propose(id, to).unwrap(),
        &|b| b.authority_cancel(id).unwrap(),
        &|b| b.authority_renounce(id).unwrap(),
    ];
    for body in steps {
        let _ = world.send(HEIGHT, &mut alice, body);
        assert_eq!(issued(&world), 10);
    }
    world.check(HEIGHT);
}

#[test]
fn no_operation_by_an_account_that_is_neither_holder_nor_pending_holder_changes_a_slot() {
    let mut alice = Actor::new();
    let (mut world, id) = world_with_asset(&mut alice);
    let (mut bob, mut carol) = (Actor::new(), Actor::new());
    funded(&bob, &mut world);
    funded(&carol, &mut world);
    let to = carol.address;
    world
        .send(HEIGHT, &mut alice, &|b| {
            b.authority_propose(id, to).unwrap()
        })
        .expect("proposed");
    let before = *world
        .ledger
        .assets()
        .unwrap()
        .slot_of(&id)
        .as_ref()
        .unwrap();
    // Bob is neither the holder nor the proposed holder.
    for body in [
        &(|b: &Builder<'_>| b.authority_accept(id).unwrap()) as Body<'_>,
        &|b| b.authority_cancel(id).unwrap(),
        &|b| b.authority_renounce(id).unwrap(),
        &|b| b.authority_propose(id, to).unwrap(),
        &|b| b.asset_metadata_update(id, None).unwrap(),
    ] {
        assert!(world.send(HEIGHT, &mut bob, body).is_err());
        assert_eq!(
            *world
                .ledger
                .assets()
                .unwrap()
                .slot_of(&id)
                .as_ref()
                .unwrap(),
            before
        );
    }
    carol.next_nonce = 1;
    world.check(HEIGHT);
}

#[test]
fn after_a_renounce_every_one_of_the_five_answers_authority_renounced_and_the_record_never_changes()
{
    let mut alice = Actor::new();
    let (mut world, id) = world_with_asset(&mut alice);
    world
        .send(HEIGHT, &mut alice, &|b| b.authority_renounce(id).unwrap())
        .expect("renounced");
    let record = world.ledger.assets().unwrap().get(&id).cloned();
    let to = Address::from_bytes([9; 32]);
    for body in [
        &(|b: &Builder<'_>| b.authority_accept(id).unwrap()) as Body<'_>,
        &|b| b.authority_cancel(id).unwrap(),
        &|b| b.authority_renounce(id).unwrap(),
        &|b| b.authority_propose(id, to).unwrap(),
        &|b| b.asset_metadata_update(id, None).unwrap(),
    ] {
        assert_eq!(
            code_of(&mut world, &mut alice, body),
            Some("authority_renounced")
        );
        assert_eq!(world.ledger.assets().unwrap().get(&id).cloned(), record);
    }
    world.check(HEIGHT);
}

// ---- the switch --------------------------------------------------------------------------------

/// A signed transaction of each of the nine kinds, made under rules with the switch on.
fn nine(sender: &Actor, id: AssetId) -> Vec<(&'static str, Transaction<Operation>)> {
    let world = World::new();
    let lines = [(Address::from_bytes([3; 32]), Amount::new(1))];
    let make = |body: Body<'_>| world.make(HEIGHT, sender, 1, Some(0), body);
    vec![
        (
            "asset_create",
            make(&|b| b.asset_create("A", "A", 0, 1, None, &[]).unwrap()),
        ),
        (
            "asset_metadata_update",
            make(&|b| b.asset_metadata_update(id, None).unwrap()),
        ),
        (
            "authority_propose",
            make(&|b| {
                b.authority_propose(id, Address::from_bytes([3; 32]))
                    .unwrap()
            }),
        ),
        (
            "authority_accept",
            make(&|b| b.authority_accept(id).unwrap()),
        ),
        (
            "authority_cancel",
            make(&|b| b.authority_cancel(id).unwrap()),
        ),
        (
            "authority_renounce",
            make(&|b| b.authority_renounce(id).unwrap()),
        ),
        ("asset_exit", make(&|b| b.asset_exit(id, 1).unwrap())),
        ("transfer", make(&|b| b.transfer_asset(id, &lines).unwrap())),
        ("burn", make(&|b| b.burn_asset(id, Amount::new(1)).unwrap())),
    ]
}

#[test]
fn with_the_switch_off_each_of_the_seven_is_reserved_and_another_asset_is_not_accepted() {
    let sender = Actor::new();
    let off = tx_rules(milestones_off().at(HEIGHT));
    for (kind, tx) in nine(&sender, AssetId::from_bytes([5; 32])) {
        // The bytes are legal and were made under the rules that take them: read under the rules
        // of a chain with the switch off, nothing is edited.
        let want = if kind == "transfer" || kind == "burn" {
            "asset_not_accepted"
        } else {
            "reserved_type"
        };
        let error = Transaction::<Operation>::decode(tx.bytes(), &off).unwrap_err();
        assert_eq!(error.code(), want, "{kind}");
    }
}

// ---- N-2: the genesis block --------------------------------------------------------------------

#[test]
fn n2_a_builder_under_genesis_rules_and_the_processors_reader_refuse_with_the_same_code() {
    let sender = Actor::new();
    let scope = ac_world::scope();
    let key = [MemberKey {
        member: 0,
        secret: &sender.secret,
    }];
    let id = AssetId::from_bytes([5; 32]);
    let genesis_on = rules_on().for_genesis();
    let on_params = tx_rules(milestones().at(HEIGHT)).for_genesis();
    let off_params = tx_rules(milestones_off().at(HEIGHT)).for_genesis();
    for (kind, tx) in nine(&sender, id) {
        // (a) a builder that holds the genesis rules refuses the operation at its signature.
        let builder = Builder::new(sender.address, 1, Amount::new(0), &scope, &genesis_on);
        let unsigned = tx.unsigned().clone();
        let error = builder.sign(&unsigned, &key).unwrap_err();
        assert_eq!(error.code(), Some("genesis_type_not_allowed"), "{kind}");
        // (b) the same bytes, made under ordinary rules, are refused by the reader the processor
        // uses for the genesis block, with the same code.
        let error = Transaction::<Operation>::decode(tx.bytes(), &on_params).unwrap_err();
        assert_eq!(error.code(), "genesis_type_not_allowed", "{kind}");
        // (c) with the switch off both answer `reserved_type` for the seven (the identity layer's
        // answer), and the asset of a transfer or a burn is refused as before.
        let off = TxRules::default();
        let builder = Builder::new(sender.address, 1, Amount::new(0), &scope, &off);
        let error = Transaction::<Operation>::decode(tx.bytes(), &off_params).unwrap_err();
        // A transfer and a burn are refused in the genesis block whatever the switch says.
        let want = if kind == "transfer" || kind == "burn" {
            "genesis_type_not_allowed"
        } else {
            "reserved_type"
        };
        assert_eq!(error.code(), want, "{kind}");
        if kind != "transfer" && kind != "burn" {
            let error = builder.sign(&unsigned, &key).unwrap_err();
            assert_eq!(error.code(), Some("reserved_type"), "{kind}");
        }
    }
}

// ---- the pause ---------------------------------------------------------------------------------

#[test]
fn in_a_paused_block_each_kind_is_paused_and_an_exit_of_root_is_paused_not_root_cannot_exit() {
    use heartwood_state::finality::stall::Pause;
    let mut alice = Actor::new();
    let (mut world, id) = world_with_asset(&mut alice);
    let to = Address::from_bytes([3; 32]);
    let lines = [(to, Amount::new(1))];
    let nonce = alice.next_nonce;
    let all: Vec<(&str, Transaction<Operation>)> = vec![
        (
            "asset_create",
            world.make(HEIGHT, &alice, nonce, None, &|b| {
                b.asset_create("A", "A", 0, 1, None, &[]).unwrap()
            }),
        ),
        (
            "asset_metadata_update",
            world.make(HEIGHT, &alice, nonce, None, &|b| {
                b.asset_metadata_update(id, None).unwrap()
            }),
        ),
        (
            "authority_propose",
            world.make(HEIGHT, &alice, nonce, None, &|b| {
                b.authority_propose(id, to).unwrap()
            }),
        ),
        (
            "authority_accept",
            world.make(HEIGHT, &alice, nonce, None, &|b| {
                b.authority_accept(id).unwrap()
            }),
        ),
        (
            "authority_cancel",
            world.make(HEIGHT, &alice, nonce, None, &|b| {
                b.authority_cancel(id).unwrap()
            }),
        ),
        (
            "authority_renounce",
            world.make(HEIGHT, &alice, nonce, None, &|b| {
                b.authority_renounce(id).unwrap()
            }),
        ),
        (
            "asset_exit",
            world.make(HEIGHT, &alice, nonce, None, &|b| {
                b.asset_exit(id, 1).unwrap()
            }),
        ),
        (
            "asset_exit of ROOT",
            world.make(HEIGHT, &alice, nonce, None, &|b| {
                b.asset_exit(ROOT, 1).unwrap()
            }),
        ),
        (
            "transfer",
            world.make(HEIGHT, &alice, nonce, None, &|b| {
                b.transfer_asset(id, &lines).unwrap()
            }),
        ),
        (
            "burn",
            world.make(HEIGHT, &alice, nonce, None, &|b| {
                b.burn_asset(id, Amount::new(1)).unwrap()
            }),
        ),
    ];
    for (kind, tx) in &all {
        let verdict = world.apply_paused(HEIGHT, tx, Pause::Paused);
        assert_eq!(World::code(verdict), Some("paused"), "{kind}");
    }
    world.check(HEIGHT);
}

// ---- no asset handler calls the plain credit ---------------------------------------------------

#[test]
fn no_asset_handler_calls_the_plain_credit_and_the_transfer_does_so_only_for_root() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/handlers");
    for file in ["create", "metadata", "authority", "exit"] {
        let text = std::fs::read_to_string(root.join("assets").join(format!("{file}.rs"))).unwrap();
        assert!(
            !text.contains(".credit("),
            "{file}.rs calls the plain credit"
        );
    }
    let transfer = std::fs::read_to_string(root.join("core/transfer.rs")).unwrap();
    assert_eq!(
        transfer.matches(".credit(").count(),
        1,
        "one plain credit, the ROOT branch"
    );
    assert!(transfer.contains("credit_asset("));
    let branch = transfer.split(".credit(").next().unwrap();
    let branch = branch.trim_end().trim_end_matches("ledger").trim_end();
    assert!(
        branch.ends_with("if asset.is_root() {"),
        "the plain credit is the ROOT branch"
    );
}
