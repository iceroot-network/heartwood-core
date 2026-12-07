//! The state rules of `VALIDATOR_REGISTER` (VR-1 to VR-6), `VALIDATOR_UPDATE` (VU-1 to VU-4),
//! `VALIDATOR_RESIGN` (RS-1 to RS-3) and `SHARE_DECLARE` (SD-1) against the reference model
//! (`data/validator_verdicts.txt`, made by `gen_validator_verdicts.py` from `tools/idref`). A case is
//! a random state (validators of every status with pending keys, a key index with account-side noise,
//! names, a sender with or without a name and a vote) and one operation; the verdict is the first
//! refusal. Keys are the specification's example keys: no signature or proof is made, carried or
//! checked here, since the state rules never read one.
//!
//! The registrations that reach VR-3 need the name rules of group ID2-D (`names::name_rules` and
//! `NameRegistry::check_new_name`, which the integrator completes); they run in the ignored test,
//! `cargo test -p heartwood-transactions --test id2e_validator_rules -- --include-ignored`.

use std::collections::BTreeMap;

use heartwood_crypto::transactions::types::ResignKind;
use heartwood_crypto::{Milestones, Params};
use heartwood_primitives::hash::sha256;
use heartwood_primitives::{Address, AnyPublicKey, Hrp, KeyRole, Name, SchemeId};
use heartwood_state::StateError;
use heartwood_state::accounts::{Account, VoteEntry};
use heartwood_state::key_index::{KeyIndex, Membership, MembershipRole};
use heartwood_state::names::{NameRecord, NameRegistry};
use heartwood_state::validators::{KeyRecord, ValidatorRecord, ValidatorSet, ValidatorStatus};
use heartwood_transactions::errors::TxError;
use heartwood_transactions::handlers::core::validator_registration::{
    RegistrationView, check_registration,
};
use heartwood_transactions::handlers::core::validator_resignation::{
    check_resignation, status_after,
};
use heartwood_transactions::handlers::core::validator_update::check_update;
use heartwood_transactions::handlers::share_declare::{check_share_declare, stored_terms};

const CORPUS: &str = include_str!("data/validator_verdicts.txt");

const MILESTONES: &str = r#"{"milestones": [
    {"height": 1, "activeValidators": 1, "blockTime": 8, "block.headerVersions": [1],
     "transaction.formats": [1], "feeBasisPoints": 9000, "block.maxTransactions": 150,
     "block.maxPayload": 4194304, "block.maxTransactionBytes": 32768,
     "dynamicFees.minFee": "31250000000000", "dynamicFees.witnessAllowance": {"ml-dsa-65": 3000},
     "dynamicFees.addonBytes": {"transfer": 85}, "names.listVersion": 1}
]}"#;

fn example_key(label: &str) -> AnyPublicKey {
    let seed = format!("spec-example/key/{label}");
    let mut bytes = Vec::new();
    let mut counter = 0u32;
    while bytes.len() < 1952 {
        let mut input = seed.clone().into_bytes();
        input.extend_from_slice(&counter.to_le_bytes());
        bytes.extend_from_slice(&sha256(&input));
        counter += 1;
    }
    bytes.truncate(1952);
    AnyPublicKey::from_bytes(SchemeId::MlDsa65, &bytes).expect("an example key")
}

fn address(byte: u8) -> Address {
    Address::from_bytes([byte; 32])
}

fn byte(text: &str) -> u8 {
    u8::from_str_radix(text, 16).expect("a hex byte")
}

fn field<'a>(line: &'a str, key: &str) -> &'a str {
    let prefix = format!("{key}=");
    line.split(' ')
        .find_map(|part| part.strip_prefix(prefix.as_str()))
        .unwrap_or_else(|| panic!("no {key} in {line}"))
}

fn list(text: &str, separator: char) -> impl Iterator<Item = &str> {
    text.split(separator)
        .filter(|item| *item != "-" && !item.is_empty())
}

/// The example keys, made once per label.
#[derive(Default)]
struct Keys(BTreeMap<String, AnyPublicKey>);

impl Keys {
    fn get(&mut self, label: &str) -> AnyPublicKey {
        self.0
            .entry(label.to_string())
            .or_insert_with(|| example_key(label))
            .clone()
    }
}

/// The state a case describes.
struct World {
    validators: ValidatorSet,
    names: NameRegistry,
    index: KeyIndex,
    account: Account,
    sender: Address,
}

fn world_of(line: &str, keys: &mut Keys) -> World {
    let sender = address(byte(field(line, "sender")));
    let mut validators = ValidatorSet::new();
    for item in list(field(line, "validators"), ';') {
        let parts: Vec<&str> = item.split('/').collect();
        let mut record = ValidatorRecord::registered_at(
            address(byte(parts[0])),
            Name::new("v").expect("a name"),
            keys.get(parts[3]),
            keys.get(parts[4]),
            1,
        );
        record.status = match parts[1] {
            "0" => ValidatorStatus::Active,
            "1" => ValidatorStatus::ResignedTemporarily,
            _ => ValidatorStatus::ResignedPermanently,
        };
        record.resigned = parts[2].parse().expect("a height");
        if parts[5] != "-" {
            record.keys.pending_consensus = Some((
                KeyRecord {
                    key: keys.get(parts[5]),
                    since: 2,
                },
                2,
            ));
        }
        validators.put(record);
    }
    let mut names = NameRegistry::new();
    for item in list(field(line, "taken"), ',') {
        let (name, holder) = item.split_once('@').expect("name@holder");
        names.set(
            Name::new(name).expect("a name"),
            Some(NameRecord {
                holder: address(byte(holder)),
                registered_at: 1,
                transfer_count: 0,
                last_claim_at: 0,
            }),
        );
    }
    let mut index = KeyIndex::new();
    for item in list(field(line, "index"), ',') {
        let (label, rest) = item.split_once(':').expect("label:code@holder");
        let (code, holder) = rest.split_once('@').expect("code@holder");
        let role = MembershipRole::from_code(code.parse().expect("a code")).expect("a role");
        index.add(
            keys.get(label).key_id(),
            Membership::new(role, address(byte(holder))),
        );
    }
    let mut account = Account::empty(sender);
    let held = field(line, "held");
    if held != "-" {
        account.set_name(Some(Name::new(held).expect("a name")));
    }
    if field(line, "vote") == "1" {
        account.set_vote(Some(vec![VoteEntry {
            validator: Name::new("vx").expect("a name"),
            basis_points: 100,
        }]));
    }
    World {
        validators,
        names,
        index,
        account,
        sender,
    }
}

fn code(result: Result<(), TxError>) -> String {
    match result {
        Ok(()) => "ok".to_string(),
        Err(error) => error.code().unwrap_or("no code").to_string(),
    }
}

fn params() -> Params {
    Milestones::load(MILESTONES, Hrp::Tice)
        .expect("milestones")
        .at(2)
        .clone()
}

fn judge(line: &str, params: &Params, keys: &mut Keys) -> String {
    let world = world_of(line, keys);
    let height: u32 = field(line, "height").parse().expect("a height");
    let carried_label = field(line, "carried");
    let carried = (carried_label != "-").then(|| keys.get(carried_label));
    let av: u8 = field(line, "av").parse().expect("seats");
    let delay: u32 = field(line, "delay").parse().expect("a delay");
    match field(line, "op") {
        "register" => {
            let view = RegistrationView {
                sender: &world.sender,
                account: Some(&world.account),
                validators: &world.validators,
                names: &world.names,
                key_index: &world.index,
                params,
                in_genesis: height == 1,
                carried: carried.as_ref(),
            };
            let name = field(line, "name");
            code(check_registration(
                &view,
                (name != "-").then_some(name),
                &keys.get(field(line, "cons")),
                &keys.get(field(line, "node")),
            ))
        }
        "update" => {
            let role = match field(line, "role") {
                "2" => KeyRole::Consensus,
                _ => KeyRole::Node,
            };
            code(check_update(
                world.validators.get(&world.sender),
                &world.index,
                carried.as_ref(),
                role,
                &keys.get(field(line, "key")),
            ))
        }
        "resign" => {
            let kind = match field(line, "kind") {
                "0" => ResignKind::Temporary,
                "1" => ResignKind::Permanent,
                _ => ResignKind::Revoke,
            };
            code(check_resignation(
                world.validators.get(&world.sender),
                &world.validators,
                height,
                kind,
                || Ok(av),
                || Ok(delay),
            ))
        }
        "share" => code(check_share_declare(&world.validators, &world.sender)),
        other => panic!("op {other}"),
    }
}

fn run(needs_names: bool) -> (usize, BTreeMap<String, usize>) {
    let params = params();
    let mut keys = Keys::default();
    let mut cases = 0usize;
    let mut verdicts = BTreeMap::new();
    for line in CORPUS
        .lines()
        .filter(|l| !l.starts_with('#') && !l.is_empty())
    {
        let wants_names = line.contains(" names=1");
        if wants_names != needs_names {
            continue;
        }
        let got = judge(line, &params, &mut keys);
        assert_eq!(got, field(line, "verdict"), "{line}");
        *verdicts
            .entry(format!("{} {got}", field(line, "op")))
            .or_default() += 1;
        cases += 1;
    }
    (cases, verdicts)
}

#[test]
fn the_rules_equal_the_reference_model_on_the_cases_that_need_no_name_rules() {
    let (cases, verdicts) = run(false);
    assert!(cases >= 4_000, "{cases} cases");
    // Every refusal of the four operations that these cases can reach is exercised.
    for wanted in [
        "register already_validator",
        "register name_missing",
        "register name_given_but_held",
        "register ok",
        "update not_validator",
        "update key_unchanged",
        "update key_in_use",
        "update update_pending",
        "update ok",
        "resign not_validator",
        "resign already_permanently_resigned",
        "resign resignation_irrevocable",
        "resign already_temporarily_resigned",
        "resign revoke_too_early",
        "resign not_resigned",
        "resign too_few_validators",
        "resign ok",
        "share not_validator",
        "share ok",
    ] {
        assert!(verdicts.contains_key(wanted), "{wanted}: {verdicts:?}");
    }
}

#[test]
fn the_registrations_that_reach_the_name_rules_equal_the_reference_model() {
    let (cases, verdicts) = run(true);
    assert!(cases >= 400, "{cases} cases");
    for wanted in [
        "register name_forbidden_substring",
        "register name_reserved",
        "register name_banned",
        "register name_taken",
        "register has_active_vote",
        "register duplicate_key",
        "register key_in_use",
        "register ok",
    ] {
        assert!(verdicts.contains_key(wanted), "{wanted}: {verdicts:?}");
    }
}

#[test]
fn the_resignation_edges_and_the_status_each_kind_gives() {
    let account = address(1);
    let mut record = ValidatorRecord::registered_at(
        account,
        Name::new("v").unwrap(),
        example_key("c"),
        example_key("n"),
        1,
    );
    let mut set = ValidatorSet::new();
    set.put(record.clone());
    let judge = |record: &ValidatorRecord, set: &ValidatorSet, height, kind| {
        code(check_resignation(
            Some(record),
            set,
            height,
            kind,
            || Ok(1),
            || Ok(106),
        ))
    };
    // One active validator and one seat: nobody may resign.
    assert_eq!(
        judge(&record, &set, 10, ResignKind::Temporary),
        "too_few_validators"
    );
    // Two active validators: one may.
    set.put(ValidatorRecord::registered_at(
        address(2),
        Name::new("w").unwrap(),
        example_key("c2"),
        example_key("n2"),
        1,
    ));
    assert_eq!(judge(&record, &set, 10, ResignKind::Permanent), "ok");
    assert_eq!(judge(&record, &set, 10, ResignKind::Revoke), "not_resigned");
    // Resigned at height 10 with a delay of 106: a revoke at 116 is refused, at 117 accepted.
    record.status = ValidatorStatus::ResignedTemporarily;
    record.resigned = 10;
    assert_eq!(
        judge(&record, &set, 116, ResignKind::Revoke),
        "revoke_too_early"
    );
    assert_eq!(judge(&record, &set, 117, ResignKind::Revoke), "ok");
    assert_eq!(
        judge(&record, &set, 117, ResignKind::Temporary),
        "already_temporarily_resigned"
    );
    // A temporary resignation made permanent leaves the count alone: it needs no spare validator.
    let lone = {
        let mut only = ValidatorSet::new();
        only.put(record.clone());
        only
    };
    assert_eq!(judge(&record, &lone, 20, ResignKind::Permanent), "ok");
    // Permanent is for ever.
    record.status = ValidatorStatus::ResignedPermanently;
    assert_eq!(
        judge(&record, &set, 500, ResignKind::Permanent),
        "already_permanently_resigned"
    );
    assert_eq!(
        judge(&record, &set, 500, ResignKind::Revoke),
        "resignation_irrevocable"
    );
    assert_eq!(
        judge(&record, &set, 500, ResignKind::Temporary),
        "resignation_irrevocable"
    );
    // A sender that is no validator is refused first.
    assert_eq!(
        code(check_resignation(
            None,
            &set,
            5,
            ResignKind::Temporary,
            || Err(StateError::Invariant("not read")),
            || Err(StateError::Invariant("not read")),
        )),
        "not_validator"
    );
    assert_eq!(
        status_after(ResignKind::Temporary),
        ValidatorStatus::ResignedTemporarily
    );
    assert_eq!(
        status_after(ResignKind::Permanent),
        ValidatorStatus::ResignedPermanently
    );
    assert_eq!(status_after(ResignKind::Revoke), ValidatorStatus::Active);
}

#[test]
fn share_terms_are_stored_with_the_height_of_the_block() {
    use heartwood_crypto::transactions::types::ShareTerms as Body;
    let body = Body {
        share_basis_points: 2_500,
        interval_days: 7,
        payout: [0x42; 32],
    };
    let terms = stored_terms(&body, 91);
    assert_eq!(terms.share_bp, 2_500);
    assert_eq!(terms.interval_days, 7);
    assert_eq!(terms.payout, address(0x42));
    assert_eq!(terms.changed_at, 91);
}
