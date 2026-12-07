//! The state rules of `VOTE` (VO-1 to VO-4 of `operations.md`, section 7.7) and the verdicts of the
//! reference model (`tests/data/vote_verdicts.txt`, made by `gen_vote_verdicts.py` from
//! `tools/idref`): P-ID8, and the vote cases of N-STATE.
//!
//! A corpus case is a random state (validators of every status, names held by accounts that are
//! not validators, a sender with or without a vote) and a random body, from a whole vote to one
//! with a repeated name, a share of 0 or 501, a sum off by one, a count of 19 or 54, an unknown
//! validator or a name held by an account that is not a validator. The body's bytes go through
//! the decoder first (the layout refusals of `votes.md`, section 1.1), and the rules judge what
//! the decoder accepts; the verdict is the first refusal, as in the model. No signature is
//! involved: a case is about the body and the state only.

use std::collections::BTreeMap;

use heartwood_crypto::transactions::registry::OperationKind;
use heartwood_crypto::transactions::types::{BodyLimits, Operation, Vote, VoteEntry as BodyEntry};
use heartwood_crypto::utils::bytes::Reader;
use heartwood_primitives::mldsa::{AnyPublicKey, MlDsaSeed, selftest};
use heartwood_primitives::{Address, Name};
use heartwood_state::accounts::{Account, VoteEntry};
use heartwood_state::names::{NameRecord, NameRegistry};
use heartwood_state::validators::{
    KeyRecord, Production, ValidatorKeys, ValidatorRecord, ValidatorSet, ValidatorStatus,
};
use heartwood_transactions::errors::TxError;
use heartwood_transactions::handlers::group2::vote::check_vote;

const CORPUS: &str = include_str!("data/vote_verdicts.txt");

fn address(byte: u8) -> Address {
    Address::from_bytes([byte; 32])
}

fn some_key() -> AnyPublicKey {
    selftest::run().expect("the verifier's self-test");
    MlDsaSeed::generate().expect("a seed").public_key()
}

fn status_of(digit: u8) -> ValidatorStatus {
    match digit {
        0 => ValidatorStatus::Active,
        1 => ValidatorStatus::ResignedTemporarily,
        _ => ValidatorStatus::ResignedPermanently,
    }
}

fn validator_record(
    account: Address,
    name: Name,
    status: ValidatorStatus,
    key: &AnyPublicKey,
) -> ValidatorRecord {
    let record = KeyRecord {
        key: key.clone(),
        since: 1,
    };
    ValidatorRecord {
        account,
        name,
        keys: ValidatorKeys {
            consensus: record.clone(),
            node: record,
            pending_consensus: None,
        },
        status,
        resigned: 0,
        terms: None,
        registered: 1,
        production: Production::default(),
    }
}

fn name_record(holder: Address) -> NameRecord {
    NameRecord {
        holder,
        registered_at: 1,
        transfer_count: 0,
        last_claim_at: 0,
    }
}

/// The state a case describes: the validators, the names, and the sender's account.
struct World {
    validators: ValidatorSet,
    names: NameRegistry,
}

impl World {
    fn new(universe: &[Name], statuses: &[u8], key: &AnyPublicKey) -> World {
        let mut validators = ValidatorSet::new();
        let mut names = NameRegistry::new();
        for (index, digit) in statuses.iter().enumerate() {
            let holder = address(u8::try_from(index + 1).unwrap());
            let name = universe[index].clone();
            validators.put(validator_record(
                holder,
                name.clone(),
                status_of(*digit),
                key,
            ));
            names.set(name, Some(name_record(holder)));
        }
        // The four names after the validators are held by accounts that are not validators.
        for offset in 0..4u8 {
            let name = universe[statuses.len() + usize::from(offset)].clone();
            names.set(name, Some(name_record(address(0xc8 + offset))));
        }
        World { validators, names }
    }
}

fn decode(body: &[u8]) -> Result<Vote, &'static str> {
    let mut reader = Reader::new(body);
    match Operation::read(OperationKind::Vote, &mut reader, 0, &BodyLimits::fresh()) {
        Ok(Operation::Vote(vote)) => Ok(vote),
        Ok(_) => unreachable!("a vote body reads as a vote"),
        Err(error) => Err(error.code()),
    }
}

fn judge(world: &World, sender: u8, account: Option<&Account>, body: &[u8]) -> String {
    match decode(body) {
        Err(code) => code.to_string(),
        Ok(vote) => match check_vote(
            account,
            &address(sender),
            &world.validators,
            &world.names,
            &vote.entries,
        ) {
            Ok(()) => "ok".to_string(),
            Err(error) => error.code().unwrap_or("no code").to_string(),
        },
    }
}

fn field<'a>(line: &'a str, key: &str) -> &'a str {
    let prefix = format!("{key}=");
    line.split(' ')
        .find_map(|part| part.strip_prefix(prefix.as_str()))
        .unwrap_or_else(|| panic!("a corpus line without {key}"))
}

#[test]
fn vote_verdicts_equal_the_reference_models_on_every_case() {
    let key = some_key();
    let mut universe: Vec<Name> = Vec::new();
    let mut cases = 0usize;
    let mut verdicts: BTreeMap<String, usize> = BTreeMap::new();
    for line in CORPUS.lines().filter(|line| !line.starts_with('#')) {
        if let Some(names) = line.strip_prefix("universe ") {
            universe = names.split(' ').map(|n| Name::new(n).unwrap()).collect();
            continue;
        }
        cases += 1;
        let nv: usize = field(line, "nv").parse().unwrap();
        let status = field(line, "status");
        let statuses: Vec<u8> = if status == "-" {
            Vec::new()
        } else {
            status.bytes().map(|digit| digit - b'0').collect()
        };
        assert_eq!(statuses.len(), nv);
        let world = World::new(&universe, &statuses, &key);
        let sender = u8::from_str_radix(field(line, "sender"), 16).unwrap();
        let mut account = Account::empty(address(sender));
        let current = field(line, "current");
        if current != "-" {
            let entries = current
                .split(',')
                .map(|entry| {
                    let (name, bp) = entry.split_once(':').unwrap();
                    VoteEntry {
                        validator: Name::new(name).unwrap(),
                        basis_points: bp.parse().unwrap(),
                    }
                })
                .collect();
            account.set_vote(Some(entries));
        }
        let account = account.exists().then_some(account);
        let body = hex::decode(field(line, "body")).unwrap();
        let want = field(line, "verdict");
        let got = judge(&world, sender, account.as_ref(), &body);
        assert_eq!(got, want, "case {cases}: {}", &line[..line.len().min(200)]);
        *verdicts.entry(want.to_string()).or_default() += 1;
    }
    assert!(cases >= 2_000, "{cases} cases");
    // The corpus reaches every refusal a vote can meet, and the accepting verdict.
    for code in [
        "ok",
        "count_out_of_range",
        "vote_share_range",
        "not_increasing",
        "vote_sum",
        "validator_cannot_vote",
        "no_vote_to_withdraw",
        "vote_unchanged",
        "unknown_validator",
    ] {
        assert!(
            verdicts.get(code).copied().unwrap_or(0) >= 20,
            "{code}: {verdicts:?}"
        );
    }
}

// ---- named cases: every rule of the table broken once (N-STATE) -------------------------------

fn names20() -> Vec<Name> {
    (b'a'..=b'z')
        .take(26)
        .map(|l| Name::from_bytes(&[l]).unwrap())
        .collect()
}

fn body_of(names: &[Name]) -> Vec<BodyEntry> {
    names
        .iter()
        .map(|name| BodyEntry {
            name: name.as_str().to_string(),
            basis_points: 500,
        })
        .collect()
}

fn world_of(names: &[Name], statuses: &[ValidatorStatus]) -> World {
    let key = some_key();
    let mut validators = ValidatorSet::new();
    let mut registry = NameRegistry::new();
    for (index, name) in names.iter().enumerate() {
        let holder = address(u8::try_from(index + 1).unwrap());
        let status = statuses
            .get(index)
            .copied()
            .unwrap_or(ValidatorStatus::Active);
        validators.put(validator_record(holder, name.clone(), status, &key));
        registry.set(name.clone(), Some(name_record(holder)));
    }
    World {
        validators,
        names: registry,
    }
}

fn code_of(result: Result<(), TxError>) -> Option<&'static str> {
    match result {
        Ok(()) => None,
        Err(error) => error.code(),
    }
}

fn check(
    world: &World,
    sender: u8,
    account: Option<&Account>,
    entries: &[BodyEntry],
) -> Option<&'static str> {
    code_of(check_vote(
        account,
        &address(sender),
        &world.validators,
        &world.names,
        entries,
    ))
}

#[test]
fn each_state_rule_of_a_vote_is_refused_once_with_its_code() {
    let names = names20();
    let twenty = &names[..20];
    let world = world_of(twenty, &[]);
    let voter = 100u8;

    // A fresh account votes for 20 validators.
    assert_eq!(check(&world, voter, None, &body_of(twenty)), None);

    // VO-1: a validator account cannot vote, whatever the vote.
    assert_eq!(
        check(&world, 1, None, &body_of(twenty)),
        Some("validator_cannot_vote")
    );
    assert_eq!(check(&world, 1, None, &[]), Some("validator_cannot_vote"));

    // VO-2: a withdrawal needs a vote.
    assert_eq!(check(&world, voter, None, &[]), Some("no_vote_to_withdraw"));
    let mut account = Account::empty(address(voter));
    account.set_nonce(3);
    assert_eq!(
        check(&world, voter, Some(&account), &[]),
        Some("no_vote_to_withdraw"),
        "a nonce is not a vote"
    );
    let stored: Vec<VoteEntry> = twenty
        .iter()
        .map(|name| VoteEntry {
            validator: name.clone(),
            basis_points: 500,
        })
        .collect();
    account.set_vote(Some(stored));
    assert_eq!(check(&world, voter, Some(&account), &[]), None);

    // VO-3: the same vote again is refused; a different share is not.
    assert_eq!(
        check(&world, voter, Some(&account), &body_of(twenty)),
        Some("vote_unchanged")
    );
    let mut changed = body_of(twenty);
    changed[0].basis_points = 499;
    changed[1].basis_points = 501;
    assert_eq!(check(&world, voter, Some(&account), &changed), None);
    // Another set of names with the same shares is a different vote.
    assert_eq!(
        check(&world, voter, Some(&account), &body_of(&names[1..21])),
        Some("unknown_validator")
    );

    // VO-4: a name nobody registered, and a name held by an account that is not a validator.
    let mut entries = body_of(twenty);
    entries[19].name = "zz".to_string();
    assert_eq!(
        check(&world, voter, None, &entries),
        Some("unknown_validator")
    );
    let mut registry = NameRegistry::new();
    for (index, name) in twenty.iter().enumerate() {
        let holder = if index == 7 {
            address(0xc8)
        } else {
            address(u8::try_from(index + 1).unwrap())
        };
        registry.set(name.clone(), Some(name_record(holder)));
    }
    let held = World {
        validators: world.validators.clone(),
        names: registry,
    };
    assert_eq!(
        check(&held, voter, None, &body_of(twenty)),
        Some("unknown_validator")
    );
    // A name that cannot be a name at all is not a registered validator either.
    let mut malformed = body_of(twenty);
    malformed[3].name = "A".to_string();
    assert_eq!(
        check(&world, voter, None, &malformed),
        Some("unknown_validator")
    );
}

#[test]
fn a_resignation_changes_who_may_vote_and_who_may_be_voted_for() {
    let names = names20();
    let twenty = &names[..20];
    let mut statuses = vec![ValidatorStatus::Active; 20];
    statuses[0] = ValidatorStatus::ResignedTemporarily;
    statuses[1] = ValidatorStatus::ResignedPermanently;
    let world = world_of(twenty, &statuses);

    // A temporary resignation keeps the restriction; a permanent one ends it.
    assert_eq!(
        check(&world, 1, None, &body_of(twenty)),
        Some("validator_cannot_vote")
    );
    assert_eq!(check(&world, 2, None, &body_of(twenty)), None);
    // A withdrawal by the permanently resigned account needs a vote like any other account.
    assert_eq!(check(&world, 2, None, &[]), Some("no_vote_to_withdraw"));

    // A resigned validator, of either kind, may be voted for.
    assert_eq!(check(&world, 100, None, &body_of(twenty)), None);
}

#[test]
fn an_account_that_is_not_a_validator_is_not_restricted_by_its_name() {
    // The sender holds a name and has voted before: it is an ordinary voter.
    let names = names20();
    let twenty = &names[..20];
    let world = world_of(twenty, &[]);
    let mut account = Account::empty(address(101));
    account.set_name(Some(Name::new("sender").unwrap()));
    assert_eq!(check(&world, 101, Some(&account), &body_of(twenty)), None);
}
