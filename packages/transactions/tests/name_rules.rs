//! The state rules of `NAME_REGISTER` and `NAME_CLAIM` (NR-1, NR-2 and NC-1 to NC-6 of
//! `operations.md`, sections 7.11 and 7.12; `names.md`) against the reference model, P-ID9 and the
//! state part of P-ID10, and the cases of N-STATE for these two handlers.
//!
//! - `data/name_verdicts.txt` (made by `gen_name_verdicts.py` from `tools/idref`): 4,000 random
//!   `NAME_REGISTER` bodies against small states; the body goes through the Rust decoder first, then
//!   the rule; the verdict is the first refusal, as in the model.
//! - `data/name_sequences.txt` (made by `gen_name_sequences.py`): 2,000 random sequences of
//!   registrations, claims, other transactions by a holder, upgrades of an account's keys and
//!   validator registrations on ten accounts. Every step's verdict and the state hash after it
//!   equal the model's; the registry's invariants hold after every step.
//!
//! No signature is made or looked at in the two corpora: the authorization of a claim is judged by
//! its signers only (the state part of NC-6). The honest authorizations at the end of the file are
//! real signatures of the real holder keys over the real message.

use std::collections::BTreeMap;
use std::fmt::Write as _;

use heartwood_crypto::transactions::registry::OperationKind;
use heartwood_crypto::transactions::types::{AuthorizationEntry, BodyLimits, NameClaim, Operation};
use heartwood_crypto::utils::bytes::Reader;
use heartwood_crypto::validation::names::{NameError, NameRules, check_syntax};
use heartwood_primitives::hash::sha256;
use heartwood_primitives::mldsa::{
    AfterAccept, AnyPublicKey, CrossCheckPolicy, MlDsaSeed, Sampling, selftest,
};
use heartwood_primitives::signing::{
    self, AnySecretKey, ChainIdentity, SigningContext, SigningScope,
};
use heartwood_primitives::{Address, Hrp, Name, SchemeId};
use heartwood_state::StateError;
use heartwood_state::accounts::{Account, AccountRepository, AuthRecord};
use heartwood_state::names::NameRegistry;
use heartwood_transactions::errors::TxError;
use heartwood_transactions::handlers::names::NameStore;
use heartwood_transactions::handlers::names::claim::{
    ClaimTerms, authorization_members_ok, check_authorization_members, check_claim, claim_effects,
    verify_authorization,
};
use heartwood_transactions::handlers::names::register::{check_register, register_effects};

const VERDICTS: &str = include_str!("data/name_verdicts.txt");
const SEQUENCES: &str = include_str!("data/name_sequences.txt");

fn rules() -> NameRules {
    NameRules::for_version(1).expect("list version 1")
}

fn address(byte: u8) -> Address {
    Address::from_bytes([byte; 32])
}

fn name(text: &str) -> Name {
    Name::new(text).expect("a name")
}

fn code_of(result: Result<(), TxError>) -> String {
    match result {
        Ok(()) => "ok".to_string(),
        Err(error) => error.code().unwrap_or("no code").to_string(),
    }
}

fn field<'a>(line: &'a str, key: &str) -> &'a str {
    let prefix = format!("{key}=");
    line.split(' ')
        .find_map(|part| part.strip_prefix(prefix.as_str()))
        .unwrap_or_else(|| panic!("a corpus line without {key}: {line}"))
}

/// A key of the right size and a distinct id per `tag`; nobody holds a secret key for it, and
/// nothing here verifies against it.
/// The tag of the stand-in keys of account `index`: never 0, which is no key.
fn account_tag(index: usize) -> u8 {
    u8::try_from(index * 16 + 1).unwrap()
}

fn stand_in_key(tag: u8) -> AnyPublicKey {
    AnyPublicKey::from_bytes(SchemeId::MlDsa65, &[tag; 1952]).expect("a key of the right size")
}

// ---- P-ID9: name verdicts against the model -----------------------------------------------------

fn decode_register(body: &[u8]) -> Result<String, &'static str> {
    let mut reader = Reader::new(body);
    match Operation::read(
        OperationKind::NameRegister,
        &mut reader,
        0,
        &BodyLimits::fresh(),
    ) {
        Ok(Operation::NameRegister(text)) => Ok(text),
        Ok(_) => unreachable!("a name register body reads as one"),
        Err(error) => Err(error.code()),
    }
}

#[test]
fn name_verdicts_equal_the_reference_models_on_every_case() {
    let rules = rules();
    let mut cases = 0usize;
    let mut verdicts: BTreeMap<String, usize> = BTreeMap::new();
    for line in VERDICTS.lines().filter(|line| !line.starts_with('#')) {
        cases += 1;
        let height: u32 = field(line, "h").parse().unwrap();
        let mut accounts = AccountRepository::new();
        let mut names = NameRegistry::new();
        let held = field(line, "held");
        if held != "-" {
            for (index, held_name) in held.split(',').enumerate() {
                let holder = address(10 + u8::try_from(index).unwrap());
                names
                    .register_on(&mut accounts, name(held_name), holder, 1)
                    .unwrap();
            }
        }
        let own = field(line, "own");
        if own != "-" {
            names
                .register_on(&mut accounts, name(own), address(1), 1)
                .unwrap();
            accounts
                .modify(address(1), |account| {
                    account.set_nonce(1);
                    Ok(())
                })
                .unwrap();
        }
        let body = hex::decode(field(line, "body")).unwrap();
        let got = match decode_register(&body) {
            Err(code) => code.to_string(),
            Ok(text) => code_of(check_register(
                accounts.get(&address(1)),
                &names,
                &text,
                &rules,
                height == 1,
            )),
        };
        let want = field(line, "verdict");
        assert_eq!(got, want, "case {cases}: {line}");
        *verdicts.entry(want.to_string()).or_default() += 1;
    }
    assert!(cases >= 4_000, "{cases} cases");
    for code in [
        "ok",
        "name_forbidden_substring",
        "name_reserved",
        "name_banned",
        "name_taken",
        "already_has_name",
    ] {
        assert!(
            verdicts.get(code).copied().unwrap_or(0) >= 20,
            "{code}: {verdicts:?}"
        );
    }
}

// ---- P-ID10 (state part): sequences against the model --------------------------------------------

const ACCOUNTS: usize = 10;

fn index_address(index: usize) -> Address {
    address(u8::try_from(index + 1).unwrap())
}

fn index_of(address: &Address) -> usize {
    usize::from(address.as_bytes()[0]) - 1
}

/// The state text the generator hashes.
fn world_text(accounts: &AccountRepository, names: &NameRegistry) -> String {
    let mut parts: Vec<String> = Vec::new();
    for index in 0..ACCOUNTS {
        match accounts.get(&index_address(index)) {
            None => parts.push(format!("{index}:0:-:-:0")),
            Some(account) => {
                let held = account.name().map_or("-", Name::as_str);
                let auth = match account.auth() {
                    AuthRecord::None => "-".to_string(),
                    AuthRecord::Key(_) => "k".to_string(),
                    AuthRecord::KeyAndSecond { .. } => "k2".to_string(),
                    AuthRecord::Multisig { threshold, members } => {
                        format!("m{threshold}of{}", members.len())
                    }
                };
                parts.push(format!(
                    "{index}:{}:{held}:{auth}:{}",
                    account.nonce(),
                    u8::from(account.ever_validator())
                ));
            }
        }
    }
    for (name, record) in names.iter() {
        parts.push(format!(
            "{}:{}:{}:{}:{}",
            name.as_str(),
            index_of(&record.holder),
            record.registered_at,
            record.transfer_count,
            record.last_claim_at
        ));
    }
    parts.join("|")
}

fn digest(accounts: &AccountRepository, names: &NameRegistry) -> String {
    let hash = sha256(world_text(accounts, names).as_bytes());
    let mut out = String::new();
    for byte in hash.iter().take(8) {
        write!(out, "{byte:02x}").unwrap();
    }
    out
}

fn bind_key(accounts: &mut AccountRepository, index: usize) {
    accounts
        .modify(index_address(index), |account| {
            if account.auth().is_none() {
                account.set_auth(AuthRecord::Key(stand_in_key(account_tag(index))));
            }
            Ok(())
        })
        .unwrap();
}

fn set_nonce(accounts: &mut AccountRepository, index: usize, nonce: u64) {
    accounts
        .modify(index_address(index), |account| {
            account.set_nonce(nonce);
            Ok(())
        })
        .unwrap();
}

fn next_nonce(accounts: &AccountRepository, index: usize) -> u64 {
    accounts
        .get(&index_address(index))
        .map_or(0, Account::nonce)
        + 1
}

/// The records the effects change, without a ledger: the same code runs here as in a node.
struct World {
    accounts: AccountRepository,
    names: NameRegistry,
}

impl NameStore for World {
    fn modify_account(
        &mut self,
        address: Address,
        change: impl FnOnce(&mut Account) -> Result<(), StateError>,
    ) -> Result<(), StateError> {
        self.accounts.modify(address, change)
    }

    fn register_name(
        &mut self,
        name: Name,
        holder: Address,
        height: u32,
    ) -> Result<(), StateError> {
        self.names
            .register_on(&mut self.accounts, name, holder, height)
    }

    fn transfer_name(
        &mut self,
        name: &Name,
        new_holder: Address,
        height: u32,
    ) -> Result<(), StateError> {
        self.names
            .transfer_on(&mut self.accounts, name, new_holder, height)
    }
}

struct Counts {
    steps: usize,
    sequences: usize,
    verdicts: BTreeMap<String, usize>,
}

fn run_sequence(block: &[&str], rules: &NameRules, counts: &mut Counts) {
    let mut world = World {
        accounts: AccountRepository::new(),
        names: NameRegistry::new(),
    };
    for line in block.iter().filter(|line| line.starts_with("acct ")) {
        let index: usize = line.split(' ').nth(1).unwrap().parse().unwrap();
        if field(line, "bound") != "1" {
            continue;
        }
        let nonce: u64 = field(line, "nonce").parse().unwrap();
        let held = field(line, "name");
        let at: u32 = field(line, "at").parse().unwrap();
        let address = index_address(index);
        if held != "-" {
            world
                .names
                .register_on(&mut world.accounts, name(held), address, at)
                .unwrap();
        }
        let validator = field(line, "val") == "1";
        world
            .accounts
            .modify(address, |account| {
                account.set_nonce(nonce);
                account.set_auth(AuthRecord::Key(stand_in_key(account_tag(index))));
                if validator {
                    account.mark_validator();
                }
                Ok(())
            })
            .unwrap();
    }
    for line in block.iter().filter(|line| line.contains(" => ")) {
        counts.steps += 1;
        let (step, outcome) = line.split_once(" => ").unwrap();
        let (want, want_hash) = outcome.split_once(' ').unwrap();
        let words: Vec<&str> = step.split(' ').collect();
        let got = match words[0] {
            "reg" => {
                let height: u32 = words[1].parse().unwrap();
                let sender: usize = words[2].parse().unwrap();
                let verdict = code_of(check_register(
                    world.accounts.get(&index_address(sender)),
                    &world.names,
                    words[3],
                    rules,
                    false,
                ));
                if verdict == "ok" {
                    let nonce = next_nonce(&world.accounts, sender);
                    bind_key(&mut world.accounts, sender);
                    set_nonce(&mut world.accounts, sender, nonce);
                    register_effects(&mut world, index_address(sender), height, words[3]).unwrap();
                }
                verdict
            }
            "claim" => {
                let height: u32 = words[1].parse().unwrap();
                let claimant: usize = words[2].parse().unwrap();
                let holder: usize = words[3].parse().unwrap();
                let terms = ClaimTerms {
                    name: words[4],
                    holder: *index_address(holder).as_bytes(),
                    holder_nonce: words[5].parse().unwrap(),
                    expiry: words[6].parse().unwrap(),
                };
                let members: Vec<u8> = words[7].split(',').map(|m| m.parse().unwrap()).collect();
                let nonce = next_nonce(&world.accounts, claimant);
                let mut verdict = code_of(check_claim(
                    height,
                    nonce,
                    &world.names,
                    &world.accounts,
                    &terms,
                ));
                if verdict == "ok" {
                    verdict = code_of(check_authorization_members(
                        world.accounts.get(&index_address(holder)),
                        &members,
                    ));
                }
                if verdict == "ok" {
                    bind_key(&mut world.accounts, claimant);
                    set_nonce(&mut world.accounts, claimant, nonce);
                    claim_effects(&mut world, index_address(claimant), height, &terms).unwrap();
                }
                verdict
            }
            "bump" => {
                let index: usize = words[1].parse().unwrap();
                match world.accounts.get(&index_address(index)) {
                    Some(account) if account.nonce() > 0 => {
                        let next = account.nonce() + 1;
                        set_nonce(&mut world.accounts, index, next);
                        "ok".to_string()
                    }
                    _ => "skip".to_string(),
                }
            }
            "upgrade" => {
                let index: usize = words[1].parse().unwrap();
                let bound_with_key = world
                    .accounts
                    .get(&index_address(index))
                    .is_some_and(|a| matches!(a.auth(), AuthRecord::Key(_)));
                if bound_with_key {
                    let tag = account_tag(index);
                    let record = if words[2] == "k2" {
                        AuthRecord::KeyAndSecond {
                            account: stand_in_key(tag),
                            second: stand_in_key(tag + 1),
                        }
                    } else {
                        let threshold: u8 = words[2][1..2].parse().unwrap();
                        let count: u8 = words[2][4..5].parse().unwrap();
                        AuthRecord::Multisig {
                            threshold,
                            members: (0..count).map(|j| stand_in_key(tag + 10 + j)).collect(),
                        }
                    };
                    world
                        .accounts
                        .modify(index_address(index), |account| {
                            account.set_auth(record);
                            Ok(())
                        })
                        .unwrap();
                    "ok".to_string()
                } else {
                    "skip".to_string()
                }
            }
            "val" => {
                let index: usize = words[1].parse().unwrap();
                if world
                    .accounts
                    .get(&index_address(index))
                    .is_some_and(|a| a.name().is_some())
                {
                    world
                        .accounts
                        .modify(index_address(index), |account| {
                            account.mark_validator();
                            Ok(())
                        })
                        .unwrap();
                    "ok".to_string()
                } else {
                    "skip".to_string()
                }
            }
            other => panic!("a step of kind {other}"),
        };
        assert_eq!(got, want, "step {} of a sequence: {line}", counts.steps);
        assert_eq!(
            digest(&world.accounts, &world.names),
            want_hash,
            "state after step {} of a sequence: {line}\n{}",
            counts.steps,
            world_text(&world.accounts, &world.names)
        );
        world
            .names
            .check(&world.accounts)
            .expect("registry invariants");
        world.accounts.check().expect("account invariants");
        *counts.verdicts.entry(want.to_string()).or_default() += 1;
    }
    counts.sequences += 1;
}

#[test]
fn name_sequences_equal_the_reference_models_verdicts_and_states() {
    let rules = rules();
    let mut counts = Counts {
        steps: 0,
        sequences: 0,
        verdicts: BTreeMap::new(),
    };
    let mut block: Vec<&str> = Vec::new();
    for line in SEQUENCES.lines().filter(|line| !line.starts_with('#')) {
        if line == "end" {
            run_sequence(&block, &rules, &mut counts);
            block.clear();
        } else {
            block.push(line);
        }
    }
    assert!(counts.sequences >= 2_000, "{} sequences", counts.sequences);
    assert!(counts.steps >= 20_000, "{} steps", counts.steps);
    for code in [
        "ok",
        "claim_not_first",
        "not_holder",
        "stale_authorization",
        "authorization_expired",
        "holder_was_validator",
        "already_has_name",
        "name_taken",
        "name_reserved",
        "name_forbidden_substring",
        "name_banned",
    ] {
        assert!(
            counts.verdicts.get(code).copied().unwrap_or(0) >= 20,
            "{code}: {:?}",
            counts.verdicts
        );
    }
}

// ---- N-STATE: every rule broken once --------------------------------------------------------------

/// Accounts 1 (the holder of `alice`, nonce 3, an account key), 2 (a fresh account) and 3 (holds
/// `bob`, a validator once) and the registry for them.
fn small_world() -> (AccountRepository, NameRegistry) {
    let mut accounts = AccountRepository::new();
    let mut names = NameRegistry::new();
    names
        .register_on(&mut accounts, name("alice"), address(1), 2)
        .unwrap();
    names
        .register_on(&mut accounts, name("bob"), address(3), 2)
        .unwrap();
    for (byte, nonce) in [(1u8, 3u64), (3, 1)] {
        accounts
            .modify(address(byte), |account| {
                account.set_nonce(nonce);
                account.set_auth(AuthRecord::Key(stand_in_key(byte)));
                if byte == 3 {
                    account.mark_validator();
                }
                Ok(())
            })
            .unwrap();
    }
    (accounts, names)
}

fn terms(text: &str, holder: u8, holder_nonce: u64, expiry: u32) -> ClaimTerms<'_> {
    ClaimTerms {
        name: text,
        holder: *address(holder).as_bytes(),
        holder_nonce,
        expiry,
    }
}

#[test]
fn a_register_is_refused_in_the_order_of_the_rules() {
    let rules = rules();
    let (accounts, names) = small_world();
    let check = |sender: u8, text: &str, in_genesis: bool| {
        code_of(check_register(
            accounts.get(&address(sender)),
            &names,
            text,
            &rules,
            in_genesis,
        ))
    };
    // NR-1 before everything about the name.
    assert_eq!(check(1, "admin", false), "already_has_name");
    assert_eq!(check(1, "fresh", false), "already_has_name");
    // NR-2 in the order of names.md: substring, reserved, banned, taken.
    assert_eq!(check(2, "myiceroot", false), "name_forbidden_substring");
    assert_eq!(check(2, "admin", false), "name_reserved");
    assert_eq!(check(2, "administrator", false), "ok");
    assert_eq!(check(2, "xscammerx", false), "name_banned");
    assert_eq!(check(2, "alice", false), "name_taken");
    assert_eq!(check(2, "fresh", false), "ok");
    // The genesis block lifts the substring rule and nothing else.
    assert_eq!(check(2, "myiceroot", true), "ok");
    assert_eq!(check(2, "heartwood", true), "ok");
    assert_eq!(check(2, "admin", true), "name_reserved");
    assert_eq!(check(2, "alice", true), "name_taken");
    // An account that does not exist holds no name.
    assert!(accounts.get(&address(9)).is_none());
    assert_eq!(check(9, "fresh", false), "ok");
}

#[test]
fn a_claim_is_refused_in_the_order_of_the_rules() {
    let (accounts, names) = small_world();
    let claim = |nonce: u64, terms: ClaimTerms<'_>| {
        code_of(check_claim(10, nonce, &names, &accounts, &terms))
    };
    // The control: a fresh claimant, the holder's nonce, a later expiry.
    assert_eq!(claim(1, terms("alice", 1, 3, 11)), "ok");
    // NC-1 whatever the rest says.
    assert_eq!(claim(2, terms("alice", 1, 3, 11)), "claim_not_first");
    assert_eq!(claim(2, terms("nobody", 9, 0, 0)), "claim_not_first");
    // NC-2: a name nobody holds, or held by another account.
    assert_eq!(claim(1, terms("nobody", 1, 3, 11)), "not_holder");
    assert_eq!(claim(1, terms("alice", 3, 1, 11)), "not_holder");
    assert_eq!(claim(1, terms("alice", 9, 0, 11)), "not_holder");
    // NC-3 before NC-4 and NC-5: a stale nonce, either way.
    assert_eq!(claim(1, terms("alice", 1, 2, 0)), "stale_authorization");
    assert_eq!(claim(1, terms("alice", 1, 4, 11)), "stale_authorization");
    assert_eq!(claim(1, terms("bob", 3, 0, 0)), "stale_authorization");
    // NC-4: the height must be below the expiry; the expiry height itself is expired.
    assert_eq!(claim(1, terms("alice", 1, 3, 10)), "authorization_expired");
    assert_eq!(claim(1, terms("alice", 1, 3, 0)), "authorization_expired");
    assert_eq!(claim(1, terms("alice", 1, 3, u32::MAX)), "ok");
    // NC-5 after NC-4: a name that was a validator's never moves.
    assert_eq!(claim(1, terms("bob", 3, 1, 11)), "holder_was_validator");
    assert_eq!(claim(1, terms("bob", 3, 1, 10)), "authorization_expired");
}

#[test]
fn the_signers_a_record_asks_for_are_judged_by_index() {
    let key = AuthRecord::Key(stand_in_key(1));
    let two = AuthRecord::KeyAndSecond {
        account: stand_in_key(1),
        second: stand_in_key(2),
    };
    let multi = AuthRecord::Multisig {
        threshold: 2,
        members: (10..13).map(stand_in_key).collect(),
    };
    assert!(authorization_members_ok(&key, &[0]));
    assert!(!authorization_members_ok(&key, &[1]));
    assert!(!authorization_members_ok(&key, &[0, 1]));
    assert!(authorization_members_ok(&two, &[0, 1]));
    assert!(!authorization_members_ok(&two, &[0]));
    assert!(authorization_members_ok(&multi, &[0, 2]));
    assert!(authorization_members_ok(&multi, &[0, 1, 2]));
    assert!(!authorization_members_ok(&multi, &[1]));
    assert!(!authorization_members_ok(&multi, &[0, 3]));
    assert!(!authorization_members_ok(&AuthRecord::None, &[0]));
    // A holder that is not an account has no record to satisfy.
    assert_eq!(
        code_of(check_authorization_members(None, &[0])),
        "bad_authorization"
    );
}

#[test]
fn a_registration_and_a_claim_keep_the_registry_right() {
    let (mut accounts, mut names) = small_world();
    names.check(&accounts).unwrap();
    // The claimant is account 2: the name moves, the holder holds none, the registration height
    // stays and the count and the last claim change.
    names
        .transfer_on(&mut accounts, &name("alice"), address(2), 20)
        .unwrap();
    names.check(&accounts).unwrap();
    let record = names.get(&name("alice")).unwrap();
    assert_eq!(record.holder, address(2));
    assert_eq!(
        (
            record.registered_at,
            record.transfer_count,
            record.last_claim_at
        ),
        (2, 1, 20)
    );
    assert!(accounts.get(&address(1)).unwrap().name().is_none());
    assert_eq!(
        accounts.get(&address(2)).unwrap().name(),
        Some(&name("alice"))
    );
    // After a transfer the old account may register a new name.
    names
        .register_on(&mut accounts, name("carol"), address(1), 21)
        .unwrap();
    names.check(&accounts).unwrap();
    // A name never becomes free and an account holds one name.
    assert_eq!(
        names
            .register_on(&mut accounts, name("alice"), address(5), 22)
            .unwrap_err()
            .code(),
        Some("name_taken")
    );
    assert_eq!(
        names
            .register_on(&mut accounts, name("dave"), address(1), 22)
            .unwrap_err()
            .code(),
        Some("already_has_name")
    );
    assert!(
        matches!(
            names.transfer_on(&mut accounts, &name("carol"), address(2), 23),
            Err(StateError::Invariant(_))
        ),
        "the new holder holds a name"
    );
    names.check(&accounts).unwrap();
    // A record that its holder does not hold is a broken state.
    names.set(
        name("zed"),
        Some(heartwood_state::names::NameRecord {
            holder: address(7),
            registered_at: 1,
            transfer_count: 0,
            last_claim_at: 0,
        }),
    );
    assert!(names.check(&accounts).is_err());
}

// ---- honest authorizations with real signatures ---------------------------------------------------

fn scope() -> SigningScope {
    SigningScope {
        chain: ChainIdentity {
            chain_id: 0x0102_0304_0506_0708,
            genesis_hash: [0xab; 32],
            hrp: Hrp::Tice,
        },
        context: SigningContext::Chain,
    }
}

fn policy() -> CrossCheckPolicy {
    CrossCheckPolicy {
        transactions: Sampling { every: 1 },
        consensus_objects: AfterAccept,
    }
}

/// The holder's honest authorization of `members` for a claim of `alice` by `claimant`.
fn authorization(
    claimant: &Address,
    holder: &Address,
    members: &[(u8, &AnySecretKey)],
    holder_nonce: u64,
    expiry: u32,
) -> Vec<AuthorizationEntry> {
    let scope = scope();
    let message = signing::name_transfer_message(
        &name("alice"),
        holder,
        claimant,
        holder_nonce,
        expiry,
        &scope.chain,
        scope.context,
    );
    members
        .iter()
        .map(|(member, secret)| AuthorizationEntry {
            member: *member,
            signature: signing::sign(secret, &message).expect("a signature"),
        })
        .collect()
}

fn secret() -> (AnySecretKey, AnyPublicKey) {
    let seed = MlDsaSeed::generate().expect("a seed");
    let public = seed.public_key();
    (AnySecretKey::MlDsa65(seed), public)
}

fn holder_account(record: AuthRecord) -> Account {
    let mut account = Account::empty(address(1));
    account.set_nonce(3);
    account.set_auth(record);
    account
}

fn claim_with(authorization: Vec<AuthorizationEntry>) -> NameClaim {
    NameClaim {
        name: "alice".to_string(),
        holder: *address(1).as_bytes(),
        holder_nonce: 3,
        expiry: 100,
        authorization,
    }
}

#[test]
fn an_honest_authorization_of_each_kind_of_holder_is_accepted() {
    selftest::run().expect("the verifier's self-test");
    let claimant = address(2);
    let holder = address(1);

    // The account key alone.
    let (first, first_pub) = secret();
    let account = holder_account(AuthRecord::Key(first_pub.clone()));
    let body = claim_with(authorization(&claimant, &holder, &[(0, &first)], 3, 100));
    assert_eq!(
        code_of(verify_authorization(
            Some(&account),
            &claimant,
            &body,
            &scope(),
            &policy()
        )),
        "ok"
    );

    // The account key and the second key: both sign.
    let (second, second_pub) = secret();
    let account = holder_account(AuthRecord::KeyAndSecond {
        account: first_pub,
        second: second_pub,
    });
    let body = claim_with(authorization(
        &claimant,
        &holder,
        &[(0, &first), (1, &second)],
        3,
        100,
    ));
    assert_eq!(
        code_of(verify_authorization(
            Some(&account),
            &claimant,
            &body,
            &scope(),
            &policy()
        )),
        "ok"
    );

    // A 2-of-3 multisig: two of the three members sign, by index.
    let (third, third_pub) = secret();
    let (a, a_pub) = secret();
    let account = holder_account(AuthRecord::Multisig {
        threshold: 2,
        members: vec![a_pub, third_pub, stand_in_key(77)],
    });
    let body = claim_with(authorization(
        &claimant,
        &holder,
        &[(0, &a), (1, &third)],
        3,
        100,
    ));
    assert_eq!(
        code_of(verify_authorization(
            Some(&account),
            &claimant,
            &body,
            &scope(),
            &policy()
        )),
        "ok"
    );
}

#[test]
fn the_examples_of_names_md_section_8_are_judged_as_written() {
    let rules = rules();
    let mut accounts = AccountRepository::new();
    let mut names = NameRegistry::new();
    names
        .register_on(&mut accounts, name("held"), address(9), 1)
        .unwrap();
    // (name, result above height 1, result at height 1); `bad_name` rows are the decoder's.
    let rows: [(&str, &str, &str); 14] = [
        ("alice", "ok", "ok"),
        ("a", "ok", "ok"),
        ("abcdefghijklmnopqrst", "ok", "ok"),
        ("iceroot", "name_forbidden_substring", "ok"),
        ("myheartwoodpool", "name_forbidden_substring", "ok"),
        ("iceroo", "ok", "ok"),
        ("admin", "name_reserved", "name_reserved"),
        ("administrator", "ok", "ok"),
        ("rootbeer", "ok", "ok"),
        ("validatoraa", "ok", "ok"),
        ("xscammerx", "name_banned", "name_banned"),
        ("held", "name_taken", "name_taken"),
        ("team", "name_reserved", "name_reserved"),
        ("heartwood", "name_forbidden_substring", "ok"),
    ];
    for (text, above, at_one) in rows {
        for (in_genesis, want) in [(false, above), (true, at_one)] {
            let got = code_of(check_register(None, &names, text, &rules, in_genesis));
            assert_eq!(got, want, "{text}, genesis {in_genesis}");
        }
    }
    for text in [
        "abcdefghijklmnopqrstu",
        "",
        "Alice",
        "alice1",
        "al-ice",
        "al ice",
    ] {
        let got = check_syntax(text.as_bytes())
            .map(|_| ())
            .map_err(NameError::code);
        assert_eq!(got, Err("bad_name"), "{text:?}");
    }
}
