//! The state rules of `SECOND_KEY_REGISTER` (SK-1 to SK-4), `KEY_ROTATE` (KR-1 to KR-5) and
//! `MULTISIG_REGISTER` (MS-1, MS-2) against the verdicts of the reference model
//! (`tests/data/key_verdicts.txt`, made by `gen_key_verdicts.py` from `tools/idref`): the key
//! operations of N-STATE, and the part of P-ID6 these rules own.
//!
//! A case is a sender with an authentication record, a key index that is consistent with it plus
//! memberships of other accounts, a carried key or none, and a body. The rules read the sender's
//! account, the key index and the carried key; no signature is involved. The uniqueness rows of
//! section 6 are `KeyIndex::check_introduction`'s (group ID2-E); every case is judged in full.

use std::collections::BTreeMap;

use heartwood_crypto::transactions::public_key_of;
use heartwood_crypto::transactions::types::{
    KeyRotation, MultisigRegistration, ProvenKey, RotateTarget, proof_digest,
};
use heartwood_primitives::mldsa::{AnyPublicKey, MlDsaSeed, selftest};
use heartwood_primitives::{
    Address, AnySecretKey, ChainIdentity, Hrp, SigningContext, SigningScope, SigningTag, sign,
};
use heartwood_state::accounts::{Account, AuthRecord};
use heartwood_state::key_index::{KeyIndex, Membership, MembershipRole};
use heartwood_transactions::handlers::keys::rules::{
    check_multisig, check_rotation, check_second_key,
};

const CORPUS: &str = include_str!("data/key_verdicts.txt");

fn sender() -> Address {
    Address::from_bytes([0x10; 32])
}

fn holder(byte: u8) -> Address {
    Address::from_bytes([byte; 32])
}

/// The universe of the corpus: `k0` to `k11`, twelve distinct keys. The rules read identities
/// only; the secret keys are kept so that a rotation's body carries the proof its key makes.
fn universe() -> BTreeMap<String, AnySecretKey> {
    selftest::run().expect("the verifier's self-test");
    (0..12)
        .map(|i| {
            let seed = MlDsaSeed::generate().expect("a seed");
            (format!("k{i}"), AnySecretKey::MlDsa65(seed))
        })
        .collect()
}

fn role_of(code: u8) -> MembershipRole {
    MembershipRole::from_code(code).expect("a role code")
}

/// The proof of possession a key makes for the role of `target` as the sender at nonce 1, in the
/// chain scope: the body of a rotation that the rules see is one that stage 5 would accept.
fn proven(secret: &AnySecretKey, target: RotateTarget) -> ProvenKey {
    let scope = SigningScope {
        chain: ChainIdentity {
            chain_id: 27_668,
            genesis_hash: [0; 32],
            hrp: Hrp::Tice,
        },
        context: SigningContext::Chain,
    };
    let role = target.proof_role();
    let key = public_key_of(secret);
    let digest = proof_digest(role, sender().as_bytes(), 1, &key);
    let proof = sign(secret, &scope.message(SigningTag::Proof(role), &digest)).expect("a proof");
    ProvenKey { key, proof }
}

struct Case<'a> {
    account: Option<Account>,
    index: KeyIndex,
    carried: Option<&'a AnyPublicKey>,
}

fn field<'a>(line: &'a str, name: &str) -> &'a str {
    line.split(' ')
        .find_map(|part| {
            part.strip_prefix(name)
                .and_then(|rest| rest.strip_prefix('='))
        })
        .unwrap_or_else(|| panic!("no {name} in {line}"))
}

fn build<'a>(line: &str, keys: &'a BTreeMap<String, AnyPublicKey>) -> Case<'a> {
    let key = |name: &str| keys.get(name).unwrap_or_else(|| panic!("key {name}"));
    let mut index = KeyIndex::new();
    let auth_memberships = |index: &mut KeyIndex, entries: Vec<(&AnyPublicKey, MembershipRole)>| {
        for (key, role) in entries {
            index.add(
                key.key_id(),
                Membership {
                    role,
                    holder: sender(),
                },
            );
        }
    };
    let auth_text = field(line, "auth");
    let mut parts = auth_text.split(':');
    let (account, record) = match parts.next().expect("auth kind") {
        "absent" => (false, AuthRecord::None),
        "none" => (true, AuthRecord::None),
        "k" => {
            let a = key(parts.next().expect("key"));
            auth_memberships(&mut index, vec![(a, MembershipRole::Account)]);
            (true, AuthRecord::Key(a.clone()))
        }
        "k2" => {
            let a = key(parts.next().expect("key"));
            let b = key(parts.next().expect("key"));
            auth_memberships(
                &mut index,
                vec![(a, MembershipRole::Account), (b, MembershipRole::Second)],
            );
            (
                true,
                AuthRecord::KeyAndSecond {
                    account: a.clone(),
                    second: b.clone(),
                },
            )
        }
        "m" => {
            let threshold: u8 = parts.next().expect("threshold").parse().expect("number");
            let members: Vec<AnyPublicKey> = parts
                .next()
                .expect("members")
                .split(',')
                .map(|name| key(name).clone())
                .collect();
            auth_memberships(
                &mut index,
                members
                    .iter()
                    .map(|m| (m, MembershipRole::Member))
                    .collect(),
            );
            (true, AuthRecord::Multisig { threshold, members })
        }
        other => panic!("auth kind {other}"),
    };
    let account = account.then(|| {
        let mut account = Account::empty(sender());
        account.set_auth(record);
        account
    });
    let extra = field(line, "index");
    if extra != "-" {
        for entry in extra.split(',') {
            let mut parts = entry.split(':');
            let name = parts.next().expect("name");
            let code: u8 = parts.next().expect("code").parse().expect("number");
            let who = u8::from_str_radix(parts.next().expect("holder"), 16).expect("hex");
            index.add(
                key(name).key_id(),
                Membership {
                    role: role_of(code),
                    holder: holder(who),
                },
            );
        }
    }
    let carried = match field(line, "carried") {
        "-" => None,
        name => Some(key(name)),
    };
    Case {
        account,
        index,
        carried,
    }
}

/// The verdict of the rule: its code, `ok`, or `stub` when the case reached a function not built yet.
fn verdict(line: &str, secrets: &BTreeMap<String, AnySecretKey>) -> String {
    let keys: BTreeMap<String, AnyPublicKey> = secrets
        .iter()
        .map(|(name, secret)| (name.clone(), public_key_of(secret)))
        .collect();
    let case = build(line, &keys);
    let key = |name: &str| keys.get(name).unwrap_or_else(|| panic!("key {name}"));
    let body = field(line, "body");
    let result = match field(line, "op") {
        "sk" => {
            let name = body.strip_prefix("key=").expect("key=");
            check_second_key(case.account.as_ref(), &case.index, case.carried, key(name))
        }
        "kr" => {
            let (target, name) = body.split_once(',').expect("target,key");
            let target = match target.strip_prefix("target=").expect("target=") {
                "0" => RotateTarget::Account,
                _ => RotateTarget::Second,
            };
            let name = name.strip_prefix("key=").expect("key=");
            let secret = secrets.get(name).unwrap_or_else(|| panic!("key {name}"));
            let rotation = KeyRotation {
                target,
                key: proven(secret, target),
            };
            check_rotation(case.account.as_ref(), &case.index, case.carried, &rotation)
        }
        "ms" => {
            let (threshold, members) = body.split_once(',').expect("threshold,members");
            let threshold = threshold
                .strip_prefix("threshold=")
                .and_then(|t| t.parse().ok())
                .expect("threshold");
            let members = members
                .strip_prefix("members=")
                .expect("members=")
                .split(',')
                .map(|name| key(name).clone())
                .collect();
            let registration = MultisigRegistration { threshold, members };
            check_multisig(
                case.account.as_ref(),
                &case.index,
                case.carried,
                &registration,
            )
        }
        other => panic!("op {other}"),
    };
    match result {
        Ok(()) => "ok".to_string(),
        Err(error) => error.code().unwrap_or("no code").to_string(),
    }
}

#[test]
fn the_key_rules_give_the_verdicts_of_the_reference_model() {
    let secrets = universe();
    let mut judged = 0usize;
    let mut wrong = Vec::new();
    for line in CORPUS.lines().filter(|l| !l.starts_with('#')) {
        let want = field(line, "verdict");
        let got = verdict(line, &secrets);
        judged += 1;
        if got != want {
            wrong.push(format!("{line}\n    rust: {got}"));
        }
    }
    assert!(
        wrong.is_empty(),
        "{} wrong:\n{}",
        wrong.len(),
        wrong.join("\n")
    );
    assert!(judged > 2_000, "only {judged} cases judged");
}
