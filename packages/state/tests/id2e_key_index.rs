//! The key index's uniqueness rule (`operations.md`, section 6) against the reference model
//! (`data/key_index_verdicts.txt`, made by `gen_key_index_verdicts.py` from `tools/idref`), and the
//! rows of the table one by one. Key ids and holders are synthetic bytes; no key, signature or proof
//! is involved.

use std::collections::BTreeSet;

use heartwood_primitives::{Address, KeyId};
use heartwood_state::key_index::{Introduction, KeyIndex, Membership, MembershipRole};

const CORPUS: &str = include_str!("data/key_index_verdicts.txt");

fn kid(byte: u8) -> KeyId {
    KeyId([byte; 32])
}

fn holder(byte: u8) -> Address {
    Address::from_bytes([byte; 32])
}

fn role_of(code: u8) -> MembershipRole {
    MembershipRole::from_code(code).expect("a role code")
}

fn byte(text: &str) -> u8 {
    u8::from_str_radix(text, 16).expect("a hex byte")
}

fn optional(text: &str) -> Option<KeyId> {
    (text != "-").then(|| kid(byte(text)))
}

fn field<'a>(line: &'a str, key: &str) -> &'a str {
    let prefix = format!("{key}=");
    line.split(' ')
        .find_map(|part| part.strip_prefix(prefix.as_str()))
        .unwrap_or_else(|| panic!("no {key} in {line}"))
}

fn index_of(text: &str) -> KeyIndex {
    let mut index = KeyIndex::new();
    if text == "-" {
        return index;
    }
    for item in text.split(',') {
        let (key, rest) = item.split_once(':').expect("key:code@holder");
        let (code, who) = rest.split_once('@').expect("code@holder");
        let membership = Membership::new(role_of(code.parse().expect("a code")), holder(byte(who)));
        assert!(
            index.add(kid(byte(key)), membership),
            "a repeated membership"
        );
    }
    index
}

#[test]
fn the_rule_equals_the_reference_model_on_the_corpus() {
    let mut cases = 0usize;
    let mut kinds = std::collections::BTreeMap::<String, usize>::new();
    let mut verdicts = std::collections::BTreeMap::<String, usize>::new();
    for line in CORPUS
        .lines()
        .filter(|l| !l.starts_with('#') && !l.is_empty())
    {
        let index = index_of(field(line, "index"));
        let key = kid(byte(field(line, "key")));
        let carried = optional(field(line, "carried"));
        let kind = field(line, "kind");
        let introduction = match kind {
            "first" => Introduction::FirstTransactionKey,
            "second" => Introduction::SecondOrRotationKey,
            "member" => Introduction::MultisigMember {
                account_key: optional(field(line, "account")),
                second_key: optional(field(line, "second")),
                carried,
            },
            "consensus" => Introduction::ConsensusKey { carried },
            "node" => Introduction::NodeKey { carried },
            other => panic!("kind {other}"),
        };
        let got = match index.check_introduction(&key, &introduction) {
            Ok(()) => "ok".to_string(),
            Err(error) => error.code().expect("a refusal").to_string(),
        };
        assert_eq!(got, field(line, "verdict"), "{line}");
        *kinds.entry(kind.to_string()).or_default() += 1;
        *verdicts.entry(got).or_default() += 1;
        cases += 1;
    }
    assert!(cases >= 4000, "{cases} cases");
    // Every kind and every refusal of the table is exercised, with accepted cases as well.
    assert_eq!(kinds.len(), 5, "{kinds:?}");
    assert!(kinds.values().all(|n| *n > 400), "{kinds:?}");
    for code in [
        "ok",
        "key_in_use",
        "key_is_validator_key",
        "key_equals_account_key",
    ] {
        assert!(
            verdicts.get(code).copied().unwrap_or(0) > 100,
            "{code}: {verdicts:?}"
        );
    }
}

fn index_with(items: &[(u8, MembershipRole, u8)]) -> KeyIndex {
    let mut index = KeyIndex::new();
    for (key, role, who) in items {
        index.add(kid(*key), Membership::new(*role, holder(*who)));
    }
    index
}

fn verdict(index: &KeyIndex, key: u8, introduction: Introduction) -> &'static str {
    match index.check_introduction(&kid(key), &introduction) {
        Ok(()) => "ok",
        Err(error) => error.code().expect("a refusal"),
    }
}

use MembershipRole::{Account, Consensus, Member, Node, Proven, Second};

#[test]
fn a_member_membership_never_blocks_the_first_use_of_a_key() {
    // The key is a member of another account's multisig; its own account may still
    // carry it at nonce 1. A second key or a rotation target on the same key is refused.
    let index = index_with(&[(9, Member, 1), (9, Member, 2)]);
    assert_eq!(verdict(&index, 9, Introduction::FirstTransactionKey), "ok");
    assert_eq!(
        verdict(&index, 9, Introduction::SecondOrRotationKey),
        "key_in_use"
    );
    // An account, second or proven membership of any holder blocks it; so does a server one.
    for role in [Account, Second, Proven] {
        let index = index_with(&[(9, role, 1)]);
        assert_eq!(
            verdict(&index, 9, Introduction::FirstTransactionKey),
            "key_in_use"
        );
    }
    for role in [Consensus, Node] {
        let index = index_with(&[(9, role, 1)]);
        assert_eq!(
            verdict(&index, 9, Introduction::FirstTransactionKey),
            "key_is_validator_key"
        );
        assert_eq!(
            verdict(&index, 9, Introduction::SecondOrRotationKey),
            "key_is_validator_key"
        );
    }
}

#[test]
fn two_validators_may_share_a_node_key_and_nothing_else() {
    let index = index_with(&[(5, Node, 1)]);
    // A second validator registers the same node key.
    assert_eq!(
        verdict(&index, 5, Introduction::NodeKey { carried: None }),
        "ok"
    );
    // The node key is not a consensus key, an account key, a second key or a member.
    assert_eq!(
        verdict(&index, 5, Introduction::ConsensusKey { carried: None }),
        "key_in_use"
    );
    assert_eq!(
        verdict(&index, 5, Introduction::FirstTransactionKey),
        "key_is_validator_key"
    );
    let member = Introduction::MultisigMember {
        account_key: None,
        second_key: None,
        carried: None,
    };
    assert_eq!(verdict(&index, 5, member), "key_is_validator_key");
    // A consensus key is one validator's alone, even for a node key.
    let index = index_with(&[(6, Consensus, 1)]);
    assert_eq!(
        verdict(&index, 6, Introduction::NodeKey { carried: None }),
        "key_in_use"
    );
    assert_eq!(
        verdict(&index, 6, Introduction::ConsensusKey { carried: None }),
        "key_in_use"
    );
}

#[test]
fn any_membership_blocks_a_consensus_key_and_a_non_node_one_blocks_a_node_key() {
    for role in [Account, Second, Member, Proven, Consensus, Node] {
        let index = index_with(&[(7, role, 3)]);
        assert_eq!(
            verdict(&index, 7, Introduction::ConsensusKey { carried: None }),
            "key_in_use",
            "{role:?}"
        );
        let node = verdict(&index, 7, Introduction::NodeKey { carried: None });
        assert_eq!(
            node,
            if role == Node { "ok" } else { "key_in_use" },
            "{role:?}"
        );
    }
    // The account key carried by the same transaction cannot be its validator key.
    let empty = KeyIndex::new();
    assert_eq!(
        verdict(
            &empty,
            7,
            Introduction::ConsensusKey {
                carried: Some(kid(7))
            }
        ),
        "key_in_use"
    );
    assert_eq!(
        verdict(
            &empty,
            7,
            Introduction::NodeKey {
                carried: Some(kid(7))
            }
        ),
        "key_in_use"
    );
    assert_eq!(
        verdict(
            &empty,
            7,
            Introduction::ConsensusKey {
                carried: Some(kid(8))
            }
        ),
        "ok"
    );
}

#[test]
fn a_multisig_member_rows_and_their_order() {
    let member = |account, second, carried| Introduction::MultisigMember {
        account_key: account,
        second_key: second,
        carried,
    };
    // Two multisig accounts may share a member; a retired proven key may be named again.
    let index = index_with(&[(4, Member, 1), (4, Proven, 2)]);
    assert_eq!(verdict(&index, 4, member(None, None, None)), "ok");
    // The server membership is judged first, then the sender's own keys, then other accounts'.
    let index = index_with(&[(4, Node, 1), (4, Account, 2)]);
    assert_eq!(
        verdict(&index, 4, member(Some(kid(4)), None, Some(kid(4)))),
        "key_is_validator_key"
    );
    let index = index_with(&[(4, Account, 1)]);
    assert_eq!(
        verdict(&index, 4, member(Some(kid(4)), None, None)),
        "key_equals_account_key"
    );
    assert_eq!(
        verdict(&index, 4, member(None, Some(kid(4)), None)),
        "key_equals_account_key"
    );
    assert_eq!(
        verdict(&index, 4, member(None, None, Some(kid(4)))),
        "key_equals_account_key"
    );
    // The current account or second key of another account is in use.
    assert_eq!(verdict(&index, 4, member(None, None, None)), "key_in_use");
    let index = index_with(&[(4, Second, 1)]);
    assert_eq!(verdict(&index, 4, member(None, None, None)), "key_in_use");
}

#[test]
fn memberships_are_added_removed_and_restored_exactly() {
    let mut index = KeyIndex::new();
    let a = Membership::new(Member, holder(1));
    let b = Membership::new(Member, holder(2));
    assert!(index.add(kid(1), a));
    assert!(!index.add(kid(1), a));
    assert!(index.add(kid(1), b));
    // Replacing one account's membership leaves the other's.
    assert!(index.remove(&kid(1), &a));
    assert!(!index.remove(&kid(1), &a));
    assert_eq!(index.memberships(&kid(1)), Some(&BTreeSet::from([b])));
    assert!(index.remove(&kid(1), &b));
    assert!(index.is_empty());
    // Restore puts an entry back, or removes it.
    index.restore(kid(2), Some(BTreeSet::from([a, b])));
    assert_eq!(index.len(), 1);
    index.restore(kid(2), None);
    assert!(index.is_empty());
    index.restore(kid(2), Some(BTreeSet::new()));
    assert!(index.is_empty());
    // Role codes are those of the digest; 4 and 5 are not roles.
    for role in [Account, Second, Consensus, Node, Member, Proven] {
        assert_eq!(MembershipRole::from_code(role.code()), Some(role));
    }
    assert_eq!(MembershipRole::from_code(4), None);
    assert_eq!(MembershipRole::from_code(5), None);
}
