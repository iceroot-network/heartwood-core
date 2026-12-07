//! Tests of the operation bodies: layouts and sizes of the specification, reading what was
//! written, the refusals of values the rules do not allow (made by writing typed values and
//! reading them back), and the proof of possession's role binding with real keys and signatures.

use std::sync::OnceLock;

use heartwood_primitives::mldsa::{self, AfterAccept, CrossCheckPolicy, Sampling};
use heartwood_primitives::signing::{self, SigningScope, SigningTag};
use heartwood_primitives::{
    AnyPublicKey, AnySecretKey, ChainIdentity, Hrp, KeyRole, MlDsaSeed, SchemeId, SigningContext,
};
use zeroize::Zeroizing;

use super::*;
use crate::validation::names::MAX_NAME_LEN;

const ACCOUNT: AddressBytes = [7; 32];
const CHAIN: SigningScope = SigningScope {
    chain: ChainIdentity {
        chain_id: 27_668,
        genesis_hash: [9; 32],
        hrp: Hrp::Tice,
    },
    context: SigningContext::Chain,
};

fn policy() -> CrossCheckPolicy {
    CrossCheckPolicy {
        transactions: Sampling { every: 1 },
        consensus_objects: AfterAccept,
    }
}

fn ready() {
    static ONCE: OnceLock<()> = OnceLock::new();
    ONCE.get_or_init(|| {
        mldsa::selftest::run().expect("the start-up self-test passes");
    });
}

fn seed(byte: u8) -> MlDsaSeed {
    MlDsaSeed::from_bytes(Zeroizing::new([byte; 32]))
}

fn key(byte: u8) -> AnyPublicKey {
    seed(byte).public_key()
}

/// A key with a real proof of possession for `role`, `account` and `nonce`.
fn proven(byte: u8, role: KeyRole, account: &AddressBytes, nonce: u64) -> ProvenKey {
    ready();
    let seed = seed(byte);
    let key = seed.public_key();
    let digest = proof_digest(role, account, nonce, &key);
    let payload = CHAIN.message(SigningTag::Proof(role), &digest);
    let proof = signing::sign(&AnySecretKey::MlDsa65(seed), &payload).expect("signing works");
    ProvenKey { key, proof }
}

fn encode(op: &Operation) -> Vec<u8> {
    op.to_bytes().expect("the values have an encoding")
}

fn read(kind: OperationKind, bytes: &[u8], fee: u128) -> Result<Operation, BodyError> {
    let mut reader = Reader::new(bytes);
    let op = Operation::read(kind, &mut reader, fee, &BodyLimits::fresh())?;
    assert!(reader.is_empty(), "{} bytes left", reader.remaining());
    Ok(op)
}

fn round_trip(op: &Operation) -> Operation {
    read(op.kind(), &encode(op), 0).expect("a valid body reads back")
}

fn vote_of(names: &[&str], basis_points: &[u16]) -> Operation {
    Operation::Vote(Vote {
        entries: names
            .iter()
            .zip(basis_points)
            .map(|(name, bp)| VoteEntry {
                name: (*name).to_owned(),
                basis_points: *bp,
            })
            .collect(),
    })
}

fn letters(count: usize) -> Vec<String> {
    (0..count)
        .map(|i| {
            let mut name = String::new();
            let mut n = i;
            for _ in 0..3 {
                name.insert(0, char::from(b'a' + u8::try_from(n % 26).unwrap_or(0)));
                n /= 26;
            }
            name
        })
        .collect()
}

#[test]
fn every_body_has_the_size_the_specification_states() {
    let second = Operation::SecondKeyRegister(SecondKey {
        key: proven(1, KeyRole::Second, &ACCOUNT, 1),
    });
    assert_eq!(encode(&second).len(), 5_266);
    let register = |name: Option<&str>| {
        Operation::ValidatorRegister(ValidatorRegistration {
            name: name.map(str::to_owned),
            consensus: proven(2, KeyRole::Consensus, &ACCOUNT, 1),
            node: proven(3, KeyRole::Node, &ACCOUNT, 1),
        })
    };
    assert_eq!(encode(&register(None)).len(), 10_535);
    assert_eq!(encode(&register(Some("exampleval"))).len(), 10_535 + 10);
    let rotate = Operation::KeyRotate(KeyRotation {
        target: RotateTarget::Second,
        key: proven(4, KeyRole::Second, &ACCOUNT, 2),
    });
    assert_eq!(encode(&rotate).len(), 5_267);
    let update = Operation::ValidatorUpdate(ValidatorKeyUpdate {
        role: KeyRole::Node,
        key: proven(5, KeyRole::Node, &ACCOUNT, 2),
    });
    assert_eq!(encode(&update).len(), 5_267);
    let multisig = Operation::MultisigRegister(MultisigRegistration {
        threshold: 3,
        members: (10..15).map(key).collect(),
    });
    assert_eq!(encode(&multisig).len(), 9_777);
    assert_eq!(
        encode(&Operation::Burn(Burn {
            asset_id: ROOT_ASSET,
            amount: 20_000_000_000_000_000,
        }))
        .len(),
        48
    );
    assert_eq!(
        encode(&Operation::NameRegister("alice".into())),
        [5, b'a', b'l', b'i', b'c', b'e']
    );
    assert_eq!(
        encode(&Operation::ValidatorResign(ResignKind::Permanent)),
        [1]
    );
    assert_eq!(
        encode(&Operation::ShareDeclare(ShareTerms {
            share_basis_points: 1_000,
            interval_days: 7,
            payout: [0xc3; 32],
        })),
        [&[0xe8, 0x03, 0x07][..], &[0xc3; 32][..]].concat()
    );
    let claim = Operation::NameClaim(NameClaim {
        name: "alice".into(),
        holder: [0x11; 32],
        holder_nonce: 12,
        expiry: 5_000,
        authorization: vec![AuthorizationEntry {
            member: 0,
            signature: proven(6, KeyRole::Account, &ACCOUNT, 1).proof,
        }],
    });
    // 45 + len(name) + len(authorization): 45 + 5 + 3,316.
    assert_eq!(encode(&claim).len(), 45 + 5 + 3_316);
}

#[test]
fn a_transfer_of_the_specification_is_laid_out_as_shown() {
    let transfer = Operation::Transfer(Transfer {
        asset_id: ROOT_ASSET,
        lines: vec![
            TransferLine {
                amount: 3 * 10u128.pow(18),
                recipient: [0xa1; 32],
            },
            TransferLine {
                amount: 25 * 10u128.pow(17),
                recipient: [0xb2; 32],
            },
        ],
    });
    let expected = format!(
        "{}0200{}{}{}{}",
        "00".repeat(32),
        "00002cf61a24a2290000000000000000",
        "a1".repeat(32),
        "00007a22c1c8b1220000000000000000",
        "b2".repeat(32)
    );
    assert_eq!(hex::encode(encode(&transfer)), expected);
    assert_eq!(encode(&transfer).len(), 34 + 48 * 2);
    assert_eq!(round_trip(&transfer), transfer);
}

#[test]
fn a_burn_of_the_specification_is_laid_out_as_shown() {
    let burn = Operation::Burn(Burn {
        asset_id: ROOT_ASSET,
        amount: 2 * 10u128.pow(16),
    });
    let expected =
        format!("{}0000 82df e40d 4700 0000 0000 0000 0000", "00".repeat(32)).replace(' ', "");
    assert_eq!(hex::encode(encode(&burn)), expected);
}

#[test]
fn the_minimum_vote_of_the_specification_is_81_bytes() {
    let names: Vec<String> = (b'a'..=b't').map(|b| char::from(b).to_string()).collect();
    let refs: Vec<&str> = names.iter().map(String::as_str).collect();
    let vote = vote_of(&refs, &[500; 20]);
    let bytes = encode(&vote);
    assert_eq!(bytes.len(), 81);
    assert_eq!(hex::encode(&bytes[..9]), "140161f4010162f401");
    assert_eq!(round_trip(&vote), vote);
}

#[test]
fn the_largest_vote_is_1220_bytes() {
    let names: Vec<String> = letters(53)
        .into_iter()
        .map(|prefix| format!("{prefix}{}", "x".repeat(MAX_NAME_LEN - 3)))
        .collect();
    let refs: Vec<&str> = names.iter().map(String::as_str).collect();
    let mut shares = vec![189u16; 36];
    shares.extend([188u16; 17]);
    let vote = vote_of(&refs, &shares);
    assert_eq!(encode(&vote).len(), 1 + 53 * 23);
    assert_eq!(round_trip(&vote), vote);
}

#[test]
fn a_vote_withdrawal_is_one_zero_byte() {
    let withdrawal = Operation::Vote(Vote::default());
    assert_eq!(encode(&withdrawal), [0]);
    assert_eq!(round_trip(&withdrawal), withdrawal);
}

#[test]
fn vote_values_the_rules_refuse_are_refused_in_byte_order() {
    let names: Vec<String> = letters(60);
    let refs: Vec<&str> = names.iter().map(String::as_str).collect();
    let refuse = |names: &[&str], shares: &[u16]| {
        let vote = vote_of(names, shares);
        read(OperationKind::Vote, &encode(&vote), 0).expect_err("refused")
    };
    // The count first.
    assert_eq!(refuse(&refs[..19], &[500; 19]), BodyError::CountOutOfRange);
    assert_eq!(refuse(&refs[..1], &[500]), BodyError::CountOutOfRange);
    assert_eq!(refuse(&refs[..54], &[185; 54]), BodyError::CountOutOfRange);
    // A share of 0 or above 500.
    let mut shares = [500u16; 20];
    shares[3] = 0;
    assert_eq!(refuse(&refs[..20], &shares), BodyError::VoteShareRange);
    shares[3] = 501;
    assert_eq!(refuse(&refs[..20], &shares), BodyError::VoteShareRange);
    // The sum.
    let mut shares = [500u16; 20];
    shares[19] = 400;
    assert_eq!(refuse(&refs[..20], &shares), BodyError::VoteSum);
    assert_eq!(refuse(&refs[..20], &[400; 20]), BodyError::VoteSum);
    // The order: a repeat and a descent.
    let mut twice: Vec<&str> = refs[..20].to_vec();
    twice[10] = twice[9];
    assert_eq!(refuse(&twice, &[500; 20]), BodyError::NotIncreasing);
    let mut down: Vec<&str> = refs[..20].to_vec();
    down.swap(4, 5);
    assert_eq!(refuse(&down, &[500; 20]), BodyError::NotIncreasing);
    // The name syntax is judged before the share and the order.
    let mut bad: Vec<&str> = refs[..20].to_vec();
    bad[0] = "Abc";
    assert_eq!(refuse(&bad, &[0; 20]), BodyError::BadName);
}

#[test]
fn a_name_sorts_before_every_name_that_begins_with_it() {
    let low = ["a", "ab", "b"];
    let mut names: Vec<String> = low.iter().map(|name| (*name).to_owned()).collect();
    names.extend(letters(17).into_iter().map(|name| format!("c{name}")));
    let refs: Vec<&str> = names.iter().map(String::as_str).collect();
    let vote = vote_of(&refs, &[500; 20]);
    assert_eq!(round_trip(&vote), vote);
}

#[test]
fn a_milestone_can_narrow_the_vote_limits() {
    let names = letters(20);
    let refs: Vec<&str> = names.iter().map(String::as_str).collect();
    let vote = vote_of(&refs, &[500; 20]);
    let bytes = encode(&vote);
    let limits = BodyLimits {
        vote_max_content_bytes: 80,
        ..BodyLimits::fresh()
    };
    let mut reader = Reader::new(&bytes);
    assert_eq!(
        Operation::read(OperationKind::Vote, &mut reader, 0, &limits),
        Err(BodyError::VoteTooLarge)
    );
}

#[test]
fn transfer_values_the_rules_refuse_are_refused_in_byte_order() {
    let line = |amount: u128| TransferLine {
        amount,
        recipient: [3; 32],
    };
    let transfer = |lines: Vec<TransferLine>| {
        encode(&Operation::Transfer(Transfer {
            asset_id: ROOT_ASSET,
            lines,
        }))
    };
    assert!(read(OperationKind::Transfer, &transfer(vec![line(1)]), 0).is_ok());
    assert_eq!(
        read(OperationKind::Transfer, &transfer(Vec::new()), 0),
        Err(BodyError::CountOutOfRange)
    );
    assert_eq!(
        read(OperationKind::Transfer, &transfer(vec![line(1); 257]), 0),
        Err(BodyError::CountOutOfRange)
    );
    assert!(read(OperationKind::Transfer, &transfer(vec![line(1); 256]), 0).is_ok());
    assert_eq!(
        read(
            OperationKind::Transfer,
            &transfer(vec![line(1), line(0)]),
            0
        ),
        Err(BodyError::AmountZero)
    );
    let other = encode(&Operation::Transfer(Transfer {
        asset_id: [1; 32],
        lines: vec![line(1)],
    }));
    assert_eq!(
        read(OperationKind::Transfer, &other, 0),
        Err(BodyError::AssetNotAccepted)
    );
    // The sum of the amounts, and the sum with the fee, must fit in 128 bits.
    let big = transfer(vec![line(u128::MAX), line(1)]);
    assert_eq!(
        read(OperationKind::Transfer, &big, 0),
        Err(BodyError::AmountOverflow)
    );
    let full = transfer(vec![line(u128::MAX)]);
    assert!(read(OperationKind::Transfer, &full, 0).is_ok());
    assert_eq!(
        read(OperationKind::Transfer, &full, 1),
        Err(BodyError::AmountOverflow)
    );
}

#[test]
fn burn_resign_and_share_values_the_rules_refuse_are_refused() {
    let burn =
        |asset_id: [u8; 32], amount: u128| encode(&Operation::Burn(Burn { asset_id, amount }));
    assert!(read(OperationKind::Burn, &burn(ROOT_ASSET, 1), 0).is_ok());
    assert_eq!(
        read(OperationKind::Burn, &burn(ROOT_ASSET, 0), 0),
        Err(BodyError::AmountZero)
    );
    assert_eq!(
        read(OperationKind::Burn, &burn([1; 32], 1), 0),
        Err(BodyError::AssetNotAccepted)
    );
    for (byte, expected) in [
        (0u8, true),
        (1, true),
        (2, true),
        (3, false),
        (4, false),
        (255, false),
    ] {
        assert_eq!(ResignKind::from_wire(byte).is_ok(), expected, "{byte}");
    }
    let share = |bp: u16, days: u8| {
        encode(&Operation::ShareDeclare(ShareTerms {
            share_basis_points: bp,
            interval_days: days,
            payout: [0; 32],
        }))
    };
    for (bp, days) in [(0u16, 1u8), (10_000, 7), (500, 1)] {
        assert!(
            read(OperationKind::ShareDeclare, &share(bp, days), 0).is_ok(),
            "{bp} {days}"
        );
    }
    for bp in [10_001u16, 65_535] {
        assert_eq!(
            read(OperationKind::ShareDeclare, &share(bp, 7), 0),
            Err(BodyError::ShareRange)
        );
    }
    for days in [0u8, 2, 3, 6, 8, 30, 255] {
        assert_eq!(
            read(OperationKind::ShareDeclare, &share(10, days), 0),
            Err(BodyError::BadFlag)
        );
    }
}

#[test]
fn a_multisig_registration_reads_back_and_refuses_its_range_errors() {
    let registration = |threshold: u8, keys: Vec<AnyPublicKey>| {
        encode(&Operation::MultisigRegister(MultisigRegistration {
            threshold,
            members: keys,
        }))
    };
    let keys = |n: u8| (20..20 + n).map(key).collect::<Vec<_>>();
    for (threshold, count) in [(1u8, 2u8), (2, 3), (3, 5), (5, 5)] {
        let bytes = registration(threshold, keys(count));
        let op = read(OperationKind::MultisigRegister, &bytes, 0).expect("valid");
        assert_eq!(encode(&op), bytes);
    }
    assert_eq!(
        read(
            OperationKind::MultisigRegister,
            &registration(1, keys(1)),
            0
        ),
        Err(BodyError::CountOutOfRange)
    );
    assert_eq!(
        read(
            OperationKind::MultisigRegister,
            &registration(3, keys(6)),
            0
        ),
        Err(BodyError::CountOutOfRange)
    );
    // The count is judged before the threshold.
    assert_eq!(
        read(
            OperationKind::MultisigRegister,
            &registration(0, keys(6)),
            0
        ),
        Err(BodyError::CountOutOfRange)
    );
    assert_eq!(
        read(
            OperationKind::MultisigRegister,
            &registration(0, keys(3)),
            0
        ),
        Err(BodyError::ThresholdRange)
    );
    assert_eq!(
        read(
            OperationKind::MultisigRegister,
            &registration(4, keys(3)),
            0
        ),
        Err(BodyError::ThresholdRange)
    );
    let mut twice = keys(3);
    twice[2] = twice[0].clone();
    assert_eq!(
        read(OperationKind::MultisigRegister, &registration(2, twice), 0),
        Err(BodyError::DuplicateMember)
    );
}

#[test]
fn registration_slots_name_their_roles() {
    for byte in 0u8..=255 {
        let consensus = slot_role(byte, KeyRole::Consensus);
        let node = slot_role(byte, KeyRole::Node);
        match byte {
            2 => assert_eq!(
                (consensus, node),
                (Ok(KeyRole::Consensus), Err(BodyError::RoleMismatch))
            ),
            3 => assert_eq!(
                (consensus, node),
                (Err(BodyError::RoleMismatch), Ok(KeyRole::Node))
            ),
            0 | 1 => assert_eq!(
                (consensus, node),
                (Err(BodyError::RoleMismatch), Err(BodyError::RoleMismatch))
            ),
            4 => assert_eq!(
                (consensus, node),
                (Err(BodyError::RetiredRole), Err(BodyError::RetiredRole))
            ),
            _ => assert_eq!(
                (consensus, node),
                (Err(BodyError::UnknownRole), Err(BodyError::UnknownRole))
            ),
        }
        let update = update_role(byte);
        match byte {
            2 => assert_eq!(update, Ok(KeyRole::Consensus)),
            3 => assert_eq!(update, Ok(KeyRole::Node)),
            0 | 1 => assert_eq!(update, Err(BodyError::RoleMismatch)),
            4 => assert_eq!(update, Err(BodyError::RetiredRole)),
            _ => assert_eq!(update, Err(BodyError::UnknownRole)),
        }
    }
}

#[test]
fn a_validator_registration_reads_its_slots_in_order() {
    let registration = Operation::ValidatorRegister(ValidatorRegistration {
        name: Some("validatoraa".into()),
        consensus: proven(30, KeyRole::Consensus, &ACCOUNT, 1),
        node: proven(31, KeyRole::Node, &ACCOUNT, 1),
    });
    assert_eq!(round_trip(&registration), registration);
    let held = Operation::ValidatorRegister(ValidatorRegistration {
        name: None,
        consensus: proven(32, KeyRole::Consensus, &ACCOUNT, 1),
        node: proven(33, KeyRole::Node, &ACCOUNT, 1),
    });
    let bytes = encode(&held);
    assert_eq!(bytes[0], 0);
    assert_eq!(bytes[1], 2);
    assert_eq!(bytes[1 + 5_267], 3);
    assert_eq!(round_trip(&held), held);
}

#[test]
fn a_proof_verifies_for_its_role_account_and_nonce_only() {
    let consensus = proven(40, KeyRole::Consensus, &ACCOUNT, 1);
    let check = |role: KeyRole, account: &AddressBytes, nonce: u64| {
        consensus.verify(&policy(), role, account, nonce, &CHAIN)
    };
    assert_eq!(check(KeyRole::Consensus, &ACCOUNT, 1), Ok(()));
    // The proof is valid for exactly one role: the same signature presented for another role,
    // another account or another nonce does not verify.
    for role in [KeyRole::Account, KeyRole::Second, KeyRole::Node] {
        assert_eq!(
            check(role, &ACCOUNT, 1),
            Err(BodyError::BadProof),
            "{role:?}"
        );
    }
    assert_eq!(
        check(KeyRole::Consensus, &[8; 32], 1),
        Err(BodyError::BadProof)
    );
    assert_eq!(
        check(KeyRole::Consensus, &ACCOUNT, 2),
        Err(BodyError::BadProof)
    );
    // Another chain context (the ceremony id inside the genesis block) is another message.
    let ceremony = SigningScope {
        context: SigningContext::Ceremony([10; 32]),
        ..CHAIN
    };
    assert_eq!(
        consensus.verify(&policy(), KeyRole::Consensus, &ACCOUNT, 1, &ceremony),
        Err(BodyError::BadProof)
    );
}

#[test]
fn the_roles_of_a_proof_body_differ_in_digest() {
    let key = key(41);
    let digests: Vec<[u8; 32]> = KeyRole::ALL
        .into_iter()
        .map(|role| proof_digest(role, &ACCOUNT, 1, &key))
        .collect();
    for (i, a) in digests.iter().enumerate() {
        for (j, b) in digests.iter().enumerate() {
            assert_eq!(i == j, a == b);
        }
    }
}

#[test]
fn rotation_and_update_bodies_carry_their_role_first() {
    let rotate = Operation::KeyRotate(KeyRotation {
        target: RotateTarget::Account,
        key: proven(50, KeyRole::Account, &ACCOUNT, 1),
    });
    assert_eq!(encode(&rotate)[0], 0);
    assert_eq!(round_trip(&rotate), rotate);
    let second = Operation::KeyRotate(KeyRotation {
        target: RotateTarget::Second,
        key: proven(51, KeyRole::Second, &ACCOUNT, 1),
    });
    assert_eq!(encode(&second)[0], 1);
    assert_eq!(round_trip(&second), second);
    for role in [KeyRole::Consensus, KeyRole::Node] {
        let update = Operation::ValidatorUpdate(ValidatorKeyUpdate {
            role,
            key: proven(52, role, &ACCOUNT, 1),
        });
        assert_eq!(encode(&update)[0], role.wire_value());
        assert_eq!(round_trip(&update), update);
    }
}

#[test]
fn genesis_issue_reads_with_the_size_limit_of_the_milestone() {
    let lines: Vec<IssueLine> = (0..=680u16)
        .map(|i| IssueLine {
            recipient: {
                let mut recipient = [0u8; 32];
                recipient[..2].copy_from_slice(&i.to_be_bytes());
                recipient
            },
            amount: 1,
        })
        .collect();
    let at_limit = Operation::GenesisIssue(GenesisIssue::root(lines[..680].to_vec()));
    assert_eq!(
        read(OperationKind::GenesisIssue, &encode(&at_limit), 0),
        Ok(at_limit.clone())
    );
    assert_eq!(encode(&at_limit).len(), 32_676);
    let over = Operation::GenesisIssue(GenesisIssue::root(lines));
    assert_eq!(
        read(OperationKind::GenesisIssue, &encode(&over), 0),
        Err(BodyError::CountOutOfRange)
    );
}

#[test]
fn a_name_claim_reads_one_to_five_keyless_entries_in_member_order() {
    let signature = proven(60, KeyRole::Account, &ACCOUNT, 1).proof;
    let claim = |members: &[u8]| {
        encode(&Operation::NameClaim(NameClaim {
            name: "alice".into(),
            holder: [0x11; 32],
            holder_nonce: 12,
            expiry: 5_000,
            authorization: members
                .iter()
                .map(|member| AuthorizationEntry {
                    member: *member,
                    signature: signature.clone(),
                })
                .collect(),
        }))
    };
    for members in [&[0u8][..], &[0, 1], &[0, 2, 4], &[0, 1, 2, 3, 4]] {
        let bytes = claim(members);
        let op = read(OperationKind::NameClaim, &bytes, 0).expect("valid");
        assert_eq!(op.body_signature_count(), members.len());
        assert_eq!(encode(&op), bytes);
    }
    assert_eq!(
        read(OperationKind::NameClaim, &claim(&[]), 0),
        Err(BodyError::WitnessCountZero)
    );
    assert_eq!(
        read(OperationKind::NameClaim, &claim(&[0, 1, 2, 3, 4, 4]), 0),
        Err(BodyError::WitnessCountHigh)
    );
    assert_eq!(
        read(OperationKind::NameClaim, &claim(&[5]), 0),
        Err(BodyError::MemberOutOfRange)
    );
    assert_eq!(
        read(OperationKind::NameClaim, &claim(&[1, 1]), 0),
        Err(BodyError::MemberOrder)
    );
    assert_eq!(
        read(OperationKind::NameClaim, &claim(&[2, 1]), 0),
        Err(BodyError::MemberOrder)
    );
}

#[test]
fn names_in_bodies_are_one_to_twenty_letters() {
    for name in ["a", "alice", "abcdefghijklmnopqrst"] {
        let op = Operation::NameRegister(name.into());
        assert_eq!(round_trip(&op), op);
    }
    for name in [
        "",
        "Alice",
        "alice1",
        "al-ice",
        "al ice",
        "abcdefghijklmnopqrstu",
    ] {
        let bytes = encode(&Operation::NameRegister(name.into()));
        assert_eq!(
            read(OperationKind::NameRegister, &bytes, 0),
            Err(BodyError::BadName),
            "{name:?}"
        );
    }
    let registration = |name: Option<&str>| {
        encode(&Operation::ValidatorRegister(ValidatorRegistration {
            name: name.map(str::to_owned),
            consensus: proven(61, KeyRole::Consensus, &ACCOUNT, 1),
            node: proven(62, KeyRole::Node, &ACCOUNT, 1),
        }))
    };
    for name in ["Validator1", "abcdefghijklmnopqrstu"] {
        assert_eq!(
            read(
                OperationKind::ValidatorRegister,
                &registration(Some(name)),
                0
            ),
            Err(BodyError::BadName),
            "{name}"
        );
    }
}

#[test]
fn the_type_pair_and_the_signature_count_follow_the_registry() {
    let second = Operation::SecondKeyRegister(SecondKey {
        key: proven(70, KeyRole::Second, &ACCOUNT, 1),
    });
    assert_eq!(second.type_pair(), (1, 1));
    assert_eq!(second.type_name(), "SECOND_KEY_REGISTER");
    assert_eq!(second.body_signature_count(), 1);
    let register = Operation::ValidatorRegister(ValidatorRegistration {
        name: None,
        consensus: proven(71, KeyRole::Consensus, &ACCOUNT, 1),
        node: proven(72, KeyRole::Node, &ACCOUNT, 1),
    });
    assert_eq!(register.body_signature_count(), 2);
    assert_eq!(
        Operation::ValidatorResign(ResignKind::Revoke).body_signature_count(),
        0
    );
}

#[test]
fn a_body_that_stops_early_is_truncated_and_a_bad_field_is_never_reported_as_truncated() {
    // A count that is out of range is refused although the bytes it announces are missing; a
    // count in range with the bytes missing is truncated.
    let mut writer = Writer::new();
    writer.bytes(&ROOT_ASSET);
    writer.u16_le(257);
    assert_eq!(
        read_prefix(OperationKind::Transfer, writer.as_slice()),
        Err(BodyError::CountOutOfRange)
    );
    let mut writer = Writer::new();
    writer.bytes(&ROOT_ASSET);
    writer.u16_le(2);
    assert_eq!(
        read_prefix(OperationKind::Transfer, writer.as_slice()),
        Err(BodyError::Truncated)
    );
    assert_eq!(
        read_prefix(OperationKind::Burn, &[]),
        Err(BodyError::Truncated)
    );
    assert_eq!(
        read_prefix(OperationKind::ValidatorResign, &[]),
        Err(BodyError::Truncated)
    );
}

fn read_prefix(kind: OperationKind, bytes: &[u8]) -> Result<Operation, BodyError> {
    let mut reader = Reader::new(bytes);
    Operation::read(kind, &mut reader, 0, &BodyLimits::fresh())
}

#[test]
fn a_key_and_a_proof_of_the_body_form_read_back() {
    let key = key(80);
    let mut writer = Writer::new();
    write_public_key(&mut writer, &key).expect("writes");
    assert_eq!(writer.len(), 1_955);
    let mut reader = Reader::new(writer.as_slice());
    assert_eq!(read_public_key(&mut reader), Ok(key.clone()));
    let proof = proven(80, KeyRole::Account, &ACCOUNT, 1).proof;
    let mut writer = Writer::new();
    write_proof(&mut writer, &proof).expect("writes");
    assert_eq!(writer.len(), 3_311);
    let mut reader = Reader::new(writer.as_slice());
    assert_eq!(read_proof(&mut reader), Ok(proof));
    assert_eq!(SchemeId::MlDsa65.wire_value(), 2);
}

#[test]
fn a_value_with_no_encoding_is_an_error_and_never_a_mismatched_prefix() {
    // A name of 21 to 255 bytes has a length byte and is refused on reading.
    let long = Operation::NameRegister("a".repeat(21));
    assert_eq!(
        read(OperationKind::NameRegister, &encode(&long), 0),
        Err(BodyError::BadName)
    );
    // Beyond 255 bytes there is no length byte to write.
    let too_long = Operation::NameRegister("a".repeat(256));
    assert_eq!(too_long.to_bytes(), Err(BodyError::BadName));
    let many = Operation::Vote(Vote {
        entries: (0..256)
            .map(|_| VoteEntry {
                name: "a".into(),
                basis_points: 1,
            })
            .collect(),
    });
    assert_eq!(many.to_bytes(), Err(BodyError::CountOutOfRange));
    let lines = Operation::Transfer(Transfer {
        asset_id: ROOT_ASSET,
        lines: vec![
            TransferLine {
                amount: 1,
                recipient: [0; 32],
            };
            65_536
        ],
    });
    assert_eq!(lines.to_bytes(), Err(BodyError::CountOutOfRange));
    let members = Operation::MultisigRegister(MultisigRegistration {
        threshold: 1,
        members: vec![key(90); 256],
    });
    assert_eq!(members.to_bytes(), Err(BodyError::CountOutOfRange));
}

#[test]
fn every_error_has_a_distinct_stable_code() {
    // An exhaustive match: a variant added to `BodyError` is a compile error here until it is
    // placed, and the list must then hold every variant exactly once.
    fn place(error: BodyError) -> usize {
        match error {
            BodyError::Truncated => 0,
            BodyError::BadScheme => 1,
            BodyError::BadKeyLength => 2,
            BodyError::KeyT1Zero => 3,
            BodyError::BadSignatureLength => 4,
            BodyError::AssetNotAccepted => 5,
            BodyError::CountOutOfRange => 6,
            BodyError::AmountZero => 7,
            BodyError::NotIncreasing => 8,
            BodyError::RoleMismatch => 9,
            BodyError::RetiredRole => 10,
            BodyError::UnknownRole => 11,
            BodyError::BadFlag => 12,
            BodyError::BadName => 13,
            BodyError::ThresholdRange => 14,
            BodyError::DuplicateMember => 15,
            BodyError::DuplicateKey => 16,
            BodyError::ShareRange => 17,
            BodyError::AmountOverflow => 18,
            BodyError::VoteTooLarge => 19,
            BodyError::VoteShareRange => 20,
            BodyError::VoteSum => 21,
            BodyError::WitnessCountZero => 22,
            BodyError::WitnessCountHigh => 23,
            BodyError::MemberOutOfRange => 24,
            BodyError::MemberOrder => 25,
            BodyError::KeyNotAllowed => 26,
            BodyError::BadProof => 27,
            BodyError::EvidenceKind => 28,
            BodyError::EvidenceHeaderLength => 29,
            BodyError::EvidenceHeaderVersion => 30,
            BodyError::EvidenceIdentical => 31,
            BodyError::EvidenceOrder => 32,
            BodyError::Asset(_) => 33,
        }
    }
    let all = [
        BodyError::Truncated,
        BodyError::BadScheme,
        BodyError::BadKeyLength,
        BodyError::KeyT1Zero,
        BodyError::BadSignatureLength,
        BodyError::AssetNotAccepted,
        BodyError::CountOutOfRange,
        BodyError::AmountZero,
        BodyError::NotIncreasing,
        BodyError::RoleMismatch,
        BodyError::RetiredRole,
        BodyError::UnknownRole,
        BodyError::BadFlag,
        BodyError::BadName,
        BodyError::ThresholdRange,
        BodyError::DuplicateMember,
        BodyError::DuplicateKey,
        BodyError::ShareRange,
        BodyError::AmountOverflow,
        BodyError::VoteTooLarge,
        BodyError::VoteShareRange,
        BodyError::VoteSum,
        BodyError::WitnessCountZero,
        BodyError::WitnessCountHigh,
        BodyError::MemberOutOfRange,
        BodyError::MemberOrder,
        BodyError::KeyNotAllowed,
        BodyError::BadProof,
        BodyError::EvidenceKind,
        BodyError::EvidenceHeaderLength,
        BodyError::EvidenceHeaderVersion,
        BodyError::EvidenceIdentical,
        BodyError::EvidenceOrder,
        BodyError::Asset(crate::assets::AssetBodyError::InvalidAssetName),
    ];
    let places: Vec<usize> = all.iter().map(|error| place(*error)).collect();
    assert_eq!(places, (0..all.len()).collect::<Vec<_>>());
    let mut codes: Vec<&str> = all.iter().map(|error| error.code()).collect();
    codes.sort_unstable();
    codes.dedup();
    assert_eq!(codes.len(), all.len());
    assert!(codes.iter().all(|code| {
        code.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
    }));
}

#[test]
fn the_milestone_limits_are_read_at_their_edges() {
    let names = letters(60);
    let refs: Vec<&str> = names.iter().map(String::as_str).collect();
    let vote_with = |count: usize, shares: &[u16], limits: &BodyLimits| {
        let bytes = encode(&vote_of(&refs[..count], shares));
        let mut reader = Reader::new(&bytes);
        Operation::read(OperationKind::Vote, &mut reader, 0, limits)
    };
    // Entries: the count range is inclusive on both sides and comes from the limits.
    let narrow = BodyLimits {
        vote_min_entries: 22,
        vote_max_entries: 25,
        vote_max_basis_points: 460,
        ..BodyLimits::fresh()
    };
    // Shares that sum to 10,000 with `first` for the first entry and the rest spread evenly.
    let spread =
        |count: usize, first: u16| {
            let rest = 10_000 - usize::from(first);
            let others = count - 1;
            let mut shares = vec![first];
            shares.extend((0..others).map(|i| {
                u16::try_from(rest / others + usize::from(i < rest % others)).expect("fits")
            }));
            shares
        };
    assert_eq!(
        vote_with(21, &spread(21, 450), &narrow),
        Err(BodyError::CountOutOfRange)
    );
    assert!(vote_with(22, &spread(22, 450), &narrow).is_ok());
    assert!(vote_with(25, &spread(25, 450), &narrow).is_ok());
    assert_eq!(
        vote_with(26, &spread(26, 450), &narrow),
        Err(BodyError::CountOutOfRange)
    );
    // Basis points: 460 is the most.
    assert!(vote_with(22, &spread(22, 460), &narrow).is_ok());
    assert_eq!(
        vote_with(22, &spread(22, 461), &narrow),
        Err(BodyError::VoteShareRange)
    );
    // Bytes: a vote body of exactly the limit passes, one byte more is too large.
    let names20: Vec<String> = letters(20).into_iter().map(|n| format!("{n}x")).collect();
    let refs20: Vec<&str> = names20.iter().map(String::as_str).collect();
    let bytes = encode(&vote_of(&refs20, &[500; 20]));
    let at_limit = BodyLimits {
        vote_max_content_bytes: bytes.len(),
        ..BodyLimits::fresh()
    };
    let below = BodyLimits {
        vote_max_content_bytes: bytes.len() - 1,
        ..BodyLimits::fresh()
    };
    let read_with = |limits: &BodyLimits| {
        let mut reader = Reader::new(&bytes);
        Operation::read(OperationKind::Vote, &mut reader, 0, limits)
    };
    assert!(read_with(&at_limit).is_ok());
    assert_eq!(read_with(&below), Err(BodyError::VoteTooLarge));
    // Multisig members: 2 to `multisig.maxKeys`.
    let keys = |n: u8| (100..100 + n).map(key).collect::<Vec<_>>();
    let multisig = |threshold: u8, n: u8| {
        encode(&Operation::MultisigRegister(MultisigRegistration {
            threshold,
            members: keys(n),
        }))
    };
    let three = BodyLimits {
        multisig_max_keys: 3,
        ..BodyLimits::fresh()
    };
    let read_multisig = |bytes: &[u8]| {
        let mut reader = Reader::new(bytes);
        Operation::read(OperationKind::MultisigRegister, &mut reader, 0, &three)
    };
    assert!(read_multisig(&multisig(2, 3)).is_ok());
    assert_eq!(
        read_multisig(&multisig(2, 4)),
        Err(BodyError::CountOutOfRange)
    );
    // A genesis record: the most lines follow the size limit.
    let small = BodyLimits {
        max_transaction_bytes: 101 + 48 * 2,
        ..BodyLimits::fresh()
    };
    let issue = |n: u8| {
        encode(&Operation::GenesisIssue(GenesisIssue::root(
            (1..=n)
                .map(|i| IssueLine {
                    recipient: [i; 32],
                    amount: 1,
                })
                .collect(),
        )))
    };
    let read_issue = |bytes: &[u8]| {
        let mut reader = Reader::new(bytes);
        Operation::read(OperationKind::GenesisIssue, &mut reader, 0, &small)
    };
    assert!(read_issue(&issue(2)).is_ok());
    assert_eq!(read_issue(&issue(3)), Err(BodyError::CountOutOfRange));
}

#[test]
fn an_authorization_is_a_witness_and_follows_the_milestone_key_count() {
    let signature = proven(110, KeyRole::Account, &ACCOUNT, 1).proof;
    let claim = |members: &[u8]| {
        encode(&Operation::NameClaim(NameClaim {
            name: "alice".into(),
            holder: [0x11; 32],
            holder_nonce: 1,
            expiry: 10,
            authorization: members
                .iter()
                .map(|member| AuthorizationEntry {
                    member: *member,
                    signature: signature.clone(),
                })
                .collect(),
        }))
    };
    let three = BodyLimits {
        multisig_max_keys: 3,
        ..BodyLimits::fresh()
    };
    let read_with = |bytes: &[u8]| {
        let mut reader = Reader::new(bytes);
        Operation::read(OperationKind::NameClaim, &mut reader, 0, &three)
    };
    assert!(read_with(&claim(&[0, 1, 2])).is_ok());
    assert_eq!(
        read_with(&claim(&[0, 1, 2, 3])),
        Err(BodyError::WitnessCountHigh)
    );
    assert_eq!(read_with(&claim(&[3])), Err(BodyError::MemberOutOfRange));
}

#[test]
fn the_two_keys_of_a_registration_must_differ() {
    let same = proven(120, KeyRole::Consensus, &ACCOUNT, 1);
    let registration = |node: ProvenKey| ValidatorRegistration {
        name: None,
        consensus: same.clone(),
        node,
    };
    assert_eq!(
        registration(proven(121, KeyRole::Node, &ACCOUNT, 1)).check_distinct_keys(),
        Ok(())
    );
    assert_eq!(
        registration(proven(120, KeyRole::Node, &ACCOUNT, 1)).check_distinct_keys(),
        Err(BodyError::DuplicateKey)
    );
}

#[test]
fn an_empty_name_has_no_encoding_of_its_own() {
    let registration = Operation::ValidatorRegister(ValidatorRegistration {
        name: Some(String::new()),
        consensus: proven(130, KeyRole::Consensus, &ACCOUNT, 1),
        node: proven(131, KeyRole::Node, &ACCOUNT, 1),
    });
    // The length 0 means "use the name the account holds"; an empty name must not be written as it.
    assert_eq!(registration.to_bytes(), Err(BodyError::BadName));
}

mod properties {
    use proptest::collection::{btree_set, vec};
    use proptest::prelude::*;

    use super::*;
    use crate::validation::names::check_syntax;

    fn name() -> impl Strategy<Value = String> {
        "[a-z]{1,20}"
    }

    proptest! {
        #[test]
        fn a_transfer_reads_back_whatever_its_lines(
            lines in vec((1u128..=u128::MAX / 512, any::<[u8; 32]>()), 1..=256),
            fee in 0u128..=1u128 << 100,
        ) {
            let transfer = Operation::Transfer(Transfer {
                asset_id: ROOT_ASSET,
                lines: lines
                    .iter()
                    .map(|(amount, recipient)| TransferLine { amount: *amount, recipient: *recipient })
                    .collect(),
            });
            let bytes = encode(&transfer);
            prop_assert_eq!(bytes.len(), 34 + 48 * lines.len());
            prop_assert_eq!(read(OperationKind::Transfer, &bytes, fee), Ok(transfer));
        }

        #[test]
        fn a_genesis_record_reads_back_whatever_its_increasing_recipients(
            recipients in btree_set(any::<[u8; 32]>(), 1..=64),
            amounts in vec(1u128..=u128::MAX / 64, 64),
        ) {
            let lines: Vec<IssueLine> = recipients
                .iter()
                .zip(amounts)
                .map(|(recipient, amount)| IssueLine { recipient: *recipient, amount })
                .collect();
            let issue = Operation::GenesisIssue(GenesisIssue::root(lines));
            let bytes = encode(&issue);
            prop_assert_eq!(bytes.len(), 36 + 48 * recipients.len());
            prop_assert_eq!(read(OperationKind::GenesisIssue, &bytes, 0), Ok(issue));
        }

        #[test]
        fn a_vote_of_increasing_names_summing_to_ten_thousand_reads_back(
            names in btree_set(name(), 20..=53),
        ) {
            let count = names.len();
            let base = 10_000 / count;
            let extra = 10_000 % count;
            let entries: Vec<VoteEntry> = names
                .into_iter()
                .enumerate()
                .map(|(i, name)| VoteEntry {
                    name,
                    basis_points: u16::try_from(base + usize::from(i < extra)).expect("fits"),
                })
                .collect();
            let vote = Operation::Vote(Vote { entries });
            let bytes = encode(&vote);
            prop_assert_eq!(read(OperationKind::Vote, &bytes, 0), Ok(vote.clone()));
            // Two entries swapped break the order and nothing else.
            let Operation::Vote(mut swapped) = vote else { unreachable!() };
            swapped.entries.swap(3, 4);
            prop_assert_eq!(
                read(OperationKind::Vote, &encode(&Operation::Vote(swapped)), 0),
                Err(BodyError::NotIncreasing)
            );
        }

        #[test]
        fn name_syntax_is_one_to_twenty_letters(bytes in vec(any::<u8>(), 0..=24)) {
            let expected = (1..=20).contains(&bytes.len()) && bytes.iter().all(|byte| (0x61..=0x7a).contains(byte));
            prop_assert_eq!(check_syntax(&bytes).is_ok(), expected);
        }

        #[test]
        fn a_name_register_reads_back_whatever_the_letters(name in name()) {
            let op = Operation::NameRegister(name);
            prop_assert_eq!(read(OperationKind::NameRegister, &encode(&op), 0), Ok(op));
        }

        #[test]
        fn share_terms_are_accepted_exactly_inside_their_ranges(
            share in 0u16..=u16::MAX,
            days in 0u8..=u8::MAX,
        ) {
            let terms = Operation::ShareDeclare(ShareTerms {
                share_basis_points: share,
                interval_days: days,
                payout: [1; 32],
            });
            let result = read(OperationKind::ShareDeclare, &encode(&terms), 0);
            if share > 10_000 {
                prop_assert_eq!(result, Err(BodyError::ShareRange));
            } else if days != 1 && days != 7 {
                prop_assert_eq!(result, Err(BodyError::BadFlag));
            } else {
                prop_assert_eq!(result, Ok(terms));
            }
        }
    }
}
