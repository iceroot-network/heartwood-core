//! The `EVIDENCE` rule (`operations.md` 7.14) through the driver of a block, on a chain that
//! enforces finality: stage 3 against the book of the penalties, stage 5 (EVR-9) against the keys in
//! force, and the effects.
//!
//! Every object is a legal double sign: two headers of version 1 of one producer for one slot,
//! made from plain field values with the production header type and each signed once by the
//! production signer with the producer's consensus key under the chain's block-signing message.
//! The transaction is the production builder's. Refused cases come from the state (jailed,
//! withheld, a recorded pair, a penalized incident), from a valid key that is not the one in force,
//! or from plain values (the order of the rules of stage 3, on the facts it reads). The validator
//! records and the key history are plain values put into the ledger and the book.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::too_many_arguments)]

use std::sync::OnceLock;

use heartwood_crypto::blocks::{BlockHeader, BlockWitness, HEADER_VERSION_1, header_id};
use heartwood_crypto::transactions::builders::evidence_transaction;
use heartwood_crypto::transactions::types::Operation;
use heartwood_crypto::transactions::{Transaction, public_key_of};
use heartwood_crypto::{Milestones, Params};
use heartwood_primitives::mldsa::{AfterAccept, CrossCheckPolicy, MlDsaSeed, Sampling, selftest};
use heartwood_primitives::{
    Address, AnySecretKey, ChainIdentity, Hrp, Name, SigningContext, SigningScope, SigningTag, sign,
};
use heartwood_state::finality::penalties::{
    Evidence, EvidenceScope, FinalityParams, HeaderVotes, KeyHistory, PenaltyBook, PenaltyDelta,
    PenaltyRecord, SignedHeader, penalty_params,
};
use heartwood_state::finality::stall::Pause;
use heartwood_state::milestone_values::round_rules;
use heartwood_state::slot_rounds::RoundRules;
use heartwood_state::validators::ValidatorRecord;
use heartwood_state::{ApplyContext, BlockScope, Ledger, Refusal};
use heartwood_transactions::errors::TxError;
use heartwood_transactions::handlers::system::evidence::{Facts, stage_three};
use heartwood_transactions::handlers::transaction::apply_in_block;
use heartwood_transactions::pool_query::tx_rules;

const SEATS: u32 = 4;
const BLOCK_TIME: u32 = 8;

const POLICY: CrossCheckPolicy = CrossCheckPolicy {
    transactions: Sampling { every: 0 },
    consensus_objects: AfterAccept,
};

/// A network of four seats by slot that enforces finality, with an election check every round, a
/// jail of one check and a withheld period of three rounds.
fn milestones() -> &'static Milestones {
    static M: OnceLock<Milestones> = OnceLock::new();
    M.get_or_init(|| {
        let file = r#"{"milestones": [{"height": 1, "activeValidators": 4, "blockTime": 8,
        "finality.roundsBySlot": true, "finality.fieldsFrom": true, "finality.rulesFrom": true,
        "finality.electionCheckRounds": 1, "finality.jailElectionChecks": 1,
        "finality.withheldRounds": 3,
        "block.headerVersions": [1], "transaction.formats": [1], "feeBasisPoints": 9000,
        "block.maxTransactions": 150, "block.maxPayload": 4194304,
        "block.maxTransactionBytes": 32768, "validator.revokeDelay": 5,
        "dynamicFees.minFee": "31250000000000", "dynamicFees.witnessAllowance": {"ml-dsa-65": 3000},
        "dynamicFees.addonBytes": {"transfer": 85},
        "names.listVersion": 1, "burn.minimumAmount": "20000000000000000",
        "reward.tiers": ["5", "4", "3", "2", "1"],
        "voteWeight.supplyThresholdBasisPoints": 500, "donations": []}]}"#;
        Milestones::load(file, Hrp::Tice).expect("the milestones")
    })
}

fn scope() -> SigningScope {
    SigningScope {
        chain: ChainIdentity {
            chain_id: 27_668,
            genesis_hash: [0x5c; 32],
            hrp: Hrp::Tice,
        },
        context: SigningContext::Chain,
    }
}

fn secret() -> AnySecretKey {
    selftest::run().expect("the verifier's self-test");
    AnySecretKey::MlDsa65(MlDsaSeed::generate().expect("a seed"))
}

/// A ledger with one validator registered at height 1, the book of the penalties, and the
/// validator's consensus secret.
struct Net {
    ledger: Ledger,
    book: PenaltyBook,
    rounds: RoundRules,
    scope: SigningScope,
    accused: Address,
    key: AnySecretKey,
}

impl Net {
    fn new() -> Net {
        let account = secret();
        let key = secret();
        let node = secret();
        let accused = Address::from_public_key(&public_key_of(&account));
        let mut ledger = Ledger::new();
        ledger
            .insert_validator(ValidatorRecord::registered_at(
                accused,
                Name::new("accused").unwrap(),
                public_key_of(&key),
                public_key_of(&node),
                1,
            ))
            .unwrap();
        Net {
            ledger,
            book: PenaltyBook::default(),
            rounds: round_rules(milestones(), 2).expect("rules by slot"),
            scope: scope(),
            accused,
            key,
        }
    }

    fn params(&self) -> &'static Params {
        milestones().at(2)
    }

    /// A header of the accused at `height` in the first slot of round `round` (`content` stands
    /// for the block's payload: two blocks of one slot differ in it).
    fn header(&self, height: u32, round: u32, content: u8) -> BlockHeader {
        BlockHeader {
            version: HEADER_VERSION_1,
            timestamp: (round - 1) * SEATS * BLOCK_TIME + 3,
            height,
            previous_block: [0x11; 32],
            number_of_transactions: 0,
            total_fee: 0,
            reward: 0,
            payload_length: 0,
            payload_root: [content; 32],
            witness_root: [0; 32],
            economics_hash: [0; 32],
            producer: *self.accused.as_bytes(),
            max_height_previously_forged: height - 1,
            max_height_prevoted: 1,
            validator_set_hash: [0x33; 32],
        }
    }

    /// The header signed once with `key` under the chain's block-signing message.
    fn signed(&self, header: &BlockHeader, key: &AnySecretKey) -> SignedHeader {
        let id = header_id(header).unwrap();
        let message = self.scope.message(SigningTag::Block, id.as_bytes());
        let witness = BlockWitness::Signature(sign(key, &message).unwrap());
        SignedHeader::new(header, &witness).unwrap()
    }

    /// The `EVIDENCE` of two headers, each signed once with `key`.
    fn evidence_of(
        &self,
        a: &BlockHeader,
        b: &BlockHeader,
        key: &AnySecretKey,
    ) -> Transaction<Operation> {
        let object = Evidence::new(self.signed(a, key), self.signed(b, key)).unwrap();
        evidence_transaction(&object.encode(), &tx_rules(self.params())).unwrap()
    }

    /// A double sign of the accused at `height` in round `round`, signed with its key.
    fn double_sign(&self, height: u32, round: u32) -> Transaction<Operation> {
        let (a, b) = (self.header(height, round, 1), self.header(height, round, 2));
        self.evidence_of(&a, &b, &self.key)
    }

    /// The transaction in a block of round `round` at `height`; its changes are kept in the book
    /// when it passes. Answers the delta of the block.
    fn apply(
        &mut self,
        tx: &Transaction<Operation>,
        round: u32,
        height: u32,
    ) -> Result<PenaltyDelta, TxError> {
        let scope = self.scope;
        let ctx = ApplyContext {
            height,
            params: self.params(),
            scope: &scope,
            policy: &POLICY,
            slot: 0,
            finalized_height: None,
        };
        let mut delta = PenaltyDelta::default();
        let verdict = {
            let mut block = BlockScope {
                pause: Pause::Free,
                evidence: Some(EvidenceScope {
                    base: &self.book,
                    delta: &mut delta,
                    round,
                    height,
                    rounds: &self.rounds,
                    block_time: 8,
                    params: penalty_params(self.params()),
                }),
            };
            apply_in_block(&ctx, &mut self.ledger, tx, &mut block)
        };
        verdict?;
        self.book.apply(delta.clone());
        Ok(delta)
    }
}

fn code<T>(result: Result<T, TxError>) -> Option<&'static str> {
    result.err().and_then(|error| error.code())
}

#[test]
fn evidence_is_recorded_without_touching_any_account() {
    let mut net = Net::new();
    let ledger = net.ledger.clone();
    let tx = net.double_sign(20, 5);
    let delta = net.apply(&tx, 6, 30).expect("recorded");
    assert_eq!(
        net.ledger, ledger,
        "no account, validator or counter changes"
    );
    assert_eq!(delta.accused().collect::<Vec<_>>(), [&net.accused]);
    // C = 1, J = 1, R = 3: jailed until (6 / 1 + 1 + 1) * 1 = 8, withheld until 9.
    let record = net.book.record_of(&net.accused).copied().unwrap();
    assert_eq!(
        record,
        PenaltyRecord {
            jail_end: 8,
            withheld_until: 9,
            evidence_height: 30,
            last_round: 6,
        }
    );
    assert_eq!(net.book.pairs_of(&net.accused).count(), 1);
}

#[test]
fn a_second_offence_while_jailed_is_refused() {
    let mut net = Net::new();
    net.apply(&net.double_sign(20, 5), 6, 30).unwrap();
    let again = net.double_sign(40, 7);
    assert_eq!(
        code(net.apply(&again, 7, 45)),
        Some("evidence_accused_jailed")
    );
}

#[test]
fn a_new_incident_inside_the_withheld_period_is_refused_at_cadence_1() {
    let mut net = Net::new();
    net.apply(&net.double_sign(20, 5), 6, 30).unwrap();
    // Round 8: the jail has ended (8), the withheld period has not (9).
    let again = net.double_sign(40, 8);
    assert_eq!(
        code(net.apply(&again, 8, 45)),
        Some("evidence_accused_withheld")
    );
}

#[test]
fn the_same_pair_again_is_refused_after_both_periods() {
    let mut net = Net::new();
    let tx = net.double_sign(20, 5);
    net.apply(&tx, 6, 30).unwrap();
    assert_eq!(code(net.apply(&tx, 12, 60)), Some("evidence_pair_recorded"));
}

/// A triple sign is one incident: its first pair is penalized, and another pair of it is refused
/// after both periods (rule EVR-10), its headers' rounds being at or below the round of the
/// penalty.
#[test]
fn another_pair_of_a_penalized_incident_is_refused() {
    let mut net = Net::new();
    let (a, b, c) = (
        net.header(20, 5, 1),
        net.header(20, 5, 2),
        net.header(20, 5, 3),
    );
    net.apply(&net.evidence_of(&a, &b, &net.key), 6, 30)
        .unwrap();
    let other = net.evidence_of(&a, &c, &net.key);
    assert_eq!(
        code(net.apply(&other, 12, 60)),
        Some("evidence_already_penalized")
    );
}

#[test]
fn a_second_offence_after_release_is_applied() {
    let mut net = Net::new();
    net.apply(&net.double_sign(20, 5), 6, 30).unwrap();
    let again = net.double_sign(50, 9);
    net.apply(&again, 10, 70)
        .expect("a new incident after both periods");
    let record = net.book.record_of(&net.accused).copied().unwrap();
    assert_eq!(
        (record.last_round, record.jail_end, record.withheld_until),
        (10, 12, 13)
    );
    assert_eq!(net.book.pairs_of(&net.accused).count(), 2);
}

/// The key history in the book: the registration key in force in rounds 1 to 3, the current key
/// from round 4 (plain values of a round start that enacted an update).
fn rotated() -> (Net, AnySecretKey) {
    let mut net = Net::new();
    let old = std::mem::replace(&mut net.key, secret());
    let new = public_key_of(&net.key);
    net.ledger
        .modify_validator(net.accused, |record| {
            record.keys.consensus.key = new;
            Ok(())
        })
        .unwrap();
    let mut delta = PenaltyDelta::default();
    let history = KeyHistory {
        since_round: 1,
        entries: Vec::new(),
    };
    delta.set_history(
        net.accused,
        history.replaced(public_key_of(&old), 4).unwrap(),
    );
    net.book.apply(delta);
    (net, old)
}

#[test]
fn a_header_signed_with_a_replaced_key_in_its_rounds_verifies() {
    let (mut net, old) = rotated();
    let (a, b) = (net.header(10, 3, 1), net.header(10, 3, 2));
    let tx = net.evidence_of(&a, &b, &old);
    net.apply(&tx, 6, 30)
        .expect("signed with the key in force in round 3");
}

/// A valid signature by a valid key of the accused that was not in force in the header's round.
#[test]
fn a_header_signed_with_the_old_key_after_the_rotation_is_refused() {
    let (mut net, old) = rotated();
    let (a, b) = (net.header(20, 5, 1), net.header(20, 5, 2));
    let tx = net.evidence_of(&a, &b, &old);
    assert_eq!(code(net.apply(&tx, 6, 30)), Some("evidence_signature"));
    // The current key signs the same headers well.
    let current = net.evidence_of(&a, &b, &net.key);
    net.apply(&current, 6, 30).expect("the key in force");
}

/// Two `EVIDENCE` against one accused in one block: the second is refused (EVR-8), before the jail
/// the first set.
#[test]
fn a_second_evidence_in_one_block_is_refused() {
    let mut net = Net::new();
    let first = net.double_sign(20, 5);
    let second = net.double_sign(21, 5);
    let scope = net.scope;
    let ctx = ApplyContext {
        height: 30,
        params: net.params(),
        scope: &scope,
        policy: &POLICY,
        slot: 0,
        finalized_height: None,
    };
    let mut delta = PenaltyDelta::default();
    let mut block = BlockScope {
        pause: Pause::Paused,
        evidence: Some(EvidenceScope {
            base: &net.book,
            delta: &mut delta,
            round: 6,
            height: 30,
            rounds: &net.rounds,
            block_time: 8,
            params: penalty_params(net.params()),
        }),
    };
    // EVIDENCE is on the pause list.
    apply_in_block(&ctx, &mut net.ledger, &first, &mut block).expect("the first");
    let verdict = apply_in_block(&ctx, &mut net.ledger, &second, &mut block);
    assert_eq!(code(verdict), Some("evidence_accused_twice"));
}

/// The rules of stage 3 on plain values, in the order of the table of section 7.14: each fact that
/// fails names its code, and the earlier rules are judged first.
#[test]
fn the_rules_of_stage_three_on_plain_values_in_the_order_of_the_table() {
    let producer = Address::from_bytes([7; 32]);
    let votes = |producer: Address, height: u32, mhpf: u32, mhp: u32, id: u8| HeaderVotes {
        height,
        producer,
        max_height_previously_forged: mhpf,
        max_height_prevoted: mhp,
        block_id: heartwood_crypto::blocks::BlockId::from_bytes([id; 32]),
    };
    let params = FinalityParams {
        election_check_rounds: 1,
        jail_election_checks: 1,
        withheld_rounds: 3,
        ..FinalityParams::iceroot()
    };
    let last = PenaltyRecord {
        jail_end: 8,
        withheld_until: 9,
        evidence_height: 30,
        last_round: 6,
    };
    let good = Facts {
        headers: (
            votes(producer, 40, 39, 20, 1),
            votes(producer, 40, 39, 20, 2),
        ),
        header_rounds: (Some(7), Some(7)),
        block: (10, 70),
        registered: true,
        accused_in_block: false,
        last: Some(&last),
        pair_recorded: false,
    };
    let verdict = |facts: Facts<'_>| stage_three(&facts, &params).map(|r| r.last_round);
    assert_eq!(verdict(good), Ok(10));
    let other = Address::from_bytes([8; 32]);
    let cases: Vec<(Facts<'_>, Refusal)> = vec![
        // EVR-1 before everything else.
        (
            Facts {
                headers: (votes(producer, 40, 39, 20, 1), votes(other, 40, 39, 20, 2)),
                registered: false,
                ..good
            },
            Refusal::EvidenceProducersDiffer,
        ),
        // EVR-2: a height below 2, then a round above the block's or with no round.
        (
            Facts {
                headers: (votes(producer, 1, 0, 0, 1), votes(producer, 1, 0, 0, 2)),
                ..good
            },
            Refusal::EvidenceHeight,
        ),
        (
            Facts {
                header_rounds: (Some(7), Some(11)),
                ..good
            },
            Refusal::EvidenceHeight,
        ),
        (
            Facts {
                header_rounds: (None, Some(7)),
                ..good
            },
            Refusal::EvidenceHeight,
        ),
        // EVR-2 before EVR-3.
        (
            Facts {
                headers: (
                    votes(producer, 40, 39, 20, 1),
                    votes(producer, 41, 40, 20, 2),
                ),
                header_rounds: (Some(7), Some(11)),
                ..good
            },
            Refusal::EvidenceHeight,
        ),
        // EVR-3: two blocks of an honest forger.
        (
            Facts {
                headers: (
                    votes(producer, 40, 39, 20, 1),
                    votes(producer, 41, 40, 20, 2),
                ),
                ..good
            },
            Refusal::EvidenceNotContradicting,
        ),
        // EVR-4 before EVR-8.
        (
            Facts {
                registered: false,
                accused_in_block: true,
                ..good
            },
            Refusal::EvidenceNotValidator,
        ),
        // EVR-8 before EVR-5.
        (
            Facts {
                accused_in_block: true,
                block: (7, 45),
                ..good
            },
            Refusal::EvidenceAccusedTwice,
        ),
        // EVR-5, then EVR-6.
        (
            Facts {
                block: (7, 45),
                header_rounds: (Some(7), Some(7)),
                ..good
            },
            Refusal::EvidenceAccusedJailed,
        ),
        (
            Facts {
                block: (8, 45),
                header_rounds: (Some(7), Some(7)),
                ..good
            },
            Refusal::EvidenceAccusedWithheld,
        ),
        // EVR-7, then EVR-10.
        (
            Facts {
                pair_recorded: true,
                header_rounds: (Some(5), Some(5)),
                ..good
            },
            Refusal::EvidencePairRecorded,
        ),
        (
            Facts {
                header_rounds: (Some(6), Some(5)),
                ..good
            },
            Refusal::EvidenceAlreadyPenalized,
        ),
        // EVR-11: a bound that does not fit in a u32.
        (
            Facts {
                block: (u32::MAX - 1, 70),
                header_rounds: (Some(7), Some(7)),
                last: None,
                ..good
            },
            Refusal::EvidenceRoundOverflow,
        ),
    ];
    for (index, (facts, want)) in cases.into_iter().enumerate() {
        assert_eq!(
            stage_three(&facts, &params).map(|_| ()),
            Err(want),
            "case {index}"
        );
    }
    // EVR-10 has no bound when nothing was recorded, and one header above the round suffices.
    assert!(
        stage_three(
            &Facts {
                last: None,
                header_rounds: (Some(1), Some(1)),
                ..good
            },
            &params
        )
        .is_ok()
    );
    assert!(
        stage_three(
            &Facts {
                header_rounds: (Some(7), Some(2)),
                ..good
            },
            &params
        )
        .is_ok()
    );
}

/// The codes the rule names are the catalogue's, and the catalogue names them in section 11 of
/// `operations.md` with stage 3 and stage 5.
#[test]
fn the_codes_of_stages_3_and_5_are_in_the_catalogue() {
    let text = include_str!("../../../docs/spec/operations.md");
    let section = text
        .split("## 11. Refusal codes of this file")
        .nth(1)
        .unwrap();
    let stage = |name: &str| -> &str {
        section
            .split("\n\n")
            .find(|p| p.trim_start().starts_with(name))
            .unwrap()
    };
    for code in [
        "evidence_producers_differ",
        "evidence_height",
        "evidence_not_contradicting",
        "evidence_not_validator",
        "evidence_accused_twice",
        "evidence_accused_jailed",
        "evidence_accused_withheld",
        "evidence_pair_recorded",
        "evidence_already_penalized",
        "evidence_round_overflow",
    ] {
        assert!(Refusal::from_code(code).is_some(), "{code}");
        assert!(stage("Stage 3:").contains(&format!("`{code}`")), "{code}");
    }
    assert!(Refusal::from_code("evidence_signature").is_some());
    assert!(stage("Stage 5:").contains("`evidence_signature`"));
}
