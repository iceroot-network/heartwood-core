//! The consensus key in force for a header of an `EVIDENCE` (`docs/finality.md` 9.1): "A header at
//! a height whose round is not yet reached, or before the producer's registration, has no key and
//! is refused". [`KeysInForce`] on plain values only: one validator record in a ledger, a book with
//! a plain key history, and plain headers that are never signed. The public keys are plain values
//! that verify nothing; no signature or proof is made or read.

use std::sync::OnceLock;

use heartwood_crypto::Milestones;
use heartwood_crypto::blocks::{BlockHeader, HEADER_VERSION_1};
use heartwood_primitives::{Address, AnyPublicKey, Hrp, Name, SchemeId};
use heartwood_state::Ledger;
use heartwood_state::finality::penalties::{
    HeaderKeys, KeyHistory, KeysInForce, PenaltyBook, PenaltyDelta,
};
use heartwood_state::milestone_values::round_rules;
use heartwood_state::slot_rounds::RoundRules;
use heartwood_state::validators::ValidatorRecord;

const SEATS: u32 = 4;
const BLOCK_TIME: u32 = 8;
/// The height of the validator's registration.
const REGISTERED: u32 = 10;

/// Four seats by slot, `blockTime` 8.
fn milestones() -> &'static Milestones {
    static M: OnceLock<Milestones> = OnceLock::new();
    M.get_or_init(|| {
        let file = r#"{"milestones": [{"height": 1, "activeValidators": 4, "blockTime": 8,
        "finality.roundsBySlot": true, "finality.fieldsFrom": true, "finality.rulesFrom": true,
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

/// A plain public key made of the byte `i` (it verifies nothing).
fn key(i: u8) -> AnyPublicKey {
    let mut bytes = vec![i; 1952];
    if let Some(b) = bytes.get_mut(40) {
        *b = 1;
    }
    AnyPublicKey::from_bytes(SchemeId::MlDsa65, &bytes).expect("a key")
}

/// A header of `producer` at `height` in the first slot of round `round`, never signed.
fn header(producer: &Address, height: u32, round: u32) -> BlockHeader {
    BlockHeader {
        version: HEADER_VERSION_1,
        timestamp: (round - 1) * SEATS * BLOCK_TIME + 3,
        height,
        previous_block: [0x11; 32],
        number_of_transactions: 0,
        total_fee: 0,
        reward: 0,
        payload_length: 0,
        payload_root: [1; 32],
        witness_root: [0; 32],
        economics_hash: [0; 32],
        producer: *producer.as_bytes(),
        max_height_previously_forged: height - 1,
        max_height_prevoted: 1,
        validator_set_hash: [0x33; 32],
    }
}

/// A ledger holding one validator registered at [`REGISTERED`] whose current consensus key is
/// `key(2)`.
fn ledger(validator: Address) -> Ledger {
    let mut ledger = Ledger::new();
    ledger
        .insert_validator(ValidatorRecord::registered_at(
            validator,
            Name::new("producer").expect("a name"),
            key(2),
            key(9),
            REGISTERED,
        ))
        .expect("a validator");
    ledger
}

/// The key `KeysInForce` gives for a header of `validator` at `height` in round `round`, with
/// `history` (none: the validator has no entry in the book).
fn key_for(
    rounds: &RoundRules,
    history: Option<KeyHistory>,
    height: u32,
    round: u32,
) -> Option<AnyPublicKey> {
    let validator = Address::from_bytes([7; 32]);
    let ledger = ledger(validator);
    let book = PenaltyBook::default();
    let mut delta = PenaltyDelta::default();
    if let Some(history) = history {
        delta.set_history(validator, history);
    }
    let keys = KeysInForce {
        ledger: &ledger,
        view: book.view(&delta),
        rounds,
        block_time: 8,
    };
    keys.consensus_key(&validator, &header(&validator, height, round))
}

#[test]
fn a_header_below_the_registration_has_no_key() {
    let rounds = round_rules(milestones(), 2).expect("rules by slot");
    assert_eq!(key_for(&rounds, None, REGISTERED - 1, 3), None);
    assert_eq!(key_for(&rounds, None, REGISTERED, 3), Some(key(2)));
}

#[test]
fn a_header_in_a_round_before_the_history_has_no_key() {
    let rounds = round_rules(milestones(), 2).expect("rules by slot");
    // Registered in a block of round 5: its key is in force from round 5, none before.
    let since_five = || {
        Some(KeyHistory {
            since_round: 5,
            entries: Vec::new(),
        })
    };
    assert_eq!(key_for(&rounds, since_five(), 40, 4), None);
    assert_eq!(key_for(&rounds, since_five(), 40, 5), Some(key(2)));
}

#[test]
fn a_header_in_a_replaced_key_s_rounds_has_that_key_and_the_current_one_from_its_round() {
    let rounds = round_rules(milestones(), 2).expect("rules by slot");
    // `key(1)` in force in rounds 1 to 3, the current `key(2)` from round 4.
    let replaced = || {
        let history = KeyHistory {
            since_round: 1,
            entries: Vec::new(),
        };
        Some(history.replaced(key(1), 4).expect("a history"))
    };
    assert_eq!(key_for(&rounds, replaced(), 20, 2), Some(key(1)));
    assert_eq!(key_for(&rounds, replaced(), 20, 3), Some(key(1)));
    assert_eq!(key_for(&rounds, replaced(), 20, 4), Some(key(2)));
    assert_eq!(key_for(&rounds, replaced(), 40, 6), Some(key(2)));
}
