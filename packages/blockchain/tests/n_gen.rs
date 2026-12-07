//! N-GEN, the processor's cases: the genesis path (`genesis.md`) refuses what the specification
//! lists, and takes the block it should. Each genesis block here is assembled by the production
//! builders from transactions signed with valid keys; a refused one holds a transaction, an order
//! or a sum that the rules of height 1 do not accept. No byte of a signed object is changed.

mod common;

use common::{Knobs, LATE, Limits, Net, SUPPLY};
use heartwood_blockchain::{PinnedGenesis, StartError, state_from_genesis};
use heartwood_crypto::transactions::builders::{Builder, assemble_genesis, genesis_issue};
use heartwood_crypto::transactions::types::Operation;
use heartwood_crypto::transactions::{MemberKey, Transaction};
use heartwood_primitives::{Address, Amount};

struct Case {
    net: Net,
}

impl Case {
    fn new() -> Case {
        Case {
            net: Net::new(3, 4, Limits::default()),
        }
    }

    fn rules(&self) -> heartwood_crypto::transactions::TxRules {
        self.net.tx_rules.clone().for_genesis()
    }

    /// The genesis path's verdict on a block made of `txs`, pinned to its own id.
    fn judge(&self, txs: &[&Transaction<Operation>]) -> Result<(), StartError> {
        let block = Net::genesis_block_of(txs, common::CEREMONY);
        let pinned = PinnedGenesis {
            genesis_hash: *block.id.as_bytes(),
            ceremony_id: common::CEREMONY,
        };
        state_from_genesis(&self.net, &pinned, &block.bytes).map(|genesis| {
            genesis.state.check().expect("a sound state");
        })
    }

    fn refusal(&self, txs: &[&Transaction<Operation>]) -> String {
        match self.judge(txs) {
            Err(StartError::Genesis(text)) => text,
            other => panic!("expected a genesis refusal, got {other:?}"),
        }
    }

    /// A transaction of a plain account at nonce 1 with a fee, signed in the ceremony's scope.
    fn plain(
        &self,
        build: &dyn Fn(
            &Builder<'_>,
        ) -> heartwood_crypto::transactions::UnsignedTransaction<Operation>,
        fee: u128,
    ) -> Transaction<Operation> {
        // The ordinary rules of the milestone: the builders refuse a type of the genesis rules'
        // list, and a vote needs at least one entry here.
        let mut rules = self.net.tx_rules.clone();
        rules.votes.min_entries = 1;
        rules.votes.max_basis_points = 10_000;
        let sender = &self.net.others[0];
        let builder = Builder::new(
            sender.address,
            1,
            Amount::new(fee),
            &self.net.genesis_scope,
            &rules,
        );
        let unsigned = build(&builder);
        builder
            .sign(
                &unsigned,
                &[MemberKey {
                    member: 0,
                    secret: &sender.secret,
                }],
            )
            .expect("signed")
    }
}

fn parts(case: &Case) -> common::GenesisParts {
    Net::genesis_parts(
        &case.net.validators,
        &case.net.others,
        &case.net.genesis_scope,
        &case.net.tx_rules,
    )
}

fn all<'a>(
    issuance: Vec<&'a Transaction<Operation>>,
    registrations: &'a [Transaction<Operation>],
) -> Vec<&'a Transaction<Operation>> {
    issuance
        .iter()
        .copied()
        .chain(registrations.iter())
        .collect()
}

#[test]
fn the_builders_block_is_taken_and_leaves_a_sound_state_with_round_one_started() {
    let case = Case::new();
    let genesis = state_from_genesis(&case.net, &case.net.pinned, &case.net.genesis.bytes)
        .expect("the genesis block");
    assert_eq!(genesis.id, case.net.genesis.id);
    assert_eq!(genesis.block.block.height, 1);
    assert_eq!(genesis.block.block.witness, vec![0, 0, 0]);
    assert_eq!(genesis.block.transactions.len(), 4);
    assert_eq!(genesis.state.round().number(), 1);
    assert_eq!(genesis.state.round().seated().len(), 3);
    genesis.state.check().expect("a sound state");
}

#[test]
fn a_block_that_is_not_the_pinned_one_is_refused_before_anything_in_it_is_judged() {
    let case = Case::new();
    let pinned = PinnedGenesis {
        genesis_hash: [0xAA; 32],
        ceremony_id: common::CEREMONY,
    };
    let error = state_from_genesis(&case.net, &pinned, &case.net.genesis.bytes).unwrap_err();
    assert!(
        matches!(&error, StartError::Genesis(text) if text.contains("pinned genesis hash")),
        "{error:?}"
    );
}

#[test]
fn a_ceremony_id_other_than_the_one_in_previous_block_is_bad_previous() {
    let case = Case::new();
    let pinned = PinnedGenesis {
        genesis_hash: *case.net.genesis.id.as_bytes(),
        ceremony_id: [0x44; 32],
    };
    let error = state_from_genesis(&case.net, &pinned, &case.net.genesis.bytes).unwrap_err();
    assert_eq!(error, StartError::Genesis("bad_previous".to_owned()));
}

#[test]
fn a_type_outside_the_four_is_refused_with_its_position() {
    let case = Case::new();
    let parts = parts(&case);
    let transfer = case.plain(
        &|b| {
            b.transfer(&[(case.net.others[1].address, Amount::new(1))])
                .expect("a transfer")
        },
        0,
    );
    let mut txs = all(vec![&parts.issuance], &parts.registrations);
    txs.push(&transfer);
    assert_eq!(
        case.refusal(&txs),
        "transaction 4: genesis_type_not_allowed"
    );

    let burn = case.plain(
        &|b| {
            b.burn(Amount::new(common::BURN_MINIMUM + 1))
                .expect("a burn")
        },
        0,
    );
    let mut txs = all(vec![&parts.issuance], &parts.registrations);
    txs.push(&burn);
    assert_eq!(
        case.refusal(&txs),
        "transaction 4: genesis_type_not_allowed"
    );
}

#[test]
fn a_vote_is_not_in_the_genesis_block() {
    let case = Case::new();
    let parts = parts(&case);
    let vote = case.plain(&|b| b.vote(&[("validatora", 10_000)]).expect("a vote"), 0);
    let mut txs = all(vec![&parts.issuance], &parts.registrations);
    txs.push(&vote);
    assert_eq!(
        case.refusal(&txs),
        "transaction 4: genesis_type_not_allowed"
    );
}

#[test]
fn a_supply_other_than_the_genesis_supply_is_genesis_supply() {
    let case = Case::new();
    let parts = parts(&case);
    let rules = case.rules();
    let lines = [(case.net.others[0].address, Amount::new(SUPPLY - 1))];
    let short = assemble_genesis(&genesis_issue(&lines, &rules).expect("an issuance"), &rules)
        .expect("assembled");
    let txs = all(vec![&short], &parts.registrations);
    assert_eq!(case.refusal(&txs), "genesis_supply");
}

#[test]
fn one_address_in_two_issuance_records_is_not_increasing() {
    let case = Case::new();
    let parts = parts(&case);
    let rules = case.rules();
    let address = case.net.others[0].address;
    let a = assemble_genesis(
        &genesis_issue(&[(address, Amount::new(SUPPLY))], &rules).expect("an issuance"),
        &rules,
    )
    .expect("assembled");
    let b = assemble_genesis(
        &genesis_issue(&[(address, Amount::new(1))], &rules).expect("an issuance"),
        &rules,
    )
    .expect("assembled");
    let txs = all(vec![&a, &b], &parts.registrations);
    assert_eq!(case.refusal(&txs), "not_increasing");
}

#[test]
fn a_validator_count_other_than_the_seats_is_genesis_validator_count() {
    let case = Case::new();
    let parts = parts(&case);
    let fewer = &parts.registrations[..2];
    let txs = all(vec![&parts.issuance], fewer);
    assert_eq!(case.refusal(&txs), "genesis_validator_count");
}

#[test]
fn a_group_after_a_later_group_is_genesis_order() {
    let case = Case::new();
    let parts = parts(&case);
    let rules = case.rules();
    // An issuance record after the registrations.
    let late = assemble_genesis(
        &genesis_issue(&[(Address::from_bytes([0xEE; 32]), Amount::new(1))], &rules)
            .expect("an issuance"),
        &rules,
    )
    .expect("assembled");
    let mut txs = all(vec![&parts.issuance], &parts.registrations);
    txs.push(&late);
    assert_eq!(case.refusal(&txs), "genesis_order");

    // Registrations whose senders do not ascend.
    let mut reversed: Vec<Transaction<Operation>> = parts.registrations.to_vec();
    reversed.reverse();
    let txs = all(vec![&parts.issuance], &reversed);
    assert_eq!(case.refusal(&txs), "genesis_order");
}

#[test]
fn a_fee_in_a_genesis_transaction_is_not_the_headers_total() {
    let case = Case::new();
    let parts = parts(&case);
    let rules = case.rules();
    // A registration with a fee of one unit; the genesis header's total fee is 0.
    let validator = &case.net.validators[0];
    let builder = Builder::new(
        validator.account.address,
        1,
        Amount::new(1),
        &case.net.genesis_scope,
        &rules,
    );
    let node = heartwood_primitives::AnySecretKey::MlDsa65(
        heartwood_primitives::mldsa::MlDsaSeed::generate().expect("a seed"),
    );
    let unsigned = builder
        .validator_register(
            Some("validatora"),
            builder
                .prove(
                    heartwood_primitives::KeyRole::Consensus,
                    &validator.consensus,
                )
                .expect("proof"),
            builder
                .prove(heartwood_primitives::KeyRole::Node, &node)
                .expect("proof"),
        )
        .expect("a registration");
    let with_fee = builder
        .sign(
            &unsigned,
            &[MemberKey {
                member: 0,
                secret: &validator.account.secret,
            }],
        )
        .expect("signed");
    let mut registrations = parts.registrations.clone();
    registrations[0] = with_fee;
    let txs = all(vec![&parts.issuance], &registrations);
    assert_eq!(case.refusal(&txs), "total_fee_mismatch");
}

#[test]
fn an_issuance_record_is_genesis_only_in_an_ordinary_block() {
    let net = Net::new(3, 4, Limits::default());
    let mut state = net.genesis_state();
    let rules = net.tx_rules.clone().for_genesis();
    let issuance = assemble_genesis(
        &genesis_issue(&[(Address::from_bytes([0xEE; 32]), Amount::new(1))], &rules)
            .expect("an issuance"),
        &rules,
    )
    .expect("assembled");
    let bytes = net.forge(&state, &[issuance], &Knobs::default());
    let before = state.clone();
    let error = net.process(&mut state, bytes, LATE).unwrap_err();
    assert_eq!(state, before);
    assert_eq!(error.verdict(), heartwood_blockchain::Verdict::InvalidBlock);
    assert_eq!(
        error,
        heartwood_blockchain::ProcessError::Transaction {
            index: 0,
            code: "genesis_only"
        }
    );
}
