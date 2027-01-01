//! N-BLOCK: the block rules of `blocks.md`, Validity, through the processor, with blocks built by
//! the production builders and signed with valid keys. A block that is refused here is a legal
//! block that breaks a rule by its content (a validator that is not scheduled, a valid key that is
//! not the producer's key in force, a transaction below the fee floor, a limit) or one that has
//! not reached its slot by the clock. No header field, signature or byte is changed after the
//! block was made.

mod common;

use common::{Knobs, LATE, Limits, Net};
use heartwood_blockchain::{
    BlockProcess, BlockProcessor, IncomingBlock, ProcessContext, ProcessError, Verdict,
};
use heartwood_crypto::blocks::{BLOCK_WITNESS_LEN, HEADER_V1_LEN};
use heartwood_crypto::transactions::MemberKey;
use heartwood_crypto::transactions::builders::Builder;
use heartwood_primitives::mldsa::MlDsaSeed;
use heartwood_primitives::{Amount, AnySecretKey, KeyRole};
use heartwood_state::{Refusal, State};

/// Refuse `bytes` as the next block, and check that nothing in the state moved.
fn refused(net: &Net, state: &mut State, bytes: Vec<u8>) -> ProcessError {
    let before = state.clone();
    let error = net
        .process(state, bytes, LATE)
        .expect_err("the block is refused");
    assert_eq!(*state, before, "a refused block leaves the state as it was");
    error
}

fn three_seats() -> (Net, State) {
    let net = Net::new(3, 4, Limits::default());
    let state = net.genesis_state();
    (net, state)
}

#[test]
fn a_chain_of_valid_blocks_across_three_rounds_is_accepted_and_stays_consistent() {
    let (net, mut state) = three_seats();
    assert_eq!(state.height(), 1);
    let blocks = net.grow(&mut state, 8);
    assert_eq!(blocks.len(), 8);
    assert_eq!(state.height(), 9);
    assert_eq!(state.round().number(), 4);
    state.check().expect("a sound state");
}

#[test]
fn the_processor_names_the_block_by_its_header_id_and_keeps_it_for_the_store() {
    let (net, mut state) = three_seats();
    let tip = *state.tip();
    let transaction = net.transfer(&state, 0, net.others[1].address, 5_000);
    let bytes = net.forge(&state, &[transaction], &Knobs::default());
    let processed = net.process(&mut state, bytes, LATE).expect("a valid block");
    assert_eq!(processed.id, state.tip().id);
    assert_eq!(processed.block.block.height, 2);
    assert_eq!(processed.block.block.previous_block, *tip.id.as_bytes());
    assert_eq!(processed.block.transactions.len(), 1);
    assert_eq!(processed.block.block.witness.len(), 3_312);
}

// ---- the economic results and the reward --------------------------------------------------------

#[test]
fn a_second_block_of_a_validator_in_a_round_is_paid_the_secondary_reward() {
    let (net, mut state) = three_seats();
    // The first block of the round by validator V.
    let v = net.validators[0].account.address;
    let slot = net.slot_of_validator(&state, &v);
    let first = net.forge(
        &state,
        &[],
        &Knobs {
            slot: Some(slot),
            ..Knobs::default()
        },
    );
    let paid_first = net
        .process(&mut state, first, LATE)
        .expect("V's first block");
    let tier = paid_first.applied.economics.reward;
    // Its second block, still in round 1, a slot later in the schedule that again names V.
    let slot = net.slot_of_validator(&state, &v);
    let secondary = net.forge(
        &state,
        &[],
        &Knobs {
            slot: Some(slot),
            ..Knobs::default()
        },
    );
    let paid = net
        .process(&mut state, secondary, LATE)
        .expect("the secondary reward");
    assert_ne!(tier.units(), common::SECONDARY);
    assert_eq!(paid.applied.economics.reward.units(), common::SECONDARY);
}

/// A block whose header states a reward other than the one the rules give its producer is refused
/// (`bad_reward`), the state as it was, even when the economic results its header hashes pay that
/// reward: one unit more, one unit less, and the secondary reward in place of the producer's tier.
/// The builder is given the reward before the header is named and signed by the producer's key.
#[test]
fn a_block_that_states_a_reward_other_than_the_rules_give_is_refused() {
    let (net, mut state) = three_seats();
    let honest = net.forge(&state, &[], &Knobs::default());
    let tier = net
        .process(&mut state.clone(), honest, LATE)
        .expect("the honest block")
        .applied
        .economics
        .reward
        .units();
    assert_ne!(tier, common::SECONDARY);
    for reward in [tier + 1, tier - 1, common::SECONDARY] {
        let bytes = net.forge(
            &state,
            &[],
            &Knobs {
                reward: Some(reward),
                ..Knobs::default()
            },
        );
        let error = refused(&net, &mut state, bytes);
        assert_eq!(error, ProcessError::Refused(Refusal::BadReward), "{reward}");
        assert_eq!(error.code(), Some("bad_reward"));
        assert_eq!(error.verdict(), Verdict::InvalidBlock);
    }
    // The block of the same slot with the rules' reward is taken.
    let honest = net.forge(&state, &[], &Knobs::default());
    net.process(&mut state, honest, LATE)
        .expect("the honest block");
}

// ---- the producer and the key ------------------------------------------------------------------

#[test]
fn a_validator_that_is_not_scheduled_for_the_slot_is_a_wrong_producer_even_with_its_own_valid_key()
{
    let (net, mut state) = three_seats();
    let scheduled = *state.round().scheduled(1).expect("a producer");
    let other = net
        .validators
        .iter()
        .map(|v| v.account.address)
        .find(|a| *a != scheduled)
        .expect("another validator");
    let bytes = net.forge(
        &state,
        &[],
        &Knobs {
            producer: Some(other),
            ..Knobs::default()
        },
    );
    let error = refused(&net, &mut state, bytes);
    assert_eq!(error, ProcessError::Refused(Refusal::WrongProducer));
    assert_eq!(error.verdict(), Verdict::InvalidBlock);
}

#[test]
fn a_signature_by_another_validators_key_does_not_verify_for_the_producer() {
    let (net, mut state) = three_seats();
    let scheduled = *state.round().scheduled(1).expect("a producer");
    let other = net
        .validators
        .iter()
        .find(|v| v.account.address != scheduled)
        .expect("another validator");
    let bytes = net.forge(
        &state,
        &[],
        &Knobs {
            signer: Some(&other.consensus),
            ..Knobs::default()
        },
    );
    let error = refused(&net, &mut state, bytes);
    assert_eq!(error, ProcessError::Block("bad_block_signature"));
    assert_eq!(error.verdict(), Verdict::InvalidBlock);
}

#[test]
fn a_signature_by_a_key_of_an_account_that_is_not_a_validator_does_not_verify() {
    let (net, mut state) = three_seats();
    let stranger = AnySecretKey::MlDsa65(MlDsaSeed::generate().expect("a seed"));
    let bytes = net.forge(
        &state,
        &[],
        &Knobs {
            signer: Some(&stranger),
            ..Knobs::default()
        },
    );
    let error = refused(&net, &mut state, bytes);
    assert_eq!(error, ProcessError::Block("bad_block_signature"));
}

#[test]
fn a_pending_consensus_key_signs_nothing_before_its_round_and_the_old_key_nothing_after() {
    let (net, mut state) = three_seats();
    let mut net = net;
    let index = 0;
    let v = net.validators[index].account.address;
    let replacement = AnySecretKey::MlDsa65(MlDsaSeed::generate().expect("a seed"));
    // Block 2 carries V's VALIDATOR_UPDATE of its consensus key (round 1 is blocks 1 to 3, so the
    // key is enacted at the start of round 2).
    let update = net.signed(&state, &net.validators[index].account, &|b: &Builder<
        '_,
    >| {
        b.validator_update(
            KeyRole::Consensus,
            b.prove(KeyRole::Consensus, &replacement).expect("proof"),
        )
        .expect("an update")
    });
    let bytes = net.forge(&state, &[update], &Knobs::default());
    net.process(&mut state, bytes, LATE).expect("block 2");

    // Block 3, still round 1, by V in V's slot: the pending key is not in force.
    let slot = net.slot_of_validator(&state, &v);
    let with_pending = net.forge(
        &state,
        &[],
        &Knobs {
            slot: Some(slot),
            signer: Some(&replacement),
            ..Knobs::default()
        },
    );
    assert_eq!(
        refused(&net, &mut state, with_pending),
        ProcessError::Block("bad_block_signature")
    );
    let with_current = net.forge(
        &state,
        &[],
        &Knobs {
            slot: Some(slot),
            ..Knobs::default()
        },
    );
    net.process(&mut state, with_current, LATE)
        .expect("block 3 by the current key");

    // Block 4 opens round 2: the replacement is the key in force.
    assert_eq!(state.round().number(), 2);
    let slot = net.slot_of_validator(&state, &v);
    let with_old = net.forge(
        &state,
        &[],
        &Knobs {
            slot: Some(slot),
            ..Knobs::default()
        },
    );
    assert_eq!(
        refused(&net, &mut state, with_old),
        ProcessError::Block("bad_block_signature")
    );
    let with_new = net.forge(
        &state,
        &[],
        &Knobs {
            slot: Some(slot),
            signer: Some(&replacement),
            ..Knobs::default()
        },
    );
    net.process(&mut state, with_new, LATE)
        .expect("block 4 by the enacted key");
    net.validators[index].consensus = replacement;
}

// ---- the header against the tip ----------------------------------------------------------------

/// A block that names a parent other than the tip is refused (`bad_previous`), the state as it
/// was: the parent of the tip and the genesis block, each a block of this chain. The builder is
/// given the parent's id before the header is named and signed by the scheduled producer's key.
#[test]
fn a_block_that_names_a_parent_other_than_the_tip_is_refused() {
    let (net, mut state) = three_seats();
    let genesis = *state.tip().id.as_bytes();
    net.grow(&mut state, 1);
    let parent = *state.tip().id.as_bytes();
    net.grow(&mut state, 1);
    assert_eq!(state.height(), 3);
    for previous in [parent, genesis] {
        let bytes = net.forge(
            &state,
            &[],
            &Knobs {
                previous: Some(previous),
                ..Knobs::default()
            },
        );
        let error = refused(&net, &mut state, bytes);
        assert_eq!(error, ProcessError::Refused(Refusal::BadPrevious));
        assert_eq!(error.code(), Some("bad_previous"));
        assert_eq!(error.verdict(), Verdict::InvalidBlock);
    }
    // The block of the same slot that names the tip is taken.
    let honest = net.forge(&state, &[], &Knobs::default());
    net.process(&mut state, honest, LATE)
        .expect("the honest block");
}

/// The refusal of `bytes` as the next block with the clock at `now`, by a node that holds a block
/// whose slot starts at most `held_ahead` seconds ahead (`None`: a context that holds none).
fn early(
    net: &Net,
    state: &mut State,
    bytes: Vec<u8>,
    now: u32,
    held_ahead: Option<u32>,
) -> ProcessError {
    let ctx = ProcessContext::new(net, state.height() + 1, now);
    let ctx = match held_ahead {
        Some(ahead) => ctx.with_held_ahead(ahead),
        None => ctx,
    };
    match BlockProcessor.process(state, &ctx, &IncomingBlock { bytes }) {
        Ok(_) => panic!("taken before its slot"),
        Err(error) => error,
    }
}

#[test]
fn a_block_whose_slot_has_not_started_by_the_clock_is_kept_for_later_not_refused() {
    let (net, mut state) = three_seats();
    let bytes = net.forge(&state, &[], &Knobs::default());
    let slot_start = u32::from(net.block_time());
    let before = state.clone();
    let early_by = |state: &mut State, bytes: &[u8], held_ahead| {
        early(&net, state, bytes.to_vec(), slot_start - 1, held_ahead)
    };
    let first = early_by(&mut state, &bytes, Some(120));
    let judged = true;
    assert_eq!(
        first,
        ProcessError::Later { slot_start, judged },
        "rows 1 to 7 pass"
    );
    assert_eq!(first.verdict(), Verdict::Later);
    assert_eq!(first.code(), None);
    assert_eq!(state, before);
    // A context that holds no block, or a slot further ahead than the node holds a block, costs
    // no judgement: kept for later all the same.
    let judged = false;
    for held_ahead in [None, Some(0)] {
        let error = early_by(&mut state, &bytes, held_ahead);
        assert_eq!(
            error,
            ProcessError::Later { slot_start, judged },
            "{held_ahead:?}"
        );
    }
    assert_eq!(
        net.process(&mut state, bytes.clone(), slot_start - 1).err(),
        Some(ProcessError::Later { slot_start, judged })
    );
    // A block of the same slot that a key other than the producer's signed, or that a validator
    // the slot does not schedule made, is kept for later as well: not judged, not refused before
    // its slot.
    let stranger = &net.others[0].secret;
    let scheduled = *state.round().scheduled(1).expect("a forging order");
    let other = (net.validators.iter().map(|v| v.account.address))
        .find(|address| *address != scheduled)
        .expect("another validator");
    for knobs in [
        Knobs {
            signer: Some(stranger),
            ..Knobs::default()
        },
        Knobs {
            producer: Some(other),
            ..Knobs::default()
        },
    ] {
        let other = net.forge(&state, &[], &knobs);
        let error = early_by(&mut state, &other, Some(120));
        assert_eq!(error, ProcessError::Later { slot_start, judged });
        assert_eq!(error.verdict(), Verdict::Later);
        assert_eq!(state, before);
    }
    net.process(&mut state, bytes, slot_start)
        .expect("on the slot's first second");
}

// ---- the body against the header ---------------------------------------------------------------

#[test]
fn the_limits_are_inclusive() {
    // One transaction per block at most.
    let net = Net::new(
        3,
        4,
        Limits {
            max_transactions: 1,
            ..Limits::default()
        },
    );
    let mut state = net.genesis_state();
    let one = net.transfer(&state, 0, net.others[1].address, 5_000);
    let bytes = net.forge(&state, std::slice::from_ref(&one), &Knobs::default());
    net.process(&mut state, bytes, LATE)
        .expect("exactly the limit");
    let a = net.transfer(&state, 1, net.others[2].address, 5_000);
    let b = net.transfer(&state, 2, net.others[3].address, 5_000);
    let bytes = net.forge(&state, &[a.clone(), b.clone()], &Knobs::default());
    let error = refused(&net, &mut state, bytes);
    assert_eq!(error, ProcessError::Block("too_many_transactions"));

    // A payload over the limit: one transfer is longer than 1,000 bytes.
    let net = Net::new(
        3,
        4,
        Limits {
            max_payload: 1_000,
            ..Limits::default()
        },
    );
    let mut state = net.genesis_state();
    let one = net.transfer(&state, 0, net.others[1].address, 5_000);
    assert!(one.len() > 1_000);
    let bytes = net.forge(&state, &[one], &Knobs::default());
    assert_eq!(
        refused(&net, &mut state, bytes),
        ProcessError::Block("payload_too_large")
    );
    // An empty block is within every limit.
    let bytes = net.forge(&state, &[], &Knobs::default());
    net.process(&mut state, bytes, LATE)
        .expect("an empty block");
}

// ---- a transaction's own refusal ---------------------------------------------------------------

#[test]
fn a_transaction_below_the_fee_floor_names_its_position_and_code() {
    let (net, mut state) = three_seats();
    let sender = &net.others[0];
    let builder = Builder::new(
        sender.address,
        1,
        Amount::ZERO,
        &net.chain_scope,
        &net.tx_rules,
    );
    let outputs = [(net.others[1].address, Amount::new(5_000))];
    let unsigned = builder.transfer(&outputs).expect("a transfer");
    let free = builder
        .sign(
            &unsigned,
            &[MemberKey {
                member: 0,
                secret: &sender.secret,
            }],
        )
        .expect("signed");
    let bytes = net.forge(&state, &[free], &Knobs::default());
    let error = refused(&net, &mut state, bytes);
    assert_eq!(
        error,
        ProcessError::Transaction {
            index: 0,
            code: "fee_too_low"
        }
    );
    assert_eq!(error.verdict(), Verdict::InvalidBlock);
}

/// The block `bytes` with the format byte of its first transaction set to a value no milestone
/// lists: the header, the block witness and every length of the body stay as they were, so the
/// swapped body has the same count and the same length and fails the decode of its first
/// transaction (`format_unlisted`).
fn with_an_unlisted_first_transaction(mut bytes: Vec<u8>, count: usize) -> Vec<u8> {
    let first = HEADER_V1_LEN + BLOCK_WITNESS_LEN + 4 * count;
    assert_eq!(bytes[first], 1, "the format byte of the first transaction");
    bytes[first] = 2;
    bytes
}

/// A body whose transaction does not decode is not the body the signed head commits to, whoever
/// swapped it in: under a head that passes (rows 1 to 5 and the block witness) the block is not
/// at fault, so the copy is a bad body, dropped and fetched again, and the block's id is not
/// refused. The refusal code is the transaction's.
#[test]
fn a_body_with_a_transaction_stage_one_refuses_under_a_signed_head_is_a_bad_body() {
    let (net, mut state) = three_seats();
    let transaction = net.transfer(&state, 0, net.others[1].address, 5_000);
    let honest = net.forge(&state, &[transaction], &Knobs::default());
    let swapped = with_an_unlisted_first_transaction(honest.clone(), 1);
    assert_eq!(swapped.len(), honest.len());
    let error = refused(&net, &mut state, swapped);
    assert_eq!(error, ProcessError::BadBody("format_unlisted"));
    assert_eq!(error.code(), Some("format_unlisted"));
    assert_eq!(error.verdict(), Verdict::BadBody);
    // The honest block of the same id is taken when it arrives.
    net.process(&mut state, honest, LATE)
        .expect("the honest block");
}

/// The same undecodable transaction under a head that does not pass is the block's: the code and
/// the position are the transaction's, as before, and the verdict is the block's.
#[test]
fn a_transaction_stage_one_refuses_under_a_head_that_fails_is_still_an_invalid_block() {
    let (net, mut state) = three_seats();
    let stranger = AnySecretKey::MlDsa65(MlDsaSeed::generate().expect("a seed"));
    let scheduled = *state.round().scheduled(1).expect("a producer");
    let unscheduled = net
        .validators
        .iter()
        .find(|v| v.account.address != scheduled)
        .expect("another validator")
        .account
        .address;
    let heads = [
        // A block witness that does not verify under the producer's key.
        Knobs {
            signer: Some(&stranger),
            ..Knobs::default()
        },
        // A header that fails a row before the witness: a parent that is not the tip.
        Knobs {
            previous: Some([0x77; 32]),
            ..Knobs::default()
        },
        // A producer the round does not schedule.
        Knobs {
            producer: Some(unscheduled),
            ..Knobs::default()
        },
    ];
    for (n, knobs) in heads.iter().enumerate() {
        let transaction = net.transfer(&state, 0, net.others[1].address, 5_000);
        let signed = net.forge(&state, &[transaction], knobs);
        let swapped = with_an_unlisted_first_transaction(signed, 1);
        let error = refused(&net, &mut state, swapped);
        assert_eq!(
            error,
            ProcessError::Transaction {
                index: 0,
                code: "format_unlisted"
            },
            "head {n}"
        );
        assert_eq!(error.verdict(), Verdict::InvalidBlock, "head {n}");
    }
}

#[test]
fn the_verdict_of_each_kind_of_block_is_the_same_whatever_the_witness_lookup_does_on_a_fault() {
    // A vector of blocks: what is accepted, and the exact error and verdict of what is refused.
    let (net, mut state) = three_seats();
    let scheduled = *state.round().scheduled(1).expect("a producer");
    let other = net
        .validators
        .iter()
        .find(|v| v.account.address != scheduled)
        .expect("another validator");
    let stranger = AnySecretKey::MlDsa65(MlDsaSeed::generate().expect("a seed"));
    let refused_with = [
        (
            Knobs {
                signer: Some(&other.consensus),
                ..Knobs::default()
            },
            ProcessError::Block("bad_block_signature"),
            Verdict::InvalidBlock,
        ),
        (
            Knobs {
                signer: Some(&stranger),
                ..Knobs::default()
            },
            ProcessError::Block("bad_block_signature"),
            Verdict::InvalidBlock,
        ),
        (
            Knobs {
                producer: Some(other.account.address),
                ..Knobs::default()
            },
            ProcessError::Refused(Refusal::WrongProducer),
            Verdict::InvalidBlock,
        ),
    ];
    for (knobs, expected, verdict) in refused_with {
        let bytes = net.forge(&state, &[], &knobs);
        let error = refused(&net, &mut state, bytes);
        assert_eq!(error, expected);
        assert_eq!(error.verdict(), verdict);
    }
    let honest = net.forge(&state, &[], &Knobs::default());
    net.process(&mut state, honest, LATE)
        .expect("the honest block is accepted");
}
