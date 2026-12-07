//! Header rules 2 and 3 of the finality fields through the real processor, on a chain by slot whose
//! milestone file sets `finality.rulesFrom` in its first entry (finality enforced from the lift,
//! every block above the genesis block) and, for contrast, on the same chain without the key (the
//! fields lifted, rules 2 and 3 computed and counted only).
//!
//! Every block is built with the production builders and signed with a valid key. A block a rule
//! refuses is a well-formed block whose header the builder was given a plain value for (a prevoted
//! height other than the expected one, a previous forged height below the producer's latest block),
//! signed by its producer as any other block; no byte of a block is changed after it was made.

mod common;
mod lifted;

use common::{BURN_MINIMUM, Net, SECONDARY, TIERS};
use heartwood_blockchain::processor::finality_rules::{
    MAX_HEIGHT_PREVOTED_UNEXPECTED, PREVIOUS_FORGED_HEIGHT_BELOW_LATEST,
};
use heartwood_blockchain::{ProcessError, Verdict};
use heartwood_crypto::Milestones;
use heartwood_primitives::{Address, Hrp};
use lifted::{BLOCK_TIME, Lifted, OTHERS, SEATS, SetHash};

/// The milestones of `lifted::milestones` with `finality.rulesFrom` in the first entry: four seats,
/// rounds by slot from height 1, the fields lifted and finality enforced from the lift.
fn enforced_milestones() -> Milestones {
    let text = format!(
        r#"{{"milestones": [{{"height": 1, "activeValidators": {SEATS}, "blockTime": {BLOCK_TIME},
        "block.headerVersions": [1], "transaction.formats": [1], "feeBasisPoints": 9000,
        "block.maxTransactions": 150, "block.maxPayload": 4194304,
        "block.maxTransactionBytes": 32768, "validator.revokeDelay": 5,
        "dynamicFees.minFee": "31250000000000", "dynamicFees.witnessAllowance": {{"ml-dsa-65": 3000}},
        "dynamicFees.addonBytes": {{"transfer": 85, "validatorUpdate": 98, "validatorRegistration": 98, "vote": 98}},
        "names.listVersion": 1,
        "burn.minimumAmount": "{BURN_MINIMUM}",
        "reward.tiers": ["{}", "{}", "{}", "{}", "{}"], "reward.secondary": "{SECONDARY}",
        "voteWeight.supplyThresholdBasisPoints": 500,
        "vote": {{"minEntries": 1, "maxEntries": 53, "maxBasisPointsPerValidator": 10000,
        "maxContentBytes": 1280}},
        "finality.roundsBySlot": true, "finality.fieldsFrom": true, "finality.rulesFrom": true,
        "donations": [{{"address": "{}", "basisPoints": 500}}]}}]}}"#,
        TIERS[0],
        TIERS[1],
        TIERS[2],
        TIERS[3],
        TIERS[4],
        Address::from_bytes([0x60; 32]).to_text(Hrp::Tice),
    );
    Milestones::load(&text, Hrp::Tice).expect("the enforced milestones")
}

/// The network of [`enforced_milestones`].
fn enforced_net() -> Net {
    Net::with_milestones(
        u8::try_from(SEATS).expect("seats"),
        OTHERS,
        enforced_milestones(),
    )
}

/// The milestones load with finality enforced from the block above the genesis block, and the
/// network without the key does not enforce it.
#[test]
fn the_enforced_network_enforces_from_height_2_and_the_lifted_one_does_not() {
    let enforced = enforced_milestones();
    assert!(!enforced.enforces_finality_rules_at(1));
    for height in [2, 3, 100, 10_000] {
        assert!(enforced.enforces_finality_rules_at(height), "{height}");
        assert!(
            !lifted::milestones().enforces_finality_rules_at(height),
            "{height}"
        );
    }
}

/// The block `forge` makes in `slot` after the honest blocks of slots 1 to 3, refused on the
/// enforced chain (the state as it was) and taken on the chain without the key; then the honest
/// block of the slot is taken on the enforced chain. Answers the refusal.
fn refused_after_three_blocks(forge: impl Fn(&Lifted<'_>) -> Vec<u8>) -> ProcessError {
    let enforced = enforced_net();
    let mut chain = Lifted::new(&enforced);
    for slot in 1..=3 {
        chain.accept(slot, &[]);
    }
    let odd = forge(&chain);
    let before = chain.state.clone();
    let refusal = chain
        .apply(odd)
        .expect_err("the enforced chain refuses the block");
    assert_eq!(
        chain.state, before,
        "a refused block leaves the state as it was"
    );
    chain.accept(4, &[]);
    assert_eq!(chain.state.height(), 5);

    let without = lifted::net();
    let mut chain = Lifted::new(&without);
    for slot in 1..=3 {
        chain.accept(slot, &[]);
    }
    let odd = forge(&chain);
    chain
        .apply(odd)
        .expect("without the key the rule is counted, not enforced");
    refusal
}

/// Rule 2: a header whose `MHP` is one above or one below the expected prevoted height of the
/// parent chain is refused with `max_height_prevoted_unexpected` where finality is enforced, as an
/// invalid block, and taken where it is not.
#[test]
fn a_prevoted_height_other_than_the_expected_one_is_refused_where_finality_is_enforced() {
    for change in [1_i64, -1] {
        let refusal = refused_after_three_blocks(|chain| {
            let expected = chain
                .state
                .tally()
                .expect("a tally")
                .expected_max_height_prevoted();
            assert!(expected > 0, "the parent chain prevoted a height");
            chain.forge_with(4, &[], SetHash::Round, |expected| {
                u32::try_from(i64::from(expected) + change).expect("a height")
            })
        });
        assert_eq!(
            refusal.code(),
            Some(MAX_HEIGHT_PREVOTED_UNEXPECTED),
            "{change}"
        );
        assert_eq!(refusal.verdict(), Verdict::InvalidBlock, "{change}");
    }
}

/// An honest chain of four rounds, with empty slots, is taken whole where finality is enforced, and
/// a height above the genesis block is final.
#[test]
fn an_honest_chain_is_taken_whole_where_finality_is_enforced() {
    let net = enforced_net();
    let mut chain = Lifted::new(&net);
    let slots: Vec<u32> = (1..16).filter(|slot| ![3, 9, 10].contains(slot)).collect();
    for slot in &slots {
        chain.accept(*slot, &[]);
    }
    assert_eq!(chain.state.height() as usize, slots.len() + 1);
    let tally = chain.state.tally().expect("a tally");
    assert!(
        tally.finalized_height() > 1,
        "a height above the genesis block is final"
    );
}

/// The honest blocks of slots 1 to 3, then of the slots after them until the producer the round
/// schedules has made a block above the genesis block on the chain: answers the slot whose producer
/// repeats, with the chain ready for its block.
fn up_to_a_repeating_producer(chain: &mut Lifted<'_>) -> u32 {
    for slot in 1..=3 {
        chain.accept(slot, &[]);
    }
    let mut slot = 4;
    while chain.latest_of(&chain.scheduled(slot)) == 0 {
        chain.accept(slot, &[]);
        slot += 1;
    }
    assert!(chain.latest_of(&chain.scheduled(slot)) >= 2);
    slot
}

/// The block `forge` makes in the slot of a repeating producer, refused on the enforced chain (the
/// state as it was, and the honest block of the slot taken after it) and taken on the chain without
/// the key. Answers the refusal and the producer's latest height.
fn refused_at_a_repeating_producer(
    forge: impl Fn(&Lifted<'_>, u32) -> Vec<u8>,
) -> (ProcessError, u32) {
    let enforced = enforced_net();
    let mut chain = Lifted::new(&enforced);
    let slot = up_to_a_repeating_producer(&mut chain);
    let latest = chain.latest_of(&chain.scheduled(slot));
    let odd = forge(&chain, slot);
    let before = chain.state.clone();
    let refusal = chain
        .apply(odd)
        .expect_err("the enforced chain refuses the block");
    assert_eq!(
        chain.state, before,
        "a refused block leaves the state as it was"
    );
    chain.accept(slot, &[]);

    let without = lifted::net();
    let mut chain = Lifted::new(&without);
    let again = up_to_a_repeating_producer(&mut chain);
    assert_eq!(again, slot, "the two chains schedule alike");
    let odd = forge(&chain, slot);
    chain
        .apply(odd)
        .expect("without the key the rule is counted, not enforced");
    (refusal, latest)
}

/// Rule 3: a header whose `MHPF` is below the height of its producer's latest block on the chain it
/// extends (one below it, and 0) is refused with `previous_forged_height_below_latest` where
/// finality is enforced, as an invalid block, and taken where it is not; the `MHPF` of the latest
/// block itself, and one above it, are taken.
#[test]
fn a_previous_forged_height_below_the_producers_latest_block_is_refused_where_finality_is_enforced()
{
    for lower in [1_u32, u32::MAX] {
        let (refusal, latest) = refused_at_a_repeating_producer(|chain, slot| {
            chain.forge_fields(
                slot,
                &[],
                SetHash::Round,
                |expected| expected,
                |latest| latest.saturating_sub(lower),
            )
        });
        assert!(latest >= 2);
        assert_eq!(
            refusal.code(),
            Some(PREVIOUS_FORGED_HEIGHT_BELOW_LATEST),
            "{lower}"
        );
        assert_eq!(refusal.verdict(), Verdict::InvalidBlock, "{lower}");
    }
    // The control: the latest block's height, and a height above it below the block's own.
    let net = enforced_net();
    for above in [0_u32, 1] {
        let mut chain = Lifted::new(&net);
        let slot = up_to_a_repeating_producer(&mut chain);
        let odd = chain.forge_fields(
            slot,
            &[],
            SetHash::Round,
            |expected| expected,
            |latest| latest + above,
        );
        chain.apply(odd).expect("the floor holds");
    }
}

/// The processor's judgement of `bytes` as the block after the tip of `state` with no reader of the
/// chain the block extends.
fn process_without_chain(
    net: &Net,
    state: &mut heartwood_state::State,
    bytes: Vec<u8>,
) -> Result<heartwood_blockchain::Processed, ProcessError> {
    use heartwood_blockchain::{BlockProcess as _, BlockProcessor, IncomingBlock, ProcessContext};
    let ctx = ProcessContext::new(net, state.height() + 1, common::LATE);
    BlockProcessor.process(state, &ctx, &IncomingBlock { bytes })
}

/// A processor given no reader of the chain on a network that enforces finality does not judge
/// rule 3 by guessing: it answers the node's error and leaves the state as it was. A block that
/// rule 2 refuses is refused before the chain would be read. On the network without the key it asks
/// for no chain.
#[test]
fn without_the_chain_the_enforced_network_s_blocks_are_the_nodes_error() {
    let net = enforced_net();
    let chain = Lifted::new(&net);
    let honest = chain.forge(1, &[], SetHash::Round);
    let high = chain.forge_with(1, &[], SetHash::Round, |expected| expected + 1);
    let mut state = chain.state.clone();
    let error = process_without_chain(&net, &mut state, honest).expect_err("no chain");
    assert_eq!(error.verdict(), Verdict::Stop);
    assert_eq!(state, chain.state);
    let error = process_without_chain(&net, &mut state, high).expect_err("refused");
    assert_eq!(error.code(), Some(MAX_HEIGHT_PREVOTED_UNEXPECTED));

    let without = lifted::net();
    let chain = Lifted::new(&without);
    let honest = chain.forge(1, &[], SetHash::Round);
    let mut state = chain.state.clone();
    process_without_chain(&without, &mut state, honest).expect("no chain is asked for");
}

/// A chain at the block of slot 6 (round 2), whose producer made a block in round 1, after a block
/// of slot 5 that updates a seated validator's consensus key (the replacement is enacted at the start
/// of round 3, so the set hash with it is not the round's): every header of slot 6 below is legal,
/// signed by its producer with its key in force, and fails the rules it is built to fail.
fn at_slot_6_with_a_pending_key(net: &Net) -> Lifted<'_> {
    let mut chain = Lifted::new(net);
    for slot in 1..=4 {
        chain.accept(slot, &[]);
    }
    let rotated = chain.state.round().seated()[0];
    let update = chain.rotate(&rotated);
    chain.accept(5, &[update]);
    assert_eq!(chain.state.round().number(), 2);
    assert!(chain.latest_of(&chain.scheduled(6)) >= 2);
    chain
}

/// The order of `blocks.md` row 5a: rule 1, then rule 4, then rule 2, then rule 3. A header that
/// fails several of them is refused with the first one's code: the set hash with the pending key
/// (rule 4), a prevoted height one above the expected one (rule 2), a previous forged height one
/// below the producer's latest block (rule 3) and a previous forged height at the block's own height
/// (rule 1), in each combination that names a different first rule; with the values honest, the
/// block is taken.
#[test]
fn rules_1_4_2_and_3_are_judged_in_that_order() {
    use heartwood_blockchain::processor::header_fields::{
        PREVIOUS_FORGED_HEIGHT_NOT_BELOW_HEIGHT, SET_HASH_MISMATCH,
    };
    let net = enforced_net();
    let mut chain = at_slot_6_with_a_pending_key(&net);
    let height = chain.state.height() + 1;
    // (set hash, MHP above the expected, MHPF: 0 the latest, -1 below it, +h the block's height)
    let cases: [(SetHash, bool, i64, &str); 7] = [
        (
            SetHash::WithReplacement,
            true,
            1_000,
            PREVIOUS_FORGED_HEIGHT_NOT_BELOW_HEIGHT,
        ),
        (
            SetHash::Round,
            true,
            1_000,
            PREVIOUS_FORGED_HEIGHT_NOT_BELOW_HEIGHT,
        ),
        (SetHash::WithReplacement, true, -1, SET_HASH_MISMATCH),
        (SetHash::WithReplacement, false, -1, SET_HASH_MISMATCH),
        (SetHash::WithReplacement, true, 0, SET_HASH_MISMATCH),
        (SetHash::Round, true, -1, MAX_HEIGHT_PREVOTED_UNEXPECTED),
        (
            SetHash::Round,
            false,
            -1,
            PREVIOUS_FORGED_HEIGHT_BELOW_LATEST,
        ),
    ];
    for (kind, high, forged, code) in cases {
        let odd = chain.forge_fields(
            6,
            &[],
            kind,
            |expected| expected + u32::from(high),
            |latest| {
                if forged == 1_000 {
                    height
                } else {
                    u32::try_from(i64::from(latest) + forged).expect("a height")
                }
            },
        );
        let before = chain.state.clone();
        let refusal = chain.apply(odd).expect_err("a refused block");
        assert_eq!(chain.state, before);
        assert_eq!(refusal.code(), Some(code), "{kind:?} {high} {forged}");
        assert_eq!(
            refusal.verdict(),
            Verdict::InvalidBlock,
            "{kind:?} {high} {forged}"
        );
    }
    chain.accept(6, &[]);
}

/// Rules 2 and 3 come before the transactions (row 8): a block that carries a transfer of more than
/// its sender holds (a well-formed transaction signed by its sender) is refused on rule 2 when its
/// prevoted height is not the expected one, and on the transaction otherwise.
#[test]
fn rules_2_and_3_are_judged_before_the_transactions() {
    let net = enforced_net();
    let mut chain = Lifted::new(&net);
    for slot in 1..=3 {
        chain.accept(slot, &[]);
    }
    let too_much = chain.transfer(1, 2, common::SUPPLY);
    let odd = chain.forge_with(4, std::slice::from_ref(&too_much), SetHash::Round, |e| {
        e + 1
    });
    let refusal = chain.apply(odd).expect_err("a refused block");
    assert_eq!(refusal.code(), Some(MAX_HEIGHT_PREVOTED_UNEXPECTED));
    let honest = chain.forge(4, &[too_much], SetHash::Round);
    let refusal = chain.apply(honest).expect_err("a refused block");
    assert_eq!(refusal.code(), Some("insufficient_balance"));
    chain.accept(4, &[]);
}

/// The fault of a refusal of rule 2 or rule 3 is decided by the block witness, checked on the
/// refusal path: signed by its producer's key in force, the block is the supplier's fault (an
/// invalid block); signed instead by another seated validator's valid key (a valid signature by an
/// unexpected key, which the witness check rejects), it is a bad object (the verdict of a bad body:
/// dropped and fetched again, its id not refused), with the same code. A block with honest fields
/// signed by that key is refused at row 7 as before, and a refusal of rule 1 or 4 is the block's
/// whatever signed it.
#[test]
fn the_witness_on_the_refusal_path_decides_the_fault_of_rules_2_and_3() {
    use heartwood_blockchain::BAD_BLOCK_SIGNATURE;
    use heartwood_blockchain::processor::header_fields::SET_HASH_MISMATCH;
    let net = enforced_net();
    let mut chain = at_slot_6_with_a_pending_key(&net);
    let producer = chain.scheduled(6);
    let other = net
        .validators
        .iter()
        .find(|v| v.account.address != producer)
        .expect("another validator");
    // (set hash, MHP above the expected, MHPF below the latest, the code)
    let cases = [
        (SetHash::Round, true, false, MAX_HEIGHT_PREVOTED_UNEXPECTED),
        (
            SetHash::Round,
            false,
            true,
            PREVIOUS_FORGED_HEIGHT_BELOW_LATEST,
        ),
        (SetHash::Round, true, true, MAX_HEIGHT_PREVOTED_UNEXPECTED),
    ];
    for (kind, high, low, code) in cases {
        let forge = |chain: &Lifted<'_>| {
            chain.forge_fields(
                6,
                &[],
                kind,
                |expected| expected + u32::from(high),
                |latest| latest - u32::from(low),
            )
        };
        let signed = forge(&chain);
        chain.signer = Some(&other.consensus);
        let unsigned = forge(&chain);
        chain.signer = None;
        let before = chain.state.clone();
        let refusal = chain.apply(signed).expect_err("refused");
        assert_eq!(
            (refusal.code(), refusal.verdict()),
            (Some(code), Verdict::InvalidBlock)
        );
        let refusal = chain.apply(unsigned).expect_err("refused");
        assert_eq!(refusal, ProcessError::BadObject(code));
        assert_eq!(
            (refusal.code(), refusal.verdict()),
            (Some(code), Verdict::BadBody)
        );
        assert_eq!(chain.state, before);
    }
    // The controls: honest fields under the unexpected key (row 7), and rule 4 under it.
    chain.signer = Some(&other.consensus);
    let honest_fields = chain.forge(6, &[], SetHash::Round);
    let other_set = chain.forge_with(6, &[], SetHash::WithReplacement, |e| e + 1);
    chain.signer = None;
    let refusal = chain.apply(honest_fields).expect_err("refused");
    assert_eq!(
        (refusal.code(), refusal.verdict()),
        (Some(BAD_BLOCK_SIGNATURE), Verdict::InvalidBlock)
    );
    let refusal = chain.apply(other_set).expect_err("refused");
    assert_eq!(
        (refusal.code(), refusal.verdict()),
        (Some(SET_HASH_MISMATCH), Verdict::InvalidBlock)
    );
    chain.accept(6, &[]);
}

/// The blocks of a chain, replayed from the genesis block through the processor with a reader of
/// the chain that counts how often it is read: answers the count. Every block must be taken.
fn replay_counting_reads(net: &Net, blocks: &[Vec<u8>]) -> u32 {
    use heartwood_blockchain::{BlockProcess as _, BlockProcessor, IncomingBlock, ProcessContext};
    let reads = std::cell::Cell::new(0_u32);
    let mut state = net.genesis_state();
    for (n, bytes) in blocks.iter().enumerate() {
        let below = |at: u32| {
            reads.set(reads.get() + 1);
            Ok(lifted::producer_in(net, &blocks[..n], at))
        };
        let ctx = ProcessContext::new(net, state.height() + 1, common::LATE).with_chain(&below);
        BlockProcessor
            .process(
                &mut state,
                &ctx,
                &IncomingBlock {
                    bytes: bytes.clone(),
                },
            )
            .unwrap_or_else(|error| panic!("block {}: {error}", n + 2));
    }
    reads.get()
}

/// On a chain whose milestones lift the fields without `finality.rulesFrom`, rules 2 and 3 are not
/// judged: a chain that carries a header with another prevoted height and a header below its
/// producer's latest block is taken whole, and the processor never reads the chain the blocks
/// extend. The honest chain of the enforcing network is read (rule 3 needs it) and taken.
#[test]
fn without_the_key_the_rules_refuse_nothing_and_the_chain_is_never_read() {
    let net = lifted::net();
    let mut chain = Lifted::new(&net);
    let slot = up_to_a_repeating_producer(&mut chain);
    let high = chain.forge_with(slot, &[], SetHash::Round, |expected| expected + 1);
    chain.apply(high).expect("counted, not enforced");
    let mut slot = slot + 1;
    while chain.latest_of(&chain.scheduled(slot)) == 0 {
        chain.accept(slot, &[]);
        slot += 1;
    }
    let low = chain.forge_fields(
        slot,
        &[],
        SetHash::Round,
        |expected| expected,
        |latest| latest - 1,
    );
    chain.apply(low).expect("counted, not enforced");
    for next in slot + 1..slot + 5 {
        chain.accept(next, &[]);
    }
    assert_eq!(replay_counting_reads(&net, &chain.blocks), 0);

    let enforced = enforced_net();
    let mut chain = Lifted::new(&enforced);
    for slot in 1..12 {
        chain.accept(slot, &[]);
    }
    assert!(replay_counting_reads(&enforced, &chain.blocks) > 0);
}
