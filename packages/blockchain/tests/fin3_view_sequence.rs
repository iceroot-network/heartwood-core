//! The set sequences the committed view publishes for the relay's finality view, on the chains of
//! the finality-gated set change: a chain by slot of four seats whose first milestone entry sets
//! `finality.rulesFrom` with an election check every round, and the same chain without the key;
//! and on a chain by height, where the slot is not read.
//!
//! Before every block the view of the tip (made at a start, and carried forward commit by commit)
//! answers, for the slot of the block after the tip, the set sequence of that block's round, and it
//! is the sequence the processor then judged that block's set hash against (the block is accepted,
//! rule 4 included).
//! Before the effect of the change the answer is the old sequence; for the block that opens the
//! round whose start applies the effect it is the new one, while a block of the tip's own round
//! would still carry the old one. On the chain without the key every answer is 0. Every block is
//! made by the production builders and signed by its producer's valid key; nothing here alters a
//! byte or a signature.

mod common;
mod lifted;

use common::{LATE, Limits, Net};
use heartwood_blockchain::Committed;
use lifted::{Lifted, SEATS};

/// What the view answered before each block: (slot, the tip's round, the block's round, the
/// state's round's sequence, the next round's sequence, the answer for the block's round).
type Answers = Vec<(u32, u32, u32, u32, u32, u32)>;

/// Build the chain of `net` up to `last_slot`, every slot forged, a validator registered in slot 1
/// and voted for in slot 2. Before each block the view made from the state at the tip, and the
/// view carried forward by every commit, must answer the sequence the block is then built and
/// judged with.
fn build(net: &Net, last_slot: u32) -> Answers {
    let mut chain = Lifted::new(net);
    let mut follower = net.genesis_state();
    let mut carried = Committed::from_state(&chain.state, &net.milestones, Vec::new())
        .expect("the view of the genesis block");
    let register = chain.register(0, "extraseat");
    let mut answers = Answers::new();
    for slot in 1..=last_slot {
        let txs = match slot {
            1 => vec![register.clone()],
            2 => vec![chain.vote(1, "extraseat")],
            _ => Vec::new(),
        };
        let started = Committed::from_state(&chain.state, &net.milestones, Vec::new())
            .expect("the view at the tip");
        let round = 1 + slot / SEATS;
        let (_, expected) = chain.round_and_sequence(slot);
        let answer = started.set_sequence_in_slot(&net.milestones, i64::from(slot));
        assert_eq!(answer, expected, "slot {slot}: the view at a start");
        assert_eq!(answer, started.set_sequence_of(round), "slot {slot}");
        assert_eq!(
            carried.set_sequence_in_slot(&net.milestones, i64::from(slot)),
            expected,
            "slot {slot}: the carried view"
        );
        // The slot of the tip is in the tip's round, and a slot before the network's first one
        // reads the state's round: both answer the state's round's sequence.
        let tip_slot = i64::from(slot) - 1;
        for earlier in [tip_slot, -1] {
            let read = started.set_sequence_in_slot(&net.milestones, earlier);
            assert_eq!(read, started.set_sequence, "slot {slot}, read at {earlier}");
        }
        // A slot rounds later reads the round the block after the tip opens.
        let later = started.set_sequence_in_slot(&net.milestones, i64::from(slot + 3 * SEATS));
        assert_eq!(later, started.next_set_sequence, "slot {slot}");
        assert_eq!(
            (carried.set_sequence, carried.next_set_sequence),
            (started.set_sequence, started.next_set_sequence),
            "slot {slot}"
        );
        answers.push((
            slot,
            started.round.number(),
            round,
            started.set_sequence,
            started.next_set_sequence,
            answer,
        ));
        let bytes = chain.accept(slot, &txs);
        net.process(&mut follower, bytes, LATE)
            .unwrap_or_else(|error| panic!("the follower, slot {slot}: {error}"));
        carried = carried
            .advance(&chain.state, &net.milestones, Vec::new(), true)
            .expect("the view after the commit");
    }
    answers
}

#[test]
fn the_view_answers_the_old_sequence_before_the_effect_and_the_new_one_from_its_opener() {
    let net = lifted::net_enforced(1);
    let answers = build(&net, 60);
    let opener = answers
        .iter()
        .find(|(.., answer)| *answer == 1)
        .copied()
        .expect("the change takes effect within the chain");
    let (slot, tip_round, round, state_sequence, next_sequence, _) = opener;
    assert!(
        round > tip_round,
        "slot {slot}: the effect comes at a round start"
    );
    assert!(
        round > 2,
        "the change waits for the election block to be final"
    );
    assert_eq!(
        (state_sequence, next_sequence),
        (0, 1),
        "slot {slot}: at the tip before the opener the state's round still has the old sequence"
    );
    for (slot_before, .., answer) in answers.iter().filter(|a| a.0 < slot) {
        assert_eq!(*answer, 0, "slot {slot_before} is before the effect");
    }
    for (slot_after, _, _, state_sequence, _, answer) in answers.iter().filter(|a| a.0 > slot) {
        assert_eq!(*answer, 1, "slot {slot_after} is after the effect");
        assert_eq!(*state_sequence, 1, "slot {slot_after}");
    }
}

#[test]
fn on_a_chain_that_does_not_enforce_finality_every_answer_is_zero() {
    let net = lifted::net();
    for (slot, _, _, state_sequence, next_sequence, answer) in build(&net, 24) {
        assert_eq!(
            (state_sequence, next_sequence, answer),
            (0, 0, 0),
            "slot {slot}"
        );
    }
}

/// By height the slot is not read: the answer is that of the round of the block after the tip
/// ([`Committed::round_of_next_block`]) at every slot. A chain by height does not enforce finality,
/// so its view holds 0 for both sequences; the plain values 1 and 2 put in their place show that no
/// slot moves the answer.
#[test]
fn by_height_the_answer_is_of_the_round_of_the_block_after_the_tip_at_every_slot() {
    let net = Net::new(3, 4, Limits::default());
    let mut state = net.genesis_state();
    for _ in 0..6 {
        let mut view = Committed::from_state(&state, &net.milestones, Vec::new()).expect("a view");
        assert_eq!((view.set_sequence, view.next_set_sequence), (0, 0));
        assert_eq!(view.set_sequence_in_slot(&net.milestones, 5), 0);
        (view.set_sequence, view.next_set_sequence) = (1, 2);
        let expected = view.set_sequence_of(view.round_of_next_block().number());
        for slot in [-1_i64, 0, 7, 1_000, i64::from(u32::MAX) + 1] {
            let answer = view.set_sequence_in_slot(&net.milestones, slot);
            assert_eq!(answer, expected, "height {}, slot {slot}", state.height());
        }
        net.grow(&mut state, 1);
    }
}
