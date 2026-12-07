//! The receipt flag of the fork choice (docs/finality.md section 7): a block the node accepted is
//! flagged by whether it reached the node before the end of its own slot, by the node's clock; a
//! block that arrived early and was held for its slot counts as received in it, and a block the
//! node holds from before its start counts as received. The flag is read through the node's
//! answer to a set of claims (the tip as the comparison read it).
//!
//! The chain is honest and by slot, forged by the production builders and signed with valid keys;
//! no byte is changed after it was built.

mod common;

use std::net::IpAddr;
use std::sync::Arc;

use common::lifted::{BLOCK_TIME, honest_chain, milestones, spawn_node, wait_height};
use common::{Net, Scratch};
use heartwood_blockchain::fork_choice::{Choice, TipClaim};
use heartwood_blockchain::{IncomingBlock, NodeHandle};
use heartwood_crypto::blocks::BlockId;
use heartwood_kernel::ManualClock;

fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("a runtime")
}

/// The node's answer to `claims`.
fn choose(handle: &NodeHandle, claims: Vec<TipClaim>) -> Choice {
    runtime()
        .block_on(handle.choose(claims))
        .expect("an answer")
}

/// Whether the node's tip counts as received in its own slot.
fn tip_flag(handle: &NodeHandle) -> bool {
    let choice = choose(handle, Vec::new());
    assert_eq!(choice.chosen, None);
    choice.held.received_in_slot
}

fn push(handle: &NodeHandle, bytes: &[u8]) {
    handle
        .handle_incoming_block(
            IncomingBlock {
                bytes: bytes.to_vec(),
            },
            false,
        )
        .expect("queued");
}

/// The milliseconds of `seconds` after the epoch.
fn ms(seconds: u32) -> i64 {
    i64::from(seconds) * 1000
}

/// One honest block in slot 1 (its slot is [8, 16)), on a fresh node whose clock reads `at`.
fn one_block(name: &str, at: u32) -> (Arc<Net>, Scratch, Arc<ManualClock>, Vec<u8>) {
    let net = Arc::new(Net::with_milestones(4, 2, milestones(false)));
    let (blocks, _) = honest_chain(&net, [1]);
    let clock = Arc::new(ManualClock::new(ms(at)));
    (net, Scratch::new(name), clock, blocks[0].clone())
}

#[test]
fn a_block_that_arrives_in_its_slot_is_flagged_received() {
    let (net, scratch, clock, block) = one_block("fin31-receipt-in", BLOCK_TIME + 7);
    let node = spawn_node(&net, &scratch, clock);
    push(&node.handle(), &block);
    wait_height(&node.handle(), 2);
    assert!(tip_flag(&node.handle()));
    node.stop().expect("a clean stop");
}

#[test]
fn a_block_that_arrives_after_its_slot_is_not() {
    let (net, scratch, clock, block) = one_block("fin31-receipt-late", 2 * BLOCK_TIME);
    let node = spawn_node(&net, &scratch, clock);
    push(&node.handle(), &block);
    wait_height(&node.handle(), 2);
    assert!(!tip_flag(&node.handle()));
    node.stop().expect("a clean stop");
}

#[test]
fn a_block_held_for_its_slot_counts_as_received() {
    // The block reaches the node five seconds before its slot starts: it is held, then applied
    // once the clock reaches its slot, later than the slot's end.
    let (net, scratch, clock, block) = one_block("fin31-receipt-held", BLOCK_TIME - 5);
    let node = spawn_node(&net, &scratch, clock.clone());
    push(&node.handle(), &block);
    for _ in 0..200 {
        if node.handle().queue_status().borrow().held == 1 {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    assert_eq!(node.handle().queue_status().borrow().held, 1, "held");
    assert_eq!(node.handle().status().expect("a status").height, 1);
    clock.set(ms(3 * BLOCK_TIME));
    wait_height(&node.handle(), 2);
    assert!(tip_flag(&node.handle()));
    node.stop().expect("a clean stop");
}

#[test]
fn a_block_read_from_the_store_at_start_counts_as_received() {
    let (net, scratch, clock, block) = one_block("fin31-receipt-start", 10 * BLOCK_TIME);
    let node = spawn_node(&net, &scratch, clock.clone());
    push(&node.handle(), &block);
    wait_height(&node.handle(), 2);
    assert!(!tip_flag(&node.handle()));
    node.stop().expect("a clean stop");
    let node = spawn_node(&net, &scratch, clock);
    assert_eq!(node.handle().status().expect("a status").height, 2);
    assert!(tip_flag(&node.handle()));
    node.stop().expect("a clean stop");
}

/// A restart between two equal tips keeps the tip: before the stop the node's tip arrived after its
/// slot and a peer names another tip at the same height with the same `MHP`; after the restart the
/// tip read from the store counts as received in its slot. Neither time is the other tip chosen,
/// whatever its id, on a network that enforces finality or not.
#[test]
fn a_restart_between_two_equal_tips_keeps_the_tip() {
    for enforced in [true, false] {
        let net = Arc::new(Net::with_milestones(4, 2, milestones(enforced)));
        let (blocks, _) = honest_chain(&net, [1]);
        let scratch = Scratch::new(&format!("fin31-receipt-restart-{enforced}"));
        let clock = Arc::new(ManualClock::new(ms(10 * BLOCK_TIME)));
        let node = spawn_node(&net, &scratch, clock.clone());
        push(&node.handle(), &blocks[0]);
        wait_height(&node.handle(), 2);
        let mhp = (node.handle().committed().last_blocks.last())
            .expect("the tip's row")
            .block
            .max_height_prevoted;
        let claims: Vec<TipClaim> = [0x00, 0xff]
            .into_iter()
            .enumerate()
            .map(|(n, id)| TipClaim {
                peer: IpAddr::from([127, 0, 0, 1 + u8::try_from(n).expect("a byte")]),
                id: BlockId::from_bytes([id; 32]),
                height: 2,
                max_height_prevoted: mhp,
                timestamp: BLOCK_TIME,
                common: 1,
                received_at: None,
            })
            .collect();
        let choice = choose(&node.handle(), claims.clone());
        assert!(!choice.held.received_in_slot, "enforced: {enforced}");
        assert_eq!(choice.chosen, None, "enforced: {enforced}");
        node.stop().expect("a clean stop");

        let node = spawn_node(&net, &scratch, clock);
        assert_eq!(node.handle().status().expect("a status").height, 2);
        let choice = choose(&node.handle(), claims);
        assert!(choice.held.received_in_slot, "enforced: {enforced}");
        assert_eq!(choice.chosen, None, "enforced: {enforced}");
        assert!(choice.conflicting.is_empty());
        node.stop().expect("a clean stop");
    }
}

/// The strong form of the restart test: two honest blocks at one height on one parent, with one
/// `MHP` (a full tie on the comparison's first steps), the node's arrived after its slot and the
/// competitor, posted by a peer, in its own. Before a restart the competitor wins by the receipt
/// rule: it is chosen, its page is replayed and the node switches to it. After a restart the node's
/// tip, read from the store, counts as received in its slot: the competitor is not chosen, and its
/// page is validated without a switch. On a network that enforces finality or not.
#[test]
fn a_posted_competitor_received_in_its_slot_wins_before_a_restart_and_not_after() {
    use common::lifted::{branch, prefix};
    use heartwood_blockchain::fork_choice::{BranchOffer, SwitchOutcome};
    use heartwood_crypto::blocks::decode_block;

    let id_of = |bytes: &[u8]| {
        decode_block(bytes, |version, _| version == 1, true)
            .expect("a block")
            .id
    };
    for enforced in [true, false] {
        let net = Arc::new(Net::with_milestones(4, 2, milestones(enforced)));
        let (first, state, last_own) = prefix(&net, [1]);
        // Ours in slot 2 ([16, 24)), theirs in slot 3 ([24, 32)), both on the block of slot 1.
        let (ours, _) = branch(&net, (&state, &last_own), 2, 1, |_| true);
        let (theirs, _) = branch(&net, (&state, &last_own), 3, 1, |_| true);
        let posted_at = ms(3 * BLOCK_TIME + 1);
        let claim = TipClaim {
            peer: IpAddr::from([127, 0, 0, 9]),
            id: id_of(&theirs[0]),
            height: 3,
            max_height_prevoted: (decode_block(&theirs[0], |v, _| v == 1, true))
                .expect("a block")
                .header
                .max_height_prevoted,
            timestamp: 3 * BLOCK_TIME,
            common: 2,
            received_at: Some(posted_at),
        };
        let page = BranchOffer {
            common: 2,
            parent: id_of(&first[0]),
            ids: vec![claim.id],
            blocks: vec![IncomingBlock {
                bytes: theirs[0].clone(),
            }],
            received: Some((claim.id, posted_at)),
        };
        for restart in [false, true] {
            let scratch = Scratch::new(&format!("fin31-receipt-posted-{enforced}-{restart}"));
            // Ours reaches the node a second into slot 3, after its own slot.
            let clock = Arc::new(ManualClock::new(posted_at));
            let mut node = spawn_node(&net, &scratch, clock.clone());
            push(&node.handle(), &first[0]);
            push(&node.handle(), &ours[0]);
            wait_height(&node.handle(), 3);
            assert!(!tip_flag(&node.handle()));
            if restart {
                node.stop().expect("a clean stop");
                node = spawn_node(&net, &scratch, clock);
                assert!(tip_flag(&node.handle()));
            }
            let choice = choose(&node.handle(), vec![claim]);
            let outcome = runtime()
                .block_on(node.handle().offer_branch(page.clone()))
                .expect("an answer");
            let tip = node.handle().status().expect("a status").id;
            if restart {
                assert_eq!(choice.chosen, None, "enforced: {enforced}");
                assert_eq!(outcome, SwitchOutcome::Validated { held: 1 });
                assert_eq!(tip, id_of(&ours[0]));
            } else {
                assert_eq!(choice.chosen, Some(claim), "enforced: {enforced}");
                assert_eq!(
                    outcome,
                    SwitchOutcome::Applied {
                        removed: 1,
                        holds_last: true
                    }
                );
                assert_eq!(tip, claim.id);
            }
            node.stop().expect("a clean stop");
        }
    }
}
