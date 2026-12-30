//! The block queue: its bounds, the order of its jobs, and the blocks held for a later slot. The
//! blocks are real ones the production builders made; the queue only counts and orders them.

mod common;

use common::{Limits, Net};
use heartwood_blockchain::{BlockQueue, Busy, IncomingBlock, QueueLimits, QueuedBlock};

fn queued(bytes: &[u8]) -> QueuedBlock {
    QueuedBlock::new(
        IncomingBlock {
            bytes: bytes.to_vec(),
        },
        false,
    )
}

fn blocks(count: usize) -> Vec<Vec<u8>> {
    let net = Net::new(3, 4, Limits::default());
    let mut state = net.genesis_state();
    net.grow(&mut state, count)
}

fn limits() -> QueueLimits {
    QueueLimits {
        max_blocks: 1_000,
        max_bytes: usize::MAX,
        held_blocks: 1_000,
        held_bytes: usize::MAX,
        held_ahead: u32::MAX,
        job_blocks: 1_000,
        job_bytes: usize::MAX,
    }
}

fn which(job: &[QueuedBlock], blocks: &[Vec<u8>]) -> Vec<usize> {
    job.iter()
        .map(|q| {
            blocks
                .iter()
                .position(|b| *b == q.block.bytes)
                .expect("one of the blocks")
        })
        .collect()
}

#[test]
fn the_count_and_the_byte_bound_answer_busy() {
    let blocks = blocks(4);
    let mut queue = BlockQueue::new(QueueLimits {
        max_blocks: 3,
        ..limits()
    });
    for block in &blocks[..3] {
        queue.push(queued(block)).expect("room");
    }
    assert_eq!(
        queue.push(queued(&blocks[3])),
        Err(Busy("the block queue holds its most blocks"))
    );

    let two = blocks[0].len() + blocks[1].len();
    let mut queue = BlockQueue::new(QueueLimits {
        max_bytes: two - 1,
        ..limits()
    });
    queue.push(queued(&blocks[0])).expect("room");
    assert_eq!(
        queue.push(queued(&blocks[1])),
        Err(Busy("the block queue holds its most bytes"))
    );
    assert_eq!(queue.status(false).queued_bytes, blocks[0].len());
    assert_eq!(queue.queued(), 1);
}

#[test]
fn a_job_takes_blocks_from_the_front_within_its_bounds() {
    let blocks = blocks(3);
    let mut queue = BlockQueue::new(QueueLimits {
        job_blocks: 2,
        ..limits()
    });
    for block in &blocks {
        queue.push(queued(block)).expect("room");
    }
    assert_eq!(which(&queue.take_job(), &blocks), [0, 1]);
    assert_eq!(which(&queue.take_job(), &blocks), [2]);
    assert!(queue.take_job().is_empty());
    assert_eq!(queue.status(false).queued_bytes, 0);

    // A job's byte bound smaller than a block still lets one block through, and no more.
    let mut queue = BlockQueue::new(QueueLimits {
        job_bytes: 1,
        ..limits()
    });
    for block in &blocks {
        queue.push(queued(block)).expect("room");
    }
    assert_eq!(which(&queue.take_job(), &blocks), [0]);
    assert_eq!(which(&queue.take_job(), &blocks), [1]);
}

#[test]
fn held_blocks_are_ordered_by_slot_and_the_farthest_goes_at_the_cap() {
    let blocks = blocks(3);
    let mut queue = BlockQueue::new(QueueLimits {
        held_blocks: 2,
        ..limits()
    });
    assert!(queue.hold(queued(&blocks[0]), 80, 0, false).is_empty());
    assert!(queue.hold(queued(&blocks[1]), 40, 0, false).is_empty());
    // The third makes three held: the farthest slot (80) goes, and is handed back.
    let dropped = queue.hold(queued(&blocks[2]), 64, 0, false);
    assert_eq!(which(&dropped, &blocks), [0]);
    assert_eq!(queue.held(), 2);
    assert_eq!(queue.next_due(), Some(40));

    // The byte bound: room for two blocks, not three.
    let widest = blocks.iter().map(Vec::len).max().expect("blocks");
    let mut queue = BlockQueue::new(QueueLimits {
        held_bytes: 2 * widest,
        ..limits()
    });
    assert!(queue.hold(queued(&blocks[0]), 24, 0, false).is_empty());
    assert!(queue.hold(queued(&blocks[1]), 16, 0, false).is_empty());
    let dropped = queue.hold(queued(&blocks[2]), 32, 0, false);
    assert_eq!(which(&dropped, &blocks), [2], "the farthest slot goes");
    assert_eq!(queue.held(), 2);
    assert_eq!(queue.held_bytes(), blocks[0].len() + blocks[1].len());
}

#[test]
fn a_held_block_nobody_could_judge_never_pushes_out_a_judged_one() {
    let blocks = blocks(4);
    let mut queue = BlockQueue::new(QueueLimits {
        held_blocks: 2,
        ..limits()
    });
    // A judged block of slot 40, then blocks of the same slot nobody could judge: each time the
    // cap is passed one of those goes, the latest first, never the judged block.
    assert!(queue.hold(queued(&blocks[0]), 40, 0, true).is_empty());
    assert!(queue.hold(queued(&blocks[1]), 40, 0, false).is_empty());
    let dropped = queue.hold(queued(&blocks[2]), 40, 0, false);
    assert_eq!(which(&dropped, &blocks), [2]);
    // An unjudged block of a nearer slot does not push out the judged one either: the unjudged
    // block of the farthest slot goes.
    let dropped = queue.hold(queued(&blocks[3]), 16, 0, false);
    assert_eq!(which(&dropped, &blocks), [1]);
    // A judged block comes: the last unjudged block goes, though its slot is the nearest.
    let dropped = queue.hold(queued(&blocks[2]), 64, 0, true);
    assert_eq!(which(&dropped, &blocks), [3]);
    // Every held block is judged: the farthest slot goes.
    let dropped = queue.hold(queued(&blocks[1]), 48, 0, true);
    assert_eq!(which(&dropped, &blocks), [2]);
    assert_eq!(queue.next_due(), Some(40));
    assert_eq!(queue.release_due(48), 2);
    assert_eq!(which(&queue.take_job(), &blocks), [0, 1]);
    // A held block released or cleared leaves no mark: a new unjudged block is the one to go.
    queue.hold(queued(&blocks[0]), 8, 0, true);
    queue.hold(queued(&blocks[1]), 8, 0, true);
    let dropped = queue.hold(queued(&blocks[2]), 4, 0, false);
    assert_eq!(which(&dropped, &blocks), [2]);
}

#[test]
fn a_held_block_is_offered_when_its_slot_starts_earliest_first() {
    let blocks = blocks(3);
    let mut queue = BlockQueue::new(limits());
    queue.hold(queued(&blocks[0]), 64, 0, false);
    queue.hold(queued(&blocks[1]), 40, 0, false);
    queue.push(queued(&blocks[2])).expect("room");
    assert_eq!(queue.release_due(39), 0);
    assert_eq!(queue.release_due(64), 2);
    assert_eq!(
        which(&queue.take_job(), &blocks),
        [1, 0, 2],
        "released blocks go ahead of the queue, earliest slot first"
    );
    assert_eq!(queue.next_due(), None);
    assert_eq!(queue.held_bytes(), 0);
    queue.push(queued(&blocks[0])).expect("room");
    queue.hold(queued(&blocks[1]), 99, 0, false);
    queue.clear();
    assert!(!queue.has_work());
    assert_eq!(queue.held(), 0);
}

#[test]
fn a_block_whose_slot_is_too_far_ahead_is_answered_and_not_held() {
    let blocks = blocks(2);
    let mut queue = BlockQueue::new(QueueLimits {
        held_ahead: 30,
        ..limits()
    });
    // At the edge of the horizon the block is held ...
    assert!(queue.hold(queued(&blocks[0]), 130, 100, false).is_empty());
    assert_eq!(queue.held(), 1);
    // ... beyond it, the block comes straight back, and nothing is held for it.
    let answered = queue.hold(queued(&blocks[1]), 131, 100, false);
    assert_eq!(which(&answered, &blocks), [1]);
    assert_eq!(queue.held(), 1);
    assert_eq!(queue.held_bytes(), blocks[0].len());
    assert_eq!(queue.next_due(), Some(130));
}

#[test]
fn a_job_of_zero_blocks_still_takes_one() {
    let blocks = blocks(2);
    let mut queue = BlockQueue::new(QueueLimits {
        job_blocks: 0,
        ..limits()
    });
    for block in &blocks {
        queue.push(queued(block)).expect("room");
    }
    assert_eq!(which(&queue.take_job(), &blocks), [0]);
    assert_eq!(which(&queue.take_job(), &blocks), [1]);
}
