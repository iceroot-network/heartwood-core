//! The pool's limit on balance rows is a rule of the pool alone (`docs/spec/assets.md` section 13):
//! a node whose pool refuses a transaction for the rows it touches takes the block of another node
//! that carries it.
//!
//! The chain is real: blocks made by the production builders and signed with test keys, handed to a
//! real node thread with a pool whose limit is small. Nothing is altered after signing.

mod common;
mod lifted;

use std::sync::Arc;
use std::time::Duration;

use common::{Actor, Net, Scratch};
use heartwood_blockchain::{
    BlockProcessor, ChainRules, IncomingBlock, Node, NodeConfig, NodeParts, QueueLimits,
};
use heartwood_crypto::Milestones;
use heartwood_crypto::transactions::builders::Builder;
use heartwood_crypto::transactions::types::Operation;
use heartwood_crypto::transactions::{MemberKey, Transaction, UnsignedTransaction};
use heartwood_kernel::ManualClock;
use heartwood_pool::{Entry, Options, Pool};
use heartwood_primitives::{Amount, Hrp};
use heartwood_state::State;
use heartwood_transactions::handlers::transaction::fee_floor;
use heartwood_transactions::pool_query::tx_rules;
use lifted::{BLOCK_TIME, Lifted, Rules, SEATS};

/// The limit of the node's pool.
const LIMIT: usize = 5;

/// Four seats, and the operations of the asset release from the first round that opens at or
/// after height 3 (height 5, in slot 4).
fn net() -> Net {
    let later = r#", {"height": 3, "seedbed.assets": true,
        "dynamicFees.addonBytes": {"transfer": 85, "validatorUpdate": 98,
        "validatorRegistration": 98, "vote": 98, "assetCreate": 2400000,
        "assetMetadataUpdate": 32000, "authorityPropose": 32000, "authorityAccept": 32000,
        "authorityCancel": 32000, "authorityRenounce": 32000, "assetExit": 0,
        "timeLockTransfer": 32000, "timeLockClaim": 0, "htlcLock": 32000, "htlcClaim": 0,
        "htlcRefund": 0, "swap": 0}}"#;
    let extra = r#""finality.rulesFrom": true, "finality.electionCheckRounds": 24,"#;
    let text = lifted::milestones_text(extra, later);
    let milestones =
        Milestones::load_seedbed(&text, Hrp::Tice, common::CHAIN_ID).expect("the milestones");
    Net::with_milestones(u8::try_from(SEATS).expect("seats"), 4, milestones)
}

/// A transaction by `sender` for the block after `state`'s tip, with the fee at its floor.
fn signed(
    net: &Net,
    state: &State,
    sender: &Actor,
    build: &dyn Fn(&Builder<'_>) -> UnsignedTransaction<Operation>,
) -> Transaction<Operation> {
    let height = state.height() + 1;
    let rules = tx_rules(net.milestones.at(height));
    let nonce = (state.ledger().account(&sender.address)).map_or(0, |a| a.nonce()) + 1;
    let make = |fee| {
        let fee = Amount::new(fee);
        let builder = Builder::new(sender.address, nonce, fee, &net.chain_scope, &rules);
        let key = MemberKey {
            member: 0,
            secret: &sender.secret,
        };
        builder.sign(&build(&builder), &[key]).expect("signed")
    };
    make(fee_floor(&net.block_context(height), &make(0)).expect("a fee floor"))
}

#[test]
fn a_node_takes_a_block_with_transactions_its_own_pool_refuses_for_their_balance_rows() {
    let net = Arc::new(net());
    let [first, second, third, rich] = &net.others[..] else {
        panic!("four accounts");
    };
    let mut chain = Lifted::new(&net);
    for slot in 1..=4 {
        chain.accept(slot, &[]);
    }
    // Three assets, all of each to one account: with ROOT it holds four balances.
    let creations: Vec<_> = [first, second, third]
        .map(|creator| {
            signed(&net, &chain.state, creator, &|b| {
                b.asset_create("Test asset", "TST", 0, 9, None, &[(rich.address, 9)])
                    .expect("a creation")
            })
        })
        .into();
    chain.accept(5, &creations);
    let holds = (chain.state.ledger().account(&rich.address)).map(|a| a.balances().count());
    assert_eq!(holds, Some(4));
    let one = Amount::new(1);
    // 1 row of the sender, 1 and 4 of the recipients; and 256 credits of the 4 rows.
    let wide = signed(&net, &chain.state, first, &|b| {
        b.transfer(&[(third.address, one), (rich.address, one)])
            .expect("a transfer")
    });
    let repeated = signed(&net, &chain.state, second, &|b| {
        b.transfer(&vec![(rich.address, one); 256])
            .expect("a transfer")
    });
    let refused = [wide, repeated];
    let before = chain.blocks.len();
    chain.accept(6, &refused);

    let scratch = Scratch::new("pool-rows-block");
    let clock = Arc::new(ManualClock::new(i64::from(6 * BLOCK_TIME) * 1000));
    let config = NodeConfig {
        rules: Rules(Arc::clone(&net)),
        pinned: net.pinned.clone(),
        genesis_bytes: net.genesis.bytes.clone(),
        settings: scratch.settings(),
        epoch_seconds: 0,
        limits: QueueLimits::default(),
        journal_budget: 256 * 1024 * 1024,
    };
    let mut parts = NodeParts::new(clock as Arc<dyn heartwood_kernel::Clock>);
    let mut options = Options::defaults(&scratch.dir.join("pool"), 2);
    options.max_touched_balance_rows = LIMIT;
    parts.pool = Some(Box::new(Pool::open(options, None).expect("a pool")));
    let node = Node::spawn(config, parts, BlockProcessor).expect("the node starts");
    let handle = node.handle();
    let hand = |block: &[u8], height: u32| {
        let block = IncomingBlock {
            bytes: block.to_vec(),
        };
        handle.handle_incoming_block(block, false).expect("queued");
        // Sixty seconds, in steps of ten milliseconds (the test does not read the system clock).
        for _ in 0..6_000 {
            if handle.status().expect("a status").height >= height {
                return;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        panic!("the node did not reach height {height}");
    };
    for (block, height) in chain.blocks[..before].iter().zip(2..) {
        hand(block, height);
    }
    // The node's own pool takes neither transaction.
    for transaction in &refused {
        let entry = Entry {
            bytes: transaction.bytes().to_vec(),
        };
        let answer = (handle.post_transactions_blocking(vec![entry])).expect("a batch");
        let reasons: Vec<_> = (answer.refused.iter())
            .map(|refused| refused.refusal.reason)
            .collect();
        assert_eq!(reasons, ["too_many_balance_rows"]);
    }
    // The node takes the block of another node that holds both.
    hand(&chain.blocks[before], chain.state.height());
    let status = handle.status().expect("a status");
    assert_eq!(status.height, chain.state.height());
    assert_eq!(status.id, chain.state.tip().id);
    node.stop().expect("a clean stop");
}
