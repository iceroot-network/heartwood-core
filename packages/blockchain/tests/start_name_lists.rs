//! The start refuses a build whose name lists do not load. Every list version a milestone entry
//! names is loaded before the store is opened: a list that does not load would stop the node at
//! the first name registration it applies, a block after the start.
//!
//! - A damaged list (the shipped list of version 1 with CRLF line ends, as a checkout that rewrote
//!   them builds it; put in place on the test's thread through the `list-override` seam): a store
//!   that started under the same milestones is not opened, and the refusal says the build is
//!   damaged. On another thread, which reads the shipped list, the same store starts.
//! - A list version this release does not know, named by a later entry: the start refuses it with
//!   the entry's height.

mod common;

use std::sync::Arc;

use common::lifted::{self, Configured, Rules};
use common::{Net, Scratch};
use heartwood_blockchain::{
    BlockProcessor, ChainRules, Node, NodeConfig, NodeParts, QueueLimits, RestorePath, StartError,
};
use heartwood_crypto::{Hrp, Milestones};
use heartwood_kernel::ManualClock;

fn spawn<R: ChainRules + Send + 'static>(
    net: &Net,
    rules: R,
    scratch: &Scratch,
) -> Result<Node, StartError> {
    let config = NodeConfig {
        rules,
        pinned: net.pinned.clone(),
        genesis_bytes: net.genesis.bytes.clone(),
        settings: scratch.settings(),
        epoch_seconds: 0,
        limits: QueueLimits::default(),
        journal_budget: 256 * 1024 * 1024,
    };
    let parts = NodeParts::new(Arc::new(ManualClock::new(10_000_000)));
    Node::spawn(config, parts, BlockProcessor)
}

/// The store starts under `net`'s own milestones and stops: it then holds the genesis block.
fn start_and_stop(net: &Arc<Net>, scratch: &Scratch) -> RestorePath {
    let node = spawn(net, Rules(Arc::clone(net)), scratch).expect("the start");
    let path = node.restore_path();
    node.stop().expect("a clean stop");
    path
}

#[cfg(feature = "list-override")]
#[test]
fn a_build_whose_name_list_does_not_load_refuses_to_start() {
    let net = Arc::new(Net::new(3, 0, common::Limits::default()));
    let scratch = Scratch::new("damaged-name-list");
    assert_eq!(start_and_stop(&net, &scratch), RestorePath::FirstStart);

    let shipped = include_str!("../../../docs/spec/banned-words-v1.txt");
    let crlf: &'static str = Box::leak(shipped.replace('\n', "\r\n").into_boxed_str());
    heartwood_crypto::validation::names::damage_list_for_tests(crlf);
    assert_eq!(
        heartwood_crypto::validation::names::NameRules::for_version(1),
        Err(heartwood_crypto::validation::names::RulesError::MalformedList(1)),
        "the seam puts the damaged list in place on this thread"
    );

    let refused =
        spawn(&net, Rules(Arc::clone(&net)), &scratch).expect_err("a damaged build must not start");
    assert_eq!(
        refused,
        StartError::DamagedBuild {
            version: 1,
            height: 1
        }
    );
    let text = refused.to_string();
    assert!(text.contains("this build is damaged"), "{text}");
    assert!(text.contains("version 1"), "{text}");

    // The shipped list, on a thread the seam does not touch: the same store starts from its
    // records.
    std::thread::scope(|threads| {
        let path = threads
            .spawn(|| start_and_stop(&net, &scratch))
            .join()
            .expect("the start thread");
        assert_eq!(path, RestorePath::FromRecords);
    });
}

#[test]
fn a_list_version_this_release_does_not_know_refuses_the_start() {
    let net = Arc::new(Net::with_milestones(4, 0, lifted::milestones(false)));
    let scratch = Scratch::new("unknown-name-list");
    assert_eq!(start_and_stop(&net, &scratch), RestorePath::FirstStart);

    let text = lifted::milestones_text(false, r#", {"height": 9, "names.listVersion": 2}"#);
    let milestones = Milestones::load(&text, Hrp::Tice).expect("the milestones");
    let configured = Configured {
        net: Arc::clone(&net),
        milestones,
    };
    let refused =
        spawn(&net, configured, &scratch).expect_err("an unknown list version must not start");
    assert_eq!(
        refused,
        StartError::UnknownNameList {
            version: 2,
            height: 9
        }
    );
    assert!(refused.to_string().contains("does not know"), "{refused}");
}
