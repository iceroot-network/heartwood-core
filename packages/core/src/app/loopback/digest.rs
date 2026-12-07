//! The digest lines of a relay of a harness build (feature `difftest`): a relay started the way
//! `relay run` starts it, with `HEARTWOOD_DIFFTEST_DIR` in the node's `.env`, writes one line per
//! applied, restarted and reverted state, and the lines are the canonical state digest of the
//! state they name. Production relay and forger in one process on loopback, plain inputs.

#![cfg(feature = "difftest")]

use std::path::{Path, PathBuf};
use std::time::Duration;

use heartwood_kernel::config::Env;
use heartwood_primitives::hex;
use heartwood_state::digest::{chain_digest, csd2};
use serde_json::Value;

use super::{Tree, attach, core_profile, forger, prepare, reach, tree};
use crate::app::relay::{Serving, start_serving};
use crate::commands::relay::RelayRun;
use crate::config::RelayConfig;
use heartwood_cli::Role;

/// A tree whose `.env` names a digest directory under the tree.
fn digest_tree(name: &str) -> (Tree, PathBuf) {
    let (tree, _) = tree(name);
    let dir = tree.root.path().join("difftest");
    let env = tree.config().join(".env");
    std::fs::write(&env, format!("HEARTWOOD_DIFFTEST_DIR={}\n", dir.display())).unwrap();
    (tree, dir)
}

/// A relay of the core role started by the function `relay run` starts it with.
async fn started(config: &RelayConfig) -> (Serving, Option<forger::Plan>) {
    let run = RelayRun::default();
    let mut prepared = prepare(config, &run).expect("a relay in order");
    prepared.p2p.host = "127.0.0.1".parse().unwrap();
    prepared.p2p.port = 0;
    prepared.p2p.remote_access = Vec::new();
    let plan = forger::plan(Role::Core, config, &run);
    if let Some(plan) = &plan {
        plan.prepare_relay(&mut prepared.p2p);
    }
    let serving = start_serving(config, prepared)
        .await
        .expect("a relay that serves");
    (serving, plan)
}

/// One line of a digest file.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Line {
    step: String,
    height: u32,
    id: String,
    csd: String,
    chain: String,
    issued: u128,
    burned: u128,
    hosted: u128,
}

/// The lines of the file of start `start` in `dir`, each whole.
fn lines(dir: &Path, start: u32) -> Vec<Line> {
    let path = dir.join(format!("digest-{start:04}.jsonl"));
    let text = std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("{}: the relay wrote no such file: {e}", path.display()));
    assert!(text.is_empty() || text.ends_with('\n'), "a line is torn");
    text.lines()
        .map(|line| {
            let v: Value = serde_json::from_str(line).unwrap();
            let text = |key: &str| {
                v[key]
                    .as_str()
                    .unwrap_or_else(|| panic!("no {key}"))
                    .to_owned()
            };
            let amount = |key: &str| text(key).parse().unwrap();
            Line {
                step: text("step"),
                height: u32::try_from(v["h"].as_u64().unwrap()).unwrap(),
                id: text("id"),
                csd: text("csd"),
                chain: text("chain"),
                issued: amount("issued"),
                burned: amount("burned"),
                hosted: amount("hosted"),
            }
        })
        .collect()
}

/// Wait until the node thread holds no block, so the tip is the one a restart must bring back.
async fn idle(relay: &Serving) {
    let mut queue = relay.handle.queue_status();
    tokio::time::timeout(
        Duration::from_secs(30),
        queue.wait_for(|status| status.queued == 0 && !status.running),
    )
    .await
    .expect("the queue to be idle")
    .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_relay_with_the_digest_directory_writes_the_canonical_digest_of_every_state_it_is_in() {
    let (tree, dir) = digest_tree("loopback-digest");
    let config = core_profile(&tree);
    let (relay, plan) = started(&config).await;
    let attached = attach(plan, &relay).await;
    reach(&relay, 3).await;
    attached.stop().await;
    idle(&relay).await;
    let tip = relay.handle.committed().tip;
    relay.stop(Ok(())).await.expect("a clean stop");

    // The first start: the genesis state, then each block applied once, in order.
    let first = lines(&dir, 1);
    let expected = usize::try_from(tip.height).unwrap();
    assert_eq!(
        first.len(),
        expected,
        "one line for each height up to the tip: {first:?}"
    );
    for (i, line) in first.iter().enumerate() {
        let height = u32::try_from(i + 1).unwrap();
        assert_eq!(line.height, height);
        let step = if height == 1 { "genesis" } else { "apply" };
        assert_eq!(line.step, step, "{line:?}");
        assert_eq!(
            Some(line.issued - line.burned),
            Some(line.hosted),
            "{line:?}"
        );
    }
    // The genesis line is the digest of the genesis state, taken by another path.
    let genesis = csd2(&tree.genesis.state).unwrap();
    assert_eq!(first[0].csd, hex::encode(&genesis.height_digest));
    // The chain digest of each line follows the specification's fold over the heights' digests.
    let mut chain = [0u8; 32];
    for line in &first {
        let digest = hex::decode_array::<32>(&line.csd).unwrap();
        chain = chain_digest(&chain, &digest);
        assert_eq!(line.chain, hex::encode(&chain), "{line:?}");
    }
    // The last line is the digest of the state the store restores at the tip, taken by another
    // path again, and names the tip's block.
    let restored = prepare(&config, &RelayRun::default()).expect("a relay in order");
    let last = first.last().unwrap();
    assert_eq!(restored.restored.state.height(), tip.height);
    let restored_digest = csd2(&restored.restored.state).unwrap();
    assert_eq!(last.csd, hex::encode(&restored_digest.height_digest));
    assert_eq!(last.id, hex::encode(tip.id.as_bytes()));
    drop(restored);

    // A second start writes a file of its own that opens with the state it restored, and a
    // removal of the last block is a line of its own with the digest the earlier line had.
    let (relay, _) = started(&config).await;
    assert_eq!(relay.handle.remove_blocks(1).await, Ok(1));
    relay.stop(Ok(())).await.expect("a clean stop");
    let second = lines(&dir, 2);
    assert_eq!(second.len(), 2, "{second:?}");
    assert_eq!(second[0].step, "restart");
    assert_eq!(
        (second[0].height, &second[0].csd, &second[0].chain),
        (last.height, &last.csd, &last.chain)
    );
    assert_eq!(second[1].step, "revert");
    let before = &first[first.len() - 2];
    assert_eq!(
        &second[1],
        &Line {
            step: "revert".into(),
            ..before.clone()
        }
    );
}

#[test]
fn a_directory_that_cannot_be_used_refuses_the_start_and_no_variable_adds_nothing() {
    let none = harness_extras_of(&Env::from_vars([]));
    assert!(none.expect("no variable, no writer").observer.is_none());

    let file = std::env::temp_dir().join(format!("heartwood-digest-file-{}", std::process::id()));
    std::fs::write(&file, b"not a directory").unwrap();
    let under = file.join("difftest").display().to_string();
    let env = Env::from_vars([("HEARTWOOD_DIFFTEST_DIR".to_owned(), under)]);
    let refused = harness_extras_of(&env)
        .err()
        .expect("a directory under a file is refused");
    assert!(refused.contains("HEARTWOOD_DIFFTEST_DIR"), "{refused}");
    std::fs::remove_file(&file).unwrap();
}

fn harness_extras_of(env: &Env) -> Result<crate::app::relay::Extras, String> {
    crate::harness::extras(env)
}
