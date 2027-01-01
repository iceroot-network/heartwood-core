//! The caller keeps the process locks. These tests never start a listener.
use super::{
    common::Scratch,
    recovery::lifted::{Lifted, Rules, net_enforced},
};
use heartwood_blockchain::{
    BlockProcessor, ChainRules, NodeConfig, NodeParts, QueueLimits, RestorePath, StartError,
    node::CheckedStart, restore,
};
use heartwood_crypto::{Checkpoint, Milestones};
use heartwood_kernel::ManualClock;
use heartwood_state::ApplyContext;
use std::sync::Arc;
struct Configured(Rules);
impl ChainRules for Configured {
    fn sealing_height(&self) -> Option<u32> {
        Some(1)
    }
    fn milestones(&self) -> &Milestones {
        self.0.milestones()
    }
    fn genesis_context(&self) -> ApplyContext<'_> {
        self.0.genesis_context()
    }
    fn block_context(&self, height: u32) -> ApplyContext<'_> {
        self.0.block_context(height)
    }
}

fn config(dir: &Scratch, net: &Arc<crate::common::Net>) -> NodeConfig<Configured> {
    NodeConfig {
        rules: Configured(Rules(net.clone())),
        pinned: net.pinned.clone(),
        genesis_bytes: net.genesis.bytes.clone(),
        settings: dir.settings(),
        epoch_seconds: 0,
        limits: QueueLimits::default(),
        journal_budget: 256 * 1024 * 1024,
    }
}

fn checked(config: NodeConfig<Configured>) -> CheckedStart<Configured> {
    let store = restore::open_for_restore(
        &config.settings,
        &config.rules,
        &config.pinned,
        &config.genesis_bytes,
    )
    .unwrap();
    CheckedStart::verify(store, config).unwrap()
}

fn parts() -> NodeParts {
    NodeParts::new(Arc::new(ManualClock::new(200_000)))
}

#[test]
fn a_checked_first_start_is_consumed_once_and_keeps_the_release_checkpoint_gate() {
    let dir = Scratch::new("history-first-start");
    let net = Arc::new(net_enforced(24));
    let mut first = checked(config(&dir, &net));
    assert!(first.plain_store_mut().is_none());
    assert_eq!(first.restored.path, RestorePath::FirstStart);
    let node = first.into_launch().spawn(parts(), BlockProcessor).unwrap();
    // A second restore would have returned FromRecords.
    assert_eq!(node.restore_path(), RestorePath::FirstStart);
    node.stop().unwrap();

    let cfg = config(&dir, &net);
    let mut store =
        restore::open_for_restore(&cfg.settings, &cfg.rules, &cfg.pinned, &cfg.genesis_bytes)
            .unwrap();
    let mut loaded = restore(&mut store, &cfg.rules, &cfg.pinned, &cfg.genesis_bytes).unwrap();
    let mut chain = Lifted::new(&net);
    let bytes = chain.accept(1, &[]);
    let applied = net
        .process(&mut loaded.state, bytes, crate::common::LATE)
        .unwrap();
    let mut chunk = store.begin().unwrap();
    chunk
        .write_applied(&applied.block, &loaded.state, &applied.applied)
        .unwrap();
    chunk.commit().unwrap();
    drop(store);
    let mut options = parts();
    options.checkpoint = Some(
        Checkpoint::load(&format!(
            r#"{{"height":2,"blockId":"{}","finalizedHeight":2}}"#,
            "00".repeat(32)
        ))
        .unwrap(),
    );
    let answer = checked(cfg).into_launch().spawn(options, BlockProcessor);
    assert!(matches!(answer, Err(StartError::CheckpointMismatch { .. })));
    let node = checked(config(&dir, &net))
        .into_launch()
        .spawn(parts(), BlockProcessor)
        .unwrap();
    assert_eq!(node.handle().status().unwrap().height, 2);
    node.stop().unwrap();
}

#[test]
fn a_commit_by_another_connection_invalidates_the_handoff_even_with_the_same_tip() {
    let dir = Scratch::new("history-stale-start");
    let net = Arc::new(net_enforced(24));
    let launch = checked(config(&dir, &net)).into_launch();
    let other = rusqlite::Connection::open(dir.settings().path).unwrap();
    other.execute_batch("PRAGMA application_id=71").unwrap();
    drop(other);
    let error = launch.spawn(parts(), BlockProcessor).unwrap_err();
    assert!(
        error.to_string().contains("changed during start"),
        "{error}"
    );
}

#[test]
fn a_changed_path_cannot_redirect_the_checked_writer() {
    let dir = Scratch::new("history-swapped-path");
    let net = Arc::new(net_enforced(24));
    let launch = checked(config(&dir, &net)).into_launch();
    let path = dir.settings().path;
    std::fs::rename(&path, path.with_extension("moved")).unwrap();
    std::fs::write(path, []).unwrap();
    let error = launch.spawn(parts(), BlockProcessor).unwrap_err();
    assert!(
        error.to_string().contains("changed during start"),
        "{error}"
    );
}

#[test]
fn an_indexer_reuses_the_checked_primary_and_refuses_a_stale_handle() {
    use heartwood_indexer::{ChainPin, Health, Index, IndexerObserver, Ingest};
    use std::sync::Mutex;
    let dir = Scratch::new("checked-index-start");
    let net = Arc::new(net_enforced(24));
    let start = checked(config(&dir, &net));
    let path = dir.dir.join("indexer/index.sqlite");
    let mut index = Index::open_sealing(&path, start.store.database()).unwrap();
    index
        .pin(&ChainPin {
            chain_id: crate::common::CHAIN_ID,
            genesis_hash: net.pinned.genesis_hash,
            ceremony_id: net.pinned.ceremony_id,
        })
        .unwrap();
    let shared = Arc::new(Mutex::new(index));
    let observer = IndexerObserver::new(
        Arc::clone(&shared),
        Ingest::new(Arc::new(net.milestones.clone())),
        net.genesis.bytes.clone(),
        Health::new(),
    );
    observer.recover_checked(&start).unwrap();
    let tip = shared.lock().unwrap().tip().unwrap().unwrap();
    assert_eq!(tip.id, net.pinned.genesis_hash);
    let other = rusqlite::Connection::open(dir.settings().path).unwrap();
    other.execute_batch("PRAGMA application_id=71").unwrap();
    drop(other);
    assert!(observer.recover_checked(&start).is_err());
    assert_eq!(shared.lock().unwrap().tip().unwrap(), Some(tip));
}
