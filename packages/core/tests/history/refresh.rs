//! Exercise the node's projection and replay. The fixture supplies the context
//! after offline authentication, which the node tests separately.
use super::Scratch;
use crate::common::Net;
use crate::recovery::lifted::{Lifted, net_enforced, producer_in};
use crate::{chain, codec, decode, recovery};
use heartwood_blockchain::sealing::{Import, Refresh, Stage};
use heartwood_blockchain::{ChainRules, ChainStore, RestorePath, restore};
use heartwood_crypto::Milestones;
use heartwood_database::{ChainRead, Settings};
use heartwood_state::ApplyContext;
struct Rules<'a>(&'a Net, &'a [Refresh]);

impl ChainRules for Rules<'_> {
    fn history_refresh(&self) -> &[Refresh] {
        self.1
    }

    fn milestones(&self) -> &Milestones {
        self.0.milestones()
    }

    fn block_context(&self, height: u32) -> ApplyContext<'_> {
        self.0.block_context(height)
    }

    fn genesis_context(&self) -> ApplyContext<'_> {
        self.0.genesis_context()
    }
}

// Limit the ancestry reader to the blocks actually processed so far.
fn replay(rules: &Rules<'_>, rows: &[Vec<u8>], projected: bool) -> Result<Stage, String> {
    let net = rules.0;
    let mut stage = Stage::new(rules, &net.pinned, &net.genesis.bytes)?;
    for (index, row) in rows.iter().enumerate() {
        let mixed;
        let bytes = if projected {
            mixed = codec::simulate(&decode(row), &net.tx_rules);
            &mixed
        } else {
            row
        };
        stage.push(rules, bytes, projected, &|at| {
            Ok(producer_in(net, &rows[..index], at))
        })?;
        let height = stage.state().height();
        if rules.1.iter().any(|p| p.height == height) {
            assert_eq!(stage.covered(), height);
            // Even an exact anchor needs the later votes that finalize it.
            assert!(stage.verify(0).is_err());
        }
    }
    Ok(stage)
}

#[test]
fn recovery_needs_a_finalized_successor_after_the_cut() {
    let (net, _, rows) = recovery::stopped_fixture();
    let bare = Rules(&net, &[]);
    let at = |h: usize| Refresh::at(replay(&bare, &rows[..h - 1], false).unwrap().state()).unwrap();
    let first = at(28);
    let successor = at(30);
    let expected = replay(&bare, &rows, false).unwrap();
    assert_eq!((first.sequence, successor.sequence), (1, 3));
    assert!(expected.covered() < 29);
    assert!(expected.verify(0).is_err());
    let old = replay(&Rules(&net, std::slice::from_ref(&first)), &rows, false).unwrap();
    assert_eq!(old.covered(), 28);
    assert!(old.verify(0).is_err());

    let pins = [first.clone(), successor.clone()];
    let rules = Rules(&net, &pins);
    let fresh = replay(&rules, &rows, false).unwrap();
    fresh.verify(0).unwrap();
    assert_eq!(fresh.state(), expected.state());
    assert!(fresh.covered() > successor.height);
    let projected = replay(&rules, &rows, true).unwrap();
    assert_eq!(projected.state(), expected.state());
    assert_eq!(projected.covered(), fresh.covered());
    assert!(projected.verify(projected.state().height()).is_err());

    for field in 0..3 {
        let mut other = successor.clone();
        match field {
            0 => other.id[0] ^= 1,
            1 => other.sequence += 1,
            _ => other.context[0] ^= 1,
        }
        let refusal = replay(&Rules(&net, &[first.clone(), other]), &rows, true)
            .err()
            .unwrap();
        assert!(refusal.contains("refresh"), "{refusal}");
    }
    for stale in [first.clone(), at(27)] {
        assert!(
            Stage::new(
                &Rules(&net, &[first.clone(), stale]),
                &net.pinned,
                &net.genesis.bytes
            )
            .is_err()
        );
    }
    let last = Refresh::at(expected.state()).unwrap();
    for end in [rows.len() - 1, rows.len()] {
        // First unreached, then reached but still unfinalized.
        let future = replay(
            &Rules(&net, std::slice::from_ref(&last)),
            &rows[..end],
            false,
        )
        .unwrap();
        assert!(future.verify(0).is_err());
    }
}

#[test]
fn cold_recovery_requires_the_same_finalized_receipt_after_restart() {
    let (net, _, rows) = recovery::stopped_fixture();
    let bare = Rules(&net, &[]);
    let successor = Refresh::at(replay(&bare, &rows[..29], false).unwrap().state()).unwrap();
    let reference = replay(&bare, &rows, false).unwrap();
    let tip = Refresh::at(reference.state()).unwrap();
    let f = reference.state().finalized_height().unwrap();
    let anchor = (f, producer_in(&net, &rows, f).unwrap().id);
    let dir = Scratch(std::env::temp_dir().join(format!("cold-recovery-{}", std::process::id())));
    std::fs::create_dir(&dir.0).unwrap();
    for (name, pins) in [
        ("missing", vec![]),
        ("future", vec![tip.clone()]),
        ("match", vec![successor.clone()]),
    ] {
        let settings = Settings::in_data_dir(&dir.0.join(name));
        let rules = Rules(&net, &pins);
        let mut import =
            Import::new(&settings, &rules, &net.pinned, &net.genesis.bytes, 1, f).unwrap();
        // Recovery reads the finalized ancestor in the first page. The
        // opener can only count on a verified successor in its own page.
        import.page(&rules, &rows[..27], false).unwrap();
        import.page(&rules, &rows[27..], false).unwrap();
        let result = import.finish((tip.height, tip.id), anchor, 0);
        if name == "match" {
            assert_eq!(result.unwrap(), tip.context);
            let mut store = ChainStore::open_sealing(&settings, 1).unwrap();
            let restored = restore(&mut store, &rules, &net.pinned, &net.genesis.bytes).unwrap();
            assert_eq!(restored.path, RestorePath::FromRecords);
            assert_eq!(&restored.state, reference.state());
            let mut changed = successor.clone();
            changed.context[0] ^= 1;
            assert!(
                restore(
                    &mut store,
                    &Rules(&net, &[changed]),
                    &net.pinned,
                    &net.genesis.bytes
                )
                .is_err()
            );
        } else {
            assert!(result.is_err());
            assert!(ChainStore::open_sealing(&settings, 1).is_err());
        }
    }
}

#[test]
fn void_only_keeps_counting_without_a_receipt() {
    let mut net = net_enforced(3).released(recovery::settings(""));
    let seats = net.genesis_state().round().seated().to_vec();
    net.milestones = recovery::settings(&recovery::record(8, 2, 1, [0; 32], &seats));
    let mut chain = Lifted::new(&net);
    for slot in 1..=100 {
        chain.accept(slot, &[]);
    }
    let stage = replay(&Rules(&net, &[]), &chain.blocks, false).unwrap();
    stage.verify(0).unwrap();
    assert_eq!(stage.state(), &chain.state);
    assert_eq!(stage.covered(), chain.state.finalized_height().unwrap());
    assert!(stage.covered() > 29);
}

#[test]
fn held_seats_cannot_supply_the_votes_that_release_them() {
    for rotations in [16, 17] {
        let net = chain::network();
        let mut full = chain::Chain::new(&net).with_batch(rotations);
        let mut rows = Vec::new();
        let mut receipt = Vec::new();
        for h in 2..=636 {
            rows.push(full.next());
            if h == 320 {
                receipt.push(Refresh::at(&full.state).unwrap());
            }
        }
        let old = replay(&Rules(&net, &[]), &rows, true).unwrap();
        assert_eq!(old.state(), &full.state);
        if rotations == 16 {
            assert!(old.covered() > 345);
        } else {
            assert!(old.covered() < chain::BATCH_HEIGHT);
            let fresh = replay(&Rules(&net, &receipt), &rows, true).unwrap();
            assert_eq!(fresh.state(), &full.state);
            assert!(fresh.covered() > 345);
        }
    }
}

fn temporary(label: &str) -> (Scratch, Settings) {
    let path = std::env::temp_dir().join(format!("history-{label}-{}", std::process::id()));
    std::fs::create_dir(&path).unwrap();
    std::fs::create_dir(path.join("database")).unwrap();
    let settings = Settings::in_data_dir(&path);
    (Scratch(path), settings)
}

fn cursor(store: &ChainStore) -> u32 {
    store.database().seal_cursor().unwrap().unwrap()
}

#[test]
fn bad_context_stops_restart_and_clear_even_before_the_first_seal() {
    let net = chain::network();
    let (pin, genesis) = (&net.pinned, &net.genesis.bytes);
    let (_dir, settings) = temporary("unsealed");
    let mut store = ChainStore::open_sealing(&settings, 1).unwrap();
    restore(&mut store, &net, pin, genesis).unwrap();
    let mut chain = chain::Chain::new(&net);
    let mut points = Vec::new();
    let mut chunk = store.begin().unwrap();
    for height in 2..=160 {
        let (_, block) = chain.stress_record(false);
        chunk
            .write_applied(&block.block, &chain.state, &block.applied)
            .unwrap();
        if height == 2 || height == 160 {
            points.push(Refresh::at(&chain.state).unwrap());
        }
    }
    chunk.commit().unwrap();
    drop(store);
    let mut store = ChainStore::open_sealing(&settings, 1).unwrap();
    assert_eq!(cursor(&store), 0);
    let mut wrong = points[0].clone();
    wrong.context[0] ^= 1;
    for entries in [&[wrong][..], &points[..]] {
        let rules = Rules(&net, entries);
        assert!(restore::check_before_clear(store.database(), &rules, pin, genesis).is_err());
        assert!(restore(&mut store, &rules, pin, genesis).is_err());
        assert_eq!(cursor(&store), 0);
    }
    let restored = restore(&mut store, &Rules(&net, &points[..1]), pin, genesis).unwrap();
    assert_eq!(restored.path, RestorePath::FromRecords);
    assert_eq!(restored.state, chain.state);
}

#[cfg(feature = "history-soak")]
mod election {
    use super::*;
    use crate::common::CHAIN_ID;
    use heartwood_blockchain::{
        rollback,
        sealing::{MARGIN, Maintenance},
    };
    use heartwood_indexer::{ChainPin, Health, Index, IndexerObserver, Ingest};
    use heartwood_state::State;
    use std::sync::{Arc, Mutex};
    const TIP: u32 = 69_000;
    const FINALIZED: u32 = 68_925;
    const OPENER: u32 = 36_041;
    const STALLED: u32 = 35_962;

    fn populate(net: &Net, store: &mut ChainStore) -> (State, Vec<Refresh>) {
        let mut chain = chain::Chain::new(net);
        let mut pins = Vec::new();
        while chain.state.height() < TIP {
            let mut chunk = store.begin().unwrap();
            let end = TIP.min(chain.state.height() + 200);
            for height in chain.state.height() + 1..=end {
                let (_, result) = chain.historical_record();
                let state = &chain.state;
                chunk
                    .write_applied(&result.block, state, &result.applied)
                    .unwrap();
                if height == OPENER + 1 {
                    assert_eq!(
                        state
                            .rules()
                            .unwrap()
                            .set_change()
                            .pending
                            .unwrap()
                            .election_height,
                        OPENER
                    );
                    pins.push(Refresh::at(state).unwrap());
                }
                if height == FINALIZED {
                    pins.push(Refresh::at(state).unwrap());
                }
            }
            chunk.commit().unwrap();
        }
        assert_eq!(chain.state.finalized_height(), Some(FINALIZED));
        assert_eq!(store.database().history_floor().unwrap(), FINALIZED);
        assert_eq!(cursor(store), 0);
        (chain.state, pins)
    }

    fn drain(store: &mut ChainStore, rules: &Rules<'_>, finalized: u32) -> u32 {
        let mut writer = Maintenance::new(rules, &rules.0.pinned, &rules.0.genesis.bytes).unwrap();
        for _ in 0..(4 * TIP) {
            let before = cursor(store);
            let more = writer.turn(store.database_mut(), rules, finalized).unwrap();
            let after = cursor(store);
            assert!((before..=before + 1).contains(&after));
            if before != after {
                assert!(after <= writer.covered().min(finalized.saturating_sub(MARGIN)));
                if after > STALLED {
                    assert!(writer.covered() > OPENER);
                }
            }
            if !more {
                return writer.covered();
            }
        }
        panic!("history writer did not yield")
    }

    fn rebuild(store: &ChainStore, rules: &Rules<'_>, dir: &Scratch) {
        let net = rules.0;
        let path = dir.0.join("indexer/index.sqlite");
        let mut index = Index::open_sealing(&path, store.database()).unwrap();
        index
            .pin(&ChainPin {
                chain_id: CHAIN_ID,
                genesis_hash: net.pinned.genesis_hash,
                ceremony_id: net.pinned.ceremony_id,
            })
            .unwrap();
        let index = Arc::new(Mutex::new(index));
        let observer = IndexerObserver::new(
            Arc::clone(&index),
            Ingest::new(Arc::new(net.milestones.clone())),
            net.genesis.bytes.clone(),
            Health::new(),
        );
        observer
            .recover(store.database(), rules, &net.pinned, TIP)
            .unwrap();
        let mut conflict = rules.1.to_vec();
        conflict[0].context[0] ^= 1;
        assert!(
            observer
                .recover(store.database(), &Rules(net, &conflict), &net.pinned, TIP)
                .is_err()
        );
        let index = index.lock().unwrap();
        let tip = index.tip().unwrap().unwrap();
        assert_eq!(tip.height, TIP);
        assert_eq!(Some(tip.id), store.database().block_id_at(TIP).unwrap());
        let db = index.connection();
        let through: u32 = db
            .query_row("SELECT through FROM seal_line", [], |row| row.get(0))
            .unwrap();
        assert_eq!(through, cursor(store));
        let payment: Vec<u8> = db
            .query_row(
                "SELECT t.bytes FROM transactions t JOIN blocks b USING(height)
        WHERE t.height=?1 AND t.position=0 AND b.storage_tag=2",
                [OPENER],
                |row| row.get(0),
            )
            .unwrap();
        let source = store.database().history_at(OPENER).unwrap().unwrap();
        assert_eq!(payment, source.stored.transactions[0].bytes);
    }

    #[test]
    fn election_writer_restart_rebuild_and_reverted_votes() {
        let (dir, settings) = temporary("refresh");
        let net = Net::with_milestones(53, 7, chain::historical());
        let (pin, genesis) = (&net.pinned, &net.genesis.bytes);
        let activation = net.milestones.entries().last().unwrap().height;
        let open = || ChainStore::open_sealing(&settings, activation).unwrap();
        let mut store = open();
        restore(&mut store, &net, pin, genesis).unwrap();
        let (expected, points) = populate(&net, &mut store);
        let retained = store.database().block_at(OPENER).unwrap().unwrap();
        assert!(!retained.transactions.is_empty());
        let old = Rules(&net, &[]);
        assert_eq!(drain(&mut store, &old, FINALIZED), STALLED);
        assert_eq!(cursor(&store), STALLED);
        drop(store);

        // A cut ahead of the proved cursor does not prevent local restart.
        let mut store = open();
        let loaded = restore(&mut store, &old, pin, genesis).unwrap();
        assert_eq!(loaded.path, RestorePath::FromRecords);
        assert_eq!(loaded.state, expected);
        assert_eq!(
            store.database().block_at(OPENER).unwrap().unwrap(),
            retained
        );

        let rules = Rules(&net, &points[..1]);
        let through = FINALIZED - MARGIN;
        assert!(drain(&mut store, &rules, FINALIZED) >= through);
        assert_eq!(cursor(&store), through);
        let row = store.database().history_at(OPENER).unwrap().unwrap();
        assert!(row.sealed);
        assert_eq!(row.stored.block, retained.block);
        assert!(row.stored.transactions[0].bytes.len() < retained.transactions[0].bytes.len());
        assert!(store.database().block_at(through + 1).unwrap().is_some());
        drop(store);

        let mut store = open();
        assert!(restore::check_before_clear(store.database(), &old, pin, genesis).is_err());
        assert!(restore(&mut store, &old, pin, genesis).is_err());
        assert_eq!(cursor(&store), through);
        let loaded = restore(&mut store, &rules, pin, genesis).unwrap();
        assert_eq!(loaded.path, RestorePath::FromRecords);
        assert_eq!(loaded.state, expected);
        rebuild(&store, &rules, &dir);

        // A second independently finalized receipt lies exactly at the durable
        // point. Check it with the votes present before removing the voting suffix.
        let rules = Rules(&net, &points);
        restore::check_before_clear(store.database(), &rules, pin, genesis).unwrap();
        rollback::clear_state(store.database_mut()).unwrap();
        drop(store);
        let mut store = open();
        let replayed = restore(&mut store, &rules, pin, genesis).unwrap();
        assert_eq!(replayed.path, RestorePath::Replayed);
        assert_eq!(replayed.state, expected);
        assert_eq!(replayed.state.newest_undo(), expected.newest_undo());
        assert_eq!(cursor(&store), through);
        let mut cut = store.begin().unwrap();
        cut.delete_blocks_above(FINALIZED).unwrap();
        cut.delete_state().unwrap();
        cut.commit().unwrap();
        drop(store);
        let mut store = open();
        let lower = restore(&mut store, &rules, pin, genesis).unwrap().state;
        assert_eq!(Refresh::at(&lower).unwrap(), points[1]);
        let current = lower.finalized_height().unwrap();
        assert!(current < FINALIZED);
        assert_eq!(store.database().history_floor().unwrap(), FINALIZED);
        drain(&mut store, &rules, current);
        assert_eq!(cursor(&store), through);
        assert!(
            store
                .begin()
                .unwrap()
                .delete_blocks_above(FINALIZED - 1)
                .is_err()
        );
    }
}
