//! The production writer and verifier on a synthetic chain. Use the real
//! finalized margin even on a short run, where no deletion can be due.
use super::{Scratch, chain, common};
use heartwood_blockchain::finality_proof::{Built, ProofBuilder, proof_params};
use heartwood_blockchain::sealing::{MARGIN, Maintenance, replay_history};
use heartwood_blockchain::{ChainStore, RestorePath, restore, rollback};
use heartwood_database::{ChainRead, Reader, Settings};
use heartwood_state::digest::csd2;

use std::fs;

#[path = "import.rs"]
mod import;

fn old_proof(read: &dyn ChainRead, net: &common::Net, f: u32) -> Vec<u8> {
    let builder = ProofBuilder {
        read,
        milestones: &net.milestones,
        chain: (common::CHAIN_ID, net.pinned.genesis_hash),
        params: proof_params(&net.milestones).unwrap(),
        finalized: f,
        pending: None,
        work: 500_000,
    };
    let id = read.block_id_at(48).unwrap().unwrap();
    let result = builder
        .build((1, net.pinned.genesis_hash), (48, id), false)
        .unwrap();
    let Built::Proof {
        target,
        bytes,
        complete: true,
        ..
    } = result
    else {
        panic!("missing old proof")
    };
    assert_eq!(target, (48, id));
    bytes
}

fn cursor(store: &ChainStore) -> u32 {
    store.database().seal_cursor().unwrap().unwrap()
}

fn drain(
    maintenance: &mut Maintenance,
    store: &mut ChainStore,
    net: &common::Net,
    f: u32,
    tip: u32,
) {
    let target = f.saturating_sub(MARGIN);
    for _ in 0..=tip.saturating_mul(4).saturating_add(1_000) {
        let before = cursor(store);
        let more = maintenance
            .turn(store.database_mut(), net, f)
            .unwrap_or_else(|e| panic!("maintenance at tip {tip}, F={f}, cursor={before}: {e}"));
        let after = cursor(store);
        assert!((before..=before + 1).contains(&after) && after <= target);
        if !more {
            return;
        }
    }
    panic!("idle work did not yield at {tip}");
}

#[test]
fn matched_primary() {
    exercise(112);
}

#[cfg(feature = "history-soak")]
#[test]
fn full_margin() {
    exercise(33_000);
}

fn exercise(end: u32) {
    let dir =
        Scratch(std::env::temp_dir().join(format!("primary-runtime-{end}-{}", std::process::id())));
    fs::create_dir(&dir.0).unwrap();
    let net = chain::network();
    let pin = &net.pinned;
    let genesis = &net.genesis.bytes;
    let first = net.milestones.entries()[0].height;
    let mut source = chain::Chain::new(&net);
    let base = Settings {
        path: dir.0.join("reference.db"),
    };
    fs::create_dir(dir.0.join("database")).unwrap();
    let history = Settings {
        path: dir.0.join("database/blockchain.db"),
    };
    let mut off = ChainStore::open(&base).unwrap();
    let mut on = ChainStore::open_sealing(&history, first).unwrap();
    for store in [&mut off, &mut on] {
        let restored = restore(store, &net, pin, genesis).unwrap();
        assert_eq!(restored.path, RestorePath::FirstStart);
        assert!(restored.state == source.state);
    }
    assert!(Reader::open(&history).is_err());
    assert!(Reader::open_sealing(&base, first).is_err());
    assert_eq!(off.database().seal_cursor().unwrap(), None);
    assert_eq!(cursor(&on), 0);
    let mut reader = Reader::open_sealing(&history, first).unwrap();
    let mut other = Reader::open(&base).unwrap();
    let mut maintenance = Maintenance::new(&net, pin, genesis).unwrap();
    let mut digests = vec![csd2(&source.state).unwrap().height_digest];
    let mut max_lag = 0;
    let mut proofs = 0;
    let mut prior = 1;
    for height in 2..=end {
        let burst = height <= 384 || height > end.saturating_sub(384);
        let (bytes, processed) = source.stress_record(burst);
        let f = source.state.finalized_height().unwrap();
        assert!(f >= prior);
        prior = f;
        let signed = crate::decode(&bytes);
        assert_eq!(signed.header.height, height);
        digests.push(csd2(&source.state).unwrap().height_digest);
        for (store, connection) in [(&mut off, &mut other), (&mut on, &mut reader)] {
            let snapshot = burst.then(|| connection.snapshot().unwrap());
            let mut chunk = store.begin().unwrap();
            chunk
                .write_applied(&processed.block, &source.state, &processed.applied)
                .unwrap();
            chunk.commit().unwrap();
            assert!(store.database().block_at(height).unwrap().as_ref() == Some(&processed.block));
            if let Some(view) = snapshot {
                assert_eq!(view.tip_height().unwrap(), Some(height - 1));
                assert_eq!(view.block_at(height).unwrap(), None);
            }
        }
        // Skip a span to simulate no slack. Allow separate new idle turns
        // afterwards, never a wider storage transaction.
        if !(MARGIN..MARGIN + 160).contains(&height) {
            drain(&mut maintenance, &mut on, &net, f, height);
        }
        let lag = f.saturating_sub(MARGIN).checked_sub(cursor(&on)).unwrap();
        max_lag = max_lag.max(lag);
        if cursor(&on) >= 48 && height.is_multiple_of(24) {
            let view = reader.snapshot().unwrap();
            let a = old_proof(off.database(), &net, f);
            let b = old_proof(&view, &net, f);
            assert!(a == b);
            proofs += 1;
        }
    }
    let through = prior.saturating_sub(MARGIN);
    assert_eq!(cursor(&on), through);
    if end > MARGIN {
        assert!(through >= 384 && max_lag > 0 && proofs > 0);
        assert!(on.database().block_at(48).is_err());
        let old = on.database().history_at(48).unwrap().unwrap();
        assert!(old.sealed);
        let full = off.database().block_at(48).unwrap().unwrap();
        assert_eq!(old.stored.block, full.block);
        assert_eq!(old.stored.transactions.len(), 150);
        for (row, original) in old.stored.transactions.iter().zip(full.transactions) {
            assert_eq!(row.id, original.id);
            assert!(row.bytes.len() < original.bytes.len());
        }
        let mut chunk = on.begin().unwrap();
        assert!(chunk.delete_blocks_above(through).is_err());
    }
    let expected = &source.state;
    drop((reader, other, maintenance, on, off));
    let mut off = ChainStore::open(&base).unwrap();
    assert!(restore(&mut off, &net, pin, genesis).unwrap().state == *expected);
    let mut on = ChainStore::open_sealing(&history, first).unwrap();
    let loaded = restore(&mut on, &net, pin, genesis).unwrap();
    assert!(loaded.state == *expected);
    assert_eq!(cursor(&on), through);
    let mut seen = 0;
    replay_history(on.database(), &net, pin, genesis, |state, record, _, _| {
        seen += 1;
        assert_eq!(state.height(), seen);
        assert_eq!(record.sealed, seen > 1 && seen <= through);
        assert_eq!(
            csd2(state).unwrap().height_digest,
            digests[usize::try_from(seen - 1).unwrap()]
        );
        Ok(())
    })
    .unwrap();
    assert_eq!(seen, end);
    crate::index_check::check(&net, on.database(), end, through);
    rollback::clear_state(on.database_mut()).unwrap();
    drop(on);
    let mut on = ChainStore::open_sealing(&history, first).unwrap();
    let replayed = restore(&mut on, &net, pin, genesis).unwrap();
    assert_eq!(replayed.path, RestorePath::Replayed);
    assert_eq!(cursor(&on), through);
    assert!(replayed.state == *expected);
    assert_eq!(replayed.state.tally(), expected.tally());
    assert!(replayed.state.newest_undo() == expected.newest_undo());
    import::copy_and_continue(&dir, &net, on.database(), &mut source, through);
    if through > 1 {
        // Remove the voting suffix without removing the block those votes finalized.
        let mut cut = on.begin().unwrap();
        cut.delete_blocks_above(prior).unwrap();
        cut.delete_state().unwrap();
        cut.commit().unwrap();
        drop(on);
        let mut reopened = ChainStore::open_sealing(&history, first).unwrap();
        let restored = restore(&mut reopened, &net, pin, genesis).unwrap();
        assert_eq!(restored.state.height(), prior);
        let lower = restored.state.finalized_height().unwrap();
        assert!(lower < prior);
        assert_eq!(reopened.database().history_floor().unwrap(), prior);
        assert_eq!(cursor(&reopened), through);
        assert_eq!(
            csd2(&restored.state).unwrap().height_digest,
            digests[usize::try_from(prior - 1).unwrap()]
        );
        assert!(
            reopened
                .begin()
                .unwrap()
                .delete_blocks_above(prior - 1)
                .is_err()
        );
    }
}
