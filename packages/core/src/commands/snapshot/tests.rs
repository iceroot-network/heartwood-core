use super::*;
use crate::{
    app::{generation, indexer::index_path, testing},
    commands::sealing::{refresh::integration::signed_into, tests::fixture},
};
use heartwood_blockchain::{NoObserver, finality_anchor as anchor};
use heartwood_crypto::blocks::BlockId;
use heartwood_indexer::Index;
use std::fs;

#[test]
fn rollback_checks_the_legacy_store_before_deleting() {
    exercise("rollback-fixed", false);
}

#[test]
fn rollback_checks_both_roots_and_only_changes_the_selected_primary() {
    exercise("rollback-selected", true);
}

fn exercise(name: &str, selected: bool) {
    let (dir, _) = fixture(name);
    let node = dir.path().join("node1");
    let files = crate::config::load_node_crypto("devnet", &node.join("config")).unwrap();
    let chain = (files.network.chain_id, files.network.genesis_hash);
    let data = node.join("data");
    let fixed = Settings::in_data_dir(&data);
    let original = || {
        [
            fs::read(&fixed.path).unwrap(),
            fs::read(index_path(&data)).unwrap(),
        ]
    };
    let old = selected.then(|| {
        drop(ChainStore::open(&fixed).unwrap());
        drop(Index::open(&index_path(&data)).unwrap());
        original()
    });
    let candidate = selected.then(|| generation::Candidate::new(&data).unwrap());
    let root = candidate
        .as_ref()
        .map_or(data.as_path(), generation::Candidate::path);
    let settings = Settings::in_data_dir(root);
    let mut store = if selected {
        let store = ChainStore::open_sealing(&settings, 1).unwrap();
        drop(Index::open_sealing(&index_path(root), store.database()).unwrap());
        store
    } else {
        ChainStore::open(&settings).unwrap()
    };
    signed_into(&files, &mut store, 160, &mut NoObserver);
    let id = |at| BlockId::from_bytes(store.database().block_id_at(at).unwrap().unwrap());
    let landing = id(106);
    let high = anchor::AnchorRecord {
        chain_id: chain.0,
        genesis_hash: chain.1.unwrap(),
        height: 160,
        block_id: id(160),
    };
    drop(store);
    if let Some(candidate) = candidate {
        candidate.select().unwrap();
    }
    let stores = generation::selected(&data).unwrap();
    assert_eq!(Settings::in_data_dir(&stores).path, settings.path);
    assert_eq!(stores != data, selected);
    let index_bytes = || selected.then(|| fs::read(index_path(&stores)).unwrap());
    let index_before = index_bytes();
    let open = || {
        if selected {
            Reader::open_sealing(&settings, 1).unwrap()
        } else {
            Reader::for_recovery(&settings).unwrap()
        }
    };
    let run = |profile: &CryptoFiles| {
        let mut lines = Vec::new();
        let mut log = |_, line| lines.push(line);
        let request = (Some(120), None);
        let made = if selected {
            roll_back_at(
                (&data, &stores),
                chain,
                &profile.milestones,
                (
                    request,
                    BlockchainOptions::default()
                        .database_rollback
                        .max_block_rewind,
                ),
                Some((1, profile, "node1")),
                &mut log,
                None,
            )
        } else {
            roll_back_in(&data, chain, &profile.milestones, request, &mut log)
        };
        made.map(|done| (done, lines.join("\n")))
    };

    // Competing refusals pin the order. A changed first entry wins over
    // marker debt, and every marker wins over the too-high stable anchor.
    let file = anchor::path_in(&data);
    anchor::write(&file, &high).unwrap();
    let before = fs::read(&settings.path).unwrap();
    let mut changed = files.clone();
    changed.milestones = testing::devnet().0;
    let refused = |profile, reason: &str| {
        let (made, lines) = run(profile).unwrap();
        assert!(!made && lines.contains(reason), "{lines}");
        assert_eq!(open().tip_height().unwrap(), Some(160));
        assert_eq!(fs::read(&settings.path).unwrap(), before);
        assert_eq!(fs::read_to_string(&file).unwrap(), high.text());
    };
    for root in std::iter::once(&data).chain(selected.then_some(&stores)) {
        for marker in anchor::markers_in(root) {
            fs::write(&marker, b"160\n").unwrap();
            refused(&changed, "milestone entry at height 1 differs");
            refused(&files, marker.to_str().unwrap());
            assert_eq!(fs::read(&marker).unwrap(), b"160\n");
            fs::remove_file(marker).unwrap();
        }
    }
    refused(&files, "below the finality anchor at height 160");
    if selected {
        // A low enough anchor must still agree with the selected chain.
        anchor::write(&file, &anchor::AnchorRecord { height: 1, ..high }).unwrap();
        assert!(
            run(&files)
                .unwrap_err()
                .contains("conflicts with the external anchor")
        );
        assert_eq!(open().tip_height().unwrap(), Some(160));
    }
    let genesis = anchor::AnchorRecord {
        height: 1,
        block_id: BlockId::from_bytes(high.genesis_hash),
        ..high
    };
    anchor::write(&file, &genesis).unwrap();

    // Slot 119 is in round three. Slot 105 ends round two.
    let (made, lines) = run(&files).unwrap();
    assert!(made, "{lines}");
    assert_eq!(fs::read_to_string(&file).unwrap(), genesis.text());
    assert_eq!(open().tip_height().unwrap(), Some(106));
    assert_eq!(open().block_id_at(106).unwrap(), Some(*landing.as_bytes()));
    assert_eq!(generation::selected(&data).unwrap(), stores);
    assert_eq!(index_bytes(), index_before);
    if let Some(old) = old {
        assert_eq!(original(), old);
    }
}
