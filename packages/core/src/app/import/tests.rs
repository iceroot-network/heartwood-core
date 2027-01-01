use super::*;
use crate::{
    app::chain::history_page,
    commands::sealing::{refresh::integration::populate, tests::fixture},
};

#[test]
fn moving_cursor_cannot_skip_a_full_gap_or_shorten_the_margin() {
    let (dir, _) = fixture("history-claims");
    let point = |n: u32| (n, [n.to_le_bytes()[0]; 32]);
    let end = Endpoint {
        tip: point(MARGIN + 112),
        finalized: point(MARGIN + 100),
    };
    let mut page = Page {
        preset: [0; 32],
        cursor: point(3),
        tip: end.tip,
        finalized: end.finalized,
        blocks: vec![vec![]; 2],
    };
    let mut claims = Claims::new(dir.path()).unwrap();
    assert!(claims.page(&page, end, 1).unwrap());
    page.cursor = point(5);
    page.tip = point(end.tip.0 + 10);
    page.finalized = point(end.finalized.0 + 10);
    assert!(claims.page(&page, end, 3).unwrap());
    assert!(!claims.page(&page, end, 5).unwrap());
    assert_eq!(claims.through, 5);
    for wrong in [point(4), (5, [0; 32]), point(9), point(101)] {
        page.cursor = wrong;
        assert!(claims.page(&page, end, 7).is_err());
    }
    page.cursor = point(5);
    page.finalized = end.finalized;
    assert!(claims.page(&page, end, 7).is_err());
}

// Use a real serving snapshot and a real index. Switch the selection only
// after independent verification. The operator's endpoints remain fixed.
#[tokio::test]
async fn closed_pair_retries_signed_pages_and_preserves_the_old_selection() {
    let (dir, _) = fixture("cold-history");
    let root = dir.path();
    let files = crate::config::load_node_crypto("devnet", &root.join("node1/config")).unwrap();
    let data = root.join("node1/data");
    let expected = populate(&files, &data);
    let settings = Settings::in_data_dir(&data);
    let old = fs::read(&settings.path).unwrap();
    let bounds = data.join("signer-bound");
    fs::write(&bounds, b"highest").unwrap();
    let donor = Reader::open_sealing(&settings, 1).unwrap();
    let point = |at| (at, donor.block_id_at(at).unwrap().unwrap());
    let end = Endpoint {
        tip: point(donor.tip_height().unwrap().unwrap()),
        finalized: point(donor.history_floor().unwrap()),
    };
    let temp = root.join("node1/temp");
    let mut plan = Plan::new(&files, "node1", &temp, 1, end).unwrap();
    let chain = plan.rules.block_context(2).scope.chain;
    let fetch = |parent: Point, limit: u32, fault: &str| {
        assert_eq!(parent, point(parent.0));
        assert!((1..=heartwood_database::BLOCKS_PER_READ).contains(&limit));
        let mut page = history_page(
            &donor,
            parent.0 + 1,
            limit.min(39),
            end.tip,
            end.finalized.0,
        )
        .unwrap();
        page.preset = history::preset(&files.milestones, 1);
        if parent.0 > 1 && fault != "stable" {
            // The peer may keep advancing outside our fixed cut.
            page.tip = (end.tip.0 + parent.0, [81; 32]);
        }
        match fault {
            "tail" if parent.0 >= end.tip.0 - 3 => {
                return Err(String::from("truncated finalizing tail"));
            }
            "preset" => page.preset[0] ^= 1,
            "cursor" => page.cursor.1[0] ^= 1,
            "swap" => page.blocks.swap(0, 1),
            "body" => *page.blocks[0].last_mut().unwrap() ^= 1,
            "disconnect" if parent.0 > 1 => return Err(String::from("disconnected")),
            "fork" if parent.0 > 1 => page.finalized.1[0] ^= 1,
            "moved" if parent.0 > 40 => page.tip = end.tip,
            _ => {}
        }
        let mut bytes = page.encode(&chain).unwrap();
        if fault == "truncated" {
            bytes.pop();
        }
        Ok(bytes)
    };
    let unchanged = || {
        assert_eq!(fs::read(&settings.path).unwrap(), old);
        assert_eq!(fs::read(&bounds).unwrap(), b"highest");
    };
    for fault in [
        "preset",
        "cursor",
        "swap",
        "body",
        "disconnect",
        "fork",
        "moved",
        "truncated",
        "tail",
        "marker",
        "bad-index",
        "candidate",
        "genesis",
        "page",
        "primary",
        "index",
        "synced",
        "reopened",
    ] {
        let error = replace(
            &data,
            &plan,
            async |parent, limit| fetch(parent, limit, fault),
            |step| {
                if fault == "marker" && step == "reopened" {
                    fs::write(temp.join("clear-saved-states.lock"), b"clear")?;
                }
                if fault == "bad-index" && step == "synced" {
                    let max = fs::read_dir(data.join("history"))?
                        .map(|e| {
                            e.unwrap()
                                .file_name()
                                .to_str()
                                .unwrap()
                                .parse::<u64>()
                                .unwrap()
                        })
                        .max()
                        .unwrap();
                    fs::write(
                        index_path(&data.join("history").join(max.to_string())),
                        b"bad sqlite",
                    )?;
                }
                if fault == step {
                    Err(format!("stop {step}").into())
                } else {
                    Ok(())
                }
            },
        )
        .await
        .unwrap_err();
        if matches!(
            fault,
            "candidate" | "genesis" | "page" | "primary" | "index" | "synced" | "reopened"
        ) {
            assert_eq!(error.to_string(), format!("stop {fault}"));
        }
        if fault == "marker" {
            assert!(error.to_string().contains("pending recovery marker"));
            fs::remove_file(temp.join("clear-saved-states.lock")).unwrap();
        }
        if fault == "tail" {
            assert!(error.to_string().contains("truncated finalizing tail"));
        }
        assert_eq!(generation::selected(&data).unwrap(), data);
        unchanged();
    }
    replace(&data, &plan, async |p, l| fetch(p, l, ""), |_| Ok(()))
        .await
        .unwrap();
    let selected = generation::selected(&data).unwrap();
    assert_ne!(selected, data);
    unchanged();
    plan.reopen(
        &selected,
        &Verified {
            through: 0,
            digest: {
                let mut store =
                    ChainStore::open_sealing(&Settings::in_data_dir(&selected), 1).unwrap();
                let state = restore::restore(&mut store, &plan.rules, &plan.pin, &plan.genesis)
                    .unwrap()
                    .state;
                heartwood_state::digest::csd2(&state).unwrap().height_digest
            },
        },
        false,
    )
    .unwrap();
    let empty = root.join("empty");
    fs::create_dir(&empty).unwrap();
    replace(
        &empty,
        &plan,
        async |p, l| fetch(p, l, "stable"),
        |_| Ok(()),
    )
    .await
    .unwrap();
    let cold = generation::selected(&empty).unwrap();
    assert_ne!(cold, empty);
    assert!(!Settings::in_data_dir(&empty).path.exists());
    assert_eq!(
        Protection::read(&empty, &plan).unwrap().durable,
        Some(end.finalized)
    );
    // A second import that contradicts an accepted point cannot displace it.
    plan.rules.refresh = expected;
    plan.rules.refresh[0].context[0] ^= 1;
    assert!(
        replace(&data, &plan, async |p, l| fetch(p, l, ""), |_| Ok(()))
            .await
            .is_err()
    );
    assert_eq!(generation::selected(&data).unwrap(), selected);
    unchanged();
}

#[tokio::test]
async fn selected_history_accepts_the_next_ordinary_block() {
    use crate::commands::sealing::refresh::integration::signed;
    use heartwood_blockchain::{
        BlockProcess, BlockProcessor, IncomingBlock, ProcessContext, sealing::Maintenance,
    };

    let height = 160;
    let (dir, _) = fixture("live-after-import");
    let root = dir.path();
    let files = crate::config::load_node_crypto("devnet", &root.join("node1/config")).unwrap();
    let data = root.join("node1/data");
    let temp = root.join("node1/temp");
    let source = root.join("donor");
    let (_, expected, prior) = signed(&files, &source, height + 1);
    let mut store = ChainStore::open_sealing(&Settings::in_data_dir(&source), 1).unwrap();
    let id = |at| (at, store.database().block_id_at(at).unwrap().unwrap());
    let end = Endpoint {
        tip: id(height),
        finalized: id(prior),
    };
    let tip = id(height + 1);
    let plan = Plan::new(&files, "node1", &temp, 1, end).unwrap();
    let finalized = store.database().history_floor().unwrap();
    let mut writer = Maintenance::new(&plan.rules, &plan.pin, &plan.genesis).unwrap();
    let through = prior.saturating_sub(MARGIN);
    let mut turns = 0;
    while store.database().seal_cursor().unwrap() != Some(through) {
        assert!(
            writer
                .turn(store.database_mut(), &plan.rules, finalized)
                .unwrap()
        );
        turns += 1;
        assert!(turns < height * 10);
    }
    let donor = store.database();
    let chain = plan.rules.block_context(2).scope.chain;
    let mut pages = 0;
    replace(
        &data,
        &plan,
        async |parent, limit| {
            let mut page = history_page(donor, parent.0 + 1, limit, tip, finalized).unwrap();
            page.preset = history::preset(&files.milestones, 1);
            pages += 1;
            Ok(page.encode(&chain).unwrap())
        },
        |_| Ok(()),
    )
    .await
    .unwrap();
    let stores = generation::selected(&data).unwrap();
    let mut live = ChainStore::open_sealing(&Settings::in_data_dir(&stores), 1).unwrap();
    assert_eq!(live.database().seal_cursor().unwrap(), Some(through));
    let mut loaded = restore::restore(&mut live, &plan.rules, &plan.pin, &plan.genesis).unwrap();
    assert_eq!(loaded.path, RestorePath::FromRecords);
    let lookup = |h| {
        live.database()
            .producer_at(h)
            .map(|r| r.map(Into::into))
            .map_err(|e| e.to_string())
    };
    let context = ProcessContext::new(&plan.rules, tip.0, u32::MAX).with_chain(&lookup);
    let next = donor.block_at(tip.0).unwrap().unwrap();
    let bytes = crate::app::chain::block_bytes(&next).unwrap();
    let applied = BlockProcessor
        .process(&mut loaded.state, &context, &IncomingBlock { bytes })
        .unwrap();
    assert_eq!(loaded.state, expected);
    assert_eq!(loaded.state.newest_undo(), expected.newest_undo());
    let mut chunk = live.begin().unwrap();
    chunk
        .write_applied(&applied.block, &loaded.state, &applied.applied)
        .unwrap();
    chunk.commit().unwrap();
    assert_eq!(live.database().block_at(tip.0).unwrap().unwrap(), next);
    assert_eq!(pages, 1);
}
