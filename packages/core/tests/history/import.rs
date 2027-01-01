//! Cold primary, its persistence boundaries and the first normal block.
use super::Scratch;
use crate::{
    chain,
    common::{LATE, Net},
};
use heartwood_blockchain::{
    BlockProcess, BlockProcessor, ChainStore, IncomingBlock, ProcessContext, RestorePath, restore,
    sealing::{Import, Refresh, header},
};
use heartwood_crypto::blocks::{encode_body, encode_header};
use heartwood_database::{ChainRead, Database, Reader, Settings};
use rusqlite::Connection;

fn scratch(label: &str) -> Scratch {
    let dir = Scratch(std::env::temp_dir().join(format!("import-{label}-{}", std::process::id())));
    std::fs::create_dir(&dir.0).unwrap();
    dir
}

fn fresh(net: &Net, settings: &Settings) -> Import {
    Import::new(settings, net, &net.pinned, &net.genesis.bytes, 1, 1).unwrap()
}

fn committed(settings: &Settings) -> (u32, u32, u32) {
    Connection::open(&settings.path).unwrap().query_row(
        "SELECT MAX(height), (SELECT height FROM chain_state), (SELECT COUNT(*) FROM seal_line) FROM blocks",
        [], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
    ).unwrap()
}

#[test]
fn partial_page_or_evidence_never_opens_and_retry_starts_clean() {
    let dir = scratch("fences");
    let net = chain::network();
    let mut source = chain::Chain::new(&net);
    let rows: Vec<_> = (2..=6).map(|_| source.next()).collect();
    assert_eq!(source.state.finalized_height(), Some(1));
    let anchor = (1, net.pinned.genesis_hash);
    let tip = (6, *source.state.tip().id.as_bytes());
    for fence in [
        "genesis",
        "page",
        "after_page",
        "proof",
        "checkpoint",
        "retry",
    ] {
        let settings = Settings::in_data_dir(&dir.0.join(fence));
        let mut import = fresh(&net, &settings);
        assert_eq!(import.point(), anchor);
        assert_eq!(import.id(0).unwrap(), net.pinned.ceremony_id);
        assert!(import.id(2).is_err());
        assert!(Import::new(&settings, &net, &net.pinned, &net.genesis.bytes, 1, 1).is_err());
        if fence == "genesis" {
            drop(import);
            assert_eq!(committed(&settings), (1, 1, 0));
        } else if fence == "page" {
            import.page(&net, &rows[..1], false).unwrap();
            let point = import.point();
            Connection::open(&settings.path)
                .unwrap()
                .execute_batch(
                    "CREATE TRIGGER stop AFTER INSERT ON undo WHEN NEW.height=5
                 BEGIN SELECT RAISE(ABORT,'power loss'); END;",
                )
                .unwrap();
            let error = import.page(&net, &rows[1..], false).unwrap_err();
            assert!(error.contains("power loss"), "{error}");
            assert_eq!(import.point(), point);
            assert!(import.id(3).is_err());
            assert!(import.page(&net, &rows[1..2], false).is_err());
            assert!(import.finish(point, anchor, 0).is_err());
            assert_eq!(committed(&settings), (2, 2, 0));
        } else {
            import.page(&net, &rows, false).unwrap();
            assert_eq!(import.point(), tip);
            assert_eq!(committed(&settings), (6, 6, 0));
            match fence {
                "after_page" => drop(import),
                "proof" => {
                    Connection::open(&settings.path)
                        .unwrap()
                        .execute_batch(
                            "CREATE TRIGGER stop AFTER INSERT ON seal_line
                         BEGIN SELECT RAISE(ABORT,'power loss'); END;",
                        )
                        .unwrap();
                    let error = import.finish(tip, anchor, 0).unwrap_err();
                    assert!(error.contains("power loss"), "{error}");
                    assert_eq!(committed(&settings), (6, 6, 0));
                }
                _ => {
                    if fence == "checkpoint" {
                        // Pin the pre-evidence snapshot through the final TRUNCATE.
                        let reader = Connection::open(&settings.path).unwrap();
                        reader
                            .execute_batch("BEGIN; SELECT * FROM seal_line;")
                            .unwrap();
                        let error = import.finish(tip, anchor, 0).unwrap_err();
                        assert!(error.contains("checkpoint"), "{error}");
                        drop(reader);
                    } else {
                        let digest = import.finish(tip, anchor, 0).unwrap();
                        assert_eq!(digest, Refresh::at(&source.state).unwrap().context);
                    }
                    assert_eq!(committed(&settings), (6, 6, 1));
                    let reader = Reader::open_sealing(&settings, 1).unwrap();
                    assert_eq!(reader.history_floor().unwrap(), 1);
                    continue;
                }
            }
        }
        assert!(Reader::open_sealing(&settings, 1).is_err());
        assert!(ChainStore::open_sealing(&settings, 1).is_err());
    }
}

#[test]
fn malformed_pages_and_unproved_claims_are_terminal() {
    let dir = scratch("claims");
    let net = chain::network();
    let mut source = chain::Chain::new(&net);
    let rows: Vec<_> = (2..=6).map(|_| source.next()).collect();
    let anchor = (1, net.pinned.genesis_hash);
    let tip = (6, *source.state.tip().id.as_bytes());
    let mut counter = 0;
    let mut start = || {
        counter += 1;
        fresh(
            &net,
            &Settings::in_data_dir(&dir.0.join(format!("try-{counter}"))),
        )
    };
    let mut corrupt = rows.clone();
    corrupt[1].pop().unwrap();
    for page in [
        vec![],
        vec![vec![]; 401],
        vec![vec![0; 20 * 1024 * 1024 + 1]],
        vec![rows[1].clone()],
        vec![rows[0].clone(), rows[0].clone()],
        corrupt,
    ] {
        let mut import = start();
        assert!(import.page(&net, &page, false).is_err());
        assert_eq!(import.point(), anchor);
        assert!(import.page(&net, &rows, false).is_err());
    }
    let projected: Vec<_> = rows
        .iter()
        .map(|r| crate::codec::simulate(&crate::decode(r), &net.tx_rules))
        .collect();
    let mut reverse = start();
    reverse.page(&net, &rows[..1], false).unwrap();
    assert!(reverse.page(&net, &projected[1..], true).is_err());
    for (frame, sealed) in [(&projected[..1], false), (&rows[..1], true)] {
        assert!(start().page(&net, frame, sealed).is_err());
    }
    let settings = Settings::in_data_dir(&dir.0.join("provisional"));
    let mut early = fresh(&net, &settings);
    early.page(&net, &projected[..1], true).unwrap();
    early.page(&net, &rows[1..], false).unwrap();
    // Height two retains a signed registration and a projected transfer.
    // Inspect raw disk rows while readers are still fenced out.
    assert!(Reader::open_sealing(&settings, 1).is_err());
    let raw = Connection::open(&settings.path).unwrap();
    let full = crate::decode(&rows[0]);
    let mixed = crate::decode(&projected[0]);
    assert_eq!(full.transactions[1], mixed.transactions[1]);
    assert!(full.transactions[0].len() > mixed.transactions[0].len());
    for (i, row) in mixed.transactions.iter().enumerate() {
        let bytes: Vec<u8> = raw
            .query_row(
                "SELECT t.bytes FROM transactions t JOIN blocks b ON b.height=t.block_height
             WHERE b.height=2 AND t.sequence=?1 AND b.storage_tag=2
             AND NOT EXISTS(SELECT 1 FROM block_witnesses WHERE height=2)",
                [i64::try_from(i).unwrap()],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(&bytes[..], *row);
    }
    drop(raw);
    assert!(early.finish(tip, anchor, 2).is_err());
    let moved = Settings::in_data_dir(&dir.0.join("moved"));
    let mut import = Import::new(&moved, &net, &net.pinned, &net.genesis.bytes, 1, 2).unwrap();
    import.page(&net, &rows, false).unwrap();
    assert!(import.finish(tip, anchor, 0).is_err());
    for (end, finalized, cursor) in [
        ((6, [0; 32]), anchor, 0),
        (tip, (1, [0; 32]), 0),
        (tip, tip, 0),
        (tip, anchor, 1),
        (tip, anchor, 2),
    ] {
        let mut import = start();
        import.page(&net, &rows, false).unwrap();
        assert!(import.finish(end, finalized, cursor).is_err());
    }
}

pub(super) fn copy_and_continue(
    dir: &Scratch,
    net: &Net,
    donor: &Database,
    source: &mut chain::Chain<'_>,
    through: u32,
) {
    let settings = Settings::in_data_dir(&dir.0.join("imported"));
    let tip = source.state.height();
    let f = source.state.finalized_height().unwrap();
    let mut import = Import::new(&settings, net, &net.pinned, &net.genesis.bytes, 1, f).unwrap();
    let point = |h| (h, donor.block_id_at(h).unwrap().unwrap());
    let mut page = Vec::new();
    for h in 2..=tip {
        let row = donor.history_at(h).unwrap().unwrap();
        assert_eq!(row.sealed, h <= through);
        let block = row.stored;
        let mut bytes = encode_header(&header(&block).unwrap()).unwrap();
        bytes.extend(&block.block.witness);
        let body: Vec<_> = block.transactions.iter().map(|t| &t.bytes).collect();
        bytes.extend(encode_body(&body).unwrap());
        page.push(bytes);
        if page.len() == 16 || h == through || h == tip {
            import.page(net, &page, row.sealed).unwrap();
            assert_eq!(import.point(), point(h));
            assert_eq!(import.id(h).unwrap(), point(h).1);
            page.clear();
        }
    }
    let digest = import.finish(point(tip), point(f), through).unwrap();
    assert_eq!(digest, Refresh::at(&source.state).unwrap().context);
    let reader = Reader::open_sealing(&settings, 1).unwrap();
    assert_eq!(reader.history_floor().unwrap(), f);
    drop(reader);
    let mut store = ChainStore::open_sealing(&settings, 1).unwrap();
    let mut loaded = restore(&mut store, net, &net.pinned, &net.genesis.bytes).unwrap();
    assert_eq!(loaded.path, RestorePath::FromRecords);
    assert_eq!(loaded.state, source.state);
    assert_eq!(loaded.state.newest_undo(), source.state.newest_undo());
    assert_eq!(super::cursor(&store), through);
    let covered = store.database().history_coverage().unwrap();
    if through == 0 {
        assert_eq!(covered, 0);
    } else {
        assert!((through..=f).contains(&covered));
    }
    for h in [1, 2, 48, through.max(1), through + 1, f, tip] {
        assert_eq!(
            store.database().history_at(h).unwrap(),
            donor.history_at(h).unwrap()
        );
        assert_eq!(store.database().block_at(h).is_err(), h > 1 && h <= through);
    }
    crate::index_check::check(net, store.database(), tip, through);
    let (bytes, expected) = source.stress_record(false);
    let lookup = |h| {
        store
            .database()
            .producer_at(h)
            .map(|p| p.map(Into::into))
            .map_err(|e| e.to_string())
    };
    let ctx = ProcessContext::new(net, tip + 1, LATE).with_chain(&lookup);
    let next = BlockProcessor
        .process(&mut loaded.state, &ctx, &IncomingBlock { bytes })
        .unwrap();
    assert_eq!(next, expected);
    assert_eq!(loaded.state, source.state);
    let mut chunk = store.begin().unwrap();
    chunk
        .write_applied(&next.block, &loaded.state, &next.applied)
        .unwrap();
    chunk.commit().unwrap();
    assert_eq!(
        store.database().block_at(tip + 1).unwrap(),
        Some(expected.block)
    );
}
