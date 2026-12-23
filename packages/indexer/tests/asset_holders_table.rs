//! The table of current holders (`indexer.md` section 2.20): it is kept in the commit of each
//! block and each revert, it equals what a scan of the balances gives for every asset after every
//! step, the route reads it at the indexed tip and scans for any other block, and a file that has
//! no table, or a table for another tip, is read by scanning and has the table rebuilt when the
//! writer opens it again.

mod support;

use heartwood_crypto::assets::native_asset_id;
use heartwood_indexer::Index;
use heartwood_indexer::schema::{HOLDERS_TIP_KEY, SCHEMA_VERSION};
use heartwood_primitives::{Address, Amount, AssetId, Hrp};
use serde_json::json;
use support::*;

const PRODUCER: [u8; 32] = [0xee; 32];

/// The holders of `asset` at `height`, by a scan of the balances: the newest row of each account
/// at or below the height, above zero, by balance (descending) and then address.
const SCAN: &str = "SELECT b.address, b.balance FROM balances b
    WHERE b.asset = ?1 AND b.height <= ?2
      AND b.balance != X'00000000000000000000000000000000'
      AND b.height = (SELECT MAX(c.height) FROM balances c
                      WHERE c.address = b.address AND c.asset = b.asset AND c.height <= ?2)
    ORDER BY b.balance DESC, b.address";

/// The page of the table, as the route reads it at the indexed tip.
const TABLE: &str = "SELECT address, balance FROM asset_holders WHERE asset = ?1
    ORDER BY balance DESC, address LIMIT ?2 OFFSET ?3";

type Rows = Vec<(Vec<u8>, Vec<u8>)>;

struct Chain {
    fixture: Fixture,
    creator: Actor,
    alice: Actor,
    bob: Actor,
    carol: Actor,
    gold: [u8; 32],
    silver: [u8; 32],
}

fn raw(chain: &Chain) -> rusqlite::Connection {
    rusqlite::Connection::open(&chain.fixture.path).expect("the file")
}

fn tip_height(connection: &rusqlite::Connection) -> i64 {
    connection
        .query_row("SELECT COALESCE(MAX(height), 0) FROM blocks", [], |row| {
            row.get(0)
        })
        .unwrap()
}

fn scan(connection: &rusqlite::Connection, asset: &[u8; 32], height: i64) -> Rows {
    let mut statement = connection.prepare(SCAN).unwrap();
    statement
        .query_map(rusqlite::params![asset.as_slice(), height], |row| {
            Ok((row.get(0)?, row.get(1)?))
        })
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap()
}

fn table(connection: &rusqlite::Connection, asset: &[u8; 32]) -> Rows {
    let mut statement = connection.prepare(TABLE).unwrap();
    statement
        .query_map(rusqlite::params![asset.as_slice(), i64::MAX, 0], |row| {
            Ok((row.get(0)?, row.get(1)?))
        })
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap()
}

fn marker(connection: &rusqlite::Connection) -> Option<Vec<u8>> {
    connection
        .query_row(
            "SELECT value FROM meta WHERE key = ?1",
            [HOLDERS_TIP_KEY],
            |row| row.get(0),
        )
        .ok()
}

/// ROOT, GLD and SLV: the three assets of the chain.
fn assets(chain: &Chain) -> [[u8; 32]; 3] {
    [[0; 32], chain.gold, chain.silver]
}

fn units(bytes: &[u8]) -> String {
    u128::from_be_bytes(bytes.try_into().unwrap()).to_string()
}

/// Every page of `/asset/holders` for `asset` (two rows each), as the route answers them, with
/// the total each page names; `None` where the asset is not known.
fn api_pages(
    chain: &Chain,
    asset: &[u8; 32],
    block: Option<u32>,
) -> Option<(u64, Vec<(String, String)>)> {
    let mut all = Vec::new();
    let mut offset = 0_u64;
    let total = loop {
        let mut request = json!({ "asset_id": hex(asset), "limit": 2, "offset": offset });
        if let Some(index) = block {
            request["block_identifier"] = json!({ "index": index });
        }
        let reply = chain.fixture.ask("/asset/holders", request);
        if reply.status == 404 {
            return None;
        }
        assert_eq!(reply.status, 200, "{}", reply.body);
        let total = reply.body["total_count"].as_u64().unwrap();
        for each in reply.body["holders"].as_array().unwrap() {
            all.push((
                each["address"].as_str().unwrap().to_owned(),
                each["balance"].as_str().unwrap().to_owned(),
            ));
        }
        match reply.body["next_offset"].as_u64() {
            Some(next) => offset = next,
            None => break total,
        }
    };
    Some((total, all))
}

fn as_api(rows: &Rows) -> Vec<(String, String)> {
    rows.iter()
        .map(|(address, balance)| {
            let address: [u8; 32] = address.as_slice().try_into().unwrap();
            (
                Address::from_bytes(address).to_text(Hrp::Tice),
                units(balance),
            )
        })
        .collect()
}

/// The table, a scan, and the route (at the tip, and at the tip named by its height, and at
/// every earlier block) agree for every asset; the marker names the tip.
fn agree(chain: &Chain) {
    let connection = raw(chain);
    let height = tip_height(&connection);
    let tip_id: Vec<u8> = connection
        .query_row("SELECT id FROM blocks WHERE height = ?1", [height], |row| {
            row.get(0)
        })
        .unwrap();
    let mut expected = u32::try_from(height).unwrap().to_be_bytes().to_vec();
    expected.extend_from_slice(&tip_id);
    assert_eq!(
        marker(&connection),
        Some(expected),
        "the marker names the tip"
    );
    let mut pairs = 0;
    for asset in assets(chain) {
        let scanned = scan(&connection, &asset, height);
        assert_eq!(
            table(&connection, &asset),
            scanned,
            "table and scan at {height}"
        );
        pairs += scanned.len();
        match api_pages(chain, &asset, None) {
            Some((total, pages)) => {
                assert_eq!(total, scanned.len() as u64);
                assert_eq!(pages, as_api(&scanned), "the route at the tip");
                let named = api_pages(chain, &asset, Some(u32::try_from(height).unwrap()));
                assert_eq!(
                    named,
                    Some((total, pages)),
                    "the route at the tip by height"
                );
            }
            None => assert!(scanned.is_empty()),
        }
        // Every earlier block is read by scanning the balances.
        for earlier in 1..height {
            let scanned = scan(&connection, &asset, earlier);
            if let Some((total, pages)) =
                api_pages(chain, &asset, Some(u32::try_from(earlier).unwrap()))
            {
                assert_eq!(total, scanned.len() as u64, "total at {earlier}");
                assert_eq!(pages, as_api(&scanned), "the route at {earlier}");
            }
        }
    }
    let held: i64 = connection
        .query_row("SELECT COUNT(*) FROM asset_holders", [], |row| row.get(0))
        .unwrap();
    assert_eq!(held as usize, pairs, "the table has one row per holder");
    assert_eq!(
        chain.fixture.index.count("asset_holders").unwrap() as usize,
        pairs
    );
}

fn transfer(
    chain: &mut Chain,
    height: u32,
    from: &str,
    nonce: u64,
    asset: [u8; 32],
    to: &[(&str, u128)],
) {
    let who = |name: &str| match name {
        "creator" => &chain.creator,
        "alice" => &chain.alice,
        "bob" => &chain.bob,
        _ => &chain.carol,
    };
    let lines: Vec<(Address, Amount)> = to
        .iter()
        .map(|(name, amount)| (who(name).address, Amount::new(*amount)))
        .collect();
    let sent = sign_assets(who(from), nonce, 0, |b| {
        b.transfer_asset(AssetId::from_bytes(asset), &lines)
            .unwrap()
    });
    chain
        .fixture
        .push_assets(&BlockSpec::new(height, PRODUCER, vec![sent]));
}

/// Blocks 1 to 3 (ROOT to three accounts, GLD, SLV) and the actors.
fn chain(name: &str) -> Chain {
    let mut fixture = Fixture::seedbed(name);
    let (creator, alice, bob, carol) = (actor(), actor(), actor(), actor());
    let issuance = genesis_transaction(&[(&creator, 1_000_000), (&alice, 1_000), (&bob, 1_000)]);
    fixture.push(&BlockSpec::new(1, PRODUCER, vec![issuance]));
    let gold_created = sign_assets(&creator, 1, 10, |b| {
        b.asset_create(
            "Gold",
            "GLD",
            6,
            1_000,
            None,
            &[(alice.address, 300), (bob.address, 200)],
        )
        .unwrap()
    });
    fixture.push_assets(&BlockSpec::new(2, PRODUCER, vec![gold_created]));
    let silver_created = sign_assets(&creator, 2, 10, |b| {
        b.asset_create(
            "Silver",
            "SLV",
            6,
            100,
            None,
            &[(alice.address, 60), (bob.address, 40)],
        )
        .unwrap()
    });
    fixture.push_assets(&BlockSpec::new(3, PRODUCER, vec![silver_created]));
    let gold = *native_asset_id(27_668, &[0x44; 32], &creator.address, 1).as_bytes();
    let silver = *native_asset_id(27_668, &[0x44; 32], &creator.address, 2).as_bytes();
    Chain {
        fixture,
        creator,
        alice,
        bob,
        carol,
        gold,
        silver,
    }
}

#[test]
fn the_table_equals_a_scan_after_credits_debits_to_zero_re_credits_and_reverts() {
    let mut c = chain("holders-table-equal");
    agree(&c);
    // Alice sends all her gold to bob: her row goes (balance zero), bob's grows.
    let (gold, silver) = (c.gold, c.silver);
    transfer(&mut c, 4, "alice", 1, gold, &[("bob", 300)]);
    agree(&c);
    // A new holder, in two assets at once, and ROOT moves too.
    transfer(&mut c, 5, "bob", 1, silver, &[("carol", 10), ("alice", 5)]);
    transfer(&mut c, 6, "bob", 2, gold, &[("carol", 100)]);
    agree(&c);
    // Alice is a holder of gold again; carol sends all her gold away (zero again).
    transfer(&mut c, 7, "bob", 3, gold, &[("alice", 1)]);
    transfer(&mut c, 8, "carol", 1, gold, &[("creator", 100)]);
    agree(&c);
    // Revert across all of it, one stop at a time: each leaves the table equal to the scan.
    for back in [7, 6, 5, 4, 3, 2, 1] {
        c.fixture.index.revert_to(back).unwrap();
        agree(&c);
    }
    // A different chain above the stop: the table follows, and a replaced block at the same height
    // is dealt with in the same way.
    transfer(
        &mut c,
        2,
        "creator",
        3,
        AssetId::ROOT.as_bytes().to_owned(),
        &[("carol", 7)],
    );
    agree(&c);
}

#[test]
fn a_file_without_the_table_is_read_by_scanning_and_the_next_open_rebuilds_it() {
    let c = chain("holders-table-upgrade");
    let before: Vec<_> = assets(&c)
        .iter()
        .map(|asset| api_pages(&c, asset, None))
        .collect();
    // What an index file of this version written before the table existed looks like (an index
    // built from an earlier build of the same version): the version stays, the table is missing.
    {
        let connection = raw(&c);
        connection
            .execute_batch(&format!(
                "DROP TABLE asset_holders; DELETE FROM meta WHERE key = '{HOLDERS_TIP_KEY}';"
            ))
            .unwrap();
        let version: i64 = connection
            .pragma_query_value(None, "user_version", |row| row.get(0))
            .unwrap();
        assert_eq!(version, i64::from(SCHEMA_VERSION));
    }
    // A reader on that shape answers from the balances, with the same answers.
    let after: Vec<_> = assets(&c)
        .iter()
        .map(|asset| api_pages(&c, asset, None))
        .collect();
    assert_eq!(after, before);
    // The writer's next open puts the table back from the balances.
    drop(Index::open(&c.fixture.path).expect("a reopened index"));
    agree(&c);
    // A table for another tip (an older binary wrote blocks since) is rebuilt too.
    {
        let connection = raw(&c);
        connection
            .execute_batch(&format!(
                "UPDATE meta SET value = zeroblob(36) WHERE key = '{HOLDERS_TIP_KEY}';
                 DELETE FROM asset_holders;"
            ))
            .unwrap();
    }
    let stale: Vec<_> = assets(&c)
        .iter()
        .map(|asset| api_pages(&c, asset, None))
        .collect();
    assert_eq!(stale, before, "a stale table is not read");
    drop(Index::open(&c.fixture.path).expect("a reopened index"));
    agree(&c);
    let version: i64 = raw(&c)
        .pragma_query_value(None, "user_version", |row| row.get(0))
        .unwrap();
    assert_eq!(version, i64::from(SCHEMA_VERSION));
}

#[test]
fn the_page_at_the_tip_is_read_from_the_index_of_the_table_and_not_from_the_balances() {
    let c = chain("holders-table-plan");
    let connection = raw(&c);
    let plan = |sql: &str, params: &[&dyn rusqlite::ToSql]| -> String {
        let mut statement = connection
            .prepare(&format!("EXPLAIN QUERY PLAN {sql}"))
            .unwrap();
        statement
            .query_map(params, |row| row.get::<_, String>(3))
            .unwrap()
            .collect::<Result<Vec<_>, _>>()
            .unwrap()
            .join("\n")
    };
    let tip = plan(TABLE, &[&c.gold.as_slice(), &10_i64, &0_i64]);
    assert!(tip.contains("asset_holders_by_balance"), "{tip}");
    assert!(!tip.contains("balances"), "{tip}");
    assert!(!tip.contains("TEMP B-TREE"), "no sort: {tip}");
    // The fallback finds its rows through an index of the balances.
    let scanned = plan(SCAN, &[&c.gold.as_slice(), &3_i64]);
    assert!(
        scanned.contains("USING INDEX balances_by_asset")
            || scanned.contains("USING COVERING INDEX balances_by_asset"),
        "{scanned}"
    );
}
