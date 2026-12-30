//! The cost of a transaction search by account or recipient: every operation or received row that
//! a transaction is tested on is found by the transaction's own key, whatever else the search
//! names, so the steps of a search grow with the rows of the account and not with their square. A
//! search by account, alone or with an asset, a type or a recipient, reads its page from the account's own rows,
//! and gives the rows, the order and the totals of the search of the whole range.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use super::address_tests::{filter_of, plan, query, reference};
use super::*;
use crate::sealing::tests::support::Fixture;

/// The account that sends the transactions of the test indexes.
const ACCOUNT: [u8; 32] = [0xa1; 32];
const PAYEE: [u8; 32] = [0xb2; 32];
const FUND: [u8; 32] = [0xc3; 32];
const PRODUCER: [u8; 32] = [0xd4; 32];

/// An index of `blocks` blocks written row by row: each has one transfer of `ACCOUNT` to `PAYEE`,
/// a donation to `FUND` and the payout of `PRODUCER`.
fn long_index(name: &str, blocks: u32) -> (Fixture, Connection) {
    let fixture = Fixture::new(name);
    let connection = Connection::open(&fixture.path).unwrap();
    connection
        .execute_batch(&format!(
            "BEGIN;
             CREATE TEMP TABLE h AS WITH RECURSIVE h(n) AS
                 (SELECT 1 UNION ALL SELECT n + 1 FROM h WHERE n < {blocks}) SELECT n FROM h;
             INSERT INTO blocks SELECT n, randomblob(32), zeroblob(32), n * 8, 1, x'{producer}', 1,
                 1, 0, 0, zeroblob(16), zeroblob(16), zeroblob(16), zeroblob(16), zeroblob(32),
                 zeroblob(32), zeroblob(32) FROM h;
             INSERT INTO transactions SELECT n, 0, randomblob(32), 1, 6, 'TRANSFER', x'{account}',
                 zeroblob(8), zeroblob(16), '', 0, zeroblob(1) FROM h;
             INSERT INTO operations SELECT n, 0, 0, 'FEE', x'{account}', zeroblob(32),
                 zeroblob(16), -1, NULL FROM h;
             INSERT INTO operations SELECT n, 0, 1, 'TRANSFER', x'{account}', zeroblob(32),
                 zeroblob(16), -1, NULL FROM h;
             INSERT INTO operations SELECT n, 0, 2, 'TRANSFER', x'{payee}', zeroblob(32),
                 zeroblob(16), 1, 1 FROM h;
             INSERT INTO operations SELECT n, 1, 0, 'DONATION', x'{fund}', zeroblob(32),
                 zeroblob(16), 1, NULL FROM h;
             INSERT INTO operations SELECT n, 1, 1, 'REWARD', x'{producer}', zeroblob(32),
                 zeroblob(16), 1, NULL FROM h;
             INSERT INTO received SELECT n, 0, 0, 'transfer', x'{payee}', x'{account}',
                 zeroblob(32), zeroblob(16) FROM h;
             INSERT INTO received SELECT n, 1, 1, 'donation', x'{fund}', NULL, zeroblob(32),
                 zeroblob(16) FROM h;
             INSERT INTO received SELECT n, 2, 1, 'reward', x'{producer}', NULL, zeroblob(32),
                 zeroblob(16) FROM h;
             DROP TABLE h;
             COMMIT;",
            account = hex(&ACCOUNT),
            payee = hex(&PAYEE),
            fund = hex(&FUND),
            producer = hex(&PRODUCER),
        ))
        .unwrap();
    (fixture, connection)
}

fn hex(bytes: &[u8]) -> String {
    crate::writer::hex(bytes)
}

/// The searches by account and by recipient, alone and with each second condition.
fn narrowed() -> Vec<(&'static str, TxQuery)> {
    let mut out = Vec::new();
    let mut add = |name, build: &dyn Fn(&mut TxQuery)| {
        let mut q = query(false);
        build(&mut q);
        out.push((name, q));
    };
    let kind = |name: &str| Some(name.to_owned());
    add("account", &|q| q.account = vec![ACCOUNT]);
    add("account and type", &|q| {
        q.account = vec![ACCOUNT];
        q.kind = kind("TRANSFER");
    });
    add("account and a type it has none of", &|q| {
        q.account = vec![ACCOUNT];
        q.kind = kind("VOTE");
    });
    add("account and asset", &|q| {
        q.account = vec![ACCOUNT];
        q.asset = Some([0; 32]);
    });
    add("account, asset and type", &|q| {
        q.account = vec![ACCOUNT];
        q.asset = Some([0; 32]);
        q.kind = kind("FEE");
    });
    add("fund", &|q| q.account = vec![FUND]);
    add("fund and type", &|q| {
        q.account = vec![FUND];
        q.kind = kind("DONATION");
    });
    add("fund and a type it has none of", &|q| {
        q.account = vec![FUND];
        q.kind = kind("TRANSFER");
    });
    add("account and recipient", &|q| {
        q.account = vec![ACCOUNT];
        q.recipient = Some(PAYEE);
    });
    add("account, recipient and type", &|q| {
        q.account = vec![ACCOUNT];
        q.recipient = Some(PAYEE);
        q.kind = kind("TRANSFER");
    });
    add("account, recipient and asset", &|q| {
        q.account = vec![ACCOUNT];
        q.recipient = Some(PAYEE);
        q.asset = Some([0; 32]);
    });
    add("account, sender and type", &|q| {
        q.account = vec![ACCOUNT];
        q.sender = Some(ACCOUNT);
        q.kind = kind("TRANSFER");
    });
    add("account, memo and type", &|q| {
        q.account = vec![ACCOUNT];
        q.memo = Some(String::new());
        q.kind = kind("TRANSFER");
    });
    add("recipient", &|q| q.recipient = Some(PAYEE));
    add("recipient and type", &|q| {
        q.recipient = Some(PAYEE);
        q.kind = kind("TRANSFER");
    });
    add("recipient and asset", &|q| {
        q.recipient = Some(PAYEE);
        q.asset = Some([0; 32]);
    });
    out
}

/// The statements of a search between the heights `range` (a count and a page, of the account's own
/// rows or of each leg), with their values.
fn statements(query: &TxQuery, range: (u32, u32)) -> Vec<(String, Vec<Sql>)> {
    let mut out = Vec::new();
    if let Some(rows) = query.account_rows(range) {
        let own = format!("{ACCOUNT_ROWS} {}", rows.sql());
        let page = format!("{own} ORDER BY o.height DESC, o.position DESC LIMIT 10 OFFSET 0");
        out.push((format!("SELECT COUNT(*) FROM ({own})"), rows.values()));
        out.push((page, rows.values()));
        return out;
    }
    for (relation, block_level) in [(TRANSACTION_LEG, false), (BLOCK_LEG, true)] {
        if block_level && query.never_block_level() {
            continue;
        }
        let mut filter = filter_of(query, range);
        if let Some((clause, values)) = query.driving(block_level, range) {
            filter.and(&clause, values);
        }
        let filter_sql = filter.sql();
        out.push((
            format!("SELECT COUNT(*) FROM {relation} {filter_sql}"),
            filter.values(),
        ));
        out.push((
            format!(
                "SELECT t.height, t.position FROM {relation} {filter_sql}
                 ORDER BY t.height DESC, t.position DESC LIMIT 10"
            ),
            filter.values(),
        ));
    }
    out
}

/// The virtual machine steps `work` takes on `connection`.
fn steps(connection: &mut Connection, work: impl FnOnce(&Connection)) -> u64 {
    let taken = Arc::new(AtomicU64::new(0));
    let counter = Arc::clone(&taken);
    connection
        .progress_handler(
            1,
            Some(move || {
                counter.fetch_add(1, Ordering::Relaxed);
                false
            }),
        )
        .unwrap();
    work(connection);
    connection
        .progress_handler(0, None::<fn() -> bool>)
        .unwrap();
    taken.load(Ordering::Relaxed)
}

/// The steps of the search `query` for its total and its first page of 10 on an index of `blocks`
/// blocks.
fn search_steps(connection: &mut Connection, query: &TxQuery, blocks: u32) -> u64 {
    steps(connection, |connection| {
        page(connection, query, (1, blocks), (0, 10));
    })
}

#[test]
fn a_row_a_transaction_is_tested_on_is_found_by_the_key_of_the_transaction() {
    let (_fixture, connection) = long_index("account-plans", 20);
    let mut looked: u32 = 0;
    for or in [false, true] {
        for (name, mut query) in narrowed() {
            query.or = or;
            if query.account_rows((1, 20)).is_some() {
                continue;
            }
            for (sql, values) in statements(&query, (1, 20)) {
                let steps = plan(&connection, &sql, values);
                let all = steps.join(" | ");
                for step in &steps {
                    let tested = step.starts_with("SEARCH o ") || step.starts_with("SEARCH r ");
                    assert!(!tested || step.contains("height=?"), "{name}: {all}");
                    let scanned = step.starts_with("SCAN o") || step.starts_with("SCAN r");
                    assert!(!scanned, "{name}: {all}");
                    looked = looked.saturating_add(u32::from(tested));
                }
                // The list of the recipient's rows serves one table only.
                let lists = steps.iter().filter(|s| s.contains("LIST SUBQUERY")).count();
                assert!(lists <= 1, "{name}: {all}");
            }
        }
    }
    assert!(looked > 50, "{looked}");
}

#[test]
fn the_steps_of_a_search_by_account_or_recipient_grow_with_its_rows_and_not_their_square() {
    let (_short, mut short) = long_index("account-steps-short", 200);
    let (_long, mut long) = long_index("account-steps-long", 800);
    let mut wrong = Vec::new();
    for (name, query) in narrowed() {
        let few = search_steps(&mut short, &query, 200);
        let many = search_steps(&mut long, &query, 800);
        // Four times the rows are four times the steps, and five with room to spare.
        if many > few.saturating_mul(5) {
            wrong.push(format!("{name}: {few} steps at 200 rows, {many} at 800"));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// The search `query` for `limit` rows from `offset` on, as the route runs it.
fn page(
    connection: &Connection,
    query: &TxQuery,
    range: (u32, u32),
    (offset, limit): (u64, u64),
) -> (u64, Vec<(u32, i64)>) {
    let filter = filter_of(query, range);
    let page = Paging { offset, limit };
    page_of(connection, query, &filter, range, &page, |rows, f| {
        count(connection, rows, f)
    })
    .unwrap()
}

#[test]
fn the_page_of_an_account_is_read_from_its_own_rows_in_their_order() {
    let (_fixture, connection) = long_index("account-own-plans", 20);
    for (name, query) in narrowed() {
        if query.account_rows((1, 20)).is_none() {
            let keyed = query.sender.is_some() || query.memo.is_some();
            assert!(query.account.is_empty() || keyed, "{name}");
            continue;
        }
        for (sql, values) in statements(&query, (1, 20)) {
            let steps = plan(&connection, &sql, values);
            let all = steps.join(" | ");
            // The index by address and no other, bound on both sides, a recipient's credit looked
            // up for each row, and nothing sorted.
            let reads: Vec<_> = steps.iter().filter(|s| s.contains(" USING ")).collect();
            let wanted = [
                "INDEX operations_by_address (address=? AND height>? AND",
                "INDEX received_by_address (address=? AND height=?)",
            ];
            let wanted = &wanted[..1 + usize::from(query.recipient.is_some())];
            assert_eq!(reads.len(), wanted.len(), "{name}: {all}");
            for (read, wanted) in reads.iter().zip(wanted) {
                assert!(read.contains(wanted), "{name}: {all}");
            }
            assert!(!all.contains("TEMP B-TREE"), "{name}: {all}");
        }
    }
}

#[test]
fn the_steps_of_a_first_page_do_not_grow_with_the_rows_of_the_account() {
    let (_short, mut short) = long_index("account-page-short", 200);
    let (_long, mut long) = long_index("account-page-long", 800);
    let first = |connection: &mut Connection, query: &TxQuery, blocks| {
        let filter = filter_of(query, (1, blocks));
        steps(connection, |connection| {
            let ten = Paging {
                offset: 0,
                limit: 10,
            };
            let none = |_: &str, _: &Where| Ok(u64::MAX);
            let (_, found) = page_of(connection, query, &filter, (1, blocks), &ten, none).unwrap();
            assert_eq!(found.len(), 10);
        })
    };
    let kind = |name: &str| Some(name.to_owned());
    for (address, asset, kind) in [
        (ACCOUNT, None, None),
        (ACCOUNT, None, kind("TRANSFER")),
        (ACCOUNT, Some([0; 32]), None),
        (FUND, None, None),
        (FUND, Some([0; 32]), kind("DONATION")),
    ] {
        let mut q = query(false);
        q.account = vec![address];
        q.asset = asset;
        q.kind = kind;
        let (few, many) = (first(&mut short, &q, 200), first(&mut long, &q, 800));
        assert!(many <= few.saturating_add(few / 10), "{few} {many}");
        assert!(many < 1_000, "{many}");
    }
}

/// A small generator, so the mixed index is the same in every run.
struct Dice(u64);

impl Dice {
    fn below(&mut self, sides: u64) -> u64 {
        self.0 = (self.0.wrapping_mul(6_364_136_223_846_793_005))
            .wrapping_add(1_442_695_040_888_963_407);
        (self.0 >> 33).checked_rem(sides).unwrap()
    }
}

const TYPES: [&str; 3] = ["TRANSFER", "FEE", "VOTE"];
const PEOPLE: [[u8; 32]; 4] = [ACCOUNT, PAYEE, FUND, PRODUCER];
const ASSET: [u8; 32] = [7; 32];

/// An index of 40 blocks with 0 to 3 transactions of 1 to 5 operations each, and block-level
/// operations in most blocks: an account has several operations in one transaction, also of
/// different types and assets, and both a donation and the payout of one block.
fn mixed_index(name: &str) -> (Fixture, Connection) {
    let fixture = Fixture::new(name);
    let connection = Connection::open(&fixture.path).unwrap();
    let mut dice = Dice(88);
    let mut ids = 0_u64;
    let mut id = || {
        ids = ids.saturating_add(1);
        let mut id = vec![0xee; 24];
        id.extend(ids.to_be_bytes());
        id
    };
    let person = |dice: &mut Dice| PEOPLE[usize::try_from(dice.below(4)).unwrap()];
    for height in 1..=40_u32 {
        let transactions = dice.below(4);
        connection
            .execute(
                "INSERT INTO blocks SELECT ?1, ?2, zeroblob(32), ?1 * 8, 1, zeroblob(32), 1, ?3, 0,
                    0, zeroblob(16), zeroblob(16), zeroblob(16), zeroblob(16), zeroblob(32),
                    zeroblob(32), zeroblob(32)",
                rusqlite::params![height, id(), i64::try_from(transactions).unwrap()],
            )
            .unwrap();
        let mut credits = 0_i64;
        for position in 0..=transactions {
            let block_level = position == transactions;
            let position = i64::try_from(position).unwrap();
            let sender = person(&mut dice);
            if !block_level {
                connection
                    .execute(
                        "INSERT INTO transactions SELECT ?1, ?2, ?3, 1, 6, 'TRANSFER', ?4,
                            zeroblob(8), zeroblob(16), ?5, 0, zeroblob(1)",
                        rusqlite::params![
                            height,
                            position,
                            id(),
                            sender,
                            ["", "memo"][usize::try_from(dice.below(2)).unwrap()]
                        ],
                    )
                    .unwrap();
            }
            let operations = match block_level {
                true => dice.below(4),
                false => dice.below(5).saturating_add(1),
            };
            for idx in 0..operations {
                let address = match idx {
                    0 => sender,
                    _ => person(&mut dice),
                };
                let kind = match block_level {
                    true => {
                        ["DONATION", "REWARD"][usize::from(idx.saturating_add(1) == operations)]
                    }
                    false => TYPES[usize::try_from(dice.below(3)).unwrap()],
                };
                let asset = match (block_level, dice.below(4)) {
                    (false, 0) => None,
                    (false, 1) => Some(ASSET),
                    _ => Some([0; 32]),
                };
                connection
                    .execute(
                        "INSERT INTO operations SELECT ?1, ?2, ?3, ?4, ?5, ?6, zeroblob(16), 1, NULL",
                        rusqlite::params![
                            height,
                            position,
                            i64::try_from(idx).unwrap(),
                            kind,
                            address,
                            asset
                        ],
                    )
                    .unwrap();
                if kind == "TRANSFER" || block_level {
                    connection
                        .execute(
                            "INSERT INTO received SELECT ?1, ?2, ?3, lower(?4), ?5, NULL,
                                zeroblob(32), zeroblob(16)",
                            rusqlite::params![height, credits, position, kind, address],
                        )
                        .unwrap();
                    credits = credits.saturating_add(1);
                }
            }
        }
    }
    (fixture, connection)
}

/// Every search of one or two accounts, alone and with a type, an asset, a recipient, a sender, a
/// memo, a status or a transaction id, joined by `and` and by `or`.
fn mixed_queries(connection: &Connection) -> Vec<TxQuery> {
    let id: Vec<u8> = connection
        .query_row(
            "SELECT id FROM transactions ORDER BY height DESC LIMIT 1",
            [],
            |row| row.get(0),
        )
        .unwrap();
    let id: [u8; 32] = id.try_into().unwrap();
    let kinds: Vec<Option<&str>> = std::iter::once(None)
        .chain(TYPES.into_iter().chain(["DONATION", "REWARD"]).map(Some))
        .collect();
    let mut out = Vec::new();
    for or in [false, true] {
        for address in PEOPLE {
            for kind in &kinds {
                for asset in [None, Some([0; 32]), Some(ASSET)] {
                    let base = || {
                        let mut q = query(or);
                        q.account = vec![address];
                        q.kind = kind.map(str::to_owned);
                        q.asset = asset;
                        q
                    };
                    let mut add = |with: &dyn Fn(&mut TxQuery)| {
                        let mut q = base();
                        with(&mut q);
                        out.push(q);
                    };
                    add(&|_| {});
                    add(&|q| q.success = true);
                    add(&|q| q.never = true);
                    add(&|q| q.account.push(address));
                    add(&|q| q.account.push(PAYEE));
                    add(&|q| q.recipient = Some(PAYEE));
                    add(&|q| q.sender = Some(ACCOUNT));
                    add(&|q| q.memo = Some("memo".to_owned()));
                    add(&|q| q.long_memo = true);
                    add(&|q| q.id = Some(id));
                }
            }
        }
    }
    out
}

#[test]
fn a_page_of_an_account_is_the_page_of_the_search_of_the_whole_range() {
    let (_fixture, connection) = mixed_index("account-pages");
    let transactions = |height: u32| -> i64 {
        connection
            .query_row(
                "SELECT transactions FROM blocks WHERE height = ?1",
                [height],
                |row| row.get(0),
            )
            .unwrap()
    };
    let counts: Vec<i64> = (1..=40).map(transactions).collect();
    let (mut own, mut other, mut block_level, mut shifted) = (0_u32, 0_u32, 0_u32, 0_u32);
    for query in mixed_queries(&connection) {
        for range in [(1, 40), (1, 23), (17, 17), (9, 31)] {
            let filter = filter_of(&query, range);
            // The search of the whole range, in the order of the route: every row, and the page of
            // a request is its part from the offset on.
            let (total, mut rows) = reference(&connection, &query, &filter, 1_000);
            rows.sort_by_key(|row| std::cmp::Reverse((row.0, row.1)));
            assert_eq!(total, u64::try_from(rows.len()).unwrap());
            for (height, position, level) in &rows {
                let block = usize::try_from(*height).unwrap() - 1;
                assert_eq!(*level, *position == counts[block], "{height} {position}");
            }
            let last = total.saturating_sub(1);
            for (offset, limit) in [(0, 10), (0, 100), (1, 3), (last, 5), (total, 5)] {
                let expected: Vec<(u32, i64)> = (rows.iter())
                    .skip(usize::try_from(offset).unwrap())
                    .take(usize::try_from(limit).unwrap())
                    .map(|row| (row.0, row.1))
                    .collect();
                let found = page(&connection, &query, range, (offset, limit));
                assert_eq!(
                    found,
                    (total, expected),
                    "{:?} {range:?} {offset} {limit}",
                    query.condition()
                );
                match query.account_rows(range) {
                    Some(_) => own = own.saturating_add(1),
                    None => other = other.saturating_add(1),
                }
                shifted = shifted.saturating_add(u32::from(offset > 0 && !found.1.is_empty()));
            }
            let level = rows.iter().filter(|row| row.2).count();
            block_level = block_level.saturating_add(u32::try_from(level).unwrap());
        }
    }
    // Both ways of reading a page are compared, with block-level rows and later pages.
    assert!(own > 1_000, "{own}");
    assert!(other > 5_000, "{other}");
    assert!(block_level > 1_000, "{block_level}");
    assert!(shifted > 1_000, "{shifted}");
}
