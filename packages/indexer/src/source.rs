//! What the measurements read from the index: one validator's history up to an as-of block, as the
//! plain facts of [`crate::measure`], [`crate::terms`], [`crate::declarations`] and
//! [`crate::reliability`].
//!
//! Nothing here is stored in the index as a result: a measurement is computed from the rows. The
//! routes keep the reward-sharing measurement of the newest block they were asked at in memory
//! and read only the rows after it; a kept measurement whose block is no longer in the chain is
//! dropped, so a block taken back by a reorganisation takes every figure that depended on it with
//! it, and the figures after the replacing blocks are the ones the new chain makes.

use std::collections::BTreeMap;

use heartwood_crypto::Milestones;
use heartwood_kernel::{RoundScheme, SlotOrigin};
use rusqlite::{Connection, OptionalExtension, Row, params};

use crate::declarations::{self, Declared};
use crate::measure::{Payment, SnapshotAt, WeightLog, count};
use crate::terms::Declaration;
use crate::writer::{IndexError, Tip, read16, read32};

/// The ROOT asset.
const ROOT: [u8; 32] = [0; 32];

fn corrupt(what: &str) -> IndexError {
    IndexError::Corrupt(format!("the index holds {what} that is not what it writes"))
}

fn seconds(value: i64) -> Result<i64, IndexError> {
    if (0..=i64::from(u32::MAX)).contains(&value) {
        Ok(value)
    } else {
        Err(corrupt("a time out of range"))
    }
}

fn small(value: i64, what: &str) -> Result<u32, IndexError> {
    u32::try_from(value).map_err(|_| corrupt(what))
}

/// A validator as registered at or before the as-of block.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Registered {
    /// The validator's account.
    pub address: [u8; 32],
    /// Its name.
    pub name: String,
    /// The height of its registration.
    pub height: u32,
}

/// A registered validator by name or address, as of `height`.
pub fn registered(
    connection: &Connection,
    name: Option<&str>,
    address: Option<&[u8; 32]>,
    height: u32,
) -> Result<Option<Registered>, IndexError> {
    let account: Option<[u8; 32]> = match (name, address) {
        (Some(name), _) => {
            let found: Option<Vec<u8>> = connection
                .query_row(
                    "SELECT address FROM validator_registrations WHERE name = ?1 AND height <= ?2
                     ORDER BY height DESC, position DESC LIMIT 1",
                    params![name, i64::from(height)],
                    |row| row.get(0),
                )
                .optional()?;
            found.map(|bytes| read32(&bytes)).transpose()?
        }
        (None, Some(address)) => Some(*address),
        (None, None) => None,
    };
    let Some(account) = account else {
        return Ok(None);
    };
    let latest: Option<String> = connection
        .query_row(
            "SELECT name FROM validator_registrations WHERE address = ?1 AND height <= ?2
             ORDER BY height DESC, position DESC LIMIT 1",
            params![account.as_slice(), i64::from(height)],
            |row| row.get(0),
        )
        .optional()?;
    let first: Option<i64> = connection.query_row(
        "SELECT MIN(height) FROM validator_registrations WHERE address = ?1 AND height <= ?2",
        params![account.as_slice(), i64::from(height)],
        |row| row.get(0),
    )?;
    match (latest, first) {
        // a name belongs to the account that holds it now: the newest registration names it
        (Some(held), _) if name.is_some_and(|asked| asked != held) => Ok(None),
        (Some(name), Some(first)) => Ok(Some(Registered {
            address: account,
            name,
            height: small(first, "a height")?,
        })),
        _ => Ok(None),
    }
}

/// Every registered validator at or before `height`, ordered by name.
pub fn all_registered(connection: &Connection, height: u32) -> Result<Vec<Registered>, IndexError> {
    // the newest registration of each account names it, the oldest gives the height
    let mut statement = connection.prepare(
        "SELECT v.address, v.name,
                (SELECT MIN(m.height) FROM validator_registrations m
                 WHERE m.address = v.address AND m.height <= ?1)
         FROM validator_registrations v
         WHERE v.height <= ?1 AND NOT EXISTS (
             SELECT 1 FROM validator_registrations w
             WHERE w.address = v.address AND w.height <= ?1
               AND (w.height > v.height OR (w.height = v.height AND w.position > v.position)))
         ORDER BY v.name, v.address",
    )?;
    let rows = statement.query_map([i64::from(height)], |row| {
        Ok((
            row.get::<_, Vec<u8>>(0)?,
            row.get::<_, String>(1)?,
            row.get::<_, i64>(2)?,
        ))
    })?;
    let mut out = Vec::new();
    for row in rows {
        let (address, name, first) = row?;
        out.push(Registered {
            address: read32(&address)?,
            name,
            height: small(first, "a height")?,
        });
    }
    Ok(out)
}

/// A declaration of terms with the transaction that made it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Declared1 {
    /// The terms and where they were declared.
    pub declaration: Declaration,
    /// The transaction.
    pub transaction: [u8; 32],
    /// The block's id.
    pub block: [u8; 32],
}

/// The validator's `SHARE_DECLARE` transactions up to a height, without their order.
const TERMS: &str =
    "SELECT s.height, s.position, s.timestamp, s.share_bp, s.interval_days, s.payout, t.id, b.id
     FROM share_terms s
     JOIN transactions t ON t.height = s.height AND t.position = s.position
     JOIN blocks b ON b.height = s.height
     WHERE s.validator = ?1 AND s.height <= ?2";

fn declared1(row: &Row<'_>) -> Result<Declared1, IndexError> {
    Ok(Declared1 {
        declaration: Declaration {
            height: small(row.get(0)?, "a height")?,
            position: small(row.get(1)?, "a position")?,
            time: seconds(row.get(2)?)?,
            share_basis_points: u16::try_from(row.get::<_, i64>(3)?)
                .map_err(|_| corrupt("a share"))?,
            interval_days: u8::try_from(row.get::<_, i64>(4)?)
                .ok()
                .filter(|days| *days > 0)
                .ok_or_else(|| corrupt("an interval"))?,
            payout: read32(&row.get::<_, Vec<u8>>(5)?)?,
        },
        transaction: read32(&row.get::<_, Vec<u8>>(6)?)?,
        block: read32(&row.get::<_, Vec<u8>>(7)?)?,
    })
}

/// The validator's `SHARE_DECLARE` transactions up to `height`, in block order.
pub fn terms_of(
    connection: &Connection,
    validator: &[u8; 32],
    height: u32,
) -> Result<Vec<Declared1>, IndexError> {
    terms_page(connection, validator, height, 0, u64::MAX)
}

/// At most `limit` of [`terms_of`] from the entry `offset` on, and no other row held.
pub fn terms_page(
    connection: &Connection,
    validator: &[u8; 32],
    height: u32,
    offset: u64,
    limit: u64,
) -> Result<Vec<Declared1>, IndexError> {
    let mut statement = connection.prepare(&format!(
        "{TERMS} ORDER BY s.height, s.position LIMIT ?3 OFFSET ?4"
    ))?;
    let bound = |value: u64| i64::try_from(value).unwrap_or(i64::MAX);
    let mut rows = statement.query(params![
        validator.as_slice(),
        i64::from(height),
        bound(limit),
        bound(offset)
    ])?;
    let mut out = Vec::new();
    while let Some(row) = rows.next()? {
        out.push(declared1(row)?);
    }
    Ok(out)
}

/// The entry of [`terms_of`] in force at the time `at` ([`crate::terms::in_force`]): the newest
/// whose effective time is not after it. Read from the newest on, so only the entries that are not
/// in force yet, those of the last days, are read before it.
pub fn terms_in_force(
    connection: &Connection,
    validator: &[u8; 32],
    height: u32,
    at: i64,
) -> Result<Option<Declared1>, IndexError> {
    let mut statement =
        connection.prepare(&format!("{TERMS} ORDER BY s.height DESC, s.position DESC"))?;
    let mut rows = statement.query(params![validator.as_slice(), i64::from(height)])?;
    while let Some(row) = rows.next()? {
        let found = declared1(row)?;
        if found.declaration.effective_from() <= at {
            return Ok(Some(found));
        }
    }
    Ok(None)
}

/// The first block at or below `height` whose time is at least `time`: block times grow with the
/// height, so every block of such a time is at or above it.
pub fn first_at(
    connection: &Connection,
    time: i64,
    height: u32,
) -> Result<Option<u32>, IndexError> {
    let found: Option<i64> = connection
        .query_row(
            "SELECT height FROM blocks WHERE timestamp >= ?1 AND height <= ?2
             ORDER BY timestamp, height LIMIT 1",
            params![time, i64::from(height)],
            |row| row.get(0),
        )
        .optional()?;
    found.map(|at| small(at, "a height")).transpose()
}

/// The validator's blocks from `from` up to `height` as (time, forger payout), oldest first. The
/// genesis block is nobody's forging.
pub fn blocks_of(
    connection: &Connection,
    validator: &[u8; 32],
    from: u32,
    height: u32,
) -> Result<Vec<(i64, u128)>, IndexError> {
    let mut statement = connection.prepare(
        "SELECT timestamp, forger_payout FROM blocks
         WHERE producer = ?1 AND height > 1 AND height >= ?2 AND height <= ?3 ORDER BY height",
    )?;
    let bounds = params![validator.as_slice(), i64::from(from), i64::from(height)];
    let rows = statement.query_map(bounds, |row| {
        Ok((row.get::<_, i64>(0)?, row.get::<_, Vec<u8>>(1)?))
    })?;
    let mut out = Vec::new();
    for row in rows {
        let (time, payout) = row?;
        out.push((seconds(time)?, read16(&payout)?));
    }
    count(out.len());
    Ok(out)
}

/// One round's snapshot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Round {
    /// The round.
    pub round: u32,
    /// The snapshot block and its time.
    pub at: SnapshotAt,
}

/// Whether the chain counts its rounds by slot at the height `at`: the rule the round history and
/// the measurements share for a snapshot's block and time.
pub fn counts_by_slot(milestones: &Milestones, at: u32) -> bool {
    let scheme = RoundScheme::in_force(milestones, at, SlotOrigin::FRESH_GENESIS);
    matches!(scheme, RoundScheme::BySlot { .. })
}

/// The rounds whose snapshot is from `from` up to `height`, oldest first. The time of a snapshot is the time of the block
/// after which it was taken (`indexer.md` sections 2.9 and 6.4): the block a row is stored with
/// on a chain by height, and that block's parent on a chain by slot, where the row stays with the
/// block that opened the round. The height stays the stored one, where the snapshot's voters are
/// logged; the genesis block (round 1) has no parent and keeps its own time.
pub fn rounds(
    connection: &Connection,
    from: u32,
    height: u32,
    milestones: &Milestones,
) -> Result<Vec<Round>, IndexError> {
    let mut statement = connection.prepare(
        "SELECT r.round, r.height, b.timestamp, p.timestamp FROM snapshot_rounds r
         JOIN blocks b ON b.height = r.height
         LEFT JOIN blocks p ON p.height = r.height - 1
         WHERE r.height >= ?1 AND r.height <= ?2 ORDER BY r.round",
    )?;
    let rows = statement.query_map([i64::from(from), i64::from(height)], |row| {
        Ok((
            row.get::<_, i64>(0)?,
            row.get::<_, i64>(1)?,
            row.get::<_, i64>(2)?,
            row.get::<_, Option<i64>>(3)?,
        ))
    })?;
    let mut out = Vec::new();
    for row in rows {
        let (round, at, own, parent) = row?;
        let at = small(at, "a height")?;
        let time = match parent {
            Some(parent) if at > 1 && counts_by_slot(milestones, at) => parent,
            _ => own,
        };
        out.push(Round {
            round: small(round, "a round")?,
            at: SnapshotAt {
                height: at,
                time: seconds(time)?,
            },
        });
    }
    count(out.len());
    Ok(out)
}

/// The latest round whose snapshot is at or below `height` in `table` (rounds go up with the
/// height of their snapshot).
fn latest_in(connection: &Connection, table: &str, height: u32) -> Result<Option<u32>, IndexError> {
    let found: Option<i64> = connection
        .query_row(
            &format!(
                "SELECT r.round FROM {table} r JOIN blocks b ON b.height = r.height
                 WHERE r.height <= ?1 ORDER BY r.height DESC, r.round DESC LIMIT 1"
            ),
            [i64::from(height)],
            |row| row.get(0),
        )
        .optional()?;
    found.map(|round| small(round, "a round")).transpose()
}

/// The latest round whose snapshot is at or below `height`.
pub fn latest_round(connection: &Connection, height: u32) -> Result<Option<u32>, IndexError> {
    latest_in(connection, "snapshot_rounds", height)
}

/// The validator's place in one round's snapshot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Place {
    /// The rank, from 1.
    pub rank: u32,
    /// Whether the rank was within the seats.
    pub seated: bool,
    /// The validator's weight.
    pub weight: u128,
    /// The accounts that carried weight for it.
    pub voters: u32,
    /// The part of the weight from voters the validator's account funded directly.
    pub self_funded: u128,
    /// How many such voters.
    pub funded_voters: u32,
}

/// The validator's place in the snapshot of `round`, when that round is at or below `height`.
pub fn place(
    connection: &Connection,
    validator: &[u8; 32],
    round: u32,
    height: u32,
) -> Result<Option<Place>, IndexError> {
    let found = connection
        .query_row(
            "SELECT rank, seated, vote_weight, voters, self_funded, funded_voters
             FROM round_snapshots WHERE validator = ?1 AND round = ?2 AND height <= ?3
             ORDER BY height DESC LIMIT 1",
            params![validator.as_slice(), i64::from(round), i64::from(height)],
            |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, i64>(1)?,
                    row.get::<_, Vec<u8>>(2)?,
                    row.get::<_, i64>(3)?,
                    row.get::<_, Vec<u8>>(4)?,
                    row.get::<_, i64>(5)?,
                ))
            },
        )
        .optional()?;
    let Some((rank, seated, weight, voters, own, funded)) = found else {
        return Ok(None);
    };
    Ok(Some(Place {
        rank: small(rank, "a rank")?,
        seated: seated == 1,
        weight: read16(&weight)?,
        voters: small(voters, "a count")?,
        self_funded: read16(&own)?,
        funded_voters: small(funded, "a count")?,
    }))
}

/// The changes of what the voters give the validator above `after` up to `height`.
pub fn weight_log(
    connection: &Connection,
    validator: &[u8; 32],
    after: u32,
    height: u32,
) -> Result<WeightLog, IndexError> {
    // the whole log by the validator's index; a stretch of heights by the heights
    let sql = if after == 0 {
        "SELECT height, voter, weight FROM snapshot_voters
         WHERE validator = ?1 AND height > ?2 AND height <= ?3"
    } else {
        "SELECT height, voter, weight FROM snapshot_voters
         WHERE +validator = ?1 AND height > ?2 AND height <= ?3"
    };
    let mut statement = connection.prepare(sql)?;
    let bounds = params![validator.as_slice(), i64::from(after), i64::from(height)];
    let rows = statement.query_map(bounds, |row| {
        Ok((
            row.get::<_, i64>(0)?,
            row.get::<_, Vec<u8>>(1)?,
            row.get::<_, Vec<u8>>(2)?,
        ))
    })?;
    let mut out = Vec::new();
    for row in rows {
        let (at, voter, weight) = row?;
        out.push((small(at, "a height")?, read32(&voter)?, read16(&weight)?));
    }
    count(out.len());
    Ok(WeightLog::new(out))
}

/// The ROOT outputs of transfers from each of `payers` to another account, above the height
/// `after` up to `height`, in a block at or after the time `from`, in the order of the received
/// table (block, position, output).
pub fn payments(
    connection: &Connection,
    payers: &[[u8; 32]],
    (after, from): (u32, i64),
    height: u32,
) -> Result<BTreeMap<[u8; 32], Vec<Payment>>, IndexError> {
    let mut statement = connection.prepare(
        "SELECT b.timestamp, r.address, r.amount FROM received r
         JOIN blocks b ON b.height = r.height
         WHERE r.sender = ?1 AND r.kind = 'transfer' AND r.asset = ?2 AND r.height > ?3
           AND r.height <= ?4 AND b.timestamp >= ?5 AND r.address <> ?1
         ORDER BY r.height, r.ordinal",
    )?;
    // a block of that time is at or above the first block of it
    let lowest = first_at(connection, from.max(0), height)?
        .map_or(after, |first| after.max(first.saturating_sub(1)));
    let mut out = BTreeMap::new();
    for payer in payers {
        let rows = statement.query_map(
            params![
                payer.as_slice(),
                ROOT.as_slice(),
                i64::from(lowest),
                i64::from(height),
                from.max(0)
            ],
            |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, Vec<u8>>(1)?,
                    row.get::<_, Vec<u8>>(2)?,
                ))
            },
        )?;
        let mut list = Vec::new();
        for row in rows {
            let (time, to, amount) = row?;
            list.push(Payment {
                time: seconds(time)?,
                to: read32(&to)?,
                amount: read16(&amount)?,
            });
        }
        count(list.len());
        out.insert(*payer, list);
    }
    Ok(out)
}

/// The validator's status after the block `height`: 0 active, 1 resigned temporarily, 2 resigned
/// permanently.
pub fn status_at(
    connection: &Connection,
    validator: &[u8; 32],
    height: u32,
) -> Result<u8, IndexError> {
    Ok(status_details(connection, validator, height)?.code)
}

/// The latest status, with the opening height and last inactive round only when automatic.
#[derive(Default)]
pub(crate) struct Status {
    pub code: u8,
    pub inactivity: Option<(u32, u32)>,
}

pub(crate) fn status_details(
    connection: &Connection,
    validator: &[u8; 32],
    height: u32,
) -> Result<Status, IndexError> {
    let latest: Option<(u8, u32, i64)> = connection
        .query_row(
            "SELECT status, height, position FROM validator_status
             WHERE validator = ?1 AND height <= ?2 ORDER BY height DESC, position DESC LIMIT 1",
            params![validator.as_slice(), i64::from(height)],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .optional()?;
    let Some((code, at, position)) = latest else {
        return Ok(Status::default());
    };
    let inactivity = if position < 0 {
        let round = small(position & i64::from(u32::MAX), "an inactivity round")?;
        if code != 1 || round == 0 || at == 0 {
            return Err(corrupt("an automatic resignation"));
        }
        Some((at, round))
    } else {
        None
    };
    Ok(Status { code, inactivity })
}

/// A memo that counts as a declaration, parsed or not.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Candidate {
    /// The block's height.
    pub height: u32,
    /// The block's id.
    pub block: [u8; 32],
    /// The block's time.
    pub time: i64,
    /// The transaction.
    pub transaction: [u8; 32],
    /// The memo.
    pub memo: String,
    /// What it declares, none when it is unparsed.
    pub declared: Option<Declared>,
}

/// The heights between which the validator's memos count as declarations, up to `height`: from its
/// registration block to its permanent resignation block (that block included).
pub fn declaring(
    connection: &Connection,
    validator: &Registered,
    height: u32,
) -> Result<(u32, u32), IndexError> {
    let last: Option<u32> = connection.query_row(
        "SELECT MIN(height) FROM validator_status
         WHERE validator = ?1 AND status = 2 AND height <= ?2",
        params![validator.address.as_slice(), i64::from(height)],
        |row| row.get(0),
    )?;
    Ok((
        validator.height,
        last.map_or(height, |last| last.min(height)),
    ))
}

/// The memos that count as declarations of the validator, the non-empty memos of the transactions
/// its account sent in the blocks `between` ([`declaring`]), newest first: the newest one that is
/// parsed, and at most `limit` of all from the entry `offset` on. The walk ends when it has both,
/// and holds no other memo.
pub fn candidates(
    connection: &Connection,
    validator: &Registered,
    between: (u32, u32),
    offset: u64,
    limit: u64,
) -> Result<(Option<Candidate>, Vec<Candidate>), IndexError> {
    let mut statement = connection.prepare(
        "SELECT t.height, b.id, b.timestamp, t.id, t.memo FROM transactions t
         JOIN blocks b ON b.height = t.height
         WHERE t.sender = ?1 AND t.memo <> '' AND t.height >= ?2 AND t.height <= ?3
         ORDER BY t.height DESC, t.position DESC",
    )?;
    let mut rows = statement.query(params![validator.address.as_slice(), between.0, between.1])?;
    let mut current = None;
    let mut page = Vec::new();
    let end = offset.saturating_add(limit);
    let mut entry: u64 = 0;
    while (current.is_none() || entry < end)
        && let Some(row) = rows.next()?
    {
        let listed = (offset..end).contains(&entry);
        entry = entry.saturating_add(1);
        if current.is_some() && !listed {
            continue;
        }
        let memo: String = row.get(4)?;
        let declared = declarations::parse(&memo);
        if declared.is_none() && !listed {
            continue;
        }
        let found = Candidate {
            height: small(row.get(0)?, "a height")?,
            block: read32(&row.get::<_, Vec<u8>>(1)?)?,
            time: seconds(row.get(2)?)?,
            transaction: read32(&row.get::<_, Vec<u8>>(3)?)?,
            memo,
            declared,
        };
        if current.is_none() && found.declared.is_some() {
            current = Some(found.clone());
        }
        if listed {
            page.push(found);
        }
    }
    Ok((current, page))
}

/// The count of the validator's blocks (the genesis block is not one) with a time in
/// `[low, high]` up to `height`.
pub fn produced_in(
    connection: &Connection,
    validator: &[u8; 32],
    height: u32,
    low: i64,
    high: i64,
) -> Result<u64, IndexError> {
    // every block of a time at or above `low` is at or above the first such block
    let Some(first) = first_at(connection, low, height)? else {
        return Ok(0);
    };
    let produced: i64 = connection.query_row(
        "SELECT COUNT(*) FROM blocks WHERE producer = ?1 AND height > 1 AND height >= ?2
           AND height <= ?3 AND timestamp >= ?4 AND timestamp <= ?5",
        params![
            validator.as_slice(),
            i64::from(first),
            i64::from(height),
            low,
            high
        ],
        |row| row.get(0),
    )?;
    Ok(produced.unsigned_abs())
}

/// The count of slots scheduled to the validator that were missed, with a start time in
/// `[low, high]`, up to `height`.
pub fn missed_in(
    connection: &Connection,
    validator: &[u8; 32],
    height: u32,
    low: i64,
    high: i64,
) -> Result<u64, IndexError> {
    let count: i64 = connection.query_row(
        "SELECT COUNT(*) FROM missed_slots WHERE validator = ?1 AND height <= ?2
           AND start_time >= ?3 AND start_time <= ?4",
        params![validator.as_slice(), i64::from(height), low, high],
        |row| row.get(0),
    )?;
    Ok(count.unsigned_abs())
}

/// A validator's actual membership at the requested block and its half-open seat periods.
#[derive(Default)]
pub(crate) struct SeatHistory {
    pub current: bool,
    pub periods: Vec<(i64, i64)>,
}

/// Read the roster once for a whole page, or for the one validator of a reliability request.
/// The next opening ends the interval even if the validator no longer appears in the ranking.
/// Only networks without finality elect the top ranks directly at each snapshot.
pub(crate) fn seat_history(
    connection: &Connection,
    at: Tip,
    finality: bool,
    days: u32,
    validator: Option<&[u8; 32]>,
) -> Result<BTreeMap<[u8; 32], SeatHistory>, IndexError> {
    let (rounds, roster) = if finality {
        ("finality_rounds", "finality_seats s")
    } else {
        ("snapshot_rounds", "round_snapshots s")
    };
    let eligible = if finality { "" } else { "AND s.seated = 1" };
    let mut statement = connection.prepare(&format!(
        "WITH periods AS (
             SELECT r.round, r.height, b.timestamp AS start,
                    LEAD(b.timestamp) OVER (ORDER BY r.round) AS stop
             FROM {rounds} r JOIN blocks b ON b.height = r.height
             WHERE r.height <= ?1 AND r.round >= ?4
         )
         SELECT s.validator, p.start, p.stop FROM periods p
         JOIN {roster} ON s.height = p.height AND s.round = p.round
         WHERE (p.stop IS NULL OR p.stop > ?2) AND (?3 IS NULL OR s.validator = ?3) {eligible}"
    ))?;
    let (low, high) = crate::reliability::bounds(i64::from(at.timestamp), days);
    // a period that reaches into the window starts at the last round opened by its start or later
    let opened = first_at(connection, low.saturating_add(1), at.height)?;
    let before = opened.map_or(at.height, |first| first.saturating_sub(1));
    let from = latest_in(connection, rounds, before)?.unwrap_or(0);
    let mut rows = statement.query(params![at.height, low, validator, from])?;
    let mut histories = BTreeMap::<_, SeatHistory>::new();
    while let Some(row) = rows.next()? {
        let history = histories.entry(row.get::<_, [u8; 32]>(0)?).or_default();
        let stop: Option<i64> = row.get(2)?;
        history.current |= stop.is_none();
        history
            .periods
            .push((seconds(row.get(1)?)?, seconds(stop.unwrap_or(high))?));
    }
    Ok(histories)
}
