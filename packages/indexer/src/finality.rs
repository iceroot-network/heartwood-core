//! What a block of a network that enforces finality derives for the index (`indexer.md` 2.17 and
//! 2.18): the finalized height of the indexer's own tally after the block; at a block that opened a
//! round, the round's set sequence, its election check and the change it recorded, with the seated
//! validators in seated-rank order and the place and weight of each in the ranking of every
//! registered validator at the round's start; and the penalty each of its `EVIDENCE` recorded. A
//! network that does not enforce finality derives none of it, so its index holds no row of these
//! tables.

use rusqlite::{Transaction, params};

use crate::writer::{BlockRecord, IndexError, blob16, int};

/// What a block of a network that enforces finality derives.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FinalityParts {
    /// The finalized height of the indexer's tally after the block.
    pub finalized: u32,
    /// The round the block opened, when it opened one (the genesis block opens the first).
    pub opened: Option<OpenedRound>,
    /// The penalties its `EVIDENCE` transactions recorded, in block order.
    pub penalties: Vec<PenaltyRow>,
}

/// The penalty an `EVIDENCE` of a block recorded against its accused validator.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PenaltyRow {
    /// The transaction's position in the block, from 0.
    pub position: u32,
    /// The accused validator's account.
    pub validator: [u8; 32],
    /// The transaction id.
    pub tx_id: [u8; 32],
    /// The contradiction of the two headers (`docs/finality.md` section 8).
    pub kind: &'static str,
    /// The round of the recording block: the jail starts there.
    pub jail_start_round: u32,
    /// The jail bound: the first round at which the validator is eligible again.
    pub jail_end_round: u32,
    /// The withheld bound: the first round whose blocks are no longer withheld.
    pub withheld_until_round: u32,
}

/// A round a block opened, as its round start left the rules state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpenedRound {
    /// The round's number.
    pub round: u32,
    /// The set sequence after the round start.
    pub sequence: u32,
    /// Whether the round start ran the election check.
    pub checked: bool,
    /// The change the check recorded (the seated validator that leaves, the one that enters),
    /// whose election height is the opening block.
    pub change: Option<([u8; 32], [u8; 32])>,
    /// The seated validators in seated-rank order.
    pub seats: Vec<SeatRow>,
}

/// One seat of a round a block opened.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SeatRow {
    /// The seated validator's account.
    pub validator: [u8; 32],
    /// Its place, from 1, in the ranking of every registered validator at the round's start.
    pub ranking_rank: u32,
    /// Its weight in that ranking, in base units.
    pub vote_weight: u128,
}

/// Save what `block` derived for the finality tables.
pub(crate) fn insert(transaction: &Transaction<'_>, block: &BlockRecord) -> Result<(), IndexError> {
    let Some(parts) = &block.finality else {
        return Ok(());
    };
    let height = int(block.height);
    transaction.execute(
        "INSERT INTO finality_heights (height, finalized) VALUES (?1, ?2)",
        params![height, int(parts.finalized)],
    )?;
    for row in &parts.penalties {
        transaction.execute(
            "INSERT INTO penalties (height, position, validator, tx_id, kind, jail_start_round,
                jail_end_round, withheld_until_round)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![
                height,
                int(row.position),
                row.validator.as_slice(),
                row.tx_id.as_slice(),
                row.kind,
                int(row.jail_start_round),
                int(row.jail_end_round),
                int(row.withheld_until_round)
            ],
        )?;
    }
    let Some(opened) = &parts.opened else {
        return Ok(());
    };
    let (election, leaving, entering) = match &opened.change {
        Some((leaving, entering)) => (
            Some(height),
            Some(leaving.as_slice()),
            Some(entering.as_slice()),
        ),
        None => (None, None, None),
    };
    transaction.execute(
        "INSERT INTO finality_rounds (height, round, sequence, checked, election_height, leaving,
            entering)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        params![
            height,
            int(opened.round),
            int(opened.sequence),
            i64::from(opened.checked),
            election,
            leaving,
            entering
        ],
    )?;
    for (at, seat) in opened.seats.iter().enumerate() {
        let seat_number = u32::try_from(at.saturating_add(1)).unwrap_or(u32::MAX);
        transaction.execute(
            "INSERT INTO finality_seats (height, round, seat, validator, ranking_rank, vote_weight)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                height,
                int(opened.round),
                int(seat_number),
                seat.validator.as_slice(),
                int(seat.ranking_rank),
                blob16(seat.vote_weight).as_slice()
            ],
        )?;
    }
    Ok(())
}
