//! `GENESIS_ISSUE` (0/0): the issuance of ROOT inside the genesis block.
//!
//! Body: `[32] asset_id ‖ u32 n ‖ n × ([32] recipient ‖ u128 amount)`. The header fields (sender
//! zero, nonce 0, fee 0, no memo, no witness) are the transaction codec's. Rules read here: the
//! asset is ROOT, `n` is 1 to ⌊(`block.maxTransactionBytes` − 101) / 48⌋, the recipients are
//! strictly increasing within the record, every amount is above 0. Rules of the state (the record
//! order across records, the genesis supply) are not checked here.

use super::common::{
    AddressBytes, ROOT_ASSET, checked_sum, count, read_root_asset, read_u128, write_u128,
};
use super::error::BodyError;
use crate::utils::bytes::{Reader, Writer};

/// Bytes of one issuance line.
pub const LINE_BYTES: usize = 48;
/// Bytes of a transaction that are not lines: the header fields (64), the fixed part of the body
/// (36) and the one-byte empty witness.
const FRAME_BYTES: u64 = 101;

/// One line of the issuance.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IssueLine {
    /// The recipient's address.
    pub recipient: AddressBytes,
    /// The amount in base units; above 0.
    pub amount: u128,
}

/// A `GENESIS_ISSUE` record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GenesisIssue {
    /// The asset: ROOT's id.
    pub asset_id: [u8; 32],
    /// The lines, recipients strictly increasing.
    pub lines: Vec<IssueLine>,
}

impl GenesisIssue {
    /// The most lines a record may hold when a transaction is at most `max_transaction_bytes`.
    pub fn max_lines(max_transaction_bytes: u32) -> u64 {
        u64::from(max_transaction_bytes).saturating_sub(FRAME_BYTES) / LINE_BYTES as u64
    }

    /// Read a record. Refusals in byte order: `asset_not_accepted`, `count_out_of_range` (judged
    /// before any line is read), then per line `not_increasing` and `amount_zero`.
    pub fn read(
        reader: &mut Reader<'_>,
        max_transaction_bytes: u32,
    ) -> Result<GenesisIssue, BodyError> {
        let asset_id = read_root_asset(reader)?;
        let count = u64::from(reader.u32_le()?);
        if count == 0 || count > GenesisIssue::max_lines(max_transaction_bytes) {
            return Err(BodyError::CountOutOfRange);
        }
        let mut lines: Vec<IssueLine> = Vec::new();
        for _ in 0..count {
            let recipient = reader.array::<32>()?;
            if lines
                .last()
                .is_some_and(|previous| recipient <= previous.recipient)
            {
                return Err(BodyError::NotIncreasing);
            }
            let amount = read_u128(reader)?;
            if amount == 0 {
                return Err(BodyError::AmountZero);
            }
            lines.push(IssueLine { recipient, amount });
        }
        Ok(GenesisIssue { asset_id, lines })
    }

    /// Append the body. More lines than a `u32` count holds is `count_out_of_range`.
    pub fn write(&self, writer: &mut Writer) -> Result<(), BodyError> {
        writer.bytes(&self.asset_id);
        writer.u32_le(count(self.lines.len())?);
        for line in &self.lines {
            writer.bytes(&line.recipient);
            write_u128(writer, line.amount);
        }
        Ok(())
    }

    /// The sum of the amounts in checked `u128`; `None` on overflow.
    pub fn total(&self) -> Option<u128> {
        checked_sum(self.lines.iter().map(|line| line.amount))
    }

    /// A record of `lines`, for ROOT.
    pub fn root(lines: Vec<IssueLine>) -> GenesisIssue {
        GenesisIssue {
            asset_id: ROOT_ASSET,
            lines,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn line(first: u8, amount: u128) -> IssueLine {
        IssueLine {
            recipient: [first; 32],
            amount,
        }
    }

    fn round_trip(issue: &GenesisIssue) -> Result<GenesisIssue, BodyError> {
        let mut writer = Writer::new();
        issue.write(&mut writer).expect("writes");
        let mut reader = Reader::new(writer.as_slice());
        let read = GenesisIssue::read(&mut reader, 32_768)?;
        assert!(reader.is_empty());
        Ok(read)
    }

    #[test]
    fn the_largest_record_is_680_lines() {
        assert_eq!(GenesisIssue::max_lines(32_768), 680);
    }

    #[test]
    fn two_lines_encode_as_the_specification_shows() {
        let issue = GenesisIssue::root(vec![
            line(1, 60 * 10u128.pow(18)),
            line(2, 40 * 10u128.pow(18)),
        ]);
        let mut writer = Writer::new();
        issue.write(&mut writer).expect("writes");
        let hex = hex::encode(writer.as_slice());
        let expected = format!(
            "{}{}{}{}{}{}",
            "00".repeat(32),
            "02000000",
            "01".repeat(32),
            "0000703b1bd2aa400300000000000000",
            "02".repeat(32),
            "0000a027128c1c2b0200000000000000"
        );
        assert_eq!(hex, expected);
        assert_eq!(round_trip(&issue), Ok(issue.clone()));
        assert_eq!(issue.total(), Some(100 * 10u128.pow(18)));
    }

    #[test]
    fn typed_values_the_rules_refuse_are_refused_on_reading() {
        let ok = vec![line(1, 1), line(2, 1)];
        assert!(round_trip(&GenesisIssue::root(ok)).is_ok());
        let empty = GenesisIssue::root(Vec::new());
        assert_eq!(round_trip(&empty), Err(BodyError::CountOutOfRange));
        let twice = GenesisIssue::root(vec![line(2, 1), line(2, 1)]);
        assert_eq!(round_trip(&twice), Err(BodyError::NotIncreasing));
        let down = GenesisIssue::root(vec![line(3, 1), line(2, 1)]);
        assert_eq!(round_trip(&down), Err(BodyError::NotIncreasing));
        let zero = GenesisIssue::root(vec![line(1, 0)]);
        assert_eq!(round_trip(&zero), Err(BodyError::AmountZero));
        let other = GenesisIssue {
            asset_id: [1; 32],
            lines: vec![line(1, 1)],
        };
        assert_eq!(round_trip(&other), Err(BodyError::AssetNotAccepted));
    }

    #[test]
    fn the_total_is_checked() {
        let issue = GenesisIssue::root(vec![line(1, u128::MAX), line(2, 1)]);
        assert_eq!(issue.total(), None);
    }
}
