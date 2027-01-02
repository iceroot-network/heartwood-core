//! The undo records of the last blocks, kept in memory.
//!
//! A revert needs the record of the block it takes back. The journal keeps the newest
//! [`Journal::limit`] records, and no more than [`Journal::budget`] approximate bytes of them (the
//! newest record is always kept, whatever its size); a revert that needs an older one is refused
//! until the record is put back from the store or by a replay.

use std::collections::VecDeque;

use crate::undo::BlockUndo;

/// The approximate bytes of undo records a journal keeps unless told otherwise (256 MiB).
pub const JOURNAL_BYTES: usize = 256 * 1024 * 1024;

/// The records of the last applied blocks, oldest first.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Journal {
    records: VecDeque<(u32, BlockUndo)>,
    limit: usize,
    budget: usize,
    bytes: usize,
}

impl Journal {
    /// A journal that keeps at most `limit` records and the default byte budget.
    pub fn new(limit: usize) -> Journal {
        Journal::bounded(limit, JOURNAL_BYTES)
    }

    /// A journal that keeps at most `limit` records and about `budget` bytes of them.
    pub fn bounded(limit: usize, budget: usize) -> Journal {
        Journal {
            records: VecDeque::new(),
            limit,
            budget,
            bytes: 0,
        }
    }

    /// The most records kept.
    pub fn limit(&self) -> usize {
        self.limit
    }

    /// The approximate bytes the records may take together (the newest is kept even when it
    /// alone is above this).
    pub fn budget(&self) -> usize {
        self.budget
    }

    /// Change the byte budget; records beyond it are dropped, oldest first, the newest kept.
    pub fn set_budget(&mut self, budget: usize) {
        self.budget = budget;
        self.trim();
    }

    /// Drop the oldest records beyond the count limit or the byte budget, never the newest.
    fn trim(&mut self) {
        while self.records.len() > self.limit
            || (self.bytes > self.budget && self.records.len() > 1)
        {
            if let Some((_, dropped)) = self.records.pop_front() {
                self.bytes = self.bytes.saturating_sub(dropped.approx_bytes());
            } else {
                break;
            }
        }
    }

    /// The approximate bytes the records held take now.
    pub fn bytes(&self) -> usize {
        self.bytes
    }

    /// The number of records held.
    pub fn len(&self) -> usize {
        self.records.len()
    }

    /// Whether the journal holds none.
    pub fn is_empty(&self) -> bool {
        self.records.is_empty()
    }

    /// Keep the record of the block at `height`; the oldest records beyond the count limit or the
    /// byte budget are dropped, never the one just kept.
    pub fn push(&mut self, height: u32, undo: BlockUndo) {
        self.bytes = self.bytes.saturating_add(undo.approx_bytes());
        self.records.push_back((height, undo));
        self.trim();
    }

    /// The newest record held, with its height.
    pub fn newest(&self) -> Option<(u32, &BlockUndo)> {
        self.records.back().map(|(height, undo)| (*height, undo))
    }

    /// An empty journal with the same count limit and byte budget.
    pub fn emptied(&self) -> Journal {
        Journal::bounded(self.limit, self.budget)
    }

    /// The record of the block at `height`, if the journal holds it.
    pub fn get(&self, height: u32) -> Option<&BlockUndo> {
        self.records
            .binary_search_by_key(&height, |(held, _)| *held)
            .ok()
            .and_then(|index| self.records.get(index))
            .map(|(_, undo)| undo)
    }

    /// Take the record of the block at `height` if it is the newest one held.
    pub fn pop(&mut self, height: u32) -> Option<BlockUndo> {
        match self.records.back() {
            Some((newest, _)) if *newest == height => {
                let (_, undo) = self.records.pop_back()?;
                self.bytes = self.bytes.saturating_sub(undo.approx_bytes());
                Some(undo)
            }
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use heartwood_crypto::blocks::BlockId;
    use heartwood_primitives::Address;

    use super::*;
    use crate::machine::Tip;
    use crate::round_state::RoundState;
    use crate::undo::UndoLog;

    /// A record whose payout image names `accounts` absent accounts: plain values.
    fn record(byte: u8, accounts: u8) -> BlockUndo {
        let images: BTreeMap<_, _> = (0..accounts)
            .map(|n| (Address::from_bytes([n.wrapping_add(1); 32]), None))
            .collect();
        BlockUndo {
            transactions: Vec::new(),
            payout: UndoLog::from_images(
                images,
                BTreeMap::new(),
                BTreeMap::new(),
                BTreeMap::new(),
                crate::undo::SupplyImage::None,
            ),
            round_start: None,
            round: RoundState::new(),
            missed: Vec::new(),
            tip: Tip {
                height: 0,
                id: BlockId::from_bytes([0; 32]),
                timestamp: 0,
            },
            block: BlockId::from_bytes([byte; 32]),
            tally: None,
            rules: None,
            layers: false,
        }
    }

    #[test]
    fn the_byte_budget_drops_the_oldest_records_and_never_the_newest() {
        let weight = record(1, 4).approx_bytes();
        // Room for two records of this size, not three.
        let mut journal = Journal::bounded(100, weight.saturating_mul(2).saturating_add(1));
        for height in 2..=4 {
            journal.push(height, record(u8::try_from(height).unwrap(), 4));
        }
        assert_eq!(journal.len(), 2);
        assert_eq!(journal.newest().map(|(height, _)| height), Some(4));
        assert!(journal.bytes() <= journal.budget());
        assert!(journal.get(2).is_none() && journal.get(3).is_some());
        // One record alone above the budget stays.
        let mut tiny = Journal::bounded(100, 1);
        tiny.push(2, record(1, 4));
        tiny.push(3, record(2, 4));
        assert_eq!(tiny.len(), 1);
        assert_eq!(tiny.newest().map(|(height, _)| height), Some(3));
    }

    /// A ledger whose supply holds ROOT and `assets - 1` other assets.
    fn ledger_with_assets(assets: usize) -> crate::ledger::Ledger {
        let mut ledger = crate::ledger::Ledger::new();
        let mut counters = vec![(
            heartwood_primitives::AssetId::ROOT,
            crate::supply::SupplyCounters {
                root: Some(crate::supply::RootCounters::default()),
                ..crate::supply::SupplyCounters::default()
            },
        )];
        for n in 1..assets {
            let mut id = [0_u8; 32];
            id[..8].copy_from_slice(&u64::try_from(n).unwrap().to_le_bytes());
            counters.push((
                heartwood_primitives::AssetId::from_bytes(id),
                crate::supply::SupplyCounters::default(),
            ));
        }
        *ledger.parts_mut().supply =
            crate::supply::SupplyLedger::from_counters(counters).expect("counters");
        ledger
    }

    /// A record whose `transactions` logs each hold the before-image of ROOT's counters of `ledger`
    /// (what a live scope keeps).
    fn record_with_touched_counters(
        byte: u8,
        transactions: usize,
        ledger: &crate::ledger::Ledger,
    ) -> BlockUndo {
        let mut undo = record(byte, 0);
        for _ in 0..transactions {
            let mut log = UndoLog::new();
            log.capture_supply(ledger.supply(), &heartwood_primitives::AssetId::ROOT);
            undo.transactions.push(log);
        }
        undo
    }

    /// A record whose `transactions` logs each hold a whole-supply image of `ledger` (what a record
    /// of form 1 read back from a store holds).
    fn record_with_whole_images(
        byte: u8,
        transactions: usize,
        ledger: &crate::ledger::Ledger,
    ) -> BlockUndo {
        let mut undo = record(byte, 0);
        for _ in 0..transactions {
            undo.transactions.push(UndoLog::from_images(
                BTreeMap::new(),
                BTreeMap::new(),
                BTreeMap::new(),
                BTreeMap::new(),
                crate::undo::SupplyImage::Full(ledger.supply().clone()),
            ));
        }
        undo
    }

    #[test]
    fn the_byte_budget_counts_the_real_number_of_assets_in_a_whole_supply_image() {
        // A supply image weighed a flat 1 KiB, so a block of 100 transactions on a ledger
        // of 1,000 assets was counted as about 100 KiB while it holds about 100 x 1,000 counters,
        // and the budget never trimmed.
        let few = ledger_with_assets(2);
        let many = ledger_with_assets(1_000);
        let light = record_with_whole_images(1, 100, &few).approx_bytes();
        let heavy = record_with_whole_images(1, 100, &many).approx_bytes();
        assert!(
            heavy >= 100 * 1_000 * 160,
            "the weight counts every asset of every image: {heavy}"
        );
        assert!(heavy > 100 * light, "{heavy} against {light}");
        // The bound: a journal with room for three light records keeps no more than that of the
        // heavy ones (the newest alone is always kept).
        let budget = light.saturating_mul(3);
        let mut journal = Journal::bounded(5_300, budget);
        for height in 2..=20 {
            journal.push(height, record_with_whole_images(1, 100, &many));
        }
        assert_eq!(
            journal.len(),
            1,
            "one heavy record exceeds the budget; the newest stays"
        );
        let mut journal = Journal::bounded(5_300, heavy.saturating_mul(3));
        for height in 2..=20 {
            journal.push(height, record_with_whole_images(1, 100, &many));
        }
        assert_eq!(journal.len(), 3);
        assert!(journal.bytes() <= journal.budget());
    }

    #[test]
    fn a_live_log_weighs_the_counters_it_touched_not_the_assets_that_exist() {
        // The weight of a block's undo does not grow with the number of assets.
        let few = ledger_with_assets(2);
        let many = ledger_with_assets(1_000);
        let light = record_with_touched_counters(1, 100, &few).approx_bytes();
        let heavy = record_with_touched_counters(1, 100, &many).approx_bytes();
        assert_eq!(light, heavy);
        // One counter row of the 1,000 assets, not all of them, is what each log holds.
        assert!(heavy < 100 * 1_000 * 160 / 100);
        let mut journal = Journal::bounded(5_300, heavy.saturating_mul(3));
        for height in 2..=20 {
            journal.push(height, record_with_touched_counters(1, 100, &many));
        }
        assert_eq!(journal.len(), 3, "the budget trims by the touched counters");
        assert!(journal.bytes() <= journal.budget());
    }

    #[test]
    fn the_count_limit_still_applies_and_a_pop_gives_the_bytes_back() {
        let mut journal = Journal::bounded(2, JOURNAL_BYTES);
        for height in 2..=5 {
            journal.push(height, record(1, 1));
        }
        assert_eq!(journal.len(), 2);
        let held = journal.bytes();
        assert_eq!(held, record(1, 1).approx_bytes() * 2);
        assert!(journal.pop(4).is_none(), "only the newest is taken");
        assert!(journal.pop(5).is_some());
        assert_eq!(journal.len(), 1);
        assert_eq!(journal.bytes(), held / 2);
        assert!(journal.pop(4).is_some());
        assert!(journal.is_empty());
        assert_eq!(journal.bytes(), 0);
    }

    #[test]
    fn a_smaller_budget_trims_at_once() {
        let mut journal = Journal::new(100);
        for height in 2..=6 {
            journal.push(height, record(1, 8));
        }
        assert_eq!(journal.len(), 5);
        journal.set_budget(record(1, 8).approx_bytes() * 2);
        assert_eq!(journal.len(), 2);
        assert!(journal.get(4).is_none() && journal.get(5).is_some());
    }

    #[test]
    fn a_record_is_found_by_its_height_and_an_emptied_journal_keeps_the_limits() {
        let mut journal = Journal::bounded(3, 1_000_000);
        for height in [2, 3, 5, 6] {
            journal.push(height, record(u8::try_from(height).unwrap(), 1));
        }
        // The oldest went at the count limit; the heights held are 3, 5 and 6.
        assert!(journal.get(2).is_none());
        assert_eq!(
            journal.get(3).map(|undo| undo.block),
            Some(BlockId::from_bytes([3; 32]))
        );
        assert!(journal.get(4).is_none());
        assert_eq!(
            journal.get(6).map(|undo| undo.block),
            Some(BlockId::from_bytes([6; 32]))
        );
        assert!(journal.get(7).is_none());
        let empty = journal.emptied();
        assert!(empty.is_empty());
        assert_eq!(
            (empty.limit(), empty.budget(), empty.bytes()),
            (3, 1_000_000, 0)
        );
    }

    #[test]
    fn equal_records_make_equal_journals() {
        let mut a = Journal::new(10);
        let mut b = Journal::new(10);
        a.push(2, record(1, 2));
        b.push(2, record(1, 2));
        assert_eq!(a, b);
    }

    // ===== proptest fuzz: journal invariants =====
    use proptest::prelude::*;

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(64))]

        #[test]
        fn push_pop_roundtrip_invariants(
            heights in proptest::collection::vec(2u32..500, 1..20),
            // Positive count limits only: Journal::trim drops the last record at limit 0.
            limit in 1usize..25,
            budget in 5_000usize..1_000_000,
        ) {
            let mut sorted = heights;
            sorted.sort_unstable();
            sorted.dedup();
            if sorted.is_empty() { return Ok(()); }

            let mut journal = Journal::bounded(limit, budget);
            let pushed: Vec<(u32, BlockUndo)> = sorted
                .iter()
                .enumerate()
                .map(|(i, height)| (*height, record(u8::try_from(i % 256).unwrap(), 1)))
                .collect();

            for (height, undo) in &pushed {
                journal.push(*height, undo.clone());
            }

            // Expected retained entries: newest `limit` entries that fit the byte budget,
            // with the newest always kept.
            let weight = pushed[0].1.approx_bytes();
            let by_budget = budget.checked_div(weight).unwrap_or(1).max(1);
            let keep = pushed.len().min(limit).min(by_budget);
            prop_assert_eq!(journal.len(), keep);

            // Compare popped heights and records with the expected retained entries in reverse.
            let retained = &pushed[pushed.len().saturating_sub(keep)..];
            for (height, undo) in retained.iter().rev() {
                let popped = journal.pop(*height).expect("pop of newest must succeed");
                prop_assert_eq!(popped, undo.clone());
            }
            prop_assert!(journal.is_empty());
        }

        #[test]
        fn pop_of_wrong_height_is_a_noop(
            heights in proptest::collection::vec(2u32..100, 1..10),
            wrong in 0u32..100,
        ) {
            let mut sorted = heights;
            sorted.sort_unstable();
            sorted.dedup();
            let Some(&tip) = sorted.last() else { return Ok(()); };

            let mut journal = Journal::bounded(100, 1_000_000);
            for (i, height) in sorted.iter().enumerate() {
                journal.push(*height, record(u8::try_from(i % 256).unwrap(), 1));
            }
            let before = journal.clone();
            let wrong = if wrong == tip { wrong.wrapping_add(1) } else { wrong };
            prop_assert!(journal.pop(wrong).is_none());
            prop_assert_eq!(journal, before);
        }
    }
}
