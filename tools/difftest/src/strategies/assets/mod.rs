//! The strategies of the asset operations' sequences (the differential level L1-D).
//!
//! A [`Gen`] draws one transaction at a time, as a description in the form of the vectors'
//! README (`kind`, `sender`, `nonce`, `fee`, `body`) with the context it is applied in (`height`,
//! `slot`, `finalized_height`, `paused`). It draws a description, never bytes: the model builds the
//! bytes, with keys and signatures from the key pool, and gives them to the production rules. Here
//! nothing is signed, edited or cut.
//!
//! The generator keeps a small shadow of the chain (the next nonce of each account, the assets
//! created, what each account holds of them, who holds the authority) and learns it from the
//! model's own answers ([`Gen::observe`]): a refused transaction changes nothing, an accepted one
//! moves the nonce and the balances the answer lists. The shadow only steers the draw towards
//! operations that mean something at the state; both implementations judge whatever is drawn, so a
//! wrong guess is an ordinary refusal, and the draw also aims at the refusals on purpose (an
//! amount above the balance, an account that is not the holder).
//!
//! Draws are reproducible: the same seed and class give the same sequence of descriptions given
//! the same answers. The classes follow the milestones: [`Class::Assets`] (AC-1) here, and
//! [`Class::TimeLock`], [`Class::Htlc`] and [`Class::Swap`] in their own files.

pub mod asset_ops;
pub mod htlc;
pub mod swap;
pub mod time_lock;

use std::collections::BTreeMap;

use serde_json::{Value, json};

/// The accounts of a sequence's state have the labels `a0`, `a1`, ...: the most a draw uses.
pub const MAX_ACCOUNTS: usize = 12;

/// The fewest accounts of a sequence's state.
pub const MIN_ACCOUNTS: usize = 3;

/// The ROOT each account is given in the state of a sequence, in base units.
pub const FUNDING: &str = "1000000000000000000000";

/// The nonce every account has before its first transaction: the next one is one more.
pub const START_NONCE: u64 = 5;

/// The class of operations a sequence draws from, one per milestone's operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Class {
    /// Creation, metadata, authority, exit, and `TRANSFER` and `BURN` of other assets (AC-1).
    Assets,
    /// Time-locked transfers and claims (AC-2).
    TimeLock,
    /// Hash time-locked locks, claims and refunds (AC-3).
    Htlc,
    /// Swaps (AC-4).
    Swap,
}

impl Class {
    /// Every class, in milestone order.
    pub const ALL: [Class; 4] = [Class::Assets, Class::TimeLock, Class::Htlc, Class::Swap];

    /// The name the reports print: `assets`, `time_lock`, `htlc`, `swap`.
    pub fn name(self) -> &'static str {
        match self {
            Class::Assets => "assets",
            Class::TimeLock => "time_lock",
            Class::Htlc => "htlc",
            Class::Swap => "swap",
        }
    }

    /// The milestone that adds the class's operations: 1 to 4.
    pub fn milestone(self) -> u8 {
        match self {
            Class::Assets => 1,
            Class::TimeLock => 2,
            Class::Htlc => 3,
            Class::Swap => 4,
        }
    }

    /// The class named `name`.
    pub fn parse(name: &str) -> Option<Class> {
        Class::ALL.into_iter().find(|class| class.name() == name)
    }

    /// Whether the strategies of the class are written. The classes of milestones that are not
    /// built into the harness report no implementation instead of drawing nothing.
    pub fn built(self) -> bool {
        match self {
            Class::Assets => true,
            Class::TimeLock => time_lock::BUILT,
            Class::Htlc => htlc::BUILT,
            Class::Swap => swap::BUILT,
        }
    }

    /// The transaction kinds the class's sequences draw, for the per-kind counts of a report.
    pub fn kinds(self) -> &'static [&'static str] {
        match self {
            Class::Assets => asset_ops::KINDS,
            Class::TimeLock => time_lock::KINDS,
            Class::Htlc => htlc::KINDS,
            Class::Swap => swap::KINDS,
        }
    }
}

/// A small reproducible generator (SplitMix64): the same seed gives the same draws on every
/// machine, with no dependency.
#[derive(Debug, Clone)]
pub struct Rng(u64);

impl Rng {
    /// A generator for `seed` and the stream `stream` (a class, a sequence index).
    pub fn new(seed: u64, stream: u64) -> Rng {
        let mut rng = Rng(seed ^ stream.wrapping_mul(0x9e37_79b9_7f4a_7c15));
        // Mix the start so that neighbouring seeds give unrelated sequences.
        rng.bits();
        rng
    }

    /// The next 64 bits.
    pub fn bits(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    /// A number below `bound` (0 when `bound` is 0).
    pub fn below(&mut self, bound: u64) -> u64 {
        if bound == 0 { 0 } else { self.bits() % bound }
    }

    /// An index below `len` (0 when `len` is 0).
    pub fn index(&mut self, len: usize) -> usize {
        usize::try_from(self.below(u64::try_from(len).unwrap_or(u64::MAX))).unwrap_or(0)
    }

    /// `true` with the chance `numerator` in `denominator`.
    pub fn chance(&mut self, numerator: u64, denominator: u64) -> bool {
        self.below(denominator) < numerator
    }

    /// One of `items`, `None` when there is none.
    pub fn pick<'a, T>(&mut self, items: &'a [T]) -> Option<&'a T> {
        items.get(self.index(items.len()))
    }

    /// A hexadecimal text of `bytes` bytes.
    pub fn hex(&mut self, bytes: usize) -> String {
        let mut out = String::with_capacity(bytes * 2);
        let mut word = 0_u64;
        for i in 0..bytes {
            if i % 8 == 0 {
                word = self.bits();
            }
            out.push_str(&format!("{:02x}", word & 0xff));
            word >>= 8;
        }
        out
    }
}

/// One drawn transaction: its description and the context it is applied in.
#[derive(Debug, Clone, PartialEq)]
pub struct Draw {
    /// The kind of the transaction (`kind` of the description).
    pub kind: &'static str,
    /// The description, in the form of the vectors' README.
    pub description: Value,
    /// The context: `height`, `slot`, `finalized_height`, `paused`.
    pub context: Value,
}

/// An asset the sequence created, as the generator's shadow knows it.
#[derive(Debug, Clone)]
pub struct Asset {
    /// The id in the description's form (`native:<creator label>:<nonce>`).
    pub label: String,
    /// The id as 64 hexadecimal digits, as the model reports it.
    pub id: String,
    /// The account that created it.
    pub creator: String,
    /// The decimals the creation named (ROOT's are 18).
    pub decimals: u32,
    /// What each account holds of it, as far as the answers have shown.
    pub held: BTreeMap<String, u128>,
    /// The account that holds the authority, as far as the answers have shown.
    pub authority: Option<String>,
    /// The account a proposal names, if one is pending.
    pub pending: Option<String>,
    /// Whether the authority was renounced.
    pub renounced: bool,
}

/// The generator's shadow of the chain and its draws.
#[derive(Debug, Clone)]
pub struct Gen {
    /// The random source.
    pub rng: Rng,
    /// The class.
    pub class: Class,
    /// The accounts' labels.
    pub accounts: Vec<String>,
    /// The next nonce of each account.
    pub nonces: BTreeMap<String, u64>,
    /// The assets created in the sequence, in order.
    pub assets: Vec<Asset>,
    /// The height of the next transaction's block.
    pub height: u32,
    /// The slot of the next block.
    pub slot: u32,
    /// How many names and tokens have been drawn (names stay different).
    pub serial: u64,
    /// The escrow ids and offers the class's strategies learn from the answers.
    pub learned: Vec<Value>,
    /// Whether the draw of an authority acceptance or cancellation works on an asset that has a proposal
    /// pending, when one has (the asset mix sets it for the one draw it steers; it is off in a sequence).
    pub focus_pending: bool,
    /// Whether the draw of an operation of an asset's authority works on an asset whose authority is not
    /// renounced, when one is (set by the asset mix like [`Gen::focus_pending`]).
    pub focus_live: bool,
    /// Whether the draw of a claim or a refund works on a lock that can be claimed or refunded now (by
    /// `slot` and `finalized`), when one can (the asset mix sets it for the one draw it steers).
    pub focus_lock: bool,
    /// Whether the draw of an authority operation is made by an account that does not hold the authority, and
    /// a claim or a refund by one that is not the lock's party, so that it is refused (the asset mix sets it
    /// for the one draw it steers towards a refusal).
    pub want_refusal: bool,
    /// The finalized height the next block is judged under, when the generator is stood at a chain's block.
    pub finalized: u32,
}

impl Gen {
    /// A generator for sequence number `sequence` of `class` under `seed`: 3 to 12 accounts.
    pub fn new(seed: u64, class: Class, sequence: u64) -> Gen {
        let mut rng = Rng::new(
            seed,
            sequence
                .wrapping_mul(8)
                .wrapping_add(class.milestone().into()),
        );
        let count = MIN_ACCOUNTS + rng.index(MAX_ACCOUNTS - MIN_ACCOUNTS + 1);
        let accounts: Vec<String> = (0..count).map(|i| format!("a{i}")).collect();
        let nonces = accounts
            .iter()
            .map(|label| (label.clone(), START_NONCE + 1))
            .collect();
        Gen {
            rng,
            class,
            accounts,
            nonces,
            assets: Vec::new(),
            height: 10,
            slot: 10,
            serial: 0,
            learned: Vec::new(),
            focus_pending: false,
            focus_live: false,
            focus_lock: false,
            want_refusal: false,
            finalized: 0,
        }
    }

    /// The steps that build the state a sequence starts from (the vectors' scenario steps): every
    /// account funded with ROOT and given a key and the starting nonce, and the block producer.
    pub fn setup(&self) -> Vec<Value> {
        let mut steps = Vec::new();
        for label in &self.accounts {
            steps.push(json!({ "fund": { "account": label, "amount": FUNDING } }));
        }
        for label in &self.accounts {
            steps
                .push(json!({ "auth": { "account": label, "kind": "key", "nonce": START_NONCE } }));
        }
        steps.push(json!({ "fund": { "account": "forger", "amount": "0" } }));
        steps
    }

    /// Stand the generator at a chain's block: the next context it draws is the block at `height` + 1, in
    /// about `slot` + 1 (the draws build their relative numbers, the unlock slots and the expiry heights, from
    /// them).
    pub fn steer_to(&mut self, height: u32, slot: u32) {
        self.height = height;
        self.slot = slot;
    }

    /// A fresh name or token number.
    pub fn serial(&mut self) -> u64 {
        self.serial += 1;
        self.serial
    }

    /// One of the accounts.
    pub fn account(&mut self) -> String {
        let accounts = self.accounts.clone();
        self.rng.pick(&accounts).cloned().unwrap_or_default()
    }

    /// One of the accounts that is not `not`.
    pub fn other(&mut self, not: &str) -> String {
        let others: Vec<String> = (self.accounts.iter())
            .filter(|label| label.as_str() != not)
            .cloned()
            .collect();
        self.rng.pick(&others).cloned().unwrap_or_default()
    }

    /// The next nonce of `account`.
    pub fn nonce(&self, account: &str) -> u64 {
        self.nonces.get(account).copied().unwrap_or(START_NONCE + 1)
    }

    /// The context of the next block: the height and the slot move on (a slot is sometimes
    /// missed), the finalized height trails the height, and the chain is rarely paused.
    pub fn context(&mut self) -> Value {
        self.height += 1;
        self.slot = self
            .slot
            .saturating_add(1 + u32::from(self.rng.chance(1, 5)));
        let finalized = self
            .height
            .saturating_sub(1 + u32::try_from(self.rng.below(4)).unwrap_or(0));
        json!({
            "height": self.height,
            "slot": self.slot,
            "finalized_height": finalized,
            "paused": self.rng.chance(1, 20),
        })
    }

    /// The description of a transaction of `kind` by `sender` with `body`.
    pub fn description(&self, kind: &str, sender: &str, body: Value) -> Value {
        json!({
            "kind": kind,
            "sender": sender,
            "nonce": self.nonce(sender),
            "fee": "auto",
            "body": body,
        })
    }

    /// An amount for a holder of `held`: mostly within it, sometimes all of it, one more than it,
    /// zero or the largest amount a transaction takes.
    pub fn amount(&mut self, held: u128) -> u128 {
        match self.rng.below(12) {
            0 => 0,
            1 => held,
            2 => held.saturating_add(1),
            3 => u128::from(u64::MAX),
            4 => 1,
            _ => {
                // Mostly a positive amount within what is held (a zero is the 1-in-12 draw above).
                let bound = u64::try_from(held.min(u128::from(u64::MAX))).unwrap_or(u64::MAX);
                u128::from(self.rng.below(bound.max(1))) + 1
            }
        }
    }

    /// An amount in whole units of an asset of `decimals`, for a holder of `held` base units: a
    /// few whole units within what is held, now and then one base unit short of a whole unit (an
    /// entry below the least) or one more than is held.
    pub fn whole_amount(&mut self, decimals: u32, held: u128) -> u128 {
        let unit = 10_u128.checked_pow(decimals).unwrap_or(1);
        match self.rng.below(12) {
            0 => unit.saturating_sub(1),
            1 => held.saturating_add(1),
            _ => {
                let units = (held / unit).clamp(1, 1_000);
                unit.saturating_mul(
                    1 + u128::from(self.rng.below(u64::try_from(units).unwrap_or(1))),
                )
            }
        }
    }

    /// An amount that can be applied by a holder of `held`: whole units of an asset of `decimals`, at most
    /// what is held (the whole of a holding below one unit), and never zero. For the draws the asset mix
    /// means to be applied.
    pub fn viable_amount(&mut self, decimals: u32, held: u128) -> u128 {
        let unit = 10_u128.checked_pow(decimals).unwrap_or(1);
        let units = held / unit;
        if units == 0 {
            return held.max(1);
        }
        let bound = u64::try_from(units.min(1_000)).unwrap_or(1);
        unit.saturating_mul(1 + u128::from(self.rng.below(bound)))
    }

    /// The decimals of the asset `label` (`ROOT` or one the sequence created).
    pub fn decimals_of(&self, label: &str) -> u32 {
        (self.assets.iter())
            .find(|asset| asset.label == label)
            .map_or(18, |asset| asset.decimals)
    }

    /// What `account` holds of `asset` according to the shadow.
    pub fn held(&self, asset: &Asset, account: &str) -> u128 {
        asset.held.get(account).copied().unwrap_or(0)
    }

    /// Draw the next transaction of the class, or `None` when the class has no strategy.
    pub fn draw(&mut self) -> Option<Draw> {
        match self.class {
            Class::Assets => asset_ops::draw(self),
            Class::TimeLock => time_lock::draw(self),
            Class::Htlc => htlc::draw(self),
            Class::Swap => swap::draw(self),
        }
    }

    /// Draw a transaction of the kind `kind` (one of the kinds of the milestones' classes), with
    /// the strategy of the milestone that adds it; `None` for another name.
    pub fn draw_kind(&mut self, kind: &'static str) -> Option<Draw> {
        match crate::ac_vectors::milestone_of_kind(kind)? {
            1 => asset_ops::draw_of(self, kind),
            2 => time_lock::draw_of(self, kind),
            3 => htlc::draw_of(self, kind),
            _ => swap::draw_of(self, kind),
        }
    }

    /// Learn from the model's answer to the draw `draw`: an accepted transaction moves the
    /// sender's nonce and the balances the answer lists, and creates the asset it names.
    pub fn observe(&mut self, draw: &Draw, answer: &Value) {
        if answer["result"]["ok"] != true {
            return;
        }
        if let Some(sender) = draw.description["sender"].as_str() {
            let next = self.nonce(sender) + 1;
            self.nonces.insert(sender.to_owned(), next);
        }
        asset_ops::learn(self, draw, answer);
        // A class draws the operations of the milestones before it as well (the asset mix draws every
        // type of a milestone), so it learns what their answers show; each learner reads its own kinds only.
        let milestone = self.class.milestone();
        if milestone >= 2 {
            time_lock::learn(self, draw, answer);
        }
        if milestone >= 3 {
            htlc::learn(self, draw, answer);
        }
        if milestone >= 4 {
            swap::learn(self, draw, answer);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_same_seed_draws_the_same_values_and_another_seed_does_not() {
        let draw = |seed| {
            let mut rng = Rng::new(seed, 0);
            (0..8).map(|_| rng.bits()).collect::<Vec<_>>()
        };
        assert_eq!(draw(1), draw(1));
        assert_ne!(draw(1), draw(2));
        let mut rng = Rng::new(7, 3);
        assert_eq!(rng.below(0), 0);
        assert!((0..100).all(|_| rng.below(5) < 5));
        assert_eq!(rng.hex(5).len(), 10);
    }

    #[test]
    fn a_sequence_has_three_to_twelve_accounts_and_its_setup_funds_them_all() {
        for sequence in 0..40 {
            let g = Gen::new(11, Class::Assets, sequence);
            assert!((MIN_ACCOUNTS..=MAX_ACCOUNTS).contains(&g.accounts.len()));
            let steps = g.setup();
            let funded = steps.iter().filter(|s| s.get("fund").is_some()).count();
            assert_eq!(funded, g.accounts.len() + 1);
            assert_eq!(
                steps.iter().filter(|s| s.get("auth").is_some()).count(),
                g.accounts.len()
            );
        }
    }

    #[test]
    fn the_classes_are_named_by_their_milestone() {
        for class in Class::ALL {
            assert_eq!(Class::parse(class.name()), Some(class));
        }
        assert_eq!(
            Class::ALL.map(Class::milestone),
            [1, 2, 3, 4],
            "one class per milestone"
        );
        assert!(Class::Assets.built());
    }
}
