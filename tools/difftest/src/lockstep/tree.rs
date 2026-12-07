//! The held tree of a node at the header level: the two-tip plans (`difftest finality compare
//! twotip`) and the partition chains (`difftest finality compare partition`), each run through the
//! crates of the release and through the finality reference (`tools/finality-ref`) header by header.
//!
//! A chain here is made of headers with plain values only: a 32-byte id built from the header's
//! slot, producer and height, its parent's id, its height, slot and producer, and the two finality
//! fields `MHPF` and `MHP`. There is no key, no signature, no body and no state machine; each header
//! is one the honest builder makes for its branch (the producer's highest signed height, the
//! expected prevoted height of the branch), and the second header of a two-tip is the legal double
//! sign of the forger's misbehaviour mode at the header level: the same slot and producer, the
//! `MHPF` of the first, the `MHP` its own branch expects.
//!
//! A view is one node: it holds every header delivered to it, the tally of each header's branch,
//! its chain from the genesis block to its tip, the book of the blocks it holds by slot and
//! producer, and its floor (the highest finalized height its chain has had) with the block at it.
//! On each delivered header the view, in this order:
//!
//! 1. judges rules 1, 2 and 3 of `docs/finality.md` section 5 on the header's branch (the network
//!    enforces finality from height 2), with the block processor's functions for rules 2 and 3
//!    (`heartwood_blockchain::processor::finality_rules`);
//! 2. applies it to the tally of its branch (`heartwood_finality::Tally`);
//! 3. notes it in the pair book (`heartwood_finality::demotion::PairBook`): a second header for one
//!    slot and producer makes both pair members, and the pair is read by the evidence predicate
//!    (`heartwood_finality::contradicting`);
//! 4. compares a header that is not a pair member with its tip (`fork_choice::prefer_in`, the
//!    enforced form) and takes it when the comparison says so;
//! 5. when its tip is a pair member, takes it back with each parent that is one
//!    (`demotion::reverted_count`) and re-selects its tip among the eligible leaves it holds
//!    (`demotion::reselect_candidates`, `demotion::demotion_reselect`), as the node's demotion does.
//!
//! A two-tip may name a second forger: the producer's key then runs in two forgers, each with a signing
//! record of its own that follows `docs/finality.md` section 12 literally (`MHPF` = `max(record,
//! own_latest)`); the first signs the slot's first header, the second the second header and the later
//! slots the plan names ([`Forger`]). The views of such a run also name, at each delivery, the held
//! headers of the producer in other slots that the delivered header contradicts (a pair across slots,
//! which the node's pair book, by slot and producer, does not hold).
//!
//! What a view holds after each step is a JSON record; `twotip_compare.py` runs the same operations
//! through `finality_ref` (the tally, `validity.header_validity`, `evidence.contradicting`,
//! `forkchoice.prefer_in`, `forkchoice.demotion`, `forkchoice.reselect_candidates`,
//! `forkchoice.demotion_reselect`) and answers its own records, and every record is compared. The
//! reference also judges the builder: each header's parent, height, producer, `MHPF` and `MHP` are
//! what its own views say they must be.

use std::collections::BTreeMap;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use heartwood_blockchain::processor::finality_rules::{
    ChainBlock, check_floor, check_prevoted, latest_within_reach,
};
use heartwood_crypto::blocks::BlockId;
use heartwood_finality::demotion::{
    HeldBlock, HeldLeaf, Noted, PairBook, Place, SlotKey, TipState, demotion_reselect,
    reselect_candidates, reverted_count,
};
use heartwood_finality::fork_choice::{Mode, Preference, TipView, prefer_in};
use heartwood_finality::{HeaderVotes, Params, Tally, contradicting};
use heartwood_primitives::Address;
use serde_json::{Value, json};

use super::finality_cmd::account;
use super::slots::MAX_ROUNDS;
use crate::n1::Res;
use crate::n1::rng::Rng;

/// The format of a two-tip plan file.
pub const PLAN_FORMAT: &str = "heartwood-fin-twotip/1";

/// The seated set sizes a plan may name.
pub const SEAT_SIZES: [u8; 4] = [4, 7, 10, 53];

/// A block id at the header level: plain bytes.
pub type Id = [u8; 32];

/// The genesis block's id.
pub const GENESIS: Id = {
    let mut b = [0u8; 32];
    b[0] = b'G';
    b
};

/// The height of the genesis block (the anchor of every tally here).
pub const GENESIS_HEIGHT: u32 = 1;

/// The id of a header: `H`, whether it is the second header of its slot, then slot, producer and
/// height, big-endian; zeros after.
pub fn header_id(second: bool, slot: u32, producer: u32, height: u32) -> Id {
    let mut b = [0u8; 32];
    b[0] = b'H';
    b[1] = u8::from(second);
    b[2..6].copy_from_slice(&slot.to_be_bytes());
    b[6..10].copy_from_slice(&producer.to_be_bytes());
    b[10..14].copy_from_slice(&height.to_be_bytes());
    b
}

fn hex(bytes: &[u8]) -> String {
    heartwood_primitives::hex::encode(bytes)
}

fn number_of(a: &Address) -> Option<u32> {
    let b = a.as_bytes();
    if b.get(..28)?.iter().any(|x| *x != 0) {
        return None;
    }
    Some(u32::from_be_bytes(b.get(28..)?.try_into().ok()?))
}

/// The producer of `slot` among `seats` validators numbered 1 to `seats`: the forging order is the
/// same in every round, the validator at the slot's index in the round (`slot mod seats`).
pub fn producer_of(slot: u32, seats: u8) -> u32 {
    1 + slot % u32::from(seats.max(1))
}

/// The tally's parameters of a seated set of `seats`.
pub fn params_of(seats: u8) -> Params {
    if seats == 53 {
        Params::iceroot()
    } else {
        Params::scaled(seats)
    }
}

// ---------------------------------------------------------------------------------------------
// The plan

/// Which signing record of its producer signs a header.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default)]
pub enum Forger {
    /// The harness's convention for a producer with one forger: its record is the highest height it
    /// signed on any chain, and the `MHPF` of its next header is that height.
    #[default]
    Only,
    /// The first of two forgers running one validator's key: its own record, which follows
    /// `docs/finality.md` section 12 literally (`prev = max(record.height, own_latest)`, the record's
    /// height the last it signed).
    First,
    /// The second of the two forgers: a record of its own that starts from the chain its relay shows
    /// when it signs the second header of the two-tip, and follows section 12 literally from then on.
    Second,
}

impl Forger {
    /// The name in a plan and in the reference's request; `None` for the convention.
    pub fn name(self) -> Option<&'static str> {
        match self {
            Forger::Only => None,
            Forger::First => Some("first"),
            Forger::Second => Some("second"),
        }
    }

    /// The record a header signed this way is noted in (the convention's is the first forger's).
    fn record(self) -> Forger {
        match self {
            Forger::Second => Forger::Second,
            Forger::Only | Forger::First => Forger::First,
        }
    }
}

/// One two-tip of a plan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TwoTip {
    /// The slot whose producer signs two headers.
    pub slot: u32,
    /// The slot's producer, as the plan names it (checked against the slot).
    pub producer: u32,
    /// `true`: the second header has the parent of the first; `false`: the parent's parent.
    pub sibling: bool,
    /// The next header made is built on the second header.
    pub child_on_second: bool,
    /// `true`: the second header is signed by a second forger running the producer's key, under a
    /// signing record of its own ([`Forger::Second`]); `false` (the default, every plan before it):
    /// the harness's convention ([`Forger::Only`]).
    pub second_forger: bool,
    /// With `second_forger`: which of the two forgers signs each later slot of the producer, in
    /// order; the last one named signs every slot after the list. Empty without `second_forger`; a
    /// plan that names none gets `[Second]`.
    pub later: Vec<Forger>,
    /// Read at the state level only: an `EVIDENCE` the state refuses because its accused is jailed
    /// or withheld is offered again in each later round (the relay's observer keeps such an
    /// evidence for the release); `false` (the default, every plan before it): it is offered once.
    pub offered_again: bool,
}

impl TwoTip {
    /// The forger that signs the producer's `n`-th slot after the two-tip (from 0).
    pub fn later_forger(&self, n: usize) -> Forger {
        self.later
            .get(n)
            .or(self.later.last())
            .copied()
            .unwrap_or(Forger::Second)
    }
}

/// A two-tip plan (`heartwood-fin-twotip/1`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TwotipPlan {
    /// The plan's id.
    pub id: String,
    /// What it shows.
    pub title: String,
    /// The rounds the chain covers (1 to 5).
    pub rounds: u32,
    /// The seated set's size (4, 7, 10 or 53).
    pub seats: u8,
    /// The two-tips, by slot.
    pub twotips: Vec<TwoTip>,
    /// The validators that forge (`None`: all); the others miss their slots.
    pub voters: Option<Vec<u32>>,
}

fn member_u32(v: &Value, what: &str) -> Res<u32> {
    v.as_u64()
        .and_then(|x| u32::try_from(x).ok())
        .ok_or_else(|| format!("{what} is not a whole number"))
}

/// The two-tips of a plan's (or a scenario's) member `twotips`: a list of objects with the members
/// `slot`, `producer`, `sibling` and `child_on_second`, and optionally `second_forger` (true or false),
/// with `second_forger` true `later` (a non-empty list of `"first"` and `"second"`), and
/// `offered_again` (true or false).
pub fn twotips_of(value: &Value) -> Res<Vec<TwoTip>> {
    let mut twotips = Vec::new();
    for (i, t) in value
        .as_array()
        .ok_or("\"twotips\" is not a list")?
        .iter()
        .enumerate()
    {
        let entry = t
            .as_object()
            .ok_or_else(|| format!("two-tip {i} is not an object"))?;
        for key in entry.keys() {
            if ![
                "slot",
                "producer",
                "sibling",
                "child_on_second",
                "second_forger",
                "later",
                "offered_again",
            ]
            .contains(&key.as_str())
            {
                return Err(format!("two-tip {i}: {key:?} is not a member"));
            }
        }
        let flag = |key: &str| -> Res<bool> {
            t[key]
                .as_bool()
                .ok_or_else(|| format!("two-tip {i}: {key:?} is not true or false"))
        };
        let second_forger = match entry.get("second_forger") {
            None => false,
            Some(_) => flag("second_forger")?,
        };
        let later = match entry.get("later") {
            None if second_forger => vec![Forger::Second],
            None => Vec::new(),
            Some(_) if !second_forger => {
                return Err(format!(
                    "two-tip {i}: \"later\" names forgers of a producer without a second forger"
                ));
            }
            Some(list) => {
                let list = list
                    .as_array()
                    .filter(|l| !l.is_empty())
                    .ok_or_else(|| format!("two-tip {i}: \"later\" is not a non-empty list"))?;
                list.iter()
                    .map(|f| match f.as_str() {
                        Some("first") => Ok(Forger::First),
                        Some("second") => Ok(Forger::Second),
                        _ => Err(format!(
                            "two-tip {i}: a later forger is \"first\" or \"second\", not {f}"
                        )),
                    })
                    .collect::<Res<Vec<Forger>>>()?
            }
        };
        twotips.push(TwoTip {
            slot: member_u32(&t["slot"], &format!("two-tip {i}: \"slot\""))?,
            producer: member_u32(&t["producer"], &format!("two-tip {i}: \"producer\""))?,
            sibling: flag("sibling")?,
            child_on_second: flag("child_on_second")?,
            second_forger,
            later,
            offered_again: match entry.get("offered_again") {
                None => false,
                Some(_) => flag("offered_again")?,
            },
        });
    }
    Ok(twotips)
}

impl TwotipPlan {
    /// Read a plan from its JSON text; every member is checked and an unknown one is refused.
    pub fn parse(text: &str) -> Res<TwotipPlan> {
        let v: Value = serde_json::from_str(text).map_err(|e| format!("not JSON: {e}"))?;
        let object = v.as_object().ok_or("a plan is a JSON object")?;
        for key in object.keys() {
            if ![
                "format", "id", "title", "rounds", "seats", "twotips", "voters",
            ]
            .contains(&key.as_str())
            {
                return Err(format!("{key:?} is not a member of a two-tip plan"));
            }
        }
        if v["format"] != json!(PLAN_FORMAT) {
            return Err(format!("the format is not {PLAN_FORMAT}"));
        }
        let text_of = |key: &str| -> Res<String> {
            v[key]
                .as_str()
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
                .ok_or_else(|| format!("{key:?} is not a text"))
        };
        let seats = member_u32(&v["seats"], "\"seats\"")?;
        let seats = u8::try_from(seats)
            .ok()
            .filter(|s| SEAT_SIZES.contains(s))
            .ok_or_else(|| format!("{seats} seats: a plan has 4, 7, 10 or 53"))?;
        let twotips = twotips_of(&v["twotips"])?;
        let voters = match v.get("voters") {
            None => None,
            Some(list) => Some(
                list.as_array()
                    .ok_or("\"voters\" is not a list")?
                    .iter()
                    .map(|p| member_u32(p, "a voter"))
                    .collect::<Res<Vec<u32>>>()?,
            ),
        };
        let plan = TwotipPlan {
            id: text_of("id")?,
            title: text_of("title")?,
            rounds: member_u32(&v["rounds"], "\"rounds\"")?,
            seats,
            twotips,
            voters,
        };
        plan.check()?;
        Ok(plan)
    }

    /// Read the plan file `path`.
    pub fn load(path: &Path) -> Res<TwotipPlan> {
        let text = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
        TwotipPlan::parse(&text).map_err(|e| format!("{}: {e}", path.display()))
    }

    /// The slots of the chain: 0 (the genesis block) to the last slot of the last round.
    pub fn end_slot(&self) -> u32 {
        self.rounds * u32::from(self.seats)
    }

    /// Whether the validator numbered `p` forges.
    pub fn forges(&self, p: u32) -> bool {
        self.voters.as_ref().is_none_or(|v| v.contains(&p))
    }

    fn check(&self) -> Res<()> {
        if !(1..=MAX_ROUNDS).contains(&self.rounds) {
            return Err(format!(
                "a chain built without a network has 1 to {MAX_ROUNDS} rounds, not {}",
                self.rounds
            ));
        }
        let n = u32::from(self.seats);
        if let Some(voters) = &self.voters {
            let mut seen = voters.clone();
            seen.sort_unstable();
            seen.dedup();
            if seen.len() != voters.len() || voters.iter().any(|p| !(1..=n).contains(p)) {
                return Err(format!(
                    "\"voters\" names validators 1 to {n}, each once: {voters:?}"
                ));
            }
        }
        let mut slots: Vec<u32> = self.twotips.iter().map(|t| t.slot).collect();
        slots.sort_unstable();
        if slots.windows(2).any(|w| w[0] == w[1]) {
            return Err("two two-tips name one slot".into());
        }
        for t in &self.twotips {
            if t.slot == 0 || t.slot >= self.end_slot() {
                return Err(format!(
                    "slot {} is outside the slots 1..{} of the chain",
                    t.slot,
                    self.end_slot()
                ));
            }
            let due = producer_of(t.slot, self.seats);
            if t.producer != due {
                return Err(format!(
                    "the plan names producer {} for slot {}, whose producer is {due}",
                    t.producer, t.slot
                ));
            }
            if !self.forges(due) {
                return Err(format!(
                    "slot {}: producer {due} is not among the voters and forges nothing",
                    t.slot
                ));
            }
            if t.second_forger
                && self
                    .twotips
                    .iter()
                    .any(|o| o.slot != t.slot && o.producer == t.producer)
            {
                return Err(format!(
                    "slot {}: producer {} has a second forger and another two-tip; a validator with two forgers has one two-tip in a plan",
                    t.slot, t.producer
                ));
            }
        }
        Ok(())
    }
}

/// The directory of the plan files.
pub fn plan_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("scenarios/fin-twotip")
}

/// Every plan file of `dir`, by file name.
pub fn load_plans(dir: &Path) -> Res<Vec<TwotipPlan>> {
    let mut paths: Vec<PathBuf> = std::fs::read_dir(dir)
        .map_err(|e| format!("{}: {e}", dir.display()))?
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| p.extension().is_some_and(|x| x == "json"))
        .collect();
    paths.sort();
    paths.iter().map(|p| TwotipPlan::load(p)).collect()
}

// ---------------------------------------------------------------------------------------------
// The view of one node

/// A header with plain values.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Header {
    /// The id.
    pub id: Id,
    /// The parent's id.
    pub parent: Id,
    /// The height.
    pub height: u32,
    /// The slot.
    pub slot: u32,
    /// The producer's number.
    pub producer: u32,
    /// `MHPF`.
    pub mhpf: u32,
    /// `MHP`.
    pub mhp: u32,
}

impl Header {
    fn votes(&self) -> HeaderVotes {
        HeaderVotes {
            height: self.height,
            producer: account(self.producer),
            max_height_previously_forged: self.mhpf,
            max_height_prevoted: self.mhp,
            block_id: BlockId::from_bytes(self.id),
        }
    }

    fn to_json(self) -> Value {
        json!({
            "id": hex(&self.id), "parent": hex(&self.parent), "height": self.height,
            "slot": self.slot, "producer": self.producer, "mhpf": self.mhpf, "mhp": self.mhp,
        })
    }
}

/// The contradiction of `docs/finality.md` section 8 between two headers (the release's predicate,
/// `heartwood_finality::contradicting`), by name; `None` when they do not contradict.
pub fn contradiction(a: &Header, b: &Header) -> Option<&'static str> {
    contradicting(&a.votes(), &b.votes()).map(|c| c.name())
}

#[derive(Debug, Clone)]
struct Held {
    header: Header,
    valid: bool,
    tally: Option<Tally>,
    in_slot: bool,
}

/// A change to a view's own steps that the tests use to show that the comparison can fail.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Mutation {
    /// None: the view as the node acts.
    #[default]
    None,
    /// The view never demotes a pair member at its tip.
    NoDemotion,
}

/// One node's view of the held tree.
#[derive(Debug, Clone)]
pub struct View {
    params: Params,
    held: BTreeMap<Id, Held>,
    chain: Vec<Id>,
    book: PairBook,
    floor: u32,
    floor_id: Id,
    mutation: Mutation,
    /// Whether each delivery's record also names the held headers of the same producer in other slots that
    /// the delivered header contradicts (a run with a second forger).
    cross: bool,
}

/// The name of a preference, as the reference writes it.
fn preference_name(p: Preference) -> &'static str {
    match p {
        Preference::KeepCurrent => "KeepCurrent",
        Preference::TakeCandidate => "TakeCandidate",
        Preference::RefuseConflictsWithFinality => "RefuseConflictsWithFinality",
    }
}

impl View {
    /// A view that holds the genesis block of a chain whose validators are `members`.
    pub fn new(params: &Params, members: &[u32], mutation: Mutation) -> Res<View> {
        let accounts: Vec<Address> = members.iter().map(|m| account(*m)).collect();
        let tally = Tally::anchored(params, GENESIS_HEIGHT, &accounts)
            .map_err(|e| format!("anchored: {e}"))?;
        let genesis = Header {
            id: GENESIS,
            parent: [0; 32],
            height: GENESIS_HEIGHT,
            slot: 0,
            producer: 0,
            mhpf: 0,
            mhp: 0,
        };
        let mut held = BTreeMap::new();
        held.insert(
            GENESIS,
            Held {
                header: genesis,
                valid: true,
                tally: Some(tally),
                in_slot: true,
            },
        );
        Ok(View {
            params: *params,
            held,
            chain: vec![GENESIS],
            book: PairBook::default(),
            floor: GENESIS_HEIGHT,
            floor_id: GENESIS,
            mutation,
            cross: false,
        })
    }

    /// The height of `producer`'s latest header on the branch of `parent` (the genesis block is nobody's), 0
    /// when it has none: the `own_latest` of `docs/finality.md` section 12 for a header built on `parent`.
    pub fn latest_own(&self, parent: &Id, producer: u32) -> u32 {
        let mut at = *parent;
        while at != GENESIS {
            let Some(held) = self.held.get(&at) else {
                return 0;
            };
            if held.header.producer == producer {
                return held.header.height;
            }
            at = held.header.parent;
        }
        0
    }

    /// The held headers of `h`'s producer in other slots that `h` contradicts, by id, with the contradiction.
    fn contradicts(&self, h: &Header) -> Value {
        Value::Array(
            self.held
                .iter()
                .filter(|(id, o)| {
                    **id != GENESIS && o.header.producer == h.producer && o.header.slot != h.slot
                })
                .filter_map(|(id, o)| contradiction(h, &o.header).map(|c| json!([hex(id), c])))
                .collect(),
        )
    }

    /// The tip's id.
    pub fn tip(&self) -> Id {
        self.chain.last().copied().unwrap_or(GENESIS)
    }

    /// The header of a held block.
    pub fn header(&self, id: &Id) -> Option<Header> {
        self.held.get(id).map(|h| h.header)
    }

    /// The view's floor: the highest finalized height its chain has had.
    pub fn floor(&self) -> u32 {
        self.floor
    }

    /// The block at the view's floor.
    pub fn floor_block(&self) -> Id {
        self.floor_id
    }

    /// Whether the view's chain holds the block at its floor.
    pub fn holds_floor(&self) -> bool {
        usize::try_from(self.floor)
            .ok()
            .and_then(|f| f.checked_sub(1))
            .and_then(|i| self.chain.get(i))
            == Some(&self.floor_id)
    }

    /// The ids of the view's chain, from the genesis block to the tip.
    pub fn chain(&self) -> &[Id] {
        &self.chain
    }

    /// The tally of the branch of a held valid block.
    pub fn tally(&self, id: &Id) -> Option<&Tally> {
        self.held.get(id).and_then(|h| h.tally.as_ref())
    }

    /// The id of the block at `height` on the branch of `id`.
    pub fn ancestor_at(&self, id: &Id, height: u32) -> Option<Id> {
        let mut at = *id;
        loop {
            let held = self.held.get(&at)?;
            if held.header.height == height {
                return Some(at);
            }
            if held.header.height < height || at == GENESIS {
                return None;
            }
            at = held.header.parent;
        }
    }

    fn contains_floor(&self, id: &Id) -> bool {
        self.ancestor_at(id, self.floor) == Some(self.floor_id)
    }

    fn view_of(&self, id: &Id) -> Res<TipView> {
        let held = self.held.get(id).ok_or("a block the view does not hold")?;
        Ok(TipView {
            max_height_prevoted: held.header.mhp,
            height: held.header.height,
            received_in_slot: held.in_slot,
            contains_finalized: self.contains_floor(id),
        })
    }

    fn switch_to(&mut self, id: &Id) -> Res<()> {
        let mut path = Vec::new();
        let mut at = *id;
        loop {
            path.push(at);
            if at == GENESIS {
                break;
            }
            at = self
                .held
                .get(&at)
                .ok_or("a branch that leaves the held tree")?
                .header
                .parent;
        }
        path.reverse();
        self.chain = path;
        Ok(())
    }

    fn raise_floor(&mut self) -> Res<()> {
        let finalized = self
            .tally(&self.tip())
            .map_or(self.floor, Tally::finalized_height);
        if finalized > self.floor {
            self.floor = finalized;
            self.floor_id = *usize::try_from(finalized - 1)
                .ok()
                .and_then(|i| self.chain.get(i))
                .ok_or("the finalized height is not on the chain")?;
            self.book.forget_to(self.floor);
        }
        Ok(())
    }

    fn held_tree(&self) -> Res<Vec<HeldBlock>> {
        self.held
            .iter()
            .map(|(id, held)| {
                Ok(HeldBlock {
                    leaf: HeldLeaf {
                        id: BlockId::from_bytes(*id),
                        view: self.view_of(id)?,
                        chain_valid: held.valid,
                        in_pair: self.book.is_member(&BlockId::from_bytes(*id)),
                    },
                    parent: (*id != GENESIS).then(|| BlockId::from_bytes(held.header.parent)),
                })
            })
            .collect()
    }

    /// Rules 1, 2 and 3 of section 5 for `h` on its branch: the numbers of the rules it breaks.
    fn rules(&self, h: &Header) -> Res<Vec<u32>> {
        let parent = self.held.get(&h.parent).ok_or("an orphan header")?;
        let mut broken = Vec::new();
        if h.mhpf >= h.height {
            broken.push(1);
        }
        if let Some(tally) = &parent.tally
            && check_prevoted(h.mhp, tally.expected_max_height_prevoted()).is_err()
        {
            broken.push(2);
        }
        let reader = |height: u32| -> Result<Option<ChainBlock>, String> {
            Ok(self.ancestor_at(&h.parent, height).and_then(|id| {
                self.held.get(&id).map(|b| ChainBlock {
                    id,
                    producer: *account(b.header.producer).as_bytes(),
                })
            }))
        };
        let latest = latest_within_reach(
            account(h.producer).as_bytes(),
            h.height,
            self.params.reach,
            &reader,
        )?;
        if check_floor(h.mhpf, latest).is_err() {
            broken.push(3);
        }
        Ok(broken)
    }

    /// Deliver `h` to the view (`in_slot`: received in its own slot); the record of what the view
    /// holds after it.
    pub fn deliver(&mut self, h: &Header, in_slot: bool) -> Res<Value> {
        if self.held.contains_key(&h.id) {
            return Err(format!("{} is delivered twice", hex(&h.id)));
        }
        let parent = self.held.get(&h.parent).ok_or("an orphan header")?;
        if h.height != parent.header.height + 1 {
            return Err(format!("{} is not one above its parent", hex(&h.id)));
        }
        let parent_valid = parent.valid;
        let parent_tally = parent.tally.clone();
        let rules = self.rules(h)?;
        let valid = parent_valid && rules.is_empty();
        let tally = match (valid, parent_tally) {
            (true, Some(mut t)) => {
                t.apply(&h.votes())
                    .map_err(|e| format!("{}: {e}", hex(&h.id)))?;
                Some(t)
            }
            _ => None,
        };
        let tally_record = match &tally {
            Some(t) => json!([
                t.finalized_height(),
                t.expected_max_height_prevoted(),
                hex(&t
                    .vector_digest(number_of)
                    .ok_or("a validator without a number")?)
            ]),
            None => Value::Null,
        };
        let key = SlotKey {
            slot: h.slot,
            producer: *account(h.producer).as_bytes(),
        };
        let pair = match self.book.note(key, &BlockId::from_bytes(h.id), h.height) {
            Noted::Paired(other) => {
                let other = self
                    .held
                    .get(other.as_bytes())
                    .ok_or("a pair with a block the view does not hold")?;
                json!([
                    hex(&other.header.id),
                    contradicting(&h.votes(), &other.header.votes()).map(|c| c.name())
                ])
            }
            Noted::Full => return Err("a third header for one slot and producer".into()),
            Noted::First | Noted::Known => Value::Null,
        };
        let contradicts = self.cross.then(|| self.contradicts(h));
        self.held.insert(
            h.id,
            Held {
                header: *h,
                valid,
                tally,
                in_slot,
            },
        );
        let fork = if self.book.is_member(&BlockId::from_bytes(h.id)) {
            "pair"
        } else if !valid {
            "invalid"
        } else {
            let verdict = prefer_in(
                Mode::Enforced,
                &self.view_of(&self.tip())?,
                &self.view_of(&h.id)?,
            );
            if verdict == Preference::TakeCandidate {
                self.switch_to(&h.id)?;
            }
            preference_name(verdict)
        };
        self.raise_floor()?;
        let demotion = self.demote()?;
        let mut record = json!({
            "op": "deliver",
            "rules": rules,
            "tally": tally_record,
            "pair": pair,
            "fork": fork,
            "demotion": demotion,
            "tip": hex(&self.tip()),
            "floor": self.floor,
        });
        if let (Some(c), Some(object)) = (contradicts, record.as_object_mut()) {
            object.insert("contradicts".into(), c);
        }
        Ok(record)
    }

    /// The demotion when the tip is a pair member: the count taken back and where the view stands.
    fn demote(&mut self) -> Res<Value> {
        let tip = self.tip();
        if self.mutation == Mutation::NoDemotion || !self.book.is_member(&BlockId::from_bytes(tip))
        {
            return Ok(Value::Null);
        }
        let top: Vec<(bool, u32)> = self
            .chain
            .iter()
            .rev()
            .map(|id| {
                let height = self.held.get(id).map_or(0, |h| h.header.height);
                (self.book.is_member(&BlockId::from_bytes(*id)), height)
            })
            .collect();
        let count = reverted_count(top, self.floor);
        let taken = usize::try_from(count).map_err(|e| e.to_string())?;
        if taken == 0 {
            return Ok(json!([0, "current"]));
        }
        let lowest = *self
            .chain
            .len()
            .checked_sub(taken)
            .and_then(|i| self.chain.get(i))
            .ok_or("a demotion below the genesis block")?;
        let keep = self.chain.len() - taken;
        self.chain.truncate(keep);
        let parent = self.view_of(&self.tip())?;
        let state = TipState {
            in_pair: true,
            has_child: false,
            height: parent.height + 1,
        };
        let tree = self.held_tree()?;
        let leaves = reselect_candidates(&tree, &BlockId::from_bytes(lowest), self.floor)
            .map_err(|e| format!("re-selection: {e}"))?;
        let chosen = demotion_reselect(Mode::Enforced, &state, self.floor, &parent, &leaves)
            .map_err(|e| format!("re-selection: {e}"))?;
        let place = match chosen.place() {
            Place::Current => "current".to_owned(),
            Place::Parent => "parent".to_owned(),
            Place::Leaf(id) => {
                self.switch_to(id.as_bytes())?;
                hex(id.as_bytes())
            }
        };
        self.raise_floor()?;
        Ok(json!([count, place]))
    }
}

// ---------------------------------------------------------------------------------------------
// The operations of a run and the builder

/// How the builder chose a header's parent and fields.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Made {
    /// On the tip of the view, with the producer's highest signed height.
    Next,
    /// The second header of a two-tip: the first's `MHPF`, on the first's parent (`sibling`) or
    /// on its parent's parent.
    Second {
        /// The first header's id.
        first: Id,
        /// Whether it shares the first's parent.
        sibling: bool,
    },
    /// On the second header of the two-tip before it, with the producer's highest signed height.
    OnSecond {
        /// The second header's id.
        second: Id,
    },
}

/// One operation of a run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Op {
    /// The builder makes a header from what view `view` holds.
    Make {
        /// The header.
        header: Header,
        /// How.
        made: Made,
        /// The view whose tip and tallies the builder read.
        view: usize,
        /// The signing record that signs it.
        forger: Forger,
    },
    /// A header is delivered to view `view`.
    Deliver {
        /// The view.
        view: usize,
        /// The header's id.
        id: Id,
        /// Whether it is received in its own slot.
        in_slot: bool,
    },
}

/// A run of views over one sequence of operations, with the record of every operation.
#[derive(Debug, Clone)]
pub struct TreeRun {
    /// The name in the report.
    pub name: String,
    /// The seated set's size.
    pub seats: u8,
    /// The validators.
    pub members: Vec<u32>,
    /// The views.
    pub views: Vec<View>,
    /// The operations, in order.
    pub ops: Vec<Op>,
    /// The record of each operation.
    pub records: Vec<Value>,
    /// The headers made, by id.
    pub headers: BTreeMap<Id, Header>,
    /// The forging order of each round, by round number, when the producers follow a state machine's
    /// rounds (a [`Mirror`]); empty when the producer of a slot is `1 + slot mod seats`.
    pub orders: BTreeMap<u32, Vec<u32>>,
    /// Whether a producer has a second forger: every delivery's record then names the held headers of the
    /// same producer in other slots that the delivered header contradicts.
    pub cross: bool,
}

struct Builder {
    run: TreeRun,
    /// Each producer's highest signed header (the convention's record, [`Forger::Only`]).
    signed: BTreeMap<u32, Header>,
    /// The signing records of the producers with two forgers, by producer and forger
    /// ([`Forger::First`], [`Forger::Second`]): the last header each record signed. A header the convention
    /// signs is noted in the first forger's record when it is higher.
    records: BTreeMap<(u32, Forger), Header>,
}

impl Builder {
    fn new(name: &str, seats: u8, views: usize, mutation: Mutation) -> Res<Builder> {
        let params = params_of(seats);
        let members: Vec<u32> = (1..=u32::from(seats)).collect();
        let views = (0..views)
            .map(|_| View::new(&params, &members, mutation))
            .collect::<Res<Vec<View>>>()?;
        Ok(Builder {
            run: TreeRun {
                name: name.to_owned(),
                seats,
                members,
                views,
                ops: Vec::new(),
                records: Vec::new(),
                headers: BTreeMap::new(),
                orders: BTreeMap::new(),
                cross: false,
            },
            signed: BTreeMap::new(),
            records: BTreeMap::new(),
        })
    }

    /// From now on every view's delivery records name the contradicted headers of other slots.
    fn cross(&mut self) {
        self.run.cross = true;
        for v in &mut self.run.views {
            v.cross = true;
        }
    }

    /// Note `header`, signed by `forger`, in its producer's records.
    fn note_signed(&mut self, header: Header, forger: Forger) {
        if self
            .signed
            .get(&header.producer)
            .is_none_or(|last| last.height < header.height)
        {
            self.signed.insert(header.producer, header);
        }
        let key = (header.producer, forger.record());
        if forger != Forger::Only
            || self
                .records
                .get(&key)
                .is_none_or(|last| last.height < header.height)
        {
            self.records.insert(key, header);
        }
    }

    fn view(&self, i: usize) -> Res<&View> {
        self.run.views.get(i).ok_or_else(|| format!("no view {i}"))
    }

    /// Make a header of `producer` in `slot` on `parent` of view `view`, signed by `forger`. A header
    /// made as the honest forger makes it (`Next`, `OnSecond`) is not made when the forger would not
    /// sign it: its `MHPF` is not below its height, or it contradicts the header the forger's record
    /// holds; the slot is then missed (`None`). The `MHPF` is the producer's highest signed height under
    /// the convention ([`Forger::Only`]), and `max(record, own_latest)` of `docs/finality.md` section 12
    /// for a forger with a record of its own (the record's last height, the producer's latest header on
    /// the branch of `parent`). The second header of a two-tip is made as the plan asks, or the plan is
    /// refused when rule 1 refuses it: the first's `MHPF` under the convention, and the second forger's
    /// own `max(record, own_latest)` when a second forger signs it.
    fn make(
        &mut self,
        view: usize,
        (slot, producer): (u32, u32),
        parent: Id,
        made: Made,
        forger: Forger,
    ) -> Res<Option<Id>> {
        let v = self.view(view)?;
        let ph = v.header(&parent).ok_or("a parent the view does not hold")?;
        let height = ph.height + 1;
        let mhp = v
            .tally(&parent)
            .ok_or("a parent without a tally")?
            .expected_max_height_prevoted();
        let own_record = self.records.get(&(producer, forger.record())).copied();
        let literal = own_record
            .map_or(0, |h| h.height)
            .max(v.latest_own(&parent, producer));
        let (mhpf, second) = match (made, forger) {
            (Made::Second { .. }, Forger::Second) => (literal, true),
            (Made::Second { first, .. }, _) => (
                self.run
                    .headers
                    .get(&first)
                    .ok_or("the first header of a two-tip")?
                    .mhpf,
                true,
            ),
            (Made::Next | Made::OnSecond { .. }, Forger::Only) => {
                (self.signed.get(&producer).map_or(0, |h| h.height), false)
            }
            (Made::Next | Made::OnSecond { .. }, _) => (literal, false),
        };
        if mhpf >= height && second {
            return Err(format!(
                "slot {slot}: the second header at height {height} would carry MHPF {mhpf}, which rule 1 refuses: the plan has no legal second header there"
            ));
        }
        let header = Header {
            id: header_id(second, slot, producer, height),
            parent,
            height,
            slot,
            producer,
            mhpf,
            mhp,
        };
        let last = match forger {
            Forger::Only => self.signed.get(&producer).copied(),
            _ => own_record,
        };
        let refused = last.is_some_and(|last| contradiction(&last, &header).is_some());
        if refused && second && forger == Forger::Second {
            return Err(format!(
                "slot {slot}: the second forger's record refuses its own second header (a contradiction with the header it holds)"
            ));
        }
        if !second && (mhpf >= height || refused) {
            return Ok(None);
        }
        self.note_signed(header, forger);
        self.run.headers.insert(header.id, header);
        self.run.ops.push(Op::Make {
            header,
            made,
            view,
            forger,
        });
        self.run.records.push(json!({
            "op": "make", "id": hex(&header.id), "parent": hex(&parent), "height": height,
            "producer": producer, "mhpf": mhpf, "mhp": mhp,
        }));
        Ok(Some(header.id))
    }

    /// Note a header made elsewhere (a block a state machine made) as made in the way `made` and signed
    /// by `forger`, with the record of the values it carries; the reference says what they must be.
    fn note_made(&mut self, header: Header, made: Made, view: usize, forger: Forger) -> Res<()> {
        if self.run.headers.contains_key(&header.id) {
            return Err(format!("{} is made twice", hex(&header.id)));
        }
        self.note_signed(header, forger);
        self.run.headers.insert(header.id, header);
        self.run.ops.push(Op::Make {
            header,
            made,
            view,
            forger,
        });
        self.run.records.push(json!({
            "op": "make", "id": hex(&header.id), "parent": hex(&header.parent),
            "height": header.height, "producer": header.producer, "mhpf": header.mhpf,
            "mhp": header.mhp,
        }));
        Ok(())
    }

    fn deliver(&mut self, view: usize, id: &Id, in_slot: bool) -> Res<()> {
        let header = *self.run.headers.get(id).ok_or("an unknown header")?;
        let record = self
            .run
            .views
            .get_mut(view)
            .ok_or_else(|| format!("no view {view}"))?
            .deliver(&header, in_slot)
            .map_err(|e| format!("view {view}, slot {}: {e}", header.slot))?;
        self.run.ops.push(Op::Deliver {
            view,
            id: *id,
            in_slot,
        });
        self.run.records.push(record);
        Ok(())
    }
}

/// One view of a node driven by the blocks a state machine makes (the state-level two-tip): each block
/// is noted as made, with its own values, and delivered in its slot. The ids are the blocks' own; the
/// genesis block is [`GENESIS`]. The run's records go to the reference as the header-level ones do, with
/// the forging order of each round, so that the reference judges each made header (its parent, height,
/// producer, `MHPF` and `MHP`) and repeats every step of the view.
pub struct Mirror {
    b: Builder,
}

impl Mirror {
    /// A view of a chain whose 53 genesis validators are numbered 1 to 53; with `cross` (a producer has a
    /// second forger) each delivery's record also names the headers of other slots it contradicts.
    pub fn new(name: &str, mutation: Mutation, cross: bool) -> Res<Mirror> {
        let mut b = Builder::new(name, 53, 1, mutation)?;
        if cross {
            b.cross();
        }
        Ok(Mirror { b })
    }

    /// Note `header` as made in the way `made`, signed by `forger`, and deliver it in its slot; the view's
    /// record.
    pub fn take(&mut self, header: Header, made: Made, forger: Forger) -> Res<Value> {
        self.b.note_made(header, made, 0, forger)?;
        self.b.deliver(0, &header.id, true)?;
        self.b
            .run
            .records
            .last()
            .cloned()
            .ok_or_else(|| "no record".to_owned())
    }

    /// The view.
    pub fn view(&self) -> Res<&View> {
        self.b.view(0)
    }

    /// The run so far, with the forging order of each round.
    pub fn run(&self, orders: BTreeMap<u32, Vec<u32>>) -> TreeRun {
        let mut run = self.b.run.clone();
        run.orders = orders;
        run
    }
}

/// Build the run of a two-tip plan: one view; slot by slot the slot's producer, when it forges,
/// makes a header on the view's tip (or on the second header of the two-tip just before, with
/// `child_on_second`) and delivers it; in a two-tip slot it then makes and delivers the second.
///
/// A producer whose two-tip names a second forger signs from that slot on with two records: the first
/// header by the first forger, the second by the second forger (a record of its own, started from the
/// chain of the second header's parent), and each later slot by the forger the plan's `later` names.
pub fn twotip_run(plan: &TwotipPlan, mutation: Mutation) -> Res<TreeRun> {
    let mut b = Builder::new(&plan.id, plan.seats, 1, mutation)?;
    if plan.twotips.iter().any(|t| t.second_forger) {
        b.cross();
    }
    let mut on_second: Option<Id> = None;
    // the producers with two forgers: their two-tip and the count of their later slots so far
    let mut two: BTreeMap<u32, (TwoTip, usize)> = BTreeMap::new();
    for slot in 1..plan.end_slot() {
        let producer = producer_of(slot, plan.seats);
        if !plan.forges(producer) {
            continue;
        }
        let (parent, made) = match on_second {
            Some(second) => (second, Made::OnSecond { second }),
            None => (b.view(0)?.tip(), Made::Next),
        };
        let twotip = plan.twotips.iter().find(|t| t.slot == slot);
        let forger = match two.get_mut(&producer) {
            Some((t, n)) => {
                *n += 1;
                t.later_forger(*n - 1)
            }
            None if twotip.is_some_and(|t| t.second_forger) => Forger::First,
            None => Forger::Only,
        };
        let Some(first) = b.make(0, (slot, producer), parent, made, forger)? else {
            if plan.twotips.iter().any(|t| t.slot == slot) {
                return Err(format!(
                    "slot {slot}: producer {producer} signs no first header there (its last signed header forbids it), so there is no two-tip"
                ));
            }
            continue;
        };
        on_second = None;
        b.deliver(0, &first, true)?;
        if let Some(t) = twotip {
            let fp = b.run.headers.get(&first).ok_or("the first header")?.parent;
            let parent = if t.sibling {
                fp
            } else if fp == GENESIS {
                return Err(format!(
                    "slot {slot}: the first header stands on the genesis block, which has no parent"
                ));
            } else {
                b.view(0)?.header(&fp).ok_or("the first's parent")?.parent
            };
            let second_forger = if t.second_forger {
                two.insert(producer, (t.clone(), 0));
                Forger::Second
            } else {
                Forger::Only
            };
            let second = b
                .make(
                    0,
                    (slot, producer),
                    parent,
                    Made::Second {
                        first,
                        sibling: t.sibling,
                    },
                    second_forger,
                )?
                .ok_or("a second header that was not made")?;
            b.deliver(0, &second, true)?;
            if t.child_on_second {
                on_second = Some(second);
            }
        }
    }
    Ok(b.run)
}

/// A partition chain drawn from a seed: the seated set, the minority side and the share of missed
/// slots.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PartitionDraw {
    /// The name in the report.
    pub name: String,
    /// The seated set's size.
    pub seats: u8,
    /// The rounds.
    pub rounds: u32,
    /// The rounds of the partition, from round 2.
    pub split_rounds: u32,
    /// The validators of the minority side (view 1); the others are view 0's.
    pub minority: Vec<u32>,
    /// Slots missed, per thousand.
    pub miss: u64,
}

/// Draw partition chain `index` of the batch `seed`. Half the draws leave the larger side at least
/// the threshold (it finalizes during the partition), the other half split nearer the middle.
pub fn partition_draw(seed: &str, index: usize, rounds: u32, split_rounds: u32) -> PartitionDraw {
    let mut rng = Rng::new(&format!("finality-compare/{seed}/{index}/partition"));
    let seats = SEAT_SIZES[rng.below(4) as usize];
    let n = u32::from(seats);
    let t = u32::from(heartwood_finality::threshold(seats));
    let most = if index.is_multiple_of(2) {
        n - t
    } else {
        n / 2
    };
    let size = rng.between(1, u64::from(most.max(1))) as usize;
    let minority: Vec<u32> = rng
        .distinct(u64::from(n), size)
        .into_iter()
        .map(|v| v as u32 + 1)
        .collect();
    PartitionDraw {
        name: format!("partition-{seed}-{index}"),
        seats,
        rounds,
        split_rounds,
        minority,
        miss: rng.below(80),
    }
}

/// Build the run of a partition draw: two views (the larger side's is 0). In round 1 and after the
/// partition every header is made on the tip of its producer's side's view and delivered to that
/// view and then to the other; during the partition (rounds 2 to `1 + split_rounds`) only to its
/// own side's view. At the first slot after the partition each view is delivered the other side's
/// headers in the order they were made, as received outside their slots.
pub fn partition_run(draw: &PartitionDraw, mutation: Mutation) -> Res<TreeRun> {
    if !(1..=MAX_ROUNDS).contains(&draw.rounds) || draw.split_rounds == 0 {
        return Err(format!(
            "a partition chain has 1 to {MAX_ROUNDS} rounds and a partition of 1 round or more"
        ));
    }
    if draw.split_rounds + 2 > draw.rounds {
        return Err(format!(
            "a partition of {} rounds from round 2 leaves no round after it in {} rounds",
            draw.split_rounds, draw.rounds
        ));
    }
    let mut b = Builder::new(&draw.name, draw.seats, 2, mutation)?;
    let mut rng = Rng::new(&format!("{}/slots", draw.name));
    let n = u32::from(draw.seats);
    let mut queued: [Vec<Id>; 2] = [Vec::new(), Vec::new()];
    let heal_round = 2 + draw.split_rounds;
    let mut healed = false;
    for slot in 1..draw.rounds * n {
        let round = 1 + slot / n;
        if round >= heal_round && !healed {
            healed = true;
            // queued[k] holds the other side's headers for view k
            for (to, list) in queued.iter_mut().enumerate() {
                for id in std::mem::take(list) {
                    b.deliver(to, &id, false)?;
                }
            }
        }
        let producer = producer_of(slot, draw.seats);
        if rng.below(1000) < draw.miss {
            continue;
        }
        let side = usize::from(draw.minority.contains(&producer));
        let parent = b.view(side)?.tip();
        let Some(id) = b.make(side, (slot, producer), parent, Made::Next, Forger::Only)? else {
            continue;
        };
        b.deliver(side, &id, true)?;
        if round >= 2 && round < heal_round {
            queued[1 - side].push(id);
        } else {
            b.deliver(1 - side, &id, true)?;
        }
    }
    Ok(b.run)
}

// ---------------------------------------------------------------------------------------------
// The reference's side and the comparison

fn checker() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("src/lockstep/twotip_compare.py")
}

/// The request of `run` for the reference.
pub fn reference_request(run: &TreeRun) -> Value {
    let params = params_of(run.seats);
    let ops: Vec<Value> = run
        .ops
        .iter()
        .map(|op| match op {
            Op::Make {
                header,
                made,
                view,
                forger,
            } => {
                let made = match made {
                    Made::Next => json!(["next"]),
                    Made::Second { first, sibling } => json!(["second", hex(first), sibling]),
                    Made::OnSecond { second } => json!(["on_second", hex(second)]),
                };
                // the forger is named only when it keeps a record of its own (a producer with two forgers)
                match forger.name() {
                    Some(name) => json!(["make", view, header.to_json(), made, name]),
                    None => json!(["make", view, header.to_json(), made]),
                }
            }
            Op::Deliver { view, id, in_slot } => json!(["deliver", view, hex(id), in_slot]),
        })
        .collect();
    let mut request = json!({
        "name": run.name,
        "params": {"seats": params.seats, "reach": params.reach, "round_slots": params.round_slots},
        "anchor": GENESIS_HEIGHT,
        "genesis": hex(&GENESIS),
        "members": run.members,
        "views": run.views.len(),
        "ops": ops,
        "orders": run.orders.iter().map(|(r, o)| (r.to_string(), json!(o))).collect::<serde_json::Map<String, Value>>(),
    });
    if run.cross
        && let Some(object) = request.as_object_mut()
    {
        object.insert("cross".into(), json!(true));
    }
    request
}

/// The reference's records of `request`, one per operation.
pub fn run_reference(request: &Value) -> Res<Vec<Value>> {
    let python = std::env::var("N1_PYTHON")
        .ok()
        .filter(|p| !p.is_empty())
        .unwrap_or_else(|| "python3".to_owned());
    let mut child = Command::new(&python)
        .args(["-I", "-B"])
        .arg(checker())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .map_err(|e| format!("cannot start {python}: {e}"))?;
    child
        .stdin
        .take()
        .ok_or("the reference has no stdin")?
        .write_all(request.to_string().as_bytes())
        .map_err(|e| format!("cannot write to the reference: {e}"))?;
    let output = child
        .wait_with_output()
        .map_err(|e| format!("the reference did not finish: {e}"))?;
    let answer: Value = serde_json::from_slice(&output.stdout)
        .map_err(|e| format!("the reference's answer is not JSON: {e}"))?;
    if answer["ok"] != json!(true) {
        return Err(format!("the reference failed: {}", answer["errors"]));
    }
    answer["records"]
        .as_array()
        .cloned()
        .ok_or_else(|| "the reference answered no records".to_owned())
}

fn op_text(run: &TreeRun, i: usize) -> String {
    match run.ops.get(i) {
        Some(Op::Make { header, view, .. }) => format!(
            "make on view {view}: slot {}, producer {}, height {}",
            header.slot, header.producer, header.height
        ),
        Some(Op::Deliver { view, id, .. }) => {
            let h = run.headers.get(id);
            format!(
                "delivery to view {view} of slot {}, producer {}, height {}",
                h.map_or(0, |h| h.slot),
                h.map_or(0, |h| h.producer),
                h.map_or(0, |h| h.height)
            )
        }
        None => "no operation".to_owned(),
    }
}

/// The differences of the two sides' records: the first differing operation with each member that
/// differs, then a count of the others.
pub fn differences(run: &TreeRun, reference: &[Value]) -> Vec<String> {
    let mut out = Vec::new();
    if run.records.len() != reference.len() {
        out.push(format!(
            "{} records on the Rust side, {} on the reference's",
            run.records.len(),
            reference.len()
        ));
    }
    let mut later = 0usize;
    for (i, (r, p)) in run.records.iter().zip(reference).enumerate() {
        if r == p {
            continue;
        }
        if out.iter().any(|l: &String| l.starts_with("operation ")) {
            later += 1;
            continue;
        }
        let keys: Vec<&String> = match (r.as_object(), p.as_object()) {
            (Some(a), Some(b)) => {
                let mut k: Vec<&String> = a.keys().chain(b.keys()).collect();
                k.sort();
                k.dedup();
                k
            }
            _ => Vec::new(),
        };
        let members: Vec<String> = keys
            .iter()
            .filter(|k| r.get(k.as_str()) != p.get(k.as_str()))
            .map(|k| {
                format!(
                    "{k}: Rust {} reference {}",
                    r.get(k.as_str()).unwrap_or(&Value::Null),
                    p.get(k.as_str()).unwrap_or(&Value::Null)
                )
            })
            .collect();
        out.push(format!(
            "operation {i} ({}): {}",
            op_text(run, i),
            if members.is_empty() {
                format!("Rust {r} reference {p}")
            } else {
                members.join(", ")
            }
        ));
    }
    if later > 0 {
        out.push(format!("and {later} later operations differ"));
    }
    out
}

/// What a run shows, counted from its records.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Counts {
    /// Headers made.
    pub made: usize,
    /// Deliveries.
    pub delivered: usize,
    /// Pairs noted, with the contradiction each was read as (`None`: not evidence).
    pub pairs: Vec<Option<String>>,
    /// Demotions: the count taken back and where the view stood after it.
    pub demotions: Vec<(u64, String)>,
    /// Headers refused by a rule (rules 1, 2 or 3).
    pub refused: usize,
    /// Fork-choice verdicts by name.
    pub verdicts: BTreeMap<String, usize>,
    /// Each view's tip height and floor at the end.
    pub ends: Vec<(u32, u32)>,
    /// The contradictions across slots that the deliveries named (a run with a second forger): the
    /// contradiction of each delivered header with each held header of its producer in another slot.
    pub cross: Vec<String>,
}

/// Count what `run` shows.
pub fn counts(run: &TreeRun) -> Counts {
    let mut c = Counts::default();
    for r in &run.records {
        if r["op"] == "make" {
            c.made += 1;
            continue;
        }
        c.delivered += 1;
        if let Some(pair) = r["pair"].as_array() {
            c.pairs
                .push(pair.get(1).and_then(Value::as_str).map(str::to_owned));
        }
        if let Some(d) = r["demotion"].as_array() {
            c.demotions.push((
                d.first().and_then(Value::as_u64).unwrap_or(0),
                d.get(1).and_then(Value::as_str).unwrap_or("").to_owned(),
            ));
        }
        if r["rules"].as_array().is_some_and(|x| !x.is_empty()) {
            c.refused += 1;
        }
        if let Some(f) = r["fork"].as_str() {
            *c.verdicts.entry(f.to_owned()).or_insert(0) += 1;
        }
        for other in r["contradicts"].as_array().into_iter().flatten() {
            c.cross.push(
                other
                    .get(1)
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_owned(),
            );
        }
    }
    for v in &run.views {
        let height = v.header(&v.tip()).map_or(0, |h| h.height);
        c.ends.push((height, v.floor()));
    }
    c
}

/// Compare `run` with the reference; `Ok(())` when every record agrees.
pub fn compare_run(run: &TreeRun) -> Res<()> {
    let reference = run_reference(&reference_request(run))?;
    let diff = differences(run, &reference);
    if diff.is_empty() {
        Ok(())
    } else {
        Err(diff.join("; "))
    }
}

/// The same operations of `run` delivered again to fresh views changed by `mutation`: the headers
/// made and their records stay as made, every delivery's record is the new views' own. A test reads
/// it to show that the reference refuses a view that acts otherwise on the same headers.
pub fn replay(run: &TreeRun, mutation: Mutation) -> Res<TreeRun> {
    let params = params_of(run.seats);
    let views = run
        .views
        .iter()
        .map(|_| {
            View::new(&params, &run.members, mutation).map(|mut v| {
                v.cross = run.cross;
                v
            })
        })
        .collect::<Res<Vec<View>>>()?;
    let mut again = TreeRun {
        views,
        records: Vec::with_capacity(run.records.len()),
        ..run.clone()
    };
    for (op, record) in run.ops.iter().zip(&run.records) {
        match op {
            Op::Make { .. } => again.records.push(record.clone()),
            Op::Deliver { view, id, in_slot } => {
                let header = *run.headers.get(id).ok_or("an unknown header")?;
                let record = again
                    .views
                    .get_mut(*view)
                    .ok_or_else(|| format!("no view {view}"))?
                    .deliver(&header, *in_slot)
                    .map_err(|e| format!("view {view}, slot {}: {e}", header.slot))?;
                again.records.push(record);
            }
        }
    }
    Ok(again)
}

/// The line of a two-tip run.
pub fn twotip_summary(run: &TreeRun) -> String {
    let c = counts(run);
    let kinds: Vec<String> = c
        .pairs
        .iter()
        .map(|k| k.clone().unwrap_or_else(|| "none".to_owned()))
        .collect();
    let to_parent = c.demotions.iter().filter(|(_, p)| p == "parent").count();
    let reverted: u64 = c.demotions.iter().map(|(n, _)| n).sum();
    let (tip, floor) = c.ends.first().copied().unwrap_or((0, 0));
    let line = format!(
        "{} headers, {} pairs ({}), {} demotions ({} to the parent, {} blocks taken back), {} headers refused by rules 1 to 3, tip at height {tip}, finalized {floor}",
        c.made,
        c.pairs.len(),
        kinds.join(", "),
        c.demotions.len(),
        to_parent,
        reverted,
        c.refused
    );
    if run.cross {
        format!(
            "{line}, {} pairs across slots ({})",
            c.cross.len(),
            c.cross.join(", ")
        )
    } else {
        line
    }
}

/// Compare the run of `plan` with the reference.
pub fn compare_twotip(plan: &TwotipPlan) -> Res<String> {
    let run = twotip_run(plan, Mutation::None)?;
    compare_run(&run)?;
    Ok(twotip_summary(&run))
}

/// What a partition run shows at its heal and at its end.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Partition {
    /// The height of the last block the two sides' chains share at the heal.
    pub fork: u32,
    /// Each view's tip height and floor just before the heal.
    pub before: [(u32, u32); 2],
    /// The blocks each view took back at the heal (0: it kept its chain).
    pub reverted: [u32; 2],
    /// The verdicts `RefuseConflictsWithFinality` each view gave at the heal.
    pub refused: [usize; 2],
    /// Whether both views end on one tip.
    pub agree: bool,
}

/// Read the heal of a partition run and check that no view ever stood on a chain without its
/// finalized block, and that a view that switched at the heal took back no more than its tip
/// above its floor (the fork is bounded by the finality lag).
pub fn partition_facts(run: &TreeRun) -> Res<Partition> {
    // replay the operations on fresh views to see the state just before the heal
    let first_late = run
        .ops
        .iter()
        .position(|op| matches!(op, Op::Deliver { in_slot: false, .. }))
        .ok_or("the run has no heal")?;
    let params = params_of(run.seats);
    let mut views = [
        View::new(&params, &run.members, Mutation::None)?,
        View::new(&params, &run.members, Mutation::None)?,
    ];
    let mut before = [(0, 0); 2];
    let mut tips = [GENESIS; 2];
    let mut refused = [0usize; 2];
    let mut reverted = [0u32; 2];
    let mut fork = 0;
    for (i, op) in run.ops.iter().enumerate() {
        if i == first_late {
            for (k, v) in views.iter().enumerate() {
                tips[k] = v.tip();
                before[k] = (v.header(&v.tip()).map_or(0, |h| h.height), v.floor());
            }
            let (a, b) = (views[0].chain(), views[1].chain());
            fork = a.iter().zip(b).take_while(|(x, y)| x == y).count() as u32;
        }
        if let Op::Deliver { view, id, in_slot } = op {
            let header = run.headers.get(id).ok_or("an unknown header")?;
            let v = views.get_mut(*view).ok_or("no such view")?;
            let floor_before = v.floor_block();
            let record = v.deliver(header, *in_slot)?;
            if !v.holds_floor() || !v.chain().contains(&floor_before) {
                return Err(format!(
                    "view {view} stands on a chain without its finalized block after operation {i}"
                ));
            }
            if !*in_slot && record["fork"] == "RefuseConflictsWithFinality" {
                refused[*view] += 1;
            }
        }
    }
    for k in 0..2 {
        let v = &views[k];
        if !v.chain().contains(&tips[k]) {
            reverted[k] = before[k].0.saturating_sub(fork);
            if reverted[k] > before[k].0.saturating_sub(before[k].1) {
                return Err(format!(
                    "view {k} took back {} blocks, more than its tip {} above its floor {}",
                    reverted[k], before[k].0, before[k].1
                ));
            }
        }
    }
    Ok(Partition {
        fork,
        before,
        reverted,
        refused,
        agree: views[0].tip() == views[1].tip(),
    })
}

/// Compare partition chain `index` of the batch `seed` with the reference.
pub fn compare_partition(
    seed: &str,
    index: usize,
    rounds: u32,
    split_rounds: u32,
) -> Res<(String, String)> {
    let draw = partition_draw(seed, index, rounds, split_rounds);
    let run = partition_run(&draw, Mutation::None).map_err(|e| format!("{}: {e}", draw.name))?;
    compare_run(&run).map_err(|e| format!("{}: {e}", draw.name))?;
    let p = partition_facts(&run).map_err(|e| format!("{}: {e}", draw.name))?;
    let c = counts(&run);
    Ok((
        draw.name.clone(),
        format!(
            "{} seats, minority {:?}, fork at height {}, before the heal tips {} and {} with floors {} and {}, taken back {} and {}, refused as below the finalized height {} and {}, views agree at the end: {}, {} headers refused by rules 1 to 3",
            draw.seats,
            draw.minority,
            p.fork,
            p.before[0].0,
            p.before[1].0,
            p.before[0].1,
            p.before[1].1,
            p.reverted[0],
            p.reverted[1],
            p.refused[0],
            p.refused[1],
            if p.agree { "yes" } else { "no" },
            c.refused
        ),
    ))
}
