//! The lockstep producer for rounds by slot: a chain of this release whose rounds are counted by
//! slot, built headless from a plan.
//!
//! It is the producer of [`super::id`] with the round scheme of a fresh genesis (`finality.roundsBySlot`
//! from height 1, the genesis block in slot 0 and round 1): a round is 53 consecutive slots, the
//! round of a block follows from its slot, a block opens a round when its round is past its parent's,
//! and slots in which nobody forges stay empty (a validator that is down in a slot, or the whole
//! network for a stretch of slots). The first engine is the leader (the rules model) and judges and
//! forges every block; the engines that follow (the Rust state machine) apply what the leader
//! applied by their own rules and must reach its digest after every block.
//!
//! A plan may name two-tips (the plan entries of `super::tree`, read at the state level): in such a
//! slot the leader, which must be the state machine, makes the producer's second block with its own
//! production path (the producer's legal double sign, nothing edited), the run takes the chain back
//! and forward as one node's view of the held tree decides (`super::tree::Mirror`, the release's
//! fork choice and demotion), and the `EVIDENCE` of the two signed headers, built with the production
//! builder, is a candidate of every block after it until a block that stays on the chain carries it
//! or the state refuses it. Section [`TwotipState`] holds what the reference judges.
//!
//! A two-tip that names a second forger is the double sign of a validator whose key two forgers run, each
//! with a signing record of its own (`docs/finality.md` section 12 literally): the first block by the first
//! forger (its record is the producer's before the pair), the second by the second forger, whose record
//! starts from the chain the leader then stands on (its `MHPF` is the producer's latest block there), and
//! each later block of the validator by the forger the plan's `later` names, with `MHPF` =
//! `max(record, own_latest)`. The observer of a pair across slots is the node's detector
//! (`heartwood_finality::cross_slot`, the book the relay's evidence observer reads), fed with the signed header
//! of every block of the run: a block that contradicts a block its producer signed for another slot gets its
//! `EVIDENCE` too, built the same way from the two remembered headers and offered to the blocks after it.
//! In a plan whose two-tip sets `offered_again`, an `EVIDENCE` the state refuses only because its accused is
//! jailed or withheld is offered again in each later round, as the relay's observer offers it after the release.
//!
//! The producer signs each block with the consensus key it holds for the producer at the block's
//! round start, which it works out itself; the leader names the key it has in force, and a
//! difference between the two is an error, so the key table's timing is checked at every block.
//! The chain is also written in the form the stored chains of `vectors/` have, so that the route
//! corpus and the node's block processor can replay it (the processor verifies every block's
//! signature with the key of the block's round).

use std::collections::{BTreeMap, BTreeSet};

use heartwood_crypto::blocks::decode_block;
use heartwood_crypto::transactions::TxRules;
use heartwood_crypto::transactions::builders::evidence_transaction;
use heartwood_finality::cross_slot::CrossSlotBook;
use heartwood_finality::evidence::{Evidence, SignedHeader};
use heartwood_primitives::mldsa::selftest;
use serde_json::{Value, json};

use super::entry_keys::EntryKeys;
use super::id::{
    AppliedBlock, BlockFinality, BlockMoney, Engine, Followed, GenesisParts, IntentOutcome,
    Release, SlotAsk, funding_intent_for, hex_of,
};
pub use super::tree::TwoTip;
use super::tree::{self, Forger, Made, Mirror, TreeRun};
use crate::n1::Res;
use crate::n1::ids::{self, Attempt, Built, Identity, Signing, Tracker};
use crate::n1::mapping::SEATS;
use crate::n1::scenario::{Intent, Kind, Verdict};

/// Seconds in a slot (the development network's `blockTime`).
pub const SLOT_SECONDS: u32 = 8;

/// The most rounds a chain built without a network has (plan section 7.0).
pub const MAX_ROUNDS: u32 = 5;

/// The round of a slot: `1 + slot div 53` (a fresh genesis: slot 0 is in round 1).
pub fn round_of_slot(slot: u32) -> u32 {
    1 + slot / SEATS
}

/// A validator that forges nothing in the slots `from..=to`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Down {
    /// The validator's role (`v1` to `v53`).
    pub validator: String,
    /// The first slot.
    pub from: u32,
    /// The last slot.
    pub to: u32,
}

/// A release of a running chain that appends a later milestone entry carrying a recovery record
/// (`docs/finality.md` section 14.2): after the block at `after_height` every engine's milestone file gains
/// the entry, whose anchor is the id of the chain's block at `anchor_height`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecoveryPlan {
    /// The height of the last block before the release.
    pub after_height: u32,
    /// The round the record is keyed by.
    pub round: u32,
    /// The record's set id.
    pub set_id: u32,
    /// The anchor's height.
    pub anchor_height: u32,
    /// The accounts the record lists, by role (`v1` to `v53` and the plan's accounts).
    pub validators: Vec<String>,
}

/// A release made: the plan with the anchor's id and the listed accounts as positions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecoveryMade {
    /// The height of the last block before the release.
    pub after_height: u32,
    /// The round the record is keyed by.
    pub round: u32,
    /// The record's set id.
    pub set_id: u32,
    /// The anchor's height.
    pub anchor_height: u32,
    /// The anchor's id.
    pub anchor_id: [u8; 32],
    /// The listed accounts as positions (1 to 53 a genesis validator, from 54 an account of the plan).
    pub validators: Vec<u32>,
}

/// A chain to build.
#[derive(Debug, Clone)]
pub struct SlotPlan {
    /// The name.
    pub name: String,
    /// The seed of every key.
    pub seed: String,
    /// The rounds the chain covers: it ends before the first block whose slot is in a later round.
    pub rounds: u32,
    /// The scenario's accounts.
    pub accounts: Vec<String>,
    /// The transactions: `at` is the height of the block that carries each.
    pub intents: Vec<Intent>,
    /// The balances (previous unit) the funding transfer pays at height 2, per role.
    pub funding: BTreeMap<String, u128>,
    /// The validators that are down for stretches of slots.
    pub down: Vec<Down>,
    /// Stretches of slots (first, last) in which nobody forges.
    pub silent: Vec<(u32, u32)>,
    /// The two-tips (the plan entries of `super::tree`): in each slot the producer at index
    /// `producer - 1` of the round's forging order signs a second block. Only a chain the state
    /// machine leads has them.
    pub twotips: Vec<TwoTip>,
    /// The releases that append a recovery record to the milestone file while the chain runs. Only a
    /// chain the state machine leads has them.
    pub recoveries: Vec<RecoveryPlan>,
}

impl SlotPlan {
    /// The first slot at which a block may stand after a parent in slot `parent_slot`: the slot
    /// after it, moved past every silent stretch it falls in.
    pub fn first_open_slot(&self, parent_slot: u32) -> u32 {
        let mut slot = parent_slot + 1;
        loop {
            match self
                .silent
                .iter()
                .find(|(from, to)| (*from..=*to).contains(&slot))
            {
                Some((_, to)) => slot = to + 1,
                None => return slot,
            }
        }
    }

    /// The checks a plan can make for itself.
    pub fn check(&self) -> Res<()> {
        if !(1..=MAX_ROUNDS).contains(&self.rounds) {
            return Err(format!(
                "a chain built without a network has 1 to {MAX_ROUNDS} rounds, not {}",
                self.rounds
            ));
        }
        let end = self.rounds * SEATS;
        for d in &self.down {
            if crate::n1::scenario::validator_position(&d.validator).is_none() {
                return Err(format!("{:?} is not a validator role", d.validator));
            }
            if d.from > d.to || d.to >= end {
                return Err(format!(
                    "{} is down in slots {}..={}, outside the {end} slots of the chain",
                    d.validator, d.from, d.to
                ));
            }
        }
        for (from, to) in &self.silent {
            if from > to || *from == 0 || *to >= end {
                return Err(format!(
                    "the silent slots {from}..={to} are outside slots 1..{end}"
                ));
            }
        }
        let mut slots: Vec<u32> = self.twotips.iter().map(|t| t.slot).collect();
        slots.sort_unstable();
        if slots.windows(2).any(|w| w[0] == w[1]) {
            return Err("two two-tips name one slot".into());
        }
        for t in &self.twotips {
            // the plan's number names a forging index (the validator at index `producer - 1` of the slot's
            // round), so the check is the header level's: the slot's index plus one
            if t.slot <= 1 || t.slot >= end {
                return Err(format!(
                    "the two-tip slot {} is outside slots 2..{end}",
                    t.slot
                ));
            }
            if t.producer != 1 + t.slot % SEATS {
                return Err(format!(
                    "the plan names producer {} for slot {}, whose forging index is {}",
                    t.producer,
                    t.slot,
                    1 + t.slot % SEATS
                ));
            }
            if self
                .silent
                .iter()
                .any(|(f, to)| (*f..=*to).contains(&t.slot))
            {
                return Err(format!("the two-tip slot {} is silent", t.slot));
            }
        }
        Ok(())
    }

    /// The two-tip of `slot`, if the plan names one.
    pub fn twotip_at(&self, slot: u32) -> Option<&TwoTip> {
        self.twotips.iter().find(|t| t.slot == slot)
    }
}

/// One pair of a state-level two-tip: two blocks its producer signed for one slot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PairMade {
    /// The slot.
    pub slot: u32,
    /// The producer's position.
    pub producer: u32,
    /// Whether the second stands on the first's parent (else on its parent's parent).
    pub sibling: bool,
    /// The first block: height and id.
    pub first: (u32, [u8; 32]),
    /// The second block: height and id.
    pub second: (u32, [u8; 32]),
    /// The evidence object of the two signed headers, in the order of `docs/finality.md` section 8.
    pub object: Vec<u8>,
    /// `true`: a pair across slots that the observer found (a block of the pair before it, `first`, and a
    /// later block of the same validator, `second`, in `slot`); `false`: the two blocks of a two-tip.
    pub cross: bool,
}

/// What became of the `EVIDENCE` of a pair in a block that stayed on the chain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvidencePosted {
    /// The pair, by its index in [`TwotipState::pairs`].
    pub pair: usize,
    /// The height of the block made with it among its candidates.
    pub height: u32,
    /// The leader's verdict: `None` the block carries it, `Some(code)` the state refused it.
    pub verdict: Option<String>,
}

/// A block a producer signed, on the chain or taken back.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Signed {
    /// The producer's position.
    pub producer: u32,
    /// The height.
    pub height: u32,
    /// The slot.
    pub slot: u32,
    /// The block id.
    pub id: [u8; 32],
    /// The signing record that signed it ([`Forger::Only`] but for a validator with two forgers, from the
    /// first block of its two-tip on).
    pub forger: Forger,
}

/// A validator whose key two forgers run (a two-tip with a second forger), from the second block of its
/// two-tip on.
#[derive(Debug, Clone)]
struct TwoForgers {
    /// The two-tip.
    twotip: TwoTip,
    /// The validator's blocks after the two-tip so far.
    later: usize,
    /// The last header each forger signed: the first forger's, the second forger's.
    records: (tree::Header, tree::Header),
}

impl TwoForgers {
    /// The forger of the validator's next block and the height bound of its record.
    fn due(&self) -> (Forger, u32) {
        match self.twotip.later_forger(self.later) {
            Forger::Second => (Forger::Second, self.records.1.height),
            _ => (Forger::First, self.records.0.height),
        }
    }
}

/// The state-level two-tips of a run: the held tree of one node's view (for the reference's views),
/// the pairs, the fate of each `EVIDENCE` and every block a producer signed.
#[derive(Debug, Clone)]
pub struct TwotipState {
    /// The view's run, with the forging orders of the rounds it covers.
    pub tree: TreeRun,
    /// The pairs, in the order made.
    pub pairs: Vec<PairMade>,
    /// The verdicts on the `EVIDENCE` of the pairs, in the order of the chain.
    pub evidence: Vec<EvidencePosted>,
    /// Every block a producer signed, in the order signed.
    pub signed: Vec<Signed>,
}

/// An `EVIDENCE` waiting for a block that stays on the chain.
struct Waiting {
    pair: usize,
    bytes: Vec<u8>,
}

/// The signed header of a block's stored bytes.
fn signed_of(bytes: &[u8]) -> Res<SignedHeader> {
    let block = decode_block(bytes, |version, _| version == 1, true)
        .map_err(|e| format!("a block does not decode: {e:?}"))?;
    SignedHeader::new(&block.header, &block.witness)
        .map_err(|e| format!("a block as a signed header: {e:?}"))
}

/// The `EVIDENCE` of the blocks `first` and `second` (stored bytes), built with the production builder.
fn evidence_of(first: &[u8], second: &[u8]) -> Res<(Vec<u8>, Vec<u8>)> {
    evidence_of_signed(signed_of(first)?, signed_of(second)?)
}

/// The `EVIDENCE` of two signed headers, built with the production builder.
fn evidence_of_signed(first: SignedHeader, second: SignedHeader) -> Res<(Vec<u8>, Vec<u8>)> {
    let object = Evidence::new(first, second)
        .map_err(|e| format!("the evidence object: {e:?}"))?
        .encode();
    let rules = TxRules {
        evidence_active: true,
        ..TxRules::default()
    };
    let tx = evidence_transaction(&object, &rules)
        .map_err(|e| format!("the evidence transaction: {e:?}"))?;
    Ok((object, tx.bytes().to_vec()))
}

/// The plain header of a block for the view: its own id, its parent's (the genesis block's is
/// [`tree::GENESIS`]), and the producer's position.
fn plain_header(block: &SlotBlock, parent: [u8; 32], genesis: [u8; 32]) -> tree::Header {
    tree::Header {
        id: block.block_id,
        parent: if parent == genesis {
            tree::GENESIS
        } else {
            parent
        },
        height: block.height,
        slot: block.slot,
        producer: block.producer,
        mhpf: block.fields.mhpf,
        mhp: block.fields.mhp,
    }
}

/// One block of the chain, as the run saw it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SlotBlock {
    /// The height.
    pub height: u32,
    /// The slot.
    pub slot: u32,
    /// The round of the block, from the leader's state.
    pub round: u32,
    /// Whether the block opened its round.
    pub opens: bool,
    /// The producer's position (1 to 53 a genesis validator; from 54 an account of the plan that
    /// registered as a validator, [`position_of_account`]).
    pub producer: u32,
    /// The producer's index in the round's forging order (`slot` mod 53).
    pub index: u32,
    /// The producer's seated rank in the round (1 to 53).
    pub rank: u32,
    /// The block reward.
    pub reward: u128,
    /// The genesis positions of the validators whose slots were missed before this block, with the
    /// slot of each.
    pub missed: Vec<(u32, u32)>,
    /// The id of the consensus key the producer signed with.
    pub key_id: [u8; 32],
    /// The running digest after the block.
    pub digest: String,
    /// The block id.
    pub block_id: [u8; 32],
    /// The finality rules after the block, as the leader holds them (`None` on a chain without
    /// `finality.fieldsFrom`).
    pub finality: Option<BlockFinality>,
    /// The three finality fields of the block's header as the leader wrote them (zero on a chain
    /// whose fields are not lifted).
    pub fields: HeaderFields,
    /// The block's money as the leader applied it (`None` unless the state machine leads).
    pub money: Option<BlockMoney>,
}

/// The finality fields of a header (offsets 209, 213 and 217 of header version 1), read from the
/// leader's header by the production decoder.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct HeaderFields {
    /// `max_height_previously_forged`.
    pub mhpf: u32,
    /// `max_height_prevoted`.
    pub mhp: u32,
    /// `validator_set_hash`.
    pub set_hash: [u8; 32],
}

impl HeaderFields {
    /// The fields of the unsigned header `bytes` (decoded with the fields allowed nonzero: the
    /// follower judges whether they may be).
    pub fn of_header(bytes: &[u8]) -> Res<HeaderFields> {
        let header =
            heartwood_crypto::blocks::decode_header(bytes, |version, _| version == 1, true)
                .map_err(|e| format!("the leader's header does not decode: {e:?}"))?;
        Ok(HeaderFields {
            mhpf: header.max_height_previously_forged,
            mhp: header.max_height_prevoted,
            set_hash: header.validator_set_hash,
        })
    }
}

/// The name, in the test material, of the kind of the pause list (finality.md section 13) that an
/// intent's operation is of; `None` for a kind that is not on the list.
pub fn pause_kind_of(kind: &Kind) -> Option<&'static str> {
    match kind {
        Kind::Register { .. } => Some("validator_registration"),
        Kind::Resign { .. } => Some("validator_resignation"),
        Kind::Update { .. } => Some("validator_update"),
        _ => None,
    }
}

/// The seating of a round, read from the leader at its first block.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RoundSeating {
    /// The seated validators' positions, in seated-rank order.
    pub seated: Vec<u32>,
    /// The positions in forging order.
    pub order: Vec<u32>,
    /// What the election check of the round start read and left, when the leader tells it (the state
    /// machine leading a chain that enforces finality).
    pub gate: Option<GateFacts>,
}

/// What the election check of a round start read on the state before the block that opened the round,
/// and what the block left, as positions ([`position_of_account`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GateFacts {
    /// Every registered validator in the order of the ranking (the jailed and the resigned included).
    pub ranking: Vec<u32>,
    /// The validators jailed in the round.
    pub jailed: Vec<u32>,
    /// The validators that resigned.
    pub resigned: Vec<u32>,
    /// The set sequence after the block.
    pub sequence: u32,
    /// The change the block recorded: leaving, entering and the election block's height.
    pub recorded: Option<(u32, u32, u32)>,
}

/// The position of the scenario's account at `index` of its list: genesis validators are 1 to 53, the
/// accounts follow from 54 (an account that registers as a validator is seated under it).
pub fn position_of_account(index: usize) -> u32 {
    SEATS + 1 + u32::try_from(index).unwrap_or(u32::MAX - SEATS - 1)
}

/// The files of a chain as the stored chains of `vectors/` have them.
#[derive(Debug, Clone)]
pub struct Stored {
    /// The genesis block's bytes.
    pub genesis_block: Vec<u8>,
    /// The ceremony id.
    pub ceremony_id: [u8; 32],
    /// The nonce of the ceremony id.
    pub ceremony_nonce: [u8; 32],
    /// The milestone values of the chain (the model's, JSON text).
    pub config: String,
    /// The blocks after the genesis block, as stored (header, witness, transactions).
    pub blocks: Vec<Vec<u8>>,
    /// The role of every account and validator and its address (hex).
    pub accounts: BTreeMap<String, String>,
}

/// A restart of a following engine at a round start.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Restart {
    /// The engine's name.
    pub engine: &'static str,
    /// The height of the round's opening block, the last block the engine followed before it restarted.
    pub height: u32,
    /// The blocks after the genesis block the engine had followed when it restarted.
    pub followed: u32,
    /// The blocks this restart replayed from the genesis block (0 for a restart from the stored records).
    pub replayed: u64,
}

/// A chain made.
#[derive(Debug, Clone)]
pub struct SlotRun {
    /// The plan's name.
    pub name: String,
    /// The blocks after the genesis block, in order.
    pub blocks: Vec<SlotBlock>,
    /// The seating of every round some block belongs to, by round number.
    pub seating: BTreeMap<u32, RoundSeating>,
    /// The outcome of every transaction intent.
    pub outcomes: Vec<IntentOutcome>,
    /// The digest after the genesis block and after each block.
    pub digests: Vec<String>,
    /// The blocks the following engines were handed, in order.
    pub followed: Vec<Followed>,
    /// The engines that took part.
    pub engines: Vec<&'static str>,
    /// What the chain's files hold.
    pub stored: Stored,
    /// The consensus-key updates the chain accepted: the validator's genesis position and the height
    /// of the block that carried it.
    pub updates: Vec<(u32, u32)>,
    /// The ids of the consensus keys of the validators that updated, by position, by generation.
    pub keys: BTreeMap<u32, Vec<[u8; 32]>>,
    /// The height after which a following engine was last restarted from its records (0: never); a
    /// revert cannot reach back past it.
    pub restarted_at: u32,
    /// Every restart of a following engine, in order.
    pub restarts: Vec<Restart>,
    /// The finality keys of the first milestone entry the leader was started with, as the scenario named
    /// them: what the reference's judgement of the chain takes its phase, cadence and stall thresholds from
    /// (`fin_scenario::reference_request`), never from the milestone values a leader reports.
    pub milestone: EntryKeys,
    /// The rounds the plan asked for.
    pub rounds: u32,
    /// The genesis block's id.
    pub genesis_id: [u8; 32],
    /// The pause-list kind of each of the plan's intents, by index ([`pause_kind_of`]).
    pub pause_kinds: Vec<Option<&'static str>>,
    /// The id of the first consensus key of each genesis validator, by position (1 to 53): with
    /// [`SlotRun::keys`] what a header's validator-set hash is made of.
    pub genesis_keys: BTreeMap<u32, [u8; 32]>,
    /// The scenario's accounts by position (from 54), with the id of the consensus key each would
    /// register with: what the set hash holds for an account seated after its registration.
    pub account_keys: BTreeMap<u32, (String, [u8; 32])>,
    /// The genesis block's transactions as the engines took them.
    pub genesis: GenesisParts,
    /// The state-level two-tips (`None` for a plan without any).
    pub twotip: Option<TwotipState>,
    /// The releases the run made, in order (empty for a plan without a recovery record).
    pub recoveries: Vec<RecoveryMade>,
}

impl SlotRun {
    /// The tip height.
    pub fn tip(&self) -> u32 {
        self.blocks.last().map_or(1, |b| b.height)
    }

    /// The `genesis/<name>.json` of the stored chain, in the form of `vectors/id/genesis`.
    pub fn genesis_file(&self) -> Result<Value, String> {
        let config: Value = serde_json::from_str(&self.stored.config)
            .map_err(|e| format!("the model's configuration: {e}"))?;
        let genesis_hash = self.genesis_id;
        Ok(json!({
            "name": self.name,
            "chain_id": ids::CHAIN_ID,
            "network_name": ids::NETWORK,
            "epoch": ids::EPOCH,
            "ceremony_nonce": hex_of(&self.stored.ceremony_nonce),
            "ceremony_id": hex_of(&self.stored.ceremony_id),
            "genesis_hash": hex_of(&genesis_hash),
            "block_length": self.stored.genesis_block.len(),
            "block": heartwood_primitives::hex::encode(&self.stored.genesis_block),
            "config": config,
            "accounts": self.stored.accounts,
        }))
    }

    /// The `chains/<name>.json` of the stored chain.
    pub fn chain_file(&self) -> Value {
        json!({
            "chain": self.name,
            "genesis": format!("genesis/{}.json", self.name),
            "blocks": self.stored.blocks.iter().map(|b| heartwood_primitives::hex::encode(b)).collect::<Vec<_>>(),
            "note": format!("blocks 2 to {}, each with its real block witness; rounds are counted by slot", self.tip()),
        })
    }
}

/// Make the chain of `plan` with `engines`: the first is the leader (it forges and applies), the
/// others follow and must reach its digest after every block.
pub fn run_slots(engines: &mut [Box<dyn Engine>], plan: &SlotPlan) -> Res<SlotRun> {
    run_slots_mutated(engines, plan, tree::Mutation::None)
}

/// The engines that forge (the leaders).
fn forgers(engines: &[Box<dyn Engine>]) -> usize {
    engines.iter().filter(|e| !e.follows()).count()
}

/// Every leader forges the block of the first open slot from `from_slot` with the plan's transactions
/// `built` and then the evidence waiting; the leaders must forge the same block. `records` names the bound
/// of the signing record that signs the next block of each validator whose key two forgers run.
#[allow(clippy::too_many_arguments)]
fn forge(
    engines: &mut [Box<dyn Engine>],
    built: &[Built],
    waiting: &[Waiting],
    down: &[([u8; 32], u32, u32)],
    plan: &SlotPlan,
    from_slot: u32,
    height: u32,
    records: &BTreeMap<[u8; 32], u32>,
) -> Res<super::id::Forged> {
    let candidates: Vec<Vec<u8>> = built
        .iter()
        .map(|b| b.bytes.clone())
        .chain(waiting.iter().map(|w| w.bytes.clone()))
        .collect();
    let ask = SlotAsk {
        txs: &candidates,
        down,
        silent: &plan.silent,
        from_slot,
        second: None,
        records,
    };
    let mut forged = Vec::new();
    for engine in engines.iter_mut().filter(|e| !e.follows()) {
        forged.push(
            engine
                .forge_slot(&ask)
                .map_err(|e| format!("{} at height {height}: {e}", engine.name()))?,
        );
    }
    for pair in forged.windows(2) {
        if pair[0] != pair[1] {
            return Err(format!(
                "the engines forge different blocks at height {height}"
            ));
        }
    }
    if forged.is_empty() {
        return Err("no engine forges".into());
    }
    Ok(forged.swap_remove(0))
}

/// The producer of `forged` signs its block id with the consensus key the harness holds for it at the
/// block's round, which must be the key the leader has in force: the key's id and the signature.
fn signed_by(
    ids: &mut Identity,
    tracker: &Tracker,
    signing: &Signing,
    role_of_address: &BTreeMap<[u8; 32], String>,
    forged: &super::id::Forged,
) -> Res<([u8; 32], Vec<u8>)> {
    let height = forged.height;
    let producer_role = role_of_address
        .get(&forged.producer)
        .cloned()
        .ok_or_else(|| format!("the producer of height {height} is no known validator"))?;
    let label = ids::enacted_label(tracker, &producer_role);
    let key_id = ids.key_id(&label);
    if key_id.0 != forged.consensus_key_id {
        return Err(format!(
            "height {height}: the key this producer holds for {producer_role} ({label}) is not the one the model has in force"
        ));
    }
    let signature = ids::sign_block(ids, &signing.scope, &label, &forged.block_id)?;
    Ok((key_id.0, signature))
}

/// The run's record of a block the leader made and applied in `(slot, round, opens)` after a parent in
/// `parent_slot`: its producer's position and seated rank, and the missed slots before it.
#[allow(clippy::too_many_arguments)]
fn slot_block(
    seating: &BTreeMap<u32, RoundSeating>,
    positions: &BTreeMap<[u8; 32], u32>,
    forged: &super::id::Forged,
    applied: &AppliedBlock,
    (slot, round, opens): (u32, u32, bool),
    parent_slot: u32,
    key_id: [u8; 32],
    fields: HeaderFields,
) -> Res<SlotBlock> {
    let height = forged.height;
    let seats = seating
        .get(&round)
        .ok_or_else(|| format!("round {round} has no seating"))?;
    let producer_position = *positions
        .get(&forged.producer)
        .ok_or_else(|| format!("height {height}: the producer is no validator of the plan"))?;
    let rank = seats
        .seated
        .iter()
        .position(|p| *p == producer_position)
        .map(|i| i as u32 + 1)
        .ok_or_else(|| format!("height {height}: the producer holds no seat in round {round}"))?;
    let missed_slots = missed_slots_of(parent_slot, slot);
    if missed_slots.len() != applied.missed.len() {
        return Err(format!(
            "height {height}: the leader records {} missed slots, the slots say {}",
            applied.missed.len(),
            missed_slots.len()
        ));
    }
    let missed: Vec<(u32, u32)> = missed_slots
        .iter()
        .zip(&applied.missed)
        .map(|(s, who)| {
            positions
                .get(who)
                .map(|p| (*s, *p))
                .ok_or_else(|| format!("height {height}: a missed slot of a stranger"))
        })
        .collect::<Res<_>>()?;
    Ok(SlotBlock {
        height,
        slot,
        round,
        opens,
        producer: producer_position,
        index: slot % SEATS,
        rank,
        reward: applied.reward,
        missed,
        key_id,
        digest: applied.digest.clone(),
        block_id: applied.block_id,
        finality: applied.finality,
        fields,
        money: applied.money.clone(),
    })
}

/// The view's chain is the run's: after each block outside a two-tip, and after a two-tip is resolved.
fn same_chain(view: &Mirror, blocks: &[SlotBlock], height: u32) -> Res<()> {
    let chain = view.view()?.chain();
    let run: Vec<[u8; 32]> = blocks.iter().map(|b| b.block_id).collect();
    if chain.get(1..) != Some(&run[..]) {
        return Err(format!(
            "height {height}: the node's view of the held tree stands at height {} on another chain than the run's (height {})",
            chain.len(),
            run.len() + 1
        ));
    }
    Ok(())
}

/// [`run_slots`] with the view of the held tree changed by `mutation` (the tests that show the run can
/// fail).
pub fn run_slots_mutated(
    engines: &mut [Box<dyn Engine>],
    plan: &SlotPlan,
    mutation: tree::Mutation,
) -> Res<SlotRun> {
    run_slots_inner(engines, plan, mutation)
}

fn run_slots_inner(
    engines: &mut [Box<dyn Engine>],
    plan: &SlotPlan,
    mutation: tree::Mutation,
) -> Res<SlotRun> {
    plan.check()?;
    let recoveries = &plan.recoveries;
    if engines.is_empty() || engines[0].follows() {
        return Err("a lockstep needs a leader as its first engine".into());
    }
    // the keys the leader was started with (a follower may be started with others: the kills by configuration)
    let milestone = engines[0]
        .entry_keys()
        .cloned()
        .ok_or_else(|| format!("{} does not tell its finality keys", engines[0].name()))?;
    let mut ids = Identity::new(&plan.seed)?;
    selftest::run().map_err(|e| format!("self-test: {e:?}"))?;
    let genesis = ids::genesis(&mut ids)?;
    let mut inits = Vec::new();
    for engine in engines.iter_mut() {
        inits.push(
            engine
                .init(&genesis, SEATS)
                .map_err(|e| format!("{}: {e}", engine.name()))?,
        );
    }
    for pair in inits.windows(2) {
        if pair[0].genesis_id != pair[1].genesis_id || pair[0].digest != pair[1].digest {
            return Err("the engines disagree on the genesis block".into());
        }
    }
    let signing = Signing::new(inits[0].genesis_id);
    let mut tracker = Tracker::after_genesis();

    let mut role_of_address: BTreeMap<[u8; 32], String> = BTreeMap::new();
    let mut roles: Vec<String> = plan.accounts.clone();
    roles.push("funder".to_owned());
    roles.extend((1..=SEATS).map(|p| format!("v{p}")));
    for role in &roles {
        role_of_address.insert(*ids.address(role).as_bytes(), role.clone());
    }
    let mut positions: BTreeMap<[u8; 32], u32> = (1..=SEATS)
        .map(|p| (*ids.address(&format!("v{p}")).as_bytes(), p))
        .collect();
    for (index, role) in plan.accounts.iter().enumerate() {
        positions.insert(*ids.address(role).as_bytes(), position_of_account(index));
    }
    let down: Vec<([u8; 32], u32, u32)> = plan
        .down
        .iter()
        .map(|d| (*ids.address(&d.validator).as_bytes(), d.from, d.to))
        .collect();
    let mut accounts: BTreeMap<String, String> = BTreeMap::new();
    for role in &roles {
        accounts.insert(role.clone(), hex_of(ids.address(role).as_bytes()));
    }

    let end_slot = plan.rounds * SEATS;
    let (mut parent_height, mut parent_slot, mut parent_round) = (1u32, 0u32, 1u32);
    let mut blocks: Vec<SlotBlock> = Vec::new();
    let mut seating: BTreeMap<u32, RoundSeating> = BTreeMap::new();
    let mut outcomes: Vec<IntentOutcome> = Vec::new();
    let mut digests = vec![inits[0].digest.clone()];
    let mut followed_blocks: Vec<Followed> = Vec::new();
    let mut stored_blocks: Vec<Vec<u8>> = Vec::new();
    let mut updates: Vec<(u32, u32)> = Vec::new();
    let mut restarted_at = 0u32;
    let mut restarts: Vec<Restart> = Vec::new();
    let genesis_id = inits[0].genesis_id;

    // The state-level two-tips: one node's view of the held tree decides where the run's chain goes after
    // each pair; the evidence of each pair waits for a block that stays on the chain.
    if !plan.twotips.is_empty() && (engines[0].name() != "state-leader" || forgers(engines) != 1) {
        return Err("a plan with two-tips is led by the state machine alone".into());
    }
    let mut mirror = if plan.twotips.is_empty() {
        None
    } else {
        Some(Mirror::new(
            &plan.name,
            mutation,
            plan.twotips.iter().any(|t| t.second_forger),
        )?)
    };
    let last_twotip = plan.twotips.iter().map(|t| t.slot).max().unwrap_or(0);
    let mut pairs: Vec<PairMade> = Vec::new();
    let mut evidence: Vec<(EvidencePosted, [u8; 32], Vec<u8>)> = Vec::new();
    let mut waiting: Vec<Waiting> = Vec::new();
    // the refusals (pair, height) whose evidence was offered again, in a plan whose two-tips say so
    let offers_again = plan.twotips.iter().any(|t| t.offered_again);
    let mut again: BTreeSet<(usize, u32)> = BTreeSet::new();
    let mut across = CrossSlotBook::default();
    let mut signed: Vec<Signed> = Vec::new();
    let mut on_second: Option<[u8; 32]> = None;
    let mut twotips_done: Vec<u32> = Vec::new();
    // the validators whose key two forgers run, by position; the view takes the blocks until the first later
    // block of each and the block after it
    let mut two: BTreeMap<u32, TwoForgers> = BTreeMap::new();
    let mut feed_after = false;
    let address_of: BTreeMap<u32, [u8; 32]> = positions.iter().map(|(a, p)| (*p, *a)).collect();
    // the last slot a block was made in, on the chain or taken back: time does not go back, so the next block
    // stands after it (after a two-tip the chain's tip may be a block of an earlier slot)
    let mut last_slot = 0u32;
    let mut made_recoveries: Vec<RecoveryMade> = Vec::new();

    // The genesis block's round is read at the first block: the leader's projection after it.
    seating.insert(1, read_seating(engines, &positions)?);

    loop {
        let height = parent_height + 1;
        // a release between the parent and the block: every engine's milestone file gains its entry
        let due: Vec<&RecoveryPlan> = recoveries
            .iter()
            .filter(|r| r.after_height == parent_height)
            .filter(|r| {
                !made_recoveries
                    .iter()
                    .any(|m| (m.round, m.set_id) == (r.round, r.set_id))
            })
            .collect();
        for r in due {
            let anchor_id = match r.anchor_height {
                0 | 1 => genesis_id,
                at => usize::try_from(at - 2)
                    .ok()
                    .and_then(|i| blocks.get(i))
                    .map(|b| b.block_id)
                    .ok_or_else(|| {
                        format!("the release anchors at height {at}, no block of the chain")
                    })?,
            };
            let accounts: Vec<[u8; 32]> = r
                .validators
                .iter()
                .map(|role| *ids.address(role).as_bytes())
                .collect();
            let listed: Vec<u32> = accounts
                .iter()
                .map(|a| {
                    positions
                        .get(a)
                        .copied()
                        .ok_or("a listed account is no validator of the plan")
                })
                .collect::<Result<_, _>>()?;
            let release = Release {
                after_height: r.after_height,
                round: r.round,
                set_id: r.set_id,
                anchor_height: r.anchor_height,
                validators: accounts,
            };
            for engine in engines.iter_mut() {
                engine.release(&release).map_err(|e| {
                    format!(
                        "{} at the release after height {}: {e}",
                        engine.name(),
                        r.after_height
                    )
                })?;
            }
            made_recoveries.push(RecoveryMade {
                after_height: r.after_height,
                round: r.round,
                set_id: r.set_id,
                anchor_height: r.anchor_height,
                anchor_id,
                validators: listed,
            });
        }
        let mut intents: Vec<Intent> = Vec::new();
        if height == 2 {
            intents.push(funding_intent_for(&plan.funding));
        }
        intents.extend(
            plan.intents
                .iter()
                .filter(|i| i.at == height && i.is_transaction() && i.id != Verdict::Absent)
                .cloned(),
        );
        let mut ahead: BTreeMap<String, u64> = BTreeMap::new();
        let mut rotated: BTreeMap<String, u32> = BTreeMap::new();
        let mut built: Vec<Built> = Vec::new();
        let mut refused_here: Vec<IntentOutcome> = Vec::new();
        for intent in &intents {
            let n = ahead.get(&intent.sender).copied().unwrap_or(0);
            let r = rotated.get(&intent.sender).copied().unwrap_or(0);
            match ids::build(&mut ids, &tracker, &signing, intent, n, r)? {
                Attempt::Built(tx) => {
                    if intent.id == Verdict::Accepted {
                        *ahead.entry(intent.sender.clone()).or_insert(0) += 1;
                        if tx.effect == ids::Effect::Rotate {
                            *rotated.entry(intent.sender.clone()).or_insert(0) += 1;
                        }
                    }
                    built.push(tx);
                }
                Attempt::Refused {
                    intent: index,
                    code,
                } => {
                    if index == usize::MAX {
                        return Err(format!("the funding transfer was refused: {code}"));
                    }
                    refused_here.push(IntentOutcome {
                        intent: index,
                        height,
                        verdict: Verdict::Refused(code),
                    });
                }
            }
        }
        let from_slot = plan.first_open_slot(parent_slot.max(last_slot));
        let records: BTreeMap<[u8; 32], u32> = two
            .iter()
            .filter_map(|(p, t)| address_of.get(p).map(|a| (*a, t.due().1)))
            .collect();
        let mut forged = forge(
            engines, &built, &waiting, &down, plan, from_slot, height, &records,
        )?;
        let mut slot = forged.timestamp / SLOT_SECONDS;
        // a two-tip slot the chain passed over: its producer did not forge there
        if let Some(t) = plan.twotips.iter().find(|t| {
            t.slot > parent_slot.max(last_slot)
                && t.slot < slot.min(end_slot)
                && !twotips_done.contains(&t.slot)
        }) {
            return Err(format!(
                "the two-tip slot {} has no block: its producer is down there",
                t.slot
            ));
        }
        let twotip = plan.twotip_at(slot).cloned();
        let mut tracker_before = None;
        if let Some(t) = &twotip
            && slot < end_slot
        {
            // The first block of a two-tip is always taken back, so it carries none of the plan's
            // transactions; it carries a transfer of the harness (funder to wallet2, one unit) besides the
            // evidence waiting, so that a second block on the same parent differs from it.
            if !intents.is_empty() {
                return Err(format!(
                    "height {height}: the plan puts transactions in the first block of the two-tip at slot {}, which the demotion takes back",
                    t.slot
                ));
            }
            let mut marker = funding_intent_for(&BTreeMap::from([("wallet2".to_owned(), 1)]));
            marker.at = height;
            match ids::build(&mut ids, &tracker, &signing, &marker, 0, 0)? {
                Attempt::Built(tx) => built.push(tx),
                Attempt::Refused { code, .. } => {
                    return Err(format!(
                        "height {height}: the transfer of the first block of a two-tip is refused: {code}"
                    ));
                }
            }
            forged = forge(
                engines, &built, &waiting, &down, plan, from_slot, height, &records,
            )?;
            slot = forged.timestamp / SLOT_SECONDS;
            if slot != t.slot {
                return Err(format!(
                    "height {height}: the first block of the two-tip at slot {} stands in slot {slot}",
                    t.slot
                ));
            }
            tracker_before = Some(tracker.clone());
        }
        if forged.height != height {
            return Err(format!(
                "the engine forged height {} where {height} was due",
                forged.height
            ));
        }
        if slot >= end_slot {
            break; // the next block would stand in a round the chain does not cover
        }
        let candidates: Vec<Vec<u8>> = built
            .iter()
            .map(|b| b.bytes.clone())
            .chain(waiting.iter().map(|w| w.bytes.clone()))
            .collect();
        let fields =
            HeaderFields::of_header(&forged.header).map_err(|e| format!("height {height}: {e}"))?;
        if slot <= parent_slot {
            return Err(format!(
                "height {height}: the block's slot {slot} is not past its parent's {parent_slot}"
            ));
        }
        // what the plan says of the slot holds whatever the leader did: nobody forges in a silent stretch,
        // and a validator that is down in a slot does not forge in it
        if let Some((from, to)) = plan.silent.iter().find(|(f, t)| (*f..=*t).contains(&slot)) {
            return Err(format!(
                "height {height}: the block stands in slot {slot}, inside the silent slots {from}..={to}"
            ));
        }
        if let Some((_, from, to)) = down
            .iter()
            .find(|(who, f, t)| *who == forged.producer && (*f..=*t).contains(&slot))
        {
            return Err(format!(
                "height {height}: the producer is down in slots {from}..={to} and forged in slot {slot}"
            ));
        }
        let round = round_of_slot(slot);
        let opens = round > parent_round;
        if opens {
            ids::enact_by_slot(&mut tracker, parent_height, parent_round, round);
        }
        let (key_id, signature) =
            signed_by(&mut ids, &tracker, &signing, &role_of_address, &forged)?;
        let mut applied: Vec<AppliedBlock> = Vec::new();
        for engine in engines.iter_mut().filter(|e| !e.follows()) {
            applied.push(
                engine
                    .apply(&signature)
                    .map_err(|e| format!("{} at height {height}: {e}", engine.name()))?,
            );
        }
        for pair in applied.windows(2) {
            if pair[0] != pair[1] {
                return Err(format!(
                    "the engines disagree after height {height}: {} against {}",
                    pair[0].digest, pair[1].digest
                ));
            }
        }
        let applied = applied.swap_remove(0);
        if applied.round != round {
            return Err(format!(
                "height {height}: the leader's round {} is not the round {round} of slot {slot}",
                applied.round
            ));
        }
        let followed = Followed {
            header: forged.header.clone(),
            transactions: candidates
                .iter()
                .zip(&forged.verdicts)
                .filter(|(_, verdict)| verdict.is_none())
                .map(|(tx, _)| tx.clone())
                .collect(),
            digest: applied.digest.clone(),
            finality: applied.finality,
            candidates: candidates
                .iter()
                .zip(&forged.verdicts)
                .map(|(tx, verdict)| (tx.clone(), verdict.clone()))
                .collect(),
        };
        for engine in engines.iter_mut().filter(|e| e.follows()) {
            engine
                .follow(&followed)
                .map_err(|e| format!("{} at height {height}: {e}", engine.name()))?;
        }
        for (tx, verdict) in built.iter().zip(&forged.verdicts) {
            let outcome = match verdict {
                None => {
                    ids::commit(&mut tracker, tx, height);
                    if tx.effect == ids::Effect::UpdateConsensus
                        && let Some(position) = crate::n1::scenario::validator_position(&tx.sender)
                    {
                        updates.push((position, height));
                    }
                    Verdict::Accepted
                }
                Some(code) => Verdict::Refused(code.clone()),
            };
            if tx.intent == usize::MAX {
                if outcome != Verdict::Accepted {
                    return Err(format!(
                        "height {height}: a transfer of the harness was refused: {outcome:?}"
                    ));
                }
                continue;
            }
            outcomes.push(IntentOutcome {
                intent: tx.intent,
                height,
                verdict: outcome,
            });
        }
        outcomes.extend(refused_here);
        // every evidence waiting was judged in this block: carried or refused
        for (index, w) in waiting.drain(..).enumerate() {
            let verdict = forged
                .verdicts
                .get(built.len() + index)
                .cloned()
                .ok_or_else(|| format!("height {height}: no verdict on an evidence"))?;
            evidence.push((
                EvidencePosted {
                    pair: w.pair,
                    height,
                    verdict,
                },
                applied.block_id,
                w.bytes,
            ));
        }
        if opens {
            seating.insert(round, read_seating(engines, &positions)?);
            // a restart of the following engines in the middle of the chain, across a round boundary
            for engine in engines.iter_mut().filter(|e| e.follows()) {
                let replayed_before = engine.replayed_blocks();
                if engine
                    .restart()
                    .map_err(|e| format!("{} at height {height}: {e}", engine.name()))?
                {
                    restarted_at = height;
                    restarts.push(Restart {
                        engine: engine.name(),
                        height,
                        followed: height - 1,
                        replayed: engine.replayed_blocks().saturating_sub(replayed_before),
                    });
                }
            }
        }
        let block = slot_block(
            &seating,
            &positions,
            &forged,
            &applied,
            (slot, round, opens),
            parent_slot,
            key_id,
            fields,
        )?;
        let parent_id = blocks.last().map_or(genesis_id, |b| b.block_id);
        let plain = plain_header(&block, parent_id, genesis_id);
        let fed = parent_slot <= last_twotip || two.values().any(|t| t.later == 0) || feed_after;
        feed_after = false;
        // the signing record that signs the block: for a validator with two forgers the one the plan names,
        // which refuses a block that contradicts the block it holds (section 12, checked before signing);
        // the observer compares the block with the two blocks of the validator's pair
        let forger = match two.get_mut(&block.producer) {
            Some(t) => {
                if twotip.is_some() {
                    return Err(format!(
                        "slot {slot}: v{} has two forgers and double signs again: one two-tip per such validator",
                        block.producer
                    ));
                }
                let (due, _) = t.due();
                let record = if due == Forger::Second {
                    &mut t.records.1
                } else {
                    &mut t.records.0
                };
                if let Some(c) = tree::contradiction(record, &plain) {
                    return Err(format!(
                        "height {height}: the {:?} forger of v{} would not sign its block ({c} with the block its record holds)",
                        due, block.producer
                    ));
                }
                *record = plain;
                feed_after = t.later == 0;
                t.later += 1;
                due
            }
            None if twotip.as_ref().is_some_and(|t| t.second_forger) => {
                if pairs.iter().any(|p| p.producer == block.producer) {
                    return Err(format!(
                        "slot {slot}: v{} signed a pair before; a validator with two forgers has one two-tip",
                        block.producer
                    ));
                }
                Forger::First
            }
            None => Forger::Only,
        };
        signed.push(Signed {
            producer: block.producer,
            height,
            slot,
            id: block.block_id,
            forger,
        });
        // The node's detector of a contradiction across slots (`heartwood_finality::cross_slot`, the book
        // the relay's evidence observer reads), fed with every block of a run with two-tips (the runs that
        // keep a node's view; their chains enforce finality) as the node validates it: the header of
        // another slot it names makes a pair with this block, and the `EVIDENCE` of the two remembered
        // signed headers is offered to the blocks after it.
        let found = match mirror.is_some() {
            true => {
                let this = signed_of(&applied.block)?;
                (across.note(slot, this.clone())).map(|other| (other, this))
            }
            false => None,
        };
        if let Some((other, this)) = found {
            let member = (across.signed(&other).cloned())
                .ok_or("the detector no longer holds the header it named")?;
            let first = (member.header().height, *other.as_bytes());
            let (object, tx) = evidence_of_signed(member, this)?;
            pairs.push(PairMade {
                slot,
                producer: block.producer,
                sibling: false,
                first,
                second: (height, block.block_id),
                object,
                cross: true,
            });
            waiting.push(Waiting {
                pair: pairs.len() - 1,
                bytes: tx,
            });
        }
        // The relay's observer keeps an evidence its pool refused only because the accused was jailed or
        // withheld and offers it again after the release (`docs/finality.md` 9.2). Here: an evidence a block
        // of an earlier round refused for one of the two reasons is a candidate once more of the block after
        // the first block of each later round, until a block carries it or the state refuses it otherwise.
        if offers_again {
            for (posted, _, bytes) in &evidence {
                let barred = matches!(
                    posted.verdict.as_deref(),
                    Some("evidence_accused_jailed" | "evidence_accused_withheld")
                );
                let earlier = (blocks.iter()).any(|b| b.height == posted.height && b.round < round);
                if barred && earlier && again.insert((posted.pair, posted.height)) {
                    waiting.push(Waiting {
                        pair: posted.pair,
                        bytes: bytes.clone(),
                    });
                }
            }
        }
        last_slot = slot;
        digests.push(applied.digest.clone());
        stored_blocks.push(applied.block.clone());
        followed_blocks.push(followed);
        blocks.push(block);
        parent_height = height;
        parent_slot = slot;
        parent_round = round;

        // the node's view takes the block; outside a two-tip it stands where the run stands
        let Some(view) = mirror.as_mut().filter(|_| fed) else {
            continue;
        };
        let made = match on_second.take() {
            Some(second) => Made::OnSecond { second },
            None => Made::Next,
        };
        view.take(plain, made, forger)?;
        let Some(t) = twotip else {
            same_chain(view, &blocks, height)?;
            continue;
        };

        // The two-tip: the run takes back the first block (and its parent for a second on the parent's
        // parent), the leader makes the second block on the chain as it then stands, the view takes it, and
        // the run goes where the view stands (or on along the second when the next block is its child).
        let back = if t.sibling { 1 } else { 2 };
        if blocks.len() < back {
            return Err(format!(
                "slot {slot}: the first block stands on the genesis block, which has no parent"
            ));
        }
        let first = blocks.last().cloned().ok_or("no block")?;
        let keep = blocks.len() - back;
        for b in &blocks[keep..] {
            if two.contains_key(&b.producer) {
                return Err(format!(
                    "slot {slot}: the two-tip takes back a block of v{}, whose key two forgers run: not built here",
                    b.producer
                ));
            }
            if b.opens {
                return Err(format!(
                    "slot {slot}: a two-tip that takes back the first block of round {} is not built here",
                    b.round
                ));
            }
            if b.height == 2
                || (b.height != height && outcomes.iter().any(|o| o.height == b.height))
            {
                return Err(format!(
                    "slot {slot}: the block at height {} carries the plan's transactions and the demotion takes it back",
                    b.height
                ));
            }
        }
        let n = u32::try_from(back).map_err(|_| "a count")?;
        for engine in engines.iter_mut() {
            let digest = engine
                .revert(n)
                .map_err(|e| format!("{} taking back {back} blocks: {e}", engine.name()))?;
            if digest != digests[keep] {
                return Err(format!(
                    "slot {slot}: {} after taking back {back} blocks has digest {digest}, the run had {}",
                    engine.name(),
                    digests[keep]
                ));
            }
        }
        let taken_blocks = blocks.split_off(keep);
        digests.truncate(keep + 1);
        let taken_stored = stored_blocks.split_off(keep);
        let taken_followed = followed_blocks.split_off(keep);
        tracker = tracker_before
            .take()
            .ok_or("the tracker before the first block")?;
        // what a taken-back block carried or refused of the evidence waits again
        let taken_ids: Vec<[u8; 32]> = taken_blocks.iter().map(|b| b.block_id).collect();
        let (again, kept): (Vec<_>, Vec<_>) = evidence
            .into_iter()
            .partition(|(_, id, _)| taken_ids.contains(id));
        evidence = kept;
        waiting.extend(again.into_iter().map(|(posted, _, bytes)| Waiting {
            pair: posted.pair,
            bytes,
        }));
        (parent_height, parent_slot, parent_round) = blocks
            .last()
            .map_or((1, 0, 1), |b| (b.height, b.slot, b.round));
        // the second block, by the leader's own production path: the first's `MHPF` under the convention; with a
        // second forger its own record, which starts from the chain the leader now stands on (the producer's
        // latest block there: `max(record, own_latest)` with the record rebuilt from that block)
        let second_forger = if t.second_forger {
            Forger::Second
        } else {
            Forger::Only
        };
        let second_mhpf = if t.second_forger {
            blocks
                .iter()
                .rev()
                .find(|b| b.producer == first.producer)
                .map_or(0, |b| b.height)
        } else {
            first.fields.mhpf
        };
        let no_records = BTreeMap::new();
        let ask = SlotAsk {
            txs: &[],
            down: &down,
            silent: &plan.silent,
            from_slot: slot,
            second: Some(second_mhpf),
            records: &no_records,
        };
        let forged2 = engines[0]
            .forge_slot(&ask)
            .map_err(|e| format!("the second block of slot {slot}: {e}"))?;
        if forged2.timestamp / SLOT_SECONDS != slot
            || forged2.producer != forged.producer
            || forged2.height != parent_height + 1
        {
            return Err(format!(
                "slot {slot}: the second block is not the producer's block of the slot at height {}",
                parent_height + 1
            ));
        }
        let (key2, signature2) =
            signed_by(&mut ids, &tracker, &signing, &role_of_address, &forged2)?;
        let applied2 = engines[0]
            .apply(&signature2)
            .map_err(|e| format!("the second block of slot {slot}: {e}"))?;
        let fields2 =
            HeaderFields::of_header(&forged2.header).map_err(|e| format!("slot {slot}: {e}"))?;
        let second = slot_block(
            &seating,
            &positions,
            &forged2,
            &applied2,
            (slot, round, false),
            parent_slot,
            key2,
            fields2,
        )?;
        if applied2.round != round || round != parent_round {
            return Err(format!("slot {slot}: the second block opens a round"));
        }
        signed.push(Signed {
            producer: second.producer,
            height: second.height,
            slot,
            id: second.block_id,
            forger: second_forger,
        });
        let first_bytes = taken_stored.last().ok_or("the first block's bytes")?;
        if across.note(slot, signed_of(&applied2.block)?).is_some() {
            return Err(format!(
                "slot {slot}: the second block contradicts a block its producer signed for another slot: not built here"
            ));
        }
        let (object, bytes) = evidence_of(first_bytes, &applied2.block)?;
        pairs.push(PairMade {
            slot,
            producer: first.producer,
            sibling: t.sibling,
            first: (first.height, first.block_id),
            second: (second.height, second.block_id),
            object,
            cross: false,
        });
        waiting.push(Waiting {
            pair: pairs.len() - 1,
            bytes,
        });
        let parent_of_second = blocks.last().map_or(genesis_id, |b| b.block_id);
        let second_plain = plain_header(&second, parent_of_second, genesis_id);
        let new_two = t.second_forger.then(|| TwoForgers {
            twotip: t.clone(),
            later: 0,
            records: (plain, second_plain),
        });
        let view = mirror.as_mut().ok_or("the view")?;
        view.take(
            second_plain,
            Made::Second {
                first: first.block_id,
                sibling: t.sibling,
            },
            second_forger,
        )?;
        let followed2 = Followed {
            header: forged2.header.clone(),
            transactions: Vec::new(),
            digest: applied2.digest.clone(),
            finality: applied2.finality,
            candidates: Vec::new(),
        };
        twotips_done.push(slot);
        if t.child_on_second {
            // the next block stands on the second block: the run takes the second as its block now (the
            // view takes it with its child)
            for engine in engines.iter_mut().filter(|e| e.follows()) {
                let digest = engine.follow(&followed2).map_err(|e| {
                    format!("{} at the second block of slot {slot}: {e}", engine.name())
                })?;
                if digest != applied2.digest {
                    return Err(format!(
                        "slot {slot}: {} follows the second block to another digest",
                        engine.name()
                    ));
                }
            }
            digests.push(applied2.digest.clone());
            stored_blocks.push(applied2.block.clone());
            followed_blocks.push(followed2);
            on_second = Some(second.block_id);
            (parent_height, parent_slot, parent_round) = (second.height, slot, round);
            blocks.push(second);
            two.extend(new_two.map(|n| (first.producer, n)));
            continue;
        }
        // the run goes where the view stands: the second is taken back, then every block of the run's chain that
        // the view's chain does not hold, and the blocks of the view's chain the run took back are applied again
        let digest = engines[0]
            .revert(1)
            .map_err(|e| format!("taking back the second block of slot {slot}: {e}"))?;
        if Some(&digest) != digests.last() {
            return Err(format!(
                "slot {slot}: the leader does not come back to its chain after the second block"
            ));
        }
        let chain: Vec<[u8; 32]> = view.view()?.chain().get(1..).unwrap_or(&[]).to_vec();
        let common = blocks
            .iter()
            .zip(&chain)
            .take_while(|(b, id)| b.block_id == **id)
            .count();
        let (mut known_blocks, mut known_stored, mut known_followed) =
            (taken_blocks, taken_stored, taken_followed);
        if blocks.len() > common {
            let extra = blocks.len() - common;
            for b in &blocks[common..] {
                if two.contains_key(&b.producer) {
                    return Err(format!(
                        "slot {slot}: the view leaves a block of v{}, whose key two forgers run: not built here",
                        b.producer
                    ));
                }
                if b.opens || outcomes.iter().any(|o| o.height == b.height) {
                    return Err(format!(
                        "slot {slot}: the view leaves the block at height {}, which opens a round or carries the plan's transactions",
                        b.height
                    ));
                }
            }
            let n = u32::try_from(extra).map_err(|_| "a count")?;
            for engine in engines.iter_mut() {
                let digest = engine
                    .revert(n)
                    .map_err(|e| format!("{} taking back {extra} blocks: {e}", engine.name()))?;
                if digest != digests[common] {
                    return Err(format!(
                        "slot {slot}: {} after taking back {extra} blocks has digest {digest}, the run had {}",
                        engine.name(),
                        digests[common]
                    ));
                }
            }
            let left = blocks.split_off(common);
            digests.truncate(common + 1);
            let left_ids: Vec<[u8; 32]> = left.iter().map(|b| b.block_id).collect();
            let (again, kept): (Vec<_>, Vec<_>) = evidence
                .into_iter()
                .partition(|(_, id, _)| left_ids.contains(id));
            evidence = kept;
            waiting.extend(again.into_iter().map(|(posted, _, bytes)| Waiting {
                pair: posted.pair,
                bytes,
            }));
            known_blocks.extend(left);
            known_stored.extend(stored_blocks.split_off(common));
            known_followed.extend(followed_blocks.split_off(common));
        }
        for id in chain.iter().skip(blocks.len()) {
            if *id == first.block_id {
                return Err(format!(
                    "slot {slot}: the view keeps the first block of the pair on its chain"
                ));
            }
            let index = known_blocks
                .iter()
                .position(|b| b.block_id == *id)
                .ok_or_else(|| {
                    format!("slot {slot}: the view stands on a block the run did not take back")
                })?;
            let again = engines[0]
                .apply_block(&known_stored[index])
                .map_err(|e| format!("slot {slot}: the leader applying a block again: {e}"))?;
            if again.digest != known_blocks[index].digest {
                return Err(format!(
                    "slot {slot}: a block applied again reaches another digest"
                ));
            }
            for engine in engines.iter_mut().filter(|e| e.follows()) {
                engine
                    .follow(&known_followed[index])
                    .map_err(|e| format!("{} following a block again: {e}", engine.name()))?;
            }
            digests.push(again.digest);
            stored_blocks.push(known_stored[index].clone());
            followed_blocks.push(known_followed[index].clone());
            blocks.push(known_blocks[index].clone());
        }
        (parent_height, parent_slot, parent_round) = blocks
            .last()
            .map_or((1, 0, 1), |b| (b.height, b.slot, b.round));
        same_chain(view, &blocks, height)?;
        two.extend(new_two.map(|n| (first.producer, n)));
    }
    if let Some(t) = plan
        .twotips
        .iter()
        .find(|t| !twotips_done.contains(&t.slot))
    {
        return Err(format!("the two-tip at slot {} was not reached", t.slot));
    }
    if let Some(w) = waiting.first() {
        return Err(format!(
            "the chain ended before a block carried the evidence of the pair at slot {}",
            pairs.get(w.pair).map_or(0, |p| p.slot)
        ));
    }
    let twotip = mirror.map(|view| TwotipState {
        tree: view.run(
            seating
                .iter()
                .map(|(round, s)| (*round, s.order.clone()))
                .collect(),
        ),
        pairs,
        evidence: evidence.into_iter().map(|(posted, _, _)| posted).collect(),
        signed,
    });
    outcomes.sort_by_key(|o| o.intent);
    let mut keys: BTreeMap<u32, Vec<[u8; 32]>> = BTreeMap::new();
    for (position, _) in &updates {
        let generations = updates.iter().filter(|(p, _)| p == position).count();
        let list = (0..=generations)
            .map(|g| ids.key_id(&format!("v{position}/consensus/{g}")).0)
            .collect();
        keys.insert(*position, list);
    }
    Ok(SlotRun {
        name: plan.name.clone(),
        blocks,
        seating,
        outcomes,
        digests,
        followed: followed_blocks,
        engines: engines.iter().map(|e| e.name()).collect(),
        stored: Stored {
            genesis_block: inits[0].genesis_block.clone(),
            ceremony_id: genesis.ceremony,
            ceremony_nonce: genesis.nonce,
            config: inits[0].config.clone(),
            blocks: stored_blocks,
            accounts,
        },
        updates,
        keys,
        restarted_at,
        restarts,
        milestone,
        rounds: plan.rounds,
        genesis_id: inits[0].genesis_id,
        pause_kinds: plan
            .intents
            .iter()
            .map(|i| pause_kind_of(&i.kind))
            .collect(),
        genesis_keys: (1..=SEATS)
            .map(|p| (p, ids.key_id(&format!("v{p}/consensus/0")).0))
            .collect(),
        genesis: GenesisParts::of(&genesis),
        twotip,
        recoveries: made_recoveries,
        account_keys: plan
            .accounts
            .iter()
            .enumerate()
            .map(|(index, role)| {
                (
                    position_of_account(index),
                    (role.clone(), ids.key_id(&format!("{role}/consensus/0")).0),
                )
            })
            .collect(),
    })
}

/// The slots strictly between a parent's slot and a block's.
fn missed_slots_of(parent_slot: u32, slot: u32) -> Vec<u32> {
    (parent_slot + 1..slot).collect()
}

/// The position of the account `value` (hex text) names.
fn account_position(value: &Value, positions: &BTreeMap<[u8; 32], u32>, key: &str) -> Res<u32> {
    let bytes = value
        .as_str()
        .and_then(|t| heartwood_primitives::hex::decode_array::<32>(t).ok())
        .ok_or_else(|| format!("{key} holds a value that is not an account"))?;
    positions
        .get(&bytes)
        .copied()
        .ok_or_else(|| format!("{key} names a stranger"))
}

/// The seating of the leader's current round: the seated validators in seated-rank order and the
/// forging order, as positions, and what its round start's election check read when the leader tells
/// it.
fn read_seating(
    engines: &mut [Box<dyn Engine>],
    positions: &BTreeMap<[u8; 32], u32>,
) -> Res<RoundSeating> {
    let projection = engines[0]
        .project(&[])
        .map_err(|e| format!("the round's seating: {e}"))?;
    let accounts = |value: &Value, key: &str| -> Res<Vec<u32>> {
        value
            .as_array()
            .ok_or_else(|| format!("the projection has no {key}"))?
            .iter()
            .map(|a| account_position(a, positions, key))
            .collect()
    };
    let gate = match projection.0.get("gate") {
        None | Some(Value::Null) => None,
        Some(gate) => {
            let recorded = match &gate["recorded"] {
                Value::Null => None,
                change => Some((
                    account_position(&change["leaving"], positions, "leaving")?,
                    account_position(&change["entering"], positions, "entering")?,
                    change["election_height"]
                        .as_u64()
                        .and_then(|h| u32::try_from(h).ok())
                        .ok_or("the recorded change has no election height")?,
                )),
            };
            Some(GateFacts {
                ranking: accounts(&gate["ranking"], "ranking")?,
                jailed: accounts(&gate["jailed"], "jailed")?,
                resigned: accounts(&gate["resigned"], "resigned")?,
                sequence: gate["sequence"]
                    .as_u64()
                    .and_then(|n| u32::try_from(n).ok())
                    .ok_or("the round start has no set sequence")?,
                recorded,
            })
        }
    };
    Ok(RoundSeating {
        seated: accounts(&projection.0["seated"], "seated")?,
        order: accounts(&projection.0["order"], "order")?,
        gate,
    })
}
