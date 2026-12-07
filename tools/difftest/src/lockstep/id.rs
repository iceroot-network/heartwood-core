//! The ID lockstep producer: a chain of this release built from a scenario, headless.
//!
//! It makes the genesis block, funds the scenario's accounts at height 2 from the previous chain's
//! balances, builds each intent's transaction with the production builders and real signatures,
//! has the engines judge the block's candidates in order (a refused candidate is left out with its
//! code), signs the block with the producer's consensus key in force at its round, and applies it.
//! The first engine is the leader: it judges the candidates, forges each block and applies it. An
//! engine that only follows (the Rust state machine) is handed the leader's block after the leader
//! has applied it, applies it by its own rules and must give the same digest; every leader must
//! forge the same block.
//!
//! The producer reads from the scenario, never from the previous chain, except the funding amounts
//! (the previous chain's balances at the baseline height, times 10^10) that the caller passes in.

use heartwood_state::persist::StoreForms;
use std::collections::{BTreeMap, BTreeSet};

use heartwood_blockchain::processor::finality_rules::ChainBlock;
use heartwood_crypto::Milestones;
use heartwood_crypto::blocks::{BlockId, BodyEntry, build_genesis_block, decode_header};
use heartwood_crypto::transactions::types::Operation;
use heartwood_crypto::transactions::{Transaction, TxRules};
use heartwood_primitives::mldsa::{AfterAccept, CrossCheckPolicy, Sampling, selftest};
use heartwood_primitives::{Address, ChainIdentity, Hrp, SigningContext, SigningScope};
use heartwood_state::ApplyContext;
use heartwood_state::accounts::VoteWeightRules;
use heartwood_state::digest::{
    FINALITY_SECTION, SECTION_NAMES, chain_digest, csd2, finality_payload, section_payloads,
};
use heartwood_state::dpos::{rank_validators, take_snapshot};
use heartwood_state::finality::recovery::Crossing;
use heartwood_state::machine::{BlockInput, State};
use heartwood_state::milestone_values::round_rules;
use heartwood_state::persist::{export_layers, export_records, import_records_with};
use heartwood_state::slot_rounds::RoundRules;
use heartwood_transactions::Handlers;
use serde_json::Value;

use super::entry_keys::EntryKeys;
use crate::n1::Res;
use crate::n1::ids::{self, Attempt, Built, Identity, Signing, Tracker};
use crate::n1::mapping::{K, SEATS, round_first, round_last, round_of};
use crate::n1::projection::{Chain, Height, Round};
use crate::n1::scenario::{Intent, Kind, Scenario, Verdict, validator_position};

/// What an engine answers when the chain starts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InitAnswer {
    /// The height after genesis (1).
    pub height: u32,
    /// The genesis block's id.
    pub genesis_id: [u8; 32],
    /// The running state digest.
    pub digest: String,
    /// The validator accounts.
    pub validators: Vec<[u8; 32]>,
    /// The genesis block's bytes, when the engine gives them (the rules model does).
    pub genesis_block: Vec<u8>,
    /// The milestone values of the chain as the model states them (JSON text; empty when the engine
    /// gives none).
    pub config: String,
}

/// A block built from the candidates.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Forged {
    /// For each candidate in order: `None` accepted, `Some(code)` refused.
    pub verdicts: Vec<Option<String>>,
    /// The height.
    pub height: u32,
    /// The timestamp (seconds).
    pub timestamp: u32,
    /// The producer's account.
    pub producer: [u8; 32],
    /// The block id the producer signs.
    pub block_id: [u8; 32],
    /// The id of the consensus key the engine holds for the producer at this block.
    pub consensus_key_id: [u8; 32],
    /// The unsigned header's bytes.
    pub header: Vec<u8>,
}

/// A block the leader applied, as a following engine takes it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Followed {
    /// The unsigned header's bytes.
    pub header: Vec<u8>,
    /// The transactions the leader put in the block, in order.
    pub transactions: Vec<Vec<u8>>,
    /// The leader's running digest after the block.
    pub digest: String,
    /// What the leader holds of the finality rules after the block, for the follower to compare with its own.
    pub finality: Option<BlockFinality>,
    /// Every candidate the block was made from, in order, with the leader's verdict (`None` accepted, `Some(code)`
    /// refused): the transactions of the block are the accepted ones. A follower can judge each of them against
    /// the state before the block, which is how a rule that only refuses (the pause) is compared.
    pub candidates: Vec<(Vec<u8>, Option<String>)>,
}

/// What the leader holds of the finality rules after a block, on a chain whose first entry sets
/// `finality.fieldsFrom`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BlockFinality {
    /// Whether the block was judged paused (its round and the record after its parent).
    pub paused: bool,
    /// The tally's finalized height after the block.
    pub finalized: u32,
    /// The tally's expected prevoted height after the block.
    pub expected: u32,
    /// The round and the height of the last block whose application advanced the finalized height
    /// (the genesis block before the first advance); `None` on a chain that does not enforce.
    pub last_advance: Option<(u32, u32)>,
}

/// A block applied.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppliedBlock {
    /// The height.
    pub height: u32,
    /// The block id.
    pub block_id: [u8; 32],
    /// The producer's account.
    pub producer: [u8; 32],
    /// The block reward.
    pub reward: u128,
    /// The fees of the block.
    pub total_fee: u128,
    /// The part of the fees burned.
    pub burned_fees: u128,
    /// The donations paid out of the reward.
    pub donations: u128,
    /// The producers of the slots missed before the block.
    pub missed: Vec<[u8; 32]>,
    /// The round of the state after the block.
    pub round: u32,
    /// The running state digest.
    pub digest: String,
    /// The block's bytes as the chain stores it (empty when the engine does not give them).
    pub block: Vec<u8>,
    /// The finality rules after the block (`None` on a chain without `finality.fieldsFrom`).
    pub finality: Option<BlockFinality>,
    /// The money of the block as the state machine applied it (`None` from an engine that does not
    /// tell it: only the state machine leading a chain does).
    pub money: Option<BlockMoney>,
}

/// The money of a block as the state machine applied it: what `docs/spec/economics.md` and
/// `docs/finality.md` section 9.3 let a judge check against the header and the supply counters.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlockMoney {
    /// Each donation payout, in the order of the milestone's list.
    pub donations: Vec<([u8; 32], u128)>,
    /// The sum of the transactions' fees.
    pub total_fee: u128,
    /// The burned part of the fees.
    pub burned_fees: u128,
    /// What the producer was credited.
    pub forger_payout: u128,
    /// The producer's share of the reward burned because its rewards are withheld (0 otherwise).
    pub withheld: u128,
    /// The ROOT the block's `BURN` transactions destroy, read from its transactions.
    pub burns: u128,
    /// ROOT's `issued` counter after the block.
    pub issued: u128,
    /// ROOT's `burned` counter after the block.
    pub burned: u128,
    /// The economics hash of the block's header.
    pub economics_hash: [u8; 32],
}

/// What an engine says of its state when asked (an engine's own JSON; [`crate::n1::bridge::height_of`]
/// reads the model's).
#[derive(Debug, Clone, PartialEq)]
pub struct StateProjection(pub Value);

/// What a leader is asked to forge when the chain counts its rounds by slot.
#[derive(Debug, Clone, Copy)]
pub struct SlotAsk<'a> {
    /// The candidate transactions, in order.
    pub txs: &'a [Vec<u8>],
    /// The validators that forge nothing in the slots `from..=to` (account, first slot, last slot).
    pub down: &'a [([u8; 32], u32, u32)],
    /// Stretches of slots (first, last) in which nobody forges.
    pub silent: &'a [(u32, u32)],
    /// The earliest slot the block may take (the slots before it stay empty).
    pub from_slot: u32,
    /// `Some(m)`: the block is the second its producer signs for the slot `from_slot`, made on the
    /// leader's chain as it stands (the parent of the first, or the parent's parent), with the `MHPF`
    /// `m`: the first's (the signing record before the first, as the forger's mode copies it), or the
    /// second forger's own when two forgers run the producer's key. Only the state machine leading a
    /// chain makes one.
    pub second: Option<u32>,
    /// The height bound of the signing record that signs the next block of each validator whose key two
    /// forgers run, by account: the block's `MHPF` is `max(bound, own_latest)` (`docs/finality.md`
    /// section 12) instead of the highest height the producer signed. Empty on every chain without such a
    /// validator. Only the state machine leading a chain reads it.
    pub records: &'a BTreeMap<[u8; 32], u32>,
}

/// A release that appends a later milestone entry with a recovery record (`docs/finality.md` section
/// 14.2) to the file of a running chain: after the block at `after_height`, the entry stands at the next
/// height. The anchor's id is the id of the chain's block at `anchor_height`, which each engine reads
/// from its own chain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Release {
    /// The height of the last block before the release.
    pub after_height: u32,
    /// The round the record is keyed by.
    pub round: u32,
    /// The record's set id.
    pub set_id: u32,
    /// The anchor's height.
    pub anchor_height: u32,
    /// The accounts the record lists.
    pub validators: Vec<[u8; 32]>,
}

/// Something that judges and applies the blocks of an ID chain.
pub trait Engine {
    /// A short name for messages.
    fn name(&self) -> &'static str;
    /// Start the chain from the genesis block's transactions.
    fn init(&mut self, genesis: &ids::GenesisBuild, validators: u32) -> Res<InitAnswer>;
    /// Build the block of the next slot whose producer is not in `down` from the candidates.
    fn forge(&mut self, txs: &[Vec<u8>], down: &[[u8; 32]]) -> Res<Forged>;
    /// Build the block of the first slot the ask allows whose producer is not down in it, for a chain
    /// that counts its rounds by slot. An engine that does not forge by slot answers with an error.
    fn forge_slot(&mut self, _ask: &SlotAsk<'_>) -> Res<Forged> {
        Err(format!("{} does not forge by slot", self.name()))
    }
    /// Apply the block forged last, with the producer's signature.
    fn apply(&mut self, signature: &[u8]) -> Res<AppliedBlock>;
    /// The state's quantities, with the balances of `accounts`.
    fn project(&mut self, accounts: &[[u8; 32]]) -> Res<StateProjection>;
    /// Take back the last `blocks` blocks; returns the digest after.
    fn revert(&mut self, blocks: u32) -> Res<String>;
    /// Apply again a block this leader made and took back (the bytes it answered for it). An engine
    /// that does not lead a chain this way answers with an error.
    fn apply_block(&mut self, _block: &[u8]) -> Res<AppliedBlock> {
        Err(format!("{} does not apply a stored block", self.name()))
    }
    /// Whether the engine only follows a leader (it does not forge).
    fn follows(&self) -> bool {
        false
    }
    /// Apply the block a leader applied; returns the engine's running digest after it.
    fn follow(&mut self, _block: &Followed) -> Res<String> {
        Err(format!("{} does not follow", self.name()))
    }
    /// Stop and start again from the records the engine would keep on disk (a restart in the middle of
    /// a chain), and check that the state it comes back to has the digest it had. Answers whether the
    /// engine restarted; the blocks applied before are not taken back by a revert afterwards.
    fn restart(&mut self) -> Res<bool> {
        Ok(false)
    }
    /// The blocks the restarts of this engine replayed from the genesis block, in all: 0 for an engine
    /// whose restart is not a replay.
    fn replayed_blocks(&self) -> u64 {
        0
    }
    /// The finality keys of the first milestone entry the engine was started with, as the scenario named
    /// them (not as a milestone loader read them back); `None` for an engine that does not take them.
    fn entry_keys(&self) -> Option<&EntryKeys> {
        None
    }
    /// Take a release: the chain's milestone file gains the entry of `release` from the next block on. An
    /// engine that cannot answers with an error.
    fn release(&mut self, _release: &Release) -> Res<()> {
        Err(format!("{} does not take a release", self.name()))
    }
}

/// The running digest policy of the state machine's signature checks: the same as the node's tests.
pub(crate) const POLICY: CrossCheckPolicy = CrossCheckPolicy {
    transactions: Sampling { every: 0 },
    consensus_objects: AfterAccept,
};

/// A function the leading engine calls after each block it applied, with the block's height and the state
/// after it (the asset mix reads the sections and balances of every height there).
pub type Observer = Box<dyn FnMut(u32, &State) -> Res<()>>;

thread_local! {
    static OBSERVER: std::cell::RefCell<Option<Observer>> = const { std::cell::RefCell::new(None) };
}

/// Set (or, with `None`, clear) the observer of the blocks the leading engine applies on this thread.
pub fn set_observer(observer: Option<Observer>) {
    OBSERVER.with(|slot| *slot.borrow_mut() = observer);
}

/// Tell the observer of this thread, if there is one, that the block at `height` is applied.
pub(crate) fn observe(height: u32, state: &State) -> Res<()> {
    OBSERVER.with(|slot| match slot.borrow_mut().as_mut() {
        Some(observer) => observer(height, state),
        None => Ok(()),
    })
}

/// The rules the lockstep reads the transactions of a block by under the values `params`: `EVIDENCE` on a
/// network that enforces finality, and the switches and time-lock bounds of the asset release the values set
/// (all off on a chain whose entry sets none).
pub(crate) fn chain_tx_rules(params: &heartwood_crypto::Params) -> TxRules {
    TxRules {
        evidence_active: heartwood_state::finality::enforces(params),
        seedbed: params.seedbed_features(),
        time_locks: heartwood_crypto::assets::TimeLockBounds::in_force(params),
        ..TxRules::default()
    }
}

/// The milestone of the development network, as `tools/idref`'s default configuration states it
/// (53 validators, the tiers and the secondary reward, the base rate and the surcharges, the burn
/// minimum, the vote limits, the revoke delay of two rounds).
fn devnet_milestones(
    seats: u32,
    donations: &[([u8; 32], u16)],
    by_slot: bool,
    keys: &EntryKeys,
) -> Res<(Milestones, String)> {
    let first = devnet_first_entry(seats, donations, by_slot, keys);
    Ok((load_milestones(&first, "")?, first))
}

/// The milestone file of the chain: its first entry `first` and the later entries `later` (each preceded
/// by a comma), as a release appends them.
fn load_milestones(first: &str, later: &str) -> Res<Milestones> {
    let file = format!(r#"{{"milestones":[{first}{later}]}}"#);
    Milestones::load(&file, Hrp::Tice).map_err(|e| format!("the development milestone: {e:?}"))
}

/// The first entry of the development network's milestone file.
fn devnet_first_entry(
    seats: u32,
    donations: &[([u8; 32], u16)],
    by_slot: bool,
    keys: &EntryKeys,
) -> String {
    let donations: Vec<String> = donations
        .iter()
        .map(|(address, bp)| {
            format!(
                r#"{{"address":"{}","basisPoints":{bp}}}"#,
                Address::from_bytes(*address).to_text(Hrp::Tice)
            )
        })
        .collect();
    let entry = format!(
        r#"{{"height":1,"activeValidators":{seats},"blockTime":8,
        "block.headerVersions":[1],"transaction.formats":[1],"feeBasisPoints":9000,
        "block.maxTransactions":150,"block.maxPayload":4194304,"block.maxTransactionBytes":32768,
        "validator.revokeDelay":{revoke},"dynamicFees.minFee":"31250000000000",
        "dynamicFees.witnessAllowance":{{"ml-dsa-65":3000}},
        "dynamicFees.addonBytes":{{"transfer":85,"secondKeyRegister":99,"keyRotate":99,
        "multiSignature":16,"vote":98,"validatorUpdate":0,"validatorRegistration":8000000,
        "nameRegister":4000000,"nameClaim":4000000,"shareDeclare":800000}},
        "names.listVersion":1,"burn.minimumAmount":"20000000000000000",
        "reward.tiers":["1800000000000000000","1900000000000000000","2000000000000000000",
        "2100000000000000000","2200000000000000000"],"reward.secondary":"1800000000000000000",
        "voteWeight.supplyThresholdBasisPoints":500,{slots}{finality}"donations":[{list}]}}"#,
        revoke = 2 * seats,
        finality = keys.json_members(),
        slots = if by_slot {
            r#""finality.roundsBySlot":true,"#
        } else {
            ""
        },
        list = donations.join(",")
    );
    if keys.assets() == 0 {
        return entry;
    }
    with_assets(&entry, keys.assets())
}

/// The first entry `entry` with the switches, parameters and surcharges of the asset release for the
/// milestones 1 to `ac` (those of `levels::nminus1_run::crossing_entry`, at height 1).
fn with_assets(entry: &str, ac: u8) -> String {
    let mut first: Value = serde_json::from_str(entry).expect("the first entry is JSON");
    let added = crate::ac_nminus1_run::crossing_entry(ac, 1, &first)
        .expect("the template of the asset release");
    if let (Some(first), Some(added)) = (first.as_object_mut(), added.as_object()) {
        for (key, value) in added {
            if key != "height" {
                first.insert(key.clone(), value.clone());
            }
        }
    }
    first.to_string()
}

/// The Rust state machine as a following engine: it starts from the same genesis block, applies
/// each block the leader applied by its own rules (the production handlers verify every
/// transaction's signatures) and must give the leader's running digest after every block.
#[derive(Default)]
pub struct StateEngine {
    running: Option<Running>,
    by_slot: bool,
    keys: EntryKeys,
    /// A restart of a chain that enforces finality also replays the chain from the genesis block,
    /// after the start from the records ([`StateEngine::replaying`]).
    replay_restart: bool,
    /// The genesis block's transactions, kept for a replay.
    genesis: Option<GenesisParts>,
    /// The blocks the restarts replayed, in all.
    replayed: u64,
    /// The releases the chain took: the height of the last block before each and the later entry it
    /// appended to the milestone file (a replay takes them at the same heights).
    releases: Vec<(u32, String)>,
}

/// The parts of [`ids::GenesisBuild`]: what a replay starts from, and what a run keeps so that an engine
/// started afterwards takes the same genesis block (the signatures are hedged: a genesis made again has
/// other bytes).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GenesisParts {
    ceremony: [u8; 32],
    nonce: [u8; 32],
    transactions: Vec<Vec<u8>>,
    donations: Vec<([u8; 32], u16)>,
}

impl GenesisParts {
    /// The first entry of the milestone file of a chain by slot with `seats` seats and the finality and
    /// asset keys `keys`, with this genesis block's donations: the entry the engines loaded.
    pub fn first_entry(&self, seats: u32, keys: &EntryKeys) -> String {
        devnet_first_entry(seats, &self.donations, true, keys)
    }

    /// The parts of `genesis`.
    pub fn of(genesis: &ids::GenesisBuild) -> GenesisParts {
        GenesisParts {
            ceremony: genesis.ceremony,
            nonce: genesis.nonce,
            transactions: genesis.transactions.clone(),
            donations: genesis.donations.clone(),
        }
    }

    /// The genesis build again.
    pub fn build(&self) -> ids::GenesisBuild {
        ids::GenesisBuild {
            ceremony: self.ceremony,
            nonce: self.nonce,
            transactions: self.transactions.clone(),
            donations: self.donations.clone(),
        }
    }
}

impl StateEngine {
    /// A following engine whose chain counts its rounds by slot (`finality.roundsBySlot` from
    /// height 1, a fresh genesis).
    pub fn by_slot() -> StateEngine {
        StateEngine {
            running: None,
            by_slot: true,
            keys: EntryKeys::default(),
            replay_restart: false,
            genesis: None,
            replayed: 0,
            releases: Vec::new(),
        }
    }

    /// [`StateEngine::by_slot`] on a chain whose first entry sets the finality keys `keys`.
    pub fn by_slot_with(keys: &EntryKeys) -> StateEngine {
        StateEngine {
            keys: keys.clone(),
            ..StateEngine::by_slot()
        }
    }

    /// [`StateEngine::by_slot_with`] whose restart on a chain that enforces finality, after the
    /// export and import of the records that every restart is, also replays every block it followed
    /// from the genesis block, and must come back to the same digest after every block. On any other
    /// chain the restart is the export and import of the records only.
    pub fn replaying(keys: &EntryKeys) -> StateEngine {
        StateEngine {
            replay_restart: true,
            ..StateEngine::by_slot_with(keys)
        }
    }

    /// The state the engine holds, when started.
    pub(crate) fn state(&self) -> Option<&State> {
        self.running.as_ref().map(|r| &r.state)
    }

    /// The parts of the running engine a leader reads and changes, when started.
    pub(crate) fn running_mut(&mut self) -> Option<&mut Running> {
        self.running.as_mut()
    }

    /// The finality keys of the first entry.
    pub(crate) fn keys(&self) -> &EntryKeys {
        &self.keys
    }

    /// The height of the engine's tip (1 before any block).
    fn tip_height(&self) -> u32 {
        self.running.as_ref().map_or(1, |r| r.state.height())
    }

    /// Append the later entry `entry` (text) to the milestone file after the block at `after`.
    fn append_entry(&mut self, after: u32, entry: String) -> Res<()> {
        self.releases.push((after, entry));
        let later: String = self
            .releases
            .iter()
            .map(|(_, entry)| format!(",{entry}"))
            .collect();
        let running = self
            .running
            .as_mut()
            .ok_or("the state engine is not started")?;
        running.milestones = load_milestones(&running.first_entry, &later)?;
        Ok(())
    }

    /// The blocks the restarts of this engine replayed from the genesis block, in all ([`StateEngine::replaying`]).
    pub fn replayed(&self) -> u64 {
        self.replayed
    }

    /// A restart from the records: the records of the running state are exported and imported under the
    /// chain's forms, and the state must come back to the digest it had.
    fn restart_from_records(&mut self) -> Res<()> {
        let running = self
            .running
            .as_mut()
            .ok_or("the state engine is not started")?;
        let records = export_records(&running.state).map_err(|e| format!("export: {e:?}"))?;
        // The records of the asset layer (empty on a chain without it) are a store's own, with the marker that
        // says from which block the layer exists.
        let layers = export_layers(&running.state);
        let forms = StoreForms::of(&running.milestones)
            .map_err(|e| format!("forms: {e}"))?
            .with_layers(&layers.marker)
            .map_err(|e| format!("the layer marker: {e:?}"))?;
        running.state =
            import_records_with(&records, &layers, &forms).map_err(|e| format!("import: {e:?}"))?;
        running
            .state
            .check()
            .map_err(|e| format!("the restarted state is inconsistent: {e}"))?;
        let n = running.digests.len();
        let before = if n >= 2 {
            running.digests[n - 2]
        } else {
            [0; 32]
        };
        let again = chain_digest(
            &before,
            &csd2(&running.state)
                .map_err(|e| format!("digest: {e}"))?
                .height_digest,
        );
        if running.digests.last() != Some(&again) {
            return Err(format!(
                "the state after a restart has digest {}, not {}",
                digest_hex(&again),
                running.digests.last().map(digest_hex).unwrap_or_default()
            ));
        }
        Ok(())
    }

    /// A restart by a replay from the genesis block of the blocks followed; the replayed engine takes
    /// the place of this one when it reaches the same digest after every block.
    fn replay(&mut self) -> Res<bool> {
        let genesis = self
            .genesis
            .as_ref()
            .ok_or("the state engine is not started")?
            .build();
        let (followed, digests) = {
            let running = self
                .running
                .as_ref()
                .ok_or("the state engine is not started")?;
            (running.followed.clone(), running.digests.clone())
        };
        let mut fresh = StateEngine::by_slot_with(&self.keys);
        fresh.replay_restart = true;
        fresh.init(&genesis, SEATS)?;
        let releases = self.releases.clone();
        for (index, block) in followed.iter().enumerate() {
            // a release stood between its last block and the next: a replay takes it at the same height
            for (after, entry) in &releases {
                if *after == fresh.tip_height() {
                    fresh.append_entry(*after, entry.clone())?;
                }
            }
            let got = fresh
                .follow(block)
                .map_err(|e| format!("the replay after a restart: {e}"))?;
            let want = digests.get(index + 1).map(digest_hex).unwrap_or_default();
            if got != want {
                return Err(format!(
                    "the replay after a restart reaches digest {got} at height {}, the state had {want}",
                    index + 2
                ));
            }
        }
        // a release after the last block followed is in force already
        for (after, entry) in &releases {
            if *after == fresh.tip_height() && !fresh.releases.iter().any(|(a, _)| a == after) {
                fresh.append_entry(*after, entry.clone())?;
            }
        }
        self.running = fresh.running;
        self.replayed += followed.len() as u64;
        Ok(true)
    }

    /// The state after the last block followed, read without changing it, in the form of the model's
    /// `dump` (`model_bridge.py`): the payload of every section of the digest (`section_payloads`,
    /// and the finality section's from the lift) and what a round start made on this state reads
    /// (the snapshot's supply and threshold, the active validators ranked as `rank_validators` ranks
    /// them with their weights, and the pending consensus keys).
    pub fn dump(&self) -> Res<Value> {
        let running = self
            .running
            .as_ref()
            .ok_or("the state engine is not started")?;
        let state = &running.state;
        let params = running.milestones.at(state.height().saturating_add(1));
        let rules = VoteWeightRules::from_params(params).map_err(|e| format!("rules: {e}"))?;
        let payloads = section_payloads(state).map_err(|e| format!("payloads: {e}"))?;
        let mut sections: Vec<Value> = SECTION_NAMES
            .iter()
            .zip(&payloads)
            .map(|(name, payload)| serde_json::json!([name, hex_text(payload)]))
            .collect();
        if let Some(payload) = finality_payload(state) {
            sections.push(serde_json::json!([FINALITY_SECTION, hex_text(&payload)]));
        }
        let snapshot =
            take_snapshot(state.ledger(), &rules).map_err(|e| format!("snapshot: {e}"))?;
        let ranking: Vec<Value> = rank_validators(state.ledger(), &rules)
            .map_err(|e| format!("ranking: {e}"))?
            .iter()
            .map(|entry| {
                serde_json::json!([hex_text(entry.account.as_bytes()), entry.weight.to_string()])
            })
            .collect();
        let pending: Vec<Value> = state
            .ledger()
            .validators()
            .iter()
            .filter_map(|record| {
                record.keys.pending_consensus.as_ref().map(|(key, _)| {
                    serde_json::json!([
                        hex_text(record.account.as_bytes()),
                        hex_text(&key.key_id().0),
                        key.since
                    ])
                })
            })
            .collect();
        Ok(serde_json::json!({
            "height": state.height(),
            "round": state.round().number(),
            "sections": sections,
            "supply": snapshot.supply.to_string(),
            "threshold": snapshot.threshold.to_string(),
            "ranking": ranking,
            "pending": pending,
        }))
    }
}

fn hex_text(bytes: &[u8]) -> String {
    heartwood_primitives::hex::encode(bytes)
}

/// The parts of a started state engine.
pub(crate) struct Running {
    /// The state after the last block.
    pub(crate) state: State,
    /// The chain's milestones.
    pub(crate) milestones: Milestones,
    /// The first entry of the milestone file, as text (a release appends later entries to it).
    pub(crate) first_entry: String,
    /// The signing scope above height 1.
    pub(crate) scope: SigningScope,
    /// The running digest after each height, from height 1.
    pub(crate) digests: Vec<[u8; 32]>,
    /// The id and the producer of each block followed, from height 1 (the chain header rule 3 and a
    /// round start with a recovery record read).
    pub(crate) blocks: Vec<ChainBlock>,
    /// The blocks followed, from height 2 (a replay hands them again).
    pub(crate) followed: Vec<Followed>,
    /// The genesis block's bytes.
    pub(crate) genesis_block: Vec<u8>,
    /// The ceremony scope of the genesis block.
    pub(crate) genesis_scope: SigningScope,
}

pub(crate) fn digest_hex(bytes: &[u8; 32]) -> String {
    heartwood_primitives::hex::encode(bytes)
}

impl Engine for StateEngine {
    fn name(&self) -> &'static str {
        "state"
    }

    fn follows(&self) -> bool {
        true
    }

    fn init(&mut self, genesis: &ids::GenesisBuild, validators: u32) -> Res<InitAnswer> {
        let (milestones, first_entry) =
            devnet_milestones(validators, &genesis.donations, self.by_slot, &self.keys)?;
        self.releases.clear();
        let rules = TxRules::default().for_genesis();
        let transactions: Vec<Transaction<Operation>> = genesis
            .transactions
            .iter()
            .map(|bytes| {
                Transaction::decode(bytes, &rules)
                    .map_err(|e| format!("a genesis transaction does not decode: {e:?}"))
            })
            .collect::<Res<_>>()?;
        let entries: Vec<BodyEntry<'_>> = transactions
            .iter()
            .map(|t| BodyEntry {
                id: t.id().0,
                transaction: t.bytes(),
                witness: t.witness_bytes(),
            })
            .collect();
        let built = build_genesis_block(genesis.ceremony, &entries)
            .map_err(|e| format!("the genesis block: {e:?}"))?;
        let ceremony_scope = SigningScope {
            chain: ChainIdentity {
                chain_id: ids::CHAIN_ID,
                genesis_hash: [0; 32],
                hrp: Hrp::Tice,
            },
            context: SigningContext::Ceremony(genesis.ceremony),
        };
        let ctx = ApplyContext {
            height: 1,
            params: milestones.at(1),
            scope: &ceremony_scope,
            policy: &POLICY,
            slot: 0,
            finalized_height: None,
        };
        let block = BlockInput {
            header: &built.header,
            id: built.id,
            transactions: &transactions,
        };
        let state = State::from_genesis(&Handlers, &ctx, &block)
            .map_err(|e| format!("the genesis block is refused: {e}"))?;
        state
            .check()
            .map_err(|e| format!("the genesis state is inconsistent: {e}"))?;
        let first = chain_digest(
            &[0; 32],
            &csd2(&state)
                .map_err(|e| format!("digest: {e}"))?
                .height_digest,
        );
        let answer = InitAnswer {
            height: 1,
            genesis_id: *built.id.as_bytes(),
            digest: digest_hex(&first),
            validators: Vec::new(),
            genesis_block: Vec::new(),
            config: String::new(),
        };
        self.genesis = Some(GenesisParts::of(genesis));
        self.running = Some(Running {
            state,
            scope: Signing::new(*built.id.as_bytes()).scope,
            milestones,
            first_entry,
            digests: vec![first],
            blocks: vec![ChainBlock {
                id: *built.id.as_bytes(),
                producer: built.header.producer,
            }],
            followed: Vec::new(),
            genesis_block: built.bytes.clone(),
            genesis_scope: ceremony_scope,
        });
        Ok(answer)
    }

    fn forge(&mut self, _: &[Vec<u8>], _: &[[u8; 32]]) -> Res<Forged> {
        Err("the state machine follows a leader; it does not forge".into())
    }

    fn apply(&mut self, _: &[u8]) -> Res<AppliedBlock> {
        Err("the state machine follows a leader; it does not apply a forged block".into())
    }

    fn project(&mut self, _: &[[u8; 32]]) -> Res<StateProjection> {
        Err("the state machine follower gives no projection".into())
    }

    fn revert(&mut self, blocks: u32) -> Res<String> {
        let running = self
            .running
            .as_mut()
            .ok_or("the state engine is not started")?;
        for _ in 0..blocks {
            running
                .state
                .revert_last_block()
                .map_err(|e| format!("revert: {e}"))?;
            running.digests.pop();
            running.blocks.pop();
            running.followed.pop();
        }
        Ok(running.digests.last().map(digest_hex).unwrap_or_default())
    }

    fn restart(&mut self) -> Res<bool> {
        // The records are read back under the chain's forms: on a chain that enforces finality the chain record's
        // rules part and the tails of the validator and key-index records give the rules state back. A replaying
        // engine then restarts such a chain a second time, by a replay of the whole chain from the genesis block
        // that must reach every digest the engine had.
        self.restart_from_records()?;
        if self.replay_restart && self.keys.switch_is_on("finality.rulesFrom") {
            return self.replay();
        }
        Ok(true)
    }

    fn replayed_blocks(&self) -> u64 {
        self.replayed
    }

    fn entry_keys(&self) -> Option<&EntryKeys> {
        Some(&self.keys)
    }

    fn release(&mut self, release: &Release) -> Res<()> {
        let running = self
            .running
            .as_ref()
            .ok_or("the state engine is not started")?;
        if running.state.height() != release.after_height {
            return Err(format!(
                "the release stands after height {}, the chain is at {}",
                release.after_height,
                running.state.height()
            ));
        }
        let anchor = usize::try_from(release.anchor_height)
            .ok()
            .and_then(|h| h.checked_sub(1))
            .and_then(|i| running.blocks.get(i))
            .ok_or_else(|| {
                format!(
                    "the anchor at height {} is no block of the chain",
                    release.anchor_height
                )
            })?;
        let mut accounts = release.validators.clone();
        accounts.sort_unstable();
        let list: Vec<String> = accounts
            .iter()
            .map(|a| format!("\"{}\"", hex_text(a)))
            .collect();
        let entry = format!(
            r#"{{"height":{height},"finality.recovery":{{"round":{round},"setId":{set_id},"anchor":{{"height":{anchor_height},"blockId":"{id}"}},"validators":[{list}]}}}}"#,
            // entries stand at ascending heights: a second release after the same block takes the next height
            height = release.after_height
                + 1
                + u32::try_from(
                    self.releases
                        .iter()
                        .filter(|(after, _)| *after == release.after_height)
                        .count()
                )
                .map_err(|_| "a count")?,
            round = release.round,
            set_id = release.set_id,
            anchor_height = release.anchor_height,
            id = hex_text(&anchor.id),
            list = list.join(",")
        );
        self.append_entry(release.after_height, entry)
    }

    fn follow(&mut self, block: &Followed) -> Res<String> {
        let running = self
            .running
            .as_mut()
            .ok_or("the state engine is not started")?;
        // the finality fields may be nonzero in every header above the genesis block of a chain that sets
        // `finality.fieldsFrom` (the lift is the first of them)
        let lifted = self.keys.switch_is_on("finality.fieldsFrom");
        let header = decode_header(&block.header, |version, _| version == 1, lifted)
            .map_err(|e| format!("the header does not decode: {e:?}"))?;
        // `EVIDENCE` reads only on a network that enforces finality, as the block processor reads it
        let rules = chain_tx_rules(running.milestones.at(header.height));
        let transactions: Vec<Transaction<Operation>> = block
            .transactions
            .iter()
            .map(|bytes| {
                Transaction::decode(bytes, &rules)
                    .map_err(|e| format!("a transaction does not decode: {e:?}"))
            })
            .collect::<Res<_>>()?;
        let block_id = BlockId::of_header_bytes(&block.header);
        let input = BlockInput {
            header: &header,
            id: block_id,
            transactions: &transactions,
        };
        let height = header.height;
        // The ids of the chain at the anchors of the records due at this block's round start
        let round = 1 + header.timestamp / crate::lockstep::slots::SLOT_SECONDS / SEATS;
        let by_slot_rules = if self.by_slot {
            Some(
                round_rules(&running.milestones, height)
                    .map_err(|e| format!("height {height}: the round rules: {e}"))?,
            )
        } else {
            None
        };
        let crossing = match &by_slot_rules {
            Some(rules) => crossing_of(rules, &running.state, round, &running.blocks),
            None => Crossing::none(),
        };
        // The header rules of the finality fields, by the processor's rule functions over this state (row 5a)
        if let Some(rules) = &by_slot_rules {
            let params = running.milestones.at(height);
            let phase = super::header_rules::Phase {
                lifted: lifted && params.lifts_finality_fields(),
                enforced: lifted && running.milestones.enforces_finality_rules_at(height),
            };
            let chain = &running.scope.chain;
            super::header_rules::judge(
                &running.state,
                (rules, &crossing),
                params,
                (chain.chain_id, &chain.genesis_hash),
                &running.blocks,
                phase,
                &header,
            )
            .map_err(|e| format!("height {height}: {e}"))?;
        }
        // The state's verdict on every candidate, over the state before the block: the pause of the block's round
        // (the round of its slot) and the pause-list kind of the operation. A block whose round start applies a
        // recovery record is judged after the record, free of the pause.
        let mut pause = running.state.pause_at(round);
        let crossing_block = match &by_slot_rules {
            Some(rules) => running
                .state
                .recovery_applies_at(rules, &crossing, round, running.milestones.at(height))
                .map_err(|e| format!("height {height}: the recovery records: {e}"))?,
            None => false,
        };
        if crossing_block {
            pause = heartwood_state::finality::stall::Pause::Free;
        }
        if let Some(want) = block.finality
            && want.last_advance.is_some()
            && (pause == heartwood_state::finality::stall::Pause::Paused) != want.paused
        {
            return Err(format!(
                "height {height}: the state judges round {round} {:?} over its record, the model judged it paused: {}",
                pause, want.paused
            ));
        }
        for (bytes, verdict) in &block.candidates {
            let Ok(tx) = Transaction::<Operation>::decode(bytes, &rules) else {
                continue;
            };
            let operation = &tx.unsigned().operation;
            // `paused` is the first check of stage 3: a candidate the model refused at stage 1 or 2 (any other
            // code) says nothing about it, one it took must not be refused by the pause, and one it refused with
            // `paused` must be
            let refused_by_pause = !pause.allows(operation);
            let disagrees = match verdict.as_deref() {
                None => refused_by_pause,
                Some("paused") => !refused_by_pause,
                Some(_) => false,
            };
            if want_pause_checked(&block.finality) && disagrees {
                return Err(format!(
                    "height {height}: the state {} a transaction of the block's round under the pause, the model said {verdict:?}",
                    if refused_by_pause { "refuses" } else { "takes" }
                ));
            }
        }
        let applied = if let Some(rules) = &by_slot_rules {
            running.state.apply_block_at(
                rules,
                &crossing,
                &Handlers,
                running.milestones.at(height),
                &running.scope,
                &POLICY,
                &input,
            )
        } else {
            running.state.apply_block(
                &Handlers,
                running.milestones.at(height),
                &running.scope,
                &POLICY,
                &input,
            )
        };
        applied
            .map_err(|e| format!("height {height}: the state machine refuses the block: {e}"))?;
        running
            .state
            .check()
            .map_err(|e| format!("height {height}: the state is inconsistent: {e}"))?;
        let previous = running.digests.last().copied().unwrap_or([0; 32]);
        let next = chain_digest(
            &previous,
            &csd2(&running.state)
                .map_err(|e| format!("digest: {e}"))?
                .height_digest,
        );
        running.digests.push(next);
        running.blocks.push(ChainBlock {
            id: *block_id.as_bytes(),
            producer: header.producer,
        });
        running.followed.push(block.clone());
        if let Some(want) = block.finality
            && want.last_advance.is_some()
        {
            let got = running.state.last_advance().map(|l| (l.round, l.height));
            if got != want.last_advance {
                return Err(format!(
                    "height {height}: the state's record of the last advance is {got:?}, the model's {:?}",
                    want.last_advance
                ));
            }
        }
        // the tally the follower holds against the leader's, block by block
        if let (Some(want), Some(tally)) = (block.finality, running.state.tally())
            && (
                tally.finalized_height(),
                tally.expected_max_height_prevoted(),
            ) != (want.finalized, want.expected)
        {
            return Err(format!(
                "height {height}: the state machine's tally has finalized {} and expected {}, the model's {} and {}",
                tally.finalized_height(),
                tally.expected_max_height_prevoted(),
                want.finalized,
                want.expected
            ));
        }
        let got = digest_hex(&next);
        if got != block.digest {
            return Err(format!(
                "height {height}: the state machine's digest {got} differs from the model's {}",
                block.digest
            ));
        }
        Ok(got)
    }
}

/// The ids of `blocks` (the chain a block extends, from height 1) at the anchors of the recovery records due
/// at the round start of a block of round `number` after the tip of `state`.
pub(crate) fn crossing_of(
    rules: &RoundRules,
    state: &State,
    number: u32,
    blocks: &[ChainBlock],
) -> Crossing {
    let read = |at: u32| -> Result<Option<BlockId>, std::convert::Infallible> {
        Ok(usize::try_from(at)
            .ok()
            .and_then(|h| h.checked_sub(1))
            .and_then(|i| blocks.get(i))
            .map(|b| BlockId::from_bytes(b.id)))
    };
    match Crossing::gather(rules.recoveries(), state.round().number(), number, read) {
        Ok(crossing) => crossing,
        Err(never) => match never {},
    }
}

/// Whether the model's record says the chain enforces finality (the stall rule applies).
fn want_pause_checked(finality: &Option<BlockFinality>) -> bool {
    finality.is_some_and(|f| f.last_advance.is_some())
}

/// What a run needs besides the scenario.
#[derive(Debug, Clone)]
pub struct Plan {
    /// The scenario.
    pub scenario: Scenario,
    /// The previous chain's balances at the baseline height, per role, in its unit: the ID chain
    /// funds each role with this times 10^10 at height 2.
    pub funding: BTreeMap<String, u128>,
    /// The ID heights at which the state is read after the block (2, the round ends and the tip are
    /// always read).
    pub project_at: BTreeSet<u32>,
}

/// One intent's outcome on the ID chain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IntentOutcome {
    /// The intent's index.
    pub intent: usize,
    /// The height of the block it stood in.
    pub height: u32,
    /// What the engines said.
    pub verdict: Verdict,
}

/// A chain made.
#[derive(Debug, Clone)]
pub struct Run {
    /// The chain in the common form.
    pub chain: Chain,
    /// The outcome of every transaction intent, in order.
    pub outcomes: Vec<IntentOutcome>,
    /// The blocks, in order.
    pub blocks: Vec<AppliedBlock>,
    /// The engines that took part.
    pub engines: Vec<&'static str>,
    /// The funding amounts the genesis wallet paid at height 2, per role, in the ID unit.
    pub funded: BTreeMap<String, u128>,
    /// The length of the unsigned header of each block, in order.
    pub header_lengths: Vec<usize>,
}

fn funding_intent(plan: &Plan) -> Intent {
    funding_intent_for(&plan.funding)
}

/// The transfer that pays each funded role from the big wallet at height 2.
pub(crate) fn funding_intent_for(funding: &BTreeMap<String, u128>) -> Intent {
    let to: Vec<(String, u128)> = funding
        .iter()
        .filter(|(role, amount)| **amount > 0 && role.as_str() != "funder")
        .map(|(role, amount)| (role.clone(), *amount))
        .collect();
    // The floor grows with the recipients (each adds an address and an amount) and the first
    // transaction of an account carries its key: the fee is generous and whole tens of units.
    let fee = 20_000_000 + 200_000 * to.len() as u128;
    Intent {
        index: usize::MAX,
        at: 2,
        sender: "funder".to_owned(),
        kind: Kind::Transfer { to },
        fee: Some(fee),
        fee_id: Some(fee),
        pq: Verdict::Absent,
        id: Verdict::Accepted,
        because: Vec::new(),
        sanctioned: None,
    }
}

/// Make the chain of `plan` with `engines` (the first is the one the projections are read from).
pub fn run(engines: &mut [Box<dyn Engine>], plan: &Plan) -> Res<Run> {
    if engines.is_empty() || engines[0].follows() {
        return Err("a lockstep needs a leader as its first engine".into());
    }
    let scenario = &plan.scenario;
    let mut ids = Identity::new(&scenario.seed)?;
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

    // Who is who: roles of the scenario, the validators, the wallet that funds.
    let mut role_of_address: BTreeMap<[u8; 32], String> = BTreeMap::new();
    let mut roles: Vec<String> = scenario.accounts.clone();
    roles.push("funder".to_owned());
    roles.extend((1..=SEATS).map(|p| format!("v{p}")));
    for role in &roles {
        role_of_address.insert(*ids.address(role).as_bytes(), role.clone());
    }
    let positions: BTreeMap<String, u32> = (1..=SEATS)
        .map(|p| (hex_of(ids.address(&format!("v{p}")).as_bytes()), p))
        .collect();
    let roles_hex: BTreeMap<String, String> = role_of_address
        .iter()
        .map(|(a, r)| (hex_of(a), r.clone()))
        .collect();
    let mut account_addresses: Vec<[u8; 32]> = Vec::new();
    for role in scenario
        .accounts
        .iter()
        .map(String::as_str)
        .chain(std::iter::once("funder"))
    {
        account_addresses.push(*ids.address(role).as_bytes());
    }

    let mut project_at: BTreeSet<u32> = plan.project_at.clone();
    project_at.insert(2);
    project_at.insert(scenario.tip());
    for r in 1..=scenario.rounds {
        project_at.insert(round_last(r));
    }

    let mut chain = Chain {
        tip: scenario.tip(),
        addresses: BTreeMap::new(),
        digest: None,
        ..Chain::default()
    };
    for role in &scenario.accounts {
        chain
            .addresses
            .insert(role.clone(), hex_of(ids.address(role).as_bytes()));
    }
    let mut outcomes = Vec::new();
    let mut blocks: Vec<AppliedBlock> = Vec::new();
    let mut funded = BTreeMap::new();
    let mut header_lengths: Vec<usize> = Vec::new();

    for height in 2..=scenario.tip() {
        // Candidates of this block, in order: the funding at height 2, then the intents.
        let mut intents: Vec<Intent> = Vec::new();
        if height == 2 {
            intents.push(funding_intent(plan));
        }
        intents.extend(
            scenario
                .intents
                .iter()
                .filter(|i| i.at == height && i.is_transaction() && i.id != Verdict::Absent)
                .cloned(),
        );
        let mut ahead: BTreeMap<String, u64> = BTreeMap::new();
        let mut rotated: BTreeMap<String, u32> = BTreeMap::new();
        let mut built: Vec<Built> = Vec::new();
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
                    // The production body reader refused the contents: nothing is written and
                    // the refusal is this release's verdict on the intent.
                    if index == usize::MAX {
                        return Err(format!("the funding transfer was refused: {code}"));
                    }
                    outcomes.push(IntentOutcome {
                        intent: index,
                        height,
                        verdict: Verdict::Refused(code),
                    });
                }
            }
        }
        let down: Vec<[u8; 32]> = scenario
            .intents
            .iter()
            .filter_map(|i| match &i.kind {
                Kind::Missed {
                    validator,
                    from,
                    to,
                } if (*from..=*to).contains(&height) => Some(*ids.address(validator).as_bytes()),
                _ => None,
            })
            .collect();
        let candidates: Vec<Vec<u8>> = built.iter().map(|b| b.bytes.clone()).collect();

        // Every engine forges the same block from the same candidates.
        let mut forged: Vec<Forged> = Vec::new();
        for engine in engines.iter_mut().filter(|e| !e.follows()) {
            forged.push(
                engine
                    .forge(&candidates, &down)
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
        let forged = forged.swap_remove(0);
        header_lengths.push(forged.header.len());
        if forged.height != height {
            return Err(format!(
                "the engine forged height {} where {height} was due",
                forged.height
            ));
        }
        let producer_role = role_of_address
            .get(&forged.producer)
            .cloned()
            .ok_or_else(|| format!("the producer of height {height} is no known validator"))?;
        let label = ids::consensus_label(&tracker, &producer_role, round_of(height));
        let key_id = ids.key_id(&label);
        if key_id.0 != forged.consensus_key_id {
            return Err(format!(
                "height {height}: the key this producer holds for {producer_role} ({label}) is not the one the engine has in force"
            ));
        }
        let signature = ids::sign_block(&mut ids, &signing.scope, &label, &forged.block_id)?;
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
        // The engines that follow take the block the leaders applied and must reach its digest.
        let followed = Followed {
            header: forged.header.clone(),
            transactions: built
                .iter()
                .zip(&forged.verdicts)
                .filter(|(_, verdict)| verdict.is_none())
                .map(|(tx, _)| tx.bytes.clone())
                .collect(),
            digest: applied.digest.clone(),
            finality: applied.finality,
            candidates: Vec::new(),
        };
        for engine in engines.iter_mut().filter(|e| e.follows()) {
            engine
                .follow(&followed)
                .map_err(|e| format!("{} at height {height}: {e}", engine.name()))?;
        }

        // Verdicts, and what acceptance changes.
        for (tx, verdict) in built.iter().zip(&forged.verdicts) {
            let outcome = match verdict {
                None => {
                    ids::commit(&mut tracker, tx, height);
                    Verdict::Accepted
                }
                Some(code) => Verdict::Refused(code.clone()),
            };
            if tx.intent == usize::MAX {
                if outcome != Verdict::Accepted {
                    return Err(format!("the funding transfer was refused: {outcome:?}"));
                }
                continue;
            }
            outcomes.push(IntentOutcome {
                intent: tx.intent,
                height,
                verdict: outcome,
            });
        }
        if round_of(height + 1) != round_of(height) {
            ids::enact(&mut tracker, round_of(height + 1));
        }
        if height == 2 {
            for (role, amount) in &plan.funding {
                funded.insert(role.clone(), amount * K);
            }
        }
        blocks.push(applied);
        if project_at.contains(&height) {
            let projection = engines[0]
                .project(&account_addresses)
                .map_err(|e| format!("projection at {height}: {e}"))?;
            chain.heights.insert(
                height,
                crate::n1::bridge::height_of(&projection, &roles_hex, &positions)?,
            );
        }
    }
    outcomes.sort_by_key(|o| o.intent);
    chain.transactions = blocks.len() as u64;
    chain.digest = blocks.last().map(|b| b.digest.clone());
    chain.rounds = rounds_of(&blocks, &chain.heights, &positions, scenario.rounds);
    Ok(Run {
        chain,
        outcomes,
        blocks,
        engines: engines.iter().map(|e| e.name()).collect(),
        funded,
        header_lengths,
    })
}

pub(crate) fn hex_of(bytes: &[u8; 32]) -> String {
    heartwood_primitives::hex::encode(bytes)
}

/// The per-round rows from the blocks and the projections at round ends.
fn rounds_of(
    blocks: &[AppliedBlock],
    heights: &BTreeMap<u32, Height>,
    positions: &BTreeMap<String, u32>,
    rounds: u32,
) -> Vec<Round> {
    let mut out = Vec::new();
    for r in 1..=rounds {
        let mut row = Round {
            round: r,
            missed_from_every_height: true,
            ..Round::default()
        };
        let (first, last) = (round_first(r), round_last(r));
        for block in blocks.iter().filter(|b| (first..=last).contains(&b.height)) {
            let Some(&position) = positions.get(&hex_of(&block.producer)) else {
                continue;
            };
            *row.rewards.entry(position).or_insert(0) += block.reward;
            *row.donations.entry(position).or_insert(0) += block.donations;
            *row.produced.entry(position).or_insert(0) += 1;
            for missed in &block.missed {
                if let Some(&who) = positions.get(&hex_of(missed)) {
                    *row.missed.entry(who).or_insert(0) += 1;
                }
            }
        }
        if let Some(before) = heights.get(&(first - 1)) {
            row.members = before.seated.clone();
            if let Some(seated) = &before.seated {
                for position in seated {
                    if let Some(v) = before.validators.get(position) {
                        row.weights.insert(*position, v.weight);
                    }
                }
            }
        }
        out.push(row);
    }
    out
}

/// Whether a role names a genesis validator.
pub fn is_validator_role(role: &str) -> bool {
    validator_position(role).is_some()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_state_engine_follows_and_does_not_forge() {
        let mut engine = StateEngine::default();
        assert_eq!(engine.name(), "state");
        assert!(engine.follows());
        assert!(
            engine
                .forge(&[], &[])
                .unwrap_err()
                .contains("follows a leader")
        );
        assert!(engine.apply(&[]).is_err());
        assert!(engine.project(&[]).is_err());
        // Not started: nothing to revert and nothing to follow.
        assert!(engine.revert(1).unwrap_err().contains("not started"));
        let block = Followed {
            header: Vec::new(),
            transactions: Vec::new(),
            digest: String::new(),
            finality: None,
            candidates: Vec::new(),
        };
        assert!(engine.follow(&block).unwrap_err().contains("not started"));
    }

    #[test]
    fn the_funding_intent_pays_every_funded_role_from_the_big_wallet() {
        let plan = Plan {
            scenario: Scenario::parse(
                r#"{"format":"heartwood-n1-scenario/1","name":"t","seed":"s","rounds":1,"tier":"rounds","accounts":["a1","a2"],"intents":[]}"#,
            )
            .unwrap(),
            funding: BTreeMap::from([("a1".to_owned(), 7u128), ("a2".to_owned(), 0), ("v3".to_owned(), 9)]),
            project_at: BTreeSet::new(),
        };
        let intent = funding_intent(&plan);
        assert_eq!(intent.sender, "funder");
        assert_eq!(
            intent.kind,
            Kind::Transfer {
                to: vec![("a1".into(), 7), ("v3".into(), 9)]
            }
        );
        assert_eq!(intent.at, 2);
        // The fee grows with the recipients and is whole tens of units.
        assert_eq!(intent.fee, Some(20_400_000));
        assert_eq!(intent.fee_id, intent.fee);
        assert!(intent.fee.unwrap().is_multiple_of(10));
    }
}
