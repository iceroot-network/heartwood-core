//! The Rust-led lockstep: the state machine of this release forges and applies a chain by slot, and the
//! finality reference judges it.
//!
//! The rules model of `tools/idref` keeps the seated set of the genesis state on a chain that enforces
//! finality and carries no gated set change: a chain that moves the top `N` and reaches an election
//! check parts the model and the node by design. Such chains are led here instead. [`RustLeader`] holds
//! a state machine that starts from the same genesis block as every other engine and, for each slot:
//!
//! * finds the producer the state schedules (the round the block opens is planned by the state itself,
//!   with the effect of a pending change applied on a chain that enforces finality), skipping the
//!   validators the plan has down and the silent slots;
//! * judges the candidates in order by applying each one, after those taken before it, in a block of
//!   its own on a copy of the state (a refused candidate is left out with the state's code);
//! * writes the header an honest forger writes with the production builders: the reward of the
//!   producer's seated rank, the economics hash, and on a chain that lifts the finality fields its
//!   previous signed height (its latest block on this chain, or a higher one it signed that the chain
//!   took back), the tally's expected prevoted height and the set hash of the block's round as the
//!   block processor computes it;
//! * once the producer has signed the block id with its consensus key, hands the whole block to the
//!   node's block processor (row 0 to the transactions, the block signature, the header rules 1 to 4
//!   with the chain read for rule 3), so that every block of the chain is one the node accepts.
//!
//! At every block that opens a round of an enforced chain the leader also records, on the state
//! before the block, what the election check reads (the ranking of every registered validator, the
//! jailed and the resigned) and, after it, the set sequence and the change the block recorded. The
//! run hands those to `ref_check.py`, which makes the decisions again with `finality_ref.setchange`
//! and the reference tally: the node's ranking is taken as given (its weights are ID's code), the
//! choice, the timing, the sequence and the set hash are judged.
//!
//! A two-tip (`super::tree`'s plan at the state level) asks the leader for a second block of a slot
//! it has made: the leader makes it with the same production path on its chain as it then stands
//! (the run has taken the first back, and its parent too for a second on the parent's parent), as the
//! producer's legal double sign: the `MHPF` of the first, the expected prevoted height of its own
//! branch, signed once with the key in force. Every block the leader made counts in the producer's
//! signing record, and the `MHPF` of its next block is the highest height it signed on any chain. That
//! is the harness's convention for a producer that signed twice in one slot, not a rule of the forger: a
//! record the forger keeps never holds such a pair (`docs/finality.md` section 12, "Previous forged height,
//! live"), and a second record (two forgers on one key) holds the lower height, which is what
//! `prev = max(record.height, own_latest)` then gives. A two-tip that names a second forger is that
//! shape: the run keeps the two records of the validator (`super::slots`) and names, for its next block,
//! the bound of the record that signs it (`SlotAsk::records`); the second block's `MHPF` is then the
//! second forger's own. A block taken back can be applied again from its bytes.
//!
//! Nothing here alters a byte of a block or a transaction after it is made.

use std::collections::BTreeMap;

use heartwood_blockchain::processor::finality_rules::ChainBlock;
use heartwood_blockchain::processor::header_fields::expected_set_hash_at;
use heartwood_blockchain::{
    BlockProcess, BlockProcessor, ChainRules, IncomingBlock, ProcessContext,
};
use heartwood_crypto::blocks::{
    BlockHeader, BlockWitness, BodyEntry, decode_block, economics_hash, encode_block,
    encode_header, header_id, summarise_body,
};
use heartwood_crypto::transactions::Transaction;
use heartwood_crypto::transactions::types::Operation;
use heartwood_crypto::{Milestones, Params};
use heartwood_primitives::{Address, Amount, AssetId, SigningScope};
use heartwood_state::ApplyContext;
use heartwood_state::accounts::VoteWeightRules;
use heartwood_state::digest::{chain_digest, csd2};
use heartwood_state::dpos::rank_all_validators;
use heartwood_state::economics::{EconomicsRules, block_economics};
use heartwood_state::errors::ApplyError;
use heartwood_state::finality::JailView;
use heartwood_state::finality::recovery::Crossing;
use heartwood_state::finality::stall::Pause;
use heartwood_state::machine::{BlockInput, State};
use heartwood_state::milestone_values::round_rules;
use heartwood_state::round_state::{RewardRules, RoundState};
use heartwood_state::slot_rounds::RoundRules;
use heartwood_state::validators::ValidatorStatus;
use heartwood_transactions::Handlers;
use serde_json::{Value, json};

use super::entry_keys::EntryKeys;
use super::id::{
    AppliedBlock, BlockFinality, BlockMoney, Engine, Forged, InitAnswer, POLICY, Release, Running,
    SlotAsk, StateEngine, StateProjection, crossing_of, digest_hex,
};
use super::slots::{SLOT_SECONDS, round_of_slot};
use crate::n1::Res;
use crate::n1::ids;
use crate::n1::mapping::SEATS;

/// The clock reading the leader's blocks are judged at: every slot has started.
const LATE: u32 = u32::MAX;

/// What the election check of a round start read and what it left, as accounts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GateRead {
    /// The round the block opened.
    pub round: u32,
    /// Every registered validator in the order of the ranking, the jailed and the resigned included,
    /// on the state before the block.
    pub ranking: Vec<[u8; 32]>,
    /// The registered validators jailed in the round, on the state before the block.
    pub jailed: Vec<[u8; 32]>,
    /// The registered validators that are not active (resigned), on the state before the block.
    pub resigned: Vec<[u8; 32]>,
    /// The set sequence after the block.
    pub sequence: u32,
    /// The change the block recorded: leaving, entering and its own height.
    pub recorded: Option<([u8; 32], [u8; 32], u32)>,
}

/// The block the leader forged last and has not applied yet.
struct Pending {
    header: BlockHeader,
    transactions: Vec<Transaction<Operation>>,
}

/// The state machine as the leader of a lockstep chain by slot.
pub struct RustLeader {
    inner: StateEngine,
    pending: Option<Pending>,
    /// What the last round start read, until the next.
    gate: Option<GateRead>,
    /// The highest height each producer signed, on any chain the run made (its signing record).
    signed: BTreeMap<[u8; 32], u32>,
}

impl RustLeader {
    /// A leader of a chain whose first entry sets the finality keys `keys`.
    pub fn new(keys: &EntryKeys) -> RustLeader {
        RustLeader {
            inner: StateEngine::by_slot_with(keys),
            pending: None,
            gate: None,
            signed: BTreeMap::new(),
        }
    }
}

/// The rules of the chain as the block processor reads them.
struct LeaderRules<'a> {
    milestones: &'a Milestones,
    genesis_scope: &'a SigningScope,
    chain_scope: &'a SigningScope,
}

impl ChainRules for LeaderRules<'_> {
    fn milestones(&self) -> &Milestones {
        self.milestones
    }

    fn genesis_context(&self) -> ApplyContext<'_> {
        ApplyContext {
            height: 1,
            params: self.milestones.at(1),
            scope: self.genesis_scope,
            policy: &POLICY,
            slot: 0,
            finalized_height: None,
        }
    }

    fn block_context(&self, height: u32) -> ApplyContext<'_> {
        ApplyContext {
            height,
            params: self.milestones.at(height),
            scope: self.chain_scope,
            policy: &POLICY,
            slot: 0,
            finalized_height: None,
        }
    }
}

fn round_rules_at(milestones: &Milestones, height: u32) -> Res<RoundRules> {
    round_rules(milestones, height).map_err(|e| format!("height {height}: the round rules: {e}"))
}

/// The height of the last block `producer` made on the chain (`blocks` from height 1; the genesis
/// block is nobody's), 0 when it made none.
fn latest_own(blocks: &[ChainBlock], producer: &Address) -> u32 {
    blocks
        .iter()
        .enumerate()
        .skip(1)
        .rev()
        .find(|(_, b)| b.producer == *producer.as_bytes())
        .and_then(|(index, _)| u32::try_from(index + 1).ok())
        .unwrap_or(0)
}

/// What a header is made of besides the transactions.
struct Slot<'a> {
    slot: u32,
    round: &'a RoundState,
    producer: Address,
    lifted: bool,
    /// The `MHPF` the header carries on a lifted chain: the producer's previous height (the highest of
    /// its latest block on the chain and its signing record), or the first's for the second block of a
    /// slot.
    mhpf: u32,
}

/// The header an honest forger writes for the block in `at.slot` over `transactions`, made with the
/// production builders: the reward of the producer's seated rank, the economics hash (a withheld
/// producer's share burned, `docs/finality.md` 9.3), and on a lifted chain the `MHPF` of `at`, the
/// expected prevoted height and the set hash of the block's round.
fn header_for(
    running: &Running,
    (rules, crossing): (&RoundRules, &Crossing),
    params: &Params,
    at: &Slot<'_>,
    transactions: &[Transaction<Operation>],
) -> Res<BlockHeader> {
    let state = &running.state;
    let tip = *state.tip();
    let height = tip.height + 1;
    let rank = at
        .round
        .rank_of(&at.producer)
        .ok_or_else(|| format!("height {height}: the producer holds no seat"))?;
    let reward = RewardRules::from_params_in(rules, params)
        .and_then(|r| r.tier_amount(rank))
        .map_err(|e| format!("height {height}: the reward: {e}"))?;
    let fees: Vec<Amount> = transactions
        .iter()
        .map(|t| Amount::new(t.unsigned().fee))
        .collect();
    let economics = EconomicsRules::from_params(params)
        .and_then(|e| block_economics(&e, at.producer, reward, &fees))
        .map_err(|e| format!("height {height}: the economics: {e}"))?;
    let withheld = (state.rules())
        .and_then(|rules| rules.penalty(&at.producer))
        .is_some_and(|p| height > p.evidence_height && at.round.number() < p.withheld_until);
    let economics = if withheld {
        economics
            .withhold()
            .map_err(|e| format!("height {height}: the withheld payout: {e}"))?
    } else {
        economics
    };
    let entries: Vec<BodyEntry<'_>> = transactions
        .iter()
        .map(|t| BodyEntry {
            id: t.id().0,
            transaction: t.bytes(),
            witness: t.witness_bytes(),
        })
        .collect();
    let summary = summarise_body(&entries).map_err(|e| format!("the body: {e:?}"))?;
    let mut header = BlockHeader {
        version: 1,
        timestamp: at.slot * SLOT_SECONDS,
        height,
        previous_block: *tip.id.as_bytes(),
        number_of_transactions: summary.count,
        total_fee: transactions.iter().map(|t| t.unsigned().fee).sum(),
        reward: reward.units(),
        payload_length: summary.payload_length,
        payload_root: summary.payload_root,
        witness_root: summary.witness_root,
        economics_hash: economics_hash(&economics.results())
            .map_err(|e| format!("the economics hash: {e:?}"))?,
        producer: *at.producer.as_bytes(),
        max_height_previously_forged: 0,
        max_height_prevoted: 0,
        validator_set_hash: [0; 32],
    };
    if at.lifted {
        header.max_height_previously_forged = at.mhpf;
        // the tally's expected prevoted height, or the anchor of the last record the block's round start applies
        header.max_height_prevoted = state
            .expected_prevoted_at(rules, crossing, at.round.number(), params)
            .map_err(|e| format!("height {height}: the expected prevoted height: {e}"))?
            .ok_or("the fields are lifted and the state keeps no tally")?;
        let chain = &running.scope.chain;
        header.validator_set_hash = expected_set_hash_at(
            state,
            (rules, crossing),
            params,
            (chain.chain_id, &chain.genesis_hash),
            &header,
        )
        .map_err(|e| format!("height {height}: the set hash of the block's round: {e}"))?;
    }
    Ok(header)
}

/// What the election check of the round `number` reads on `state`, the state before the block that
/// opens it: the ranking of every registered validator, the jailed and the resigned.
fn gate_read(state: &State, params: &Params, number: u32) -> Res<GateRead> {
    let weights = VoteWeightRules::from_params(params).map_err(|e| format!("vote rules: {e}"))?;
    let ranking: Vec<[u8; 32]> = rank_all_validators(state.ledger(), &weights)
        .map_err(|e| format!("the ranking: {e}"))?
        .iter()
        .map(|r| *r.account.as_bytes())
        .collect();
    let jailed = match state.rules() {
        Some(rules) => ranking
            .iter()
            .filter(|a| rules.is_jailed(&Address::from_bytes(**a), number))
            .copied()
            .collect(),
        None => Vec::new(),
    };
    let resigned = state
        .ledger()
        .validators()
        .iter()
        .filter(|record| record.status != ValidatorStatus::Active)
        .map(|record| *record.account.as_bytes())
        .collect();
    Ok(GateRead {
        round: number,
        ranking,
        jailed,
        resigned,
        sequence: 0,
        recorded: None,
    })
}

/// The ROOT a block's `BURN` transactions destroy, read from the block's own bytes.
fn burns_of(bytes: &[u8], params: &Params, lifted: bool) -> Res<u128> {
    let block = decode_block(bytes, |version, _| version == 1, lifted)
        .map_err(|e| format!("the block does not decode: {e:?}"))?;
    let rules = super::id::chain_tx_rules(params);
    block.transactions.iter().try_fold(0u128, |sum, tx| {
        let tx = Transaction::<Operation>::decode(tx, &rules)
            .map_err(|e| format!("a transaction of the block does not decode: {e:?}"))?;
        Ok(match &tx.unsigned().operation {
            Operation::Burn(burn) => sum.checked_add(burn.amount).ok_or("the burns do not fit")?,
            _ => sum,
        })
    })
}

fn hex(bytes: &[u8]) -> String {
    heartwood_primitives::hex::encode(bytes)
}

impl Engine for RustLeader {
    fn name(&self) -> &'static str {
        "state-leader"
    }

    fn entry_keys(&self) -> Option<&EntryKeys> {
        self.inner.entry_keys()
    }

    fn init(&mut self, genesis: &ids::GenesisBuild, validators: u32) -> Res<InitAnswer> {
        let mut answer = self.inner.init(genesis, validators)?;
        let running = self
            .inner
            .running_mut()
            .ok_or("the state engine is not started")?;
        let parameters = running.milestones.finality_parameters();
        let second = running.milestones.at(2);
        // the milestone values of the chain as the node loaded them, in the names the checker reads
        answer.config = json!({
            "fields_from": second.lifts_finality_fields(),
            "rules_from": running.milestones.enforces_finality_rules_at(2),
            "stall_alert_rounds": parameters.stall_alert_rounds,
            "stall_pause_rounds": parameters.stall_pause_rounds,
            "election_check_rounds": parameters.election_check_rounds,
            "jail_election_checks": parameters.jail_election_checks,
            "withheld_rounds": parameters.withheld_rounds,
            "seats": running.milestones.seats(),
        })
        .to_string();
        answer.genesis_block = running.genesis_block.clone();
        self.pending = None;
        self.gate = None;
        self.signed.clear();
        Ok(answer)
    }

    fn forge(&mut self, _: &[Vec<u8>], _: &[[u8; 32]]) -> Res<Forged> {
        Err("the state machine leads chains by slot only".into())
    }

    fn forge_slot(&mut self, ask: &SlotAsk<'_>) -> Res<Forged> {
        let lifted_keys = self.inner.keys().switch_is_on("finality.fieldsFrom");
        let running = self
            .inner
            .running_mut()
            .ok_or("the state engine is not started")?;
        let state = &running.state;
        let height = state.height() + 1;
        let rules = round_rules_at(&running.milestones, height)?;
        let params = running.milestones.at(height);
        let lifted = lifted_keys && params.lifts_finality_fields();
        // the first slot from the ask that is not silent and whose producer is not down in it
        let last = ask.from_slot + 6 * SEATS;
        let mut slot = ask.from_slot;
        let (slot, round, producer) = loop {
            if slot > last {
                return Err(format!(
                    "height {height}: nobody forges in slots {}..={last}",
                    ask.from_slot
                ));
            }
            if let Some((_, to)) = ask.silent.iter().find(|(f, t)| (*f..=*t).contains(&slot)) {
                slot = to + 1;
                continue;
            }
            let number = round_of_slot(slot);
            let round = if number > state.round().number() {
                let crossing = crossing_of(&rules, state, number, &running.blocks);
                state
                    .plan_opening_at(&rules, &crossing, number, params)
                    .map_err(|e| format!("height {height}: the round {number}: {e}"))?
                    .0
            } else {
                state.round().clone()
            };
            let index = usize::try_from(slot % SEATS).map_err(|_| "an index")?;
            let producer = *round
                .order()
                .get(index)
                .ok_or_else(|| format!("round {number} has no producer at index {index}"))?;
            let down = ask
                .down
                .iter()
                .any(|(who, from, to)| who == producer.as_bytes() && (*from..=*to).contains(&slot));
            if !down {
                break (slot, round, producer);
            }
            if ask.second.is_some() {
                return Err(format!(
                    "slot {slot}: the producer of a second block is down in its slot"
                ));
            }
            slot += 1;
        };
        if ask.second.is_some() && slot != ask.from_slot {
            return Err(format!(
                "the second block of slot {} would stand in slot {slot}",
                ask.from_slot
            ));
        }
        // a validator whose key two forgers run signs under the record the run names for it (section 12
        // literally); every other producer under the convention's record, the highest height it signed
        let mhpf = match ask.second {
            Some(first) => first,
            None => latest_own(&running.blocks, &producer).max(
                match ask.records.get(producer.as_bytes()) {
                    Some(bound) => *bound,
                    None => self.signed.get(producer.as_bytes()).copied().unwrap_or(0),
                },
            ),
        };
        let at = Slot {
            slot,
            round: &round,
            producer,
            lifted,
            mhpf,
        };
        let crossing = crossing_of(&rules, state, round.number(), &running.blocks);
        // each candidate in a block of its own after the ones taken, on a copy of the state; `EVIDENCE`
        // reads only on a network that enforces finality, as the block processor reads it
        let tx_rules = super::id::chain_tx_rules(params);
        let mut taken: Vec<Transaction<Operation>> = Vec::new();
        let mut verdicts: Vec<Option<String>> = Vec::new();
        for bytes in ask.txs {
            let tx = Transaction::<Operation>::decode(bytes, &tx_rules)
                .map_err(|e| format!("height {height}: a candidate does not decode: {e:?}"))?;
            let mut trial = taken.clone();
            trial.push(tx);
            let header = header_for(running, (&rules, &crossing), params, &at, &trial)?;
            let id = header_id(&header).map_err(|e| format!("a header id: {e:?}"))?;
            let mut scratch = running.state.clone_without_journal();
            let input = BlockInput {
                header: &header,
                id,
                transactions: &trial,
            };
            match scratch.apply_block_at(
                &rules,
                &crossing,
                &Handlers,
                params,
                &running.scope,
                &POLICY,
                &input,
            ) {
                Ok(_) => {
                    taken = trial;
                    verdicts.push(None);
                }
                Err(ApplyError::Transaction { index, error }) if index + 1 == trial.len() => {
                    let code = error.code().ok_or_else(|| {
                        format!("height {height}: a candidate is not judged: {error}")
                    })?;
                    verdicts.push(Some(code.to_owned()));
                }
                Err(other) => {
                    // the tally's own answer on the header, when it is the tally that refuses
                    let tally = (running.state.tally().cloned()).map(|mut t| {
                        let votes = heartwood_finality::HeaderVotes {
                            height: header.height,
                            producer: Address::from_bytes(header.producer),
                            max_height_previously_forged: header.max_height_previously_forged,
                            max_height_prevoted: header.max_height_prevoted,
                            block_id: id,
                        };
                        format!(
                            " (the tally at tip {}: {:?}; MHPF {}, MHP {})",
                            t.tip(),
                            t.apply(&votes).err(),
                            header.max_height_previously_forged,
                            header.max_height_prevoted
                        )
                    });
                    return Err(format!(
                        "height {height}: the state refuses the leader's block for another reason than its last candidate: {other}{}",
                        tally.unwrap_or_default()
                    ));
                }
            }
        }
        let header = header_for(running, (&rules, &crossing), params, &at, &taken)?;
        let block_id = header_id(&header).map_err(|e| format!("a header id: {e:?}"))?;
        let key = state
            .consensus_key_for_next(
                &rules,
                u16::try_from(SLOT_SECONDS).map_err(|_| "block time")?,
                header.timestamp,
                &producer,
            )
            .map_err(|e| format!("height {height}: the producer's key: {e}"))?
            .ok_or_else(|| format!("height {height}: the producer has no consensus key"))?;
        let forged = Forged {
            verdicts,
            height,
            timestamp: header.timestamp,
            producer: *producer.as_bytes(),
            block_id: *block_id.as_bytes(),
            consensus_key_id: key.key_id().0,
            header: encode_header(&header).map_err(|e| format!("the header: {e:?}"))?,
        };
        self.pending = Some(Pending {
            header,
            transactions: taken,
        });
        Ok(forged)
    }

    fn apply(&mut self, signature: &[u8]) -> Res<AppliedBlock> {
        let pending = self.pending.take().ok_or("no block was forged")?;
        let witness =
            BlockWitness::signed(signature).map_err(|e| format!("the block witness: {e:?}"))?;
        let bodies: Vec<&[u8]> = pending.transactions.iter().map(|t| t.bytes()).collect();
        let bytes = encode_block(&pending.header, &witness, &bodies)
            .map_err(|e| format!("the block: {e:?}"))?;
        self.process(&pending.header, bytes)
    }

    fn apply_block(&mut self, block: &[u8]) -> Res<AppliedBlock> {
        self.pending = None;
        let lifted = self.inner.keys().switch_is_on("finality.fieldsFrom");
        let decoded = decode_block(block, |version, _| version == 1, lifted)
            .map_err(|e| format!("a stored block does not decode: {e:?}"))?;
        self.process(&decoded.header, block.to_vec())
    }

    fn project(&mut self, _: &[[u8; 32]]) -> Res<StateProjection> {
        let state = self
            .inner
            .state()
            .ok_or("the state engine is not started")?;
        let round = state.round();
        let list = |accounts: &[Address]| -> Vec<Value> {
            accounts
                .iter()
                .map(|a| Value::from(hex(a.as_bytes())))
                .collect()
        };
        let gate = match &self.gate {
            Some(read) if read.round == round.number() => {
                let hexes = |accounts: &[[u8; 32]]| -> Vec<Value> {
                    accounts.iter().map(|a| Value::from(hex(a))).collect()
                };
                json!({
                    "ranking": hexes(&read.ranking),
                    "jailed": hexes(&read.jailed),
                    "resigned": hexes(&read.resigned),
                    "sequence": read.sequence,
                    "recorded": read.recorded.map(|(leaving, entering, at)| json!({
                        "leaving": hex(&leaving), "entering": hex(&entering), "election_height": at,
                    })),
                })
            }
            _ => Value::Null,
        };
        Ok(StateProjection(json!({
            "seated": list(round.seated()),
            "order": list(round.order()),
            "gate": gate,
        })))
    }

    fn revert(&mut self, blocks: u32) -> Res<String> {
        self.pending = None;
        self.gate = None;
        self.inner.revert(blocks)
    }

    fn release(&mut self, release: &Release) -> Res<()> {
        self.pending = None;
        self.inner.release(release)
    }
}

impl RustLeader {
    /// Hand the signed block `bytes` with the header `header` to the node's block processor over the
    /// leader's state, and note it in the producer's signing record.
    fn process(&mut self, header: &BlockHeader, bytes: Vec<u8>) -> Res<AppliedBlock> {
        let lifted = self.inner.keys().switch_is_on("finality.fieldsFrom");
        let running = self
            .inner
            .running_mut()
            .ok_or("the state engine is not started")?;
        let height = header.height;
        let number = round_of_slot(header.timestamp / SLOT_SECONDS);
        let params = running.milestones.at(height);
        // what the block is judged under and what its round start's election check reads, on the state
        // before it
        let crossing_block = if lifted && running.state.rules().is_some() {
            let rules = round_rules_at(&running.milestones, height)?;
            let crossing = crossing_of(&rules, &running.state, number, &running.blocks);
            running
                .state
                .recovery_applies_at(&rules, &crossing, number, params)
                .map_err(|e| format!("height {height}: the recovery records: {e}"))?
        } else {
            false
        };
        // a block whose round start applies a recovery record is judged after it, free of the pause
        let paused = !crossing_block && running.state.pause_at(number) == Pause::Paused;
        let burns = burns_of(&bytes, params, lifted)?;
        let read = if number > running.state.round().number() && running.state.rules().is_some() {
            Some(gate_read(&running.state, params, number)?)
        } else {
            None
        };
        let Running {
            state,
            milestones,
            scope,
            digests,
            blocks,
            genesis_scope,
            ..
        } = running;
        let processed = {
            let chain = &*blocks;
            let reader = |at: u32| -> Result<Option<ChainBlock>, String> {
                Ok(usize::try_from(at)
                    .ok()
                    .and_then(|h| h.checked_sub(1))
                    .and_then(|i| chain.get(i))
                    .copied())
            };
            let rules = LeaderRules {
                milestones,
                genesis_scope,
                chain_scope: scope,
            };
            let ctx = ProcessContext::new(&rules, height, LATE).with_chain(&reader);
            BlockProcessor
                .process(
                    state,
                    &ctx,
                    &IncomingBlock {
                        bytes: bytes.clone(),
                    },
                )
                .map_err(|e| {
                    format!("height {height}: the block processor refuses the leader's block: {e}")
                })?
        };
        state
            .check()
            .map_err(|e| format!("height {height}: the state is inconsistent: {e}"))?;
        let previous = digests.last().copied().unwrap_or([0; 32]);
        let next = chain_digest(
            &previous,
            &csd2(state)
                .map_err(|e| format!("digest: {e}"))?
                .height_digest,
        );
        digests.push(next);
        blocks.push(ChainBlock {
            id: *processed.id.as_bytes(),
            producer: header.producer,
        });
        super::id::observe(height, state)?;
        let finality = match (lifted, state.tally()) {
            (true, Some(tally)) => Some(BlockFinality {
                paused,
                finalized: tally.finalized_height(),
                expected: tally.expected_max_height_prevoted(),
                last_advance: state.last_advance().map(|l| (l.round, l.height)),
            }),
            _ => None,
        };
        if let Some(mut read) = read {
            read.sequence = state.set_sequence();
            read.recorded = (state.rules())
                .and_then(|rules| rules.set_change().pending.as_ref())
                .filter(|p| p.election_height == height)
                .map(|p| (*p.leaving.as_bytes(), *p.entering.as_bytes(), height));
            self.gate = Some(read);
        }
        let economics = &processed.applied.economics;
        let donations = economics
            .donations
            .iter()
            .try_fold(0u128, |sum, (_, amount)| sum.checked_add(amount.units()))
            .ok_or("the donations do not fit")?;
        let root = state
            .ledger()
            .supply()
            .get(&AssetId::ROOT)
            .ok_or("the state has no ROOT counters")?;
        let money = BlockMoney {
            donations: (economics.donations.iter())
                .map(|(a, amount)| (*a.as_bytes(), amount.units()))
                .collect(),
            total_fee: economics.total_fee.units(),
            burned_fees: economics.burned_fees.units(),
            forger_payout: economics.forger_payout.units(),
            withheld: economics.withheld.units(),
            burns,
            issued: root.issued.units(),
            burned: root.burned.units(),
            economics_hash: header.economics_hash,
        };
        let signed = self.signed.entry(header.producer).or_insert(0);
        *signed = (*signed).max(height);
        Ok(AppliedBlock {
            height,
            block_id: *processed.id.as_bytes(),
            producer: header.producer,
            reward: economics.reward.units(),
            total_fee: economics.total_fee.units(),
            burned_fees: economics.burned_fees.units(),
            donations,
            missed: (processed.applied.missed.iter())
                .map(|m| *m.account.as_bytes())
                .collect(),
            round: state.round().number(),
            digest: digest_hex(&next),
            block: bytes,
            finality,
            money: Some(money),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_leader_forges_by_slot_only_and_is_not_started_before_init() {
        let mut leader = RustLeader::new(&EntryKeys::default());
        assert_eq!(leader.name(), "state-leader");
        assert!(!leader.follows());
        assert!(leader.forge(&[], &[]).unwrap_err().contains("by slot only"));
        assert!(
            leader
                .apply(&[])
                .unwrap_err()
                .contains("no block was forged")
        );
        assert!(leader.project(&[]).unwrap_err().contains("not started"));
        let ask = SlotAsk {
            txs: &[],
            down: &[],
            silent: &[],
            from_slot: 1,
            second: None,
            records: &BTreeMap::new(),
        };
        assert!(leader.forge_slot(&ask).unwrap_err().contains("not started"));
    }

    #[test]
    fn the_latest_own_block_is_read_from_the_chain_above_the_genesis_block() {
        let a = Address::from_bytes([7; 32]);
        // height 1 (the genesis block) names nobody that counts; heights 2 and 4 are a's
        let blocks = [[7; 32], [7; 32], [1; 32], [7; 32], [2; 32]].map(|producer| ChainBlock {
            id: [0; 32],
            producer,
        });
        assert_eq!(latest_own(&blocks, &a), 4);
        assert_eq!(latest_own(&blocks[..3], &a), 2);
        assert_eq!(latest_own(&blocks[..1], &a), 0);
        assert_eq!(latest_own(&blocks, &Address::from_bytes([9; 32])), 0);
    }
}
