//! The follower side of the indexer: how the history database follows the node thread of an
//! indexer process.
//!
//! The indexer is a validating, non-forging peer of one configured relay. It reuses the follower
//! and the processor of `heartwood-blockchain` whole: the process runs a node thread that
//! downloads from the relay over the wire, judges every block with the state rules and applies it
//! to its own state. This module is what that node thread tells and the index hears:
//!
//! - [`IndexerObserver`] sees each block right after the state applied it (and the state after a
//!   removal, and the state a start restored), decodes the block, derives its operations and
//!   rows ([`crate::effects`]) and saves them in one commit ([`crate::writer::Index::apply`]).
//!   Before that commit it checks the balance of every account the block touched against the
//!   state's, so an index that derived something the state did not is stopped, not served.
//! - [`IndexerSink`] hears the blocks the node refused. A block the state rules refuse is refused
//!   and the indexer stops following: the refusal is recorded for `/indexer/status`. A block that
//!   only does not fit the chain the node holds (a height or a parent that is not the next one)
//!   is not that: the node's fork step takes care of it.
//! - [`Health`] is how both say that the process is to stop following.
//!
//! The index is saved before the node commits its own chunk, so after a crash the index can be
//! ahead of the node's store but never behind it: a start reconciles the two by taking the index
//! back to the node's tip. A removal of blocks is saved after the node's commit; a crash between
//! them leaves the index ahead, which the same start repairs. On a network configured for
//! sealed history, a missing index suffix is rebuilt by replaying the primary before serving.
//! On other networks an observer that finds a missing suffix refuses to follow.

use std::sync::{Arc, OnceLock, PoisonError};

use heartwood_blockchain::sealing::{self, Database, HistoryBlock, Tx};
use heartwood_blockchain::{BlockSink, CommitObserver, Refused, Verdict};
use heartwood_crypto::blocks::{
    HEADER_V1_LEN, decode_block, decode_genesis_block, decode_header, header_id,
};
use heartwood_crypto::transactions::Transaction;
use heartwood_crypto::transactions::types::Operation;
use heartwood_crypto::{Milestones, Params};
use heartwood_kernel::{RoundScheme, SlotOrigin};
use heartwood_primitives::{Address, AssetId};
use heartwood_state::State;
use heartwood_state::accounts::{VoteWeightRules, split_shares};
use heartwood_state::dpos::{RankedValidator, rank_all_by_weight, rank_by_weight, take_snapshot};
use heartwood_state::finality::{contradiction_name, election_check_rounds, enforces};
use heartwood_state::machine::Applied;
use heartwood_state::milestone_values::{params_at_round_start, params_at_tip};
use heartwood_state::validators::ValidatorStatus;
use heartwood_transactions::pool_query::tx_rules;
use thiserror::Error;
use tokio::sync::watch;

use crate::assets::{self, AssetError, AssetRows, LockFact};
use crate::effects::{self, Carried, RegistrationRow, RoundRow, StatusRow, WeightRow};
use crate::finality::{FinalityParts, OpenedRound, PenaltyRow, SeatRow};
use crate::writer::{BlockRecord, Index, IndexError, Shared, TxRecord};

/// A block could not be turned into a record.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum IngestError {
    /// The bytes are not a block of the chain's formats. The node thread decoded the same bytes
    /// before it applied them, so this is a defect of the indexer, never of the block.
    #[error("the block does not decode: {0}")]
    Decode(&'static str),
    /// A transaction of the block does not decode.
    #[error("transaction {index} does not decode: {code}")]
    Transaction {
        /// Its position.
        index: usize,
        /// The refusal's code.
        code: &'static str,
    },
    /// A validator registration whose validator has no name: the state holds one for every
    /// registered validator, so this is a defect of the indexer.
    #[error("the registration at position {position} names no validator")]
    Registration {
        /// The transaction's position.
        position: u32,
    },
    /// A count in the block does not fit the index's integers.
    #[error("a count in the block is out of range")]
    Range,
    /// A transaction of the asset group could not be derived: the index does not hold what it
    /// reads (the chain's id, or a lock it names).
    #[error("the asset group at position {position}: {error}")]
    Assets {
        /// The transaction's position.
        position: u32,
        /// What was missing.
        error: AssetError,
    },
}

/// What a block's derivation reads besides its bytes.
pub struct Lookups<'a> {
    /// The name an account holds after the block.
    pub name_of: &'a dyn Fn(&[u8; 32]) -> Option<String>,
    /// A lock the index holds from an earlier block.
    pub lock_of: &'a dyn Fn(&[u8; 32]) -> Option<LockFact>,
}

/// Whether the chain of `milestones` counts its rounds by slot at `height`.
fn chain_by_slot(milestones: &Milestones, height: u32) -> bool {
    let scheme = RoundScheme::in_force(milestones, height, SlotOrigin::FRESH_GENESIS);
    matches!(scheme, RoundScheme::BySlot { .. })
}

/// Whether a refused block's header of `version` at `height` is named in the halt record. By
/// height: the version the entry at the height lists. By slot the entry in force depends on the
/// round the block would have been in, which a refused block has no state to tell, so the version
/// any entry up to the height lists.
fn header_named(milestones: &Milestones, version: u8, height: u32) -> bool {
    if chain_by_slot(milestones, height) {
        (milestones.all().iter()).any(|p| p.height() <= height && p.lists_header_version(version))
    } else {
        milestones.at(height).lists_header_version(version)
    }
}

/// Whether some entry of `milestones` lifts the finality fields of the header. The key is a
/// one-way switch the file's first entry sets, so a file that has it lifts the fields for every
/// block; a file without it reads every header as it did before the key existed.
pub fn fields_lifted(milestones: &Milestones) -> bool {
    (milestones.all().iter()).any(|params| params.lifts_finality_fields())
}

/// What a block's transactions derived: their records and every row they cause.
#[derive(Debug, Default)]
pub struct Derivation {
    /// The transactions, with their operations.
    pub records: Vec<TxRecord>,
    /// The rows of the received table the transactions cause, in table order.
    pub credits: Vec<effects::Credit>,
    /// The votes.
    pub votes: Vec<effects::VoteRow>,
    /// The reward-sharing declarations.
    pub terms: Vec<effects::TermsRow>,
    /// The validator registrations.
    pub registrations: Vec<RegistrationRow>,
    /// The key events.
    pub keys: Vec<effects::KeyRow>,
    /// The nonces raised for accounts that did not send the transaction.
    pub nonces: Vec<effects::NonceRow>,
    /// The status changes of validators.
    pub statuses: Vec<StatusRow>,
    /// The native assets, locks and swaps of the asset group.
    pub assets: AssetRows,
}

/// Derive the records and rows of the decoded `transactions` of one block. `chain` is the chain's
/// id and genesis hash (which a native asset's id derives from), `layer` whether a feature of the
/// asset release is in force for the block, and `lookups` what the derivation reads besides the
/// transactions.
pub fn derive_transactions(
    chain: Option<(u64, [u8; 32])>,
    layer: bool,
    transactions: &[Transaction<Operation>],
    lookups: &Lookups<'_>,
) -> Result<Derivation, IngestError> {
    let name_of = lookups.name_of;
    let mut out = Derivation {
        records: Vec::with_capacity(transactions.len()),
        ..Derivation::default()
    };
    let mut named: std::collections::BTreeMap<[u8; 32], String> = std::collections::BTreeMap::new();
    let mut env = assets::Env::new(chain, lookups.lock_of);
    for (at, transaction) in transactions.iter().enumerate() {
        let at = u32::try_from(at).map_err(|_| IngestError::Range)?;
        let unsigned = transaction.unsigned();
        let (type_group, type_id) = unsigned.operation.type_pair();
        let derived = match layer {
            true => {
                assets::derive(at, transaction, &mut env, &mut out.assets).map_err(|error| {
                    IngestError::Assets {
                        position: at,
                        error,
                    }
                })?
            }
            false => None,
        };
        if layer && derived.is_none() {
            (out.assets.named).extend(assets::named_by_body(at, transaction));
        }
        let operations = match derived {
            Some(derived) => {
                out.credits.extend(derived.credits);
                derived.operations
            }
            None => {
                out.credits.extend(effects::credits_of(at, transaction));
                effects::operations_of(transaction)
            }
        };
        out.keys.extend(effects::keys_of(at, transaction));
        out.nonces.extend(effects::nonces_of(at, transaction));
        out.statuses.extend(effects::status_of(at, transaction));
        match effects::carried_by(at, transaction) {
            Some(Carried::Vote(vote)) => out.votes.push(vote),
            Some(Carried::Terms(row)) => out.terms.push(row),
            Some(Carried::Name { address, name }) => {
                named.insert(address, name);
            }
            Some(Carried::Registration {
                position,
                address,
                name,
            }) => {
                // The name the registration gives, else one the account registered earlier in
                // this block, else the one the state holds for it after the block.
                let name = name
                    .or_else(|| named.get(&address).cloned())
                    .or_else(|| name_of(&address))
                    .ok_or(IngestError::Registration { position })?;
                out.registrations.push(RegistrationRow {
                    position,
                    address,
                    name,
                });
            }
            None => {}
        }
        out.records.push(TxRecord {
            id: transaction.id().0,
            type_group,
            type_id,
            type_name: unsigned.operation.type_name(),
            sender: unsigned.sender,
            nonce: unsigned.nonce,
            fee: unsigned.fee,
            memo: unsigned.memo.as_str().to_owned(),
            size: transaction.len(),
            bytes: transaction.bytes().to_vec(),
            operations,
        });
    }
    Ok(out)
}

/// What the indexer needs to read a block: the chain's milestones.
#[derive(Debug, Clone)]
pub struct Ingest {
    milestones: Arc<Milestones>,
    /// The chain id and the genesis hash, which the id of a native asset derives from; the index
    /// reads them from the chain it is bound to when the ingest has none.
    chain: Option<(u64, [u8; 32])>,
}

struct Decoded<'a> {
    header: &'a heartwood_crypto::blocks::BlockHeader,
    id: [u8; 32],
    size: usize,
    transactions: &'a [Tx],
}

impl Ingest {
    /// A reader of blocks under `milestones`.
    pub fn new(milestones: Arc<Milestones>) -> Ingest {
        Ingest {
            milestones,
            chain: None,
        }
    }

    /// The same reader on the chain `chain_id` whose genesis block has the id `genesis_hash`.
    #[must_use]
    pub fn with_chain(mut self, chain_id: u64, genesis_hash: [u8; 32]) -> Ingest {
        self.chain = Some((chain_id, genesis_hash));
        self
    }

    /// Whether the chain counts its rounds by slot at `height`.
    fn by_slot(&self, height: u32) -> bool {
        chain_by_slot(&self.milestones, height)
    }

    /// The record of the block `bytes`. `applied` is what the state found when it applied the
    /// block (none for the genesis block, which has no economics); `round` is the block's round;
    /// `params` the milestone values in force for the block; `lookups` give the name an account holds
    /// after the block and a lock the index holds.
    pub fn block(
        &self,
        bytes: &[u8],
        applied: Option<&Applied>,
        round: u32,
        params: &Params,
        lookups: &Lookups<'_>,
    ) -> Result<BlockRecord, IngestError> {
        let listed = |version, _| params.lists_header_version(version);
        let genesis = applied.is_none();
        let decoded = match genesis {
            true => decode_genesis_block(bytes, listed),
            false => decode_block(bytes, listed, params.lifts_finality_fields()),
        }
        .map_err(|error| IngestError::Decode(error.code()))?;
        let header = decoded.header;
        let mut rules = tx_rules(params);
        if genesis {
            rules = rules.for_genesis();
        }
        let mut transactions: Vec<Transaction<Operation>> = Vec::new();
        for (index, raw) in decoded.transactions.iter().enumerate() {
            let transaction = Transaction::<Operation>::decode(raw, &rules).map_err(|error| {
                IngestError::Transaction {
                    index,
                    code: error.code(),
                }
            })?;
            transactions.push(transaction);
        }
        self.record(
            Decoded {
                header: &header,
                id: *decoded.id.as_bytes(),
                size: bytes.len(),
                transactions: &transactions,
            },
            applied,
            round,
            params,
            lookups,
        )
    }

    fn record(
        &self,
        decoded: Decoded<'_>,
        applied: Option<&Applied>,
        round: u32,
        params: &Params,
        lookups: &Lookups<'_>,
    ) -> Result<BlockRecord, IngestError> {
        let header = decoded.header;
        let transactions = decoded.transactions;
        let count = u32::try_from(transactions.len()).map_err(|_| IngestError::Range)?;
        let (donations, producer, forger_payout, burned_fees, reward, missed) = match applied {
            Some(applied) => {
                let economics = &applied.economics;
                let donations: Vec<([u8; 32], u128)> = (economics.donations.iter())
                    .map(|(address, amount)| (*address.as_bytes(), amount.units()))
                    .collect();
                let missed = (applied.missed.iter())
                    .map(|slot| (slot.start_time, *slot.account.as_bytes()))
                    .collect();
                (
                    donations,
                    *economics.producer.as_bytes(),
                    economics.forger_payout.units(),
                    economics.burned_fees.units(),
                    economics.reward.units(),
                    missed,
                )
            }
            None => (Vec::new(), header.producer, 0, 0, header.reward, Vec::new()),
        };
        let layer = params.seedbed_features().any();
        let Derivation {
            records,
            mut credits,
            votes,
            terms,
            registrations,
            keys,
            nonces,
            mut statuses,
            assets: asset_rows,
        } = derive_transactions(self.chain, layer, transactions, lookups)?;
        if let Some(opening) = applied.and_then(|block| block.set_change.as_ref()) {
            for (at, (account, last)) in opening.inactive.iter().enumerate() {
                let ordinal = u8::try_from(at).map_err(|_| IngestError::Range)?;
                statuses.push(StatusRow::inactivity(ordinal, *account.as_bytes(), *last));
            }
        }
        credits.extend(effects::block_credits(
            count,
            &donations,
            producer,
            forger_payout,
        ));
        Ok(BlockRecord {
            height: header.height,
            id: decoded.id,
            previous: header.previous_block,
            timestamp: header.timestamp,
            version: header.version,
            producer,
            round,
            payload_length: header.payload_length,
            size: decoded.size,
            total_fee: header.total_fee,
            reward,
            burned_fees,
            forger_payout,
            payload_root: header.payload_root,
            witness_root: header.witness_root,
            economics_hash: header.economics_hash,
            missed,
            transactions: records,
            block_operations: effects::block_operations(&donations, producer, forger_payout),
            credits,
            votes,
            terms,
            registrations,
            keys,
            nonces,
            rounds: Vec::new(),
            statuses,
            weights: Vec::new(),
            finality: None,
            assets: asset_rows,
        })
    }

    /// The ranking of the round the state is in, from the state as it stands: the snapshot of a
    /// round is the state after the block that ended the one before it (`votes.md`). Under rounds
    /// by slot it is the state after the parent of the block that opened the round, and a round no
    /// block opened has no rows. The rows are
    /// those of `/validator/rounds` (`indexer.md`, section 2.9), with what each voter gives each
    /// validator that is ranked or holds a seat of the round (section 6.4: under enforced finality a
    /// validator that has resigned keeps its seat until the election check takes it, and produces
    /// blocks until then), and the ranking of every registered validator on the same
    /// snapshot (the ranking of the election check of enforced finality, `docs/finality.md` 11).
    pub fn round_rows(&self, state: &State, first: u32) -> Result<RoundRows, String> {
        let last = state.round().number();
        // Under rounds by slot a round takes its snapshot on the state after the parent of the
        // block that opened it, and a round that no block opened takes none. PROVISIONAL (the
        // specification is silent on the empty rounds; the rows stay with the opening block).
        let by_slot = self.by_slot(state.height());
        // The seats' consensus keys for the round: the state's key table, taken on the state after
        // the opening block, which enacted the keys due (by slot only).
        let keys = if by_slot {
            Some(
                state
                    .round_keys()
                    .map_err(|e| format!("round keys: {e:?}"))?,
            )
        } else {
            None
        };
        let seated = state.round().seated().to_vec();
        let back;
        let (state, first) = if by_slot && state.height() > 1 {
            back = before_opener(state)
                .ok_or("the state does not reach the block before the opener")?;
            (&back, last)
        } else {
            (state, first)
        };
        let params = params_at_round_start(&self.milestones, state.height().saturating_add(1));
        let ledger = state.ledger();
        let rules =
            VoteWeightRules::from_params(params).map_err(|e| format!("vote rules: {e:?}"))?;
        let snapshot = take_snapshot(ledger, &rules).map_err(|e| format!("snapshot: {e:?}"))?;
        let ranked = rank_by_weight(ledger.validators(), &snapshot.weights);
        let all = rank_all_by_weight(ledger.validators(), &snapshot.weights);
        let seats = usize::from(params.active_validators.ok_or("no seat count")?);
        let over: std::collections::BTreeSet<Address> = ledger
            .vote_weights()
            .voters_above(snapshot.threshold)
            .into_iter()
            .collect();
        // The accounts that carried weight: not over the threshold, not a validator account
        // (unless the validator resigned for good), holding ROOT, and with a share above zero of
        // their balance on a validator that is ranked or seated.
        let resigned = all
            .iter()
            .filter(|entry| seated.contains(&entry.account) && !ranked.contains(entry));
        let weighed: Vec<&RankedValidator> = ranked.iter().chain(resigned).collect();
        let accounts_of: std::collections::BTreeMap<&str, [u8; 32]> = weighed
            .iter()
            .map(|entry| (entry.name.as_str(), *entry.account.as_bytes()))
            .collect();
        let mut weights: Vec<WeightRow> = Vec::new();
        for (address, account) in ledger.accounts().iter() {
            let validator_account = ledger
                .validators()
                .get(address)
                .is_some_and(|record| record.status != ValidatorStatus::ResignedPermanently);
            let balance = account.balance(AssetId::ROOT);
            if over.contains(address) || validator_account || balance.units() == 0 {
                continue;
            }
            let Some(vote) = account.vote() else {
                continue;
            };
            let shares = split_shares(balance, vote).map_err(|e| format!("vote split: {e:?}"))?;
            for (entry, share) in vote.iter().zip(shares) {
                if share.units() == 0 {
                    continue;
                }
                if let Some(validator) = accounts_of.get(entry.validator.as_str()) {
                    weights.push(WeightRow {
                        validator: *validator,
                        voter: *address.as_bytes(),
                        weight: share.units(),
                    });
                }
            }
        }
        let mut counts: std::collections::BTreeMap<[u8; 32], (u128, u32)> =
            std::collections::BTreeMap::new();
        for row in &weights {
            let held = counts.entry(row.validator).or_default();
            held.0 = held.0.saturating_add(row.weight);
            held.1 = held.1.saturating_add(1);
        }
        // Every round from `first` to the state's has this state as its snapshot: more than one
        // only when a round started with no block in it (a network of one seat after its genesis
        // block).
        if last.saturating_sub(first) > 4 {
            return Err(format!("rounds {first} to {last} have no snapshot"));
        }
        // The voters of a validator carry what the snapshot holds for it: a difference means the
        // indexer's reading of the vote rules is not the state's, and what it would save is wrong.
        for entry in &weighed {
            let (sum, _) = counts
                .get(entry.account.as_bytes())
                .copied()
                .unwrap_or_default();
            if sum != entry.weight.units() {
                return Err(format!(
                    "the voters of {} carry {sum} and the snapshot holds {}",
                    entry.name.as_str(),
                    entry.weight.units()
                ));
            }
        }
        let mut rows = Vec::new();
        for round in first..=last {
            for (at, entry) in ranked.iter().enumerate() {
                let (_, voters) = counts
                    .get(entry.account.as_bytes())
                    .copied()
                    .unwrap_or_default();
                rows.push(RoundRow {
                    round,
                    validator: *entry.account.as_bytes(),
                    rank: u32::try_from(at.saturating_add(1)).map_err(|_| "rank")?,
                    seated: at < seats,
                    vote_weight: entry.weight.units(),
                    voters,
                    consensus_key: keys
                        .as_ref()
                        .and_then(|table| table.key_of(&entry.account))
                        .map(|key| key.0),
                    snapshot_height: state.height(),
                });
            }
        }
        Ok((rows, weights, all))
    }
}

/// The rows of a round's snapshot, what each voter gives each ranked or seated validator, and the
/// ranking of every registered validator ([`Ingest::round_rows`]).
pub type RoundRows = (Vec<RoundRow>, Vec<WeightRow>, Vec<RankedValidator>);

/// What the block that left the chain at `state` derived for the finality tables of a network that
/// enforces finality (whose values are `params`): the tally's finalized height, and at a block that
/// opened a round (`ranking` is then that round's ranking of every registered validator at its
/// start) the round as the round start left it. The genesis block (`applied` none) opens the first
/// round with no check.
///
/// Whether the round start ran the election check is read from the rules state it left: the check
/// runs in a round whose number is a multiple of `finality.electionCheckRounds` when no change is
/// pending after the effect, and a change it records is pending from the opening block; a change
/// still pending from an earlier election block means no check ran (`docs/finality.md` 11).
fn finality_parts(
    state: &State,
    params: &Params,
    applied: Option<&Applied>,
    ranking: Option<&[RankedValidator]>,
    transactions: &[TxRecord],
) -> Result<FinalityParts, String> {
    let finalized = state
        .finalized_height()
        .ok_or("a chain that enforces finality keeps no tally")?;
    let penalties = penalty_rows(state, params, transactions)?;
    let Some(ranking) = ranking else {
        return Ok(FinalityParts {
            finalized,
            opened: None,
            penalties,
        });
    };
    let height = state.height();
    let round = state.round().number();
    let pending = (state.rules())
        .ok_or("a chain that enforces finality keeps no rules state")?
        .set_change()
        .pending
        .as_ref();
    let cadence = election_check_rounds(params);
    let checked = applied.is_some()
        && round.checked_rem(cadence) == Some(0)
        && pending.is_none_or(|pending| pending.election_height == height);
    let change = (pending.filter(|pending| pending.election_height == height))
        .map(|pending| (*pending.leaving.as_bytes(), *pending.entering.as_bytes()));
    let mut seats = Vec::new();
    for validator in state.round().seated() {
        let at = (ranking.iter())
            .position(|entry| entry.account == *validator)
            .ok_or("a seated validator is not in the ranking of the round's start")?;
        seats.push(SeatRow {
            validator: *validator.as_bytes(),
            ranking_rank: u32::try_from(at.saturating_add(1)).map_err(|_| "rank")?,
            vote_weight: ranking.get(at).map_or(0, |entry| entry.weight.units()),
        });
    }
    Ok(FinalityParts {
        finalized,
        opened: Some(OpenedRound {
            round,
            sequence: state.set_sequence(),
            checked,
            change,
            seats,
        }),
        penalties,
    })
}

/// The penalty each `EVIDENCE` of the block that left the chain at `state` recorded (`indexer.md`
/// 2.17): the record the state keeps of its accused, which this block wrote. A record of another
/// block, or none, is a defect the follower stops on.
fn penalty_rows(
    state: &State,
    params: &Params,
    transactions: &[TxRecord],
) -> Result<Vec<PenaltyRow>, String> {
    let mut rows = Vec::new();
    for (position, record) in transactions.iter().enumerate() {
        if record.type_name != "EVIDENCE" {
            continue;
        }
        let decoded = Transaction::<Operation>::decode(&record.bytes, &tx_rules(params))
            .map_err(|error| error.code().to_owned())?;
        let Operation::Evidence(evidence) = &decoded.unsigned().operation else {
            return Err("an EVIDENCE that carries another operation".into());
        };
        let accused = Address::from_bytes(evidence.accused());
        let penalty = (state.rules())
            .and_then(|rules| rules.penalty(&accused))
            .filter(|penalty| penalty.evidence_height == state.height())
            .ok_or("an EVIDENCE whose block recorded no penalty")?;
        rows.push(PenaltyRow {
            position: u32::try_from(position).map_err(|_| "a position")?,
            validator: *accused.as_bytes(),
            tx_id: record.id,
            kind: contradiction_name(evidence).ok_or("an EVIDENCE without a contradiction")?,
            jail_start_round: penalty.last_round,
            jail_end_round: penalty.jail_end,
            withheld_until_round: penalty.withheld_until,
        });
    }
    Ok(rows)
}

/// Why the indexer stopped following.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Failure {
    /// The reason.
    pub reason: String,
    /// Whether the index could not be read or written for now ([`IndexError::Storage`]): the next
    /// start may follow again, so the process ends. Any other reason comes again at each start,
    /// and the process goes on serving its history.
    pub storage: bool,
}

/// Where the process hears that the indexer is to stop following.
#[derive(Debug, Clone)]
pub struct Health {
    sender: watch::Sender<Option<Failure>>,
}

impl Default for Health {
    fn default() -> Health {
        Health::new()
    }
}

impl Health {
    /// A health nobody has failed.
    pub fn new() -> Health {
        Health {
            sender: watch::channel(None).0,
        }
    }

    /// Say that the indexer stopped following, and why. The first reason stays.
    pub fn fail(&self, reason: Failure) {
        self.sender.send_if_modified(|current| {
            let first = current.is_none();
            if first {
                *current = Some(reason);
            }
            first
        });
    }

    /// The reason, when the indexer has stopped following.
    pub fn failure(&self) -> Option<String> {
        (self.sender.borrow().as_ref()).map(|failure| failure.reason.clone())
    }

    /// A receiver of the reason.
    pub fn subscribe(&self) -> watch::Receiver<Option<Failure>> {
        self.sender.subscribe()
    }
}

/// The block's round from the state after it: the round the state is in, less one when the block
/// ended a round and so started the next. Under rounds by slot the block that opens a round is in
/// it, so the state's round is the block's.
fn round_of(state: &State, applied: &Applied, by_slot: bool) -> u32 {
    match &applied.round_started {
        Some(started) if !by_slot => started.number().saturating_sub(1),
        _ => state.round().number(),
    }
}

/// The state after the parent of the newest block, taken back through the undo record in memory.
fn before_opener(state: &State) -> Option<State> {
    let mut back = state.clone();
    back.newest_undo()?;
    back.revert_last_block().ok()?;
    Some(back)
}

fn name_in(state: &State, address: &[u8; 32]) -> Option<String> {
    let account = state.ledger().account(&Address::from_bytes(*address))?;
    account.name().map(|name| name.as_str().to_owned())
}

/// What the state holds as the balance of `address` in `asset`.
fn state_balance(state: &State, address: &[u8; 32], asset: &[u8; 32]) -> u128 {
    (state.ledger())
        .account(&Address::from_bytes(*address))
        .map_or(0, |account| {
            account.balance(AssetId::from_bytes(*asset)).units()
        })
}

/// The code of [`IndexError::Storage`]. It is noted nowhere: the process ends on it.
const STORAGE: &str = "storage_error";

/// The code an error of the index stops the indexer with.
fn code_of(error: &IndexError) -> &'static str {
    match error {
        IndexError::Reconciliation { .. } => "reconciliation",
        IndexError::Storage(_) => STORAGE,
        _ => "index_error",
    }
}

/// The index, as the node thread's observer.
pub struct IndexerObserver {
    index: Shared,
    ingest: Ingest,
    genesis: Vec<u8>,
    health: Health,
}

impl IndexerObserver {
    /// An observer that saves to `index`, reading blocks under `ingest`'s milestones. `genesis` is
    /// the genesis block's bytes, which the node thread does not hand to an observer.
    pub fn new(index: Shared, ingest: Ingest, genesis: Vec<u8>, health: Health) -> IndexerObserver {
        IndexerObserver {
            index,
            ingest,
            genesis,
            health,
        }
    }

    /// The reader of blocks on the chain the index is bound to: the ingest's own chain, else the
    /// one the index was pinned to when it was opened.
    fn ingest_on_chain(&self) -> Result<Ingest, IndexError> {
        if self.ingest.chain.is_some() {
            return Ok(self.ingest.clone());
        }
        let pin = {
            let index = self.index.lock().unwrap_or_else(PoisonError::into_inner);
            index.pinned()?
        };
        Ok(match pin {
            Some(pin) => (self.ingest.clone()).with_chain(pin.chain_id, pin.genesis_hash),
            None => self.ingest.clone(),
        })
    }

    fn stop(&self, code: &str, height: u32, id: &[u8; 32], note: &str) {
        heartwood_kernel::error!("The indexer stops following: {code} at block {height}: {note}");
        let storage = code == STORAGE;
        if storage {
            // No halt is saved: the process ends, and the next start tries again.
            let reason = note.to_owned();
            return self.health.fail(Failure { reason, storage });
        }
        let saved = {
            let index = self.index.lock().unwrap_or_else(PoisonError::into_inner);
            index.halt(code, height, id)
        };
        if saved.is_err() {
            heartwood_kernel::error!("The halt of the indexer could not be saved in its index");
        }
        let reason = format!("{code}: {note}");
        self.health.fail(Failure { reason, storage });
    }

    /// Before serving, fill missing facts from verified primary history. A full
    /// replay is needed for balances, registrations, penalties and round snapshots.
    pub fn recover(
        &self,
        database: &Database,
        rules: &impl heartwood_blockchain::ChainRules,
        pin: &heartwood_blockchain::PinnedGenesis,
        tip: u32,
    ) -> Result<(), IndexError> {
        // A common tip does not authenticate the receipt chain. Check it
        // before inspecting or removing any divergent suffix.
        if !rules.history_refresh().is_empty() {
            heartwood_blockchain::restore::check_before_clear(database, rules, pin, &self.genesis)
                .map_err(|e| IndexError::Corrupt(e.to_string()))?;
        }
        self.reconcile_history(database, rules, pin, tip)
    }

    /// Reuse the primary verification performed under the same role locks.
    /// An actual suffix rebuild still executes the chain for derived facts.
    pub fn recover_checked(
        &self,
        checked: &heartwood_blockchain::node::CheckedStart<impl heartwood_blockchain::ChainRules>,
    ) -> Result<(), IndexError> {
        checked
            .check_current()
            .map_err(|e| IndexError::Corrupt(e.to_string()))?;
        let config = &checked.config;
        if config.genesis_bytes != self.genesis
            || config.rules.milestones() != self.ingest.milestones.as_ref()
        {
            return Err(IndexError::Corrupt(
                "index recovery configuration changed".into(),
            ));
        }
        self.reconcile_history(
            checked.store.database(),
            &config.rules,
            &config.pinned,
            checked.restored.state.height(),
        )
    }

    fn reconcile_history(
        &self,
        database: &Database,
        rules: &impl heartwood_blockchain::ChainRules,
        pin: &heartwood_blockchain::PinnedGenesis,
        tip: u32,
    ) -> Result<(), IndexError> {
        let common = self
            .index
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .common(database, tip, &self.ingest.milestones)?;
        {
            let index = self.index.lock().unwrap_or_else(PoisonError::into_inner);
            if !index.begin_rebuild(common < tip)? {
                return Ok(());
            }
        }
        sealing::replay_history(
            database,
            rules,
            pin,
            &self.genesis,
            |state, block, applied, txs| {
                if state.height() <= common {
                    return Ok(());
                }
                if state.height() == 1 {
                    self.save(state, &self.genesis, None, None)
                        .map_err(|(_, _, e)| e)?;
                    self.index
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .replayed_genesis(database)
                        .map_err(|e| e.to_string())?;
                } else {
                    self.save(state, &[], applied, Some((block, txs)))
                        .map_err(|(_, _, e)| e)?;
                }
                Ok(())
            },
        )
        .map_err(IndexError::Corrupt)?;
        let done = self
            .index
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .tip()?;
        if done.is_none_or(|last| last.height != tip) {
            return Err(IndexError::Corrupt("index rebuild stopped early".into()));
        }
        self.index
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .finish_rebuild()
    }

    /// Save the block `bytes` the state has just applied (the genesis block when `applied` is
    /// none).
    fn save(
        &self,
        state: &State,
        bytes: &[u8],
        applied: Option<&Applied>,
        history: Option<(&HistoryBlock, &[Tx])>,
    ) -> Result<(), (&'static str, u32, String)> {
        let height = state.height();
        let by_slot = self.ingest.by_slot(height);
        let round = applied.map_or(1, |applied| round_of(state, applied, by_slot));
        let name_of = |address: &[u8; 32]| name_in(state, address);
        let params = params_at_tip(&self.ingest.milestones, state.round(), height);
        let failed = |error: IndexError| (code_of(&error), height, error.to_string());
        let ingest = self.ingest_on_chain().map_err(failed)?;
        let for_locks = Arc::clone(&self.index);
        // The error of a lock's read: the derivation hears only that there is no such lock.
        let unread = std::cell::RefCell::new(None);
        let lock_of = |id: &[u8; 32]| {
            let index = for_locks.lock().unwrap_or_else(PoisonError::into_inner);
            index.lock_fact(id).unwrap_or_else(|error| {
                unread.replace(Some(error));
                None
            })
        };
        let lookups = Lookups {
            name_of: &name_of,
            lock_of: &lock_of,
        };
        let mut record = if let Some((source, transactions)) = history {
            let header = sealing::header(&source.stored).map_err(|e| ("history", height, e))?;
            let size = HEADER_V1_LEN
                .checked_add(heartwood_crypto::blocks::BLOCK_WITNESS_LEN)
                .and_then(|v| v.checked_add(transactions.len().checked_mul(4)?))
                .and_then(|v| v.checked_add(usize::try_from(header.payload_length).ok()?))
                .ok_or_else(|| ("history", height, "block size".to_owned()))?;
            ingest.record(
                Decoded {
                    header: &header,
                    id: source.stored.block.id,
                    size,
                    transactions,
                },
                applied,
                round,
                params,
                &lookups,
            )
        } else {
            ingest.block(bytes, applied, round, params, &lookups)
        }
        .map_err(|error| match unread.take() {
            Some(unread) => failed(unread),
            None => ("decode", height, error.to_string()),
        })?;
        // A block that starts a round (the state is in a round the index has no ranking for) saves
        // that round's ranking with it.
        let latest = {
            let index = self.index.lock().unwrap_or_else(PoisonError::into_inner);
            index.latest_round(height).map_err(failed)?
        };
        let next = latest.map_or(1, |latest| latest.saturating_add(1));
        let mut ranking = None;
        if next <= state.round().number() {
            let (rounds, weights, all) = (self.ingest.round_rows(state, next))
                .map_err(|detail| ("round_snapshot", height, detail))?;
            record.rounds = rounds;
            record.weights = weights;
            ranking = Some(all);
        }
        // A network that enforces finality: the tally's finalized height after every block, and
        // the round each opening block opened (`indexer.md` 2.18).
        if enforces(params) {
            let parts = finality_parts(
                state,
                params,
                applied,
                ranking.as_deref(),
                &record.transactions,
            )
            .map_err(|detail| ("index_error", height, detail))?;
            record.finality = Some(parts);
        }
        let sealed = history.is_some_and(|(source, _)| source.sealed);
        if let Some((source, txs)) = history.filter(|(source, _)| source.sealed) {
            // No projected bytes or placeholder lengths reach the writer.
            let sizes = sealing::signed_sizes(txs, record.payload_length)
                .map_err(|e| ("history", height, e))?;
            if sizes.len() != record.transactions.len()
                || sizes.len() != source.stored.transactions.len()
            {
                return Err((
                    "history",
                    height,
                    "different replay transaction count".to_owned(),
                ));
            }
            for ((row, tx), size) in record
                .transactions
                .iter_mut()
                .zip(&source.stored.transactions)
                .zip(sizes)
            {
                if row.id != tx.id {
                    return Err((
                        "history",
                        height,
                        "different replay transaction id".to_owned(),
                    ));
                }
                row.bytes.clone_from(&tx.bytes);
                row.size = size.unwrap_or(0);
            }
        }
        let mut index = self.index.lock().unwrap_or_else(PoisonError::into_inner);
        // A block the index already holds (it was saved before a crash that the node's store did
        // not outlive) is kept when it is the same block, and replaced, in the same commit, when
        // it is another.
        let verify = |balances: &[crate::writer::Balance]| -> Result<(), String> {
            for balance in balances {
                let held = state_balance(state, &balance.address, &balance.asset);
                if held != balance.balance {
                    return Err(format!(
                        "the index derives {} and the state holds {held} for an account",
                        balance.balance
                    ));
                }
            }
            Ok(())
        };
        let rules = index.history.as_ref().map(|_| tx_rules(params));
        index
            .write_block(&record, verify, true, rules.as_ref(), sealed)
            .map_err(failed)
    }

    /// Bring the index and the state a start restored to one tip.
    fn reconcile(&self, state: &State) -> Result<(), (&'static str, u32, String)> {
        let node = state.height();
        if node == 0 {
            return Ok(());
        }
        let failed = |error: IndexError| (code_of(&error), node, error.to_string());
        let tip = {
            let mut index = self.index.lock().unwrap_or_else(PoisonError::into_inner);
            let tip = index.tip().map_err(failed)?;
            // Ahead of the node: blocks the index saved before a crash, or removed after the
            // node's commit. Take them back.
            if tip.is_some_and(|tip| tip.height > node) {
                index.revert_to(node).map_err(failed)?;
            }
            index.tip().map_err(failed)?
        };
        match tip {
            None if node == 1 => {
                let bytes = self.genesis.clone();
                self.save(state, &bytes, None, None)
            }
            None => Err((
                "behind_store",
                node,
                format!("the index is empty and the node's store holds {node} blocks"),
            )),
            Some(tip) if tip.height < node => Err((
                "behind_store",
                node,
                format!(
                    "the index holds {} blocks and the node's store holds {node}",
                    tip.height
                ),
            )),
            Some(tip) if tip.id != *state.tip().id.as_bytes() => Err((
                "diverged",
                node,
                "the index holds another block than the node's store at its tip".to_owned(),
            )),
            Some(_) => Ok(()),
        }
    }
}

impl CommitObserver for IndexerObserver {
    fn idle(&mut self, database: &heartwood_blockchain::sealing::Database) -> Result<bool, String> {
        if self.health.failure().is_some() {
            return Ok(false);
        }
        let Ok(mut index) = self.index.try_lock() else {
            return Ok(false);
        };
        index
            .idle(database, &self.ingest.milestones)
            .map_err(|error| error.to_string())
    }

    fn applied(&mut self, state: &State, block: &[u8], applied: &Applied) {
        if self.health.failure().is_some() {
            return;
        }
        if let Err((code, height, detail)) = self.save(state, block, Some(applied), None) {
            self.stop(code, height, state.tip().id.as_bytes(), &detail);
        }
    }

    fn reverted(&mut self, state: &State) {
        if self.health.failure().is_some() {
            return;
        }
        let height = state.height();
        let reverted = {
            let mut index = self.index.lock().unwrap_or_else(PoisonError::into_inner);
            index.revert_to(height)
        };
        if let Err(error) = reverted {
            self.stop(
                code_of(&error),
                height,
                state.tip().id.as_bytes(),
                &error.to_string(),
            );
        }
    }

    fn restarted(&mut self, state: &State) {
        if let Err((code, height, detail)) = self.reconcile(state) {
            self.stop(code, height, state.tip().id.as_bytes(), &detail);
        }
    }
}

/// Hears the blocks the node refused: the state rules refused a block of the relay, so the
/// indexer records it and stops following. The blocks are also passed on to `inner`, which holds
/// the peer to them.
pub struct IndexerSink {
    index: Shared,
    milestones: Arc<Milestones>,
    health: Health,
    inner: Arc<dyn BlockSink>,
    from_relay: Arc<OnceLock<FromRelay>>,
}

/// Tells whether a refused block's bytes came from the relay the indexer follows. A refusal of a
/// block that came from anyone else, or from nobody known, says nothing about the relay and does
/// not stop the indexer.
pub type FromRelay = Arc<dyn Fn(&[u8]) -> bool + Send + Sync>;

impl IndexerSink {
    /// A sink that records to `index` and passes every refusal on to `inner`. `from_relay` is set
    /// once the process knows where blocks come from; until it is set no refusal stops the
    /// indexer.
    pub fn new(
        index: Shared,
        milestones: Arc<Milestones>,
        health: Health,
        inner: Arc<dyn BlockSink>,
        from_relay: Arc<OnceLock<FromRelay>>,
    ) -> IndexerSink {
        IndexerSink {
            index,
            milestones,
            health,
            inner,
            from_relay,
        }
    }
}

/// The refusal codes of a block's place in the chain: a block whose height is not the next one, or
/// whose parent is not the tip. A relay that is honest serves such blocks (a copy of a block the
/// node holds, a rival of the tip's, a block above the tip), and the node's fork step deals with
/// them, so they do not stop the indexer.
const PLACE_CODES: [&str; 2] = ["bad_height", "bad_previous"];

/// Whether the refusal of a block with `code` is the state rules refusing what the relay served:
/// every refusal of an invalid block but the two of its place in the chain.
pub fn halts_on(code: Option<&str>) -> bool {
    code.is_none_or(|code| !PLACE_CODES.contains(&code))
}

impl BlockSink for IndexerSink {
    fn refused(&self, refused: Refused<'_>) {
        let relay_served = (self.from_relay.get()).is_some_and(|check| check(&refused.block.bytes));
        if matches!(refused.verdict, Verdict::InvalidBlock)
            && halts_on(refused.code)
            && relay_served
        {
            let milestones = &self.milestones;
            let header = (refused.block.bytes.get(..HEADER_V1_LEN)).and_then(|prefix| {
                // The block is refused and only named.
                let listed = |version, height| header_named(milestones, version, height);
                decode_header(prefix, listed, fields_lifted(milestones)).ok()
            });
            let id = header
                .as_ref()
                .and_then(|header| header_id(header).ok())
                .map_or([0; 32], |id| *id.as_bytes());
            let height = header.map_or(0, |header| header.height);
            let code = refused.code.unwrap_or("invalid_block");
            heartwood_kernel::error!(
                "The relay served a block the state rules refuse ({code}); the indexer stops following"
            );
            let saved = {
                let index = self.index.lock().unwrap_or_else(PoisonError::into_inner);
                index.halt(code, height, &id)
            };
            if saved.is_err() {
                heartwood_kernel::error!("The halt of the indexer could not be saved in its index");
            }
            self.health.fail(Failure {
                reason: format!("a block was refused: {code}"),
                storage: false,
            });
        }
        self.inner.refused(refused);
    }

    fn matched(&self, id: &heartwood_crypto::blocks::BlockId) {
        self.inner.matched(id);
    }
}

/// Open the index at `path`, bind it to `pin` and share it.
pub fn open(path: &std::path::Path, pin: &crate::writer::ChainPin) -> Result<Shared, IndexError> {
    let mut index = Index::open(path)?;
    index.pin(pin)?;
    index.clear_relay()?;
    Ok(Arc::new(std::sync::Mutex::new(index)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use heartwood_primitives::Hrp;

    /// A file whose first entry lists header versions 1 and 2 and whose entry at height 5 lists 1
    /// only, by height or by slot. Version 2 is the migration drill's test version: a build
    /// without that feature has no second version to drop, and the file does not load (the test
    /// then only says so; run it with `--features heartwood-crypto/migration-drill`).
    fn dropped_version_file(by_slot: bool) -> Option<Milestones> {
        let switch = if by_slot {
            r#""finality.roundsBySlot": true,"#
        } else {
            ""
        };
        let text = format!(
            r#"{{"milestones": [{{"height": 1, "activeValidators": 4, "blockTime": 8, {switch}
            "block.headerVersions": [1, 2]}}, {{"height": 5, "block.headerVersions": [1]}}]}}"#
        );
        match Milestones::load(&text, Hrp::Tice) {
            Ok(milestones) => Some(milestones),
            Err(error) => {
                assert_eq!(error.code.as_str(), "unknown_version");
                None
            }
        }
    }

    #[test]
    fn only_a_failure_of_the_storage_that_may_pass_has_its_code() {
        use rusqlite::ffi;
        let code = |primary: i32| {
            let error = rusqlite::Error::SqliteFailure(ffi::Error::new(primary), None);
            code_of(&IndexError::from(error))
        };
        let passing = [
            ffi::SQLITE_BUSY,
            ffi::SQLITE_LOCKED,
            ffi::SQLITE_NOMEM,
            ffi::SQLITE_IOERR,
            ffi::SQLITE_FULL,
            ffi::SQLITE_CANTOPEN,
        ];
        // Every primary code of SQLite, a damaged file and a broken constraint among them.
        for primary in 1..=26 {
            let expected = match passing.contains(&primary) {
                true => STORAGE,
                false => "index_error",
            };
            assert_eq!(code(primary), expected, "{primary}");
        }
        // An I/O error by its extended code, as SQLite gives it.
        assert_eq!(code(ffi::SQLITE_IOERR_WRITE), STORAGE);
    }

    #[test]
    fn a_refused_block_of_a_dropped_header_version_is_named_by_height_under_the_entry_at_its_height()
     {
        let Some(milestones) = dropped_version_file(false) else {
            return;
        };
        assert!(!chain_by_slot(&milestones, 6));
        assert!(header_named(&milestones, 2, 4));
        assert!(!header_named(&milestones, 2, 5));
        assert!(!header_named(&milestones, 2, 6));
        assert!(header_named(&milestones, 1, 6));
    }

    #[test]
    fn a_refused_block_of_a_dropped_header_version_is_named_by_slot_under_any_entry_up_to_its_height()
     {
        let Some(milestones) = dropped_version_file(true) else {
            return;
        };
        assert!(chain_by_slot(&milestones, 6));
        assert!(header_named(&milestones, 2, 6));
        assert!(header_named(&milestones, 1, 6));
    }
}
