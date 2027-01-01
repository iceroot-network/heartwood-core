//! The node as the peer-to-peer client reads it: the published snapshot of the chain, the store's
//! reads, and [`NodeView`], which implements the client's [`ChainView`], [`BlockLookup`] and
//! [`OnlineSink`] over them.
//!
//! The node thread owns the state, the store and the pool. After each commit it publishes the
//! committed view ([`Committed`]: the tip, the round, the validator set, no copy of the ledger),
//! and the process makes a [`Published`] of it: the view, the last blocks it keeps in memory as
//! the wire holds them, and the facts the client and the server read without asking the thread (whether the node is synced and idle,
//! the pool's size, the last block ping and the last downloaded block). The view reads that
//! snapshot, the milestones and the network; stored blocks and stored rounds come from the
//! store's reads ([`Store`]), on a connection of their own.
//!
//! One function gives whose slot it is: [`heartwood_kernel::scheduled_index`], read by the state's
//! wrong-producer check, the forger's slot loop and the peer verifier. The verifier asks this
//! view for a round's validators ([`BlockLookup::round_validators`]) in FORGING order, so that
//! the entry at `slot mod seats` is the producer; the rank order the state also keeps is not what
//! that method returns.

use std::sync::{Arc, Mutex, PoisonError};

use futures_util::future::BoxFuture;
use heartwood_blockchain::chain_state::round_rules;
use heartwood_blockchain::{Committed, NodeHandle, RoundAfterError as NodeRoundError};
use heartwood_crypto::blocks::{
    BlockHeader, BlockId, BlockWitness, encode_block_witness, encode_body, encode_header,
};
use heartwood_crypto::transactions::Transaction;
use heartwood_crypto::transactions::types::Operation;
use heartwood_crypto::{Milestones, Network, Params};
use heartwood_database::{ChainRead, StoredBlock};
use heartwood_kernel::{ChainLink, RoundInfo, calculate_round};
use heartwood_p2p::chain::{ChainBlock, TransactionId};
use heartwood_p2p::errors::LookupError;
use heartwood_p2p::view::{
    BlockLookup, BlockPing, BlockRef, ChainView, OnlineSink, RoundAfter, RoundAfterError,
    SubnetKey, ValidatorInfo,
};
use heartwood_p2p_wire::codecs::history::{self, Page, Point};
use heartwood_p2p_wire::limits::BlockParams;
use heartwood_pool::ValidatorVersions;
use heartwood_primitives::mldsa::AnyPublicKey;
use heartwood_primitives::{Address, ChainIdentity};
use heartwood_state::round_state::{enactment_round, round_of};
use heartwood_state::slot_rounds::{Parent, pending_key_due};
use heartwood_state::validators::{ValidatorRecord, ValidatorStatus};
use heartwood_transactions::pool_query::tx_rules;
use tokio::sync::watch;

/// The last blocks the node keeps in memory and publishes, at most.
pub const LAST_BLOCKS: usize = 100;

/// How many times a read of stored blocks is repeated when a commit changed the chain under it.
const READ_ATTEMPTS: usize = 3;

/// What the node thread publishes after each commit.
#[derive(Debug, Clone)]
pub struct Published {
    /// The chain as of the tip: the tip, the round, the validators.
    pub committed: Arc<Committed>,
    /// The last blocks the node keeps, oldest first, the tip last. Never empty.
    pub last_blocks: Vec<Arc<ChainBlock>>,
    /// The last downloaded block, when a download is ahead of the tip.
    pub last_downloaded: Option<ChainLink>,
    /// The last block ping.
    pub ping: Option<BlockPing>,
    /// The number of transactions in the pool.
    pub pool_size: usize,
    /// Whether the node is synced with the network.
    pub synced: bool,
    /// Whether the node's state machine is idle.
    pub idle: bool,
}

impl Published {
    /// The snapshot of `committed` with `last_blocks`, the tip last: none when there is no block
    /// or the last block is not the view's tip (a snapshot of a chain that disagrees with itself
    /// is never published).
    pub fn new(committed: Arc<Committed>, last_blocks: Vec<Arc<ChainBlock>>) -> Option<Published> {
        let tip = last_blocks.last()?;
        if tip.height() != committed.tip.height || tip.id != committed.tip.id {
            return None;
        }
        let kept = last_blocks.len().saturating_sub(LAST_BLOCKS);
        let last_blocks = last_blocks.into_iter().skip(kept).collect();
        Some(Published {
            committed,
            last_blocks,
            last_downloaded: None,
            ping: None,
            pool_size: 0,
            synced: false,
            idle: false,
        })
    }

    /// The tip.
    pub fn tip(&self) -> Option<&Arc<ChainBlock>> {
        self.last_blocks.last()
    }
}

/// The receiving end of what the node thread publishes.
pub type Snapshots = watch::Receiver<Arc<Published>>;

/// The channel the node thread publishes on, starting with `first`.
pub fn channel(first: Published) -> (watch::Sender<Arc<Published>>, Snapshots) {
    watch::channel(Arc::new(first))
}

/// The store, as the client and the server read it: on a connection of their own, so that a read
/// never waits for a commit.
pub trait Store: Send + Sync {
    /// The id of the block at `height`.
    fn block_id_at(&self, height: u32) -> Result<Option<[u8; 32]>, LookupError>;

    /// The seated validators of `round` in forging order, when the round is stored.
    fn round(&self, round: u32) -> Result<Option<Vec<Address>>, LookupError>;

    /// The blocks from height `from` to `to`, both included, ascending, as one chain segment:
    /// each names the one before it. A read that a commit or a rollback changed under it (a block
    /// that does not follow the one before, or whose transactions are not those it counts) is read
    /// again, and refused when it keeps disagreeing with itself.
    fn blocks(&self, from: u32, to: u32) -> Result<Vec<StoredBlock>, LookupError>;

    /// The highest locally committed seal.
    fn seal_cursor(&self) -> Result<u32, LookupError> {
        Ok(0)
    }

    /// One bounded snapshot with the representation named by the cursor.
    fn history_page(
        &self,
        _from: u32,
        _limit: u32,
        _tip: Point,
        _finalized: u32,
    ) -> Result<Page, LookupError> {
        Err(LookupError("history unavailable".into()))
    }

    /// The blocks among `ids`, as height and id, in the order of `ids`.
    fn blocks_by_ids(&self, ids: &[BlockId]) -> Result<Vec<BlockRef>, LookupError>;
}

fn lookup<T, E: std::fmt::Display>(result: Result<T, E>) -> Result<T, LookupError> {
    result.map_err(|error| LookupError(error.to_string()))
}

/// Whether `blocks` are a chain segment: consecutive heights, each naming the one before it.
fn is_segment(blocks: &[StoredBlock]) -> bool {
    blocks.windows(2).all(|pair| match pair {
        [before, after] => {
            before.block.height.checked_add(1) == Some(after.block.height)
                && after.block.previous_block == before.block.id
        }
        _ => true,
    })
}

#[cfg(test)]
impl<D: ChainRead + Send> Store for Mutex<D> {
    fn block_id_at(&self, height: u32) -> Result<Option<[u8; 32]>, LookupError> {
        let database = self.lock().unwrap_or_else(PoisonError::into_inner);
        lookup(database.block_id_at(height))
    }

    fn round(&self, round: u32) -> Result<Option<Vec<Address>>, LookupError> {
        let database = self.lock().unwrap_or_else(PoisonError::into_inner);
        let row = lookup(database.round(round))?;
        Ok(row.map(|row| {
            row.validators
                .into_iter()
                .map(Address::from_bytes)
                .collect()
        }))
    }

    fn blocks(&self, from: u32, to: u32) -> Result<Vec<StoredBlock>, LookupError> {
        let mut last = LookupError("the stored blocks changed while they were read".into());
        for _ in 0..READ_ATTEMPTS {
            let database = self.lock().unwrap_or_else(PoisonError::into_inner);
            match database.blocks(from, to, heartwood_database::BLOCKS_PER_READ) {
                Ok(blocks) if is_segment(&blocks) => return Ok(blocks),
                Ok(_) => {}
                Err(error) => last = LookupError(error.to_string()),
            }
        }
        Err(last)
    }

    fn blocks_by_ids(&self, ids: &[BlockId]) -> Result<Vec<BlockRef>, LookupError> {
        let database = self.lock().unwrap_or_else(PoisonError::into_inner);
        let mut found = Vec::new();
        for id in ids {
            if let Some(stored) = lookup(database.block_by_id(id.as_bytes()))? {
                found.push(BlockRef {
                    height: stored.block.height,
                    id: BlockId::from_bytes(stored.block.id),
                });
            }
        }
        Ok(found)
    }
}

impl Store for heartwood_database::ReaderPool {
    fn seal_cursor(&self) -> Result<u32, LookupError> {
        lookup(self.with(READER_WAIT, |reader| reader.seal_cursor()))?
            .ok_or_else(|| LookupError("history unavailable".into()))
    }

    fn history_page(
        &self,
        from: u32,
        limit: u32,
        tip: Point,
        finalized: u32,
    ) -> Result<Page, LookupError> {
        lookup(self.with(READER_WAIT, |reader| {
            let snapshot = reader.snapshot()?;
            Ok(history_page(&snapshot, from, limit, tip, finalized))
        }))?
    }

    fn block_id_at(&self, height: u32) -> Result<Option<[u8; 32]>, LookupError> {
        lookup(self.with(READER_WAIT, |reader| reader.block_id_at(height)))
    }

    fn round(&self, round: u32) -> Result<Option<Vec<Address>>, LookupError> {
        let row = lookup(self.with(READER_WAIT, |reader| reader.round(round)))?;
        Ok(row.map(|row| {
            row.validators
                .into_iter()
                .map(Address::from_bytes)
                .collect()
        }))
    }

    fn blocks(&self, from: u32, to: u32) -> Result<Vec<StoredBlock>, LookupError> {
        // One snapshot of the committed rows: a commit or a rollback during the read cannot
        // split the segment.
        let mut last = LookupError("the stored blocks changed while they were read".into());
        for _ in 0..READ_ATTEMPTS {
            let read = self.with(READER_WAIT, |reader| {
                reader.blocks(from, to, heartwood_database::BLOCKS_PER_READ)
            });
            match read {
                Ok(blocks) if is_segment(&blocks) => return Ok(blocks),
                Ok(_) => {}
                Err(error) => last = LookupError(error.to_string()),
            }
        }
        Err(last)
    }

    fn blocks_by_ids(&self, ids: &[BlockId]) -> Result<Vec<BlockRef>, LookupError> {
        lookup(self.with(READER_WAIT, |reader| {
            let mut found = Vec::new();
            for id in ids {
                let stored = if heartwood_crypto::managers::config::SEALING_HEIGHT.is_some() {
                    reader
                        .history_by_id(id.as_bytes())?
                        .map(|block| block.stored)
                } else {
                    reader.block_by_id(id.as_bytes())?
                };
                if let Some(stored) = stored {
                    found.push(BlockRef {
                        height: stored.block.height,
                        id: BlockId::from_bytes(stored.block.id),
                    });
                }
            }
            Ok(found)
        }))
    }
}

/// How long a read of the store waits for a free reader of the pool.
const READER_WAIT: std::time::Duration = std::time::Duration::from_secs(5);

/// One read transaction binds every representation to the same published endpoint.
/// A later request may find a newer cursor, at which point a client checks the new
/// boundary and continues after the last header it already verified.
pub(super) fn history_page(
    snapshot: &impl ChainRead,
    from: u32,
    limit: u32,
    tip: Point,
    finalized: u32,
) -> Result<Page, LookupError> {
    let stale = || LookupError("history view changed".into());
    let cursor = lookup(snapshot.seal_cursor())?.ok_or_else(stale)?;
    if from <= 1
        || from > tip.0
        || limit == 0
        || finalized > tip.0
        || cursor > finalized.saturating_sub(heartwood_database::sealing::MARGIN)
        || lookup(snapshot.block_id_at(tip.0))? != Some(tip.1)
    {
        return Err(stale());
    }
    let id = |height| {
        if height == 0 {
            Ok(lookup(snapshot.block_at(1))?
                .ok_or_else(stale)?
                .block
                .previous_block)
        } else {
            lookup(snapshot.block_id_at(height))?.ok_or_else(stale)
        }
    };
    let mut left =
        heartwood_p2p_wire::limits::block_reply_limit(0).saturating_sub(history::ENVELOPE);
    let end = if from <= cursor { cursor } else { tip.0 };
    let mut parent = id(from.saturating_sub(1))?;
    let mut blocks = Vec::new();
    for height in (from..=end).take(usize::try_from(limit.min(400)).map_err(|_| stale())?) {
        let row = lookup(snapshot.history_at(height))?.ok_or_else(stale)?;
        if row.sealed != (height <= cursor)
            || row.stored.block.previous_block != parent
            || row.stored.block.height != height
        {
            return Err(stale());
        }
        let bytes = encoded_rows(&row.stored)?;
        let Some(remaining) = left.checked_sub(4).and_then(|l| l.checked_sub(bytes.len())) else {
            break;
        };
        left = remaining;
        parent = row.stored.block.id;
        blocks.push(bytes);
    }
    if blocks.is_empty() {
        return Err(stale());
    }
    Ok(Page {
        preset: [0; 32],
        cursor: (cursor, id(cursor)?),
        finalized: (finalized, id(finalized)?),
        tip,
        blocks,
    })
}

/// The block's bytes as a peer is served them: the header the row's columns make, the stored
/// witness and the body of the stored transactions. The row must be one this node wrote: the id
/// of the rebuilt header has to be the id the row carries, and the body has to be what the header
/// counts.
pub fn block_bytes(stored: &StoredBlock) -> Result<Vec<u8>, LookupError> {
    if heartwood_crypto::managers::config::SEALING_HEIGHT.is_some() {
        let length = stored.transactions.iter().try_fold(0u32, |sum, tx| {
            sum.checked_add(u32::try_from(tx.bytes.len()).ok()?)
        });
        if length != Some(stored.block.payload_length) {
            return Err(LookupError("full block bytes unavailable".into()));
        }
    }
    encoded_rows(stored)
}

// A history envelope carries the original header before its tagged rows. Only
// the full reader may pass the result to the ordinary block channel.
fn encoded_rows(stored: &StoredBlock) -> Result<Vec<u8>, LookupError> {
    let row = &stored.block;
    let header = BlockHeader {
        version: row.version,
        timestamp: row.timestamp,
        height: row.height,
        previous_block: row.previous_block,
        number_of_transactions: row.number_of_transactions,
        total_fee: row.total_fee,
        reward: row.reward,
        payload_length: row.payload_length,
        payload_root: row.payload_root,
        witness_root: row.witness_root,
        economics_hash: row.economics_hash,
        producer: row.producer,
        max_height_previously_forged: row.max_height_previously_forged,
        max_height_prevoted: row.max_height_prevoted,
        validator_set_hash: row.validator_set_hash,
    };
    let unsigned = lookup(encode_header(&header))?;
    if BlockId::of_header_bytes(&unsigned).as_bytes() != &row.id {
        return Err(LookupError(format!(
            "the stored block at height {}: its header is not the one its id names",
            row.height
        )));
    }
    let count = u32::try_from(stored.transactions.len()).ok();
    if count != Some(row.number_of_transactions) {
        return Err(LookupError(format!(
            "the stored block at height {}: its transactions are not those its header counts",
            row.height
        )));
    }
    let bodies: Vec<&[u8]> = stored
        .transactions
        .iter()
        .map(|t| t.bytes.as_slice())
        .collect();
    let mut bytes = unsigned;
    bytes.extend_from_slice(&row.witness);
    bytes.extend_from_slice(&lookup(encode_body(&bodies))?);
    Ok(bytes)
}

/// What the node is, as the client reads it.
pub struct NodeView {
    /// What the node thread published last.
    pub snapshots: Snapshots,
    /// The milestones.
    pub milestones: Arc<Milestones>,
    /// The network.
    pub network: Arc<Network>,
    /// The store's reads.
    pub store: Arc<dyn Store>,
    /// The node thread, which a fork block's round after the common block is asked of; none in a
    /// view built over a snapshot alone.
    pub node: Option<NodeHandle>,
}

impl NodeView {
    /// The last published snapshot.
    pub fn published(&self) -> Arc<Published> {
        Arc::clone(&self.snapshots.borrow())
    }

    /// The validator `address` registered, as the committed view holds it.
    fn validator_info(committed: &Committed, address: &Address) -> Option<ValidatorInfo> {
        let record = committed.validators.get(address)?;
        Some(ValidatorInfo {
            name: record.name.as_str().to_owned(),
            rank: committed.round.rank_of(address),
        })
    }

    /// Whether the chain counts its rounds by slot.
    fn by_slot(&self, committed: &Committed) -> bool {
        round_rules(&self.milestones, committed.tip.height.saturating_add(1))
            .is_ok_and(|rules| rules.is_by_slot())
    }

    /// The seats of the chain: the first milestone entry's `activeValidators`.
    fn seats(&self, _tip: u32) -> Option<u8> {
        u8::try_from(self.milestones.seats()).ok()
    }

    /// The consensus key of `validator` for the round that the block at `height` is in, read from
    /// `committed` as `docs/spec/blocks.md` reads it. A height in the round of the tip reads the
    /// record's key, which holds for the whole round; the block after the tip, when it opens the
    /// next round, takes the pending key that round enacts. Any other height is a round this node
    /// has not started (its keys can still change), or one whose keys the state has since
    /// replaced, and has no answer.
    pub fn key_for_height(
        &self,
        committed: &Committed,
        validator: &Address,
        height: u32,
    ) -> Option<AnyPublicKey> {
        // By slot the round of a block is its slot's, which a height does not give: the key of a
        // block is asked of `consensus_key_for_round` with the round of its slot.
        if self.by_slot(committed) {
            return None;
        }
        let tip = committed.tip.height;
        let seats = self.seats(tip)?;
        let record = committed.validators.get(validator)?;
        let round = round_of(height, seats).ok()?;
        let next = tip.checked_add(1)?;
        key_in_force(
            record,
            committed.round.number(),
            round,
            height == next,
            seats,
        )
    }
}

/// The consensus key `record` has for `round` on a chain by slot, from the committed view and its
/// key tables. A round is asked about by number, and numbers may skip a round no block opened.
///
/// The state's round reads the record's key, which holds for the whole round (a key is enacted
/// only at a round start). An earlier round reads the record's key when the id the validator held
/// in that round is the id the record's key has now: the round's key table for a seated validator,
/// and the view's registered keys of the round for one that waited for a seat. It has no answer
/// when the id differs (the key was replaced at a round start since, and the state no longer holds
/// the old one), when the validator was not registered in the round, or when the view holds no
/// table for the round. A later round is the round a block after the tip would open: the pending key
/// its start enacts when one is due ([`pending_key_due`]), else the record's key. The old key stays
/// attributable for evidence, which is not this question.
pub fn key_in_force_by_slot(
    committed: &Committed,
    record: &ValidatorRecord,
    round: u32,
) -> Option<AnyPublicKey> {
    let current = committed.round.number();
    let key = &record.keys.consensus.key;
    if round == current {
        return Some(key.clone());
    }
    if round > current {
        let parent = Parent {
            height: committed.tip.height,
            round: current,
        };
        return match &record.keys.pending_consensus {
            Some((pending, _)) if pending_key_due(pending.since, &parent, round) => {
                Some(pending.key.clone())
            }
            _ => Some(key.clone()),
        };
    }
    let (_, table) = committed
        .key_tables
        .iter()
        .find(|(held, _)| *held == round)?;
    let held = (table.key_of(&record.account)).or_else(|| {
        let registered = committed.registered_keys_in(round)?;
        registered.key_of(&record.account)
    });
    (held == Some(key.key_id())).then(|| key.clone())
}

/// The consensus key `record` has for `round`, given that the state is in `current`, whether the
/// block asked about is the one right after the tip, and the seats of a round (`seats`).
///
/// The round the state is in reads the record's key, which holds for the whole round. The state
/// starts a round as soon as the block that ends the previous one is applied, so at a round
/// boundary the tip is still in the round before the state's: that round (`current - 1`) has the
/// record's key too, unless a key update was enacted by the start of `current` (the key before it
/// is no longer held; a key registered with the validator at the genesis block is never enacted).
/// The next round reads the pending key its start enacts when the block asked about opens it
/// (`opens_next`), and the record's key when no pending key is due. A later round, or the next one
/// asked about a block that does not open it, has no answer: its keys can still change.
pub fn key_in_force(
    record: &ValidatorRecord,
    current: u32,
    round: u32,
    opens_next: bool,
    seats: u8,
) -> Option<AnyPublicKey> {
    if round == current {
        return Some(record.keys.consensus.key.clone());
    }
    if current.checked_sub(1) == Some(round) {
        let since = record.keys.consensus.since;
        let enacted_at = enactment_round(since, seats).ok();
        let replaced_at_start = since > 1 && enacted_at == Some(current);
        return (!replaced_at_start).then(|| record.keys.consensus.key.clone());
    }
    if Some(round) == current.checked_add(1) && opens_next {
        return match &record.keys.pending_consensus {
            Some((pending, at)) if *at == round => Some(pending.key.clone()),
            _ => Some(record.keys.consensus.key.clone()),
        };
    }
    None
}

/// The consensus key `record` has for the round before the tip's, when the tip ends a round: the
/// attestation store counts an attestation of the round before the tip's while the tip is in the
/// round after it (`docs/spec/wire.md`), and when the tip is the last block of round `r` the state
/// is already in `r + 1` and `key_in_force` has no answer for `r - 1`. The record's key answers
/// when it was already in force in `round`; a key enacted later replaced one the state no longer
/// holds, and has none. Any other round, and a tip that does not end a round, have no answer here.
fn two_back_at_boundary(
    record: &ValidatorRecord,
    current: u32,
    tip_round: u64,
    round: u32,
    seats: u8,
) -> Option<AnyPublicKey> {
    let boundary = u64::from(current) == tip_round.checked_add(1)?;
    let before_tip = tip_round.checked_sub(1) == Some(u64::from(round));
    let since = record.keys.consensus.since;
    let held = since <= 1 || enactment_round(since, seats).is_ok_and(|enacted| enacted <= round);
    (boundary && before_tip && held).then(|| record.keys.consensus.key.clone())
}

impl ChainView for NodeView {
    fn last_block(&self) -> Arc<ChainBlock> {
        let published = self.published();
        match published.tip() {
            Some(tip) => Arc::clone(tip),
            // `Published::new` never builds a snapshot without a tip; a type that allows it
            // still answers, with the first block it can find.
            None => Arc::new(empty_block()),
        }
    }

    fn last_blocks(&self) -> Vec<Arc<ChainBlock>> {
        self.published().last_blocks.clone()
    }

    fn milestones(&self) -> &Milestones {
        &self.milestones
    }

    fn network_tip(&self) -> (u32, &Params) {
        // The follower can broadcast the newly committed block before the
        // publisher has converted it. Gate both directions on that same commit.
        let committed = self.node.as_ref().map_or_else(
            || Arc::clone(&self.published().committed),
            NodeHandle::committed,
        );
        let tip = committed.tip.height;
        let active = committed.params_at_tip(&self.milestones);
        (tip, self.milestones.floor_at(tip, active))
    }

    fn milestone_at_tip(&self) -> &Params {
        self.published().committed.params_at_tip(&self.milestones)
    }

    fn block_params(&self, header: &BlockHeader) -> BlockParams {
        let found = (self.published().committed).params_of_header(
            &self.milestones,
            header.height,
            header.timestamp,
        );
        found.map_or_else(
            || BlockParams::largest_up_to(&self.milestones, header.height),
            BlockParams::of,
        )
    }

    fn network(&self) -> &Network {
        &self.network
    }

    fn finalized_height(&self) -> u32 {
        let published = self.published();
        let committed = &published.committed;
        let next = committed.tip.height.saturating_add(1);
        let finality = committed
            .finality
            .filter(|_| self.milestones.enforces_finality_rules_at(next));
        finality.map_or(1, |finality| finality.finalized_height.max(1))
    }

    fn chain_identity(&self) -> Option<ChainIdentity> {
        Some(ChainIdentity {
            chain_id: self.network.chain_id,
            genesis_hash: self.network.genesis_hash?,
            hrp: self.network.hrp,
        })
    }

    fn validator_by_address(&self, address: &Address) -> Option<ValidatorInfo> {
        NodeView::validator_info(&self.published().committed, address)
    }

    fn block_key(&self, producer: &Address, height: u32) -> Option<AnyPublicKey> {
        self.key_for_height(&self.published().committed, producer, height)
    }

    fn consensus_key_for_round(&self, validator: &Address, round: u32) -> Option<AnyPublicKey> {
        let published = self.published();
        let committed = &published.committed;
        let record = committed.validators.get(validator)?;
        if self.by_slot(committed) {
            return key_in_force_by_slot(committed, record, round);
        }
        let seats = self.seats(committed.tip.height)?;
        // An attestation names a round, not a block: the key a round starts with is the next
        // round's answer, as it is for the block that opens it.
        let answer = key_in_force(record, committed.round.number(), round, true, seats);
        answer.or_else(|| {
            two_back_at_boundary(
                record,
                committed.round.number(),
                calculate_round(committed.tip.height, &*self.milestones).round,
                round,
                seats,
            )
        })
    }

    fn node_keys_of(&self, validator: &Address) -> Vec<AnyPublicKey> {
        let published = self.published();
        let record = published.committed.validators.get(validator);
        record
            .map(|r| vec![r.keys.node.key.clone()])
            .unwrap_or_default()
    }

    fn active_validators(&self) -> Vec<Address> {
        self.published().committed.round.order().to_vec()
    }

    fn registered_validators(&self) -> Vec<Address> {
        let published = self.published();
        let all = published.committed.validators.iter();
        let kept = all.filter(|r| r.status != ValidatorStatus::ResignedPermanently);
        kept.map(|r| r.account).collect()
    }

    fn transaction_id(&self, bytes: &[u8]) -> Option<TransactionId> {
        let published = self.published();
        let read = |params: &Params| Transaction::<Operation>::decode(bytes, &tx_rules(params));
        let both = published.committed.params_next_either(&self.milestones);
        both.into_iter()
            .find_map(|params| read(params).ok())
            .map(|transaction| transaction.id())
    }

    fn is_synced(&self) -> bool {
        self.published().synced
    }

    fn is_idle(&self) -> bool {
        self.published().idle
    }

    fn block_ping(&self) -> Option<BlockPing> {
        self.published().ping.clone()
    }
}

/// A block with nothing in it, for a snapshot that has no tip (which [`Published::new`] refuses).
fn empty_block() -> ChainBlock {
    ChainBlock {
        header: BlockHeader {
            version: 1,
            timestamp: 0,
            height: 0,
            previous_block: [0; 32],
            number_of_transactions: 0,
            total_fee: 0,
            reward: 0,
            payload_length: 0,
            payload_root: [0; 32],
            witness_root: [0; 32],
            economics_hash: [0; 32],
            producer: [0; 32],
            max_height_previously_forged: 0,
            max_height_prevoted: 0,
            validator_set_hash: [0; 32],
        },
        id: BlockId::from_bytes([0; 32]),
        witness: BlockWitness::Genesis,
        bytes: encode_block_witness(&BlockWitness::Genesis),
    }
}

impl BlockLookup for NodeView {
    fn blocks_by_height(&self, heights: &[u32]) -> Result<Vec<BlockRef>, LookupError> {
        let published = self.published();
        let mut found = Vec::with_capacity(heights.len());
        for height in heights {
            let held = published.last_blocks.iter().find(|b| b.height() == *height);
            if let Some(block) = held {
                found.push(BlockRef::of_header(&block.header, block.id));
            } else if let Some(id) = self.store.block_id_at(*height)? {
                found.push(BlockRef {
                    height: *height,
                    id: BlockId::from_bytes(id),
                });
            }
        }
        Ok(found)
    }

    fn round_validators(&self, round: RoundInfo) -> Result<Vec<Address>, LookupError> {
        let number = u32::try_from(round.round)
            .map_err(|_| LookupError(format!("round {} is out of range", round.round)))?;
        // The orders the committed view keeps (the round the chain is in, the one the next block
        // opens and the last few) are the forging orders; older rounds are in the store, which
        // keeps them in that order too.
        let held = self.published().committed.round_order(number);
        if let Some(order) = held.filter(|order| !order.is_empty()) {
            return Ok(order.into_iter().map(Address::from_bytes).collect());
        }
        match self.store.round(number)? {
            Some(order) if !order.is_empty() => Ok(order),
            _ => Err(LookupError(format!(
                "no validators are seated in round {number}"
            ))),
        }
    }

    fn round_after(
        &self,
        after: BlockRef,
        round: u32,
        asker: SubnetKey,
    ) -> BoxFuture<'_, Result<Arc<RoundAfter>, RoundAfterError>> {
        let node = self.node.clone();
        Box::pin(async move {
            let node = node.ok_or(RoundAfterError::Failed)?;
            match node.round_after(after.height, after.id, round, asker).await {
                Ok(found) => Ok(Arc::new(RoundAfter {
                    order: found.order.clone(),
                    keys: found.keys.clone(),
                })),
                Err(error) => Err(client_error(&error)),
            }
        })
    }
}

/// What the client is told of a round the node could not give: a copy made a moment ago, a thread
/// asked too often or a chain that moved are for later, records that do not reach the block say
/// so, and anything else is the node's own failure.
fn client_error(error: &NodeRoundError) -> RoundAfterError {
    match error {
        NodeRoundError::Busy | NodeRoundError::Moved => RoundAfterError::Later,
        NodeRoundError::Beyond(_) => RoundAfterError::Beyond,
        NodeRoundError::BelowFinalized { .. } => RoundAfterError::ConflictsWithFinality,
        NodeRoundError::Stopped | NodeRoundError::Unplannable(_) => RoundAfterError::Failed,
    }
}

/// The node-local record of online validators, which attestations update: the record the pool
/// reads for `ERR_OFFLINE`. An older round than the one held for the validator is ignored.
pub struct OnlineRecord(pub Arc<Mutex<ValidatorVersions>>);

impl OnlineSink for OnlineRecord {
    fn set_version(&self, validator: Address, round: u32, version: String) {
        let mut record = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        record.set(*validator.as_bytes(), round, version);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::testing::{Node, address, by_slot_view, genesis, node, plain_block};
    use heartwood_database::{BlockRow, ChainWrite, Database, RoundRow};
    use heartwood_kernel::scheduled_index;
    use heartwood_primitives::mldsa::MlDsaSeed;
    use zeroize::Zeroizing;

    /// The specification's worked order of round 1 on 53 seats: indices into the rank order, in
    /// forging order (`docs/spec/blocks.md`, The forging order).
    const ROUND_1_OF_53: [usize; 53] = [
        8, 15, 41, 21, 36, 47, 40, 50, 38, 10, 35, 16, 20, 31, 4, 48, 1, 18, 34, 0, 25, 46, 42, 9,
        3, 22, 17, 13, 39, 28, 45, 33, 30, 6, 44, 7, 26, 51, 24, 43, 19, 37, 12, 29, 32, 49, 14, 2,
        23, 5, 11, 52, 27,
    ];

    fn round(number: u64) -> RoundInfo {
        RoundInfo {
            round: number,
            round_height: 1,
            next_round: number,
            max_validators: 53,
        }
    }

    #[test]
    fn the_client_is_told_later_beyond_or_failed_for_each_way_a_round_is_not_given() {
        let error = |error: NodeRoundError| client_error(&error);
        assert_eq!(error(NodeRoundError::Busy), RoundAfterError::Later);
        assert_eq!(error(NodeRoundError::Moved), RoundAfterError::Later);
        assert_eq!(error(NodeRoundError::Beyond(7)), RoundAfterError::Beyond);
        assert_eq!(
            error(NodeRoundError::BelowFinalized { floor: 9 }),
            RoundAfterError::ConflictsWithFinality
        );
        assert_eq!(error(NodeRoundError::Stopped), RoundAfterError::Failed);
        let why = NodeRoundError::Unplannable("a round".into());
        assert_eq!(error(why), RoundAfterError::Failed);
    }

    #[tokio::test]
    async fn a_view_without_the_node_thread_gives_no_round() {
        let node = node("no-thread");
        let tip = node.view.last_block();
        let after = BlockRef::of_header(&tip.header, tip.id);
        let found = node.view.round_after(after, 2, [0; 7]).await;
        assert_eq!(found, Err(RoundAfterError::Failed));
    }

    #[test]
    fn a_snapshot_whose_tip_is_not_the_states_is_not_built() {
        let genesis = genesis(5);
        assert!(Published::new(Arc::clone(&genesis.committed), Vec::new()).is_none());
        let other = plain_block(1, address(0));
        assert!(Published::new(Arc::clone(&genesis.committed), vec![other]).is_none());
        let high = plain_block(2, address(0));
        assert!(
            Published::new(
                Arc::clone(&genesis.committed),
                vec![Arc::clone(&genesis.block), high]
            )
            .is_none()
        );
        assert!(Published::new(genesis.committed, vec![genesis.block]).is_some());
    }

    #[test]
    fn the_rounds_validators_are_the_forging_order_the_specification_gives() {
        let node = node("forging-order");
        let state = &node.genesis.state;
        let seated = state.round().seated().to_vec();
        let asked = node.view.round_validators(round(1)).unwrap();
        assert_eq!(asked.len(), 53);
        // Not the rank order the state also keeps.
        assert_ne!(asked, seated);
        // The specification's worked list: entry i of the order is the validator at rank
        // ROUND_1_OF_53[i], and the producer of slot s is the entry at `scheduled_index(s, 53)`.
        for slot in 0..130_u64 {
            let index = scheduled_index(slot, asked.len()).unwrap();
            let rank = ROUND_1_OF_53[index];
            assert_eq!(asked.get(index), seated.get(rank), "slot {slot}");
            // The state's own check names the same producer.
            assert_eq!(
                state.round().scheduled(slot),
                asked.get(index),
                "slot {slot}"
            );
        }
        assert_eq!(asked.first(), seated.get(8));
        assert_eq!(asked.get(52), seated.get(27));
    }

    #[test]
    fn a_round_that_is_neither_current_nor_stored_is_an_error_not_an_empty_list() {
        let node = node("no-round");
        let error = node.view.round_validators(round(7)).unwrap_err();
        assert!(error.0.contains("round 7"), "{error}");
        assert!(node.view.round_validators(round(u64::MAX)).is_err());
    }

    #[test]
    fn a_stored_round_is_read_from_the_store_in_the_order_it_was_stored() {
        let node = node("stored-round");
        let order: Vec<[u8; 32]> = (1..=5u8).rev().map(|n| *address(n).as_bytes()).collect();
        let mut writer = Database::open(&node.settings).unwrap();
        let mut chunk = writer.begin().unwrap();
        chunk
            .put_round(&RoundRow {
                round: 2,
                validators: order.clone(),
            })
            .unwrap();
        chunk.commit().unwrap();
        let asked = node.view.round_validators(round(2)).unwrap();
        let expected: Vec<Address> = order.into_iter().map(Address::from_bytes).collect();
        assert_eq!(asked, expected);
    }

    #[test]
    fn a_block_is_found_in_memory_then_in_the_store() {
        let node = node("by-height");
        let tip = &node.genesis.block;
        let found = node.view.blocks_by_height(&[1, 2]).unwrap();
        assert_eq!(found, vec![BlockRef::of_header(&tip.header, tip.id)]);
        // A view without the block in memory reads it from the store.
        let bare =
            Published::new(Arc::clone(&node.genesis.committed), vec![Arc::clone(tip)]).unwrap();
        let (_sender, snapshots) = channel(bare);
        let view = NodeView {
            snapshots,
            milestones: Arc::clone(&node.view.milestones),
            network: Arc::clone(&node.view.network),
            store: Arc::clone(&node.view.store),
            node: None,
        };
        assert_eq!(
            node.view.store.block_id_at(1).unwrap(),
            Some(*tip.id.as_bytes())
        );
        assert_eq!(view.blocks_by_height(&[1]).unwrap().len(), 1);
    }

    #[test]
    fn the_stored_genesis_block_is_served_as_the_bytes_it_was_made_of() {
        let node = node("served");
        let stored = node.view.store.blocks(1, 1).unwrap();
        assert_eq!(stored.len(), 1);
        let bytes = block_bytes(stored.first().unwrap()).unwrap();
        assert_eq!(bytes, node.genesis.block.bytes);
        let ids = [node.genesis.block.id, BlockId::from_bytes([9; 32])];
        let found = node.view.store.blocks_by_ids(&ids).unwrap();
        assert_eq!(found.len(), 1);
        assert_eq!(found.first().map(|b| b.height), Some(1));
    }

    #[test]
    fn a_history_page_is_bound_to_one_store_snapshot_and_tip() {
        use crate::app::testing::Scratch;
        use heartwood_crypto::blocks::{BlockWitness, header_id, merkle};
        use heartwood_database::{Reader, Settings};
        use heartwood_primitives::{
            AnySecretKey, SigningContext, SigningScope, SigningTag, signing::sign,
        };
        let g = genesis(1);
        let scope = SigningScope {
            chain: ChainIdentity {
                chain_id: g.network.chain_id,
                genesis_hash: *g.block.id.as_bytes(),
                hrp: g.network.hrp,
            },
            context: SigningContext::Chain,
        };
        let key = AnySecretKey::MlDsa65(MlDsaSeed::generate().unwrap());
        let dir = Scratch::new("history-page");
        let settings = Settings::in_data_dir(dir.path());
        let mut database = Database::open_sealing(&settings, 2).unwrap();
        let mut chunk = database.begin().unwrap();
        chunk.put_block(&g.stored).unwrap();
        let mut previous = *g.block.id.as_bytes();
        for height in 2..=4 {
            let mut h = plain_block(height, address(1)).header;
            h.previous_block = previous;
            h.payload_root = merkle::payload_root(&[]);
            h.witness_root = merkle::root::<[u8; 32]>(&[]);
            let id = header_id(&h).unwrap();
            let message = scope.message(SigningTag::Block, id.as_bytes());
            let witness = BlockWitness::Signature(sign(&key, &message).unwrap());
            chunk
                .put_block(&heartwood_blockchain::stored_block(&h, id, &witness, &[]).unwrap())
                .unwrap();
            previous = *id.as_bytes();
        }
        chunk.commit().unwrap();
        let mut reader = Reader::open_sealing(&settings, 2).unwrap();
        let snapshot = reader.snapshot().unwrap();
        let tip = (4, previous);
        assert!(history_page(&snapshot, 2, 2, (4, [7; 32]), 2).is_err());
        assert!(history_page(&snapshot, 2, 2, tip, 5).is_err());
        assert!(history_page(&snapshot, 5, 2, tip, 2).is_err());
        let page = history_page(&snapshot, 2, 2, tip, 2).unwrap();
        assert_eq!(page.blocks.len(), 2);
        assert_eq!(page.cursor, (0, g.ceremony_id));
        assert_eq!(page.tip, tip);
        let wire = page.encode(&scope.chain).unwrap();
        assert_eq!(Page::decode(&wire, &scope.chain, 2, 2), Some(page));
    }

    #[test]
    fn the_chain_view_s_finalized_height_is_the_genesis_block_where_finality_is_not_enforced() {
        use heartwood_blockchain::committed::TipFinality;
        assert_eq!(node("finalized-view").view.finalized_height(), 1);
        let base = by_slot_view(40, 9, 3);
        let mut committed = (*base.published().committed).clone();
        committed.finality = Some(TipFinality {
            finalized_height: 30,
            expected_max_height_prevoted: 35,
            anchor: 1,
        });
        let committed = Arc::new(committed);
        let view = |entry: serde_json::Value| {
            let file = serde_json::json!({ "milestones": [entry] }).to_string();
            let published =
                Published::new(Arc::clone(&committed), base.published().last_blocks.clone());
            NodeView {
                snapshots: channel(published.unwrap()).1,
                milestones: Arc::new(
                    Milestones::load(&file, heartwood_primitives::Hrp::Tice).unwrap(),
                ),
                network: Arc::clone(&base.network),
                store: Arc::clone(&base.store),
                node: None,
            }
        };
        let lifted = serde_json::json!({
            "height": 1, "finality.roundsBySlot": true, "finality.fieldsFrom": true,
        });
        // A tally that is kept but not enforced protects nothing but the genesis block.
        assert_eq!(view(lifted.clone()).finalized_height(), 1);
        let mut enforced = lifted;
        enforced["finality.rulesFrom"] = serde_json::Value::Bool(true);
        assert_eq!(view(enforced).finalized_height(), 30);
    }

    #[test]
    fn the_chain_view_names_the_chain_the_validators_and_their_keys() {
        let node = node("view");
        let view = &node.view;
        let identity = view.chain_identity().unwrap();
        assert_eq!(identity.chain_id, 27_668);
        assert_eq!(Some(identity.genesis_hash), view.network().genesis_hash);
        assert_eq!(view.last_block().height(), 1);
        assert_eq!(view.active_validators().len(), 53);
        let state = &node.genesis.state;
        let producer = *state.round().order().first().unwrap();
        let record = state.ledger().validators().get(&producer).unwrap();
        let info = view.validator_by_address(&producer).unwrap();
        assert_eq!(info.name, record.name.as_str());
        assert!(info.rank.is_some());
        assert_eq!(
            view.node_keys_of(&producer),
            vec![record.keys.node.key.clone()]
        );
        // The key the block after the tip is signed with, and the key an attestation of the
        // round is verified with, are the registered one; a round that has not started has none.
        let key = record.keys.consensus.key.clone();
        assert_eq!(view.block_key(&producer, 1), Some(key.clone()));
        assert_eq!(view.block_key(&producer, 2), Some(key.clone()));
        assert_eq!(
            view.consensus_key_for_round(&producer, 1),
            Some(key.clone())
        );
        assert_eq!(view.consensus_key_for_round(&producer, 2), Some(key));
        assert_eq!(view.consensus_key_for_round(&producer, 3), None);
        // The first block of round 2 is not the block after the tip; its round has not started.
        assert_eq!(view.block_key(&producer, 54), None);
        // A stranger is no validator and has no key.
        assert_eq!(view.block_key(&address(200), 2), None);
        assert!(view.validator_by_address(&address(200)).is_none());
    }

    #[test]
    fn a_pending_consensus_key_is_read_only_by_the_block_that_opens_its_round() {
        let seed = |byte: u8| MlDsaSeed::from_bytes(Zeroizing::new([byte; 32])).public_key();
        heartwood_primitives::mldsa::selftest::run().unwrap();
        let name = heartwood_primitives::Name::new("alpha").unwrap();
        let mut record = ValidatorRecord::registered_at(address(1), name, seed(1), seed(2), 1);
        // No pending key: the key in force holds for the round and the next one.
        assert_eq!(key_in_force(&record, 4, 4, false, 5), Some(seed(1)));
        assert_eq!(key_in_force(&record, 4, 5, true, 5), Some(seed(1)));
        assert_eq!(key_in_force(&record, 4, 5, false, 5), None);
        assert_eq!(key_in_force(&record, 4, 6, true, 5), None);
        // A key enacted at round 5: round 4 still signs with the old one, and the block that
        // opens round 5 is signed with the new one.
        record.keys.pending_consensus = Some((
            heartwood_state::validators::KeyRecord {
                key: seed(3),
                since: 120,
            },
            5,
        ));
        assert_eq!(key_in_force(&record, 4, 4, false, 5), Some(seed(1)));
        assert_eq!(key_in_force(&record, 4, 5, true, 5), Some(seed(3)));
        assert_eq!(key_in_force(&record, 4, 5, false, 5), None);
        // A key enacted at round 6 is not yet the key of round 5.
        record.keys.pending_consensus = Some((
            heartwood_state::validators::KeyRecord {
                key: seed(3),
                since: 120,
            },
            6,
        ));
        assert_eq!(key_in_force(&record, 4, 5, true, 5), Some(seed(1)));
    }

    #[test]
    fn under_rounds_by_slot_a_key_is_read_from_the_round_it_is_asked_of() {
        use heartwood_state::round_keys::{RoundKeyTable, SeatedKey};
        use heartwood_state::round_state::RoundState;
        use heartwood_state::validators::KeyRecord;
        let seed = |byte: u8| MlDsaSeed::from_bytes(Zeroizing::new([byte; 32])).public_key();
        heartwood_primitives::mldsa::selftest::run().unwrap();
        let name = heartwood_primitives::Name::new("alpha").unwrap();
        let mut record = ValidatorRecord::registered_at(address(1), name, seed(1), seed(2), 1);
        // The state is in round 5 and the tip is at height 20; the view holds the key table of
        // round 4, which lists the key the record has now.
        let mut committed = (*genesis(5).committed).clone();
        committed.tip.height = 20;
        committed.round =
            RoundState::from_parts(5, vec![address(1)], vec![address(1)], Default::default());
        let table = |round, key_id| {
            Arc::new(
                RoundKeyTable::from_seats(
                    round,
                    vec![SeatedKey {
                        validator: address(1),
                        consensus_key: key_id,
                    }],
                )
                .unwrap(),
            )
        };
        committed.key_tables = vec![(4, table(4, seed(1).key_id()))];
        // The state's round and every later round read the record's key when no update is pending;
        // an earlier round reads it only when its table names the same key id.
        for round in [5, 6, 9] {
            assert_eq!(
                key_in_force_by_slot(&committed, &record, round),
                Some(seed(1)),
                "round {round}"
            );
        }
        assert_eq!(key_in_force_by_slot(&committed, &record, 4), Some(seed(1)));
        assert_eq!(key_in_force_by_slot(&committed, &record, 3), None);
        committed.key_tables = vec![(4, table(4, seed(7).key_id()))];
        assert_eq!(key_in_force_by_slot(&committed, &record, 4), None);
        // An update carried before the tip is enacted at the next round start; one carried by the
        // tip, the last block of its round, waits one round, and takes effect at once when a whole
        // round stayed empty after it.
        record.keys.pending_consensus = Some((
            KeyRecord {
                key: seed(3),
                since: 19,
            },
            6,
        ));
        assert_eq!(key_in_force_by_slot(&committed, &record, 5), Some(seed(1)));
        assert_eq!(key_in_force_by_slot(&committed, &record, 6), Some(seed(3)));
        record.keys.pending_consensus = Some((
            KeyRecord {
                key: seed(3),
                since: 20,
            },
            6,
        ));
        assert_eq!(key_in_force_by_slot(&committed, &record, 6), Some(seed(1)));
        assert_eq!(key_in_force_by_slot(&committed, &record, 7), Some(seed(3)));
    }

    /// `wire.md`: an attestation of round `r` is verified while the node is in `r + 1` with the
    /// key the state held as active for `r`. A validator that waited for a seat in round 4 held
    /// its key in round 4 too, though round 4's key table lists the seated validators only.
    #[test]
    fn under_rounds_by_slot_a_validator_that_waited_in_the_round_before_has_its_key_there() {
        use heartwood_state::round_keys::{RoundKeyTable, SeatedKey};
        use heartwood_state::round_state::RoundState;
        let seed = |byte: u8| MlDsaSeed::from_bytes(Zeroizing::new([byte; 32])).public_key();
        heartwood_primitives::mldsa::selftest::run().unwrap();
        let name = |text: &str| heartwood_primitives::Name::new(text).unwrap();
        let seated = ValidatorRecord::registered_at(address(1), name("alpha"), seed(1), seed(2), 1);
        let waiting = ValidatorRecord::registered_at(address(2), name("beta"), seed(5), seed(6), 1);
        // The state is in round 5, where both are seated; round 4 seated only the first.
        let mut committed = (*genesis(5).committed).clone();
        committed.tip.height = 20;
        let both = vec![address(1), address(2)];
        committed.round = RoundState::from_parts(5, both.clone(), both, Default::default());
        let four = vec![SeatedKey {
            validator: address(1),
            consensus_key: seed(1).key_id(),
        }];
        committed.key_tables = vec![(4, Arc::new(RoundKeyTable::from_seats(4, four).unwrap()))];
        let registered = |round: u32, pairs: &[(u8, u8)]| {
            let seats = pairs.iter().map(|(account, key)| SeatedKey {
                validator: address(*account),
                consensus_key: seed(*key).key_id(),
            });
            (
                round,
                Arc::new(RoundKeyTable::from_seats(round, seats.collect()).unwrap()),
            )
        };
        committed.registered_keys = vec![registered(4, &[(1, 1), (2, 5)])];
        assert_eq!(key_in_force_by_slot(&committed, &seated, 4), Some(seed(1)));
        assert_eq!(key_in_force_by_slot(&committed, &waiting, 5), Some(seed(5)));
        assert_eq!(key_in_force_by_slot(&committed, &waiting, 4), Some(seed(5)));
        // A key enacted at the start of round 5 was not the key of round 4.
        committed.registered_keys = vec![registered(4, &[(1, 1), (2, 7)])];
        assert_eq!(key_in_force_by_slot(&committed, &waiting, 4), None);
        // A validator registered in round 5 held no key in round 4, and a round the view holds no
        // table for has no answer.
        committed.registered_keys = vec![registered(4, &[(1, 1)])];
        assert_eq!(key_in_force_by_slot(&committed, &waiting, 4), None);
        committed.registered_keys = vec![registered(3, &[(1, 1), (2, 5)])];
        assert_eq!(key_in_force_by_slot(&committed, &waiting, 3), None);
        // A seated validator still answers from the table alone.
        assert_eq!(key_in_force_by_slot(&committed, &seated, 4), Some(seed(1)));
    }

    #[test]
    fn the_round_before_the_states_has_the_records_key_unless_an_update_was_enacted_at_its_start() {
        let seed = |byte: u8| MlDsaSeed::from_bytes(Zeroizing::new([byte; 32])).public_key();
        heartwood_primitives::mldsa::selftest::run().unwrap();
        let name = heartwood_primitives::Name::new("alpha").unwrap();
        // A key registered with the validator at the genesis block is never enacted.
        let mut record = ValidatorRecord::registered_at(address(1), name, seed(1), seed(2), 1);
        assert_eq!(key_in_force(&record, 5, 4, false, 5), Some(seed(1)));
        assert_eq!(key_in_force(&record, 2, 1, false, 1), Some(seed(1)));
        // Two rounds back is not answered.
        assert_eq!(key_in_force(&record, 5, 3, false, 5), None);
        // A key an update carried at height 12 (5 seats, round 3) is enacted at round 4: round 3
        // was held by the key before it, which the record no longer has.
        record.keys.consensus = heartwood_state::validators::KeyRecord {
            key: seed(3),
            since: 12,
        };
        assert_eq!(key_in_force(&record, 4, 3, false, 5), None);
        assert_eq!(key_in_force(&record, 5, 4, false, 5), Some(seed(3)));
        assert_eq!(key_in_force(&record, 4, 4, false, 5), Some(seed(3)));
    }

    /// The view of a node whose tip is the last block of round 2 (height 106 on 53 seats) and
    /// whose state is already in round 3, over the development genesis's validators, with `edit`
    /// applied to the validator set first.
    fn view_at_the_end_of_round_two(
        node: &Node,
        edit: impl FnOnce(&mut heartwood_state::validators::ValidatorSet),
    ) -> NodeView {
        use heartwood_state::machine::Tip;
        use heartwood_state::round_state::RoundState;
        let mut committed = (*node.genesis.committed).clone();
        let producer = *committed.round.order().first().unwrap();
        let block = plain_block(106, producer);
        committed.tip = Tip {
            height: 106,
            id: block.id,
            timestamp: 106 * 8,
        };
        committed.round = RoundState::from_parts(
            3,
            committed.round.seated().to_vec(),
            committed.round.order().to_vec(),
            std::collections::BTreeMap::new(),
        );
        let mut validators = (*committed.validators).clone();
        edit(&mut validators);
        committed.validators = Arc::new(validators);
        let published = Published::new(Arc::new(committed), vec![block]).unwrap();
        let (_sender, snapshots) = channel(published);
        NodeView {
            snapshots,
            milestones: Arc::clone(&node.view.milestones),
            network: Arc::clone(&node.view.network),
            store: Arc::clone(&node.view.store),
            node: None,
        }
    }

    /// The first seated validator, and the seed of its consensus key in the development fixture.
    fn first_validator(node: &Node) -> (Address, [u8; 32]) {
        let address = *node.genesis.committed.round.seated().first().unwrap();
        let key = node.genesis.committed.validators.get(&address).unwrap();
        let key = key.keys.consensus.key.clone();
        let seed = node
            .genesis
            .seeds
            .validators
            .iter()
            .map(|v| v.consensus)
            .find(|bytes| MlDsaSeed::from_bytes(Zeroizing::new(*bytes)).public_key() == key)
            .unwrap();
        (address, seed)
    }

    /// The attestation object of `validator` for `round`, signed by the key of `seed`.
    fn attestation(view: &NodeView, validator: Address, round: u32, seed: [u8; 32]) -> Vec<u8> {
        use heartwood_p2p_wire::attestation::{Attestation, AttestationBody, encode};
        use heartwood_primitives::AnySecretKey;
        let body = AttestationBody {
            validator: *validator.as_bytes(),
            round,
            version: "4.3.1".to_owned(),
        };
        let message = body
            .signing_message(&view.chain_identity().unwrap())
            .unwrap();
        let secret = AnySecretKey::MlDsa65(MlDsaSeed::from_bytes(Zeroizing::new(seed)));
        let signature = heartwood_primitives::signing::sign(&secret, &message).unwrap();
        encode(&Attestation {
            body,
            signature: signature.as_bytes().to_vec(),
        })
        .unwrap()
    }

    #[test]
    fn an_attestation_of_the_round_before_the_tips_counts_when_the_tip_ends_a_round() {
        use heartwood_p2p::attestation::{AttestationStore, Ignored, accept_posted, node_round};
        heartwood_primitives::mldsa::selftest::run().unwrap();
        let node = node("boundary-before");
        let view = view_at_the_end_of_round_two(&node, |_| {});
        let (validator, seed) = first_validator(&node);
        // The store's round is the tip's (2) while the state is in round 3.
        assert_eq!(node_round(&view), 2);
        assert_eq!(view.published().committed.round.number(), 3);
        // The validator's key was registered with it at the genesis block and never replaced, so
        // it was in force in round 1: its attestation of round 1 is valid while the tip is in
        // round 2 (`docs/spec/wire.md`, the window ends with round + 1).
        let object = attestation(&view, validator, 1, seed);
        let store = AttestationStore::new();
        let online = Arc::new(Mutex::new(ValidatorVersions::new()));
        let found = accept_posted(&view, &store, &OnlineRecord(Arc::clone(&online)), &object)
            .expect("the attestation of the previous round counts");
        assert_eq!((found.validator, found.round), (validator, 1));
        assert!(store.counts(&view, &validator));
        assert_eq!(
            online.lock().unwrap().version(validator.as_bytes()),
            Some("4.3.1")
        );
        // The round of the tip counts as before, and a round past the window does not.
        let current = attestation(&view, validator, 2, seed);
        assert!(AttestationStore::new().offer(&view, &current).is_ok());
        let later = attestation(&view, validator, 3, seed);
        assert_eq!(
            AttestationStore::new().offer(&view, &later),
            Err(Ignored::OutsideWindow)
        );
    }

    #[test]
    fn a_key_enacted_after_the_round_attested_has_no_answer_for_it_at_a_round_boundary() {
        use heartwood_p2p::attestation::{AttestationStore, Ignored};
        use heartwood_state::validators::KeyRecord;
        heartwood_primitives::mldsa::selftest::run().unwrap();
        let node = node("boundary-enacted");
        let (validator, old) = first_validator(&node);
        let new = [0x77; 32];
        let new_key = MlDsaSeed::from_bytes(Zeroizing::new(new)).public_key();
        // A key carried at height 10 (round 1) is enacted at round 2: the state holds it for
        // round 2 and 3, and not the key before it, which signed round 1.
        let replaced_in_round_one = |set: &mut heartwood_state::validators::ValidatorSet| {
            let mut record = set.get(&validator).unwrap().clone();
            record.keys.consensus = KeyRecord {
                key: new_key.clone(),
                since: 10,
            };
            set.put(record);
        };
        let view = view_at_the_end_of_round_two(&node, replaced_in_round_one);
        // Round 1 had the old key, which is not held, and the new key is not valid before round 2.
        for seed in [old, new] {
            let object = attestation(&view, validator, 1, seed);
            assert_eq!(
                AttestationStore::new().offer(&view, &object),
                Err(Ignored::NoKey)
            );
        }
        // Round 2, the tip's, is the new key's.
        let object = attestation(&view, validator, 2, new);
        assert!(AttestationStore::new().offer(&view, &object).is_ok());
    }

    #[test]
    fn a_key_replaced_at_the_start_of_the_next_round_has_no_answer_in_the_one_block_window() {
        use heartwood_p2p::attestation::{AttestationStore, Ignored};
        use heartwood_state::validators::KeyRecord;
        heartwood_primitives::mldsa::selftest::run().unwrap();
        let node = node("boundary-rotating");
        let (validator, old) = first_validator(&node);
        let new = [0x77; 32];
        let new_key = MlDsaSeed::from_bytes(Zeroizing::new(new)).public_key();
        // A key carried at height 100 (round 2) is enacted at round 3, which the state has
        // already started: the state holds the new key, and not the old one that signed round 2.
        let view = view_at_the_end_of_round_two(&node, |set| {
            let mut record = set.get(&validator).unwrap().clone();
            record.keys.consensus = KeyRecord {
                key: new_key.clone(),
                since: 100,
            };
            set.put(record);
        });
        // The old key is not held and the new key does not sign round 2: neither counts.
        for seed in [old, new] {
            for round in [1, 2] {
                let object = attestation(&view, validator, round, seed);
                assert_eq!(
                    AttestationStore::new().offer(&view, &object),
                    Err(Ignored::NoKey),
                    "round {round}"
                );
            }
        }
    }

    fn row(height: u32, id: u8, previous: u8) -> StoredBlock {
        StoredBlock {
            block: BlockRow {
                height,
                id: [id; 32],
                version: 1,
                timestamp: height * 8,
                previous_block: [previous; 32],
                number_of_transactions: 0,
                total_fee: 0,
                reward: 0,
                payload_length: 0,
                payload_root: [0; 32],
                witness_root: [0; 32],
                economics_hash: [0; 32],
                producer: [0; 32],
                max_height_previously_forged: 0,
                max_height_prevoted: 0,
                validator_set_hash: [0; 32],
                witness: Vec::new(),
            },
            transactions: Vec::new(),
        }
    }

    #[test]
    fn rows_are_a_segment_when_each_names_the_one_before_it() {
        assert!(is_segment(&[]));
        assert!(is_segment(&[row(5, 5, 4)]));
        assert!(is_segment(&[row(5, 5, 4), row(6, 6, 5), row(7, 7, 6)]));
        // A read that mixed two chains (a rollback in between) is not a segment.
        assert!(!is_segment(&[row(5, 5, 4), row(6, 9, 8)]));
        assert!(!is_segment(&[row(5, 5, 4), row(7, 7, 5)]));
    }

    #[test]
    fn the_online_record_ignores_an_older_round_than_the_one_it_holds() {
        let record = Arc::new(Mutex::new(ValidatorVersions::new()));
        let sink = OnlineRecord(Arc::clone(&record));
        sink.set_version(address(1), 9, "4.3.1".into());
        sink.set_version(address(1), 8, "4.3.0".into());
        sink.set_version(address(2), 3, "4.2.0".into());
        let held = record.lock().unwrap();
        assert_eq!(held.version(address(1).as_bytes()), Some("4.3.1"));
        assert_eq!(held.version(address(2).as_bytes()), Some("4.2.0"));
    }

    fn header_at(height: u32, slot: u32) -> BlockHeader {
        BlockHeader {
            height,
            timestamp: slot * 8,
            ..plain_block(height, address(0)).header
        }
    }

    #[test]
    fn the_milestone_at_the_tip_and_the_cap_of_a_block_follow_the_round_the_entry_took_effect_in() {
        // Round 3 opened at height 8 and holds heights 8 to 10: not under the entry at height 9,
        // although by height the tip's height 10 is.
        let view = by_slot_view(10, 3, 3);
        assert_eq!(view.milestones.at(10).max_transactions, Some(3));
        assert_eq!(view.milestone_at_tip().max_transactions, Some(150));
        // The block after the tip in slot 11 is still in round 3; in slot 12 it opens round 4 at
        // height 11 and takes the entry; a block that is not the next one has no exact answer and
        // is bounded by the largest of the entries up to its height.
        assert_eq!(view.block_params(&header_at(11, 11)).max_transactions, 150);
        assert_eq!(view.block_params(&header_at(11, 12)).max_transactions, 3);
        assert_eq!(view.block_params(&header_at(15, 12)).max_transactions, 150);
        // Round 4 opened at height 11 under the entry.
        let view = by_slot_view(12, 4, 2);
        assert_eq!(view.milestone_at_tip().max_transactions, Some(3));
        assert_eq!(view.block_params(&header_at(13, 13)).max_transactions, 3);
    }

    #[test]
    fn a_transaction_is_read_under_the_values_the_next_block_can_be_under() {
        use heartwood_crypto::transactions::MemberKey;
        use heartwood_crypto::transactions::builders::Builder;
        use heartwood_primitives::{Amount, AnySecretKey, Hrp, SigningContext, SigningScope};
        let seed = [7_u8; 32];
        let secret = AnySecretKey::MlDsa65(MlDsaSeed::from_bytes(Zeroizing::new(seed)));
        let sender = heartwood_crypto::genesis::devnet::address_of_seed(&seed);
        let scope = SigningScope {
            chain: ChainIdentity {
                chain_id: 27_668,
                genesis_hash: [3; 32],
                hrp: Hrp::Tice,
            },
            context: SigningContext::Chain,
        };
        let rules = heartwood_crypto::transactions::TxRules::default();
        let builder = Builder::new(sender, 1, Amount::new(1), &scope, &rules);
        let unsigned = builder
            .transfer(&[(address(2), Amount::new(1_000))])
            .unwrap();
        let key = MemberKey {
            member: 0,
            secret: &secret,
        };
        let bytes = builder.sign(&unsigned, &[key]).unwrap().bytes().to_vec();
        assert!(
            bytes.len() > 100,
            "a signed transfer is longer than the new cap"
        );
        // The tip is in round 3 (opened at height 8): the next block is in round 3 or opens
        // round 4, so a transaction that fits the cap of round 3 is read. By height the next
        // height 11 is under the entry, whose cap of 100 bytes the transaction exceeds.
        let view = by_slot_view(10, 3, 3);
        assert!(view.transaction_id(&bytes).is_some());
        // Once the tip is in round 4, which took the entry, no next block can carry it.
        let view = by_slot_view(12, 4, 2);
        assert!(view.transaction_id(&bytes).is_none());
    }

    #[test]
    fn a_transaction_is_read_under_the_rules_of_the_next_blocks_milestone() {
        let genesis = genesis(5);
        let params = genesis.milestones.at(2);
        let rules = tx_rules(params);
        let bytes = params.max_transaction_bytes.unwrap();
        assert_eq!(rules.max_transaction_bytes, usize::try_from(bytes).unwrap());
        assert_eq!(Some(rules.max_witness_entries), params.multisig_max_keys);
    }
}
