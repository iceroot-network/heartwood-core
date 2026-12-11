//! What the client reads of the node, and what it tells the node: four traits that the node
//! implements over its published snapshots and its store.
//!
//! The P2P crate has no edge to the state, the pool or the database. It reads the chain through
//! [`ChainView`] (the state, the keys and the configuration), stored blocks and round validators
//! through [`BlockLookup`], writes the versions that attestations prove through [`OnlineSink`]
//! (the node-local record of online validators), and reports its peer events through
//! [`PeerEvents`]. The tests fake all four.

use std::sync::Arc;

use futures_util::future::BoxFuture;

use heartwood_crypto::blocks::{BlockHeader, BlockId};
use heartwood_crypto::{Milestones, Network, Params};
use heartwood_kernel::{Event, RoundInfo};
use heartwood_p2p_wire::limits::BlockParams;
use heartwood_primitives::mldsa::AnyPublicKey;
use heartwood_primitives::{Address, ChainIdentity};

use crate::chain::{ChainBlock, TransactionId};
use crate::errors::LookupError;

/// A block named by its height and id: all that the node's lookups of its own chain give of a
/// block.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BlockRef {
    /// The block's height.
    pub height: u32,
    /// The block's id.
    pub id: BlockId,
}

impl BlockRef {
    /// The block whose header is `header` and whose id is `id`.
    pub fn of_header(header: &BlockHeader, id: BlockId) -> BlockRef {
        BlockRef {
            height: header.height,
            id,
        }
    }
}

/// A round as the state after a given block would open it: the seated validators in the round's
/// forging order and the consensus key each signs the round's blocks with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RoundAfter {
    /// The seated validators in forging order: the entry at a slot's position is its producer.
    pub order: Vec<Address>,
    /// The consensus key of each seated validator for the round.
    pub keys: Vec<(Address, AnyPublicKey)>,
}

/// Who is asking the node about a round: the key of the asker's subnet, as the verifier groups
/// its peers. The node shares the copies of its state it makes among them.
pub type SubnetKey = [u8; 7];

/// Why [`BlockLookup::round_after`] gave no round.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RoundAfterError {
    /// The node cannot answer now (it copied its state a moment ago, its thread is asked too
    /// often, or the chain moved from the block): ask again later.
    Later,
    /// The node's undo records do not reach the block, so it could not take a fork from there
    /// back either.
    Beyond,
    /// The block lies below the node's finalized height on a network that enforces finality: a
    /// chain that forks there conflicts with local finality, and the node made no copy.
    ConflictsWithFinality,
    /// The node could not work the round out.
    Failed,
}

/// A registered validator, as the client reads it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatorInfo {
    /// The validator's name.
    pub name: String,
    /// The validator's rank, when it has one.
    pub rank: Option<u32>,
}

/// The last block ping: how often the node has been told of its last received block, and when.
/// A block whose ping came from a peer less than 500 ms ago is broadcast only after the rest of
/// the 500 ms, and not at all when the ping has moved to another height by then.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlockPing {
    /// The block's id.
    pub id: BlockId,
    /// The block's height.
    pub height: u32,
    /// When the node first heard of the block, in milliseconds since the Unix epoch.
    pub first_ms: i64,
    /// When the node last heard of the block, in milliseconds since the Unix epoch.
    pub last_ms: i64,
    /// Whether the block came from the node's own forger.
    pub from_forger: bool,
}

/// The node's chain as the client reads it: the published snapshot after the last commit.
pub trait ChainView: Send + Sync {
    /// The last block.
    fn last_block(&self) -> Arc<ChainBlock>;

    /// The last blocks the node keeps in memory, at most 100, in height order.
    fn last_blocks(&self) -> Vec<Arc<ChainBlock>>;

    /// The milestones.
    fn milestones(&self) -> &Milestones;

    /// The milestone values in force at the last block, as the reference's configuration manager
    /// holds them. By height those of the tip's height; on a chain by slot those of the entry that
    /// took effect at the first round start at or after its height, which a node that holds the
    /// round of its tip tells (the default is the answer by height).
    fn milestone_at_tip(&self) -> &Params {
        self.milestones().at(self.last_block().height())
    }

    /// The block parameters a block with `header` is judged under, for the cap on what a peer posts.
    /// By height those of the header's height; a node on a chain by slot answers for the block
    /// after its tip, and for any other height with the bound that holds for every block there.
    fn block_params(&self, header: &BlockHeader) -> BlockParams {
        BlockParams::of(self.milestones().at(header.height))
    }

    /// The network description: its name, chain id and genesis hash among others.
    fn network(&self) -> &Network;

    /// The finalized height on a network that enforces finality: a peer whose chain holds another
    /// block at or below it conflicts with local finality. The genesis block (height 1) elsewhere,
    /// and by default.
    fn finalized_height(&self) -> u32 {
        1
    }

    /// The chain and the genesis context a signature of this network is bound to, once the
    /// network's genesis hash is known.
    fn chain_identity(&self) -> Option<ChainIdentity>;

    /// The registered validator at `address`, if any.
    fn validator_by_address(&self, address: &Address) -> Option<ValidatorInfo>;

    /// The consensus key that signs the blocks of `producer` at `height`, as the node's state
    /// holds it, or `None` when it cannot tell: the producer is no validator or has no such key,
    /// the round of `height` has not started on this node's chain, or the state no longer holds
    /// the key of that earlier round.
    fn block_key(&self, producer: &Address, height: u32) -> Option<AnyPublicKey>;

    /// The consensus key of `validator` that is active for `round`, as the state holds it: the key
    /// an attestation for that round is verified with.
    fn consensus_key_for_round(&self, validator: &Address, round: u32) -> Option<AnyPublicKey>;

    /// The node keys (role 3) that `validator` has registered: the keys a peer claiming that
    /// validator may present.
    fn node_keys_of(&self, validator: &Address) -> Vec<AnyPublicKey>;

    /// The validators seated for the current round, in the round's order.
    fn active_validators(&self) -> Vec<Address>;

    /// The validators registered and not resigned for good, whether or not a round seats them. A
    /// relay that does not know which validators it hosts admits the forger links of these. A view
    /// that cannot list them answers with the seated ones, which is the earlier admission.
    fn registered_validators(&self) -> Vec<Address> {
        self.active_validators()
    }

    /// The id of the transaction whose bytes (`T = U || W`) are `bytes`, or `None` when the bytes
    /// are not a transaction the node's codec reads. The transaction codecs belong to the node
    /// (the transactions crate), not to this crate.
    fn transaction_id(&self, bytes: &[u8]) -> Option<TransactionId>;

    /// Whether the node is synced with the network.
    fn is_synced(&self) -> bool;

    /// Whether the node's state machine is idle; the communicator then pauses for a millisecond
    /// after each downloaded transaction it reads, for at most half a second per reply.
    fn is_idle(&self) -> bool;

    /// The last block ping, if a block has been received.
    fn block_ping(&self) -> Option<BlockPing>;
}

/// Stored blocks and round validators, as the node's store gives them.
pub trait BlockLookup: Send + Sync {
    /// The blocks at `heights`, in the order asked; the in-memory last blocks are read before the
    /// store.
    fn blocks_by_height(&self, heights: &[u32]) -> Result<Vec<BlockRef>, LookupError>;

    /// The validators seated in `round` in the round's FORGING order (the order that gives the
    /// producer of a slot as the entry at `slot mod seats`), not in rank order, which the state
    /// also keeps: the stored round's rows, or the current round's validators when the round is
    /// not stored yet. A round with no seated validator is an error, not an empty list (an empty
    /// list would make every block of a fork invalid).
    fn round_validators(&self, round: RoundInfo) -> Result<Vec<Address>, LookupError>;

    /// The round `round` as the state after the block `after` would open it: the seated list
    /// and keys for a block that follows `after` in a slot of that round. `after` is a block of
    /// this node's chain, which its tip may be past; the answer is a function of the state at
    /// that block, so it is the same on every chain that shares it. `asker` is the subnet of the
    /// peer whose fork is being judged: the node answers `Later` to a subnet that had the last
    /// copy while another subnet waits for one.
    fn round_after(
        &self,
        after: BlockRef,
        round: u32,
        asker: SubnetKey,
    ) -> BoxFuture<'_, Result<Arc<RoundAfter>, RoundAfterError>>;
}

/// The node-local record of online validators, which attestations update.
pub trait OnlineSink: Send + Sync {
    /// Record that `validator` attested `version` in `round`. Two tasks may record the same
    /// validator out of the store's order, so an implementation ignores a round lower than the
    /// one it holds for the validator.
    fn set_version(&self, validator: Address, round: u32, version: String);
}

/// The peer events the client reports, by the reference's event names (`peer.added`,
/// `peer.removed`).
pub trait PeerEvents: Send + Sync {
    /// Report `event`.
    fn emit(&self, event: Event);
}

/// Peer events reported to no one.
#[derive(Debug, Clone, Copy, Default)]
pub struct NoEvents;

impl PeerEvents for NoEvents {
    fn emit(&self, _event: Event) {}
}
