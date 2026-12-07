//! Shared by the client's tests: chains of ID blocks built with the production encoders and
//! signed with real consensus keys, a chain view over them, and a peer that serves another chain
//! through the verifier's link. Every signature is a real signature; no byte of one is changed.
#![allow(dead_code)]

pub mod served_node;

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use futures_util::future::BoxFuture;
use heartwood_crypto::blocks::{
    BlockHeader, BlockId, BlockWitness, BodySummary, encode_block, header_id,
};
use heartwood_crypto::{Milestones, Network, Params};
use heartwood_kernel::RoundInfo;
use heartwood_p2p::chain::{ChainBlock, TransactionId};
use heartwood_p2p::download::DownloadedBlock;
use heartwood_p2p::errors::LookupError;
use heartwood_p2p::peer::{Peer, PeerState, SharedPeer};
use heartwood_p2p::seams::VerifierLink;
use heartwood_p2p::view::{
    BlockLookup, BlockPing, BlockRef, ChainView, RoundAfter, RoundAfterError, SubnetKey,
    ValidatorInfo,
};
use heartwood_p2p_wire::limits::BlockParams;
use heartwood_p2p_wire::replies::CommonBlock;
use heartwood_primitives::mldsa::{AnyPublicKey, MlDsaSeed};
use heartwood_primitives::signing::sign;
use heartwood_primitives::{
    Address, AnySecretKey, ChainIdentity, SigningContext, SigningScope, SigningTag, hex,
};
use serde_json::json;
use tokio::time::sleep;
use zeroize::Zeroizing;

/// The seats of a round in these tests: rounds of five heights.
pub const SEATS: u32 = 5;
/// Where a peer under test lives.
pub const PEER_IP: [u8; 4] = [10, 0, 0, 9];

/// A devnet network and milestones with five seats and 8-second blocks.
pub fn devnet() -> (Milestones, Network) {
    let network = Network::load(
        &json!({
            "name": "devnet", "chainId": 27_668, "hrp": "tice",
            "genesisHash": "ab".repeat(32), "epoch": "2026-01-01T00:00:00Z",
        })
        .to_string(),
    )
    .unwrap();
    let milestones = json!({"milestones": [{
        "height": 1, "activeValidators": SEATS, "blockTime": 8,
        "p2p.minimumVersions": [">=4.3.0"],
    }]});
    (
        Milestones::load(&milestones.to_string(), network.hrp).unwrap(),
        network,
    )
}

/// The milestones of [`devnet`] with one more at `height` that sets `block.maxTransactions`.
pub fn milestones_with_max_transactions(height: u32, most: u32) -> Milestones {
    let (_, network) = devnet();
    let milestones = json!({"milestones": [
        {"height": 1, "activeValidators": SEATS, "blockTime": 8,
         "p2p.minimumVersions": [">=4.3.0"], "block.maxTransactions": 150},
        {"height": height, "block.maxTransactions": most},
    ]});
    Milestones::load(&milestones.to_string(), network.hrp).unwrap()
}

/// The seed bytes of the consensus key number `index` (`generation` tells a replacement apart).
pub fn seed(index: u8, generation: u8) -> [u8; 32] {
    let mut bytes = [index.wrapping_mul(7) ^ 0x5a; 32];
    bytes[30] = generation;
    bytes[31] = index;
    bytes
}

/// The key of the seed `bytes`.
pub fn public_key(bytes: [u8; 32]) -> AnyPublicKey {
    MlDsaSeed::from_bytes(Zeroizing::new(bytes)).public_key()
}

/// The address of validator `index`.
pub fn address(index: u8) -> Address {
    Address::from_bytes([index.wrapping_add(1); 32])
}

/// Block `height` of a chain: `previous` is the id of its parent, `producer` the validator who
/// signs it with `signer`, and `tweak` seconds are added to its timestamp so that two chains
/// differ.
pub fn signed_block(
    identity: &ChainIdentity,
    height: u32,
    previous: [u8; 32],
    producer: u8,
    signer: [u8; 32],
    tweak: u32,
) -> ChainBlock {
    block_with_body(identity, height, previous, producer, signer, tweak, &[])
}

/// [`signed_block`] with a body of `transactions` (opaque filler bytes).
pub fn block_with_body(
    identity: &ChainIdentity,
    height: u32,
    previous: [u8; 32],
    producer: u8,
    signer: [u8; 32],
    tweak: u32,
    transactions: &[Vec<u8>],
) -> ChainBlock {
    let payload: usize = transactions.iter().map(Vec::len).sum();
    let mut header = BlockHeader::genesis(
        [1; 32],
        &BodySummary {
            count: u32::try_from(transactions.len()).unwrap(),
            payload_length: u32::try_from(payload).unwrap(),
            payload_root: [0; 32],
            witness_root: [0; 32],
        },
    );
    header.height = height;
    header.timestamp = height * 8 + tweak;
    header.previous_block = previous;
    header.producer = *address(producer).as_bytes();
    let id = header_id(&header).unwrap();
    let scope = SigningScope {
        chain: *identity,
        context: SigningContext::Chain,
    };
    let message = scope.message(SigningTag::Block, id.as_bytes());
    let signature = sign(
        &AnySecretKey::MlDsa65(MlDsaSeed::from_bytes(Zeroizing::new(signer))),
        &message,
    )
    .unwrap();
    let witness = BlockWitness::signed(signature.as_bytes()).unwrap();
    let bytes = encode_block(&header, &witness, transactions).unwrap();
    ChainBlock::decode(&bytes).unwrap()
}

/// The genesis block of a chain.
pub fn genesis_block() -> ChainBlock {
    genesis_of([1; 32])
}

/// The genesis block of the chain with this ceremony id.
pub fn genesis_of(ceremony: [u8; 32]) -> ChainBlock {
    let header = BlockHeader::genesis(
        ceremony,
        &BodySummary {
            count: 0,
            payload_length: 0,
            payload_root: [0; 32],
            witness_root: [0; 32],
        },
    );
    let none: [&[u8]; 0] = [];
    let bytes = encode_block(&header, &BlockWitness::Genesis, &none).unwrap();
    ChainBlock::decode(&bytes).unwrap()
}

/// The validator who produces `height` when no slot is missed: heights go round the seats.
pub fn producer_of(height: u32) -> u8 {
    u8::try_from(height % SEATS).unwrap()
}

/// The chain's identity in these tests.
pub fn identity() -> ChainIdentity {
    let (_, network) = devnet();
    ChainIdentity {
        chain_id: network.chain_id,
        genesis_hash: network.genesis_hash.unwrap(),
        hrp: network.hrp,
    }
}

/// Blocks 1 to `tip` of a chain, each produced by `producer_of` its height with that validator's
/// first consensus key; `tweak` makes a chain that differs from the chain of tweak 0.
pub fn chain(tip: u32, tweak: u32) -> Vec<Arc<ChainBlock>> {
    extend(vec![Arc::new(genesis_block())], tip, tweak, |_| None)
}

/// `blocks` grown to `tip`; `signer` may give another seed than the producer's own for a height.
pub fn extend(
    mut blocks: Vec<Arc<ChainBlock>>,
    tip: u32,
    tweak: u32,
    signer: impl Fn(u32) -> Option<[u8; 32]>,
) -> Vec<Arc<ChainBlock>> {
    let identity = identity();
    while u32::try_from(blocks.len()).unwrap() < tip {
        let height = u32::try_from(blocks.len()).unwrap() + 1;
        let previous = *blocks.last().unwrap().id.as_bytes();
        let producer = producer_of(height);
        let key = signer(height).unwrap_or_else(|| seed(producer, 0));
        blocks.push(Arc::new(signed_block(
            &identity, height, previous, producer, key, tweak,
        )));
    }
    blocks
}

/// The first `up_to` blocks of `blocks`, grown to `tip` as another chain (`tweak` differs).
pub fn fork(
    blocks: &[Arc<ChainBlock>],
    up_to: u32,
    tip: u32,
    tweak: u32,
    signer: impl Fn(u32) -> Option<[u8; 32]>,
) -> Vec<Arc<ChainBlock>> {
    let kept = blocks[..usize::try_from(up_to).unwrap()].to_vec();
    extend(kept, tip, tweak, signer)
}

/// The state a peer whose last block is `block` reports.
pub fn state_of(block: &ChainBlock) -> PeerState {
    PeerState {
        header: block.header,
        id: block.id,
    }
}

/// A peer at [`PEER_IP`].
pub fn peer() -> SharedPeer {
    SharedPeer::new(Peer::new(IpAddr::from(PEER_IP), 4001))
}

/// A peer in the /24 subnet `10.0.<subnet>.0`.
pub fn peer_in_subnet(subnet: u8) -> SharedPeer {
    SharedPeer::new(Peer::new(IpAddr::from([10, 0, subnet, 9]), 4001))
}

/// The node under test: a chain of blocks, the seated validators and their consensus keys by
/// the first round each is active in.
pub struct TestChain {
    blocks: Vec<Arc<ChainBlock>>,
    milestones: Milestones,
    network: Network,
    keys: BTreeMap<Address, Vec<(u64, AnyPublicKey)>>,
    seated: Vec<Address>,
    /// Validators whose key the state no longer holds.
    forgotten: Mutex<Vec<Address>>,
    /// Whether the node is idle (the machine is busy with nothing).
    idle: AtomicBool,
    /// The milestone values in force at the tip when they are not those of the tip's height.
    tip_params: Option<Params>,
    /// The block parameters of every posted block when they are not those of its height.
    block_params: Option<BlockParams>,
    /// What the node answers for the round a block after the common block opens: the validators
    /// seated, by index, in forging order; or why it cannot.
    after: Option<Result<Vec<u8>, RoundAfterError>>,
    /// The validators whose key for that round is not their first one: (index, generation).
    rotated: Vec<(u8, u8)>,
    /// The node never answers the question about the round.
    hanging: bool,
    /// The rounds the verifier asked for, with the block they follow.
    asked: Mutex<Vec<(u32, BlockId, u32)>>,
    /// The subnet that asked each of them.
    askers: Mutex<Vec<SubnetKey>>,
    /// The finalized height the node answers (1, the genesis block, unless told).
    finalized: AtomicU32,
}

impl TestChain {
    /// A node whose chain is `blocks`, with validators 0 to 4 seated and keyed from round 1.
    pub fn new(blocks: Vec<Arc<ChainBlock>>) -> TestChain {
        let (milestones, network) = devnet();
        let seated: Vec<Address> = (0..u8::try_from(SEATS).unwrap()).map(address).collect();
        let keys = (0..u8::try_from(SEATS).unwrap())
            .map(|index| (address(index), vec![(1, public_key(seed(index, 0)))]))
            .collect();
        TestChain {
            blocks,
            milestones,
            network,
            keys,
            seated,
            forgotten: Mutex::new(Vec::new()),
            idle: AtomicBool::new(false),
            tip_params: None,
            block_params: None,
            after: None,
            rotated: Vec::new(),
            hanging: false,
            asked: Mutex::new(Vec::new()),
            askers: Mutex::new(Vec::new()),
            finalized: AtomicU32::new(1),
        }
    }

    /// The node enforces finality and has finalized the block at `height`.
    pub fn with_finalized(mut self, height: u32) -> TestChain {
        self.finalized = AtomicU32::new(height);
        self
    }

    /// The node has finalized the block at `height` from now on (a later finality).
    pub fn set_finalized(&self, height: u32) {
        self.finalized.store(height, Ordering::SeqCst);
    }

    /// The node answers that the values in force at its tip are `params`, as a node on a chain by
    /// slot does when an entry takes effect later than its position by height.
    pub fn with_tip_params(mut self, params: Params) -> TestChain {
        self.tip_params = Some(params);
        self
    }

    /// The node answers that every posted block is judged under `params`.
    pub fn with_block_params(mut self, params: BlockParams) -> TestChain {
        self.block_params = Some(params);
        self
    }

    /// The node answers that a round after the common block seats `order` (validator indexes in
    /// forging order, each with its first consensus key).
    pub fn with_round_after(mut self, order: &[u8]) -> TestChain {
        self.after = Some(Ok(order.to_vec()));
        self
    }

    /// In that round `validator` signs with its key of `generation`, which an update enacted at
    /// the round's start put in force, and not with the key the node's own tip state holds.
    pub fn rotating(mut self, validator: u8, generation: u8) -> TestChain {
        self.rotated.push((validator, generation));
        self
    }

    /// The node takes the question about the round and never answers it.
    pub fn hanging(mut self) -> TestChain {
        self.hanging = true;
        self
    }

    /// The node cannot give the round after the common block, for `why`.
    pub fn without_round_after(mut self, why: RoundAfterError) -> TestChain {
        self.after = Some(Err(why));
        self
    }

    /// The rounds asked of the node so far: the height and id of the block they follow, and the
    /// round.
    pub fn asked(&self) -> Vec<(u32, BlockId, u32)> {
        self.asked.lock().unwrap().clone()
    }

    /// The subnet key each question about a round came with, in the order they were asked.
    pub fn askers(&self) -> Vec<SubnetKey> {
        self.askers.lock().unwrap().clone()
    }

    /// Sets whether the node is idle.
    pub fn set_idle(&self, idle: bool) {
        self.idle.store(idle, Ordering::SeqCst);
    }

    /// The node runs on these milestones.
    pub fn with_milestones(mut self, milestones: Milestones) -> TestChain {
        self.milestones = milestones;
        self
    }

    /// `validator`'s consensus key is `key` from `round` on.
    pub fn with_key(mut self, validator: u8, round: u64, key: [u8; 32]) -> TestChain {
        (self.keys.entry(address(validator)).or_default()).push((round, public_key(key)));
        self
    }

    /// The state no longer holds the key of `validator`.
    pub fn forgetting(self, validator: u8) -> TestChain {
        self.forgotten
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(address(validator));
        self
    }

    /// Only validators 0 to `count - 1` are seated.
    pub fn seating(mut self, count: u8) -> TestChain {
        self.seated.truncate(usize::from(count));
        self
    }

    fn held(&self) -> MutexGuard<'_, Vec<Address>> {
        self.forgotten
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }
}

impl ChainView for TestChain {
    fn milestone_at_tip(&self) -> &Params {
        (self.tip_params.as_ref()).unwrap_or_else(|| self.milestones.at(self.last_block().height()))
    }
    fn block_params(&self, header: &heartwood_crypto::blocks::BlockHeader) -> BlockParams {
        (self.block_params).unwrap_or_else(|| BlockParams::of(self.milestones.at(header.height)))
    }
    fn last_block(&self) -> Arc<ChainBlock> {
        Arc::clone(self.blocks.last().unwrap())
    }
    fn last_blocks(&self) -> Vec<Arc<ChainBlock>> {
        self.blocks.clone()
    }
    fn milestones(&self) -> &Milestones {
        &self.milestones
    }
    fn network(&self) -> &Network {
        &self.network
    }
    fn finalized_height(&self) -> u32 {
        self.finalized.load(Ordering::SeqCst)
    }
    fn chain_identity(&self) -> Option<ChainIdentity> {
        Some(identity())
    }
    fn validator_by_address(&self, address: &Address) -> Option<ValidatorInfo> {
        let index = self.seated.iter().position(|seat| seat == address)?;
        Some(ValidatorInfo {
            name: format!("validator_{index}"),
            rank: u32::try_from(index + 1).ok(),
        })
    }
    fn block_key(&self, producer: &Address, height: u32) -> Option<AnyPublicKey> {
        if self.held().contains(producer) {
            return None;
        }
        let round = u64::from((height - 1) / SEATS + 1);
        let keys = self.keys.get(producer)?;
        (keys.iter().filter(|(from, _)| *from <= round))
            .max_by_key(|(from, _)| *from)
            .map(|(_, key)| key.clone())
    }
    fn consensus_key_for_round(&self, validator: &Address, round: u32) -> Option<AnyPublicKey> {
        self.block_key(validator, (round - 1) * SEATS + 1)
    }
    fn node_keys_of(&self, _validator: &Address) -> Vec<AnyPublicKey> {
        Vec::new()
    }
    fn active_validators(&self) -> Vec<Address> {
        self.seated.clone()
    }
    fn transaction_id(&self, bytes: &[u8]) -> Option<TransactionId> {
        // Opaque filler: the id is the first 32 bytes, padded.
        let mut id = [0_u8; 32];
        let n = bytes.len().min(32);
        id[..n].copy_from_slice(&bytes[..n]);
        Some(TransactionId(id))
    }
    fn is_synced(&self) -> bool {
        true
    }
    fn is_idle(&self) -> bool {
        self.idle.load(Ordering::SeqCst)
    }
    fn block_ping(&self) -> Option<BlockPing> {
        None
    }
}

impl BlockLookup for TestChain {
    fn blocks_by_height(&self, heights: &[u32]) -> Result<Vec<BlockRef>, LookupError> {
        Ok(heights
            .iter()
            .filter_map(|height| {
                self.blocks
                    .get(usize::try_from(*height).ok()?.checked_sub(1)?)
            })
            .map(|block| BlockRef {
                height: block.height(),
                id: block.id,
            })
            .collect())
    }
    fn round_validators(&self, _round: RoundInfo) -> Result<Vec<Address>, LookupError> {
        Ok(self.seated.clone())
    }
    fn round_after(
        &self,
        after: BlockRef,
        round: u32,
        asker: SubnetKey,
    ) -> BoxFuture<'_, Result<Arc<RoundAfter>, RoundAfterError>> {
        self.asked
            .lock()
            .unwrap()
            .push((after.height, after.id, round));
        self.askers.lock().unwrap().push(asker);
        if self.hanging {
            return Box::pin(std::future::pending());
        }
        let answer = match &self.after {
            Some(Ok(order)) => Ok(Arc::new(RoundAfter {
                order: order.iter().map(|index| address(*index)).collect(),
                keys: (order.iter())
                    .map(|index| {
                        let generation = (self.rotated.iter())
                            .find_map(|(who, generation)| (who == index).then_some(*generation));
                        (
                            address(*index),
                            public_key(seed(*index, generation.unwrap_or(0))),
                        )
                    })
                    .collect(),
            })),
            Some(Err(why)) => Err(*why),
            None => Err(RoundAfterError::Failed),
        };
        Box::pin(async move { answer })
    }
}

/// What a served peer does with the requests of the verifier.
#[derive(Debug, Clone, Copy, Default)]
pub struct Behaviour {
    /// It knows no block above this height when asked for common blocks.
    pub known_up_to: Option<u32>,
    /// It serves at most this many blocks per reply.
    pub serve_at_most: Option<usize>,
    /// Each request takes this long to answer.
    pub delay: Duration,
    /// It names a block that was not asked for.
    pub bogus_common: bool,
    /// It answers the common-block probes and then does not answer a segment request: the
    /// transport ends the request, with no blocks, at the time it was given.
    pub stall_fetch: bool,
}

/// A peer that serves a chain through the verifier's link and records what it was asked.
pub struct ServedPeer {
    blocks: Vec<Arc<ChainBlock>>,
    behaviour: Behaviour,
    /// The heights of the blocks asked (`from`, `limit`) of each `blocks_after`.
    pub fetches: Mutex<Vec<(u32, u32)>>,
    /// How many common-block probes were asked.
    pub probes: Mutex<usize>,
    running: AtomicUsize,
    peak: AtomicUsize,
}

impl ServedPeer {
    /// A peer serving `blocks`.
    pub fn new(blocks: Vec<Arc<ChainBlock>>, behaviour: Behaviour) -> ServedPeer {
        ServedPeer {
            blocks,
            behaviour,
            fetches: Mutex::new(Vec::new()),
            probes: Mutex::new(0),
            running: AtomicUsize::new(0),
            peak: AtomicUsize::new(0),
        }
    }

    /// The most `blocks_after` requests that were being answered at the same time.
    pub fn peak_fetches(&self) -> usize {
        self.peak.load(Ordering::SeqCst)
    }

    /// The fetches made so far.
    pub fn fetched(&self) -> Vec<(u32, u32)> {
        self.fetches.lock().unwrap().clone()
    }

    /// The probes made so far.
    pub fn probed(&self) -> usize {
        *self.probes.lock().unwrap()
    }
}

impl VerifierLink for ServedPeer {
    async fn common_blocks(
        &self,
        _peer: &SharedPeer,
        ids: &[BlockId],
        _timeout: Duration,
    ) -> Option<CommonBlock> {
        *self.probes.lock().unwrap() += 1;
        if !self.behaviour.delay.is_zero() {
            sleep(self.behaviour.delay).await;
        }
        if self.behaviour.bogus_common {
            return Some(CommonBlock {
                height: 3,
                id: hex::encode(&[0xee; 32]),
            });
        }
        let limit = self.behaviour.known_up_to.unwrap_or(u32::MAX);
        self.blocks
            .iter()
            .filter(|block| block.height() <= limit && ids.contains(&block.id))
            .max_by_key(|block| block.height())
            .map(|block| CommonBlock {
                height: block.height(),
                id: hex::encode(block.id.as_bytes()),
            })
    }

    async fn blocks_after(
        &self,
        _peer: &SharedPeer,
        from: u32,
        limit: u32,
        timeout: Duration,
    ) -> Vec<DownloadedBlock> {
        self.fetches.lock().unwrap().push((from, limit));
        let now = self.running.fetch_add(1, Ordering::SeqCst) + 1;
        self.peak.fetch_max(now, Ordering::SeqCst);
        if self.behaviour.stall_fetch {
            sleep(timeout).await;
            self.running.fetch_sub(1, Ordering::SeqCst);
            return Vec::new();
        }
        if !self.behaviour.delay.is_zero() {
            sleep(self.behaviour.delay).await;
        }
        self.running.fetch_sub(1, Ordering::SeqCst);
        let ip = IpAddr::from(PEER_IP);
        let most = self.behaviour.serve_at_most.unwrap_or(usize::MAX);
        self.blocks
            .iter()
            .skip(usize::try_from(from).unwrap())
            .take(usize::try_from(limit).unwrap().min(most))
            .map(|block| DownloadedBlock::from_block((**block).clone(), ip))
            .collect()
    }
}
