//! Shared by the attestation and quorum tests: a chain view whose validators have consensus keys
//! and seats, keys made from seeds, and signed attestation objects.
#![allow(dead_code)]

use std::collections::BTreeMap;
use std::sync::Arc;

use heartwood_crypto::blocks::{BlockHeader, encode_block};
use heartwood_crypto::{Milestones, Network};
use heartwood_p2p::chain::{ChainBlock, TransactionId};
use heartwood_p2p::peer::{Peer, PeerState};
use heartwood_p2p::testing::server::FakeChain;
use heartwood_p2p::view::{BlockPing, ChainView, ValidatorInfo};
use heartwood_p2p_wire::attestation::{Attestation, AttestationBody, encode};
use heartwood_primitives::mldsa::{AnyPublicKey, MlDsaSeed};
use heartwood_primitives::signing::sign;
use heartwood_primitives::{Address, AnySecretKey, ChainIdentity};
use serde_json::json;
use zeroize::Zeroizing;

/// The seats of a round in the tests' milestones.
pub const SEATS: u32 = 53;

/// A devnet network and milestones: 53 seats, 8-second blocks.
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
        "height": 1, "activeValidators": 53, "blockTime": 8,
        "p2p.minimumVersions": [">=4.3.0"],
    }]});
    (
        Milestones::load(&milestones.to_string(), network.hrp).unwrap(),
        network,
    )
}

/// The 32 bytes of the seed of key number `index` of the tests, for another `role` another key.
pub fn seed_bytes(index: u8, role: u8) -> [u8; 32] {
    let mut bytes = [index ^ (role << 6) | 1; 32];
    bytes[31] = role;
    bytes
}

/// The seed of key number `index` of the tests.
pub fn seed(index: u8, role: u8) -> MlDsaSeed {
    MlDsaSeed::from_bytes(Zeroizing::new(seed_bytes(index, role)))
}

/// The address of validator `index`.
pub fn address(index: u8) -> Address {
    Address::from_bytes([index.wrapping_add(1); 32])
}

/// The first height of `round` under 53 seats.
pub fn height_of_round(round: u32) -> u32 {
    (round - 1) * SEATS + 1
}

/// A chain view over a fake chain, with the consensus keys of validators (by the first round each
/// is active in) and the seated validators.
pub struct KeyedChain {
    inner: FakeChain,
    keys: BTreeMap<Address, Vec<(u32, AnyPublicKey)>>,
    /// The node keys (role 3) each validator registered.
    node_keys: BTreeMap<Address, Vec<AnyPublicKey>>,
    seated: Vec<Address>,
    /// The registered validators that resigned for good.
    resigned_for_good: Vec<Address>,
    /// The tip in place of the fake chain's own, when another block replaced it at its height.
    replaced: Option<Arc<ChainBlock>>,
}

impl KeyedChain {
    /// A chain whose tip is at `height`, with no validators.
    pub fn at(height: u32) -> KeyedChain {
        let (milestones, network) = devnet();
        KeyedChain {
            inner: FakeChain::at(height, milestones, network).unwrap(),
            keys: BTreeMap::new(),
            node_keys: BTreeMap::new(),
            seated: Vec::new(),
            resigned_for_good: Vec::new(),
            replaced: None,
        }
    }

    /// A chain whose rounds are counted by slot (53 seats, one slot per height), with its tip at
    /// `height`: the tip is in round `1 + height / 53`.
    pub fn by_slot_at(height: u32) -> KeyedChain {
        let (_, network) = devnet();
        let file = json!({"milestones": [{
            "height": 1, "activeValidators": 53, "blockTime": 8,
            "p2p.minimumVersions": [">=4.3.0"], "finality.roundsBySlot": true,
        }]});
        let milestones = Milestones::load(&file.to_string(), network.hrp).unwrap();
        KeyedChain {
            inner: FakeChain::at(height, milestones, network).unwrap(),
            keys: BTreeMap::new(),
            node_keys: BTreeMap::new(),
            seated: Vec::new(),
            resigned_for_good: Vec::new(),
            replaced: None,
        }
    }

    /// A chain whose tip is at `height` under milestones that set the protocol versions
    /// `versions`, each as (the height of its entry, its version), by ascending height. An entry
    /// at height 1 is the first entry's version; a chain with no entry states version 1.
    pub fn at_versions(height: u32, versions: &[(u32, u16)]) -> KeyedChain {
        let (_, network) = devnet();
        let mut entries = vec![json!({
            "height": 1, "activeValidators": 53, "blockTime": 8,
            "p2p.minimumVersions": [">=4.3.0"],
        })];
        for (from, version) in versions {
            match from {
                1 => entries[0]["protocolVersion"] = json!(version),
                _ => entries.push(json!({"height": from, "protocolVersion": version})),
            }
        }
        let milestones = Milestones::load(&json!({"milestones": entries}).to_string(), network.hrp);
        KeyedChain {
            inner: FakeChain::at(height, milestones.unwrap(), network).unwrap(),
            keys: BTreeMap::new(),
            node_keys: BTreeMap::new(),
            seated: Vec::new(),
            resigned_for_good: Vec::new(),
            replaced: None,
        }
    }

    /// `validator` registered the node key `key`.
    pub fn with_node_key(mut self, validator: Address, key: AnyPublicKey) -> KeyedChain {
        self.node_keys.entry(validator).or_default().push(key);
        self
    }

    /// A chain in `round` (its first height).
    pub fn in_round(round: u32) -> KeyedChain {
        KeyedChain::at(height_of_round(round))
    }

    /// `validators` registered with their first consensus key (`seed(index, 0)`) from round 1, and
    /// seated.
    pub fn with_seated(mut self, validators: impl IntoIterator<Item = u8>) -> KeyedChain {
        for index in validators {
            let validator = address(index);
            self.keys
                .insert(validator, vec![(1, seed(index, 0).public_key())]);
            self.seated.push(validator);
        }
        self
    }

    /// `validator` registered with a consensus key that is `key` from `round` on.
    pub fn with_key(mut self, validator: Address, round: u32, key: AnyPublicKey) -> KeyedChain {
        self.keys.entry(validator).or_default().push((round, key));
        self
    }

    /// `validator` resigned for good: it stays registered, but it is not one a relay admits by
    /// registration.
    pub fn with_resigned_for_good(mut self, validator: Address) -> KeyedChain {
        self.resigned_for_good.push(validator);
        self
    }

    /// The chain with its tip replaced by another block at the same height ([`replaced_tip`]).
    pub fn with_replaced_tip(mut self) -> KeyedChain {
        self.replaced = Some(replaced_tip(self.inner.last_block().height()));
        self
    }

    /// The seated validators.
    pub fn seated(&self) -> Vec<Address> {
        self.seated.clone()
    }

    /// The chain's identity.
    pub fn identity(&self) -> ChainIdentity {
        self.inner.chain_identity().unwrap()
    }

    /// The header and the state of the tip, as a peer at that height reports it.
    pub fn tip_state(&self) -> PeerState {
        let tip = self.inner.last_block();
        PeerState {
            header: tip.header,
            id: tip.id,
        }
    }
}

/// The state of a peer whose tip is at `height`.
pub fn state_at(height: u32) -> PeerState {
    let (milestones, network) = devnet();
    let tip = FakeChain::at(height, milestones, network)
        .unwrap()
        .last_block();
    PeerState {
        header: tip.header,
        id: tip.id,
    }
}

/// The block that replaces the fake chain's tip at `height`: the same block a second later, so
/// another id at the same height (a fork of one block).
pub fn replaced_tip(height: u32) -> Arc<ChainBlock> {
    let (milestones, network) = devnet();
    let tip = FakeChain::at(height, milestones, network)
        .unwrap()
        .last_block();
    let mut header = tip.header;
    header.timestamp = header.timestamp.saturating_add(1);
    let none: [&[u8]; 0] = [];
    let bytes = encode_block(&header, &tip.witness, &none).unwrap();
    Arc::new(ChainBlock::decode(&bytes).unwrap())
}

/// The state of a peer whose tip is the block [`replaced_tip`] at `height`.
pub fn replaced_state_at(height: u32) -> PeerState {
    let tip = replaced_tip(height);
    PeerState {
        header: tip.header,
        id: tip.id,
    }
}

/// The header of a block at `height` (for tests that need only a header).
pub fn header_at(height: u32) -> BlockHeader {
    state_at(height).header
}

/// A peer at `10.0.0.<last>` whose tip is at `height` and that presented `validators`.
pub fn peer(last: u8, height: u32, validators: &[Address]) -> Peer {
    let mut peer = Peer::new(format!("10.0.0.{last}").parse().unwrap(), 4001);
    peer.state = Some(state_at(height));
    peer.validators = validators.to_vec();
    peer
}

impl ChainView for KeyedChain {
    fn last_block(&self) -> Arc<ChainBlock> {
        (self.replaced.clone()).unwrap_or_else(|| self.inner.last_block())
    }
    fn last_blocks(&self) -> Vec<Arc<ChainBlock>> {
        match &self.replaced {
            Some(tip) => vec![Arc::clone(tip)],
            None => self.inner.last_blocks(),
        }
    }
    fn milestones(&self) -> &Milestones {
        self.inner.milestones()
    }
    fn network(&self) -> &Network {
        self.inner.network()
    }
    fn chain_identity(&self) -> Option<ChainIdentity> {
        self.inner.chain_identity()
    }
    fn validator_by_address(&self, address: &Address) -> Option<ValidatorInfo> {
        let index = self.seated.iter().position(|seat| seat == address)?;
        Some(ValidatorInfo {
            name: format!("validator_{index}"),
            rank: u32::try_from(index + 1).ok(),
        })
    }
    fn block_key(&self, _producer: &Address, _height: u32) -> Option<AnyPublicKey> {
        None
    }
    fn consensus_key_for_round(&self, validator: &Address, round: u32) -> Option<AnyPublicKey> {
        let keys = self.keys.get(validator)?;
        keys.iter()
            .filter(|(from, _)| *from <= round)
            .max_by_key(|(from, _)| *from)
            .map(|(_, key)| key.clone())
    }
    fn node_keys_of(&self, validator: &Address) -> Vec<AnyPublicKey> {
        self.node_keys.get(validator).cloned().unwrap_or_default()
    }
    fn active_validators(&self) -> Vec<Address> {
        self.seated.clone()
    }
    fn registered_validators(&self) -> Vec<Address> {
        let all = self.keys.keys();
        let kept = all.filter(|validator| !self.resigned_for_good.contains(validator));
        kept.copied().collect()
    }
    fn transaction_id(&self, _bytes: &[u8]) -> Option<TransactionId> {
        None
    }
    fn is_synced(&self) -> bool {
        true
    }
    fn is_idle(&self) -> bool {
        true
    }
    fn block_ping(&self) -> Option<BlockPing> {
        None
    }
}

/// The attestation object of `validator` for `round` and `version`, signed by `signer`.
pub fn attest(
    chain: &ChainIdentity,
    validator: Address,
    round: u32,
    version: &str,
    signer: [u8; 32],
) -> Vec<u8> {
    let body = AttestationBody {
        validator: *validator.as_bytes(),
        round,
        version: version.to_owned(),
    };
    let message = body.signing_message(chain).unwrap();
    let signature = sign(
        &AnySecretKey::MlDsa65(MlDsaSeed::from_bytes(Zeroizing::new(signer))),
        &message,
    )
    .unwrap();
    encode(&Attestation {
        body,
        signature: signature.as_bytes().to_vec(),
    })
    .unwrap()
}

/// A chain view with another chain identity than the fake's, for the vectors' development chain.
pub struct WithIdentity<'a> {
    inner: &'a KeyedChain,
    identity: ChainIdentity,
}

impl<'a> WithIdentity<'a> {
    /// `inner` under `identity`.
    pub fn new(inner: &'a KeyedChain, identity: ChainIdentity) -> WithIdentity<'a> {
        WithIdentity { inner, identity }
    }
}

impl ChainView for WithIdentity<'_> {
    fn last_block(&self) -> Arc<ChainBlock> {
        self.inner.last_block()
    }
    fn last_blocks(&self) -> Vec<Arc<ChainBlock>> {
        self.inner.last_blocks()
    }
    fn milestones(&self) -> &Milestones {
        self.inner.milestones()
    }
    fn network(&self) -> &Network {
        self.inner.network()
    }
    fn chain_identity(&self) -> Option<ChainIdentity> {
        Some(self.identity)
    }
    fn validator_by_address(&self, address: &Address) -> Option<ValidatorInfo> {
        self.inner.validator_by_address(address)
    }
    fn block_key(&self, producer: &Address, height: u32) -> Option<AnyPublicKey> {
        self.inner.block_key(producer, height)
    }
    fn consensus_key_for_round(&self, validator: &Address, round: u32) -> Option<AnyPublicKey> {
        self.inner.consensus_key_for_round(validator, round)
    }
    fn node_keys_of(&self, validator: &Address) -> Vec<AnyPublicKey> {
        self.inner.node_keys_of(validator)
    }
    fn active_validators(&self) -> Vec<Address> {
        self.inner.active_validators()
    }
    fn registered_validators(&self) -> Vec<Address> {
        self.inner.registered_validators()
    }
    fn transaction_id(&self, bytes: &[u8]) -> Option<TransactionId> {
        self.inner.transaction_id(bytes)
    }
    fn is_synced(&self) -> bool {
        self.inner.is_synced()
    }
    fn is_idle(&self) -> bool {
        self.inner.is_idle()
    }
    fn block_ping(&self) -> Option<BlockPing> {
        self.inner.block_ping()
    }
}
