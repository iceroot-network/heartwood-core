//! The offline rule on a network of 53 validators: a vote that names a validator whose
//! attestation the node does not hold is refused as `validator_offline`, and every forger attests
//! in round 1, so that a vote naming any validators is admitted once they have.
//!
//! The first real chain (5 nodes, 53 validators, the forger of the fifth node hosting 10 of them)
//! refused the 20-entry vote posted at tip 18 and a vote posted at tip 54, the first block of
//! round 2. The forger log of that node showed why: its attesters were asked for the attestation
//! of round 1 before the forger had looked at the chain's round, declined (a forger signs no
//! round while it has seen none), and the relay asks each link once a round. So those 10
//! validators had no attestation in any record for the rest of round 1. The attester now takes no
//! request until its schedule has seen the round, so the relay's one request finds a forger that
//! can sign.
//!
//! Everything here is the node's own code: the relay of a core node over the development genesis
//! of 53 seats (its pool, its attestation links and store, its online record), the forger's
//! `Attester` with the validators' consensus keys, and the pool's refusal. The only stand-in is
//! the link: the forger's `AttestLink` is bridged straight to the relay's `AttestationLinks`
//! (the same admission, the same long poll, the same post), with no socket. A chain view that
//! reports another tip stands for a node that has applied more blocks; the pool is judged on the
//! committed state of the genesis (the rule reads the validators' status and names, which do not
//! change in the first rounds). Every key signs only its own validator's attestations, and every
//! attestation is signed by the key that is active for its round: nothing is changed after it is
//! signed.

use std::net::{IpAddr, Ipv4Addr};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use heartwood_crypto::genesis::devnet::address_of_seed;
use heartwood_crypto::transactions::MemberKey;
use heartwood_crypto::transactions::builders::Builder;
use heartwood_forger::attestation::{Attester, Schedule};
use heartwood_forger::errors::RelayError;
use heartwood_forger::key_signer::{KeySigner, LocalSigner};
use heartwood_forger::seams::{AttestLink, ShutdownSignal};
use heartwood_p2p::attestation::{AttestationStore, record, verified};
use heartwood_p2p::attestation_links::AttestationLinks;
use heartwood_p2p::chain::ChainBlock;
use heartwood_p2p::node_id::NodeId;
use heartwood_p2p::server::seams::{ServerRefusal, ServerRequest, SessionEvents, SessionId};
use heartwood_p2p::view::{BlockPing, ChainView, ValidatorInfo};
use heartwood_p2p_wire::internal::AttestationRequest;
use heartwood_pool::{Entry, ValidatorVersions};
use heartwood_primitives::mldsa::{
    AfterAccept, AnyPublicKey, CrossCheckPolicy, MlDsaSeed, Sampling,
};
use heartwood_primitives::{
    Address, Amount, AnySecretKey, ChainIdentity, Hrp, SigningContext, SigningScope,
};
use heartwood_state::ApplyContext;
use heartwood_transactions::handlers::transaction::fee_floor;
use heartwood_transactions::pool_query::tx_rules;
use zeroize::Zeroizing;

use super::{Shape, core_profile, iso, now_seconds, serving, tree_seated, until};
use crate::app::chain::OnlineRecord;
use crate::app::relay::Serving;
use crate::app::testing::plain_block;

/// The seats of the network.
const SEATS: u8 = 53;

/// What the relay answered a link, in the order the calls came.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Heard {
    /// The relay asked for the attestation of this round.
    Asked(u32),
    /// The poll ended with nothing to attest.
    Idle,
    /// The attestation was posted and the relay took it.
    Posted,
}

/// The forger's link of one consensus key, bridged to the relay's attestation links: no socket,
/// the relay's own admission, long poll and post.
struct Bridge {
    links: Arc<AttestationLinks>,
    key: AnyPublicKey,
    session: SessionId,
    index: usize,
    heard: Arc<Mutex<Vec<(usize, Heard)>>>,
}

impl Bridge {
    fn request(&self) -> ServerRequest {
        ServerRequest {
            payload: Vec::new(),
            ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
            session: self.session,
            from_forger: true,
            node_id: Some(NodeId::of(&self.key).0),
        }
    }

    fn note(&self, what: Heard) {
        self.heard
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push((self.index, what));
    }
}

fn refused(refusal: ServerRefusal) -> RelayError {
    RelayError::Communication {
        endpoint: "relay<link>".to_owned(),
        message: refusal.message,
    }
}

impl AttestLink for Bridge {
    fn presents(&self) -> AnyPublicKey {
        self.key.clone()
    }

    fn failed(&self) {}

    async fn select(&self) -> Result<(), RelayError> {
        Ok(())
    }

    async fn attestation_request(&self) -> Result<AttestationRequest, RelayError> {
        let request = self.request();
        let link = self.links.admit(&request, 1_000).map_err(refused)?;
        let answer = self.links.poll(link, &request).await.map_err(refused)?;
        match &answer {
            AttestationRequest::Round(round) => self.note(Heard::Asked(*round)),
            _ => self.note(Heard::Idle),
        }
        Ok(answer)
    }

    async fn post_attestation(&self, attestation: Vec<u8>) -> Result<(), RelayError> {
        let request = self.request();
        let link = self.links.admit(&request, 1_000).map_err(refused)?;
        self.links.post(&link, &attestation).map_err(refused)?;
        self.note(Heard::Posted);
        Ok(())
    }
}

/// The node's chain view with another tip: the committed state of the genesis, the block of
/// `height` as the last block.
struct AtTip {
    inner: Arc<dyn ChainView>,
    tip: Arc<ChainBlock>,
}

impl AtTip {
    fn new(inner: Arc<dyn ChainView>, height: u32) -> Arc<AtTip> {
        let producer = inner.active_validators().first().copied().unwrap();
        Arc::new(AtTip {
            tip: plain_block(height, producer),
            inner,
        })
    }
}

impl ChainView for AtTip {
    fn last_block(&self) -> Arc<ChainBlock> {
        Arc::clone(&self.tip)
    }
    fn last_blocks(&self) -> Vec<Arc<ChainBlock>> {
        vec![Arc::clone(&self.tip)]
    }
    fn milestones(&self) -> &heartwood_crypto::Milestones {
        self.inner.milestones()
    }
    fn network(&self) -> &heartwood_crypto::Network {
        self.inner.network()
    }
    fn chain_identity(&self) -> Option<ChainIdentity> {
        self.inner.chain_identity()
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
    fn transaction_id(&self, bytes: &[u8]) -> Option<heartwood_p2p::chain::TransactionId> {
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

/// The forger's link as the attester holds it.
struct Shared(Arc<Bridge>);

impl AttestLink for Shared {
    fn presents(&self) -> AnyPublicKey {
        self.0.key.clone()
    }
    fn failed(&self) {}
    async fn select(&self) -> Result<(), RelayError> {
        Ok(())
    }
    async fn attestation_request(&self) -> Result<AttestationRequest, RelayError> {
        self.0.attestation_request().await
    }
    async fn post_attestation(&self, attestation: Vec<u8>) -> Result<(), RelayError> {
        self.0.post_attestation(attestation).await
    }
}

/// One validator of the fixture with its forger's side: the schedule of its key, its link, and
/// what makes an attester for it.
struct Seat {
    name: String,
    address: Address,
    schedule: Arc<Schedule>,
    bridge: Arc<Bridge>,
    signer: Arc<dyn KeySigner>,
    identity: ChainIdentity,
    shutdown: ShutdownSignal,
}

impl Seat {
    fn attester(&self) -> Attester<Shared> {
        Attester::new(
            Shared(Arc::clone(&self.bridge)),
            self.address,
            Arc::clone(&self.signer),
            self.identity,
            "0.1.0".to_owned(),
            Arc::clone(&self.schedule),
            self.shutdown.clone(),
        )
        .expect("an attester for the link's own key")
    }
}

fn seats_of(
    tree: &super::Tree,
    links: &Arc<AttestationLinks>,
    heard: &Arc<Mutex<Vec<(usize, Heard)>>>,
    shutdown: &ShutdownSignal,
) -> Vec<Seat> {
    let genesis = &tree.genesis;
    let identity = ChainIdentity {
        chain_id: genesis.network.chain_id,
        genesis_hash: genesis.network.genesis_hash.expect("a genesis hash"),
        hrp: Hrp::Tice,
    };
    genesis
        .seeds
        .validators
        .iter()
        .enumerate()
        .map(|(index, validator)| {
            let seed = MlDsaSeed::from_bytes(Zeroizing::new(validator.consensus));
            let key = seed.public_key();
            let signer: Arc<dyn KeySigner> =
                Arc::new(LocalSigner::new(AnySecretKey::MlDsa65(seed), key.clone()));
            // The socket of the link is open, as the server reports it when the handshake is done.
            links.opened(SessionId(1 + index as u64), IpAddr::V4(Ipv4Addr::LOCALHOST));
            Seat {
                name: validator.name.clone(),
                address: address_of_seed(&validator.account),
                schedule: Schedule::new(1),
                bridge: Arc::new(Bridge {
                    links: Arc::clone(links),
                    key,
                    session: SessionId(1 + index as u64),
                    index,
                    heard: Arc::clone(heard),
                }),
                signer,
                identity,
                shutdown: shutdown.clone(),
            }
        })
        .collect()
}

/// A vote by the fixture's plain account `from` for `names`, its transaction number `nonce`, for the block
/// at `height`: the basis points sum to 10,000, each between 1 and the milestone's cap.
fn vote(tree: &super::Tree, from: usize, nonce: u64, names: &[&str], height: u32) -> Vec<u8> {
    let genesis = &tree.genesis;
    let seed = genesis.seeds.accounts[from].seed;
    let secret = AnySecretKey::MlDsa65(MlDsaSeed::from_bytes(Zeroizing::new(seed)));
    let sender = address_of_seed(&seed);
    let scope = SigningScope {
        chain: ChainIdentity {
            chain_id: genesis.network.chain_id,
            genesis_hash: genesis.network.genesis_hash.expect("a genesis hash"),
            hrp: Hrp::Tice,
        },
        context: SigningContext::Chain,
    };
    let params = genesis.milestones.at(height);
    let rules = tx_rules(params);
    let policy = CrossCheckPolicy {
        transactions: Sampling { every: 0 },
        consensus_objects: AfterAccept,
    };
    let ctx = ApplyContext {
        height,
        params,
        scope: &scope,
        policy: &policy,
        slot: 0,
        finalized_height: None,
    };
    let count = u16::try_from(names.len()).unwrap();
    let share = 10_000 / count;
    let extra = usize::from(10_000 - share * count);
    let entries: Vec<(&str, u16)> = names
        .iter()
        .enumerate()
        .map(|(at, name)| (*name, share + u16::from(at < extra)))
        .collect();
    let build = |fee: u128| {
        let builder = Builder::new(sender, nonce, Amount::new(fee), &scope, &rules);
        let unsigned = builder.vote(&entries).expect("a vote");
        let key = MemberKey {
            member: 0,
            secret: &secret,
        };
        builder.sign(&unsigned, &[key]).expect("a signed vote")
    };
    let mut fee = 0;
    for _ in 0..4 {
        let transaction = build(fee);
        let floor = fee_floor(&ctx, &transaction).expect("a fee floor");
        if fee >= floor {
            return transaction.bytes().to_vec();
        }
        fee = floor;
    }
    panic!("the fee did not settle");
}

/// The reason the pool gave for the one transaction `bytes`, or `None` when it was admitted.
async fn verdict(relay: &Serving, bytes: Vec<u8>) -> Option<&'static str> {
    let result = relay
        .handle
        .post_transactions(vec![Entry { bytes }])
        .await
        .expect("a post to the pool");
    match result.accepted.first() {
        Some(_) => None,
        None => Some(result.refused.first().expect("a refusal").refusal.reason),
    }
}

/// Which seats the record holds, in seat order.
fn online(record: &Arc<Mutex<ValidatorVersions>>, seats: &[Seat]) -> Vec<bool> {
    let record = record.lock().unwrap_or_else(PoisonError::into_inner);
    seats
        .iter()
        .map(|seat| record.version(seat.address.as_bytes()).is_some())
        .collect()
}

fn names_of(seats: &[Seat], wanted: impl Fn(usize) -> bool) -> Vec<&str> {
    (seats.iter().enumerate())
        .filter(|(at, _)| wanted(*at))
        .map(|(_, seat)| seat.name.as_str())
        .collect()
}

/// A node of the first real chain's shape: 53 forgers, none of whose schedules has seen the chain's
/// round when the relay is ready to ask. The relay asks each link once a round; the attesters take
/// no request until their schedule has seen the round, so every forger attests in round 1, and a
/// vote naming any validators is admitted. A validator whose forger has not attested (here, the
/// last one, whose forger has not looked at the round) still makes a vote that names it refused.
/// The relay hosts all 53 keys here, so the posts reach its record directly; the peers' route is
/// checked below from its store.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn every_forger_attests_in_round_1_so_votes_naming_any_validators_are_admitted() {
    let (tree, _) = tree_seated(
        "offline-53",
        &iso(now_seconds() - 1),
        &Shape::default(),
        SEATS,
    );
    let config = core_profile(&tree);
    let (relay, _plan) = serving(&config).await;
    let chain: Arc<dyn ChainView> = relay.view.clone();
    let heard = Arc::new(Mutex::new(Vec::new()));
    let (trigger, shutdown) = ShutdownSignal::new();
    let seats = seats_of(&tree, &relay.relay.attestation, &heard, &shutdown);
    assert_eq!(seats.len(), usize::from(SEATS));
    let last = seats.len() - 1;

    // The attesters run, and no schedule has seen the chain's round.
    let tasks: Vec<_> = seats
        .iter()
        .map(|seat| {
            let mut attester = seat.attester();
            tokio::spawn(async move { attester.run().await })
        })
        .collect();
    let events = |what: Heard, from: usize, to: usize| -> usize {
        let heard = heard.lock().unwrap_or_else(PoisonError::into_inner);
        (heard.iter())
            .filter(|(at, event)| (from..to).contains(at) && *event == what)
            .count()
    };
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert_eq!(
        heard.lock().unwrap_or_else(PoisonError::into_inner).len(),
        0,
        "no request is taken before a schedule has seen the round"
    );
    assert!(online(&relay.online, &seats).iter().all(|on| !*on));

    // All forgers but the last look at the round: the relay's one request to each is answered.
    for seat in &seats[..last] {
        seat.schedule.observe(1);
    }
    until("52 attestations to be in the record", 60, || {
        online(&relay.online, &seats)
            .iter()
            .filter(|on| **on)
            .count()
            == last
    })
    .await;
    assert_eq!(events(Heard::Asked(1), 0, last), last, "asked once each");
    assert_eq!(events(Heard::Posted, 0, last), last, "posted once each");
    assert_eq!(events(Heard::Asked(1), last, seats.len()), 0);
    assert_eq!(relay.relay.attestation.store().len(), last);

    let all: Vec<&str> = names_of(&seats, |_| true);
    let attested: Vec<&str> = names_of(&seats, |at| at < last);
    let few: Vec<&str> = names_of(&seats, |at| at < 20);
    let with_last: Vec<&str> = names_of(&seats, |at| at < 19 || at == last);
    assert_eq!(few.len(), 20, "the milestone's smallest vote");

    // A validator whose forger has not attested keeps the rule in force: a vote naming it is
    // refused as offline, one naming only the attested validators is admitted.
    let height = relay.handle.committed().tip.height + 1;
    assert_eq!(
        verdict(&relay, vote(&tree, 0, 1, &all, height)).await,
        Some("validator_offline"),
        "the 53-entry vote while one forger has not attested"
    );
    assert_eq!(
        verdict(&relay, vote(&tree, 0, 1, &with_last, height)).await,
        Some("validator_offline"),
        "a 20-entry vote that names the validator that has not attested"
    );
    assert_eq!(
        verdict(&relay, vote(&tree, 1, 1, &attested, height)).await,
        None,
        "a vote that names only the 52 attested ones"
    );

    // The last forger looks at the round and its validator attests: all 53 are in the record
    // in round 1 (tip 18 on the first real chain).
    seats[last].schedule.observe(1);
    until("the last attestation to be in the record", 60, || {
        online(&relay.online, &seats).iter().all(|on| *on)
    })
    .await;
    assert_eq!(events(Heard::Asked(1), 0, seats.len()), seats.len());
    assert_eq!(events(Heard::Posted, 0, seats.len()), seats.len());
    assert_eq!(relay.relay.attestation.store().len(), seats.len());
    assert_eq!(
        verdict(&relay, vote(&tree, 0, 1, &all, height)).await,
        None,
        "the 53-entry vote in round 1"
    );
    assert_eq!(
        verdict(&relay, vote(&tree, 2, 1, &few, height)).await,
        None,
        "a 20-entry vote in round 1"
    );

    // The peers' route: a second node learns the attestations from this node's status reply, with
    // the functions the communicator calls (`verified`, then `record` for each fresh one). It
    // gets all 53, at a tip in round 1 (18) and still at one in round 2 (54).
    let seated = chain.active_validators();
    let objects = relay
        .relay
        .attestation
        .store()
        .objects(chain.as_ref(), &seated, seats.len());
    assert_eq!(objects.len(), seats.len());
    for tip in [18, 54] {
        let at = AtTip::new(chain.clone(), tip);
        let peer_store = AttestationStore::new();
        let peer_record = Arc::new(Mutex::new(ValidatorVersions::new()));
        let verdicts = verified(at.as_ref(), &peer_store, &objects);
        for found in &verdicts.fresh {
            record(&OnlineRecord(Arc::clone(&peer_record)), found);
        }
        assert!(
            online(&peer_record, &seats).iter().all(|on| *on),
            "a node at tip {tip} learns all {} attestations from the status reply",
            seats.len()
        );
        // The round boundary does not take the round-1 marks away: at tip 54 (round 2) they
        // count as before, and the record has no reset.
        for seat in &seats {
            assert!(
                relay
                    .relay
                    .attestation
                    .store()
                    .counts(at.as_ref(), &seat.address),
                "tip {tip}: the attestation of round 1 of {} counts",
                seat.name
            );
        }
    }

    // The record has no reset at the round boundary, and the pool's rule reads no round: the
    // verdict for the same votes is unchanged. The relay's chain here is still the genesis, so
    // this does not exercise a node at tip 54; the peers' route above does that.
    assert_eq!(
        verdict(&relay, vote(&tree, 1, 2, &all, height)).await,
        None,
        "the 53-entry vote, verdict unchanged after the round-1 checks"
    );
    assert_eq!(
        verdict(&relay, vote(&tree, 2, 2, &with_last, height)).await,
        None,
        "a 20-entry vote, verdict unchanged after the round-1 checks"
    );

    trigger.trigger();
    for task in tasks {
        let _ = tokio::time::timeout(Duration::from_secs(5), task).await;
    }
    relay.stop(Ok(())).await.expect("a clean stop");
}

/// The seats of a network that has four registered validators more than it seats. The fixture
/// registers exactly as many validators as the milestone seats, so the 53 of its genesis are all
/// seated, and the node's status server (which serves the chain's own seated set) cannot be made
/// to hold unseated ones. The test gives `objects()`, the function the status server calls, the
/// view of such a network: the first 49 seated, the last four registered and not seated, and a
/// reply of at most 49. The reply then keeps the four slots for the entrants and leaves four
/// seated attestations out.
const FULL_SEATS: usize = 49;

/// A full network and four entrants: 49 seats, every seated validator and four registered
/// unseated validators attest over the links of node X (which therefore hosts them), whose status
/// reply carries at most the 49 seats. Without the reservation of the reply, the 49 seated
/// attestations fill it and node Y never learns of the entrants, so Y's pool refuses every vote
/// that names one as `validator_offline`. With it, the reply holds the four entrants in place of
/// four seated attestations, Y's online record shows them, Y's pool admits the vote, and the
/// forging gate that counts the seated validators through that reply is still open: it needs 27.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn unseated_entrants_attestations_reach_a_full_nodes_peer_and_its_pool_admits_the_vote() {
    use heartwood_p2p::network_state::{AnalyzeInput, analyze};
    use heartwood_p2p::peer::{Peer, PeerState};
    use heartwood_p2p_wire::internal::NetworkStateStatus;

    let epoch = iso(now_seconds() - 1);
    let shape = Shape::default();
    let (tree_x, _) = tree_seated("entrant-x", &epoch, &shape, SEATS);
    let (tree_y, _) = tree_seated("entrant-y", &epoch, &shape, SEATS);
    assert_eq!(
        tree_x.genesis.block.id, tree_y.genesis.block.id,
        "two nodes of one chain"
    );
    let (x, _plan_x) = serving(&core_profile(&tree_x)).await;
    let (y, _plan_y) = serving(&core_profile(&tree_y)).await;
    let chain_x: Arc<dyn ChainView> = x.view.clone();
    let chain_y: Arc<dyn ChainView> = y.view.clone();
    let all = chain_x.active_validators();
    assert_eq!(all.len(), usize::from(SEATS));
    // The last four validators are the entrants: registered, attesting, and not seated.
    let seated = all[..FULL_SEATS].to_vec();
    let limit = FULL_SEATS;

    // Every validator attests in round 1 over a link to node X: the 49 seated and the entrants.
    let heard = Arc::new(Mutex::new(Vec::new()));
    let (trigger, shutdown) = ShutdownSignal::new();
    let seats = seats_of(&tree_x, &x.relay.attestation, &heard, &shutdown);
    assert_eq!(seats.len(), usize::from(SEATS));
    let entrants: Vec<usize> = all[FULL_SEATS..]
        .iter()
        .map(|address| {
            (seats.iter())
                .position(|seat| seat.address == *address)
                .expect("an entrant is one of the fixture's validators")
        })
        .collect();
    assert_eq!(entrants.len(), 4);
    let tasks: Vec<_> = seats
        .iter()
        .map(|seat| {
            let mut attester = seat.attester();
            tokio::spawn(async move { attester.run().await })
        })
        .collect();
    for seat in &seats {
        seat.schedule.observe(1);
    }
    until("all 53 attestations to be held on node X", 60, || {
        x.relay.attestation.store().len() == seats.len()
    })
    .await;

    // Node X's status reply: the seats' worth of objects, the four entrants' among them.
    let objects = x
        .relay
        .attestation
        .store()
        .objects(chain_x.as_ref(), &seated, limit);
    assert_eq!(objects.len(), limit, "the reply stays at the seats");

    // Node Y's pool refuses a vote naming an entrant until its record shows it online. The names
    // are the four entrants and 16 seated validators.
    let height = y.handle.committed().tip.height + 1;
    let wanted: Vec<&str> = {
        let mut names: Vec<&str> = entrants.iter().map(|at| seats[*at].name.as_str()).collect();
        names.extend(
            names_of(&seats, |at| !entrants.contains(&at))
                .into_iter()
                .take(16),
        );
        names
    };
    assert_eq!(wanted.len(), 20);
    assert_eq!(
        verdict(&y, vote(&tree_y, 0, 1, &wanted, height)).await,
        Some("validator_offline"),
        "before the reply: Y has not seen the entrants"
    );

    // Node Y reads the reply as the communicator does, at a tip of round 1 and, with a store and a
    // record of its own that hold nothing yet, at one of round 2. The gate that counts the seated
    // validators it found there is open at 27.
    for (pass, tip) in [18, 54].into_iter().enumerate() {
        let at = AtTip::new(chain_y.clone(), tip);
        let fresh_store = AttestationStore::new();
        let fresh_record = Arc::new(Mutex::new(ValidatorVersions::new()));
        let (store, record_of) = match pass {
            0 => (y.relay.attestation.store(), Arc::clone(&y.online)),
            _ => (&fresh_store, Arc::clone(&fresh_record)),
        };
        let verdicts = verified(at.as_ref(), store, &objects);
        assert_eq!(verdicts.verified.len(), limit);
        assert_eq!(verdicts.fresh.len(), limit, "tip {tip}: all were new");
        for found in &verdicts.fresh {
            record(&OnlineRecord(Arc::clone(&record_of)), found);
        }
        for entrant in &entrants {
            assert!(
                online(&record_of, &seats)[*entrant],
                "tip {tip}: the record shows the entrant {}",
                seats[*entrant].name
            );
        }
        let mut peer = Peer::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)), 4001);
        let last = at.last_block();
        peer.state = Some(PeerState {
            header: last.header,
            id: last.id,
        });
        peer.validators = verdicts.verified.iter().map(|v| v.validator).collect();
        let analysis = analyze(&AnalyzeInput {
            chain: at.as_ref(),
            peers: &[peer],
            store,
            attested: &[],
            active_next_round: &seated,
            port: 4001,
            now_ms: 0,
            cold_start: false,
            held: false,
            minimum_validator_reach: None,
        });
        let counted = analysis.state.quorum_details.has_quorum;
        assert_eq!(analysis.state.status, NetworkStateStatus::Default);
        assert!(
            counted >= 27,
            "tip {tip}: {counted} seated validators found, 27 needed"
        );
        assert_eq!(
            counted, 45,
            "four seated were left out for the four entrants"
        );
        assert!(
            analysis.state.quorum_details.can_forge(49),
            "tip {tip}: the gate is open"
        );
    }
    // The record shows 49 of the 53: the reply left out four seated validators for the entrants.
    // A vote that names the four entrants and 16 validators the record shows is admitted.
    let shown = online(&y.online, &seats);
    assert_eq!(shown.iter().filter(|on| **on).count(), limit);
    let names: Vec<&str> = {
        let mut names: Vec<&str> = entrants.iter().map(|at| seats[*at].name.as_str()).collect();
        names.extend(
            names_of(&seats, |at| !entrants.contains(&at) && shown[at])
                .into_iter()
                .take(16),
        );
        names
    };
    assert_eq!(names.len(), 20);
    assert_eq!(
        verdict(&y, vote(&tree_y, 0, 1, &names, height)).await,
        None,
        "after the reply: Y's pool admits the vote for the entrants"
    );

    trigger.trigger();
    for task in tasks {
        let _ = tokio::time::timeout(Duration::from_secs(5), task).await;
    }
    x.stop(Ok(())).await.expect("a clean stop");
    y.stop(Ok(())).await.expect("a clean stop");
}

/// A relay's pool holds a vote only to the validators a round seats. The fixture registers as
/// many validators as it seats, so the seat set the node tells its online record at each commit
/// is given by hand: the first 30 are seated, the other 23 are registered and wait for a seat.
/// The node's view lists all 53 as registered (none has resigned), which a relay with no hosted
/// list admits at its forger links. No attestation is held: a vote of 20 names that no round
/// seats is admitted, one that names a seated validator is refused as offline.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_vote_for_registered_validators_that_no_round_seats_is_admitted_without_an_attestation() {
    let (tree, _) = tree_seated(
        "offline-unseated",
        &iso(now_seconds() - 1),
        &Shape::default(),
        SEATS,
    );
    let (relay, _plan) = serving(&core_profile(&tree)).await;
    let chain: Arc<dyn ChainView> = relay.view.clone();
    let all = chain.active_validators();
    let mut registered = chain.registered_validators();
    registered.sort();
    let mut expected = all.clone();
    expected.sort();
    assert_eq!(registered, expected, "all 53 are registered, none resigned");

    let seats = seats_of(
        &tree,
        &relay.relay.attestation,
        &Arc::new(Mutex::new(Vec::new())),
        &ShutdownSignal::new().1,
    );
    let seated_now: std::collections::BTreeSet<[u8; 32]> =
        all[..30].iter().map(|a| *a.as_bytes()).collect();
    relay
        .online
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .set_seated(seated_now);
    let by_address = |wanted: &[Address]| -> Vec<&str> {
        let wanted: Vec<&str> = seats
            .iter()
            .filter(|seat| wanted.contains(&seat.address))
            .map(|seat| seat.name.as_str())
            .collect();
        wanted
    };
    let height = relay.handle.committed().tip.height + 1;
    let ledger = tree.genesis.state.ledger();
    let next_nonce = |from: usize| {
        let sender = address_of_seed(&tree.genesis.seeds.accounts[from].seed);
        let account = ledger.account(&sender).expect("a funded fixture account");
        account.nonce() + 1
    };
    let waiting = by_address(&all[30..50]);
    assert_eq!(waiting.len(), 20);
    assert_eq!(
        verdict(&relay, vote(&tree, 0, next_nonce(0), &waiting, height)).await,
        None,
        "twenty validators no round seats, none attested"
    );
    let mixed = by_address(&all[29..49]);
    assert_eq!(mixed.len(), 20);
    assert_eq!(
        verdict(&relay, vote(&tree, 1, next_nonce(1), &mixed, height)).await,
        Some("validator_offline"),
        "one of the twenty is seated and silent"
    );
    relay.stop(Ok(())).await.expect("a clean stop");
}
