//! The forger's attester: the object it signs equals the independent reference's body, digest and
//! signing message on every recorded attestation (`vectors/id/I11.jsonl`) and verifies under the
//! signer's key; it signs only for the rounds its key is active in and near the round the forger
//! last saw; over a link it answers the relay's request with a post of that object, and a round
//! refused only for its window is signed after a later poll once the same judgement passes.
//!
//! No test makes or presents an altered signature: every signature here is the attester's own,
//! checked under its own key.

#[path = "support/links.rs"]
mod links;

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use heartwood_forger::attestation::{Attester, Schedule};
use heartwood_forger::client::Client;
use heartwood_forger::errors::{AttestError, RelayError};
use heartwood_forger::key_signer::{KeySigner, LocalSigner};
use heartwood_forger::seams::{AttestLink, RelayLink, ShutdownSignal};
use heartwood_p2p_wire::RouteId;
use heartwood_p2p_wire::attestation::{self, Attestation};
use heartwood_p2p_wire::internal::{self, AttestationPost, AttestationRequest};
use heartwood_primitives::mldsa::{
    self, AfterAccept, AnyPublicKey, AnySignature, CrossCheckPolicy, InputKind, MlDsaSeed, Sampling,
};
use heartwood_primitives::signing::{AnySecretKey, verify};
use heartwood_primitives::{Address, ChainIdentity, Hrp, SchemeId, hex};
use links::*;
use serde_json::Value;
use zeroize::Zeroizing;

/// A link that is never used: `attest` signs without one. It presents the key of the seed 7.
struct NoLink;

impl AttestLink for NoLink {
    fn presents(&self) -> AnyPublicKey {
        signer(7).1
    }

    fn failed(&self) {}

    async fn select(&self) -> Result<(), RelayError> {
        Ok(())
    }

    async fn attestation_request(&self) -> Result<AttestationRequest, RelayError> {
        Ok(AttestationRequest::Idle)
    }

    async fn post_attestation(&self, _: Vec<u8>) -> Result<(), RelayError> {
        Ok(())
    }
}

fn signer(n: u8) -> (Arc<dyn KeySigner>, AnyPublicKey) {
    let seed = MlDsaSeed::from_bytes(Zeroizing::new([n; 32]));
    let public = seed.public_key();
    let signer = LocalSigner::new(AnySecretKey::MlDsa65(seed), public.clone());
    (Arc::new(signer), public)
}

fn chain(id: u64, genesis: [u8; 32]) -> ChainIdentity {
    ChainIdentity {
        chain_id: id,
        genesis_hash: genesis,
        hrp: Hrp::Tice,
    }
}

fn verified(public: &AnyPublicKey, chain: &ChainIdentity, object: &[u8]) -> Attestation {
    let policy = CrossCheckPolicy {
        transactions: Sampling { every: 0 },
        consensus_objects: AfterAccept,
    };
    let attestation = attestation::decode(object).expect("a well-formed object");
    let signature = AnySignature::from_bytes(SchemeId::MlDsa65, &attestation.signature).unwrap();
    let message = attestation.body.signing_message(chain).unwrap();
    assert!(verify(
        &policy,
        InputKind::Transaction,
        public,
        &message,
        &signature
    ));
    attestation
}

fn records() -> Vec<Value> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../vectors/id/I11.jsonl");
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    (text.lines())
        .map(|line| serde_json::from_str::<Value>(line).unwrap())
        .filter(|record| record.get("meta").is_none() && record["op"] == "attestation_message")
        .filter(|record| record["output"].get("refusal").is_none())
        .collect()
}

fn text<'a>(value: &'a Value, key: &str) -> &'a str {
    value[key].as_str().unwrap()
}

fn attester(
    n: u8,
    validator: Address,
    chain: ChainIdentity,
    version: &str,
    from: u32,
) -> (Attester<NoLink>, AnyPublicKey, Arc<Schedule>) {
    let (signer, public) = signer(n);
    let schedule = Schedule::new(from);
    let (_trigger, shutdown) = ShutdownSignal::new();
    let attester = Attester::new(
        NoLink,
        validator,
        signer,
        chain,
        version.to_owned(),
        schedule.clone(),
        shutdown,
    )
    .unwrap();
    (attester, public, schedule)
}

#[test]
fn the_object_equals_the_reference_on_every_recorded_attestation_and_verifies() {
    mldsa::selftest::run().unwrap();
    let mut run = 0;
    for record in records() {
        let (input, output) = (&record["input"], &record["output"]);
        let validator =
            <[u8; 32]>::try_from(hex::decode(text(input, "validator")).unwrap().as_slice())
                .unwrap();
        let genesis =
            <[u8; 32]>::try_from(hex::decode(text(input, "context")).unwrap().as_slice()).unwrap();
        let chain = chain(text(input, "chain_id").parse().unwrap(), genesis);
        let round = u32::try_from(input["round"].as_u64().unwrap()).unwrap();
        let (attester, public, schedule) = attester(
            7,
            Address::from_bytes(validator),
            chain,
            text(input, "version"),
            0,
        );
        schedule.observe(round);
        let object = attester.attest(round).unwrap();
        let made = verified(&public, &chain, &object);
        assert_eq!(
            hex::encode(&made.body.to_bytes().unwrap()),
            text(output, "body"),
            "{}",
            record["note"]
        );
        assert_eq!(
            hex::encode(&made.body.digest().unwrap()),
            text(output, "digest")
        );
        let message = made.body.signing_message(&chain).unwrap();
        assert_eq!(hex::encode(message.as_bytes()), text(output, "message"));
        assert!(
            (attestation::MIN_OBJECT_LEN..=attestation::MAX_OBJECT_LEN).contains(&object.len())
        );
        run += 1;
    }
    assert!(run >= 10, "{run} attestation_message records");
}

#[test]
fn a_signature_of_one_chain_is_not_one_of_another() {
    mldsa::selftest::run().unwrap();
    let (one, other) = (chain(27_668, [1; 32]), chain(27_668, [2; 32]));
    let (attester, public, schedule) =
        attester(7, Address::from_bytes([0x61; 32]), one, "0.4.2", 0);
    schedule.observe(3);
    let object = attester.attest(3).unwrap();
    let policy = CrossCheckPolicy {
        transactions: Sampling { every: 0 },
        consensus_objects: AfterAccept,
    };
    let made = attestation::decode(&object).unwrap();
    let signature = AnySignature::from_bytes(SchemeId::MlDsa65, &made.signature).unwrap();
    for (chain, expected) in [(one, true), (other, false)] {
        let message = made.body.signing_message(&chain).unwrap();
        let ok = verify(
            &policy,
            InputKind::Transaction,
            &public,
            &message,
            &signature,
        );
        assert_eq!(ok, expected, "{chain:?}");
    }
}

#[test]
fn a_key_signs_only_the_rounds_it_is_active_in_and_only_near_the_round_the_forger_saw() {
    mldsa::selftest::run().unwrap();
    let (attester, _, schedule) = attester(
        7,
        Address::from_bytes([0x61; 32]),
        chain(27_668, [1; 32]),
        "0.4.2",
        10,
    );
    // No round seen: nothing is signed, whatever the window says.
    assert_eq!(attester.attest(10), Err(AttestError::RoundUnknown));
    schedule.observe(10);
    assert_eq!(attester.attest(9), Err(AttestError::NotActive { round: 9 }));
    assert!(
        attester.attest(10).is_ok(),
        "a pending key signs from the round it becomes active"
    );
    // The key is replaced at round 14: its window closes there.
    schedule.set(10, Some(14));
    schedule.observe(13);
    assert!(attester.attest(13).is_ok());
    assert_eq!(
        attester.attest(14),
        Err(AttestError::NotActive { round: 14 })
    );
    // With a round seen, the round, the one before it and the one after it are signed (the relay's
    // round moves at a block, and at a round start it asks for the round after the one the forger
    // saw: the first look the service takes at the relay's round comes later); a round two after
    // it never is (a relay that asks for a round it has not reached would lengthen the time a
    // silent validator stays counted), and neither is one more than one before it.
    schedule.set(0, None);
    schedule.observe(20);
    for round in [19, 20, 21] {
        assert!(attester.attest(round).is_ok(), "round {round}");
    }
    for round in [22, 23] {
        assert_eq!(
            attester.attest(round),
            Err(AttestError::Window { round, known: 20 })
        );
    }
    assert_eq!(
        attester.attest(18),
        Err(AttestError::Window {
            round: 18,
            known: 20
        })
    );
    assert_eq!(
        attester.attest(u32::MAX),
        Err(AttestError::Window {
            round: u32::MAX,
            known: 20
        })
    );
    // A signer whose key is not the link's is refused at the start.
    let (_trigger, shutdown) = ShutdownSignal::new();
    let other_key = signer(8).0;
    let wrong = Attester::new(
        NoLink,
        Address::from_bytes([0x61; 32]),
        other_key,
        chain(1, [1; 32]),
        "0.4.2".into(),
        Schedule::new(0),
        shutdown,
    );
    assert_eq!(wrong.err(), Some(AttestError::WrongKey));
    // A version outside the limits is no attestation.
    let (bad, _, seen) =
        self::attester(7, Address::from_bytes([0x61; 32]), chain(1, [1; 32]), "", 0);
    seen.observe(1);
    assert!(matches!(bad.attest(1), Err(AttestError::Object(_))));
}

/// By slot, the round of the relay's tip is signed when it is not above the round the forger saw,
/// however far behind it lies (a chain that has stood still); a tip round above the clock opens
/// nothing, the key must be active for the round, and without a tip (by height) the window alone
/// is left.
#[test]
fn the_round_of_the_relays_tip_is_signed_behind_the_clock_and_never_above_it() {
    mldsa::selftest::run().unwrap();
    let (attester, _, schedule) = attester(
        7,
        Address::from_bytes([0x61; 32]),
        chain(27_668, [1; 32]),
        "0.4.2",
        10,
    );
    schedule.observe_tip(Some(12));
    schedule.observe(40);
    assert_eq!(schedule.tip(), Some(12));
    assert!(attester.attest(12).is_ok(), "the round of the tip");
    for round in [11, 13, 37, 42] {
        assert_eq!(
            attester.attest(round),
            Err(AttestError::Window { round, known: 40 }),
            "round {round}"
        );
    }
    for round in [39, 40, 41] {
        assert!(attester.attest(round).is_ok(), "round {round}");
    }
    // A tip the key is not active in is not signed.
    schedule.observe_tip(Some(9));
    assert_eq!(attester.attest(9), Err(AttestError::NotActive { round: 9 }));
    // A tip above the forger's round opens nothing.
    schedule.observe_tip(Some(45));
    assert_eq!(
        attester.attest(45),
        Err(AttestError::Window {
            round: 45,
            known: 40
        })
    );
    // By height there is no tip round: the window alone.
    schedule.observe_tip(None);
    assert_eq!(schedule.tip(), None);
    assert_eq!(
        attester.attest(12),
        Err(AttestError::Window {
            round: 12,
            known: 40
        })
    );
}

/// The relay's answers: round 7 once, then nothing to attest; an acknowledgement for every post.
fn relay_answers() -> heartwood_p2p::testing::Answer {
    let asked = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    Arc::new(move |route, _| {
        use heartwood_p2p::testing::Reply;
        match route {
            RouteId::GetAttestationRequest => {
                let n = asked.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let request = match n {
                    0 => AttestationRequest::Round(7),
                    // A round far from any the forger saw: asked for, and not signed.
                    1 => AttestationRequest::Round(900_000),
                    _ => AttestationRequest::Idle,
                };
                Reply::Payload(internal::encode(&request))
            }
            RouteId::PostAttestation => Reply::Payload(b"true".to_vec()),
            _ => Reply::Silence,
        }
    })
}

#[tokio::test]
async fn over_a_link_the_attester_answers_a_request_with_a_post_and_refuses_a_far_round() {
    let key = link_key(21);
    let relay = Relay::start(120, Some(vec![key.identity.node_id()]), relay_answers()).await;
    let client = Arc::new(Client::new(options(vec![relay.host()]), vec![key.clone()]).unwrap());
    let link = client.key_link(0).unwrap();
    let (signer, public) = signer(21);
    assert_eq!(
        public,
        *key.identity.public_key(),
        "the TLS key and the signing key are one"
    );
    let chain = FACTS.chain;
    let schedule = Schedule::new(0);
    schedule.observe(7);
    let (trigger, shutdown) = ShutdownSignal::new();
    let mut attester = Attester::new(
        link,
        key.validator,
        signer,
        chain,
        VERSION.to_owned(),
        schedule,
        shutdown,
    )
    .unwrap();
    let task = tokio::spawn(async move { attester.run().await });
    until("a post", || relay.count(RouteId::PostAttestation) >= 1).await;
    // The far round was asked for after round 7: give the attester time to ask, and see no post.
    until("the far round to be asked", || {
        relay.count(RouteId::GetAttestationRequest) >= 3
    })
    .await;
    assert_eq!(
        relay.count(RouteId::PostAttestation),
        1,
        "only round 7 was posted"
    );
    let posts: Vec<_> = relay
        .requests()
        .into_iter()
        .filter(|(r, _)| *r == RouteId::PostAttestation)
        .collect();
    let post: AttestationPost = internal::decode(&posts[0].1).unwrap();
    let made = verified(&public, &chain, &post.attestation);
    assert_eq!(made.body.round, 7);
    assert_eq!(made.body.validator, [21; 32]);
    assert_eq!(made.body.version, VERSION);
    assert_eq!(
        relay.clients(),
        vec![key.identity.node_id()],
        "one link, the key's own"
    );
    trigger.trigger();
    tokio::time::timeout(Duration::from_secs(5), task)
        .await
        .expect("the attester ends")
        .unwrap();
    client.dispose();
}

/// A relay that is not ready yet answers its first requests with its graceful refusal (a relay
/// still syncing at start-up), then asks for round 7 and then has nothing to ask.
fn relay_answers_after_not_ready(refusals: usize) -> heartwood_p2p::testing::Answer {
    let asked = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    Arc::new(move |route, _| {
        use heartwood_p2p::testing::Reply;
        match route {
            RouteId::GetAttestationRequest => {
                let n = asked.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                if n < refusals {
                    return Reply::Error {
                        status: 499,
                        payload: br#"{"error":"Unknown","message":"App is not ready"}"#.to_vec(),
                    };
                }
                let request = match n - refusals {
                    0 => AttestationRequest::Round(7),
                    _ => AttestationRequest::Idle,
                };
                Reply::Payload(internal::encode(&request))
            }
            RouteId::PostAttestation => Reply::Payload(b"true".to_vec()),
            _ => Reply::Silence,
        }
    })
}

#[tokio::test]
async fn an_attester_asks_again_after_a_relay_that_is_not_ready_and_posts_once_it_is() {
    let key = link_key(22);
    let relay = Relay::start(
        121,
        Some(vec![key.identity.node_id()]),
        relay_answers_after_not_ready(2),
    )
    .await;
    let client = Arc::new(Client::new(options(vec![relay.host()]), vec![key.clone()]).unwrap());
    let link = client.key_link(0).unwrap();
    let (signer, public) = signer(22);
    let chain = FACTS.chain;
    let schedule = Schedule::new(0);
    schedule.observe(7);
    let (trigger, shutdown) = ShutdownSignal::new();
    let mut attester = Attester::new(
        link,
        key.validator,
        signer,
        chain,
        VERSION.to_owned(),
        schedule,
        shutdown,
    )
    .unwrap();
    let task = tokio::spawn(async move { attester.run().await });
    until("the refused requests", || {
        relay.count(RouteId::GetAttestationRequest) >= 2
    })
    .await;
    assert_eq!(
        relay.count(RouteId::PostAttestation),
        0,
        "nothing is posted while the relay is not ready"
    );
    until("a post once the relay is ready", || {
        relay.count(RouteId::PostAttestation) >= 1
    })
    .await;
    let posts: Vec<_> = relay
        .requests()
        .into_iter()
        .filter(|(r, _)| *r == RouteId::PostAttestation)
        .collect();
    let post: AttestationPost = internal::decode(&posts[0].1).unwrap();
    let made = verified(&public, &chain, &post.attestation);
    assert_eq!(made.body.round, 7);
    trigger.trigger();
    tokio::time::timeout(Duration::from_secs(5), task)
        .await
        .expect("the attester ends")
        .unwrap();
    client.dispose();
}

/// A link on which the relay asks once, for round 1, and then holds its poll as a relay does: the
/// shape of a relay's one request per round at the start of a chain. It keeps the requests it has
/// not yet handed out and the objects posted on it.
struct OneAsk {
    key: AnyPublicKey,
    unasked: Arc<std::sync::Mutex<Vec<u32>>>,
    posted: Arc<std::sync::Mutex<Vec<Vec<u8>>>>,
}

impl AttestLink for OneAsk {
    fn presents(&self) -> AnyPublicKey {
        self.key.clone()
    }

    fn failed(&self) {}

    async fn select(&self) -> Result<(), RelayError> {
        Ok(())
    }

    async fn attestation_request(&self) -> Result<AttestationRequest, RelayError> {
        let next = self.unasked.lock().unwrap().pop();
        if let Some(round) = next {
            return Ok(AttestationRequest::Round(round));
        }
        tokio::time::sleep(Duration::from_secs(3_600)).await;
        Ok(AttestationRequest::Idle)
    }

    async fn post_attestation(&self, attestation: Vec<u8>) -> Result<(), RelayError> {
        self.posted.lock().unwrap().push(attestation);
        Ok(())
    }
}

#[tokio::test(start_paused = true)]
async fn a_relay_asking_once_at_the_start_gets_an_attestation_for_round_1_from_every_forger() {
    mldsa::selftest::run().unwrap();
    let chain = chain(27_668, [1; 32]);
    let (trigger, shutdown) = ShutdownSignal::new();
    let mut forgers = Vec::new();
    let mut tasks = Vec::new();
    for n in 1_u8..=10 {
        let (signer, public) = signer(n);
        let schedule = Schedule::new(0);
        let unasked = Arc::new(std::sync::Mutex::new(vec![1_u32]));
        let posted = Arc::new(std::sync::Mutex::new(Vec::new()));
        let link = OneAsk {
            key: public.clone(),
            unasked: unasked.clone(),
            posted: posted.clone(),
        };
        let mut attester = Attester::new(
            link,
            Address::from_bytes([0x40 + n; 32]),
            signer,
            chain,
            "0.4.2".to_owned(),
            schedule.clone(),
            shutdown.clone(),
        )
        .unwrap();
        tasks.push(tokio::spawn(async move { attester.run().await }));
        forgers.push((n, public, schedule, unasked, posted));
    }
    // The forgers' schedules have not seen the chain's round when the relay is ready to ask: the
    // forger service takes its first look at the round a little after the attesters start.
    tokio::time::sleep(Duration::from_secs(5)).await;
    for (n, _, _, unasked, posted) in &forgers {
        assert_eq!(
            *unasked.lock().unwrap(),
            vec![1],
            "forger {n}: the attester has answered no request before its schedule saw the round"
        );
        assert!(posted.lock().unwrap().is_empty(), "forger {n}");
    }
    for (_, _, schedule, _, _) in &forgers {
        schedule.observe(1);
    }
    tokio::time::sleep(Duration::from_secs(5)).await;
    for (n, public, _, unasked, posted) in &forgers {
        assert!(unasked.lock().unwrap().is_empty(), "forger {n} was asked");
        let posted = posted.lock().unwrap();
        assert_eq!(posted.len(), 1, "forger {n} posted one attestation");
        let made = verified(public, &chain, &posted[0]);
        assert_eq!(made.body.round, 1, "forger {n}");
        assert_eq!(made.body.validator, [0x40 + n; 32], "forger {n}");
    }
    trigger.trigger();
    for task in tasks {
        tokio::time::timeout(Duration::from_secs(5), task)
            .await
            .expect("the attester ends")
            .unwrap();
    }
}

/// How long the scripted relay holds a poll that has nothing to ask.
const HOLD: Duration = Duration::from_secs(4);

/// A link on which the relay asks for each round in `unasked` once, in order, and otherwise holds
/// its poll for [`HOLD`] and answers that it asks for nothing, as a relay does once it has asked
/// the link for its round. It keeps the objects posted on it. It presents the key of the seed 7.
#[derive(Clone)]
struct Asks {
    unasked: Arc<std::sync::Mutex<std::collections::VecDeque<u32>>>,
    posted: Arc<std::sync::Mutex<Vec<Vec<u8>>>>,
}

impl Asks {
    fn new() -> Asks {
        Asks {
            unasked: Arc::default(),
            posted: Arc::default(),
        }
    }

    fn ask(&self, round: u32) {
        self.unasked.lock().unwrap().push_back(round);
    }

    fn posted(&self) -> Vec<Vec<u8>> {
        self.posted.lock().unwrap().clone()
    }
}

impl AttestLink for Asks {
    fn presents(&self) -> AnyPublicKey {
        signer(7).1
    }

    fn failed(&self) {}

    async fn select(&self) -> Result<(), RelayError> {
        Ok(())
    }

    async fn attestation_request(&self) -> Result<AttestationRequest, RelayError> {
        let next = self.unasked.lock().unwrap().pop_front();
        if let Some(round) = next {
            return Ok(AttestationRequest::Round(round));
        }
        tokio::time::sleep(HOLD).await;
        Ok(AttestationRequest::Idle)
    }

    async fn post_attestation(&self, attestation: Vec<u8>) -> Result<(), RelayError> {
        self.posted.lock().unwrap().push(attestation);
        Ok(())
    }
}

/// A running attester of the key of the seed 7 over `link`, the schedule it signs by, and a second
/// attester of the same key on the same schedule that the test asks itself: the judgement of
/// `attest` at that moment.
fn running(
    link: Asks,
    shutdown: ShutdownSignal,
) -> (tokio::task::JoinHandle<()>, Arc<Schedule>, Attester<NoLink>) {
    let validator = Address::from_bytes([0x61; 32]);
    let chain = chain(27_668, [1; 32]);
    let schedule = Schedule::new(0);
    let mut attester = Attester::new(
        link,
        validator,
        signer(7).0,
        chain,
        "0.4.2".to_owned(),
        schedule.clone(),
        shutdown.clone(),
    )
    .unwrap();
    let judge = Attester::new(
        NoLink,
        validator,
        signer(7).0,
        chain,
        "0.4.2".to_owned(),
        schedule.clone(),
        shutdown,
    )
    .unwrap();
    (
        tokio::spawn(async move { attester.run().await }),
        schedule,
        judge,
    )
}

/// The rounds of the objects posted on `link`, each verified under the key of the seed 7.
fn posted_rounds(link: &Asks) -> Vec<u32> {
    let chain = chain(27_668, [1; 32]);
    (link.posted().iter())
        .map(|object| verified(&signer(7).1, &chain, object).body.round)
        .collect()
}

/// A relay that is still catching up asks for the round of its tip once, after the forger last
/// looked at it: the forger knows an older tip, and the round is refused for its window. The relay
/// does not ask again for that round. The attester keeps it and judges it again after each poll
/// that asks for nothing: once the forger has seen that tip, it is signed and posted, once.
#[tokio::test(start_paused = true)]
async fn a_round_refused_for_its_window_while_the_relay_catches_up_is_signed_once_its_tip_is_seen()
{
    mldsa::selftest::run().unwrap();
    let link = Asks::new();
    let (trigger, shutdown) = ShutdownSignal::new();
    let (task, schedule, judge) = running(link.clone(), shutdown);
    // A chain that has stood still: the forger's clock is in round 102, the relay's tip was in
    // round 1 at the forger's last look, and the relay has since caught up to a block in round 2.
    schedule.observe_tip(Some(1));
    schedule.observe(102);
    link.ask(2);
    tokio::time::sleep(HOLD * 5).await;
    assert!(link.unasked.lock().unwrap().is_empty(), "round 2 was asked");
    assert_eq!(
        judge.attest(2),
        Err(AttestError::Window {
            round: 2,
            known: 102
        })
    );
    assert!(
        link.posted().is_empty(),
        "round 2 is refused for its window"
    );
    // The forger's next look at the relay: its tip is in round 2.
    schedule.observe_tip(Some(2));
    schedule.observe(102);
    assert!(judge.attest(2).is_ok());
    tokio::time::sleep(HOLD * 3).await;
    assert_eq!(posted_rounds(&link), vec![2], "round 2, once it is signed");
    tokio::time::sleep(HOLD * 5).await;
    assert_eq!(posted_rounds(&link), vec![2], "and only once");
    trigger.trigger();
    tokio::time::timeout(Duration::from_secs(5), task)
        .await
        .expect("the attester ends")
        .unwrap();
}

/// A new request replaces the kept round, and only a refusal for the window keeps a round: a round
/// refused because the key is not active for it is not kept, and a kept round that the key is no
/// longer active for when it is judged again is dropped.
#[tokio::test(start_paused = true)]
async fn a_new_request_replaces_the_kept_round_and_only_a_refusal_for_its_window_keeps_one() {
    mldsa::selftest::run().unwrap();
    let link = Asks::new();
    let (trigger, shutdown) = ShutdownSignal::new();
    let (task, schedule, judge) = running(link.clone(), shutdown);
    schedule.observe_tip(Some(1));
    schedule.observe(102);
    link.ask(2);
    tokio::time::sleep(HOLD * 2).await;
    link.ask(3);
    tokio::time::sleep(HOLD * 2).await;
    // Round 2 would be signed now, but round 3 has replaced it.
    schedule.observe_tip(Some(2));
    assert!(judge.attest(2).is_ok());
    tokio::time::sleep(HOLD * 3).await;
    assert!(link.posted().is_empty(), "round 2 was replaced by round 3");
    schedule.observe_tip(Some(3));
    tokio::time::sleep(HOLD * 3).await;
    assert_eq!(posted_rounds(&link), vec![3]);
    // A round the key is not active for is not kept.
    schedule.set(10, None);
    schedule.observe_tip(Some(5));
    link.ask(5);
    tokio::time::sleep(HOLD * 2).await;
    assert_eq!(judge.attest(5), Err(AttestError::NotActive { round: 5 }));
    schedule.set(0, None);
    assert!(judge.attest(5).is_ok());
    tokio::time::sleep(HOLD * 3).await;
    assert_eq!(posted_rounds(&link), vec![3], "round 5 was not kept");
    // A kept round that is no longer active when it is judged again is dropped.
    schedule.observe_tip(Some(1));
    link.ask(6);
    tokio::time::sleep(HOLD * 2).await;
    schedule.set(0, Some(6));
    tokio::time::sleep(HOLD * 3).await;
    schedule.set(0, None);
    schedule.observe_tip(Some(6));
    assert!(judge.attest(6).is_ok());
    tokio::time::sleep(HOLD * 3).await;
    assert_eq!(posted_rounds(&link), vec![3], "round 6 was dropped");
    trigger.trigger();
    tokio::time::timeout(Duration::from_secs(5), task)
        .await
        .expect("the attester ends")
        .unwrap();
}

/// A kept round is signed only when `attest` signs it at that moment: for rounds near the clock,
/// behind it, ahead of it and far ahead of it, asked for once while the forger knows an older tip,
/// and then through looks that move the tip and the clock (no tip, by height; the next round's
/// tip; a tip above the clock; a clock far behind), every post falls in a step in which the same
/// judgement passes, names the round asked for and verifies; the round is posted once, at the
/// latest when the forger sees it as the relay's tip, and a round far ahead of the clock never.
#[tokio::test(start_paused = true)]
async fn a_kept_round_is_signed_only_when_the_same_judgement_passes() {
    mldsa::selftest::run().unwrap();
    for round in [
        1,
        2,
        50,
        100,
        101,
        102,
        103,
        104,
        105,
        200,
        900_000,
        u32::MAX,
    ] {
        let link = Asks::new();
        let (trigger, shutdown) = ShutdownSignal::new();
        let (task, schedule, judge) = running(link.clone(), shutdown);
        schedule.observe_tip(Some(1));
        schedule.observe(102);
        link.ask(round);
        let steps: [(Option<u32>, u32); 7] = [
            (Some(1), 102),
            (Some(1), 102),
            (None, 102),
            (Some(round.saturating_add(1)), 102),
            (Some(round), round.saturating_sub(2)),
            (Some(1), 3),
            (Some(round), round.max(102)),
        ];
        let mut before = 0;
        for (n, (tip, clock)) in steps.into_iter().enumerate() {
            if n > 0 {
                schedule.observe_tip(tip);
                schedule.observe(clock);
            }
            tokio::time::sleep(HOLD * 3).await;
            let rounds = posted_rounds(&link);
            assert!(rounds.len() <= 1, "round {round}: posted {rounds:?}");
            assert!(rounds.iter().all(|r| *r == round), "round {round}");
            if rounds.len() > before {
                assert!(
                    judge.attest(round).is_ok(),
                    "round {round}: posted in step {n}, where attest refuses it"
                );
            }
            if judge.attest(round).is_err() {
                assert_eq!(rounds.len(), before, "round {round}, step {n}");
            }
            before = rounds.len();
        }
        assert_eq!(before, 1, "round {round}: posted once in the end");
        trigger.trigger();
        tokio::time::timeout(Duration::from_secs(5), task)
            .await
            .expect("the attester ends")
            .unwrap();
    }
    // A round far ahead of the clock, kept, through every look in which the clock stays below it.
    let link = Asks::new();
    let (trigger, shutdown) = ShutdownSignal::new();
    let (task, schedule, judge) = running(link.clone(), shutdown);
    schedule.observe_tip(Some(1));
    schedule.observe(102);
    link.ask(104);
    for (tip, clock) in [
        (Some(104), 102),
        (None, 102),
        (Some(105), 102),
        (Some(104), 1),
    ] {
        schedule.observe_tip(tip);
        schedule.observe(clock);
        tokio::time::sleep(HOLD * 3).await;
        assert!(judge.attest(104).is_err());
        assert!(link.posted().is_empty(), "tip {tip:?}, clock {clock}");
    }
    trigger.trigger();
    tokio::time::timeout(Duration::from_secs(5), task)
        .await
        .expect("the attester ends")
        .unwrap();
}
