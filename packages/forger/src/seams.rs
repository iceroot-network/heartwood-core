//! The seams between the forger's parts: each trait is implemented by one part and called by
//! another, so every part can be tested against fakes of its neighbours.
//!
//! | Trait | Implemented by | Called by |
//! |---|---|---|
//! | [`RelayLink`] | [`crate::client::Client`] (a scripted relay in tests) | the slot loop |
//! | [`AttestLink`] | [`crate::client::KeyLink`] (a scripted relay in tests) | the attester |
//!
//! The link's methods return `Send` futures, as the component's lifecycle requires; the forger
//! runs them on one current-thread runtime. The small types the parts share are here too.

use std::future::Future;
use std::time::Duration;

use heartwood_crypto::blocks::BlockId;
use heartwood_kernel::Event;
use heartwood_p2p_wire::RouteId;
use heartwood_p2p_wire::codecs::peer::StatusReply;
use heartwood_p2p_wire::internal::finality_view::FinalityView as WireFinalityView;
use heartwood_p2p_wire::internal::{AttestationRequest, CurrentRound, NetworkState};
use heartwood_primitives::Address;
use heartwood_primitives::mldsa::AnyPublicKey;
use serde_json::{Value, json};
use tokio::sync::watch;
use tokio::time::Instant;

use crate::errors::RelayError;

/// When a relay call gives up, on tokio's clock (which the tests pause). A call past its
/// deadline fails as a [`RelayError::Communication`], as the reference's own failures count.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Deadline(pub Instant);

impl Deadline {
    /// The deadline `timeout` from now (now itself if the sum overflowed, which no call's timeout
    /// comes near).
    pub fn after(timeout: Duration) -> Deadline {
        let now = Instant::now();
        Deadline(now.checked_add(timeout).unwrap_or(now))
    }

    /// The time left before the deadline: zero when it is now or past.
    pub fn remaining(&self) -> Duration {
        self.0.saturating_duration_since(Instant::now())
    }
}

/// The pool's transactions for a block, as `getUnconfirmedTransactions` answers the forger.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ForgingTransactions {
    /// The number of transactions in the relay's pool.
    pub pool_size: u32,
    /// The collated transactions' bytes, in the collator's order.
    pub transactions: Vec<Vec<u8>>,
}

/// An event the forger sends its relay (`emitEvent`): the reference's four forger events.
#[derive(Debug, Clone, PartialEq)]
pub enum ForgerEvent {
    /// `forger.started`, once the first round is loaded: `{activeValidators: [address...]}`,
    /// every validator of the forger.
    Started {
        /// The forger's validators' addresses, in their text form.
        active_validators: Vec<String>,
    },
    /// `forger.failed`, when a slot check fails with an error that is not a relay's:
    /// `{error: message}`.
    Failed {
        /// The error's message.
        error: String,
    },
    /// `block.forged`, after a block was posted: the block's header data.
    BlockForged {
        /// The header data, as `block.getHeader()` writes it.
        header: Value,
    },
}

impl ForgerEvent {
    /// The event's name, as the relay dispatches it.
    pub fn name(&self) -> &'static str {
        let event = match self {
            ForgerEvent::Started { .. } => Event::ForgerStarted,
            ForgerEvent::Failed { .. } => Event::ForgerFailed,
            ForgerEvent::BlockForged { .. } => Event::BlockForged,
        };
        event.name()
    }

    /// The event's body.
    pub fn body(&self) -> Value {
        match self {
            ForgerEvent::Started { active_validators } => {
                json!({ "activeValidators": active_validators })
            }
            ForgerEvent::Failed { error } => json!({ "error": error }),
            ForgerEvent::BlockForged { header } => header.clone(),
        }
    }
}

/// The forger's calls to its selected relay: the reference's client, with a deadline on every
/// call ([`crate::deadlines`]).
///
/// `get_round`, `get_slot_number` and `sync_with_network` select a host first; the other calls
/// reuse the host last selected.
pub trait RelayLink: Send + Sync {
    /// `getCurrentRound`.
    fn get_round(&self) -> impl Future<Output = Result<CurrentRound, RelayError>> + Send;

    /// `getSlotNumber`: the slot of `timestamp` (seconds after the epoch), or of the relay's now.
    fn get_slot_number(
        &self,
        timestamp: Option<i64>,
        deadline: Deadline,
    ) -> impl Future<Output = Result<i64, RelayError>> + Send;

    /// `getNetworkState`, read as `NetworkState.parse` reads it; `log` on a slot's first attempt.
    fn get_network_state(
        &self,
        log: bool,
        deadline: Deadline,
    ) -> impl Future<Output = Result<NetworkState, RelayError>> + Send;

    /// `getStatus`, with the forger's headers.
    fn get_status(
        &self,
        deadline: Deadline,
    ) -> impl Future<Output = Result<StatusReply, RelayError>> + Send;

    /// `getUnconfirmedTransactions`, with the forger's headers; `None` for an empty answer.
    fn get_transactions(
        &self,
        deadline: Deadline,
    ) -> impl Future<Output = Result<Option<ForgingTransactions>, RelayError>> + Send;

    /// `getOwnLatest`: the height of the latest block of `validator` on the relay's current chain,
    /// 0 when it has none. The default is a relay that does not serve the route: the call fails,
    /// and a forger that needs the height signs nothing.
    fn get_own_latest(
        &self,
        validator: &Address,
        deadline: Deadline,
    ) -> impl Future<Output = Result<u32, RelayError>> + Send {
        let _ = (validator, deadline);
        async { Err(RelayError::not_served(RouteId::GetOwnLatest)) }
    }

    /// `getFinalityView`: the relay's tip, expected `maxHeightPrevoted` and finalized height on its
    /// current chain, and the latest block of each of `validators` (at most one for each seat, all
    /// distinct), in the order given. The default is a relay that does not serve the route: the
    /// call fails. Before the finality fields are lifted a failed call is a relay without a view;
    /// from the lift the forger does not forge without one.
    fn finality_view(
        &self,
        validators: &[Address],
        deadline: Deadline,
    ) -> impl Future<Output = Result<WireFinalityView, RelayError>> + Send {
        let _ = (validators, deadline);
        async { Err(RelayError::not_served(RouteId::GetFinalityView)) }
    }

    /// The block at `height` on the relay's current chain, as `getBlocks` serialises it, `None`
    /// when the relay has no block at that height. The default is a relay that does not serve it.
    fn get_block(
        &self,
        height: u32,
        deadline: Deadline,
    ) -> impl Future<Output = Result<Option<Vec<u8>>, RelayError>> + Send {
        let _ = (height, deadline);
        async { Err(RelayError::not_served(RouteId::GetBlocks)) }
    }

    /// `postBlock` of `bytes`, a block with its transactions; a failure is logged ("Broadcast block
    /// failed: ..."), not returned.
    fn broadcast_block(&self, bytes: &[u8], deadline: Deadline) -> impl Future<Output = ()> + Send;

    /// `syncBlockchain`: a failed call is logged ("Could not sync check: ..."); a host selection
    /// that finds no ready host is returned, as it leaves the reference's slot check.
    fn sync_with_network(&self) -> impl Future<Output = Result<(), RelayError>> + Send;

    /// `emitEvent`, sent only when some host's address is a loopback address of this machine
    /// ([`crate::client::is_local`]), to the selected host; otherwise, and on a failure, an error
    /// line is logged.
    fn emit_event(&self, event: ForgerEvent) -> impl Future<Output = ()> + Send;

    /// The relay refused the round for this forger's protocol version at the next block: make the
    /// links again with a hello that states the facts at the relay's tip now, since a hello states
    /// the one activation above the tip it was made at. Whether the relay's tip was learned: when it
    /// was not, the next refusal tries again. Nothing to do (true) by default.
    fn relink(&self) -> impl Future<Output = bool> + Send {
        async { true }
    }

    /// The relay last selected is alive but of no use to the slot loop (its round is far from the
    /// forger's clock, or its answers leave every attempt out of sync): the next selection takes
    /// the next relay that is ready for a while. Nothing to do by default.
    fn pass_over(&self) {}

    /// How many relays the link holds. One by default: the slot loop then reads a relay's network
    /// state in the validators' own slots alone.
    fn relays(&self) -> usize {
        1
    }

    /// The relay last selected, as the operator knows it (`host:port`), for the lines that say
    /// where an answer came from. Unknown by default.
    fn relay_name(&self) -> Option<String> {
        None
    }

    /// Close every session to the relays and stop reconnecting (the reference's `dispose`): the
    /// relays count none of the forger's validators as linked.
    fn dispose(&self);
}

/// The attestation routes, on the link of one consensus key.
pub trait AttestLink: Send + Sync {
    /// The key the link presents as its TLS client key.
    fn presents(&self) -> AnyPublicKey;

    /// The last call on this link failed, or was not answered as a relay that works answers: the
    /// next [`AttestLink::select`] prefers another relay for a while, and uses this one again only
    /// when no other is ready.
    fn failed(&self);

    /// Select the relay this key's link uses: the first relay, in order, where the key's session
    /// is ready. A key whose sessions are down on the relay the other keys use moves to the next
    /// alone.
    fn select(&self) -> impl Future<Output = Result<(), RelayError>> + Send;

    /// `getAttestationRequest`: the long poll for the round to attest, on this key's link.
    fn attestation_request(
        &self,
    ) -> impl Future<Output = Result<AttestationRequest, RelayError>> + Send;

    /// `postAttestation`: the signed attestation object.
    fn post_attestation(
        &self,
        attestation: Vec<u8>,
    ) -> impl Future<Output = Result<(), RelayError>> + Send;
}

/// A block a validator signed for a slot, as the signing record keeps it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Signed {
    /// The block's height.
    pub height: u32,
    /// The block's slot.
    pub slot: i64,
    /// The block's id.
    pub id: BlockId,
    /// The block with its transactions, as `postBlock` sends it.
    pub bytes: Vec<u8>,
}

/// What the signer gave for a slot: a block signed now, or the one signed for the slot before.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SignedOutcome {
    /// A new block, recorded before it is returned.
    New(Signed),
    /// The block already recorded for this key and slot, to be sent again as it is.
    Resent(Signed),
}

impl SignedOutcome {
    /// The block to send.
    pub fn signed(&self) -> &Signed {
        match self {
            SignedOutcome::New(signed) | SignedOutcome::Resent(signed) => signed,
        }
    }
}

/// Asks the forger's tasks to stop: the slot loop stops scheduling, an in-flight `postBlock` runs
/// to its deadline, and the attester ends its poll.
#[derive(Debug)]
pub struct ShutdownTrigger(watch::Sender<bool>);

/// What the forger's tasks watch for a shutdown. Clones watch the same trigger.
#[derive(Debug, Clone)]
pub struct ShutdownSignal(watch::Receiver<bool>);

impl ShutdownSignal {
    /// A trigger and the signal it sets.
    pub fn new() -> (ShutdownTrigger, ShutdownSignal) {
        let (sender, receiver) = watch::channel(false);
        (ShutdownTrigger(sender), ShutdownSignal(receiver))
    }

    /// Whether a shutdown was asked for.
    pub fn is_requested(&self) -> bool {
        *self.0.borrow()
    }

    /// Wait until a shutdown is asked for, or its trigger is dropped.
    pub async fn requested(&mut self) {
        let _ = self.0.wait_for(|requested| *requested).await;
    }
}

impl ShutdownTrigger {
    /// Ask for the shutdown.
    pub fn trigger(&self) {
        self.0.send_replace(true);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn events_have_the_reference_names_and_bodies() {
        let started = ForgerEvent::Started {
            active_validators: vec!["02aa".into()],
        };
        assert_eq!(started.name(), "forger.started");
        assert_eq!(started.body(), json!({"activeValidators": ["02aa"]}));
        let failed = ForgerEvent::Failed {
            error: "boom".into(),
        };
        assert_eq!(failed.name(), "forger.failed");
        assert_eq!(failed.body(), json!({"error": "boom"}));
        let block = ForgerEvent::BlockForged {
            header: json!({"height": 2}),
        };
        assert_eq!(
            (block.name(), block.body()),
            ("block.forged", json!({"height": 2}))
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_shutdown_reaches_every_clone_and_a_deadline_runs_out() {
        let (trigger, signal) = ShutdownSignal::new();
        let mut clone = signal.clone();
        assert!(!signal.is_requested());
        let deadline = Deadline::after(Duration::from_secs(2));
        tokio::time::sleep(Duration::from_millis(500)).await;
        assert_eq!(deadline.remaining(), Duration::from_millis(1_500));
        trigger.trigger();
        clone.requested().await;
        assert!(signal.is_requested());
        tokio::time::sleep(Duration::from_secs(2)).await;
        assert_eq!(deadline.remaining(), Duration::ZERO);
    }
}
