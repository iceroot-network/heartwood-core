//! The forger's attestations: on request of a relay, over a validator's authenticated link, the
//! forger signs an attestation (`docs/spec/wire.md`, "Online attestation, version 2") with the
//! consensus key that is active for the round. The relay asks once a round, per hosted validator,
//! on the link of the validator's key, so an [`Attester`] serves one key.
//!
//! The object is [`heartwood_p2p_wire::attestation`]'s: the validator's address, the round and the
//! software version, signed under the attestation tag with the chain's id and genesis hash, so a
//! signature made for one chain verifies on no other. The attester signs only for its own key and
//! only for a round that key is active in (a pending key signs from the round in which it becomes
//! active), and refuses a round far from the one the forger last saw (the round before, that round
//! and the next are signed), and every round while it has seen none, so that a relay cannot
//! collect signatures for rounds well ahead of the chain: the round after the one seen is the
//! relay's own at a round start, when the forger has not yet looked at the relay's round again.
//! By slot it also signs the round of the relay's tip, when that round is not above the one it saw:
//! the relay asks for the round of its tip, and after a standstill of more than a round that round
//! is behind the forger's clock for as long as no block comes.
//! Nothing here depends on the signing record: an attestation is not a block, and a second one for
//! the same round is harmless.
//!
//! The relay asks each link once a round and does not ask again in that round. The attester
//! therefore takes no request until the forger's schedule has seen the chain's round: a request
//! taken earlier would be declined as unknown and the validator would go a round without a mark.
//! For the same reason a round refused only for its window is kept: a relay that catches up asks
//! for the round of its tip before the forger has looked at that tip. The kept round is judged
//! again, by [`Attester::attest`] unchanged, after each poll that asks for nothing, and signed
//! once that judgement passes; a new request replaces it, and any other refusal or a failed call
//! drops it.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use heartwood_kernel::{debug, warning};
use heartwood_p2p_wire::attestation::{self, Attestation, AttestationBody};
use heartwood_p2p_wire::internal::AttestationRequest;
use heartwood_primitives::{Address, ChainIdentity};
use tokio::sync::Notify;
use tokio::time::Instant;

use crate::deadlines::POLL_FLOOR;
use crate::errors::AttestError;
use crate::key_signer::KeySigner;
use crate::seams::{AttestLink, ShutdownSignal};

/// How long the attester waits after a failed call before it asks again.
const RETRY_PAUSE: Duration = Duration::from_secs(2);
/// A round more than this before the round the forger last saw is not signed.
const ROUND_WINDOW: u32 = 1;
/// A round more than this after the round the forger last saw is not signed. The relay's round
/// moves at a block, and the forger learns it from its next look at the relay's round: at a round
/// start the relay asks for the round after the one the forger saw. One round ahead is therefore
/// the relay's own, not a round that has not come; a second is.
const AHEAD_WINDOW: u32 = 1;
/// A refusal is told to the operator at most this often.
const TELL_EVERY: Duration = Duration::from_secs(60);
/// The stored form of "no round seen yet".
const NONE: u64 = u64::MAX;

/// When a key signs, and the round the forger last saw. The forger's service keeps one per key
/// and moves it with the rounds the relay reports: a pending key's window opens at the round in
/// which it becomes active, and the key it replaces closes there. Until the service has called
/// [`Schedule::observe`] once, no round is signed: the attester cannot tell a round that has come
/// from one that has not. The round the service observes is the relay's (it is pinned, and the
/// forger trusts it with its blocks), so the window bounds a mistake and a relay that is wrong, not
/// a relay that lies: a service with a second source of the round feeds that one.
#[derive(Debug)]
pub struct Schedule {
    /// The rounds the key is active for: from, up to but not including until.
    window: Mutex<(u32, Option<u32>)>,
    seen: AtomicU64,
    /// The round of the relay's tip at the forger's last look, by slot only.
    tip: AtomicU64,
    /// Woken when the forger first sees a round.
    first: Notify,
}

impl Schedule {
    /// A key active from round `from` on, with no end and no round seen.
    pub fn new(from: u32) -> Arc<Schedule> {
        Arc::new(Schedule {
            window: Mutex::new((from, None)),
            seen: AtomicU64::new(NONE),
            tip: AtomicU64::new(NONE),
            first: Notify::new(),
        })
    }

    /// The key is active for the rounds from `from` up to, not including, `until`. Both ends move
    /// together: a reader sees the old window or the new one.
    pub fn set(&self, from: u32, until: Option<u32>) {
        *self.window.lock().unwrap_or_else(PoisonError::into_inner) = (from, until);
    }

    /// The forger saw the chain in `round`.
    pub fn observe(&self, round: u32) {
        self.seen.store(u64::from(round), Ordering::Release);
        self.first.notify_waiters();
    }

    /// The relay's tip is in `round` (by slot; `None` by height). The service tells it before the
    /// round of the same look ([`Schedule::observe`]).
    pub fn observe_tip(&self, round: Option<u32>) {
        self.tip
            .store(round.map_or(NONE, u64::from), Ordering::Release);
    }

    /// The round of the relay's tip at the forger's last look, if any.
    pub fn tip(&self) -> Option<u32> {
        u32::try_from(self.tip.load(Ordering::Acquire)).ok()
    }

    /// Returns once the forger has seen a round: at once when it has, otherwise when
    /// [`Schedule::observe`] is first called.
    pub async fn seen_once(&self) {
        let woken = self.first.notified();
        tokio::pin!(woken);
        // Registered before the check, so that an observation between the two is not missed.
        woken.as_mut().enable();
        if self.seen().is_none() {
            woken.await;
        }
    }

    /// Whether the key is active for `round`.
    pub fn is_active(&self, round: u32) -> bool {
        let (from, until) = *self.window.lock().unwrap_or_else(PoisonError::into_inner);
        round >= from && until.is_none_or(|until| round < until)
    }

    /// The round the forger last saw, if any.
    pub fn seen(&self) -> Option<u32> {
        u32::try_from(self.seen.load(Ordering::Acquire)).ok()
    }
}

/// The forger's attester for one consensus key.
pub struct Attester<L> {
    link: L,
    validator: Address,
    signer: Arc<dyn KeySigner>,
    chain: ChainIdentity,
    version: String,
    schedule: Arc<Schedule>,
    shutdown: ShutdownSignal,
    /// When the operator was last told of a refusal.
    told: Mutex<Option<Instant>>,
    /// The round last asked for, when it was refused only for its window.
    kept: Mutex<Option<u32>>,
}

impl<L: AttestLink> Attester<L> {
    /// An attester over `link`, the link of `signer`'s key, which is the consensus key of
    /// `validator`: it signs for `chain` with the software `version`, in the rounds `schedule`
    /// gives, and ends with `shutdown`. [`AttestError::WrongKey`] when the signer's key is not the
    /// key the link presents.
    pub fn new(
        link: L,
        validator: Address,
        signer: Arc<dyn KeySigner>,
        chain: ChainIdentity,
        version: String,
        schedule: Arc<Schedule>,
        shutdown: ShutdownSignal,
    ) -> Result<Attester<L>, AttestError> {
        if signer.public_key() != link.presents() {
            return Err(AttestError::WrongKey);
        }
        Ok(Attester {
            link,
            validator,
            signer,
            chain,
            version,
            schedule,
            shutdown,
            told: Mutex::new(None),
            kept: Mutex::new(None),
        })
    }

    /// The attestation object for `round`, signed by the key: [`AttestError::NotActive`] when the
    /// key is not active for the round, [`AttestError::RoundUnknown`] while the forger has seen no
    /// round and [`AttestError::Window`] when the round is more than one after the round it last saw or
    /// more than one before it, unless it is the round of the relay's tip and not above the round
    /// seen ([`Schedule::tip`]).
    pub fn attest(&self, round: u32) -> Result<Vec<u8>, AttestError> {
        if !self.schedule.is_active(round) {
            return Err(AttestError::NotActive { round });
        }
        let known = self.schedule.seen().ok_or(AttestError::RoundUnknown)?;
        let near = round.saturating_sub(known) <= AHEAD_WINDOW
            && known.saturating_sub(round) <= ROUND_WINDOW;
        let tip = self.schedule.tip() == Some(round) && round <= known;
        if !near && !tip {
            return Err(AttestError::Window { round, known });
        }
        let body = AttestationBody {
            validator: *self.validator.as_bytes(),
            round,
            version: self.version.clone(),
        };
        let message = body.signing_message(&self.chain)?;
        let signature = self.signer.sign(&message)?;
        let signature = signature.as_bytes().to_vec();
        Ok(attestation::encode(&Attestation { body, signature })?)
    }

    /// Serve attestation requests until the shutdown: select a relay for the key, poll for the
    /// round to attest (or judge the kept round again), sign it and post the object. A failed call
    /// is logged (the same failure at most once a minute) and asked again after a pause; a poll
    /// answered "nothing" is asked again at once, never faster than [`POLL_FLOOR`].
    pub async fn run(&mut self) {
        let mut shutdown = self.shutdown.clone();
        tokio::select! {
            () = shutdown.requested() => {}
            () = self.serve() => {}
        }
    }

    /// A failure is told when its text is new, or after [`TELL_EVERY`] of the same one.
    async fn serve(&self) {
        let mut last: Option<(String, Instant)> = None;
        loop {
            let started = Instant::now();
            if let Err(failure) = self.once().await {
                if (last.as_ref()).is_none_or(|(t, at)| *t != failure || at.elapsed() >= TELL_EVERY)
                {
                    warning!("Attestation: {failure}");
                    last = Some((failure, Instant::now()));
                }
                tokio::time::sleep(RETRY_PAUSE).await;
                continue;
            }
            let spent = started.elapsed();
            if spent < POLL_FLOOR {
                tokio::time::sleep(POLL_FLOOR.saturating_sub(spent)).await;
            }
        }
    }

    /// One poll and, when the relay asked for a round, its attestation; after a poll that asks for
    /// nothing, the kept round's, when the same judgement now signs it. The poll is not made before
    /// the forger has seen the chain's round. A failed call on the link tells the link, which
    /// passes the relay over; a failed selection does not.
    async fn once(&self) -> Result<(), String> {
        // The relay asks a link once a round: a request answered while the forger has seen no round
        // would be declined and not asked again until the next round, so none is taken before it
        // has.
        self.schedule.seen_once().await;
        // Taken before the calls: a failed one drops it and a new request replaces it.
        let kept = self
            .kept
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        self.link.select().await.map_err(|e| e.to_string())?;
        let linked = |failure: crate::errors::RelayError| {
            self.link.failed();
            failure.to_string()
        };
        let (round, asked) = match self.link.attestation_request().await.map_err(linked)? {
            AttestationRequest::Idle => match kept {
                Some(round) => (round, false),
                None => return Ok(()),
            },
            AttestationRequest::Round(round) => (round, true),
        };
        let object = match self.attest(round) {
            Ok(object) => object,
            // A refusal is the attester's answer, not a failure of the link: nothing is posted. The
            // relay does not ask again for the round, so one refused only for its window is kept
            // for the next look. A refusal of a request is told to the operator, since a forger
            // that never attests misses its validator's mark.
            Err(refusal) => {
                if matches!(refusal, AttestError::Window { .. }) {
                    *self.kept.lock().unwrap_or_else(PoisonError::into_inner) = Some(round);
                }
                if asked {
                    self.refused(round, &refusal);
                }
                return Ok(());
            }
        };
        self.link.post_attestation(object).await.map_err(linked)
    }

    fn refused(&self, round: u32, refusal: &AttestError) {
        let mut told = self.told.lock().unwrap_or_else(PoisonError::into_inner);
        if told.is_none_or(|at| at.elapsed() >= TELL_EVERY) {
            *told = Some(Instant::now());
            warning!("Attestation for round {round} not signed: {refusal}");
        } else {
            debug!("Attestation for round {round} not signed: {refusal}");
        }
    }
}
