//! A block is signed and its record written off the forger's runtime thread: on the
//! current-thread runtime the forger process runs, a task that stands for the attester's poll and
//! the sessions' heartbeats keeps its turns while a slow signing step blocks.
//!
//! The record's write and its syncs run in the same step as the signature (`sign_or_resend`),
//! which can take 20 to 100 ms for a block of the size the plan allows; here the step is slowed
//! to 200 ms by a key that sleeps in `sign`, and the longest gap between the stand-in's turns is
//! measured over a real forged block.

#![allow(
    dead_code,
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing,
    clippy::missing_panics_doc,
    clippy::unwrap_used,
    clippy::expect_used
)]

#[path = "../../blockchain/tests/common/mod.rs"]
mod common;
#[path = "support/lifted_chain.rs"]
mod lifted_chain;

use std::sync::Arc;
use std::time::Duration;

use tokio::time::Instant;

use common::Scratch;
use heartwood_forger::attestation::Schedule;
use heartwood_forger::forger_service::{ForgeValidator, ValidatorKey};
use heartwood_forger::{KeySignError, KeySigner};
use heartwood_primitives::mldsa::{AnyPublicKey, AnySignature};
use heartwood_primitives::signing::SigningMessage;
use lifted_chain::{NetKey, World, first_start_service};

/// The slowing of the signing step.
const SLOW: Duration = Duration::from_millis(200);

/// A key of the network that blocks its thread for [`SLOW`] before it signs, as a busy disk
/// blocks the record's write.
struct SlowKey(NetKey);

impl KeySigner for SlowKey {
    fn public_key(&self) -> AnyPublicKey {
        self.0.public_key()
    }

    fn sign(&self, payload: &SigningMessage) -> Result<AnySignature, KeySignError> {
        std::thread::sleep(SLOW);
        self.0.sign(payload)
    }
}

#[tokio::test]
async fn a_slow_signing_step_leaves_the_forgers_one_thread_free() {
    let world = World::new(true);
    let validators: Vec<ForgeValidator> = (0..world.net.validators.len())
        .map(|index| {
            let key = SlowKey(NetKey {
                net: world.net.clone(),
                index,
            });
            ForgeValidator {
                address: world.net.validators[index].account.address,
                keys: vec![ValidatorKey::new(Arc::new(key), Schedule::new(0))],
            }
        })
        .collect();
    let dir = Scratch::new("off-thread");
    let service = first_start_service(&world.net, &world.relay, &world.clock, &dir, validators);
    world.relay.set_pool(&[world.transfer(0, 1_000)]);
    let (done, mut finished) = tokio::sync::watch::channel(false);
    let ticker = tokio::spawn(async move {
        let mut last = Instant::now();
        let mut gap = Duration::ZERO;
        while !*finished.borrow_and_update() {
            let _ = tokio::time::timeout(Duration::from_millis(20), finished.changed()).await;
            gap = gap.max(last.elapsed());
            last = Instant::now();
        }
        gap
    });
    // The stand-in is turning before the block is signed.
    tokio::time::sleep(Duration::from_millis(50)).await;
    let started = Instant::now();
    world.forged(&service, 1).await;
    let signing = started.elapsed();
    done.send_replace(true);
    let gap = ticker.await.unwrap();
    assert!(signing >= SLOW, "the block was signed in {signing:?}");
    assert!(
        gap < SLOW / 2,
        "the runtime stalled for {gap:?} while a block was signed in {signing:?}"
    );
}
