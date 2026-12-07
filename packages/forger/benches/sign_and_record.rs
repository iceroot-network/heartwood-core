//! The measure of the forger's sign-and-record step with the triple: the block's ML-DSA-65
//! signature, checked under the signer's own key as the service checks it, and the write of the
//! validator's record (a temporary file, sync, rename, directory sync) with the block's bytes in
//! it. The acceptance is 50 ms at the 99th percentile on a release build, for a block of the
//! sizes below; a step that takes longer fails the run.
//!
//! Run it with `cargo bench -p heartwood-forger --bench sign_and_record` (the bench profile is a
//! release build). It writes under `$SIGN_AND_RECORD_DIR`, or under the system's temporary
//! directory, which is where the record's disk is measured: point the variable at the disk the
//! node's data directory is on. `$SIGN_AND_RECORD_ROUNDS` sets the number of steps per size
//! (default 400).
//!
//! The block bytes are a filler of the block's size, not a block: the signature is over a block
//! id (32 bytes, whatever the block), and the record's write is the part that depends on the
//! block's size.

use std::path::PathBuf;
use std::time::Duration;

use tokio::time::Instant;

use heartwood_crypto::blocks::BlockId;
use heartwood_forger::key_signer::{KeySigner, LocalSigner};
use heartwood_forger::seams::Signed;
use heartwood_forger::signing_record_by_validator::{SigningRecordByValidator, ValidatorRecords};
use heartwood_primitives::mldsa::{
    AfterAccept, CrossCheckPolicy, InputKind, MlDsaSeed, Sampling, VerifyOutcome, selftest,
};
use heartwood_primitives::signing::verify_outcome;
use heartwood_primitives::{
    Address, AnySecretKey, ChainIdentity, Hrp, SigningContext, SigningScope, SigningTag,
};
use zeroize::Zeroizing;

const LIMIT: Duration = Duration::from_millis(50);

const POLICY: CrossCheckPolicy = CrossCheckPolicy {
    transactions: Sampling { every: 0 },
    consensus_objects: AfterAccept,
};

/// The sizes of the block in a record: a block of 150 plain transfers (about 5.4 KB each: an
/// ML-DSA-65 signature of 3,309 bytes, the key of 1,952 bytes and the body), the most
/// `block.maxTransactions` allows of such transfers, and a block that fills `block.maxPayload`
/// (4 MiB).
const SIZES: [(&str, usize); 2] = [
    ("150 transfers, about 0.8 MB", 150 * 5_400),
    (
        "a block that fills block.maxPayload, 4 MiB",
        4 * 1024 * 1024,
    ),
];

fn percentile(sorted: &[Duration], per_cent: usize) -> Duration {
    let index = (sorted.len() * per_cent).div_ceil(100).saturating_sub(1);
    sorted.get(index).copied().unwrap_or_default()
}

fn main() {
    let rounds: usize = std::env::var("SIGN_AND_RECORD_ROUNDS")
        .ok()
        .and_then(|text| text.parse().ok())
        .unwrap_or(400);
    let base = std::env::var_os("SIGN_AND_RECORD_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir);
    // The verifier signs off on itself once per process, as the node's start does.
    selftest::run().expect("the verifier's self-test");
    let chain = ChainIdentity {
        chain_id: 7,
        genesis_hash: [1; 32],
        hrp: Hrp::Tice,
    };
    let scope = SigningScope {
        chain,
        context: SigningContext::Chain,
    };
    let seed = MlDsaSeed::from_bytes(Zeroizing::new([0x5a; 32]));
    let public = seed.public_key();
    let key_id = public.key_id();
    let signer = LocalSigner::new(AnySecretKey::MlDsa65(seed), public);
    let validator = Address::from_bytes([2; 32]);
    let mut failed = false;
    for (label, size) in SIZES {
        let data = base.join(format!("sign-and-record-{}-{size}", std::process::id()));
        let mut records = ValidatorRecords::open(&data, &chain).expect("the record directory");
        let filler = vec![0x5a_u8; size];
        let (mut steps, mut signing) = (Vec::with_capacity(rounds), Vec::with_capacity(rounds));
        for round in 0..rounds {
            let height = u32::try_from(round).expect("a small count") + 2;
            let mut id = [0_u8; 32];
            id[..4].copy_from_slice(&height.to_be_bytes());
            let id = BlockId::from_bytes(id);
            // The block's bytes are made before the step is timed: the forger moves its block's
            // bytes into the record.
            let last = Signed {
                height,
                slot: i64::from(height),
                id,
                bytes: filler.clone(),
            };
            let started = Instant::now();
            let message = scope.message(SigningTag::Block, id.as_bytes());
            let signature = signer.sign(&message).expect("a signature");
            let verified = verify_outcome(
                &POLICY,
                InputKind::ConsensusObject,
                &signer.public_key(),
                &message,
                &signature,
            );
            assert!(matches!(verified, VerifyOutcome::Accepted));
            signing.push(started.elapsed());
            records
                .record(SigningRecordByValidator {
                    chain_id: chain.chain_id,
                    genesis_hash: chain.genesis_hash,
                    validator,
                    key_id,
                    last,
                    max_height_previously_forged: height - 1,
                    max_height_prevoted: height.saturating_sub(2),
                    confirmed_at: None,
                })
                .expect("the record is written");
            steps.push(started.elapsed());
        }
        // The text of the record alone, without the write, for the part it has in the step.
        let text = {
            let id = BlockId::from_bytes([9; 32]);
            let record = SigningRecordByValidator {
                chain_id: chain.chain_id,
                genesis_hash: chain.genesis_hash,
                validator,
                key_id,
                last: Signed {
                    height: 2,
                    slot: 2,
                    id,
                    bytes: filler.clone(),
                },
                max_height_previously_forged: 1,
                max_height_prevoted: 0,
                confirmed_at: None,
            };
            let started = Instant::now();
            let text = record.to_text();
            (started.elapsed(), text.len())
        };
        println!(
            "the record's text for {label}: {} bytes, made in {:?}",
            text.1, text.0
        );
        let _ = std::fs::remove_dir_all(&data);
        steps.sort();
        signing.sort();
        let (p50, p99) = (percentile(&steps, 50), percentile(&steps, 99));
        let max = steps.last().copied().unwrap_or_default();
        let verdict = if p99 < LIMIT { "within" } else { "OVER" };
        println!(
            "sign-and-record, {label}: {rounds} steps, p50 {p50:?}, p99 {p99:?}, max {max:?}: {verdict} the limit of {LIMIT:?} (the signature and its check alone: p50 {:?}, p99 {:?})",
            percentile(&signing, 50),
            percentile(&signing, 99)
        );
        failed |= p99 >= LIMIT;
    }
    println!("directory: {}", base.display());
    if failed {
        std::process::exit(1);
    }
}
