//! The batch of the `root` mix is made on all the cores the machine has and is the same batch the
//! single thread makes: the same transactions, byte for byte, in the same order, and the generator
//! left in the same place. And it is faster: a batch of 800 is made at least three times as fast
//! as serially on a machine of four cores or more (the ceiling ramp offered no more than one
//! core's worth of signatures).

use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

use heartwood_txgen::rootmix::{self, RootKind, RootMix};
use heartwood_txgen::soak::Read;

mod ac_common;
use ac_common::{FEES, Fixture, make};

const SEED: &str = rootmix::LOAD_SEED;

fn fixture() -> &'static Fixture {
    static FIXTURE: OnceLock<Fixture> = OnceLock::new();
    FIXTURE.get_or_init(|| {
        make(
            "txgen-load-root-parallel",
            true,
            &[
                "1:finality.rulesFrom=true".to_owned(),
                "2:seedbed.assets=true".to_owned(),
                "2:seedbed.timeLocks=true".to_owned(),
                "2:seedbed.htlc=true".to_owned(),
                "2:seedbed.swaps=true".to_owned(),
                "2:timeLocks.maxEntries=256".to_owned(),
                "2:timeLocks.minEntryWholeUnits=1".to_owned(),
                "2:htlc.minLockBlocks=10".to_owned(),
                format!("2:dynamicFees.addonBytes={FEES}"),
            ],
        )
    })
}

/// One test at a time: the speed test needs the cores to itself.
fn exclusive() -> std::sync::MutexGuard<'static, ()> {
    static LOCK: Mutex<()> = Mutex::new(());
    LOCK.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// The state of every sender: each at the nonce the pool counts, which differs from sender to
/// sender so that the nonces of a batch are not all the same.
fn reads(mix: &RootMix) -> Vec<Read> {
    mix.actors()
        .into_iter()
        .enumerate()
        .map(|(i, address)| Read {
            address,
            nonce: (i % 5) as u64,
            mempool_nonce: (i % 5) as u64,
        })
        .collect()
}

type Flat = Vec<(RootKind, heartwood_primitives::Address, u64, Vec<u8>)>;

fn flat(batch: Vec<(RootKind, heartwood_txgen::plan::Planned)>) -> Flat {
    batch
        .into_iter()
        .map(|(kind, item)| (kind, item.sender, item.nonce, item.tx.bytes().to_vec()))
        .collect()
}

#[test]
fn the_parallel_batch_is_the_serial_batch_byte_for_byte() {
    let _only = exclusive();
    let fix = fixture();
    let tip = fix.activation;
    // Signing is slow in a test build, so the biggest batch is made for the larger cast only.
    for (senders, sizes) in [(12, &[1, 7, 240][..]), (240, &[1, 7, 240, 1_000][..])] {
        for &count in sizes {
            let mut serial = RootMix::with_senders(SEED, senders).expect("senders");
            let mut parallel = RootMix::with_senders(SEED, senders).expect("senders");
            let reads = reads(&serial);
            // Two batches in a row: the second starts from where the first left the generator.
            for round in 0..if count <= 7 { 2 } else { 1 } {
                let a = flat(
                    serial
                        .batch_serial(&fix.dev, tip, None, &reads, count)
                        .expect("the serial batch"),
                );
                let b = flat(
                    parallel
                        .batch(&fix.dev, tip, None, &reads, count)
                        .expect("the parallel batch"),
                );
                assert_eq!(a.len(), count);
                assert!(
                    a == b,
                    "{senders} senders, {count} transactions, round {round}: the batches differ"
                );
            }
        }
    }
}

#[test]
fn a_batch_of_800_is_made_at_least_three_times_as_fast_on_four_cores_or_more() {
    let _only = exclusive();
    let cores = std::thread::available_parallelism().map_or(1, usize::from);
    if cores < 4 {
        eprintln!("skipped: the machine has {cores} cores, the speed test needs 4");
        return;
    }
    let fix = fixture();
    let tip = fix.activation;
    let count = 800;
    let time = |parallel: bool| -> Duration {
        let mut mix = RootMix::with_senders(SEED, 240).expect("senders");
        let reads = reads(&mix);
        let start = Instant::now();
        let batch = if parallel {
            mix.batch(&fix.dev, tip, None, &reads, count)
        } else {
            mix.batch_serial(&fix.dev, tip, None, &reads, count)
        }
        .expect("a batch");
        let took = start.elapsed();
        assert_eq!(batch.len(), count);
        took
    };
    let serial = time(false);
    let parallel = time(true);
    eprintln!(
        "{cores} cores: serial {serial:?}, parallel {parallel:?}, {:.1}x",
        serial.as_secs_f64() / parallel.as_secs_f64()
    );
    assert!(
        serial >= parallel * 3,
        "serial {serial:?} is not 3x parallel {parallel:?}"
    );
}
