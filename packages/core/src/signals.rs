//! Signals: SIGINT and SIGTERM start the role's graceful shutdown (a relay stops accepting
//! connections and closes its forger's sessions, stops the queue after the current job, flushes
//! the pool and writes the online record, checkpoints and closes the store; a forger stops
//! scheduling, lets a `postBlock` in flight finish and closes its relay sessions; then the logs
//! are flushed and the process exits 0); a second signal exits at once, with the status of a
//! process ended by that signal (128 plus its number).
//!
//! A role listens before it takes its process lock and writes its pid file ([`Signals::listen`]),
//! so a stop that finds the pid file always starts the graceful shutdown, however early it comes.
//! Both stages are armed from that moment, on the runtime's own threads: the first signal sets a
//! flag that [`StopFlag::requested`] reads (a start checks it between its steps) and that
//! [`Signals::requested`] waits for, and a second exits the process at once, though the thread
//! that will wait for the first is busy with the start.

use std::sync::Arc;
use std::sync::atomic::{AtomicI32, Ordering};

use tokio::runtime::Runtime;
use tokio::signal::unix::{SignalKind, signal};
use tokio::sync::watch;

/// What the signals have done so far, shared by the tasks that watch them.
#[derive(Debug)]
struct State {
    /// The number of the first signal received, 0 before it.
    first: AtomicI32,
    /// Set when the first signal has come.
    sender: watch::Sender<bool>,
}

/// Whether a stop has been requested: a cheap read for a start that checks between its steps.
#[derive(Debug, Clone)]
pub struct StopFlag(Option<Arc<State>>);

impl StopFlag {
    /// A flag that is never set, for a start that no signal reaches (a test).
    pub fn never() -> StopFlag {
        StopFlag(None)
    }

    /// Whether the first SIGINT or SIGTERM has come.
    pub fn requested(&self) -> bool {
        self.0
            .as_ref()
            .is_some_and(|state| state.first.load(Ordering::Acquire) != 0)
    }
}

/// The role's SIGINT and SIGTERM, caught from the moment they are listened to: the first starts a
/// stop that [`Signals::requested`] reports whenever it is first polled, and a second exits.
#[derive(Debug)]
pub struct Signals {
    role: &'static str,
    state: Arc<State>,
    /// The signals that cannot be handled, logged once the role's logger runs.
    failed: Vec<String>,
}

impl Signals {
    /// Catch SIGINT and SIGTERM for the process of `role` from now on. Called inside a Tokio
    /// runtime's context (in it, or under [`tokio::runtime::Runtime::enter`]), whose I/O driver
    /// is enabled; the tasks that watch the signals run on that runtime (on a runtime of worker
    /// threads they run while the thread that listened is busy).
    pub fn listen(role: &'static str) -> Signals {
        let (sender, _) = watch::channel(false);
        let state = Arc::new(State {
            first: AtomicI32::new(0),
            sender,
        });
        let mut failed = Vec::new();
        for (kind, number) in [(SignalKind::interrupt(), 2), (SignalKind::terminate(), 15)] {
            match signal(kind) {
                Ok(mut stream) => {
                    let state = Arc::clone(&state);
                    tokio::spawn(async move {
                        while stream.recv().await.is_some() {
                            let first = state.first.compare_exchange(
                                0,
                                number,
                                Ordering::AcqRel,
                                Ordering::Acquire,
                            );
                            if first.is_err() {
                                std::process::exit(128 + number);
                            }
                            state.sender.send_replace(true);
                        }
                    });
                }
                Err(error) => failed.push(format!("signal {number} cannot be handled: {error}")),
            }
        }
        Signals {
            role,
            state,
            failed,
        }
    }

    /// [`Signals::listen`] in the context of `runtime`, which need not run yet.
    pub fn listen_in(runtime: &Runtime, role: &'static str) -> Signals {
        let _context = runtime.enter();
        Signals::listen(role)
    }

    /// The flag a start reads between its steps.
    pub fn stop_flag(&self) -> StopFlag {
        StopFlag(Some(Arc::clone(&self.state)))
    }

    /// Wait for the first SIGINT or SIGTERM (one that came earlier is reported at once); a second
    /// one exits the process at once, as it did from the first moment.
    pub async fn requested(self) {
        for message in &self.failed {
            heartwood_kernel::error!("{message}");
        }
        let mut changed = self.state.sender.subscribe();
        if changed.wait_for(|set| *set).await.is_err() {
            return std::future::pending().await;
        }
        let number = self.state.first.load(Ordering::Acquire);
        heartwood_kernel::info!("Received signal {number}, stopping the {}", self.role);
    }
}
